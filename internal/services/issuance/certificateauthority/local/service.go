package local

import (
	"context"
	"crypto"
	"encoding/json"
	"fmt"
	"time"

	"connectrpc.com/connect/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/otpki/otpki-pkg/log"
	"github.com/otpki/otpki-pkg/oopsie"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	certificatePB "github.com/otpki/otpki/gen/otpki/common/core/certificate/v1"
	caPB "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	certificateProfilePB "github.com/otpki/otpki/gen/otpki/common/core/certificate_profile/v1"
	keyPB "github.com/otpki/otpki/gen/otpki/common/core/key/v1"
	publisherPB "github.com/otpki/otpki/gen/otpki/common/core/publisher/v1"
	revocationListPB "github.com/otpki/otpki/gen/otpki/common/core/revocation_list/v1"
	caPublicPB "github.com/otpki/otpki/gen/otpki/public/issuance/certificate_authority/v1"
	"github.com/otpki/otpki/internal/database"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/internal/services/auth/workitem"
	"github.com/otpki/otpki/internal/services/issuance/certificate"
	"github.com/otpki/otpki/internal/services/issuance/certificateauthority"
	"github.com/otpki/otpki/internal/services/issuance/certificateextension"
	"github.com/otpki/otpki/internal/services/issuance/certificateprofile"
	"github.com/otpki/otpki/internal/services/issuance/extendedkeyusage"
	"github.com/otpki/otpki/internal/services/issuance/key"
	"github.com/otpki/otpki/internal/services/issuance/publishers"
	sdk "github.com/otpki/otpki/pkg/sdk/plugin/certificateauthority"
	x509plugin "github.com/otpki/otpki/plugins/certificateauthority/x509"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
	"google.golang.org/protobuf/types/known/timestamppb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

type Service struct {
	logger     log.Logger
	db         database.Querier
	store      certificateauthority.Store
	profiles   certificateprofile.Store
	keys       key.Service
	certs      certificate.Store
	publishers publishers.Service
	providers  map[sdk.ID]sdk.Provider
	wi         workitem.Store
	certExts   certificateextension.Store
	ekus       extendedkeyusage.Store
}

const caApprovalPayloadKind = "otpki.certificate_authority.v1"

type caApprovalPayload struct {
	Kind                     string     `json:"kind"`
	Operation                string     `json:"operation"`
	Reason                   string     `json:"reason,omitempty"`
	RevokedAt                *time.Time `json:"revoked_at,omitempty"`
	RevokeIssuedCertificates bool       `json:"revoke_issued_certificates,omitempty"`
}

func NewService(
	logger log.Logger,
	store certificateauthority.Store,
	profiles certificateprofile.Store,
	keys key.Service,
	certs certificate.Store,
	publisherService publishers.Service,
	providers map[sdk.ID]sdk.Provider,
	wi workitem.Store,
	certExts certificateextension.Store,
	ekus extendedkeyusage.Store,
	db database.Querier,
) *Service {
	if x509p, ok := providers[x509plugin.ID].(*x509plugin.Provider); ok {
		x509p.SetStores(certExts, ekus)
	}
	return &Service{
		logger: logger, db: db, store: store, profiles: profiles, keys: keys, certs: certs, publishers: publisherService,
		providers: providers, wi: wi, certExts: certExts, ekus: ekus,
	}
}

func (s *Service) CreateCertificateAuthority(ctx context.Context, input *caPB.CertificateAuthority, chain []*caPB.CertificateAuthorityArtifact) (*caPB.CertificateAuthority, *caPB.CertificateAuthorityArtifact, error) {
	if input == nil {
		return nil, nil, certificateauthority.ErrCertificateAuthorityInvalidData.New(ctx, "certificate authority is required")
	}
	ca := proto.CloneOf(input)
	provider, profile, err := s.validateAuthority(ctx, ca)
	if err != nil {
		return nil, nil, err
	}
	if err := validateCertificateChain(ctx, provider, chain); err != nil {
		return nil, nil, certificateauthority.ErrCertificateAuthorityInvalidData.Wrap(ctx, err)
	}
	hasKey := ca.GetKeyId() != ""
	if !hasKey && len(chain) == 0 {
		return nil, nil, certificateauthority.ErrCertificateAuthorityInvalidData.New(ctx, "certificate authority key or certificate chain is required")
	}
	if !hasKey && ca.GetIssuer() != caPB.CertificateAuthorityIssuer_CERTIFICATE_AUTHORITY_ISSUER_EXTERNAL_CA {
		return nil, nil, certificateauthority.ErrCertificateAuthorityInvalidData.New(ctx, "certificate authorities without a key must have an external issuer")
	}
	var primary, alternative key.DataProvider
	if hasKey {
		primary, alternative, err = s.authorityKeys(ctx, ca.GetKeyIdUUID().UUID, ca.GetAlternativeKeyIdUUID())
		if err != nil {
			return nil, nil, err
		}
	}
	ca.Id = ""
	ca.CreatedAt = nil
	ca.UpdatedAt = nil
	ca.RevokedAt = nil
	ca.RevocationReason = ""
	ca.CertificateChain = nil
	ca.RenewedCertificates = nil
	ca.RolloverCertificateChain = nil
	ca.RolloverKeyId = nil
	ca.RolloverAlternativeKeyId = nil
	ca.Status = caPB.CertificateAuthorityStatus_CERTIFICATE_AUTHORITY_STATUS_WAITING_FOR_CERTIFICATE_RESPONSE
	id, err := s.store.CreateCertificateAuthority(ctx, ca)
	if err != nil {
		return nil, nil, err
	}
	ca.Id = id.String()

	if len(chain) > 0 {
		certificate, err := provider.ImportCertificateAuthority(ctx, &sdk.ImportCertificateAuthorityRequest{
			CertificateAuthority: ca,
			CertificateChain:     chain,
			PublicKey:            publicKey(primary),
			AlternativePublicKey: publicKey(alternative),
			AuthorityMetadata:    authorityMetadata(ca, 1, ca.GetKeyIdUUID().UUID, ca.GetAlternativeKeyIdUUID(), time.Now()),
		})
		if err != nil {
			return nil, nil, certificateauthority.ErrCertificateAuthorityInvalidData.Wrap(ctx, err)
		}
		if _, err := s.certs.PersistCertificate(ctx, certificate, false); err != nil {
			return nil, nil, err
		}
		stored, err := s.store.GetCertificateAuthority(ctx, id)
		if err != nil {
			return nil, nil, err
		}
		if hasKey {
			stored.Status = caPB.CertificateAuthorityStatus_CERTIFICATE_AUTHORITY_STATUS_ACTIVE
		} else {
			stored.Status = caPB.CertificateAuthorityStatus_CERTIFICATE_AUTHORITY_STATUS_EXTERNAL
		}
		if err := s.store.UpdateCertificateAuthority(ctx, stored, &fieldmaskpb.FieldMask{Paths: []string{"status"}}); err != nil {
			return nil, nil, err
		}
		stored, err = s.store.GetCertificateAuthority(ctx, id)
		return stored, nil, err
	}

	request, err := provider.CreateSigningRequest(ctx, &sdk.CreateSigningRequestRequest{
		CertificateAuthority: ca,
		CertificateProfile:   profile,
		Signer:               signer(primary),
		AlternativeSigner:    optionalSigner(alternative),
		Purpose:              sdk.SigningRequestPurposeInitial,
	})
	if err != nil {
		return nil, nil, certificateauthority.ErrCertificateAuthorityInvalidData.Wrap(ctx, err)
	}
	if ca.GetIssuer() == caPB.CertificateAuthorityIssuer_CERTIFICATE_AUTHORITY_ISSUER_EXTERNAL_CA {
		stored, getErr := s.store.GetCertificateAuthority(ctx, id)
		return stored, request, getErr
	}
	certificate, completed, err := s.issueAuthority(ctx, ca, profile, request, sdk.SigningRequestPurposeInitial, nil)
	if err != nil {
		return nil, nil, err
	}
	if !completed {
		stored, getErr := s.store.GetCertificateAuthority(ctx, id)
		return stored, request, getErr
	}
	certificate.AuthorityMetadata = authorityMetadata(ca, 1, ca.GetKeyIdUUID().UUID, ca.GetAlternativeKeyIdUUID(), time.Now())
	if _, err := s.certs.PersistCertificate(ctx, certificate, false); err != nil {
		return nil, nil, err
	}
	stored, err := s.store.GetCertificateAuthority(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	stored.Status = caPB.CertificateAuthorityStatus_CERTIFICATE_AUTHORITY_STATUS_ACTIVE
	if err := s.store.UpdateCertificateAuthority(ctx, stored, &fieldmaskpb.FieldMask{Paths: []string{"status"}}); err != nil {
		return nil, nil, err
	}
	stored, err = s.store.GetCertificateAuthority(ctx, id)
	return stored, nil, err
}

func (s *Service) ImportCertificateAuthority(ctx context.Context, ca *caPB.CertificateAuthority, keyConfig *keyPB.Key, keyFormat string, keyMaterial []byte, password string, chain []*caPB.CertificateAuthorityArtifact) (*caPB.CertificateAuthority, error) {
	if ca == nil {
		return nil, certificateauthority.ErrCertificateAuthorityInvalidData.New(ctx, "certificate authority is required")
	}
	ca = proto.CloneOf(ca)
	provider, err := s.provider(ctx, ca.GetProviderId())
	if err != nil {
		return nil, err
	}
	if err := validateCertificateChain(ctx, provider, chain); err != nil {
		return nil, certificateauthority.ErrCertificateAuthorityInvalidData.Wrap(ctx, err)
	}
	if len(keyMaterial) > 0 {
		if keyConfig == nil {
			return nil, certificateauthority.ErrCertificateAuthorityInvalidData.New(ctx, "key configuration is required when key material is provided")
		}
		keyID, err := s.keys.ImportKey(ctx, keyConfig, keyFormat, keyMaterial, password)
		if err != nil {
			return nil, err
		}
		keyIDStr := keyID.String()
		ca.KeyId = &keyIDStr
	} else if ca.GetIssuer() == caPB.CertificateAuthorityIssuer_CERTIFICATE_AUTHORITY_ISSUER_EXTERNAL_CA && len(chain) > 0 && ca.GetProviderConfig() == nil {
		if importer, ok := provider.(sdk.ExternalAuthorityConfigImporter); ok {
			ca.ProviderConfig, err = importer.ImportExternalCertificateAuthorityConfig(ctx, ca, chain)
			if err != nil {
				return nil, err
			}
		}
	}
	created, _, err := s.CreateCertificateAuthority(ctx, ca, chain)
	return created, err
}

func (s *Service) ImportCertificateAuthorityBundle(ctx context.Context, ca *caPB.CertificateAuthority, keyConfig *keyPB.Key, format string, data []byte, password string) (*caPB.CertificateAuthority, error) {
	if ca == nil {
		return nil, certificateauthority.ErrCertificateAuthorityInvalidData.New(ctx, "certificate authority is required")
	}
	// The bundle supplies the key material and (for some providers) the
	// authority configuration, so full validation runs after import via
	// ImportCertificateAuthority -> CreateCertificateAuthority.
	provider, err := s.provider(ctx, ca.GetProviderId())
	if err != nil {
		return nil, err
	}
	importer, ok := provider.(sdk.BundleImporter)
	if !ok {
		return nil, oopsie.Code(connect.CodeUnimplemented).Public("certificate authority provider does not support bundle import").In(certificateauthority.ServiceName).New(ctx, "bundle import is not supported")
	}
	result, err := importer.ImportCertificateAuthorityBundle(ctx, &sdk.ImportCertificateAuthorityBundleRequest{CertificateAuthority: ca, Format: format, Data: data, Password: password})
	if err != nil {
		return nil, certificateauthority.ErrCertificateAuthorityInvalidData.Wrap(ctx, err)
	}
	if result.ProviderConfig != nil {
		ca.ProviderConfig = result.ProviderConfig
	}
	return s.ImportCertificateAuthority(ctx, ca, keyConfig, result.KeyFormat, result.KeyMaterial, "", result.CertificateChain)
}

func (s *Service) ActivateCertificateAuthority(ctx context.Context, id uuid.UUID) (*caPublicPB.ActivateCertificateAuthorityResponse, error) {
	ca, err := s.store.GetCertificateAuthority(ctx, id)
	if err != nil {
		return nil, err
	}
	if approvalProfileID := ca.GetCaActivationApprovalProfileIdUUID(); approvalProfileID.Valid {
		workItemID, err := s.queueActivationWorkItem(ctx, approvalProfileID.UUID, id, "activate")
		if err != nil {
			return nil, err
		}
		return &caPublicPB.ActivateCertificateAuthorityResponse{CertificateAuthority: ca, WorkItemId: new(workItemID.String())}, nil
	}
	return s.doActivateCertificateAuthority(ctx, id)
}

func (s *Service) doActivateCertificateAuthority(ctx context.Context, id uuid.UUID) (*caPublicPB.ActivateCertificateAuthorityResponse, error) {
	ca, err := s.store.GetCertificateAuthority(ctx, id)
	if err != nil {
		return nil, err
	}
	if ca.GetStatus() == caPB.CertificateAuthorityStatus_CERTIFICATE_AUTHORITY_STATUS_REVOKED {
		return nil, certificateauthority.ErrCertificateAuthorityInvalidData.New(ctx, "revoked certificate authority cannot be activated")
	}
	if ca.GetStatus() == caPB.CertificateAuthorityStatus_CERTIFICATE_AUTHORITY_STATUS_EXPIRED {
		return nil, certificateauthority.ErrCertificateAuthorityInvalidData.New(ctx, "expired certificate authority cannot be activated; renew the CA certificate first")
	}
	if len(ca.GetCertificateChain()) == 0 {
		return nil, certificateauthority.ErrCertificateAuthorityCertificateNotFound.New(ctx, "certificate authority has no active credential")
	}
	if _, _, err := s.authorityKeys(ctx, ca.GetKeyIdUUID().UUID, ca.GetAlternativeKeyIdUUID()); err != nil {
		return nil, err
	}
	ca.Status = caPB.CertificateAuthorityStatus_CERTIFICATE_AUTHORITY_STATUS_ACTIVE
	if err := s.store.UpdateCertificateAuthority(ctx, ca, &fieldmaskpb.FieldMask{Paths: []string{"status"}}); err != nil {
		return nil, err
	}
	updated, err := s.store.GetCertificateAuthority(ctx, id)
	if err != nil {
		return nil, err
	}
	return &caPublicPB.ActivateCertificateAuthorityResponse{CertificateAuthority: updated}, nil
}

func (s *Service) DeactivateCertificateAuthority(ctx context.Context, id uuid.UUID) (*caPublicPB.DeactivateCertificateAuthorityResponse, error) {
	ca, err := s.store.GetCertificateAuthority(ctx, id)
	if err != nil {
		return nil, err
	}
	if approvalProfileID := ca.GetCaActivationApprovalProfileIdUUID(); approvalProfileID.Valid {
		workItemID, err := s.queueActivationWorkItem(ctx, approvalProfileID.UUID, id, "deactivate")
		if err != nil {
			return nil, err
		}
		return &caPublicPB.DeactivateCertificateAuthorityResponse{CertificateAuthority: ca, WorkItemId: new(workItemID.String())}, nil
	}
	return s.doDeactivateCertificateAuthority(ctx, id)
}

func (s *Service) doDeactivateCertificateAuthority(ctx context.Context, id uuid.UUID) (*caPublicPB.DeactivateCertificateAuthorityResponse, error) {
	ca, err := s.store.GetCertificateAuthority(ctx, id)
	if err != nil {
		return nil, err
	}
	if ca.GetStatus() != caPB.CertificateAuthorityStatus_CERTIFICATE_AUTHORITY_STATUS_ACTIVE {
		return nil, certificateauthority.ErrCertificateAuthorityInvalidData.New(ctx, "only an active certificate authority can be deactivated")
	}
	ca.Status = caPB.CertificateAuthorityStatus_CERTIFICATE_AUTHORITY_STATUS_OFFLINE
	if err := s.store.UpdateCertificateAuthority(ctx, ca, &fieldmaskpb.FieldMask{Paths: []string{"status"}}); err != nil {
		return nil, err
	}
	updated, err := s.store.GetCertificateAuthority(ctx, id)
	if err != nil {
		return nil, err
	}
	return &caPublicPB.DeactivateCertificateAuthorityResponse{CertificateAuthority: updated}, nil
}

func (s *Service) GenerateCertificateAuthoritySigningRequest(ctx context.Context, id uuid.UUID, purpose sdk.SigningRequestPurpose) (*caPB.CertificateAuthorityArtifact, error) {
	ca, err := s.store.GetCertificateAuthority(ctx, id)
	if err != nil {
		return nil, err
	}
	if err := requireSignableStatus(ctx, ca); err != nil {
		return nil, err
	}
	currentPrimary, currentAlternative, err := s.authorityKeys(ctx, ca.GetKeyIdUUID().UUID, ca.GetAlternativeKeyIdUUID())
	if err != nil {
		return nil, err
	}
	provider, profile, err := s.validateAuthority(ctx, ca)
	if err != nil {
		return nil, err
	}
	var authenticatingSigner crypto.Signer
	var authenticatingCertificate *certificatePB.Certificate
	if purpose != sdk.SigningRequestPurposeInitial && len(ca.GetCertificateChain()) > 0 {
		authenticatingSigner = signer(currentPrimary)
		authenticatingCertificate, err = s.store.GetCertificateAuthorityCertificate(ctx, id)
		if err != nil {
			return nil, err
		}
	}
	primary, alternative := currentPrimary, currentAlternative
	if purpose == sdk.SigningRequestPurposeRollover {
		if !ca.GetRolloverKeyIdUUID().Valid {
			return nil, certificateauthority.ErrCertificateAuthorityInvalidData.New(ctx, "certificate authority has no rollover key")
		}
		primary, alternative, err = s.authorityKeys(ctx, ca.GetRolloverKeyIdUUID().UUID, ca.GetRolloverAlternativeKeyIdUUID())
		if err != nil {
			return nil, err
		}
	}
	request, err := provider.CreateSigningRequest(ctx, &sdk.CreateSigningRequestRequest{
		CertificateAuthority: ca, CertificateProfile: profile, Signer: signer(primary), AlternativeSigner: optionalSigner(alternative),
		AuthenticatingSigner: authenticatingSigner, AuthenticatingCertificate: authenticatingCertificate, Purpose: purpose,
	})
	if err != nil {
		return nil, certificateauthority.ErrCertificateAuthorityInvalidData.Wrap(ctx, err)
	}
	return request, nil
}

func (s *Service) ImportCertificateAuthorityCertificate(ctx context.Context, id uuid.UUID, chain []*caPB.CertificateAuthorityArtifact, createLinkCertificate bool) (*caPB.CertificateAuthority, *certificatePB.Certificate, error) {
	ca, err := s.store.GetCertificateAuthority(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	provider, profile, err := s.validateAuthority(ctx, ca)
	if err != nil {
		return nil, nil, err
	}
	if createLinkCertificate && !provider.Capabilities().LinkCertificates {
		return nil, nil, certificateauthority.ErrCertificateAuthorityInvalidData.New(ctx, "provider does not support link certificates")
	}
	keyID, alternativeKeyID := ca.GetKeyIdUUID().UUID, ca.GetAlternativeKeyIdUUID()
	staged := ca.GetRolloverKeyIdUUID().Valid
	if staged {
		keyID, alternativeKeyID = ca.GetRolloverKeyIdUUID().UUID, ca.GetRolloverAlternativeKeyIdUUID()
	}
	primary, alternative, err := s.authorityKeys(ctx, keyID, alternativeKeyID)
	if err != nil {
		return nil, nil, err
	}
	var previousCertificate *certificatePB.Certificate
	if createLinkCertificate {
		if err := requireSignableStatus(ctx, ca); err != nil {
			return nil, nil, err
		}
		if len(ca.GetCertificateChain()) == 0 {
			return nil, nil, certificateauthority.ErrCertificateAuthorityCertificateNotFound.New(ctx, "certificate authority has no previous certificate to link")
		}
		previousCertificate, err = s.store.GetCertificateAuthorityCertificate(ctx, id)
		if err != nil {
			return nil, nil, err
		}
	}
	if err := validateCertificateChain(ctx, provider, chain); err != nil {
		return nil, nil, certificateauthority.ErrCertificateAuthorityInvalidData.Wrap(ctx, err)
	}
	generation := nextGeneration(ca)
	certificate, err := provider.ImportCertificateAuthority(ctx, &sdk.ImportCertificateAuthorityRequest{
		CertificateAuthority: ca, CertificateChain: chain, PublicKey: primary.Public(), AlternativePublicKey: publicKey(alternative),
		AuthorityMetadata: authorityMetadata(ca, generation, keyID, alternativeKeyID, zeroActivation(staged || len(ca.GetCertificateChain()) > 0)),
	})
	if err != nil {
		return nil, nil, certificateauthority.ErrCertificateAuthorityInvalidData.Wrap(ctx, err)
	}
	if _, err := s.certs.PersistCertificate(ctx, certificate, false); err != nil {
		return nil, nil, err
	}
	if !staged && len(ca.GetCertificateChain()) > 0 {
		if err := s.store.ActivateRenewedCertificateAuthorityChain(ctx, id, time.Now()); err != nil {
			return nil, nil, err
		}
	}
	if !staged {
		ca.Status = caPB.CertificateAuthorityStatus_CERTIFICATE_AUTHORITY_STATUS_ACTIVE
		if err := s.store.UpdateCertificateAuthority(ctx, ca, &fieldmaskpb.FieldMask{Paths: []string{"status"}}); err != nil {
			return nil, nil, err
		}
	}

	var linkCertificate *certificatePB.Certificate
	if createLinkCertificate {
		oldPrimary, oldAlternative, err := s.authorityKeys(ctx, ca.GetKeyIdUUID().UUID, ca.GetAlternativeKeyIdUUID())
		if err != nil {
			return nil, nil, err
		}
		linkCert, err := provider.CreateLinkCertificate(ctx, &sdk.CreateLinkCertificateRequest{
			CertificateAuthority: ca, CertificateProfile: profile,
			NewCertificate: certificate, PreviousCertificate: previousCertificate,
			Signer: signer(oldPrimary), AlternativeSigner: optionalSigner(oldAlternative),
		})
		if err != nil {
			return nil, nil, certificateauthority.ErrCertificateAuthorityInvalidData.Wrap(ctx, err)
		}
		nextLinkGen, err := s.store.NextCertificateAuthorityLinkGeneration(ctx, id)
		if err != nil {
			return nil, nil, err
		}
		linkCertificate, err = s.store.PersistCertificateAuthorityLinkCertificate(ctx, id, linkCert, nextLinkGen, keyID, alternativeKeyID, previousCertificate.GetIdUUID())
		if err != nil {
			return nil, nil, err
		}
	}

	updated, err := s.store.GetCertificateAuthority(ctx, id)
	return updated, linkCertificate, err
}

func (s *Service) RenewCertificateAuthority(ctx context.Context, id uuid.UUID, notBefore *time.Time, createLink bool) (*caPB.CertificateAuthority, *caPB.CertificateAuthorityArtifact, *certificatePB.Certificate, error) {
	ca, err := s.store.GetCertificateAuthority(ctx, id)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := requireSignableStatus(ctx, ca); err != nil {
		return nil, nil, nil, err
	}
	if _, _, err := s.authorityKeys(ctx, ca.GetKeyIdUUID().UUID, ca.GetAlternativeKeyIdUUID()); err != nil {
		return nil, nil, nil, err
	}
	provider, profile, err := s.validateAuthority(ctx, ca)
	if err != nil {
		return nil, nil, nil, err
	}
	if !provider.Capabilities().Renewal {
		return nil, nil, nil, certificateauthority.ErrCertificateAuthorityInvalidData.New(ctx, "provider does not support renewal")
	}
	if createLink && !provider.Capabilities().LinkCertificates {
		return nil, nil, nil, certificateauthority.ErrCertificateAuthorityInvalidData.New(ctx, "provider does not support link certificates")
	}
	request, err := s.GenerateCertificateAuthoritySigningRequest(ctx, id, sdk.SigningRequestPurposeRenewal)
	if err != nil {
		return nil, nil, nil, err
	}
	if ca.GetIssuer() == caPB.CertificateAuthorityIssuer_CERTIFICATE_AUTHORITY_ISSUER_EXTERNAL_CA {
		return ca, request, nil, nil
	}
	certificate, completed, err := s.issueAuthority(ctx, ca, profile, request, sdk.SigningRequestPurposeRenewal, notBefore)
	if err != nil {
		return nil, nil, nil, err
	}
	if !completed {
		return ca, request, nil, nil
	}
	var previousCertificate *certificatePB.Certificate
	if createLink {
		if len(ca.GetCertificateChain()) == 0 {
			return nil, nil, nil, certificateauthority.ErrCertificateAuthorityCertificateNotFound.New(ctx, "certificate authority has no previous certificate to link")
		}
		previousCertificate, err = s.store.GetCertificateAuthorityCertificate(ctx, id)
		if err != nil {
			return nil, nil, nil, err
		}
	}
	certificate.AuthorityMetadata = authorityMetadata(ca, nextGeneration(ca), ca.GetKeyIdUUID().UUID, ca.GetAlternativeKeyIdUUID(), time.Time{})
	if _, err := s.certs.PersistCertificate(ctx, certificate, false); err != nil {
		return nil, nil, nil, err
	}
	if err := s.store.ActivateRenewedCertificateAuthorityChain(ctx, id, time.Now()); err != nil {
		return nil, nil, nil, err
	}

	var linkCertificate *certificatePB.Certificate
	if createLink {
		oldPrimary, oldAlternative, err := s.authorityKeys(ctx, ca.GetKeyIdUUID().UUID, ca.GetAlternativeKeyIdUUID())
		if err != nil {
			return nil, nil, nil, err
		}
		linkCert, err := provider.CreateLinkCertificate(ctx, &sdk.CreateLinkCertificateRequest{
			CertificateAuthority: ca, CertificateProfile: profile,
			NewCertificate: certificate, PreviousCertificate: previousCertificate,
			Signer: signer(oldPrimary), AlternativeSigner: optionalSigner(oldAlternative),
		})
		if err != nil {
			return nil, nil, nil, certificateauthority.ErrCertificateAuthorityInvalidData.Wrap(ctx, err)
		}
		nextLinkGen, err := s.store.NextCertificateAuthorityLinkGeneration(ctx, id)
		if err != nil {
			return nil, nil, nil, err
		}
		linkCertificate, err = s.store.PersistCertificateAuthorityLinkCertificate(ctx, id, linkCert, nextLinkGen, ca.GetKeyIdUUID().UUID, ca.GetAlternativeKeyIdUUID(), previousCertificate.GetIdUUID())
		if err != nil {
			return nil, nil, nil, err
		}
	}

	updated, err := s.store.GetCertificateAuthority(ctx, id)
	return updated, nil, linkCertificate, err
}

func (s *Service) PrepareCertificateAuthorityRollover(ctx context.Context, id, keyID uuid.UUID, alternativeKeyID uuid.NullUUID, notBefore *time.Time, createLink bool) (*caPB.CertificateAuthority, *caPB.CertificateAuthorityArtifact, *certificatePB.Certificate, error) {
	ca, err := s.store.GetCertificateAuthority(ctx, id)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := requireSignableStatus(ctx, ca); err != nil {
		return nil, nil, nil, err
	}
	if _, _, err := s.authorityKeys(ctx, ca.GetKeyIdUUID().UUID, ca.GetAlternativeKeyIdUUID()); err != nil {
		return nil, nil, nil, err
	}
	provider, profile, err := s.validateAuthority(ctx, ca)
	if err != nil {
		return nil, nil, nil, err
	}
	if !provider.Capabilities().Rollover {
		return nil, nil, nil, certificateauthority.ErrCertificateAuthorityInvalidData.New(ctx, "provider does not support rollover")
	}
	if createLink && !provider.Capabilities().LinkCertificates {
		return nil, nil, nil, certificateauthority.ErrCertificateAuthorityInvalidData.New(ctx, "provider does not support link certificates")
	}
	if ca.GetRolloverKeyIdUUID().Valid {
		return nil, nil, nil, certificateauthority.ErrCertificateAuthorityInvalidData.New(ctx, "certificate authority rollover is already prepared")
	}
	if _, _, err := s.authorityKeys(ctx, keyID, alternativeKeyID); err != nil {
		return nil, nil, nil, err
	}
	if err := s.store.SetCertificateAuthorityRolloverKeys(ctx, id, keyID, alternativeKeyID); err != nil {
		return nil, nil, nil, err
	}
	ca, err = s.store.GetCertificateAuthority(ctx, id)
	if err != nil {
		return nil, nil, nil, err
	}
	request, err := s.GenerateCertificateAuthoritySigningRequest(ctx, id, sdk.SigningRequestPurposeRollover)
	if err != nil {
		return nil, nil, nil, err
	}
	if ca.GetIssuer() == caPB.CertificateAuthorityIssuer_CERTIFICATE_AUTHORITY_ISSUER_EXTERNAL_CA {
		return ca, request, nil, nil
	}
	certificate, completed, err := s.issueAuthority(ctx, ca, profile, request, sdk.SigningRequestPurposeRollover, notBefore)
	if err != nil {
		return nil, nil, nil, err
	}
	if !completed {
		return ca, request, nil, nil
	}
	certificate.AuthorityMetadata = authorityMetadata(ca, nextGeneration(ca), keyID, alternativeKeyID, time.Time{})
	if _, err := s.certs.PersistCertificate(ctx, certificate, false); err != nil {
		return nil, nil, nil, err
	}

	var linkCertificate *certificatePB.Certificate
	if createLink {
		previousCertificate, err := s.store.GetCertificateAuthorityCertificate(ctx, id)
		if err != nil {
			return nil, nil, nil, err
		}
		oldPrimary, oldAlternative, err := s.authorityKeys(ctx, ca.GetKeyIdUUID().UUID, ca.GetAlternativeKeyIdUUID())
		if err != nil {
			return nil, nil, nil, err
		}
		linkCert, err := provider.CreateLinkCertificate(ctx, &sdk.CreateLinkCertificateRequest{
			CertificateAuthority: ca, CertificateProfile: profile,
			NewCertificate: certificate, PreviousCertificate: previousCertificate,
			Signer: signer(oldPrimary), AlternativeSigner: optionalSigner(oldAlternative),
		})
		if err != nil {
			return nil, nil, nil, certificateauthority.ErrCertificateAuthorityInvalidData.Wrap(ctx, err)
		}
		nextLinkGen, err := s.store.NextCertificateAuthorityLinkGeneration(ctx, id)
		if err != nil {
			return nil, nil, nil, err
		}
		linkCertificate, err = s.store.PersistCertificateAuthorityLinkCertificate(ctx, id, linkCert, nextLinkGen, keyID, alternativeKeyID, previousCertificate.GetIdUUID())
		if err != nil {
			return nil, nil, nil, err
		}
	}

	updated, err := s.store.GetCertificateAuthority(ctx, id)
	return updated, nil, linkCertificate, err
}

func (s *Service) ActivateCertificateAuthorityRollover(ctx context.Context, id uuid.UUID) (*caPB.CertificateAuthority, error) {
	ca, err := s.store.GetCertificateAuthority(ctx, id)
	if err != nil {
		return nil, err
	}
	if !ca.GetRolloverKeyIdUUID().Valid || len(ca.GetRolloverCertificateChain()) == 0 {
		return nil, certificateauthority.ErrCertificateAuthorityInvalidData.New(ctx, "certificate authority has no completed rollover")
	}
	if err := s.store.PromoteCertificateAuthorityRollover(ctx, id, time.Now()); err != nil {
		return nil, err
	}
	return s.store.GetCertificateAuthority(ctx, id)
}

func (s *Service) CancelCertificateAuthorityRollover(ctx context.Context, id uuid.UUID) (*caPB.CertificateAuthority, error) {
	if err := s.store.ClearCertificateAuthorityRollover(ctx, id); err != nil {
		return nil, err
	}
	return s.store.GetCertificateAuthority(ctx, id)
}

func (s *Service) RevokeCertificateAuthority(ctx context.Context, id uuid.UUID, reason string, revokedAt *time.Time, revokeIssued bool) (*caPublicPB.RevokeCertificateAuthorityResponse, error) {
	if reason == "" {
		return nil, certificateauthority.ErrCertificateAuthorityInvalidData.New(ctx, "revocation reason is required")
	}

	ca, err := s.store.GetCertificateAuthority(ctx, id)
	if err != nil {
		return nil, err
	}

	approvalProfileID, err := s.revocationApprovalProfileID(ctx, ca)
	if err != nil {
		return nil, err
	}
	if approvalProfileID.Valid {
		workItemID, err := s.queueRevocationWorkItem(ctx, approvalProfileID.UUID, id, reason, revokedAt, revokeIssued)
		if err != nil {
			return nil, err
		}
		return &caPublicPB.RevokeCertificateAuthorityResponse{CertificateAuthority: ca, WorkItemId: new(workItemID.String())}, nil
	}

	return s.doRevokeCertificateAuthority(ctx, id, reason, revokedAt, revokeIssued)
}

func (s *Service) doRevokeCertificateAuthority(ctx context.Context, id uuid.UUID, reason string, revokedAt *time.Time, revokeIssued bool) (*caPublicPB.RevokeCertificateAuthorityResponse, error) {
	ca, err := s.store.GetCertificateAuthority(ctx, id)
	if err != nil {
		return nil, err
	}
	when := time.Now()
	if revokedAt != nil {
		when = *revokedAt
	}
	if revokeIssued {
		certificates, err := s.certs.GetCertificatesByCertificateAuthorityID(ctx, id)
		if err != nil {
			return nil, err
		}
		ids := make([]uuid.UUID, len(certificates))
		for i, certificate := range certificates {
			ids[i] = certificate.GetIdUUID()
		}
		if _, err := s.certs.RevokeCertificates(certificate.WithParentRevocation(ctx), ids, reason); err != nil {
			return nil, err
		}
	}
	ca.Status = caPB.CertificateAuthorityStatus_CERTIFICATE_AUTHORITY_STATUS_REVOKED
	ca.RevocationReason = reason
	ca.RevokedAt = timestamppb.New(when)
	if err := s.store.UpdateCertificateAuthority(ctx, ca, &fieldmaskpb.FieldMask{Paths: []string{"status", "revocation_reason", "revoked_at"}}); err != nil {
		return nil, err
	}
	updated, err := s.store.GetCertificateAuthority(ctx, id)
	if err != nil {
		return nil, err
	}
	return &caPublicPB.RevokeCertificateAuthorityResponse{CertificateAuthority: updated}, nil
}

func (s *Service) revocationApprovalProfileID(ctx context.Context, ca *caPB.CertificateAuthority) (uuid.NullUUID, error) {
	profileID := ca.GetCertificateProfileIdUUID()
	if profileID != uuid.Nil {
		profile, err := s.profiles.GetCertificateProfile(ctx, profileID)
		if err != nil {
			return uuid.NullUUID{}, err
		}
		if id := profile.GetRevocationApprovalProfileIdUUID(); id.Valid {
			return id, nil
		}
	}
	return ca.GetRevocationApprovalProfileIdUUID(), nil
}

func (s *Service) CreateRevocationLists(ctx context.Context, id uuid.UUID, delta bool) ([]*revocationListPB.RevocationList, error) {
	ca, err := s.store.GetCertificateAuthority(ctx, id)
	if err != nil {
		return nil, err
	}
	if err := requireSignableStatus(ctx, ca); err != nil {
		return nil, err
	}
	primary, alternative, err := s.authorityKeys(ctx, ca.GetKeyIdUUID().UUID, ca.GetAlternativeKeyIdUUID())
	if err != nil {
		return nil, err
	}
	provider, _, err := s.validateAuthority(ctx, ca)
	if err != nil {
		return nil, err
	}
	capabilities := provider.Capabilities()
	if !capabilities.RevocationLists || (delta && !capabilities.DeltaRevocationLists) {
		return nil, certificateauthority.ErrRevocationListInvalidData.New(ctx, "provider does not support requested revocation list")
	}
	issuer, err := s.store.GetCertificateAuthorityCertificate(ctx, id)
	if err != nil {
		return nil, err
	}
	revoked, err := s.certs.GetRevokedCertificatesByCertificateAuthorityID(ctx, id)
	if err != nil {
		return nil, err
	}
	current, err := s.store.GetCurrentRevocationLists(ctx, id)
	if err != nil {
		return nil, err
	}
	lists, err := provider.CreateRevocationLists(ctx, &sdk.CreateRevocationListRequest{
		CertificateAuthority: ca, IssuerCertificate: issuer, Certificates: revoked, CurrentLists: current,
		Signer: signer(primary), AlternativeSigner: optionalSigner(alternative), Delta: delta,
	})
	if err != nil {
		return nil, certificateauthority.ErrRevocationListInvalidData.Wrap(ctx, err)
	}
	if err := s.store.PersistRevocationLists(ctx, lists); err != nil {
		return nil, err
	}
	for _, list := range lists {
		if err := s.publishers.PublishTo(ctx, ca.GetPublisherIdsUUID(), publisherPB.PublisherTriggerEvent_PUBLISHER_TRIGGER_EVENT_REVOCATION_LIST_PUBLISHED, &publisherPB.RevocationListPublishedPayload{RevocationList: list}); err != nil {
			return nil, err
		}
	}
	return lists, nil
}

func (s *Service) IssueCertificate(ctx context.Context, request *certificateauthority.IssueRequest) (_ *certificatePB.Certificate, issueErr error) {
	defer func() {
		if issueErr != nil && request != nil {
			s.logger.Err(issueErr).Ctx(ctx).Str("ca_id", request.CertificateAuthorityID.String()).Msg("Certificate issuance failed")
		}
	}()
	if request == nil || request.SigningRequest == nil {
		return nil, certificateauthority.ErrCertificateAuthorityInvalidData.New(ctx, "issuance request artifact is required")
	}
	ca, err := s.store.GetCertificateAuthority(ctx, request.CertificateAuthorityID)
	if err != nil {
		return nil, err
	}
	if ca.GetStatus() != caPB.CertificateAuthorityStatus_CERTIFICATE_AUTHORITY_STATUS_ACTIVE {
		return nil, oopsie.Code(connect.CodeFailedPrecondition).Public("certificate authority is not active").In(certificateauthority.ServiceName).New(ctx, "certificate authority is not active")
	}
	provider, err := s.provider(ctx, ca.GetProviderId())
	if err != nil {
		return nil, err
	}
	profile, err := s.profiles.GetCertificateProfile(ctx, request.CertificateProfileID)
	if err != nil {
		return nil, err
	}
	if profile.GetProviderId() != ca.GetProviderId() {
		return nil, certificateauthority.ErrCertificateAuthorityInvalidData.New(ctx, "certificate profile provider does not match certificate authority provider")
	}
	if err := provider.ValidateCertificateProfile(ctx, profile); err != nil {
		return nil, certificateauthority.ErrCertificateAuthorityInvalidData.Wrap(ctx, err)
	}
	if request.EndEntityProfile != nil {
		if request.EndEntityProfile.GetProviderId() != ca.GetProviderId() {
			return nil, certificateauthority.ErrCertificateAuthorityInvalidData.New(ctx, "end entity profile provider does not match certificate authority provider")
		}
		if err := provider.ValidateEndEntityProfile(ctx, request.EndEntityProfile); err != nil {
			return nil, certificateauthority.ErrCertificateAuthorityInvalidData.Wrap(ctx, err)
		}
	}
	if request.EndEntity != nil {
		if request.EndEntity.GetProviderId() != ca.GetProviderId() {
			return nil, certificateauthority.ErrCertificateAuthorityInvalidData.New(ctx, "end entity provider does not match certificate authority provider")
		}
		if err := provider.ValidateEndEntity(ctx, request.EndEntity); err != nil {
			return nil, certificateauthority.ErrCertificateAuthorityInvalidData.Wrap(ctx, err)
		}
	}
	issuanceCtx := ctx
	var tx pgx.Tx
	if ca.GetRejectKeyReuse() || ca.GetEnforceUniquePublicKeys() {
		if ca.GetEphemeralCertificate() || profile.GetEphemeralCertificate() {
			return nil, certificateauthority.ErrCertificateAuthorityInvalidData.New(ctx, "public key policies require certificate persistence")
		}
		tx, err = s.db.Conn().Begin(ctx)
		if err != nil {
			return nil, err
		}
		defer func() { _ = tx.Rollback(ctx) }()
		ctx = sqlDB.ContextWithTx(ctx, tx)
		// Serialize the check and persistence across instances, including enrollments
		// for different end entities. Begin reuses an enclosing enrollment transaction.
		if _, err := s.db.SelectCertificateAuthorityForUpdate(ctx, ca.GetIdUUID()); err != nil {
			return nil, err
		}
		if err := s.checkKeyReuse(ctx, provider, ca, request); err != nil {
			return nil, err
		}
	}
	primary, alternative, err := s.authorityKeys(ctx, ca.GetKeyIdUUID().UUID, ca.GetAlternativeKeyIdUUID())
	if err != nil {
		return nil, err
	}
	issuer, err := s.store.GetCertificateAuthorityCertificate(ctx, ca.GetIdUUID())
	if err != nil {
		return nil, err
	}
	metadata := &certificatePB.CertificateIssuanceMetadata{
		IssuedFromCertificateProfileId: profile.GetId(), IssuedByCertificateAuthorityId: ca.GetId(), IssuedByKeyId: ca.GetKeyId(),
		ProtocolUsed: request.Protocol,
	}
	if ca.AlternativeKeyId != nil {
		metadata.IssuedByAlternativeKeyId = new(ca.GetAlternativeKeyId())
	}
	if request.EndEntity != nil && request.EndEntity.GetIdUUID() != uuid.Nil {
		metadata.EndEntityId = new(request.EndEntity.GetId())
	}
	providerRequest := &sdk.IssueCertificateRequest{
		CertificateAuthority: ca, CertificateProfile: profile, EndEntityProfile: request.EndEntityProfile, EndEntity: request.EndEntity,
		SigningRequest: request.SigningRequest, IssuerCertificate: issuer, Signer: signer(primary), AlternativeSigner: optionalSigner(alternative), IssuanceMetadata: metadata,
	}
	certificate, err := issueCertificate(ctx, provider, providerRequest)
	if err != nil {
		return nil, certificateauthority.ErrCertificateAuthorityInvalidData.Wrap(ctx, err)
	}
	ephemeral := ca.GetEphemeralCertificate() || profile.GetEphemeralCertificate()
	persisted, err := s.certs.PersistCertificate(ctx, certificate, ephemeral)
	if err != nil {
		return nil, err
	}
	if tx != nil {
		if err := tx.Commit(ctx); err != nil {
			return nil, err
		}
		ctx = issuanceCtx
	}
	publisherIDs := profile.GetPublisherIdsUUID()
	if len(publisherIDs) == 0 {
		publisherIDs = ca.GetPublisherIdsUUID()
	}
	if err := s.publishers.PublishTo(ctx, publisherIDs, publisherPB.PublisherTriggerEvent_PUBLISHER_TRIGGER_EVENT_CERTIFICATE_ISSUED, &publisherPB.CertificatePublishedPayload{Certificate: persisted}); err != nil {
		return nil, err
	}
	return persisted, nil
}

func (s *Service) issueAuthority(ctx context.Context, subject *caPB.CertificateAuthority, profile *certificateProfilePB.CertificateProfile, request *caPB.CertificateAuthorityArtifact, purpose sdk.SigningRequestPurpose, notBefore *time.Time) (*certificatePB.Certificate, bool, error) {
	issuer := subject
	var issuerCertificate *certificatePB.Certificate
	keyID, alternativeKeyID := subject.GetKeyIdUUID().UUID, subject.GetAlternativeKeyIdUUID()
	if purpose == sdk.SigningRequestPurposeRollover {
		keyID, alternativeKeyID = subject.GetRolloverKeyIdUUID().UUID, subject.GetRolloverAlternativeKeyIdUUID()
	}
	if subject.GetIssuer() == caPB.CertificateAuthorityIssuer_CERTIFICATE_AUTHORITY_ISSUER_MANAGED_CA {
		if !subject.GetIssuerCertificateAuthorityIdUUID().Valid {
			return nil, false, certificateauthority.ErrCertificateAuthorityInvalidData.New(ctx, "managed issuer certificate authority is required")
		}
		var err error
		issuer, err = s.store.GetCertificateAuthority(ctx, subject.GetIssuerCertificateAuthorityIdUUID().UUID)
		if err != nil {
			return nil, false, err
		}
		if issuer.GetProviderId() != subject.GetProviderId() {
			return nil, false, certificateauthority.ErrCertificateAuthorityInvalidData.New(ctx, "managed issuer provider does not match subject provider")
		}
		if issuer.GetStatus() != caPB.CertificateAuthorityStatus_CERTIFICATE_AUTHORITY_STATUS_ACTIVE {
			return nil, false, nil
		}
		issuerCertificate, err = s.store.GetCertificateAuthorityCertificate(ctx, issuer.GetIdUUID())
		if err != nil {
			return nil, false, err
		}
		keyID, alternativeKeyID = issuer.GetKeyIdUUID().UUID, issuer.GetAlternativeKeyIdUUID()
	}
	provider, err := s.provider(ctx, subject.GetProviderId())
	if err != nil {
		return nil, false, err
	}
	primary, alternative, err := s.authorityKeys(ctx, keyID, alternativeKeyID)
	if err != nil {
		return nil, false, err
	}
	certificate, err := issueCertificate(ctx, provider, &sdk.IssueCertificateRequest{
		CertificateAuthority: issuer, SubjectCertificateAuthority: subject, CertificateProfile: profile, SigningRequest: request,
		IssuerCertificate: issuerCertificate, Signer: signer(primary), AlternativeSigner: optionalSigner(alternative),
		NotBefore: notBefore,
	})
	if err != nil {
		return nil, false, certificateauthority.ErrCertificateAuthorityInvalidData.Wrap(ctx, err)
	}
	return certificate, true, nil
}

func (s *Service) validateAuthority(ctx context.Context, ca *caPB.CertificateAuthority) (sdk.Provider, *certificateProfilePB.CertificateProfile, error) {
	if ca == nil {
		return nil, nil, certificateauthority.ErrCertificateAuthorityInvalidData.New(ctx, "certificate authority is required")
	}
	provider, err := s.provider(ctx, ca.GetProviderId())
	if err != nil {
		return nil, nil, err
	}
	if err := provider.ValidateCertificateAuthority(ctx, ca); err != nil {
		return nil, nil, certificateauthority.AuthorityValidationError(ctx, err)
	}
	if ca.GetRejectKeyReuse() || ca.GetEnforceUniquePublicKeys() {
		if ca.GetEphemeralCertificate() {
			return nil, nil, certificateauthority.ErrCertificateAuthorityInvalidData.New(ctx, "public key policies require certificate persistence")
		}
		if _, ok := provider.(sdk.PublicKeyFingerprinter); !ok {
			return nil, nil, certificateauthority.ErrCertificateAuthorityInvalidData.New(ctx, "provider does not support public key policies")
		}
	}
	profile, err := s.profiles.GetCertificateProfile(ctx, ca.GetCertificateProfileIdUUID())
	if err != nil {
		return nil, nil, err
	}
	if profile.GetProviderId() != ca.GetProviderId() {
		return nil, nil, certificateauthority.ErrCertificateAuthorityInvalidData.New(ctx, "certificate profile provider does not match certificate authority provider")
	}
	if err := provider.ValidateCertificateProfile(ctx, profile); err != nil {
		return nil, nil, certificateauthority.ErrCertificateAuthorityInvalidData.Wrap(ctx, err)
	}
	capabilities := provider.Capabilities()
	switch ca.GetIssuer() {
	case caPB.CertificateAuthorityIssuer_CERTIFICATE_AUTHORITY_ISSUER_SELF_SIGNED:
		if !capabilities.SelfSignedAuthorities {
			return nil, nil, certificateauthority.ErrCertificateAuthorityInvalidData.New(ctx, "provider does not support self-signed authorities")
		}
	case caPB.CertificateAuthorityIssuer_CERTIFICATE_AUTHORITY_ISSUER_MANAGED_CA:
		if !capabilities.ManagedAuthorities {
			return nil, nil, certificateauthority.ErrCertificateAuthorityInvalidData.New(ctx, "provider does not support managed authorities")
		}
	case caPB.CertificateAuthorityIssuer_CERTIFICATE_AUTHORITY_ISSUER_EXTERNAL_CA:
		if !capabilities.ExternalAuthorities {
			return nil, nil, certificateauthority.ErrCertificateAuthorityInvalidData.New(ctx, "provider does not support external authorities")
		}
	default:
		return nil, nil, certificateauthority.ErrCertificateAuthorityInvalidData.New(ctx, "certificate authority issuer is required")
	}
	if ca.GetKeyId() == "" && ca.GetIssuer() != caPB.CertificateAuthorityIssuer_CERTIFICATE_AUTHORITY_ISSUER_EXTERNAL_CA {
		return nil, nil, certificateauthority.ErrCertificateAuthorityInvalidData.New(ctx, "certificate authority key is required for self-signed and managed issuers")
	}
	return provider, profile, nil
}

func (s *Service) provider(ctx context.Context, value string) (sdk.Provider, error) {
	id, err := sdk.ParseID(value)
	if err != nil {
		return nil, certificateauthority.ErrCertificateAuthorityInvalidData.Wrap(ctx, err)
	}
	provider, ok := s.providers[id]
	if !ok || provider == nil {
		return nil, certificateauthority.ErrCertificateAuthorityInvalidData.Errorf(ctx, "certificate authority provider %q is not registered", value)
	}
	return provider, nil
}

func (s *Service) authorityKeys(ctx context.Context, primaryID uuid.UUID, alternativeID uuid.NullUUID) (key.DataProvider, key.DataProvider, error) {
	primary, err := s.keys.GetKey(ctx, primaryID)
	if err != nil {
		return nil, nil, err
	}
	if _, ok := primary.GetSigner(); !ok {
		return nil, nil, certificateauthority.ErrCertificateAuthorityKeyNotActive.New(ctx, "primary key cannot sign")
	}
	var alternative key.DataProvider
	if alternativeID.Valid {
		alternative, err = s.keys.GetKey(ctx, alternativeID.UUID)
		if err != nil {
			return nil, nil, err
		}
		if _, ok := alternative.GetSigner(); !ok {
			return nil, nil, certificateauthority.ErrCertificateAuthorityKeyNotActive.New(ctx, "alternative key cannot sign")
		}
	}
	return primary, alternative, nil
}

func signer(value key.DataProvider) crypto.Signer {
	result, _ := value.GetSigner()
	return result
}

func optionalSigner(value key.DataProvider) crypto.Signer {
	if value == nil {
		return nil
	}
	signer, _ := value.GetSigner()
	return signer
}

func publicKey(value key.DataProvider) crypto.PublicKey {
	if value == nil {
		return nil
	}
	return value.Public()
}

func authorityMetadata(ca *caPB.CertificateAuthority, generation uint64, keyID uuid.UUID, alternativeKeyID uuid.NullUUID, activatedAt time.Time) *certificatePB.CertificateAuthorityMetadata {
	metadata := &certificatePB.CertificateAuthorityMetadata{CertificateAuthorityId: ca.GetId(), Generation: generation}
	if keyID != uuid.Nil {
		metadata.KeyId = keyID.String()
	}
	if alternativeKeyID.Valid {
		metadata.AlternativeKeyId = new(alternativeKeyID.UUID.String())
	}
	if !activatedAt.IsZero() {
		metadata.ActivatedAt = timestamppb.New(activatedAt)
	}
	return metadata
}

func nextGeneration(ca *caPB.CertificateAuthority) uint64 {
	generation := uint64(len(ca.GetRenewedCertificates()) + 1)
	if len(ca.GetCertificateChain()) > 0 {
		generation++
	}
	return generation
}

func zeroActivation(staged bool) time.Time {
	if staged {
		return time.Time{}
	}
	return time.Now()
}

func (s *Service) queueActivationWorkItem(ctx context.Context, approvalProfileID, caID uuid.UUID, operation string) (uuid.UUID, error) {
	pendingMessage, err := marshalCAApprovalPayload(&caApprovalPayload{Kind: caApprovalPayloadKind, Operation: operation})
	if err != nil {
		return uuid.Nil, err
	}
	pendingData, err := workitem.NewPendingData(ctx, pendingMessage)
	if err != nil {
		return uuid.Nil, err
	}
	ca, err := s.store.GetCertificateAuthority(ctx, caID)
	if err != nil {
		return uuid.Nil, err
	}
	return s.wi.CreateWorkItem(ctx, &authPB.WorkItem{
		ApprovalProfileId: approvalProfileID.String(),
		ResourceType:      authPB.Resource_RESOURCE_CERTIFICATE_AUTHORITY,
		ResourceId:        caID.String(),
		PendingData:       pendingData,
		Description:       fmt.Sprintf("Certificate authority %s for %s", operation, ca.GetName()),
	})
}

func (s *Service) queueRevocationWorkItem(ctx context.Context, approvalProfileID, caID uuid.UUID, reason string, revokedAt *time.Time, revokeIssued bool) (uuid.UUID, error) {
	payload := &caApprovalPayload{Kind: caApprovalPayloadKind, Operation: "revoke", Reason: reason, RevokeIssuedCertificates: revokeIssued}
	if revokedAt != nil {
		payload.RevokedAt = revokedAt
	}
	pendingMessage, err := marshalCAApprovalPayload(payload)
	if err != nil {
		return uuid.Nil, err
	}
	pendingData, err := workitem.NewPendingData(ctx, pendingMessage)
	if err != nil {
		return uuid.Nil, err
	}
	ca, err := s.store.GetCertificateAuthority(ctx, caID)
	if err != nil {
		return uuid.Nil, err
	}
	return s.wi.CreateWorkItem(ctx, &authPB.WorkItem{
		ApprovalProfileId: approvalProfileID.String(),
		ResourceType:      authPB.Resource_RESOURCE_CERTIFICATE_AUTHORITY,
		ResourceId:        caID.String(),
		PendingData:       pendingData,
		Description:       fmt.Sprintf("Certificate authority revocation for %s", ca.GetName()),
	})
}

func marshalCAApprovalPayload(payload *caApprovalPayload) (*wrapperspb.BytesValue, error) {
	data, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	return wrapperspb.Bytes(data), nil
}

func unmarshalCAApprovalPayload(data []byte) (*caApprovalPayload, bool, error) {
	var payload caApprovalPayload
	handled, err := workitem.UnmarshalApprovalPayload(data, caApprovalPayloadKind, &payload)
	if err != nil || !handled {
		return nil, handled, err
	}
	return &payload, true, nil
}

func (s *Service) WorkItemHandler() workitem.Handler {
	return &certificateAuthorityWorkItemHandler{service: s}
}

type certificateAuthorityWorkItemHandler struct {
	service *Service
}

// requireSignableStatus rejects operations that would produce a signature while
// the certificate authority is deactivated or revoked. Expired authorities
// remain signable so their certificates can still be renewed.
func requireSignableStatus(ctx context.Context, ca *caPB.CertificateAuthority) error {
	switch ca.GetStatus() {
	case caPB.CertificateAuthorityStatus_CERTIFICATE_AUTHORITY_STATUS_OFFLINE:
		return oopsie.Code(connect.CodeFailedPrecondition).Public("certificate authority is deactivated").In(certificateauthority.ServiceName).New(ctx, "certificate authority is deactivated and cannot sign")
	case caPB.CertificateAuthorityStatus_CERTIFICATE_AUTHORITY_STATUS_REVOKED:
		return oopsie.Code(connect.CodeFailedPrecondition).Public("certificate authority is revoked").In(certificateauthority.ServiceName).New(ctx, "certificate authority is revoked and cannot sign")
	default:
		return nil
	}
}

// isStaleCA returns true when the certificate authority has already reached the
// target state, or when it was modified after the work item was created. This
// prevents replayed or out-of-order approvals from overwriting newer CA state.
func isStaleCA(current *caPB.CertificateAuthority, workItem *authPB.WorkItem, target caPB.CertificateAuthorityStatus) bool {
	if current == nil {
		return false
	}
	if current.Status == target {
		return true
	}
	if current.UpdatedAt != nil && workItem.GetCreatedAt() != nil {
		if current.UpdatedAt.AsTime().After(workItem.GetCreatedAt().AsTime()) {
			return true
		}
	}
	return false
}

func (h *certificateAuthorityWorkItemHandler) OnWorkItemApproved(ctx context.Context, item *authPB.WorkItem) error {
	if item == nil || !workitem.PendingDataIs(item.PendingData, &wrapperspb.BytesValue{}) {
		return nil
	}
	value := &wrapperspb.BytesValue{}
	if err := workitem.UnmarshalPendingData(ctx, item.PendingData, value); err != nil {
		return err
	}
	payload, handled, err := unmarshalCAApprovalPayload(value.Value)
	if err != nil || !handled {
		return err
	}
	id := item.GetResourceIdUUID()
	current, err := h.service.store.GetCertificateAuthority(ctx, id)
	if err != nil {
		return err
	}
	switch payload.Operation {
	case "activate":
		if isStaleCA(current, item, caPB.CertificateAuthorityStatus_CERTIFICATE_AUTHORITY_STATUS_ACTIVE) {
			return nil
		}
		_, err = h.service.doActivateCertificateAuthority(ctx, id)
	case "deactivate":
		if isStaleCA(current, item, caPB.CertificateAuthorityStatus_CERTIFICATE_AUTHORITY_STATUS_OFFLINE) {
			return nil
		}
		_, err = h.service.doDeactivateCertificateAuthority(ctx, id)
	case "revoke":
		if isStaleCA(current, item, caPB.CertificateAuthorityStatus_CERTIFICATE_AUTHORITY_STATUS_REVOKED) {
			return nil
		}
		_, err = h.service.doRevokeCertificateAuthority(ctx, id, payload.Reason, payload.RevokedAt, payload.RevokeIssuedCertificates)
	}
	if err != nil && oopsie.ConnectCodeOf(err) == connect.CodeAborted {
		// Another request updated the CA in the meantime; this approval is stale.
		return nil
	}
	return err
}

func (h *certificateAuthorityWorkItemHandler) OnWorkItemRejected(context.Context, *authPB.WorkItem) error {
	return nil
}

// Check the existing chain before the provider performs an irreversible signature.
func issueCertificate(ctx context.Context, provider sdk.Provider, request *sdk.IssueCertificateRequest) (*certificatePB.Certificate, error) {
	if err := validateCertificateChain(ctx, provider, request.IssuerCertificate.GetCertificateChain()); err != nil {
		return nil, err
	}
	return provider.IssueCertificate(ctx, request)
}

func validateCertificateChain(ctx context.Context, provider sdk.Provider, chain []*caPB.CertificateAuthorityArtifact) error {
	for i := range chain {
		inspected, err := provider.InspectCertificate(ctx, &sdk.InspectCertificateRequest{CertificateChain: chain[i:]})
		if err != nil {
			return fmt.Errorf("inspect chain artifact %d: %w", i, err)
		}
		if inspected == nil {
			return fmt.Errorf("provider returned no certificate for chain artifact %d", i)
		}
	}
	return nil
}
