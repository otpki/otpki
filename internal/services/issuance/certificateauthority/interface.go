package certificateauthority

import (
	"context"
	"math/big"
	"time"

	queryPB "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"github.com/google/uuid"
	certificatePB "github.com/otpki/otpki/gen/otpki/common/core/certificate/v1"
	caPB "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	endEntityPB "github.com/otpki/otpki/gen/otpki/common/core/end_entity/v1"
	endEntityProfilePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity_profile/v1"
	keyPB "github.com/otpki/otpki/gen/otpki/common/core/key/v1"
	revocationListPB "github.com/otpki/otpki/gen/otpki/common/core/revocation_list/v1"
	caPublicPB "github.com/otpki/otpki/gen/otpki/public/issuance/certificate_authority/v1"
	sdk "github.com/otpki/otpki/pkg/sdk/plugin/certificateauthority"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

type IssueRequest struct {
	CertificateAuthorityID uuid.UUID
	CertificateProfileID   uuid.UUID
	EndEntityProfile       *endEntityProfilePB.EndEntityProfile
	EndEntity              *endEntityPB.EndEntity
	SigningRequest         *caPB.CertificateAuthorityArtifact
	Protocol               certificatePB.IssuingProtocol
}

type Service interface {
	// @auth:resource=RESOURCE_CERTIFICATE_AUTHORITY,action=ACTION_CREATE
	CreateCertificateAuthority(ctx context.Context, ca *caPB.CertificateAuthority, chain []*caPB.CertificateAuthorityArtifact) (*caPB.CertificateAuthority, *caPB.CertificateAuthorityArtifact, error)

	// @auth:resource=RESOURCE_CERTIFICATE_AUTHORITY,action=ACTION_CREATE
	ImportCertificateAuthority(ctx context.Context, ca *caPB.CertificateAuthority, keyConfig *keyPB.Key, keyFormat string, keyMaterial []byte, password string, chain []*caPB.CertificateAuthorityArtifact) (*caPB.CertificateAuthority, error)

	// @auth:resource=RESOURCE_CERTIFICATE_AUTHORITY,action=ACTION_CREATE
	ImportCertificateAuthorityBundle(ctx context.Context, ca *caPB.CertificateAuthority, keyConfig *keyPB.Key, format string, data []byte, password string) (*caPB.CertificateAuthority, error)

	// @auth:resource=RESOURCE_CERTIFICATE_AUTHORITY,action=ACTION_UPDATE,object_id=id
	ActivateCertificateAuthority(ctx context.Context, id uuid.UUID) (*caPublicPB.ActivateCertificateAuthorityResponse, error)

	// @auth:resource=RESOURCE_CERTIFICATE_AUTHORITY,action=ACTION_UPDATE,object_id=id
	DeactivateCertificateAuthority(ctx context.Context, id uuid.UUID) (*caPublicPB.DeactivateCertificateAuthorityResponse, error)

	// @auth:resource=RESOURCE_CERTIFICATE_AUTHORITY,action=ACTION_READ,object_id=id
	GenerateCertificateAuthoritySigningRequest(ctx context.Context, id uuid.UUID, purpose sdk.SigningRequestPurpose) (*caPB.CertificateAuthorityArtifact, error)

	// @auth:resource=RESOURCE_CERTIFICATE_AUTHORITY,action=ACTION_UPDATE,object_id=id
	ImportCertificateAuthorityCertificate(ctx context.Context, id uuid.UUID, chain []*caPB.CertificateAuthorityArtifact, createLinkCertificate bool) (*caPB.CertificateAuthority, *certificatePB.Certificate, error)

	// @auth:resource=RESOURCE_CERTIFICATE_AUTHORITY,action=ACTION_UPDATE,object_id=id
	RenewCertificateAuthority(ctx context.Context, id uuid.UUID, notBefore *time.Time, createLinkCertificate bool) (*caPB.CertificateAuthority, *caPB.CertificateAuthorityArtifact, *certificatePB.Certificate, error)

	// @auth:resource=RESOURCE_CERTIFICATE_AUTHORITY,action=ACTION_UPDATE,object_id=id
	PrepareCertificateAuthorityRollover(ctx context.Context, id uuid.UUID, keyID uuid.UUID, alternativeKeyID uuid.NullUUID, notBefore *time.Time, createLinkCertificate bool) (*caPB.CertificateAuthority, *caPB.CertificateAuthorityArtifact, *certificatePB.Certificate, error)

	// @auth:resource=RESOURCE_CERTIFICATE_AUTHORITY,action=ACTION_UPDATE,object_id=id
	ActivateCertificateAuthorityRollover(ctx context.Context, id uuid.UUID) (*caPB.CertificateAuthority, error)

	// @auth:resource=RESOURCE_CERTIFICATE_AUTHORITY,action=ACTION_UPDATE,object_id=id
	CancelCertificateAuthorityRollover(ctx context.Context, id uuid.UUID) (*caPB.CertificateAuthority, error)

	// @auth:resource=RESOURCE_CERTIFICATE_AUTHORITY,action=ACTION_REVOKE,object_id=id
	RevokeCertificateAuthority(ctx context.Context, id uuid.UUID, reason string, revokedAt *time.Time, revokeIssued bool) (*caPublicPB.RevokeCertificateAuthorityResponse, error)

	// @auth:resource=RESOURCE_CERTIFICATE_AUTHORITY,action=ACTION_REVOKE,object_id=id
	CreateRevocationLists(ctx context.Context, id uuid.UUID, isDelta bool) ([]*revocationListPB.RevocationList, error)

	// @auth:resource=RESOURCE_CERTIFICATE,action=ACTION_CREATE
	IssueCertificate(ctx context.Context, request *IssueRequest) (*certificatePB.Certificate, error)
}

type Store interface {
	// @auth:resource=RESOURCE_CERTIFICATE_AUTHORITY,action=ACTION_CREATE
	ImportCertificateAuthorities(ctx context.Context, authorities []*caPB.CertificateAuthority, dryRun bool) (int64, error)

	// @auth:resource=RESOURCE_CERTIFICATE_AUTHORITY,action=ACTION_READ,list_id=id
	// @cache:skip
	ExportCertificateAuthorities(ctx context.Context, query *queryPB.PaginationRequest) ([]*caPB.CertificateAuthority, *queryPB.PaginationResponse, error)

	// @auth:resource=RESOURCE_CERTIFICATE_AUTHORITY,action=ACTION_CREATE
	CreateCertificateAuthority(ctx context.Context, ca *caPB.CertificateAuthority) (uuid.UUID, error)

	// @auth:resource=RESOURCE_CERTIFICATE_AUTHORITY,action=ACTION_READ,object_id=id
	// @cache:get key=id
	GetCertificateAuthority(ctx context.Context, id uuid.UUID) (*caPB.CertificateAuthority, error)

	// @auth:resource=RESOURCE_CERTIFICATE_AUTHORITY,action=ACTION_READ,list_id=id
	// @cache:skip
	GetCertificateAuthorityList(ctx context.Context, query *queryPB.PaginationRequest) ([]*caPB.CertificateAuthority, *queryPB.PaginationResponse, error)

	// @auth:resource=RESOURCE_CERTIFICATE_AUTHORITY,action=ACTION_UPDATE,object_id=ca.GetIdUUID()
	UpdateCertificateAuthority(ctx context.Context, ca *caPB.CertificateAuthority, updateMask *fieldmaskpb.FieldMask) error

	// @auth:resource=RESOURCE_CERTIFICATE_AUTHORITY,action=ACTION_DELETE,object_id=id
	DeleteCertificateAuthority(ctx context.Context, id uuid.UUID) error

	// @auth:resource=RESOURCE_CERTIFICATE_AUTHORITY,action=ACTION_UPDATE,object_id=id
	SetCertificateAuthorityRolloverKeys(ctx context.Context, id uuid.UUID, keyID uuid.UUID, alternativeKeyID uuid.NullUUID) error

	// @auth:resource=RESOURCE_CERTIFICATE_AUTHORITY,action=ACTION_UPDATE,object_id=id
	ClearCertificateAuthorityRollover(ctx context.Context, id uuid.UUID) error

	// @auth:resource=RESOURCE_CERTIFICATE_AUTHORITY,action=ACTION_UPDATE,object_id=id
	PromoteCertificateAuthorityRollover(ctx context.Context, id uuid.UUID, promotedAt time.Time) error

	// @auth:resource=RESOURCE_CERTIFICATE_AUTHORITY,action=ACTION_UPDATE,object_id=id
	ActivateRenewedCertificateAuthorityChain(ctx context.Context, id uuid.UUID, activatedAt time.Time) error

	// @auth:resource=RESOURCE_CERTIFICATE_AUTHORITY,action=ACTION_UPDATE,object_id=id
	ActivateInitialCertificateAuthorityChain(ctx context.Context, id uuid.UUID, activatedAt time.Time) error

	// @auth:resource=RESOURCE_CERTIFICATE_AUTHORITY,action=ACTION_UPDATE,object_id=id
	NextCertificateAuthorityLinkGeneration(ctx context.Context, id uuid.UUID) (uint64, error)

	// @auth:resource=RESOURCE_CERTIFICATE_AUTHORITY,action=ACTION_UPDATE,object_id=id
	PersistCertificateAuthorityLinkCertificate(ctx context.Context, id uuid.UUID, certificate *certificatePB.Certificate, generation uint64, keyID uuid.UUID, alternativeKeyID uuid.NullUUID, issuerCertificateID uuid.UUID) (*certificatePB.Certificate, error)

	// @auth:resource=RESOURCE_CERTIFICATE_AUTHORITY,action=ACTION_READ,object_id=id
	// @cache:get key=id
	GetCertificateAuthorityCertificate(ctx context.Context, id uuid.UUID) (*certificatePB.Certificate, error)

	// @auth:resource=RESOURCE_CERTIFICATE_AUTHORITY,action=ACTION_READ
	// @cache:get key=certificateID
	GetCertificateIssuer(ctx context.Context, certificateID uuid.UUID) (*caPB.CertificateAuthorityArtifact, error)

	// @auth:resource=RESOURCE_CERTIFICATE_AUTHORITY,action=ACTION_UPDATE
	PersistRevocationLists(ctx context.Context, lists []*revocationListPB.RevocationList) error

	// @auth:resource=RESOURCE_CERTIFICATE_AUTHORITY,action=ACTION_READ,object_id=id
	// @cache:get key=id
	GetRevocationList(ctx context.Context, id uuid.UUID) (*revocationListPB.RevocationList, error)

	// @auth:resource=RESOURCE_CERTIFICATE_AUTHORITY,action=ACTION_READ,object_id=id
	// @cache:get key=id
	GetCurrentRevocationLists(ctx context.Context, id uuid.UUID) ([]*revocationListPB.RevocationList, error)

	// @auth:resource=RESOURCE_CERTIFICATE_AUTHORITY,action=ACTION_READ
	// @cache:get key=fingerprint,authorityKeyID
	GetLatestRevocationListByCAFingerprint(ctx context.Context, fingerprint string, authorityKeyID string) (*revocationListPB.RevocationList, error)

	// @auth:resource=RESOURCE_CERTIFICATE_AUTHORITY,action=ACTION_READ,object_id=id
	// @cache:get key=id,authorityKeyID
	GetLatestRevocationListNumber(ctx context.Context, id uuid.UUID, authorityKeyID string) (*big.Int, error)
}
