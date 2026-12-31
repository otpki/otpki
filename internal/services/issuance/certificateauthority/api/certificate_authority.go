package api

import (
	"context"
	"slices"
	"strings"
	"time"

	caPB "github.com/otpki/otpki/gen/otpki/public/issuance/certificate_authority/v1"
	"github.com/otpki/otpki/internal/services/issuance/certificateauthority"
	sdk "github.com/otpki/otpki/pkg/sdk/plugin/certificateauthority"
	"google.golang.org/genproto/googleapis/api/httpbody"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// readOnlyCAFields are managed by the CA lifecycle operations, not by
// generic UpdateCertificateAuthority.
var readOnlyCAFields = []string{"status", "revoked_at", "revocation_reason"}

func validateCAUpdateMask(ctx context.Context, mask *fieldmaskpb.FieldMask) error {
	if mask == nil {
		return nil
	}
	for _, path := range mask.Paths {
		if slices.Contains(readOnlyCAFields, path) {
			return certificateauthority.ErrCertificateAuthorityInvalidData.New(ctx, "status, revoked_at, and revocation_reason cannot be updated directly; use activate, deactivate, revoke, or import-certificate endpoints")
		}
	}
	return nil
}

type ServiceHandler struct {
	*ServiceHandlerLimited
	caService certificateauthority.Service
}

func NewServiceHandler(caService certificateauthority.Service, caStore certificateauthority.Store) *ServiceHandler {
	return &ServiceHandler{caService: caService, ServiceHandlerLimited: NewServiceHandlerLimited(caStore)}
}

func (s *ServiceHandler) CreateCertificateAuthority(ctx context.Context, req *caPB.CreateCertificateAuthorityRequest) (*caPB.CreateCertificateAuthorityResponse, error) {
	ca, signingRequest, err := s.caService.CreateCertificateAuthority(ctx, req.CertificateAuthority, req.CertificateChain)
	if err != nil {
		return nil, err
	}
	return &caPB.CreateCertificateAuthorityResponse{CertificateAuthority: ca, SigningRequest: signingRequest}, nil
}

func (s *ServiceHandler) UpdateCertificateAuthority(ctx context.Context, req *caPB.UpdateCertificateAuthorityRequest) (*caPB.UpdateCertificateAuthorityResponse, error) {
	if err := validateCAUpdateMask(ctx, req.UpdateMask); err != nil {
		return nil, err
	}
	if err := s.caStore.UpdateCertificateAuthority(ctx, req.CertificateAuthority, req.UpdateMask); err != nil {
		return nil, err
	}
	return &caPB.UpdateCertificateAuthorityResponse{}, nil
}

func (s *ServiceHandler) DeleteCertificateAuthority(ctx context.Context, req *caPB.DeleteCertificateAuthorityRequest) (*caPB.DeleteCertificateAuthorityResponse, error) {
	if err := s.caStore.DeleteCertificateAuthority(ctx, req.GetIdUUID()); err != nil {
		return nil, err
	}
	return &caPB.DeleteCertificateAuthorityResponse{}, nil
}

func (s *ServiceHandler) ActivateCertificateAuthority(ctx context.Context, req *caPB.ActivateCertificateAuthorityRequest) (*caPB.ActivateCertificateAuthorityResponse, error) {
	resp, err := s.caService.ActivateCertificateAuthority(ctx, req.GetIdUUID())
	if err != nil {
		return nil, err
	}
	return resp, nil
}

func (s *ServiceHandler) DeactivateCertificateAuthority(ctx context.Context, req *caPB.DeactivateCertificateAuthorityRequest) (*caPB.DeactivateCertificateAuthorityResponse, error) {
	resp, err := s.caService.DeactivateCertificateAuthority(ctx, req.GetIdUUID())
	if err != nil {
		return nil, err
	}
	return resp, nil
}

func (s *ServiceHandler) GenerateCertificateAuthoritySigningRequest(ctx context.Context, req *caPB.GenerateCertificateAuthoritySigningRequestRequest) (*caPB.GenerateCertificateAuthoritySigningRequestResponse, error) {
	artifact, err := s.caService.GenerateCertificateAuthoritySigningRequest(ctx, req.GetIdUUID(), sdk.SigningRequestPurposeInitial)
	if err != nil {
		return nil, err
	}
	return &caPB.GenerateCertificateAuthoritySigningRequestResponse{SigningRequest: artifact}, nil
}

func (s *ServiceHandler) ImportCertificateAuthorityCertificate(ctx context.Context, req *caPB.ImportCertificateAuthorityCertificateRequest) (*caPB.ImportCertificateAuthorityCertificateResponse, error) {
	ca, linkCertificate, err := s.caService.ImportCertificateAuthorityCertificate(ctx, req.GetIdUUID(), req.CertificateChain, req.CreateLinkCertificate)
	if err != nil {
		return nil, err
	}
	return &caPB.ImportCertificateAuthorityCertificateResponse{CertificateAuthority: ca, LinkCertificate: linkCertificate}, nil
}

func (s *ServiceHandler) ImportCertificateAuthority(ctx context.Context, req *caPB.ImportCertificateAuthorityRequest) (*caPB.ImportCertificateAuthorityResponse, error) {
	ca, err := s.caService.ImportCertificateAuthority(ctx, req.CertificateAuthority, req.KeyConfig, req.KeyFormat, req.KeyMaterial, req.GetPassword(), req.CertificateChain)
	if err != nil {
		return nil, err
	}
	return &caPB.ImportCertificateAuthorityResponse{CertificateAuthority: ca}, nil
}

func (s *ServiceHandler) ImportCertificateAuthorityBundle(ctx context.Context, req *caPB.ImportCertificateAuthorityBundleRequest) (*caPB.ImportCertificateAuthorityBundleResponse, error) {
	ca, err := s.caService.ImportCertificateAuthorityBundle(ctx, req.CertificateAuthority, req.KeyConfig, req.Format, req.Data, req.GetPassword())
	if err != nil {
		return nil, err
	}
	return &caPB.ImportCertificateAuthorityBundleResponse{CertificateAuthority: ca}, nil
}

func (s *ServiceHandler) RenewCertificateAuthority(ctx context.Context, req *caPB.RenewCertificateAuthorityRequest) (*caPB.RenewCertificateAuthorityResponse, error) {
	ca, signingRequest, linkCertificate, err := s.caService.RenewCertificateAuthority(ctx, req.GetIdUUID(), timestamp(req.NotBefore), req.CreateLinkCertificate)
	if err != nil {
		return nil, err
	}
	return &caPB.RenewCertificateAuthorityResponse{CertificateAuthority: ca, SigningRequest: signingRequest, LinkCertificate: linkCertificate}, nil
}

func (s *ServiceHandler) PrepareCertificateAuthorityRollover(ctx context.Context, req *caPB.PrepareCertificateAuthorityRolloverRequest) (*caPB.PrepareCertificateAuthorityRolloverResponse, error) {
	ca, signingRequest, linkCertificate, err := s.caService.PrepareCertificateAuthorityRollover(ctx, req.GetIdUUID(), req.GetKeyUUID(), req.GetAlternativeKeyUUID(), timestamp(req.NotBefore), req.CreateLinkCertificate)
	if err != nil {
		return nil, err
	}
	return &caPB.PrepareCertificateAuthorityRolloverResponse{CertificateAuthority: ca, SigningRequest: signingRequest, LinkCertificate: linkCertificate}, nil
}

func (s *ServiceHandler) ActivateCertificateAuthorityRollover(ctx context.Context, req *caPB.ActivateCertificateAuthorityRolloverRequest) (*caPB.ActivateCertificateAuthorityRolloverResponse, error) {
	ca, err := s.caService.ActivateCertificateAuthorityRollover(ctx, req.GetIdUUID())
	if err != nil {
		return nil, err
	}
	return &caPB.ActivateCertificateAuthorityRolloverResponse{CertificateAuthority: ca}, nil
}

func (s *ServiceHandler) CancelCertificateAuthorityRollover(ctx context.Context, req *caPB.CancelCertificateAuthorityRolloverRequest) (*caPB.CancelCertificateAuthorityRolloverResponse, error) {
	ca, err := s.caService.CancelCertificateAuthorityRollover(ctx, req.GetIdUUID())
	if err != nil {
		return nil, err
	}
	return &caPB.CancelCertificateAuthorityRolloverResponse{CertificateAuthority: ca}, nil
}

func (s *ServiceHandler) RevokeCertificateAuthority(ctx context.Context, req *caPB.RevokeCertificateAuthorityRequest) (*caPB.RevokeCertificateAuthorityResponse, error) {
	resp, err := s.caService.RevokeCertificateAuthority(ctx, req.GetIdUUID(), req.Reason, timestamp(req.RevokedAt), req.RevokeIssuedCertificates)
	if err != nil {
		return nil, err
	}
	return resp, nil
}

func (s *ServiceHandler) GetCurrentRevocationLists(ctx context.Context, req *caPB.GetCurrentRevocationListsRequest) (*caPB.GetCurrentRevocationListsResponse, error) {
	lists, err := s.caStore.GetCurrentRevocationLists(ctx, req.GetIdUUID())
	if err != nil {
		return nil, err
	}
	return &caPB.GetCurrentRevocationListsResponse{RevocationLists: lists}, nil
}

func (s *ServiceHandler) GetCertificateIssuer(ctx context.Context, req *caPB.GetCertificateIssuerRequest) (*httpbody.HttpBody, error) {
	artifact, err := s.caStore.GetCertificateIssuer(ctx, req.GetCertificateIdUUID())
	if err != nil {
		return nil, err
	}
	return &httpbody.HttpBody{ContentType: artifactContentType(artifact.Format), Data: artifact.Data}, nil
}

func artifactContentType(format string) string {
	switch {
	case strings.HasPrefix(format, "x509-"):
		return "application/pkix-cert"
	case strings.HasPrefix(format, "openssh-"):
		return "application/vnd.openssh"
	default:
		return "application/octet-stream"
	}
}

func (s *ServiceHandler) CreateRevocationList(ctx context.Context, req *caPB.CreateRevocationListRequest) (*caPB.CreateRevocationListResponse, error) {
	lists, err := s.caService.CreateRevocationLists(ctx, req.GetIdUUID(), req.IsDelta)
	if err != nil {
		return nil, err
	}
	return &caPB.CreateRevocationListResponse{RevocationLists: lists}, nil
}

func timestamp(value *timestamppb.Timestamp) *time.Time {
	if value == nil {
		return nil
	}
	result := value.AsTime()
	return &result
}
