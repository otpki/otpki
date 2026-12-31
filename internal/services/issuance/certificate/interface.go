package certificate

import (
	"context"
	"time"

	queryv1 "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"github.com/google/uuid"
	certificatePB "github.com/otpki/otpki/gen/otpki/common/core/certificate/v1"
)

type RevokeBySerialRequest struct {
	SerialNumber           string
	RevocationReason       string
	RevokedAt              *time.Time
	CertificateNotAfter    *time.Time
	CertificateAuthorityID uuid.UUID
	IssuerKeyHash          string
	KeyID                  uuid.NullUUID
}

type Store interface {
	// @auth:resource=RESOURCE_CERTIFICATE,action=ACTION_CREATE
	ImportCertificates(ctx context.Context, certificates []*certificatePB.Certificate, dryRun bool) (int64, error)

	// @auth:resource=RESOURCE_CERTIFICATE,action=ACTION_READ,list_id=id
	// @cache:skip
	ExportCertificates(ctx context.Context, query *queryv1.PaginationRequest) ([]*certificatePB.Certificate, *queryv1.PaginationResponse, error)

	// @auth:resource=RESOURCE_CERTIFICATE,action=ACTION_CREATE
	PersistCertificate(ctx context.Context, certificate *certificatePB.Certificate, publish bool) (*certificatePB.Certificate, error)

	// @auth:resource=RESOURCE_CERTIFICATE,action=ACTION_READ,object_id=id
	// @cache:get key=id
	GetCertificate(ctx context.Context, id uuid.UUID) (*certificatePB.Certificate, error)

	// @auth:resource=RESOURCE_CERTIFICATE,action=ACTION_READ
	// @cache:get key=serialNumber
	GetCertificateBySerialNumber(ctx context.Context, serialNumber string) (*certificatePB.Certificate, error)

	// GetIssuedCertificateByIssuerAndSerial resolves a certificate issued by
	// the specified logical CA and owned by an End Entity. It rejects ambiguous
	// issuer/serial pairs rather than selecting an arbitrary certificate.
	// @auth:resource=RESOURCE_CERTIFICATE,action=ACTION_READ
	// @cache:get key=issuerID,serialNumber
	GetIssuedCertificateByIssuerAndSerial(ctx context.Context, issuerID uuid.UUID, serialNumber string) (*certificatePB.Certificate, error)

	// @auth:resource=RESOURCE_CERTIFICATE,action=ACTION_READ
	// @cache:get key=provider,serialNumber
	GetCertificateByProviderSerial(ctx context.Context, provider string, serialNumber string) (*certificatePB.Certificate, error)

	// @auth:resource=RESOURCE_CERTIFICATE,action=ACTION_READ
	// @cache:get key=endEntityID
	GetCertificatesByEndEntityID(ctx context.Context, endEntityID uuid.UUID) ([]*certificatePB.Certificate, error)

	// @auth:resource=RESOURCE_CERTIFICATE,action=ACTION_READ
	// @cache:get key=certificateAuthorityID
	GetCertificatesByCertificateAuthorityID(ctx context.Context, certificateAuthorityID uuid.UUID) ([]*certificatePB.Certificate, error)

	// @auth:resource=RESOURCE_CERTIFICATE,action=ACTION_READ
	// @cache:get key=certificateAuthorityID
	GetRevokedCertificatesByCertificateAuthorityID(ctx context.Context, certificateAuthorityID uuid.UUID) ([]*certificatePB.Certificate, error)

	// @auth:resource=RESOURCE_CERTIFICATE,action=ACTION_READ,list_id=id
	// @cache:skip
	GetCertificateList(ctx context.Context, query *queryv1.PaginationRequest) ([]*certificatePB.Certificate, *queryv1.PaginationResponse, error)

	// @auth:resource=RESOURCE_CERTIFICATE,action=ACTION_REVOKE
	RevokeCertificates(ctx context.Context, ids []uuid.UUID, reason string) ([]uuid.UUID, error)

	// @auth:resource=RESOURCE_CERTIFICATE,action=ACTION_REVOKE
	RevokeCertificateBySerial(ctx context.Context, request RevokeBySerialRequest) (uuid.NullUUID, error)
}

type parentRevocationKey struct{}

// WithParentRevocation marks a cascade already governed by the CA or end entity's revocation policy.
func WithParentRevocation(ctx context.Context) context.Context {
	return context.WithValue(ctx, parentRevocationKey{}, true)
}

func IsParentRevocation(ctx context.Context) bool {
	return ctx.Value(parentRevocationKey{}) == true
}
