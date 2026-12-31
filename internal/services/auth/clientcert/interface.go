package clientcert

import (
	"context"

	queryPB "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"github.com/google/uuid"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	clientcertPB "github.com/otpki/otpki/gen/otpki/public/auth/client_cert/v1"
)

const ServiceName = "auth_clientcert"

// DefaultIssuerName is the name of the built-in issuer that is lazily
// bootstrapped (key storage config, signing key, self-signed CA) on first use.
const DefaultIssuerName = "default"

type Store interface {
	// @auth:resource=RESOURCE_USER_CLIENT_CERTIFICATE,action=ACTION_READ
	// @cache:get key=issuerID
	GetIssuerCertificate(ctx context.Context, issuerID uuid.UUID) (*authPB.ClientCertificateIssuer, error)

	// @auth:resource=RESOURCE_USER_CLIENT_CERTIFICATE,action=ACTION_READ,list_id=id
	// @cache:get key=query
	GetIssuerList(ctx context.Context, query *queryPB.PaginationRequest) ([]*authPB.ClientCertificateIssuer, *queryPB.PaginationResponse, error)

	// @auth:resource=RESOURCE_USER_CLIENT_CERTIFICATE,action=ACTION_CREATE
	CreateIssuer(ctx context.Context, name string, keyID uuid.UUID) (*authPB.ClientCertificateIssuer, error)

	// @auth:resource=RESOURCE_USER_CLIENT_CERTIFICATE,action=ACTION_DELETE,object_id=id
	DeleteIssuer(ctx context.Context, id uuid.UUID) error
}

// Service mints administrative user client certificates.
type Service interface {
	// @auth:resource=RESOURCE_USER_CLIENT_CERTIFICATE,action=ACTION_CREATE
	// @cache:skip
	MintClientCertificate(ctx context.Context, req *clientcertPB.MintClientCertificateRequest) (*clientcertPB.MintClientCertificateResponse, error)
}
