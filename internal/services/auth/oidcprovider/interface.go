package oidcprovider

import (
	"context"

	queryPB "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"github.com/google/uuid"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

type Store interface {
	// @auth:resource=RESOURCE_OIDC_PROVIDER,action=ACTION_CREATE
	CreateOIDCProvider(ctx context.Context, provider *authPB.OIDCProvider) (uuid.UUID, error)

	// @auth:resource=RESOURCE_OIDC_PROVIDER,action=ACTION_READ,object_id=id
	// @cache:get key=id
	GetOIDCProvider(ctx context.Context, id uuid.UUID) (*authPB.OIDCProvider, error)

	// @auth:resource=RESOURCE_OIDC_PROVIDER,action=ACTION_READ
	// @cache:get key=issuerURL
	GetOIDCProviderByIssuer(ctx context.Context, issuerURL string) (*authPB.OIDCProvider, error)

	// @auth:resource=RESOURCE_OIDC_PROVIDER,action=ACTION_READ
	// @cache:get key=name
	GetOIDCProviderByName(ctx context.Context, name string) (*authPB.OIDCProvider, error)

	// @auth:resource=RESOURCE_OIDC_PROVIDER,action=ACTION_UPDATE,object_id=provider.GetIdUUID()
	UpdateOIDCProvider(ctx context.Context, provider *authPB.OIDCProvider, updateMask *fieldmaskpb.FieldMask) error

	// @auth:resource=RESOURCE_OIDC_PROVIDER,action=ACTION_DELETE,object_id=id
	DeleteOIDCProvider(ctx context.Context, id uuid.UUID) error

	// @auth:resource=RESOURCE_OIDC_PROVIDER,action=ACTION_READ,list_id=id
	// @cache:get key=query
	GetOIDCProviderList(ctx context.Context, query *queryPB.PaginationRequest) ([]*authPB.OIDCProvider, *queryPB.PaginationResponse, error)

	// @cache:skip
	GetOIDCProviderNames(ctx context.Context) ([]string, error)
}
