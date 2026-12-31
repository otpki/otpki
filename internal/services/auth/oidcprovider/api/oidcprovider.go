package api

import (
	"context"

	oidcPB "github.com/otpki/otpki/gen/otpki/public/auth/oidc_provider/v1"
	"github.com/otpki/otpki/internal/services/auth/oidcprovider"
	"github.com/otpki/otpki/pkg/config"
)

type ServiceHandler struct {
	*ServiceHandlerLimited
}

func NewServiceHandler(providerStore oidcprovider.Store, config config.Config) *ServiceHandler {
	return &ServiceHandler{ServiceHandlerLimited: NewServiceHandlerLimited(providerStore, config)}
}

func (s *ServiceHandler) CreateOIDCProvider(ctx context.Context, req *oidcPB.CreateOIDCProviderRequest) (*oidcPB.CreateOIDCProviderResponse, error) {
	id, err := s.providerStore.CreateOIDCProvider(ctx, req.OidcProvider)
	if err != nil {
		return nil, err
	}
	return &oidcPB.CreateOIDCProviderResponse{Id: id.String()}, nil
}

func (s *ServiceHandler) GetOIDCProvider(ctx context.Context, req *oidcPB.GetOIDCProviderRequest) (*oidcPB.GetOIDCProviderResponse, error) {
	data, err := s.providerStore.GetOIDCProvider(ctx, req.GetIdUUID())
	if err != nil {
		return nil, err
	}
	data.ClientSecret = ""
	return &oidcPB.GetOIDCProviderResponse{OidcProvider: data}, nil
}

func (s *ServiceHandler) GetOIDCProviderByName(ctx context.Context, req *oidcPB.GetOIDCProviderByNameRequest) (*oidcPB.GetOIDCProviderByNameResponse, error) {
	data, err := s.providerStore.GetOIDCProviderByName(ctx, req.Name)
	if err != nil {
		return nil, err
	}
	data.ClientSecret = ""
	return &oidcPB.GetOIDCProviderByNameResponse{OidcProvider: data}, nil
}

func (s *ServiceHandler) UpdateOIDCProvider(ctx context.Context, req *oidcPB.UpdateOIDCProviderRequest) (*oidcPB.UpdateOIDCProviderResponse, error) {
	if err := s.providerStore.UpdateOIDCProvider(ctx, req.OidcProvider, req.UpdateMask); err != nil {
		return nil, err
	}
	return &oidcPB.UpdateOIDCProviderResponse{}, nil
}

func (s *ServiceHandler) DeleteOIDCProvider(ctx context.Context, req *oidcPB.DeleteOIDCProviderRequest) (*oidcPB.DeleteOIDCProviderResponse, error) {
	if err := s.providerStore.DeleteOIDCProvider(ctx, req.GetIdUUID()); err != nil {
		return nil, err
	}
	return &oidcPB.DeleteOIDCProviderResponse{}, nil
}

func (s *ServiceHandler) GetOIDCProviderList(ctx context.Context, req *oidcPB.GetOIDCProviderListRequest) (*oidcPB.GetOIDCProviderListResponse, error) {
	data, meta, err := s.providerStore.GetOIDCProviderList(ctx, req.Pagination)
	if err != nil {
		return nil, err
	}
	for _, provider := range data {
		provider.ClientSecret = ""
	}
	return &oidcPB.GetOIDCProviderListResponse{
		Data:       data,
		Pagination: meta,
	}, nil
}
