package api

import (
	"context"

	oidcPB "github.com/otpki/otpki/gen/otpki/public/auth/oidc_provider/v1"
	oidcPBConnect "github.com/otpki/otpki/gen/otpki/public/auth/oidc_provider/v1/oidc_providerv1connect"
	"github.com/otpki/otpki/internal/services/auth/oidcprovider"
	"github.com/otpki/otpki/pkg/config"
)

type ServiceHandlerLimited struct {
	oidcPBConnect.UnimplementedOIDCProviderServiceHandler
	providerStore oidcprovider.Store
	config        config.Config
}

func NewServiceHandlerLimited(providerStore oidcprovider.Store, config config.Config) *ServiceHandlerLimited {
	return &ServiceHandlerLimited{providerStore: providerStore, config: config}
}

func (s *ServiceHandlerLimited) GetOIDCProviderNames(ctx context.Context, _ *oidcPB.GetOIDCProviderNamesRequest) (*oidcPB.GetOIDCProviderNamesResponse, error) {
	// We tell our UI auth is disabled by passing it no oidc providers
	// NOTE: Discuss the exploitability of this when auth enabled (though just ui layout+rendering)
	if !s.config.Auth.Enabled {
		return &oidcPB.GetOIDCProviderNamesResponse{ProviderNames: []string{}}, nil
	}
	data, err := s.providerStore.GetOIDCProviderNames(ctx)
	if err != nil {
		return nil, err
	}
	return &oidcPB.GetOIDCProviderNamesResponse{ProviderNames: data}, nil
}
