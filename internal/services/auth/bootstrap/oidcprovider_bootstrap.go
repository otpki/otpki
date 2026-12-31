package bootstrap

import (
	"context"

	"connectrpc.com/connect/v2"
	"github.com/otpki/otpki-pkg/log"
	"github.com/otpki/otpki-pkg/oopsie"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	"github.com/otpki/otpki/internal/services/auth/oidcprovider"
	"github.com/otpki/otpki/internal/services/auth/role"
	"github.com/otpki/otpki/pkg/config"
	"github.com/otpki/otpki/pkg/sdk/auth"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

// ServicePrincipal is the least-privilege robot identity used to bootstrap the
// default OIDC provider and the managed roles (super-admin and service
// principals). It may read/create/update OIDC providers. role writes go
// through Store.BootstrapRole/BootstrapRolePermissions which are intentionally
// not authorization-gated.
var ServicePrincipal = auth.NewServicePrincipal("auth-bootstrap",
	auth.Allow(authPB.Resource_RESOURCE_OIDC_PROVIDER,
		authPB.Action_ACTION_READ,
		authPB.Action_ACTION_CREATE,
		authPB.Action_ACTION_UPDATE,
	),
)

func DefaultRole(ctx context.Context, logger log.Logger, store role.Store, conf config.Config) error {
	if conf.Auth.DefaultProvider.Name == "" {
		logger.Warn().Ctx(ctx).Msg("Default OIDC provider has no name, skipping role bootstrap")
		return nil
	}

	if !conf.Auth.Enabled {
		logger.Warn().Ctx(ctx).Msg("OIDC authentication is disabled, skipping role bootstrap")
		return nil
	}

	roleID, err := store.BootstrapRole(ctx, &authPB.Role{
		Id:          auth.SuperAdminRoleID.String(),
		Name:        auth.SuperAdminName,
		Description: "Super admin role for the default OIDC provider",
		SystemRole:  true,
	})
	if err != nil {
		logger.Error().Ctx(ctx).Err(err).Str("role_name", auth.SuperAdminName).Msg("Failed to bootstrap default role")
		return err
	}
	logger.Info().Ctx(ctx).Str("role_name", auth.SuperAdminName).Str("role_id", roleID.String()).Msg("Successfully bootstrapped default role")

	err = store.BootstrapRolePermissions(ctx, roleID, auth.AllowAllPermissions)
	if err != nil {
		return err
	}

	return nil
}

func DefaultProvider(ctx context.Context, logger log.Logger, store oidcprovider.Store, conf config.Config) error {
	if conf.Auth.DefaultProvider.Name == "" {
		logger.Warn().Ctx(ctx).Msg("Default OIDC provider has no name, skipping provider bootstrap")
		return nil
	}

	if !conf.Auth.Enabled {
		logger.Warn().Ctx(ctx).Msg("OIDC authentication is disabled, skipping provider bootstrap")
		return nil
	}

	logger.Info().Ctx(ctx).Str("provider_name", conf.Auth.DefaultProvider.Name).Msg("Bootstrapping OIDC provider")

	// get all (it's not that expensive)
	existingProviders, _, err := store.GetOIDCProviderList(ctx, nil)
	if err != nil {
		logger.Error().Ctx(ctx).Err(err).Msg("Failed to check existing OIDC providers")
		return err
	}

	for _, provider := range existingProviders {
		if provider.Name == conf.Auth.DefaultProvider.Name {
			logger.Info().Ctx(ctx).Str("provider_name", conf.Auth.DefaultProvider.Name).Msg("OIDC provider already exists, updating")

			protoProvider := configToProto(conf)
			protoProvider.Id = provider.Id

			err = store.UpdateOIDCProvider(ctx, protoProvider, providerUpdateMask())
			if err != nil {
				return err
			}

			logger.Info().Ctx(ctx).Str("provider_name", conf.Auth.DefaultProvider.Name).Msg("Successfully updated OIDC provider")
			return nil
		}
	}

	protoProvider := configToProto(conf)
	id, err := store.CreateOIDCProvider(ctx, protoProvider)
	if err != nil {
		if oopsie.ConnectCodeOf(err) != connect.CodeAlreadyExists {
			return err
		}
		// a concurrently-booting replica seeded the provider between our list
		// and this insert. re-list and take the update path instead
		existingProviders, _, err = store.GetOIDCProviderList(ctx, nil)
		if err != nil {
			return err
		}
		for _, provider := range existingProviders {
			if provider.Name == conf.Auth.DefaultProvider.Name {
				protoProvider.Id = provider.Id
				return store.UpdateOIDCProvider(ctx, protoProvider, providerUpdateMask())
			}
		}
		return err
	}

	logger.Info().Ctx(ctx).Str("provider_name", conf.Auth.DefaultProvider.Name).Str("provider_id", id.String()).Msg("Successfully created OIDC provider")
	return nil
}

func providerUpdateMask() *fieldmaskpb.FieldMask {
	return &fieldmaskpb.FieldMask{
		Paths: []string{
			"name",
			"client_id",
			"client_secret",
			"issuer_url",
			"backchannel_url",
			"redirect_url",
			"post_logout_url",
			"scopes",
			"max_skew",
			"session_max_inactive",
			"session_max_length",
			"create_unknown_users",
			"create_unknown_roles",
			"x509_direct_grant_enabled",
			"x509_cert_forward_header",
		},
	}
}

func configToProto(conf config.Config) *authPB.OIDCProvider {
	return &authPB.OIDCProvider{
		Name:                   conf.Auth.DefaultProvider.Name,
		ClientId:               conf.Auth.DefaultProvider.ClientId,
		ClientSecret:           conf.Auth.DefaultProvider.ClientSecret,
		IssuerUrl:              conf.Auth.DefaultProvider.IssuerUrl,
		BackchannelUrl:         conf.Auth.DefaultProvider.BackchannelUrl,
		RedirectUrl:            conf.Auth.DefaultProvider.RedirectUrl,
		PostLogoutUrl:          conf.Auth.DefaultProvider.PostLogoutUrl,
		Scopes:                 conf.Auth.DefaultProvider.Scopes,
		MaxSkew:                durationpb.New(conf.Auth.DefaultProvider.MaxSkew),
		SessionMaxInactive:     durationpb.New(conf.Auth.DefaultProvider.SessionMaxInactive),
		SessionMaxLength:       durationpb.New(conf.Auth.DefaultProvider.SessionMaxLength),
		CreateUnknownUsers:     conf.Auth.DefaultProvider.CreateUnknownUsers,
		CreateUnknownRoles:     conf.Auth.DefaultProvider.CreateUnknownRoles,
		X509DirectGrantEnabled: conf.Auth.DefaultProvider.X509DirectGrantEnabled,
		X509CertForwardHeader:  conf.Auth.DefaultProvider.X509CertForwardHeader,
	}
}
