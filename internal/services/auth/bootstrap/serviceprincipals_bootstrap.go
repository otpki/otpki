package bootstrap

import (
	"context"

	"github.com/otpki/otpki-pkg/log"
	"github.com/otpki/otpki/internal/services/auth/role"
	"github.com/otpki/otpki/pkg/config"
	"github.com/otpki/otpki/pkg/sdk/auth"
)

// ServicePrincipalRoles persists every registered service principal's role and
// permission set so the roles table reflects the robot identities that operate
// inside the PKI. It runs on every boot. inserts are upserted by name and
// permissions are replaced, so code changes to a principal's permission set
// are reconciled automatically. The roles are marked system roles, which makes
// them immutable through the API.
func ServicePrincipalRoles(ctx context.Context, logger log.Logger, store role.Store, conf config.Config) error {
	if !conf.Auth.Enabled {
		logger.Warn().Ctx(ctx).Msg("authentication is disabled, skipping service principal role bootstrap")
		return nil
	}

	for _, principal := range auth.ServicePrincipals() {
		for _, principalRole := range principal.Roles {
			roleID, err := store.BootstrapRole(ctx, principalRole)
			if err != nil {
				logger.Error().Ctx(ctx).Err(err).Str("role_name", principalRole.GetName()).Msg("Failed to bootstrap service principal role")
				return err
			}
			if roleID != principalRole.GetIdUUID() {
				// a pre-existing differently-id'd role held this name and was
				// claimed; audit entries referencing the principal's derived
				// role id will not join to this row
				logger.Warn().Ctx(ctx).
					Str("role_name", principalRole.GetName()).
					Str("principal_role_id", principalRole.GetIdUUID().String()).
					Str("persisted_role_id", roleID.String()).
					Msg("service principal role claimed an existing role row; persisted id differs from the derived id")
			}
			if err := store.BootstrapRolePermissions(ctx, roleID, principal.Permissions[principalRole.GetIdUUID()]); err != nil {
				logger.Error().Ctx(ctx).Err(err).Str("role_name", principalRole.GetName()).Msg("Failed to bootstrap service principal role permissions")
				return err
			}
		}
	}
	logger.Info().Ctx(ctx).Int("count", len(auth.ServicePrincipals())).Msg("Bootstrapped service principal roles")
	return nil
}
