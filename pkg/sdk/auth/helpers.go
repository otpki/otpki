package auth

import (
	"context"
	"maps"
	"slices"

	"github.com/google/uuid"
	"github.com/otpki/otpki-pkg/oopsie"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	"github.com/samber/oops"
)

func OverrideUserPrincipal(ctx context.Context, principal *UserPrincipal) context.Context {
	if principal == nil {
		return ctx
	}
	return WithUserPrincipal(ctx, principal)
}

// Unwrap returns the underlying implementation of an auth-wrapped service or
// store. Use it when injecting a dependency that is only exercised internally,
// where the caller's own permission on the surrounding operation should govern
// rather than the dependency's annotations. If v is not wrapped, it is
// returned unchanged.
func Unwrap[T any](v T) T {
	// wrappers may nest (auth over cache over store) - walk to the terminal layer
	for {
		wrapper, ok := any(v).(WrapperGetter)
		if !ok {
			return v
		}
		next, ok := wrapper.GetUnderlying().(T)
		if !ok {
			return v
		}
		v = next
	}
}

// cacheLayer is implemented by generated read-through cache decorators. it is
// declared here structurally so this package does not depend on pkg/cache
type cacheLayer interface {
	IsCacheDecorator() bool
}

// UnwrapAuth strips authorization decorators while preserving read-through
// cache decorators beneath them. Use it instead of Unwrap when injecting a
// store into an internal service that bypasses per-call authorization but
// must still invalidate shared caches on write, Unwrap would silently strip
// the cache layer, leaving entries stale until TTL expiry. If v carries no
// authorization decorator, it is returned unchanged.
func UnwrapAuth[T any](v T) T {
	for {
		if layer, ok := any(v).(cacheLayer); ok && layer.IsCacheDecorator() {
			return v
		}
		wrapper, ok := any(v).(WrapperGetter)
		if !ok {
			return v
		}
		next, ok := wrapper.GetUnderlying().(T)
		if !ok {
			return v
		}
		v = next
	}
}

// WithAdditionalPermissions returns a context whose principal additionally
// carries the permissions of the given role. The original user identity,
// groups, and roles are preserved for auditability, only the effective
// permission set is augmented. Use it for internal operations that run on the
// caller's behalf and must satisfy downstream authorization checks without
// granting the caller those permissions directly. If no principal is present,
// the context is returned unchanged.
func WithAdditionalPermissions(ctx context.Context, role *authPB.Role, permissions []*authPB.Permission) context.Context {
	principal, ok := UserPrincipalFromContext(ctx)
	if !ok || principal == nil || role == nil {
		return ctx
	}
	roleID := role.GetIdUUID()
	merged := &UserPrincipal{
		OIDCIdentity: principal.OIDCIdentity,
		User:         principal.User,
		Groups:       principal.Groups,
		Roles:        append(slices.Clone(principal.Roles), role),
		Permissions:  maps.Clone(principal.Permissions),
	}
	if merged.Permissions == nil {
		merged.Permissions = map[uuid.UUID][]*authPB.Permission{}
	}
	merged.Permissions[roleID] = permissions
	return WithUserPrincipal(ctx, merged)
}

// RequireSuccessfulAuthentication checks if the request is authenticated. Can be used for raw HTTP request
func RequireSuccessfulAuthentication(ctx context.Context) error {
	_, ok := UserPrincipalFromContext(ctx)
	if !ok {
		authenticationErr := ErrorFromContext(ctx)
		if authenticationErr != nil {
			return oops.Join(authenticationErr, ErrUnauthenticated)
		}
		return oops.Join(oopsie.In(ServiceName).New(ctx, "missing principal in context"), ErrUnauthenticated)
	}
	return nil
}

var SuperAdminRoleID = uuid.Must(uuid.Parse("00000000-0000-7000-8000-000000000000")) // v7

const SuperAdminName = "superadmin"

var SuperAdmin = &UserPrincipal{
	User: &authPB.User{
		Username:     SuperAdminName,
		FirstName:    "SuperAdmin",
		Description:  "Ephemeral internally generated super admin",
		IsSystemUser: true,
	},
	Groups: []*authPB.Group{},
	Roles: []*authPB.Role{
		{
			Id:   SuperAdminRoleID.String(), // must be a constant uuid
			Name: SuperAdminName,
		},
	},
	Permissions: map[uuid.UUID][]*authPB.Permission{
		SuperAdminRoleID: AllowAllPermissions,
	},
}

var AllowAllPermissions = []*authPB.Permission{{IsAllowed: true}}

// Reserved constants for Anonymous user principal
var (
	AnonymousUserID = uuid.Must(uuid.Parse("ffffffff-ffff-7fff-8fff-ffffffffffff")) // works for v7
	AnonymousRoleID = uuid.Must(uuid.Parse("ffffffff-ffff-7fff-8fff-fffffffffffe"))
)

const AnonymousName = "anonymous" // Stands in for user principal when auth is disabled
var AnonymousDeniedResources = []authPB.Resource{
	authPB.Resource_RESOURCE_USER,
	authPB.Resource_RESOURCE_ROLE,
	authPB.Resource_RESOURCE_GROUP,
	authPB.Resource_RESOURCE_OIDC_PROVIDER,
}

// Allow everything besides auth resources (for the disable/re-enable case)
func anonymousPermissions() []*authPB.Permission {
	perms := []*authPB.Permission{{IsAllowed: true}}
	for _, resource := range AnonymousDeniedResources {
		perms = append(perms, &authPB.Permission{IsAllowed: false, ResourceType: resource})
	}
	return perms
}

var Anonymous = &UserPrincipal{
	User: &authPB.User{
		Id:           AnonymousUserID.String(),
		Username:     AnonymousName,
		FirstName:    "Anonymous",
		Description:  "Unauthenticated anonymous user principal",
		IsSystemUser: true,
	},
	Groups: []*authPB.Group{},
	Roles: []*authPB.Role{
		{
			Id:   AnonymousRoleID.String(),
			Name: AnonymousName,
		},
	},
	Permissions: map[uuid.UUID][]*authPB.Permission{
		AnonymousRoleID: anonymousPermissions(),
	},
}

// Check if user is this inlined Anonymous user principal
func (p *UserPrincipal) IsAnonymous() bool {
	return p != nil && p.User.GetIdUUID() == AnonymousUserID
}

func (p *UserPrincipal) HasAssignedRole(roleID uuid.UUID) bool {
	return p != nil && slices.Contains(p.User.GetRoles(), roleID.String())
}
