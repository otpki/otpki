package auth

import (
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/google/uuid"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
)

// servicePrincipalNamespace is the UUIDv5 namespace used to derive stable user
// and role IDs for internally generated service principals. It is a fixed,
// randomly generated namespace - do not change it or existing deployments will
// observe new identities.
var servicePrincipalNamespace = uuid.Must(uuid.Parse("d9b7a9c1-3f2e-4c5d-9a8b-7c6d5e4f3a2b"))

// servicePrincipals records every principal created by NewServicePrincipal so
// startup bootstrap can persist the matching system roles (and permissions)
// for inspection. Principal names must be unique across the linked binary.
var (
	servicePrincipalsMu sync.Mutex
	servicePrincipals   = map[string]*UserPrincipal{}
)

// ServicePrincipals returns every service principal constructed via
// NewServicePrincipal, ordered by name.
func ServicePrincipals() []*UserPrincipal {
	servicePrincipalsMu.Lock()
	defer servicePrincipalsMu.Unlock()
	return slices.SortedFunc(maps.Values(servicePrincipals),
		func(a, b *UserPrincipal) int { return strings.Compare(a.User.GetUsername(), b.User.GetUsername()) })
}

// NewServicePrincipal constructs a UserPrincipal for an internal component
// (plugin, task worker, bootstrap routine, ...) carrying an explicit
// least-privilege permission set. Unlike SuperAdmin it is not allowed to do
// everything: only the supplied permissions are granted, and the generated
// user/role IDs are deterministically derived from name so the identity is
// stable across restarts for attribution and audit logging.
//
// Each permissionSets entry is typically produced by Allow, e.g.
//
//	auth.NewServicePrincipal("acme",
//		auth.Allow(authPB.Resource_RESOURCE_CERTIFICATE, authPB.Action_ACTION_CREATE),
//		auth.Allow(authPB.Resource_RESOURCE_END_ENTITY, authPB.Action_ACTION_READ),
//	)
func NewServicePrincipal(name string, permissionSets ...[]*authPB.Permission) *UserPrincipal {
	if name == "" {
		panic("service principal name must not be empty")
	}
	userID := uuid.NewSHA1(servicePrincipalNamespace, []byte("user/"+name))
	roleID := uuid.NewSHA1(servicePrincipalNamespace, []byte("role/"+name))
	permissions := make([]*authPB.Permission, 0)
	for _, set := range permissionSets {
		permissions = append(permissions, set...)
	}
	principal := &UserPrincipal{
		User: &authPB.User{
			Id:           userID.String(),
			Username:     name,
			FirstName:    name,
			Description:  "Ephemeral internally generated service principal",
			IsSystemUser: true,
		},
		Groups: []*authPB.Group{},
		Roles: []*authPB.Role{
			{
				Id:         roleID.String(),
				Name:       name,
				SystemRole: true,
			},
		},
		Permissions: map[uuid.UUID][]*authPB.Permission{
			roleID: permissions,
		},
	}
	servicePrincipalsMu.Lock()
	defer servicePrincipalsMu.Unlock()
	if existing, ok := servicePrincipals[name]; ok && existing != principal {
		panic("service principal name already registered: " + name)
	}
	servicePrincipals[name] = principal
	return principal
}

// Allow builds wildcard-object allow permissions for resource: one per action,
// or a single all-actions permission when no actions are given.
func Allow(resource authPB.Resource, actions ...authPB.Action) []*authPB.Permission {
	if len(actions) == 0 {
		return []*authPB.Permission{{IsAllowed: true, ResourceType: resource}}
	}
	permissions := make([]*authPB.Permission, 0, len(actions))
	for _, action := range actions {
		permissions = append(permissions, &authPB.Permission{
			IsAllowed:    true,
			ResourceType: resource,
			ActionType:   action,
		})
	}
	return permissions
}
