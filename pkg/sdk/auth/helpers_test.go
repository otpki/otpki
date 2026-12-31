package auth

import (
	"context"
	"testing"

	"github.com/google/uuid"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The internal permission grant merges into the caller's principal. the
// user identity, groups, and roles survive for auditability while the added
// role's permissions become effective.
func TestWithAdditionalPermissions(t *testing.T) {
	t.Parallel()

	roleID := uuid.New()
	internalRoleID := uuid.New()
	principal := &UserPrincipal{
		User:   &authPB.User{Id: uuid.New().String(), Username: "enrollonly"},
		Groups: []*authPB.Group{{Id: uuid.New().String(), Name: "eng"}},
		Roles:  []*authPB.Role{{Id: roleID.String(), Name: "enroll-only"}},
		Permissions: map[uuid.UUID][]*authPB.Permission{
			roleID: {{
				IsAllowed:    true,
				ResourceType: authPB.Resource_RESOURCE_END_ENTITY,
				ActionType:   authPB.Action_ACTION_ENROLL,
			}},
		},
	}
	ctx := WithUserPrincipal(context.Background(), principal)

	merged := WithAdditionalPermissions(ctx, &authPB.Role{
		Id:   internalRoleID.String(),
		Name: "internal-enrollment",
	}, []*authPB.Permission{
		{IsAllowed: true, ResourceType: authPB.Resource_RESOURCE_END_ENTITY, ActionType: authPB.Action_ACTION_CREATE},
		{IsAllowed: true, ResourceType: authPB.Resource_RESOURCE_END_ENTITY, ActionType: authPB.Action_ACTION_UPDATE},
	})

	got, ok := UserPrincipalFromContext(merged)
	require.True(t, ok)
	require.NotSame(t, principal, got, "merge must not mutate the caller's principal in place")
	assert.Equal(t, "enrollonly", got.User.GetUsername())
	assert.Equal(t, principal.User, got.User)
	assert.Len(t, got.Roles, 2, "internal role should be appended alongside the caller's roles")
	assert.Equal(t, "enroll-only", got.Roles[0].GetName())
	assert.Equal(t, "internal-enrollment", got.Roles[1].GetName())

	// the caller's own permission map is untouched
	assert.Len(t, principal.Roles, 1)
	assert.Len(t, principal.Permissions, 1)
	_, leaked := principal.Permissions[internalRoleID]
	assert.False(t, leaked, "internal grant must not leak into the caller's principal")

	// merged permissions satisfy downstream checks; the caller's original
	// context remains enroll-only
	require.NoError(t, RequirePermission(merged, authPB.Resource_RESOURCE_END_ENTITY, authPB.Action_ACTION_CREATE, uuid.Nil))
	require.NoError(t, RequirePermission(merged, authPB.Resource_RESOURCE_END_ENTITY, authPB.Action_ACTION_UPDATE, uuid.Nil))
	require.ErrorIs(t, RequirePermission(ctx, authPB.Resource_RESOURCE_END_ENTITY, authPB.Action_ACTION_CREATE, uuid.Nil), ErrUnauthorized)
	require.ErrorIs(t, RequirePermission(ctx, authPB.Resource_RESOURCE_END_ENTITY, authPB.Action_ACTION_UPDATE, uuid.Nil), ErrUnauthorized)
}

// The internal grant obeys the same specificity rules as normal permissions.
// an object-scoped caller deny still wins over a wildcard internal allow.
func TestWithAdditionalPermissionsRespectsDeny(t *testing.T) {
	t.Parallel()

	objectID := uuid.New()
	roleID := uuid.New()
	internalRoleID := uuid.New()
	principal := &UserPrincipal{
		User:  &authPB.User{Id: uuid.New().String(), Username: "enrollonly"},
		Roles: []*authPB.Role{{Id: roleID.String(), Name: "enroll-only"}},
		Permissions: map[uuid.UUID][]*authPB.Permission{
			roleID: {{
				IsAllowed:    false,
				ResourceType: authPB.Resource_RESOURCE_END_ENTITY,
				ActionType:   authPB.Action_ACTION_UPDATE,
				ObjectId:     new(objectID.String()),
			}},
		},
	}
	ctx := WithUserPrincipal(context.Background(), principal)
	merged := WithAdditionalPermissions(ctx, &authPB.Role{Id: internalRoleID.String(), Name: "internal"}, []*authPB.Permission{
		{IsAllowed: true, ResourceType: authPB.Resource_RESOURCE_END_ENTITY, ActionType: authPB.Action_ACTION_UPDATE},
	})

	require.ErrorIs(t, RequirePermission(merged, authPB.Resource_RESOURCE_END_ENTITY, authPB.Action_ACTION_UPDATE, objectID), ErrUnauthorized)
	require.NoError(t, RequirePermission(merged, authPB.Resource_RESOURCE_END_ENTITY, authPB.Action_ACTION_UPDATE, uuid.Nil))
}

// WithAdditionalPermissions is a no-op without a principal or a role, so
// internal callers never synthesize a principal where none was authenticated.
func TestWithAdditionalPermissionsNoPrincipal(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	unchanged := WithAdditionalPermissions(ctx, &authPB.Role{Id: uuid.New().String()}, []*authPB.Permission{{IsAllowed: true}})
	_, ok := UserPrincipalFromContext(unchanged)
	assert.False(t, ok, "no principal may be synthesized")

	ctx = WithUserPrincipal(context.Background(), &UserPrincipal{User: &authPB.User{Username: "u"}})
	unchanged = WithAdditionalPermissions(ctx, nil, []*authPB.Permission{{IsAllowed: true}})
	principal, ok := UserPrincipalFromContext(unchanged)
	require.True(t, ok)
	assert.Empty(t, principal.Roles)
}

type (
	fakeStore     struct{ name string }
	fakeAuthWrap  struct{ next any }
	fakeCacheWrap struct{ next any }
)

func (w *fakeAuthWrap) GetUnderlying() any      { return w.next }
func (w *fakeCacheWrap) GetUnderlying() any     { return w.next }
func (w *fakeCacheWrap) IsCacheDecorator() bool { return true }

// Unwrap must reach the terminal layer through any decorator mix; UnwrapAuth
// strips only authorization decorators and must stop at the cache layer so
// internal writes still invalidate shared caches.
func TestUnwrapAuthPreservesCacheLayer(t *testing.T) {
	t.Parallel()

	store := &fakeStore{name: "store"}
	cache := &fakeCacheWrap{next: store}

	// auth over cache over store
	v := any(&fakeAuthWrap{next: cache})
	require.Same(t, store, Unwrap[any](v), "Unwrap must reach the terminal layer")
	require.Same(t, cache, UnwrapAuth[any](v), "UnwrapAuth must stop at the cache decorator")

	// cache over store (client-side decorator with no auth layer)
	v = cache
	require.Same(t, store, Unwrap[any](v))
	require.Same(t, cache, UnwrapAuth[any](v), "a cache decorator without auth above it is returned unchanged")

	// bare store
	v = store
	require.Same(t, store, Unwrap[any](v))
	require.Same(t, store, UnwrapAuth[any](v))
}
