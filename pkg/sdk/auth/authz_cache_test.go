package auth

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	queryv1 "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"github.com/google/uuid"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	storecache "github.com/otpki/otpki/pkg/cache"
	"github.com/stretchr/testify/require"
)

func testPrincipal(perms map[uuid.UUID][]*authPB.Permission) *UserPrincipal {
	return &UserPrincipal{
		OIDCIdentity: &OIDCIdentity{Sub: "sub", Iss: "iss", Username: "u"},
		Permissions:  perms,
	}
}

func allowingPermissions(roleID, objectID uuid.UUID) map[uuid.UUID][]*authPB.Permission {
	return map[uuid.UUID][]*authPB.Permission{
		roleID: {
			{
				IsAllowed:    true,
				ResourceType: authPB.Resource_RESOURCE_END_ENTITY,
				ActionType:   authPB.Action_ACTION_READ,
				ObjectId:     new(objectID.String()),
			},
		},
	}
}

func installTestDecisionCache(t *testing.T) *storecache.Store {
	t.Helper()
	dc := storecache.NewInMemory("auth_policy", time.Minute)
	SetDecisionCache(dc)
	t.Cleanup(func() { SetDecisionCache(nil) })
	return dc
}

func TestRequirePermissionServesCachedDecision(t *testing.T) {
	objectID := mustUUID(t, "550e8400-e29b-41d4-a716-446655440000")
	roleID := uuid.New()
	principal := testPrincipal(allowingPermissions(roleID, objectID))
	dc := installTestDecisionCache(t)
	ctx := WithUserPrincipal(context.Background(), principal)

	require.NoError(t, RequirePermission(ctx, authPB.Resource_RESOURCE_END_ENTITY, authPB.Action_ACTION_READ, objectID))

	// plant a deny under the same key: a hit proves the eval was skipped
	key := cachedDecisionKey(principal, "decision",
		int32(authPB.Resource_RESOURCE_END_ENTITY), int32(authPB.Action_ACTION_READ), objectID.String())
	require.NotEmpty(t, key)
	planted, err := json.Marshal(authzDecision{Allow: false, Reason: "planted by test", Score: "1"})
	require.NoError(t, err)
	dc.Put(ctx, key, planted)

	err = RequirePermission(ctx, authPB.Resource_RESOURCE_END_ENTITY, authPB.Action_ACTION_READ, objectID)
	require.ErrorIs(t, err, ErrUnauthorized)
	require.Contains(t, err.Error(), "planted by test")
}

func TestRequirePermissionSkipsDisabledCache(t *testing.T) {
	objectID := mustUUID(t, "550e8400-e29b-41d4-a716-446655440000")
	principal := testPrincipal(allowingPermissions(uuid.New(), objectID))

	// a disabled cache behaves as a passthrough: a planted entry is ignored
	dc := storecache.NewInMemory("auth_policy", 0)
	SetDecisionCache(dc)
	t.Cleanup(func() { SetDecisionCache(nil) })
	ctx := WithUserPrincipal(context.Background(), principal)

	key := cachedDecisionKey(principal, "decision",
		int32(authPB.Resource_RESOURCE_END_ENTITY), int32(authPB.Action_ACTION_READ), objectID.String())
	require.NotEmpty(t, key)
	planted, err := json.Marshal(authzDecision{Allow: false, Reason: "planted", Score: "1"})
	require.NoError(t, err)
	dc.Put(ctx, key, planted)

	require.NoError(t, RequirePermission(ctx, authPB.Resource_RESOURCE_END_ENTITY, authPB.Action_ACTION_READ, objectID))
}

func TestPermissionScopeServesCachedScope(t *testing.T) {
	roleID := uuid.New()
	principal := testPrincipal(map[uuid.UUID][]*authPB.Permission{
		roleID: {
			{
				IsAllowed:    true,
				ResourceType: authPB.Resource_RESOURCE_END_ENTITY,
				ActionType:   authPB.Action_ACTION_READ,
			},
		},
	})
	dc := installTestDecisionCache(t)
	ctx := WithUserPrincipal(context.Background(), principal)

	// plant an ONLY scope for the request key - the filter must apply it
	key := cachedDecisionKey(principal, "scope",
		int32(authPB.Resource_RESOURCE_END_ENTITY), int32(authPB.Action_ACTION_READ))
	require.NotEmpty(t, key)
	planted, err := json.Marshal(&PermissionScope{Mode: ScopeModeOnly, ObjectIDs: []string{"planted-id"}})
	require.NoError(t, err)
	dc.Put(ctx, key, planted)

	query := &queryv1.PaginationRequest{}
	require.NoError(t, FilterObjectsByAccess(ctx, query, authPB.Resource_RESOURCE_END_ENTITY, authPB.Action_ACTION_READ, ""))
	require.Len(t, query.Filters, 1)
	require.Equal(t, queryv1.FilterOperator_FILTER_OPERATOR_IN, query.Filters[0].Operator)
	require.Equal(t, "planted-id", query.Filters[0].Values[0].GetStringValue())
}

func TestAuthzCacheDigestStableAndSensitive(t *testing.T) {
	roleA, roleB := uuid.New(), uuid.New()
	objectID := mustUUID(t, "550e8400-e29b-41d4-a716-446655440000")

	p1 := testPrincipal(allowingPermissions(roleA, objectID))
	p2 := testPrincipal(allowingPermissions(roleA, objectID))
	d1, err := authzCacheDigest(p1)
	require.NoError(t, err)
	d2, err := authzCacheDigest(p2)
	require.NoError(t, err)
	require.Equal(t, d1, d2, "identical principals must digest identically")

	// insertion order of the permissions map must not affect the digest
	p3 := testPrincipal(map[uuid.UUID][]*authPB.Permission{
		roleA: {{IsAllowed: true, ResourceType: authPB.Resource_RESOURCE_END_ENTITY, ActionType: authPB.Action_ACTION_READ}},
		roleB: {{IsAllowed: true, ResourceType: authPB.Resource_RESOURCE_ROLE, ActionType: authPB.Action_ACTION_UPDATE}},
	})
	p4 := testPrincipal(map[uuid.UUID][]*authPB.Permission{
		roleB: {{IsAllowed: true, ResourceType: authPB.Resource_RESOURCE_ROLE, ActionType: authPB.Action_ACTION_UPDATE}},
		roleA: {{IsAllowed: true, ResourceType: authPB.Resource_RESOURCE_END_ENTITY, ActionType: authPB.Action_ACTION_READ}},
	})
	d3, err := authzCacheDigest(p3)
	require.NoError(t, err)
	d4, err := authzCacheDigest(p4)
	require.NoError(t, err)
	require.Equal(t, d3, d4, "permission map order must not change the digest")

	// any auth-relevant change flips the digest
	p5 := testPrincipal(allowingPermissions(roleA, uuid.New()))
	d5, err := authzCacheDigest(p5)
	require.NoError(t, err)
	require.NotEqual(t, d1, d5)
}
