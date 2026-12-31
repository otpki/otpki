package auth

import (
	"context"
	"encoding/json"
	"sync"
	"testing"

	queryv1 "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"github.com/google/uuid"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
)

// TestSharedPrincipalConcurrentScopeAccess tries concurrent access to a
// shared principal's per-operation permission scope cache. package level
// singletons (SuperAdmin, Anonymous) are shared across goroutines, so scope
// computation should not mutate shared state. run with -race.
func TestSharedPrincipalConcurrentScopeAccess(t *testing.T) {
	t.Parallel()

	principal := &UserPrincipal{
		User: &authPB.User{Username: "shared"},
		Permissions: map[uuid.UUID][]*authPB.Permission{
			uuid.New(): {{IsAllowed: true}},
		},
	}
	ctx := WithUserPrincipal(context.Background(), principal)
	propagator := NewPropagator()

	resources := []authPB.Resource{
		authPB.Resource_RESOURCE_CERTIFICATE_AUTHORITY,
		authPB.Resource_RESOURCE_CERTIFICATE,
		authPB.Resource_RESOURCE_END_ENTITY,
		authPB.Resource_RESOURCE_KEY,
		authPB.Resource_RESOURCE_CERTIFICATE_EXTENSION,
		authPB.Resource_RESOURCE_EXTENDED_KEY_USAGE,
		authPB.Resource_RESOURCE_CERTIFICATE_PROFILE,
		authPB.Resource_RESOURCE_END_ENTITY_PROFILE,
		authPB.Resource_RESOURCE_KEY_STORAGE_CONFIG,
		authPB.Resource_RESOURCE_PUBLISHER,
		authPB.Resource_RESOURCE_TASKLOG,
		authPB.Resource_RESOURCE_GROUP,
		authPB.Resource_RESOURCE_ROLE,
		authPB.Resource_RESOURCE_USER,
		authPB.Resource_RESOURCE_OIDC_PROVIDER,
		authPB.Resource_RESOURCE_APPROVAL_PROFILE,
		authPB.Resource_RESOURCE_WORK_ITEM,
	}
	actions := []authPB.Action{
		authPB.Action_ACTION_CREATE,
		authPB.Action_ACTION_READ,
		authPB.Action_ACTION_UPDATE,
		authPB.Action_ACTION_DELETE,
		authPB.Action_ACTION_REVOKE,
	}

	var wg sync.WaitGroup

	// writers: each scope cache miss computes a scope and stores it in the
	// per-operation cache attached to the context
	for w := range 4 {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := range 200 {
				res := resources[(w+i)%len(resources)]
				act := actions[(w+i)%len(actions)]
				query := &queryv1.PaginationRequest{}
				// errors are fine (e.g. ScopeModeNone); we only care about concurrent access
				_ = FilterObjectsByAccess(ctx, query, res, act, "id")
			}
		}(w)
	}

	// readers: exercise the principal marshal paths while writers CAS-swap
	// the scope cache snapshots.
	for r := range 4 {
		wg.Add(1)
		go func(r int) {
			defer wg.Done()
			for range 500 {
				var err error
				if r%2 == 0 {
					_ = propagator.Extract(ctx)
				} else {
					_, err = json.Marshal(principal)
				}
				if err != nil {
					t.Errorf("marshal principal: %v", err)
					return
				}
			}
		}(r)
	}

	wg.Wait()
}
