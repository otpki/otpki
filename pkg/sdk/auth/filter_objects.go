package auth

import (
	"context"
	"encoding/json"
	"maps"
	"sync"
	"sync/atomic"

	queryv1 "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"connectrpc.com/connect/v2"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/otpki/otpki-pkg/oopsie"
	authv1 "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	"github.com/samber/oops"
	"google.golang.org/protobuf/encoding/protojson"
)

var (
	prepareOnceObjQuery sync.Once
	preparedQryObj      rego.PreparedEvalQuery
	errPrepareObjQuery  error
)

type permissionScopeCacheCtxKey struct{}

// permissionScopeCache memoizes permission scopes computed during a single
// operation. it stores an immutable map behind an atomic pointer. reads are
// wait-free and writes swap in a cloned map, so a cache shared by goroutines
// deriving from one context needs no locking.
type permissionScopeCache struct {
	snapshot atomic.Pointer[map[string]*PermissionScope]
}

func newPermissionScopeCache() *permissionScopeCache {
	c := &permissionScopeCache{}
	c.snapshot.Store(&map[string]*PermissionScope{})
	return c
}

func permissionScopeCacheFromContext(ctx context.Context) *permissionScopeCache {
	c, _ := ctx.Value(permissionScopeCacheCtxKey{}).(*permissionScopeCache)
	return c
}

func (c *permissionScopeCache) get(key string) (*PermissionScope, bool) {
	m := c.snapshot.Load()
	if m == nil {
		return nil, false
	}
	scope, ok := (*m)[key]
	return scope, ok
}

func (c *permissionScopeCache) set(key string, scope *PermissionScope) {
	for {
		old := c.snapshot.Load()
		var oldMap map[string]*PermissionScope
		if old != nil {
			oldMap = *old
		}
		next := make(map[string]*PermissionScope, len(oldMap)+1)
		maps.Copy(next, oldMap)
		next[key] = scope
		if c.snapshot.CompareAndSwap(old, &next) {
			return
		}
	}
}

func getPreparedObjQuery(ctx context.Context) (rego.PreparedEvalQuery, error) {
	prepareOnceObjQuery.Do(func() {
		r := rego.New(
			rego.Query("data.common.auth.permission_scope"),
			rego.Module("authz.rego", policyRego),
		)

		preparedQryObj, errPrepareObjQuery = r.PrepareForEval(ctx)
	})
	return preparedQryObj, errPrepareObjQuery
}

func getStringSlice(data []any) []string {
	out := []string{}
	for _, v := range data {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func getPermissionScope(ctx context.Context, resource authv1.Resource, action authv1.Action) (*PermissionScope, error) {
	principal, ok := UserPrincipalFromContext(ctx)
	if !ok || principal == nil {
		return nil, ErrUnauthenticated
	}

	// cross-request cache. scopes are pure functions of the principal and the
	// (resource, action) pair, so a principal digest keys them safely
	var cacheKey string
	if dc := decisionCache.Load(); dc != nil {
		cacheKey = cachedDecisionKey(principal, "scope", int32(resource), int32(action))
		if cacheKey != "" {
			if raw, ok := dc.Get(ctx, cacheKey); ok {
				var cached PermissionScope
				if err := json.Unmarshal(raw, &cached); err == nil {
					if c := permissionScopeCacheFromContext(ctx); c != nil {
						c.set(permissionScopeKey(resource, action), &cached)
					}
					return &cached, nil
				}
			}
		}
	}

	pq, err := getPreparedObjQuery(ctx)
	if err != nil {
		return nil, oopsie.In(ServiceName).Wrapf(ctx, err, "preparing OPA query")
	}
	// Convert principal to JSON-compatible shape
	principalObj, err := principal.toAuthzView(protojson.MarshalOptions{
		UseEnumNumbers:    true,
		EmitDefaultValues: true,
		UseProtoNames:     true,
	})
	if err != nil {
		return nil, oopsie.In(ServiceName).Wrapf(ctx, err, "marshaling principal for authorization")
	}

	input := map[string]any{
		"resource":  int32(resource),
		"action":    int32(action),
		"principal": principalObj,
	}

	rs, err := pq.Eval(ctx, rego.EvalInput(input))
	if err != nil {
		return nil, oopsie.In(ServiceName).Wrapf(ctx, err, "evaluating OPA authorization query")
	}
	data, ok := rs[0].Expressions[0].Value.(map[string]any)
	if !ok {
		return nil, oopsie.In(ServiceName).New(ctx, "OPA authorization decision was not an object")
	}
	mode, ok := data["mode"].(json.Number)
	if !ok {
		return nil, oopsie.In(ServiceName).New(ctx, "OPA authorization result malformed")
	}
	ids, ok := data["object_ids"].([]any)
	if !ok {
		return nil, oopsie.In(ServiceName).New(ctx, "OPA authorization result malformed")
	}
	modeInt, err := mode.Int64()
	if err != nil {
		return nil, oopsie.In(ServiceName).Wrapf(ctx, err, "failed to get permission scope mode")
	}
	objectIDs := getStringSlice(ids)
	scope := &PermissionScope{
		Mode:      ScopeMode(modeInt),
		ObjectIDs: objectIDs,
	}
	if c := permissionScopeCacheFromContext(ctx); c != nil {
		c.set(permissionScopeKey(resource, action), scope)
	}
	if dc := decisionCache.Load(); dc != nil && cacheKey != "" {
		if b, err := json.Marshal(scope); err == nil {
			dc.Put(ctx, cacheKey, b)
		}
	}
	return scope, nil
}

func FilterObjectsByAccess(ctx context.Context, query *queryv1.PaginationRequest, resource authv1.Resource, action authv1.Action, idKey string) error {
	// Obtain cached PermissionScope from principal if set
	principal, ok := UserPrincipalFromContext(ctx)
	if !ok || principal == nil {
		return ErrUnauthenticated
	}
	var scope *PermissionScope
	if c := permissionScopeCacheFromContext(ctx); c != nil {
		scope, ok = c.get(permissionScopeKey(resource, action))
	}
	if !ok {
		// Else fetch permission scope directly (should only occur if bypasses authwrapped interface)
		var err error
		scope, err = getPermissionScope(ctx, resource, action)
		if err != nil {
			return err
		} else if scope == nil {
			return oops.Code(connect.CodePermissionDenied).Join(oopsie.In(ServiceName).Errorf(ctx, "Failed to get permission scope for %s %s", resource, action), ErrUnauthorized)
		}
	}
	if len(idKey) < 1 {
		idKey = "id"
	}
	switch scope.Mode {
	case ScopeModeExcept:
		query.Filters = append(query.Filters, &queryv1.Filter{
			Column:   idKey,
			Operator: queryv1.FilterOperator_FILTER_OPERATOR_NOT_IN,
			Values:   getFilterValuesFrom(scope.ObjectIDs),
		})
	case ScopeModeOnly:
		query.Filters = append(query.Filters, &queryv1.Filter{
			Column:   idKey,
			Operator: queryv1.FilterOperator_FILTER_OPERATOR_IN,
			Values:   getFilterValuesFrom(scope.ObjectIDs),
		})
	case ScopeModeNone:
		return oops.Code(connect.CodePermissionDenied).Join(oopsie.In(ServiceName).Errorf(ctx, "Failed to get permission scope for %s %s", resource, action), ErrUnauthorized)
	}
	return nil
}

func getFilterValuesFrom(rawValues []string) []*queryv1.FilterValue {
	values := []*queryv1.FilterValue{}
	for _, v := range rawValues {
		values = append(values, &queryv1.FilterValue{StringValue: v})
	}
	return values
}
