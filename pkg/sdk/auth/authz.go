package auth

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"sort"
	"sync"
	"sync/atomic"

	"connectrpc.com/connect/v2"
	"github.com/google/uuid"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/otpki/otpki-pkg/oopsie"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	storecache "github.com/otpki/otpki/pkg/cache"
	"github.com/samber/oops"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

//go:embed policy.rego
var policyRego string

var (
	prepareOnce     sync.Once
	preparedQry     rego.PreparedEvalQuery
	errPrepareQuery error
)

func getPreparedQuery(ctx context.Context) (rego.PreparedEvalQuery, error) {
	prepareOnce.Do(func() {
		r := rego.New(
			rego.Query("data.common.auth.decision"),
			rego.Module("authz.rego", policyRego),
		)

		preparedQry, errPrepareQuery = r.PrepareForEval(ctx)
	})
	return preparedQry, errPrepareQuery
}

// decisionCache is the optional process-wide authorization decision cache
// installed by SetDecisionCache. nil means every call evaluates OPA directly
var decisionCache atomic.Pointer[storecache.Store]

// SetDecisionCache installs the shared authorization decision cache. call
// once at startup. a nil or disabled cache means every call evaluates OPA
// directly. entries are keyed by a digest of the principal's auth-relevant
// data so policy-affecting changes orphan old decisions, and the cache's
// own TTL plus peer invalidation bounds the rest
func SetDecisionCache(c *storecache.Store) {
	decisionCache.Store(c)
}

// authzCacheDigest fingerprints everything the policy eval can observe in the
// principal. deterministic proto binary marshal keeps it stable, any change
// to the underlying auth data changes the digest and orphans old decisions
func authzCacheDigest(p *UserPrincipal) (string, error) {
	h := sha256.New()
	write := func(m proto.Message) error {
		b, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
		if err != nil {
			return err
		}
		h.Write(b)
		h.Write([]byte{0})
		return nil
	}
	if p.OIDCIdentity != nil {
		b, err := json.Marshal(p.OIDCIdentity)
		if err != nil {
			return "", err
		}
		h.Write(b)
		h.Write([]byte{0})
	}
	if p.User != nil {
		if err := write(p.User); err != nil {
			return "", err
		}
	}
	for _, g := range p.Groups {
		if err := write(g); err != nil {
			return "", err
		}
	}
	for _, r := range p.Roles {
		if err := write(r); err != nil {
			return "", err
		}
	}
	// permissions is a map: sort the role ids for a stable order
	roleIDs := make([]uuid.UUID, 0, len(p.Permissions))
	for id := range p.Permissions {
		roleIDs = append(roleIDs, id)
	}
	sort.Slice(roleIDs, func(a, b int) bool { return roleIDs[a].String() < roleIDs[b].String() })
	for _, id := range roleIDs {
		h.Write(id[:])
		for _, perm := range p.Permissions[id] {
			if err := write(perm); err != nil {
				return "", err
			}
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// authzDecision is the cacheable projection of a decision eval
type authzDecision struct {
	Allow  bool   `json:"allow"`
	Reason string `json:"reason,omitempty"`
	Score  string `json:"score,omitempty"`
}

// cachedDecisionKey returns the cache key for a call, or "" when the digest
// cannot be computed (eval proceeds uncached rather than failing)
func cachedDecisionKey(p *UserPrincipal, method string, args ...any) string {
	digest, err := authzCacheDigest(p)
	if err != nil {
		return ""
	}
	return storecache.KeyOf("authz."+method, append(args, digest)...)
}

func RequirePermission(ctx context.Context, resource authPB.Resource, action authPB.Action, objectID uuid.UUID) error {
	principal, ok := UserPrincipalFromContext(ctx)
	if !ok || principal == nil {
		return ErrUnauthenticated
	}

	// Users can always read the roles assigned to them, including those roles'
	// permissions. This is an ownership rule, so it takes precedence over OPA
	// allows and denies and must run before the decision cache/evaluation.
	if resource == authPB.Resource_RESOURCE_ROLE &&
		action == authPB.Action_ACTION_READ &&
		principal.HasAssignedRole(objectID) {
		return nil
	}

	dec, err := evaluateDecision(ctx, principal, resource, action, objectID)
	if err != nil {
		return err
	}
	if dec.Allow {
		return nil
	}

	reason := dec.Reason
	if reason == "" {
		reason = "DENY: unknown reason"
	}

	// build message
	msg := reason +
		" (resource=" + resource.String() +
		" action=" + action.String() +
		" object_id=" + objectID.String() +
		" top_score=" + dec.Score + ")"

	return oops.Code(connect.CodePermissionDenied).Join(oopsie.In(ServiceName).New(ctx, msg), ErrUnauthorized)
}

func evaluateDecision(ctx context.Context, principal *UserPrincipal, resource authPB.Resource, action authPB.Action, objectID uuid.UUID) (*authzDecision, error) {
	var cacheKey string
	if dc := decisionCache.Load(); dc != nil {
		cacheKey = cachedDecisionKey(principal, "decision", int32(resource), int32(action), objectID.String())
		if cacheKey != "" {
			if raw, ok := dc.Get(ctx, cacheKey); ok {
				var dec authzDecision
				if err := json.Unmarshal(raw, &dec); err == nil {
					return &dec, nil
				}
			}
		}
	}

	pq, err := getPreparedQuery(ctx)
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
		"object_id": objectIDForPolicy(objectID),
		"principal": principalObj,
	}

	rs, err := pq.Eval(ctx, rego.EvalInput(input))
	if err != nil {
		return nil, oopsie.In(ServiceName).Wrapf(ctx, err, "evaluating OPA authorization query")
	}
	if len(rs) == 0 || len(rs[0].Expressions) == 0 {
		return nil, oopsie.In(ServiceName).New(ctx, "OPA authorization query returned no result")
	}

	raw, ok := rs[0].Expressions[0].Value.(map[string]any)
	if !ok {
		return nil, oopsie.In(ServiceName).New(ctx, "OPA authorization decision was not an object")
	}

	allow, _ := raw["allow"].(bool)
	reason, _ := raw["reason"].(string)
	pickedScore, _ := raw["picked_score"].(json.Number)

	dec := &authzDecision{Allow: allow, Reason: reason, Score: pickedScore.String()}
	if dc := decisionCache.Load(); dc != nil && cacheKey != "" {
		if b, err := json.Marshal(dec); err == nil {
			dc.Put(ctx, cacheKey, b)
		}
	}
	return dec, nil
}

func objectIDForPolicy(objectID uuid.UUID) any {
	if objectID == uuid.Nil {
		return nil
	}
	return objectID.String()
}
