package authenticators

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/otpki/otpki/pkg/tenancy"

	"connectrpc.com/connect/v2"
	"github.com/otpki/otpki-pkg/oopsie"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	"github.com/otpki/otpki/internal/services/auth/group"
	"github.com/otpki/otpki/internal/services/auth/oidcprovider"
	"github.com/otpki/otpki/internal/services/auth/role"
	"github.com/otpki/otpki/internal/services/auth/user"
	"github.com/otpki/otpki/pkg/cache"
	authsdk "github.com/otpki/otpki/pkg/sdk/auth"
	"github.com/samber/oops"
)

type bearerValidator struct {
	providerStore oidcprovider.Store
	userStore     user.Store
	groupStore    group.Store
	roleStore     role.Store
	backchannel   *oidcBackchannel

	// this can be in memory since state does not need to be synced
	// it just means every time you hit a new instance, it will perform introspection once.
	// for now, the one introspection call per instance is faster than making a redis call each time.
	tokenCache     *cache.SlidingStore[*authsdk.UserPrincipal]
	tokenCacheTTL  time.Duration
	tokenToSession *cache.InMemory[string, string]
}

func newBearerValidator(providerStore oidcprovider.Store, userStore user.Store, groupStore group.Store, roleStore role.Store, backchannel *oidcBackchannel, tokenCache *cache.SlidingStore[*authsdk.UserPrincipal], tokenCacheTTL time.Duration) *bearerValidator {
	return &bearerValidator{
		providerStore:  providerStore,
		userStore:      userStore,
		groupStore:     groupStore,
		roleStore:      roleStore,
		backchannel:    backchannel,
		tokenCache:     tokenCache,
		tokenCacheTTL:  tokenCacheTTL,
		tokenToSession: cache.NewInMemoryMap[string, string](),
	}
}

func (v *bearerValidator) ValidateHTTPRequest(_ http.ResponseWriter, r *http.Request) (*authsdk.UserPrincipal, error) {
	token := parseBearer(r.Header.Get("Authorization"))
	if token == "" {
		return nil, oops.Join(oopsie.In(authsdk.ServiceName).New(r.Context(), "missing or invalid Authorization header"), authsdk.ErrUnauthenticated)
	}
	return v.validateToken(authsdk.OverrideUserPrincipal(r.Context(), oidcServicePrincipal), token)
}

func (v *bearerValidator) ValidateConnectRequest(ctx context.Context) (*authsdk.UserPrincipal, error) {
	info, ok := connect.CallInfoForServerContext(ctx)
	if !ok {
		return nil, errors.New("cannot access headers: no CallInfo for server context")
	}

	// extract Authorization header from Connect request
	authHeader := info.RequestHeader().Get("Authorization")
	if authHeader == "" {
		return nil, oops.Join(oopsie.In(authsdk.ServiceName).New(ctx, "missing or invalid Authorization header"), authsdk.ErrUnauthenticated)
	}

	token := parseBearer(authHeader)
	if token == "" {
		return nil, oops.Join(oopsie.In(authsdk.ServiceName).New(ctx, "missing or invalid Authorization header"), authsdk.ErrUnauthenticated)
	}
	return v.validateToken(authsdk.OverrideUserPrincipal(ctx, oidcServicePrincipal), token)
}

func (v *bearerValidator) validateToken(ctx context.Context, token string) (*authsdk.UserPrincipal, error) {
	// check cache first
	if principal, ok := v.cacheGet(ctx, token); ok {
		return principal, nil
	}

	// attempt to extract an issuer from the token if it's a JWT
	issuer := getIssuerFromToken(token)
	if issuer != "" {
		provider, err := v.providerStore.GetOIDCProviderByIssuer(ctx, issuer)
		if err == nil { // on error, fallback to every provider
			principal, err := v.getUserPrincipalFromProvider(ctx, provider, token)
			if err == nil && principal != nil {
				v.cacheSet(ctx, token, principal, v.tokenCacheTTL)
				return principal, nil
			}
		}
	}

	// fallback to trying every provider
	providers, _, err := v.providerStore.GetOIDCProviderList(ctx, nil)
	if err != nil {
		return nil, err
	}
	for _, provider := range providers {
		principal, err := v.getUserPrincipalFromProvider(ctx, provider, token)
		if err == nil && principal != nil {
			v.cacheSet(ctx, token, principal, v.tokenCacheTTL)
			return principal, nil
		}
	}

	return nil, oops.Join(oopsie.In(authsdk.ServiceName).New(ctx, "token is inactive or issuer is unknown"), authsdk.ErrUnauthenticated)
}

func (v *bearerValidator) getUserPrincipalFromProvider(ctx context.Context, provider *authPB.OIDCProvider, token string) (*authsdk.UserPrincipal, error) {
	resourceServer, err := v.backchannel.resourceServer(ctx, provider)
	if err != nil {
		return nil, err
	}
	claims, err := introspectToken(ctx, resourceServer, token)
	if err != nil || claims == nil {
		return nil, oops.Join(oopsie.In(authsdk.ServiceName).Wrapf(ctx, err, "introspecting bearer token"), authsdk.ErrUnauthenticated)
	}
	principal, err := getUserPrincipalFromClaims(ctx, nil, claims, provider, v.userStore, v.groupStore, v.roleStore)
	if err != nil {
		return nil, oops.Join(oopsie.In(authsdk.ServiceName).Wrapf(ctx, err, "building principal from bearer token claims"), authsdk.ErrUnauthenticated)
	}
	return principal, nil
}

func (v *bearerValidator) cacheGet(ctx context.Context, token string) (*authsdk.UserPrincipal, bool) {
	sessionID, exists := v.tokenToSession.Get(tokenMappingKey(ctx, token))
	if !exists {
		return nil, false
	}

	principal, err := v.tokenCache.Get(ctx, sessionID)
	if err != nil {
		// session expired or not found, clean up mapping
		v.tokenToSession.Delete(tokenMappingKey(ctx, token))
		return nil, false
	}

	return principal, true
}

func (v *bearerValidator) cacheSet(ctx context.Context, token string, principal *authsdk.UserPrincipal, ttl time.Duration) {
	if ttl <= 0 {
		return // caching disabled; the disabled store would treat ttl=0 as unexpired
	}
	sessionID, err := v.tokenCache.Put(ctx, principal, ttl, ttl*2) // maxTTL = 2x TTL
	if err != nil {
		return
	}

	v.tokenToSession.Put(tokenMappingKey(ctx, token), sessionID, ttl*2)
}

func parseBearer(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	const p = "Bearer "
	if len(v) < len(p) || !strings.EqualFold(v[:len(p)], p) {
		return ""
	}
	return strings.TrimSpace(v[len(p):])
}

func getIssuerFromToken(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return ""
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var m map[string]any
	if err := json.Unmarshal(payload, &m); err != nil {
		return ""
	}
	iss, _ := m["iss"].(string)
	return iss
}

func tokenMappingKey(ctx context.Context, token string) string {
	sum := sha256.Sum256([]byte(token))
	return tenancy.OrStandalone(ctx).CacheKey(hex.EncodeToString(sum[:]))
}
