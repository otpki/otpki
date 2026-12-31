package authenticators

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/otpki/otpki/pkg/tenancy"

	"connectrpc.com/connect/v2"
	"github.com/otpki/otpki-pkg/log"
	"github.com/otpki/otpki-pkg/oopsie"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	"github.com/otpki/otpki/internal/services/auth/group"
	"github.com/otpki/otpki/internal/services/auth/oidcprovider"
	"github.com/otpki/otpki/internal/services/auth/role"
	"github.com/otpki/otpki/internal/services/auth/user"
	"github.com/otpki/otpki/pkg/cache"
	"github.com/otpki/otpki/pkg/sdk/auth"
	"github.com/samber/oops"
	"github.com/zitadel/oidc/v4/pkg/oidc"
	"golang.org/x/oauth2"
	"golang.org/x/sync/singleflight"
)

type sessionValidator struct {
	sessionStore  *cache.SlidingStore[*auth.UserPrincipal]
	providerStore oidcprovider.Store
	userStore     user.Store
	groupStore    group.Store
	roleStore     role.Store
	backchannel   *oidcBackchannel
	logger        log.Logger
	// inflight collapses concurrent session rebuilds for the same cookie so
	// a refresh grant only runs once; matters when the provider rotates
	// refresh tokens, since a consumed token is dead for every parallel
	// request that presented it
	inflight singleflight.Group
}

func newSessionValidator(
	sessionStore *cache.SlidingStore[*auth.UserPrincipal],
	providerStore oidcprovider.Store,
	userStore user.Store,
	groupStore group.Store,
	roleStore role.Store,
	backchannel *oidcBackchannel,
	logger log.Logger,
) *sessionValidator {
	return &sessionValidator{
		sessionStore:  sessionStore,
		providerStore: providerStore,
		userStore:     userStore,
		groupStore:    groupStore,
		roleStore:     roleStore,
		backchannel:   backchannel,
		logger:        logger,
	}
}

// resolveSession rebuilds the principal for a decoded session cookie payload.
// the sealed refresh token is exchanged for a fresh access token, which is
// introspected to rebuild identity. non-nil rotateCookies means the payload
// changed and the caller must rewrite the cookie set
func (v *sessionValidator) resolveSession(ctx context.Context, r *http.Request, cookieValue, cacheKey string) (*auth.UserPrincipal, []*http.Cookie, error) {
	payload, err := openSessionPayload(cookieValue)
	if err != nil {
		return nil, nil, oops.Join(oopsie.In(auth.ServiceName).Wrapf(ctx, err, "decoding session cookie"), auth.ErrUnauthenticated)
	}

	svcCtx := auth.OverrideUserPrincipal(ctx, oidcServicePrincipal)
	provider, err := v.providerStore.GetOIDCProvider(svcCtx, payload.ProviderID)
	if err != nil {
		return nil, nil, oops.Join(oopsie.In(auth.ServiceName).Wrapf(ctx, err, "getting session provider"), auth.ErrUnauthenticated)
	}

	// the store envelope enforces session_max_length only while a cached copy
	// survives; a rebuild after a miss would otherwise re-anchor a fresh max
	// and let the session outlive its configured lifetime. IssuedAt is sealed
	// at callback and survives token rotations, so it is the absolute bound
	if maxLen := provider.SessionMaxLength.AsDuration(); maxLen > 0 && time.Since(payload.IssuedAt) > maxLen {
		return nil, nil, oops.Join(oopsie.In(auth.ServiceName).New(ctx, "session exceeded maximum length"), auth.ErrUnauthenticated)
	}

	resourceServer, err := v.backchannel.resourceServer(svcCtx, provider)
	if err != nil {
		return nil, nil, oops.Join(oopsie.In(auth.ServiceName).Wrapf(ctx, err, "discovering provider"), auth.ErrUnauthenticated)
	}

	// concurrent cold starts presenting the same cookie collapse into a
	// single rebuild. all waiters share the result, including the resealed
	// cookie value, so a provider that rotates refresh tokens only consumes
	// the presented token once and every waiter writes the rotated set
	resolved, err, _ := v.inflight.Do(tenancy.OrStandalone(ctx).CacheKey(cacheKey), func() (any, error) {
		var info *tokenClaims
		var rotated string
		if payload.RefreshToken != "" {
			// the refresh token is the session credential: a fresh access
			// token is minted per rebuild rather than carried in the browser
			presentedRT := payload.RefreshToken
			legacy := payload.AccessToken != "" || payload.IDToken != ""
			refreshed, err := v.refreshTokens(svcCtx, provider, payload.RefreshToken)
			if err != nil {
				return nil, err
			}
			payload.AccessToken = refreshed.AccessToken
			if refreshed.RefreshToken != "" {
				payload.RefreshToken = refreshed.RefreshToken
			}
			if refreshed.IDToken != "" {
				payload.IDToken = refreshed.IDToken
			}
			if info, err = introspectToken(ctx, resourceServer, payload.AccessToken); err != nil {
				return nil, err
			}
			// rewrite only when the content changed — a rotated refresh
			// token or legacy carried tokens being dropped. the sealed copy
			// keeps only the refresh token; minted access/id tokens stay in
			// memory for this rebuild
			if payload.RefreshToken != presentedRT || legacy {
				sealCopy := *payload
				sealCopy.AccessToken = ""
				sealCopy.IDToken = ""
				if resealed, serr := sealSessionPayload(&sealCopy); serr == nil {
					rotated = resealed
				}
			}
		} else {
			// providers without refresh tokens fall back to introspecting
			// the carried access token
			var err error
			if info, err = introspectToken(ctx, resourceServer, payload.AccessToken); err != nil {
				return nil, err
			}
		}

		tokens := &oidc.Tokens[*oidc.IDTokenClaims]{
			Token:   &oauth2.Token{AccessToken: payload.AccessToken, RefreshToken: payload.RefreshToken},
			IDToken: payload.IDToken,
		}
		principal, err := getUserPrincipalFromClaims(svcCtx, tokens, info, provider, v.userStore, v.groupStore, v.roleStore)
		if err != nil {
			return nil, err
		}
		if principal.OIDCIdentity != nil {
			principal.OIDCIdentity.Origin = payload.Origin
		}
		return &sessionResolve{principal: principal, rotated: rotated}, nil
	})
	if err != nil {
		return nil, nil, oops.Join(oopsie.In(auth.ServiceName).Wrapf(ctx, err, "rebuilding session"), auth.ErrUnauthenticated)
	}
	res, ok := resolved.(*sessionResolve)
	if !ok || res == nil || res.principal == nil {
		return nil, nil, auth.ErrUnauthenticated
	}

	var rotateCookies []*http.Cookie
	if res.rotated != "" {
		if cs, cerr := writeSessionCookies(r, res.rotated); cerr == nil {
			rotateCookies = cs
			// rotation retires the old ciphertext. a captured copy must not
			// keep resolving once the tokens it carried have been replaced
			_ = v.sessionStore.Delete(ctx, cacheKey)
			v.cacheSession(ctx, sessionFingerprint(res.rotated), res.principal, provider)
		}
	}
	if rotateCookies == nil {
		v.cacheSession(ctx, cacheKey, res.principal, provider)
	}
	return res.principal, rotateCookies, nil
}

// sessionResolve is the shared result of a singleflighted session rebuild:
// the rebuilt principal plus the resealed cookie value when the rebuild
// changed the payload
type sessionResolve struct {
	principal *auth.UserPrincipal
	rotated   string
}

func (v *sessionValidator) cacheSession(ctx context.Context, key string, principal *auth.UserPrincipal, provider *authPB.OIDCProvider) {
	if err := v.sessionStore.PutWithKey(ctx, key, principal, provider.SessionMaxInactive.AsDuration(), provider.SessionMaxLength.AsDuration()); err != nil {
		v.logger.Warn().Ctx(ctx).Err(err).Msg("failed to cache session")
	}
}

// refreshTokens runs an OAuth2 refresh_token grant against the provider's
// token endpoint using client_secret_basic authentication
func (v *sessionValidator) refreshTokens(ctx context.Context, provider *authPB.OIDCProvider, refreshToken string) (*sessionPayload, error) {
	endpoint, err := v.backchannel.tokenEndpoint(ctx, provider)
	if err != nil {
		return nil, err
	}
	form := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshToken},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(provider.ClientId, provider.ClientSecret)

	resp, err := v.backchannel.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, oopsie.In(auth.ServiceName).New(ctx, "refresh token grant rejected: "+resp.Status)
	}
	var body struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		IDToken      string `json:"id_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return nil, err
	}
	if body.AccessToken == "" {
		return nil, oopsie.In(auth.ServiceName).New(ctx, "refresh token grant returned no access token")
	}
	return &sessionPayload{
		AccessToken:  body.AccessToken,
		RefreshToken: body.RefreshToken,
		IDToken:      body.IDToken,
	}, nil
}

func (v *sessionValidator) ValidateHTTPRequest(w http.ResponseWriter, r *http.Request) (*auth.UserPrincipal, error) {
	if len(collectSessionCookies(r)) == 0 {
		for _, c := range deleteSessionCookies() {
			http.SetCookie(w, c)
		}
		return nil, http.ErrNoCookie
	}

	// read the sealed payload first so the cache key covers chunked sessions
	// identically to single-cookie ones
	cookieValue, err := readSessionPayload(r)
	if err != nil {
		for _, c := range deleteSessionCookies() {
			http.SetCookie(w, c)
		}
		return nil, err
	}

	// the store is keyed by the sealed payload, so a hit means we issued this
	// exact cookie set. no token verification happens on the hot path
	cacheKey := sessionFingerprint(cookieValue)
	if principal, err := v.sessionStore.Get(r.Context(), cacheKey); err == nil {
		for _, c := range collectSessionCookies(r) {
			http.SetCookie(w, sessionCookieHandler.ReissueCookie(c.Name, c.Value))
		}
		return principal, nil
	}

	principal, rotateCookies, err := v.resolveSession(r.Context(), r, cookieValue, cacheKey)
	if err != nil {
		for _, c := range deleteSessionCookies() {
			http.SetCookie(w, c)
		}
		return nil, err
	}

	if rotateCookies != nil {
		for _, c := range rotateCookies {
			http.SetCookie(w, c)
		}
	} else {
		for _, c := range collectSessionCookies(r) {
			http.SetCookie(w, sessionCookieHandler.ReissueCookie(c.Name, c.Value))
		}
	}
	return principal, nil
}

func (v *sessionValidator) ValidateConnectRequest(ctx context.Context) (*auth.UserPrincipal, error) {
	callInfo, ok := connect.CallInfoForServerContext(ctx)
	if !ok {
		return nil, errors.New("can't access headers: no CallInfo for server context")
	}

	fail := func(err error) (*auth.UserPrincipal, error) {
		for _, c := range deleteSessionCookies() {
			callInfo.ResponseHeader().Add("Set-Cookie", c.String())
		}
		return nil, err
	}

	headers := make(http.Header)
	maps.Insert(headers, callInfo.RequestHeader().All())
	httpReq := (&http.Request{Header: headers}).WithContext(ctx)
	presented := collectSessionCookies(httpReq)
	if len(presented) == 0 {
		return fail(http.ErrNoCookie)
	}

	cookieValue, err := readSessionPayload(httpReq)
	if err != nil {
		return fail(err)
	}

	cacheKey := sessionFingerprint(cookieValue)
	if principal, err := v.sessionStore.Get(ctx, cacheKey); err == nil {
		for _, c := range presented {
			callInfo.ResponseHeader().Add("Set-Cookie", sessionCookieHandler.ReissueCookie(c.Name, c.Value).String())
		}
		return principal, nil
	}

	principal, rotateCookies, err := v.resolveSession(ctx, httpReq, cookieValue, cacheKey)
	if err != nil {
		return fail(err)
	}

	cookies := rotateCookies
	if cookies == nil {
		for _, c := range presented {
			callInfo.ResponseHeader().Add("Set-Cookie", sessionCookieHandler.ReissueCookie(c.Name, c.Value).String())
		}
		return principal, nil
	}
	for _, c := range cookies {
		callInfo.ResponseHeader().Add("Set-Cookie", c.String())
	}
	return principal, nil
}
