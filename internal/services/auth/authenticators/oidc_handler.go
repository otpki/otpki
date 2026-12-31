package authenticators

import (
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/otpki/otpki-pkg/log"
	"github.com/otpki/otpki/internal/services/auth/group"
	"github.com/otpki/otpki/internal/services/auth/oidcprovider"
	"github.com/otpki/otpki/internal/services/auth/role"
	"github.com/otpki/otpki/internal/services/auth/user"
	"github.com/otpki/otpki/pkg/cache"
	authsdk "github.com/otpki/otpki/pkg/sdk/auth"
	"github.com/zitadel/oidc/v4/pkg/client/rp"
	"github.com/zitadel/oidc/v4/pkg/oidc"
)

// use HTTP handlers instead of gRPC handlers for OIDC
// this is because OIDC is a web protocol and uses HTTP redirects
// this is also because OIDC libraries provide an existing handler that needs to be registered to a raw HTTP server

type oidcHandlers struct {
	providerStore     oidcprovider.Store
	userStore         user.Store
	groupStore        group.Store
	roleStore         role.Store
	relyingPartyCache *relyingPartyCache
	sessionStore      *cache.SlidingStore[*authsdk.UserPrincipal]
	logger            log.Logger
}

func newOIDCHandlers(
	providerStore oidcprovider.Store,
	userStore user.Store,
	groupStore group.Store,
	roleStore role.Store,
	sessionStore *cache.SlidingStore[*authsdk.UserPrincipal],
	rpStore *cache.InMemory[string, rp.RelyingParty],
	rpTTL time.Duration,
	logger log.Logger,
	transport http.RoundTripper,
) *oidcHandlers {
	return &oidcHandlers{
		providerStore:     providerStore,
		userStore:         userStore,
		groupStore:        groupStore,
		roleStore:         roleStore,
		relyingPartyCache: newRelyingPartyCache(providerStore, rpStore, rpTTL, transport),
		sessionStore:      sessionStore,
		logger:            logger,
	}
}

func (a *oidcHandlers) HandleBeginLogin(w http.ResponseWriter, r *http.Request) {
	providerName := r.PathValue("providerName")

	redirectURI := r.URL.Query().Get("redirect_uri")
	target, ok := loginOrigin(r, redirectURI)
	if !ok {
		a.logger.Warn().Str("redirect_uri", r.URL.Query().Get("redirect_uri")).Msg("missing or invalid redirect_uri")
		authError(w, r, "", "invalid_request", "")
		return
	}
	returnTo := r.URL.Query().Get("returnTo")
	if returnTo == "" {
		returnTo = target.prefix + "/"
	}
	returnTo = safeLoginReturnPath(returnTo)

	// we need someone with permissions to fetch these so we can login
	ctx := authsdk.OverrideUserPrincipal(r.Context(), oidcServicePrincipal)
	provider, err := a.providerStore.GetOIDCProviderByName(ctx, providerName)
	if err != nil {
		a.logger.Err(err).Msg("provider not found")
		authError(w, r, target.origin, "provider_not_found", returnTo)
		return
	}

	relyingParty, err := a.relyingPartyCache.GetByProvider(ctx, provider)
	if err != nil {
		a.logger.Err(err).Msg("failed to get relying party")
		authError(w, r, target.origin, "auth_failed", returnTo)
		return
	}

	// the login state travels inside the OIDC state param itself, sealed with
	// the shared session secret, so the callback can be served by any
	// instance, round-robin load balancing included
	loginState, err := newSealedLoginState(&authsdk.LoginState{
		ProviderID:  provider.GetIdUUID(),
		ReturnTo:    returnTo,
		RedirectURI: target.redirectURI,
		Origin:      target.origin,
	})
	if err != nil {
		a.logger.Err(err).Msg("failed to create login session")
		authError(w, r, target.origin, "auth_failed", returnTo)
		return
	}
	loginState.IssuerURL = provider.IssuerUrl
	loginState.ClientID = provider.ClientId
	stateParam, err := sealLoginState(loginState)
	if err != nil {
		a.logger.Err(err).Msg("failed to seal login session")
		authError(w, r, target.origin, "auth_failed", returnTo)
		return
	}

	rp.AuthURLHandler(func() string { return stateParam }, relyingParty,
		rp.WithURLParam("redirect_uri", target.redirectURI))(w, r)
}

func (a *oidcHandlers) HandleCallback(w http.ResponseWriter, r *http.Request) {
	stateParam := r.URL.Query().Get("state")
	if stateParam == "" {
		a.logger.Warn().Msg("missing state")
		authError(w, r, "", "invalid_request", "")
		return
	}

	// we need someone with permissions to fetch these so we can login
	ctx := authsdk.OverrideUserPrincipal(r.Context(), oidcServicePrincipal)

	// the login state travels in the sealed state param so any instance can
	// complete the flow
	loginSession, err := openLoginState(stateParam)
	if err != nil {
		// the state is invalid or expired so there is no stored origin to
		// return to. land on the login page so the failure is actionable
		a.logger.Warn().Ctx(ctx).Err(err).Msg("login session expired, redirecting to login")
		authError(w, r, "", "session_expired", "")
		return
	}

	// Validate the optional RFC 9207 response issuer against the login state.
	if issuers := r.URL.Query()["iss"]; len(issuers) > 1 || (len(issuers) == 1 && issuers[0] != loginSession.IssuerURL) {
		authError(w, r, "", "invalid_issuer", "")
		return
	}
	returnTo := safeLoginReturnPath(loginSession.ReturnTo)

	// get the provider
	provider, err := a.providerStore.GetOIDCProvider(ctx, loginSession.ProviderID)
	if err != nil {
		a.logger.Err(err).Ctx(ctx).Msg("failed to get provider")
		authError(w, r, loginSession.Origin, "auth_failed", returnTo)
		return
	}

	// do not finish a login against a different issuer/client after a provider
	// was edited while the browser was at the IdP. Scope alone cannot detect it.
	if loginSession.IssuerURL != provider.IssuerUrl || loginSession.ClientID != provider.ClientId {
		authError(w, r, loginSession.Origin, "provider_changed", returnTo)
		return
	}

	// get the relying party
	relyingParty, err := a.relyingPartyCache.GetByProvider(ctx, provider)
	if err != nil {
		a.logger.Err(err).Ctx(ctx).Msg("failed to get relying party")
		authError(w, r, loginSession.Origin, "auth_failed", returnTo)
		return
	}

	// if the login cookies expired, restart the login flow
	var stateErr, pkceErr error
	_, stateErr = r.Cookie("state")
	if relyingParty.IsPKCE() {
		_, pkceErr = r.Cookie("pkce")
	}
	if stateErr != nil || pkceErr != nil {
		// restart on the stored origin and re-supply the params the login
		// endpoint requires
		a.logger.Warn().Ctx(ctx).Msg("login cookie expired, restarting login flow")
		restart := loginSession.Origin + "/auth/login/" + url.PathEscape(provider.Name) +
			"?returnTo=" + url.QueryEscape(returnTo) +
			"&redirect_uri=" + url.QueryEscape(loginSession.RedirectURI)
		http.Redirect(w, r, restart, http.StatusFound)
		return
	}

	// the token exchange must send the same redirect_uri that was used on the
	// authorization request. reuse the value stored at login. sessions from
	// before it was recorded fall back to the configured provider value
	redirectURL := loginSession.RedirectURI
	if redirectURL == "" {
		redirectURL = provider.RedirectUrl
	}
	handler := rp.CodeExchangeHandler(
		rp.UserinfoCallback(func(
			w http.ResponseWriter,
			r *http.Request,
			tokens *oidc.Tokens[*oidc.IDTokenClaims],
			state string,
			_ rp.RelyingParty,
			info *tokenClaims,
		) {
			cbCtx := authsdk.OverrideUserPrincipal(r.Context(), oidcServicePrincipal)
			if state != stateParam {
				a.logger.Warn().Ctx(cbCtx).Msg("invalid state")
				authError(w, r, loginSession.Origin, "auth_failed", returnTo)
				return
			}

			principal, err := getUserPrincipalFromClaims(cbCtx, tokens, info, provider, a.userStore, a.groupStore, a.roleStore)
			if err != nil {
				a.logger.Err(err).Ctx(cbCtx).Msg("failed to authenticate")
				authError(w, r, loginSession.Origin, "auth_failed", returnTo)
				return
			}
			if principal.OIDCIdentity != nil {
				// carry the login origin forward so logout redirects can return
				// to the same entrypoint
				principal.OIDCIdentity.Origin = loginSession.Origin
			}

			// the session cookie carries only the sealed refresh token so any
			// instance can rebuild the session with a refresh grant; the
			// local store is a cache
			session := &sessionPayload{
				ProviderID:   provider.GetIdUUID(),
				RefreshToken: tokens.RefreshToken,
				Origin:       loginSession.Origin,
				IssuedAt:     time.Now(),
			}
			// providers that never issue refresh tokens keep the access/id
			// tokens in the cookie so the introspection path can verify them
			if tokens.RefreshToken == "" {
				session.AccessToken = tokens.AccessToken
				session.IDToken = tokens.IDToken
			}
			payload, err := sealSessionPayload(session)
			if err != nil {
				a.logger.Err(err).Msg("failed to create session")
				authError(w, r, loginSession.Origin, "auth_failed", returnTo)
				return
			}
			// the session is cached under the issued payload so a hit on
			// the same cookie set skips all cryptography. oversized payloads
			// split across numbered chunk cookies
			sessionCookies, err := writeSessionCookies(r, payload)
			if err != nil {
				a.logger.Err(err).Ctx(cbCtx).Msg("failed to set cookie")
				authError(w, r, loginSession.Origin, "auth_failed", returnTo)
				return
			}
			if err := a.sessionStore.PutWithKey(cbCtx, sessionFingerprint(payload), principal, provider.SessionMaxInactive.AsDuration(), provider.SessionMaxLength.AsDuration()); err != nil {
				a.logger.Err(err).Msg("failed to cache session")
				authError(w, r, loginSession.Origin, "auth_failed", returnTo)
				return
			}
			for _, c := range sessionCookies {
				http.SetCookie(w, c)
			}
			http.Redirect(w, r, returnTo, http.StatusFound)
		}),
		relyingParty,
		rp.WithURLParam("redirect_uri", redirectURL),
	)

	handler(w, r)
}

func (a *oidcHandlers) HandleLogout(w http.ResponseWriter, r *http.Request) {
	// context used for logging
	loggingCtx := r.Context()
	// create a separate context for API calls
	// since we will be removing the user credentials during this process
	// we need to still give them access to get providers and such so they can
	// end the OIDC session as well
	logoutCtx := authsdk.OverrideUserPrincipal(r.Context(), oidcServicePrincipal)
	cookieValue, err := readSessionPayload(r)
	if err != nil {
		a.logger.Err(err).Ctx(loggingCtx).Msg("failed to get session id")
		authError(w, r, "", "not_authenticated", "")
		return
	}

	// the cookie itself carries the refresh token so logout works even when
	// this instance never saw the session
	payload, err := openSessionPayload(cookieValue)
	if err != nil {
		a.logger.Err(err).Ctx(loggingCtx).Msg("failed to decode session cookie")
		authError(w, r, "", "not_authenticated", "")
		return
	}
	for _, c := range deleteSessionCookies() {
		http.SetCookie(w, c)
	}
	_ = a.sessionStore.Delete(logoutCtx, sessionFingerprint(cookieValue))

	if payload.ProviderID == uuid.Nil {
		// local session, just delete it
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}
	// the public origin the user logged in from, recorded at callback
	origin := payload.Origin

	provider, err := a.providerStore.GetOIDCProvider(logoutCtx, payload.ProviderID)
	if err != nil {
		// could not appropriately fetch provider, redirect to home
		a.logger.Err(err).Ctx(loggingCtx).Msg("failed to fetch oidc provider on logout")
		http.Redirect(w, r, origin+"/", http.StatusFound)
		return
	}
	relyingParty, err := a.relyingPartyCache.GetByProvider(logoutCtx, provider)
	if err != nil {
		// could not appropriately fetch relying party, redirect to post logout url
		a.logger.Err(err).Ctx(loggingCtx).Msg("failed to get relying party on logout")
		http.Redirect(w, r, resolveURL(provider.PostLogoutUrl, origin), http.StatusFound)
		return
	}

	// the post-logout redirect returns to the entrypoint the user logged in
	// from, recorded on the session
	postLogoutURL := resolveURL(provider.PostLogoutUrl, origin)

	// the cookie no longer carries an id token; mint one from the refresh
	// token so end_session gets an id_token_hint and the provider can end
	// the session without a confirmation page. a dead refresh token still
	// proceeds to end_session with no hint
	idToken := payload.IDToken
	if idToken == "" && payload.RefreshToken != "" {
		if refreshed, rerr := rp.RefreshTokens[*oidc.IDTokenClaims](logoutCtx, relyingParty, payload.RefreshToken, "", ""); rerr == nil {
			idToken = refreshed.IDToken
		}
	}
	u, err := rp.EndSession(logoutCtx, relyingParty, idToken, postLogoutURL, "", "", oidc.Locales{})
	if err != nil {
		// could not appropriately end session, redirect to post logout url
		a.logger.Err(err).Ctx(loggingCtx).Msg("failed to end session with oidc provider")
		http.Redirect(w, r, resolveURL(provider.PostLogoutUrl, origin), http.StatusFound)
		return
	}

	http.Redirect(w, r, u.String(), http.StatusFound)
}

// loginTarget is what the login flow needs out of a validated redirect_uri
type loginTarget struct {
	redirectURI string // the uri verbatim, sent on the auth request and reused for the token exchange
	origin      string // scheme://host plus any path prefix, the public entrypoint
	prefix      string // the path prefix alone, for same-host relative redirects
}

// loginOrigin validates the client-supplied redirect_uri. it must be absolute
// http(s), end in /auth/callback, and name the same host this request
// arrived on. anything else could exfiltrate the authorization code. the
// returned target keeps any path prefix the uri carries (like /es in split
// deployments) so callback and logout redirects can return to the same
// entrypoint
func loginOrigin(r *http.Request, raw string) (loginTarget, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || u.RawPath != "" || (u.Scheme != "http" && u.Scheme != "https") {
		return loginTarget{}, false
	}
	const callbackPath = "/auth/callback"
	if !strings.HasSuffix(u.Path, callbackPath) {
		return loginTarget{}, false
	}
	reqHost, reqPort := r.Host, ""
	if h, p, err := net.SplitHostPort(r.Host); err == nil {
		reqHost, reqPort = h, p
	}
	if !strings.EqualFold(u.Hostname(), reqHost) || u.Port() != reqPort {
		return loginTarget{}, false
	}
	prefix := strings.TrimSuffix(u.Path, callbackPath)
	return loginTarget{
		redirectURI: raw,
		origin:      u.Scheme + "://" + u.Host + prefix,
		prefix:      prefix,
	}, true
}

// safeLoginReturnPath keeps return destinations local, including in browsers
// that interpret backslashes as slashes or strip ASCII control characters.
func safeLoginReturnPath(raw string) string {
	target := "/" + strings.TrimLeft(raw, "/")
	u, err := url.Parse(target)
	if err != nil || u.Host != "" || u.IsAbs() || strings.HasPrefix(u.Path, "//") || strings.Contains(u.Path, "\\") {
		return "/"
	}
	for _, char := range u.Path {
		if char < 0x20 || char == 0x7f {
			return "/"
		}
	}
	return target
}

// authError lands the user on the SPA login page with a coarse error code
// instead of a bare text response. when the flow recorded the entrypoint it
// started from, the page loads there so a retry stays on the same service.
// error codes stay coarse on purpose since details are already logged
func authError(w http.ResponseWriter, r *http.Request, origin, code, returnTo string) {
	login := "/ui/login?error=" + url.QueryEscape(code)
	if returnTo != "" {
		login += "&returnTo=" + url.QueryEscape(returnTo)
	}
	if origin != "" {
		login = origin + login
	}
	http.Redirect(w, r, login, http.StatusFound) // #nosec G710 -- Origin comes from same-host loginOrigin validation, sealed login state, or configured management endpoints; query values are escaped.
}

// resolveURL joins a configured url path onto a session origin. an already
// absolute configured value is used as-is
func resolveURL(configured, origin string) string {
	cfg, err := url.Parse(configured)
	if configured == "" || err != nil || cfg.Host != "" {
		return configured
	}
	u, err := url.Parse(origin + "/" + strings.TrimPrefix(cfg.Path, "/"))
	if err != nil {
		return configured
	}
	u.RawQuery = cfg.RawQuery
	return u.String()
}
