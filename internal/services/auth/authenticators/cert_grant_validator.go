package authenticators

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect/v2"
	"github.com/otpki/iogo/crypto/x509"
	"github.com/otpki/otpki-pkg/log"
	"github.com/otpki/otpki-pkg/oopsie"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	"github.com/otpki/otpki/internal/services/auth/group"
	"github.com/otpki/otpki/internal/services/auth/oidcprovider"
	"github.com/otpki/otpki/internal/services/auth/role"
	"github.com/otpki/otpki/internal/services/auth/user"
	"github.com/otpki/otpki/pkg/api/tlsclientcert"
	"github.com/otpki/otpki/pkg/cache"
	authsdk "github.com/otpki/otpki/pkg/sdk/auth"
	"github.com/otpki/otpki/pkg/tenancy"
	"github.com/samber/oops"
	"golang.org/x/sync/singleflight"
)

// defaultX509ForwardHeader is the header Keycloak's "rfc9440"
// x509cert-lookup provider reads by default.
const defaultX509ForwardHeader = "Client-Cert"

// certGrantCacheTTL caps how long a certificate-derived principal is cached.
// The token itself may live longer, but re-validation against the provider is
// cheap enough that a short cache mirrors the bearer token behavior.
const certGrantCacheTTL = 5 * time.Minute

// certGrantValidator authenticates requests carrying a client certificate by
// exchanging it for an access token at an OIDC provider's token endpoint
// (resource owner password credentials grant processed by the provider's
// X.509 authenticator, e.g. Keycloak "X509/Validate Username"). The resulting
// token is introspected and the claims drive the user principal, so no local
// credential material is involved.
type certGrantValidator struct {
	providerStore oidcprovider.Store
	userStore     user.Store
	groupStore    group.Store
	roleStore     role.Store
	certHeader    string
	backchannel   *oidcBackchannel
	logger        log.Logger
	verifyLeaf    func(context.Context, *x509.Certificate) error

	// in-memory cache of scoped certificate fingerprint -> session, mirroring the
	// bearer token cache. The certificate must still be presented on every
	// request; the cache only skips re-doing the grant + introspection.
	tokenCache    *cache.SlidingStore[*authsdk.UserPrincipal]
	certToSession sync.Map // map[string]string - cert fingerprint to sessionID
	inflight      singleflight.Group
}

func newCertGrantValidator(
	providerStore oidcprovider.Store,
	userStore user.Store,
	groupStore group.Store,
	roleStore role.Store,
	certHeader string,
	backchannel *oidcBackchannel,
	logger log.Logger,
	tokenCache *cache.SlidingStore[*authsdk.UserPrincipal],
) *certGrantValidator {
	if certHeader == "" {
		certHeader = "X-Client-Certificate" // default fallback
	}
	return &certGrantValidator{
		providerStore: providerStore,
		userStore:     userStore,
		groupStore:    groupStore,
		roleStore:     roleStore,
		certHeader:    certHeader,
		backchannel:   backchannel,
		logger:        logger,
		tokenCache:    tokenCache,
	}
}

func (a *certGrantValidator) ValidateHTTPRequest(_ http.ResponseWriter, r *http.Request) (*authsdk.UserPrincipal, error) {
	return a.validateCertificate(authsdk.OverrideUserPrincipal(r.Context(), certGrantServicePrincipal), r.Header.Get(a.certHeader))
}

func (a *certGrantValidator) ValidateConnectRequest(ctx context.Context) (*authsdk.UserPrincipal, error) {
	info, ok := connect.CallInfoForServerContext(ctx)
	if !ok {
		return nil, errors.New("cannot access headers: no CallInfo for server context")
	}

	return a.validateCertificate(authsdk.OverrideUserPrincipal(ctx, certGrantServicePrincipal), info.RequestHeader().Get(a.certHeader))
}

func (a *certGrantValidator) validateCertificate(ctx context.Context, certHeader string) (*authsdk.UserPrincipal, error) {
	// parse one or more certificates from the forwarded header and use the
	// first certificate as the client identity cert.
	var certs []*x509.Certificate
	var err error
	if certHeader == "" {
		return nil, nil
	}
	certs, err = tlsclientcert.ParseCertificateHeader(certHeader)
	if err != nil {
		if a.logger != nil {
			a.logger.Debug().Ctx(ctx).Err(err).Msg("failed to parse client certificate header")
		}
		return nil, oops.Join(oopsie.In(authsdk.ServiceName).Wrapf(ctx, err, "parsing client certificate"), authsdk.ErrUnauthenticated)
	}
	leaf := certs[0]
	now := time.Now()
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return nil, authsdk.ErrUnauthenticated
	}
	if a.verifyLeaf != nil {
		if err := a.verifyLeaf(ctx, leaf); err != nil {
			return nil, oops.Join(err, authsdk.ErrUnauthenticated)
		}
	}
	fingerprint := tenancy.OrStandalone(ctx).CacheKey(hex.EncodeToString(sum256(leaf.Raw)))

	if principal, ok := a.cacheGet(ctx, fingerprint); ok {
		return principal, nil
	}

	// collapse concurrent grants for the same certificate into one exchange
	result, err, _ := a.inflight.Do(fingerprint, func() (any, error) {
		return a.authenticate(ctx, certs, fingerprint)
	})
	if err != nil {
		return nil, err
	}
	principal, ok := result.(*authsdk.UserPrincipal)
	if !ok || principal == nil {
		return nil, authsdk.ErrUnauthenticated
	}
	return principal, nil
}

// authenticate performs the X.509 direct grant against each provider that has
// it enabled and returns the principal built from the resulting token claims.
// certs is the leaf-first chain parsed from the forwarded header.
func (a *certGrantValidator) authenticate(ctx context.Context, certs []*x509.Certificate, fingerprint string) (*authsdk.UserPrincipal, error) {
	providers, _, err := a.providerStore.GetOIDCProviderList(ctx, nil)
	if err != nil {
		if a.logger != nil {
			a.logger.Debug().Ctx(ctx).Err(err).Msg("failed to list OIDC providers for x509 grant")
		}
		return nil, oops.Join(oopsie.In(authsdk.ServiceName).Wrapf(ctx, err, "listing OIDC providers"), authsdk.ErrUnauthenticated)
	}

	var grantErrs []error
	for _, provider := range providers {
		if !provider.X509DirectGrantEnabled {
			continue
		}
		token, expiresIn, err := a.directGrant(ctx, provider, certs)
		if err != nil {
			grantErrs = append(grantErrs, err)
			if a.logger != nil {
				a.logger.Debug().Ctx(ctx).Err(err).Str("provider_name", provider.Name).Msg("x509 direct grant failed for provider")
			}
			continue // try the next provider
		}
		principal, err := a.principalFromToken(ctx, provider, token)
		if err != nil {
			grantErrs = append(grantErrs, err)
			if a.logger != nil {
				a.logger.Debug().Ctx(ctx).Err(err).Str("provider_name", provider.Name).Msg("x509 token principal resolution failed for provider")
			}
			continue
		}
		a.cacheSet(ctx, fingerprint, principal, grantCacheTTL(expiresIn))
		return principal, nil
	}

	errs := append([]error{
		oopsie.In(authsdk.ServiceName).New(ctx, "client certificate was not accepted by any X.509 OIDC provider"),
	}, grantErrs...)
	return nil, oops.Join(append(errs, authsdk.ErrUnauthenticated)...)
}

// directGrant POSTs a resource owner password credentials grant to the
// provider's token endpoint with the client certificate attached in the
// configured forward header. The provider's X.509 authenticator resolves the
// user from the certificate, so the username/password parameters carry no
// credentials of their own.
func (a *certGrantValidator) directGrant(ctx context.Context, provider *authPB.OIDCProvider, certs []*x509.Certificate) (string, int64, error) {
	endpoint, err := a.backchannel.tokenEndpoint(ctx, provider)
	if err != nil {
		return "", 0, oopsie.In(authsdk.ServiceName).Wrapf(ctx, err, "resolving token endpoint for provider %s", provider.Name)
	}

	form := url.Values{}
	form.Set("grant_type", "password")
	form.Set("client_id", provider.ClientId)
	form.Set("client_secret", provider.ClientSecret)
	form.Set("username", "")
	form.Set("password", "")
	if len(provider.Scopes) > 0 {
		form.Set("scope", strings.Join(provider.Scopes, " "))
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", 0, oopsie.In(authsdk.ServiceName).Wrapf(ctx, err, "building token request for provider %s", provider.Name)
	}
	if provider.BackchannelUrl != "" {
		backchannel, err := url.Parse(provider.BackchannelUrl)
		if err != nil || req.URL.Scheme != backchannel.Scheme || !strings.EqualFold(req.URL.Host, backchannel.Host) {
			return "", 0, errors.New("certificate grant token endpoint must use the configured backchannel origin")
		}
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	// The certificate is forwarded as an RFC 9440 byte sequence
	// (":<base64 DER>:"), matching Keycloak's "rfc9440" x509cert-lookup
	// provider. No URL escaping is applied — base64 is literal inside the
	// colon delimiters, which avoids the '+'/'%20' corruption class entirely.
	forwardHeader := provider.X509CertForwardHeader
	if forwardHeader == "" {
		forwardHeader = defaultX509ForwardHeader
	}
	req.Header.Set(forwardHeader, tlsclientcert.RFC9440CertValue(certs[0]))
	if len(certs) > 1 {
		// RFC 9440 carries issuer-first intermediates in the chain header.
		req.Header.Set(forwardHeader+"-Chain", tlsclientcert.RFC9440ChainValue(certs[1:]))
	}

	client := *a.backchannel.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return "", 0, oopsie.In(authsdk.ServiceName).Wrapf(ctx, err, "exchanging certificate at provider %s", provider.Name)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return "", 0, oopsie.In(authsdk.ServiceName).Errorf(ctx, "provider %s rejected the certificate grant: %s", provider.Name, string(body))
	}

	var tokenResponse struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tokenResponse); err != nil {
		return "", 0, oopsie.In(authsdk.ServiceName).Wrapf(ctx, err, "decoding token response from provider %s", provider.Name)
	}
	if tokenResponse.AccessToken == "" {
		return "", 0, oopsie.In(authsdk.ServiceName).Errorf(ctx, "provider %s returned no access token", provider.Name)
	}
	return tokenResponse.AccessToken, tokenResponse.ExpiresIn, nil
}

func (a *certGrantValidator) principalFromToken(ctx context.Context, provider *authPB.OIDCProvider, token string) (*authsdk.UserPrincipal, error) {
	resourceServer, err := a.backchannel.resourceServer(ctx, provider)
	if err != nil {
		return nil, err
	}
	claims, err := introspectToken(ctx, resourceServer, token)
	if err != nil {
		return nil, err
	}
	return getUserPrincipalFromClaims(ctx, nil, claims, provider, a.userStore, a.groupStore, a.roleStore)
}

func (a *certGrantValidator) cacheGet(ctx context.Context, fingerprint string) (*authsdk.UserPrincipal, bool) {
	sessionID, exists := a.certToSession.Load(fingerprint)
	if !exists {
		return nil, false
	}
	id, ok := sessionID.(string)
	if !ok {
		a.certToSession.Delete(fingerprint)
		return nil, false
	}
	principal, err := a.tokenCache.Get(ctx, id)
	if err != nil {
		a.certToSession.Delete(fingerprint)
		return nil, false
	}
	return principal, true
}

func (a *certGrantValidator) cacheSet(ctx context.Context, fingerprint string, principal *authsdk.UserPrincipal, ttl time.Duration) {
	sessionID, err := a.tokenCache.Put(ctx, principal, ttl, ttl*2)
	if err != nil {
		return
	}
	a.certToSession.Store(fingerprint, sessionID)
}

func grantCacheTTL(expiresIn int64) time.Duration {
	if expiresIn <= 0 {
		return certGrantCacheTTL
	}
	if ttl := time.Duration(expiresIn) * time.Second; ttl < certGrantCacheTTL {
		return ttl
	}
	return certGrantCacheTTL
}

func sum256(b []byte) []byte {
	h := sha256.Sum256(b)
	return h[:]
}
