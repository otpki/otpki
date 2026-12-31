package authenticators

import (
	"context"
	"net/http"

	"github.com/otpki/iogo/crypto/x509"
	"github.com/otpki/otpki-pkg/log"
	"github.com/otpki/otpki/internal/services/auth/group"
	"github.com/otpki/otpki/internal/services/auth/oidcprovider"
	"github.com/otpki/otpki/internal/services/auth/role"
	"github.com/otpki/otpki/internal/services/auth/user"
	"github.com/otpki/otpki/pkg/cache"
	"github.com/otpki/otpki/pkg/config"
	"github.com/otpki/otpki/pkg/sdk/auth"
	"github.com/zitadel/oidc/v4/pkg/client/rp"
)

// NewComponents is only owned by authenticators since it feels wrong to export the internal handlers
// otherwise it would make sense for auth pkg to own it
func NewComponents(
	transport http.RoundTripper,
	config config.Config,
	userStore user.Store,
	groupStore group.Store,
	roleStore role.Store,
	providerStore oidcprovider.Store,
	sessionStore *cache.SlidingStore[*auth.UserPrincipal],
	tokenCache *cache.SlidingStore[*auth.UserPrincipal],
	logger log.Logger,
	verifyLeaf func(context.Context, *x509.Certificate) error,
) *auth.Components {
	if !config.Auth.Enabled {
		return &auth.Components{Authenticators: []auth.Authenticator{}, AuthEnabled: false}
	}

	// initialize all authenticators
	var authenticators []auth.Authenticator

	// shared backchannel for provider discovery/introspection
	backchannel := newOIDCBackchannel(transport, config.StateStores.OIDCBackchannel.TTL)

	initCookieSecrets(config, logger)

	// client certificate authenticator. the forwarded certificate is
	// exchanged for a user token at an OIDC provider's token endpoint
	// (X.509 direct grant); the resulting principal is cached by certificate
	// fingerprint while the header is supplied on every request
	certGrantAuth := newCertGrantValidator(
		providerStore,
		userStore,
		groupStore,
		roleStore,
		config.Auth.ClientCertificateHeader,
		backchannel,
		logger,
		tokenCache,
	)
	certGrantAuth.verifyLeaf = verifyLeaf
	authenticators = append(authenticators, certGrantAuth)

	// OIDC authenticators
	// cookie/session validator. sessions are local to the instance, the
	// sealed cookie itself carries enough for any instance to rebuild one
	oidcCookieAuth := newSessionValidator(sessionStore, providerStore, userStore, groupStore, roleStore, backchannel, logger)
	authenticators = append(authenticators, oidcCookieAuth)

	// Bearer token validator. the token cache TTL is configurable per state
	// store. a non-positive value pairs with the disabled store so nothing
	// is cached at all
	bValidator := newBearerValidator(
		providerStore,
		userStore,
		groupStore,
		roleStore,
		backchannel,
		tokenCache,
		config.StateStores.Token.TTL,
	)
	authenticators = append(authenticators, bValidator)

	return &auth.Components{Authenticators: authenticators, AuthEnabled: true}
}

func RegisterOIDCRoutes(
	router *http.ServeMux,
	config config.Config,
	providerStore oidcprovider.Store,
	userStore user.Store,
	groupStore group.Store,
	roleStore role.Store,
	sessionStore *cache.SlidingStore[*auth.UserPrincipal],
	rpStore *cache.InMemory[string, rp.RelyingParty],
	logger log.Logger,
	transport http.RoundTripper,
) {
	if !config.Auth.Enabled {
		return
	}

	initCookieSecrets(config, logger)

	// register OIDC routes with handlers
	oidcHandle := newOIDCHandlers(
		providerStore,
		userStore,
		groupStore,
		roleStore,
		sessionStore,
		rpStore,
		config.StateStores.RelyingParty.TTL,
		logger,
		transport,
	)
	router.HandleFunc("GET /auth/login/{providerName}", oidcHandle.HandleBeginLogin)
	router.HandleFunc("GET /auth/callback", oidcHandle.HandleCallback)
	router.HandleFunc("POST /auth/logout", oidcHandle.HandleLogout)
	router.HandleFunc("GET /auth/logout", oidcHandle.HandleLogout)
}
