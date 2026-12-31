package auth

import (
	"context"
	"net/http"
	"slices"

	"github.com/otpki/iogo/crypto/x509"
	"github.com/otpki/otpki-pkg/log"
	"github.com/otpki/otpki/internal/database"
	approvalProfileDep "github.com/otpki/otpki/internal/services/auth/approvalprofile/dep"
	"github.com/otpki/otpki/internal/services/auth/authenticators"
	"github.com/otpki/otpki/internal/services/auth/bootstrap"
	clientcertDep "github.com/otpki/otpki/internal/services/auth/clientcert/dep"
	"github.com/otpki/otpki/internal/services/auth/group"
	groupDep "github.com/otpki/otpki/internal/services/auth/group/dep"
	"github.com/otpki/otpki/internal/services/auth/oidcprovider"
	oidcDep "github.com/otpki/otpki/internal/services/auth/oidcprovider/dep"
	resourceDep "github.com/otpki/otpki/internal/services/auth/resource/dep"
	"github.com/otpki/otpki/internal/services/auth/role"
	roleDep "github.com/otpki/otpki/internal/services/auth/role/dep"
	"github.com/otpki/otpki/internal/services/auth/user"
	userDep "github.com/otpki/otpki/internal/services/auth/user/dep"
	workItemDep "github.com/otpki/otpki/internal/services/auth/workitem/dep"
	apiHTTP "github.com/otpki/otpki/pkg/api/http"
	reg "github.com/otpki/otpki/pkg/api/serviceregistry"
	"github.com/otpki/otpki/pkg/cache"
	"github.com/otpki/otpki/pkg/config"
	"github.com/otpki/otpki/pkg/dependency"
	authsdk "github.com/otpki/otpki/pkg/sdk/auth"
	"github.com/otpki/otpki/pkg/spfy/anchor"
	"github.com/samber/do/v2"
	"github.com/zitadel/oidc/v4/pkg/client/rp"
)

// both local and RPC have this
var common = do.Package(
	do.Lazy(newSessionStore),
	do.Lazy(newTokenInMemoryCache),
	do.Lazy(newRPInMemoryCache),
	do.Lazy(newComponents),
)

var Local = do.Package(
	common,
	do.Lazy(newLocalSentinel), // keep track of caller's intent
	approvalProfileDep.Local,
	clientcertDep.Local,
	groupDep.Local,
	oidcDep.Local,
	resourceDep.Local,
	roleDep.Local,
	userDep.Local,
	workItemDep.Local,
	bootstrapAuth, // any time we have a local DB, make sure that we ensure env auth is up to date
)

var Service = do.Package(
	do.Lazy(newServiceConfig),
)

// keep track of the caller's intent
type sentinel string

func newLocalSentinel(_ do.Injector) (sentinel, error) {
	return "local", nil
}

type sessionStore struct {
	*cache.SlidingStore[*authsdk.UserPrincipal]
}
type tokenCache struct {
	*cache.SlidingStore[*authsdk.UserPrincipal]
}

func newSessionStore(i do.Injector) (*sessionStore, error) {
	// the browser cookie itself is a sealed credential carrying the provider
	// tokens so any instance can rebuild a session it has never seen. this
	// only caches the rebuild. the session binding selects the backend: the
	// default local store keeps sessions per-process, a shared store shares
	// rebuilds across replicas. a non-positive ttl rebuilds from the cookie
	// on every request.
	conf := do.MustInvoke[config.Config](i)
	if conf.StateStores.Session.TTL <= 0 {
		return &sessionStore{cache.NewSlidingDisabled(anchor.JSONCodec[*authsdk.UserPrincipal]{})}, nil
	}
	backend := dependency.CacheStoreBackend(i, conf, conf.StateStores.Session)
	return &sessionStore{cache.NewSliding(backend, anchor.JSONCodec[*authsdk.UserPrincipal]{})}, nil
}

func newTokenInMemoryCache(i do.Injector) (*tokenCache, error) {
	// caches provider token introspection on the backend named by the token
	// binding. local by default, so each instance introspects once per
	// token. a shared store shares introspections across replicas. a
	// non-positive ttl introspects on every request.
	conf := do.MustInvoke[config.Config](i)
	if conf.StateStores.Token.TTL <= 0 {
		return &tokenCache{cache.NewSlidingDisabled(anchor.JSONCodec[*authsdk.UserPrincipal]{})}, nil
	}
	backend := dependency.CacheStoreBackend(i, conf, conf.StateStores.Token)
	return &tokenCache{cache.NewSliding(backend, anchor.JSONCodec[*authsdk.UserPrincipal]{})}, nil
}

func newRPInMemoryCache(_ do.Injector) (*cache.InMemory[string, rp.RelyingParty], error) {
	// must be in memory since it references an internal struct that is not serializable
	return cache.NewInMemoryMap[string, rp.RelyingParty](), nil
}

func newComponents(i do.Injector) (*authsdk.Components, error) {
	conf := do.MustInvoke[config.Config](i)

	userStore := do.MustInvoke[user.Store](i)
	groupStore := do.MustInvoke[group.Store](i)
	roleStore := do.MustInvoke[role.Store](i)
	providerStore := do.MustInvoke[oidcprovider.Store](i)
	sessionStore := do.MustInvoke[*sessionStore](i)
	tokenCache := do.MustInvoke[*tokenCache](i)

	verifyLeaf := func(ctx context.Context, leaf *x509.Certificate) error {
		db, err := do.Invoke[database.Querier](i)
		if err != nil {
			return err
		}
		return clientCertificateVerifier(db, conf.TenantPolicy().Required)(ctx, leaf)
	}
	return authenticators.NewComponents(do.MustInvoke[http.RoundTripper](i), conf, userStore, groupStore, roleStore, providerStore, sessionStore.SlidingStore, tokenCache.SlidingStore, do.MustInvoke[log.Logger](i), verifyLeaf), nil
}

func clientCertificateVerifier(db database.Querier, requireScope bool) func(context.Context, *x509.Certificate) error {
	_ = requireScope // Only Enterprise supports installation-scoped verification.
	return func(ctx context.Context, leaf *x509.Certificate) error {
		if leaf.IsCA || !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) {
			return authsdk.ErrUnauthenticated
		}
		issuers, err := db.SelectClientCertIssuerList(ctx)
		if err != nil {
			return err
		}
		roots := x509.NewCertPool()
		for _, issuer := range issuers {
			if cert, err := x509.ParseCertificate(issuer.Certificate); err == nil {
				roots.AddCert(cert)
			}
		}
		_, err = leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
		return err
	}
}

func bootstrapAuth(i do.Injector) {
	logger := do.MustInvoke[log.Logger](i)
	providerStore := do.MustInvoke[oidcprovider.Store](i)
	roleStore := do.MustInvoke[role.Store](i)
	conf := do.MustInvoke[config.Config](i)
	ctx := do.MustInvoke[context.Context](i)

	err := bootstrap.DefaultProvider(authsdk.OverrideUserPrincipal(ctx, bootstrap.ServicePrincipal), logger, providerStore, conf)
	if err != nil {
		logger.Err(err).Msg("Failed to bootstrap default OIDC provider")
		panic(err)
	}
	err = bootstrap.DefaultRole(authsdk.OverrideUserPrincipal(ctx, bootstrap.ServicePrincipal), logger, roleStore, conf)
	if err != nil {
		logger.Err(err).Msg("Failed to bootstrap default role")
		panic(err)
	}
	err = bootstrap.ServicePrincipalRoles(authsdk.OverrideUserPrincipal(ctx, bootstrap.ServicePrincipal), logger, roleStore, conf)
	if err != nil {
		logger.Err(err).Msg("Failed to bootstrap service principal roles")
		panic(err)
	}
}

func newServiceConfig(i do.Injector) ([]*reg.ServiceConfig, error) {
	s := do.MustInvoke[sentinel](i)
	scopes := make([]*do.Scope, 0, 8) // constant 8 is the max num of services, not a hard cap
	switch s {
	case "local":
		scopes = append(scopes,
			i.Scope("clientcertAPIScope", clientcertDep.API),
			i.Scope("resourceAPIScope", resourceDep.API),
		)
		fallthrough
	case "rpc":
		scopes = append(scopes,
			i.Scope("approvalProfileAPIScope", approvalProfileDep.API),
			i.Scope("groupAPIScope", groupDep.API),
			i.Scope("oidcProviderAPIScope", oidcDep.API),
			i.Scope("roleAPIScope", roleDep.API),
			i.Scope("userAPIScope", userDep.API),
			i.Scope("workItemAPIScope", workItemDep.API),
		)
	}
	configs := make([]*reg.ServiceConfig, len(scopes))
	for j, scope := range scopes {
		configs[j] = do.MustInvoke[*reg.ServiceConfig](scope)
	}
	return configs, nil
}

func Attach(i do.Injector, server *apiHTTP.Server) (*apiHTTP.Server, error) {
	conf := do.MustInvoke[config.Config](i)
	if !conf.Auth.Enabled {
		return server, nil
	}

	logger := do.MustInvoke[log.Logger](i)
	router := do.MustInvoke[*http.ServeMux](i)
	providerStore := do.MustInvoke[oidcprovider.Store](i)
	userStore := do.MustInvoke[user.Store](i)
	groupStore := do.MustInvoke[group.Store](i)
	roleStore := do.MustInvoke[role.Store](i)
	sessionStore := do.MustInvoke[*sessionStore](i)
	rpStore := do.MustInvoke[*cache.InMemory[string, rp.RelyingParty]](i)

	authenticators.RegisterOIDCRoutes(router, conf, providerStore, userStore, groupStore, roleStore, sessionStore.SlidingStore, rpStore, logger, do.MustInvoke[http.RoundTripper](i))
	return server, nil
}
