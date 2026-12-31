package dep

import (
	"buf.build/go/protovalidate"
	"github.com/otpki/otpki-pkg/log"
	oidcPBConnect "github.com/otpki/otpki/gen/otpki/public/auth/oidc_provider/v1/oidc_providerv1connect"
	"github.com/otpki/otpki/internal/database"
	"github.com/otpki/otpki/internal/services/auth/oidcprovider"
	"github.com/otpki/otpki/internal/services/auth/oidcprovider/api"
	"github.com/otpki/otpki/internal/services/auth/oidcprovider/local"
	"github.com/otpki/otpki/pkg/api/interceptors"
	reg "github.com/otpki/otpki/pkg/api/serviceregistry"
	"github.com/otpki/otpki/pkg/config"
	authsdk "github.com/otpki/otpki/pkg/sdk/auth"
	"github.com/samber/do/v2"
)

var Local = do.Package(
	do.Lazy(newLocalStore),
)

var API = do.Package(
	do.Lazy(newAPIService),
	do.Lazy(newServiceConfig),
)

func newLocalStore(i do.Injector) (oidcprovider.Store, error) {
	db := do.MustInvoke[database.Querier](i)
	conf := do.MustInvoke[config.Config](i)

	store := oidcprovider.Store(local.NewStore(db))
	return oidcprovider.WrapStore(store, conf), nil
}

func newAPIService(i do.Injector) (oidcPBConnect.OIDCProviderServiceHandler, error) {
	store := do.MustInvoke[oidcprovider.Store](i)
	conf := do.MustInvoke[config.Config](i)
	// if the store is auth wrapped and the underlying store is local
	// (wrappers may nest, auth over cache over store)
	if _, ok := authsdk.Unwrap(store).(*local.Store); ok {
		// we can use the privileged API, strip authorization but keep the
		// cache decorator so writes through this handler still invalidate
		return api.NewServiceHandler(authsdk.UnwrapAuth(store), conf), nil
	}
	return api.NewServiceHandlerLimited(store, conf), nil
}

func newServiceConfig(i do.Injector) (*reg.ServiceConfig, error) {
	logger := do.MustInvoke[log.Logger](i)
	validator := do.MustInvoke[protovalidate.Validator](i)
	authComponents := do.MustInvoke[*authsdk.Components](i)
	apiServer := do.MustInvoke[oidcPBConnect.OIDCProviderServiceHandler](i)

	return reg.NewService(oidcPBConnect.OIDCProviderServiceName, oidcPBConnect.RegisterOIDCProviderServiceHandler, apiServer,
		interceptors.TraceInterceptor(),
		interceptors.ErrorInterceptor(),
		interceptors.ValidateInterceptor(validator, nil),
		interceptors.ReadOnlyFieldInterceptor(),
		interceptors.ConnectInterceptor(authComponents, logger, "AUTH"),
	), nil
}
