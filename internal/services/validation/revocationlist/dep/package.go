package dep

import (
	"buf.build/go/protovalidate"
	"github.com/otpki/otpki-pkg/log"
	revocationListPBConnect "github.com/otpki/otpki/gen/otpki/public/validation/revocation_list/v1/revocation_listv1connect"
	"github.com/otpki/otpki/internal/services/issuance/certificateauthority"
	"github.com/otpki/otpki/internal/services/validation/revocationlist/api"
	revocationListVS "github.com/otpki/otpki/internal/services/validation/revocationlist/local"
	"github.com/otpki/otpki/pkg/api/interceptors"
	reg "github.com/otpki/otpki/pkg/api/serviceregistry"
	"github.com/otpki/otpki/pkg/config"
	authsdk "github.com/otpki/otpki/pkg/sdk/auth"
	"github.com/otpki/otpki/pkg/spfy/anchor"
	"github.com/samber/do/v2"
)

var Local = do.Package(
	do.Lazy(newLocalService),
)

var API = do.Package(
	do.Lazy(newAPIService),
	do.Lazy(newServiceConfig),
)

func newLocalService(i do.Injector) (*revocationListVS.CacheService, error) {
	logger := do.MustInvoke[log.Logger](i)
	revListService := do.MustInvoke[certificateauthority.Store](i)
	if wrapper, ok := revListService.(authsdk.WrapperGetter); ok {
		if unwrapped, ok := wrapper.GetUnderlying().(certificateauthority.Store); ok {
			revListService = unwrapped
		}
	}
	conf := do.MustInvoke[config.Config](i)
	cache := do.MustInvokeNamed[anchor.Store[[]byte]](i, conf.StateStores.Validation.Config)
	return revocationListVS.NewCacheService(revListService, logger, cache, conf.App.Keyspace, conf.StateStores.Validation.TTL), nil
}

func newAPIService(i do.Injector) (revocationListPBConnect.RevocationListServiceHandler, error) {
	c := do.MustInvoke[*revocationListVS.CacheService](i)
	return api.NewServiceHandler(c), nil
}

func newServiceConfig(i do.Injector) (*reg.ServiceConfig, error) {
	logger := do.MustInvoke[log.Logger](i)
	validator := do.MustInvoke[protovalidate.Validator](i)
	authComponents := do.MustInvoke[*authsdk.Components](i)
	apiServer := do.MustInvoke[revocationListPBConnect.RevocationListServiceHandler](i)

	return reg.NewService(revocationListPBConnect.RevocationListServiceName, revocationListPBConnect.RegisterRevocationListServiceHandler, apiServer,
		interceptors.TraceInterceptor(),
		interceptors.ErrorInterceptor(),
		interceptors.ValidateInterceptor(validator, nil),
		interceptors.ReadOnlyFieldInterceptor(),
		interceptors.ConnectInterceptor(authComponents, logger, "VS"),
	), nil
}
