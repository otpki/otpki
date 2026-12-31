package dep

import (
	"buf.build/go/protovalidate"
	"github.com/otpki/otpki-pkg/log"

	"github.com/otpki/otpki/gen/otpki/public/validation/certificate/v1/certificatev1connect"
	"github.com/otpki/otpki/internal/services/issuance/certificateauthority"
	"github.com/otpki/otpki/internal/services/validation/certificate/api"
	certificateVS "github.com/otpki/otpki/internal/services/validation/certificate/local"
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

func newLocalService(i do.Injector) (*certificateVS.CacheService, error) {
	logger := do.MustInvoke[log.Logger](i)
	caStore := do.MustInvoke[certificateauthority.Store](i)
	if wrapper, ok := caStore.(authsdk.WrapperGetter); ok {
		if unwrapped, ok := wrapper.GetUnderlying().(certificateauthority.Store); ok {
			caStore = unwrapped
		}
	}
	conf := do.MustInvoke[config.Config](i)
	cache := do.MustInvokeNamed[anchor.Store[[]byte]](i, conf.StateStores.Validation.Config)
	return certificateVS.NewCacheService(caStore, logger, cache, conf.App.Keyspace, conf.StateStores.Validation.TTL), nil
}

func newAPIService(i do.Injector) (certificatev1connect.CertificateServiceHandler, error) {
	c := do.MustInvoke[*certificateVS.CacheService](i)
	return api.NewServiceHandler(c), nil
}

func newServiceConfig(i do.Injector) (*reg.ServiceConfig, error) {
	logger := do.MustInvoke[log.Logger](i)
	validator := do.MustInvoke[protovalidate.Validator](i)
	authComponents := do.MustInvoke[*authsdk.Components](i)
	apiServer := do.MustInvoke[certificatev1connect.CertificateServiceHandler](i)

	return reg.NewService(certificatev1connect.CertificateServiceName, certificatev1connect.RegisterCertificateServiceHandler, apiServer,
		interceptors.TraceInterceptor(),
		interceptors.ErrorInterceptor(),
		interceptors.ValidateInterceptor(validator, nil),
		interceptors.ReadOnlyFieldInterceptor(),
		interceptors.ConnectInterceptor(authComponents, logger, "VS"),
	), nil
}
