package dep

import (
	"github.com/otpki/otpki/internal/services/issuance/version"
	"github.com/otpki/otpki/internal/services/issuance/version/api"
	"github.com/otpki/otpki/internal/services/issuance/version/local"
	"github.com/samber/do/v2"

	"buf.build/go/protovalidate"
	"github.com/otpki/otpki-pkg/log"
	versionPBConnect "github.com/otpki/otpki/gen/otpki/public/version/v1/versionv1connect"

	"github.com/otpki/otpki/pkg/api/interceptors"
	reg "github.com/otpki/otpki/pkg/api/serviceregistry"
	authsdk "github.com/otpki/otpki/pkg/sdk/auth"
)

var Local = do.Package(
	do.Lazy(newLocalService),
)

var API = do.Package(
	do.Lazy(newAPIService),
	do.Lazy(newServiceConfig),
)

func newLocalService(_ do.Injector) (version.Service, error) {
	return local.NewService(), nil
}

func newAPIService(i do.Injector) (versionPBConnect.VersionServiceHandler, error) {
	service := do.MustInvoke[version.Service](i)
	return api.NewServiceHandler(service), nil
}

func newServiceConfig(i do.Injector) (*reg.ServiceConfig, error) {
	logger := do.MustInvoke[log.Logger](i)
	validator := do.MustInvoke[protovalidate.Validator](i)
	apiServer := do.MustInvoke[versionPBConnect.VersionServiceHandler](i)
	return reg.NewService(versionPBConnect.VersionServiceName, versionPBConnect.RegisterVersionServiceHandler, apiServer,
		interceptors.TraceInterceptor(),
		interceptors.ErrorInterceptor(),
		interceptors.ValidateInterceptor(validator, nil),
		interceptors.ReadOnlyFieldInterceptor(),
		interceptors.ConnectInterceptor(&authsdk.Components{AuthEnabled: false}, logger, "IS"),
	), nil
}
