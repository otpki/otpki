package dep

import (
	"buf.build/go/protovalidate"
	"github.com/otpki/otpki-pkg/log"
	resourcePBConnect "github.com/otpki/otpki/gen/otpki/public/auth/resource/v1/resourcev1connect"
	"github.com/otpki/otpki/internal/services/auth/resource"
	"github.com/otpki/otpki/internal/services/auth/resource/api"
	"github.com/otpki/otpki/internal/services/auth/resource/local"
	"github.com/otpki/otpki/pkg/api/interceptors"
	reg "github.com/otpki/otpki/pkg/api/serviceregistry"
	authsdk "github.com/otpki/otpki/pkg/sdk/auth"
	compiletime "github.com/otpki/otpki/pkg/sdk/plugin"
	"github.com/samber/do/v2"
)

var Local = do.Package(
	do.Lazy(newLocalStore),
)

var API = do.Package(
	do.Lazy(newAPIService),
	do.Lazy(newServiceConfig),
)

func newLocalStore(i do.Injector) (resource.Store, error) {
	return local.NewStore(do.MustInvoke[*compiletime.Registry](i))
}

func newAPIService(i do.Injector) (resourcePBConnect.ResourceServiceHandler, error) {
	return api.NewServiceHandler(do.MustInvoke[resource.Store](i)), nil
}

func newServiceConfig(i do.Injector) (*reg.ServiceConfig, error) {
	logger := do.MustInvoke[log.Logger](i)
	validator := do.MustInvoke[protovalidate.Validator](i)
	authComponents := do.MustInvoke[*authsdk.Components](i)
	apiServer := do.MustInvoke[resourcePBConnect.ResourceServiceHandler](i)

	return reg.NewService(resourcePBConnect.ResourceServiceName, resourcePBConnect.RegisterResourceServiceHandler, apiServer,
		interceptors.TraceInterceptor(),
		interceptors.ErrorInterceptor(),
		interceptors.ValidateInterceptor(validator, nil),
		interceptors.ReadOnlyFieldInterceptor(),
		interceptors.ConnectInterceptor(authComponents, logger, "AUTH"),
	), nil
}
