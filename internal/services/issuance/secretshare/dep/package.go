package dep

import (
	"buf.build/go/protovalidate"
	"github.com/otpki/otpki-pkg/log"
	secretSharePBConnect "github.com/otpki/otpki/gen/otpki/public/issuance/secret_share/v1/secret_sharev1connect"
	"github.com/otpki/otpki/internal/services/issuance/secretshare/api"
	"github.com/otpki/otpki/pkg/api/interceptors"
	reg "github.com/otpki/otpki/pkg/api/serviceregistry"
	authsdk "github.com/otpki/otpki/pkg/sdk/auth"
	"github.com/samber/do/v2"
)

var API = do.Package(
	do.Lazy(newAPIService),
	do.Lazy(newServiceConfig),
)

func newAPIService(_ do.Injector) (secretSharePBConnect.SecretShareServiceHandler, error) {
	return api.NewServiceHandler(), nil
}

func newServiceConfig(i do.Injector) (*reg.ServiceConfig, error) {
	logger := do.MustInvoke[log.Logger](i)
	validator := do.MustInvoke[protovalidate.Validator](i)
	authComponents := do.MustInvoke[*authsdk.Components](i)
	apiServer := do.MustInvoke[secretSharePBConnect.SecretShareServiceHandler](i)

	return reg.NewService(secretSharePBConnect.SecretShareServiceName, secretSharePBConnect.RegisterSecretShareServiceHandler, apiServer,
		interceptors.TraceInterceptor(),
		interceptors.ErrorInterceptor(),
		interceptors.ValidateInterceptor(validator, nil),
		interceptors.ReadOnlyFieldInterceptor(),
		interceptors.ConnectInterceptor(authComponents, logger, "IS"),
	), nil
}
