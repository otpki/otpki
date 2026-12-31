package dep

import (
	"buf.build/go/protovalidate"
	"github.com/otpki/otpki-pkg/log"
	metricsPBConnect "github.com/otpki/otpki/gen/otpki/public/issuance/metrics/v1/metricsv1connect"
	"github.com/otpki/otpki/internal/services/issuance/certificate"
	"github.com/otpki/otpki/internal/services/issuance/certificateauthority"
	"github.com/otpki/otpki/internal/services/issuance/metrics/api"
	"github.com/otpki/otpki/pkg/api/interceptors"
	reg "github.com/otpki/otpki/pkg/api/serviceregistry"
	authsdk "github.com/otpki/otpki/pkg/sdk/auth"
	"github.com/samber/do/v2"
)

var API = do.Package(
	do.Lazy(newAPIService),
	do.Lazy(newServiceConfig),
)

func newAPIService(i do.Injector) (metricsPBConnect.MetricsServiceHandler, error) {
	// Metrics aggregates certificates internally. the metrics API does not
	// require callers to hold CERTIFICATE read permission.
	iscStore := authsdk.UnwrapAuth(do.MustInvoke[certificate.Store](i))
	caStore := do.MustInvoke[certificateauthority.Store](i)
	return api.NewServiceHandler(iscStore, caStore), nil
}

func newServiceConfig(i do.Injector) (*reg.ServiceConfig, error) {
	logger := do.MustInvoke[log.Logger](i)
	validator := do.MustInvoke[protovalidate.Validator](i)
	authComponents := do.MustInvoke[*authsdk.Components](i)
	apiServer := do.MustInvoke[metricsPBConnect.MetricsServiceHandler](i)

	return reg.NewService(metricsPBConnect.MetricsServiceName, metricsPBConnect.RegisterMetricsServiceHandler, apiServer,
		interceptors.TraceInterceptor(),
		interceptors.ErrorInterceptor(),
		interceptors.ValidateInterceptor(validator, nil),
		interceptors.ReadOnlyFieldInterceptor(),
		interceptors.ConnectInterceptor(authComponents, logger, "IS"),
	), nil
}
