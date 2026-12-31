package dep

import (
	"buf.build/go/protovalidate"
	"github.com/otpki/otpki-pkg/log"
	taskLogPBConnect "github.com/otpki/otpki/gen/otpki/public/issuance/task_log/v1/task_logv1connect"
	"github.com/otpki/otpki/internal/database"
	"github.com/otpki/otpki/internal/services/issuance/tasklog"
	"github.com/otpki/otpki/internal/services/issuance/tasklog/api"
	"github.com/otpki/otpki/internal/services/issuance/tasklog/local"
	"github.com/otpki/otpki/pkg/api/interceptors"
	reg "github.com/otpki/otpki/pkg/api/serviceregistry"
	"github.com/otpki/otpki/pkg/config"
	authsdk "github.com/otpki/otpki/pkg/sdk/auth"
	"github.com/samber/do/v2"
)

var Local = do.Package(
	do.Lazy(newLocalService),
)

var API = do.Package(
	do.Lazy(newAPIService),
	do.Lazy(newServiceConfig),
)

func newLocalService(i do.Injector) (tasklog.Service, error) {
	conf := do.MustInvoke[config.Config](i)
	q := do.MustInvoke[database.Querier](i)
	return tasklog.WrapService(local.NewService(q), conf), nil
}

func newAPIService(i do.Injector) (taskLogPBConnect.TaskLogServiceHandler, error) {
	taskLogService := do.MustInvoke[tasklog.Service](i)
	return api.NewServiceHandler(taskLogService), nil
}

func newServiceConfig(i do.Injector) (*reg.ServiceConfig, error) {
	logger := do.MustInvoke[log.Logger](i)
	validator := do.MustInvoke[protovalidate.Validator](i)
	authComponents := do.MustInvoke[*authsdk.Components](i)
	apiServer := do.MustInvoke[taskLogPBConnect.TaskLogServiceHandler](i)

	return reg.NewService(taskLogPBConnect.TaskLogServiceName, taskLogPBConnect.RegisterTaskLogServiceHandler, apiServer,
		interceptors.TraceInterceptor(),
		interceptors.ErrorInterceptor(),
		interceptors.ValidateInterceptor(validator, nil),
		interceptors.ReadOnlyFieldInterceptor(),
		interceptors.ConnectInterceptor(authComponents, logger, "IS"),
	), nil
}
