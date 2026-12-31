package dep

import (
	"buf.build/go/protovalidate"
	"github.com/otpki/otpki-pkg/log"
	workItemPBConnect "github.com/otpki/otpki/gen/otpki/public/auth/work_item/v1/work_itemv1connect"
	"github.com/otpki/otpki/internal/database"
	"github.com/otpki/otpki/internal/services/auth/approvalprofile"
	"github.com/otpki/otpki/internal/services/auth/workitem"
	"github.com/otpki/otpki/internal/services/auth/workitem/api"
	"github.com/otpki/otpki/internal/services/auth/workitem/local"
	"github.com/otpki/otpki/pkg/api/interceptors"
	reg "github.com/otpki/otpki/pkg/api/serviceregistry"
	"github.com/otpki/otpki/pkg/config"
	"github.com/otpki/otpki/pkg/dependency"
	authsdk "github.com/otpki/otpki/pkg/sdk/auth"
	"github.com/samber/do/v2"
)

var common = do.Package(
	do.Lazy(newHandlerRegistry),
)

var Local = do.Package(
	common,
	do.Lazy(newLocalStore),
)

var API = do.Package(
	do.Lazy(newAPIService),
	do.Lazy(newServiceConfig),
)

func newHandlerRegistry(_ do.Injector) (*workitem.HandlerRegistry, error) {
	return workitem.NewHandlerRegistry(), nil
}

func newLocalStore(i do.Injector) (workitem.Store, error) {
	db := do.MustInvoke[database.Querier](i)
	ap := do.MustInvoke[approvalprofile.Store](i)
	registry := do.MustInvoke[*workitem.HandlerRegistry](i)
	conf := do.MustInvoke[config.Config](i)
	validator := do.MustInvoke[protovalidate.Validator](i)

	store := workitem.Store(local.NewStore(db, ap, registry, conf, validator))
	return workitem.WrapStore(store, conf), nil
}

func newAPIService(i do.Injector) (workItemPBConnect.WorkItemServiceHandler, error) {
	store := do.MustInvoke[workitem.Store](i)
	if dependency.IsLocalAndAuthWrapped[workitem.Store, local.Store](store) {
		return api.NewServiceHandler(store), nil
	}
	return api.NewServiceHandlerLimited(store), nil
}

func newServiceConfig(i do.Injector) (*reg.ServiceConfig, error) {
	logger := do.MustInvoke[log.Logger](i)
	validator := do.MustInvoke[protovalidate.Validator](i)
	authComponents := do.MustInvoke[*authsdk.Components](i)
	apiServer := do.MustInvoke[workItemPBConnect.WorkItemServiceHandler](i)

	return reg.NewService(workItemPBConnect.WorkItemServiceName, workItemPBConnect.RegisterWorkItemServiceHandler, apiServer,
		interceptors.TraceInterceptor(),
		interceptors.ErrorInterceptor(),
		interceptors.ValidateInterceptor(validator, nil),
		interceptors.ReadOnlyFieldInterceptor(),
		interceptors.ConnectInterceptor(authComponents, logger, "AUTH"),
	), nil
}
