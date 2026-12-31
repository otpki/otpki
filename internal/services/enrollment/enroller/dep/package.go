package dep

import (
	"buf.build/go/protovalidate"
	"github.com/otpki/otpki-pkg/log"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	enrollPBConnect "github.com/otpki/otpki/gen/otpki/public/enrollment/enroller/v1/enrollerv1connect"
	"github.com/otpki/otpki/internal/database"
	"github.com/otpki/otpki/internal/services/auth/workitem"
	"github.com/otpki/otpki/internal/services/enrollment/enroller"
	"github.com/otpki/otpki/internal/services/enrollment/enroller/api"
	"github.com/otpki/otpki/internal/services/enrollment/enroller/local"
	"github.com/otpki/otpki/internal/services/enrollment/enrollmentrequest"
	"github.com/otpki/otpki/internal/services/issuance/certificate"
	"github.com/otpki/otpki/internal/services/issuance/certificateauthority"
	"github.com/otpki/otpki/internal/services/issuance/certificateprofile"
	"github.com/otpki/otpki/internal/services/issuance/endentity"
	"github.com/otpki/otpki/internal/services/issuance/endentityprofile"
	"github.com/otpki/otpki/pkg/api/interceptors"
	reg "github.com/otpki/otpki/pkg/api/serviceregistry"
	"github.com/otpki/otpki/pkg/config"
	authsdk "github.com/otpki/otpki/pkg/sdk/auth"
	sdk "github.com/otpki/otpki/pkg/sdk/plugin/certificateauthority"
	"github.com/samber/do/v2"
)

var Local = do.Package(
	do.Lazy(newLocalService),
)

var API = do.Package(
	do.Lazy(newAPIService),
	do.Lazy(newServiceConfig),
)

func newLocalService(i do.Injector) (enroller.Service, error) {
	es := do.MustInvoke[endentity.Store](i)
	cp := do.MustInvoke[certificateprofile.Store](i)
	eep := do.MustInvoke[endentityprofile.Store](i)
	cas := do.MustInvoke[certificateauthority.Store](i)
	ca := do.MustInvoke[certificateauthority.Service](i)
	wi := do.MustInvoke[workitem.Store](i)
	// Work items are used internally as the durable handle for
	// approval-deferred enrollments. The enrollee creates/reads them implicitly
	// via request_id, so use the unwrapped store; per-caller WORK_ITEM
	// permissions belong to approvers, not the requester.
	if wrapper, ok := wi.(authsdk.WrapperGetter); ok {
		if unwrapped, ok := wrapper.GetUnderlying().(workitem.Store); ok {
			wi = unwrapped
		}
	}
	cs := do.MustInvoke[certificate.Store](i)
	ers := do.MustInvoke[enrollmentrequest.Store](i)
	db := do.MustInvoke[database.Querier](i)
	registry := do.MustInvoke[*workitem.HandlerRegistry](i)
	providers := do.MustInvoke[map[sdk.ID]sdk.Provider](i)
	conf := do.MustInvoke[config.Config](i)
	svc := local.NewService(es, cp, eep, cas, ca, wi, cs, ers, db, providers)
	registry.Register(authPB.Resource_RESOURCE_END_ENTITY, svc.WorkItemHandler())
	return enroller.WrapService(svc, conf), nil
}

func newAPIService(i do.Injector) (enrollPBConnect.EnrollerServiceHandler, error) {
	e := do.MustInvoke[enroller.Service](i)
	return api.NewServiceHandler(e), nil
}

func newServiceConfig(i do.Injector) (*reg.ServiceConfig, error) {
	logger := do.MustInvoke[log.Logger](i)
	validator := do.MustInvoke[protovalidate.Validator](i)
	authComponents := do.MustInvoke[*authsdk.Components](i)
	apiServer := do.MustInvoke[enrollPBConnect.EnrollerServiceHandler](i)

	return reg.NewService(enrollPBConnect.EnrollerServiceName, enrollPBConnect.RegisterEnrollerServiceHandler, apiServer,
		interceptors.TraceInterceptor(),
		interceptors.ErrorInterceptor(),
		interceptors.ValidateInterceptor(validator, nil),
		interceptors.ReadOnlyFieldInterceptor(),
		interceptors.ConnectInterceptor(authComponents, logger, "ES"),
	), nil
}
