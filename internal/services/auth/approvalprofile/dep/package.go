package dep

import (
	queryv1 "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"buf.build/go/protovalidate"
	"github.com/otpki/otpki-pkg/log"
	authv1 "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	importerv1 "github.com/otpki/otpki/gen/otpki/common/core/importer/v1"
	apPBConnect "github.com/otpki/otpki/gen/otpki/public/auth/approval_profile/v1/approval_profilev1connect"
	"github.com/otpki/otpki/internal/database"
	"github.com/otpki/otpki/internal/services/auth/approvalprofile"
	"github.com/otpki/otpki/internal/services/auth/approvalprofile/api"
	"github.com/otpki/otpki/internal/services/auth/approvalprofile/local"
	"github.com/otpki/otpki/pkg/api/interceptors"
	reg "github.com/otpki/otpki/pkg/api/serviceregistry"
	"github.com/otpki/otpki/pkg/config"
	"github.com/otpki/otpki/pkg/dependency"
	importerPkg "github.com/otpki/otpki/pkg/importer"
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

var Importers = do.Package(
	do.Lazy(newExporter),
	do.Lazy(newImporter),
)

func newExporter(i do.Injector) (importerPkg.ExporterFunc, error) {
	return importerPkg.Exporter(
		do.MustInvoke[approvalprofile.Store](i).ExportApprovalProfiles,
		func(ed *importerv1.ExportData, data []*authv1.ApprovalProfile) { ed.ApprovalProfiles = data },
		func(ep *importerv1.ExportPagination) *queryv1.PaginationRequest { return ep.ApprovalProfiles },
	), nil
}

func newImporter(i do.Injector) (importerPkg.Func, error) {
	return importerPkg.Importer(importerPkg.Spec[*authv1.ApprovalProfile]{
		Table: "approval_profiles",
		Key: []importerPkg.KeyColumn[*authv1.ApprovalProfile]{{
			Column: "id", Accessor: func(ap *authv1.ApprovalProfile) string { return ap.GetIdUUID().String() },
		}},
		Import: do.MustInvoke[approvalprofile.Store](i).ImportApprovalProfiles,
		Data:   func(ed *importerv1.ExportData) []*authv1.ApprovalProfile { return ed.ApprovalProfiles },
	}), nil
}

func newLocalStore(i do.Injector) (approvalprofile.Store, error) {
	db := do.MustInvoke[database.Querier](i)
	conf := do.MustInvoke[config.Config](i)

	store := approvalprofile.Store(local.NewStore(db))
	return approvalprofile.WrapStore(store, conf), nil
}

func newAPIService(i do.Injector) (apPBConnect.ApprovalProfileServiceHandler, error) {
	store := do.MustInvoke[approvalprofile.Store](i)
	if dependency.IsLocalAndAuthWrapped[approvalprofile.Store, local.Store](store) {
		return api.NewServiceHandler(store), nil
	}
	return api.NewServiceHandlerLimited(store), nil
}

func newServiceConfig(i do.Injector) (*reg.ServiceConfig, error) {
	logger := do.MustInvoke[log.Logger](i)
	validator := do.MustInvoke[protovalidate.Validator](i)
	authComponents := do.MustInvoke[*authsdk.Components](i)
	apiServer := do.MustInvoke[apPBConnect.ApprovalProfileServiceHandler](i)

	return reg.NewService(apPBConnect.ApprovalProfileServiceName, apPBConnect.RegisterApprovalProfileServiceHandler, apiServer,
		interceptors.TraceInterceptor(),
		interceptors.ErrorInterceptor(),
		interceptors.ValidateInterceptor(validator, nil),
		interceptors.ReadOnlyFieldInterceptor(),
		interceptors.ConnectInterceptor(authComponents, logger, "AUTH"),
	), nil
}
