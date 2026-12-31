package dep

import (
	queryv1 "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"buf.build/go/protovalidate"
	"github.com/otpki/otpki-pkg/log"
	end_entity_profilev1 "github.com/otpki/otpki/gen/otpki/common/core/end_entity_profile/v1"
	importerv1 "github.com/otpki/otpki/gen/otpki/common/core/importer/v1"
	endEntityProfPBConnect "github.com/otpki/otpki/gen/otpki/public/issuance/end_entity_profile/v1/end_entity_profilev1connect"
	"github.com/otpki/otpki/internal/database"
	"github.com/otpki/otpki/internal/services/issuance/endentityprofile"
	"github.com/otpki/otpki/internal/services/issuance/endentityprofile/api"
	"github.com/otpki/otpki/internal/services/issuance/endentityprofile/local"
	"github.com/otpki/otpki/pkg/api/interceptors"
	reg "github.com/otpki/otpki/pkg/api/serviceregistry"
	"github.com/otpki/otpki/pkg/config"
	"github.com/otpki/otpki/pkg/dependency"
	importerPkg "github.com/otpki/otpki/pkg/importer"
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

var Importers = do.Package(
	do.Lazy(newExporter),
	do.Lazy(newImporter),
)

func newExporter(i do.Injector) (importerPkg.ExporterFunc, error) {
	return importerPkg.Exporter(
		do.MustInvoke[endentityprofile.Store](i).ExportEndEntityProfiles,
		func(ed *importerv1.ExportData, data []*end_entity_profilev1.EndEntityProfile) {
			ed.EndEntityProfiles = data
		},
		func(ep *importerv1.ExportPagination) *queryv1.PaginationRequest { return ep.EndEntityProfiles },
	), nil
}

func newImporter(i do.Injector) (importerPkg.Func, error) {
	return importerPkg.Importer(importerPkg.Spec[*end_entity_profilev1.EndEntityProfile]{
		Table: "end_entity_profiles",
		Key: []importerPkg.KeyColumn[*end_entity_profilev1.EndEntityProfile]{{
			Column: "id", Accessor: func(eep *end_entity_profilev1.EndEntityProfile) string { return eep.GetIdUUID().String() },
		}},
		Import: do.MustInvoke[endentityprofile.Store](i).ImportEndEntityProfiles,
		Data:   func(ed *importerv1.ExportData) []*end_entity_profilev1.EndEntityProfile { return ed.EndEntityProfiles },
	}), nil
}

func newLocalStore(i do.Injector) (endentityprofile.Store, error) {
	db := do.MustInvoke[database.Querier](i)
	conf := do.MustInvoke[config.Config](i)
	registry := do.MustInvoke[*compiletime.Registry](i)

	store := endentityprofile.Store(local.NewStore(db, registry.CertificateAuthorities()))
	return endentityprofile.WrapStore(store, conf), nil
}

func newAPIService(i do.Injector) (endEntityProfPBConnect.EndEntityProfileServiceHandler, error) {
	eeProfStore := do.MustInvoke[endentityprofile.Store](i)
	if dependency.IsLocalAndAuthWrapped[endentityprofile.Store, local.Store](eeProfStore) {
		return api.NewServiceHandler(eeProfStore), nil
	}
	return api.NewServiceHandlerLimited(eeProfStore), nil
}

func newServiceConfig(i do.Injector) (*reg.ServiceConfig, error) {
	logger := do.MustInvoke[log.Logger](i)
	validator := do.MustInvoke[protovalidate.Validator](i)
	authComponents := do.MustInvoke[*authsdk.Components](i)
	apiServer := do.MustInvoke[endEntityProfPBConnect.EndEntityProfileServiceHandler](i)

	return reg.NewService(endEntityProfPBConnect.EndEntityProfileServiceName, endEntityProfPBConnect.RegisterEndEntityProfileServiceHandler, apiServer,
		interceptors.TraceInterceptor(),
		interceptors.ErrorInterceptor(),
		interceptors.ValidateInterceptor(validator, nil),
		interceptors.ReadOnlyFieldInterceptor(),
		interceptors.ConnectInterceptor(authComponents, logger, "IS"),
	), nil
}
