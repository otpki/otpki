package dep

import (
	queryv1 "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"buf.build/go/protovalidate"
	"github.com/otpki/otpki-pkg/log"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	end_entityv1 "github.com/otpki/otpki/gen/otpki/common/core/end_entity/v1"
	importerv1 "github.com/otpki/otpki/gen/otpki/common/core/importer/v1"
	endEntityPBConnect "github.com/otpki/otpki/gen/otpki/public/issuance/end_entity/v1/end_entityv1connect"
	"github.com/otpki/otpki/internal/database"
	"github.com/otpki/otpki/internal/services/auth/workitem"
	"github.com/otpki/otpki/internal/services/envcrypto"
	"github.com/otpki/otpki/internal/services/issuance/certificate"
	"github.com/otpki/otpki/internal/services/issuance/certificateauthority"
	"github.com/otpki/otpki/internal/services/issuance/certificateprofile"
	"github.com/otpki/otpki/internal/services/issuance/endentity"
	"github.com/otpki/otpki/internal/services/issuance/endentity/api"
	"github.com/otpki/otpki/internal/services/issuance/endentity/local"
	"github.com/otpki/otpki/internal/services/issuance/endentityprofile"
	"github.com/otpki/otpki/internal/services/issuance/publishers"
	"github.com/otpki/otpki/pkg/api/interceptors"
	reg "github.com/otpki/otpki/pkg/api/serviceregistry"
	"github.com/otpki/otpki/pkg/config"
	"github.com/otpki/otpki/pkg/dependency"
	importerPkg "github.com/otpki/otpki/pkg/importer"
	authsdk "github.com/otpki/otpki/pkg/sdk/auth"
	"github.com/samber/do/v2"
)

var Local = do.Package(
	do.Lazy(newLocalService),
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

// KeyRecoveryImporters is a separate scope so archived key material is
// imported after end entities and certificates exist.
var KeyRecoveryImporters = do.Package(
	do.Lazy(newKeyRecoveryExporter),
	do.Lazy(newKeyRecoveryImporter),
)

func newKeyRecoveryExporter(i do.Injector) (importerPkg.ExporterFunc, error) {
	return importerPkg.Exporter(
		do.MustInvoke[endentity.Store](i).ExportEndEntityKeyRecoveryData,
		func(ed *importerv1.ExportData, data []*end_entityv1.EndEntityKeyRecoveryData) {
			ed.EndEntityKeyRecoveryData = data
		},
		func(ep *importerv1.ExportPagination) *queryv1.PaginationRequest { return ep.EndEntityKeyRecoveryData },
	), nil
}

func newKeyRecoveryImporter(i do.Injector) (importerPkg.Func, error) {
	return importerPkg.Importer(importerPkg.Spec[*end_entityv1.EndEntityKeyRecoveryData]{
		Table: "end_entity_key_recovery_data",
		Key: []importerPkg.KeyColumn[*end_entityv1.EndEntityKeyRecoveryData]{
			{Column: "id", Accessor: func(value *end_entityv1.EndEntityKeyRecoveryData) string { return value.GetIdUUID().String() }},
		},
		Import: do.MustInvoke[endentity.Store](i).ImportEndEntityKeyRecoveryData,
		Data: func(ed *importerv1.ExportData) []*end_entityv1.EndEntityKeyRecoveryData {
			return ed.EndEntityKeyRecoveryData
		},
	}), nil
}

func newExporter(i do.Injector) (importerPkg.ExporterFunc, error) {
	return importerPkg.Exporter(
		do.MustInvoke[endentity.Store](i).ExportEndEntities,
		func(ed *importerv1.ExportData, data []*end_entityv1.EndEntity) { ed.EndEntities = data },
		func(ep *importerv1.ExportPagination) *queryv1.PaginationRequest { return ep.EndEntities },
	), nil
}

func newImporter(i do.Injector) (importerPkg.Func, error) {
	return importerPkg.Importer(importerPkg.Spec[*end_entityv1.EndEntity]{
		Table: "end_entities",
		Key: []importerPkg.KeyColumn[*end_entityv1.EndEntity]{
			{Column: "id", Accessor: func(value *end_entityv1.EndEntity) string { return value.GetIdUUID().String() }},
		},
		Import: do.MustInvoke[endentity.Store](i).ImportEndEntities,
		Data:   func(ed *importerv1.ExportData) []*end_entityv1.EndEntity { return ed.EndEntities },
	}), nil
}

func newLocalService(i do.Injector) (endentity.Service, error) {
	conf := do.MustInvoke[config.Config](i)
	db := do.MustInvoke[database.Querier](i)
	endEntityStore := do.MustInvoke[endentity.Store](i)
	// Revoking an end entity revokes its certificates internally; that is
	// governed by the caller's END_ENTITY:REVOKE permission, not a separate
	// CERTIFICATE grant.
	certificates := authsdk.UnwrapAuth(do.MustInvoke[certificate.Store](i))
	profiles := do.MustInvoke[certificateprofile.Store](i)
	cas := do.MustInvoke[certificateauthority.Store](i)
	wi := do.MustInvoke[workitem.Store](i)
	registry := do.MustInvoke[*workitem.HandlerRegistry](i)

	service := local.NewService(db, endEntityStore, certificates, profiles, cas, wi)
	registry.Register(authPB.Resource_RESOURCE_END_ENTITY, service.WorkItemHandler())
	return endentity.WrapService(service, conf), nil
}

func newLocalStore(i do.Injector) (endentity.Store, error) {
	db := do.MustInvoke[database.Querier](i)
	eeProfileStore := do.MustInvoke[endentityprofile.Store](i)
	certificateProfileStore := do.MustInvoke[certificateprofile.Store](i)
	envCryptoService := do.MustInvoke[envcrypto.Service](i)
	publisherService := do.MustInvoke[publishers.Service](i)
	conf := do.MustInvoke[config.Config](i)

	store := endentity.Store(local.NewStore(db, envCryptoService, eeProfileStore, certificateProfileStore, publisherService))
	return endentity.WrapStore(store, conf), nil
}

func newAPIService(i do.Injector) (endEntityPBConnect.EndEntityServiceHandler, error) {
	endEntityStore := do.MustInvoke[endentity.Store](i)
	certificates := do.MustInvoke[certificate.Store](i)
	endEntityService := do.MustInvoke[endentity.Service](i)
	workItemStore := do.MustInvoke[workitem.Store](i)
	endEntityProfileStore := do.MustInvoke[endentityprofile.Store](i)
	certificateProfileStore := do.MustInvoke[certificateprofile.Store](i)
	caStore := do.MustInvoke[certificateauthority.Store](i)
	if !dependency.IsLocalAndAuthWrapped[endentity.Store, local.Store](endEntityStore) {
		return api.NewServiceHandlerLimited(endEntityStore, endEntityService, workItemStore, endEntityProfileStore, certificateProfileStore, caStore, certificates), nil
	}
	return api.NewServiceHandler(endEntityStore, endEntityService, workItemStore, endEntityProfileStore, certificateProfileStore, caStore, certificates), nil
}

func newServiceConfig(i do.Injector) (*reg.ServiceConfig, error) {
	logger := do.MustInvoke[log.Logger](i)
	validator := do.MustInvoke[protovalidate.Validator](i)
	authComponents := do.MustInvoke[*authsdk.Components](i)
	apiServer := do.MustInvoke[endEntityPBConnect.EndEntityServiceHandler](i)

	return reg.NewService(endEntityPBConnect.EndEntityServiceName, endEntityPBConnect.RegisterEndEntityServiceHandler, apiServer,
		interceptors.TraceInterceptor(),
		interceptors.ErrorInterceptor(),
		interceptors.ValidateInterceptor(validator, nil),
		interceptors.ReadOnlyFieldInterceptor(),
		interceptors.ConnectInterceptor(authComponents, logger, "IS"),
	), nil
}
