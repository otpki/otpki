package dep

import (
	queryv1 "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"buf.build/go/protovalidate"
	"github.com/otpki/otpki-pkg/log"
	extended_key_usagev1 "github.com/otpki/otpki/gen/otpki/common/core/extended_key_usage/v1"
	importerv1 "github.com/otpki/otpki/gen/otpki/common/core/importer/v1"
	ekuPBConnect "github.com/otpki/otpki/gen/otpki/public/issuance/extended_key_usage/v1/extended_key_usagev1connect"
	"github.com/otpki/otpki/internal/database"
	"github.com/otpki/otpki/internal/services/issuance/extendedkeyusage"
	"github.com/otpki/otpki/internal/services/issuance/extendedkeyusage/api"
	"github.com/otpki/otpki/internal/services/issuance/extendedkeyusage/local"
	"github.com/otpki/otpki/pkg/api/interceptors"
	reg "github.com/otpki/otpki/pkg/api/serviceregistry"
	"github.com/otpki/otpki/pkg/config"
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
		do.MustInvoke[extendedkeyusage.Store](i).ExportCustomExtendedKeyUsages,
		func(ed *importerv1.ExportData, data []*extended_key_usagev1.CustomExtKeyUsage) { ed.CustomEkus = data },
		func(ep *importerv1.ExportPagination) *queryv1.PaginationRequest { return ep.CustomEkus },
	), nil
}

func newImporter(i do.Injector) (importerPkg.Func, error) {
	return importerPkg.Importer(importerPkg.Spec[*extended_key_usagev1.CustomExtKeyUsage]{
		Table: "custom_extended_key_usages",
		Key: []importerPkg.KeyColumn[*extended_key_usagev1.CustomExtKeyUsage]{{
			Column: "id", Accessor: func(ceku *extended_key_usagev1.CustomExtKeyUsage) string { return ceku.GetIdUUID().String() },
		}},
		Import: do.MustInvoke[extendedkeyusage.Store](i).ImportCustomExtendedKeyUsages,
		Data:   func(ed *importerv1.ExportData) []*extended_key_usagev1.CustomExtKeyUsage { return ed.CustomEkus },
	}), nil
}

func newLocalStore(i do.Injector) (extendedkeyusage.Store, error) {
	db := do.MustInvoke[database.Querier](i)
	conf := do.MustInvoke[config.Config](i)

	store := extendedkeyusage.Store(local.NewStore(db))
	return extendedkeyusage.WrapStore(store, conf), nil
}

func newAPIService(i do.Injector) (ekuPBConnect.ExtendedKeyUsageServiceHandler, error) {
	ekuStore := do.MustInvoke[extendedkeyusage.Store](i)
	return api.NewServiceHandler(ekuStore), nil
}

func newServiceConfig(i do.Injector) (*reg.ServiceConfig, error) {
	logger := do.MustInvoke[log.Logger](i)
	validator := do.MustInvoke[protovalidate.Validator](i)
	authComponents := do.MustInvoke[*authsdk.Components](i)
	apiServer := do.MustInvoke[ekuPBConnect.ExtendedKeyUsageServiceHandler](i)

	return reg.NewService(ekuPBConnect.ExtendedKeyUsageServiceName, ekuPBConnect.RegisterExtendedKeyUsageServiceHandler, apiServer,
		interceptors.TraceInterceptor(),
		interceptors.ErrorInterceptor(),
		interceptors.ValidateInterceptor(validator, nil),
		interceptors.ReadOnlyFieldInterceptor(),
		interceptors.ConnectInterceptor(authComponents, logger, "IS"),
	), nil
}
