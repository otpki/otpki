package dep

import (
	"context"

	"buf.build/go/protovalidate"
	"github.com/otpki/otpki/internal/services/envcrypto"
	"github.com/otpki/otpki/internal/services/issuance/publishers"
	"github.com/otpki/otpki/internal/services/issuance/publishers/api"
	"github.com/otpki/otpki/internal/services/issuance/publishers/local"
	"github.com/otpki/otpki/internal/services/issuance/tasks"
	"github.com/otpki/otpki/pkg/api/interceptors"
	reg "github.com/otpki/otpki/pkg/api/serviceregistry"
	"github.com/otpki/otpki/pkg/asynqwrap"
	"github.com/otpki/otpki/pkg/config"
	importerPkg "github.com/otpki/otpki/pkg/importer"
	plugins "github.com/otpki/otpki/pkg/sdk/plugin/publisher"
	"github.com/otpki/otpki/pkg/tenancy"
	"github.com/samber/do/v2"

	queryv1 "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	importerv1 "github.com/otpki/otpki/gen/otpki/common/core/importer/v1"
	publisherv1 "github.com/otpki/otpki/gen/otpki/common/core/publisher/v1"
	publisherPBConnect "github.com/otpki/otpki/gen/otpki/public/issuance/publisher/v1/publisherv1connect"

	"github.com/otpki/otpki-pkg/log"
	"github.com/otpki/otpki/internal/database"
	"github.com/otpki/otpki/pkg/dependency"
	authsdk "github.com/otpki/otpki/pkg/sdk/auth"
)

var Local = do.Package(
	do.Lazy(newPublisherOutbox),
	do.Lazy(newPluginService),
	do.Lazy(newLocalService),
	do.Lazy(newLocalExecutor),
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
		do.MustInvoke[publishers.Store](i).ExportPublishers,
		func(ed *importerv1.ExportData, data []*publisherv1.Publisher) { ed.Publishers = data },
		func(ep *importerv1.ExportPagination) *queryv1.PaginationRequest { return ep.Publishers },
	), nil
}

func newImporter(i do.Injector) (importerPkg.Func, error) {
	return importerPkg.Importer(importerPkg.Spec[*publisherv1.Publisher]{
		Table: "publishers",
		Key: []importerPkg.KeyColumn[*publisherv1.Publisher]{{
			Column: "id", Accessor: func(p *publisherv1.Publisher) string { return p.GetIdUUID().String() },
		}},
		Import: do.MustInvoke[publishers.Store](i).ImportPublishers,
		Data:   func(ed *importerv1.ExportData) []*publisherv1.Publisher { return ed.Publishers },
	}), nil
}

func newPluginService(i do.Injector) (*local.PluginService, error) {
	db := do.MustInvoke[database.Querier](i)
	envCryptoSvc := do.MustInvoke[envcrypto.Service](i)
	pluginMap := do.MustInvoke[map[string]plugins.PublisherPlugin](i)
	taskClient := do.MustInvoke[asynqwrap.Client](i)
	taskQueue := tasks.IssuanceQueue

	service := local.NewService(db, pluginMap, envCryptoSvc, taskClient, taskQueue)
	return service, nil
}

func newLocalService(i do.Injector) (publishers.Service, error) {
	conf := do.MustInvoke[config.Config](i)
	pluginSvc := do.MustInvoke[*local.PluginService](i)

	return publishers.WrapService(pluginSvc, conf), nil
}

func newLocalExecutor(i do.Injector) (publishers.Executor, error) {
	return do.MustInvoke[*local.PluginService](i), nil
}

func newLocalStore(i do.Injector) (publishers.Store, error) {
	db := do.MustInvoke[database.Querier](i)
	conf := do.MustInvoke[config.Config](i)
	envCryptoSvc := do.MustInvoke[envcrypto.Service](i)
	validator := do.MustInvoke[protovalidate.Validator](i)
	pluginMap := do.MustInvoke[map[string]plugins.PublisherPlugin](i)
	registry := do.MustInvoke[publishers.Registry](i)
	store := publishers.Store(local.NewStore(db, envCryptoSvc, validator, pluginMap, registry))
	return publishers.WrapStore(store, conf), nil
}

func newAPIService(i do.Injector) (publisherPBConnect.PublisherServiceHandler, error) {
	publisherStore := do.MustInvoke[publishers.Store](i)
	if !dependency.IsLocalAndAuthWrapped[publishers.Store, local.Store](publisherStore) {
		return api.NewServiceHandlerLimited(publisherStore), nil
	}
	publisherService := do.MustInvoke[publishers.Service](i)
	registry := do.MustInvoke[publishers.Registry](i)
	return api.NewServiceHandler(publisherStore, publisherService, registry), nil
}

func newServiceConfig(i do.Injector) (*reg.ServiceConfig, error) {
	logger := do.MustInvoke[log.Logger](i)
	validator := do.MustInvoke[protovalidate.Validator](i)
	authComponents := do.MustInvoke[*authsdk.Components](i)
	apiServer := do.MustInvoke[publisherPBConnect.PublisherServiceHandler](i)

	return reg.NewService(publisherPBConnect.PublisherServiceName, publisherPBConnect.RegisterPublisherServiceHandler, apiServer,
		interceptors.TraceInterceptor(),
		interceptors.ErrorInterceptor(),
		interceptors.ValidateInterceptor(validator, nil),
		interceptors.ReadOnlyFieldInterceptor(),
		interceptors.ConnectInterceptor(authComponents, logger, "IS"),
	), nil
}

func newPublisherOutbox(i do.Injector) (*local.Outbox, error) {
	logger := do.MustInvoke[log.Logger](i)
	return local.NewOutbox(do.MustInvoke[context.Context](i), do.MustInvoke[database.Querier](i), do.MustInvoke[envcrypto.Service](i), do.MustInvoke[asynqwrap.Client](i), do.MustInvoke[tenancy.Source](i), func(err error) { logger.Error().Err(err).Msg("regional publisher outbox delivery failed") }), nil
}
