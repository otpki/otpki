package dep

import (
	"context"

	queryv1 "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"buf.build/go/protovalidate"
	"github.com/otpki/otpki-pkg/log"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	importerv1 "github.com/otpki/otpki/gen/otpki/common/core/importer/v1"
	kscPB "github.com/otpki/otpki/gen/otpki/common/core/key_storage_config/v1"
	keyStoragePBConnect "github.com/otpki/otpki/gen/otpki/public/issuance/key_storage_config/v1/key_storage_configv1connect"
	"github.com/otpki/otpki/internal/database"
	"github.com/otpki/otpki/internal/services/envcrypto"
	"github.com/otpki/otpki/internal/services/issuance/keystorageconfig"
	"github.com/otpki/otpki/internal/services/issuance/keystorageconfig/api"
	"github.com/otpki/otpki/internal/services/issuance/keystorageconfig/local"
	"github.com/otpki/otpki/pkg/api/interceptors"
	reg "github.com/otpki/otpki/pkg/api/serviceregistry"
	"github.com/otpki/otpki/pkg/config"
	importerPkg "github.com/otpki/otpki/pkg/importer"
	"github.com/otpki/otpki/pkg/sdk/auth"
	"github.com/otpki/otpki/pkg/sdk/plugin/keydriver"
	"github.com/samber/do/v2"
)

var Local = do.Package(
	do.Lazy(newLocalStoreRaw),
	do.Lazy(newLocalLockingStore),
	do.Lazy(newLocalStore),
	do.Lazy(newLocalService),
)

var API = do.Package(
	do.Lazy(newAPIService),
	do.Lazy(newServiceConfig),
)

var Importers = do.Package(
	do.Lazy(newExporter),
	do.Lazy(newImporter),
)

// autoActivationServicePrincipal backs startup auto-activation of key storage
// configs. listing eligible configs and recording their activation state.
var autoActivationServicePrincipal = auth.NewServicePrincipal("keystorage-auto-activation",
	auth.Allow(authPB.Resource_RESOURCE_KEY_STORAGE_CONFIG,
		authPB.Action_ACTION_READ,
		authPB.Action_ACTION_UPDATE,
	),
)

func newExporter(i do.Injector) (importerPkg.ExporterFunc, error) {
	return importerPkg.Exporter(
		do.MustInvoke[keystorageconfig.Store](i).ExportKeyStorageConfigs,
		func(ed *importerv1.ExportData, data []*kscPB.KeyStorageConfig) {
			ed.KeyStorageConfigs = data
		},
		func(ep *importerv1.ExportPagination) *queryv1.PaginationRequest { return ep.KeyStorageConfigs },
	), nil
}

func newImporter(i do.Injector) (importerPkg.Func, error) {
	return importerPkg.Importer(importerPkg.Spec[*kscPB.KeyStorageConfig]{
		Table: "key_storage_configs",
		Key: []importerPkg.KeyColumn[*kscPB.KeyStorageConfig]{{
			Column: "id", Accessor: func(ksc *kscPB.KeyStorageConfig) string { return ksc.GetIdUUID().String() },
		}},
		Import: do.MustInvoke[keystorageconfig.Store](i).ImportKeyStorageConfigs,
		Data:   func(ed *importerv1.ExportData) []*kscPB.KeyStorageConfig { return ed.KeyStorageConfigs },
	}), nil
}

func newLocalStoreRaw(i do.Injector) (*local.Store, error) {
	db := do.MustInvoke[database.Querier](i)
	envCryptoSvc := do.MustInvoke[envcrypto.Service](i)
	activationStore := do.MustInvoke[*keystorageconfig.ActivationStore](i)
	return local.NewStore(db, activationStore, envCryptoSvc), nil
}

func newLocalLockingStore(i do.Injector) (keystorageconfig.LockingStore, error) {
	return do.MustInvoke[*local.Store](i), nil
}

func newLocalStore(i do.Injector) (keystorageconfig.Store, error) {
	store := keystorageconfig.Store(do.MustInvoke[*local.Store](i))
	conf := do.MustInvoke[config.Config](i)

	return keystorageconfig.WrapStore(store, conf), nil
}

func newLocalService(i do.Injector) (keystorageconfig.Service, error) {
	db := do.MustInvoke[database.Querier](i)
	kscStore := do.MustInvoke[keystorageconfig.Store](i)
	plugins := do.MustInvoke[map[keydriver.ID]keydriver.Plugin](i)
	activationStore := do.MustInvoke[*keystorageconfig.ActivationStore](i)
	envCryptoSvc := do.MustInvoke[envcrypto.Service](i)
	conf := do.MustInvoke[config.Config](i)
	ctx := do.MustInvoke[context.Context](i)
	svc := local.NewService(db, kscStore, plugins, activationStore, envCryptoSvc)
	svc.InitializeAutoActivations(auth.OverrideUserPrincipal(ctx, autoActivationServicePrincipal))

	return keystorageconfig.WrapService(svc, conf), nil
}

func newAPIService(i do.Injector) (keyStoragePBConnect.KeyStorageConfigServiceHandler, error) {
	keyStorageConfigStore := do.MustInvoke[keystorageconfig.Store](i)
	keyStorageConfigService := do.MustInvoke[keystorageconfig.Service](i)
	return api.NewServiceHandler(keyStorageConfigStore, keyStorageConfigService), nil
}

func newServiceConfig(i do.Injector) (*reg.ServiceConfig, error) {
	logger := do.MustInvoke[log.Logger](i)
	validator := do.MustInvoke[protovalidate.Validator](i)
	authComponents := do.MustInvoke[*auth.Components](i)
	apiServer := do.MustInvoke[keyStoragePBConnect.KeyStorageConfigServiceHandler](i)

	return reg.NewService(keyStoragePBConnect.KeyStorageConfigServiceName, keyStoragePBConnect.RegisterKeyStorageConfigServiceHandler, apiServer,
		interceptors.TraceInterceptor(),
		interceptors.ErrorInterceptor(),
		interceptors.ValidateInterceptor(validator, nil),
		interceptors.ReadOnlyFieldInterceptor(),
		interceptors.ConnectInterceptor(authComponents, logger, "IS"),
	), nil
}
