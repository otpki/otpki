package dep

import (
	"context"
	"errors"

	queryv1 "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"buf.build/go/protovalidate"
	"github.com/otpki/otpki-pkg/log"
	importerv1 "github.com/otpki/otpki/gen/otpki/common/core/importer/v1"
	keyv1 "github.com/otpki/otpki/gen/otpki/common/core/key/v1"
	kscPB "github.com/otpki/otpki/gen/otpki/common/core/key_storage_config/v1"
	keyPBConnect "github.com/otpki/otpki/gen/otpki/public/issuance/key/v1/keyv1connect"
	"github.com/otpki/otpki/internal/database"
	"github.com/otpki/otpki/internal/services/issuance/key"
	"github.com/otpki/otpki/internal/services/issuance/key/api"
	"github.com/otpki/otpki/internal/services/issuance/key/local"
	"github.com/otpki/otpki/internal/services/issuance/keystorageconfig"
	"github.com/otpki/otpki/pkg/api/interceptors"
	reg "github.com/otpki/otpki/pkg/api/serviceregistry"
	"github.com/otpki/otpki/pkg/config"
	importerPkg "github.com/otpki/otpki/pkg/importer"
	authsdk "github.com/otpki/otpki/pkg/sdk/auth"
	"github.com/otpki/otpki/pkg/sdk/plugin/keydriver"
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

func newExporter(i do.Injector) (importerPkg.ExporterFunc, error) {
	return importerPkg.Exporter(
		do.MustInvoke[key.Store](i).ExportKeys,
		func(ed *importerv1.ExportData, data []*keyv1.Key) { ed.Keys = data },
		func(ep *importerv1.ExportPagination) *queryv1.PaginationRequest { return ep.Keys },
	), nil
}

func newImporter(i do.Injector) (importerPkg.Func, error) {
	return importerPkg.Importer(importerPkg.Spec[*keyv1.Key]{
		Table: "keys",
		Key: []importerPkg.KeyColumn[*keyv1.Key]{{
			Column: "id", Accessor: func(k *keyv1.Key) string { return k.GetIdUUID().String() },
		}},
		Import: do.MustInvoke[key.Store](i).ImportKeys,
		Data:   func(ed *importerv1.ExportData) []*keyv1.Key { return ed.Keys },
	}), nil
}

func newLocalService(i do.Injector) (key.Service, error) {
	db := do.MustInvoke[database.Querier](i)
	kscStore := do.MustInvoke[keystorageconfig.Store](i)
	kscLockingStore := do.MustInvoke[keystorageconfig.LockingStore](i)
	plugins := do.MustInvoke[map[keydriver.ID]keydriver.Plugin](i)
	activationStore := do.MustInvoke[*keystorageconfig.ActivationStore](i)
	reconciler, ok := authsdk.Unwrap(do.MustInvoke[keystorageconfig.Service](i)).(interface {
		ReconcileActivationLoss(context.Context, *kscPB.KeyStorageConfig, error)
	})
	if !ok {
		return nil, errors.New("key storage config service does not support activation reconciliation")
	}
	conf := do.MustInvoke[config.Config](i)

	return key.WrapService(local.NewService(db, kscStore, kscLockingStore, plugins, activationStore, reconciler.ReconcileActivationLoss), conf), nil
}

func newLocalStore(i do.Injector) (key.Store, error) {
	db := do.MustInvoke[database.Querier](i)
	kscStore := do.MustInvoke[keystorageconfig.Store](i)
	conf := do.MustInvoke[config.Config](i)

	store := key.Store(local.NewStore(db, kscStore))
	return key.WrapStore(store, conf), nil
}

func newAPIService(i do.Injector) (keyPBConnect.KeyServiceHandler, error) {
	keyService := do.MustInvoke[key.Service](i)
	keyStore := do.MustInvoke[key.Store](i)
	return api.NewServiceHandler(keyService, keyStore), nil
}

func newServiceConfig(i do.Injector) (*reg.ServiceConfig, error) {
	logger := do.MustInvoke[log.Logger](i)
	validator := do.MustInvoke[protovalidate.Validator](i)
	authComponents := do.MustInvoke[*authsdk.Components](i)
	apiServer := do.MustInvoke[keyPBConnect.KeyServiceHandler](i)

	return reg.NewService(keyPBConnect.KeyServiceName, keyPBConnect.RegisterKeyServiceHandler, apiServer,
		interceptors.TraceInterceptor(),
		interceptors.ErrorInterceptor(),
		interceptors.ValidateInterceptor(validator, nil),
		interceptors.ReadOnlyFieldInterceptor(),
		interceptors.ConnectInterceptor(authComponents, logger, "IS"),
	), nil
}
