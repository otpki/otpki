package dep

import (
	"buf.build/go/protovalidate"
	"github.com/otpki/otpki-pkg/log"
	"github.com/otpki/otpki/gen/otpki/public/importer/v1/importerv1connect"
	"github.com/otpki/otpki/internal/database"
	approvalDep "github.com/otpki/otpki/internal/services/auth/approvalprofile/dep"
	roleDep "github.com/otpki/otpki/internal/services/auth/role/dep"
	enrollmentRequestDep "github.com/otpki/otpki/internal/services/enrollment/enrollmentrequest/dep"
	"github.com/otpki/otpki/internal/services/importer"
	"github.com/otpki/otpki/internal/services/importer/api"
	"github.com/otpki/otpki/internal/services/importer/local"
	certDep "github.com/otpki/otpki/internal/services/issuance/certificate/dep"
	caDep "github.com/otpki/otpki/internal/services/issuance/certificateauthority/dep"
	certExtDep "github.com/otpki/otpki/internal/services/issuance/certificateextension/dep"
	certProfileDep "github.com/otpki/otpki/internal/services/issuance/certificateprofile/dep"
	eeDep "github.com/otpki/otpki/internal/services/issuance/endentity/dep"
	eeProfileDep "github.com/otpki/otpki/internal/services/issuance/endentityprofile/dep"
	ekuDep "github.com/otpki/otpki/internal/services/issuance/extendedkeyusage/dep"
	keyDep "github.com/otpki/otpki/internal/services/issuance/key/dep"
	keyStoreConfigDep "github.com/otpki/otpki/internal/services/issuance/keystorageconfig/dep"
	pubDep "github.com/otpki/otpki/internal/services/issuance/publishers/dep"
	"github.com/otpki/otpki/pkg/api/interceptors"
	"github.com/otpki/otpki/pkg/api/serviceregistry"
	importerPkg "github.com/otpki/otpki/pkg/importer"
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

func newLocalService(i do.Injector) (importer.Service, error) {
	db := do.MustInvoke[database.Querier](i)
	logger := do.MustInvoke[log.Logger](i)

	// ORDER OF SCOPES DETERMINES INSERTION ORDER
	scopes := []*do.Scope{
		i.Scope("roles", roleDep.Importers),
		i.Scope("approval", approvalDep.Importers),
		i.Scope("keystore", keyStoreConfigDep.Importers),
		i.Scope("key", keyDep.Importers),
		i.Scope("eku", ekuDep.Importers),
		i.Scope("certExt", certExtDep.Importers),
		i.Scope("publishers", pubDep.Importers),
		i.Scope("certprofile", certProfileDep.Importers),
		i.Scope("ca", caDep.Importers),
		i.Scope("eeProfile", eeProfileDep.Importers),
		i.Scope("ee", eeDep.Importers),
		i.Scope("cert", certDep.Importers),
		i.Scope("enrollmentRequests", enrollmentRequestDep.Importers),
		i.Scope("eeKeyRecovery", eeDep.KeyRecoveryImporters),
	}

	importers := []importerPkg.Func{}
	exporters := []importerPkg.ExporterFunc{}
	for _, scope := range scopes {
		importers = append(importers, do.MustInvoke[importerPkg.Func](scope))
		exporter, err := do.Invoke[importerPkg.ExporterFunc](scope)
		// Not all scopes have exporters
		if err == nil && exporter != nil {
			exporters = append(exporters, exporter)
		}
	}

	return local.NewService(db, logger, exporters, importers), nil
}

func newAPIService(i do.Injector) (importerv1connect.ImporterServiceHandler, error) {
	importerService := do.MustInvoke[importer.Service](i)
	return api.NewServiceHandler(importerService), nil
}

func newServiceConfig(i do.Injector) (*serviceregistry.ServiceConfig, error) {
	logger := do.MustInvoke[log.Logger](i)
	validator := do.MustInvoke[protovalidate.Validator](i)
	authComponents := do.MustInvoke[*authsdk.Components](i)
	apiServer := do.MustInvoke[importerv1connect.ImporterServiceHandler](i)

	config := serviceregistry.NewService(importerv1connect.ImporterServiceName, importerv1connect.RegisterImporterServiceHandler, apiServer,
		interceptors.TraceInterceptor(),
		interceptors.ErrorInterceptor(),
		interceptors.ValidateInterceptor(validator, nil),
		interceptors.ReadOnlyFieldInterceptor(),
		interceptors.ConnectInterceptor(authComponents, logger, "IMPORT"),
	)
	config.RegisterHTTP = api.RegisterImporterHTTPRoutes
	return config, nil
}
