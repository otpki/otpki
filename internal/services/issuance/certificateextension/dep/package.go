package dep

import (
	queryv1 "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"buf.build/go/protovalidate"
	"github.com/otpki/otpki-pkg/log"
	certificate_extensionv1 "github.com/otpki/otpki/gen/otpki/common/core/certificate_extension/v1"
	importerv1 "github.com/otpki/otpki/gen/otpki/common/core/importer/v1"
	certExtPBConnect "github.com/otpki/otpki/gen/otpki/public/issuance/certificate_extension/v1/certificate_extensionv1connect"
	"github.com/otpki/otpki/internal/database"
	"github.com/otpki/otpki/internal/services/issuance/certificateextension"
	"github.com/otpki/otpki/internal/services/issuance/certificateextension/api"
	"github.com/otpki/otpki/internal/services/issuance/certificateextension/local"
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
		do.MustInvoke[certificateextension.Store](i).ExportCertificateExtensions,
		func(ed *importerv1.ExportData, data []*certificate_extensionv1.CustomCertificateExtension) {
			ed.CustomCertificateExtensions = data
		},
		func(ep *importerv1.ExportPagination) *queryv1.PaginationRequest {
			return ep.CustomCertificateExtensions
		},
	), nil
}

func newImporter(i do.Injector) (importerPkg.Func, error) {
	return importerPkg.Importer(importerPkg.Spec[*certificate_extensionv1.CustomCertificateExtension]{
		Table: "custom_certificate_extensions",
		Key: []importerPkg.KeyColumn[*certificate_extensionv1.CustomCertificateExtension]{{
			Column: "id", Accessor: func(cce *certificate_extensionv1.CustomCertificateExtension) string {
				return cce.GetIdUUID().String()
			},
		}},
		Import: do.MustInvoke[certificateextension.Store](i).ImportCertificateExtensions,
		Data: func(ed *importerv1.ExportData) []*certificate_extensionv1.CustomCertificateExtension {
			return ed.CustomCertificateExtensions
		},
	}), nil
}

func newLocalStore(i do.Injector) (certificateextension.Store, error) {
	db := do.MustInvoke[database.Querier](i)
	conf := do.MustInvoke[config.Config](i)

	return certificateextension.WrapStore(local.NewStore(db), conf), nil
}

func newAPIService(i do.Injector) (certExtPBConnect.CertificateExtensionServiceHandler, error) {
	certExtStore := do.MustInvoke[certificateextension.Store](i)
	return api.NewServiceHandler(certExtStore), nil
}

func newServiceConfig(i do.Injector) (*reg.ServiceConfig, error) {
	logger := do.MustInvoke[log.Logger](i)
	validator := do.MustInvoke[protovalidate.Validator](i)
	authComponents := do.MustInvoke[*authsdk.Components](i)
	apiServer := do.MustInvoke[certExtPBConnect.CertificateExtensionServiceHandler](i)

	return reg.NewService(certExtPBConnect.CertificateExtensionServiceName, certExtPBConnect.RegisterCertificateExtensionServiceHandler, apiServer,
		interceptors.TraceInterceptor(),
		interceptors.ErrorInterceptor(),
		interceptors.ValidateInterceptor(validator, nil),
		interceptors.ReadOnlyFieldInterceptor(),
		interceptors.ConnectInterceptor(authComponents, logger, "IS"),
	), nil
}
