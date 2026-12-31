package dep

import (
	queryv1 "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"buf.build/go/protovalidate"
	"github.com/otpki/otpki-pkg/log"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	certificatev1 "github.com/otpki/otpki/gen/otpki/common/core/certificate/v1"
	importerv1 "github.com/otpki/otpki/gen/otpki/common/core/importer/v1"
	certificatePBConnect "github.com/otpki/otpki/gen/otpki/public/issuance/certificate/v1/certificatev1connect"
	"github.com/otpki/otpki/internal/database"
	"github.com/otpki/otpki/internal/services/auth/workitem"
	"github.com/otpki/otpki/internal/services/issuance/certificate"
	"github.com/otpki/otpki/internal/services/issuance/certificate/api"
	"github.com/otpki/otpki/internal/services/issuance/certificate/local"
	"github.com/otpki/otpki/internal/services/issuance/certificateauthority"
	"github.com/otpki/otpki/internal/services/issuance/certificateprofile"
	"github.com/otpki/otpki/internal/services/issuance/publishers"
	publisherLocal "github.com/otpki/otpki/internal/services/issuance/publishers/local"
	"github.com/otpki/otpki/pkg/api/interceptors"
	reg "github.com/otpki/otpki/pkg/api/serviceregistry"
	"github.com/otpki/otpki/pkg/config"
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
		do.MustInvoke[certificate.Store](i).ExportCertificates,
		func(ed *importerv1.ExportData, data []*certificatev1.Certificate) {
			ed.Certificates = data
		},
		func(ep *importerv1.ExportPagination) *queryv1.PaginationRequest { return ep.Certificates },
	), nil
}

func newImporter(i do.Injector) (importerPkg.Func, error) {
	return importerPkg.Importer(importerPkg.Spec[*certificatev1.Certificate]{
		Table: "certificates",
		Key: []importerPkg.KeyColumn[*certificatev1.Certificate]{
			{Column: "id", Accessor: func(certificate *certificatev1.Certificate) string { return certificate.GetIdUUID().String() }},
		},
		Import: do.MustInvoke[certificate.Store](i).ImportCertificates,
		Data:   func(ed *importerv1.ExportData) []*certificatev1.Certificate { return ed.Certificates },
	}), nil
}

func newLocalStore(i do.Injector) (certificate.Store, error) {
	conf := do.MustInvoke[config.Config](i)
	var store certificate.Store = local.NewService(
		local.NewStore(do.MustInvoke[database.Querier](i), do.MustInvoke[*compiletime.Registry](i).CertificateAuthorities()),
		authsdk.UnwrapAuth(do.MustInvoke[certificateauthority.Store](i)),
		authsdk.UnwrapAuth(do.MustInvoke[certificateprofile.Store](i)),
		do.MustInvoke[publishers.Service](i),
		authsdk.UnwrapAuth(do.MustInvoke[workitem.Store](i)),
	)
	do.MustInvoke[*workitem.HandlerRegistry](i).Register(authPB.Resource_RESOURCE_CERTIFICATE, local.RevocationHandler{Store: store, Outbox: do.MustInvoke[*publisherLocal.Outbox](i)})
	return certificate.WrapStore(store, conf), nil
}

func newAPIService(i do.Injector) (certificatePBConnect.CertificateServiceHandler, error) {
	return api.NewServiceHandler(do.MustInvoke[certificate.Store](i)), nil
}

func newServiceConfig(i do.Injector) (*reg.ServiceConfig, error) {
	logger := do.MustInvoke[log.Logger](i)
	validator := do.MustInvoke[protovalidate.Validator](i)
	authComponents := do.MustInvoke[*authsdk.Components](i)
	apiServer := do.MustInvoke[certificatePBConnect.CertificateServiceHandler](i)

	return reg.NewService(certificatePBConnect.CertificateServiceName, certificatePBConnect.RegisterCertificateServiceHandler, apiServer,
		interceptors.TraceInterceptor(),
		interceptors.ErrorInterceptor(),
		interceptors.ValidateInterceptor(validator, nil),
		interceptors.ReadOnlyFieldInterceptor(),
		interceptors.ConnectInterceptor(authComponents, logger, "IS"),
	), nil
}
