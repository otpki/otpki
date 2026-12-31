package dep

import (
	queryv1 "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"buf.build/go/protovalidate"
	"github.com/otpki/otpki-pkg/log"
	certificate_profilev1 "github.com/otpki/otpki/gen/otpki/common/core/certificate_profile/v1"
	importerv1 "github.com/otpki/otpki/gen/otpki/common/core/importer/v1"
	certProfilePBConnect "github.com/otpki/otpki/gen/otpki/public/issuance/certificate_profile/v1/certificate_profilev1connect"
	"github.com/otpki/otpki/internal/database"
	"github.com/otpki/otpki/internal/services/issuance/certificateprofile"
	"github.com/otpki/otpki/internal/services/issuance/certificateprofile/api"
	"github.com/otpki/otpki/internal/services/issuance/certificateprofile/local"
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
		do.MustInvoke[certificateprofile.Store](i).ExportCertificateProfiles,
		func(ed *importerv1.ExportData, data []*certificate_profilev1.CertificateProfile) {
			ed.CertificateProfiles = data
		},
		func(ep *importerv1.ExportPagination) *queryv1.PaginationRequest { return ep.CertificateProfiles },
	), nil
}

func newImporter(i do.Injector) (importerPkg.Func, error) {
	return importerPkg.Importer(importerPkg.Spec[*certificate_profilev1.CertificateProfile]{
		Table: "certificate_profiles",
		Key: []importerPkg.KeyColumn[*certificate_profilev1.CertificateProfile]{{
			Column: "id", Accessor: func(cp *certificate_profilev1.CertificateProfile) string { return cp.GetIdUUID().String() },
		}},
		Import: do.MustInvoke[certificateprofile.Store](i).ImportCertificateProfiles,
		Data: func(ed *importerv1.ExportData) []*certificate_profilev1.CertificateProfile {
			return ed.CertificateProfiles
		},
	}), nil
}

func newLocalStore(i do.Injector) (certificateprofile.Store, error) {
	db := do.MustInvoke[database.Querier](i)
	conf := do.MustInvoke[config.Config](i)
	registry := do.MustInvoke[*compiletime.Registry](i)

	store := certificateprofile.Store(local.NewStore(db, registry.CertificateAuthorities()))
	return certificateprofile.WrapStore(store, conf), nil
}

func newAPIService(i do.Injector) (certProfilePBConnect.CertificateProfileServiceHandler, error) {
	certProfileStore := do.MustInvoke[certificateprofile.Store](i)
	if dependency.IsLocalAndAuthWrapped[certificateprofile.Store, local.Store](certProfileStore) {
		return api.NewServiceHandler(certProfileStore), nil
	}
	return api.NewServiceHandlerLimited(certProfileStore), nil
}

func newServiceConfig(i do.Injector) (*reg.ServiceConfig, error) {
	logger := do.MustInvoke[log.Logger](i)
	validator := do.MustInvoke[protovalidate.Validator](i)
	authComponents := do.MustInvoke[*authsdk.Components](i)
	apiServer := do.MustInvoke[certProfilePBConnect.CertificateProfileServiceHandler](i)

	return reg.NewService(certProfilePBConnect.CertificateProfileServiceName, certProfilePBConnect.RegisterCertificateProfileServiceHandler, apiServer,
		interceptors.TraceInterceptor(),
		interceptors.ErrorInterceptor(),
		interceptors.ValidateInterceptor(validator, nil),
		interceptors.ReadOnlyFieldInterceptor(),
		interceptors.ConnectInterceptor(authComponents, logger, "IS"),
	), nil
}
