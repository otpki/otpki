package dep

import (
	queryv1 "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"buf.build/go/protovalidate"
	"github.com/otpki/otpki-pkg/log"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	certificateAuthorityPB "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	importerPB "github.com/otpki/otpki/gen/otpki/common/core/importer/v1"
	caConnect "github.com/otpki/otpki/gen/otpki/public/issuance/certificate_authority/v1/certificate_authorityv1connect"
	"github.com/otpki/otpki/internal/database"
	"github.com/otpki/otpki/internal/services/auth/workitem"
	"github.com/otpki/otpki/internal/services/issuance/certificate"
	"github.com/otpki/otpki/internal/services/issuance/certificateauthority"
	"github.com/otpki/otpki/internal/services/issuance/certificateauthority/api"
	"github.com/otpki/otpki/internal/services/issuance/certificateauthority/local"
	"github.com/otpki/otpki/internal/services/issuance/certificateextension"
	"github.com/otpki/otpki/internal/services/issuance/certificateprofile"
	"github.com/otpki/otpki/internal/services/issuance/extendedkeyusage"
	"github.com/otpki/otpki/internal/services/issuance/key"
	"github.com/otpki/otpki/internal/services/issuance/publishers"
	"github.com/otpki/otpki/pkg/api/interceptors"
	reg "github.com/otpki/otpki/pkg/api/serviceregistry"
	"github.com/otpki/otpki/pkg/config"
	"github.com/otpki/otpki/pkg/dependency"
	importerPkg "github.com/otpki/otpki/pkg/importer"
	authsdk "github.com/otpki/otpki/pkg/sdk/auth"
	compiletime "github.com/otpki/otpki/pkg/sdk/plugin"
	sdk "github.com/otpki/otpki/pkg/sdk/plugin/certificateauthority"
	"github.com/samber/do/v2"
)

var Local = do.Package(
	do.Lazy(newCertificateAuthorityProviderMap),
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
		do.MustInvoke[certificateauthority.Store](i).ExportCertificateAuthorities,
		func(data *importerPB.ExportData, authorities []*certificateAuthorityPB.CertificateAuthority) {
			data.CertificateAuthorities = authorities
		},
		func(pagination *importerPB.ExportPagination) *queryv1.PaginationRequest {
			return pagination.CertificateAuthorities
		},
	), nil
}

func newImporter(i do.Injector) (importerPkg.Func, error) {
	store := do.MustInvoke[certificateauthority.Store](i)
	return importerPkg.Importer(importerPkg.Spec[*certificateAuthorityPB.CertificateAuthority]{
		Table: "certificate_authorities",
		Key: []importerPkg.KeyColumn[*certificateAuthorityPB.CertificateAuthority]{{
			Column: "id", Accessor: func(ca *certificateAuthorityPB.CertificateAuthority) string { return ca.GetIdUUID().String() },
		}},
		Import: store.ImportCertificateAuthorities,
		Data: func(data *importerPB.ExportData) []*certificateAuthorityPB.CertificateAuthority {
			return data.CertificateAuthorities
		},
	}), nil
}

func newLocalService(i do.Injector) (certificateauthority.Service, error) {
	store := do.MustInvoke[certificateauthority.Store](i)
	profiles := do.MustInvoke[certificateprofile.Store](i)
	keys := do.MustInvoke[key.Service](i)
	// Certificate persistence is internal to CA operations (issuance,
	// rollover, revocation) that carry their own CA-scoped permissions, so the
	// store is unwrapped. per-caller CERTIFICATE permissions belong to the
	// certificate API.
	certificates := authsdk.UnwrapAuth(do.MustInvoke[certificate.Store](i))
	publisherService := do.MustInvoke[publishers.Service](i)
	providers := do.MustInvoke[map[sdk.ID]sdk.Provider](i)
	wi := do.MustInvoke[workitem.Store](i)
	certExts := do.MustInvoke[certificateextension.Store](i)
	ekus := do.MustInvoke[extendedkeyusage.Store](i)
	conf := do.MustInvoke[config.Config](i)
	registry := do.MustInvoke[*workitem.HandlerRegistry](i)
	svc := local.NewService(do.MustInvoke[log.Logger](i), store, profiles, keys, certificates, publisherService, providers, wi, certExts, ekus, do.MustInvoke[database.Querier](i))
	registry.Register(authPB.Resource_RESOURCE_CERTIFICATE_AUTHORITY, svc.WorkItemHandler())
	return certificateauthority.WrapService(svc, conf), nil
}

func newLocalStore(i do.Injector) (certificateauthority.Store, error) {
	db := do.MustInvoke[database.Querier](i)
	conf := do.MustInvoke[config.Config](i)
	store := certificateauthority.Store(local.NewStore(db, do.MustInvoke[map[sdk.ID]sdk.Provider](i)))
	return certificateauthority.WrapStore(store, conf), nil
}

func newAPIService(i do.Injector) (caConnect.CertificateAuthorityServiceHandler, error) {
	store := do.MustInvoke[certificateauthority.Store](i)
	if !dependency.IsLocalAndAuthWrapped[certificateauthority.Store, local.Store](store) {
		return api.NewServiceHandlerLimited(store), nil
	}
	return api.NewServiceHandler(do.MustInvoke[certificateauthority.Service](i), store), nil
}

func newServiceConfig(i do.Injector) (*reg.ServiceConfig, error) {
	logger := do.MustInvoke[log.Logger](i)
	validator := do.MustInvoke[protovalidate.Validator](i)
	authComponents := do.MustInvoke[*authsdk.Components](i)
	apiServer := do.MustInvoke[caConnect.CertificateAuthorityServiceHandler](i)
	return reg.NewService(caConnect.CertificateAuthorityServiceName, caConnect.RegisterCertificateAuthorityServiceHandler, apiServer,
		interceptors.TraceInterceptor(),
		interceptors.ErrorInterceptor(),
		interceptors.ValidateInterceptor(validator, nil),
		interceptors.ReadOnlyFieldInterceptor(),
		interceptors.ConnectInterceptor(authComponents, logger, "IS"),
	), nil
}

func newCertificateAuthorityProviderMap(i do.Injector) (map[sdk.ID]sdk.Provider, error) {
	return do.MustInvoke[*compiletime.Registry](i).CertificateAuthorities(), nil
}
