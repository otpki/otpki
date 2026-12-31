package dep

import (
	"buf.build/go/protovalidate"
	"github.com/otpki/otpki-pkg/log"
	clientcertPBConnect "github.com/otpki/otpki/gen/otpki/public/auth/client_cert/v1/client_certv1connect"
	"github.com/otpki/otpki/internal/database"
	"github.com/otpki/otpki/internal/services/auth/clientcert"
	"github.com/otpki/otpki/internal/services/auth/clientcert/api"
	"github.com/otpki/otpki/internal/services/auth/clientcert/local"
	"github.com/otpki/otpki/internal/services/auth/user"
	"github.com/otpki/otpki/internal/services/issuance/key"
	"github.com/otpki/otpki/internal/services/issuance/keystorageconfig"
	"github.com/otpki/otpki/pkg/api/interceptors"
	reg "github.com/otpki/otpki/pkg/api/serviceregistry"
	"github.com/otpki/otpki/pkg/config"
	authsdk "github.com/otpki/otpki/pkg/sdk/auth"
	"github.com/samber/do/v2"
)

var Local = do.Package(
	do.Lazy(newLocalStore),
	do.Lazy(newLocalService),
)

var API = do.Package(
	do.Lazy(newAPIService),
	do.Lazy(newServiceConfig),
)

func newLocalStore(i do.Injector) (clientcert.Store, error) {
	db := do.MustInvoke[database.Querier](i)
	conf := do.MustInvoke[config.Config](i)
	keyService := do.MustInvoke[key.Service](i)
	kscStore := do.MustInvoke[keystorageconfig.Store](i)
	kscService := do.MustInvoke[keystorageconfig.Service](i)

	store := clientcert.Store(local.NewStore(db, keyService, kscStore, kscService))
	return clientcert.WrapStore(store, conf), nil
}

func newLocalService(i do.Injector) (clientcert.Service, error) {
	issuerStore := do.MustInvoke[clientcert.Store](i)
	userStore := do.MustInvoke[user.Store](i)
	keyService := do.MustInvoke[key.Service](i)
	conf := do.MustInvoke[config.Config](i)

	return clientcert.WrapService(local.NewService(issuerStore, userStore, keyService), conf), nil
}

func newAPIService(i do.Injector) (clientcertPBConnect.ClientCertificateServiceHandler, error) {
	return api.NewServiceHandler(
		do.MustInvoke[clientcert.Store](i),
		do.MustInvoke[clientcert.Service](i),
	), nil
}

func newServiceConfig(i do.Injector) (*reg.ServiceConfig, error) {
	logger := do.MustInvoke[log.Logger](i)
	validator := do.MustInvoke[protovalidate.Validator](i)
	authComponents := do.MustInvoke[*authsdk.Components](i)
	apiServer := do.MustInvoke[clientcertPBConnect.ClientCertificateServiceHandler](i)

	return reg.NewService(clientcertPBConnect.ClientCertificateServiceName, clientcertPBConnect.RegisterClientCertificateServiceHandler, apiServer,
		interceptors.TraceInterceptor(),
		interceptors.ErrorInterceptor(),
		interceptors.ValidateInterceptor(validator, nil),
		interceptors.ReadOnlyFieldInterceptor(),
		interceptors.ConnectInterceptor(authComponents, logger, "AUTH"),
	), nil
}
