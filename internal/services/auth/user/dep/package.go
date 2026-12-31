package dep

import (
	"buf.build/go/protovalidate"
	"github.com/otpki/otpki-pkg/log"
	userPBConnect "github.com/otpki/otpki/gen/otpki/public/auth/user/v1/userv1connect"
	"github.com/otpki/otpki/internal/database"
	"github.com/otpki/otpki/internal/services/auth/user"
	"github.com/otpki/otpki/internal/services/auth/user/api"
	"github.com/otpki/otpki/internal/services/auth/user/local"
	"github.com/otpki/otpki/pkg/api/interceptors"
	reg "github.com/otpki/otpki/pkg/api/serviceregistry"
	"github.com/otpki/otpki/pkg/config"
	"github.com/otpki/otpki/pkg/dependency"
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

func newLocalStore(i do.Injector) (user.Store, error) {
	db := do.MustInvoke[database.Querier](i)
	conf := do.MustInvoke[config.Config](i)

	store := user.Store(local.NewStore(db))
	return user.WrapStore(store, conf), nil
}

func newAPIService(i do.Injector) (userPBConnect.UserServiceHandler, error) {
	store := do.MustInvoke[user.Store](i)
	if dependency.IsLocalAndAuthWrapped[user.Store, local.Store](store) {
		return api.NewServiceHandler(store), nil
	}
	return api.NewServiceHandlerLimited(store), nil
}

func newServiceConfig(i do.Injector) (*reg.ServiceConfig, error) {
	logger := do.MustInvoke[log.Logger](i)
	validator := do.MustInvoke[protovalidate.Validator](i)
	authComponents := do.MustInvoke[*authsdk.Components](i)
	apiServer := do.MustInvoke[userPBConnect.UserServiceHandler](i)

	return reg.NewService(userPBConnect.UserServiceName, userPBConnect.RegisterUserServiceHandler, apiServer,
		interceptors.TraceInterceptor(),
		interceptors.ErrorInterceptor(),
		interceptors.ValidateInterceptor(validator, nil),
		interceptors.ReadOnlyFieldInterceptor(),
		interceptors.ConnectInterceptor(authComponents, logger, "AUTH"),
	), nil
}
