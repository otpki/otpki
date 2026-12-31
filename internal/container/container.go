package container

import (
	"context"
	"net/http"
	"slices"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/otpki/otpki-pkg/log"
	authDep "github.com/otpki/otpki/internal/container/dep/auth"
	enrollmentDep "github.com/otpki/otpki/internal/container/dep/enrollment"
	issuanceDep "github.com/otpki/otpki/internal/container/dep/issuance"
	validationDep "github.com/otpki/otpki/internal/container/dep/validation"
	"github.com/otpki/otpki/internal/database"
	apiHTTP "github.com/otpki/otpki/pkg/api/http"
	"github.com/otpki/otpki/pkg/api/router"
	reg "github.com/otpki/otpki/pkg/api/serviceregistry"
	"github.com/otpki/otpki/pkg/config"
	"github.com/otpki/otpki/pkg/sdk/otelproviders"
	compiletime "github.com/otpki/otpki/pkg/sdk/plugin"
	"github.com/samber/do/v2"
	"github.com/samber/oops"
)

type Container struct {
	do.Injector // Root injector
}

type servicePackage struct {
	scopeName string
	useLocal  bool
	service   func(do.Injector)
	local     func(do.Injector)
	rpc       func(do.Injector)
}

// configureServiceWiring adjusts the service packages and binds edition-specific
// shared dependencies. enterprise overrides it to wire the RPC client packages.
var configureServiceWiring = func(_ do.Injector, _ config.Config, packages []servicePackage) []servicePackage {
	return packages
}

func New() *Container {
	i := do.New(Package, do.Lazy(newHTTPServer), do.Lazy(newDBQuerier))
	return &Container{i}
}

func (c *Container) GetApp() *apiHTTP.Server {
	otelproviders.RegisterMetrics(c)
	conf := do.MustInvoke[config.Config](c.Injector)

	pluginRegistry := do.MustInvoke[*compiletime.Registry](c.Injector)
	protocols := pluginRegistry.Protocols()
	protocolIDs := make([]compiletime.ProtocolID, 0, len(protocols))
	for id := range protocols {
		protocolIDs = append(protocolIDs, id)
	}
	slices.Sort(protocolIDs)
	for _, id := range protocolIDs {
		if err := protocols[id].Configure(c.Injector, conf); err != nil {
			panic(err)
		}
	}

	services := []servicePackage{
		// auth service is always local to issuance service unless pubsub is enabled
		{"authScope", conf.App.IssuanceService || !conf.PubSub.Enabled, authDep.Service, authDep.Local, nil},
	}
	// issuance scope also exists on a standalone ES, the enrollment UI needs
	// the limited CA/profile/end-entity/publisher APIs, backed by RPC clients
	if conf.App.IssuanceService || conf.App.EnrollmentService {
		services = append(services, servicePackage{"issuanceScope", conf.App.IssuanceService, issuanceDep.Service, issuanceDep.Local, nil})
		// ES DB is always run local to the IS instance. A standalone ES is basically like a proxy (for now), hence why `enrollmentScope` is enabled when the issuance service is enabled
		services = append(services, servicePackage{"enrollmentScope", conf.App.IssuanceService, enrollmentDep.Service, enrollmentDep.Local, nil})
	}
	if conf.App.ValidationService {
		// validation impls always run in-process. their CA store resolves from
		// the issuance dep, local on IS, RPC client on a remote VS
		services = append(services, servicePackage{"validationScope", true, validationDep.Service, validationDep.Local, nil})
	}
	// rpc packages are bound per-edition
	services = configureServiceWiring(c.Injector, conf, services)

	scopes := make([]*do.Scope, 0, len(services))

	for _, svc := range services {
		scopes = append(scopes, c.Scope(svc.scopeName, svc.service))

		switch {
		case svc.useLocal:
			svc.local(c.Injector)
		case svc.rpc != nil:
			svc.rpc(c.Injector)
		default:
			svc.local(c.Injector)
		}
	}

	serviceConfigs := make(map[string]*reg.ServiceConfig)

	for _, scope := range scopes {
		configs := do.MustInvoke[[]*reg.ServiceConfig](scope)
		for _, sc := range configs {
			serviceConfigs[sc.Name] = sc
		}
	}

	pluginNetwork := compiletime.Network{}
	for _, id := range protocolIDs {
		contributor, ok := protocols[id].(compiletime.NetworkContributor)
		if !ok {
			continue
		}
		contribution, err := contributor.Network(c.Injector, conf)
		if err != nil {
			panic(err)
		}
		if err := pluginNetwork.Merge(contribution); err != nil {
			panic(err)
		}
	}
	for _, sc := range pluginNetwork.ConnectRPC {
		if _, exists := serviceConfigs[sc.Name]; exists {
			panic("duplicate service registration: " + sc.Name)
		}
		serviceConfigs[sc.Name] = sc
	}

	do.ProvideValue(c.Injector, pluginNetwork)
	do.ProvideValue(c.Injector, reg.NewServiceRegistry(serviceConfigs))
	return do.MustInvoke[*apiHTTP.Server](c.Injector)
}

func newDBQuerier(i do.Injector) (database.Querier, error) {
	pool, err := do.Invoke[*pgxpool.Pool](i)
	if err != nil {
		return nil, err
	}
	conf := do.MustInvoke[config.Config](i)
	if err := database.VerifyRuntime(do.MustInvoke[context.Context](i), pool, conf.TenantPolicy(), conf.Backends.Postgres.Schema); err != nil {
		return nil, err
	}
	return database.NewDatabase(pool, conf.TenantPolicy(), conf.Backends.Postgres.Schema), nil
}

func newHTTPServer(i do.Injector) (*apiHTTP.Server, error) {
	ctx := do.MustInvoke[context.Context](i)
	conf := do.MustInvoke[config.Config](i)
	logger := do.MustInvoke[log.Logger](i)
	r := do.MustInvoke[*http.ServeMux](i)
	registry := do.MustInvoke[*reg.ServiceRegistry](i)
	pluginNetwork := do.MustInvoke[compiletime.Network](i)

	if err := router.RegisterHandlers(r, registry); err != nil {
		return nil, err
	}
	if err := pluginNetwork.RegisterHTTP(r); err != nil {
		return nil, err
	}

	if conf.Server.EnableWebUI {
		if UIServed(conf) {
			if err := RegisterUI(r, logger, conf); err != nil {
				return nil, err
			}
		} else {
			logger.Info().Msg("web UI disabled: no issuance or enrollment service enabled")
		}
	}

	var handler http.Handler = r
	server := apiHTTP.NewServer(conf, logger, handler)
	networkRuntime, err := compiletime.NewNetworkRuntime(ctx, pluginNetwork)
	if err != nil {
		return nil, oops.Errorf("prepare protocol network runtime: %w", err)
	}
	if networkRuntime.HasEndpoints() {
		server.WithCompanions(networkRuntime)
	}
	return authDep.Attach(i, server)
}
