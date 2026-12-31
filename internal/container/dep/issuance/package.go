package enrollment

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/otpki/otpki-pkg/log"
	enrollmentRequestDep "github.com/otpki/otpki/internal/services/enrollment/enrollmentrequest/dep"
	"github.com/otpki/otpki/internal/services/envcrypto"
	importerDep "github.com/otpki/otpki/internal/services/importer/dep"
	issuedCertDep "github.com/otpki/otpki/internal/services/issuance/certificate/dep"
	caDep "github.com/otpki/otpki/internal/services/issuance/certificateauthority/dep"
	certExtDep "github.com/otpki/otpki/internal/services/issuance/certificateextension/dep"
	certProfDep "github.com/otpki/otpki/internal/services/issuance/certificateprofile/dep"
	endEntityDep "github.com/otpki/otpki/internal/services/issuance/endentity/dep"
	"github.com/otpki/otpki/internal/services/issuance/endentityprofile"
	endEntityProfileDep "github.com/otpki/otpki/internal/services/issuance/endentityprofile/dep"
	extKeyUsageDep "github.com/otpki/otpki/internal/services/issuance/extendedkeyusage/dep"
	"github.com/otpki/otpki/internal/services/issuance/key"
	keyDep "github.com/otpki/otpki/internal/services/issuance/key/dep"
	"github.com/otpki/otpki/internal/services/issuance/keystorageconfig"
	keyStorageConfigDep "github.com/otpki/otpki/internal/services/issuance/keystorageconfig/dep"
	metricsDep "github.com/otpki/otpki/internal/services/issuance/metrics/dep"
	protocolConfigDep "github.com/otpki/otpki/internal/services/issuance/protocolconfig/dep"
	"github.com/otpki/otpki/internal/services/issuance/publishers"
	publisherDep "github.com/otpki/otpki/internal/services/issuance/publishers/dep"
	secretShareDep "github.com/otpki/otpki/internal/services/issuance/secretshare/dep"
	taskLogDep "github.com/otpki/otpki/internal/services/issuance/tasklog/dep"
	taskDep "github.com/otpki/otpki/internal/services/issuance/tasks/dep"
	versionDep "github.com/otpki/otpki/internal/services/issuance/version/dep"
	reg "github.com/otpki/otpki/pkg/api/serviceregistry"
	"github.com/otpki/otpki/pkg/config"
	compiletime "github.com/otpki/otpki/pkg/sdk/plugin"
	"github.com/otpki/otpki/pkg/sdk/plugin/keydriver"
	plugins "github.com/otpki/otpki/pkg/sdk/plugin/publisher"
	"github.com/otpki/otpki/pkg/spfy/anchor"
	"github.com/otpki/otpki/pkg/tenancy"
	"github.com/samber/do/v2"
)

var Local = do.Package(
	do.Lazy(newLocalSentinel), // keep track of caller's intent
	do.Lazy(newKeyDriverPluginMap),
	do.Lazy(newActivationStateStore),
	do.Lazy(newPublisherPluginMap),
	do.Lazy(newPublisherRegistry),

	caDep.Local,
	certExtDep.Local,
	certProfDep.Local,
	enrollmentRequestDep.Local,
	endEntityDep.Local,
	endEntityProfileDep.Local,
	extKeyUsageDep.Local,
	issuedCertDep.Local,
	keyDep.Local,
	keyStorageConfigDep.Local,
	protocolConfigDep.Local,
	publisherDep.Local,
	taskLogDep.Local,
	importerDep.Local,
	versionDep.Local,

	taskDep.Package,
	bootstrapIssuance, // any time we have a local DB, ensure the "empty" end entity profile exists
)

var Service = do.Package(
	do.Lazy(newServiceConfig),
)

// keep track of the caller's intent
type sentinel string

func newLocalSentinel(_ do.Injector) (sentinel, error) {
	return "local", nil
}

func newKeyDriverPluginMap(i do.Injector) (map[keydriver.ID]keydriver.Plugin, error) {
	drivers := do.MustInvoke[*compiletime.Registry](i).KeyDrivers()
	policy := do.MustInvoke[config.Config](i).TenantPolicy()
	for id, driver := range drivers {
		if configurable, ok := driver.(interface{ ConfigureDependencies(do.Injector) error }); ok {
			if err := configurable.ConfigureDependencies(i); err != nil {
				return nil, fmt.Errorf("configure key driver %s dependencies: %w", id, err)
			}
		}
		if scoped, ok := driver.(interface{ ConfigureTenancy(tenancy.Policy) error }); ok {
			if err := scoped.ConfigureTenancy(policy); err != nil {
				return nil, fmt.Errorf("configure key driver %s tenancy: %w", id, err)
			}
		}
	}
	return drivers, nil
}

func newPublisherRegistry(i do.Injector) (publishers.Registry, error) {
	specs := do.MustInvoke[*compiletime.Registry](i).Publishers()
	all := make([]plugins.PublisherSpec, 0, len(specs))
	for _, spec := range specs {
		all = append(all, spec)
	}
	return publishers.NewRegistry(all...), nil
}

type keyProvider struct{ s key.Service }

func (k *keyProvider) GetKey(ctx context.Context, id uuid.UUID) (plugins.KeyData, error) {
	return k.s.GetKey(ctx, id)
}

func newPublisherPluginMap(i do.Injector) (map[string]plugins.PublisherPlugin, error) {
	ks := do.MustInvoke[key.Service](i)
	logger := do.MustInvoke[log.Logger](i)
	specs := do.MustInvoke[*compiletime.Registry](i).Publishers()
	m := make(map[string]plugins.PublisherPlugin, len(specs))
	kp := &keyProvider{s: ks}
	for _, spec := range specs {
		publisher := spec.NewPublisher(logger, kp)
		if configurable, ok := publisher.(interface{ ConfigureDependencies(do.Injector) error }); ok {
			if err := configurable.ConfigureDependencies(i); err != nil {
				return nil, fmt.Errorf("configure publisher %s dependencies: %w", spec.PublisherType, err)
			}
		}
		m[spec.PublisherType] = publisher
	}
	return m, nil
}

func newActivationStateStore(i do.Injector) (*keystorageconfig.ActivationStore, error) {
	conf := do.MustInvoke[config.Config](i)
	store := do.MustInvokeNamed[anchor.Store[[]byte]](i, conf.StateStores.KeyActivation.Config)
	envCryptoSvc := do.MustInvoke[envcrypto.Service](i)
	return keystorageconfig.NewActivationStore(store, envCryptoSvc, conf.App.Keyspace, conf.StateStores.KeyActivation.TTL), nil
}

func bootstrapIssuance(i do.Injector) {
	logger := do.MustInvoke[log.Logger](i)
	eeProfileStore := do.MustInvoke[endentityprofile.Store](i)
	ctx := do.MustInvoke[context.Context](i)

	if err := eeProfileStore.BootstrapEndEntityProfile(ctx); err != nil {
		logger.Err(err).Msg("Failed to bootstrap empty end entity profile")
		panic(err)
	}
}

func newServiceConfig(i do.Injector) ([]*reg.ServiceConfig, error) {
	s := do.MustInvoke[sentinel](i)
	scopes := make([]*do.Scope, 0, 16) // constant 16 is the max num of services, not a hard cap
	switch s {
	case "local":
		// TODO: filter out more APIs to be "IS-only"
		scopes = append(scopes,
			i.Scope("taskLogAPIScope", taskLogDep.API),
			i.Scope("metricsAPIScope", metricsDep.API),
			i.Scope("secretShareAPIScope", secretShareDep.API),
			i.Scope("importerAPIScope", importerDep.API),
			i.Scope("versionAPIScope", versionDep.API),
			i.Scope("certExtAPIScope", certExtDep.API),
			i.Scope("extKeyUsageAPIScope", extKeyUsageDep.API),
			i.Scope("keyStorageConfigAPIScope", keyStorageConfigDep.API),
			i.Scope("keyAPIScope", keyDep.API),
		)
		fallthrough
	case "rpc":
		scopes = append(scopes,
			i.Scope("issuedCertAPIScope", issuedCertDep.API),
			i.Scope("caAPIScope", caDep.API),
			i.Scope("certProfAPIScope", certProfDep.API),
			i.Scope("endEntityAPIScope", endEntityDep.API),
			i.Scope("endEntityProfileAPIScope", endEntityProfileDep.API),
			i.Scope("publisherAPIScope", publisherDep.API),
		)
	}
	configs := make([]*reg.ServiceConfig, len(scopes))
	for j, scope := range scopes {
		configs[j] = do.MustInvoke[*reg.ServiceConfig](scope)
	}
	return configs, nil
}
