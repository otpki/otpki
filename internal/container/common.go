package container

import (
	"context"
	"net/http"
	"os"

	"buf.build/go/protovalidate"
	"github.com/otpki/otpki-pkg/healthcheck"
	"github.com/otpki/otpki-pkg/log"
	generatedPlugins "github.com/otpki/otpki/gen/plugins"
	"github.com/otpki/otpki/internal/container/dep/tasks"
	envCryptoDep "github.com/otpki/otpki/internal/services/envcrypto/dep"
	"github.com/otpki/otpki/pkg/api/router"
	reg "github.com/otpki/otpki/pkg/api/serviceregistry"
	"github.com/otpki/otpki/pkg/config"
	"github.com/otpki/otpki/pkg/nonce"
	"github.com/otpki/otpki/pkg/outboundtls"
	"github.com/otpki/otpki/pkg/sdk/otelproviders"
	compiletime "github.com/otpki/otpki/pkg/sdk/plugin"
	spfystate "github.com/otpki/otpki/pkg/spfy/anchor"
	spfyDep "github.com/otpki/otpki/pkg/spfy/dep"
	"github.com/samber/do/v2"
	otelLog "go.opentelemetry.io/otel/log"
)

var Package = do.Package(
	do.Lazy(newOutboundTLSPolicy),
	do.Lazy(newOutboundHTTPTransport),
	do.Bind[*http.Transport, http.RoundTripper](),
	do.Lazy(newContext),
	do.Lazy(newScopeSource),
	do.Lazy(newLogger),
	do.Lazy(newNonceManager),
	do.Lazy(newProtoValidateInterceptor),
	do.Lazy(newHealthServer),
	do.Lazy(newRouter),
	do.Lazy(newConfig),
	do.Lazy(newCompiletimePluginRegistry),

	otelproviders.Package,
	envCryptoDep.Package,
	spfyDep.Package,
	tasks.Package,
)

func newContext(_ do.Injector) (context.Context, error) {
	return context.Background(), nil
}

func newOutboundTLSPolicy(i do.Injector) (*outboundtls.Policy, error) {
	conf := do.MustInvoke[config.Config](i)
	if conf.TenantPolicy().Required {
		return nil, nil
	}
	return conf.OutboundTLS.Load()
}

func newOutboundHTTPTransport(i do.Injector) (*http.Transport, error) {
	policy := do.MustInvoke[*outboundtls.Policy](i)
	transport := policy.HTTPTransport(nil)
	if transport.TLSClientConfig != nil && transport.TLSClientConfig.InsecureSkipVerify {
		do.MustInvoke[log.Logger](i).Warn().Msg("Standalone outbound TLS allows unverified server certificates. Set OTPKI_OUTBOUND_TLS_VERIFY=true to require verification.")
	}
	return transport, nil
}

func newLogger(i do.Injector) (log.Logger, error) {
	conf := do.MustInvoke[config.Config](i)
	logProvider := do.MustInvoke[otelLog.LoggerProvider](i)
	otelLogger := logProvider.Logger("OTPKI-Logger")
	logger := log.GetDefaultLogger(os.Stdout, otelLogger).Level(conf.Log.Level)
	conf.WarnDefaultSecrets(log.NewSlogAdapter(logger, "config"))
	return logger, nil
}

func newNonceManager(i do.Injector) (nonce.Manager, error) {
	conf := do.MustInvoke[config.Config](i)
	store := do.MustInvokeNamed[spfystate.Store[[]byte]](i, conf.StateStores.Nonce.Config)
	return nonce.NewPubStateNonceManager(conf, store), nil
}

func newProtoValidateInterceptor(_ do.Injector) (protovalidate.Validator, error) {
	return protovalidate.New()
}

func newHealthServer(_ do.Injector) (*healthcheck.HealthServer, error) {
	// Mark the aggregate health service as serving so /healthz works for probes.
	return healthcheck.NewHealthServer(), nil
}

func newRouter(i do.Injector) (*http.ServeMux, error) {
	healthServer := do.MustInvoke[*healthcheck.HealthServer](i)
	registry := do.MustInvoke[*reg.ServiceRegistry](i)

	return router.CreateBaseRouter(append(registry.GetAllServiceNames(), healthcheck.HealthV1ServiceName), healthServer), nil
}

func newConfig(i do.Injector) (config.Config, error) {
	_ = i // Only Enterprise resolves deployment configuration through the injector.
	cfg, err := config.LoadConfig()
	return cfg, err
}

func newCompiletimePluginRegistry(do.Injector) (*compiletime.Registry, error) {
	registry := compiletime.NewRegistry()
	if err := generatedPlugins.RegisterAll(registry); err != nil {
		return nil, err
	}
	return registry, nil
}
