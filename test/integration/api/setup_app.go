package api

import (
	"context"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"dario.cat/mergo"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/otpki/otpki-pkg/log"
	"github.com/otpki/otpki/internal/container"
	"github.com/otpki/otpki/internal/database"
	apihttp "github.com/otpki/otpki/pkg/api/http"
	"github.com/otpki/otpki/pkg/config"
	"github.com/otpki/otpki/test/tools"
	"github.com/samber/do/v2"
)

func FullSetup(t *testing.T, permutation TestPermutation) *Client {
	t.Helper()
	dbPool := GetPreparedTestingDB(t)
	namespace := CreateTestingNamespace(t, dbPool, permutation)
	proxyTargets, injectors := StartAppInstances(t, permutation, dbPool, namespace)
	proxy := StartTLSProxy(t, proxyTargets...)
	return NewClient(t, proxy.Client(), proxy.URL, injectors)
}

func GetPreparedTestingDB(t *testing.T, migrationConfigs ...*tools.MigrationConfig) *pgxpool.Pool {
	t.Helper()
	dbPool := tools.StartTestDB(t, &tools.DBConfig{
		MigrationConfigs: append(defaultMigrationConfigs(t), migrationConfigs...),
	})
	t.Cleanup(dbPool.Close)
	return dbPool
}

func MigrationConfigFromFS(t *testing.T, name string, load func() (fs.FS, error)) *tools.MigrationConfig {
	t.Helper()
	migrationFS, err := load()
	tools.FatalIf(t, err)
	return &tools.MigrationConfig{
		Name:         name,
		MigrationsFS: migrationFS,
	}
}

func defaultMigrationConfigs(t *testing.T) []*tools.MigrationConfig {
	t.Helper()
	return []*tools.MigrationConfig{
		MigrationConfigFromFS(t, "otpki", database.LoadMigrations),
	}
}

func CreateTestingNamespace(t *testing.T, dbPool *pgxpool.Pool, permutation TestPermutation) string {
	t.Helper()
	// Only the EE-only pub/sub branch below reads permutation.
	_ = permutation
	dbNameParts := strings.Split(dbPool.Config().ConnConfig.Database, "_inst_")

	namespace := strings.ReplaceAll(t.Name()+"_"+dbNameParts[len(dbNameParts)-1], "/", "_")
	t.Logf("Using namespace: %s", namespace)
	return namespace
}

func StartAppInstances(t *testing.T, permutation TestPermutation, dbPool *pgxpool.Pool, namespace string, setup ...func(do.Injector)) ([]ProxyTarget, []do.Injector) {
	t.Helper()
	proxyTargets := make([]ProxyTarget, len(permutation.Apps))
	injectors := make([]do.Injector, len(permutation.Apps))

	for i, app := range permutation.Apps {
		target, injector, err := startAppInstance(t, permutation, dbPool, namespace, app, setup...)
		if err != nil {
			t.Fatal(err)
		}
		proxyTargets[i] = target
		injectors[i] = injector
	}
	return proxyTargets, injectors
}

func startAppInstance(t *testing.T, permutation TestPermutation, dbPool *pgxpool.Pool, namespace string, app AppType, setup ...func(do.Injector)) (target ProxyTarget, injector do.Injector, err error) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("app startup panicked: %v", r)
		}
	}()

	testServer := httptest.NewUnstartedServer(nil)
	testServer.Config.Protocols = new(http.Protocols)
	testServer.Config.Protocols.SetHTTP1(true)
	testServer.Config.Protocols.SetUnencryptedHTTP2(true)

	ctr := container.New()
	t.Cleanup(func() { _ = ctr.Shutdown() })
	appCtx, appCancel := context.WithCancel(do.MustInvoke[context.Context](ctr))
	t.Cleanup(appCancel)
	do.OverrideValue(ctr, appCtx)

	baseConfig := do.MustInvoke[config.Config](ctr)
	if err := mergo.Merge(&baseConfig, app.GetDefaultConfig(), mergo.WithOverwriteWithEmptyValue); err != nil {
		return target, nil, fmt.Errorf("merge permutation config: %w", err)
	}
	baseConfig.OTEL.Enabled = false
	baseConfig.App.Keyspace.TestRunID = namespace
	baseConfig.Auth.ClientCertificateHeader = "X-Client-Certificate"
	baseConfig.Auth.DefaultProvider.BackchannelUrl = envOr("OTPKI_TEST_KEYCLOAK_BACKCHANNEL_URL", keycloakBaseURL+"/realms/"+keycloakRealm)

	for _, name := range baseConfig.StateStores.Names() {
		value, _ := baseConfig.StateStores.Store(name)
		value.Enabled = permutation.StateEnabled()
		value.Backends = []config.StateStoreBackend{permutation.StateStoreProvider()}
		baseConfig.StateStores.Set(name, value)
	}

	baseConfig.PubSub.Enabled = permutation.PubSubEnabled()
	baseConfig.PubSub.Backend = permutation.PubSubStoreProvider()

	baseConfig.Server.HTTPListener = testServer.Listener.Addr().String()

	do.OverrideValue(ctr, baseConfig)
	logger := tools.SetupTestLogger(t).Level(log.DebugLevel)
	logger.Debug().Msgf("Starting app instance with app config: %+v", baseConfig.App)
	do.OverrideValue(ctr, logger)
	do.OverrideValue(ctr, dbPool)

	for _, hook := range setup {
		hook(ctr)
	}

	_ = ctr.GetApp()

	router := do.MustInvoke[*http.ServeMux](ctr)
	hlog := apihttp.GetHTTPLogger(logger, "https")
	testServer.Config.Handler = hlog(router)
	testServer.Config.ErrorLog = log.NewStdErrorLogAdapter(logger, "https-server")
	testServer.Start()
	t.Cleanup(testServer.Close)

	return ProxyTarget{
		Target:   testServer.URL,
		Patterns: permutation.PathPrefixes(app),
	}, ctr, nil
}
