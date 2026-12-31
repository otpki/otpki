package dep

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/otpki/otpki-pkg/log"
	"github.com/otpki/otpki/pkg/config"
	"github.com/otpki/otpki/pkg/outboundtls"
	"github.com/otpki/otpki/pkg/spfy/clientcfg"
	"github.com/samber/do/v2"
)

var Package = do.Package(
	do.Lazy(newPostgresWrapperClient),
	do.Lazy(newPostgresClient),
	do.Lazy(newPubSub),
	byteStorePkg,
)

var byteStorePkg = do.Package(func(i do.Injector) {
	conf := do.MustInvoke[config.Config](i)
	for _, name := range conf.StateStores.Names() {
		do.LazyNamed(name, ByteStoreInjector(name))(i)
	}
})

type (
	postgresClient struct{ *pgxpool.Pool }
)

func (c *postgresClient) Shutdown() { c.Close() }

func newPostgresWrapperClient(i do.Injector) (postgresClient, error) {
	conf := do.MustInvoke[config.Config](i)
	conf.Backends.Postgres.OutboundTLS = do.MustInvoke[*outboundtls.Policy](i)
	if !conf.App.IssuanceService {
		return postgresClient{}, fmt.Errorf("PostgreSQL requires the issuance service to be enabled")
	}
	ctx := do.MustInvoke[context.Context](i)
	logger := do.MustInvoke[log.Logger](i)
	slogger := log.NewSlogAdapter(logger, "postgres")
	pc, err := clientcfg.NewPostgresPool(ctx, conf.Backends.Postgres, slogger)
	return postgresClient{pc}, err
}

func newPostgresClient(i do.Injector) (*pgxpool.Pool, error) {
	client, err := do.Invoke[postgresClient](i)
	if err != nil {
		return nil, err
	}
	return client.Pool, nil
}
