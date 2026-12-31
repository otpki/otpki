package database

import (
	"embed"
	"io/fs"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib" // Register the pgx database/sql driver.
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/pkg/tenancy"
)

//go:embed migrations/*
var migrationFS embed.FS

func LoadMigrations() (fs.FS, error) {
	return fs.Sub(migrationFS, "migrations")
}

type Querier interface {
	sqlDB.QuerierWithTx
	WithTx(tx pgx.Tx) Querier
	Conn() *Connection
	Shutdown()
}

type Database struct {
	conn *Connection
	sqlDB.QuerierWithTx
}

func NewDatabase(pool *pgxpool.Pool, policy tenancy.Policy, schema string) *Database {
	conn := NewConnection(pool, policy, schema)
	return &Database{conn: conn, QuerierWithTx: sqlDB.NewQuerierWithTx(conn)}
}

func (d *Database) WithTx(tx pgx.Tx) Querier {
	return &Database{
		conn:          d.conn.withTX(tx),
		QuerierWithTx: sqlDB.NewQuerierWithTx(d.conn.GuardTransaction(tx)),
	}
}

func (d *Database) Conn() *Connection {
	return d.conn
}

func (d *Database) Shutdown() {
	d.conn.Close()
}
