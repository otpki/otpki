package tools

// this is the pg SchemaMigrator, modified to work with directories

import (
	"context"
	"crypto/md5"
	"database/sql"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/peterldowns/pgtestdb"
	"github.com/peterldowns/pgtestdb/migrators/common"
	"github.com/stretchr/testify/require"
)

type MultiSchemaAtlasMigrator struct {
	MigrationConfig []*MigrationConfig
	t               *testing.T
}

func NewMultiSchemaAtlasMigrator(t *testing.T, schemaConfigs []*MigrationConfig) *MultiSchemaAtlasMigrator {
	t.Helper()
	return &MultiSchemaAtlasMigrator{
		MigrationConfig: schemaConfigs,
		t:               t,
	}
}

// Hash returns the md5 hash of all schema files.
func (m *MultiSchemaAtlasMigrator) Hash() (string, error) {
	hasher := md5.New()

	for _, config := range m.MigrationConfig {
		migrationHash, err := migrationConfigHash(m.t, config)
		if err != nil {
			return "", err
		}
		_, _ = io.WriteString(hasher, config.Name)
		_, _ = io.WriteString(hasher, ":")
		_, _ = io.WriteString(hasher, migrationHash)
		_, _ = io.WriteString(hasher, "\n")
	}

	return hex.EncodeToString(hasher.Sum(nil)), nil
}

func (m *MultiSchemaAtlasMigrator) Migrate(
	ctx context.Context,
	_ *sql.DB,
	templateConf pgtestdb.Config,
) error {
	// Apply each schema in order
	for _, config := range m.MigrationConfig {
		migrationFS, err := resolveMigrationFS(m.t, config)
		if err != nil {
			return fmt.Errorf("failed to load migration source for schema %s: %w", config.Name, err)
		}
		err = applyAtlasMigrations(ctx, templateConf, migrationFS, config.Name)
		if err != nil {
			return fmt.Errorf("failed to apply schema %s: %w", config.Name, err)
		}
	}

	return nil
}

func applyAtlasMigrations(ctx context.Context, templateConf pgtestdb.Config, migrationsFS fs.FS, schemaName string) error {
	pgxPoolConf, err := pgxpool.ParseConfig(templateConf.URL())
	if err != nil {
		return err
	}
	if schemaName == "" {
		schemaName = "public"
	}
	_, err = RunAtlasMigrations(ctx, pgxPoolConf, migrationsFS, schemaName)
	return err
}

func migrationConfigHash(t *testing.T, config *MigrationConfig) (string, error) {
	t.Helper()
	if config.MigrationsFS != nil {
		return hashFS(config.MigrationsFS)
	}
	if len(config.MigrationsDir) == 0 {
		return "", fmt.Errorf("no migration source configured")
	}
	path, err := GetProjectPath(config.MigrationsDir...)
	require.NoError(t, err)
	return common.HashDirs(nil, "*", path)
}

func resolveMigrationFS(t *testing.T, config *MigrationConfig) (fs.FS, error) {
	t.Helper()
	if config.MigrationsFS != nil {
		return config.MigrationsFS, nil
	}
	if len(config.MigrationsDir) == 0 {
		return nil, fmt.Errorf("no migration source configured")
	}
	path, err := GetProjectPath(config.MigrationsDir...)
	require.NoError(t, err)
	return os.DirFS(path), nil
}

func hashFS(migrationFS fs.FS) (string, error) {
	hasher := md5.New()
	err := fs.WalkDir(migrationFS, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		_, _ = io.WriteString(hasher, path)
		if d.IsDir() {
			_, _ = io.WriteString(hasher, "/")
			return nil
		}
		file, err := migrationFS.Open(path)
		if err != nil {
			return err
		}
		defer func() {
			_ = file.Close()
		}()
		_, err = io.Copy(hasher, file)
		return err
	})
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}
