package container

import (
	"io/fs"
	"os"
	"path/filepath"

	"github.com/otpki/otpki-pkg/log"
	"github.com/otpki/otpki/internal/database"
	"github.com/otpki/otpki/pkg/config"
	"github.com/samber/oops"
)

const coreMigrationSchema = "otpki"

func ExportMigrationsIfConfigured() (bool, error) {
	appConfig, err := config.LoadConfig()
	if err != nil {
		return false, err
	}

	if !appConfig.Migrations.Export {
		return false, nil
	}
	logger := log.GetDefaultLogger(os.Stdout, nil).Level(appConfig.Log.Level)
	logger.Info().Msg("Exporting migrations")

	migrations, err := database.LoadMigrations()
	if err != nil {
		return false, err
	}

	if err := exportCoreMigrations(
		migrations,
		appConfig.Migrations.Dir,
	); err != nil {
		return false, err
	}

	logger.Info().Msg("Migrations exported")
	return true, nil
}

func exportCoreMigrations(migrations fs.FS, outputDir string) error {
	coreDir := filepath.Join(outputDir, coreMigrationSchema)
	if err := os.MkdirAll(coreDir, 0o755); err != nil { // #nosec G301 -- Bundled schema files must be traversable by the separate Atlas migration container.
		return oops.Errorf("create core migration dir %s: %w", coreDir, err)
	}

	return fs.WalkDir(migrations, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if !fs.ValidPath(path) {
			return oops.Errorf("unsafe core migration path %q", path)
		}

		data, err := fs.ReadFile(migrations, path)
		if err != nil {
			return oops.Errorf("read core migration file %s: %w", path, err)
		}

		target := filepath.Join(coreDir, filepath.FromSlash(path))
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil { // #nosec G301 -- Atlas can run under a different UID when reading this shared migration volume.
			return oops.Errorf("create core migration parent dir %s: %w", filepath.Dir(target), err)
		}
		if err := os.WriteFile(target, data, 0o644); err != nil { // #nosec G306 -- These are bundled schema sources, shared read-only with the Atlas container, not database contents.
			return oops.Errorf("write core migration file %s: %w", target, err)
		}
		return nil
	})
}
