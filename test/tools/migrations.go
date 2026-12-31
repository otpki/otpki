package tools

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"

	"ariga.io/atlas/atlasexec"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/samber/oops"
)

// RunAtlasMigrations runs Atlas migrations to bring the database up to the latest version
func RunAtlasMigrations(ctx context.Context, config *pgxpool.Config, migrationFS fs.FS, schema string) (int, error) {
	dbURL := config.ConnConfig.ConnString() + "&search_path=" + schema
	// Define the execution context, supplying a migration directory using the sub-filesystem
	workdir, err := atlasexec.NewWorkingDir(
		atlasexec.WithMigrations(migrationFS),
	)
	if err != nil {
		return 0, oops.Errorf("failed to load working directory: %w", err)
	}
	// atlasexec works on a temporary directory, so we need to close it
	defer func(workdir *atlasexec.WorkingDir) {
		_ = workdir.Close()
	}(workdir)

	root, toolPath, err := resolveAtlasToolchainPaths()
	if err != nil {
		return 0, err
	}

	oldPath := os.Getenv("PATH")
	oldAquaRoot := os.Getenv("AQUA_ROOT_DIR")
	oldAquaGlobalConfig := os.Getenv("AQUA_GLOBAL_CONFIG")
	defer func() {
		_ = os.Setenv("PATH", oldPath)
		if oldAquaRoot == "" {
			_ = os.Unsetenv("AQUA_ROOT_DIR")
		} else {
			_ = os.Setenv("AQUA_ROOT_DIR", oldAquaRoot)
		}
		if oldAquaGlobalConfig == "" {
			_ = os.Unsetenv("AQUA_GLOBAL_CONFIG")
		} else {
			_ = os.Setenv("AQUA_GLOBAL_CONFIG", oldAquaGlobalConfig)
		}
	}()

	_ = os.Setenv("AQUA_ROOT_DIR", filepath.Join(root, ".tool"))
	_ = os.Setenv("AQUA_GLOBAL_CONFIG", filepath.Join(root, ".aqua.yaml"))
	_ = os.Setenv("PATH", toolPath+":"+oldPath)

	// Initialize the client
	client, err := atlasexec.NewClient(workdir.Path(), filepath.Join(toolPath, "atlas"))
	if err != nil {
		return 0, oops.Errorf("failed to initialize atlas client: %w", err)
	}

	// Run atlas migrate apply
	res, err := client.MigrateApply(ctx, &atlasexec.MigrateApplyParams{
		// AllowDirty: true,
		URL:             dbURL,
		RevisionsSchema: schema,
	})
	if err != nil {
		return 0, oops.Errorf("failed to apply migrations: %w", err)
	}

	return len(res.Applied), nil
}

func resolveAtlasToolchainPaths() (root string, toolPath string, err error) {
	projectRoot, projectErr := GetProjectPath()
	if projectErr == nil {
		if projectToolPath, ok := findAtlasToolPath(projectRoot); ok {
			return projectRoot, projectToolPath, nil
		}
	}

	helperRoot, helperErr := GetHelperProjectPath()
	if helperErr != nil {
		if projectErr != nil {
			return "", "", oops.Errorf("failed to resolve project path: %w", projectErr)
		}
		return "", "", oops.Errorf("failed to resolve helper project path: %w", helperErr)
	}

	if helperToolPath, ok := findAtlasToolPath(helperRoot); ok {
		return helperRoot, helperToolPath, nil
	}

	return "", "", oops.Errorf("failed to locate atlas binary under %s/.tool/bin or %s/.tool", helperRoot, helperRoot)
}

func findAtlasToolPath(root string) (string, bool) {
	candidates := []string{
		filepath.Join(root, ".tool", "bin"),
		filepath.Join(root, ".tool"),
	}
	for _, toolPath := range candidates {
		if _, err := os.Stat(filepath.Join(toolPath, "atlas")); err == nil {
			return toolPath, true
		}
	}
	return "", false
}
