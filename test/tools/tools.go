package tools

import (
	"bytes"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/otpki/otpki-pkg/log"
	"github.com/peterldowns/pgtestdb"
	"github.com/samber/oops"
	"github.com/stretchr/testify/require"

	_ "github.com/jackc/pgx/v5/stdlib" // Register the database/sql driver used by pgtestdb.
)

// this package contains testing tools that are not dependent on any application code and can be reused

func FatalIf(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

const (
	DefaultDBUser   = "otpki"
	DefaultDBPass   = "otpki"
	DefaultDBHost   = "localhost"
	DefaultDBPort   = "5432"
	DefaultDBName   = "otpki"
	DefaultDBDriver = "pgx"
)

// MigrationConfig defines configuration for a single database schema
type MigrationConfig struct {
	Name          string
	MigrationsDir []string
	MigrationsFS  fs.FS
}

type DBConfig struct {
	Direct           bool // session dependent fixtures bypass transaction pooling
	User             string
	Pass             string
	Host             string
	Port             string
	Name             string
	MigrationConfigs []*MigrationConfig
}

func StartTestDB(t *testing.T, dbConf *DBConfig) *pgxpool.Pool {
	t.Helper()
	setDBConfigDefaults(dbConf)

	// get DB instance
	testDB := getTestPG(t, dbConf)

	// register cleanup for database dumping
	registerDatabaseDumpCleanup(t, dbConf)

	return testDB
}

// registerDatabaseDumpCleanup registers a cleanup function that dumps the database if the test fails
func registerDatabaseDumpCleanup(t *testing.T, config *DBConfig) {
	t.Helper()
	t.Cleanup(func() {
		// dump PG if failed
		if t.Failed() {
			_, err := exec.LookPath("pg_dump")
			if err != nil {
				// do not fail bc pg_dump does not exist, just exit helper
				t.Logf("pg_dump not found in PATH: %v", err)
				return
			}
			t.Log("Test failed, dumping database...")
			dumpFileName := fmt.Sprintf("pg_dump_%s_%s.sql", strings.ReplaceAll(t.Name(), "/", "_"), time.Now().UTC().Format("20060102150405"))
			dumpFilePath := GetTestFilePath(t)
			err = os.MkdirAll(dumpFilePath, 0o755)
			if err != nil {
				t.Logf("Failed to create dump directory: %v", err)
				return
			}
			dumpFilePath = filepath.Join(dumpFilePath, dumpFileName)

			// execute the pg_dump command
			cmd := exec.Command("pg_dump",
				"-h", config.Host,
				"-p", config.Port,
				"-U", config.User,
				"-d", config.Name,
			)

			// set PGPASSWORD to avoid a prompt
			cmd.Env = append(os.Environ(), fmt.Sprintf("PGPASSWORD=%s", config.Pass))

			dumpFile, err := os.Create(dumpFilePath)
			if err != nil {
				// do not error
				t.Logf("Failed to create dump file: %v", err)
				return
			}
			defer func(dumpFile *os.File) {
				err := dumpFile.Close()
				if err != nil {
					t.Logf("Failed to close dump file: %v", err)
				}
			}(dumpFile)

			cmd.Stdout = dumpFile
			cmd.Stderr = os.Stderr // pipe stderr to show errors if the dump fails

			if err := cmd.Run(); err != nil {
				t.Logf("Failed to execute pg_dump: %v", err)
			} else {
				t.Logf("Database dump saved to: %s", dumpFileName)
			}
		}
	})
}

func setDBConfigDefaults(config *DBConfig) {
	if config.User == "" {
		config.User = DefaultDBUser
	}
	if config.Pass == "" {
		config.Pass = DefaultDBPass
	}
	if config.Host == "" {
		config.Host = DefaultDBHost
	}
	if config.Port == "" {
		config.Port = DefaultDBPort
	}
	if config.Name == "" {
		config.Name = DefaultDBName
	}
}

// createPGTestConfig creates a standard pgtestdb.Config with common settings
func createPGTestConfig(config *DBConfig) pgtestdb.Config {
	return pgtestdb.Config{
		User:       config.User,
		Password:   config.Pass,
		Host:       config.Host,
		Port:       config.Port,
		Database:   config.Name,
		DriverName: DefaultDBDriver,
		Options:    "sslmode=disable",
		// PgBouncer retains server sessions after clients close; release them before DROP DATABASE.
		ForceTerminateConnections: os.Getenv("OTPKI_TEST_PGBOUNCER_ADDRESS") != "" && !config.Direct,
	}
}

// createPGXPoolFromConfig creates a pgxpool.Pool from a pgtestdb.Config
func createPGXPoolFromConfig(t *testing.T, config *pgtestdb.Config, schemas string, direct bool) *pgxpool.Pool {
	t.Helper()
	require.NotNil(t, config)
	connectionURL, err := url.Parse(config.URL())
	FatalIf(t, err)
	// only query traffic is pooled, pgtestdb still provisions databases directly.
	if address := os.Getenv("OTPKI_TEST_PGBOUNCER_ADDRESS"); address != "" && !direct {
		_, _, err := net.SplitHostPort(address)
		FatalIf(t, err)
		connectionURL.Host = address
	}
	pgxConfig, err := pgxpool.ParseConfig(connectionURL.String())
	FatalIf(t, err)
	if schemas != "" {
		pgxConfig.ConnConfig.RuntimeParams["search_path"] = schemas
	}
	pool, err := pgxpool.NewWithConfig(t.Context(), pgxConfig)
	FatalIf(t, err)
	return pool
}

func getTestPG(t *testing.T, dbConf *DBConfig) *pgxpool.Pool {
	t.Helper()
	pgTestConf := createPGTestConfig(dbConf)

	var migrator pgtestdb.Migrator
	var schemas string
	if len(dbConf.MigrationConfigs) != 0 {
		migrator = NewMultiSchemaAtlasMigrator(t, dbConf.MigrationConfigs)
		for _, config := range dbConf.MigrationConfigs {
			schemas += fmt.Sprintf("%s,", config.Name)
		}
		schemas = strings.TrimSuffix(schemas, ",")
	} else {
		migrator = pgtestdb.NoopMigrator{}
	}

	config := pgtestdb.Custom(t, pgTestConf, migrator)
	return createPGXPoolFromConfig(t, config, schemas, dbConf.Direct)
}

// syncedBuffer guards the test log buffer: GetDefaultLogger wraps the writer in
// a diode pump that writes from a background goroutine, while the cleanup below
// reads it.
type syncedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func SetupTestLogger(t *testing.T) log.Logger {
	t.Helper()
	// redirect the log to a buffer
	logBuffer := &syncedBuffer{}
	logger := log.GetDefaultLogger(logBuffer, nil)
	t.Cleanup(func() {
		_, logAllFound := os.LookupEnv("LOG_ALL")
		// only print logs if failed or env allows
		if t.Failed() || logAllFound {
			t.Logf("\n--- Logs for %s ---\n%s--- End Logs ---\n", t.Name(), logBuffer.String())
		}
	})
	return logger
}

// Path relative to project root
func GetProjectPath(relativePaths ...string) (string, error) {
	projectRoot, err := findProjectRoot()
	if err != nil {
		return "", err
	}
	path := append([]string{projectRoot}, relativePaths...)
	return filepath.Join(path...), nil
}

func GetHelperProjectPath(relativePaths ...string) (string, error) {
	projectRoot, err := findHelperProjectRoot()
	if err != nil {
		return "", err
	}
	path := append([]string{projectRoot}, relativePaths...)
	return filepath.Join(path...), nil
}

func findProjectRoot() (string, error) {
	// Prefer the active test process working directory so shared helpers imported
	// from another module still resolve against the consuming repository checkout.
	if wd, err := os.Getwd(); err == nil {
		repoRoot, repoErr := findGitRepoRootFrom(wd)
		if repoErr == nil {
			return repoRoot, nil
		}
		moduleRoot, moduleErr := findGoModuleRootFrom(wd)
		if moduleErr == nil {
			return moduleRoot, nil
		}
	}

	// Fall back to the helper package location for direct otpki usage or unusual
	// execution environments where the working directory is not repo-relative.
	repoRoot, err := findGitRepoRoot()
	if err == nil {
		return repoRoot, nil
	}
	return findGoModuleRoot()
}

func findHelperProjectRoot() (string, error) {
	repoRoot, err := findGitRepoRoot()
	if err == nil {
		return repoRoot, nil
	}
	return findGoModuleRoot()
}

// GetTestFilePath constructs a full absolute path for a file
// given its path relative to the Git repository's root + /testdata.
func GetTestFilePath(t *testing.T, relativePaths ...string) string {
	t.Helper()
	path, err := GetProjectPath(slices.Concat([]string{"testdata"}, relativePaths)...)
	require.NoError(t, err)
	return path
}

// findGitRepoRoot finds the root of the Git repository (where the .git directory is located).
// It returns the absolute path to the repository root or an error if not found.
func findGitRepoRoot() (string, error) {
	// Get the absolute path of the current file (main.go)
	_, currentFile, _, ok := runtime.Caller(0)
	if !ok {
		return "", oops.Errorf("could not determine current file path")
	}

	return findGitRepoRootFrom(filepath.Dir(currentFile))
}

func findGitRepoRootFrom(currentDir string) (string, error) {
	// Traverse upwards until the .git directory is found or filesystem root is reached
	for {
		gitDir := filepath.Join(currentDir, ".git")
		if _, err := os.Stat(gitDir); err == nil {
			// Found .git directory, so currentDir is the repository root
			return currentDir, nil
		}

		// Move up to the parent directory
		parentDir := filepath.Dir(currentDir)
		if parentDir == currentDir {
			// Reached filesystem root, .git not found
			return "", oops.Errorf(".git directory not found in any parent of %s", currentDir)
		}
		currentDir = parentDir
	}
}

// findGoModuleRoot finds the directory containing the nearest go.mod.
// This supports tests running from the module cache, where a git checkout
// is unavailable but repository-relative test assets are still present.
func findGoModuleRoot() (string, error) {
	_, currentFile, _, ok := runtime.Caller(0)
	if !ok {
		return "", oops.Errorf("could not determine current file path")
	}

	return findGoModuleRootFrom(filepath.Dir(currentFile))
}

func findGoModuleRootFrom(currentDir string) (string, error) {
	for {
		goModPath := filepath.Join(currentDir, "go.mod")
		if _, err := os.Stat(goModPath); err == nil {
			return currentDir, nil
		}

		parentDir := filepath.Dir(currentDir)
		if parentDir == currentDir {
			return "", oops.Errorf("go.mod not found in any parent of %s", currentDir)
		}
		currentDir = parentDir
	}
}

func GetFreePort() (port int, err error) {
	var a *net.TCPAddr
	if a, err = net.ResolveTCPAddr("tcp", "localhost:0"); err == nil {
		var l *net.TCPListener
		if l, err = net.ListenTCP("tcp", a); err == nil {
			defer func(l *net.TCPListener) {
				_ = l.Close()
			}(l)
			addr, ok := l.Addr().(*net.TCPAddr)
			if !ok {
				return 0, fmt.Errorf("expected TCP listener address")
			}
			return addr.Port, nil
		}
	}
	return
}
