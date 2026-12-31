package cmd

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/otpki/otpki/tools/otpki-plugin-gen/internal/pluginregistry"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

const (
	commandName       = "otpki-plugin-gen"
	environmentPrefix = "OTPKI_PLUGIN_GEN"
	configBaseName    = ".otpki-plugin-gen"
)

const commandDescription = `Discover compile-time OTPKI plugins and generate their application integration.

A plugin is any directory below the plugin root that contains a .otpki-plugin
marker. The generator creates explicit Go and TypeScript registry loaders,
projects plugin frontend routes and libraries into the SvelteKit application,
and can run each plugin's own Buf generation in parallel.`

const commandExamples = `  # Generate loaders and project frontend files
  otpki-plugin-gen

  # Also run every plugin's local buf.gen.yaml
  otpki-plugin-gen --proto

  # Use an explicit repository and configuration file
  otpki-plugin-gen --root ../otpki --config ../otpki/.otpki-plugin-gen.yaml

  # Override configuration through the environment
  OTPKI_PLUGIN_GEN_FRONTEND_MODE=copy otpki-plugin-gen`

type Options struct {
	Root              string `mapstructure:"root"`
	Plugins           string `mapstructure:"plugins"`
	GoOutput          string `mapstructure:"go-out"`
	GoPackage         string `mapstructure:"go-package"`
	GoRegistryImport  string `mapstructure:"go-registry-import"`
	GoRegistryType    string `mapstructure:"go-registry-type"`
	GoFunction        string `mapstructure:"go-function"`
	TypeScriptOutput  string `mapstructure:"ts-out"`
	TSRegistryImport  string `mapstructure:"ts-registry-import"`
	TSRegistryType    string `mapstructure:"ts-registry-type"`
	TSFunction        string `mapstructure:"ts-function"`
	FrontendRoutesOut string `mapstructure:"routes-out"`
	FrontendLibOut    string `mapstructure:"lib-out"`
	FrontendLibImport string `mapstructure:"lib-import"`
	FrontendMode      string `mapstructure:"frontend-mode"`
	GenerateProto     bool   `mapstructure:"proto"`
	BufPath           string `mapstructure:"buf"`
	ProtoParallelism  int    `mapstructure:"proto-parallelism"`
	ProtoWorkspace    string `mapstructure:"proto-workspace"`
}

func ExecuteContext(ctx context.Context) error {
	return NewRootCommand().ExecuteContext(ctx) //nolint:contextcheck // Cobra stores ctx on the command; RunE retrieves it through command.Context().
}

func NewRootCommand() *cobra.Command {
	configuration := viper.New()
	configuration.SetEnvPrefix(environmentPrefix)
	configuration.SetEnvKeyReplacer(strings.NewReplacer("-", "_", ".", "_"))
	configuration.AutomaticEnv()

	var configFile string
	command := &cobra.Command{
		Use:           commandName,
		Short:         "Generate compile-time OTPKI plugin integration",
		Long:          commandDescription,
		Example:       commandExamples,
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(command *cobra.Command, _ []string) error {
			if err := loadConfiguration(configuration, configFile); err != nil {
				return err
			}

			var options Options
			if err := configuration.Unmarshal(&options); err != nil {
				return fmt.Errorf("decode configuration: %w", err)
			}
			return run(command.Context(), command, options)
		},
	}

	flags := command.Flags()
	flags.StringVar(&configFile, "config", "", "configuration file; defaults to the nearest .otpki-plugin-gen file")
	flags.String("root", "", "repository root; auto-detected when omitted")
	flags.String("plugins", "plugins", "plugin directory, relative to --root")
	flags.String("go-out", "internal/gen/plugins/plugins.gen.go", "generated Go loader, relative to --root")
	flags.String("go-package", "plugins", "package name for the generated Go loader")
	flags.String("go-registry-import", "github.com/otpki/otpki/pkg/sdk/plugin", "Go package containing the registry type")
	flags.String("go-registry-type", "Registry", "Go registry type accepted by plugin registration functions")
	flags.String("go-function", "RegisterAll", "generated Go registration function")
	flags.String("ts-out", "ui/otpki/src/lib/gen/plugins.gen.ts", "generated TypeScript loader, relative to --root")
	flags.String("ts-registry-import", "#lib/plugins/registry", "TypeScript module containing the frontend registry type")
	flags.String("ts-registry-type", "PluginRegistry", "TypeScript frontend registry type")
	flags.String("ts-function", "registerAllPlugins", "generated TypeScript registration function")
	flags.String("routes-out", "ui/otpki/src/routes/(plugins)", "generated SvelteKit route projection, relative to --root")
	flags.String("lib-out", "ui/otpki/src/lib/gen/plugin-libs", "generated plugin library projection, relative to --root")
	flags.String("lib-import", "#lib/gen/plugin-libs", "TypeScript import prefix for projected plugin libraries")
	flags.String("frontend-mode", "auto", "frontend materialization mode: auto, symlink, or copy")
	flags.Bool("proto", false, "run every plugin's local Buf generation before frontend projection")
	flags.String("buf", "buf", "Buf executable used by --proto")
	flags.Int("proto-parallelism", runtime.GOMAXPROCS(0), "maximum concurrent plugin Buf processes")
	flags.String("proto-workspace", "", "shared core buf.yaml, relative to --root; makes core protos importable by plugins")

	flags.VisitAll(func(flag *pflag.Flag) {
		if flag.Name == "config" {
			return
		}

		// Bound flags already provide their Cobra defaults to Viper.
		if err := configuration.BindPFlag(flag.Name, flag); err != nil {
			panic(fmt.Sprintf("bind flag %q: %v", flag.Name, err))
		}
	})
	return command
}

func loadConfiguration(configuration *viper.Viper, explicitPath string) error {
	path := explicitPath
	if path == "" {
		var err error
		path, err = findConfigurationFile()
		if err != nil {
			return err
		}
	}
	if path == "" {
		return nil
	}

	configuration.SetConfigFile(path)
	if err := configuration.ReadInConfig(); err != nil {
		return fmt.Errorf("read configuration %q: %w", path, err)
	}
	return nil
}

func findConfigurationFile() (string, error) {
	current, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("get working directory: %w", err)
	}
	for {
		for _, extension := range []string{".yaml", ".yml", ".json", ".toml"} {
			candidate := filepath.Join(current, configBaseName+extension)
			info, statErr := os.Stat(candidate)
			switch {
			case statErr == nil && !info.IsDir():
				return candidate, nil
			case statErr == nil:
				return "", fmt.Errorf("configuration path %q is a directory", candidate)
			case errors.Is(statErr, fs.ErrNotExist):
				continue
			default:
				return "", fmt.Errorf("stat configuration %q: %w", candidate, statErr)
			}
		}

		parent := filepath.Dir(current)
		if parent == current {
			return "", nil
		}
		current = parent
	}
}

func run(ctx context.Context, command *cobra.Command, options Options) error {
	root, err := resolveRepositoryRoot(options.Root)
	if err != nil {
		return err
	}
	mode, err := pluginregistry.NormalizeMaterializeMode(options.FrontendMode)
	if err != nil {
		return err
	}

	plugins, err := pluginregistry.Discover(resolvePath(root, options.Plugins))
	if err != nil {
		return err
	}

	if options.GenerateProto {
		sharedWorkspace := ""
		if options.ProtoWorkspace != "" {
			sharedWorkspace = resolvePath(root, options.ProtoWorkspace)
		}
		if err := pluginregistry.GenerateProto(ctx, plugins, pluginregistry.ProtoOptions{
			BufPath:         options.BufPath,
			Parallelism:     options.ProtoParallelism,
			SharedWorkspace: sharedWorkspace,
			Stdout:          command.OutOrStdout(),
			Stderr:          command.ErrOrStderr(),
		}); err != nil {
			return err
		}
	}

	if err := pluginregistry.ProjectFrontend(plugins, pluginregistry.FrontendProjectionOptions{
		RoutesOutput: resolvePath(root, options.FrontendRoutesOut),
		LibOutput:    resolvePath(root, options.FrontendLibOut),
		Mode:         mode,
	}); err != nil {
		return err
	}

	if err := pluginregistry.GenerateGo(plugins, pluginregistry.GoOptions{
		Output:         resolvePath(root, options.GoOutput),
		Package:        options.GoPackage,
		RegistryImport: options.GoRegistryImport,
		RegistryType:   options.GoRegistryType,
		Function:       options.GoFunction,
	}); err != nil {
		return err
	}
	if err := pluginregistry.GenerateTypeScript(plugins, pluginregistry.TypeScriptOptions{
		Output:             resolvePath(root, options.TypeScriptOutput),
		RegistryImport:     options.TSRegistryImport,
		RegistryType:       options.TSRegistryType,
		Function:           options.TSFunction,
		ProjectedLibImport: options.FrontendLibImport,
	}); err != nil {
		return err
	}

	routes, libraries := pluginregistry.ProjectionCounts(plugins)
	_, err = fmt.Fprintf(command.OutOrStdout(), "generated %d plugins (%d route trees, %d frontend libraries)\n", len(plugins), routes, libraries)
	return err
}

func resolveRepositoryRoot(configured string) (string, error) {
	if configured != "" {
		absolute, err := filepath.Abs(configured)
		if err != nil {
			return "", fmt.Errorf("resolve repository root: %w", err)
		}
		return absolute, nil
	}

	current, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("get working directory: %w", err)
	}
	for {
		if isFile(filepath.Join(current, "go.mod")) && isDirectory(filepath.Join(current, "ui", "otpki")) {
			return current, nil
		}
		parent := filepath.Dir(current)
		if parent == current {
			return "", fmt.Errorf("could not auto-detect repository root from %q; pass --root", current)
		}
		current = parent
	}
}

func resolvePath(root, path string) string {
	if filepath.IsAbs(path) {
		return filepath.Clean(path)
	}
	return filepath.Join(root, filepath.FromSlash(path))
}

func isFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func isDirectory(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}
