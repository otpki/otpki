package cmd

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCommandLoadsConfigAndAllowsFlagOverrides(t *testing.T) {
	t.Parallel()

	root := createRepositoryFixture(t)
	configPath := filepath.Join(root, ".otpki-plugin-gen.yaml")
	writeTestFile(t, configPath, `root: `+filepath.ToSlash(root)+`
frontend-mode: copy
go-registry-import: example.com/otpki/pkg/plugin
go-function: RegisterFromConfig
`)

	command := NewRootCommand()
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	command.SetOut(&stdout)
	command.SetErr(&stderr)
	command.SetArgs([]string{
		"--config", configPath,
		"--go-function", "RegisterFromFlag",
	})

	if err := command.ExecuteContext(context.Background()); err != nil {
		t.Fatalf("execute command: %v\nstderr:\n%s", err, stderr.String())
	}

	goSource := readTestFile(t, filepath.Join(root, "internal", "gen", "plugins", "plugins.gen.go"))
	if !strings.Contains(goSource, "func RegisterFromFlag(") {
		t.Fatalf("flag did not override configuration:\n%s", goSource)
	}
	if !strings.Contains(goSource, `plugin0 "example.com/otpki/plugins/example"`) {
		t.Fatalf("generated Go loader did not import the plugin:\n%s", goSource)
	}

	typeScript := readTestFile(t, filepath.Join(root, "ui", "otpki", "src", "lib", "gen", "plugins.gen.ts"))
	if !strings.Contains(typeScript, `from "#lib/gen/plugin-libs/example/index"`) {
		t.Fatalf("generated TypeScript loader did not use the projected library:\n%s", typeScript)
	}
	if !strings.Contains(stdout.String(), "generated 1 plugins") {
		t.Fatalf("unexpected command output: %q", stdout.String())
	}
}

func TestCommandReadsEnvironmentConfiguration(t *testing.T) {
	root := createRepositoryFixture(t)
	t.Chdir(root)
	t.Setenv("OTPKI_PLUGIN_GEN_ROOT", root)
	t.Setenv("OTPKI_PLUGIN_GEN_FRONTEND_MODE", "copy")
	t.Setenv("OTPKI_PLUGIN_GEN_GO_REGISTRY_IMPORT", "example.com/otpki/pkg/plugin")
	t.Setenv("OTPKI_PLUGIN_GEN_GO_FUNCTION", "RegisterFromEnvironment")

	command := NewRootCommand()
	command.SetOut(&bytes.Buffer{})
	command.SetErr(&bytes.Buffer{})
	command.SetArgs([]string{})
	if err := command.ExecuteContext(context.Background()); err != nil {
		t.Fatal(err)
	}

	goSource := readTestFile(t, filepath.Join(root, "internal", "gen", "plugins", "plugins.gen.go"))
	if !strings.Contains(goSource, "func RegisterFromEnvironment(") {
		t.Fatalf("environment configuration was not used:\n%s", goSource)
	}
}

func createRepositoryFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "go.mod"), "module example.com/otpki\n\ngo 1.23\n")
	if err := os.MkdirAll(filepath.Join(root, "ui", "otpki"), 0o755); err != nil {
		t.Fatal(err)
	}

	pluginRoot := filepath.Join(root, "plugins", "example")
	writeTestFile(t, filepath.Join(pluginRoot, ".otpki-plugin"), `name: example
go: {}
frontend:
  entry: ./ui/index.ts
  lib: ./ui
`)
	writeTestFile(t, filepath.Join(pluginRoot, "plugin.go"), "package example\n")
	writeTestFile(t, filepath.Join(pluginRoot, "ui", "index.ts"), "export function register(): void {}\n")
	return root
}

func writeTestFile(t *testing.T, path, contents string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(contents), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readTestFile(t *testing.T, path string) string {
	t.Helper()
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(contents)
}
