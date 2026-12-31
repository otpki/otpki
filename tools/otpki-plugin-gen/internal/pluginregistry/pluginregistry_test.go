package pluginregistry

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func TestDiscoverGenerateAndProjectInParallel(t *testing.T) {
	for _, name := range []string{"first", "second", "third", "fourth"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			root := createFixture(t)
			plugins, err := Discover(filepath.Join(root, "plugins"))
			if err != nil {
				t.Fatal(err)
			}
			if len(plugins) != 3 {
				t.Fatalf("expected 3 plugins, got %d", len(plugins))
			}

			goOut := filepath.Join(root, "internal", "gen", "plugins", "plugins.gen.go")
			if err := GenerateGo(plugins, GoOptions{
				Output:         goOut,
				Package:        "plugins",
				RegistryImport: "example.com/otpki/pkg/plugin",
				RegistryType:   "Registry",
			}); err != nil {
				t.Fatal(err)
			}
			goSource := readFile(t, goOut)
			for _, expected := range []string{
				`plugin0 "example.com/otpki/plugins/keydriver/aws"`,
				`plugin1 "example.com/otpki/plugins/publisher/webhook/backend"`,
				`plugin0.Register(registry)`,
				`plugin1.Attach(registry)`,
			} {
				if !strings.Contains(goSource, expected) {
					t.Fatalf("generated Go source does not contain %q:\n%s", expected, goSource)
				}
			}

			routesOut := filepath.Join(root, "ui", "src", "routes", "(plugins)")
			libOut := filepath.Join(root, "ui", "src", "lib", "plugins")
			if err := ProjectFrontend(plugins, FrontendProjectionOptions{
				RoutesOutput: routesOut,
				LibOutput:    libOut,
				Mode:         MaterializeCopy,
			}); err != nil {
				t.Fatal(err)
			}
			assertFile(t, filepath.Join(routesOut, "protocols", "acme", "+page.svelte"))
			assertFile(t, filepath.Join(libOut, "acme", "plugin.ts"))
			assertFile(t, filepath.Join(libOut, "aws-kms", "index.ts"))

			tsOut := filepath.Join(root, "ui", "src", "lib", "gen", "plugins.gen.ts")
			if err := GenerateTypeScript(plugins, TypeScriptOptions{
				Output:             tsOut,
				RegistryImport:     "#lib/plugins/registry",
				RegistryType:       "PluginRegistry",
				ProjectedLibImport: "#lib/gen/plugin-libs",
			}); err != nil {
				t.Fatal(err)
			}
			tsSource := readFile(t, tsOut)
			for _, expected := range []string{
				`import { register as plugin0 } from "#lib/gen/plugin-libs/aws-kms/index";`,
				`import { install as plugin1 } from "#lib/gen/plugin-libs/acme/plugin";`,
				`plugin0(registry);`,
				`plugin1(registry);`,
			} {
				if !strings.Contains(tsSource, expected) {
					t.Fatalf("generated TypeScript does not contain %q:\n%s", expected, tsSource)
				}
			}
		})
	}
}

func TestRouteCollisionRejected(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "go.mod"), "module example.com/test\n\ngo 1.23\n", 0o644)
	for _, name := range []string{"one", "two"} {
		pluginRoot := filepath.Join(root, "plugins", name)
		writeFile(t, filepath.Join(pluginRoot, MarkerName), "name: "+name+"\nfrontend:\n  routes: ./routes\n", 0o644)
		writeFile(t, filepath.Join(pluginRoot, "routes", "same", "+page.svelte"), "<h1>"+name+"</h1>\n", 0o644)
	}
	plugins, err := Discover(filepath.Join(root, "plugins"))
	if err != nil {
		t.Fatal(err)
	}
	err = ProjectFrontend(plugins, FrontendProjectionOptions{
		RoutesOutput: filepath.Join(root, "routes-out"),
		LibOutput:    filepath.Join(root, "lib-out"),
		Mode:         MaterializeCopy,
	})
	if err == nil || !strings.Contains(err.Error(), "route file collision") {
		t.Fatalf("expected route collision error, got %v", err)
	}
}

func TestProjectionRemovesStaleFiles(t *testing.T) {
	t.Parallel()
	root := createFixture(t)
	plugins, err := Discover(filepath.Join(root, "plugins"))
	if err != nil {
		t.Fatal(err)
	}
	routesOut := filepath.Join(root, "routes-out")
	libOut := filepath.Join(root, "lib-out")
	options := FrontendProjectionOptions{RoutesOutput: routesOut, LibOutput: libOut, Mode: MaterializeCopy}
	if err := ProjectFrontend(plugins, options); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(routesOut, "stale.txt")
	writeFile(t, stale, "stale", 0o644)
	if err := ProjectFrontend(plugins, options); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("expected stale file to be removed, stat error: %v", err)
	}
}

func TestProjectionRefusesUnownedOutput(t *testing.T) {
	t.Parallel()
	root := createFixture(t)
	plugins, err := Discover(filepath.Join(root, "plugins"))
	if err != nil {
		t.Fatal(err)
	}
	routesOut := filepath.Join(root, "routes-out")
	writeFile(t, filepath.Join(routesOut, "manual.txt"), "do not delete", 0o644)
	err = ProjectFrontend(plugins, FrontendProjectionOptions{
		RoutesOutput: routesOut,
		LibOutput:    filepath.Join(root, "lib-out"),
		Mode:         MaterializeCopy,
	})
	if err == nil || !strings.Contains(err.Error(), "refusing to replace unowned directory") {
		t.Fatalf("expected ownership error, got %v", err)
	}
}

func TestSymlinkProjection(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink behavior requires elevated permissions on some Windows setups")
	}
	root := createFixture(t)
	plugins, err := Discover(filepath.Join(root, "plugins"))
	if err != nil {
		t.Fatal(err)
	}
	routesOut := filepath.Join(root, "routes-out")
	if err := ProjectFrontend(plugins, FrontendProjectionOptions{
		RoutesOutput: routesOut,
		LibOutput:    filepath.Join(root, "lib-out"),
		Mode:         MaterializeSymlink,
	}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(filepath.Join(routesOut, "protocols", "acme", "+page.svelte"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("expected projected route to be a symlink, mode %v", info.Mode())
	}
}

func TestGenerateProtoParallel(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("test uses a POSIX shell script")
	}
	root := createFixture(t)
	plugins, err := Discover(filepath.Join(root, "plugins"))
	if err != nil {
		t.Fatal(err)
	}

	logPath := filepath.Join(root, "buf.log")
	fakeBuf := filepath.Join(root, "fake-buf.sh")
	writeFile(t, fakeBuf, "#!/bin/sh\nprintf '%s|%s\\n' \"$PWD\" \"$*\" >> \"$BUF_LOG\"\n", 0o755)
	t.Setenv("BUF_LOG", logPath)

	if err := GenerateProto(context.Background(), plugins, ProtoOptions{
		BufPath:     fakeBuf,
		Parallelism: 4,
	}); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(readFile(t, logPath)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected two buf invocations, got %d: %q", len(lines), lines)
	}
	for _, line := range lines {
		if !strings.Contains(line, "generate --template buf.gen.yaml") {
			t.Fatalf("unexpected invocation %q", line)
		}
	}
}

func TestDuplicateNamesRejected(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "a", MarkerName), "name: duplicate\ngo:\n  import: .\n", 0o644)
	writeFile(t, filepath.Join(root, "a", "plugin.go"), "package a\n", 0o644)
	writeFile(t, filepath.Join(root, "b", MarkerName), "name: duplicate\ngo:\n  import: .\n", 0o644)
	writeFile(t, filepath.Join(root, "b", "plugin.go"), "package b\n", 0o644)
	if _, err := Discover(root); err == nil || !strings.Contains(err.Error(), "duplicate plugin name") {
		t.Fatalf("expected duplicate-name error, got %v", err)
	}
}

func TestNestedMarkerIsPartOfOuterPlugin(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "outer", MarkerName), "name: outer\ngo: {}\n", 0o644)
	writeFile(t, filepath.Join(root, "outer", "plugin.go"), "package outer\n", 0o644)
	writeFile(t, filepath.Join(root, "outer", "nested", MarkerName), "name: nested\ngo: {}\n", 0o644)
	writeFile(t, filepath.Join(root, "outer", "nested", "plugin.go"), "package nested\n", 0o644)
	plugins, err := Discover(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(plugins) != 1 || plugins[0].Marker.Name != "outer" {
		t.Fatalf("expected only outer plugin, got %#v", plugins)
	}
}

func TestConcurrentWritesUseIndependentOutputs(t *testing.T) {
	t.Parallel()
	root := createFixture(t)
	plugins, err := Discover(filepath.Join(root, "plugins"))
	if err != nil {
		t.Fatal(err)
	}
	var group sync.WaitGroup
	for index := range 8 {
		group.Go(func() {
			out := filepath.Join(root, "parallel", string(rune('a'+index)), "plugins.gen.ts")
			if err := GenerateTypeScript(plugins, TypeScriptOptions{
				Output:             out,
				RegistryImport:     "#lib/plugins/registry",
				RegistryType:       "PluginRegistry",
				ProjectedLibImport: "#lib/gen/plugin-libs",
			}); err != nil {
				t.Errorf("generate %d: %v", index, err)
			}
		})
	}
	group.Wait()
}

func createFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "go.mod"), "module example.com/otpki\n\ngo 1.23\n", 0o644)

	aws := filepath.Join(root, "plugins", "keydriver", "aws")
	writeFile(t, filepath.Join(aws, MarkerName), `version: 1
name: aws-kms
go:
  import: .
frontend:
  entry: ./ui/index.ts
  lib: ./ui
proto:
  directory: ./proto
`, 0o644)
	writeFile(t, filepath.Join(aws, "plugin.go"), "package aws\n", 0o644)
	writeFile(t, filepath.Join(aws, "ui", "index.ts"), "export function register() {}\n", 0o644)
	writeFile(t, filepath.Join(aws, "proto", "buf.yaml"), "version: v2\n", 0o644)
	writeFile(t, filepath.Join(aws, "proto", "buf.gen.yaml"), `version: v2
clean: true
inputs:
  - directory: .
`, 0o644)
	writeFile(t, filepath.Join(aws, "proto", "example", "aws.proto"), `syntax = "proto3";
package example.aws;
`, 0o644)

	acme := filepath.Join(root, "plugins", "runtime", "acme")
	writeFile(t, filepath.Join(acme, MarkerName), `name: acme
frontend:
  entry: ./frontend/src/lib/plugin.ts
  function: install
  routes: ./frontend/src/routes
  lib: ./frontend/src/lib
proto:
  directory: ./proto
`, 0o644)
	writeFile(t, filepath.Join(acme, "frontend", "src", "lib", "plugin.ts"), "export function install() {}\n", 0o644)
	writeFile(t, filepath.Join(acme, "frontend", "src", "lib", "forms", "Config.svelte"), "<p>form</p>\n", 0o644)
	writeFile(t, filepath.Join(acme, "frontend", "src", "routes", "protocols", "acme", "+page.svelte"), "<h1>ACME</h1>\n", 0o644)
	writeFile(t, filepath.Join(acme, "proto", "buf.yaml"), "version: v2\n", 0o644)
	writeFile(t, filepath.Join(acme, "proto", "buf.gen.yaml"), `version: v2
clean: true
inputs:
  - directory: .
`, 0o644)
	writeFile(t, filepath.Join(acme, "proto", "example", "acme.proto"), `syntax = "proto3";
package example.acme;
`, 0o644)

	webhook := filepath.Join(root, "plugins", "publisher", "webhook")
	writeFile(t, filepath.Join(webhook, MarkerName), `name: webhook
go:
  import: ./backend
  function: Attach
`, 0o644)
	writeFile(t, filepath.Join(webhook, "backend", "plugin.go"), "package backend\n", 0o644)

	writeFile(t, filepath.Join(root, "plugins", ".git", "ignored", MarkerName), "name: ignored\ngo: {}\n", 0o644)
	return root
}

func writeFile(t *testing.T, path, contents string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(contents), mode); err != nil {
		t.Fatal(err)
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(contents)
}

func assertFile(t *testing.T, path string) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.IsDir() {
		t.Fatalf("expected %q to be a file", path)
	}
}

func TestGenerateProtoWithSharedWorkspace(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("test uses a POSIX shell script")
	}
	root := createFixture(t)
	sharedProto := filepath.Join(root, "proto")
	writeFile(t, filepath.Join(sharedProto, "buf.yaml"), `version: v2
modules:
  - path: core
  - path: private
deps:
  - buf.build/googleapis/googleapis
`, 0o644)
	writeFile(t, filepath.Join(sharedProto, "buf.lock"), `version: v2
deps:
  - name: buf.build/googleapis/googleapis
    commit: test-commit
    digest: test-digest
`, 0o644)
	writeFile(t, filepath.Join(sharedProto, "core", "example", "core.proto"), `syntax = "proto3";
package example.core;
`, 0o644)
	writeFile(t, filepath.Join(sharedProto, "private", "example", "private.proto"), `syntax = "proto3";
package example.private;
`, 0o644)

	plugins, err := Discover(filepath.Join(root, "plugins"))
	if err != nil {
		t.Fatal(err)
	}

	logPath := filepath.Join(root, "buf-workspace.log")
	fakeBuf := filepath.Join(root, "fake-buf-workspace.sh")
	writeFile(t, fakeBuf, `#!/bin/sh
printf 'PWD:%s\n' "$PWD" >> "$BUF_LOG"
printf 'ARGS:%s\n' "$*" >> "$BUF_LOG"
workspace_root=
while [ "$#" -gt 0 ]; do
  case "$1" in
    --config)
      shift
      workspace_root=$(dirname "$1")
      test "$PWD" = "$workspace_root" || exit 90
      test ! -e "$workspace_root/plugin/0/buf.yaml" || exit 91
      test ! -e "$workspace_root/plugin/0/buf.gen.yaml" || exit 92
      test -f "$workspace_root/plugin/0/example/aws.proto" || \
        test -f "$workspace_root/plugin/0/example/acme.proto" || exit 93
      test -f "$workspace_root/shared/0/example/core.proto" || exit 94
      test -f "$workspace_root/shared/1/example/private.proto" || exit 95
      printf '%s\n' 'CONFIG:' >> "$BUF_LOG"
      cat "$1" >> "$BUF_LOG"
      printf '%s\n' 'LOCK:' >> "$BUF_LOG"
      cat "$workspace_root/buf.lock" >> "$BUF_LOG"
      ;;
    --template)
      shift
      printf '%s\n' 'TEMPLATE:' >> "$BUF_LOG"
      cat "$1" >> "$BUF_LOG"
      ;;
    --path)
      shift
      test -f "$PWD/$1" || exit 96
      ;;
  esac
  shift
done
`, 0o755)
	t.Setenv("BUF_LOG", logPath)

	if err := GenerateProto(context.Background(), plugins, ProtoOptions{
		BufPath:         fakeBuf,
		Parallelism:     1,
		SharedWorkspace: filepath.Join(sharedProto, "buf.yaml"),
	}); err != nil {
		t.Fatal(err)
	}

	log := readFile(t, logPath)
	for _, expected := range []string{
		"--config",
		"--template",
		"--output",
		"--path plugin/0/example/aws.proto",
		"--path plugin/0/example/acme.proto",
		"shared/0",
		"shared/1",
		"buf.build/googleapis/googleapis",
		"test-commit",
		"clean: true",
	} {
		if !strings.Contains(log, expected) {
			t.Fatalf("shared-workspace invocation does not contain %q:\n%s", expected, log)
		}
	}
	if strings.Contains(log, "inputs:") {
		t.Fatalf("temporary shared-workspace templates must not retain plugin-local inputs:\n%s", log)
	}
	for _, expected := range []string{
		"PWD:" + filepath.Join(root, "plugins", "keydriver", "aws") + string(filepath.Separator) + ".otpki-plugin-buf-workspace-",
		"PWD:" + filepath.Join(root, "plugins", "runtime", "acme") + string(filepath.Separator) + ".otpki-plugin-buf-workspace-",
		"--output " + filepath.Join(root, "plugins", "keydriver", "aws", "proto"),
		"--output " + filepath.Join(root, "plugins", "runtime", "acme", "proto"),
	} {
		if !strings.Contains(log, expected) {
			t.Fatalf("shared-workspace invocation does not contain %q:\n%s", expected, log)
		}
	}
}

func TestProjectionDoesNotCreateNestedGitignore(t *testing.T) {
	t.Parallel()
	root := createFixture(t)
	plugins, err := Discover(filepath.Join(root, "plugins"))
	if err != nil {
		t.Fatal(err)
	}
	routesOut := filepath.Join(root, "routes-out")
	libOut := filepath.Join(root, "lib-out")
	if err := ProjectFrontend(plugins, FrontendProjectionOptions{
		RoutesOutput: routesOut,
		LibOutput:    libOut,
		Mode:         MaterializeCopy,
	}); err != nil {
		t.Fatal(err)
	}
	for _, output := range []string{routesOut, libOut} {
		if _, err := os.Stat(filepath.Join(output, ".gitignore")); !os.IsNotExist(err) {
			t.Fatalf("generated projection %q should rely on the repository .gitignore, got %v", output, err)
		}
	}
}
