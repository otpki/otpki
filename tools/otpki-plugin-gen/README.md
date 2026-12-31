# OTPKI compile-time plugin generator

`otpki-plugin-gen` turns folders containing `.otpki-plugin` into compile-time
OTPKI plugins.

It performs four jobs:

1. Generates a Go `RegisterAll` loader.
2. Generates a TypeScript `registerAllPlugins` loader.
3. Projects plugin route trees into the main SvelteKit `src/routes` tree.
4. Optionally runs every plugin's own `buf generate` in parallel.

The command uses Cobra for its CLI and Viper for configuration files and
environment variables. Generated Go and TypeScript source is defined with
`text/template` raw-string templates, making the emitted structure easy to
inspect and change.

The generator does not know whether a plugin is ACME, OCSP, a key driver, a
publisher, or something added later. Each plugin decides what it contributes by
what its Go and TypeScript registration functions add to the application
registries.

There are no generated `init()` functions and no generated mutable global
registry. Callers create a registry and pass it to the generated loader, which
keeps parallel tests isolated.

## Resulting repository shape

```text
otpki/
  plugins/
    runtime/
      acme/
        .otpki-plugin
        backend/
        frontend/
          src/
            lib/
              plugin.ts
              components/
              gen/
            routes/
              protocols/
                acme/
                  +page.svelte
                  create/
                    +page.svelte
        proto/
          buf.yaml
          buf.gen.yaml
          ...

    keydriver/
      awskms/
        .otpki-plugin
        plugin.go
        ui/
          index.ts
          ConfigForm.svelte
        proto/
          buf.yaml
          buf.gen.yaml

    publisher/
      webhook/
        .otpki-plugin
        backend/

  internal/gen/plugins/plugins.gen.go

  ui/otpki/src/
    lib/
      plugins/
        registry.ts                  # hand-written, never replaced
      gen/
        plugins.gen.ts               # generated TS loader
        plugin-libs/                 # generated plugin library projection
          acme/
          awskms/
    routes/
      (plugins)/                     # generated SvelteKit route projection
        protocols/
          acme/
            +page.svelte
```

`(plugins)` is a SvelteKit route group. It does not appear in the URL, so:

```text
src/routes/(plugins)/protocols/acme/+page.svelte
```

is served at:

```text
/protocols/acme
```

The normal OTPKI root layout still wraps the plugin page.

## Install the generator

Copy this directory to:

```text
tools/otpki-plugin-gen/
```

The generator imports:

```go
import (
    "github.com/spf13/cobra"
    "github.com/spf13/viper"
    "go.yaml.in/yaml/v3"
)
```

OTPKI's tools module already contains Cobra, Viper, and YAML. After
copying the generator, run this once so direct and indirect dependencies remain
consistent:

```sh
go -C tools mod tidy
```

Test the generator:

```sh
go -C tools test ./otpki-plugin-gen/...
go -C tools test -race ./otpki-plugin-gen/...
```

## Configure Vite for projected symlinks

The default frontend mode uses relative symlinks when the operating system
supports them and falls back to copies otherwise. Add `resolve.preserveSymlinks`
to `ui/otpki/vite.config.ts`:

```ts
export default defineConfig({
	resolve: {
		preserveSymlinks: true
	},

	// existing define, plugins, test, and server configuration...
});
```

Keeping the projected path as the module identity is important for SvelteKit
route-local type imports such as:

```ts
import type { PageLoad } from './$types';
```

It also prevents the projected plugin library from being treated as a second
copy of the same module through its source path.

When `--frontend-mode copy` is used, `preserveSymlinks` is not required, but it
is safe to leave enabled.

## Marker format

Every plugin root contains `.otpki-plugin`:

```yaml
version: 1
name: acme

go:
  import: ./backend
  function: Register

frontend:
  entry: ./frontend/src/lib/plugin.ts
  function: register
  routes: ./frontend/src/routes
  lib: ./frontend/src/lib

proto:
  directory: ./proto
  template: buf.gen.yaml
```

Every contribution section is optional. At least one of `go`, `frontend`, or
`proto` must be present.

### Marker fields

| Field | Meaning | Default |
| --- | --- | --- |
| `version` | Marker schema version | `1` |
| `name` | Stable plugin ID and projected library folder | Plugin path with `/` replaced by `-` |
| `go.import` | Go package directory relative to the plugin root | `.` |
| `go.function` | Exported Go registration function | `Register` |
| `frontend.entry` | Optional TypeScript registration entrypoint | Conventional `frontend/src/lib/plugin.ts` when present |
| `frontend.function` | Exported TypeScript registration function | `register` |
| `frontend.routes` | Optional SvelteKit route tree | Conventional `frontend/src/routes` when present |
| `frontend.lib` | Optional plugin component/library tree | Conventional `frontend/src/lib`, otherwise the entrypoint's parent directory |
| `proto.directory` | Directory containing plugin-owned Buf files | `./proto` |
| `proto.template` | Template passed to `buf generate --template` | `buf.gen.yaml` |

A plugin name may contain lowercase letters, digits, dots, underscores, and
hyphens. It must start and end with a letter or digit.

All configured paths must remain within the plugin root.

## Common marker examples

### Runtime protocol plugin

```yaml
name: acme

go:
  import: ./backend

frontend:
  entry: ./frontend/src/lib/plugin.ts
  routes: ./frontend/src/routes
  lib: ./frontend/src/lib

proto: {}
```

Because the frontend follows the conventional `frontend/src` layout, this can
be shortened to:

```yaml
name: acme
go:
  import: ./backend
frontend: {}
proto: {}
```

### Key driver plugin

```yaml
name: awskms

go: {}

frontend:
  entry: ./ui/index.ts
  lib: ./ui

proto: {}
```

### Backend-only publisher

```yaml
name: webhook

go:
  import: ./backend
```

### Route-only plugin

```yaml
name: audit-ui

frontend:
  routes: ./frontend/src/routes
  lib: ./frontend/src/lib
```

A frontend entrypoint is not required when the plugin only contributes native
SvelteKit routes.

## Go registration contract

Every Go-enabled plugin exports a function matching the configured application
registry:

```go
package backend

import "github.com/otpki/otpki/pkg/sdk/plugin"

func Register(registry *plugin.Registry) error {
	if err := registry.RuntimePlugins.Register("acme", New); err != nil {
		return err
	}

	return registry.Services.Register(NewService)
}
```

A key driver can register into a different collection without any generator
change:

```go
func Register(registry *plugin.Registry) error {
	return registry.KeyDrivers.Register("awskms", New)
}
```

A publisher does the same:

```go
func Register(registry *plugin.Registry) error {
	return registry.Publishers.Register("webhook", New)
}
```

The generated loader resembles:

```go
// Code generated by otpki-plugin-gen. DO NOT EDIT.

package plugins

import (
	"fmt"

	pluginregistry "github.com/otpki/otpki/pkg/sdk/plugin"
	plugin0 "github.com/otpki/otpki/plugins/keydriver/awskms"
	plugin1 "github.com/otpki/otpki/plugins/runtime/acme/backend"
)

func RegisterAll(registry *pluginregistry.Registry) error {
	if err := plugin0.Register(registry); err != nil {
		return fmt.Errorf("register plugin awskms: %w", err)
	}
	if err := plugin1.Register(registry); err != nil {
		return fmt.Errorf("register plugin acme: %w", err)
	}
	return nil
}
```

Application startup creates and owns the registry:

```go
registry := plugin.NewRegistry()
if err := generatedplugins.RegisterAll(registry); err != nil {
	return fmt.Errorf("register compiled plugins: %w", err)
}
```

Parallel tests can construct independent registry instances:

```go
func TestACME(t *testing.T) {
	t.Parallel()

	registry := plugin.NewRegistry()
	require.NoError(t, generatedplugins.RegisterAll(registry))
}
```

## Frontend registration contract

Create the hand-written frontend registry at:

```text
ui/otpki/src/lib/plugins/registry.ts
```

The exact collections are application-specific. A minimal shape is:

```ts
export interface KeyDriverContribution {
	id: string;
	label: string;
	form: () => Promise<unknown>;
}

export interface NavigationContribution {
	id: string;
	label: string;
	href: string;
}

class ContributionRegistry<T extends { id: string }> {
	readonly #items = new Map<string, T>();

	register(item: T): void {
		if (this.#items.has(item.id)) {
			throw new Error(`duplicate plugin contribution: ${item.id}`);
		}
		this.#items.set(item.id, item);
	}

	get(id: string): T | undefined {
		return this.#items.get(id);
	}

	values(): readonly T[] {
		return [...this.#items.values()];
	}
}

export class PluginRegistry {
	readonly keyDrivers = new ContributionRegistry<KeyDriverContribution>();
	readonly navigation = new ContributionRegistry<NavigationContribution>();
}
```

A plugin entrypoint can register any number of non-route contributions:

```ts
import type { PluginRegistry } from '#lib/plugins/registry';

export function register(registry: PluginRegistry): void {
	registry.navigation.register({
		id: 'acme',
		label: 'ACME',
		href: '/protocols/acme'
	});
}
```

A key driver can register an embedded form:

```ts
import type { PluginRegistry } from '#lib/plugins/registry';

export function register(registry: PluginRegistry): void {
	registry.keyDrivers.register({
		id: 'awskms',
		label: 'AWS KMS',
		form: () => import('./ConfigForm.svelte')
	});
}
```

The generated loader imports those entrypoints from the projected plugin
library:

```ts
// Code generated by otpki-plugin-gen. DO NOT EDIT.

import type { PluginRegistry } from '#lib/plugins/registry';
import { register as plugin0 } from '#lib/gen/plugin-libs/awskms/index';
import { register as plugin1 } from '#lib/gen/plugin-libs/acme/plugin';

export function registerAllPlugins(registry: PluginRegistry): void {
	plugin0(registry);
	plugin1(registry);
}
```

Create the frontend registry once during application initialization:

```ts
import { registerAllPlugins } from '#lib/gen/plugins.gen';
import { PluginRegistry } from '#lib/plugins/registry';

export function createPluginRegistry(): PluginRegistry {
	const registry = new PluginRegistry();
	registerAllPlugins(registry);
	return registry;
}
```

There is no runtime enablement intersection: every compiled plugin is
registered and shown.

## Native SvelteKit routes

A plugin owns an ordinary SvelteKit route tree:

```text
plugins/runtime/acme/frontend/src/routes/
  protocols/
    acme/
      +page.svelte
      +page.ts
      actions.svelte
      create/
        +page.svelte
      [id]/
        edit/
          +page.svelte
```

The generator merges the tree into:

```text
ui/otpki/src/routes/(plugins)/
  protocols/
    acme/
      +page.svelte
      +page.ts
      actions.svelte
      create/
        +page.svelte
      [id]/
        edit/
          +page.svelte
```

These remain real SvelteKit routes. Dynamic parameters, `+page.ts`,
`+layout.svelte`, `+server.ts`, route groups, and route-local `$types` continue
to use SvelteKit's normal behavior.

Directories from different plugins are mergeable. Files are exclusive. If two
plugins both contribute:

```text
protocols/+layout.svelte
```

generation fails with a route collision error naming both plugins and source
files.

Your existing `[...path]` fallback can remain during migration. A concrete
plugin route is more specific, so it is selected before the catch-all. Once all
runtime plugin pages have moved, remove the iframe/plugin lookup behavior from
the catch-all and retain it only as a not-found page if desired.

## Importing plugin-local frontend code

Plugin library files are projected to:

```text
#lib/gen/plugin-libs/<plugin-name>/...
```

Use that path from plugin routes. For ACME:

```ts
import ACMEProtocolConfigForm from '#lib/gen/plugin-libs/acme/components/forms/ACMEProtocolConfigForm.svelte';
import { ACMEProtocolConfigSchema } from '#lib/gen/plugin-libs/acme/gen/acme/v1/acme_pb';
```

Use the normal core aliases for core OTPKI code:

```ts
import { setHeaderTitle } from '#lib/stores/header.svelte';
import { Button } from '#lib/components/shadcn/ui/button';
```

Do not use a plugin's old standalone `$lib` or `$gen` aliases. There is one
SvelteKit application now, so those aliases belong to the core application.

Route-local relative imports remain useful:

```ts
import Actions from './actions.svelte';
import type { PageLoad } from './$types';
```

## Plugin-owned Buf generation

Every proto-enabled plugin owns its complete Buf setup.

Example `plugins/runtime/acme/proto/buf.yaml`:

```yaml
version: v2

modules:
  - path: .

deps:
  - buf.build/googleapis/googleapis
  - buf.build/bufbuild/protovalidate
  - buf.build/omnitrust/pgprotopaginate
```

Example `plugins/runtime/acme/proto/buf.gen.yaml`:

```yaml
version: v2

managed:
  enabled: true

plugins:
  - local: protoc-gen-go
    out: ../gen/go
    opt:
      - paths=source_relative

  - local: protoc-gen-connect-go
    out: ../gen/go
    opt:
      - paths=source_relative

  - local: protoc-gen-es
    out: ../frontend/src/lib/gen
    opt:
      - target=ts+dts+js
      - import_extension=js
      - json_types=true
      - valid_types=protovalidate_required

  - local: protoc-gen-connect-query
    out: ../frontend/src/lib/gen
    opt:
      - target=ts+dts+js
      - import_extension=js

inputs:
  - directory: .
```

The important part is that TypeScript output lands under the plugin's
`frontend/src/lib`, because that complete directory is projected into the main
application.

With `--proto`, the generator runs each plugin's own template. When no
shared workspace is configured, this is equivalent to:

```sh
cd <plugin>/proto
buf generate --template buf.gen.yaml
```

For OTPKI, configure the core workspace once:

```yaml
# .otpki-plugin-gen.yaml
proto: false
proto-workspace: proto/buf.yaml
```

When `proto-workspace` is set, the generator creates an ephemeral Buf v2
workspace containing:

- the plugin's single local module from `<plugin>/proto/buf.yaml`;
- every core module from `proto/buf.yaml`;
- the union of plugin and core BSR dependencies.

It then invokes Buf with the temporary workspace as the input and one
`--path` for each plugin-owned `.proto` file. The generated temporary
`buf.lock` merges the lock entries from the shared workspace and the plugin
workspace, so generation uses the same pinned BSR dependencies as normal core
generation. This has two important effects:

1. plugin protos may import core files normally, for example:

   ```proto
   import "otpki/common/core/key/v1/key.proto";
   import "otpki/pgprotopaginate/v1/query.proto";
   ```

2. the Go generator only emits the plugin's files; imported core Go packages
   remain the authoritative packages generated by the core build.

If a plugin adds a BSR dependency that is not already present in the core
workspace, add it to the plugin's `buf.yaml` and run `buf dep update` from the
plugin proto directory so the plugin also owns a matching `buf.lock` entry.
The generator rejects missing or conflicting lock entries instead of silently
selecting a different dependency revision.

A proto-enabled plugin must currently expose exactly one module in its local
`buf.yaml` when `proto-workspace` is configured. It may contain any number of
packages and `.proto` files beneath that module.

The plugin's `buf.gen.yaml` must also preserve the Go package mappings used by
core generation. Put broad core rules first and the plugin-specific rule last,
because Buf applies the last matching managed-mode override:

```yaml
managed:
  enabled: true
  disable:
    - file_option: go_package
      module: buf.build/googleapis/googleapis
    - file_option: go_package
      module: buf.build/bufbuild/protovalidate
  override:
    - file_option: go_package
      module: buf.build/omnitrust/pgprotopaginate
      value: buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1
    - file_option: go_package_prefix
      value: github.com/otpki/otpki/gen
      path: otpki/common
    - file_option: go_package_prefix
      value: github.com/otpki/otpki/gen
      path: otpki/public
    - file_option: go_package_prefix
      value: github.com/otpki/otpki/gen
      path: otpki/private
    - file_option: go_package_prefix
      value: github.com/otpki/otpki/plugins/runtime/acme/gen
      path: otpki/public/plugin/runtime/acme
```

Protobuf-ES generates relative imports. When a plugin keeps TypeScript output
inside its own folder, set `include_imports: true` only on the ES generator:

```yaml
plugins:
  - local: protoc-gen-go
    out: ../gen
    opt: paths=source_relative

  - local: protoc-gen-es
    out: ../frontend/src/lib/gen
    include_imports: true
    opt:
      - target=ts+dts+js
      - import_extension=js
```

The imported TypeScript files are generated copies, are ignored by Git, and
make the plugin's local generated module graph complete. The application-wide
ES descriptor registry must scan `ui/otpki/src/lib`, not only the core
`src/lib/gen/public` subtree, so descriptors projected from plugin libraries
are included for `google.protobuf.Any` handling.

Plugins run concurrently up to `--proto-parallelism`. Each plugin writes only
to its own ignored output folders, so parallel generation does not share
mutable generated output.

## Running the generator

From the OTPKI repository root:

```sh
go -C tools run ./otpki-plugin-gen --root ..
```

The repository root can normally be auto-detected, so this is also sufficient:

```sh
go -C tools run ./otpki-plugin-gen
```

Generate plugin protobufs first, then loaders and frontend projections:

```sh
go -C tools run ./otpki-plugin-gen --proto
```

For regular development, building the tool once is faster:

```sh
go -C tools build -o ../.tool/bin/otpki-plugin-gen ./otpki-plugin-gen
./.tool/bin/otpki-plugin-gen --proto
```

A Justfile target can be:

```make
plugin-gen *args:
    go -C tools build -o ../.tool/bin/otpki-plugin-gen ./otpki-plugin-gen
    ./.tool/bin/otpki-plugin-gen {{ args }}
```

The normal build order should be:

```text
worktree projection
  -> discover .otpki-plugin files
  -> plugin-local Buf generation
  -> frontend route/lib projection
  -> generated Go and TypeScript loaders
  -> SvelteKit build
  -> Go build
```

Run the generator after the worktree is produced. The folders that exist in
that worktree are exactly the plugins compiled into both the backend and
frontend.

## Cobra and Viper configuration

The command is intentionally a single Cobra command. It does not add subcommands
for operations that always need to happen together. `--proto` only enables the
optional plugin-local Buf phase.

Configuration precedence, from highest to lowest, is:

1. Flags explicitly supplied on the command line.
2. `OTPKI_PLUGIN_GEN_*` environment variables.
3. The nearest `.otpki-plugin-gen.yaml`, `.yml`, `.json`, or `.toml` found by walking from the current directory toward the filesystem root.
4. Built-in defaults.

An explicit configuration file can be selected with `--config`.

Example `.otpki-plugin-gen.yaml`:

```yaml
plugins: plugins

go-out: internal/gen/plugins/plugins.gen.go
go-package: plugins
go-registry-import: github.com/otpki/otpki/pkg/sdk/plugin
go-registry-type: Registry
go-function: RegisterAll

ts-out: ui/otpki/src/lib/gen/plugins.gen.ts
ts-registry-import: #lib/plugins/registry
ts-registry-type: PluginRegistry
ts-function: registerAllPlugins

routes-out: ui/otpki/src/routes/(plugins)
lib-out: ui/otpki/src/lib/gen/plugin-libs
lib-import: #lib/gen/plugin-libs
frontend-mode: auto

proto: false
proto-workspace: proto/buf.yaml
buf: buf
proto-parallelism: 8
```

`root` is normally omitted so repository detection works from either the root or
`tools/`. It can be set when the generator is invoked from outside the worktree.

Environment variable names are created by uppercasing a key, replacing hyphens
with underscores, and adding the prefix. Examples:

```sh
export OTPKI_PLUGIN_GEN_FRONTEND_MODE=copy
export OTPKI_PLUGIN_GEN_PROTO=true
export OTPKI_PLUGIN_GEN_PROTO_WORKSPACE=proto/buf.yaml
export OTPKI_PLUGIN_GEN_PROTO_PARALLELISM=4
otpki-plugin-gen
```

A changed flag overrides both environment and file configuration:

```sh
OTPKI_PLUGIN_GEN_FRONTEND_MODE=copy \
  otpki-plugin-gen --frontend-mode symlink
```

### Defaults

Running with no flags uses:

```text
plugins:               plugins
Go output:              internal/gen/plugins/plugins.gen.go
Go package:             plugins
Go registry import:     github.com/otpki/otpki/pkg/sdk/plugin
Go registry type:       Registry
TypeScript output:      ui/otpki/src/lib/gen/plugins.gen.ts
TS registry import:     #lib/plugins/registry
TS registry type:       PluginRegistry
SvelteKit routes:       ui/otpki/src/routes/(plugins)
Projected plugin libs:  ui/otpki/src/lib/gen/plugin-libs
Projected lib import:   #lib/gen/plugin-libs
Frontend mode:          auto
```

The available flags are visible through Cobra:

```sh
otpki-plugin-gen --help
```

The primary overrides are:

```text
--config
--root
--plugins
--go-out
--go-package
--go-registry-import
--go-registry-type
--go-function
--ts-out
--ts-registry-import
--ts-registry-type
--ts-function
--routes-out
--lib-out
--lib-import
--frontend-mode auto|symlink|copy
--proto
--proto-workspace
--buf
--proto-parallelism
```

Normal OTPKI builds should not need command-line overrides once the repository
configuration file is checked in.

## Editing generated code structure

The emitted source layouts live in:

```text
tools/otpki-plugin-gen/internal/pluginregistry/templates.go
```

That file contains two raw multiline templates:

```go
const goLoaderTemplate = `...`
const typeScriptLoaderTemplate = `...`
```

`generate.go` builds small template data models and executes the templates into
a `strings.Builder`. Go output is then passed through `go/format`. To change the
shape of a generated loader, edit the corresponding template rather than
reconstructing output through a long sequence of print calls.

## Generated directory safety

The generator fully owns these two directories:

```text
ui/otpki/src/routes/(plugins)
ui/otpki/src/lib/gen/plugin-libs
```

Each contains:

```text
.otpki-plugin-generated
```

The generator refuses to delete an existing directory without that marker. This
prevents an incorrect output flag from deleting hand-written source.

If either output directory already exists from an older manual experiment,
remove or rename it once before the first generator run.

Generated projections do not create nested `.gitignore` files. Keep the policy
in the repository root so the ownership marker and every projected file are
ignored consistently:

```gitignore
# otpki-plugin-gen outputs
/gen/plugins/
/ui/otpki/src/lib/gen/plugins.gen.ts
/ui/otpki/src/lib/gen/plugin-libs/
/ui/otpki/src/routes/(plugins)/
/plugins/**/gen/
/plugins/**/frontend/src/lib/gen/
```

All of these paths are reproducible. They should be absent from source control,
and CI should run generation before compilation.

## Frontend materialization modes

### `auto` (default)

Creates relative symlinks. If symlink creation is unsupported, copies the files.
This gives immediate updates when an existing source file is edited.

Adding or deleting a source file still requires rerunning the generator so the
projection tree is updated.

### `symlink`

Requires every projected file to be a symlink and fails if a symlink cannot be
created. This is useful in macOS/Linux developer and CI environments.

### `copy`

Copies every projected file. Use this when a build environment does not preserve
or permit symlinks. Rerun the generator after every plugin frontend change.

## Migrating the current ACME UI

The existing ACME repository is a standalone SvelteKit application. For the
compile-time plugin form:

1. Move or project its backend into `plugins/runtime/acme/backend`.
2. Move `ui/acme/src/routes` to `plugins/runtime/acme/frontend/src/routes`.
3. Move `ui/acme/src/lib` to `plugins/runtime/acme/frontend/src/lib`.
4. Add `frontend/src/lib/plugin.ts` for navigation and other non-route UI contributions.
5. Move its proto files under `plugins/runtime/acme/proto`.
6. Change its `buf.gen.yaml` TypeScript output to `../frontend/src/lib/gen`.
7. Replace plugin-local `$gen/...` imports with `#lib/gen/plugin-libs/acme/gen/...`.
8. Replace plugin-local `#lib/...` imports with `#lib/gen/plugin-libs/acme/...`.
9. Keep imports from core OTPKI libraries or packages unchanged.
10. Remove the standalone ACME `+layout.svelte`, `app.html`, adapter, and iframe build unless ACME specifically needs a nested route layout.

An ACME marker then becomes:

```yaml
name: acme

go:
  import: ./backend

frontend: {}

proto: {}
```

Its route:

```text
plugins/runtime/acme/frontend/src/routes/protocols/acme/+page.svelte
```

will be compiled as the main application's native `/protocols/acme` route.

## Failure behavior

Generation stops before replacing outputs when it detects:

- duplicate plugin names;
- unknown marker fields;
- unsupported marker versions;
- paths escaping the plugin root;
- missing Go, frontend, or proto paths;
- missing plugin `buf.yaml` or `buf.gen.yaml`;
- invalid registration function identifiers;
- route file collisions;
- unsafe/unowned output directories;
- failed plugin-local Buf commands.

Go and TypeScript loader files are written atomically. Frontend projections are
assembled in sibling staging directories and then installed as complete trees.