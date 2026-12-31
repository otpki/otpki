set dotenv-load := false

# ------------------------------------------------------------------
# Paths / Config
# ------------------------------------------------------------------

root                        := justfile_directory()
cmd_path                    := "./cmd"
bin_path                    := root / "bin"
tool_path                   := root / ".tool/bin"
gen_path                    := root / "gen"
ui_path                     := root / "ui/otpki"
ui_gen_path                 := ui_path / "src/lib/gen"
ui_embed_path               := root / "internal/container/ui"
database_path               := root / "internal/database"
migration_name              := "migration"

# Select the edition default while allowing REGISTRY or --set docker_registry overrides.
docker_registry := env_var_or_default("REGISTRY", `
    registry=hub.omnitrustregistry.com/otpki
    printf '%s' "$registry"
`)

ld_flags := "-s -w"

export PATH := tool_path + ":" + bin_path + ":" + env_var("PATH")
export AQUA_ROOT_DIR := root + "/.tool"
export AQUA_DISABLE_POLICY := "true"
export NPM_CONFIG_PREFIX := "${AQUA_ROOT_DIR}"
export NODE_OPTIONS := "--no-experimental-webstorage" # avoid Web Storage warnings during protobuf generation

default:
    @just --list

shell:
    exec "${SHELL:-/bin/sh}" -i

# -----------------------------
# aqua bootstrap + installs
# -----------------------------

# dependency to ensure tool dir exists
tools-dir:
    mkdir -p "{{ tool_path }}"

# install aqua into the tools directory
aqua: tools-dir
    test -x {{ tool_path }}/aqua || curl -sSfL https://raw.githubusercontent.com/aquaproj/aqua-installer/v4.2.1/aqua-installer | bash

# install the complete development toolchain
[parallel]
tools: tools-local tools-proto

# install the code generators for automated builds
[parallel]
tools-gen *extra: tools-local (tools-proto "node buf protoc protoc-gen-go protoc-gen-connect-go protoc-gen-connect-openapi sqlc " + extra)

# install named Aqua tools, or all of them when no names are passed
tools-aqua *packages: aqua
    aqua install {{ packages }}

[private]
tools-proto *packages: (tools-aqua packages)
    test -x {{ tool_path }}/protoc-gen-es && test -x {{ tool_path }}/protoc-gen-connect-query || npm install --global \
        @bufbuild/protoc-gen-es \
        @connectrpc/protoc-gen-connect-query

# install Atlas for integration tests
tools-test: (tools-aqua "atlas")

# build local go tools in parallel
tools-local:
    just tools-local-common

[parallel]
tools-local-common: tools-authmapgen tools-authwrapgen tools-versiongen tools-otpki-plugin-gen tools-generate-es-registry tools-protoc-gen-authrequired tools-protoc-gen-native tools-sqlc-create tools-sqlc-update tools-sqlc-querierwrapper


tools-authmapgen: tools-dir
    cd tools/auth/authmapgen && go build -o "{{ tool_path }}/authmapgen" .

tools-authwrapgen: tools-dir
    cd tools/auth/authwrapgen && go build -o "{{ tool_path }}/authwrapgen" .


tools-versiongen: tools-dir
    cd tools/versiongen && go build -o "{{ tool_path }}/versiongen" .

tools-otpki-plugin-gen: tools-dir
    cd tools/otpki-plugin-gen && go build -o "{{ tool_path }}/otpki-plugin-gen" .

tools-generate-es-registry: tools-dir
    cd tools/proto/generate-es-registry && go build -o "{{ tool_path }}/generate-es-registry" .

tools-protoc-gen-authrequired: tools-dir
    cd tools/proto/protoc-gen-authrequired && go build -o "{{ tool_path }}/protoc-gen-authrequired" .

tools-protoc-gen-native: tools-dir
    cd tools/proto/protoc-gen-native && go build -o "{{ tool_path }}/protoc-gen-native" .

tools-sqlc-create: tools-dir
    cd tools/sqlc/create && go build -o "{{ tool_path }}/sqlc-create" .

tools-sqlc-update: tools-dir
    cd tools/sqlc/update && go build -o "{{ tool_path }}/sqlc-update" .

tools-sqlc-querierwrapper: tools-dir
    cd tools/sqlc/querierwrapper && go build -o "{{ tool_path }}/sqlc-querierwrapper" .


# Full local check using the same developer-facing recipes that CI runs separately.
check: tools
    just format
    just clean
    just update
    just gen
    just lint
    just build
    just build-ui
    just test
    go mod tidy
    @if [ -n "$(git status --porcelain)" ]; then \
        echo "Tracked or generated files changed:"; \
        git status --porcelain; \
        git diff --stat; \
        exit 1; \
    fi


# Go quality tools cover both modules. Generate sources before analysis.

# Check Go formatting without rewriting files; propagate formatter errors too.
format-check:
    diff="$(golangci-lint fmt -d ./...)" && { printf '%s' "$diff"; test -z "$diff"; }
    cd tools && diff="$(golangci-lint fmt -d ./...)" && { printf '%s' "$diff"; test -z "$diff"; }

# Run Go linters for both modules.
lint-go:
    golangci-lint run ./...
    cd tools && golangci-lint run ./...

# Apply supported Go lint and formatter fixes for review.
lint-fix:
    golangci-lint run --fix ./...
    cd tools && golangci-lint run --fix ./...

# Check reachable Go vulnerabilities in both modules.
vulncheck:
    scan_status=0; \
    govulncheck ./... || scan_status=$?; \
    (cd tools && govulncheck ./...) || scan_status=$?; \
    exit "$scan_status"

format: npm-install
    golangci-lint fmt ./...
    cd tools && golangci-lint fmt ./...
    cd {{ ui_path }} && npm run format

lint: breaking npm-install lint-go
    cd {{ ui_path }} && npm run lint

update:
    buf dep update proto

breaking:

# ------------------------------------------------------------------
# Cleaning
# ------------------------------------------------------------------

# clean binaries
clean: clean-cache clean-auth clean-sql clean-ui clean-proto
    rm -rf {{ bin_path }}
    rm -f {{ root }}/internal/services/issuance/version/local/version.gen.go

# clean generated auth wrappers
clean-auth:
    find . -name "authwrap.gen.go" -delete
    find . -name "authmap.gen.go" -delete

# clean generated cache wrappers
clean-cache:
    find . -name "cachewrap.gen.go" -delete

# clean generated sql
clean-sql:
    rm -rf {{ database_path }}/db

# clean all built ui code
clean-ui:
    find {{ ui_embed_path }} -mindepth 1 ! -name '.gitkeep' -exec rm -rf {} +
    rm -rf {{ ui_path }}/dist {{ ui_path }}/node_modules {{ ui_path }}/build

clean-proto:
    rm -rf {{ gen_path }} {{ ui_gen_path }} "{{ ui_path }}/src/routes/(plugins)"
    find {{ root }}/plugins -type d -name gen -prune -exec rm -rf {} +
    find {{ root }}/plugins -type d -name '.otpki-plugin-buf-workspace-*' -prune -exec rm -rf {} +

# ------------------------------------------------------------------
# Docker
# ------------------------------------------------------------------

up profile="dev":
    ./deploy/compose/setup.sh
    docker compose --profile {{ profile }} up -d

down:
    docker compose --profile "*" down -v --remove-orphans || true

pgsh:
    docker compose exec postgres psql -U otpki -d otpki

# ------------------------------------------------------------------
# Build
# ------------------------------------------------------------------

# stamp build metadata into the version service from GIT_* env vars or git
gen-version:
    versiongen {{ root }}/internal/services/issuance/version/local/version.gen.go

# build a binary for a particular app
build bin="otpki": gen-version
    mkdir -p {{ bin_path }}
    go -C {{ root }} build -trimpath -ldflags="${GO_LDFLAGS:-{{ ld_flags }}}" -o {{ bin_path }}/{{ bin }} {{ cmd_path }}/{{ bin }}

# Build a Docker image; extra arguments are passed to buildctl.
# Authentication remains required by default while dependencies are private.
docker *args:
    buildctl docker \
       --registry "{{ docker_registry }}" \
       --image otpki \
       {{ args }}


# ------------------------------------------------------------------
# UI
# ------------------------------------------------------------------

# build the frontend for production
build-ui: npm-install
    cd {{ ui_path }} && npm run build
    mkdir -p {{ ui_embed_path }}
    cp -R {{ ui_path }}/build/* {{ ui_embed_path }}


# Check frontend types using the project tool environment.
check-ui: npm-install
    cd {{ ui_path }} && npm run check

# Run frontend unit tests without the browser suite.
test-ui: npm-install
    cd {{ ui_path }} && npx vitest run --project server

# run the frontend using vite
dev-frontend: npm-install
    cd {{ ui_path }} && npm run dev

npm-install:
    cd {{ ui_path }} && test -d {{ ui_path }}/node_modules || npm ci

# ------------------------------------------------------------------
# Code Generation
# ------------------------------------------------------------------

# generate sql wrappers
gen-sql:
    sqlc generate -f {{ database_path }}/sqlc.yaml
    sqlc-update "{{ database_path }}/db" db "{{ database_path }}/db/model_to_update.go"
    sqlc-create "{{ database_path }}/db" db "{{ database_path }}/db/model_to_insert.go"
    sqlc-querierwrapper db "{{ database_path }}/db/querierwrapper.go"

gen-proto: gen-native-type
    rm -rf \
        {{ gen_path }}/otpki/common/api/query \
        {{ ui_gen_path }}/public/otpki/common/api/query \
        {{ ui_gen_path }}/specs/otpki/common/api/query \
        {{ gen_path }}/otpki/public/plugin/key_driver/awskms \
        {{ gen_path }}/otpki/public/plugin/key_driver/softdbkms \
        {{ ui_gen_path }}/public/otpki/public/plugin/key_driver/awskms \
        {{ ui_gen_path }}/public/otpki/public/plugin/key_driver/softdbkms
    cd proto && \
    buf generate --template buf.gen.common.yaml && \
    buf generate --template buf.gen.public.yaml && \
    buf generate --template buf.gen.frontend.yaml
    otpki-plugin-gen --proto
    generate-es-registry {{ ui_path }}/src/lib {{ ui_gen_path }}
    just gen-proto-download

# Package the public protobuf sources used by the API reference.
gen-proto-download:
    #!/bin/sh
    set -eu
    mkdir -p "{{ ui_gen_path }}"
    work=$(mktemp -d "{{ ui_gen_path }}/.proto-download.XXXXXX")
    trap 'rm -rf "$work"' EXIT
    sources="$work/protos"
    buf export proto/otpki-protobuf --all \
        --path proto/otpki-protobuf/proto/otpki/public \
        --path proto/otpki-protobuf/proto/otpki/common \
        --output "$sources"

    for public in plugins/*/*/proto/otpki/public; do
        [ -d "$public" ] || continue
        cp -R "$public" "$sources/otpki/"
    done
    for version in plugins/runtime/*/proto/*/v[0-9]*; do
        [ -d "$version" ] || continue
        package=${version%/*}
        destination="$sources/${package##*/}"
        mkdir -p "$destination"
        cp -R "$version" "$destination/"
    done
    cp LICENSE "$sources/LICENSE-PLUGINS"

    buf build "$sources"
    tar -czf "$work/otpki-protos.tar.gz" -C "$sources" .
    mv "$work/otpki-protos.tar.gz" "{{ ui_gen_path }}/otpki-protos.tar.gz"

# generate mocks for tests
gen-mocks:
    mockgen -destination=internal/services/envcrypto/mocks/mocks.go github.com/otpki/otpki/internal/services/envcrypto Service
    mockgen -destination=internal/database/mocks/mocks.go github.com/otpki/otpki/internal/database Querier

# generate wrappers and maps for permissions
gen-auth:
    just clean-auth
    authmapgen --root . --output internal/services/auth/permissioncatalog/authmap.gen.go --package permissioncatalog
    authwrapgen --root .

gen-cache:
    just clean-cache

gen-native-type:
    protoc \
    --go_out=. \
    --go_opt=Mproto/otpki-protobuf/proto/otpki/common/api/v1/native_type.proto=tools/proto/protoc-gen-native/api \
    ./proto/otpki-protobuf/proto/otpki/common/api/v1/native_type.proto

# Generate application sources and mocks without changing module files.
gen: gen-backend gen-mocks

gen-backend: gen-version gen-sql gen-proto gen-auth gen-cache

# ------------------------------------------------------------------
# Dev / Test
# ------------------------------------------------------------------

# run just the backend
dev-backend: dev-migrations
    OTPKI_AUTH_DEFAULT_PROVIDER_BACKCHANNEL_URL="${OTPKI_AUTH_DEFAULT_PROVIDER_BACKCHANNEL_URL:-http://localhost:8180/kc/realms/otpki}" OTPKI_BACKENDS_POSTGRES_PORT=6432 go run {{ cmd_path }}/otpki

# run the backend and frontend
[parallel]
dev: dev-frontend dev-backend

# Wait for the services needed by the API integration tests.
[private]
test-services: (up "ci")
    docker compose --profile ci start --wait --wait-timeout 120 keycloak pgbouncer

# run tests
test: test-services
    # -short skips anchor/pulse conformance testing
    OTPKI_TEST_PGBOUNCER_ADDRESS=localhost:6432 OTPKI_OTEL_ENABLED=false go test -timeout 10m -short ./...

# run verbose tests
testv: test-services
    # -short skips anchor/pulse conformance testing
    OTPKI_TEST_PGBOUNCER_ADDRESS=localhost:6432 OTPKI_OTEL_ENABLED=false go test -v -timeout 10m -short ./...

# run full tests
test-all: test-services (up "pulsar") (up "valkey")
    sleep 3
    OTPKI_TEST_PGBOUNCER_ADDRESS=localhost:6432 OTPKI_OTEL_ENABLED=false go test -timeout 30m ./...


# get bearer token
token *args:
    go run github.com/otpki/otpki-pkg/tools/tokenauth {{ args }}

# -----------------------------
# Migrations (Atlas)
# -----------------------------

# publish migrations for a particular service
publish-migrations name=migration_name:
    atlas migrate diff --env test "{{ name }}"

# update atlas.sum for a particular service
hash-migrations:
    atlas migrate hash --dir "file://{{ database_path }}/migrations"

# remove the latest migration for a particular service
rm-migrations:
    LATEST=$(ls "{{ database_path }}/migrations"/*.sql 2>/dev/null | tail -n 1 | grep -oE '[0-9]{14}'); \
    test -n "$LATEST"; \
    echo "Removing migration $LATEST from {{ database_path }}/migrations..."; \
    atlas migrate rm "$LATEST" --dir "file://{{ database_path }}/migrations"; \
    atlas migrate hash --dir "file://{{ database_path }}/migrations"

# remove and republish the latest migration
dev-update-last-migration name=migration_name:
    just rm-migrations
    just publish-migrations {{ name }}
    just hash-migrations

dev-migrations:
    atlas migrate apply \
        --dir "file://{{ database_path }}/migrations" \
        --url "postgresql://otpki:otpki@localhost:5432/otpki?sslmode=disable&search_path=otpki" \
        --revisions-schema "otpki"

test-migrations:
    atlas migrate test --env test

lint-migrations:
    atlas migrate lint --env test

