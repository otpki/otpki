# syntax=docker/dockerfile:1
ARG BASE_IMAGE=scratch
ARG REGISTRY=hub.omnitrustregistry.com/otpki-private
ARG GIT_BRANCH=""
ARG GIT_HASH=""
ARG GIT_TAG=""
ARG SOURCE_DATE_EPOCH=""
ARG GOPRIVATE="github.com/otpki/*"

FROM golang:1.27-alpine3.24 AS healthcheck-tools
RUN apk add --no-cache busybox-static

FROM --platform=$BUILDPLATFORM busybox AS gh-auth
WORKDIR /app

RUN mkdir -p /usr/local/bin && cat >/usr/local/bin/with-gh-token <<'EOF' && chmod +x /usr/local/bin/with-gh-token
#!/bin/sh
set -eu

if [ -f /run/secrets/github_token ]; then
  token="$(cat /run/secrets/github_token)"

  trap 'rm -f /root/.netrc' EXIT

  printf "machine github.com\nlogin x-access-token\npassword %s\n" "$token" > /root/.netrc
  chmod 600 /root/.netrc

  if command -v git >/dev/null 2>&1; then
    git config --global url.https://github.com/.insteadOf ssh://git@github.com/
    git config --global url.https://github.com/.insteadOf git@github.com:
  fi
fi

"$@"
EOF

# AUTHENTICATED BASE

FROM --platform=$BUILDPLATFORM golang:1.27-alpine3.24 AS auth
RUN apk add --no-cache git just curl bash ca-certificates upx libstdc++ zig binutils file
COPY --from=gh-auth /usr/local/bin/with-gh-token /usr/local/bin/with-gh-token
SHELL ["/usr/local/bin/with-gh-token", "/bin/sh", "-c"]

# INSTALL GO TOOLS

FROM --platform=$BUILDPLATFORM auth AS tools
WORKDIR /app/otpki
ARG GOPRIVATE
ENV GOPRIVATE=$GOPRIVATE
COPY Justfile .aqua.yaml .aqua.registry.yaml /app/otpki/
COPY tools/ /app/otpki/tools/
RUN --mount=type=secret,id=github_token \
    --mount=type=cache,id=gomod,sharing=locked,target=/go/pkg/mod \
    --mount=type=cache,id=gobuild,sharing=locked,target=/root/.cache/go-build \
    --mount=type=cache,id=npm-cache,sharing=locked,target=/root/.npm \
    just tools-gen

# INSTALL NODE MODULES

FROM --platform=$BUILDPLATFORM tools AS ui-deps
COPY ui/otpki/package*.json /app/otpki/ui/otpki/
RUN --mount=type=cache,id=npm-cache,sharing=locked,target=/root/.npm \
    just npm-install

# SETUP BUILD DEPENDENCIES IN BASE STAGE

FROM --platform=$BUILDPLATFORM auth AS builder-base
ARG GOPRIVATE
ENV CGO_ENABLED=0 GOWORK=off GOPRIVATE=$GOPRIVATE
WORKDIR /app/otpki
COPY --from=tools /app/otpki/Justfile /app/otpki/Justfile
COPY --from=tools /app/otpki/.aqua.yaml /app/otpki/.aqua.yaml
COPY --from=tools /app/otpki/.aqua.registry.yaml /app/otpki/.aqua.registry.yaml
COPY --from=tools /app/otpki/.tool /app/otpki/.tool

COPY go.mod go.sum ./
RUN --mount=type=secret,id=github_token \
    --mount=type=cache,id=gomod,sharing=locked,target=/go/pkg/mod \
    --mount=type=cache,id=gobuild,sharing=locked,target=/root/.cache/go-build \
    go mod download

COPY cmd /app/otpki/cmd
COPY proto /app/otpki/proto
COPY pkg /app/otpki/pkg
COPY internal /app/otpki/internal
COPY plugins /app/otpki/plugins
COPY .otpki-plugin-gen.yaml /app/otpki
COPY LICENSE /app/otpki/
RUN --mount=type=cache,id=gomod,sharing=locked,target=/go/pkg/mod \
    --mount=type=cache,id=gobuild,sharing=locked,target=/root/.cache/go-build \
    just gen-backend

# BUILD UI

FROM --platform=$BUILDPLATFORM ui-deps AS ui-build
COPY ui/otpki/ /app/otpki/ui/otpki
COPY ui/spdx-licenses.json /app/otpki/ui/spdx-licenses.json
COPY --from=builder-base /app/otpki/ui/ /app/otpki/ui/
COPY --from=builder-base /app/otpki/plugins/ /app/otpki/plugins/
ARG GIT_BRANCH
ARG GIT_HASH
ARG GIT_TAG
ARG SOURCE_DATE_EPOCH
RUN --mount=type=cache,id=npm-cache,sharing=locked,target=/root/.npm \
    GIT_BRANCH="${GIT_BRANCH}" GIT_HASH="${GIT_HASH}" GIT_TAG="${GIT_TAG}" SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH}" just build-ui

# BUILD STATIC MUSL PAYLOAD

FROM --platform=$BUILDPLATFORM builder-base AS builder-musl
COPY --from=ui-build /app/otpki/ui/otpki/build /app/otpki/internal/container/ui
ARG TARGETOS
ARG TARGETARCH
ARG GIT_BRANCH
ARG GIT_HASH
ARG GIT_TAG
RUN --mount=type=cache,id=gomod,sharing=locked,target=/go/pkg/mod \
    --mount=type=cache,id=gobuild-cgo-${TARGETOS}-${TARGETARCH}-musl,sharing=locked,target=/root/.cache/go-build \
    set -eux; \
    if [ "${TARGETOS}" != "linux" ]; then \
        echo "unsupported target OS: ${TARGETOS}" >&2; \
        exit 1; \
    fi; \
    case "${TARGETARCH}" in \
        amd64) ZIG_ARCH="x86_64" ;; \
        arm64) ZIG_ARCH="aarch64" ;; \
        *) echo "unsupported target architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    ZIG_TARGET="${ZIG_ARCH}-linux-musl"; \
    echo "Building static musl payload for ${TARGETOS}/${TARGETARCH} using ${ZIG_TARGET}"; \
    CGO_ENABLED=1 \
    GOOS="${TARGETOS}" \
    GOARCH="${TARGETARCH}" \
    CC="zig cc -target ${ZIG_TARGET}" \
    CXX="zig c++ -target ${ZIG_TARGET}" \
    GO_LDFLAGS="-s -w -linkmode=external -extldflags=-static" \
    GIT_BRANCH="${GIT_BRANCH}" GIT_HASH="${GIT_HASH}" GIT_TAG="${GIT_TAG}" \
    just build; \
    mkdir -p /out; \
    mv /app/otpki/bin/otpki /out/otpki-musl; \
    file /out/otpki-musl; \
    if readelf -l /out/otpki-musl | grep -q 'INTERP'; then \
      echo "ERROR: binary has a dynamic interpreter" >&2; \
      readelf -l /out/otpki-musl; \
      exit 1; \
    fi; \
    if readelf -d /out/otpki-musl 2>&1 | grep -q '(NEEDED)'; then \
      echo "ERROR: binary has shared-library dependencies" >&2; \
      readelf -d /out/otpki-musl; \
      exit 1; \
    fi

# BUILD DYNAMIC GLIBC PAYLOAD

FROM --platform=$BUILDPLATFORM builder-base AS builder-glibc
COPY --from=ui-build /app/otpki/ui/otpki/build /app/otpki/internal/container/ui
ARG TARGETOS
ARG TARGETARCH
ARG GLIBC_VERSION="2.34"
ARG GIT_BRANCH
ARG GIT_HASH
ARG GIT_TAG
RUN --mount=type=cache,id=gomod,sharing=locked,target=/go/pkg/mod \
    --mount=type=cache,id=gobuild-cgo-${TARGETOS}-${TARGETARCH}-glibc-${GLIBC_VERSION},sharing=locked,target=/root/.cache/go-build \
    set -eux; \
    if [ "${TARGETOS}" != "linux" ]; then \
        echo "unsupported target OS: ${TARGETOS}" >&2; \
        exit 1; \
    fi; \
    case "${TARGETARCH}" in \
        amd64) ZIG_ARCH="x86_64" ;; \
        arm64) ZIG_ARCH="aarch64" ;; \
        *) echo "unsupported target architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    ZIG_TARGET="${ZIG_ARCH}-linux-gnu.${GLIBC_VERSION}"; \
    echo "Building dynamic glibc payload for ${TARGETOS}/${TARGETARCH} using ${ZIG_TARGET}"; \
    CGO_ENABLED=1 \
    GOOS="${TARGETOS}" \
    GOARCH="${TARGETARCH}" \
    CC="zig cc -target ${ZIG_TARGET}" \
    CXX="zig c++ -target ${ZIG_TARGET}" \
    GO_LDFLAGS="-s -w -linkmode=external" \
    GIT_BRANCH="${GIT_BRANCH}" GIT_HASH="${GIT_HASH}" GIT_TAG="${GIT_TAG}" \
    just build; \
    mkdir -p /out; \
    mv /app/otpki/bin/otpki /out/otpki-glibc; \
    file /out/otpki-glibc; \
    if ! readelf -l /out/otpki-glibc | grep -q 'INTERP'; then \
        echo "ERROR: glibc payload was expected to be dynamically linked" >&2; \
        readelf -l /out/otpki-glibc; \
        exit 1; \
    fi

# BUILD SINGLE-FILE STATIC DISPATCHER
#
# The two target ELFs are embedded into this pure-Go launcher. At runtime it
# selects glibc on a glibc system, musl on Alpine, and musl when no libc is
# present (the scratch image). OTPKI_LIBC=auto|musl|glibc overrides selection.

FROM --platform=$BUILDPLATFORM builder-base AS shim-builder
ARG TARGETOS
ARG TARGETARCH
COPY --from=builder-musl /out/otpki-musl /app/otpki/cmd/otpki-shim/payloads/otpki-musl
COPY --from=builder-glibc /out/otpki-glibc /app/otpki/cmd/otpki-shim/payloads/otpki-glibc
RUN --mount=type=cache,id=gomod,sharing=locked,target=/go/pkg/mod \
    --mount=type=cache,id=gobuild-shim-${TARGETOS}-${TARGETARCH},sharing=locked,target=/root/.cache/go-build \
    set -eux; \
    CGO_ENABLED=0 \
    GOOS="${TARGETOS}" \
    GOARCH="${TARGETARCH}" \
    go build \
        -tags=shim \
        -trimpath \
        -ldflags="-s -w" \
        -o /out/otpki \
        ./cmd/otpki-shim; \
    file /out/otpki; \
    if readelf -l /out/otpki | grep -q 'INTERP'; then \
        echo "ERROR: launcher must be fully static" >&2; \
        exit 1; \
    fi; \
    upx --best --lzma /out/otpki; \
    file /out/otpki

# EXECUTION TEST: MUSL / ALPINE
# It attempts to export its migrations to check execution
# Runs on all targeted platforms

FROM alpine:3.24 AS test-musl
COPY --from=shim-builder /out/otpki /otpki

RUN set -eux; \
    mkdir -p /app/migrations; \
    OTPKI_LIBC=musl \
    OTPKI_SHIM_DEBUG=1 \
    OTPKI_MIGRATIONS_EXPORT=true \
    OTPKI_MIGRATIONS_DIR=/app/migrations \
    /otpki >/tmp/otpki.out 2>/tmp/otpki.err; \
    \
    test -d /app/migrations/otpki; \
    find /app/migrations/otpki -type f | grep -q .; \
    grep -q 'libc=musl' /tmp/otpki.err; \
    touch /tested

# EXECUTION TEST: GLIBC / DEBIAN
# The glibc payload remains dynamic and intentionally relies on this target
# environment's glibc runtime when selected.
# It attempts to export its migrations to check execution
# Runs on all targeted platforms

FROM debian:trixie-slim AS test-glibc
COPY --from=shim-builder /out/otpki /otpki

RUN set -eux; \
    mkdir -p /app/migrations; \
    OTPKI_LIBC=glibc \
    OTPKI_SHIM_DEBUG=1 \
    OTPKI_MIGRATIONS_EXPORT=true \
    OTPKI_MIGRATIONS_DIR=/app/migrations \
    /otpki >/tmp/otpki.out 2>/tmp/otpki.err; \
    \
    test -d /app/migrations/otpki; \
    find /app/migrations/otpki -type f | grep -q .; \
    grep -q 'libc=glibc' /tmp/otpki.err; \
    touch /tested


# RELEASE ASSEMBLY
# Copying the test stages makes both target-runtime tests hard dependencies of
# the final image build, without any effect on the final image.

FROM --platform=$BUILDPLATFORM auth AS release
COPY --from=shim-builder /out/otpki /app/otpki
COPY --from=test-musl /tested /build-tests/musl
COPY --from=test-glibc /tested /build-tests/glibc
RUN mkdir -p /runtime/tmp && chmod 1777 /runtime/tmp

# FINAL STAGE (implicit --platform=$TARGETPLATFORM)

FROM ${BASE_IMAGE} AS runtime
ENV PATH="/app"
ENV OTPKI_LIBC="auto"
COPY --from=release /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
# Copy the directory itself so its sticky/writable mode survives in scratch.
COPY --from=release /runtime/ /
COPY --from=release /app/otpki /app/otpki
COPY --from=healthcheck-tools /bin/busybox.static /wget
HEALTHCHECK --interval=10s --timeout=5s --start-period=30s --retries=3 CMD ["/wget", "-q", "-T", "3", "-O", "/dev/null", "http://127.0.0.1:15580/healthz"]
EXPOSE 15580
# this image has no shell, so this is not for security reasons,
# rather kubernetes inspects the image user metadata for making
# its own security decisions about the environment this image must
# be run in, so we intentionally specify a nonroot user to satisfy
USER 65532:65532
ENTRYPOINT ["/app/otpki"]
