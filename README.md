# OmniTrust PKI (OTPKI)

OTPKI is a public key infrastructure (PKI) platform for issuing and managing digital
certificates for devices, services, and people. Run your own certificate authorities
and manage them through a web UI or API.

## What can it do?

- **Run a certificate authority:** create root and issuing CAs and manage signing keys.
- **Work with an existing PKI:** import a CA and its keys, or generate a signing request for a CA outside OTPKI to sign.
- **Control certificate contents:** use profiles to define identities, validity periods, and permitted uses.
- **Manage the lifecycle:** enroll certificate holders, issue and renew certificates, revoke them, and publish revocation lists (CRLs).
- **Control access:** sign in with an OIDC provider, assign roles, and require approvals for sensitive actions.
- **Follow background work:** inspect task history and logs to track operations and investigate failures.
- **Monitor operations:** export logs, metrics, and traces through OpenTelemetry.
- **Automate through APIs:** use gRPC, ConnectRPC, or HTTP/JSON (REST) to integrate certificate management into your own tools and workflows. Browse the API reference at `/ui/docs/api`.


## Prerequisites

- `git`, `curl`, [`just`](https://github.com/casey/just), and a POSIX compatible `sh`.
- Go version compatible with [go.mod](go.mod).
- [Docker](https://docs.docker.com/get-docker/)
- [Docker Compose](https://docs.docker.com/compose/install/) (v2.20.0+)

## Getting Started

For a local evaluation, complete steps 1–2, choose **one** way to run OTPKI in
step 3, then log in. The bundled environment supplies supporting services and a
development identity provider. Its credentials and TLS certificates are for local use.

This repository uses Git submodules for some shared dependencies.

### 1. Clone the repository

Clone the project along with all its submodules in a single command:

```bash
git clone --recurse-submodules https://github.com/otpki/otpki.git
cd otpki
```

_Already cloned without submodules?_ Run the following command to fetch them:

```bash
git submodule update --init --recursive
```

### 2. Install development tools and generate code

We install development tools into a repo-local `.tool` folder using aqua. We also need to generate code from our various
protobufs.

```sh
just tools # install the complete development toolchain
just gen # run code generation
```

### 3a. Build from source

```sh
just build-ui build # build the application with the appropriate UI components
just up && just dev-migrations && ./bin/otpki # start the docker deps, run local migrations, then run the application
```

The application, without TLS, will be available at `http://localhost:15580/ui/`.

### 3b. Run in development environment

```sh
just up && just dev # start the docker deps, run the application in development mode
```

The application, running behind a Vite reverse proxy with dev TLS certs, will be available at `https://localhost:5173/ui/`.

### 3c. Run in Docker

```sh
just docker # optional step, build latest docker image locally, otherwise will pull from registry
docker compose --profile prod up -d # OR `just up prod`
```

The application, running behind Traefik reverse proxy with dev TLS certs, will be available at `https://example.localhost/ui/`.

### 4. Login

Default dev credentials:

- Username: `admin`
- Password: `admin`

OTPKI supports OIDC identity providers. The bundled Compose environment uses Keycloak for local development. The bundled
environment uses the `otpki-keycloak` image configured in [deploy/compose/.env](deploy/compose/.env).

### 5. Set up your PKI

Open the **PKI Setup Wizard** at `/ui/setup`. It guides you through key storage,
a root CA, an optional issuing CA, and certificate and enrollment profiles.
Then use **Enrollment** to request your first certificate.

## Configuration

Override application defaults with `config.yaml` or `OTPKI_` environment variables. Use `OTPKI_CONFIG_FILE` to select
another configuration file. Configuration allows YAML, JSON, TOML, dotenv, INI, HCL, and Java properties file formats.

Bundled service and tenant settings live in
[deploy/compose/.env](deploy/compose/.env). Keycloak is optional when using your
own OIDC provider. Set `OTPKI_AUTH_DEFAULT_PROVIDER_ISSUER_URL`,
`OTPKI_AUTH_DEFAULT_PROVIDER_CLIENT_ID`, and
`OTPKI_AUTH_DEFAULT_PROVIDER_CLIENT_SECRET`, and register the application's
callback and logout URLs with your provider.

### Loading secrets

Secrets can be supplied directly in configuration or through `OTPKI_` environment
variables. To load a secret from a file instead, append `_file` to its configuration
key, or `_FILE` to its environment variable name. For example, in `config.yaml`:

```yaml
crypto:
  encryption_password_file: /run/secrets/encryption_password
auth:
  default_provider:
    client_secret_file: /run/secrets/oidc_client_secret
```

Alternatively, set the corresponding environment variables:

```sh
export OTPKI_CRYPTO_ENCRYPTION_PASSWORD_FILE=/run/secrets/encryption_password
export OTPKI_AUTH_DEFAULT_PROVIDER_CLIENT_SECRET_FILE=/run/secrets/oidc_client_secret
```

You can also set `OTPKI_ENV_FILE` (or the top-level `env_file` configuration key)
to a dotenv file containing these secret environment variables, including their
`_FILE` variants. This file loads only the listed secret fields, not arbitrary
application settings. Configuring the same secret variable in this dotenv file
and another source causes an error rather than overriding it.

## Development checks

Run the full development check:

```sh
just check
```

This formats and generates code, runs lint checks, builds the applications, and
runs Go and frontend tests. It starts Compose dependencies and can update source,
generated, and dependency files. It fails if the working tree has uncommitted changes.

For faster feedback after generation, optionally run focused checks:

```sh
go test ./plugins/certificateauthority/x509/... ./plugins/keydriver/softdbkms/...
just check-ui # frontend type checks
just test-ui  # frontend unit tests
just test # run go suite with compose `ci` dependencies
```
