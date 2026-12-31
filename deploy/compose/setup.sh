#!/usr/bin/env sh
set -eu
set -f

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
ENV_FILE="${1:-$SCRIPT_DIR/.env}"
case "$ENV_FILE" in
  /*) ;;
  *) ENV_FILE="$(pwd)/$ENV_FILE" ;;
esac
SINGLE_TENANT_FILE="$SCRIPT_DIR/services/single-tenant.yaml"
SPLIT_TENANT_FILE="$SCRIPT_DIR/services/single-tenant-split.yaml"
ADDITIONAL_TENANTS_FILE="$SCRIPT_DIR/services/tenants.generated.yaml"
TENANT_TEMPLATE_FILE="$SCRIPT_DIR/services/tenant.yaml.tmpl"
SPLIT_TENANT_TEMPLATE_FILE="$SCRIPT_DIR/services/tenant-split.yaml.tmpl"
TEMP_FILES=""

cleanup() {
  for file in $TEMP_FILES; do
    if [ -f "$file" ]; then
      rm -f "$file"
    fi
  done
}
trap cleanup 0
trap 'exit 1' HUP INT TERM

if [ ! -f "$ENV_FILE" ]; then
  echo "Environment file not found: $ENV_FILE" >&2
  exit 1
fi
if [ ! -f "$TENANT_TEMPLATE_FILE" ]; then
  echo "Tenant template not found: $TENANT_TEMPLATE_FILE" >&2
  exit 1
fi
if [ ! -f "$SPLIT_TENANT_TEMPLATE_FILE" ]; then
  echo "Split tenant template not found: $SPLIT_TENANT_TEMPLATE_FILE" >&2
  exit 1
fi

# The compose .env file is maintained as shell-compatible assignments so this
# generator can run without Go, Python, envsubst, or another template engine.
set -a
. "$ENV_FILE"
set +a

trim() {
  printf '%s' "$1" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//'
}

safe_name() {
  value="$(trim "$1" | tr '[:upper:]' '[:lower:]' | sed 's/[^a-z0-9_-][^a-z0-9_-]*/_/g; s/^_*//; s/_*$//')"
  if [ -z "$value" ]; then
    echo "Invalid tenant name: $1" >&2
    exit 1
  fi
  printf '%s' "$value"
}

tenant_prefix() {
  printf 'TENANT_%s_' "$(printf '%s' "$1" | tr '[:lower:]' '[:upper:]' | sed 's/[^A-Z0-9]/_/g')"
}

get_var() {
  name="$1"
  eval "printf '%s' \"\${$name-}\""
}

env_value() {
  name="$1"
  fallback="$2"
  value="$(get_var "$name")"
  if [ -n "$value" ]; then
    printf '%s' "$value"
  else
    printf '%s' "$fallback"
  fi
}

compose_value() {
  printf '${%s:-%s}' "$1" "$2"
}

global_value() {
  if [ "$VALUE_MODE" = runtime ]; then
    compose_value "$1" "$2"
  else
    env_value "$1" "$2"
  fi
}

tenant_value() {
  key="$1"
  fallback="$2"
  if [ "$VALUE_MODE" = runtime ]; then
    compose_value "${TENANT_PREFIX}${key}" "$fallback"
  else
    env_value "${TENANT_PREFIX}${key}" "$fallback"
  fi
}

is_true() {
  case "$(printf '%s' "${1:-}" | tr '[:upper:]' '[:lower:]')" in
    ''|0|false|no|n|off) return 1 ;;
    *) return 0 ;;
  esac
}

boolean_value() {
  if is_true "$1"; then
    printf 'true'
  else
    printf 'false'
  fi
}

yaml_escape() {
  printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'
}

yaml_quote() {
  printf '"%s"' "$(yaml_escape "$1")"
}

load_tenant() {
  TENANT_SLUG="$(safe_name "$1")"
  VALUE_MODE="$2"
  TENANT_PREFIX="$(tenant_prefix "$TENANT_SLUG")"

  TENANT_APP_NAME="$(tenant_value APP_NAME "$TENANT_SLUG")"
  TENANT_APP_DOMAIN="$(tenant_value APP_DOMAIN "$(global_value TENANT_DOMAIN_POSTFIX localhost)")"
  TENANT_HOST="$(tenant_value TRAEFIK_HOST "${TENANT_APP_NAME}.${TENANT_APP_DOMAIN}")"

  db_suffix="$(printf '%s' "$TENANT_SLUG" | tr '-' '_')"
  db_name="$(tenant_value DATABASE_NAME "$(global_value TENANT_DB_PREFIX '')${db_suffix}")"
  db_user="$(tenant_value DATABASE_USER "$(global_value TENANT_DB_USER_PREFIX '')${db_suffix}")"
  db_password="$(tenant_value DATABASE_PASSWORD "$(global_value TENANT_DB_PASSWORD_DEFAULT '')")"
  db_host="$(tenant_value DATABASE_HOST "$(global_value OTPKI_DATABASE_HOST "$(global_value POSTGRES_HOST postgres)")")"
  db_port="$(tenant_value DATABASE_PORT "$(global_value OTPKI_DATABASE_PORT "$(global_value POSTGRES_PORT 5432)")")"
  db_sslmode="$(tenant_value DATABASE_SSL_MODE "$(global_value OTPKI_BACKENDS_POSTGRES_SSL_MODE "$(global_value OTPKI_DATABASE_SSL_MODE "$(global_value POSTGRES_SSLMODE disable)")")")"
  db_url="postgres://${db_user}:${db_password}@${db_host}:${db_port}/${db_name}?sslmode=${db_sslmode}"
  TENANT_DATABASE_URL="$(tenant_value DATABASE_URL "$db_url")"

  auth_enabled="$(tenant_value AUTH_ENABLED "$(global_value OTPKI_AUTH_ENABLED true)")"
  if [ "$VALUE_MODE" = runtime ]; then
    TENANT_AUTH_ENABLED="$auth_enabled"
  else
    TENANT_AUTH_ENABLED="$(boolean_value "$auth_enabled")"
  fi
  TENANT_ISSUER_URL="$(tenant_value AUTH_DEFAULT_PROVIDER_ISSUER_URL "$(global_value OTPKI_AUTH_DEFAULT_PROVIDER_ISSUER_URL '')")"
  TENANT_REDIRECT_URL="$(tenant_value AUTH_DEFAULT_PROVIDER_REDIRECT_URL "https://${TENANT_HOST}/auth/callback")"
  TENANT_POST_LOGOUT_URL="$(tenant_value AUTH_DEFAULT_PROVIDER_POST_LOGOUT_URL "https://${TENANT_HOST}/auth/login/internal")"
  TENANT_CLIENT_ID="$(tenant_value AUTH_DEFAULT_PROVIDER_CLIENT_ID "$(global_value OTPKI_AUTH_DEFAULT_PROVIDER_CLIENT_ID otpki-service)")"
  TENANT_CLIENT_SECRET="$(tenant_value AUTH_DEFAULT_PROVIDER_CLIENT_SECRET "$(global_value OTPKI_AUTH_DEFAULT_PROVIDER_CLIENT_SECRET '')")"
  TENANT_CLIENT_CERT_HEADER="$(tenant_value AUTH_CLIENT_CERTIFICATE_HEADER "$(global_value OTPKI_AUTH_CLIENT_CERTIFICATE_HEADER X-Forwarded-Tls-Client-Cert)")"

  TENANT_OTEL_COLLECTOR="$(tenant_value OTEL_COLLECTOR_ADDRESS "$(global_value OTPKI_OTEL_COLLECTOR_ADDRESS "$(global_value LGTM_OTLP_GRPC_ENDPOINT otel-lgtm)")")"
  TENANT_OTEL_SERVICE_NAME="$(tenant_value OTEL_SERVICE_NAME "$TENANT_APP_NAME")"

  TENANT_CERT_RESOLVER="$(tenant_value TRAEFIK_CERTRESOLVER "$(global_value TRAEFIK_CERTRESOLVER '')")"
  TENANT_TLS_OPTIONS="$(tenant_value TRAEFIK_TLS_OPTIONS app-default@file)"
  TENANT_MTLS_OPTIONS="$(tenant_value TRAEFIK_MTLS_OPTIONS app-mtls-clientcert@file)"
  TENANT_TLS_DOMAIN_MAIN="$(tenant_value TRAEFIK_TLS_DOMAIN_MAIN "$(global_value TRAEFIK_TLS_DOMAIN_MAIN "$TENANT_HOST")")"
  TENANT_TLS_DOMAIN_SANS="$(tenant_value TRAEFIK_TLS_DOMAIN_SANS "$(global_value TRAEFIK_TLS_DOMAIN_SANS "$TENANT_HOST")")"
  TENANT_ENABLE_MTLS="$(env_value "${TENANT_PREFIX}ENABLE_MTLS" true)"

  # ---- Split-mode (prod-split) values — one container per service ----
  TENANT_IS_PORT="$(tenant_value IS_PORT 15680)"
  TENANT_ES_PORT="$(tenant_value ES_PORT 15681)"
  TENANT_VS_PORT="$(tenant_value VS_PORT 15682)"
  TENANT_ES_REDIRECT_URL="$(tenant_value ES_AUTH_REDIRECT_URL "https://es.${TENANT_HOST}/auth/callback")"
  TENANT_ES_POST_LOGOUT_URL="$(tenant_value ES_AUTH_POST_LOGOUT_URL "https://es.${TENANT_HOST}/auth/login/internal")"
  TENANT_VS_REDIRECT_URL="$(tenant_value VS_AUTH_REDIRECT_URL "https://vs.${TENANT_HOST}/auth/callback")"
  TENANT_VS_POST_LOGOUT_URL="$(tenant_value VS_AUTH_POST_LOGOUT_URL "https://vs.${TENANT_HOST}/auth/login/internal")"
  TENANT_NATS_URL="$(global_value OTPKI_BACKENDS_NATS_URL "nats://nats:4222")"
  TENANT_PUBSUB_SUBJECT_PREFIX="$(tenant_value PUBSUB_SUBJECT_PREFIX "otpki.${TENANT_APP_NAME}")"
  TENANT_PUBSUB_QUEUE_PREFIX="$(tenant_value PUBSUB_QUEUE_PREFIX "otpki.${TENANT_APP_NAME}.q")"
  slug_upper="$(printf '%s' "$TENANT_SLUG" | tr '[:lower:]' '[:upper:]')"
  TENANT_STATE_STREAM_PREFIX="$(tenant_value STATESTORE_STREAM_PREFIX "STATESTORE_${slug_upper}_")"
  TENANT_KEYSPACE_ENV="$(global_value OTPKI_KEYSPACE_ENV "prod-split")"
  TENANT_KEYSPACE_TENANT_ID="$(tenant_value KEYSPACE_TENANT_ID "$TENANT_APP_NAME")"
  TENANT_SPLIT_SANS="is.${TENANT_HOST},es.${TENANT_HOST},vs.${TENANT_HOST}"
}

emit_tenant() {
  emit_output="$1"
  TPL_PROFILES="$2"
  template_file="$3"
  svc_infix="$4"      # "" or "-split"
  volume_suffix="$5"  # "migrations-data" or "split-migrations-data"
  TPL_TENANT_SLUG="$TENANT_SLUG"
  TPL_GENERATE_SERVICE="tenant-${TENANT_SLUG}${svc_infix}-generate-plugin-migrations"
  TPL_ATLAS_SERVICE="tenant-${TENANT_SLUG}${svc_infix}-atlas-migrations"
  TPL_APP_SERVICE="tenant-${TENANT_SLUG}${svc_infix}-otpki"
  TPL_MIGRATIONS_VOLUME="tenant-${TENANT_SLUG}-${volume_suffix}"
  TPL_IMAGE='${OTPKI_IMAGE}'
  TPL_ATLAS_TIMEOUT='${ATLAS_WAIT_TIMEOUT:-120}'
  TPL_DATABASE_URL="$(yaml_quote "$TENANT_DATABASE_URL")"
  TPL_AUTH_ENABLED="$(yaml_quote "$TENANT_AUTH_ENABLED")"
  TPL_ISSUER_URL="$(yaml_quote "$TENANT_ISSUER_URL")"
  TPL_REDIRECT_URL="$(yaml_quote "$TENANT_REDIRECT_URL")"
  TPL_POST_LOGOUT_URL="$(yaml_quote "$TENANT_POST_LOGOUT_URL")"
  TPL_CLIENT_ID="$(yaml_quote "$TENANT_CLIENT_ID")"
  TPL_CLIENT_SECRET="$(yaml_quote "$TENANT_CLIENT_SECRET")"
  TPL_CLIENT_CERT_HEADER="$(yaml_quote "$TENANT_CLIENT_CERT_HEADER")"
  TPL_OTEL_COLLECTOR="$(yaml_quote "$TENANT_OTEL_COLLECTOR")"
  TPL_OTEL_SERVICE_NAME="$(yaml_quote "$TENANT_OTEL_SERVICE_NAME")"
  TPL_HOST="$(yaml_escape "$TENANT_HOST")"
  TPL_CERT_RESOLVER="$(yaml_escape "$TENANT_CERT_RESOLVER")"
  TPL_TLS_OPTIONS="$(yaml_escape "$TENANT_TLS_OPTIONS")"
  TPL_MTLS_OPTIONS="$(yaml_escape "$TENANT_MTLS_OPTIONS")"
  TPL_TLS_DOMAIN_MAIN="$(yaml_escape "$TENANT_TLS_DOMAIN_MAIN")"
  TPL_TLS_DOMAIN_SANS="$(yaml_escape "$TENANT_TLS_DOMAIN_SANS")"
  TPL_ENABLE_MTLS="$(boolean_value "$TENANT_ENABLE_MTLS")"
  TPL_IS_PORT="$TENANT_IS_PORT"
  TPL_ES_PORT="$TENANT_ES_PORT"
  TPL_VS_PORT="$TENANT_VS_PORT"
  TPL_ES_REDIRECT_URL="$(yaml_quote "$TENANT_ES_REDIRECT_URL")"
  TPL_ES_POST_LOGOUT_URL="$(yaml_quote "$TENANT_ES_POST_LOGOUT_URL")"
  TPL_VS_REDIRECT_URL="$(yaml_quote "$TENANT_VS_REDIRECT_URL")"
  TPL_VS_POST_LOGOUT_URL="$(yaml_quote "$TENANT_VS_POST_LOGOUT_URL")"
  TPL_NATS_URL="$(yaml_quote "$TENANT_NATS_URL")"
  TPL_PUBSUB_SUBJECT_PREFIX="$(yaml_quote "$TENANT_PUBSUB_SUBJECT_PREFIX")"
  TPL_PUBSUB_QUEUE_PREFIX="$(yaml_quote "$TENANT_PUBSUB_QUEUE_PREFIX")"
  TPL_STATE_STREAM_PREFIX="$(yaml_escape "$TENANT_STATE_STREAM_PREFIX")"
  TPL_KEYSPACE_ENV="$(yaml_quote "$TENANT_KEYSPACE_ENV")"
  TPL_KEYSPACE_TENANT_ID="$(yaml_quote "$TENANT_KEYSPACE_TENANT_ID")"
  TPL_SPLIT_SANS="$(yaml_escape "$TENANT_SPLIT_SANS")"
  TPL_OTEL_SERVICE_NAME_BASE="$(yaml_escape "$TENANT_OTEL_SERVICE_NAME")" # unquoted, for "-is"/"-es"/"-vs" suffixes
  export TPL_PROFILES TPL_TENANT_SLUG TPL_GENERATE_SERVICE TPL_ATLAS_SERVICE
  export TPL_APP_SERVICE TPL_MIGRATIONS_VOLUME TPL_IMAGE TPL_ATLAS_TIMEOUT
  export TPL_DATABASE_URL TPL_AUTH_ENABLED TPL_ISSUER_URL TPL_REDIRECT_URL
  export TPL_POST_LOGOUT_URL TPL_CLIENT_ID TPL_CLIENT_SECRET TPL_CLIENT_CERT_HEADER
  export TPL_OTEL_COLLECTOR TPL_OTEL_SERVICE_NAME TPL_HOST TPL_CERT_RESOLVER
  export TPL_TLS_OPTIONS TPL_MTLS_OPTIONS TPL_TLS_DOMAIN_MAIN TPL_TLS_DOMAIN_SANS
  export TPL_ENABLE_MTLS TPL_IS_PORT TPL_ES_PORT TPL_VS_PORT
  export TPL_ES_REDIRECT_URL TPL_ES_POST_LOGOUT_URL TPL_VS_REDIRECT_URL TPL_VS_POST_LOGOUT_URL
  export TPL_NATS_URL TPL_PUBSUB_SUBJECT_PREFIX TPL_PUBSUB_QUEUE_PREFIX
  export TPL_STATE_STREAM_PREFIX TPL_KEYSPACE_ENV TPL_KEYSPACE_TENANT_ID TPL_SPLIT_SANS
  export TPL_OTEL_SERVICE_NAME_BASE

  awk '
    function render(line, output, marker, token, key) {
      output = ""
      while (match(line, /@@[A-Z][A-Z0-9_]*@@/)) {
        marker = substr(line, RSTART, RLENGTH)
        token = substr(marker, 3, length(marker) - 4)
        key = "TPL_" token
        if (!(key in ENVIRON)) {
          print "Missing template value: " token > "/dev/stderr"
          failed = 1
          return ""
        }
        output = output substr(line, 1, RSTART - 1) ENVIRON[key]
        line = substr(line, RSTART + RLENGTH)
      }
      return output line
    }

    /^@@IF_MTLS@@$/ { skip = ENVIRON["TPL_ENABLE_MTLS"] != "true"; next }
    /^@@END_IF_MTLS@@$/ { skip = 0; next }
    !skip { print render($0) }
    END { if (failed) exit 1 }
  ' "$template_file" >>"$emit_output"
  printf '\n' >>"$emit_output"
}

tenant_selected() {
  selector="$1"
  index="$2"
  case "$selector" in
    primary) [ "$index" -eq 1 ] ;;
    additional) [ "$index" -gt 1 ] ;;
  esac
}

generate_file() {
  destination="$1"
  profiles="$2"
  selector="$3"
  mode="$4"
  header="$5"
  template_file="$6"
  svc_infix="$7"      # "" or "-split"
  volume_suffix="$8"  # "migrations-data" or "split-migrations-data"
  generate_output="$(mktemp "${destination}.tmp.XXXXXX")"
  generate_body="$(mktemp "${destination}.body.XXXXXX")"
  generate_volumes="$(mktemp "${destination}.volumes.XXXXXX")"
  TEMP_FILES="$TEMP_FILES $generate_output $generate_body $generate_volumes"
  count=0
  index=0
  old_ifs="$IFS"
  IFS=,

  for raw_tenant in ${TENANTS:-}; do
    index=$((index + 1))
    if tenant_selected "$selector" "$index"; then
      tenant="$(trim "$raw_tenant")"
      if [ -n "$tenant" ]; then
        load_tenant "$tenant" "$mode"
        emit_tenant "$generate_body" "$profiles" "$template_file" "$svc_infix" "$volume_suffix"
        cat >>"$generate_volumes" <<EOF
  tenant-${TENANT_SLUG}-${volume_suffix}:
    name: $(yaml_quote "tenant-${TENANT_SLUG}-${volume_suffix}")
EOF
        count=$((count + 1))
      fi
    fi
  done
  IFS="$old_ifs"

  printf '%s\n' "$header" >"$generate_output"
  if [ "$count" -eq 0 ]; then
    printf '%s\n' 'services: {}' 'volumes: {}' >>"$generate_output"
  else
    printf '%s\n' 'services:' >>"$generate_output"
    cat "$generate_body" >>"$generate_output"
    printf '%s\n' 'volumes:' >>"$generate_output"
    cat "$generate_volumes" >>"$generate_output"
  fi

  mv "$generate_output" "$destination"
  printf 'Wrote %s with %s tenant(s).\n' "$destination" "$count"
}

generate_file \
  "$ADDITIONAL_TENANTS_FILE" \
  '["tenants"]' \
  additional \
  resolved \
  '# Generated by ./deploy/compose/setup.sh from the .env file.' \
  "$TENANT_TEMPLATE_FILE" \
  "" \
  "migrations-data"

generate_file \
  "$SINGLE_TENANT_FILE" \
  '["prod", "tenants"]' \
  primary \
  runtime \
  '# Generated by ./deploy/compose/setup.sh. Values are resolved from .env by Compose at runtime.' \
  "$TENANT_TEMPLATE_FILE" \
  "" \
  "migrations-data"

generate_file \
  "$SPLIT_TENANT_FILE" \
  '["prod-split"]' \
  primary \
  runtime \
  '# Generated by ./deploy/compose/setup.sh. Values are resolved from .env by Compose at runtime.' \
  "$SPLIT_TENANT_TEMPLATE_FILE" \
  "-split" \
  "split-migrations-data"
