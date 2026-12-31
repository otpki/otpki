#!/usr/bin/env sh
set -eu

is_true() {
  case "${1:-}" in
    1|true|TRUE|yes|YES|y|Y|on|ON) return 0 ;;
    *) return 1 ;;
  esac
}

sanitize_suffix() {
  printf '%s' "$1" | tr '[:upper:]' '[:lower:]' | sed 's/[^a-z0-9_]/_/g; s/^_*//; s/_*$//'
}

upper_prefix() {
  printf 'TENANT_%s_' "$(printf '%s' "$1" | tr '[:lower:]' '[:upper:]' | sed 's/[^A-Z0-9]/_/g')"
}

get_var() {
  name="$1"
  eval "printf '%s' \"\${$name:-}\""
}

require_pg_identifier() {
  name="$1"
  value="$2"
  case "$value" in
    ''|[0-9]*|*[!a-zA-Z0-9_]*)
      echo "Invalid PostgreSQL identifier for $name: $value" >&2
      exit 1
      ;;
  esac
}

sql_quote() {
  printf "%s" "$1" | sed "s/'/''/g"
}

setup_pg_env() {
  PGHOST="${PGHOST:-${POSTGRES_ADMIN_HOST:?POSTGRES_ADMIN_HOST is required}}"
  PGPORT="${PGPORT:-${POSTGRES_ADMIN_PORT:-5432}}"
  PGDATABASE="${PGDATABASE:-${POSTGRES_ADMIN_DB:-postgres}}"
  PGUSER="${PGUSER:-${POSTGRES_ADMIN_USER:?POSTGRES_ADMIN_USER is required}}"
  PGPASSWORD="${PGPASSWORD:-${POSTGRES_ADMIN_PASSWORD:?POSTGRES_ADMIN_PASSWORD is required}}"

  export PGHOST PGPORT PGDATABASE PGUSER PGPASSWORD
}

wait_for_postgres() {
  timeout="${POSTGRES_READY_TIMEOUT:-60}"
  interval="${POSTGRES_READY_INTERVAL:-2}"
  elapsed=0

  echo "Waiting for PostgreSQL at ${PGHOST}:${PGPORT}..."
  until psql -v ON_ERROR_STOP=1 -Atqc 'SELECT 1' >/dev/null 2>&1; do
    if [ "$elapsed" -ge "$timeout" ]; then
      echo "Timed out waiting for PostgreSQL after ${timeout}s" >&2
      exit 1
    fi
    sleep "$interval"
    elapsed=$((elapsed + interval))
  done

  echo "PostgreSQL is ready."
}

if ! is_true "${TENANT_DB_PROVISION_ENABLED:-true}"; then
  echo "Tenant DB provisioning disabled."
  exit 0
fi

if [ -z "${TENANTS:-}" ]; then
  echo "No tenants configured. Nothing to provision."
  exit 0
fi

setup_pg_env
wait_for_postgres

for tenant in $(printf '%s' "$TENANTS" | tr ',' ' '); do
  [ -n "$tenant" ] || continue
  suffix="$(sanitize_suffix "$tenant")"
  prefix="$(upper_prefix "$tenant")"

  db_name="$(get_var "${prefix}DATABASE_NAME")"
  db_user="$(get_var "${prefix}DATABASE_USER")"
  db_password="$(get_var "${prefix}DATABASE_PASSWORD")"
  db_schema="$(get_var "${prefix}DATABASE_SCHEMA")"

  db_name="${db_name:-${TENANT_DB_PREFIX:-otpki_}${suffix}}"
  db_user="${db_user:-${TENANT_DB_USER_PREFIX:-otpki_}${suffix}}"
  db_password="${db_password:-${TENANT_DB_PASSWORD_DEFAULT:?TENANT_DB_PASSWORD_DEFAULT is required}}"
  db_schema="${db_schema:-${TENANT_DB_SCHEMA:-public}}"

  require_pg_identifier "${prefix}DATABASE_NAME" "$db_name"
  require_pg_identifier "${prefix}DATABASE_USER" "$db_user"
  require_pg_identifier "${prefix}DATABASE_SCHEMA" "$db_schema"

  escaped_password="$(sql_quote "$db_password")"

  echo "Provisioning tenant '$tenant': database=$db_name role=$db_user schema=$db_schema"

  psql -v ON_ERROR_STOP=1 <<SQL
DO \$\$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = '$db_user') THEN
    CREATE ROLE "$db_user" LOGIN PASSWORD '$escaped_password';
  ELSE
    ALTER ROLE "$db_user" LOGIN PASSWORD '$escaped_password';
  END IF;
END
\$\$;
SQL

  if [ "$(psql -Atqc "SELECT 1 FROM pg_database WHERE datname = '$db_name'")" != "1" ]; then
    createdb -O "$db_user" "$db_name"
  else
    echo "Database already exists: $db_name"
  fi

  psql -v ON_ERROR_STOP=1 -d "$db_name" <<SQL
GRANT ALL PRIVILEGES ON DATABASE "$db_name" TO "$db_user";
CREATE SCHEMA IF NOT EXISTS "$db_schema" AUTHORIZATION "$db_user";
GRANT ALL PRIVILEGES ON SCHEMA "$db_schema" TO "$db_user";
SQL
done

printf 'Tenant DB provisioning complete.\n'
