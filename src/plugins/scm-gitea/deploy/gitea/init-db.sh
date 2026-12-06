#!/bin/sh
set -eu

secret_file=${GITEA_DB_PASSWORD_FILE:-/run/secrets/gitea_db_password}
if [ ! -r "$secret_file" ]; then
    printf 'gitea database init: secret is not readable\n' >&2
    exit 64
fi
gitea_password=$(cat "$secret_file")
if [ -z "$gitea_password" ]; then
    printf 'gitea database init: password is empty\n' >&2
    exit 64
fi

export PGPASSWORD=${POSTGRES_PASSWORD:?POSTGRES_PASSWORD is required}

until pg_isready -h "${POSTGRES_HOST:-postgres}" -p "${POSTGRES_PORT:-5432}" -U "${POSTGRES_USER:-Tenon}" >/dev/null 2>&1; do
    sleep 2
done

psql \
    -v ON_ERROR_STOP=1 \
    -v gitea_password="$gitea_password" \
    -h "${POSTGRES_HOST:-postgres}" \
    -p "${POSTGRES_PORT:-5432}" \
    -U "${POSTGRES_USER:-Tenon}" \
    -d "${POSTGRES_DB:-sm_sys_data}" <<'SQL'
SELECT format('CREATE ROLE gitea LOGIN PASSWORD %L', :'gitea_password')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gitea')
\gexec
SELECT format('ALTER ROLE gitea LOGIN PASSWORD %L', :'gitea_password')
WHERE EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gitea')
\gexec
SQL

database_exists=$(psql \
    -v ON_ERROR_STOP=1 \
    -h "${POSTGRES_HOST:-postgres}" \
    -p "${POSTGRES_PORT:-5432}" \
    -U "${POSTGRES_USER:-Tenon}" \
    -d "${POSTGRES_DB:-sm_sys_data}" \
    -tAc "SELECT 1 FROM pg_database WHERE datname = 'gitea'")

if [ "$database_exists" != "1" ]; then
    createdb \
        -h "${POSTGRES_HOST:-postgres}" \
        -p "${POSTGRES_PORT:-5432}" \
        -U "${POSTGRES_USER:-Tenon}" \
        -O gitea \
        gitea
fi

psql \
    -v ON_ERROR_STOP=1 \
    -h "${POSTGRES_HOST:-postgres}" \
    -p "${POSTGRES_PORT:-5432}" \
    -U "${POSTGRES_USER:-Tenon}" \
    -d gitea \
    -c 'ALTER SCHEMA public OWNER TO gitea' >/dev/null

unset gitea_password PGPASSWORD
