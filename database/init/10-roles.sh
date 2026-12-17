#!/bin/sh
# Runs once, as the superuser, when the database is first created.
set -eu
psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d postgres \
  -v owner="$AEGIS_OWNER_PASSWORD" -v app="$AEGIS_APP_PASSWORD" \
  -v platform="$AEGIS_PLATFORM_PASSWORD" -v ingest="$AEGIS_INGEST_PASSWORD" <<'SQL'
-- owner:    runs migrations only
-- app:      tenant-scoped control plane work, always behind RLS
-- platform: tenant administration and bundle building, across tenants
-- ingest:   may insert security events and nothing else
CREATE ROLE aegis_owner    LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD :'owner';
CREATE ROLE aegis_app      LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD :'app';
CREATE ROLE aegis_platform LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD :'platform';
CREATE ROLE aegis_ingest   LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD :'ingest';
CREATE DATABASE aegis OWNER aegis_owner;
CREATE DATABASE aegis_test OWNER aegis_owner;
SQL
for db in aegis aegis_test; do
  psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$db" <<SQL
REVOKE ALL ON DATABASE $db FROM PUBLIC;
GRANT CONNECT ON DATABASE $db TO aegis_app, aegis_platform, aegis_ingest;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
ALTER SCHEMA public OWNER TO aegis_owner;
GRANT USAGE ON SCHEMA public TO aegis_app, aegis_platform, aegis_ingest;
SQL
done
