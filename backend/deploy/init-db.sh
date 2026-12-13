#!/bin/sh
set -eu
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
\getenv app_password POSTGRES_APP_PASSWORD
CREATE ROLE abysscore_app LOGIN PASSWORD :'app_password';
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
CREATE SCHEMA abysscore AUTHORIZATION abysscore_app;
SET ROLE abysscore_app;
\i /migrations/001_auth.sql
\i /migrations/002_subscriptions.sql
\i /migrations/003_email_verification.sql
SQL
