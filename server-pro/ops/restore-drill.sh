#!/usr/bin/env bash
source "$(dirname -- "$0")/common.sh"
require_tools docker sha256sum openssl
[[ $# == 1 ]] || { echo 'Usage: bash ops/restore-drill.sh /path/to/backup' >&2; exit 2; }
dir="$(cd -- "$1" && pwd -P)"
[[ -f "$dir/database.dump" && ! -L "$dir/database.dump" && -f "$dir/SHA256SUMS" && ! -L "$dir/SHA256SUMS" ]]
# Only the fixed archive is read; never trust paths in a supplied checksum manifest.
expected="$(cat "$dir/SHA256SUMS")"
actual="$(cd -- "$dir" && sha256sum database.dump)"
[[ "$expected" == "$actual" ]] || { echo 'Backup checksum mismatch' >&2; exit 1; }
name="abysscore-drill-$(openssl rand -hex 8)"
id=''
cleanup(){ if [[ -n "$id" ]]; then docker rm -f -v "$id" >/dev/null; fi; }
trap cleanup EXIT
trap 'exit 143' TERM
trap 'exit 130' INT
# Fresh isolated PostgreSQL with no network or host volumes; no production DB access.
# Trust auth is intentionally restricted to this disposable, network-none container.
id="$(docker run -d --name "$name" --network none --memory 512m --memory-swap 512m --cpus 1 --pids-limit 128 -e POSTGRES_HOST_AUTH_METHOD=trust postgres:17-alpine)"
ready=false
for attempt in $(seq 1 60); do
  # The entrypoint starts a temporary socket-only server during init; wait for PID 1 postgres.
  if docker exec "$id" sh -c 'test "$(cat /proc/1/comm)" = postgres && pg_isready -U postgres -d postgres' >/dev/null 2>&1; then ready=true; break; fi
  sleep 1
done
[[ "$ready" == true ]] || { echo 'Restore test database did not start' >&2; exit 1; }
docker exec "$id" createdb -U postgres abysscore_drill
docker exec -i "$id" pg_restore -U postgres -d abysscore_drill --exit-on-error --no-owner --no-privileges < "$dir/database.dump"
docker exec "$id" psql -X -v ON_ERROR_STOP=1 -U postgres -d abysscore_drill -Atc "SELECT count(*) FROM accounts; SELECT count(*) FROM vpn_subscriptions; SELECT count(*) FROM vpn_orders;" >/dev/null
echo 'Restore drill passed: archive restored and core tables readable in isolated PostgreSQL'
