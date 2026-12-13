#!/usr/bin/env bash
source "$(dirname -- "$0")/common.sh"
require_tools docker git flock curl openssl
[[ $# == 2 && "$1" =~ ^[0-9a-f]{40}$ && "$2" == /* ]] || { echo 'Usage: bash ops/deploy.sh REVIEWED_COMMIT_SHA /absolute/private/backup-directory' >&2; exit 2; }
repo="$(cd -- "$BACKEND/.." && pwd -P)"
[[ "$(git -C "$repo" rev-parse HEAD)" == "$1" && -z "$(git -C "$repo" status --porcelain --untracked-files=normal)" ]] || { echo 'Checkout must be clean and match reviewed commit' >&2; exit 1; }
[[ -f "$BACKEND/.env" && ! -L "$BACKEND/.env" && -O "$BACKEND/.env" ]] || { echo 'Create private backend/.env first' >&2; exit 1; }
[[ "$(stat -c '%a' "$BACKEND/.env")" == 600 ]] || { echo 'Set .env permissions to 600' >&2; exit 1; }
state="$HOME/.local/state/abysscore"
private_dir "$state"
exec 9>"$state/deploy.lock"
flock -n 9 || { echo 'Deployment already in progress' >&2; exit 1; }
# Refuse to silently remove the existing SERVER PRO read-only mount.
current_api="$(dc ps -a -q api)"
if [[ -n "$current_api" ]] && docker inspect --format '{{range .Mounts}}{{println .Destination}}{{end}}' "$current_api" | grep -Fxq /run/abysscore-metrics; then
  [[ "${ABYSSCORE_SERVER_PRO:-0}" == 1 ]] || { echo 'Set ABYSSCORE_SERVER_PRO=1 to preserve existing monitoring mount' >&2; exit 1; }
fi
bash "$BACKEND/ops/preflight.sh"
# Build before stopping service. Never git pull or change the checked-out revision.
dc build --build-arg ABYSSCORE_REVISION="$1" migrate api
dc up -d --wait db
dc stop api
trap 'echo "Deployment interrupted. API may be stopped; inspect locally. Do not automatically roll back the database." >&2' ERR
# On first deployment there is no accounts table. In all other cases require a verified snapshot.
exists="$(dc exec -T db psql -X -v ON_ERROR_STOP=1 -U abysscore -d abysscore -Atc "SELECT to_regclass('public.accounts') IS NOT NULL")"
if [[ "$exists" == t ]]; then
  snapshot="$(bash "$BACKEND/ops/backup.sh" "$2")"
  bash "$BACKEND/ops/restore-drill.sh" "$snapshot"
elif [[ "$exists" == f ]]; then
  # Refuse to treat a partially populated schema as new.
  count="$(dc exec -T db psql -X -v ON_ERROR_STOP=1 -U abysscore -d abysscore -Atc "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relkind IN ('r','p','v','m','S')")"
  [[ "$count" == 0 ]] || { echo 'Unexpected partial schema; manual review required' >&2; exit 1; }
else exit 1; fi
dc run --rm --no-deps migrate
dc up -d --no-deps --force-recreate --wait --wait-timeout 120 api
trap - ERR
echo 'API readiness passed. Verify HTTPS and real client behavior before opening service.'
