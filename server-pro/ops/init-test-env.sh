#!/usr/bin/env bash
# First-time environment only. Never overwrite an existing deployment secret.
source "$(dirname -- "$0")/common.sh"
require_tools openssl mktemp ln
[[ $# == 0 ]] || { echo 'Usage: bash ops/init-test-env.sh' >&2; exit 2; }
target="$BACKEND/.env"
[[ ! -e "$target" && ! -L "$target" ]] || { echo 'Existing .env preserved; review it manually' >&2; exit 1; }
tmp="$(mktemp "$BACKEND/.env.init.XXXXXXXX")"
trap 'rm -f -- "$tmp"' EXIT
db="$(openssl rand -hex 32)"
mfa="$(openssl rand -hex 32)"
[[ "$db" =~ ^[a-f0-9]{64}$ && "$mfa" =~ ^[a-f0-9]{64}$ && "$db" != "$mfa" ]]
printf 'POSTGRES_PASSWORD=%s\nMFA_ENCRYPTION_KEY=%s\nAPI_PORT=8080\nABYSSCORE_ADMIN_WEB=false\nABYSSCORE_PROXY_PEER=\nABYSSCORE_PROXY_SECRET=\n' "$db" "$mfa" > "$tmp"
chmod 600 "$tmp"
# Hard link publication is atomic and refuses an existing target, including symlinks.
ln -T -- "$tmp" "$target"
echo 'Private test environment created. Back up the MFA key securely before deployment.'
