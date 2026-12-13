#!/usr/bin/env bash
# Read-only checks; does not install software, create containers or change the firewall.
source "$(dirname -- "$0")/common.sh"
require_tools docker python3 git curl flock openssl df
[[ $# == 0 ]] || { echo 'Usage: bash ops/preflight.sh' >&2; exit 2; }
[[ -f "$BACKEND/.env" && ! -L "$BACKEND/.env" && -O "$BACKEND/.env" ]] || { echo 'Private backend/.env required' >&2; exit 1; }
[[ "$(stat -c '%a' "$BACKEND/.env")" == 600 ]] || { echo 'Set backend/.env permissions to 600' >&2; exit 1; }
docker info --format '{{.ServerVersion}}' >/dev/null
docker compose version >/dev/null
# Pipe configuration directly into checker. Never print expanded Compose values.
dc config --format json | python3 "$BACKEND/ops/verify-compose.py"
echo 'Resource observations (not a capacity guarantee):'
awk '/^MemTotal:|^MemAvailable:/{print $1, $2, $3}' /proc/meminfo
df -Pk "$BACKEND" | awk 'NR==2{print "Available checkout filesystem:", $4, "KiB"}'
echo 'Preflight passed. DNS, TLS, hosting permission and real VPN still require operator verification.'
