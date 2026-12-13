#!/usr/bin/env bash
source "$(dirname -- "$0")/common.sh"
require_tools docker curl
# Default local endpoint. No credentials; status only.
port="$1"
[[ "$port" =~ ^[0-9]{1,5}$ ]] && (( 10#$port >= 1 && 10#$port <= 65535 )) || { echo 'Usage: bash ops/check.sh API_PORT' >&2; exit 2; }
for endpoint in live health; do
  if curl --silent --fail --max-time 10 "http://127.0.0.1:$port/$endpoint" >/dev/null; then printf '%s: OK\n' "$endpoint"; else printf '%s: FAILED\n' "$endpoint" >&2; exit 1; fi
done
dc ps --format 'table {{.Service}}\t{{.Status}}'
