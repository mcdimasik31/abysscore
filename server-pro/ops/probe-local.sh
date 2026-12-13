#!/usr/bin/env bash
# Read-only local probe, no Docker access or secrets. Exit nonzero on any failure.
set -euo pipefail
port="$1"
[[ $# == 1 && "$port" =~ ^[0-9]{1,5}$ ]] && (( 10#$port >= 1 && 10#$port <= 65535 )) || exit 2
for endpoint in live health; do
  code="$(curl --silent --show-error --max-time 10 -o /dev/null -w '%{http_code}' "http://127.0.0.1:$port/$endpoint")" || { echo "ABYSSCORE probe failed: $endpoint" >&2; exit 1; }
  [[ "$code" == 200 ]] || { echo "ABYSSCORE probe failed: $endpoint (HTTP $code)" >&2; exit 1; }
done
echo 'ABYSSCORE local readiness OK'
