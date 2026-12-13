#!/usr/bin/env bash
source "$(dirname -- "$0")/common.sh"
require_tools curl
[[ $# == 1 && "$1" =~ ^https://[a-zA-Z0-9.-]+(:[0-9]{1,5})?$ ]] || { echo 'Usage: bash ops/check-https.sh https://your-domain' >&2; exit 2; }
# No credentials, redirects, TLS bypass, or mutations.
check(){
 local path="$1" expected="$2" code
 code="$(curl --silent --show-error --max-time 10 --proto '=https' -o /dev/null -w '%{http_code}' "$1")"
 [[ "$code" == "$expected" ]] || { echo "Unexpected HTTP status $code (expected $expected)" >&2; return 1; }
}
check "$1/v1/me" 401
check "$1/v1/admin/overview" 404
check "$1/admin/" 404
check "$1/health" 404
echo 'HTTPS public/private route checks passed; this does not verify client IP attribution or VPN connectivity.'
