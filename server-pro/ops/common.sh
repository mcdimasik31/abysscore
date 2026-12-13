#!/usr/bin/env bash
# Source from infrastructure scripts only. Never source the deployment .env as shell code.
set -euo pipefail
umask 077
BACKEND="$(cd -- "$(dirname -- "$0")/.." && pwd -P)"
dc(){
  local files=(-f "$BACKEND/compose.yaml")
  if [[ "${ABYSSCORE_SERVER_PRO:-0}" == 1 ]]; then
    files+=(-f "$BACKEND/compose.server-pro.yaml")
  fi
  docker compose --project-directory "$BACKEND" "${files[@]}" "$@"
}
require_tools(){ for tool in "$@"; do command -v "$tool" >/dev/null || { echo "Missing tool: $tool" >&2; exit 1; }; done; }
private_dir(){
  local path="$1"
  mkdir -p -- "$path"
  [[ -d "$path" && ! -L "$path" && -O "$path" ]] || { echo 'Unsafe directory' >&2; exit 1; }
  chmod 700 -- "$path"
}
