#!/usr/bin/env bash
set -euo pipefail
# Copies the Go installation: the system toolchain is never modified.
root=$(cd "$(dirname "$0")/.." && pwd)
platform=$1
dest="$root/.build/go-$platform"
if [[ ! -f "$dest/.patched" ]]; then
  mkdir -p "$root/.build"
  cp -a "$(go env GOROOT)" "$dest"
  if [[ "$platform" == android ]]; then
    patch_file="$root/third_party/amneziawg-android/tunnel/tools/libwg-go/goruntime-boottime-over-monotonic.diff"
  else
    patch_file="$root/third_party/amneziawg-apple/Sources/WireGuardKitGo/goruntime-boottime-over-monotonic.diff"
  fi
  patch --batch -p1 -d "$dest" < "$patch_file"
  touch "$dest/.patched"
fi
printf '%s\n' "$dest"
