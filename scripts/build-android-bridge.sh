#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
output=$1
mkdir -p "$output"
export GOROOT
GOROOT=$(bash "$root/scripts/prepare-go.sh" android | tail -n 1)
export PATH="$GOROOT/bin:$PATH"
export GOTOOLCHAIN=local CGO_ENABLED=1 GOOS=android
ndk="${ANDROID_NDK_HOME:-${ANDROID_HOME:?}/ndk/27.2.12479018}"
toolchain="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin"
cd "$root/third_party/amneziawg-android/tunnel/tools/libwg-go"
for abi in arm64-v8a armeabi-v7a x86_64; do
  case "$abi" in
    arm64-v8a) export GOARCH=arm64; target=aarch64-linux-android26 ;;
    armeabi-v7a) export GOARCH=arm GOARM=7; target=armv7a-linux-androideabi26 ;;
    x86_64) export GOARCH=amd64; target=x86_64-linux-android26 ;;
  esac
  export CC="$toolchain/$target-clang"
  export CGO_LDFLAGS="-Wl,-z,max-page-size=16384 -Wl,-soname=libwg-go.so"
  mkdir -p "$output/$abi"
  go build -tags linux -trimpath -buildvcs=false -buildmode=c-shared \
    -ldflags='-w -s -X github.com/amnezia-vpn/amneziawg-go/v3/ipc.socketDirectory=/data/data/app.abysscore.vpn/cache/amneziawg' \
    -o "$output/$abi/libwg-go.so" .
  rm -f "$output/$abi/libwg-go.h"
done
python3 "$root/scripts/collect-vpn-licenses.py" "$root/android/app/build/generated/vpnNotices/THIRD_PARTY_NOTICES.txt" .
