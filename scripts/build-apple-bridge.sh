#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
sdk=${1:?SDK: iphoneos or iphonesimulator}
export GOROOT
GOROOT=$(bash "$root/scripts/prepare-go.sh" apple | tail -n 1)
export PATH="$GOROOT/bin:$PATH"
export GOTOOLCHAIN=local CGO_ENABLED=1 GOOS=ios
sdkroot=$(xcrun --sdk "$sdk" --show-sdk-path)
export CC
CC=$(xcrun --sdk "$sdk" --find clang)
source_dir="$root/third_party/amneziawg-apple/Sources/WireGuardKitGo"
dest="$source_dir/out/$sdk"
mkdir -p "$dest"
if [[ "$sdk" == iphoneos ]]; then archs=arm64; else archs='arm64 amd64'; fi
libs=()
cd "$source_dir"
for arch in $archs; do
  export GOARCH="$arch"
  clang_arch=$arch; [[ "$arch" != amd64 ]] || clang_arch=x86_64
  triple="$clang_arch-apple-ios16.0"; [[ "$sdk" != iphonesimulator ]] || triple="$triple-simulator"
  export CGO_CFLAGS="-target $triple -isysroot $sdkroot"
  export CGO_LDFLAGS="$CGO_CFLAGS"
  go build -trimpath -buildvcs=false -buildmode=c-archive -ldflags=-w \
    -o "$dest/libwg-go-$arch.a" api-apple.go
  rm -f -- "$dest/libwg-go-$arch.h"
  libs+=("$dest/libwg-go-$arch.a")
done
xcrun lipo -create "${libs[@]}" -output "$dest/libwg-go.a"
python3 "$root/scripts/collect-vpn-licenses.py" "$root/ios/GeneratedSources/THIRD_PARTY_NOTICES.txt" api-apple.go
