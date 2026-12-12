#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$root/ios/GeneratedSources"
{
  printf 'import WireGuardKit\n'
  cat "$root/third_party/amneziawg-apple/Sources/Shared/Model/TunnelConfiguration+WgQuickConfig.swift"
} > "$root/ios/GeneratedSources/AWGConfigParser.swift"
cp "$root/third_party/amneziawg-apple/Sources/Shared/Model/String+ArrayConversion.swift" "$root/ios/GeneratedSources/AWGString.swift"
