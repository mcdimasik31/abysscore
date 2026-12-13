#!/usr/bin/env bash
source "$(dirname -- "$0")/common.sh"
require_tools docker sha256sum mktemp
[[ $# == 1 && "$1" == /* ]] || { echo 'Usage: bash ops/backup.sh /absolute/private/backup-directory' >&2; exit 2; }
private_dir "$1"
root="$(cd -- "$1" && pwd -P)"
repo="$(cd -- "$BACKEND/.." && pwd -P)"
case "$root/" in "$repo/"*) echo 'Backups must be outside the repository' >&2; exit 2;; esac
tmp="$(mktemp -d "$root/.partial.XXXXXX")"
trap 'rm -rf -- "$tmp"' EXIT
dc exec -T db pg_dump -U abysscore -d abysscore --format=custom --no-owner --no-privileges > "$tmp/database.dump"
test -s "$tmp/database.dump"
# Inspect the archive with the same PostgreSQL major version.
dc exec -T db pg_restore --list < "$tmp/database.dump" >/dev/null
(cd -- "$tmp" && sha256sum database.dump > SHA256SUMS)
suffix="$(basename "$tmp" | sed 's/^\.partial\.//')"
final="$root/abysscore-$(date -u +%Y%m%dT%H%M%SZ)-$suffix"
test ! -e "$final"
mv -T -- "$tmp" "$final"
trap - EXIT
printf '%s\n' "$final"
