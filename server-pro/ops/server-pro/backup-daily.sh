#!/usr/bin/env bash
set -euo pipefail
umask 077
cd /opt/abysscore/backend
install -d -m 700 /var/backups/abysscore
install -d -m 755 /var/lib/abysscore/metrics
exec 9>/run/lock/abysscore-daily-backup.lock
flock -n 9
# No automatic deletion: protect existing snapshots. Refuse when free space is low.
free_kib=$(df -Pk /var/backups/abysscore | awk 'NR==2 {print $4}')
[[ "$free_kib" =~ ^[0-9]+$ && "$free_kib" -ge 2097152 ]] || { echo 'Insufficient free space for backup' >&2; exit 1; }
snapshot=$(bash ops/backup.sh /var/backups/abysscore)
(cd "$snapshot" && sha256sum -c SHA256SUMS)
tmp=$(mktemp /var/lib/abysscore/metrics/.backup-XXXXXX)
trap 'rm -f -- "$tmp"' EXIT
date +%s > "$tmp"
chmod 644 "$tmp"
mv -f -- "$tmp" /var/lib/abysscore/metrics/last-backup
echo 'Database archive created and checksum verified; restore drill still required.'
