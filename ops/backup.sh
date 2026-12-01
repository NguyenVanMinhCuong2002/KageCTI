#!/usr/bin/env bash
# MongoDB backup: writes a gzip archive into ./ops/backup (mounted at /backup in the mongo container).
set -euo pipefail
cd "$(dirname "$0")/.."
source <(grep -E '^(MONGO_ROOT_USER|MONGO_ROOT_PASSWORD|MONGO_DB)=' .env)
TS=$(date -u +%Y%m%dT%H%M%SZ)
docker compose exec -T mongo mongodump --username "${MONGO_ROOT_USER:-cti}" --password "$MONGO_ROOT_PASSWORD" \
  --authenticationDatabase admin --db "${MONGO_DB:-cti}" --gzip --archive="/backup/cti-$TS.archive.gz"
sha256sum "ops/backup/cti-$TS.archive.gz" > "ops/backup/cti-$TS.archive.gz.sha256"
# keep the 14 most recent backups
ls -1t ops/backup/cti-*.archive.gz 2>/dev/null | tail -n +15 | while read -r f; do rm -f "$f" "$f.sha256"; done
echo "backup written: ops/backup/cti-$TS.archive.gz"
