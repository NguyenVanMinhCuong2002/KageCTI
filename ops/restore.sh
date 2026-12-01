#!/usr/bin/env bash
# Restore a backup created by backup.sh:  ./ops/restore.sh ops/backup/cti-<ts>.archive.gz
set -euo pipefail
cd "$(dirname "$0")/.."
ARCHIVE=${1:?usage: restore.sh ops/backup/<file>.archive.gz}
[ -f "$ARCHIVE.sha256" ] && sha256sum -c "$ARCHIVE.sha256"
source <(grep -E '^(MONGO_ROOT_USER|MONGO_ROOT_PASSWORD|MONGO_DB)=' .env)
read -r -p "This will DROP and replace database '${MONGO_DB:-cti}'. Type 'restore' to continue: " ok
[ "$ok" = "restore" ] || exit 1
docker compose exec -T mongo mongorestore --username "${MONGO_ROOT_USER:-cti}" --password "$MONGO_ROOT_PASSWORD" \
  --authenticationDatabase admin --drop --gzip --archive="/backup/$(basename "$ARCHIVE")"
echo "restored from $ARCHIVE"
