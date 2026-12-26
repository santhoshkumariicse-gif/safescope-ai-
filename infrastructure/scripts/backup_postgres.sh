#!/usr/bin/env bash
set -euo pipefail

VERIFY_RESTORE="${1:-}"
REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BACKUP_DIR="${REPO_ROOT}/backend/data/backups"
mkdir -p "${BACKUP_DIR}"

TS="$(date +%Y%m%d_%H%M%S)"
OUT_FILE="${BACKUP_DIR}/safescope_pg_${TS}.sql"

cd "${REPO_ROOT}"
docker compose exec -T postgres sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" --no-owner --no-privileges' > "${OUT_FILE}"
test -s "${OUT_FILE}"
echo "Backup created: ${OUT_FILE} ($(wc -c < "${OUT_FILE}") bytes)"

if [[ "${VERIFY_RESTORE}" == "--verify-restore" ]]; then
  TMP_DB="safescope_restore_verify_${TS}"
  docker compose exec -T postgres sh -c "createdb -U \"\$POSTGRES_USER\" ${TMP_DB}"
  trap 'docker compose exec -T postgres sh -c "dropdb -U \"\$POSTGRES_USER\" --if-exists ${TMP_DB}"' EXIT
  docker compose exec -T postgres sh -c "psql -v ON_ERROR_STOP=1 -U \"\$POSTGRES_USER\" -d ${TMP_DB} > /dev/null" < "${OUT_FILE}"
  COUNT="$(docker compose exec -T postgres sh -c "psql -U \"\$POSTGRES_USER\" -d ${TMP_DB} -t -A -c 'SELECT count(*) FROM findings;'")"
  echo "Restore verified cleanly. findings_count=${COUNT}"
fi
