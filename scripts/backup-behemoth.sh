#!/usr/bin/env bash
# Online-ish SQLite backup of BEHEMOTH_DB via sqlite3 .backup
set -euo pipefail

DB="${BEHEMOTH_DB:-./data/behemoth.db}"
DEST_DIR="${1:-./data/backups}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$DEST_DIR"
OUT="${DEST_DIR}/behemoth-${STAMP}.db"

if [[ ! -f "$DB" ]]; then
  echo "database not found: $DB" >&2
  exit 1
fi

if ! command -v sqlite3 >/dev/null 2>&1; then
  echo "sqlite3 required" >&2
  exit 1
fi

sqlite3 "$DB" ".backup '$OUT'"
echo "wrote $OUT"
ls -lh "$OUT"
