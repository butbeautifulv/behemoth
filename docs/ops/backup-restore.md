# Behemoth backup / restore

SQLite file at `BEHEMOTH_DB` (default `./data/behemoth.db`). Compose uses named volume `behemoth-data` → `/data`.

## Backup (preferred)

```bash
# Online-capable copy via sqlite3 backup API
BEHEMOTH_DB=/data/behemoth.db ./scripts/backup-behemoth.sh ./data/backups
```

Or manually:

```bash
sqlite3 "$BEHEMOTH_DB" ".backup '/path/to/behemoth-YYYYMMDD.db'"
```

If the process is stopped, a filesystem copy of the main DB plus `-wal`/`-shm` (if present) is also fine.

## Restore

1. Stop behemoth (compose down / scale deployment to 0).
2. Replace the DB file:

```bash
cp /path/to/behemoth-YYYYMMDD.db "$BEHEMOTH_DB"
# container runs as uid 65532
chown 65532:65532 "$BEHEMOTH_DB"
rm -f "${BEHEMOTH_DB}-wal" "${BEHEMOTH_DB}-shm"
```

3. Start behemoth.
4. Verify:

```bash
curl -sf "$BEHEMOTH_BASE/ready"
./scripts/smoke-behemoth.sh   # against a fresh smoke DB, or point BEHEMOTH_DB at restored file for manual checks
```

## k3s / PVC

Backup from a debug pod that mounts the same PVC, or `kubectl cp` after scaling down. See [docs/deploy/behemoth-k3s.md](../../../../docs/deploy/behemoth-k3s.md).
