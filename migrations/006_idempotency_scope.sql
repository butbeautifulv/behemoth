-- Phase 15: ensure per-vector idempotency unique index (also defined in 002 for fresh installs).
CREATE UNIQUE INDEX IF NOT EXISTS idx_ledger_idempotency_vector
    ON ledger_entry(vector_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL
