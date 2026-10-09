ALTER TABLE attack_vector ADD COLUMN active_approach_id INTEGER;

CREATE TABLE IF NOT EXISTS vector_approach (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    vector_id INTEGER NOT NULL,
    parent_approach_id INTEGER,
    phase TEXT NOT NULL,
    name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    reason TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (vector_id) REFERENCES attack_vector(id) ON DELETE CASCADE,
    FOREIGN KEY (parent_approach_id) REFERENCES vector_approach(id) ON DELETE SET NULL
);

ALTER TABLE ledger_entry ADD COLUMN approach_id INTEGER REFERENCES vector_approach(id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS idx_ledger_vector_phase_kind
    ON ledger_entry(vector_id, phase, kind);

CREATE INDEX IF NOT EXISTS idx_ledger_approach
    ON ledger_entry(approach_id);

CREATE INDEX IF NOT EXISTS idx_approach_vector_status
    ON vector_approach(vector_id, status);

CREATE INDEX IF NOT EXISTS idx_vector_engagement
    ON attack_vector(engagement_id);
