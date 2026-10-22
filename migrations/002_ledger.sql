CREATE TABLE IF NOT EXISTS engagement (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    engagement_type TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    roe_json TEXT NOT NULL DEFAULT '{}',
    scope_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    started_at TEXT,
    ended_at TEXT
);

CREATE TABLE IF NOT EXISTS attack_vector (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    objective TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    current_phase_index INTEGER NOT NULL DEFAULT 0,
    plan_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (engagement_id) REFERENCES engagement(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS ledger_entry (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement_id INTEGER NOT NULL,
    vector_id INTEGER NOT NULL,
    phase TEXT NOT NULL,
    kind TEXT NOT NULL,
    summary TEXT NOT NULL,
    body_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    idempotency_key TEXT,
    FOREIGN KEY (engagement_id) REFERENCES engagement(id) ON DELETE CASCADE,
    FOREIGN KEY (vector_id) REFERENCES attack_vector(id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_ledger_idempotency_vector
    ON ledger_entry(vector_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS finding (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ledger_entry_id INTEGER NOT NULL UNIQUE,
    severity TEXT NOT NULL DEFAULT 'info',
    title TEXT NOT NULL,
    technique_id TEXT,
    kill_chain_phase_id INTEGER,
    diamond_event_id INTEGER,
    FOREIGN KEY (ledger_entry_id) REFERENCES ledger_entry(id) ON DELETE CASCADE,
    FOREIGN KEY (technique_id) REFERENCES attack_technique(technique_id) ON DELETE SET NULL,
    FOREIGN KEY (kill_chain_phase_id) REFERENCES kill_chain_phase(id) ON DELETE SET NULL,
    FOREIGN KEY (diamond_event_id) REFERENCES diamond_event(id) ON DELETE SET NULL
);
