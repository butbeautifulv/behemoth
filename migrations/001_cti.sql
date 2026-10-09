CREATE TABLE IF NOT EXISTS schema_migrations (
    version TEXT PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS kill_chain_phase (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    ord INTEGER NOT NULL,
    description TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS attack_tactic (
    tactic_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    short_name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    url TEXT
);

CREATE TABLE IF NOT EXISTS attack_technique (
    technique_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    url TEXT
);

CREATE TABLE IF NOT EXISTS technique_tactic (
    technique_id TEXT NOT NULL,
    tactic_id TEXT NOT NULL,
    PRIMARY KEY (technique_id, tactic_id),
    FOREIGN KEY (technique_id) REFERENCES attack_technique(technique_id) ON DELETE CASCADE,
    FOREIGN KEY (tactic_id) REFERENCES attack_tactic(tactic_id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS technique_platform (
    technique_id TEXT NOT NULL,
    platform TEXT NOT NULL,
    PRIMARY KEY (technique_id, platform),
    FOREIGN KEY (technique_id) REFERENCES attack_technique(technique_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS diamond_event (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    adversary TEXT NOT NULL,
    capability TEXT NOT NULL,
    infrastructure TEXT NOT NULL,
    victim TEXT NOT NULL,
    activity TEXT NOT NULL,
    confidence REAL
);

CREATE TABLE IF NOT EXISTS diamond_event_technique (
    event_id INTEGER NOT NULL,
    technique_id TEXT NOT NULL,
    PRIMARY KEY (event_id, technique_id),
    FOREIGN KEY (event_id) REFERENCES diamond_event(id) ON DELETE CASCADE,
    FOREIGN KEY (technique_id) REFERENCES attack_technique(technique_id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS diamond_event_kill_chain (
    event_id INTEGER NOT NULL,
    phase_id INTEGER NOT NULL,
    PRIMARY KEY (event_id, phase_id),
    FOREIGN KEY (event_id) REFERENCES diamond_event(id) ON DELETE CASCADE,
    FOREIGN KEY (phase_id) REFERENCES kill_chain_phase(id) ON DELETE RESTRICT
);
