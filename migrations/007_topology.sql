-- Engagement-scoped network topology (phase 16+).

CREATE TABLE IF NOT EXISTS topo_segment (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    cidrs_json TEXT NOT NULL DEFAULT '[]',
    vlan TEXT,
    notes TEXT,
    source TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (engagement_id) REFERENCES engagement(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_topo_segment_eng ON topo_segment(engagement_id);

CREATE TABLE IF NOT EXISTS topo_host (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement_id INTEGER NOT NULL,
    segment_id INTEGER,
    hostname TEXT,
    role TEXT NOT NULL DEFAULT 'unknown',
    status TEXT NOT NULL DEFAULT 'unknown',
    tags_json TEXT NOT NULL DEFAULT '[]',
    external_key TEXT,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    source TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (engagement_id) REFERENCES engagement(id) ON DELETE CASCADE,
    FOREIGN KEY (segment_id) REFERENCES topo_segment(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_topo_host_eng ON topo_host(engagement_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_topo_host_external
    ON topo_host(engagement_id, external_key)
    WHERE external_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS topo_address (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement_id INTEGER NOT NULL,
    host_id INTEGER NOT NULL,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    mac TEXT,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    source TEXT,
    FOREIGN KEY (engagement_id) REFERENCES engagement(id) ON DELETE CASCADE,
    FOREIGN KEY (host_id) REFERENCES topo_host(id) ON DELETE CASCADE,
    UNIQUE (engagement_id, kind, value)
);

CREATE INDEX IF NOT EXISTS idx_topo_address_host ON topo_address(host_id);

CREATE TABLE IF NOT EXISTS topo_port (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id INTEGER NOT NULL,
    proto TEXT NOT NULL,
    port INTEGER NOT NULL,
    state TEXT,
    product TEXT,
    version TEXT,
    banner TEXT,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    source TEXT,
    FOREIGN KEY (host_id) REFERENCES topo_host(id) ON DELETE CASCADE,
    UNIQUE (host_id, proto, port)
);

CREATE INDEX IF NOT EXISTS idx_topo_port_host ON topo_port(host_id);

CREATE TABLE IF NOT EXISTS topo_link (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement_id INTEGER NOT NULL,
    endpoint_a_type TEXT NOT NULL,
    endpoint_a_id INTEGER NOT NULL,
    endpoint_b_type TEXT NOT NULL,
    endpoint_b_id INTEGER NOT NULL,
    kind TEXT NOT NULL DEFAULT 'observed',
    directed INTEGER NOT NULL DEFAULT 0,
    notes TEXT,
    source TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (engagement_id) REFERENCES engagement(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_topo_link_eng ON topo_link(engagement_id);

CREATE TABLE IF NOT EXISTS topo_host_presence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    vector_id INTEGER NOT NULL,
    host_id INTEGER NOT NULL,
    kind TEXT NOT NULL,
    notes TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (vector_id) REFERENCES attack_vector(id) ON DELETE CASCADE,
    FOREIGN KEY (host_id) REFERENCES topo_host(id) ON DELETE CASCADE,
    UNIQUE (vector_id, host_id, kind)
);

CREATE INDEX IF NOT EXISTS idx_topo_presence_vector ON topo_host_presence(vector_id);

CREATE TABLE IF NOT EXISTS topo_ingest_batch (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement_id INTEGER NOT NULL,
    format TEXT NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    ledger_action_id INTEGER,
    created_at TEXT NOT NULL,
    FOREIGN KEY (engagement_id) REFERENCES engagement(id) ON DELETE CASCADE,
    FOREIGN KEY (ledger_action_id) REFERENCES ledger_entry(id) ON DELETE SET NULL
);

ALTER TABLE finding ADD COLUMN host_id INTEGER REFERENCES topo_host(id) ON DELETE SET NULL;
ALTER TABLE finding ADD COLUMN port_id INTEGER REFERENCES topo_port(id) ON DELETE SET NULL;
