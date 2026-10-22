-- Thin host software/config inventory (CMDB-lite).
CREATE TABLE IF NOT EXISTS topo_host_component (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id INTEGER NOT NULL,
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    version TEXT,
    source TEXT,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    FOREIGN KEY (host_id) REFERENCES topo_host(id) ON DELETE CASCADE,
    UNIQUE (host_id, kind, name)
);

CREATE INDEX IF NOT EXISTS idx_topo_component_host ON topo_host_component(host_id);
