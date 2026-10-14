-- Finding as engagement issue (kind/status/CVE/fix lifecycle).
ALTER TABLE finding ADD COLUMN kind TEXT NOT NULL DEFAULT 'info';
ALTER TABLE finding ADD COLUMN status TEXT NOT NULL DEFAULT 'open';
ALTER TABLE finding ADD COLUMN cve_id TEXT;
ALTER TABLE finding ADD COLUMN cwe_id TEXT;
ALTER TABLE finding ADD COLUMN component TEXT;
ALTER TABLE finding ADD COLUMN fix_note TEXT;
ALTER TABLE finding ADD COLUMN verified_at TEXT;

CREATE INDEX IF NOT EXISTS idx_finding_host ON finding(host_id);
CREATE INDEX IF NOT EXISTS idx_finding_status ON finding(status);
CREATE INDEX IF NOT EXISTS idx_finding_kind ON finding(kind);
