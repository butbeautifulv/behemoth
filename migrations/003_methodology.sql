CREATE TABLE IF NOT EXISTS methodology_domain (
    slug TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS methodology_skill (
    name TEXT PRIMARY KEY,
    subdomain TEXT NOT NULL,
    path TEXT NOT NULL,
    description TEXT,
    version TEXT,
    license TEXT
);

CREATE TABLE IF NOT EXISTS skill_framework_map (
    skill_name TEXT NOT NULL,
    framework TEXT NOT NULL,
    external_id TEXT NOT NULL,
    PRIMARY KEY (skill_name, framework, external_id),
    FOREIGN KEY (skill_name) REFERENCES methodology_skill(name) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS skill_tag (
    skill_name TEXT NOT NULL,
    tag TEXT NOT NULL,
    PRIMARY KEY (skill_name, tag),
    FOREIGN KEY (skill_name) REFERENCES methodology_skill(name) ON DELETE CASCADE
);
