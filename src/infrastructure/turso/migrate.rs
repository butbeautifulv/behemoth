use std::path::Path;

use turso::Connection;

use crate::domain::{DomainError, DomainResult};

const MIGRATIONS: &[(&str, &str)] = &[
    ("001_cti", include_str!("../../../migrations/001_cti.sql")),
    ("002_ledger", include_str!("../../../migrations/002_ledger.sql")),
    ("003_methodology", include_str!("../../../migrations/003_methodology.sql")),
    ("004_approach", include_str!("../../../migrations/004_approach.sql")),
];

pub async fn run_migrations(conn: &Connection) -> DomainResult<Vec<String>> {
    conn.execute(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
            version TEXT PRIMARY KEY,
            applied_at TEXT NOT NULL
        )",
        (),
    )
    .await
    .map_err(storage_err)?;

    let mut applied = Vec::new();
    for (version, sql) in MIGRATIONS {
        if is_applied(conn, version).await? {
            continue;
        }
        for stmt in split_statements(sql) {
            if stmt.trim().is_empty() {
                continue;
            }
            conn.execute(stmt, ())
                .await
                .map_err(|e| DomainError::Storage(format!("migration {version}: {e}")))?;
        }
        let now = chrono::Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
            (version.to_string(), now),
        )
        .await
        .map_err(storage_err)?;
        applied.push((*version).to_string());
        tracing::info!(version, "applied migration");
    }
    Ok(applied)
}

async fn is_applied(conn: &Connection, version: &str) -> DomainResult<bool> {
    let mut rows = conn
        .query(
            "SELECT 1 FROM schema_migrations WHERE version = ?1 LIMIT 1",
            [version.to_string()],
        )
        .await
        .map_err(storage_err)?;
    Ok(rows.next().await.map_err(storage_err)?.is_some())
}

fn split_statements(sql: &str) -> Vec<&str> {
    sql.split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect()
}

fn storage_err(e: impl ToString) -> DomainError {
    DomainError::Storage(e.to_string())
}

pub fn ensure_parent_dir(db_path: &str) -> DomainResult<()> {
    if db_path == ":memory:" {
        return Ok(());
    }
    if let Some(parent) = Path::new(db_path).parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| DomainError::Storage(e.to_string()))?;
        }
    }
    Ok(())
}
