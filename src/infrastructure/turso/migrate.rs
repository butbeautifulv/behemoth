use std::path::Path;

use turso::Connection;

use crate::domain::{DomainError, DomainResult};

const MIGRATIONS: &[(&str, &str)] = &[
    ("001_cti", include_str!("../../../migrations/001_cti.sql")),
    ("002_ledger", include_str!("../../../migrations/002_ledger.sql")),
    ("003_methodology", include_str!("../../../migrations/003_methodology.sql")),
    ("004_approach", include_str!("../../../migrations/004_approach.sql")),
    (
        "005_remediation",
        include_str!("../../../migrations/005_remediation.sql"),
    ),
    (
        "006_idempotency_scope",
        include_str!("../../../migrations/006_idempotency_scope.sql"),
    ),
    (
        "007_topology",
        include_str!("../../../migrations/007_topology.sql"),
    ),
    (
        "008_issue_ledger",
        include_str!("../../../migrations/008_issue_ledger.sql"),
    ),
    (
        "009_host_component",
        include_str!("../../../migrations/009_host_component.sql"),
    ),
    (
        "010_focus_vector",
        include_str!("../../../migrations/010_focus_vector.sql"),
    ),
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
    // After 010 column exists: pick deepest active as focus, shelve other actives.
    // Runs in Rust (Turso rejects correlated subqueries in UPDATE).
    if is_applied(conn, "010_focus_vector").await? {
        backfill_focus_vectors(conn).await?;
    }
    Ok(applied)
}

/// Pick deepest active vector per engagement as focus; shelve other actives.
async fn backfill_focus_vectors(conn: &Connection) -> DomainResult<()> {
    let eng_ids: Vec<i64> = {
        let mut rows = conn
            .query(
                "SELECT id FROM engagement WHERE focus_vector_id IS NULL",
                (),
            )
            .await
            .map_err(storage_err)?;
        let mut ids = Vec::new();
        while let Some(row) = rows.next().await.map_err(storage_err)? {
            ids.push(value_i64_mig(&row.get_value(0).map_err(storage_err)?)?);
        }
        ids
    };
    for eid in eng_ids {
        let mut rows = conn
            .query(
                "SELECT id FROM attack_vector WHERE engagement_id = ?1 AND status = 'active'
                 ORDER BY current_phase_index DESC, id DESC LIMIT 1",
                [eid],
            )
            .await
            .map_err(storage_err)?;
        let Some(row) = rows.next().await.map_err(storage_err)? else {
            continue;
        };
        let focus_id = value_i64_mig(&row.get_value(0).map_err(storage_err)?)?;
        drop(rows);
        conn.execute(
            "UPDATE engagement SET focus_vector_id = ?1 WHERE id = ?2 AND focus_vector_id IS NULL",
            (focus_id, eid),
        )
        .await
        .map_err(storage_err)?;
        conn.execute(
            "UPDATE attack_vector SET status = 'shelved'
             WHERE engagement_id = ?1 AND status = 'active' AND id != ?2",
            (eid, focus_id),
        )
        .await
        .map_err(storage_err)?;
    }
    Ok(())
}

fn value_i64_mig(v: &turso::Value) -> DomainResult<i64> {
    match v {
        turso::Value::Integer(i) => Ok(*i),
        other => Err(DomainError::Storage(format!("expected integer, got {other:?}"))),
    }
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
