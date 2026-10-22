use std::sync::Arc;

use tokio::sync::Mutex;
use turso::{Builder, Connection, Database, Value};

use crate::domain::approach::{ApproachStatus, VectorApproach};
use crate::domain::attack::{
    AttackTactic, AttackTechnique, CreateTactic, CreateTechnique, TacticPayload, TechniquePayload,
};
use crate::domain::diamond::{DiamondEvent, DiamondEventPayload};
use crate::domain::engagement::{
    AttackVector, CreateEngagement, CreateVector, Engagement, PatchEngagement,
};
use crate::domain::kill_chain::{KillChainPhase, PhasePayload};
use crate::domain::ledger::{
    AppendAction, AppendFinding, Finding, FindingListFilter, LedgerEntry, LedgerKind,
    PatchFindingIssue,
};
use crate::domain::methodology::{MethodologyDomain, MethodologySkill};
use crate::domain::{DomainError, DomainResult};
use crate::infrastructure::turso::migrate::{ensure_parent_dir, run_migrations};

#[derive(Clone)]
pub struct TursoStore {
    pub(crate) inner: Arc<Mutex<StoreInner>>,
}

pub(crate) struct StoreInner {
    pub(crate) _db: Database,
    pub(crate) conn: Connection,
}

impl TursoStore {
    pub async fn open(db_path: &str) -> DomainResult<Self> {
        ensure_parent_dir(db_path)?;
        let db = Builder::new_local(db_path)
            .build()
            .await
            .map_err(|e| DomainError::Storage(e.to_string()))?;
        let conn = db
            .connect()
            .map_err(|e| DomainError::Storage(e.to_string()))?;
        run_migrations(&conn).await?;
        Ok(Self {
            inner: Arc::new(Mutex::new(StoreInner { _db: db, conn })),
        })
    }

}

pub(crate) fn storage_err(e: impl ToString) -> DomainError {
    DomainError::Storage(e.to_string())
}

pub(crate) fn now_rfc3339() -> String {
    chrono::Utc::now().to_rfc3339()
}

pub(crate) fn value_i64(v: &Value) -> DomainResult<i64> {
    match v {
        Value::Integer(i) => Ok(*i),
        other => Err(DomainError::Storage(format!("expected integer, got {other:?}"))),
    }
}

pub(crate) fn value_text(v: &Value) -> DomainResult<String> {
    match v {
        Value::Text(s) => Ok(s.clone()),
        Value::Null => Ok(String::new()),
        other => Err(DomainError::Storage(format!("expected text, got {other:?}"))),
    }
}

pub(crate) fn value_opt_text(v: &Value) -> DomainResult<Option<String>> {
    match v {
        Value::Null => Ok(None),
        Value::Text(s) => Ok(Some(s.clone())),
        other => Err(DomainError::Storage(format!("expected text|null, got {other:?}"))),
    }
}

fn value_opt_f64(v: &Value) -> DomainResult<Option<f64>> {
    match v {
        Value::Null => Ok(None),
        Value::Real(f) => Ok(Some(*f)),
        Value::Integer(i) => Ok(Some(*i as f64)),
        other => Err(DomainError::Storage(format!("expected real|null, got {other:?}"))),
    }
}

// ---- Kill chain ----

impl TursoStore {
    pub async fn list_phases(&self) -> DomainResult<Vec<KillChainPhase>> {
        let guard = self.inner.lock().await;
        let mut rows = guard
            .conn
            .query(
                "SELECT id, name, ord, description FROM kill_chain_phase ORDER BY ord, id",
                (),
            )
            .await
            .map_err(storage_err)?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().await.map_err(storage_err)? {
            out.push(KillChainPhase {
                id: value_i64(&row.get_value(0).map_err(storage_err)?)?,
                payload: PhasePayload {
                    name: value_text(&row.get_value(1).map_err(storage_err)?)?,
                    order: value_i64(&row.get_value(2).map_err(storage_err)?)? as u32,
                    description: value_text(&row.get_value(3).map_err(storage_err)?)?,
                },
            });
        }
        Ok(out)
    }

    pub async fn get_phase(&self, id: i64) -> DomainResult<Option<KillChainPhase>> {
        let guard = self.inner.lock().await;
        let mut rows = guard
            .conn
            .query(
                "SELECT id, name, ord, description FROM kill_chain_phase WHERE id = ?1",
                [id],
            )
            .await
            .map_err(storage_err)?;
        let Some(row) = rows.next().await.map_err(storage_err)? else {
            return Ok(None);
        };
        Ok(Some(KillChainPhase {
            id: value_i64(&row.get_value(0).map_err(storage_err)?)?,
            payload: PhasePayload {
                name: value_text(&row.get_value(1).map_err(storage_err)?)?,
                order: value_i64(&row.get_value(2).map_err(storage_err)?)? as u32,
                description: value_text(&row.get_value(3).map_err(storage_err)?)?,
            },
        }))
    }

    pub async fn create_phase(&self, payload: PhasePayload) -> DomainResult<KillChainPhase> {
        let guard = self.inner.lock().await;
        guard
            .conn
            .execute(
                "INSERT INTO kill_chain_phase (name, ord, description) VALUES (?1, ?2, ?3)",
                (
                    payload.name.clone(),
                    payload.order as i64,
                    payload.description.clone(),
                ),
            )
            .await
            .map_err(storage_err)?;
        let id = last_insert_id(&guard.conn).await?;
        Ok(KillChainPhase { id, payload })
    }

    pub async fn update_phase(&self, id: i64, payload: PhasePayload) -> DomainResult<KillChainPhase> {
        let guard = self.inner.lock().await;
        let changed = guard
            .conn
            .execute(
                "UPDATE kill_chain_phase SET name = ?1, ord = ?2, description = ?3 WHERE id = ?4",
                (
                    payload.name.clone(),
                    payload.order as i64,
                    payload.description.clone(),
                    id,
                ),
            )
            .await
            .map_err(storage_err)?;
        if changed == 0 {
            return Err(DomainError::not_found(format!("Kill Chain phase {id}")));
        }
        Ok(KillChainPhase { id, payload })
    }

    pub async fn delete_phase(&self, id: i64) -> DomainResult<()> {
        let guard = self.inner.lock().await;
        let mut rows = guard
            .conn
            .query(
                "SELECT 1 FROM diamond_event_kill_chain WHERE phase_id = ?1 LIMIT 1",
                [id],
            )
            .await
            .map_err(storage_err)?;
        if rows.next().await.map_err(storage_err)?.is_some() {
            return Err(DomainError::conflict(
                "Cannot delete a Kill Chain phase referenced by Diamond events",
            ));
        }
        let changed = guard
            .conn
            .execute("DELETE FROM kill_chain_phase WHERE id = ?1", [id])
            .await
            .map_err(storage_err)?;
        if changed == 0 {
            return Err(DomainError::not_found(format!("Kill Chain phase {id}")));
        }
        Ok(())
    }
}

pub(crate) async fn last_insert_id(conn: &Connection) -> DomainResult<i64> {
    let mut rows = conn
        .query("SELECT last_insert_rowid()", ())
        .await
        .map_err(storage_err)?;
    let row = rows
        .next()
        .await
        .map_err(storage_err)?
        .ok_or_else(|| DomainError::Storage("no last_insert_rowid".into()))?;
    value_i64(&row.get_value(0).map_err(storage_err)?)
}

// ---- ATT&CK ----

impl TursoStore {
    pub async fn list_tactics(&self) -> DomainResult<Vec<AttackTactic>> {
        let guard = self.inner.lock().await;
        let mut rows = guard
            .conn
            .query(
                "SELECT tactic_id, name, short_name, description, url FROM attack_tactic ORDER BY tactic_id",
                (),
            )
            .await
            .map_err(storage_err)?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().await.map_err(storage_err)? {
            out.push(AttackTactic {
                tactic_id: value_text(&row.get_value(0).map_err(storage_err)?)?,
                payload: TacticPayload {
                    name: value_text(&row.get_value(1).map_err(storage_err)?)?,
                    short_name: value_text(&row.get_value(2).map_err(storage_err)?)?,
                    description: value_text(&row.get_value(3).map_err(storage_err)?)?,
                    url: value_opt_text(&row.get_value(4).map_err(storage_err)?)?,
                },
            });
        }
        Ok(out)
    }

    pub async fn get_tactic(&self, id: &str) -> DomainResult<Option<AttackTactic>> {
        let guard = self.inner.lock().await;
        let mut rows = guard
            .conn
            .query(
                "SELECT tactic_id, name, short_name, description, url FROM attack_tactic WHERE tactic_id = ?1",
                [id.to_string()],
            )
            .await
            .map_err(storage_err)?;
        let Some(row) = rows.next().await.map_err(storage_err)? else {
            return Ok(None);
        };
        Ok(Some(AttackTactic {
            tactic_id: value_text(&row.get_value(0).map_err(storage_err)?)?,
            payload: TacticPayload {
                name: value_text(&row.get_value(1).map_err(storage_err)?)?,
                short_name: value_text(&row.get_value(2).map_err(storage_err)?)?,
                description: value_text(&row.get_value(3).map_err(storage_err)?)?,
                url: value_opt_text(&row.get_value(4).map_err(storage_err)?)?,
            },
        }))
    }

    pub async fn create_tactic(&self, input: CreateTactic) -> DomainResult<AttackTactic> {
        if self.get_tactic(&input.tactic_id).await?.is_some() {
            return Err(DomainError::conflict(format!(
                "ATT&CK tactic {} already exists",
                input.tactic_id
            )));
        }
        let guard = self.inner.lock().await;
        guard
            .conn
            .execute(
                "INSERT INTO attack_tactic (tactic_id, name, short_name, description, url) VALUES (?1, ?2, ?3, ?4, ?5)",
                (
                    input.tactic_id.clone(),
                    input.payload.name.clone(),
                    input.payload.short_name.clone(),
                    input.payload.description.clone(),
                    input.payload.url.clone(),
                ),
            )
            .await
            .map_err(storage_err)?;
        Ok(AttackTactic {
            tactic_id: input.tactic_id,
            payload: input.payload,
        })
    }

    pub async fn update_tactic(
        &self,
        id: &str,
        payload: TacticPayload,
    ) -> DomainResult<AttackTactic> {
        let guard = self.inner.lock().await;
        let changed = guard
            .conn
            .execute(
                "UPDATE attack_tactic SET name = ?1, short_name = ?2, description = ?3, url = ?4 WHERE tactic_id = ?5",
                (
                    payload.name.clone(),
                    payload.short_name.clone(),
                    payload.description.clone(),
                    payload.url.clone(),
                    id.to_string(),
                ),
            )
            .await
            .map_err(storage_err)?;
        if changed == 0 {
            return Err(DomainError::not_found(format!("ATT&CK tactic {id}")));
        }
        Ok(AttackTactic {
            tactic_id: id.to_string(),
            payload,
        })
    }

    pub async fn delete_tactic(&self, id: &str) -> DomainResult<()> {
        let guard = self.inner.lock().await;
        let mut rows = guard
            .conn
            .query(
                "SELECT 1 FROM technique_tactic WHERE tactic_id = ?1 LIMIT 1",
                [id.to_string()],
            )
            .await
            .map_err(storage_err)?;
        if rows.next().await.map_err(storage_err)?.is_some() {
            return Err(DomainError::conflict(
                "Cannot delete an ATT&CK tactic referenced by techniques",
            ));
        }
        let changed = guard
            .conn
            .execute(
                "DELETE FROM attack_tactic WHERE tactic_id = ?1",
                [id.to_string()],
            )
            .await
            .map_err(storage_err)?;
        if changed == 0 {
            return Err(DomainError::not_found(format!("ATT&CK tactic {id}")));
        }
        Ok(())
    }

    pub async fn list_techniques(&self) -> DomainResult<Vec<AttackTechnique>> {
        let ids: Vec<String> = {
            let guard = self.inner.lock().await;
            let mut rows = guard
                .conn
                .query(
                    "SELECT technique_id FROM attack_technique ORDER BY technique_id",
                    (),
                )
                .await
                .map_err(storage_err)?;
            let mut ids = Vec::new();
            while let Some(row) = rows.next().await.map_err(storage_err)? {
                ids.push(value_text(&row.get_value(0).map_err(storage_err)?)?);
            }
            ids
        };
        let mut out = Vec::new();
        for id in ids {
            if let Some(t) = self.get_technique(&id).await? {
                out.push(t);
            }
        }
        Ok(out)
    }

    pub async fn get_technique(&self, id: &str) -> DomainResult<Option<AttackTechnique>> {
        let guard = self.inner.lock().await;
        let mut rows = guard
            .conn
            .query(
                "SELECT technique_id, name, description, url FROM attack_technique WHERE technique_id = ?1",
                [id.to_string()],
            )
            .await
            .map_err(storage_err)?;
        let Some(row) = rows.next().await.map_err(storage_err)? else {
            return Ok(None);
        };
        let technique_id = value_text(&row.get_value(0).map_err(storage_err)?)?;
        let name = value_text(&row.get_value(1).map_err(storage_err)?)?;
        let description = value_text(&row.get_value(2).map_err(storage_err)?)?;
        let url = value_opt_text(&row.get_value(3).map_err(storage_err)?)?;

        let mut tactic_ids = Vec::new();
        let mut trows = guard
            .conn
            .query(
                "SELECT tactic_id FROM technique_tactic WHERE technique_id = ?1 ORDER BY tactic_id",
                [technique_id.clone()],
            )
            .await
            .map_err(storage_err)?;
        while let Some(r) = trows.next().await.map_err(storage_err)? {
            tactic_ids.push(value_text(&r.get_value(0).map_err(storage_err)?)?);
        }

        let mut platforms = Vec::new();
        let mut prows = guard
            .conn
            .query(
                "SELECT platform FROM technique_platform WHERE technique_id = ?1 ORDER BY platform",
                [technique_id.clone()],
            )
            .await
            .map_err(storage_err)?;
        while let Some(r) = prows.next().await.map_err(storage_err)? {
            platforms.push(value_text(&r.get_value(0).map_err(storage_err)?)?);
        }

        Ok(Some(AttackTechnique {
            technique_id,
            payload: TechniquePayload {
                name,
                tactic_ids,
                platforms,
                description,
                url,
            },
        }))
    }

    pub async fn create_technique(&self, input: CreateTechnique) -> DomainResult<AttackTechnique> {
        if self.get_technique(&input.technique_id).await?.is_some() {
            return Err(DomainError::conflict(format!(
                "ATT&CK technique {} already exists",
                input.technique_id
            )));
        }
        for tactic_id in &input.payload.tactic_ids {
            if self.get_tactic(tactic_id).await?.is_none() {
                return Err(DomainError::bad_request(format!(
                    "Unknown ATT&CK tactic: {tactic_id}"
                )));
            }
        }
        let guard = self.inner.lock().await;
        guard
            .conn
            .execute(
                "INSERT INTO attack_technique (technique_id, name, description, url) VALUES (?1, ?2, ?3, ?4)",
                (
                    input.technique_id.clone(),
                    input.payload.name.clone(),
                    input.payload.description.clone(),
                    input.payload.url.clone(),
                ),
            )
            .await
            .map_err(storage_err)?;
        for tactic_id in &input.payload.tactic_ids {
            guard
                .conn
                .execute(
                    "INSERT INTO technique_tactic (technique_id, tactic_id) VALUES (?1, ?2)",
                    (input.technique_id.clone(), tactic_id.clone()),
                )
                .await
                .map_err(storage_err)?;
        }
        for platform in &input.payload.platforms {
            guard
                .conn
                .execute(
                    "INSERT INTO technique_platform (technique_id, platform) VALUES (?1, ?2)",
                    (input.technique_id.clone(), platform.clone()),
                )
                .await
                .map_err(storage_err)?;
        }
        Ok(AttackTechnique {
            technique_id: input.technique_id,
            payload: input.payload,
        })
    }

    pub async fn update_technique(
        &self,
        id: &str,
        payload: TechniquePayload,
    ) -> DomainResult<AttackTechnique> {
        if self.get_technique(id).await?.is_none() {
            return Err(DomainError::not_found(format!("ATT&CK technique {id}")));
        }
        for tactic_id in &payload.tactic_ids {
            if self.get_tactic(tactic_id).await?.is_none() {
                return Err(DomainError::bad_request(format!(
                    "Unknown ATT&CK tactic: {tactic_id}"
                )));
            }
        }
        let guard = self.inner.lock().await;
        guard
            .conn
            .execute(
                "UPDATE attack_technique SET name = ?1, description = ?2, url = ?3 WHERE technique_id = ?4",
                (
                    payload.name.clone(),
                    payload.description.clone(),
                    payload.url.clone(),
                    id.to_string(),
                ),
            )
            .await
            .map_err(storage_err)?;
        guard
            .conn
            .execute(
                "DELETE FROM technique_tactic WHERE technique_id = ?1",
                [id.to_string()],
            )
            .await
            .map_err(storage_err)?;
        guard
            .conn
            .execute(
                "DELETE FROM technique_platform WHERE technique_id = ?1",
                [id.to_string()],
            )
            .await
            .map_err(storage_err)?;
        for tactic_id in &payload.tactic_ids {
            guard
                .conn
                .execute(
                    "INSERT INTO technique_tactic (technique_id, tactic_id) VALUES (?1, ?2)",
                    (id.to_string(), tactic_id.clone()),
                )
                .await
                .map_err(storage_err)?;
        }
        for platform in &payload.platforms {
            guard
                .conn
                .execute(
                    "INSERT INTO technique_platform (technique_id, platform) VALUES (?1, ?2)",
                    (id.to_string(), platform.clone()),
                )
                .await
                .map_err(storage_err)?;
        }
        Ok(AttackTechnique {
            technique_id: id.to_string(),
            payload,
        })
    }

    pub async fn delete_technique(&self, id: &str) -> DomainResult<()> {
        let guard = self.inner.lock().await;
        let mut rows = guard
            .conn
            .query(
                "SELECT 1 FROM diamond_event_technique WHERE technique_id = ?1 LIMIT 1",
                [id.to_string()],
            )
            .await
            .map_err(storage_err)?;
        if rows.next().await.map_err(storage_err)?.is_some() {
            return Err(DomainError::conflict(
                "Cannot delete an ATT&CK technique referenced by Diamond events",
            ));
        }
        let mut frows = guard
            .conn
            .query(
                "SELECT 1 FROM finding WHERE technique_id = ?1 LIMIT 1",
                [id.to_string()],
            )
            .await
            .map_err(storage_err)?;
        if frows.next().await.map_err(storage_err)?.is_some() {
            return Err(DomainError::conflict(
                "Cannot delete an ATT&CK technique referenced by findings",
            ));
        }
        guard
            .conn
            .execute(
                "DELETE FROM technique_tactic WHERE technique_id = ?1",
                [id.to_string()],
            )
            .await
            .map_err(storage_err)?;
        guard
            .conn
            .execute(
                "DELETE FROM technique_platform WHERE technique_id = ?1",
                [id.to_string()],
            )
            .await
            .map_err(storage_err)?;
        let changed = guard
            .conn
            .execute(
                "DELETE FROM attack_technique WHERE technique_id = ?1",
                [id.to_string()],
            )
            .await
            .map_err(storage_err)?;
        if changed == 0 {
            return Err(DomainError::not_found(format!("ATT&CK technique {id}")));
        }
        Ok(())
    }
}

// ---- Diamond ----

impl TursoStore {
    async fn load_event_links(
        conn: &Connection,
        id: i64,
    ) -> DomainResult<(Vec<String>, Vec<i64>)> {
        let mut technique_ids = Vec::new();
        let mut trows = conn
            .query(
                "SELECT technique_id FROM diamond_event_technique WHERE event_id = ?1",
                [id],
            )
            .await
            .map_err(storage_err)?;
        while let Some(r) = trows.next().await.map_err(storage_err)? {
            technique_ids.push(value_text(&r.get_value(0).map_err(storage_err)?)?);
        }
        let mut phase_ids = Vec::new();
        let mut prows = conn
            .query(
                "SELECT phase_id FROM diamond_event_kill_chain WHERE event_id = ?1",
                [id],
            )
            .await
            .map_err(storage_err)?;
        while let Some(r) = prows.next().await.map_err(storage_err)? {
            phase_ids.push(value_i64(&r.get_value(0).map_err(storage_err)?)?);
        }
        Ok((technique_ids, phase_ids))
    }

    pub async fn list_events(&self) -> DomainResult<Vec<DiamondEvent>> {
        let ids: Vec<i64> = {
            let guard = self.inner.lock().await;
            let mut rows = guard
                .conn
                .query("SELECT id FROM diamond_event ORDER BY id", ())
                .await
                .map_err(storage_err)?;
            let mut ids = Vec::new();
            while let Some(row) = rows.next().await.map_err(storage_err)? {
                ids.push(value_i64(&row.get_value(0).map_err(storage_err)?)?);
            }
            ids
        };
        let mut out = Vec::new();
        for id in ids {
            if let Some(e) = self.get_event(id).await? {
                out.push(e);
            }
        }
        Ok(out)
    }

    pub async fn get_event(&self, id: i64) -> DomainResult<Option<DiamondEvent>> {
        let guard = self.inner.lock().await;
        let mut rows = guard
            .conn
            .query(
                "SELECT id, timestamp, adversary, capability, infrastructure, victim, activity, confidence
                 FROM diamond_event WHERE id = ?1",
                [id],
            )
            .await
            .map_err(storage_err)?;
        let Some(row) = rows.next().await.map_err(storage_err)? else {
            return Ok(None);
        };
        let id = value_i64(&row.get_value(0).map_err(storage_err)?)?;
        let confidence = value_opt_f64(&row.get_value(7).map_err(storage_err)?)?.map(|f| f as f32);
        let (attack_technique_ids, kill_chain_phase_ids) =
            Self::load_event_links(&guard.conn, id).await?;
        Ok(Some(DiamondEvent {
            id,
            payload: DiamondEventPayload {
                timestamp: value_text(&row.get_value(1).map_err(storage_err)?)?,
                adversary: value_text(&row.get_value(2).map_err(storage_err)?)?,
                capability: value_text(&row.get_value(3).map_err(storage_err)?)?,
                infrastructure: value_text(&row.get_value(4).map_err(storage_err)?)?,
                victim: value_text(&row.get_value(5).map_err(storage_err)?)?,
                activity: value_text(&row.get_value(6).map_err(storage_err)?)?,
                attack_technique_ids,
                kill_chain_phase_ids,
                confidence,
            },
        }))
    }

    pub async fn create_event(&self, payload: DiamondEventPayload) -> DomainResult<DiamondEvent> {
        self.validate_event_refs(&payload).await?;
        let guard = self.inner.lock().await;
        guard
            .conn
            .execute(
                "INSERT INTO diamond_event (timestamp, adversary, capability, infrastructure, victim, activity, confidence)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                (
                    payload.timestamp.clone(),
                    payload.adversary.clone(),
                    payload.capability.clone(),
                    payload.infrastructure.clone(),
                    payload.victim.clone(),
                    payload.activity.clone(),
                    payload.confidence.map(|c| c as f64),
                ),
            )
            .await
            .map_err(storage_err)?;
        let id = last_insert_id(&guard.conn).await?;
        for tid in &payload.attack_technique_ids {
            guard
                .conn
                .execute(
                    "INSERT INTO diamond_event_technique (event_id, technique_id) VALUES (?1, ?2)",
                    (id, tid.clone()),
                )
                .await
                .map_err(storage_err)?;
        }
        for pid in &payload.kill_chain_phase_ids {
            guard
                .conn
                .execute(
                    "INSERT INTO diamond_event_kill_chain (event_id, phase_id) VALUES (?1, ?2)",
                    (id, *pid),
                )
                .await
                .map_err(storage_err)?;
        }
        Ok(DiamondEvent { id, payload })
    }

    pub async fn update_event(
        &self,
        id: i64,
        payload: DiamondEventPayload,
    ) -> DomainResult<DiamondEvent> {
        if self.get_event(id).await?.is_none() {
            return Err(DomainError::not_found(format!("Diamond event {id}")));
        }
        self.validate_event_refs(&payload).await?;
        let guard = self.inner.lock().await;
        guard
            .conn
            .execute(
                "UPDATE diamond_event SET timestamp=?1, adversary=?2, capability=?3, infrastructure=?4,
                 victim=?5, activity=?6, confidence=?7 WHERE id=?8",
                (
                    payload.timestamp.clone(),
                    payload.adversary.clone(),
                    payload.capability.clone(),
                    payload.infrastructure.clone(),
                    payload.victim.clone(),
                    payload.activity.clone(),
                    payload.confidence.map(|c| c as f64),
                    id,
                ),
            )
            .await
            .map_err(storage_err)?;
        guard
            .conn
            .execute(
                "DELETE FROM diamond_event_technique WHERE event_id = ?1",
                [id],
            )
            .await
            .map_err(storage_err)?;
        guard
            .conn
            .execute(
                "DELETE FROM diamond_event_kill_chain WHERE event_id = ?1",
                [id],
            )
            .await
            .map_err(storage_err)?;
        for tid in &payload.attack_technique_ids {
            guard
                .conn
                .execute(
                    "INSERT INTO diamond_event_technique (event_id, technique_id) VALUES (?1, ?2)",
                    (id, tid.clone()),
                )
                .await
                .map_err(storage_err)?;
        }
        for pid in &payload.kill_chain_phase_ids {
            guard
                .conn
                .execute(
                    "INSERT INTO diamond_event_kill_chain (event_id, phase_id) VALUES (?1, ?2)",
                    (id, *pid),
                )
                .await
                .map_err(storage_err)?;
        }
        Ok(DiamondEvent { id, payload })
    }

    pub async fn delete_event(&self, id: i64) -> DomainResult<()> {
        let guard = self.inner.lock().await;
        let mut frows = guard
            .conn
            .query(
                "SELECT 1 FROM finding WHERE diamond_event_id = ?1 LIMIT 1",
                [id],
            )
            .await
            .map_err(storage_err)?;
        if frows.next().await.map_err(storage_err)?.is_some() {
            return Err(DomainError::conflict(
                "Cannot delete a Diamond event referenced by findings",
            ));
        }
        guard
            .conn
            .execute(
                "DELETE FROM diamond_event_technique WHERE event_id = ?1",
                [id],
            )
            .await
            .map_err(storage_err)?;
        guard
            .conn
            .execute(
                "DELETE FROM diamond_event_kill_chain WHERE event_id = ?1",
                [id],
            )
            .await
            .map_err(storage_err)?;
        let changed = guard
            .conn
            .execute("DELETE FROM diamond_event WHERE id = ?1", [id])
            .await
            .map_err(storage_err)?;
        if changed == 0 {
            return Err(DomainError::not_found(format!("Diamond event {id}")));
        }
        Ok(())
    }

    async fn validate_event_refs(&self, payload: &DiamondEventPayload) -> DomainResult<()> {
        for technique_id in &payload.attack_technique_ids {
            if self.get_technique(technique_id).await?.is_none() {
                return Err(DomainError::bad_request(format!(
                    "Unknown ATT&CK technique: {technique_id}"
                )));
            }
        }
        for phase_id in &payload.kill_chain_phase_ids {
            if self.get_phase(*phase_id).await?.is_none() {
                return Err(DomainError::bad_request(format!(
                    "Unknown Kill Chain phase: {phase_id}"
                )));
            }
        }
        Ok(())
    }
}

// ---- Engagement / vector / ledger ----

impl TursoStore {
    pub async fn create_engagement(&self, input: CreateEngagement) -> DomainResult<Engagement> {
        let created_at = now_rfc3339();
        let roe = input.roe_json.to_string();
        let scope = input.scope_json.to_string();
        let guard = self.inner.lock().await;
        guard
            .conn
            .execute(
                "INSERT INTO engagement (name, engagement_type, status, roe_json, scope_json, created_at)
                 VALUES (?1, ?2, 'open', ?3, ?4, ?5)",
                (
                    input.name.clone(),
                    input.engagement_type.clone(),
                    roe,
                    scope,
                    created_at.clone(),
                ),
            )
            .await
            .map_err(storage_err)?;
        let id = last_insert_id(&guard.conn).await?;
        Ok(Engagement {
            id,
            name: input.name,
            engagement_type: input.engagement_type,
            status: "open".into(),
            roe_json: input.roe_json,
            scope_json: input.scope_json,
            created_at,
            started_at: None,
            ended_at: None,
            focus_vector_id: None,
        })
    }

    pub async fn list_engagements(&self) -> DomainResult<Vec<Engagement>> {
        let ids: Vec<i64> = {
            let guard = self.inner.lock().await;
            let mut rows = guard
                .conn
                .query("SELECT id FROM engagement ORDER BY id", ())
                .await
                .map_err(storage_err)?;
            let mut ids = Vec::new();
            while let Some(row) = rows.next().await.map_err(storage_err)? {
                ids.push(value_i64(&row.get_value(0).map_err(storage_err)?)?);
            }
            ids
        };
        let mut out = Vec::new();
        for id in ids {
            if let Some(e) = self.get_engagement(id).await? {
                out.push(e);
            }
        }
        Ok(out)
    }

    pub async fn get_engagement(&self, id: i64) -> DomainResult<Option<Engagement>> {
        let guard = self.inner.lock().await;
        let mut rows = guard
            .conn
            .query(
                "SELECT id, name, engagement_type, status, roe_json, scope_json, created_at, started_at, ended_at, focus_vector_id
                 FROM engagement WHERE id = ?1",
                [id],
            )
            .await
            .map_err(storage_err)?;
        let Some(row) = rows.next().await.map_err(storage_err)? else {
            return Ok(None);
        };
        let roe_raw = value_text(&row.get_value(4).map_err(storage_err)?)?;
        let scope_raw = value_text(&row.get_value(5).map_err(storage_err)?)?;
        let focus_vector_id = match row.get_value(9).map_err(storage_err)? {
            Value::Null => None,
            v => Some(value_i64(&v)?),
        };
        Ok(Some(Engagement {
            id: value_i64(&row.get_value(0).map_err(storage_err)?)?,
            name: value_text(&row.get_value(1).map_err(storage_err)?)?,
            engagement_type: value_text(&row.get_value(2).map_err(storage_err)?)?,
            status: value_text(&row.get_value(3).map_err(storage_err)?)?,
            roe_json: serde_json::from_str(&roe_raw).unwrap_or(serde_json::json!({})),
            scope_json: serde_json::from_str(&scope_raw).unwrap_or(serde_json::json!({})),
            created_at: value_text(&row.get_value(6).map_err(storage_err)?)?,
            started_at: value_opt_text(&row.get_value(7).map_err(storage_err)?)?,
            ended_at: value_opt_text(&row.get_value(8).map_err(storage_err)?)?,
            focus_vector_id,
        }))
    }

    pub async fn patch_engagement(
        &self,
        id: i64,
        patch: PatchEngagement,
    ) -> DomainResult<Engagement> {
        let mut eng = self
            .get_engagement(id)
            .await?
            .ok_or_else(|| DomainError::not_found(format!("engagement {id}")))?;
        if let Some(name) = patch.name {
            eng.name = name;
        }
        if let Some(status) = patch.status {
            eng.status = status;
        }
        if let Some(roe) = patch.roe_json {
            eng.roe_json = roe;
        }
        if let Some(scope) = patch.scope_json {
            eng.scope_json = scope;
        }
        if let Some(started) = patch.started_at {
            eng.started_at = Some(started);
        }
        if let Some(ended) = patch.ended_at {
            eng.ended_at = Some(ended);
        }
        let guard = self.inner.lock().await;
        guard
            .conn
            .execute(
                "UPDATE engagement SET name=?1, status=?2, roe_json=?3, scope_json=?4, started_at=?5, ended_at=?6 WHERE id=?7",
                (
                    eng.name.clone(),
                    eng.status.clone(),
                    eng.roe_json.to_string(),
                    eng.scope_json.to_string(),
                    eng.started_at.clone(),
                    eng.ended_at.clone(),
                    id,
                ),
            )
            .await
            .map_err(storage_err)?;
        Ok(eng)
    }

    pub async fn create_vector(
        &self,
        engagement_id: i64,
        input: CreateVector,
    ) -> DomainResult<AttackVector> {
        let eng = self
            .get_engagement(engagement_id)
            .await?
            .ok_or_else(|| DomainError::not_found(format!("engagement {engagement_id}")))?;
        let mut shelve_old: Option<i64> = None;
        if let Some(fid) = eng.focus_vector_id {
            let focus = self.get_vector(fid).await?;
            if crate::domain::engagement::focus_is_busy(focus.as_ref()) {
                if !input.supersede_focus {
                    return Err(DomainError::conflict(format!(
                        "focus_vector_busy: engagement {engagement_id} focus_vector_id={fid} is active; set supersede_focus+supersede_reason or finish that vector"
                    )));
                }
                let reason = input.supersede_reason.as_deref().unwrap_or("");
                crate::domain::engagement::validate_focus_reason(reason)?;
                shelve_old = Some(fid);
            }
        }
        let phase0 = input
            .plan
            .first()
            .cloned()
            .ok_or_else(|| DomainError::bad_request("plan must not be empty"))?;
        let plan_json = serde_json::to_string(&input.plan)
            .map_err(|e| DomainError::Storage(e.to_string()))?;
        let created_at = now_rfc3339();
        let guard = self.inner.lock().await;
        guard
            .conn
            .execute("BEGIN", ())
            .await
            .map_err(storage_err)?;
        let result = async {
            guard
                .conn
                .execute(
                    "INSERT INTO attack_vector (engagement_id, name, objective, status, current_phase_index, plan_json, created_at)
                     VALUES (?1, ?2, ?3, 'active', 0, ?4, ?5)",
                    (
                        engagement_id,
                        input.name.clone(),
                        input.objective.clone(),
                        plan_json,
                        created_at.clone(),
                    ),
                )
                .await
                .map_err(storage_err)?;
            let id = last_insert_id(&guard.conn).await?;
            guard
                .conn
                .execute(
                    "INSERT INTO vector_approach (vector_id, parent_approach_id, phase, name, status, reason, created_at)
                     VALUES (?1, NULL, ?2, 'main', 'active', NULL, ?3)",
                    (id, phase0, created_at.clone()),
                )
                .await
                .map_err(storage_err)?;
            let approach_id = last_insert_id(&guard.conn).await?;
            guard
                .conn
                .execute(
                    "UPDATE attack_vector SET active_approach_id = ?1 WHERE id = ?2",
                    (approach_id, id),
                )
                .await
                .map_err(storage_err)?;
            // Set engagement focus to this vector; shelve previous active focus if superseding.
            if let Some(old_fid) = shelve_old {
                guard
                    .conn
                    .execute(
                        "UPDATE attack_vector SET status = 'shelved' WHERE id = ?1 AND status = 'active'",
                        [old_fid],
                    )
                    .await
                    .map_err(storage_err)?;
            }
            guard
                .conn
                .execute(
                    "UPDATE engagement SET focus_vector_id = ?1 WHERE id = ?2",
                    (id, engagement_id),
                )
                .await
                .map_err(storage_err)?;
            Ok::<_, DomainError>(AttackVector {
                id,
                engagement_id,
                name: input.name.clone(),
                objective: input.objective.clone(),
                status: "active".into(),
                current_phase_index: 0,
                plan: input.plan.clone(),
                created_at: created_at.clone(),
                active_approach_id: Some(approach_id),
                is_focus: Some(true),
            })
        }
        .await;
        match result {
            Ok(v) => {
                guard
                    .conn
                    .execute("COMMIT", ())
                    .await
                    .map_err(storage_err)?;
                Ok(v)
            }
            Err(e) => {
                let _ = guard.conn.execute("ROLLBACK", ()).await;
                Err(e)
            }
        }
    }

    pub async fn list_vectors(&self, engagement_id: i64) -> DomainResult<Vec<AttackVector>> {
        let ids: Vec<i64> = {
            let guard = self.inner.lock().await;
            let mut rows = guard
                .conn
                .query(
                    "SELECT id FROM attack_vector WHERE engagement_id = ?1 ORDER BY id",
                    [engagement_id],
                )
                .await
                .map_err(storage_err)?;
            let mut ids = Vec::new();
            while let Some(row) = rows.next().await.map_err(storage_err)? {
                ids.push(value_i64(&row.get_value(0).map_err(storage_err)?)?);
            }
            ids
        };
        let mut out = Vec::new();
        for id in ids {
            if let Some(v) = self.get_vector(id).await? {
                out.push(v);
            }
        }
        Ok(out)
    }

    pub async fn get_vector(&self, id: i64) -> DomainResult<Option<AttackVector>> {
        let guard = self.inner.lock().await;
        let mut rows = guard
            .conn
            .query(
                "SELECT id, engagement_id, name, objective, status, current_phase_index, plan_json, created_at, active_approach_id
                 FROM attack_vector WHERE id = ?1",
                [id],
            )
            .await
            .map_err(storage_err)?;
        let Some(row) = rows.next().await.map_err(storage_err)? else {
            return Ok(None);
        };
        let plan_raw = value_text(&row.get_value(6).map_err(storage_err)?)?;
        let plan: Vec<String> =
            serde_json::from_str(&plan_raw).map_err(|e| DomainError::Storage(e.to_string()))?;
        let active_approach_id = match row.get_value(8).map_err(storage_err)? {
            Value::Null => None,
            v => Some(value_i64(&v)?),
        };
        Ok(Some(AttackVector {
            id: value_i64(&row.get_value(0).map_err(storage_err)?)?,
            engagement_id: value_i64(&row.get_value(1).map_err(storage_err)?)?,
            name: value_text(&row.get_value(2).map_err(storage_err)?)?,
            objective: value_text(&row.get_value(3).map_err(storage_err)?)?,
            status: value_text(&row.get_value(4).map_err(storage_err)?)?,
            current_phase_index: value_i64(&row.get_value(5).map_err(storage_err)?)?,
            plan,
            created_at: value_text(&row.get_value(7).map_err(storage_err)?)?,
            active_approach_id,
            is_focus: None,
        }))
    }

    /// Set engagement focus; shelve previous active focus; activate target if shelved/completed.
    pub async fn set_engagement_focus(
        &self,
        engagement_id: i64,
        vector_id: i64,
        reason: &str,
    ) -> DomainResult<Engagement> {
        crate::domain::engagement::validate_focus_reason(reason)?;
        let eng = self
            .get_engagement(engagement_id)
            .await?
            .ok_or_else(|| DomainError::not_found(format!("engagement {engagement_id}")))?;
        let target = self
            .get_vector(vector_id)
            .await?
            .ok_or_else(|| DomainError::not_found(format!("vector {vector_id}")))?;
        if target.engagement_id != engagement_id {
            return Err(DomainError::bad_request(
                "vector does not belong to engagement",
            ));
        }
        let old_focus = eng.focus_vector_id;
        let created_at = now_rfc3339();
        let guard = self.inner.lock().await;
        guard
            .conn
            .execute("BEGIN", ())
            .await
            .map_err(storage_err)?;
        let result = async {
            if let Some(old_id) = old_focus {
                if old_id != vector_id {
                    guard
                        .conn
                        .execute(
                            "UPDATE attack_vector SET status = 'shelved' WHERE id = ?1 AND status = 'active'",
                            [old_id],
                        )
                        .await
                        .map_err(storage_err)?;
                    // Best-effort ledger note on shelved vector (phase of that vector).
                    let phase = {
                        let mut rows = guard
                            .conn
                            .query(
                                "SELECT plan_json, current_phase_index, active_approach_id FROM attack_vector WHERE id = ?1",
                                [old_id],
                            )
                            .await
                            .map_err(storage_err)?;
                        if let Some(row) = rows.next().await.map_err(storage_err)? {
                            let plan_raw = value_text(&row.get_value(0).map_err(storage_err)?)?;
                            let plan: Vec<String> = serde_json::from_str(&plan_raw)
                                .unwrap_or_default();
                            let idx = value_i64(&row.get_value(1).map_err(storage_err)?)?;
                            let approach_id = match row.get_value(2).map_err(storage_err)? {
                                Value::Null => None,
                                v => Some(value_i64(&v)?),
                            };
                            let phase = plan
                                .get(idx as usize)
                                .cloned()
                                .unwrap_or_else(|| "unknown".into());
                            Some((phase, approach_id))
                        } else {
                            None
                        }
                    };
                    if let Some((phase, approach_id)) = phase {
                        let summary = format!("shelved: {reason}");
                        let body = serde_json::json!({ "reason": reason, "kind": "focus_supersede" })
                            .to_string();
                        guard
                            .conn
                            .execute(
                                "INSERT INTO ledger_entry (engagement_id, vector_id, phase, kind, summary, body_json, created_at, approach_id)
                                 VALUES (?1, ?2, ?3, 'action', ?4, ?5, ?6, ?7)",
                                (
                                    engagement_id,
                                    old_id,
                                    phase,
                                    summary,
                                    body,
                                    created_at.clone(),
                                    approach_id,
                                ),
                            )
                            .await
                            .map_err(storage_err)?;
                    }
                }
            }
            // Unshelve / activate target (even if completed → reopen as active for continued work).
            guard
                .conn
                .execute(
                    "UPDATE attack_vector SET status = 'active' WHERE id = ?1",
                    [vector_id],
                )
                .await
                .map_err(storage_err)?;
            guard
                .conn
                .execute(
                    "UPDATE engagement SET focus_vector_id = ?1 WHERE id = ?2",
                    (vector_id, engagement_id),
                )
                .await
                .map_err(storage_err)?;
            Ok::<_, DomainError>(())
        }
        .await;
        match result {
            Ok(()) => {
                guard
                    .conn
                    .execute("COMMIT", ())
                    .await
                    .map_err(storage_err)?;
            }
            Err(e) => {
                let _ = guard.conn.execute("ROLLBACK", ()).await;
                return Err(e);
            }
        }
        drop(guard);
        self.get_engagement(engagement_id)
            .await?
            .ok_or_else(|| DomainError::not_found(format!("engagement {engagement_id}")))
    }

    pub async fn set_vector_phase_index(&self, id: i64, index: i64) -> DomainResult<AttackVector> {
        let guard = self.inner.lock().await;
        let changed = guard
            .conn
            .execute(
                "UPDATE attack_vector SET current_phase_index = ?1 WHERE id = ?2",
                (index, id),
            )
            .await
            .map_err(storage_err)?;
        if changed == 0 {
            return Err(DomainError::not_found(format!("vector {id}")));
        }
        drop(guard);
        self.get_vector(id)
            .await?
            .ok_or_else(|| DomainError::not_found(format!("vector {id}")))
    }

    pub async fn set_vector_status(&self, id: i64, status: &str) -> DomainResult<()> {
        let guard = self.inner.lock().await;
        let changed = guard
            .conn
            .execute(
                "UPDATE attack_vector SET status = ?1 WHERE id = ?2",
                (status.to_string(), id),
            )
            .await
            .map_err(storage_err)?;
        if changed == 0 {
            return Err(DomainError::not_found(format!("vector {id}")));
        }
        Ok(())
    }

    pub async fn append_entry(
        &self,
        engagement_id: i64,
        vector_id: i64,
        phase: &str,
        kind: &str,
        summary: &str,
        body_json: &serde_json::Value,
        idempotency_key: Option<&str>,
        approach_id: Option<i64>,
    ) -> DomainResult<LedgerEntry> {
        let created_at = now_rfc3339();
        let body = body_json.to_string();
        let guard = self.inner.lock().await;
        if let Some(key) = idempotency_key {
            if let Some(existing) =
                find_by_idempotency_locked(&guard.conn, vector_id, key).await?
            {
                return Ok(existing);
            }
        }
        let insert = guard
            .conn
            .execute(
                "INSERT INTO ledger_entry (engagement_id, vector_id, phase, kind, summary, body_json, created_at, idempotency_key, approach_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                (
                    engagement_id,
                    vector_id,
                    phase.to_string(),
                    kind.to_string(),
                    summary.to_string(),
                    body,
                    created_at.clone(),
                    idempotency_key.map(|s| s.to_string()),
                    approach_id,
                ),
            )
            .await;
        match insert {
            Ok(_) => {
                let id = last_insert_id(&guard.conn).await?;
                Ok(LedgerEntry {
                    id,
                    engagement_id,
                    vector_id,
                    phase: phase.to_string(),
                    kind: kind.to_string(),
                    summary: summary.to_string(),
                    body_json: body_json.clone(),
                    created_at,
                    idempotency_key: idempotency_key.map(|s| s.to_string()),
                    approach_id,
                })
            }
            Err(e) => {
                let msg = e.to_string();
                if let Some(key) = idempotency_key {
                    if msg.to_lowercase().contains("unique") {
                        if let Some(existing) =
                            find_by_idempotency_locked(&guard.conn, vector_id, key).await?
                        {
                            return Ok(existing);
                        }
                    }
                }
                Err(storage_err(e))
            }
        }
    }

    pub async fn append_action(
        &self,
        engagement_id: i64,
        vector_id: i64,
        phase: &str,
        approach_id: Option<i64>,
        input: AppendAction,
    ) -> DomainResult<LedgerEntry> {
        self.append_entry(
            engagement_id,
            vector_id,
            phase,
            LedgerKind::Action.as_str(),
            &input.summary,
            &input.body_json,
            input.idempotency_key.as_deref(),
            approach_id,
        )
        .await
    }

    pub async fn append_finding(
        &self,
        engagement_id: i64,
        vector_id: i64,
        phase: &str,
        approach_id: Option<i64>,
        input: AppendFinding,
    ) -> DomainResult<(LedgerEntry, Finding)> {
        let mut body = input.body_json.clone();
        if let Some(obj) = body.as_object_mut() {
            obj.insert("title".into(), serde_json::json!(input.title));
            obj.insert("severity".into(), serde_json::json!(input.severity));
        }
        let entry = self
            .append_entry(
                engagement_id,
                vector_id,
                phase,
                LedgerKind::Finding.as_str(),
                &input.summary,
                &body,
                input.idempotency_key.as_deref(),
                approach_id,
            )
            .await?;

        // If idempotent replay, try load existing finding
        {
            let guard = self.inner.lock().await;
            let mut rows = guard
                .conn
                .query(
                    &format!(
                        "SELECT {FINDING_COLS} FROM finding WHERE ledger_entry_id = ?1"
                    ),
                    [entry.id],
                )
                .await
                .map_err(storage_err)?;
            if let Some(row) = rows.next().await.map_err(storage_err)? {
                return Ok((entry, finding_from_row(&row)?));
            }
            let entry_id = entry.id;
            let remediation = input.remediation.clone();
            let kind = input.kind.clone();
            let status = input.status.clone();
            guard
                .conn
                .execute(
                    "INSERT INTO finding (ledger_entry_id, severity, title, technique_id, kill_chain_phase_id, diamond_event_id, remediation, host_id, port_id, kind, status, cve_id, cwe_id, component)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                    (
                        entry_id,
                        input.severity.clone(),
                        input.title.clone(),
                        input.technique_id.clone(),
                        input.kill_chain_phase_id,
                        input.diamond_event_id,
                        remediation.clone(),
                        input.host_id,
                        input.port_id,
                        kind.clone(),
                        status.clone(),
                        input.cve_id.clone(),
                        input.cwe_id.clone(),
                        input.component.clone(),
                    ),
                )
                .await
                .map_err(storage_err)?;
            let fid = last_insert_id(&guard.conn).await?;
            Ok((
                entry,
                Finding {
                    id: fid,
                    ledger_entry_id: entry_id,
                    severity: input.severity,
                    title: input.title,
                    technique_id: input.technique_id,
                    kill_chain_phase_id: input.kill_chain_phase_id,
                    diamond_event_id: input.diamond_event_id,
                    remediation,
                    host_id: input.host_id,
                    port_id: input.port_id,
                    kind,
                    status,
                    cve_id: input.cve_id,
                    cwe_id: input.cwe_id,
                    component: input.component,
                    fix_note: None,
                    verified_at: None,
                },
            ))
        }
    }

    pub async fn get_finding(&self, finding_id: i64) -> DomainResult<Option<Finding>> {
        let guard = self.inner.lock().await;
        let mut rows = guard
            .conn
            .query(
                &format!("SELECT {FINDING_COLS} FROM finding WHERE id = ?1"),
                [finding_id],
            )
            .await
            .map_err(storage_err)?;
        match rows.next().await.map_err(storage_err)? {
            Some(row) => Ok(Some(finding_from_row(&row)?)),
            None => Ok(None),
        }
    }

    pub async fn update_finding_remediation(
        &self,
        finding_id: i64,
        remediation: Option<String>,
    ) -> DomainResult<Finding> {
        {
            let guard = self.inner.lock().await;
            let n = guard
                .conn
                .execute(
                    "UPDATE finding SET remediation = ?1 WHERE id = ?2",
                    (remediation, finding_id),
                )
                .await
                .map_err(storage_err)?;
            if n == 0 {
                return Err(DomainError::not_found(format!("finding {finding_id}")));
            }
        }
        self.get_finding(finding_id)
            .await?
            .ok_or_else(|| DomainError::not_found(format!("finding {finding_id}")))
    }

    pub async fn list_ledger(&self, vector_id: i64, limit: i64) -> DomainResult<Vec<LedgerEntry>> {
        let guard = self.inner.lock().await;
        let mut rows = guard
            .conn
            .query(
                "SELECT id, engagement_id, vector_id, phase, kind, summary, body_json, created_at, idempotency_key, approach_id
                 FROM ledger_entry WHERE vector_id = ?1 ORDER BY id DESC LIMIT ?2",
                (vector_id, limit),
            )
            .await
            .map_err(storage_err)?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().await.map_err(storage_err)? {
            let body_raw = value_text(&row.get_value(6).map_err(storage_err)?)?;
            let approach_id = match row.get_value(9).map_err(storage_err)? {
                Value::Null => None,
                v => Some(value_i64(&v)?),
            };
            out.push(LedgerEntry {
                id: value_i64(&row.get_value(0).map_err(storage_err)?)?,
                engagement_id: value_i64(&row.get_value(1).map_err(storage_err)?)?,
                vector_id: value_i64(&row.get_value(2).map_err(storage_err)?)?,
                phase: value_text(&row.get_value(3).map_err(storage_err)?)?,
                kind: value_text(&row.get_value(4).map_err(storage_err)?)?,
                summary: value_text(&row.get_value(5).map_err(storage_err)?)?,
                body_json: serde_json::from_str(&body_raw).unwrap_or(serde_json::json!({})),
                created_at: value_text(&row.get_value(7).map_err(storage_err)?)?,
                idempotency_key: value_opt_text(&row.get_value(8).map_err(storage_err)?)?,
                approach_id,
            });
        }
        Ok(out)
    }

    pub async fn count_evidence_in_phase(
        &self,
        vector_id: i64,
        phase: &str,
        approach_id: Option<i64>,
    ) -> DomainResult<i64> {
        let guard = self.inner.lock().await;
        let mut rows = if let Some(aid) = approach_id {
            guard
                .conn
                .query(
                    "SELECT COUNT(*) FROM ledger_entry
                     WHERE vector_id = ?1 AND phase = ?2 AND approach_id = ?3
                       AND kind IN ('action', 'finding')",
                    (vector_id, phase.to_string(), aid),
                )
                .await
                .map_err(storage_err)?
        } else {
            guard
                .conn
                .query(
                    "SELECT COUNT(*) FROM ledger_entry
                     WHERE vector_id = ?1 AND phase = ?2 AND kind IN ('action', 'finding')",
                    (vector_id, phase.to_string()),
                )
                .await
                .map_err(storage_err)?
        };
        let row = rows
            .next()
            .await
            .map_err(storage_err)?
            .ok_or_else(|| DomainError::Storage("count returned no row".into()))?;
        value_i64(&row.get_value(0).map_err(storage_err)?)
    }

    pub async fn ping(&self) -> DomainResult<()> {
        let guard = self.inner.lock().await;
        let mut rows = guard
            .conn
            .query("SELECT 1", ())
            .await
            .map_err(storage_err)?;
        let _ = rows.next().await.map_err(storage_err)?;
        Ok(())
    }

    pub async fn get_approach(&self, id: i64) -> DomainResult<Option<VectorApproach>> {
        let guard = self.inner.lock().await;
        let mut rows = guard
            .conn
            .query(
                "SELECT id, vector_id, parent_approach_id, phase, name, status, reason, created_at
                 FROM vector_approach WHERE id = ?1",
                [id],
            )
            .await
            .map_err(storage_err)?;
        let Some(row) = rows.next().await.map_err(storage_err)? else {
            return Ok(None);
        };
        Ok(Some(row_to_approach(&row)?))
    }

    pub async fn list_approaches_with_stats(
        &self,
        vector_id: i64,
    ) -> DomainResult<Vec<VectorApproach>> {
        let guard = self.inner.lock().await;
        let mut rows = guard
            .conn
            .query(
                "SELECT a.id, a.vector_id, a.parent_approach_id, a.phase, a.name, a.status, a.reason, a.created_at,
                        COALESCE(c.cnt, 0) AS entry_count,
                        c.last_summary
                 FROM vector_approach a
                 LEFT JOIN (
                    SELECT approach_id,
                           COUNT(*) AS cnt,
                           (SELECT e2.summary FROM ledger_entry e2
                            WHERE e2.approach_id = ledger_entry.approach_id
                            ORDER BY e2.id DESC LIMIT 1) AS last_summary
                    FROM ledger_entry
                    WHERE vector_id = ?1 AND approach_id IS NOT NULL
                    GROUP BY approach_id
                 ) c ON c.approach_id = a.id
                 WHERE a.vector_id = ?1
                 ORDER BY a.id",
                [vector_id],
            )
            .await
            .map_err(storage_err)?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().await.map_err(storage_err)? {
            let mut a = row_to_approach(&row)?;
            a.entry_count = Some(value_i64(&row.get_value(8).map_err(storage_err)?)?);
            a.last_summary = value_opt_text(&row.get_value(9).map_err(storage_err)?)?;
            out.push(a);
        }
        Ok(out)
    }

    pub async fn fork_approach(
        &self,
        vector_id: i64,
        parent_id: i64,
        phase: &str,
        name: &str,
        parent_reason: Option<&str>,
        mark_parent_dead_end: bool,
    ) -> DomainResult<VectorApproach> {
        let created_at = now_rfc3339();
        let guard = self.inner.lock().await;
        guard
            .conn
            .execute("BEGIN", ())
            .await
            .map_err(storage_err)?;
        let result = async {
            if mark_parent_dead_end {
                guard
                    .conn
                    .execute(
                        "UPDATE vector_approach SET status = 'dead_end', reason = ?1 WHERE id = ?2",
                        (
                            parent_reason.unwrap_or("forked").to_string(),
                            parent_id,
                        ),
                    )
                    .await
                    .map_err(storage_err)?;
            } else {
                guard
                    .conn
                    .execute(
                        "UPDATE vector_approach SET status = 'superseded' WHERE id = ?1 AND status = 'active'",
                        [parent_id],
                    )
                    .await
                    .map_err(storage_err)?;
            }
            // Demote any other still-active approaches on this vector.
            guard
                .conn
                .execute(
                    "UPDATE vector_approach SET status = 'superseded'
                     WHERE vector_id = ?1 AND status = 'active' AND id != ?2",
                    (vector_id, parent_id),
                )
                .await
                .map_err(storage_err)?;
            guard
                .conn
                .execute(
                    "INSERT INTO vector_approach (vector_id, parent_approach_id, phase, name, status, reason, created_at)
                     VALUES (?1, ?2, ?3, ?4, 'active', NULL, ?5)",
                    (
                        vector_id,
                        parent_id,
                        phase.to_string(),
                        name.to_string(),
                        created_at.clone(),
                    ),
                )
                .await
                .map_err(storage_err)?;
            let id = last_insert_id(&guard.conn).await?;
            guard
                .conn
                .execute(
                    "UPDATE attack_vector SET active_approach_id = ?1 WHERE id = ?2",
                    (id, vector_id),
                )
                .await
                .map_err(storage_err)?;
            Ok::<_, DomainError>(VectorApproach {
                id,
                vector_id,
                parent_approach_id: Some(parent_id),
                phase: phase.to_string(),
                name: name.to_string(),
                status: ApproachStatus::Active.as_str().into(),
                reason: None,
                created_at,
                entry_count: Some(0),
                last_summary: None,
            })
        }
        .await;
        match result {
            Ok(a) => {
                guard
                    .conn
                    .execute("COMMIT", ())
                    .await
                    .map_err(storage_err)?;
                Ok(a)
            }
            Err(e) => {
                let _ = guard.conn.execute("ROLLBACK", ()).await;
                Err(e)
            }
        }
    }

    pub async fn mark_approach_dead_end(
        &self,
        approach_id: i64,
        reason: &str,
    ) -> DomainResult<VectorApproach> {
        let guard = self.inner.lock().await;
        let changed = guard
            .conn
            .execute(
                "UPDATE vector_approach SET status = 'dead_end', reason = ?1 WHERE id = ?2",
                (reason.to_string(), approach_id),
            )
            .await
            .map_err(storage_err)?;
        if changed == 0 {
            return Err(DomainError::not_found(format!("approach {approach_id}")));
        }
        drop(guard);
        self.get_approach(approach_id)
            .await?
            .ok_or_else(|| DomainError::not_found(format!("approach {approach_id}")))
    }

    pub async fn activate_approach(
        &self,
        vector_id: i64,
        approach_id: i64,
    ) -> DomainResult<VectorApproach> {
        let guard = self.inner.lock().await;
        guard
            .conn
            .execute("BEGIN", ())
            .await
            .map_err(storage_err)?;
        let result = async {
            guard
                .conn
                .execute(
                    "UPDATE vector_approach SET status = 'superseded'
                     WHERE vector_id = ?1 AND status = 'active' AND id != ?2",
                    (vector_id, approach_id),
                )
                .await
                .map_err(storage_err)?;
            let n = guard
                .conn
                .execute(
                    "UPDATE vector_approach SET status = 'active' WHERE id = ?1 AND vector_id = ?2",
                    (approach_id, vector_id),
                )
                .await
                .map_err(storage_err)?;
            if n == 0 {
                return Err(DomainError::not_found(format!("approach {approach_id}")));
            }
            guard
                .conn
                .execute(
                    "UPDATE attack_vector SET active_approach_id = ?1 WHERE id = ?2",
                    (approach_id, vector_id),
                )
                .await
                .map_err(storage_err)?;
            Ok::<_, DomainError>(())
        }
        .await;
        match result {
            Ok(()) => {
                guard
                    .conn
                    .execute("COMMIT", ())
                    .await
                    .map_err(storage_err)?;
                drop(guard);
                self.get_approach(approach_id)
                    .await?
                    .ok_or_else(|| DomainError::not_found(format!("approach {approach_id}")))
            }
            Err(e) => {
                let _ = guard.conn.execute("ROLLBACK", ()).await;
                Err(e)
            }
        }
    }

    /// Ledger phase_transition + phase index + approach reuse in one mutex/txn.
    pub async fn advance_vector_atomic(
        &self,
        engagement_id: i64,
        vector_id: i64,
        expected_phase_index: i64,
        from_phase: &str,
        summary: &str,
        body_json: &serde_json::Value,
        approach_id: Option<i64>,
        new_index: i64,
        next_phase: Option<&str>,
        complete: bool,
    ) -> DomainResult<AttackVector> {
        // Serialize under process mutex (Turso local). Avoid BEGIN/COMMIT — some
        // paths already auto-commit and nested txn fails with "no transaction".
        let created_at = now_rfc3339();
        let body = body_json.to_string();
        let guard = self.inner.lock().await;
        let mut rows = guard
            .conn
            .query(
                "SELECT current_phase_index, status FROM attack_vector WHERE id = ?1",
                [vector_id],
            )
            .await
            .map_err(storage_err)?;
        let Some(row) = rows.next().await.map_err(storage_err)? else {
            return Err(DomainError::not_found(format!("vector {vector_id}")));
        };
        let cur_idx = value_i64(&row.get_value(0).map_err(storage_err)?)?;
        let status = value_text(&row.get_value(1).map_err(storage_err)?)?;
        if status != "active" || cur_idx != expected_phase_index {
            return Err(DomainError::conflict(
                "concurrent or duplicate advance; re-read orientation",
            ));
        }
        drop(rows);
        guard
            .conn
            .execute(
                "INSERT INTO ledger_entry (engagement_id, vector_id, phase, kind, summary, body_json, created_at, idempotency_key, approach_id)
                 VALUES (?1, ?2, ?3, 'phase_transition', ?4, ?5, ?6, NULL, ?7)",
                (
                    engagement_id,
                    vector_id,
                    from_phase.to_string(),
                    summary.to_string(),
                    body,
                    created_at.clone(),
                    approach_id,
                ),
            )
            .await
            .map_err(storage_err)?;
        guard
            .conn
            .execute(
                "UPDATE attack_vector SET current_phase_index = ?1 WHERE id = ?2",
                (new_index, vector_id),
            )
            .await
            .map_err(storage_err)?;
        if complete {
            guard
                .conn
                .execute(
                    "UPDATE attack_vector SET status = 'completed' WHERE id = ?1",
                    [vector_id],
                )
                .await
                .map_err(storage_err)?;
        } else if let Some(phase) = next_phase {
            guard
                .conn
                .execute(
                    "UPDATE vector_approach SET status = 'superseded'
                     WHERE vector_id = ?1 AND status = 'active'",
                    [vector_id],
                )
                .await
                .map_err(storage_err)?;
            let mut arows = guard
                .conn
                .query(
                    "SELECT id FROM vector_approach
                     WHERE vector_id = ?1 AND phase = ?2 AND name = 'main'
                     ORDER BY id ASC LIMIT 1",
                    (vector_id, phase.to_string()),
                )
                .await
                .map_err(storage_err)?;
            let aid = if let Some(arow) = arows.next().await.map_err(storage_err)? {
                let existing = value_i64(&arow.get_value(0).map_err(storage_err)?)?;
                guard
                    .conn
                    .execute(
                        "UPDATE vector_approach SET status = 'active', parent_approach_id = ?1 WHERE id = ?2",
                        (approach_id, existing),
                    )
                    .await
                    .map_err(storage_err)?;
                existing
            } else {
                guard
                    .conn
                    .execute(
                        "INSERT INTO vector_approach (vector_id, parent_approach_id, phase, name, status, reason, created_at)
                         VALUES (?1, ?2, ?3, 'main', 'active', NULL, ?4)",
                        (
                            vector_id,
                            approach_id,
                            phase.to_string(),
                            created_at.clone(),
                        ),
                    )
                    .await
                    .map_err(storage_err)?;
                last_insert_id(&guard.conn).await?
            };
            drop(arows);
            guard
                .conn
                .execute(
                    "UPDATE attack_vector SET active_approach_id = ?1 WHERE id = ?2",
                    (aid, vector_id),
                )
                .await
                .map_err(storage_err)?;
        }
        drop(guard);
        self.get_vector(vector_id)
            .await?
            .ok_or_else(|| DomainError::not_found(format!("vector {vector_id}")))
    }

    pub async fn list_findings_for_vector(&self, vector_id: i64) -> DomainResult<Vec<Finding>> {
        self.list_findings_filtered(None, Some(vector_id), &FindingListFilter::default())
            .await
    }

    pub async fn list_findings_filtered(
        &self,
        engagement_id: Option<i64>,
        vector_id: Option<i64>,
        filter: &FindingListFilter,
    ) -> DomainResult<Vec<Finding>> {
        let guard = self.inner.lock().await;
        let mut sql = String::from(
            "SELECT f.id, f.ledger_entry_id, f.severity, f.title, f.technique_id, f.kill_chain_phase_id, f.diamond_event_id, f.remediation, f.host_id, f.port_id, f.kind, f.status, f.cve_id, f.cwe_id, f.component, f.fix_note, f.verified_at
             FROM finding f
             JOIN ledger_entry e ON e.id = f.ledger_entry_id
             WHERE 1=1",
        );
        let mut args: Vec<Value> = Vec::new();
        let mut idx = 1i32;
        if let Some(eid) = engagement_id {
            sql.push_str(&format!(" AND e.engagement_id = ?{idx}"));
            args.push(Value::Integer(eid));
            idx += 1;
        }
        if let Some(vid) = vector_id {
            sql.push_str(&format!(" AND e.vector_id = ?{idx}"));
            args.push(Value::Integer(vid));
            idx += 1;
        }
        if let Some(ref st) = filter.status {
            sql.push_str(&format!(" AND f.status = ?{idx}"));
            args.push(Value::Text(st.clone()));
            idx += 1;
        }
        if let Some(ref k) = filter.kind {
            sql.push_str(&format!(" AND f.kind = ?{idx}"));
            args.push(Value::Text(k.clone()));
            idx += 1;
        }
        if let Some(hid) = filter.host_id {
            sql.push_str(&format!(" AND f.host_id = ?{idx}"));
            args.push(Value::Integer(hid));
            let _ = idx;
        }
        sql.push_str(" ORDER BY f.id");
        let mut rows = guard
            .conn
            .query(&sql, args)
            .await
            .map_err(storage_err)?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().await.map_err(storage_err)? {
            out.push(finding_from_row(&row)?);
        }
        Ok(out)
    }

    pub async fn patch_finding_issue(
        &self,
        finding_id: i64,
        patch: PatchFindingIssue,
        auto_verified_at: Option<String>,
    ) -> DomainResult<Finding> {
        let cur = self
            .get_finding(finding_id)
            .await?
            .ok_or_else(|| DomainError::not_found(format!("finding {finding_id}")))?;
        let kind = patch.kind.unwrap_or(cur.kind);
        let status = patch.status.unwrap_or(cur.status.clone());
        let cve_id = match patch.cve_id {
            Some(v) => v,
            None => cur.cve_id,
        };
        let cwe_id = match patch.cwe_id {
            Some(v) => v,
            None => cur.cwe_id,
        };
        let component = match patch.component {
            Some(v) => v,
            None => cur.component,
        };
        let fix_note = match patch.fix_note {
            Some(v) => v,
            None => cur.fix_note,
        };
        let mut verified_at = match patch.verified_at {
            Some(v) => v,
            None => cur.verified_at,
        };
        if verified_at.is_none()
            && auto_verified_at.is_some()
            && (status == "remediated" || status == "accepted")
            && cur.status == "open"
        {
            verified_at = auto_verified_at;
        }
        {
            let guard = self.inner.lock().await;
            guard
                .conn
                .execute(
                    "UPDATE finding SET kind=?1, status=?2, cve_id=?3, cwe_id=?4, component=?5, fix_note=?6, verified_at=?7 WHERE id=?8",
                    (
                        kind,
                        status,
                        cve_id,
                        cwe_id,
                        component,
                        fix_note,
                        verified_at,
                        finding_id,
                    ),
                )
                .await
                .map_err(storage_err)?;
        }
        self.get_finding(finding_id)
            .await?
            .ok_or_else(|| DomainError::not_found(format!("finding {finding_id}")))
    }

    /// Findings for SOC handoff; `status_filter` None = open with remediation (legacy).
    pub async fn list_soc_handoff_findings(
        &self,
        vector_id: i64,
        status_filter: Option<&str>,
        kind_filter: Option<&str>,
    ) -> DomainResult<Vec<crate::domain::remediation::SocHandoffFinding>> {
        let guard = self.inner.lock().await;
        let mut sql = String::from(
            "SELECT f.id, f.title, f.severity, f.technique_id, f.remediation, f.kind, f.status, f.cve_id, f.host_id, f.port_id, e.body_json
             FROM finding f
             JOIN ledger_entry e ON e.id = f.ledger_entry_id
             WHERE e.vector_id = ?1",
        );
        let mut args: Vec<Value> = vec![Value::Integer(vector_id)];
        let mut idx = 2i32;
        match status_filter {
            None | Some("open") => {
                sql.push_str(" AND f.status = 'open' AND f.remediation IS NOT NULL AND trim(f.remediation) != ''");
            }
            Some("all") => {}
            Some(st) => {
                sql.push_str(&format!(" AND f.status = ?{idx}"));
                args.push(Value::Text(st.to_string()));
                idx += 1;
            }
        }
        if let Some(k) = kind_filter {
            sql.push_str(&format!(" AND f.kind = ?{idx}"));
            args.push(Value::Text(k.to_string()));
            let _ = idx;
        }
        sql.push_str(" ORDER BY f.id");
        let mut rows = guard.conn.query(&sql, args).await.map_err(storage_err)?;
        let mut pending = Vec::new();
        while let Some(row) = rows.next().await.map_err(storage_err)? {
            let body_raw =
                value_text(&row.get_value(10).map_err(storage_err)?).unwrap_or_else(|_| "{}".into());
            let body_json: serde_json::Value =
                serde_json::from_str(&body_raw).unwrap_or(serde_json::json!({}));
            pending.push((
                value_i64(&row.get_value(0).map_err(storage_err)?)?,
                value_text(&row.get_value(1).map_err(storage_err)?)?,
                value_text(&row.get_value(2).map_err(storage_err)?)?,
                value_opt_text(&row.get_value(3).map_err(storage_err)?)?,
                value_text(&row.get_value(4).map_err(storage_err)?).unwrap_or_default(),
                value_text(&row.get_value(5).map_err(storage_err)?)?,
                value_text(&row.get_value(6).map_err(storage_err)?)?,
                value_opt_text(&row.get_value(7).map_err(storage_err)?)?,
                match row.get_value(8).map_err(storage_err)? {
                    Value::Null => None,
                    v => Some(value_i64(&v)?),
                },
                match row.get_value(9).map_err(storage_err)? {
                    Value::Null => None,
                    v => Some(value_i64(&v)?),
                },
                crate::domain::ledger::evidence_refs_from_body(&body_json),
            ));
        }
        drop(rows);
        let mut out = Vec::with_capacity(pending.len());
        for (
            finding_id,
            title,
            severity,
            technique_id,
            remediation,
            kind,
            status,
            cve_id,
            host_id,
            port_id,
            evidence_refs,
        ) in pending
        {
            let tactic_ids = match &technique_id {
                Some(tid) => {
                    let mut trows = guard
                        .conn
                        .query(
                            "SELECT tactic_id FROM technique_tactic WHERE technique_id = ?1 ORDER BY tactic_id",
                            [tid.clone()],
                        )
                        .await
                        .map_err(storage_err)?;
                    let mut ids = Vec::new();
                    while let Some(trow) = trows.next().await.map_err(storage_err)? {
                        ids.push(value_text(&trow.get_value(0).map_err(storage_err)?)?);
                    }
                    ids
                }
                None => Vec::new(),
            };
            out.push(crate::domain::remediation::SocHandoffFinding {
                finding_id,
                title,
                severity,
                technique_id,
                tactic_ids,
                remediation,
                kind,
                status,
                cve_id,
                host_id,
                port_id,
                evidence_refs,
            });
        }
        Ok(out)
    }

    pub async fn list_domains(&self) -> DomainResult<Vec<MethodologyDomain>> {
        let guard = self.inner.lock().await;
        let mut rows = guard
            .conn
            .query(
                "SELECT slug, name, description FROM methodology_domain ORDER BY slug",
                (),
            )
            .await
            .map_err(storage_err)?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().await.map_err(storage_err)? {
            out.push(MethodologyDomain {
                slug: value_text(&row.get_value(0).map_err(storage_err)?)?,
                name: value_text(&row.get_value(1).map_err(storage_err)?)?,
                description: value_text(&row.get_value(2).map_err(storage_err)?)?,
            });
        }
        Ok(out)
    }

    pub async fn list_skills(&self) -> DomainResult<Vec<MethodologySkill>> {
        let guard = self.inner.lock().await;
        let mut rows = guard
            .conn
            .query(
                "SELECT name, subdomain, path, description, version, license FROM methodology_skill ORDER BY name",
                (),
            )
            .await
            .map_err(storage_err)?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().await.map_err(storage_err)? {
            out.push(MethodologySkill {
                name: value_text(&row.get_value(0).map_err(storage_err)?)?,
                subdomain: value_text(&row.get_value(1).map_err(storage_err)?)?,
                path: value_text(&row.get_value(2).map_err(storage_err)?)?,
                description: value_opt_text(&row.get_value(3).map_err(storage_err)?)?,
                version: value_opt_text(&row.get_value(4).map_err(storage_err)?)?,
                license: value_opt_text(&row.get_value(5).map_err(storage_err)?)?,
            });
        }
        Ok(out)
    }
}

fn row_to_approach(row: &turso::Row) -> DomainResult<VectorApproach> {
    let parent = match row.get_value(2).map_err(storage_err)? {
        Value::Null => None,
        v => Some(value_i64(&v)?),
    };
    Ok(VectorApproach {
        id: value_i64(&row.get_value(0).map_err(storage_err)?)?,
        vector_id: value_i64(&row.get_value(1).map_err(storage_err)?)?,
        parent_approach_id: parent,
        phase: value_text(&row.get_value(3).map_err(storage_err)?)?,
        name: value_text(&row.get_value(4).map_err(storage_err)?)?,
        status: value_text(&row.get_value(5).map_err(storage_err)?)?,
        reason: value_opt_text(&row.get_value(6).map_err(storage_err)?)?,
        created_at: value_text(&row.get_value(7).map_err(storage_err)?)?,
        entry_count: None,
        last_summary: None,
    })
}

pub(crate) const FINDING_COLS: &str = "id, ledger_entry_id, severity, title, technique_id, kill_chain_phase_id, diamond_event_id, remediation, host_id, port_id, kind, status, cve_id, cwe_id, component, fix_note, verified_at";

pub(crate) fn finding_from_row(row: &turso::Row) -> DomainResult<Finding> {
    Ok(Finding {
        id: value_i64(&row.get_value(0).map_err(storage_err)?)?,
        ledger_entry_id: value_i64(&row.get_value(1).map_err(storage_err)?)?,
        severity: value_text(&row.get_value(2).map_err(storage_err)?)?,
        title: value_text(&row.get_value(3).map_err(storage_err)?)?,
        technique_id: value_opt_text(&row.get_value(4).map_err(storage_err)?)?,
        kill_chain_phase_id: match row.get_value(5).map_err(storage_err)? {
            Value::Null => None,
            v => Some(value_i64(&v)?),
        },
        diamond_event_id: match row.get_value(6).map_err(storage_err)? {
            Value::Null => None,
            v => Some(value_i64(&v)?),
        },
        remediation: value_opt_text(&row.get_value(7).map_err(storage_err)?)?,
        host_id: match row.get_value(8).map_err(storage_err)? {
            Value::Null => None,
            v => Some(value_i64(&v)?),
        },
        port_id: match row.get_value(9).map_err(storage_err)? {
            Value::Null => None,
            v => Some(value_i64(&v)?),
        },
        kind: value_text(&row.get_value(10).map_err(storage_err)?)?,
        status: value_text(&row.get_value(11).map_err(storage_err)?)?,
        cve_id: value_opt_text(&row.get_value(12).map_err(storage_err)?)?,
        cwe_id: value_opt_text(&row.get_value(13).map_err(storage_err)?)?,
        component: value_opt_text(&row.get_value(14).map_err(storage_err)?)?,
        fix_note: value_opt_text(&row.get_value(15).map_err(storage_err)?)?,
        verified_at: value_opt_text(&row.get_value(16).map_err(storage_err)?)?,
    })
}

async fn find_by_idempotency_locked(
    conn: &Connection,
    vector_id: i64,
    key: &str,
) -> DomainResult<Option<LedgerEntry>> {
    let mut rows = conn
        .query(
            "SELECT id, engagement_id, vector_id, phase, kind, summary, body_json, created_at, idempotency_key, approach_id
             FROM ledger_entry WHERE vector_id = ?1 AND idempotency_key = ?2 LIMIT 1",
            (vector_id, key.to_string()),
        )
        .await
        .map_err(storage_err)?;
    let Some(row) = rows.next().await.map_err(storage_err)? else {
        return Ok(None);
    };
    let body_raw = value_text(&row.get_value(6).map_err(storage_err)?)?;
    let approach_id = match row.get_value(9).map_err(storage_err)? {
        Value::Null => None,
        v => Some(value_i64(&v)?),
    };
    Ok(Some(LedgerEntry {
        id: value_i64(&row.get_value(0).map_err(storage_err)?)?,
        engagement_id: value_i64(&row.get_value(1).map_err(storage_err)?)?,
        vector_id: value_i64(&row.get_value(2).map_err(storage_err)?)?,
        phase: value_text(&row.get_value(3).map_err(storage_err)?)?,
        kind: value_text(&row.get_value(4).map_err(storage_err)?)?,
        summary: value_text(&row.get_value(5).map_err(storage_err)?)?,
        body_json: serde_json::from_str(&body_raw).unwrap_or(serde_json::json!({})),
        created_at: value_text(&row.get_value(7).map_err(storage_err)?)?,
        idempotency_key: value_opt_text(&row.get_value(8).map_err(storage_err)?)?,
        approach_id,
    }))
}
