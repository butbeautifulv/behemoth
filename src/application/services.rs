use crate::application::approach::{
    can_activate, can_fork, require_dead_end_reason, require_writable,
};
use crate::application::fsm::{can_advance, next_index_after_advance, AdvanceOutcome};
use crate::application::validate::{
    require_text, validate_event_payload_shape, validate_phase_payload, validate_tactic_id,
    validate_technique_id, validate_technique_payload_shape,
};
use crate::domain::approach::{DeadEndRequest, ForkApproach, VectorApproach};
use crate::domain::attack::{
    AttackTactic, AttackTechnique, CreateTactic, CreateTechnique, TacticPayload, TechniquePayload,
};
use crate::domain::diamond::{DiamondEvent, DiamondEventPayload};
use crate::domain::engagement::{
    AttackVector, CreateEngagement, CreateVector, Engagement, PatchEngagement,
};
use crate::domain::kill_chain::{KillChainPhase, PhasePayload};
use crate::domain::ledger::{
    AdvanceRequest, AppendAction, AppendFinding, Finding, LedgerEntry, LedgerKind, Orientation,
};
use crate::domain::methodology::{MethodologyDomain, MethodologySkill};
use crate::domain::phase::{validate_engagement_type, validate_plan};
use crate::domain::{DomainError, DomainResult};
use crate::infrastructure::turso::TursoStore;

#[derive(Clone)]
pub struct AppServices {
    pub store: TursoStore,
}

impl AppServices {
    pub fn new(store: TursoStore) -> Self {
        Self { store }
    }

    // ---- Kill chain ----
    pub async fn list_phases(&self) -> DomainResult<Vec<KillChainPhase>> {
        self.store.list_phases().await
    }

    pub async fn get_phase(&self, id: i64) -> DomainResult<KillChainPhase> {
        self.store
            .get_phase(id)
            .await?
            .ok_or_else(|| DomainError::not_found(format!("Kill Chain phase {id}")))
    }

    pub async fn create_phase(&self, payload: PhasePayload) -> DomainResult<KillChainPhase> {
        validate_phase_payload(&payload)?;
        self.store.create_phase(payload).await
    }

    pub async fn update_phase(
        &self,
        id: i64,
        payload: PhasePayload,
    ) -> DomainResult<KillChainPhase> {
        validate_phase_payload(&payload)?;
        self.store.update_phase(id, payload).await
    }

    pub async fn delete_phase(&self, id: i64) -> DomainResult<()> {
        self.store.delete_phase(id).await
    }

    // ---- ATT&CK ----
    pub async fn list_tactics(&self) -> DomainResult<Vec<AttackTactic>> {
        self.store.list_tactics().await
    }

    pub async fn get_tactic(&self, id: &str) -> DomainResult<AttackTactic> {
        validate_tactic_id(id)?;
        self.store
            .get_tactic(id)
            .await?
            .ok_or_else(|| DomainError::not_found(format!("ATT&CK tactic {id}")))
    }

    pub async fn create_tactic(&self, input: CreateTactic) -> DomainResult<AttackTactic> {
        validate_tactic_id(&input.tactic_id)?;
        require_text(&input.payload.name, "name")?;
        require_text(&input.payload.short_name, "short_name")?;
        self.store.create_tactic(input).await
    }

    pub async fn update_tactic(
        &self,
        id: &str,
        payload: TacticPayload,
    ) -> DomainResult<AttackTactic> {
        validate_tactic_id(id)?;
        require_text(&payload.name, "name")?;
        require_text(&payload.short_name, "short_name")?;
        self.store.update_tactic(id, payload).await
    }

    pub async fn delete_tactic(&self, id: &str) -> DomainResult<()> {
        validate_tactic_id(id)?;
        self.store.delete_tactic(id).await
    }

    pub async fn list_techniques(&self) -> DomainResult<Vec<AttackTechnique>> {
        self.store.list_techniques().await
    }

    pub async fn get_technique(&self, id: &str) -> DomainResult<AttackTechnique> {
        validate_technique_id(id)?;
        self.store
            .get_technique(id)
            .await?
            .ok_or_else(|| DomainError::not_found(format!("ATT&CK technique {id}")))
    }

    pub async fn create_technique(
        &self,
        input: CreateTechnique,
    ) -> DomainResult<AttackTechnique> {
        validate_technique_id(&input.technique_id)?;
        validate_technique_payload_shape(&input.payload)?;
        self.store.create_technique(input).await
    }

    pub async fn update_technique(
        &self,
        id: &str,
        payload: TechniquePayload,
    ) -> DomainResult<AttackTechnique> {
        validate_technique_id(id)?;
        validate_technique_payload_shape(&payload)?;
        self.store.update_technique(id, payload).await
    }

    pub async fn delete_technique(&self, id: &str) -> DomainResult<()> {
        validate_technique_id(id)?;
        self.store.delete_technique(id).await
    }

    // ---- Diamond ----
    pub async fn list_events(&self) -> DomainResult<Vec<DiamondEvent>> {
        self.store.list_events().await
    }

    pub async fn get_event(&self, id: i64) -> DomainResult<DiamondEvent> {
        self.store
            .get_event(id)
            .await?
            .ok_or_else(|| DomainError::not_found(format!("Diamond event {id}")))
    }

    pub async fn create_event(
        &self,
        payload: DiamondEventPayload,
    ) -> DomainResult<DiamondEvent> {
        validate_event_payload_shape(&payload)?;
        self.store.create_event(payload).await
    }

    pub async fn update_event(
        &self,
        id: i64,
        payload: DiamondEventPayload,
    ) -> DomainResult<DiamondEvent> {
        validate_event_payload_shape(&payload)?;
        self.store.update_event(id, payload).await
    }

    pub async fn delete_event(&self, id: i64) -> DomainResult<()> {
        self.store.delete_event(id).await
    }

    // ---- Engagement / vector ----
    pub async fn create_engagement(
        &self,
        input: CreateEngagement,
    ) -> DomainResult<Engagement> {
        require_text(&input.name, "name")?;
        validate_engagement_type(&input.engagement_type)?;
        self.store.create_engagement(input).await
    }

    pub async fn list_engagements(&self) -> DomainResult<Vec<Engagement>> {
        self.store.list_engagements().await
    }

    pub async fn get_engagement(&self, id: i64) -> DomainResult<Engagement> {
        self.store
            .get_engagement(id)
            .await?
            .ok_or_else(|| DomainError::not_found(format!("engagement {id}")))
    }

    pub async fn patch_engagement(
        &self,
        id: i64,
        patch: PatchEngagement,
    ) -> DomainResult<Engagement> {
        self.store.patch_engagement(id, patch).await
    }

    pub async fn create_vector(
        &self,
        engagement_id: i64,
        input: CreateVector,
    ) -> DomainResult<AttackVector> {
        require_text(&input.name, "name")?;
        require_text(&input.objective, "objective")?;
        validate_plan(&input.plan)?;
        self.store.create_vector(engagement_id, input).await
    }

    pub async fn list_vectors(&self, engagement_id: i64) -> DomainResult<Vec<AttackVector>> {
        let _ = self.get_engagement(engagement_id).await?;
        self.store.list_vectors(engagement_id).await
    }

    pub async fn get_vector(&self, id: i64) -> DomainResult<AttackVector> {
        self.store
            .get_vector(id)
            .await?
            .ok_or_else(|| DomainError::not_found(format!("vector {id}")))
    }

    pub async fn append_action(
        &self,
        vector_id: i64,
        input: AppendAction,
    ) -> DomainResult<LedgerEntry> {
        require_text(&input.summary, "summary")?;
        let vector = self.get_vector(vector_id).await?;
        if vector.status != "active" {
            return Err(DomainError::conflict("vector is not active"));
        }
        let phase = vector
            .current_phase()
            .ok_or_else(|| DomainError::conflict("vector plan completed; no current phase"))?
            .to_string();
        let approach_id = vector.active_approach_id;
        if let Some(aid) = approach_id {
            let approach = self
                .store
                .get_approach(aid)
                .await?
                .ok_or_else(|| DomainError::not_found(format!("approach {aid}")))?;
            require_writable(&approach.status)?;
        }
        self.store
            .append_action(
                vector.engagement_id,
                vector_id,
                &phase,
                approach_id,
                input,
            )
            .await
    }

    pub async fn append_finding(
        &self,
        vector_id: i64,
        input: AppendFinding,
    ) -> DomainResult<(LedgerEntry, Finding)> {
        require_text(&input.title, "title")?;
        require_text(&input.summary, "summary")?;
        let vector = self.get_vector(vector_id).await?;
        if vector.status != "active" {
            return Err(DomainError::conflict("vector is not active"));
        }
        let phase = vector
            .current_phase()
            .ok_or_else(|| DomainError::conflict("vector plan completed; no current phase"))?
            .to_string();
        let approach_id = vector.active_approach_id;
        if let Some(aid) = approach_id {
            let approach = self
                .store
                .get_approach(aid)
                .await?
                .ok_or_else(|| DomainError::not_found(format!("approach {aid}")))?;
            require_writable(&approach.status)?;
        }
        self.store
            .append_finding(
                vector.engagement_id,
                vector_id,
                &phase,
                approach_id,
                input,
            )
            .await
    }

    pub async fn list_ledger(
        &self,
        vector_id: i64,
        limit: i64,
    ) -> DomainResult<Vec<LedgerEntry>> {
        let _ = self.get_vector(vector_id).await?;
        self.store.list_ledger(vector_id, limit).await
    }

    pub async fn advance(
        &self,
        vector_id: i64,
        req: AdvanceRequest,
    ) -> DomainResult<AttackVector> {
        let vector = self.get_vector(vector_id).await?;
        let phase = vector
            .current_phase()
            .ok_or_else(|| DomainError::conflict("vector plan already completed"))?
            .to_string();
        let evidence = self
            .store
            .count_evidence_in_phase(vector_id, &phase, vector.active_approach_id)
            .await?;
        can_advance(&vector, evidence, req.skip_reason.as_deref())?;

        let outcome = next_index_after_advance(&vector);
        let body = match &outcome {
            AdvanceOutcome::Advanced { from, to, new_index } => serde_json::json!({
                "from": from,
                "to": to,
                "new_index": new_index,
                "skip_reason": req.skip_reason,
            }),
            AdvanceOutcome::Completed { from } => serde_json::json!({
                "from": from,
                "to": null,
                "completed": true,
                "skip_reason": req.skip_reason,
            }),
        };
        let summary = match &outcome {
            AdvanceOutcome::Advanced { from, to, .. } => {
                format!("advance {from} -> {}", to.as_deref().unwrap_or("?"))
            }
            AdvanceOutcome::Completed { from } => format!("complete after {from}"),
        };
        self.store
            .append_entry(
                vector.engagement_id,
                vector_id,
                &phase,
                LedgerKind::PhaseTransition.as_str(),
                &summary,
                &body,
                None,
                vector.active_approach_id,
            )
            .await?;

        match outcome {
            AdvanceOutcome::Advanced { new_index, to, .. } => {
                self.store
                    .advance_phase_with_approach(
                        vector_id,
                        new_index,
                        to.as_deref(),
                        vector.active_approach_id,
                        false,
                    )
                    .await
            }
            AdvanceOutcome::Completed { .. } => {
                let new_index = vector.plan.len() as i64;
                self.store
                    .advance_phase_with_approach(
                        vector_id,
                        new_index,
                        None,
                        vector.active_approach_id,
                        true,
                    )
                    .await
            }
        }
    }

    pub async fn orientation(&self, vector_id: i64) -> DomainResult<Orientation> {
        let vector = self.get_vector(vector_id).await?;
        let engagement = self.get_engagement(vector.engagement_id).await?;
        let current_phase = vector.current_phase().map(|s| s.to_string());
        let next_phase = vector.next_phase().map(|s| s.to_string());
        let mut blockers = Vec::new();
        if let Some(ref phase) = current_phase {
            let evidence = self
                .store
                .count_evidence_in_phase(vector_id, phase, vector.active_approach_id)
                .await?;
            if evidence < 1 {
                blockers.push(
                    "no action/finding in current phase — record work before advance".into(),
                );
            }
        } else {
            blockers.push("plan completed — no current phase".into());
        }
        if vector.status != "active" {
            blockers.push(format!("vector status is {}", vector.status));
        }
        let approaches = self.store.list_approaches_with_stats(vector_id).await?;
        let active_approach = match vector.active_approach_id {
            Some(aid) => approaches.iter().find(|a| a.id == aid).cloned(),
            None => None,
        };
        let recent_entries = self.store.list_ledger(vector_id, 20).await?;
        let open_findings = self.store.list_findings_for_vector(vector_id).await?;
        Ok(Orientation {
            engagement,
            vector,
            current_phase,
            next_phase,
            blockers,
            recent_entries,
            open_findings,
            active_approach,
            approaches,
        })
    }

    pub async fn list_approaches(&self, vector_id: i64) -> DomainResult<Vec<VectorApproach>> {
        let _ = self.get_vector(vector_id).await?;
        self.store.list_approaches_with_stats(vector_id).await
    }

    pub async fn fork_approach(
        &self,
        vector_id: i64,
        input: ForkApproach,
    ) -> DomainResult<VectorApproach> {
        require_text(&input.name, "name")?;
        let vector = self.get_vector(vector_id).await?;
        if vector.status != "active" {
            return Err(DomainError::conflict("vector is not active"));
        }
        let phase = vector
            .current_phase()
            .ok_or_else(|| DomainError::conflict("no current phase"))?
            .to_string();
        let parent_id = vector
            .active_approach_id
            .ok_or_else(|| DomainError::conflict("vector has no active approach"))?;
        let evidence = self
            .store
            .count_evidence_in_phase(vector_id, &phase, Some(parent_id))
            .await?;
        can_fork(evidence, input.reason.as_deref())?;
        self.store
            .fork_approach(
                vector_id,
                parent_id,
                &phase,
                &input.name,
                input.reason.as_deref(),
                input.mark_parent_dead_end,
            )
            .await
    }

    pub async fn dead_end_approach(
        &self,
        vector_id: i64,
        approach_id: i64,
        req: DeadEndRequest,
    ) -> DomainResult<VectorApproach> {
        require_dead_end_reason(&req.reason)?;
        let vector = self.get_vector(vector_id).await?;
        let approach = self
            .store
            .get_approach(approach_id)
            .await?
            .ok_or_else(|| DomainError::not_found(format!("approach {approach_id}")))?;
        if approach.vector_id != vector.id {
            return Err(DomainError::bad_request(
                "approach does not belong to vector",
            ));
        }
        self.store
            .mark_approach_dead_end(approach_id, &req.reason)
            .await
    }

    pub async fn activate_approach(
        &self,
        vector_id: i64,
        approach_id: i64,
    ) -> DomainResult<VectorApproach> {
        let vector = self.get_vector(vector_id).await?;
        let approach = self
            .store
            .get_approach(approach_id)
            .await?
            .ok_or_else(|| DomainError::not_found(format!("approach {approach_id}")))?;
        if approach.vector_id != vector.id {
            return Err(DomainError::bad_request(
                "approach does not belong to vector",
            ));
        }
        can_activate(&approach.status)?;
        self.store.activate_approach(vector_id, approach_id).await
    }

    pub async fn ready(&self) -> DomainResult<()> {
        self.store.ping().await
    }

    pub async fn list_domains(&self) -> DomainResult<Vec<MethodologyDomain>> {
        self.store.list_domains().await
    }

    pub async fn list_skills(&self) -> DomainResult<Vec<MethodologySkill>> {
        self.store.list_skills().await
    }
}
