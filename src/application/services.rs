use crate::application::approach::{
    can_activate, can_fork, require_dead_end_reason, require_writable,
};
use crate::application::fsm::{can_advance, next_index_after_advance, AdvanceOutcome};
use crate::application::validate::{
    normalize_optional_text, require_text, validate_event_payload_shape, validate_phase_payload,
    validate_tactic_id, validate_technique_id, validate_technique_payload_shape,
};
use crate::domain::approach::{DeadEndRequest, ForkApproach, VectorApproach};
use crate::domain::attack::{
    AttackTactic, AttackTechnique, CreateTactic, CreateTechnique, TacticPayload, TechniquePayload,
};
use crate::domain::diamond::{DiamondEvent, DiamondEventPayload};
use crate::domain::engagement::{
    require_focus_writable, AttackVector, CreateEngagement, CreateVector, Engagement,
    EngagementOrientation, EngagementVectorSummary, PatchEngagement, SetFocusRequest,
};
use crate::domain::kill_chain::{KillChainPhase, PhasePayload};
use crate::domain::ledger::{
    validate_finding_kind, validate_finding_status, AdvanceRequest, AppendAction, AppendFinding,
    Finding, FindingListFilter, IssuesSummary, LedgerEntry, Orientation, PatchFindingIssue,
    PatchFindingRemediation,
};
use crate::domain::remediation::SocHandoff;
use crate::domain::methodology::{MethodologyDomain, MethodologySkill};
use crate::domain::phase::{validate_engagement_type, validate_plan};
use crate::domain::roe::{
    compute_roe_gaps, hard_gate_violation, import_legacy_cidrs, normalize_and_validate_roe,
    outside_roe_testing_window, parse_roe_from_stored, roe_to_value, scope_mirror_from_roe,
};
use crate::domain::{DomainError, DomainResult};
use crate::infrastructure::turso::TursoStore;
use chrono::Utc;

#[derive(Clone)]
pub struct AppServices {
    pub store: TursoStore,
    pub roe_hard_gates: bool,
}

impl AppServices {
    pub fn new(store: TursoStore) -> Self {
        Self {
            store,
            roe_hard_gates: false,
        }
    }

    pub fn with_roe_hard_gates(mut self, enabled: bool) -> Self {
        self.roe_hard_gates = enabled;
        self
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
        mut input: CreateEngagement,
    ) -> DomainResult<Engagement> {
        require_text(&input.name, "name")?;
        validate_engagement_type(&input.engagement_type)?;
        let mut roe = normalize_and_validate_roe(input.roe_json)?;
        import_legacy_cidrs(&input.scope_json, &mut roe);
        input.roe_json = roe_to_value(&roe)?;
        input.scope_json = scope_mirror_from_roe(&roe);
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
        mut patch: PatchEngagement,
    ) -> DomainResult<Engagement> {
        let current = self.get_engagement(id).await?;
        match (&patch.roe_json, &patch.scope_json) {
            (Some(roe_raw), scope_opt) => {
                let mut roe = normalize_and_validate_roe(roe_raw.clone())?;
                let scope_for_import = scope_opt.as_ref().unwrap_or(&current.scope_json);
                import_legacy_cidrs(scope_for_import, &mut roe);
                patch.roe_json = Some(roe_to_value(&roe)?);
                patch.scope_json = Some(scope_mirror_from_roe(&roe));
            }
            (None, Some(scope_raw)) => {
                let mut roe = parse_roe_from_stored(&current.roe_json);
                if roe.targets.in_scope.is_empty() {
                    import_legacy_cidrs(scope_raw, &mut roe);
                    if !roe.targets.in_scope.is_empty() {
                        patch.roe_json = Some(roe_to_value(&roe)?);
                        patch.scope_json = Some(scope_mirror_from_roe(&roe));
                    }
                }
            }
            (None, None) => {}
        }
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
        let eng = self.get_engagement(engagement_id).await?;
        let mut vectors = self.store.list_vectors(engagement_id).await?;
        for v in &mut vectors {
            v.is_focus = Some(eng.focus_vector_id == Some(v.id));
        }
        Ok(vectors)
    }

    pub async fn get_vector(&self, id: i64) -> DomainResult<AttackVector> {
        let mut v = self
            .store
            .get_vector(id)
            .await?
            .ok_or_else(|| DomainError::not_found(format!("vector {id}")))?;
        let eng = self.get_engagement(v.engagement_id).await?;
        v.is_focus = Some(eng.focus_vector_id == Some(v.id));
        Ok(v)
    }

    pub async fn set_focus(
        &self,
        engagement_id: i64,
        req: SetFocusRequest,
    ) -> DomainResult<Engagement> {
        self.store
            .set_engagement_focus(engagement_id, req.vector_id, &req.reason)
            .await
    }

    pub async fn engagement_orientation(
        &self,
        engagement_id: i64,
    ) -> DomainResult<EngagementOrientation> {
        let engagement = self.get_engagement(engagement_id).await?;
        let vectors_raw = self.list_vectors(engagement_id).await?;
        let focus_vector = match engagement.focus_vector_id {
            Some(fid) => vectors_raw.iter().find(|v| v.id == fid).cloned(),
            None => None,
        };
        let mut blockers = Vec::new();
        if engagement.focus_vector_id.is_none() {
            blockers.push("focus_vector_required — POST /engagements/{id}/focus or create a vector".into());
        }
        let vectors: Vec<EngagementVectorSummary> = vectors_raw
            .iter()
            .map(|v| EngagementVectorSummary {
                id: v.id,
                name: v.name.clone(),
                status: v.status.clone(),
                current_phase: v.current_phase().map(|s| s.to_string()),
                current_phase_index: v.current_phase_index,
                is_focus: engagement.focus_vector_id == Some(v.id),
            })
            .collect();
        Ok(EngagementOrientation {
            focus_vector_id: engagement.focus_vector_id,
            engagement,
            focus_vector,
            vectors,
            blockers,
        })
    }

    async fn ensure_focus_writable(&self, vector_id: i64) -> DomainResult<AttackVector> {
        let vector = self.get_vector(vector_id).await?;
        let eng = self.get_engagement(vector.engagement_id).await?;
        require_focus_writable(&eng, vector_id)?;
        Ok(vector)
    }

    /// SOC / archive bundle for one engagement.
    pub async fn export_engagement(&self, engagement_id: i64) -> DomainResult<serde_json::Value> {
        let engagement = self.get_engagement(engagement_id).await?;
        let vectors = self.list_vectors(engagement_id).await?;
        let mut vector_bundles = Vec::new();
        for v in &vectors {
            let approaches = self.list_approaches(v.id).await?;
            let ledger = self.list_ledger(v.id, 10_000).await?;
            let findings = self
                .list_vector_findings(
                    v.id,
                    FindingListFilter {
                        status: None,
                        kind: None,
                        host_id: None,
                    },
                )
                .await?;
            let soc = self.soc_handoff(v.id, None, None).await.ok();
            vector_bundles.push(serde_json::json!({
                "vector": v,
                "approaches": approaches,
                "ledger": ledger,
                "findings": findings,
                "soc_handoff": soc,
            }));
        }
        let findings = self
            .list_engagement_findings(
                engagement_id,
                FindingListFilter {
                    status: None,
                    kind: None,
                    host_id: None,
                },
            )
            .await?;
        let topology = self.topology_snapshot(engagement_id).await?;
        Ok(serde_json::json!({
            "engagement": engagement,
            "focus_vector_id": engagement.focus_vector_id,
            "vectors": vector_bundles,
            "findings": findings,
            "topology": topology,
            "exported_at": Utc::now().to_rfc3339(),
        }))
    }

    /// Markdown report derived from export bundle (engagement summary for handoff).
    pub async fn report_markdown(&self, engagement_id: i64) -> DomainResult<String> {
        let bundle = self.export_engagement(engagement_id).await?;
        let eng = bundle.get("engagement").cloned().unwrap_or(serde_json::json!({}));
        let name = eng
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("engagement");
        let exported_at = bundle
            .get("exported_at")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let mut md = String::new();
        md.push_str(&format!("# Behemoth report — {name}\n\n"));
        md.push_str(&format!("- engagement_id: {engagement_id}\n"));
        md.push_str(&format!("- exported_at: {exported_at}\n\n"));

        let topo = bundle.get("topology").cloned().unwrap_or(serde_json::json!({}));
        let seg_n = topo
            .get("segments")
            .and_then(|v| v.as_array())
            .map(|a| a.len())
            .unwrap_or(0);
        let host_n = topo
            .get("hosts")
            .and_then(|v| v.as_array())
            .map(|a| a.len())
            .unwrap_or(0);
        md.push_str("## Topology\n\n");
        md.push_str(&format!("- segments: {seg_n}\n- hosts: {host_n}\n\n"));

        md.push_str("## Vectors\n\n");
        if let Some(vecs) = bundle.get("vectors").and_then(|v| v.as_array()) {
            for vb in vecs {
                let v = vb.get("vector").cloned().unwrap_or(serde_json::json!({}));
                let vn = v.get("name").and_then(|x| x.as_str()).unwrap_or("?");
                let st = v.get("status").and_then(|x| x.as_str()).unwrap_or("?");
                let obj = v.get("objective").and_then(|x| x.as_str()).unwrap_or("");
                md.push_str(&format!("### {vn} (`{st}`)\n\n{obj}\n\n"));
                if let Some(findings) = vb.get("findings").and_then(|f| f.as_array()) {
                    md.push_str("Findings:\n\n");
                    for f in findings {
                        let title = f.get("title").and_then(|x| x.as_str()).unwrap_or("?");
                        let sev = f.get("severity").and_then(|x| x.as_str()).unwrap_or("?");
                        let kind = f.get("kind").and_then(|x| x.as_str()).unwrap_or("?");
                        let status = f.get("status").and_then(|x| x.as_str()).unwrap_or("?");
                        md.push_str(&format!("- [{sev}/{kind}/{status}] {title}\n"));
                        if let Some(rem) = f.get("remediation").and_then(|x| x.as_str()) {
                            if !rem.is_empty() {
                                md.push_str(&format!("  - remediation: {rem}\n"));
                            }
                        }
                    }
                    md.push('\n');
                }
            }
        }

        md.push_str("## Engagement findings\n\n");
        if let Some(findings) = bundle.get("findings").and_then(|v| v.as_array()) {
            for f in findings {
                let title = f.get("title").and_then(|x| x.as_str()).unwrap_or("?");
                let sev = f.get("severity").and_then(|x| x.as_str()).unwrap_or("?");
                md.push_str(&format!("- [{sev}] {title}\n"));
            }
        } else {
            md.push_str("(none)\n");
        }
        md.push('\n');
        Ok(md)
    }

    pub async fn append_action(
        &self,
        vector_id: i64,
        mut input: AppendAction,
    ) -> DomainResult<LedgerEntry> {
        require_text(&input.summary, "summary")?;
        input.body_json =
            crate::domain::ledger::merge_evidence_refs(input.body_json, &input.evidence_refs)?;
        let vector = self.ensure_focus_writable(vector_id).await?;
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
        mut input: AppendFinding,
    ) -> DomainResult<(LedgerEntry, Finding)> {
        require_text(&input.title, "title")?;
        require_text(&input.summary, "summary")?;
        input.body_json =
            crate::domain::ledger::merge_evidence_refs(input.body_json, &input.evidence_refs)?;
        input.remediation = normalize_optional_text(input.remediation);
        validate_finding_kind(&input.kind)?;
        validate_finding_status(&input.status)?;
        let vector = self.ensure_focus_writable(vector_id).await?;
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
        if let Some(ref tid) = input.technique_id {
            validate_technique_id(tid)?;
            if self.store.get_technique(tid).await?.is_none() {
                return Err(DomainError::bad_request(format!(
                    "Unknown ATT&CK technique: {tid}"
                )));
            }
        }
        if let Some(hid) = input.host_id {
            let host = self.get_host(hid).await?;
            if host.engagement_id != vector.engagement_id {
                return Err(DomainError::bad_request("host not in engagement"));
            }
        }
        if let Some(pid) = input.port_id {
            self.store
                .get_port(pid)
                .await?
                .ok_or_else(|| DomainError::not_found(format!("port {pid}")))?;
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

    pub async fn patch_finding_remediation(
        &self,
        finding_id: i64,
        input: PatchFindingRemediation,
    ) -> DomainResult<Finding> {
        let remediation = normalize_optional_text(input.remediation);
        if self.store.get_finding(finding_id).await?.is_none() {
            return Err(DomainError::not_found(format!("finding {finding_id}")));
        }
        self.store
            .update_finding_remediation(finding_id, remediation)
            .await
    }

    pub async fn patch_finding_issue(
        &self,
        finding_id: i64,
        mut patch: PatchFindingIssue,
    ) -> DomainResult<Finding> {
        if let Some(ref kind) = patch.kind {
            validate_finding_kind(kind)?;
        }
        if let Some(ref status) = patch.status {
            validate_finding_status(status)?;
        }
        if let Some(Some(ref note)) = patch.fix_note {
            patch.fix_note = Some(normalize_optional_text(Some(note.clone())));
        }
        self.store
            .patch_finding_issue(finding_id, patch, Some(Utc::now().to_rfc3339()))
            .await
    }

    pub async fn list_vector_findings(
        &self,
        vector_id: i64,
        filter: FindingListFilter,
    ) -> DomainResult<Vec<Finding>> {
        let _ = self.get_vector(vector_id).await?;
        if let Some(ref st) = filter.status {
            validate_finding_status(st)?;
        }
        if let Some(ref k) = filter.kind {
            validate_finding_kind(k)?;
        }
        self.store
            .list_findings_filtered(None, Some(vector_id), &filter)
            .await
    }

    pub async fn list_engagement_findings(
        &self,
        engagement_id: i64,
        filter: FindingListFilter,
    ) -> DomainResult<Vec<Finding>> {
        let _ = self.get_engagement(engagement_id).await?;
        if let Some(ref st) = filter.status {
            validate_finding_status(st)?;
        }
        if let Some(ref k) = filter.kind {
            validate_finding_kind(k)?;
        }
        self.store
            .list_findings_filtered(Some(engagement_id), None, &filter)
            .await
    }

    pub async fn soc_handoff(
        &self,
        vector_id: i64,
        status: Option<&str>,
        kind: Option<&str>,
    ) -> DomainResult<SocHandoff> {
        let vector = self.get_vector(vector_id).await?;
        if let Some(st) = status {
            if st != "all" {
                validate_finding_status(st)?;
            }
        }
        if let Some(k) = kind {
            validate_finding_kind(k)?;
        }
        let findings = self
            .store
            .list_soc_handoff_findings(vector_id, status, kind)
            .await?;
        Ok(SocHandoff {
            engagement_id: vector.engagement_id,
            vector_id,
            objective: vector.objective,
            findings,
        })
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
        let vector = self.ensure_focus_writable(vector_id).await?;
        if self.roe_hard_gates {
            let eng = self.get_engagement(vector.engagement_id).await?;
            let roe = parse_roe_from_stored(&eng.roe_json);
            if let Some(reason) = hard_gate_violation(&roe, Utc::now()) {
                return Err(DomainError::conflict(reason));
            }
        }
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
        match outcome {
            AdvanceOutcome::Advanced { new_index, to, .. } => {
                self.store
                    .advance_vector_atomic(
                        vector.engagement_id,
                        vector_id,
                        vector.current_phase_index,
                        &phase,
                        &summary,
                        &body,
                        vector.active_approach_id,
                        new_index,
                        to.as_deref(),
                        false,
                    )
                    .await
            }
            AdvanceOutcome::Completed { .. } => {
                let new_index = vector.plan.len() as i64;
                self.store
                    .advance_vector_atomic(
                        vector.engagement_id,
                        vector_id,
                        vector.current_phase_index,
                        &phase,
                        &summary,
                        &body,
                        vector.active_approach_id,
                        new_index,
                        None,
                        true,
                    )
                    .await
            }
        }
    }

    pub async fn orientation(&self, vector_id: i64) -> DomainResult<Orientation> {
        self.orientation_at(vector_id, Utc::now()).await
    }

    pub async fn orientation_at(
        &self,
        vector_id: i64,
        now: chrono::DateTime<Utc>,
    ) -> DomainResult<Orientation> {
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
        let focus_vector_id = engagement.focus_vector_id;
        let is_focus = focus_vector_id == Some(vector_id);
        if !is_focus {
            blockers.push(match focus_vector_id {
                Some(fid) => format!(
                    "not_focus_vector: engagement focus is {fid}; writes blocked on {vector_id}"
                ),
                None => "focus_vector_required: set engagement focus before writing".into(),
            });
        }
        let approaches = self.store.list_approaches_with_stats(vector_id).await?;
        let active_approach = match vector.active_approach_id {
            Some(aid) => approaches.iter().find(|a| a.id == aid).cloned(),
            None => None,
        };
        let recent_entries = self.store.list_ledger(vector_id, 20).await?;
        let all_findings = self.store.list_findings_for_vector(vector_id).await?;
        let open_findings: Vec<Finding> = all_findings
            .iter()
            .filter(|f| f.status == "open")
            .cloned()
            .collect();
        let findings_without_remediation: Vec<i64> = open_findings
            .iter()
            .filter(|f| f.remediation.as_ref().map(|s| s.trim().is_empty()).unwrap_or(true))
            .map(|f| f.id)
            .collect();
        let mut open_by_kind = serde_json::Map::new();
        for f in &open_findings {
            let e = open_by_kind.entry(f.kind.clone()).or_insert(serde_json::json!(0));
            if let Some(n) = e.as_i64() {
                *e = serde_json::json!(n + 1);
            }
        }
        let open_unbound: Vec<i64> = open_findings
            .iter()
            .filter(|f| f.host_id.is_none())
            .map(|f| f.id)
            .collect();
        let recently_remediated = all_findings
            .iter()
            .filter(|f| f.status == "remediated")
            .count() as i64;
        let issues = IssuesSummary {
            open_by_kind,
            open_without_remediation: findings_without_remediation.clone(),
            open_unbound: open_unbound.clone(),
            recently_remediated,
        };
        let roe = parse_roe_from_stored(&engagement.roe_json);
        let roe_gaps = compute_roe_gaps(&roe, now);
        if outside_roe_testing_window(&roe, now) {
            blockers.push("outside_roe_testing_window".into());
        }
        let topology = self
            .topology_summary_for_vector(&vector, &roe, &open_findings)
            .await?;
        Ok(Orientation {
            engagement,
            vector,
            current_phase,
            next_phase,
            blockers,
            recent_entries,
            open_findings,
            findings_without_remediation,
            roe,
            roe_gaps,
            active_approach,
            approaches,
            topology: Some(topology),
            issues: Some(issues),
            focus_vector_id,
            is_focus,
        })
    }

    async fn topology_summary_for_vector(
        &self,
        vector: &AttackVector,
        roe: &crate::domain::roe::RoeV1,
        open_findings: &[Finding],
    ) -> DomainResult<crate::domain::topology::TopologySummary> {
        let hosts = self.store.list_hosts(vector.engagement_id).await?;
        let hosts_observed = hosts
            .iter()
            .filter(|h| h.status == "observed" || h.status == "compromised")
            .count() as i64;
        let hosts_compromised = hosts.iter().filter(|h| h.status == "compromised").count() as i64;
        let ports_open = self.store.count_open_ports(vector.engagement_id).await?;
        let presences = self.store.list_presences(vector.id).await?;
        let footholds: Vec<_> = presences
            .iter()
            .filter(|p| p.kind == "foothold" || p.kind == "pivot")
            .cloned()
            .collect();
        let targets: Vec<_> = presences
            .iter()
            .filter(|p| p.kind == "target")
            .cloned()
            .collect();
        let open_findings_unbound: Vec<i64> = open_findings
            .iter()
            .filter(|f| f.status == "open" && f.host_id.is_none())
            .map(|f| f.id)
            .collect();
        let addrs = self
            .store
            .list_addresses_for_engagement(vector.engagement_id)
            .await?;
        let mut scope_warnings = Vec::new();
        for a in &addrs {
            if a.kind != "ipv4" && a.kind != "ipv6" {
                continue;
            }
            if let Some(hint) = soft_scope_hint(roe, &a.value) {
                if hint == "out_of_scope" || hint == "unknown_scope" {
                    scope_warnings.push(format!("{} {} → {hint}", a.kind, a.value));
                }
            }
        }
        scope_warnings.truncate(20);
        Ok(crate::domain::topology::TopologySummary {
            hosts_observed,
            hosts_compromised,
            ports_open,
            footholds,
            targets,
            open_findings_unbound,
            scope_warnings,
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
        let vector = self.ensure_focus_writable(vector_id).await?;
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
        let vector = self.ensure_focus_writable(vector_id).await?;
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
        if vector.active_approach_id == Some(approach_id) {
            return Err(DomainError::conflict(
                "cannot dead-end the active approach; activate another first or fork",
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
        let vector = self.ensure_focus_writable(vector_id).await?;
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

    // ---- Topology ----

    pub async fn create_segment(
        &self,
        engagement_id: i64,
        input: crate::domain::topology::CreateSegment,
    ) -> DomainResult<crate::domain::topology::Segment> {
        let _ = self.get_engagement(engagement_id).await?;
        require_text(&input.name, "name")?;
        self.store.create_segment(engagement_id, input).await
    }

    pub async fn list_segments(
        &self,
        engagement_id: i64,
    ) -> DomainResult<Vec<crate::domain::topology::Segment>> {
        let _ = self.get_engagement(engagement_id).await?;
        self.store.list_segments(engagement_id).await
    }

    pub async fn patch_segment(
        &self,
        id: i64,
        patch: crate::domain::topology::PatchSegment,
    ) -> DomainResult<crate::domain::topology::Segment> {
        self.store.patch_segment(id, patch).await
    }

    pub async fn delete_segment(&self, id: i64) -> DomainResult<()> {
        self.store.delete_segment(id).await
    }

    pub async fn create_host(
        &self,
        engagement_id: i64,
        mut input: crate::domain::topology::CreateHost,
    ) -> DomainResult<crate::domain::topology::Host> {
        let _ = self.get_engagement(engagement_id).await?;
        let role = input.role.get_or_insert_with(|| "unknown".into());
        crate::domain::topology::validate_host_role(role)?;
        let status = input.status.get_or_insert_with(|| "unknown".into());
        crate::domain::topology::validate_host_status(status)?;
        for a in &input.addresses {
            crate::domain::topology::validate_address(&a.kind, &a.value)?;
        }
        self.store.create_host(engagement_id, input).await
    }

    pub async fn list_hosts(
        &self,
        engagement_id: i64,
    ) -> DomainResult<Vec<crate::domain::topology::Host>> {
        let _ = self.get_engagement(engagement_id).await?;
        let mut hosts = self.store.list_hosts(engagement_id).await?;
        let eng = self.get_engagement(engagement_id).await?;
        let roe = parse_roe_from_stored(&eng.roe_json);
        let addrs = self.store.list_addresses_for_engagement(engagement_id).await?;
        for h in &mut hosts {
            if let Some(a) = addrs.iter().find(|a| a.host_id == h.id && (a.kind == "ipv4" || a.kind == "ipv6")) {
                h.scope_hint = soft_scope_hint(&roe, &a.value);
            }
        }
        Ok(hosts)
    }

    pub async fn get_host(&self, id: i64) -> DomainResult<crate::domain::topology::Host> {
        self.store
            .get_host(id)
            .await?
            .ok_or_else(|| DomainError::not_found(format!("host {id}")))
    }

    pub async fn host_aggregate(
        &self,
        id: i64,
    ) -> DomainResult<crate::domain::topology::HostAggregate> {
        self.store.host_aggregate(id).await
    }

    pub async fn upsert_host_component(
        &self,
        host_id: i64,
        input: crate::domain::topology::CreateHostComponent,
    ) -> DomainResult<crate::domain::topology::HostComponent> {
        crate::domain::topology::validate_component_kind(&input.kind)?;
        require_text(&input.name, "name")?;
        let _ = self.get_host(host_id).await?;
        self.store.upsert_host_component(host_id, input).await
    }

    pub async fn list_host_components(
        &self,
        host_id: i64,
    ) -> DomainResult<Vec<crate::domain::topology::HostComponent>> {
        let _ = self.get_host(host_id).await?;
        self.store.list_host_components(host_id).await
    }

    pub async fn patch_host(
        &self,
        id: i64,
        patch: crate::domain::topology::PatchHost,
    ) -> DomainResult<crate::domain::topology::Host> {
        if let Some(ref role) = patch.role {
            crate::domain::topology::validate_host_role(role)?;
        }
        if let Some(ref status) = patch.status {
            crate::domain::topology::validate_host_status(status)?;
        }
        self.store.patch_host(id, patch).await
    }

    pub async fn delete_host(&self, id: i64) -> DomainResult<()> {
        self.store.delete_host(id).await
    }

    pub async fn add_address(
        &self,
        host_id: i64,
        input: crate::domain::topology::CreateAddress,
    ) -> DomainResult<crate::domain::topology::Address> {
        crate::domain::topology::validate_address(&input.kind, &input.value)?;
        let host = self.get_host(host_id).await?;
        self.store
            .add_address(host_id, host.engagement_id, input)
            .await
    }

    pub async fn add_port(
        &self,
        host_id: i64,
        input: crate::domain::topology::CreatePort,
    ) -> DomainResult<crate::domain::topology::Port> {
        crate::domain::topology::validate_port_proto(&input.proto, input.port)?;
        let _ = self.get_host(host_id).await?;
        self.store.add_port(host_id, input).await
    }

    pub async fn create_link(
        &self,
        engagement_id: i64,
        input: crate::domain::topology::CreateLink,
    ) -> DomainResult<crate::domain::topology::Link> {
        let _ = self.get_engagement(engagement_id).await?;
        let a_ty = crate::domain::topology::validate_endpoint_type(&input.endpoint_a_type)?;
        let b_ty = crate::domain::topology::validate_endpoint_type(&input.endpoint_b_type)?;
        let kind = input.kind.as_deref().unwrap_or("observed");
        crate::domain::topology::validate_link_kind(kind)?;
        if !self
            .store
            .endpoint_in_engagement(engagement_id, a_ty.as_str(), input.endpoint_a_id)
            .await?
        {
            return Err(DomainError::bad_request("endpoint_a not in engagement"));
        }
        if !self
            .store
            .endpoint_in_engagement(engagement_id, b_ty.as_str(), input.endpoint_b_id)
            .await?
        {
            return Err(DomainError::bad_request("endpoint_b not in engagement"));
        }
        self.store.create_link(engagement_id, input).await
    }

    pub async fn list_links(
        &self,
        engagement_id: i64,
    ) -> DomainResult<Vec<crate::domain::topology::Link>> {
        let _ = self.get_engagement(engagement_id).await?;
        self.store.list_links(engagement_id).await
    }

    pub async fn delete_link(&self, id: i64) -> DomainResult<()> {
        self.store.delete_link(id).await
    }

    pub async fn topology_snapshot(
        &self,
        engagement_id: i64,
    ) -> DomainResult<crate::domain::topology::TopologySnapshot> {
        let _ = self.get_engagement(engagement_id).await?;
        self.store.topology_snapshot(engagement_id).await
    }

    pub async fn topology_graph(
        &self,
        engagement_id: i64,
        vector_id: Option<i64>,
        collapse_ports: bool,
        format: &str,
    ) -> DomainResult<serde_json::Value> {
        let snap = self.topology_snapshot(engagement_id).await?;
        let (presences, vector_info) = if let Some(vid) = vector_id {
            let v = self.get_vector(vid).await?;
            if v.engagement_id != engagement_id {
                return Err(crate::domain::DomainError::bad_request(
                    "vector does not belong to engagement",
                ));
            }
            let info = crate::domain::topology::VectorNodeInfo {
                id: v.id,
                name: v.name.clone(),
                objective: v.objective.clone(),
                status: v.status.clone(),
                plan: v.plan.clone(),
                current_phase_index: v.current_phase_index,
            };
            (self.store.list_presences(vid).await?, Some(info))
        } else {
            (Vec::new(), None)
        };
        let open = self
            .store
            .list_findings_filtered(
                Some(engagement_id),
                None,
                &FindingListFilter {
                    status: Some("open".into()),
                    kind: None,
                    host_id: None,
                },
            )
            .await?;
        let mut open_issue_counts = std::collections::HashMap::new();
        for f in open {
            if let Some(hid) = f.host_id {
                *open_issue_counts.entry(hid).or_insert(0i64) += 1;
            }
        }
        let g = crate::domain::topology::project_graph(
            &snap,
            collapse_ports,
            &presences,
            &open_issue_counts,
            vector_info.as_ref(),
        );
        if format == "mermaid" {
            Ok(serde_json::json!({
                "format": "mermaid",
                "mermaid": crate::domain::topology::graph_to_mermaid(&g),
            }))
        } else {
            Ok(serde_json::to_value(g).unwrap())
        }
    }

    pub async fn topology_upsert(
        &self,
        engagement_id: i64,
        input: crate::domain::topology::TopologyUpsert,
    ) -> DomainResult<crate::domain::topology::IngestBatch> {
        let _ = self.get_engagement(engagement_id).await?;
        for h in &input.hosts {
            if let Some(ref role) = h.role {
                crate::domain::topology::validate_host_role(role)?;
            }
            if let Some(ref status) = h.status {
                crate::domain::topology::validate_host_status(status)?;
            }
            for a in &h.addresses {
                crate::domain::topology::validate_address(&a.kind, &a.value)?;
            }
            for p in &h.ports {
                crate::domain::topology::validate_port_proto(&p.proto, p.port)?;
            }
        }
        self.store.topology_upsert(engagement_id, input).await
    }

    pub async fn ingest_nmap(
        &self,
        engagement_id: i64,
        req: crate::domain::topology::NmapIngestRequest,
    ) -> DomainResult<crate::domain::topology::IngestBatch> {
        let upsert = crate::domain::topology::nmap_xml_to_upsert(
            &req.xml,
            req.source,
            req.segment_id,
            req.ledger_action_id,
        )?;
        self.topology_upsert(engagement_id, upsert).await
    }

    pub async fn ingest_endpoints(
        &self,
        engagement_id: i64,
        req: crate::domain::topology::EndpointsIngestRequest,
    ) -> DomainResult<crate::domain::topology::IngestBatch> {
        let upsert = crate::domain::topology::endpoints_to_upsert(&req)?;
        self.topology_upsert(engagement_id, upsert).await
    }

    pub async fn ingest_segments(
        &self,
        engagement_id: i64,
        req: crate::domain::topology::SegmentsIngestRequest,
    ) -> DomainResult<crate::domain::topology::IngestBatch> {
        let upsert = crate::domain::topology::segments_to_upsert(&req)?;
        self.topology_upsert(engagement_id, upsert).await
    }

    pub async fn ingest_dns(
        &self,
        engagement_id: i64,
        req: crate::domain::topology::DnsIngestRequest,
    ) -> DomainResult<crate::domain::topology::IngestBatch> {
        let upsert = crate::domain::topology::dns_records_to_upsert(&req)?;
        self.topology_upsert(engagement_id, upsert).await
    }

    pub async fn patch_finding_asset(
        &self,
        finding_id: i64,
        patch: crate::domain::topology::PatchFindingAsset,
    ) -> DomainResult<Finding> {
        let f = self
            .store
            .get_finding(finding_id)
            .await?
            .ok_or_else(|| DomainError::not_found(format!("finding {finding_id}")))?;
        if let Some(Some(hid)) = patch.host_id {
            let _ = self.get_host(hid).await?;
        }
        if let Some(Some(pid)) = patch.port_id {
            self.store
                .get_port(pid)
                .await?
                .ok_or_else(|| DomainError::not_found(format!("port {pid}")))?;
        }
        let _ = f;
        self.store
            .patch_finding_asset(finding_id, patch.host_id, patch.port_id)
            .await
    }

    pub async fn create_presence(
        &self,
        vector_id: i64,
        input: crate::domain::topology::CreateHostPresence,
    ) -> DomainResult<crate::domain::topology::HostPresence> {
        crate::domain::topology::validate_presence_kind(&input.kind)?;
        let vector = self.ensure_focus_writable(vector_id).await?;
        let host = self.get_host(input.host_id).await?;
        if host.engagement_id != vector.engagement_id {
            return Err(DomainError::bad_request(
                "host not in vector engagement",
            ));
        }
        self.store.create_presence(vector_id, input).await
    }

    /// Attack-path graph: phases → approaches → findings → ATT&CK techniques/tactics.
    pub async fn attack_graph(
        &self,
        vector_id: i64,
        format: &str,
    ) -> DomainResult<serde_json::Value> {
        let vector = self.get_vector(vector_id).await?;
        let approaches = self.list_approaches(vector_id).await?;
        let findings = self
            .list_vector_findings(
                vector_id,
                FindingListFilter {
                    status: None,
                    kind: None,
                    host_id: None,
                },
            )
            .await?;
        let mut technique_tactics: std::collections::HashMap<String, Vec<String>> =
            std::collections::HashMap::new();
        for f in &findings {
            if let Some(ref tid) = f.technique_id {
                if technique_tactics.contains_key(tid) {
                    continue;
                }
                if let Some(tech) = self.store.get_technique(tid).await? {
                    technique_tactics.insert(tid.clone(), tech.payload.tactic_ids);
                } else {
                    technique_tactics.insert(tid.clone(), vec![]);
                }
            }
        }
        let g = crate::domain::attack_graph::project_attack_graph(
            &vector,
            &approaches,
            &findings,
            &technique_tactics,
        );
        if format == "mermaid" {
            Ok(serde_json::json!({
                "format": "mermaid",
                "mermaid": crate::domain::topology::graph_to_mermaid(&g),
            }))
        } else {
            Ok(serde_json::to_value(g).unwrap())
        }
    }

    pub async fn list_presences(
        &self,
        vector_id: i64,
    ) -> DomainResult<Vec<crate::domain::topology::HostPresence>> {
        let _ = self.get_vector(vector_id).await?;
        self.store.list_presences(vector_id).await
    }

    pub async fn delete_presence(&self, id: i64) -> DomainResult<()> {
        self.store.delete_presence(id).await
    }
}

/// Soft RoE scope hint for an IP literal (not a hard gate).
fn soft_scope_hint(roe: &crate::domain::roe::RoeV1, ip: &str) -> Option<String> {
    use crate::domain::roe::TargetKind;
    let Ok(addr) = ip.parse::<std::net::IpAddr>() else {
        return None;
    };
    for t in &roe.targets.out_of_scope {
        if t.kind == TargetKind::Ip && t.value == ip {
            return Some("out_of_scope".into());
        }
        if t.kind == TargetKind::Cidr {
            if ip_in_cidr_prefix(addr, &t.value) {
                return Some("out_of_scope".into());
            }
        }
    }
    if roe.targets.in_scope.is_empty() {
        return Some("unknown_scope".into());
    }
    for t in &roe.targets.in_scope {
        if t.kind == TargetKind::Ip && t.value == ip {
            return Some("in_scope".into());
        }
        if t.kind == TargetKind::Cidr && ip_in_cidr_prefix(addr, &t.value) {
            return Some("in_scope".into());
        }
    }
    Some("unknown_scope".into())
}

fn ip_in_cidr_prefix(addr: std::net::IpAddr, cidr: &str) -> bool {
    let Some((net, prefix_s)) = cidr.split_once('/') else {
        return false;
    };
    let Ok(prefix) = prefix_s.parse::<u8>() else {
        return false;
    };
    match (addr, net.parse::<std::net::IpAddr>()) {
        (std::net::IpAddr::V4(a), Ok(std::net::IpAddr::V4(n))) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0u32
            } else {
                u32::MAX << (32 - prefix)
            };
            (u32::from(a) & mask) == (u32::from(n) & mask)
        }
        (std::net::IpAddr::V6(a), Ok(std::net::IpAddr::V6(n))) if prefix <= 128 => {
            let a = u128::from(a);
            let n = u128::from(n);
            let mask = if prefix == 0 {
                0u128
            } else {
                u128::MAX << (128 - prefix)
            };
            (a & mask) == (n & mask)
        }
        _ => false,
    }
}
