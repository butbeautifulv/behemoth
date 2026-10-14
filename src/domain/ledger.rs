use serde::{Deserialize, Serialize};

use crate::domain::{DomainError, DomainResult};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LedgerKind {
    Action,
    Finding,
    PhaseTransition,
    Decision,
    Evidence,
    SkillInvoked,
}

impl LedgerKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Action => "action",
            Self::Finding => "finding",
            Self::PhaseTransition => "phase_transition",
            Self::Decision => "decision",
            Self::Evidence => "evidence",
            Self::SkillInvoked => "skill_invoked",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "action" => Some(Self::Action),
            "finding" => Some(Self::Finding),
            "phase_transition" => Some(Self::PhaseTransition),
            "decision" => Some(Self::Decision),
            "evidence" => Some(Self::Evidence),
            "skill_invoked" => Some(Self::SkillInvoked),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    Vuln,
    Misconfig,
    Exposure,
    WeakCred,
    Info,
}

impl FindingKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Vuln => "vuln",
            Self::Misconfig => "misconfig",
            Self::Exposure => "exposure",
            Self::WeakCred => "weak_cred",
            Self::Info => "info",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "vuln" => Some(Self::Vuln),
            "misconfig" => Some(Self::Misconfig),
            "exposure" => Some(Self::Exposure),
            "weak_cred" => Some(Self::WeakCred),
            "info" => Some(Self::Info),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FindingStatus {
    Open,
    Remediated,
    Accepted,
    FalsePositive,
}

impl FindingStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Remediated => "remediated",
            Self::Accepted => "accepted",
            Self::FalsePositive => "false_positive",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "open" => Some(Self::Open),
            "remediated" => Some(Self::Remediated),
            "accepted" => Some(Self::Accepted),
            "false_positive" => Some(Self::FalsePositive),
            _ => None,
        }
    }

    pub fn is_closed(&self) -> bool {
        !matches!(self, Self::Open)
    }
}

pub fn validate_finding_kind(kind: &str) -> DomainResult<()> {
    FindingKind::parse(kind)
        .ok_or_else(|| DomainError::bad_request(format!("invalid finding kind '{kind}'")))?;
    Ok(())
}

pub fn validate_finding_status(status: &str) -> DomainResult<()> {
    FindingStatus::parse(status)
        .ok_or_else(|| DomainError::bad_request(format!("invalid finding status '{status}'")))?;
    Ok(())
}

#[derive(Clone, Debug, Serialize)]
pub struct LedgerEntry {
    pub id: i64,
    pub engagement_id: i64,
    pub vector_id: i64,
    pub phase: String,
    pub kind: String,
    pub summary: String,
    pub body_json: serde_json::Value,
    pub created_at: String,
    pub idempotency_key: Option<String>,
    #[serde(default)]
    pub approach_id: Option<i64>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EvidenceRef {
    /// url | ticket | file | note | other
    pub kind: String,
    pub value: String,
    #[serde(default)]
    pub note: Option<String>,
}

pub fn merge_evidence_refs(
    mut body: serde_json::Value,
    refs: &[EvidenceRef],
) -> Result<serde_json::Value, crate::domain::DomainError> {
    if refs.is_empty() {
        return Ok(body);
    }
    for r in refs {
        let kind = r.kind.trim();
        let value = r.value.trim();
        if kind.is_empty() || value.is_empty() {
            return Err(crate::domain::DomainError::bad_request(
                "evidence_refs entries require non-empty kind and value",
            ));
        }
        if !matches!(
            kind,
            "url" | "ticket" | "file" | "note" | "other"
        ) {
            return Err(crate::domain::DomainError::bad_request(format!(
                "invalid evidence_refs kind '{kind}' (url|ticket|file|note|other)"
            )));
        }
    }
    if !body.is_object() {
        body = serde_json::json!({});
    }
    body.as_object_mut()
        .unwrap()
        .insert(
            "evidence_refs".into(),
            serde_json::to_value(refs).unwrap_or(serde_json::json!([])),
        );
    Ok(body)
}

pub fn evidence_refs_from_body(body: &serde_json::Value) -> Vec<EvidenceRef> {
    body.get("evidence_refs")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default()
}

#[derive(Clone, Debug, Deserialize)]
pub struct AppendAction {
    pub summary: String,
    #[serde(default = "default_json_object")]
    pub body_json: serde_json::Value,
    #[serde(default)]
    pub idempotency_key: Option<String>,
    #[serde(default)]
    pub evidence_refs: Vec<EvidenceRef>,
}

impl Default for AppendAction {
    fn default() -> Self {
        Self {
            summary: String::new(),
            body_json: default_json_object(),
            idempotency_key: None,
            evidence_refs: vec![],
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct AppendFinding {
    pub title: String,
    pub summary: String,
    #[serde(default = "default_severity")]
    pub severity: String,
    #[serde(default = "default_json_object")]
    pub body_json: serde_json::Value,
    #[serde(default)]
    pub technique_id: Option<String>,
    #[serde(default)]
    pub kill_chain_phase_id: Option<i64>,
    #[serde(default)]
    pub diamond_event_id: Option<i64>,
    /// Defender/SOC-facing fix; blank/whitespace treated as absent.
    #[serde(default)]
    pub remediation: Option<String>,
    #[serde(default)]
    pub idempotency_key: Option<String>,
    #[serde(default = "default_finding_kind")]
    pub kind: String,
    #[serde(default = "default_finding_status")]
    pub status: String,
    #[serde(default)]
    pub cve_id: Option<String>,
    #[serde(default)]
    pub cwe_id: Option<String>,
    #[serde(default)]
    pub component: Option<String>,
    #[serde(default)]
    pub host_id: Option<i64>,
    #[serde(default)]
    pub port_id: Option<i64>,
    #[serde(default)]
    pub evidence_refs: Vec<EvidenceRef>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct PatchFindingRemediation {
    /// Set to a non-empty string, or null/empty to clear.
    pub remediation: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct PatchFindingIssue {
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub cve_id: Option<Option<String>>,
    #[serde(default)]
    pub cwe_id: Option<Option<String>>,
    #[serde(default)]
    pub component: Option<Option<String>>,
    #[serde(default)]
    pub fix_note: Option<Option<String>>,
    #[serde(default)]
    pub verified_at: Option<Option<String>>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct AdvanceRequest {
    #[serde(default)]
    pub skip_reason: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Finding {
    pub id: i64,
    pub ledger_entry_id: i64,
    pub severity: String,
    pub title: String,
    pub technique_id: Option<String>,
    pub kill_chain_phase_id: Option<i64>,
    pub diamond_event_id: Option<i64>,
    pub remediation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port_id: Option<i64>,
    pub kind: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cve_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwe_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub component: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix_note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_at: Option<String>,
}

#[derive(Clone, Debug, Serialize, Default)]
pub struct IssuesSummary {
    pub open_by_kind: serde_json::Map<String, serde_json::Value>,
    pub open_without_remediation: Vec<i64>,
    pub open_unbound: Vec<i64>,
    pub recently_remediated: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct Orientation {
    pub engagement: crate::domain::engagement::Engagement,
    pub vector: crate::domain::engagement::AttackVector,
    pub current_phase: Option<String>,
    pub next_phase: Option<String>,
    pub blockers: Vec<String>,
    pub recent_entries: Vec<LedgerEntry>,
    pub open_findings: Vec<Finding>,
    /// Open findings still missing a SOC-facing remediation.
    pub findings_without_remediation: Vec<i64>,
    /// Parsed Rules of Engagement (RoeV1).
    pub roe: crate::domain::roe::RoeV1,
    /// Soft completeness / validity gaps (stable string ids).
    pub roe_gaps: Vec<String>,
    pub active_approach: Option<crate::domain::approach::VectorApproach>,
    pub approaches: Vec<crate::domain::approach::VectorApproach>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topology: Option<crate::domain::topology::TopologySummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issues: Option<IssuesSummary>,
    pub focus_vector_id: Option<i64>,
    pub is_focus: bool,
}

#[derive(Clone, Debug, Default)]
pub struct FindingListFilter {
    pub status: Option<String>,
    pub kind: Option<String>,
    pub host_id: Option<i64>,
}

fn default_json_object() -> serde_json::Value {
    serde_json::json!({})
}

fn default_severity() -> String {
    "info".into()
}

fn default_finding_kind() -> String {
    "info".into()
}

fn default_finding_status() -> String {
    "open".into()
}

impl Default for AppendFinding {
    fn default() -> Self {
        Self {
            title: String::new(),
            summary: String::new(),
            severity: default_severity(),
            body_json: default_json_object(),
            technique_id: None,
            kill_chain_phase_id: None,
            diamond_event_id: None,
            remediation: None,
            idempotency_key: None,
            kind: default_finding_kind(),
            status: default_finding_status(),
            cve_id: None,
            cwe_id: None,
            component: None,
            host_id: None,
            port_id: None,
            evidence_refs: vec![],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_kinds_and_status() {
        assert!(validate_finding_kind("vuln").is_ok());
        assert!(validate_finding_kind("nope").is_err());
        assert!(validate_finding_status("remediated").is_ok());
        assert!(FindingStatus::parse("false_positive").unwrap().is_closed());
    }
}
