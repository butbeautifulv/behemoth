use serde::Serialize;

/// Vector-scoped package of findings for SOC export.
#[derive(Clone, Debug, Serialize)]
pub struct SocHandoff {
    pub engagement_id: i64,
    pub vector_id: i64,
    pub objective: String,
    pub findings: Vec<SocHandoffFinding>,
}

#[derive(Clone, Debug, Serialize)]
pub struct SocHandoffFinding {
    pub finding_id: i64,
    pub title: String,
    pub severity: String,
    pub technique_id: Option<String>,
    /// Resolved from ATT&CK technique_tactic join; empty if no technique.
    pub tactic_ids: Vec<String>,
    pub remediation: String,
    pub kind: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cve_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_id: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_refs: Vec<crate::domain::ledger::EvidenceRef>,
}
