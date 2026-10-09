use serde::{Deserialize, Serialize};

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

#[derive(Clone, Debug, Deserialize)]
pub struct AppendAction {
    pub summary: String,
    #[serde(default = "default_json_object")]
    pub body_json: serde_json::Value,
    #[serde(default)]
    pub idempotency_key: Option<String>,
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
    #[serde(default)]
    pub idempotency_key: Option<String>,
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
    pub active_approach: Option<crate::domain::approach::VectorApproach>,
    pub approaches: Vec<crate::domain::approach::VectorApproach>,
}

fn default_json_object() -> serde_json::Value {
    serde_json::json!({})
}

fn default_severity() -> String {
    "info".into()
}
