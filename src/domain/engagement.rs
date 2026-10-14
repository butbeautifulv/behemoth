use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Engagement {
    pub id: i64,
    pub name: String,
    #[serde(rename = "type")]
    pub engagement_type: String,
    pub status: String,
    pub roe_json: serde_json::Value,
    pub scope_json: serde_json::Value,
    pub created_at: String,
    pub started_at: Option<String>,
    pub ended_at: Option<String>,
    /// Hard depth-first: only this vector accepts writes while active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub focus_vector_id: Option<i64>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct CreateEngagement {
    pub name: String,
    #[serde(rename = "type")]
    pub engagement_type: String,
    #[serde(default = "default_json_object")]
    pub roe_json: serde_json::Value,
    #[serde(default = "default_json_object")]
    pub scope_json: serde_json::Value,
}

#[derive(Clone, Debug, Deserialize)]
pub struct PatchEngagement {
    pub name: Option<String>,
    pub status: Option<String>,
    pub roe_json: Option<serde_json::Value>,
    pub scope_json: Option<serde_json::Value>,
    pub started_at: Option<String>,
    pub ended_at: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AttackVector {
    pub id: i64,
    pub engagement_id: i64,
    pub name: String,
    pub objective: String,
    pub status: String,
    pub current_phase_index: i64,
    pub plan: Vec<String>,
    pub created_at: String,
    #[serde(default)]
    pub active_approach_id: Option<i64>,
    /// Set by list/get when engagement focus is known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_focus: Option<bool>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct CreateVector {
    pub name: String,
    pub objective: String,
    pub plan: Vec<String>,
    /// When focus is an active vector, require supersede + reason (≥20 chars).
    #[serde(default)]
    pub supersede_focus: bool,
    #[serde(default)]
    pub supersede_reason: Option<String>,
}

impl Default for CreateVector {
    fn default() -> Self {
        Self {
            name: String::new(),
            objective: String::new(),
            plan: Vec::new(),
            supersede_focus: false,
            supersede_reason: None,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct SetFocusRequest {
    pub vector_id: i64,
    pub reason: String,
}

/// Engagement-level orientation for agents (pick focus before vector work).
#[derive(Clone, Debug, Serialize)]
pub struct EngagementOrientation {
    pub engagement: Engagement,
    pub focus_vector_id: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub focus_vector: Option<AttackVector>,
    pub vectors: Vec<EngagementVectorSummary>,
    pub blockers: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct EngagementVectorSummary {
    pub id: i64,
    pub name: String,
    pub status: String,
    pub current_phase: Option<String>,
    pub current_phase_index: i64,
    pub is_focus: bool,
}

pub const FOCUS_REASON_MIN: usize = 20;

pub fn validate_focus_reason(reason: &str) -> crate::domain::DomainResult<()> {
    let t = reason.trim();
    if t.chars().count() < FOCUS_REASON_MIN {
        return Err(crate::domain::DomainError::bad_request(format!(
            "focus/supersede reason must be at least {FOCUS_REASON_MIN} characters"
        )));
    }
    Ok(())
}

/// True when creating a new vector would conflict with an active focus.
pub fn focus_is_busy(focus: Option<&AttackVector>) -> bool {
    matches!(focus, Some(v) if v.status == "active")
}

pub fn require_focus_writable(
    eng: &Engagement,
    vector_id: i64,
) -> crate::domain::DomainResult<()> {
    match eng.focus_vector_id {
        Some(fid) if fid == vector_id => Ok(()),
        Some(fid) => Err(crate::domain::DomainError::conflict(format!(
            "not_focus_vector: writes only allowed on focus_vector_id={fid} (got {vector_id})"
        ))),
        None => Err(crate::domain::DomainError::conflict(format!(
            "focus_vector_required: engagement {} has no focus; POST /engagements/{}/focus first",
            eng.id, eng.id
        ))),
    }
}

fn default_json_object() -> serde_json::Value {
    serde_json::json!({})
}

impl AttackVector {
    pub fn current_phase(&self) -> Option<&str> {
        self.plan
            .get(self.current_phase_index as usize)
            .map(|s| s.as_str())
    }

    pub fn next_phase(&self) -> Option<&str> {
        self.plan
            .get(self.current_phase_index as usize + 1)
            .map(|s| s.as_str())
    }

    pub fn is_complete(&self) -> bool {
        self.current_phase_index >= self.plan.len() as i64
    }
}
