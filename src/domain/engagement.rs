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
}

#[derive(Clone, Debug, Deserialize)]
pub struct CreateVector {
    pub name: String,
    pub objective: String,
    pub plan: Vec<String>,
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
