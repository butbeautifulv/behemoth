use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PhasePayload {
    pub name: String,
    pub order: u32,
    #[serde(default)]
    pub description: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct KillChainPhase {
    pub id: i64,
    #[serde(flatten)]
    pub payload: PhasePayload,
}
