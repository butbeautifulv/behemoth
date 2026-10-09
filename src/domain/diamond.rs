use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DiamondEventPayload {
    pub timestamp: String,
    pub adversary: String,
    pub capability: String,
    pub infrastructure: String,
    pub victim: String,
    pub activity: String,
    #[serde(default)]
    pub attack_technique_ids: Vec<String>,
    #[serde(default)]
    pub kill_chain_phase_ids: Vec<i64>,
    #[serde(default)]
    pub confidence: Option<f32>,
}

#[derive(Clone, Debug, Serialize)]
pub struct DiamondEvent {
    pub id: i64,
    #[serde(flatten)]
    pub payload: DiamondEventPayload,
}
