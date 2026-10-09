use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TacticPayload {
    pub name: String,
    pub short_name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub url: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct AttackTactic {
    pub tactic_id: String,
    #[serde(flatten)]
    pub payload: TacticPayload,
}

#[derive(Clone, Debug, Deserialize)]
pub struct CreateTactic {
    pub tactic_id: String,
    #[serde(flatten)]
    pub payload: TacticPayload,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TechniquePayload {
    pub name: String,
    #[serde(default)]
    pub tactic_ids: Vec<String>,
    #[serde(default)]
    pub platforms: Vec<String>,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub url: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct AttackTechnique {
    pub technique_id: String,
    #[serde(flatten)]
    pub payload: TechniquePayload,
}

#[derive(Clone, Debug, Deserialize)]
pub struct CreateTechnique {
    pub technique_id: String,
    #[serde(flatten)]
    pub payload: TechniquePayload,
}
