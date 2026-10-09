use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ApproachStatus {
    Active,
    DeadEnd,
    Superseded,
    Merged,
}

impl ApproachStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::DeadEnd => "dead_end",
            Self::Superseded => "superseded",
            Self::Merged => "merged",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "active" => Some(Self::Active),
            "dead_end" => Some(Self::DeadEnd),
            "superseded" => Some(Self::Superseded),
            "merged" => Some(Self::Merged),
            _ => None,
        }
    }

    pub fn allows_write(&self) -> bool {
        matches!(self, Self::Active)
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct VectorApproach {
    pub id: i64,
    pub vector_id: i64,
    pub parent_approach_id: Option<i64>,
    pub phase: String,
    pub name: String,
    pub status: String,
    pub reason: Option<String>,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_count: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_summary: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct ForkApproach {
    pub name: String,
    #[serde(default)]
    pub reason: Option<String>,
    /// When true (default), mark current active approach dead_end.
    #[serde(default = "default_true")]
    pub mark_parent_dead_end: bool,
}

#[derive(Clone, Debug, Deserialize)]
pub struct DeadEndRequest {
    pub reason: String,
}

fn default_true() -> bool {
    true
}
