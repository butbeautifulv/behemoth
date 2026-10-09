use serde::Serialize;

#[derive(Clone, Debug, Serialize)]
pub struct MethodologyDomain {
    pub slug: String,
    pub name: String,
    pub description: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct MethodologySkill {
    pub name: String,
    pub subdomain: String,
    pub path: String,
    pub description: Option<String>,
    pub version: Option<String>,
    pub license: Option<String>,
}
