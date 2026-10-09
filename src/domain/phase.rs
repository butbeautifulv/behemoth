use std::collections::HashSet;
use std::sync::LazyLock;

use crate::domain::{DomainError, DomainResult};

/// Canonical engagement lifecycle phases (Anthropic skills–derived).
pub const CANONICAL_PHASES: &[&str] = &[
    "pre_engagement",
    "threat_modeling",
    "reconnaissance",
    "enumeration",
    "vulnerability_analysis",
    "exploitation",
    "post_exploitation",
    "objectives",
    "reporting",
];

static CANONICAL_PHASE_SET: LazyLock<HashSet<&'static str>> =
    LazyLock::new(|| CANONICAL_PHASES.iter().copied().collect());

static ENGAGEMENT_TYPE_SET: LazyLock<HashSet<&'static str>> =
    LazyLock::new(|| ENGAGEMENT_TYPES.iter().copied().collect());

pub type EngagementPhase = String;

pub fn canonical_phases() -> Vec<&'static str> {
    CANONICAL_PHASES.to_vec()
}

pub fn is_canonical_phase(phase: &str) -> bool {
    CANONICAL_PHASE_SET.contains(phase)
}

pub fn validate_plan(plan: &[String]) -> DomainResult<()> {
    if plan.is_empty() {
        return Err(DomainError::bad_request("plan must not be empty"));
    }
    for phase in plan {
        if !is_canonical_phase(phase) {
            return Err(DomainError::bad_request(format!(
                "unknown engagement phase: {phase}"
            )));
        }
    }
    Ok(())
}

pub const ENGAGEMENT_TYPES: &[&str] = &[
    "full_scope",
    "assumed_breach",
    "objective_based",
    "purple_team",
    "network_pentest",
    "web_pentest",
    "api_pentest",
    "mobile_pentest",
    "wireless_pentest",
    "social_engineering",
];

pub fn validate_engagement_type(t: &str) -> DomainResult<()> {
    if ENGAGEMENT_TYPE_SET.contains(t) {
        Ok(())
    } else {
        Err(DomainError::bad_request(format!(
            "unknown engagement type: {t}"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_known_phase_and_type() {
        assert!(is_canonical_phase("reconnaissance"));
        assert!(validate_engagement_type("network_pentest").is_ok());
        assert!(validate_plan(&["pre_engagement".into(), "reporting".into()]).is_ok());
    }

    #[test]
    fn rejects_empty_plan() {
        assert!(matches!(
            validate_plan(&[]),
            Err(DomainError::BadRequest(_))
        ));
    }

    #[test]
    fn rejects_unknown_phase_and_type() {
        assert!(matches!(
            validate_plan(&["not_a_phase".into()]),
            Err(DomainError::BadRequest(_))
        ));
        assert!(matches!(
            validate_engagement_type("nope"),
            Err(DomainError::BadRequest(_))
        ));
    }
}
