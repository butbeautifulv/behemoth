use crate::domain::attack::TechniquePayload;
use crate::domain::diamond::DiamondEventPayload;
use crate::domain::kill_chain::PhasePayload;
use crate::domain::{DomainError, DomainResult};

pub fn require_text(value: &str, field: &str) -> DomainResult<()> {
    if value.trim().is_empty() {
        return Err(DomainError::bad_request(format!(
            "{field} must not be empty"
        )));
    }
    Ok(())
}

/// Blank / whitespace-only optional text becomes `None`.
pub fn normalize_optional_text(value: Option<String>) -> Option<String> {
    value.and_then(|s| {
        let t = s.trim();
        if t.is_empty() {
            None
        } else {
            Some(t.to_string())
        }
    })
}

pub fn validate_phase_payload(payload: &PhasePayload) -> DomainResult<()> {
    require_text(&payload.name, "name")
}

pub fn validate_tactic_id(id: &str) -> DomainResult<()> {
    let suffix = id.strip_prefix("TA").unwrap_or("");
    if suffix.is_empty() || !suffix.chars().all(|c| c.is_ascii_digit()) {
        return Err(DomainError::bad_request(
            "Invalid ATT&CK tactic ID; expected a format such as TA0001",
        ));
    }
    Ok(())
}

pub fn validate_technique_id(id: &str) -> DomainResult<()> {
    let suffix = id.strip_prefix('T').unwrap_or("");
    let starts_with_digit = suffix
        .chars()
        .next()
        .map(|c| c.is_ascii_digit())
        .unwrap_or(false);
    if !starts_with_digit || id.chars().any(|c| c.is_whitespace()) {
        return Err(DomainError::bad_request(
            "Invalid ATT&CK technique ID; expected a format such as T1059 or T1059.001",
        ));
    }
    Ok(())
}

pub fn validate_event_payload_shape(payload: &DiamondEventPayload) -> DomainResult<()> {
    require_text(&payload.timestamp, "timestamp")?;
    require_text(&payload.adversary, "adversary")?;
    require_text(&payload.capability, "capability")?;
    require_text(&payload.infrastructure, "infrastructure")?;
    require_text(&payload.victim, "victim")?;
    require_text(&payload.activity, "activity")?;
    if let Some(confidence) = payload.confidence {
        if !confidence.is_finite() || !(0.0..=1.0).contains(&confidence) {
            return Err(DomainError::bad_request(
                "confidence must be between 0.0 and 1.0",
            ));
        }
    }
    for technique_id in &payload.attack_technique_ids {
        validate_technique_id(technique_id)?;
    }
    Ok(())
}

pub fn validate_technique_payload_shape(payload: &TechniquePayload) -> DomainResult<()> {
    require_text(&payload.name, "name")?;
    for tactic_id in &payload.tactic_ids {
        validate_tactic_id(tactic_id)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::attack::TechniquePayload;
    use crate::domain::diamond::DiamondEventPayload;

    #[test]
    fn tactic_and_technique_ids() {
        assert!(validate_tactic_id("TA0001").is_ok());
        assert!(validate_tactic_id("T0001").is_err());
        assert!(validate_technique_id("T1059").is_ok());
        assert!(validate_technique_id("T1059.001").is_ok());
        assert!(validate_technique_id("TA0001").is_err());
        assert!(validate_technique_id("T 1059").is_err());
    }

    #[test]
    fn normalize_optional_text_trims_blank() {
        assert_eq!(
            normalize_optional_text(Some("  fix  ".into())),
            Some("fix".into())
        );
        assert_eq!(normalize_optional_text(Some("   ".into())), None);
        assert_eq!(normalize_optional_text(None), None);
    }

    #[test]
    fn require_text_and_confidence() {
        assert!(require_text("  x ", "f").is_ok());
        assert!(require_text("   ", "f").is_err());
        let mut payload = DiamondEventPayload {
            timestamp: "t".into(),
            adversary: "a".into(),
            capability: "c".into(),
            infrastructure: "i".into(),
            victim: "v".into(),
            activity: "act".into(),
            attack_technique_ids: vec!["T1059".into()],
            kill_chain_phase_ids: vec![],
            confidence: Some(1.5),
        };
        assert!(validate_event_payload_shape(&payload).is_err());
        payload.confidence = Some(0.5);
        assert!(validate_event_payload_shape(&payload).is_ok());
    }

    #[test]
    fn technique_payload_needs_name() {
        let bad = TechniquePayload {
            name: "".into(),
            tactic_ids: vec![],
            platforms: vec![],
            description: String::new(),
            url: None,
        };
        assert!(validate_technique_payload_shape(&bad).is_err());
    }
}
