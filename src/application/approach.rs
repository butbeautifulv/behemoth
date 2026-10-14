use crate::domain::approach::ApproachStatus;
use crate::domain::{DomainError, DomainResult};

/// Sync guards for approach branching (no IO).
pub fn require_writable(status: &str) -> DomainResult<()> {
    let parsed = ApproachStatus::parse(status).ok_or_else(|| {
        DomainError::bad_request(format!("unknown approach status: {status}"))
    })?;
    if !parsed.allows_write() {
        return Err(DomainError::conflict(format!(
            "approach is {status}; writes forbidden"
        )));
    }
    Ok(())
}

pub fn can_fork(evidence_count: i64, reason: Option<&str>) -> DomainResult<()> {
    let has_reason = reason.map(|s| !s.trim().is_empty()).unwrap_or(false);
    if evidence_count < 1 && !has_reason {
        return Err(DomainError::conflict(
            "cannot fork: record action/finding on current approach or provide reason",
        ));
    }
    Ok(())
}

pub fn can_activate(status: &str) -> DomainResult<()> {
    match ApproachStatus::parse(status) {
        Some(ApproachStatus::Active) | Some(ApproachStatus::Superseded) => Ok(()),
        Some(ApproachStatus::DeadEnd) => Err(DomainError::conflict(
            "cannot activate a dead_end approach",
        )),
        Some(ApproachStatus::Merged) => Err(DomainError::conflict(
            "cannot activate a merged approach",
        )),
        None => Err(DomainError::bad_request(format!(
            "unknown approach status: {status}"
        ))),
    }
}

pub fn require_dead_end_reason(reason: &str) -> DomainResult<()> {
    if reason.trim().is_empty() {
        return Err(DomainError::bad_request(
            "dead-end reason must not be empty",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fork_needs_evidence_or_reason() {
        assert!(can_fork(0, None).is_err());
        assert!(can_fork(0, Some("osint dry")).is_ok());
        assert!(can_fork(1, None).is_ok());
    }

    #[test]
    fn dead_end_frozen() {
        assert!(require_writable("active").is_ok());
        assert!(require_writable("dead_end").is_err());
        assert!(can_activate("dead_end").is_err());
        assert!(can_activate("active").is_ok());
        assert!(can_activate("superseded").is_ok());
    }

    #[test]
    fn dead_end_reason_required() {
        assert!(require_dead_end_reason("  ").is_err());
        assert!(require_dead_end_reason("no ports open").is_ok());
    }
}
