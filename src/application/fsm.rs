use crate::domain::engagement::AttackVector;
use crate::domain::{DomainError, DomainResult};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdvanceOutcome {
    Advanced { from: String, to: Option<String>, new_index: i64 },
    Completed { from: String },
}

/// Deterministic advance guard.
///
/// Allowed when current phase has evidence_count >= 1, OR skip_reason is present.
/// No jumps; index only increments by 1.
pub fn can_advance(
    vector: &AttackVector,
    evidence_count: i64,
    skip_reason: Option<&str>,
) -> DomainResult<()> {
    if vector.status != "active" {
        return Err(DomainError::conflict(format!(
            "vector {} is not active (status={})",
            vector.id, vector.status
        )));
    }
    if vector.is_complete() {
        return Err(DomainError::conflict(
            "vector plan already completed; cannot advance",
        ));
    }
    let has_skip = skip_reason.map(|s| !s.trim().is_empty()).unwrap_or(false);
    if evidence_count < 1 && !has_skip {
        return Err(DomainError::conflict(
            "cannot advance: current phase has no action/finding; record work or provide skip_reason",
        ));
    }
    Ok(())
}

pub fn next_index_after_advance(vector: &AttackVector) -> AdvanceOutcome {
    let from = vector
        .current_phase()
        .unwrap_or("unknown")
        .to_string();
    let new_index = vector.current_phase_index + 1;
    if new_index >= vector.plan.len() as i64 {
        AdvanceOutcome::Completed { from }
    } else {
        let to = vector.plan.get(new_index as usize).cloned();
        AdvanceOutcome::Advanced {
            from,
            to,
            new_index,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::engagement::AttackVector;

    fn vec_at(index: i64) -> AttackVector {
        AttackVector {
            id: 1,
            engagement_id: 1,
            name: "v".into(),
            objective: "o".into(),
            status: "active".into(),
            current_phase_index: index,
            plan: vec![
                "pre_engagement".into(),
                "reconnaissance".into(),
                "reporting".into(),
            ],
            created_at: "t".into(),
            active_approach_id: Some(1),
            is_focus: None,
        }
    }

    #[test]
    fn rejects_empty_phase_without_skip() {
        let v = vec_at(0);
        let err = can_advance(&v, 0, None).unwrap_err();
        assert!(matches!(err, DomainError::Conflict(_)));
    }

    #[test]
    fn allows_with_evidence() {
        let v = vec_at(0);
        assert!(can_advance(&v, 1, None).is_ok());
    }

    #[test]
    fn allows_with_skip_reason() {
        let v = vec_at(0);
        assert!(can_advance(&v, 0, Some("blocked by ROE")).is_ok());
    }

    #[test]
    fn rejects_jump_completed() {
        let mut v = vec_at(3);
        v.current_phase_index = 3;
        assert!(can_advance(&v, 1, None).is_err());
    }

    #[test]
    fn advances_index() {
        let v = vec_at(0);
        match next_index_after_advance(&v) {
            AdvanceOutcome::Advanced { new_index, to, .. } => {
                assert_eq!(new_index, 1);
                assert_eq!(to.as_deref(), Some("reconnaissance"));
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn rejects_whitespace_only_skip() {
        let v = vec_at(0);
        assert!(can_advance(&v, 0, Some("   ")).is_err());
    }

    #[test]
    fn rejects_inactive_vector() {
        let mut v = vec_at(0);
        v.status = "completed".into();
        assert!(can_advance(&v, 1, None).is_err());
    }

    #[test]
    fn completes_on_last_advance() {
        let v = vec_at(2);
        match next_index_after_advance(&v) {
            AdvanceOutcome::Completed { from } => assert_eq!(from, "reporting"),
            other => panic!("unexpected {other:?}"),
        }
    }
}
