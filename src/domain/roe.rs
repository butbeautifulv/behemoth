use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::domain::{DomainError, DomainResult};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ActionStatus {
    Allow,
    AllowWithRestrictions,
    RequiresApproval,
    Prohibited,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    Ip,
    Cidr,
    Host,
    Url,
    Domain,
    Cloud,
    Other,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SecretsPolicy {
    Redact,
    Vault,
    Prohibited,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RoeTarget {
    pub kind: TargetKind,
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct RoePurpose {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goal: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_outcome: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct RoeAuthorization {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorized_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct RoeTargets {
    #[serde(default)]
    pub in_scope: Vec<RoeTarget>,
    #[serde(default)]
    pub out_of_scope: Vec<RoeTarget>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RoeWindow {
    pub start: String,
    pub end: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct RoeSchedule {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
    #[serde(default)]
    pub windows: Vec<RoeWindow>,
    #[serde(default)]
    pub source_ips: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RoeActionPolicy {
    pub reconnaissance: ActionStatus,
    pub network_scanning: ActionStatus,
    pub vulnerability_assessment: ActionStatus,
    pub exploitation: ActionStatus,
    pub privilege_escalation: ActionStatus,
    pub lateral_movement: ActionStatus,
    pub persistence: ActionStatus,
    pub credential_testing: ActionStatus,
    pub social_engineering: ActionStatus,
    pub denial_of_service: ActionStatus,
    pub data_exfiltration: ActionStatus,
    pub destructive_changes: ActionStatus,
}

impl Default for RoeActionPolicy {
    fn default() -> Self {
        Self {
            reconnaissance: ActionStatus::AllowWithRestrictions,
            network_scanning: ActionStatus::AllowWithRestrictions,
            vulnerability_assessment: ActionStatus::RequiresApproval,
            exploitation: ActionStatus::RequiresApproval,
            privilege_escalation: ActionStatus::RequiresApproval,
            lateral_movement: ActionStatus::RequiresApproval,
            persistence: ActionStatus::RequiresApproval,
            credential_testing: ActionStatus::RequiresApproval,
            social_engineering: ActionStatus::RequiresApproval,
            denial_of_service: ActionStatus::Prohibited,
            data_exfiltration: ActionStatus::Prohibited,
            destructive_changes: ActionStatus::Prohibited,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct RoeCommunications {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channels: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub emergency_contact: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub customer_contact: Option<String>,
    #[serde(default)]
    pub stop_conditions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume_authority: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct RoeDataHandling {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collect_min_evidence: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secrets: Option<SecretsPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention_notes: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct RoeAgentNotes {
    #[serde(default)]
    pub human_approval_categories: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autonomy_limits: Option<String>,
}

/// Machine-readable Rules of Engagement (NIST-trimmed, version 1).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RoeV1 {
    pub version: u32,
    #[serde(default)]
    pub purpose: RoePurpose,
    #[serde(default)]
    pub authorization: RoeAuthorization,
    #[serde(default)]
    pub targets: RoeTargets,
    #[serde(default)]
    pub schedule: RoeSchedule,
    #[serde(default)]
    pub action_policy: RoeActionPolicy,
    #[serde(default)]
    pub restrictions: Vec<String>,
    #[serde(default)]
    pub communications: RoeCommunications,
    #[serde(default)]
    pub data_handling: RoeDataHandling,
    #[serde(default)]
    pub assumptions: Vec<String>,
    #[serde(default)]
    pub risks: Vec<String>,
    #[serde(default)]
    pub agent_notes: RoeAgentNotes,
}

impl Default for RoeV1 {
    fn default() -> Self {
        default_roe()
    }
}

pub fn default_roe() -> RoeV1 {
    RoeV1 {
        version: 1,
        purpose: RoePurpose::default(),
        authorization: RoeAuthorization::default(),
        targets: RoeTargets::default(),
        schedule: RoeSchedule::default(),
        action_policy: RoeActionPolicy::default(),
        restrictions: Vec::new(),
        communications: RoeCommunications::default(),
        data_handling: RoeDataHandling::default(),
        assumptions: Vec::new(),
        risks: Vec::new(),
        agent_notes: RoeAgentNotes::default(),
    }
}

/// Deep-merge `patch` into `base` (objects recursively; patch wins on scalars/arrays).
fn deep_merge(base: &mut serde_json::Value, patch: &serde_json::Value) {
    match (base, patch) {
        (serde_json::Value::Object(base_map), serde_json::Value::Object(patch_map)) => {
            for (k, v) in patch_map {
                match base_map.get_mut(k) {
                    Some(bv) => deep_merge(bv, v),
                    None => {
                        base_map.insert(k.clone(), v.clone());
                    }
                }
            }
        }
        (base_slot, patch_val) => {
            *base_slot = patch_val.clone();
        }
    }
}

fn trim_opt(s: Option<String>) -> Option<String> {
    s.and_then(|v| {
        let t = v.trim();
        if t.is_empty() {
            None
        } else {
            Some(t.to_string())
        }
    })
}

fn trim_list(items: Vec<String>) -> Vec<String> {
    items
        .into_iter()
        .filter_map(|s| {
            let t = s.trim();
            if t.is_empty() {
                None
            } else {
                Some(t.to_string())
            }
        })
        .collect()
}

fn normalize_target(t: RoeTarget) -> DomainResult<Option<RoeTarget>> {
    let value = t.value.trim();
    if value.is_empty() {
        return Err(DomainError::bad_request(
            "roe target value must not be empty",
        ));
    }
    Ok(Some(RoeTarget {
        kind: t.kind,
        value: value.to_string(),
        notes: trim_opt(t.notes),
    }))
}

fn parse_rfc3339(label: &str, raw: &str) -> DomainResult<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(raw.trim())
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|_| {
            DomainError::bad_request(format!(
                "roe {label} must be RFC3339 datetime, got {raw:?}"
            ))
        })
}

/// Normalize and validate client `roe_json`. Empty/`{}` → [`default_roe`].
pub fn normalize_and_validate_roe(raw: serde_json::Value) -> DomainResult<RoeV1> {
    if raw.is_null() || raw == serde_json::json!({}) {
        return Ok(default_roe());
    }
    if !raw.is_object() {
        return Err(DomainError::bad_request("roe_json must be a JSON object"));
    }
    let mut merged = serde_json::to_value(default_roe()).map_err(|e| {
        DomainError::bad_request(format!("failed to serialize default roe: {e}"))
    })?;
    deep_merge(&mut merged, &raw);
    let mut roe: RoeV1 = serde_json::from_value(merged).map_err(|e| {
        DomainError::bad_request(format!("invalid roe_json: {e}"))
    })?;
    if roe.version != 1 {
        return Err(DomainError::bad_request(
            "roe version must be 1",
        ));
    }

    roe.purpose.goal = trim_opt(roe.purpose.goal.take());
    roe.purpose.expected_outcome = trim_opt(roe.purpose.expected_outcome.take());
    roe.authorization.authorized_by = trim_opt(roe.authorization.authorized_by.take());
    roe.authorization.organization = trim_opt(roe.authorization.organization.take());
    roe.authorization.valid_from = trim_opt(roe.authorization.valid_from.take());
    roe.authorization.valid_until = trim_opt(roe.authorization.valid_until.take());
    roe.authorization.notes = trim_opt(roe.authorization.notes.take());
    roe.schedule.timezone = trim_opt(roe.schedule.timezone.take());
    roe.schedule.notes = trim_opt(roe.schedule.notes.take());
    roe.schedule.source_ips = trim_list(std::mem::take(&mut roe.schedule.source_ips));
    roe.communications.channels = trim_opt(roe.communications.channels.take());
    roe.communications.emergency_contact =
        trim_opt(roe.communications.emergency_contact.take());
    roe.communications.customer_contact =
        trim_opt(roe.communications.customer_contact.take());
    roe.communications.resume_authority =
        trim_opt(roe.communications.resume_authority.take());
    roe.communications.stop_conditions =
        trim_list(std::mem::take(&mut roe.communications.stop_conditions));
    roe.data_handling.retention_notes = trim_opt(roe.data_handling.retention_notes.take());
    roe.agent_notes.autonomy_limits = trim_opt(roe.agent_notes.autonomy_limits.take());
    roe.agent_notes.human_approval_categories =
        trim_list(std::mem::take(&mut roe.agent_notes.human_approval_categories));
    roe.restrictions = trim_list(std::mem::take(&mut roe.restrictions));
    roe.assumptions = trim_list(std::mem::take(&mut roe.assumptions));
    roe.risks = trim_list(std::mem::take(&mut roe.risks));

    let mut in_scope = Vec::new();
    for t in std::mem::take(&mut roe.targets.in_scope) {
        if let Some(nt) = normalize_target(t)? {
            in_scope.push(nt);
        }
    }
    let mut out_of_scope = Vec::new();
    for t in std::mem::take(&mut roe.targets.out_of_scope) {
        if let Some(nt) = normalize_target(t)? {
            out_of_scope.push(nt);
        }
    }
    roe.targets.in_scope = in_scope;
    roe.targets.out_of_scope = out_of_scope;

    for (i, w) in roe.schedule.windows.iter().enumerate() {
        let start = parse_rfc3339(&format!("schedule.windows[{i}].start"), &w.start)?;
        let end = parse_rfc3339(&format!("schedule.windows[{i}].end"), &w.end)?;
        if start >= end {
            return Err(DomainError::bad_request(format!(
                "roe schedule.windows[{i}]: start must be before end"
            )));
        }
    }
    // Re-store trimmed RFC3339 originals (already trimmed via parse check)
    for w in &mut roe.schedule.windows {
        w.start = w.start.trim().to_string();
        w.end = w.end.trim().to_string();
    }

    if let Some(ref vf) = roe.authorization.valid_from {
        let _ = parse_rfc3339("authorization.valid_from", vf)?;
        roe.authorization.valid_from = Some(vf.trim().to_string());
    }
    if let Some(ref vu) = roe.authorization.valid_until {
        let _ = parse_rfc3339("authorization.valid_until", vu)?;
        roe.authorization.valid_until = Some(vu.trim().to_string());
    }

    Ok(roe)
}

pub fn roe_to_value(roe: &RoeV1) -> DomainResult<serde_json::Value> {
    serde_json::to_value(roe).map_err(|e| {
        DomainError::bad_request(format!("failed to serialize roe: {e}"))
    })
}

pub fn scope_mirror_from_roe(roe: &RoeV1) -> serde_json::Value {
    serde_json::json!({
        "in_scope": roe.targets.in_scope,
        "out_of_scope": roe.targets.out_of_scope,
    })
}

/// If RoE has no in_scope targets, import legacy `scope_json.cidrs` as cidr targets.
pub fn import_legacy_cidrs(scope: &serde_json::Value, roe: &mut RoeV1) {
    if !roe.targets.in_scope.is_empty() {
        return;
    }
    let Some(cidrs) = scope.get("cidrs").and_then(|v| v.as_array()) else {
        return;
    };
    for c in cidrs {
        if let Some(s) = c.as_str() {
            let t = s.trim();
            if !t.is_empty() {
                roe.targets.in_scope.push(RoeTarget {
                    kind: TargetKind::Cidr,
                    value: t.to_string(),
                    notes: Some("imported from legacy scope_json.cidrs".into()),
                });
            }
        }
    }
}

pub fn parse_roe_from_stored(raw: &serde_json::Value) -> RoeV1 {
    normalize_and_validate_roe(raw.clone()).unwrap_or_else(|_| default_roe())
}

pub fn compute_roe_gaps(roe: &RoeV1, now: DateTime<Utc>) -> Vec<String> {
    let mut gaps = Vec::new();
    if roe.targets.in_scope.is_empty() {
        gaps.push("no_in_scope_targets".into());
    }
    if roe.targets.out_of_scope.is_empty() {
        gaps.push("no_out_of_scope_declared".into());
    }
    if roe.purpose.goal.as_ref().map(|s| s.is_empty()).unwrap_or(true) {
        gaps.push("missing_purpose_goal".into());
    }
    if roe
        .communications
        .emergency_contact
        .as_ref()
        .map(|s| s.is_empty())
        .unwrap_or(true)
    {
        gaps.push("missing_emergency_contact".into());
    }
    if roe.communications.stop_conditions.is_empty() {
        gaps.push("missing_stop_conditions".into());
    }
    if let Some(ref vu) = roe.authorization.valid_until {
        if let Ok(dt) = DateTime::parse_from_rfc3339(vu) {
            if dt.with_timezone(&Utc) < now {
                gaps.push("authorization_expired".into());
            }
        }
    }
    if let Some(ref vf) = roe.authorization.valid_from {
        if let Ok(dt) = DateTime::parse_from_rfc3339(vf) {
            if dt.with_timezone(&Utc) > now {
                gaps.push("authorization_not_yet_valid".into());
            }
        }
    }
    gaps
}

/// True when schedule windows are set and `now` is outside all of them.
pub fn outside_roe_testing_window(roe: &RoeV1, now: DateTime<Utc>) -> bool {
    if roe.schedule.windows.is_empty() {
        return false;
    }
    !roe.schedule.windows.iter().any(|w| {
        let start = DateTime::parse_from_rfc3339(&w.start)
            .map(|d| d.with_timezone(&Utc))
            .ok();
        let end = DateTime::parse_from_rfc3339(&w.end)
            .map(|d| d.with_timezone(&Utc))
            .ok();
        match (start, end) {
            (Some(s), Some(e)) => now >= s && now < e,
            _ => false,
        }
    })
}

/// Hard-gate reasons for `BEHEMOTH_ROE_HARD_GATES` (advance returns 409).
pub fn hard_gate_violation(roe: &RoeV1, now: DateTime<Utc>) -> Option<&'static str> {
    if let Some(ref vu) = roe.authorization.valid_until {
        if let Ok(dt) = DateTime::parse_from_rfc3339(vu) {
            if dt.with_timezone(&Utc) < now {
                return Some("roe_hard_gate: authorization_expired");
            }
        }
    }
    if let Some(ref vf) = roe.authorization.valid_from {
        if let Ok(dt) = DateTime::parse_from_rfc3339(vf) {
            if dt.with_timezone(&Utc) > now {
                return Some("roe_hard_gate: authorization_not_yet_valid");
            }
        }
    }
    if outside_roe_testing_window(roe, now) {
        return Some("roe_hard_gate: outside_roe_testing_window");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn empty_object_gets_defaults() {
        let roe = normalize_and_validate_roe(json!({})).unwrap();
        assert_eq!(roe.version, 1);
        assert_eq!(roe.action_policy.denial_of_service, ActionStatus::Prohibited);
        assert_eq!(
            roe.action_policy.reconnaissance,
            ActionStatus::AllowWithRestrictions
        );
    }

    #[test]
    fn rejects_unknown_field() {
        let err = normalize_and_validate_roe(json!({"version": 1, "nope": true})).unwrap_err();
        assert!(err.to_string().contains("invalid roe_json"));
    }

    #[test]
    fn rejects_version_2() {
        let err = normalize_and_validate_roe(json!({"version": 2})).unwrap_err();
        assert!(err.to_string().contains("version must be 1"));
    }

    #[test]
    fn rejects_bad_action_status() {
        let err = normalize_and_validate_roe(json!({
            "action_policy": { "exploitation": "yeet" }
        }))
        .unwrap_err();
        assert!(err.to_string().contains("invalid roe_json"));
    }

    #[test]
    fn rejects_window_start_after_end() {
        let err = normalize_and_validate_roe(json!({
            "schedule": {
                "windows": [{
                    "start": "2026-06-01T12:00:00Z",
                    "end": "2026-06-01T11:00:00Z"
                }]
            }
        }))
        .unwrap_err();
        assert!(err.to_string().contains("start must be before end"));
    }

    #[test]
    fn imports_legacy_cidrs() {
        let mut roe = default_roe();
        import_legacy_cidrs(&json!({"cidrs": ["10.0.0.0/8", "  "]}), &mut roe);
        assert_eq!(roe.targets.in_scope.len(), 1);
        assert_eq!(roe.targets.in_scope[0].kind, TargetKind::Cidr);
        assert_eq!(roe.targets.in_scope[0].value, "10.0.0.0/8");
        let scope = scope_mirror_from_roe(&roe);
        assert_eq!(scope["in_scope"][0]["value"], "10.0.0.0/8");
    }

    #[test]
    fn gaps_and_window_blocker() {
        let roe = default_roe();
        let now = DateTime::parse_from_rfc3339("2026-06-15T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let gaps = compute_roe_gaps(&roe, now);
        assert!(gaps.contains(&"no_in_scope_targets".into()));
        assert!(gaps.contains(&"missing_purpose_goal".into()));
        assert!(!outside_roe_testing_window(&roe, now));

        let mut with_window = default_roe();
        with_window.schedule.windows.push(RoeWindow {
            start: "2026-06-01T00:00:00Z".into(),
            end: "2026-06-02T00:00:00Z".into(),
        });
        assert!(outside_roe_testing_window(&with_window, now));
    }

    #[test]
    fn hard_gate_expired_and_window() {
        let now = DateTime::parse_from_rfc3339("2026-06-15T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let mut roe = default_roe();
        assert!(hard_gate_violation(&roe, now).is_none());

        roe.authorization.valid_until = Some("2026-01-01T00:00:00Z".into());
        assert_eq!(
            hard_gate_violation(&roe, now),
            Some("roe_hard_gate: authorization_expired")
        );

        let mut windowed = default_roe();
        windowed.schedule.windows.push(RoeWindow {
            start: "2026-06-01T00:00:00Z".into(),
            end: "2026-06-02T00:00:00Z".into(),
        });
        assert_eq!(
            hard_gate_violation(&windowed, now),
            Some("roe_hard_gate: outside_roe_testing_window")
        );
    }
}
