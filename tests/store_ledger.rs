mod common;

use behemoth::application::AppServices;
use behemoth::domain::attack::{CreateTactic, CreateTechnique, TacticPayload, TechniquePayload};
use behemoth::domain::engagement::{CreateEngagement, CreateVector};
use behemoth::domain::engagement::PatchEngagement;
use behemoth::domain::ledger::{
    AdvanceRequest, AppendAction, AppendFinding, PatchFindingRemediation,
};
use chrono::{DateTime, Utc};

#[tokio::test]
async fn eng_vector_action_advance() {
    let store = common::memory_store().await;
    let svc = AppServices::new(store);

    let eng = svc
        .create_engagement(CreateEngagement {
            name: "t".into(),
            engagement_type: "network_pentest".into(),
            roe_json: serde_json::json!({}),
            scope_json: serde_json::json!({}),
        })
        .await
        .unwrap();

    let vec = svc
        .create_vector(
            eng.id,
            CreateVector {
                name: "primary".into(),
                objective: "da".into(),
                plan: vec![
                    "pre_engagement".into(),
                    "reconnaissance".into(),
                    "reporting".into(),
                ],
                    ..Default::default()
                },
        )
        .await
        .unwrap();
    assert!(vec.active_approach_id.is_some());

    assert!(svc
        .advance(vec.id, AdvanceRequest { skip_reason: None })
        .await
        .is_err());

    svc.append_action(
        vec.id,
        AppendAction {
            summary: "scoped".into(),
            body_json: serde_json::json!({}),
            idempotency_key: None,
            evidence_refs: vec![],
        },
    )
    .await
    .unwrap();

    let advanced = svc
        .advance(vec.id, AdvanceRequest { skip_reason: None })
        .await
        .unwrap();
    assert_eq!(advanced.current_phase_index, 1);
    assert_eq!(advanced.current_phase(), Some("reconnaissance"));

    let ori = svc.orientation(vec.id).await.unwrap();
    assert!(!ori.approaches.is_empty());
    assert!(ori.active_approach.is_some());
}

#[tokio::test]
async fn fork_approach_keeps_history() {
    let store = common::memory_store().await;
    let svc = AppServices::new(store);
    let eng = svc
        .create_engagement(CreateEngagement {
            name: "t".into(),
            engagement_type: "network_pentest".into(),
            roe_json: serde_json::json!({}),
            scope_json: serde_json::json!({}),
        })
        .await
        .unwrap();
    let vec = svc
        .create_vector(
            eng.id,
            CreateVector {
                name: "v".into(),
                objective: "o".into(),
                plan: vec!["reconnaissance".into(), "reporting".into()],
                ..Default::default()
            },
        )
        .await
        .unwrap();

    svc.append_action(
        vec.id,
        AppendAction {
            summary: "nmap failed".into(),
            body_json: serde_json::json!({}),
            idempotency_key: None,
            evidence_refs: vec![],
        },
    )
    .await
    .unwrap();

    let forked = svc
        .fork_approach(
            vec.id,
            behemoth::domain::approach::ForkApproach {
                name: "osint".into(),
                reason: Some("ports filtered".into()),
                mark_parent_dead_end: true,
            },
        )
        .await
        .unwrap();
    assert_eq!(forked.name, "osint");

    let ori = svc.orientation(vec.id).await.unwrap();
    assert!(ori.approaches.iter().any(|a| a.status == "dead_end"));
    assert_eq!(
        ori.active_approach.as_ref().map(|a| a.name.as_str()),
        Some("osint")
    );
}

#[tokio::test]
async fn finding_remediation_and_soc_handoff() {
    let store = common::memory_store().await;
    let svc = AppServices::new(store);

    svc.create_tactic(CreateTactic {
        tactic_id: "TA0001".into(),
        payload: TacticPayload {
            name: "Initial Access".into(),
            short_name: "initial-access".into(),
            description: String::new(),
            url: None,
        },
    })
    .await
    .unwrap();
    svc.create_technique(CreateTechnique {
        technique_id: "T1190".into(),
        payload: TechniquePayload {
            name: "Exploit Public-Facing Application".into(),
            tactic_ids: vec!["TA0001".into()],
            platforms: vec![],
            description: String::new(),
            url: None,
        },
    })
    .await
    .unwrap();

    let eng = svc
        .create_engagement(CreateEngagement {
            name: "t".into(),
            engagement_type: "network_pentest".into(),
            roe_json: serde_json::json!({}),
            scope_json: serde_json::json!({}),
        })
        .await
        .unwrap();
    let vec = svc
        .create_vector(
            eng.id,
            CreateVector {
                name: "v".into(),
                objective: "da".into(),
                plan: vec!["reconnaissance".into()],
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let (_entry, finding) = svc
        .append_finding(
            vec.id,
            AppendFinding {
                title: "open 445".into(),
                summary: "smb".into(),
                severity: "medium".into(),
                body_json: serde_json::json!({}),
                technique_id: Some("T1190".into()),
                kill_chain_phase_id: None,
                diamond_event_id: None,
                remediation: None,
                idempotency_key: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let ori = svc.orientation(vec.id).await.unwrap();
    assert!(ori.findings_without_remediation.contains(&finding.id));
    assert!(svc.soc_handoff(vec.id, None, None).await.unwrap().findings.is_empty());

    let patched = svc
        .patch_finding_remediation(
            finding.id,
            PatchFindingRemediation {
                remediation: Some("  filter 445  ".into()),
            },
        )
        .await
        .unwrap();
    assert_eq!(patched.remediation.as_deref(), Some("filter 445"));

    let handoff = svc.soc_handoff(vec.id, None, None).await.unwrap();
    assert_eq!(handoff.findings.len(), 1);
    assert_eq!(handoff.findings[0].tactic_ids, vec!["TA0001".to_string()]);
    assert_eq!(handoff.findings[0].remediation, "filter 445");

    let ori2 = svc.orientation(vec.id).await.unwrap();
    assert!(ori2.findings_without_remediation.is_empty());
}

#[tokio::test]
async fn roe_v1_gaps_clear_after_patch() {
    let store = common::memory_store().await;
    let svc = AppServices::new(store);
    let eng = svc
        .create_engagement(CreateEngagement {
            name: "roe".into(),
            engagement_type: "network_pentest".into(),
            roe_json: serde_json::json!({}),
            scope_json: serde_json::json!({"cidrs": ["10.0.0.0/8"]}),
        })
        .await
        .unwrap();
    assert_eq!(
        eng.roe_json["targets"]["in_scope"][0]["value"],
        "10.0.0.0/8"
    );

    let vec = svc
        .create_vector(
            eng.id,
            CreateVector {
                name: "v".into(),
                objective: "o".into(),
                plan: vec!["reconnaissance".into()],
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let now = DateTime::parse_from_rfc3339("2026-06-15T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let ori = svc.orientation_at(vec.id, now).await.unwrap();
    assert!(ori.roe_gaps.contains(&"missing_purpose_goal".into()));
    assert!(!ori.roe_gaps.contains(&"no_in_scope_targets".into()));

    svc.patch_engagement(
        eng.id,
        PatchEngagement {
            name: None,
            status: None,
            roe_json: Some(serde_json::json!({
                "version": 1,
                "purpose": { "goal": "find domain admin path" },
                "targets": {
                    "in_scope": [{ "kind": "cidr", "value": "10.0.0.0/8" }],
                    "out_of_scope": [{ "kind": "ip", "value": "10.0.0.1" }]
                },
                "communications": {
                    "emergency_contact": "soc@example.com",
                    "stop_conditions": ["prod impact"]
                }
            })),
            scope_json: None,
            started_at: None,
            ended_at: None,
        },
    )
    .await
    .unwrap();

    let ori2 = svc.orientation_at(vec.id, now).await.unwrap();
    assert!(!ori2.roe_gaps.contains(&"no_in_scope_targets".into()));
    assert!(!ori2.roe_gaps.contains(&"missing_purpose_goal".into()));
    assert!(!ori2.roe_gaps.contains(&"missing_emergency_contact".into()));
    assert!(!ori2.roe_gaps.contains(&"missing_stop_conditions".into()));
    assert_eq!(ori2.roe.purpose.goal.as_deref(), Some("find domain admin path"));
}
