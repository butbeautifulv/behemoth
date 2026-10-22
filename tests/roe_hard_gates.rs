mod common;

use behemoth::application::AppServices;
use behemoth::domain::engagement::{CreateEngagement, CreateVector, PatchEngagement};
use behemoth::domain::ledger::{AdvanceRequest, AppendAction};
use serde_json::json;

#[tokio::test]
async fn hard_gates_off_allows_expired_roe_advance() {
    let store = common::memory_store().await;
    let svc = AppServices::new(store);
    let eng = svc
        .create_engagement(CreateEngagement {
            name: "roe-off".into(),
            engagement_type: "network_pentest".into(),
            roe_json: json!({
                "authorization": {"valid_until": "2020-01-01T00:00:00Z"},
                "purpose": {"goal": "x"},
                "targets": {
                    "in_scope": [{"kind":"cidr","value":"10.0.0.0/8"}],
                    "out_of_scope": [{"kind":"cidr","value":"192.168.0.0/16"}]
                },
                "communications": {
                    "emergency_contact": "a@b.c",
                    "stop_conditions": ["stop"]
                }
            }),
            scope_json: json!({}),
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
            summary: "did work".into(),
            body_json: json!({}),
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
}

#[tokio::test]
async fn hard_gates_on_blocks_expired_roe_advance() {
    let store = common::memory_store().await;
    let svc = AppServices::new(store).with_roe_hard_gates(true);
    let eng = svc
        .create_engagement(CreateEngagement {
            name: "roe-on".into(),
            engagement_type: "network_pentest".into(),
            roe_json: json!({
                "authorization": {"valid_until": "2020-01-01T00:00:00Z"},
                "purpose": {"goal": "x"},
                "targets": {
                    "in_scope": [{"kind":"cidr","value":"10.0.0.0/8"}],
                    "out_of_scope": [{"kind":"cidr","value":"192.168.0.0/16"}]
                },
                "communications": {
                    "emergency_contact": "a@b.c",
                    "stop_conditions": ["stop"]
                }
            }),
            scope_json: json!({}),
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
            summary: "did work".into(),
            body_json: json!({}),
            idempotency_key: None,
            evidence_refs: vec![],
        },
    )
    .await
    .unwrap();
    let err = svc
        .advance(vec.id, AdvanceRequest { skip_reason: None })
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("roe_hard_gate"),
        "unexpected: {err}"
    );

    // Clear expiry via patch — advance should work after.
    svc.patch_engagement(
        eng.id,
        PatchEngagement {
            name: None,
            status: None,
            roe_json: Some(json!({
                "authorization": {"valid_until": "2099-01-01T00:00:00Z"},
                "purpose": {"goal": "x"},
                "targets": {
                    "in_scope": [{"kind":"cidr","value":"10.0.0.0/8"}],
                    "out_of_scope": [{"kind":"cidr","value":"192.168.0.0/16"}]
                },
                "communications": {
                    "emergency_contact": "a@b.c",
                    "stop_conditions": ["stop"]
                }
            })),
            scope_json: None,
            started_at: None,
            ended_at: None,
        },
    )
    .await
    .unwrap();
    let advanced = svc
        .advance(vec.id, AdvanceRequest { skip_reason: None })
        .await
        .unwrap();
    assert_eq!(advanced.current_phase_index, 1);
}
