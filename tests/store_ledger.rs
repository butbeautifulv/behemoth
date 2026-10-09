mod common;

use behemoth::application::AppServices;
use behemoth::domain::engagement::{CreateEngagement, CreateVector};
use behemoth::domain::ledger::{AdvanceRequest, AppendAction};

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
