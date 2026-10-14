mod common;

use behemoth::application::AppServices;
use behemoth::domain::engagement::{CreateEngagement, CreateVector};
use behemoth::domain::ledger::{AdvanceRequest, AppendAction};
use std::sync::Arc;

async fn eng_vec(svc: &AppServices) -> (i64, i64) {
    let eng = svc
        .create_engagement(CreateEngagement {
            name: "load".into(),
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
                plan: vec![
                    "reconnaissance".into(),
                    "exploitation".into(),
                    "reporting".into(),
                ],
                    ..Default::default()
                },
        )
        .await
        .unwrap();
    (eng.id, vec.id)
}

#[tokio::test]
async fn concurrent_same_idempotency_key_one_row() {
    let store = common::memory_store().await;
    let svc = Arc::new(AppServices::new(store));
    let (_e, vid) = eng_vec(&svc).await;

    let mut handles = Vec::new();
    for _ in 0..32 {
        let s = Arc::clone(&svc);
        handles.push(tokio::spawn(async move {
            s.append_action(
                vid,
                AppendAction {
                    summary: "burst".into(),
                    body_json: serde_json::json!({}),
                    idempotency_key: Some("same-key".into()),
                    evidence_refs: vec![],
                },
            )
            .await
            .unwrap()
            .id
        }));
    }
    let mut ids = Vec::new();
    for h in handles {
        ids.push(h.await.unwrap());
    }
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), 1, "expected single ledger id, got {ids:?}");
    let ledger = svc.list_ledger(vid, 100).await.unwrap();
    let actions: Vec<_> = ledger.iter().filter(|e| e.kind == "action").collect();
    assert_eq!(actions.len(), 1);
}

#[tokio::test]
async fn concurrent_advance_does_not_skip_phases() {
    let store = common::memory_store().await;
    let svc = Arc::new(AppServices::new(store));
    let (_e, vid) = eng_vec(&svc).await;
    svc.append_action(
        vid,
        AppendAction {
            summary: "evidence".into(),
            body_json: serde_json::json!({}),
            idempotency_key: None,
            evidence_refs: vec![],
        },
    )
    .await
    .unwrap();

    let mut handles = Vec::new();
    for _ in 0..16 {
        let s = Arc::clone(&svc);
        handles.push(tokio::spawn(async move {
            s.advance(vid, AdvanceRequest { skip_reason: None }).await
        }));
    }
    let mut oks = 0;
    let mut conflicts = 0;
    for h in handles {
        match h.await.unwrap() {
            Ok(v) => {
                oks += 1;
                assert_eq!(v.current_phase_index, 1);
            }
            Err(e) => {
                conflicts += 1;
                assert!(
                    e.to_string().contains("concurrent")
                        || e.to_string().contains("no action")
                        || e.to_string().contains("not active")
                        || e.to_string().contains("completed"),
                    "unexpected err: {e}"
                );
            }
        }
    }
    assert_eq!(oks, 1, "exactly one advance should succeed, got oks={oks}");
    assert!(conflicts >= 1);
    let v = svc.get_vector(vid).await.unwrap();
    assert_eq!(v.current_phase_index, 1);
}

#[tokio::test]
async fn concurrent_orientation_with_writers() {
    let store = common::memory_store().await;
    let svc = Arc::new(AppServices::new(store));
    let (_e, vid) = eng_vec(&svc).await;

    let mut handles = Vec::new();
    for i in 0..32 {
        let s = Arc::clone(&svc);
        handles.push(tokio::spawn(async move {
            s.orientation(vid).await.unwrap();
            s.append_action(
                vid,
                AppendAction {
                    summary: format!("w{i}"),
                    body_json: serde_json::json!({}),
                    idempotency_key: Some(format!("k{i}")),
                    evidence_refs: vec![],
                },
            )
            .await
            .unwrap();
            s.orientation(vid).await.unwrap();
        }));
    }
    for h in handles {
        h.await.unwrap();
    }
    let ledger = svc.list_ledger(vid, 100).await.unwrap();
    assert!(ledger.len() >= 32);
}
