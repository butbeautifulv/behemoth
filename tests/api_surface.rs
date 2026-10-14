mod common;

use behemoth::application::AppServices;
use behemoth::domain::approach::{DeadEndRequest, ForkApproach};
use behemoth::domain::attack::{CreateTactic, CreateTechnique, TacticPayload, TechniquePayload};
use behemoth::domain::engagement::{CreateEngagement, CreateVector, PatchEngagement};
use behemoth::domain::ledger::{AdvanceRequest, AppendAction, AppendFinding, PatchFindingRemediation};

fn svc_store() -> impl std::future::Future<Output = AppServices> {
    async {
        let store = common::memory_store().await;
        AppServices::new(store)
    }
}

#[tokio::test]
async fn methodology_empty() {
    let svc = svc_store().await;
    assert!(svc.list_domains().await.unwrap().is_empty());
    assert!(svc.list_skills().await.unwrap().is_empty());
}

#[tokio::test]
async fn cti_delete_technique_blocked_by_finding() {
    let svc = svc_store().await;
    svc.create_tactic(CreateTactic {
        tactic_id: "TA0001".into(),
        payload: TacticPayload {
            name: "IA".into(),
            short_name: "ia".into(),
            description: String::new(),
            url: None,
        },
    })
    .await
    .unwrap();
    svc.create_technique(CreateTechnique {
        technique_id: "T1190".into(),
        payload: TechniquePayload {
            name: "Exploit".into(),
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
            name: "e".into(),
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
                plan: vec!["reconnaissance".into()],
                ..Default::default()
            },
        )
        .await
        .unwrap();
    svc.append_finding(
        vec.id,
        AppendFinding {
            title: "x".into(),
            summary: "y".into(),
            severity: "low".into(),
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
    let err = svc.delete_technique("T1190").await.unwrap_err();
    assert!(err.to_string().contains("findings"), "{err}");
}

#[tokio::test]
async fn roe_patch_full_replace_wipes_targets() {
    let svc = svc_store().await;
    let eng = svc
        .create_engagement(CreateEngagement {
            name: "e".into(),
            engagement_type: "network_pentest".into(),
            roe_json: serde_json::json!({}),
            scope_json: serde_json::json!({"cidrs": ["10.0.0.0/8"]}),
        })
        .await
        .unwrap();
    assert!(!eng.roe_json["targets"]["in_scope"]
        .as_array()
        .unwrap()
        .is_empty());
    let patched = svc
        .patch_engagement(
            eng.id,
            PatchEngagement {
                name: None,
                status: None,
                roe_json: Some(serde_json::json!({
                    "version": 1,
                    "purpose": { "goal": "only goal" }
                })),
                scope_json: None,
                started_at: None,
                ended_at: None,
            },
        )
        .await
        .unwrap();
    assert!(
        patched.roe_json["targets"]["in_scope"]
            .as_array()
            .unwrap()
            .is_empty(),
        "full replace must wipe targets: {}",
        patched.roe_json
    );
    assert_eq!(patched.roe_json["purpose"]["goal"], "only goal");
}

#[tokio::test]
async fn approach_activate_single_active_and_dead_end_active_blocked() {
    let svc = svc_store().await;
    let eng = svc
        .create_engagement(CreateEngagement {
            name: "e".into(),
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
            summary: "try".into(),
            body_json: serde_json::json!({}),
            idempotency_key: None,
            evidence_refs: vec![],
        },
    )
    .await
    .unwrap();
    let parent = vec.active_approach_id.unwrap();
    let forked = svc
        .fork_approach(
            vec.id,
            ForkApproach {
                name: "alt".into(),
                reason: Some("retry".into()),
                mark_parent_dead_end: false,
            },
        )
        .await
        .unwrap();
    let approaches = svc.list_approaches(vec.id).await.unwrap();
    let actives: Vec<_> = approaches.iter().filter(|a| a.status == "active").collect();
    assert_eq!(actives.len(), 1);
    assert_eq!(actives[0].id, forked.id);
    assert!(approaches.iter().any(|a| a.id == parent && a.status == "superseded"));

    let err = svc
        .dead_end_approach(
            vec.id,
            forked.id,
            DeadEndRequest {
                reason: "nope".into(),
            },
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("active approach"), "{err}");

    svc.activate_approach(vec.id, parent).await.unwrap();
    let approaches = svc.list_approaches(vec.id).await.unwrap();
    let actives: Vec<_> = approaches.iter().filter(|a| a.status == "active").collect();
    assert_eq!(actives.len(), 1);
    assert_eq!(actives[0].id, parent);
}

#[tokio::test]
async fn advance_reuses_main_approach_no_spam() {
    let svc = svc_store().await;
    let eng = svc
        .create_engagement(CreateEngagement {
            name: "e".into(),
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
    for _ in 0..2 {
        svc.append_action(
            vec.id,
            AppendAction {
                summary: "work".into(),
                body_json: serde_json::json!({}),
                idempotency_key: None,
                evidence_refs: vec![],
            },
        )
        .await
        .unwrap();
        svc.advance(vec.id, AdvanceRequest { skip_reason: None })
            .await
            .unwrap();
    }
    let approaches = svc.list_approaches(vec.id).await.unwrap();
    let mains: Vec<_> = approaches.iter().filter(|a| a.name == "main").collect();
    // one main per phase visited (recon created at vector create, exploit, reporting)
    assert!(
        mains.len() <= 3,
        "expected <=3 main approaches, got {}",
        mains.len()
    );
    let actives: Vec<_> = approaches.iter().filter(|a| a.status == "active").collect();
    assert_eq!(actives.len(), 1);
}

#[tokio::test]
async fn completed_vector_rejects_actions() {
    let svc = svc_store().await;
    let eng = svc
        .create_engagement(CreateEngagement {
            name: "e".into(),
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
                plan: vec!["reporting".into()],
                ..Default::default()
            },
        )
        .await
        .unwrap();
    svc.append_action(
        vec.id,
        AppendAction {
            summary: "done".into(),
            body_json: serde_json::json!({}),
            idempotency_key: None,
            evidence_refs: vec![],
        },
    )
    .await
    .unwrap();
    let done = svc
        .advance(vec.id, AdvanceRequest { skip_reason: None })
        .await
        .unwrap();
    assert_eq!(done.status, "completed");
    let err = svc
        .append_action(
            vec.id,
            AppendAction {
                summary: "late".into(),
                body_json: serde_json::json!({}),
                idempotency_key: None,
                evidence_refs: vec![],
            },
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("not active"), "{err}");
}

#[tokio::test]
async fn cross_vector_same_idempotency_key_allowed() {
    let svc = svc_store().await;
    let eng = svc
        .create_engagement(CreateEngagement {
            name: "e".into(),
            engagement_type: "network_pentest".into(),
            roe_json: serde_json::json!({}),
            scope_json: serde_json::json!({}),
        })
        .await
        .unwrap();
    let mk = |name: &str, supersede: bool| CreateVector {
        name: name.into(),
        objective: "o".into(),
        plan: vec!["reconnaissance".into()],
        supersede_focus: supersede,
        supersede_reason: if supersede {
            Some("switching focus to test idempotency scope".into())
        } else {
            None
        },
        ..Default::default()
    };
    let v1 = svc.create_vector(eng.id, mk("a", false)).await.unwrap();
    let a1 = svc
        .append_action(
            v1.id,
            AppendAction {
                summary: "a".into(),
                body_json: serde_json::json!({}),
                idempotency_key: Some("shared".into()),
                evidence_refs: vec![],
            },
        )
        .await
        .unwrap();
    let v2 = svc.create_vector(eng.id, mk("b", true)).await.unwrap();
    let a2 = svc
        .append_action(
            v2.id,
            AppendAction {
                summary: "b".into(),
                body_json: serde_json::json!({}),
                idempotency_key: Some("shared".into()),
                evidence_refs: vec![],
            },
        )
        .await
        .unwrap();
    assert_ne!(a1.id, a2.id);
}

#[tokio::test]
async fn focus_busy_create_and_non_focus_write() {
    use behemoth::domain::engagement::SetFocusRequest;
    let svc = svc_store().await;
    let eng = svc
        .create_engagement(CreateEngagement {
            name: "focus".into(),
            engagement_type: "network_pentest".into(),
            roe_json: serde_json::json!({}),
            scope_json: serde_json::json!({}),
        })
        .await
        .unwrap();
    let v1 = svc
        .create_vector(
            eng.id,
            CreateVector {
                name: "deep".into(),
                objective: "o".into(),
                plan: vec!["reconnaissance".into(), "enumeration".into()],
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let busy = svc
        .create_vector(
            eng.id,
            CreateVector {
                name: "hop".into(),
                objective: "o".into(),
                plan: vec!["reconnaissance".into()],
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert!(
        busy.to_string().contains("focus_vector_busy"),
        "{busy}"
    );
    let v2 = svc
        .create_vector(
            eng.id,
            CreateVector {
                name: "hop".into(),
                objective: "o".into(),
                plan: vec!["reconnaissance".into()],
                supersede_focus: true,
                supersede_reason: Some("park deep vector to try alternate path".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let eng2 = svc.get_engagement(eng.id).await.unwrap();
    assert_eq!(eng2.focus_vector_id, Some(v2.id));
    let shelved = svc.get_vector(v1.id).await.unwrap();
    assert_eq!(shelved.status, "shelved");
    let denied = svc
        .append_action(
            v1.id,
            AppendAction {
                summary: "on shelved".into(),
                body_json: serde_json::json!({}),
                idempotency_key: None,
                evidence_refs: vec![],
            },
        )
        .await
        .unwrap_err();
    assert!(
        denied.to_string().contains("not_focus_vector"),
        "{denied}"
    );
    let eng3 = svc
        .set_focus(
            eng.id,
            SetFocusRequest {
                vector_id: v1.id,
                reason: "resume deepest vector after shelving hop".into(),
            },
        )
        .await
        .unwrap();
    assert_eq!(eng3.focus_vector_id, Some(v1.id));
    assert_eq!(svc.get_vector(v1.id).await.unwrap().status, "active");
    assert_eq!(svc.get_vector(v2.id).await.unwrap().status, "shelved");
    let ori = svc.engagement_orientation(eng.id).await.unwrap();
    assert_eq!(ori.focus_vector_id, Some(v1.id));
    assert!(ori.vectors.iter().any(|v| v.id == v1.id && v.is_focus));
}

#[tokio::test]
async fn completed_focus_allows_new_vector() {
    let svc = svc_store().await;
    let eng = svc
        .create_engagement(CreateEngagement {
            name: "done".into(),
            engagement_type: "network_pentest".into(),
            roe_json: serde_json::json!({}),
            scope_json: serde_json::json!({}),
        })
        .await
        .unwrap();
    let v1 = svc
        .create_vector(
            eng.id,
            CreateVector {
                name: "one".into(),
                objective: "o".into(),
                plan: vec!["reconnaissance".into()],
                ..Default::default()
            },
        )
        .await
        .unwrap();
    svc.append_action(
        v1.id,
        AppendAction {
            summary: "done recon".into(),
            body_json: serde_json::json!({}),
            idempotency_key: None,
            evidence_refs: vec![],
        },
    )
    .await
    .unwrap();
    svc.advance(
        v1.id,
        behemoth::domain::ledger::AdvanceRequest { skip_reason: None },
    )
    .await
    .unwrap();
    assert_eq!(svc.get_vector(v1.id).await.unwrap().status, "completed");
    let v2 = svc
        .create_vector(
            eng.id,
            CreateVector {
                name: "two".into(),
                objective: "o".into(),
                plan: vec!["reconnaissance".into()],
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        svc.get_engagement(eng.id).await.unwrap().focus_vector_id,
        Some(v2.id)
    );
}

#[tokio::test]
async fn remediation_clear_and_ledger_order() {
    let svc = svc_store().await;
    let eng = svc
        .create_engagement(CreateEngagement {
            name: "e".into(),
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
                plan: vec!["reconnaissance".into()],
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let (_e, f) = svc
        .append_finding(
            vec.id,
            AppendFinding {
                title: "t".into(),
                summary: "s".into(),
                severity: "info".into(),
                body_json: serde_json::json!({}),
                technique_id: None,
                kill_chain_phase_id: None,
                diamond_event_id: None,
                remediation: Some("fix it".into()),
                idempotency_key: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let cleared = svc
        .patch_finding_remediation(
            f.id,
            PatchFindingRemediation {
                remediation: Some("  ".into()),
            },
        )
        .await
        .unwrap();
    assert!(cleared.remediation.is_none());
    assert!(svc.soc_handoff(vec.id, None, None).await.unwrap().findings.is_empty());
    let ledger = svc.list_ledger(vec.id, 10).await.unwrap();
    assert!(!ledger.is_empty());
    // newest first
    if ledger.len() >= 2 {
        assert!(ledger[0].id >= ledger[1].id);
    }
}
