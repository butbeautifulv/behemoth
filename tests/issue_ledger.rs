use behemoth::application::AppServices;
use behemoth::domain::engagement::{CreateEngagement, CreateVector};
use behemoth::domain::ledger::{
    AppendFinding, FindingListFilter, PatchFindingIssue, PatchFindingRemediation,
};
use behemoth::domain::topology::{CreateHost, CreateHostComponent, CreateSegment};
use behemoth::infrastructure::turso::TursoStore;

async fn services() -> AppServices {
    let path = format!(
        "/tmp/behemoth-issue-{}-{}.db",
        std::process::id(),
        uuid_like()
    );
    let store = TursoStore::open(&path).await.expect("open");
    AppServices::new(store)
}

fn uuid_like() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64
}

async fn eng_vector(svc: &AppServices) -> (i64, i64) {
    let e = svc
        .create_engagement(CreateEngagement {
            name: "issue".into(),
            engagement_type: "network_pentest".into(),
            roe_json: serde_json::json!({
                "version": 1,
                "purpose": {"goal": "lab"},
                "authorization": {"authorized_by": "t"},
                "targets": {
                    "in_scope": [{"kind": "cidr", "value": "10.0.0.0/8"}],
                    "out_of_scope": [{"kind": "ip", "value": "10.0.0.1"}]
                }
            }),
            scope_json: serde_json::json!({}),
        })
        .await
        .unwrap();
    let v = svc
        .create_vector(
            e.id,
            CreateVector {
                name: "v1".into(),
                objective: "issues".into(),
                plan: vec![
                    "reconnaissance".into(),
                    "enumeration".into(),
                    "reporting".into(),
                ],
                    ..Default::default()
                },
        )
        .await
        .unwrap();
    (e.id, v.id)
}

#[tokio::test]
async fn append_issue_fields_bind_host_and_transition() {
    let svc = services().await;
    let (eid, vid) = eng_vector(&svc).await;
    let seg = svc
        .create_segment(
            eid,
            CreateSegment {
                name: "lan".into(),
                cidrs: vec!["10.0.0.0/24".into()],
                vlan: None,
                notes: None,
                source: Some("test".into()),
            },
        )
        .await
        .unwrap();
    let host = svc
        .create_host(
            eid,
            CreateHost {
                segment_id: Some(seg.id),
                hostname: Some("web".into()),
                role: Some("server".into()),
                status: Some("observed".into()),
                tags: vec![],
                external_key: None,
                source: None,
                addresses: vec![],
            },
        )
        .await
        .unwrap();

    let (_e, f) = svc
        .append_finding(
            vid,
            AppendFinding {
                title: "CVE-2024-1".into(),
                summary: "rce".into(),
                severity: "high".into(),
                kind: "vuln".into(),
                cve_id: Some("CVE-2024-0001".into()),
                cwe_id: Some("CWE-79".into()),
                component: Some("nginx".into()),
                host_id: Some(host.id),
                remediation: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(f.kind, "vuln");
    assert_eq!(f.status, "open");
    assert_eq!(f.host_id, Some(host.id));
    assert_eq!(f.cve_id.as_deref(), Some("CVE-2024-0001"));

    let listed = svc
        .list_vector_findings(
            vid,
            FindingListFilter {
                status: Some("open".into()),
                kind: Some("vuln".into()),
                host_id: Some(host.id),
            },
        )
        .await
        .unwrap();
    assert_eq!(listed.len(), 1);

    let patched = svc
        .patch_finding_issue(
            f.id,
            PatchFindingIssue {
                status: Some("remediated".into()),
                fix_note: Some(Some("patched package".into())),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(patched.status, "remediated");
    assert!(patched.verified_at.is_some());
    assert_eq!(patched.fix_note.as_deref(), Some("patched package"));

    let open = svc
        .list_engagement_findings(
            eid,
            FindingListFilter {
                status: Some("open".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(open.is_empty());

    let ori = svc.orientation(vid).await.unwrap();
    let issues = ori.issues.unwrap();
    assert!(issues.open_without_remediation.is_empty());
    assert_eq!(issues.recently_remediated, 1);

    // Closed findings without remediation must not inflate open debt
    let (_e2, f2) = svc
        .append_finding(
            vid,
            AppendFinding {
                title: "misconfig".into(),
                summary: "x".into(),
                kind: "misconfig".into(),
                host_id: Some(host.id),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    svc.patch_finding_issue(
        f2.id,
        PatchFindingIssue {
            status: Some("false_positive".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let ori2 = svc.orientation(vid).await.unwrap();
    assert!(!ori2
        .findings_without_remediation
        .contains(&f2.id));
    assert!(!ori2.issues.as_ref().unwrap().open_without_remediation.contains(&f2.id));
}

#[tokio::test]
async fn component_upsert_idempotent_and_host_aggregate() {
    let svc = services().await;
    let (eid, vid) = eng_vector(&svc).await;
    let host = svc
        .create_host(
            eid,
            CreateHost {
                segment_id: None,
                hostname: Some("db".into()),
                role: Some("server".into()),
                status: Some("observed".into()),
                tags: vec![],
                external_key: None,
                source: None,
                addresses: vec![],
            },
        )
        .await
        .unwrap();

    let c1 = svc
        .upsert_host_component(
            host.id,
            CreateHostComponent {
                kind: "package".into(),
                name: "openssl".into(),
                version: Some("1.1.1".into()),
                source: Some("manual".into()),
            },
        )
        .await
        .unwrap();
    let c2 = svc
        .upsert_host_component(
            host.id,
            CreateHostComponent {
                kind: "package".into(),
                name: "openssl".into(),
                version: Some("3.0.0".into()),
                source: Some("nmap".into()),
            },
        )
        .await
        .unwrap();
    assert_eq!(c1.id, c2.id);
    assert_eq!(c2.version.as_deref(), Some("3.0.0"));
    let comps = svc.list_host_components(host.id).await.unwrap();
    assert_eq!(comps.len(), 1);

    let (_e, f) = svc
        .append_finding(
            vid,
            AppendFinding {
                title: "old openssl".into(),
                summary: "weak".into(),
                kind: "vuln".into(),
                host_id: Some(host.id),
                component: Some("openssl".into()),
                remediation: Some("upgrade openssl".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let agg = svc.host_aggregate(host.id).await.unwrap();
    assert_eq!(agg.components.len(), 1);
    assert_eq!(agg.open_findings.len(), 1);
    assert_eq!(agg.open_findings[0].id, f.id);

    let graph = svc
        .topology_graph(eid, None, true, "json")
        .await
        .unwrap();
    let nodes = graph["nodes"].as_array().unwrap();
    let host_node = nodes
        .iter()
        .find(|n| n["id"] == format!("host:{}", host.id))
        .unwrap();
    assert_eq!(host_node["meta"]["open_issue_count"], 1);

    let handoff = svc
        .soc_handoff(vid, Some("open"), Some("vuln"))
        .await
        .unwrap();
    assert_eq!(handoff.findings.len(), 1);
    assert_eq!(handoff.findings[0].kind, "vuln");
    assert_eq!(handoff.findings[0].status, "open");

    // clear remediation debt path still works
    svc.patch_finding_remediation(
        f.id,
        PatchFindingRemediation {
            remediation: Some("upgrade openssl to 3.x".into()),
        },
    )
    .await
    .unwrap();
}
