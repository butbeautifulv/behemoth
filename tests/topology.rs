use behemoth::application::AppServices;
use behemoth::domain::engagement::{CreateEngagement, CreateVector};
use behemoth::domain::ledger::AppendFinding;
use behemoth::domain::topology::{
    CreateAddress, CreateHost, CreateHostPresence, CreateLink, CreatePort, CreateSegment,
    EndpointItem, EndpointsIngestRequest, NmapIngestRequest, PatchFindingAsset, TopologyUpsert,
    UpsertHost, UpsertSegment,
};
use behemoth::infrastructure::turso::TursoStore;

async fn services() -> AppServices {
    let path = format!(
        "/tmp/behemoth-topo-{}-{}.db",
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
            name: "topo".into(),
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
                objective: "map".into(),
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
async fn crud_segment_host_port_link() {
    let svc = services().await;
    let (eid, _) = eng_vector(&svc).await;
    let seg = svc
        .create_segment(
            eid,
            CreateSegment {
                name: "dmz".into(),
                cidrs: vec!["10.0.0.0/24".into()],
                vlan: Some("10".into()),
                notes: None,
                source: Some("manual".into()),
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
                external_key: Some("web".into()),
                source: Some("manual".into()),
                addresses: vec![CreateAddress {
                    kind: "ipv4".into(),
                    value: "10.0.0.5".into(),
                    mac: None,
                    source: None,
                }],
            },
        )
        .await
        .unwrap();
    let port = svc
        .add_port(
            host.id,
            CreatePort {
                proto: "tcp".into(),
                port: 443,
                state: Some("open".into()),
                product: Some("nginx".into()),
                version: None,
                banner: None,
                source: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(port.port, 443);
    let internal = svc
        .create_segment(
            eid,
            CreateSegment {
                name: "internal".into(),
                cidrs: vec!["10.1.0.0/16".into()],
                vlan: None,
                notes: None,
                source: None,
            },
        )
        .await
        .unwrap();
    let link = svc
        .create_link(
            eid,
            CreateLink {
                endpoint_a_type: "segment".into(),
                endpoint_a_id: seg.id,
                endpoint_b_type: "segment".into(),
                endpoint_b_id: internal.id,
                kind: Some("firewall".into()),
                directed: true,
                notes: Some("allow 443".into()),
                source: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(link.kind, "firewall");
    let snap = svc.topology_snapshot(eid).await.unwrap();
    assert_eq!(snap.hosts.len(), 1);
    assert_eq!(snap.ports.len(), 1);
    assert_eq!(snap.links.len(), 1);
}

#[tokio::test]
async fn nmap_ingest_and_graph() {
    let svc = services().await;
    let (eid, vid) = eng_vector(&svc).await;
    let xml = r#"<?xml version="1.0"?>
<nmaprun>
<host><status state="up"/>
<address addr="10.0.0.8" addrtype="ipv4"/>
<hostnames><hostname name="db01" type="PTR"/></hostnames>
<ports>
<port protocol="tcp" portid="5432"><state state="open"/><service name="postgresql"/></port>
</ports>
</host>
</nmaprun>"#;
    let batch = svc
        .ingest_nmap(
            eid,
            NmapIngestRequest {
                xml: xml.into(),
                ledger_action_id: None,
                source: Some("nmap".into()),
                segment_id: None,
            },
        )
        .await
        .unwrap();
    assert!(batch.hosts_upserted >= 1);
    let g = svc
        .topology_graph(eid, Some(vid), true, "json")
        .await
        .unwrap();
    assert!(g["nodes"].as_array().unwrap().len() >= 1);
    let mer = svc
        .topology_graph(eid, None, true, "mermaid")
        .await
        .unwrap();
    assert!(mer["mermaid"].as_str().unwrap().contains("flowchart"));
}

#[tokio::test]
async fn finding_bind_presence_orientation() {
    let svc = services().await;
    let (eid, vid) = eng_vector(&svc).await;
    let host = svc
        .create_host(
            eid,
            CreateHost {
                segment_id: None,
                hostname: Some("victim".into()),
                role: Some("server".into()),
                status: Some("compromised".into()),
                tags: vec![],
                external_key: None,
                source: None,
                addresses: vec![CreateAddress {
                    kind: "ipv4".into(),
                    value: "10.0.0.9".into(),
                    mac: None,
                    source: None,
                }],
            },
        )
        .await
        .unwrap();
    let (_e, f) = svc
        .append_finding(
            vid,
            AppendFinding {
                title: "weak ssh".into(),
                summary: "found".into(),
                severity: "high".into(),
                body_json: serde_json::json!({}),
                technique_id: None,
                kill_chain_phase_id: None,
                diamond_event_id: None,
                remediation: None,
                idempotency_key: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let f2 = svc
        .patch_finding_asset(
            f.id,
            PatchFindingAsset {
                host_id: Some(Some(host.id)),
                port_id: Some(None),
            },
        )
        .await
        .unwrap();
    assert_eq!(f2.host_id, Some(host.id));
    svc.create_presence(
        vid,
        CreateHostPresence {
            host_id: host.id,
            kind: "foothold".into(),
            notes: Some("shell".into()),
        },
    )
    .await
    .unwrap();
    let o = svc.orientation(vid).await.unwrap();
    let topo = o.topology.unwrap();
    assert_eq!(topo.hosts_compromised, 1);
    assert_eq!(topo.footholds.len(), 1);
    assert!(topo.open_findings_unbound.is_empty());
}

#[tokio::test]
async fn upsert_idempotent_and_delete_guard() {
    let svc = services().await;
    let (eid, vid) = eng_vector(&svc).await;
    let up = TopologyUpsert {
        segments: vec![UpsertSegment {
            name: "lab".into(),
            cidrs: vec!["10.0.0.0/8".into()],
            vlan: None,
            notes: None,
            source: None,
        }],
        hosts: vec![UpsertHost {
            external_key: Some("h1".into()),
            segment_name: Some("lab".into()),
            segment_id: None,
            hostname: Some("h1".into()),
            role: Some("server".into()),
            status: Some("observed".into()),
            tags: vec![],
            source: None,
            addresses: vec![CreateAddress {
                kind: "ipv4".into(),
                value: "10.2.2.2".into(),
                mac: None,
                source: None,
            }],
            ports: vec![CreatePort {
                proto: "tcp".into(),
                port: 22,
                state: Some("open".into()),
                product: None,
                version: None,
                banner: None,
                source: None,
            }],
        }],
        links: vec![],
        ledger_action_id: None,
        source: Some("json".into()),
    };
    svc.topology_upsert(eid, up.clone()).await.unwrap();
    svc.topology_upsert(eid, up).await.unwrap();
    let snap = svc.topology_snapshot(eid).await.unwrap();
    assert_eq!(snap.hosts.len(), 1);
    assert_eq!(snap.ports.len(), 1);
    assert_eq!(snap.hosts[0].segment_id, Some(snap.segments[0].id));

    // Hosts-only batch must still resolve segment_name against existing segments.
    svc.topology_upsert(
        eid,
        TopologyUpsert {
            segments: vec![],
            hosts: vec![UpsertHost {
                external_key: Some("h2".into()),
                segment_name: Some("lab".into()),
                segment_id: None,
                hostname: Some("h2".into()),
                role: Some("server".into()),
                status: Some("observed".into()),
                tags: vec![],
                source: None,
                addresses: vec![CreateAddress {
                    kind: "ipv4".into(),
                    value: "10.2.2.3".into(),
                    mac: None,
                    source: None,
                }],
                ports: vec![],
            }],
            links: vec![],
            ledger_action_id: None,
            source: Some("json".into()),
        },
    )
    .await
    .unwrap();
    let snap2 = svc.topology_snapshot(eid).await.unwrap();
    let h2 = snap2
        .hosts
        .iter()
        .find(|h| h.hostname.as_deref() == Some("h2"))
        .expect("h2");
    assert_eq!(h2.segment_id, Some(snap2.segments[0].id));

    let hid = snap.hosts[0].id;
    let (_e, f) = svc
        .append_finding(
            vid,
            AppendFinding {
                title: "x".into(),
                summary: "y".into(),
                severity: "info".into(),
                body_json: serde_json::json!({}),
                technique_id: None,
                kill_chain_phase_id: None,
                diamond_event_id: None,
                remediation: None,
                idempotency_key: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    svc.patch_finding_asset(
        f.id,
        PatchFindingAsset {
            host_id: Some(Some(hid)),
            port_id: None,
        },
    )
    .await
    .unwrap();
    let err = svc.delete_host(hid).await.unwrap_err();
    assert!(err.to_string().contains("finding"));
}

#[tokio::test]
async fn host_host_link() {
    let svc = services().await;
    let (eid, _) = eng_vector(&svc).await;
    let a = svc
        .create_host(
            eid,
            CreateHost {
                segment_id: None,
                hostname: Some("a".into()),
                role: Some("gateway".into()),
                status: Some("observed".into()),
                tags: vec![],
                external_key: None,
                source: None,
                addresses: vec![CreateAddress {
                    kind: "ipv4".into(),
                    value: "10.0.0.1".into(),
                    mac: None,
                    source: None,
                }],
            },
        )
        .await
        .unwrap();
    let b = svc
        .create_host(
            eid,
            CreateHost {
                segment_id: None,
                hostname: Some("b".into()),
                role: Some("server".into()),
                status: Some("observed".into()),
                tags: vec![],
                external_key: None,
                source: None,
                addresses: vec![CreateAddress {
                    kind: "ipv4".into(),
                    value: "10.0.0.2".into(),
                    mac: None,
                    source: None,
                }],
            },
        )
        .await
        .unwrap();
    let link = svc
        .create_link(
            eid,
            CreateLink {
                endpoint_a_type: "host".into(),
                endpoint_a_id: a.id,
                endpoint_b_type: "host".into(),
                endpoint_b_id: b.id,
                kind: Some("route".into()),
                directed: true,
                notes: None,
                source: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(link.endpoint_a_type, "host");
}

#[tokio::test]
async fn endpoints_ingest_groups_ports_idempotent() {
    let svc = services().await;
    let (eid, _) = eng_vector(&svc).await;
    svc.create_segment(
        eid,
        CreateSegment {
            name: "dmz".into(),
            cidrs: vec!["10.0.0.0/24".into()],
            vlan: None,
            notes: None,
            source: Some("test".into()),
        },
    )
    .await
    .unwrap();

    let req = EndpointsIngestRequest {
        endpoints: vec![
            EndpointItem {
                host: "10.0.0.12".into(),
                port: 445,
                proto: None,
                state: Some("open".into()),
                product: Some("smb".into()),
                version: None,
                banner: None,
                hostname: None,
                role: None,
                segment_name: Some("dmz".into()),
                segment_id: None,
                external_key: None,
            },
            EndpointItem {
                host: "10.0.0.12".into(),
                port: 3389,
                proto: Some("tcp".into()),
                state: None,
                product: None,
                version: None,
                banner: None,
                hostname: None,
                role: None,
                segment_name: Some("dmz".into()),
                segment_id: None,
                external_key: None,
            },
        ],
        source: Some("masscan".into()),
        segment_name: None,
        segment_id: None,
        default_proto: None,
        ledger_action_id: None,
    };
    let batch = svc.ingest_endpoints(eid, req.clone()).await.unwrap();
    assert_eq!(batch.hosts_upserted, 1);
    assert!(batch.ports_upserted >= 2);
    assert!(batch.addresses_upserted >= 1);

    let snap = svc.topology_snapshot(eid).await.unwrap();
    assert_eq!(snap.hosts.len(), 1);
    assert_eq!(snap.hosts[0].segment_id.is_some(), true);
    assert_eq!(snap.ports.len(), 2);

    // re-ingest same endpoints — still one host, ports stable
    let batch2 = svc.ingest_endpoints(eid, req).await.unwrap();
    assert_eq!(batch2.hosts_upserted, 1);
    let snap2 = svc.topology_snapshot(eid).await.unwrap();
    assert_eq!(snap2.hosts.len(), 1);
    assert_eq!(snap2.ports.len(), 2);
}

#[tokio::test]
async fn create_host_persists_name_alias() {
    let svc = services().await;
    let (eid, _) = eng_vector(&svc).await;
    let input: CreateHost = serde_json::from_str(
        r#"{"name":"web-from-name","role":"server","addresses":[{"kind":"ipv4","value":"10.0.0.8"}]}"#,
    )
    .unwrap();
    let host = svc.create_host(eid, input).await.unwrap();
    assert_eq!(host.hostname.as_deref(), Some("web-from-name"));
}
