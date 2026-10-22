//! Attack-path projection: vector plan → approaches → findings → ATT&CK.

use std::collections::HashMap;

use crate::domain::approach::VectorApproach;
use crate::domain::engagement::AttackVector;
use crate::domain::ledger::Finding;
use crate::domain::topology::{GraphEdge, GraphNode, TopologyGraph};

/// Build a TopologyGraph-shaped attack path for a single vector.
pub fn project_attack_graph(
    vector: &AttackVector,
    approaches: &[VectorApproach],
    findings: &[Finding],
    technique_tactics: &HashMap<String, Vec<String>>,
) -> TopologyGraph {
    let mut nodes = Vec::new();
    let mut edges = Vec::new();

    let vid = format!("vector:{}", vector.id);
    nodes.push(GraphNode {
        id: vid.clone(),
        kind: "vector".into(),
        label: vector.name.clone(),
        meta: Some(serde_json::json!({
            "status": vector.status,
            "objective": vector.objective,
            "current_phase_index": vector.current_phase_index,
            "is_focus": vector.is_focus,
        })),
    });

    let mut prev_phase: Option<String> = None;
    for (i, phase) in vector.plan.iter().enumerate() {
        let pid = format!("phase:{phase}");
        let current = i as i64 == vector.current_phase_index;
        nodes.push(GraphNode {
            id: pid.clone(),
            kind: "phase".into(),
            label: phase.clone(),
            meta: Some(serde_json::json!({
                "index": i,
                "current": current,
            })),
        });
        edges.push(GraphEdge {
            id: format!("in_plan:{}:{}", vector.id, phase),
            from: vid.clone(),
            to: pid.clone(),
            kind: "in_plan".into(),
            label: None,
        });
        if let Some(prev) = &prev_phase {
            edges.push(GraphEdge {
                id: format!("plan_next:{prev}:{phase}"),
                from: format!("phase:{prev}"),
                to: pid.clone(),
                kind: "plan_next".into(),
                label: None,
            });
        }
        prev_phase = Some(phase.clone());
    }

    for a in approaches {
        let aid = format!("approach:{}", a.id);
        nodes.push(GraphNode {
            id: aid.clone(),
            kind: "approach".into(),
            label: a.name.clone(),
            meta: Some(serde_json::json!({
                "status": a.status,
                "phase": a.phase,
                "parent_approach_id": a.parent_approach_id,
                "reason": a.reason,
            })),
        });
        let phase_id = format!("phase:{}", a.phase);
        edges.push(GraphEdge {
            id: format!("in_phase:{}", a.id),
            from: aid.clone(),
            to: phase_id,
            kind: "in_phase".into(),
            label: None,
        });
        if let Some(parent) = a.parent_approach_id {
            edges.push(GraphEdge {
                id: format!("fork:{}:{}", parent, a.id),
                from: format!("approach:{parent}"),
                to: aid.clone(),
                kind: "fork".into(),
                label: Some("fork".into()),
            });
        }
    }

    let mut seen_tech = std::collections::HashSet::new();
    let mut seen_tactic = std::collections::HashSet::new();

    for f in findings {
        let fid = format!("finding:{}", f.id);
        nodes.push(GraphNode {
            id: fid.clone(),
            kind: "finding".into(),
            label: f.title.clone(),
            meta: Some(serde_json::json!({
                "severity": f.severity,
                "kind": f.kind,
                "status": f.status,
                "technique_id": f.technique_id,
                "host_id": f.host_id,
            })),
        });
        // Attach finding to active-ish approach if known via ledger is hard; attach to current phase.
        let phase = vector
            .plan
            .get(vector.current_phase_index as usize)
            .map(|s| s.as_str())
            .unwrap_or("unknown");
        // Prefer linking under first approach in same phase, else phase node.
        let parent = approaches
            .iter()
            .find(|a| a.phase == phase && a.status == "active")
            .or_else(|| approaches.iter().find(|a| a.phase == phase))
            .map(|a| format!("approach:{}", a.id))
            .unwrap_or_else(|| format!("phase:{phase}"));
        edges.push(GraphEdge {
            id: format!("produced:{}", f.id),
            from: parent,
            to: fid.clone(),
            kind: "produced".into(),
            label: None,
        });
        if let Some(hid) = f.host_id {
            edges.push(GraphEdge {
                id: format!("binds_host:{}:{}", f.id, hid),
                from: fid.clone(),
                to: format!("host:{hid}"),
                kind: "binds_host".into(),
                label: None,
            });
            // Host node may be absent in attack-only graph; add stub for layout.
            let host_nid = format!("host:{hid}");
            if !nodes.iter().any(|n| n.id == host_nid) {
                nodes.push(GraphNode {
                    id: host_nid,
                    kind: "host".into(),
                    label: format!("host-{hid}"),
                    meta: Some(serde_json::json!({ "stub": true })),
                });
            }
        }
        if let Some(ref tid) = f.technique_id {
            let tech_nid = format!("technique:{tid}");
            if seen_tech.insert(tid.clone()) {
                nodes.push(GraphNode {
                    id: tech_nid.clone(),
                    kind: "technique".into(),
                    label: tid.clone(),
                    meta: None,
                });
            }
            edges.push(GraphEdge {
                id: format!("uses:{}:{}", f.id, tid),
                from: fid,
                to: tech_nid.clone(),
                kind: "uses".into(),
                label: None,
            });
            if let Some(tactics) = technique_tactics.get(tid) {
                for tac in tactics {
                    let tac_nid = format!("tactic:{tac}");
                    if seen_tactic.insert(tac.clone()) {
                        nodes.push(GraphNode {
                            id: tac_nid.clone(),
                            kind: "tactic".into(),
                            label: tac.clone(),
                            meta: None,
                        });
                    }
                    edges.push(GraphEdge {
                        id: format!("in_tactic:{tid}:{tac}"),
                        from: tech_nid.clone(),
                        to: tac_nid,
                        kind: "in_tactic".into(),
                        label: None,
                    });
                }
            }
        }
    }

    TopologyGraph { nodes, edges }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::engagement::AttackVector;

    #[test]
    fn projects_phases_and_approaches() {
        let v = AttackVector {
            id: 1,
            engagement_id: 1,
            name: "v1".into(),
            objective: "o".into(),
            status: "active".into(),
            current_phase_index: 1,
            plan: vec!["reconnaissance".into(), "enumeration".into()],
            created_at: "t".into(),
            active_approach_id: Some(10),
            is_focus: Some(true),
        };
        let approaches = vec![VectorApproach {
            id: 10,
            vector_id: 1,
            parent_approach_id: None,
            phase: "enumeration".into(),
            name: "main".into(),
            status: "active".into(),
            reason: None,
            created_at: "t".into(),
            entry_count: None,
            last_summary: None,
        }];
        let findings = vec![Finding {
            id: 5,
            ledger_entry_id: 1,
            severity: "high".into(),
            title: "RCE".into(),
            technique_id: Some("T1190".into()),
            kill_chain_phase_id: None,
            diamond_event_id: None,
            remediation: None,
            kind: "vuln".into(),
            status: "open".into(),
            cve_id: None,
            cwe_id: None,
            component: None,
            host_id: Some(7),
            port_id: None,
            fix_note: None,
            verified_at: None,
        }];
        let mut tt = HashMap::new();
        tt.insert("T1190".into(), vec!["TA0001".into()]);
        let g = project_attack_graph(&v, &approaches, &findings, &tt);
        assert!(g.nodes.iter().any(|n| n.id == "phase:reconnaissance"));
        assert!(g.nodes.iter().any(|n| n.id == "approach:10"));
        assert!(g.nodes.iter().any(|n| n.id == "technique:T1190"));
        assert!(g.nodes.iter().any(|n| n.id == "tactic:TA0001"));
        assert!(g.edges.iter().any(|e| e.kind == "plan_next"));
        assert!(g.edges.iter().any(|e| e.kind == "uses"));
    }
}
