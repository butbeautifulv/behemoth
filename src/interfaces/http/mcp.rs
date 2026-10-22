//! Streamable HTTP MCP endpoint (`POST /mcp`) — stateless JSON-RPC.
//! Tools call AppServices in-process (no loopback HTTP).

use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};

use crate::application::AppServices;
use crate::domain::approach::ForkApproach;
use crate::domain::engagement::SetFocusRequest;
use crate::domain::ledger::{AdvanceRequest, AppendAction, AppendFinding};
use crate::domain::topology::{
    DnsIngestRequest, EndpointsIngestRequest, SegmentsIngestRequest, TopologyUpsert,
};
use crate::mcp::{self, initialize_result, tool_result, tools_list, PROTOCOL_VERSION};

use super::routes::AppState;

fn origin_allowlist() -> Option<Vec<String>> {
    let raw = std::env::var("BEHEMOTH_MCP_ORIGIN").ok()?;
    let list: Vec<String> = raw
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if list.is_empty() {
        None
    } else {
        Some(list)
    }
}

fn origin_ok(headers: &HeaderMap) -> bool {
    let Some(allow) = origin_allowlist() else {
        return true;
    };
    let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
        return true;
    };
    allow.iter().any(|a| a == origin)
}

async fn call_tool_services(svc: &AppServices, name: &str, args: &Value) -> Result<Value, String> {
    match name {
        "ping" => Ok(json!({ "status": "ok", "protocol": PROTOCOL_VERSION })),
        "get_agents" => Ok(crate::interfaces::http::agents_playbook::agents_json()),
        "engagement_status" => {
            let id = args
                .get("engagement_id")
                .and_then(|v| v.as_i64())
                .ok_or("engagement_id")?;
            let o = svc
                .engagement_orientation(id)
                .await
                .map_err(|e| e.to_string())?;
            Ok(serde_json::to_value(o).unwrap_or(json!({})))
        }
        "set_focus" => {
            let eid = args
                .get("engagement_id")
                .and_then(|v| v.as_i64())
                .ok_or("engagement_id")?;
            let req: SetFocusRequest = serde_json::from_value(json!({
                "vector_id": args.get("vector_id").and_then(|v| v.as_i64()).ok_or("vector_id")?,
                "reason": args.get("reason").and_then(|v| v.as_str()).unwrap_or(""),
            }))
            .map_err(|e| e.to_string())?;
            let e = svc.set_focus(eid, req).await.map_err(|e| e.to_string())?;
            Ok(serde_json::to_value(e).unwrap_or(json!({})))
        }
        "orientation" => {
            let id = args
                .get("vector_id")
                .and_then(|v| v.as_i64())
                .ok_or("vector_id")?;
            let o = svc
                .orientation(id)
                .await
                .map_err(|e| e.to_string())?;
            Ok(serde_json::to_value(o).unwrap_or(json!({})))
        }
        "get_attack_graph" => {
            let id = args
                .get("vector_id")
                .and_then(|v| v.as_i64())
                .ok_or("vector_id")?;
            svc.attack_graph(id, "json")
                .await
                .map_err(|e| e.to_string())
        }
        "append_action" => {
            let id = args
                .get("vector_id")
                .and_then(|v| v.as_i64())
                .ok_or("vector_id")?;
            let input: AppendAction = serde_json::from_value(json!({
                "summary": args.get("summary").and_then(|v| v.as_str()).unwrap_or(""),
                "body_json": args.get("body_json").cloned()
                    .or_else(|| args.get("body").cloned())
                    .unwrap_or(json!({})),
                "idempotency_key": args.get("idempotency_key"),
                "evidence_refs": args.get("evidence_refs").cloned().unwrap_or(json!([])),
            }))
            .map_err(|e| e.to_string())?;
            let e = svc.append_action(id, input).await.map_err(|e| e.to_string())?;
            Ok(serde_json::to_value(e).unwrap_or(json!({})))
        }
        "append_finding" => {
            let id = args
                .get("vector_id")
                .and_then(|v| v.as_i64())
                .ok_or("vector_id")?;
            let mut body = json!({
                "title": args.get("title").and_then(|v| v.as_str()).unwrap_or(""),
                "summary": args.get("summary").and_then(|v| v.as_str()).unwrap_or(""),
                "severity": args.get("severity").cloned().unwrap_or(json!("info")),
            });
            for k in [
                "kind",
                "status",
                "cve_id",
                "cve",
                "remediation",
                "body_json",
                "host_id",
                "port_id",
                "evidence_refs",
                "technique_id",
            ] {
                if let Some(v) = args.get(k) {
                    let key = if k == "cve" { "cve_id" } else { k };
                    body[key] = v.clone();
                }
            }
            let input: AppendFinding =
                serde_json::from_value(body).map_err(|e| e.to_string())?;
            let (le, f) = svc
                .append_finding(id, input)
                .await
                .map_err(|e| e.to_string())?;
            Ok(json!({ "ledger": le, "finding": f }))
        }
        "advance" => {
            let id = args
                .get("vector_id")
                .and_then(|v| v.as_i64())
                .ok_or("vector_id")?;
            let input: AdvanceRequest = serde_json::from_value(json!({
                "skip_reason": args.get("skip_reason")
            }))
            .unwrap_or(AdvanceRequest { skip_reason: None });
            let v = svc.advance(id, input).await.map_err(|e| e.to_string())?;
            Ok(serde_json::to_value(v).unwrap_or(json!({})))
        }
        "list_approaches" => {
            let id = args
                .get("vector_id")
                .and_then(|v| v.as_i64())
                .ok_or("vector_id")?;
            let a = svc
                .list_approaches(id)
                .await
                .map_err(|e| e.to_string())?;
            Ok(serde_json::to_value(a).unwrap_or(json!([])))
        }
        "fork_approach" => {
            let id = args
                .get("vector_id")
                .and_then(|v| v.as_i64())
                .ok_or("vector_id")?;
            let input: ForkApproach = serde_json::from_value(json!({
                "name": args.get("name").and_then(|v| v.as_str()).unwrap_or(""),
                "reason": args.get("reason"),
            }))
            .map_err(|e| e.to_string())?;
            let a = svc
                .fork_approach(id, input)
                .await
                .map_err(|e| e.to_string())?;
            Ok(serde_json::to_value(a).unwrap_or(json!({})))
        }
        "topology_upsert" => {
            let id = args
                .get("engagement_id")
                .and_then(|v| v.as_i64())
                .ok_or("engagement_id")?;
            let mut body = json!({});
            for k in ["segments", "hosts", "links", "source", "ledger_action_id"] {
                if let Some(v) = args.get(k) {
                    body[k] = v.clone();
                }
            }
            let input: TopologyUpsert =
                serde_json::from_value(body).map_err(|e| e.to_string())?;
            let b = svc
                .topology_upsert(id, input)
                .await
                .map_err(|e| e.to_string())?;
            Ok(serde_json::to_value(b).unwrap_or(json!({})))
        }
        "ingest_endpoints" => {
            let id = args
                .get("engagement_id")
                .and_then(|v| v.as_i64())
                .ok_or("engagement_id")?;
            let mut body = json!({
                "endpoints": args.get("endpoints").cloned().unwrap_or(json!([])),
            });
            for k in [
                "source",
                "segment_name",
                "segment_id",
                "default_proto",
                "ledger_action_id",
            ] {
                if let Some(v) = args.get(k) {
                    body[k] = v.clone();
                }
            }
            let req: EndpointsIngestRequest =
                serde_json::from_value(body).map_err(|e| e.to_string())?;
            let b = svc
                .ingest_endpoints(id, req)
                .await
                .map_err(|e| e.to_string())?;
            Ok(serde_json::to_value(b).unwrap_or(json!({})))
        }
        "ingest_segments" => {
            let id = args
                .get("engagement_id")
                .and_then(|v| v.as_i64())
                .ok_or("engagement_id")?;
            let mut body = json!({
                "segments": args.get("segments").cloned().unwrap_or(json!([])),
            });
            for k in ["source", "ledger_action_id"] {
                if let Some(v) = args.get(k) {
                    body[k] = v.clone();
                }
            }
            let req: SegmentsIngestRequest =
                serde_json::from_value(body).map_err(|e| e.to_string())?;
            let b = svc
                .ingest_segments(id, req)
                .await
                .map_err(|e| e.to_string())?;
            Ok(serde_json::to_value(b).unwrap_or(json!({})))
        }
        "ingest_dns" => {
            let id = args
                .get("engagement_id")
                .and_then(|v| v.as_i64())
                .ok_or("engagement_id")?;
            let mut body = json!({
                "records": args.get("records").cloned().unwrap_or(json!([])),
            });
            for k in ["source", "aggregate_prefix", "ledger_action_id"] {
                if let Some(v) = args.get(k) {
                    body[k] = v.clone();
                }
            }
            let req: DnsIngestRequest =
                serde_json::from_value(body).map_err(|e| e.to_string())?;
            let b = svc.ingest_dns(id, req).await.map_err(|e| e.to_string())?;
            Ok(serde_json::to_value(b).unwrap_or(json!({})))
        }
        "get_graph" => {
            let id = args
                .get("engagement_id")
                .and_then(|v| v.as_i64())
                .ok_or("engagement_id")?;
            let vid = args.get("vector_id").and_then(|v| v.as_i64());
            svc.topology_graph(id, vid, true, "json")
                .await
                .map_err(|e| e.to_string())
        }
        "export_engagement" => {
            let id = args
                .get("engagement_id")
                .and_then(|v| v.as_i64())
                .ok_or("engagement_id")?;
            svc.export_engagement(id)
                .await
                .map_err(|e| e.to_string())
        }
        "report_md" => {
            let id = args
                .get("engagement_id")
                .and_then(|v| v.as_i64())
                .ok_or("engagement_id")?;
            let md = svc.report_markdown(id).await.map_err(|e| e.to_string())?;
            Ok(json!({ "markdown": md }))
        }
        _ => Err(format!("unknown tool: {name}")),
    }
}

async fn handle_rpc_async(svc: &AppServices, msg: &Value) -> Option<Value> {
    let id = msg.get("id").cloned();
    let method = msg.get("method").and_then(|m| m.as_str()).unwrap_or("");
    let params = msg.get("params").cloned().unwrap_or(json!({}));

    if id.is_none() && method.starts_with("notifications/") {
        return None;
    }

    let result = match method {
        "initialize" => initialize_result("behemoth-mcp"),
        "ping" => json!({}),
        "tools/list" => tools_list(),
        "tools/call" => {
            let name = params.get("name").and_then(|n| n.as_str()).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or(json!({}));
            tool_result(call_tool_services(svc, name, &args).await)
        }
        _ => {
            return Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("Method not found: {method}") }
            }));
        }
    };

    Some(json!({
        "jsonrpc": "2.0",
        "id": id.unwrap_or(Value::Null),
        "result": result
    }))
}

pub async fn mcp_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(msg): Json<Value>,
) -> Response {
    if !origin_ok(&headers) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": msg.get("id").cloned().unwrap_or(Value::Null),
                "error": { "code": -32000, "message": "Origin not allowed" }
            })),
        )
            .into_response();
    }

    let _ = mcp::PROTOCOL_VERSION;
    match handle_rpc_async(&state.services, &msg).await {
        Some(v) => (StatusCode::OK, Json(v)).into_response(),
        None => StatusCode::ACCEPTED.into_response(),
    }
}
