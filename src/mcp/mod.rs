//! Shared MCP tool catalog + JSON-RPC helpers (stdio + Streamable HTTP).
//! Protocol target: 2025-11-25 (Cursor/Claude compatible); handlers are stateless.

use serde_json::{json, Value};

pub const PROTOCOL_VERSION: &str = "2025-11-25";

pub fn initialize_result(server_name: &str) -> Value {
    json!({
        "protocolVersion": PROTOCOL_VERSION,
        "capabilities": { "tools": {} },
        "serverInfo": { "name": server_name, "version": env!("CARGO_PKG_VERSION") }
    })
}

pub fn tools_list() -> Value {
    json!({
        "tools": [
            {"name": "ping", "description": "Health check Behemoth HTTP", "inputSchema": {"type":"object","properties":{}}},
            {"name": "get_agents", "description": "Fetch canonical AGENTS playbook (GET /agents); call before engagement work", "inputSchema": {"type":"object","properties":{}}},
            {"name": "engagement_status", "description": "GET engagement orientation (focus + vectors)", "inputSchema": {"type":"object","required":["engagement_id"],"properties":{"engagement_id":{"type":"integer"}}}},
            {"name": "set_focus", "description": "POST set engagement focus vector (depth-first)", "inputSchema": {"type":"object","required":["engagement_id","vector_id","reason"],"properties":{"engagement_id":{"type":"integer"},"vector_id":{"type":"integer"},"reason":{"type":"string"}}}},
            {"name": "orientation", "description": "GET vector orientation", "inputSchema": {"type":"object","required":["vector_id"],"properties":{"vector_id":{"type":"integer"}}}},
            {"name": "get_attack_graph", "description": "GET vector attack-path graph (MITRE/approaches)", "inputSchema": {"type":"object","required":["vector_id"],"properties":{"vector_id":{"type":"integer"}}}},
            {"name": "append_action", "description": "POST vector action", "inputSchema": {"type":"object","required":["vector_id","summary"],"properties":{"vector_id":{"type":"integer"},"summary":{"type":"string"},"body":{"type":"object"},"evidence_refs":{"type":"array"}}}},
            {"name": "append_finding", "description": "POST vector finding", "inputSchema": {"type":"object","required":["vector_id","title"],"properties":{"vector_id":{"type":"integer"},"title":{"type":"string"},"severity":{"type":"string"},"kind":{"type":"string"},"status":{"type":"string"},"host_id":{"type":"integer"},"evidence_refs":{"type":"array"}}}},
            {"name": "advance", "description": "POST vector advance", "inputSchema": {"type":"object","required":["vector_id"],"properties":{"vector_id":{"type":"integer"},"skip_reason":{"type":"string"}}}},
            {"name": "list_approaches", "description": "GET vector approaches", "inputSchema": {"type":"object","required":["vector_id"],"properties":{"vector_id":{"type":"integer"}}}},
            {"name": "fork_approach", "description": "POST fork approach", "inputSchema": {"type":"object","required":["vector_id","name"],"properties":{"vector_id":{"type":"integer"},"name":{"type":"string"},"reason":{"type":"string"}}}},
            {"name": "topology_upsert", "description": "POST topology upsert", "inputSchema": {"type":"object","required":["engagement_id"],"properties":{"engagement_id":{"type":"integer"},"segments":{"type":"array"},"hosts":{"type":"array"},"links":{"type":"array"}}}},
            {"name": "ingest_endpoints", "description": "POST bulk network endpoints (host+port) into topology", "inputSchema": {"type":"object","required":["engagement_id","endpoints"],"properties":{"engagement_id":{"type":"integer"},"endpoints":{"type":"array"},"source":{"type":"string"},"segment_name":{"type":"string"},"default_proto":{"type":"string"}}}},
            {"name": "ingest_segments", "description": "POST bulk segments with cidrs", "inputSchema": {"type":"object","required":["engagement_id","segments"],"properties":{"engagement_id":{"type":"integer"},"segments":{"type":"array"},"source":{"type":"string"}}}},
            {"name": "ingest_dns", "description": "POST DNS/AXFR records into topology", "inputSchema": {"type":"object","required":["engagement_id","records"],"properties":{"engagement_id":{"type":"integer"},"records":{"type":"array"},"aggregate_prefix":{"type":"integer"},"source":{"type":"string"}}}},
            {"name": "get_graph", "description": "GET engagement graph", "inputSchema": {"type":"object","required":["engagement_id"],"properties":{"engagement_id":{"type":"integer"},"vector_id":{"type":"integer"}}}},
            {"name": "export_engagement", "description": "GET engagement export bundle", "inputSchema": {"type":"object","required":["engagement_id"],"properties":{"engagement_id":{"type":"integer"}}}},
            {"name": "report_md", "description": "GET engagement report.md", "inputSchema": {"type":"object","required":["engagement_id"],"properties":{"engagement_id":{"type":"integer"}}}}
        ]
    })
}

pub fn tool_result(ok: Result<Value, String>) -> Value {
    match ok {
        Ok(v) => json!({
            "content": [{"type": "text", "text": serde_json::to_string_pretty(&v).unwrap_or_default()}],
            "structuredContent": v,
            "isError": false
        }),
        Err(e) => json!({
            "content": [{"type": "text", "text": e}],
            "isError": true
        }),
    }
}

/// Handle one JSON-RPC request. `call` runs tools/call.
pub fn handle_rpc<F>(msg: &Value, server_name: &str, mut call: F) -> Option<Value>
where
    F: FnMut(&str, &Value) -> Result<Value, String>,
{
    let id = msg.get("id").cloned();
    let method = msg.get("method").and_then(|m| m.as_str()).unwrap_or("");
    let params = msg.get("params").cloned().unwrap_or(json!({}));

    if id.is_none() && method.starts_with("notifications/") {
        return None;
    }

    let result = match method {
        "initialize" => initialize_result(server_name),
        "ping" => json!({}),
        "tools/list" => tools_list(),
        "tools/call" => {
            let name = params.get("name").and_then(|n| n.as_str()).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or(json!({}));
            tool_result(call(name, &args))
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

/// Sync HTTP proxy used by stdio binary and as fallback from Streamable HTTP when desired.
pub fn http_proxy_call_tool(name: &str, args: &Value) -> Result<Value, String> {
    match name {
        "ping" => http_json("GET", "/health", None),
        "get_agents" => http_json("GET", "/agents", None),
        "engagement_status" => {
            let id = args
                .get("engagement_id")
                .and_then(|v| v.as_i64())
                .ok_or("engagement_id")?;
            http_json("GET", &format!("/engagements/{id}/orientation"), None)
        }
        "set_focus" => {
            let eid = args
                .get("engagement_id")
                .and_then(|v| v.as_i64())
                .ok_or("engagement_id")?;
            let vid = args
                .get("vector_id")
                .and_then(|v| v.as_i64())
                .ok_or("vector_id")?;
            let body = json!({
                "vector_id": vid,
                "reason": args.get("reason").and_then(|v| v.as_str()).unwrap_or(""),
            });
            http_json("POST", &format!("/engagements/{eid}/focus"), Some(body))
        }
        "orientation" => {
            let id = args
                .get("vector_id")
                .and_then(|v| v.as_i64())
                .ok_or("vector_id")?;
            http_json("GET", &format!("/vectors/{id}/orientation"), None)
        }
        "get_attack_graph" => {
            let id = args
                .get("vector_id")
                .and_then(|v| v.as_i64())
                .ok_or("vector_id")?;
            http_json("GET", &format!("/vectors/{id}/attack-graph"), None)
        }
        "append_action" => {
            let id = args
                .get("vector_id")
                .and_then(|v| v.as_i64())
                .ok_or("vector_id")?;
            let mut body = json!({
                "summary": args.get("summary").and_then(|v| v.as_str()).unwrap_or(""),
                "body_json": args.get("body_json").cloned()
                    .or_else(|| args.get("body").cloned())
                    .unwrap_or(json!({})),
            });
            for k in ["idempotency_key", "evidence_refs"] {
                if let Some(v) = args.get(k) {
                    body[k] = v.clone();
                }
            }
            http_json("POST", &format!("/vectors/{id}/actions"), Some(body))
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
                "cve",
                "remediation",
                "body_json",
                "host_id",
                "evidence_refs",
            ] {
                if let Some(v) = args.get(k) {
                    body[k] = v.clone();
                }
            }
            http_json("POST", &format!("/vectors/{id}/findings"), Some(body))
        }
        "advance" => {
            let id = args
                .get("vector_id")
                .and_then(|v| v.as_i64())
                .ok_or("vector_id")?;
            let body = if let Some(s) = args.get("skip_reason") {
                json!({ "skip_reason": s })
            } else {
                json!({})
            };
            http_json("POST", &format!("/vectors/{id}/advance"), Some(body))
        }
        "list_approaches" => {
            let id = args
                .get("vector_id")
                .and_then(|v| v.as_i64())
                .ok_or("vector_id")?;
            http_json("GET", &format!("/vectors/{id}/approaches"), None)
        }
        "fork_approach" => {
            let id = args
                .get("vector_id")
                .and_then(|v| v.as_i64())
                .ok_or("vector_id")?;
            let body = json!({
                "name": args.get("name").and_then(|v| v.as_str()).unwrap_or(""),
                "reason": args.get("reason").cloned().unwrap_or(Value::Null),
            });
            http_json("POST", &format!("/vectors/{id}/approaches"), Some(body))
        }
        "topology_upsert" => {
            let id = args
                .get("engagement_id")
                .and_then(|v| v.as_i64())
                .ok_or("engagement_id")?;
            let mut body = json!({});
            for k in ["segments", "hosts", "links", "ports", "addresses"] {
                if let Some(v) = args.get(k) {
                    body[k] = v.clone();
                }
            }
            http_json(
                "POST",
                &format!("/engagements/{id}/topology/upsert"),
                Some(body),
            )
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
            http_json(
                "POST",
                &format!("/engagements/{id}/topology/ingest/endpoints"),
                Some(body),
            )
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
            http_json(
                "POST",
                &format!("/engagements/{id}/topology/ingest/segments"),
                Some(body),
            )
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
            http_json(
                "POST",
                &format!("/engagements/{id}/topology/ingest/dns"),
                Some(body),
            )
        }
        "get_graph" => {
            let id = args
                .get("engagement_id")
                .and_then(|v| v.as_i64())
                .ok_or("engagement_id")?;
            let mut path = format!("/engagements/{id}/graph");
            if let Some(vid) = args.get("vector_id").and_then(|v| v.as_i64()) {
                path.push_str(&format!("?vector_id={vid}"));
            }
            http_json("GET", &path, None)
        }
        "export_engagement" => {
            let id = args
                .get("engagement_id")
                .and_then(|v| v.as_i64())
                .ok_or("engagement_id")?;
            http_json("GET", &format!("/engagements/{id}/export"), None)
        }
        "report_md" => {
            let id = args
                .get("engagement_id")
                .and_then(|v| v.as_i64())
                .ok_or("engagement_id")?;
            http_json("GET", &format!("/engagements/{id}/report.md"), None)
        }
        _ => Err(format!("unknown tool: {name}")),
    }
}

fn base() -> String {
    std::env::var("BEHEMOTH_BASE").unwrap_or_else(|_| "http://127.0.0.1:3000".into())
}

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_read(std::time::Duration::from_secs(60))
        .build()
}

fn auth_header() -> Option<String> {
    std::env::var("BEHEMOTH_API_KEY")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(|k| format!("Bearer {k}"))
}

fn http_json(method: &str, path: &str, body: Option<Value>) -> Result<Value, String> {
    let url = format!("{}{}", base().trim_end_matches('/'), path);
    let agent = agent();
    let mut req = match method {
        "GET" => agent.get(&url),
        "POST" => agent.post(&url),
        "PATCH" => agent.request("PATCH", &url),
        "PUT" => agent.put(&url),
        "DELETE" => agent.delete(&url),
        _ => return Err(format!("unsupported method {method}")),
    };
    req = req.set("content-type", "application/json");
    if let Some(h) = auth_header() {
        req = req.set("Authorization", &h);
    }
    let resp = match body {
        Some(b) => req.send_json(b),
        None => req.call(),
    };
    match resp {
        Ok(r) => {
            let status = r.status();
            let text = r.into_string().unwrap_or_default();
            if !(200..300).contains(&status) {
                return Err(format!("HTTP {status}: {text}"));
            }
            if text.is_empty() {
                return Ok(json!({ "ok": true, "status": status }));
            }
            // report.md is plain text
            if path.ends_with("report.md") {
                return Ok(json!({ "markdown": text }));
            }
            serde_json::from_str(&text).map_err(|e| format!("json: {e}; body={text}"))
        }
        Err(ureq::Error::Status(code, r)) => {
            let text = r.into_string().unwrap_or_default();
            Err(format!("HTTP {code}: {text}"))
        }
        Err(e) => Err(e.to_string()),
    }
}
