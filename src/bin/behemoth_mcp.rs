//! Thin stdio MCP server that proxies tools to Behemoth HTTP API.
//! Env: BEHEMOTH_BASE (default http://127.0.0.1:3000), BEHEMOTH_API_KEY (optional).
//! Prefer in-cluster `POST /mcp` (Streamable HTTP) on P30; stdio is a local Cursor fallback.

use std::io::{self, BufRead, Write};

use behemoth::mcp::{handle_rpc, http_proxy_call_tool};
use serde_json::{json, Value};

fn main() {
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Ok(msg) = serde_json::from_str::<Value>(line) else {
            let err = json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": { "code": -32700, "message": "Parse error" }
            });
            writeln!(stdout, "{err}").ok();
            stdout.flush().ok();
            continue;
        };
        if let Some(resp) = handle_rpc(&msg, "behemoth-mcp", |name, args| {
            http_proxy_call_tool(name, args)
        }) {
            writeln!(stdout, "{resp}").ok();
            stdout.flush().ok();
        }
    }
}
