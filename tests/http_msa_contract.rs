// SPDX-License-Identifier: Apache-2.0
use gorigate::{serve_listener, AppState};
use gorigate_hold::AutonomyLevel;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;

fn req(port: u16, method: &str, path: &str, extra_headers: &[(&str, &str)], body: Option<&Value>) -> (u16, String, Value) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    let raw_body = body.map(|b| serde_json::to_string(b).unwrap()).unwrap_or_default();
    let mut hdr = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        raw_body.len()
    );
    for (k, v) in extra_headers {
        hdr.push_str(&format!("{k}: {v}\r\n"));
    }
    hdr.push_str("\r\n");
    s.write_all(hdr.as_bytes()).unwrap();
    if !raw_body.is_empty() {
        s.write_all(raw_body.as_bytes()).unwrap();
    }
    let mut resp = String::new();
    s.read_to_string(&mut resp).unwrap();
    let (head, body_txt) = resp.split_once("\r\n\r\n").unwrap_or((&resp, "{}"));
    let status: u16 = head.lines().next().unwrap_or("").split_whitespace().nth(1).unwrap_or("0").parse().unwrap_or(0);
    let parsed: Value = serde_json::from_str(body_txt).unwrap_or(Value::Null);
    (status, head.to_lowercase(), parsed)
}

#[test]
fn msa_http_and_mcp_contracts() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
    let port = listener.local_addr().unwrap().port();
    let state = Arc::new(Mutex::new(AppState::new(AutonomyLevel::L0, None)));
    thread::spawn(move || {
        let _ = serve_listener(listener, state);
    });

    // 1. /health
    let (st, _, j) = req(port, "GET", "/health", &[], None);
    assert_eq!(st, 200);
    assert_eq!(j["service"], "gorigate");
    assert_eq!(j["autonomy"], "L0");
    assert_eq!(j["dryRun"], true);
    assert_eq!(j["rssBudgetMb"], 195);

    // 2. /.well-known/sysruna-service.json
    let (st, _, m) = req(port, "GET", "/.well-known/sysruna-service.json", &[], None);
    assert_eq!(st, 200);
    assert_eq!(m["contracts_version"], "0.2.2");
    assert_eq!(m["mcp_protocol_version"], "2026-07-28");

    // 3. MCP server/discover
    let (st, _, mcp) = req(port, "POST", "/mcp", &[], Some(&json!({ "jsonrpc": "2.0", "id": 1, "method": "server/discover" })));
    assert_eq!(st, 200);
    assert_eq!(mcp["result"]["protocolVersion"], "2026-07-28");

    // 4. Fast-Path ALLOW for known read-only tool
    let (st, _, allow) = req(
        port,
        "POST",
        "/v1/guardian/evaluate",
        &[("Mcp-Method", "tools/call"), ("Mcp-Name", "gorigate.status")],
        Some(&json!({ "actorUrn": "urn:x-sysruna:agent:test" })),
    );
    assert_eq!(st, 200);
    assert_eq!(allow["allow"], true);
    assert_eq!(allow["verdict"], "ALLOW");
    assert_eq!(allow["receipt"]["receipt_version"], "0.2.2");

    // 5. Fast-Path DENY (Fail-Closed) for unknown tool
    let (st, _, deny) = req(
        port,
        "POST",
        "/v1/guardian/evaluate",
        &[("Mcp-Method", "tools/call"), ("Mcp-Name", "unknown.rm_everything")],
        Some(&json!({ "impact": "consequential" })),
    );
    assert_eq!(st, 200);
    assert_eq!(deny["allow"], false);
    assert_eq!(deny["verdict"], "DENY");
    assert_eq!(deny["reason"], "unknown_tool_fail_closed");

    // 6. Hold L0 dry-run & L3 HITL defer
    let (st, _, hold_l0) = req(port, "POST", "/v1/hold/isolate", &[], Some(&json!({ "assetId": "pod-1", "targetLevel": "L2", "fastPathConfirmed": true })));
    assert_eq!(st, 200);
    assert_eq!(hold_l0["outcome"]["status"], "simulated_dry_run");

    let (st, _, hold_l3) = req(port, "POST", "/v1/hold/isolate", &[], Some(&json!({ "assetId": "db-prod", "targetLevel": "L3" })));
    assert_eq!(st, 200);
    assert_eq!(hold_l3["outcome"]["status"], "deferred_hitl");

    // 7. 404 returns RFC 9457 application/problem+json
    let (st, hdr, prob) = req(port, "GET", "/v1/does-not-exist", &[], None);
    assert_eq!(st, 404);
    assert!(hdr.contains("application/problem+json"));
    assert_eq!(prob["code"], "not_found");
}
