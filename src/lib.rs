// SPDX-License-Identifier: Apache-2.0
//! Integrated MSA HTTP/1.1 + Stateless MCP `2026-07-28` daemon for `Sysruna/gorigate`.

use gorigate_bus::{BusConfig, EventBus, GenAiSpanRecord, MockJetStreamBus, OcsfDetectionFinding, OTEL_GENAI_SEMCONV_VERSION};
use gorigate_graph::{
    sha256_prefixed, AcsHook, GuardianBackendState, GuardianGate, GuardianRequest,
    ProvenanceEdge, ProvenanceGraphStore, ToolImpact,
};
use gorigate_hold::{AutonomyLevel, HoldConfig, HoldDaemon, HoldRequest, MockActuators};
use gorigate_judge::{
    fuse_heterogeneous_votes, JudgeRuntimeConfig, ModelVote, UntrustedDataBatch,
};
use gorigate_sensor::{ChainId, KernelSensor, MockEbpfSensor};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const CONTRACTS_VERSION: &str = "0.2.2";
pub const MCP_PROTOCOL_VERSION: &str = "2026-07-28";
pub const TOTAL_RSS_BUDGET_MB: u32 = gorigate_sensor::BUDGET_RSS_MB
    + gorigate_bus::BUDGET_RSS_MB
    + gorigate_graph::BUDGET_RSS_MB
    + gorigate_judge::BUDGET_RSS_MB
    + gorigate_hold::BUDGET_RSS_MB;

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn now_unix_sec() -> u64 {
    now_unix_ms() / 1000
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn build_manifest() -> Value {
    json!({
        "name": "gorigate",
        "service_urn": format!("urn:x-sysruna:adapter:sysruna/gorigate@{VERSION}"),
        "version": VERSION,
        "contracts_version": CONTRACTS_VERSION,
        "mcp_protocol_version": MCP_PROTOCOL_VERSION,
        "status": "public",
        "layer": "security",
        "repository": "https://github.com/Sysruna/gorigate",
        "homepage": "https://www.sysruna.com/oss/gorigate",
        "license": "Apache-2.0",
        "summary": "Dual-plane, provenance-grounded runtime security & non-destructive forensic containment sidecar (195MB RSS budget, Fast-Path <=2ms, OWASP ACS Fail-Closed, CaMeL/Fuser Judge, CRIU checkpoint_only).",
        "interfaces": ["http", "mcp"],
        "healthPath": "/health",
        "readyPath": "/ready",
        "mcpEndpoint": "/mcp",
        "authModes": ["bearer", "none"],
        "mcpTools": [
            "gorigate_status",
            "gorigate_evaluate_fast",
            "gorigate_trace_chain",
            "gorigate_judge_async",
            "gorigate_isolate_hold"
        ]
    })
}

pub fn problem_json(status: u16, code: &str, title: &str, detail: &str, instance: &str, retryable: bool, trace_id: &str) -> Value {
    json!({
        "type": format!("https://schemas.sysruna.com/errors/{code}"),
        "title": title,
        "status": status,
        "detail": detail,
        "retryable": retryable,
        "trace_id": trace_id,
        "code": code,
        "instance": instance
    })
}

pub struct AppState {
    pub api_token: Option<String>,
    pub sensor: MockEbpfSensor,
    pub bus: MockJetStreamBus,
    pub gate: GuardianGate,
    pub graph: ProvenanceGraphStore,
    pub judge_cfg: JudgeRuntimeConfig,
    pub hold: HoldDaemon,
    pub actuators: MockActuators,
    pub prev_receipt_digest: Option<String>,
    pub receipt_seq: u64,
}

impl AppState {
    pub fn new(autonomy: AutonomyLevel, api_token: Option<String>) -> Self {
        let dry_run = matches!(autonomy, AutonomyLevel::L0);
        let hold_cfg = HoldConfig {
            autonomy,
            dry_run,
            ..HoldConfig::default()
        };
        Self {
            api_token,
            sensor: MockEbpfSensor::default(),
            bus: MockJetStreamBus::new(BusConfig::default()).expect("default bus config valid"),
            gate: GuardianGate::default(),
            graph: ProvenanceGraphStore::new(),
            judge_cfg: JudgeRuntimeConfig::default(),
            hold: HoldDaemon::new(hold_cfg),
            actuators: MockActuators::default(),
            prev_receipt_digest: None,
            receipt_seq: 0,
        }
    }

    pub fn issue_receipt(&mut self, actor_urn: &str, target_urn: &str, outcome: &str, trace_id: &str, payload: &Value) -> Value {
        self.receipt_seq += 1;
        let receipt_id = format!("rcpt_gg_{:06}", self.receipt_seq);
        let payload_bytes = serde_json::to_vec(payload).unwrap_or_default();
        let payload_digest = sha256_prefixed(&payload_bytes);
        let prev = self.prev_receipt_digest.clone().unwrap_or_else(|| "sha256:0000000000000000000000000000000000000000000000000000000000000000".into());
        let chain_input = format!("{prev}|{receipt_id}|{payload_digest}|{outcome}");
        let receipt_digest = sha256_prefixed(chain_input.as_bytes());
        self.prev_receipt_digest = Some(receipt_digest.clone());
        json!({
            "receipt_id": receipt_id,
            "receipt_version": CONTRACTS_VERSION,
            "receipt_type": "decision",
            "actor_urn": actor_urn,
            "target_urn": target_urn,
            "outcome": outcome,
            "trace_id": trace_id,
            "payload_digest": payload_digest,
            "prev_receipt_digest": prev,
            "receipt_digest": receipt_digest,
            "timestamp_unix_ms": now_unix_ms()
        })
    }

    pub fn status_payload(&self) -> Value {
        json!({
            "ok": true,
            "service": "gorigate",
            "version": VERSION,
            "contractsVersion": CONTRACTS_VERSION,
            "autonomy": self.hold.config.autonomy,
            "dryRun": self.hold.config.dry_run,
            "checkpointMode": self.hold.config.checkpoint_mode,
            "rssBudgetMb": TOTAL_RSS_BUDGET_MB,
            "budgets": {
                "sensor": gorigate_sensor::BUDGET_RSS_MB,
                "bus": gorigate_bus::BUDGET_RSS_MB,
                "graph": gorigate_graph::BUDGET_RSS_MB,
                "judge": gorigate_judge::BUDGET_RSS_MB,
                "hold": gorigate_hold::BUDGET_RSS_MB
            },
            "isolatedCount": self.hold.isolated_count(),
            "provenanceEdges": self.graph.total_edges(),
            "publishedEvents": self.bus.published_count(),
            "receiptCount": self.receipt_seq
        })
    }

    pub fn evaluate_fast(&mut self, body: &Value, hdr_method: Option<&str>, hdr_name: Option<&str>, trace_id: &str) -> Value {
        let mcp_method = hdr_method
            .filter(|s| !s.trim().is_empty())
            .or_else(|| body.get("method").and_then(Value::as_str))
            .unwrap_or("tools/call")
            .to_string();
        let mcp_name = hdr_name
            .filter(|s| !s.trim().is_empty())
            .or_else(|| body.get("toolName").and_then(Value::as_str))
            .or_else(|| body.get("name").and_then(Value::as_str))
            .unwrap_or("")
            .to_string();
        let actor_urn = body.get("actorUrn").and_then(Value::as_str).unwrap_or("urn:x-sysruna:agent:unknown").to_string();
        let target_urn = body.get("targetUrn").and_then(Value::as_str).map(str::to_string).unwrap_or_else(|| format!("urn:x-sysruna:tool:{mcp_name}"));
        let chain_id = body
            .get("chainId")
            .and_then(Value::as_u64)
            .map(ChainId)
            .unwrap_or_else(|| self.sensor.begin_prompt_turn(1, now_unix_ms(), &sha256_prefixed(mcp_name.as_bytes())));
        let impact_hint = body.get("impact").and_then(Value::as_str).and_then(|s| match s.to_lowercase().as_str() {
            "read_only" | "readonly" => Some(ToolImpact::ReadOnly),
            "shell_exec" | "shell" => Some(ToolImpact::ShellExec),
            "file_delete" | "delete" => Some(ToolImpact::FileDelete),
            "credential_read" | "credential" => Some(ToolImpact::CredentialRead),
            "outbound_network" | "network" => Some(ToolImpact::OutboundNetwork),
            "funds_transfer" | "transfer" => Some(ToolImpact::FundsTransfer),
            "policy_mutate" => Some(ToolImpact::PolicyMutate),
            "consequential" => Some(ToolImpact::ShellExec),
            _ => None,
        });
        let req = GuardianRequest {
            hook: AcsHook::ToolCallRequest,
            mcp_method: mcp_method.clone(),
            mcp_name: mcp_name.clone(),
            impact_hint,
            definition_digest: body.get("definitionDigest").and_then(Value::as_str).map(str::to_string),
            delegated_scope: body.get("delegatedScope").and_then(Value::as_str).map(str::to_string),
            is_a2a_cross_agent: body.get("isA2aCrossAgent").and_then(Value::as_bool).unwrap_or(false),
            payload_preview: body.get("payloadPreview").and_then(Value::as_str).map(str::to_string),
            chain_id,
            actor_urn: actor_urn.clone(),
            target_urn: target_urn.clone(),
        };
        let decision = self.gate.evaluate(&req, GuardianBackendState::Healthy);
        let ts = now_unix_ms();
        self.graph.record_edge(ProvenanceEdge {
            chain_id,
            src_node: actor_urn.clone(),
            dst_node: target_urn.clone(),
            relation: if decision.allow { "guardian_allow" } else { "guardian_deny" }.into(),
            timestamp_unix_ms: ts,
        });
        let _ = self.bus.publish_span(GenAiSpanRecord {
            semconv_version: OTEL_GENAI_SEMCONV_VERSION.into(),
            operation_name: "execute_tool".into(),
            provider_name: "gorigate".into(),
            tool_name: Some(mcp_name.clone()),
            chain_id,
            trace_id: trace_id.into(),
            span_id: format!("sp_{}", self.receipt_seq + 1),
            input_messages: req.payload_preview.clone(),
            output_messages: None,
        });
        if !decision.allow {
            let _ = self.bus.publish_finding(OcsfDetectionFinding::new(
                4,
                format!("fast-path denied {mcp_name}: {}", decision.reason),
                chain_id,
                actor_urn.clone(),
                vec!["AML.M0037".into()],
                vec!["ASI02".into()],
                trace_id,
                ts,
            ));
        }
        let outcome = if decision.allow { "allow" } else { "deny" };
        let receipt_payload = json!({
            "verdict": decision.verdict,
            "reason": decision.reason,
            "mcpMethod": mcp_method,
            "mcpName": mcp_name,
            "chainId": chain_id.as_u64()
        });
        let receipt = self.issue_receipt(&actor_urn, &target_urn, outcome, trace_id, &receipt_payload);
        json!({
            "verdict": decision.verdict,
            "allow": decision.allow,
            "reason": decision.reason,
            "impact": decision.impact,
            "atrStaticHit": decision.atr_static_hit,
            "fastPathLatencyUs": decision.latency_us,
            "chainId": chain_id.as_u64(),
            "receipt": receipt
        })
    }

    pub fn handle_judge(&self, body: &Value) -> Value {
        let chain_id = ChainId(body.get("chainId").and_then(Value::as_u64).unwrap_or(1));
        let raw_logs: Vec<String> = body
            .get("logs")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
            .unwrap_or_default();
        let batches = UntrustedDataBatch::split_and_sanitize(chain_id, &raw_logs, self.judge_cfg.max_batch_logs);
        let votes: Vec<ModelVote> = body
            .get("votes")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| serde_json::from_value::<ModelVote>(v.clone()).ok())
                    .collect()
            })
            .unwrap_or_default();
        let fused = fuse_heterogeneous_votes(&votes);
        let spoof_hits: usize = batches.iter().map(|b| b.stripped_spoof_hits).sum();
        json!({
            "ok": true,
            "chainId": chain_id.as_u64(),
            "batchCount": batches.len(),
            "strippedSpoofHits": spoof_hits,
            "consensus": fused
        })
    }

    pub fn handle_hold(&mut self, body: &Value) -> Value {
        let target_level = match body.get("targetLevel").and_then(Value::as_str).unwrap_or("L0") {
            "L1" => AutonomyLevel::L1,
            "L2" => AutonomyLevel::L2,
            "L3" => AutonomyLevel::L3,
            _ => AutonomyLevel::L0,
        };
        let req = HoldRequest {
            asset_id: body.get("assetId").and_then(Value::as_str).unwrap_or("unknown-asset").to_string(),
            target_level,
            fast_path_confirmed: body.get("fastPathConfirmed").and_then(Value::as_bool).unwrap_or(false),
            fuser_confidence: body.get("fuserConfidence").and_then(Value::as_f64).unwrap_or(0.0),
            fuser_ece: body.get("fuserEce").and_then(Value::as_f64).unwrap_or(1.0),
            now_unix_sec: now_unix_sec(),
        };
        let out = self.hold.handle(&req, &mut self.actuators);
        json!({ "ok": true, "outcome": out })
    }

    pub fn handle_mcp(&mut self, body: &Value, trace_id: &str) -> Value {
        let id = body.get("id").cloned().unwrap_or(Value::Null);
        let method = body.get("method").and_then(Value::as_str).unwrap_or("");
        let params = body.get("params").cloned().unwrap_or_else(|| json!({}));
        let result = match method {
            "server/discover" => json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "serverInfo": { "name": "gorigate", "version": VERSION },
                "capabilities": { "tools": {} }
            }),
            "tools/list" => json!({
                "tools": [
                    { "name": "gorigate_status", "description": "Sidecar status, autonomy level, and 195MB RSS budget breakdown." },
                    { "name": "gorigate_evaluate_fast", "description": "Fast-Path (<=2ms) Fail-Closed OWASP ACS / MCP header gate evaluation." },
                    { "name": "gorigate_trace_chain", "description": "Query cross-lineage causal provenance edges by ChainId." },
                    { "name": "gorigate_judge_async", "description": "CaMeL batch sanitization & heterogeneous LLM-as-a-Fuser consensus." },
                    { "name": "gorigate_isolate_hold", "description": "Non-destructive Pause-and-Checkpoint containment (L0 dry-run default)." }
                ]
            }),
            "tools/call" => {
                let tool = params.get("name").and_then(Value::as_str).unwrap_or("");
                let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
                let data = match tool {
                    "gorigate_status" => self.status_payload(),
                    "gorigate_evaluate_fast" => self.evaluate_fast(&args, None, None, trace_id),
                    "gorigate_trace_chain" => {
                        let cid = ChainId(args.get("chainId").and_then(Value::as_u64).unwrap_or(0));
                        json!({ "chainId": cid.as_u64(), "edges": self.graph.query_chain(cid) })
                    }
                    "gorigate_judge_async" => self.handle_judge(&args),
                    "gorigate_isolate_hold" => self.handle_hold(&args),
                    _ => return json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32601, "message": format!("Unknown tool: {tool}") } }),
                };
                json!({ "content": [{ "type": "text", "text": serde_json::to_string(&data).unwrap_or_default() }] })
            }
            _ => return json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32601, "message": format!("Method not found: {method}") } }),
        };
        json!({ "jsonrpc": "2.0", "id": id, "result": result })
    }
}

fn send_http(stream: &mut TcpStream, status: u16, content_type: &str, body: &[u8]) {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        500 => "Internal Server Error",
        _ => "Status",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn send_json(stream: &mut TcpStream, status: u16, val: &Value, problem: bool) {
    let ct = if problem { "application/problem+json; charset=utf-8" } else { "application/json; charset=utf-8" };
    let raw = serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec());
    send_http(stream, status, ct, &raw);
}

fn handle_connection(mut stream: TcpStream, state: Arc<Mutex<AppState>>) {
    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    });
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).ok().unwrap_or(0) == 0 {
        return;
    }
    let parts: Vec<&str> = request_line.trim().split_whitespace().collect();
    if parts.len() < 2 {
        return;
    }
    let method = parts[0].to_uppercase();
    let raw_target = parts[1];
    let path = raw_target.split('?').next().unwrap_or("/");
    let clean_path = if path == "/" { "/" } else { path.trim_end_matches('/') };

    let mut headers = HashMap::new();
    let mut content_len: usize = 0;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).ok().unwrap_or(0) == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let kl = k.trim().to_lowercase();
            let vl = v.trim().to_string();
            if kl == "content-length" {
                content_len = vl.parse::<usize>().unwrap_or(0).min(1_048_576);
            }
            headers.insert(kl, vl);
        }
    }

    let mut body_bytes = vec![0u8; content_len];
    if content_len > 0 && reader.read_exact(&mut body_bytes).is_err() {
        return;
    }
    let body_json: Value = if body_bytes.is_empty() {
        json!({})
    } else {
        match serde_json::from_slice(&body_bytes) {
            Ok(v) => v,
            Err(_) => {
                send_json(&mut stream, 400, &problem_json(400, "invalid_json", "Bad Request", "Malformed JSON body", clean_path, false, "req_bad_json"), true);
                return;
            }
        }
    };
    let trace_id = headers
        .get("x-trace-id")
        .or_else(|| headers.get("x-request-id"))
        .cloned()
        .unwrap_or_else(|| format!("req_{}", now_unix_ms()));

    let is_public_mcp_discover = method == "POST"
        && clean_path == "/mcp"
        && body_json.get("method").and_then(Value::as_str) == Some("server/discover");

    // Public discovery/health routes
    if method == "GET" && clean_path == "/llms.txt" {
        let body = include_str!("../llms.txt");
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: public, max-age=300\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = stream.write_all(resp.as_bytes());
        return;
    }
    if method == "GET" && matches!(clean_path, "/health" | "/healthz") {
        let st = state.lock().expect("state lock");
        send_json(&mut stream, 200, &st.status_payload(), false);
        return;
    }
    if method == "GET" && matches!(clean_path, "/ready" | "/readyz") {
        send_json(&mut stream, 200, &json!({ "ok": true, "ready": true, "service": "gorigate", "version": VERSION }), false);
        return;
    }
    if method == "GET" && clean_path == "/.well-known/sysruna-service.json" {
        send_json(&mut stream, 200, &build_manifest(), false);
        return;
    }
    if method == "GET" && clean_path == "/.well-known/oauth-protected-resource" {
        send_json(&mut stream, 200, &json!({
            "resource": format!("http://{}", headers.get("host").cloned().unwrap_or_else(|| "127.0.0.1:8800".into())),
            "bearer_methods_supported": ["header"],
            "scopes_supported": ["gorigate:evaluate", "gorigate:provenance", "gorigate:hold"],
            "mcp_protocol_version": MCP_PROTOCOL_VERSION,
            "resource_documentation": "https://github.com/Sysruna/gorigate"
        }), false);
        return;
    }

    // Auth check when GORIGATE_API_TOKEN is configured
    let mut st = state.lock().expect("state lock");
    if !is_public_mcp_discover {
        if let Some(expected) = st.api_token.clone() {
            let got = headers
                .get("authorization")
                .and_then(|h| h.strip_prefix("Bearer ").or_else(|| h.strip_prefix("bearer ")))
                .map(str::trim)
                .unwrap_or("");
            if !constant_time_eq(got, &expected) {
                send_json(&mut stream, 401, &problem_json(401, "unauthorized", "Unauthorized", "Authentication required", clean_path, false, &trace_id), true);
                return;
            }
        }
    }

    if method == "POST" && clean_path == "/mcp" {
        let resp = st.handle_mcp(&body_json, &trace_id);
        send_json(&mut stream, 200, &resp, false);
        return;
    }
    if method == "POST" && clean_path == "/v1/guardian/evaluate" {
        let hdr_m = headers.get("mcp-method").map(String::as_str);
        let hdr_n = headers.get("mcp-name").map(String::as_str);
        let resp = st.evaluate_fast(&body_json, hdr_m, hdr_n, &trace_id);
        send_json(&mut stream, 200, &resp, false);
        return;
    }
    if method == "POST" && clean_path == "/v1/provenance/events" {
        let cid = body_json.get("chainId").and_then(Value::as_u64).map(ChainId).unwrap_or_else(|| st.sensor.begin_prompt_turn(1, now_unix_ms(), "api"));
        let edge = ProvenanceEdge {
            chain_id: cid,
            src_node: body_json.get("srcNode").and_then(Value::as_str).unwrap_or("unknown").into(),
            dst_node: body_json.get("dstNode").and_then(Value::as_str).unwrap_or("unknown").into(),
            relation: body_json.get("relation").and_then(Value::as_str).unwrap_or("observed").into(),
            timestamp_unix_ms: now_unix_ms(),
        };
        st.graph.record_edge(edge.clone());
        send_json(&mut stream, 200, &json!({ "ok": true, "chainId": cid.as_u64(), "edge": edge }), false);
        return;
    }
    if method == "GET" && clean_path.starts_with("/v1/provenance/chains/") {
        let id_str = &clean_path["/v1/provenance/chains/".len()..];
        let Ok(cid_num) = id_str.parse::<u64>() else {
            send_json(&mut stream, 400, &problem_json(400, "invalid_chain_id", "Bad Request", "chain_id must be unsigned integer", clean_path, false, &trace_id), true);
            return;
        };
        let edges = st.graph.query_chain(ChainId(cid_num));
        send_json(&mut stream, 200, &json!({ "ok": true, "chainId": cid_num, "edges": edges }), false);
        return;
    }
    if method == "POST" && clean_path == "/v1/judge/evaluate" {
        let resp = st.handle_judge(&body_json);
        send_json(&mut stream, 200, &resp, false);
        return;
    }
    if method == "POST" && clean_path == "/v1/hold/isolate" {
        let resp = st.handle_hold(&body_json);
        send_json(&mut stream, 200, &resp, false);
        return;
    }
    if method == "GET" && clean_path == "/v1/hold/status" {
        send_json(&mut stream, 200, &json!({
            "ok": true,
            "autonomy": st.hold.config.autonomy,
            "dryRun": st.hold.config.dry_run,
            "checkpointMode": st.hold.config.checkpoint_mode,
            "isolatedCount": st.hold.isolated_count()
        }), false);
        return;
    }

    send_json(&mut stream, 404, &problem_json(404, "not_found", "Not Found", "Endpoint not found", clean_path, false, &trace_id), true);
}

pub fn serve(host: &str, port: u16, state: Arc<Mutex<AppState>>) -> std::io::Result<()> {
    let listener = TcpListener::bind((host, port))?;
    serve_listener(listener, state)
}

pub fn serve_listener(listener: TcpListener, state: Arc<Mutex<AppState>>) -> std::io::Result<()> {
    for conn in listener.incoming() {
        if let Ok(stream) = conn {
            let st = Arc::clone(&state);
            thread::spawn(move || handle_connection(stream, st));
        }
    }
    Ok(())
}

/// Zero-dependency HTTP healthcheck probe for minimal container images.
pub fn http_healthcheck(url: &str) -> Result<(), String> {
    let stripped = url.strip_prefix("http://").ok_or("only http:// supported for local probe")?;
    let (host_port, path) = match stripped.split_once('/') {
        Some((hp, p)) => (hp, format!("/{p}")),
        None => (stripped, "/health".to_string()),
    };
    let mut stream = TcpStream::connect(host_port).map_err(|e| format!("connect failed: {e}"))?;
    let req = format!("GET {path} HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    let mut resp = String::new();
    stream.read_to_string(&mut resp).map_err(|e| e.to_string())?;
    let first = resp.lines().next().unwrap_or("");
    if first.contains(" 200 ") {
        Ok(())
    } else {
        Err(format!("unexpected healthcheck response: {first}"))
    }
}
