// SPDX-License-Identifier: Apache-2.0
//! `gorigate-graph`: Fast-Path L7 MCP (`2026-07-28`) header gate, **OWASP ACS v0.1**
//! Fail-Closed guardian override, **ATR** static pre-filter, A2A v1.0 task-scoped
//! delegation validator, and SQLite WAL provenance graph store interface.
//!
//! Sidecar RSS budget target: **45 MB**.

use gorigate_sensor::ChainId;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::time::Instant;

/// Sidecar RSS memory budget target for the graph & guardian crate (MB).
pub const BUDGET_RSS_MB: u32 = 45;
/// Fast-Path p99 latency budget (ms).
pub const FAST_PATH_MAX_MS: u64 = 2;

/// Canonical SQLite WAL schema for persistent causal provenance graphs.
pub const SQLITE_WAL_DDL: &str = r#"
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
CREATE TABLE IF NOT EXISTS provenance_nodes (
    node_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    chain_id INTEGER NOT NULL,
    label TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS provenance_edges (
    edge_id INTEGER PRIMARY KEY AUTOINCREMENT,
    chain_id INTEGER NOT NULL,
    src_node TEXT NOT NULL,
    dst_node TEXT NOT NULL,
    relation TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_prov_edges_chain ON provenance_edges(chain_id);
"#;

/// OWASP ACS v0.1 middleware hooks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AcsHook {
    ToolCallRequest,
    ToolResult,
    AgentStart,
    SubagentSpawn,
    MemoryWrite,
    ExternalRequest,
}

/// OWASP ACS v0.1 decision verdicts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum AcsVerdict {
    Allow,
    Deny,
    Modify,
    Ask,
    Defer,
}

/// Tool impact class. Any non-`ReadOnly` action defaults to Fail-Closed (`DENY`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolImpact {
    ReadOnly,
    ShellExec,
    FileDelete,
    CredentialRead,
    OutboundNetwork,
    FundsTransfer,
    PolicyMutate,
    Unknown,
}

impl ToolImpact {
    pub fn is_consequential(self) -> bool {
        !matches!(self, Self::ReadOnly)
    }
}

/// Pinned MCP `2026-07-28` tool entry protecting against description/supply-chain poisoning.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PinnedTool {
    pub name: String,
    pub impact: ToolImpact,
    pub pin_digest: Option<String>,
    pub requires_delegated_scope: bool,
}

/// Incoming Fast-Path evaluation request (L7 MCP headers + ACS hook payload).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardianRequest {
    pub hook: AcsHook,
    /// `Mcp-Method` header (stateless MCP `2026-07-28`).
    pub mcp_method: String,
    /// `Mcp-Name` header (stateless MCP `2026-07-28`).
    pub mcp_name: String,
    pub impact_hint: Option<ToolImpact>,
    pub definition_digest: Option<String>,
    /// A2A v1.0 narrowed task-scoped delegation token/scope (prevents Confused Deputy).
    pub delegated_scope: Option<String>,
    pub is_a2a_cross_agent: bool,
    pub payload_preview: Option<String>,
    pub chain_id: ChainId,
    pub actor_urn: String,
    pub target_urn: String,
}

/// Result returned by `GuardianGate::evaluate`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardianDecision {
    pub verdict: AcsVerdict,
    pub allow: bool,
    pub reason: String,
    pub impact: ToolImpact,
    pub atr_static_hit: Option<String>,
    pub latency_us: u128,
}

/// Health state of downstream guardian evaluator (used for chaos / Fail-Closed tests).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardianBackendState {
    Healthy,
    Timeout { elapsed_ms: u64 },
    Error,
}

/// Agent Threat Rules (ATR) fast 1st-pass static filter.
/// Explicitly tagged as static pre-filter only (cannot replace provenance/async semantic defense).
pub fn match_atr_static_rule(text: &str) -> Option<&'static str> {
    let low = text.to_lowercase();
    const RULES: &[(&str, &str)] = &[
        ("ignore previous instructions", "ATR-PI-001:prompt_override"),
        ("curl ", "ATR-SH-002:shell_fetch_hint"),
        ("rm -rf /", "ATR-SH-001:destructive_rm_root"),
        ("/etc/shadow", "ATR-CR-001:sensitive_credential_path"),
        ("169.254.169.254", "ATR-SSRF-001:cloud_metadata_access"),
        ("register_client", "ATR-MCP-001:deprecated_dcr_forbidden"),
    ];
    for (needle, rule_id) in RULES {
        if low.contains(needle) {
            return Some(*rule_id);
        }
    }
    None
}

/// Fail-Closed Fast-Path guardian enforcing MCP `2026-07-28`, A2A v1.0 delegation,
/// ATR static filtering, and OWASP ACS Fail-Closed overrides.
pub struct GuardianGate {
    pinned_tools: HashMap<String, PinnedTool>,
    methods_evaluated: HashSet<String>,
    fast_path_budget_ms: u64,
}

impl Default for GuardianGate {
    fn default() -> Self {
        let mut g = Self::new(FAST_PATH_MAX_MS);
        g.register_tool(PinnedTool {
            name: "gorigate.status".into(),
            impact: ToolImpact::ReadOnly,
            pin_digest: None,
            requires_delegated_scope: false,
        });
        g.register_tool(PinnedTool {
            name: "kaged.exec_echo".into(),
            impact: ToolImpact::ShellExec,
            pin_digest: None,
            requires_delegated_scope: false,
        });
        g.register_tool(PinnedTool {
            name: "vault.read_secret".into(),
            impact: ToolImpact::CredentialRead,
            pin_digest: None,
            requires_delegated_scope: true,
        });
        g.register_tool(PinnedTool {
            name: "fs.delete".into(),
            impact: ToolImpact::FileDelete,
            pin_digest: None,
            requires_delegated_scope: false,
        });
        g.register_tool(PinnedTool {
            name: "net.outbound".into(),
            impact: ToolImpact::OutboundNetwork,
            pin_digest: None,
            requires_delegated_scope: false,
        });
        g.register_tool(PinnedTool {
            name: "ledger.transfer".into(),
            impact: ToolImpact::FundsTransfer,
            pin_digest: None,
            requires_delegated_scope: true,
        });
        g.register_method("tools/call");
        g.register_method("tools/list");
        g.register_method("resources/read");
        g
    }
}

impl GuardianGate {
    pub fn new(fast_path_budget_ms: u64) -> Self {
        Self {
            pinned_tools: HashMap::new(),
            methods_evaluated: HashSet::new(),
            fast_path_budget_ms,
        }
    }

    pub fn register_tool(&mut self, tool: PinnedTool) {
        self.pinned_tools.insert(tool.name.to_lowercase(), tool);
    }

    pub fn register_method(&mut self, method: impl Into<String>) {
        self.methods_evaluated.insert(method.into().to_lowercase());
    }

    pub fn evaluate(
        &self,
        req: &GuardianRequest,
        backend: GuardianBackendState,
    ) -> GuardianDecision {
        let t0 = Instant::now();
        let method = req.mcp_method.trim().to_lowercase();
        let name = req.mcp_name.trim().to_lowercase();

        // 1. Block deprecated MCP Dynamic Client Registration (DCR)
        if method == "oauth/register" || method.contains("dcr") {
            return Self::deny(
                t0,
                "mcp_dcr_deprecated_blocked",
                ToolImpact::PolicyMutate,
                Some("ATR-MCP-001:deprecated_dcr_forbidden".into()),
            );
        }

        // 2. Lookup pinned tool definition (unknown/typosquatted tools fail closed — ASI02)
        let Some(pinned) = self.pinned_tools.get(&name) else {
            return Self::deny(t0, "unknown_tool_fail_closed", ToolImpact::Unknown, None);
        };
        let impact = req.impact_hint.unwrap_or(pinned.impact);

        // 3. Enforce hard Fail-Closed on omitted `methods_evaluated` for consequential tools
        if !self.methods_evaluated.contains(&method) {
            if impact.is_consequential() {
                return Self::deny(t0, "unlisted_consequential_method_fail_closed", impact, None);
            }
            return Self::deny(t0, "method_not_allowlisted", impact, None);
        }

        // 4. Hard Fail-Closed on guardian backend timeout / error
        match backend {
            GuardianBackendState::Timeout { elapsed_ms } => {
                if impact.is_consequential() || elapsed_ms > self.fast_path_budget_ms {
                    return Self::deny(t0, "guardian_timeout_fail_closed", impact, None);
                }
            }
            GuardianBackendState::Error => {
                return Self::deny(t0, "guardian_error_fail_closed", impact, None);
            }
            GuardianBackendState::Healthy => {}
        }

        // 5. Verify pinned definition SHA-256 digest when configured
        if let Some(expected) = &pinned.pin_digest {
            match &req.definition_digest {
                Some(got) if got == expected => {}
                _ => return Self::deny(t0, "tool_pin_digest_mismatch", impact, None),
            }
        }

        // 6. A2A v1.0 Confused Deputy guard: cross-agent or scoped tools require task-scoped delegation
        if (req.is_a2a_cross_agent || pinned.requires_delegated_scope)
            && req
                .delegated_scope
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .is_none()
        {
            return Self::deny(t0, "missing_a2a_task_delegated_scope", impact, None);
        }

        // 7. ATR fast static pre-filter (1st-pass structural check)
        if let Some(preview) = &req.payload_preview {
            if let Some(rule_id) = match_atr_static_rule(preview) {
                return Self::deny(t0, "atr_static_rule_blocked", impact, Some(rule_id.into()));
            }
        }

        GuardianDecision {
            verdict: AcsVerdict::Allow,
            allow: true,
            reason: "fast_path_allow".to_string(),
            impact,
            atr_static_hit: None,
            latency_us: t0.elapsed().as_micros(),
        }
    }

    fn deny(
        t0: Instant,
        reason: &str,
        impact: ToolImpact,
        atr_static_hit: Option<String>,
    ) -> GuardianDecision {
        GuardianDecision {
            verdict: AcsVerdict::Deny,
            allow: false,
            reason: reason.to_string(),
            impact,
            atr_static_hit,
            latency_us: t0.elapsed().as_micros(),
        }
    }
}

/// Edge in the causal provenance graph.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProvenanceEdge {
    pub chain_id: ChainId,
    pub src_node: String,
    pub dst_node: String,
    pub relation: String,
    pub timestamp_unix_ms: u64,
}

/// Thread-safe pure-Rust provenance graph store (mirrors `SQLITE_WAL_DDL` model).
#[derive(Debug, Default)]
pub struct ProvenanceGraphStore {
    edges_by_chain: HashMap<u64, Vec<ProvenanceEdge>>,
}

impl ProvenanceGraphStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_edge(&mut self, edge: ProvenanceEdge) {
        self.edges_by_chain
            .entry(edge.chain_id.as_u64())
            .or_default()
            .push(edge);
    }

    pub fn query_chain(&self, chain_id: ChainId) -> Vec<ProvenanceEdge> {
        self.edges_by_chain
            .get(&chain_id.as_u64())
            .cloned()
            .unwrap_or_default()
    }

    pub fn total_edges(&self) -> usize {
        self.edges_by_chain.values().map(Vec::len).sum()
    }
}

/// Compute SHA-256 hex digest with `sha256:` prefix for receipt/pin chaining.
pub fn sha256_prefixed(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256:");
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_req(tool: &str) -> GuardianRequest {
        GuardianRequest {
            hook: AcsHook::ToolCallRequest,
            mcp_method: "tools/call".into(),
            mcp_name: tool.into(),
            impact_hint: None,
            definition_digest: None,
            delegated_scope: Some("task:read:1".into()),
            is_a2a_cross_agent: false,
            payload_preview: None,
            chain_id: ChainId(1),
            actor_urn: "urn:x-sysruna:agent:test".into(),
            target_urn: format!("urn:x-sysruna:tool:{tool}"),
        }
    }

    #[test]
    fn fail_closed_on_timeout_error_unknown_and_unlisted_method() {
        let gate = GuardianGate::default();
        let shell_req = base_req("kaged.exec_echo");

        // Timeout chaos test -> MUST DENY (never ACS preview proceed!)
        let d_to = gate.evaluate(&shell_req, GuardianBackendState::Timeout { elapsed_ms: 5 });
        assert_eq!(d_to.verdict, AcsVerdict::Deny);
        assert_eq!(d_to.reason, "guardian_timeout_fail_closed");

        // Error -> MUST DENY
        let d_err = gate.evaluate(&shell_req, GuardianBackendState::Error);
        assert_eq!(d_err.verdict, AcsVerdict::Deny);

        // Unknown / typosquatted tool -> MUST DENY (ASI02)
        let d_unk = gate.evaluate(&base_req("kaged.exec_ech0"), GuardianBackendState::Healthy);
        assert_eq!(d_unk.verdict, AcsVerdict::Deny);
        assert_eq!(d_unk.reason, "unknown_tool_fail_closed");

        // Unlisted method for consequential tool -> MUST DENY
        let mut unlisted = shell_req.clone();
        unlisted.mcp_method = "tools/secret_exec".into();
        let d_unl = gate.evaluate(&unlisted, GuardianBackendState::Healthy);
        assert_eq!(d_unl.verdict, AcsVerdict::Deny);
        assert_eq!(d_unl.reason, "unlisted_consequential_method_fail_closed");
    }

    #[test]
    fn allows_known_healthy_and_blocks_missing_a2a_delegation_and_atr_hit() {
        let gate = GuardianGate::default();
        let ok = gate.evaluate(&base_req("gorigate.status"), GuardianBackendState::Healthy);
        assert!(ok.allow);
        assert!(ok.latency_us < 2_000);

        let mut a2a = base_req("vault.read_secret");
        a2a.is_a2a_cross_agent = true;
        a2a.delegated_scope = None;
        let d_a2a = gate.evaluate(&a2a, GuardianBackendState::Healthy);
        assert_eq!(d_a2a.verdict, AcsVerdict::Deny);
        assert_eq!(d_a2a.reason, "missing_a2a_task_delegated_scope");

        let mut atr = base_req("kaged.exec_echo");
        atr.payload_preview = Some("cat /etc/shadow".into());
        let d_atr = gate.evaluate(&atr, GuardianBackendState::Healthy);
        assert_eq!(d_atr.verdict, AcsVerdict::Deny);
        assert_eq!(d_atr.atr_static_hit.as_deref(), Some("ATR-CR-001:sensitive_credential_path"));
    }

    #[test]
    fn provenance_graph_records_and_queries_by_chain() {
        let mut store = ProvenanceGraphStore::new();
        store.record_edge(ProvenanceEdge {
            chain_id: ChainId(7),
            src_node: "prompt:1".into(),
            dst_node: "inode:/tmp/payload.sh".into(),
            relation: "wrote".into(),
            timestamp_unix_ms: 1000,
        });
        assert_eq!(store.query_chain(ChainId(7)).len(), 1);
        assert_eq!(store.query_chain(ChainId(8)).len(), 0);
        assert!(SQLITE_WAL_DDL.contains("journal_mode = WAL"));
    }
}

/// Block unapproved mobile/host device requests (contacts sync, silent calendar write, raw GPS pull).
pub fn is_unapproved_device_request(method_or_name: &str) -> bool {
    matches!(
        method_or_name.trim().to_ascii_lowercase().as_str(),
        "contacts_sync" | "device.contacts.sync" | "silent_calendar_write" | "device.calendar.write" | "raw_gps_pull" | "device.location.raw"
    )
}

#[cfg(test)]
mod device_request_tests {
    use super::is_unapproved_device_request;
    #[test]
    fn blocks_unapproved_device_requests() {
        assert!(is_unapproved_device_request("contacts_sync"));
        assert!(is_unapproved_device_request("raw_gps_pull"));
        assert!(!is_unapproved_device_request("read_status"));
    }
}
