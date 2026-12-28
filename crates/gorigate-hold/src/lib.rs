// SPDX-License-Identifier: Apache-2.0
//! `gorigate-hold`: non-destructive forensic isolation daemon ("Pause, Don't Kill").
//!
//! Sidecar RSS budget target: **20 MB**.
//!
//! Hard invariants:
//! - Default autonomy is **`L0` (`dry_run: true`)**: logs simulated containment without
//!   mutating any host, network, or container state.
//! - **CRIU `checkpoint_only`**: production restore is permanently banned (2026 CRI-O
//!   seccomp/capability bypass mitigation). Attempting to parse `"restore"` fails closed.
//! - **OOB WireGuard allowlist** must hold at least one non-expired management peer before
//!   `nftables`/`tc-bpf` isolation executes (prevents operator self-lockout).
//! - **`L2`** enforces per-asset cooldown and a global fleet-ratio circuit breaker (`ASI08`).
//! - **`L3`** auto-execution is permanently forbidden and always emits a HITL approval packet.

use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

/// Sidecar RSS memory budget target for the containment daemon (MB).
pub const BUDGET_RSS_MB: u32 = 20;

/// Strict checkpoint policy — only `checkpoint_only` is accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CheckpointMode {
    #[default]
    CheckpointOnly,
}

impl<'de> Deserialize<'de> for CheckpointMode {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        if raw.eq_ignore_ascii_case("checkpoint_only") {
            Ok(Self::CheckpointOnly)
        } else {
            Err(serde::de::Error::custom(format!(
                "checkpoint mode '{raw}' rejected: only 'checkpoint_only' is permitted on prod (CRI-O restore ban)"
            )))
        }
    }
}

/// L0–L3 hierarchical autonomy matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum AutonomyLevel {
    /// Observe & simulate only (`dry_run: true`). Default.
    #[default]
    L0,
    /// Non-destructive enrichment, rate limit, SVID deregister.
    L1,
    /// Reversible forensic isolation (`nftables`/`tc-bpf` + `docker pause` + CRIU `checkpoint_only`).
    L2,
    /// Critical/destructive actions — auto-execution forbidden, HITL required.
    L3,
}

/// Out-of-Band WireGuard management peer entry preventing self-lockout.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OobPeer {
    pub peer_name: String,
    pub allowed_cidr: String,
    pub key_expires_at_sec: u64,
}

/// Hold daemon configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HoldConfig {
    pub autonomy: AutonomyLevel,
    pub dry_run: bool,
    pub checkpoint_mode: CheckpointMode,
    pub cooldown_sec: u64,
    pub max_actions_per_min: u32,
    pub max_isolated_fleet_ratio: f64,
    pub total_fleet_assets: u32,
    pub oob_wireguard_allowlist: Vec<OobPeer>,
}

impl Default for HoldConfig {
    fn default() -> Self {
        Self {
            autonomy: AutonomyLevel::L0,
            dry_run: true,
            checkpoint_mode: CheckpointMode::CheckpointOnly,
            cooldown_sec: 30,
            max_actions_per_min: 10,
            max_isolated_fleet_ratio: 0.20,
            total_fleet_assets: 10,
            oob_wireguard_allowlist: Vec::new(),
        }
    }
}

/// OASIS CACAO v2.0 + OpenC2 interoperable containment playbook envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacaoPlaybookV2 {
    #[serde(rename = "type")]
    pub playbook_type: String,
    pub spec_version: String,
    pub id: String,
    pub name: String,
    pub openc2_actions: Vec<serde_json::Value>,
    pub signature_digest: String,
}

impl CacaoPlaybookV2 {
    pub fn build(asset_id: &str, dry_run: bool, checkpoint_mode: CheckpointMode) -> Self {
        let actions = vec![
            serde_json::json!({ "action": "contain", "target": { "asset_id": asset_id }, "args": { "via": "nftables/tc-bpf", "preserve_oob": true, "dry_run": dry_run } }),
            serde_json::json!({ "action": "stop", "target": { "container": asset_id }, "args": { "mode": "docker_pause", "dry_run": dry_run } }),
            serde_json::json!({ "action": "copy", "target": { "criu_checkpoint": asset_id }, "args": { "checkpoint_mode": checkpoint_mode, "dry_run": dry_run } }),
        ];
        let payload = serde_json::to_vec(&actions).unwrap_or_default();
        let digest = Sha256::digest(&payload);
        let mut sig = String::from("sha256:");
        for b in digest {
            sig.push_str(&format!("{b:02x}"));
        }
        Self {
            playbook_type: "playbook".into(),
            spec_version: "cacao-2.0".into(),
            id: format!("playbook--gorigate-{asset_id}"),
            name: format!("Pause-and-Checkpoint Containment for {asset_id}"),
            openc2_actions: actions,
            signature_digest: sig,
        }
    }
}

/// Isolation request fed into `HoldDaemon`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HoldRequest {
    pub asset_id: String,
    pub target_level: AutonomyLevel,
    pub fast_path_confirmed: bool,
    pub fuser_confidence: f64,
    pub fuser_ece: f64,
    pub now_unix_sec: u64,
}

/// Outcome of a containment request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HoldOutcome {
    pub executed: bool,
    pub dry_run: bool,
    pub status: String,
    pub reason: String,
    pub escalation_timeout_sec: Option<u64>,
    pub min_hitl_approvers: u8,
    pub playbook: CacaoPlaybookV2,
}

/// Mockable actuator traits (no privileged syscalls required in dev/test).
pub trait NetIsolator {
    fn quarantine(&mut self, asset_id: &str, oob_cidrs: &[String]) -> Result<(), String>;
}
pub trait ContainerFreezer {
    fn pause(&mut self, asset_id: &str) -> Result<(), String>;
}
pub trait CriuCheckpointer {
    fn checkpoint_only(&mut self, asset_id: &str) -> Result<String, String>;
}
pub trait SpiffeController {
    fn deregister_svid(&mut self, asset_id: &str) -> Result<(), String>;
}

#[derive(Debug, Default)]
pub struct MockActuators {
    pub quarantined: Vec<String>,
    pub paused: Vec<String>,
    pub checkpoints: Vec<String>,
    pub deregistered: Vec<String>,
}

impl NetIsolator for MockActuators {
    fn quarantine(&mut self, asset_id: &str, _oob_cidrs: &[String]) -> Result<(), String> {
        self.quarantined.push(asset_id.to_string());
        Ok(())
    }
}
impl ContainerFreezer for MockActuators {
    fn pause(&mut self, asset_id: &str) -> Result<(), String> {
        self.paused.push(asset_id.to_string());
        Ok(())
    }
}
impl CriuCheckpointer for MockActuators {
    fn checkpoint_only(&mut self, asset_id: &str) -> Result<String, String> {
        let p = format!("/var/lib/gorigate/checkpoints/{asset_id}.tar");
        self.checkpoints.push(p.clone());
        Ok(p)
    }
}
impl SpiffeController for MockActuators {
    fn deregister_svid(&mut self, asset_id: &str) -> Result<(), String> {
        self.deregistered.push(asset_id.to_string());
        Ok(())
    }
}

/// Containment daemon with cooldown, rate limit, fleet circuit breaker, and OOB guard.
pub struct HoldDaemon {
    pub config: HoldConfig,
    last_action_sec: HashMap<String, u64>,
    recent_action_timestamps: Vec<u64>,
    isolated_assets: HashSet<String>,
}

impl HoldDaemon {
    pub fn new(config: HoldConfig) -> Self {
        Self {
            config,
            last_action_sec: HashMap::new(),
            recent_action_timestamps: Vec::new(),
            isolated_assets: HashSet::new(),
        }
    }

    pub fn isolated_count(&self) -> usize {
        self.isolated_assets.len()
    }

    pub fn handle<A: NetIsolator + ContainerFreezer + CriuCheckpointer + SpiffeController>(
        &mut self,
        req: &HoldRequest,
        actuators: &mut A,
    ) -> HoldOutcome {
        let playbook = CacaoPlaybookV2::build(
            &req.asset_id,
            self.config.dry_run || matches!(self.config.autonomy, AutonomyLevel::L0),
            self.config.checkpoint_mode,
        );

        // L3: Auto-execution is permanently forbidden (ACS ASK/DEFER + 1-2 human officers).
        if matches!(req.target_level, AutonomyLevel::L3) {
            return HoldOutcome {
                executed: false,
                dry_run: true,
                status: "deferred_hitl".into(),
                reason: "l3_auto_exec_forbidden".into(),
                escalation_timeout_sec: Some(180),
                min_hitl_approvers: 2,
                playbook,
            };
        }

        // L0 or dry_run: zero state mutation.
        if self.config.dry_run || matches!(self.config.autonomy, AutonomyLevel::L0) {
            return HoldOutcome {
                executed: false,
                dry_run: true,
                status: "simulated_dry_run".into(),
                reason: "l0_dry_run_default".into(),
                escalation_timeout_sec: None,
                min_hitl_approvers: 0,
                playbook,
            };
        }

        // Per-asset cooldown
        if let Some(prev) = self.last_action_sec.get(&req.asset_id) {
            if req.now_unix_sec.saturating_sub(*prev) < self.config.cooldown_sec {
                return HoldOutcome {
                    executed: false,
                    dry_run: false,
                    status: "circuit_breaker_cooldown".into(),
                    reason: "per_asset_cooldown_active".into(),
                    escalation_timeout_sec: None,
                    min_hitl_approvers: 0,
                    playbook,
                };
            }
        }

        // Global per-minute rate limit
        self.recent_action_timestamps
            .retain(|ts| req.now_unix_sec.saturating_sub(*ts) < 60);
        if self.recent_action_timestamps.len() >= self.config.max_actions_per_min as usize {
            return HoldOutcome {
                executed: false,
                dry_run: false,
                status: "circuit_breaker_rate_limit".into(),
                reason: "max_actions_per_min_exceeded".into(),
                escalation_timeout_sec: Some(180),
                min_hitl_approvers: 1,
                playbook,
            };
        }

        // L1: non-destructive SVID deregistration only
        if matches!(req.target_level, AutonomyLevel::L1) {
            if let Err(e) = actuators.deregister_svid(&req.asset_id) {
                return HoldOutcome {
                    executed: false,
                    dry_run: false,
                    status: "error".into(),
                    reason: e,
                    escalation_timeout_sec: None,
                    min_hitl_approvers: 0,
                    playbook,
                };
            }
            self.last_action_sec.insert(req.asset_id.clone(), req.now_unix_sec);
            self.recent_action_timestamps.push(req.now_unix_sec);
            return HoldOutcome {
                executed: true,
                dry_run: false,
                status: "l1_svid_deregistered".into(),
                reason: "non_destructive_containment".into(),
                escalation_timeout_sec: None,
                min_hitl_approvers: 0,
                playbook,
            };
        }

        // L2 confidence gate
        let fuser_ok = req.fuser_confidence >= 0.95 && req.fuser_ece < 0.07;
        if !req.fast_path_confirmed && !fuser_ok {
            return HoldOutcome {
                executed: false,
                dry_run: false,
                status: "deferred_low_confidence".into(),
                reason: "l2_requires_fast_path_or_calibrated_95pct".into(),
                escalation_timeout_sec: None,
                min_hitl_approvers: 1,
                playbook,
            };
        }

        // Self-lockout guard: require at least one active, non-expired OOB WireGuard peer
        let active_oob: Vec<String> = self
            .config
            .oob_wireguard_allowlist
            .iter()
            .filter(|p| p.key_expires_at_sec > req.now_unix_sec)
            .map(|p| p.allowed_cidr.clone())
            .collect();
        if active_oob.is_empty() {
            return HoldOutcome {
                executed: false,
                dry_run: false,
                status: "blocked_self_lockout_guard".into(),
                reason: "no_active_oob_wireguard_allowlist_peer".into(),
                escalation_timeout_sec: Some(180),
                min_hitl_approvers: 1,
                playbook,
            };
        }

        // Blast-radius circuit breaker (max concurrent isolated ratio — OWASP ASI08)
        let projected = self.isolated_assets.len()
            + usize::from(!self.isolated_assets.contains(&req.asset_id));
        let denom = self.config.total_fleet_assets.max(1) as f64;
        if (projected as f64) / denom > self.config.max_isolated_fleet_ratio {
            return HoldOutcome {
                executed: false,
                dry_run: false,
                status: "circuit_breaker_blast_radius".into(),
                reason: "max_isolated_fleet_ratio_exceeded".into(),
                escalation_timeout_sec: Some(180),
                min_hitl_approvers: 2,
                playbook,
            };
        }

        // Execute non-destructive sequence: OOB-safe quarantine -> pause -> CRIU checkpoint_only -> SVID deregister
        let seq_res = actuators
            .quarantine(&req.asset_id, &active_oob)
            .and_then(|_| actuators.pause(&req.asset_id))
            .and_then(|_| actuators.checkpoint_only(&req.asset_id))
            .and_then(|_| actuators.deregister_svid(&req.asset_id));

        if let Err(e) = seq_res {
            return HoldOutcome {
                executed: false,
                dry_run: false,
                status: "actuator_error".into(),
                reason: e,
                escalation_timeout_sec: Some(180),
                min_hitl_approvers: 1,
                playbook,
            };
        }

        self.last_action_sec.insert(req.asset_id.clone(), req.now_unix_sec);
        self.recent_action_timestamps.push(req.now_unix_sec);
        self.isolated_assets.insert(req.asset_id.clone());

        HoldOutcome {
            executed: true,
            dry_run: false,
            status: "l2_paused_and_checkpointed".into(),
            reason: "forensic_isolation_complete_checkpoint_only".into(),
            escalation_timeout_sec: Some(180),
            min_hitl_approvers: 0,
            playbook,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_restore_checkpoint_mode() {
        let parsed: Result<CheckpointMode, _> = serde_json::from_str("\"restore\"");
        assert!(parsed.is_err());
        let ok: CheckpointMode = serde_json::from_str("\"checkpoint_only\"").expect("checkpoint_only");
        assert_eq!(ok, CheckpointMode::CheckpointOnly);
    }

    #[test]
    fn l0_dry_run_never_mutates_and_l3_always_defers_hitl() {
        let mut daemon = HoldDaemon::new(HoldConfig::default());
        let mut act = MockActuators::default();
        let req = HoldRequest {
            asset_id: "pod-1".into(),
            target_level: AutonomyLevel::L2,
            fast_path_confirmed: true,
            fuser_confidence: 0.99,
            fuser_ece: 0.04,
            now_unix_sec: 1_000,
        };
        let out = daemon.handle(&req, &mut act);
        assert!(!out.executed);
        assert!(out.dry_run);
        assert!(act.quarantined.is_empty());

        let mut l3_req = req;
        l3_req.target_level = AutonomyLevel::L3;
        let out_l3 = daemon.handle(&l3_req, &mut act);
        assert_eq!(out_l3.status, "deferred_hitl");
        assert_eq!(out_l3.min_hitl_approvers, 2);
    }

    #[test]
    fn self_lockout_cooldown_and_blast_radius_circuit_breakers() {
        // 1. Missing OOB WireGuard peer blocks quarantine
        let mut cfg = HoldConfig {
            autonomy: AutonomyLevel::L2,
            dry_run: false,
            cooldown_sec: 30,
            max_actions_per_min: 10,
            max_isolated_fleet_ratio: 0.20,
            total_fleet_assets: 5,
            oob_wireguard_allowlist: Vec::new(),
            checkpoint_mode: CheckpointMode::CheckpointOnly,
        };
        let mut act = MockActuators::default();
        let mut d_no_oob = HoldDaemon::new(cfg.clone());
        let req1 = HoldRequest {
            asset_id: "node-a".into(),
            target_level: AutonomyLevel::L2,
            fast_path_confirmed: true,
            fuser_confidence: 0.98,
            fuser_ece: 0.05,
            now_unix_sec: 1_000,
        };
        assert_eq!(d_no_oob.handle(&req1, &mut act).status, "blocked_self_lockout_guard");

        // 2. With valid OOB peer, first L2 succeeds
        cfg.oob_wireguard_allowlist.push(OobPeer {
            peer_name: "secops-oob".into(),
            allowed_cidr: "100.120.0.10/32".into(),
            key_expires_at_sec: 2_000,
        });
        let mut d = HoldDaemon::new(cfg);
        let ok1 = d.handle(&req1, &mut act);
        assert!(ok1.executed);
        assert_eq!(ok1.status, "l2_paused_and_checkpointed");
        assert_eq!(act.checkpoints.len(), 1);
        assert_eq!(ok1.playbook.spec_version, "cacao-2.0");

        // 3. Repeat within cooldown -> blocked
        let mut req_cool = req1.clone();
        req_cool.now_unix_sec = 1_010;
        assert_eq!(d.handle(&req_cool, &mut act).status, "circuit_breaker_cooldown");

        // 4. Second distinct asset breaches 20% ratio (2/5 = 40% > 20%) -> blast radius breaker trips
        let req2 = HoldRequest {
            asset_id: "node-b".into(),
            target_level: AutonomyLevel::L2,
            fast_path_confirmed: true,
            fuser_confidence: 0.98,
            fuser_ece: 0.05,
            now_unix_sec: 1_040,
        };
        assert_eq!(d.handle(&req2, &mut act).status, "circuit_breaker_blast_radius");
    }
}
