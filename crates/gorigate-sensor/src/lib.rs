// SPDX-License-Identifier: Apache-2.0
//! `gorigate-sensor`: eBPF (`bpf_ringbuf`) sensor interface, LSM hooks, and
//! monotonic kernel-resident causal provenance (`ChainId`) propagation.
//!
//! Sidecar RSS budget target: **65 MB**.
//!
//! Design basis:
//! - **AgentLoupe** (`arXiv:2610.23233`): assigns a monotonic `ChainId` at LLM prompt
//!   inception and propagates it across `task -> inode -> delayed daemon/cron -> socket`,
//!   closing the cross-lineage evasion gap missed by short temporal-window monitors.
//! - **Recap** (`arXiv:2612.23988`): captures refined LSM hooks (`task_alloc`,
//!   `bprm_check_security`, `file_open`, `file_write`, `socket_connect`) rather than
//!   raw syscalls (11–20x provenance graph reduction).
//! - **`bpf_ringbuf`**: shared ring buffer preserving strict event ordering under
//!   high-rate bursts (600k ops/s) without per-CPU `perf_buffer` reordering.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};

/// Sidecar RSS memory budget target for the sensor crate (MB).
pub const BUDGET_RSS_MB: u32 = 65;

/// Kernel-resident monotonic causal provenance identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ChainId(pub u64);

impl ChainId {
    pub fn as_u64(self) -> u64 {
        self.0
    }
}

/// Thread-safe monotonic allocator for `ChainId`.
#[derive(Debug, Default)]
pub struct ChainAllocator {
    next: AtomicU64,
}

impl ChainAllocator {
    pub fn new(start: u64) -> Self {
        Self {
            next: AtomicU64::new(start.max(1)),
        }
    }

    pub fn allocate(&self) -> ChainId {
        ChainId(self.next.fetch_add(1, Ordering::Relaxed))
    }
}

/// Refined Linux Security Module (LSM) hook categories (Recap model).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LsmHookKind {
    TaskAlloc,
    BprmCheckSecurity,
    FileOpen,
    FileWrite,
    SocketConnect,
}

/// Ordered event emitted via `bpf_ringbuf`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RingbufEvent {
    /// Strictly monotonic ring-buffer sequence number.
    pub seq: u64,
    pub timestamp_unix_ms: u64,
    pub hook: LsmHookKind,
    pub pid: u32,
    pub ppid: u32,
    pub chain_id: ChainId,
    /// Subject object (binary path, inode path, or remote `ip:port`).
    pub object: String,
    pub detail: String,
}

/// Interface for kernel eBPF sensors (mocked for non-privileged dev machines).
pub trait KernelSensor {
    fn begin_prompt_turn(&mut self, pid: u32, timestamp_unix_ms: u64, prompt_digest: &str) -> ChainId;
    fn record_fork(&mut self, ppid: u32, child_pid: u32, timestamp_unix_ms: u64) -> Option<RingbufEvent>;
    fn record_file_write(&mut self, pid: u32, inode_path: &str, timestamp_unix_ms: u64) -> Option<RingbufEvent>;
    fn record_exec(&mut self, pid: u32, ppid: u32, binary_path: &str, timestamp_unix_ms: u64) -> RingbufEvent;
    fn record_socket_connect(&mut self, pid: u32, remote_addr: &str, timestamp_unix_ms: u64) -> Option<RingbufEvent>;
    fn drain_ringbuf(&mut self) -> Vec<RingbufEvent>;
    fn dropped_events(&self) -> u64;
}

/// Non-privileged mock implementing `bpf_ringbuf` ordering and cross-lineage
/// `task -> inode -> delayed exec -> socket` provenance inheritance.
pub struct MockEbpfSensor {
    allocator: ChainAllocator,
    seq: u64,
    dropped: u64,
    capacity: usize,
    task_labels: HashMap<u32, ChainId>,
    inode_labels: HashMap<String, ChainId>,
    ringbuf: Vec<RingbufEvent>,
}

impl Default for MockEbpfSensor {
    fn default() -> Self {
        Self::new(4096)
    }
}

impl MockEbpfSensor {
    pub fn new(capacity: usize) -> Self {
        Self {
            allocator: ChainAllocator::new(1),
            seq: 0,
            dropped: 0,
            capacity: capacity.max(16),
            task_labels: HashMap::new(),
            inode_labels: HashMap::new(),
            ringbuf: Vec::new(),
        }
    }

    pub fn lookup_task_chain(&self, pid: u32) -> Option<ChainId> {
        self.task_labels.get(&pid).copied()
    }

    pub fn lookup_inode_chain(&self, inode_path: &str) -> Option<ChainId> {
        self.inode_labels.get(inode_path).copied()
    }

    fn push_event(
        &mut self,
        timestamp_unix_ms: u64,
        hook: LsmHookKind,
        pid: u32,
        ppid: u32,
        chain_id: ChainId,
        object: impl Into<String>,
        detail: impl Into<String>,
    ) -> RingbufEvent {
        self.seq += 1;
        let ev = RingbufEvent {
            seq: self.seq,
            timestamp_unix_ms,
            hook,
            pid,
            ppid,
            chain_id,
            object: object.into(),
            detail: detail.into(),
        };
        if self.ringbuf.len() >= self.capacity {
            self.dropped += 1;
        } else {
            self.ringbuf.push(ev.clone());
        }
        ev
    }
}

impl KernelSensor for MockEbpfSensor {
    fn begin_prompt_turn(&mut self, pid: u32, timestamp_unix_ms: u64, prompt_digest: &str) -> ChainId {
        let cid = self.allocator.allocate();
        self.task_labels.insert(pid, cid);
        self.push_event(
            timestamp_unix_ms,
            LsmHookKind::TaskAlloc,
            pid,
            0,
            cid,
            format!("pid:{pid}"),
            format!("prompt_turn:{prompt_digest}"),
        );
        cid
    }

    fn record_fork(&mut self, ppid: u32, child_pid: u32, timestamp_unix_ms: u64) -> Option<RingbufEvent> {
        let cid = *self.task_labels.get(&ppid)?;
        self.task_labels.insert(child_pid, cid);
        Some(self.push_event(
            timestamp_unix_ms,
            LsmHookKind::TaskAlloc,
            child_pid,
            ppid,
            cid,
            format!("pid:{child_pid}"),
            "fork_inherit",
        ))
    }

    fn record_file_write(&mut self, pid: u32, inode_path: &str, timestamp_unix_ms: u64) -> Option<RingbufEvent> {
        let cid = *self.task_labels.get(&pid)?;
        self.inode_labels.insert(inode_path.to_string(), cid);
        Some(self.push_event(
            timestamp_unix_ms,
            LsmHookKind::FileWrite,
            pid,
            0,
            cid,
            inode_path,
            "inode_tainted",
        ))
    }

    fn record_exec(&mut self, pid: u32, ppid: u32, binary_path: &str, timestamp_unix_ms: u64) -> RingbufEvent {
        // Cross-lineage provenance: if the executed file carries an inode ChainId
        // written earlier by a compromised agent, inherit it even when invoked by cron/systemd.
        let cid = self
            .inode_labels
            .get(binary_path)
            .copied()
            .or_else(|| self.task_labels.get(&pid).copied())
            .or_else(|| self.task_labels.get(&ppid).copied())
            .unwrap_or_else(|| self.allocator.allocate());
        let source = if self.inode_labels.contains_key(binary_path) {
            "cross_lineage_inode_inherit"
        } else {
            "task_inherit_or_new"
        };
        self.task_labels.insert(pid, cid);
        self.push_event(
            timestamp_unix_ms,
            LsmHookKind::BprmCheckSecurity,
            pid,
            ppid,
            cid,
            binary_path,
            source,
        )
    }

    fn record_socket_connect(&mut self, pid: u32, remote_addr: &str, timestamp_unix_ms: u64) -> Option<RingbufEvent> {
        let cid = *self.task_labels.get(&pid)?;
        Some(self.push_event(
            timestamp_unix_ms,
            LsmHookKind::SocketConnect,
            pid,
            0,
            cid,
            remote_addr,
            "egress_connect",
        ))
    }

    fn drain_ringbuf(&mut self) -> Vec<RingbufEvent> {
        std::mem::take(&mut self.ringbuf)
    }

    fn dropped_events(&self) -> u64 {
        self.dropped
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn monotonic_chain_ids() {
        let alloc = ChainAllocator::new(1);
        let a = alloc.allocate();
        let b = alloc.allocate();
        let c = alloc.allocate();
        assert!(a < b && b < c);
    }

    #[test]
    fn cross_lineage_cron_exec_preserves_origin_chain_id() {
        let mut sensor = MockEbpfSensor::new(128);
        // Agent (pid 42) starts a prompt turn and writes /tmp/payload.sh
        let origin = sensor.begin_prompt_turn(42, 1_000, "sha256:prompt1");
        let w = sensor.record_file_write(42, "/tmp/payload.sh", 1_050).expect("tainted write");
        assert_eq!(w.chain_id, origin);

        // One hour later, unrelated cron daemon (ppid 100 -> pid 999) executes /tmp/payload.sh
        let exec_ev = sensor.record_exec(999, 100, "/tmp/payload.sh", 3_601_000);
        assert_eq!(exec_ev.chain_id, origin);
        assert_eq!(exec_ev.detail, "cross_lineage_inode_inherit");

        // Subsequent outbound socket inherits origin ChainId too
        let sock = sensor.record_socket_connect(999, "203.0.113.10:4444", 3_601_050).expect("socket");
        assert_eq!(sock.chain_id, origin);

        let drained = sensor.drain_ringbuf();
        assert_eq!(drained.len(), 4);
        assert!(drained.windows(2).all(|w| w[0].seq < w[1].seq));
        assert_eq!(sensor.dropped_events(), 0);
    }
}
