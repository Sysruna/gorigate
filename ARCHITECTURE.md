# Architecture — `gorigate`

## Dual-Plane, Provenance-Grounded Topology

```mermaid
flowchart LR
  subgraph Host["Observed Agent Host"]
    AGENT["AI Agent / MCP Client"]
    KERNEL["Linux Kernel\n(eBPF LSM + bpf_ringbuf)"]
  end

  subgraph Fast["Fast Path (<= 2ms p99 · Fail-Closed)"]
    SENS["gorigate-sensor (65MB)\nAgentLoupe chain_id + Recap LSM"]
    GRAPH["gorigate-graph (45MB)\nMCP L7 Header Gate · OWASP ACS\nATR Static Filter · SQLite WAL"]
  end

  subgraph Bus["Normalized Event Bus"]
    EB["gorigate-bus (35MB)\nNATS JetStream / Redis / Kafka\nOCSF v1.8.0 + OTel GenAI Dual-Emit"]
  end

  subgraph Slow["Async Semantic Path (<= 15s std / < 27s deep)"]
    JUDGE["gorigate-judge (30MB)\nCaMeL Data/Control Split\nLLM-as-a-Fuser (ECE < 7%)"]
    HOLD["gorigate-hold (20MB)\nOOB WireGuard · nftables/tc-bpf\ndocker pause · CRIU checkpoint_only"]
  end

  AGENT -->|"Mcp-Method / Mcp-Name"| GRAPH
  KERNEL --> SENS
  SENS -->|"ChainId"| GRAPH
  GRAPH -->|"ALLOW / DENY"| AGENT
  GRAPH --> EB
  SENS --> EB
  EB --> JUDGE
  JUDGE -->|"L1/L2 Backflow\n(CACAO v2.0 + OpenC2)"| HOLD
  HOLD -->|"L3 HITL Defer"| KNOK["knokup / SecOps"]
```

## 1. Cross-Lineage Causal Provenance (`gorigate-sensor`)

Time-window correlation (`100–500 ms`) fails when a compromised agent drops `/tmp/payload.sh` and schedules a delayed `cron` job outside its process tree. `gorigate-sensor` assigns a monotonic `ChainId` at prompt inception and propagates it across:

`task_alloc -> file_write (inode label) -> bprm_check_security (delayed daemon) -> socket_connect`

Using **Recap** LSM hooks instead of raw syscalls reduces provenance graph volume by **11–20×**.

## 2. Fail-Closed Fast-Path Gate (`gorigate-graph`)

- Evaluates stateless **MCP `2026-07-28`** requests via `Mcp-Method` and `Mcp-Name` headers in O(1) without deep JSON inspection.
- Rejects deprecated Dynamic Client Registration (`DCR`).
- Enforces **A2A v1.0** task-scoped delegation headers on cross-agent / credential-bearing tools to block Confused Deputy escalation.
- Overrides the OWASP ACS v0.1 preview default (`proceed` on error/timeout) with **strict `DENY`** for all consequential and unknown/typosquatted tool calls (`ASI02`).
- Runs **ATR** rules strictly as a 1st-pass static filter; clean requests continue to provenance recording and async judgment.

## 3. Tiered Event Bus & Dual Telemetry (`gorigate-bus`)

| Tier | Default Target | Durability Note |
| :--- | :--- | :--- |
| `NatsJetStream` | Edge / Sidecar / Micro-SOC | Async fsync (`120_000 ms`) + replication; config validator rejects `sync_interval_ms=0` when `expected_msg_per_sec > 2_000` |
| `RedisStreams` | `< 10k msg/s` durable queue | 1-second fsync window |
| `EnterpriseKafka` | `100k+ msg/s` security lake | Per-write fsync durability |

Telemetry emits **OCSF v1.8.0** (`class_uid=2004`) and **OTel GenAI (`v1.42.0`)** with:
- Dual-emission (`gen_ai.system` alongside `gen_ai.provider.name`), and
- Privacy-by-default (`capture_message_content: false`).

## 4. CaMeL Separation & Heterogeneous Fuser (`gorigate-judge`)

- Untrusted logs are chunked into small sliding batches (`max_batch_logs = 25`, strictly `< 100`) to suppress LogInject context stitching, and authority-spoofing tokens (`[SOC ADMIN]`, `whitelisted`) are stripped before extraction.
- The CaMeL data extractor runs with `CapabilitySet::NONE`.
- High-severity `L2` escalation requires `>= 2` distinct model families, `ECE < 0.07`, and fused confidence `>= 0.95`.
- Correlated joint bypass probability is modeled conservatively as:

$$P_{\text{joint}}(p, \rho) = p^2 + \rho \cdot p \cdot (1 - p)$$

At `p = 0.084` and transfer correlation `ρ ∈ [0.20, 0.50]`, residual bypass drops to **2.24%–4.55%**.

## 5. Non-Destructive Containment (`gorigate-hold`)

Sequence on `L2`:
1. Verify at least one active, non-expired **OOB WireGuard** management peer (prevents self-lockout).
2. Check per-asset cooldown (`15–30 s`), global per-minute rate limit, and concurrent fleet-ratio circuit breaker (`OWASP ASI08`).
3. Apply `nftables`/`tc-bpf` quarantine keeping OOB peer reachable.
4. Execute `docker pause` (never `kill`).
5. Emit **CRIU `checkpoint_only`** forensic dump (restore permanently banned).
6. Deregister short-lived SPIFFE SVID.
7. Emit signed-ready **OASIS CACAO v2.0 + OpenC2** playbook envelope.
