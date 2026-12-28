# `gorigate` Normative Specification (`v0.2.2`)

This document codifies the normative requirements derived from the *Dual-Plane, Provenance-Grounded Security Operations Standard (2026)*.

## 1. Latency & Resource Budgets

| Metric | Normative Target | Enforcement |
| :--- | :--- | :--- |
| Fast-Path inline check (p99) | `<= 2 ms` | `FAST_PATH_MAX_MS = 2` in `gorigate-graph` |
| Async standard judgment | `<= 15 s` | `ASYNC_STANDARD_MAX_MS = 15_000` in `gorigate-judge` |
| Async deep judgment (hard ceiling) | `< 27 s` | `ASYNC_DEEP_MAX_MS = 27_000`; CPU-only large models rejected |
| Combined sidecar RSS budget | `~195 MB` | `65 + 35 + 45 + 30 + 20 MB` across 5 crates |
| Calibration error (ECE) | `< 7.0%` | `MAX_ECE = 0.07` gate in `fuse_heterogeneous_votes` |

## 2. L0–L3 Autonomy Matrix

| Level | Trigger / Confidence | Permitted Actions | Circuit Breaker | HITL Requirement |
| :---: | :--- | :--- | :--- | :--- |
| **L0** *(default)* | Rollout / low confidence | Normalize, provenance graph, simulate (`dry_run: true`) | Zero state mutation | Weekly FP review |
| **L1** | Medium anomaly / Fast-Path rule | Enrich, rate-limit, deregister SVID | 30 s cooldown + rate cap | Async audit trail |
| **L2** | Fast-Path confirmed OR Fuser `>= 0.95` & `ECE < 0.07` | OOB-safe `nftables`/`tc-bpf`, `docker pause`, CRIU `checkpoint_only`, SVID deregister | 15–30 s cooldown, rate cap, fleet-ratio breaker (`ASI08`) | CRITICAL 3-min escalation |
| **L3** | Prod DB / DC / payment / org-wide lock | **Auto-exec forbidden** (`ACS ASK/DEFER`) | Fail-safe hold | 1–2 security officers |

## 3. Memory Lifecycle Governance (`arXiv:2604.16548`)

All persistent security memories must satisfy 5 primitives:
1. Write Authorization (`authorized_writer == true`)
2. Provenance Visibility (non-null `ChainId`)
3. Principal-Scoped Retrieval (non-empty `principal_id`)
4. Versioned Rollback (`version >= 1`)
5. Verified Forgetting (explicit purge & receipt)

## 4. Next-Gen SOC KPI Scorecard

- Fast-Path p99 `<= 2 ms` (eBPF `<= 50 µs`, L7 proxy `<= 1 ms`)
- MTTC: standard `<= 15 s`, deep `< 27 s`
- Tier-1 short-lived identity (SVID / SSH CA) & Fail-Closed coverage: `100%` (shared static keys: `0`)
- Residual ASR on adversarial benchmarks: `< 5.0%` (destructive reachability: `0%`)
- Fuser ECE `< 7.0%`, L2 false-positive quarantine rate `< 0.1%`
- Volatile state preservation on Tier-1 hold: `100%` (`checkpoint_only`), kill-switch drill `<= 60 s`
- OCSF normalization coverage: `>= 95%`

## 5. 12-Week Rollout & Quarterly Benchmark Harness

- **Weeks 1–2**: Full agent, workload, browser-extension, SaaS-agent, and shadow-MCP inventory.
- **Weeks 3–4**: Blast-radius tiering (assign Tier-1 Fail-Closed to delete/transfer/exec/egress actors).
- **Weeks 5–8**: Short-lived SPIFFE/SPIRE SVID + SSH CA rollout; route all remote MCP through L7 `Mcp-Method`/`Mcp-Name` gateway; deploy Fail-Closed ACS guardian.
- **Weeks 9–10**: Activate eBPF (`bpf_ringbuf`) + Recap LSM provenance with OCSF v1.8.0 & OTel GenAI dual-emission.
- **Weeks 11–12**: Dry-run CaMeL + heterogeneous Fuser, promote L1/L2, and rehearse kill-switch + guardian-disconnect chaos drills.
- **Quarterly Harness**: Run `AgentDojo`, `InjecAgent`, `Agent Security Bench`, `LogInject-1.0`, `MCPTox`, and signed `ATR atr-eval` receipts.
