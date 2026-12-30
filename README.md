<p align="center">
  <img src="./assets/banner.svg" alt="gorigate — Dual-Plane, Provenance-Grounded Runtime Security for AI Agents" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/Sysruna/gorigate/actions/workflows/ci.yml"><img src="https://github.com/Sysruna/gorigate/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/Sysruna/gorigate/actions/workflows/contracts.yml"><img src="https://github.com/Sysruna/gorigate/actions/workflows/contracts.yml/badge.svg" alt="Contracts" /></a>
  <a href="https://github.com/Sysruna/gorigate/releases/tag/v0.2.2"><img src="https://img.shields.io/badge/Release-v0.2.2-6366f1?style=flat-square" alt="Release v0.2.2" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-3b82f6?style=flat-square" alt="Apache-2.0" /></a>
  <a href="./llms.txt"><img src="https://img.shields.io/badge/AI%20Index-llms.txt-22d3ee?style=flat-square" alt="llms.txt" /></a>
</p>

# gorigate

[Korean (`README.ko.md`)](./README.ko.md) · [Agent Spec (`llms.txt`)](./llms.txt) · [Full Context (`llms-full.txt`)](./llms-full.txt) · [Showcase](https://www.sysruna.com/oss/gorigate)

> **Dual-plane, provenance-grounded runtime security & non-destructive forensic containment sidecar for AI agents** — Fast-Path `<= 2ms` Fail-Closed OWASP ACS / MCP `2026-07-28` header gate, cross-lineage `chain_id` provenance, CaMeL/Fuser async judge (`< 27s`), and OOB-safe `Pause & Checkpoint` (`CRIU checkpoint_only`) in a **~195 MB RSS** Rust workspace.

---

## Why `gorigate`?

Traditional "collect logs → SIEM rules → static SOAR playbook" architectures collapse against 2026 threat physics:
- **27-second shortest lateral breakout time** and **< 3-second credential exfiltration** defeat post-hoc LLM monitoring.
- **82% malware-free intrusions** abuse valid identities and legitimate tools.
- **83.4% passive prompt-injection ASR** turns undefended AI-SOC analysts into confused deputies.

`gorigate` replaces single-tier log pipelines with two strictly decoupled planes:
1. **Fast Path (`<= 2 ms` p99)**: deterministic eBPF/LSM provenance, MCP `2026-07-28` L7 header gate (`Mcp-Method` / `Mcp-Name`), ATR static pre-filter, and **Fail-Closed** OWASP ACS v0.1 guardian override.
2. **Async Semantic Path (`<= 15 s` standard, `< 27 s` deep)**: CaMeL control/data separation, heterogeneous `LLM-as-a-Fuser` consensus (`ECE < 7%`), and **Pause, Don't Kill** forensic containment with OASIS CACAO v2.0 + OpenC2 playbooks.

---

## 5-Crate Rust Workspace (~195 MB RSS Budget)

| Crate | Budget | Responsibility |
| :--- | :---: | :--- |
| [`crates/gorigate-sensor`](./crates/gorigate-sensor) | **65 MB** | eBPF (`bpf_ringbuf`) sensor interface, Recap LSM hooks, monotonic AgentLoupe `ChainId` cross-lineage propagation |
| [`crates/gorigate-bus`](./crates/gorigate-bus) | **35 MB** | Tiered event bus (`NATS JetStream` / `Redis Streams` / `Kafka`), **OCSF v1.8.0** (`class_uid=2004`), **OTel GenAI** dual-emission (opt-in content capture default `false`) |
| [`crates/gorigate-graph`](./crates/gorigate-graph) | **45 MB** | Stateless MCP `2026-07-28` L7 header gate, **OWASP ACS v0.1** Fail-Closed guardian, A2A v1.0 task-scoped delegation check, ATR static filter, SQLite WAL provenance DDL |
| [`crates/gorigate-judge`](./crates/gorigate-judge) | **30 MB** | CaMeL control/data separation, sliding batch windows (`< 100` logs), heterogeneous `LLM-as-a-Fuser` (`ECE < 7%`), correlated joint bypass formula, 5-primitive memory governance |
| [`crates/gorigate-hold`](./crates/gorigate-hold) | **20 MB** | `nftables`/`tc-bpf` + mandatory OOB WireGuard allowlist, `docker pause`, **CRIU `checkpoint_only`** (prod restore banned), L0–L3 circuit breaker, CACAO v2.0 + OpenC2 |

> Hardware/kernel integrations (eBPF, NATS, WireGuard, CRI-O/CRIU) are abstracted behind mockable traits so `cargo check` and `cargo test --workspace` pass cleanly on any unprivileged dev machine.

---

## Hard Architectural Invariants

1. **Strict Plane Decoupling**: Fast Path (`<= 2 ms` p99) never waits on Async Path (`<= 15 s` standard, `< 27 s` deep).
2. **Fail-Closed Consequential Methods**: `shell_exec`, `file_delete`, `credential_read`, `outbound_network`, `funds_transfer`, `policy_mutate`, and unknown/typosquatted tool names (`ASI02`) **always return `DENY`** on guardian timeout, error, or omitted `methods_evaluated`.
3. **`L0` Dry-Run Default**: Autonomy defaults to `L0` (`dry_run: true`). `L2` requires active OOB WireGuard peers + cooldown + fleet-ratio circuit breaker. `L3` auto-execution is permanently forbidden (HITL 2-officer defer).
4. **CRIU `checkpoint_only`**: Production restore is rejected at deserialization to mitigate 2026 CRI-O seccomp/capability bypasses.
5. **Privacy-by-Default Telemetry**: `capture_message_content` defaults to `false`; OTel GenAI dual-emission pins legacy (`gen_ai.system`) + v1.37+ (`gen_ai.provider.name`) attributes.

---

## Clear Ecosystem Boundaries

| Component | Role |
| :--- | :--- |
| **`gorigate`** | Runtime Dual-Plane security sidecar: Fast-Path ACS guardian, cross-lineage provenance, CaMeL/Fuser judge, Pause-and-Checkpoint hold |
| [`Sysruna/vestmd`](https://github.com/Sysruna/vestmd) | OpenID AuthZEN 1.0 declarative policy gatekeeper (Ed25519 DPoP) |
| [`Sysruna/kaged`](https://github.com/Sysruna/kaged) | Isolated `argv` command runner with gVisor profile & dynamic TTL SSH egress grants |
| [`Sysruna/memseal`](https://github.com/Sysruna/memseal) | Bi-temporal hierarchical memory engine with PII gates |
| [`Sysruna/ufq-id`](https://github.com/Sysruna/ufq-id) | Post-quantum ML-KEM-768 + BLAKE3-KDF workload ratchet identity |
| [`Sysruna/sigpass`](https://github.com/Sysruna/sigpass) | Poppy 1.0 & A2A 1.0.1 delegated credential broker |
| [`Sysruna/knokup`](https://github.com/Sysruna/knokup) | 1-Tap HITL approval & zero-trace 2FA/OTP input |
| [`Sysruna/brefin`](https://github.com/Sysruna/brefin) | One-way alert deduplication & digest hub |
| [`Sysruna/ereon`](https://github.com/Sysruna/ereon) | Fault-isolated MSA control-plane BFF & reference loop (**Stage 4a** calls `gorigate` before `kaged.exec`) |

---

## HTTP & Stateless MCP `2026-07-28` Surface

| Method | Path | Purpose |
| :--- | :--- | :--- |
| `GET` | `/health`, `/healthz`, `/ready`, `/readyz` | Liveness, readiness, autonomy level, and 195 MB RSS budget |
| `GET` | `/.well-known/sysruna-service.json` | Service manifest (`contracts_version: "0.2.2"`) |
| `GET` | `/.well-known/oauth-protected-resource` | RFC 9728 OAuth/MCP discovery |
| `POST` | `/mcp` | Stateless MCP `2026-07-28` (`server/discover`, `tools/list`, `tools/call`) |
| `POST` | `/v1/guardian/evaluate` | Fast-Path Fail-Closed check (`Mcp-Method`/`Mcp-Name` headers + `v0.2.2` receipt) |
| `POST` | `/v1/provenance/events` | Record cross-lineage provenance edge |
| `GET` | `/v1/provenance/chains/<chain_id>` | Query causal graph by monotonic `ChainId` |
| `POST` | `/v1/judge/evaluate` | CaMeL batch sanitization & `LLM-as-a-Fuser` consensus |
| `POST` | `/v1/hold/isolate` | L0–L3 containment + CACAO v2.0 / OpenC2 playbook |
| `GET` | `/v1/hold/status` | Active autonomy, checkpoint mode, isolated count |

---

## Quickstart & Verification

```bash
# Run all workspace unit + HTTP/MCP integration tests (zero privileged deps)
cargo check --workspace
cargo test --workspace

# Verify shared Sysruna v0.2.2 contract byte digests
python3 tools/verify_contracts.py

# Run standalone MSA sidecar (defaults to L0 dry_run=true on 127.0.0.1:8800)
cargo run -- --host 127.0.0.1 --port 8800
```

See [`ARCHITECTURE.md`](./ARCHITECTURE.md) for Mermaid diagrams and equations, and [`docs/SPEC.md`](./docs/SPEC.md) for the normative 2026 specification, KPI scorecard, and 12-week rollout checklist.

---

## License

Licensed under the [Apache License 2.0](LICENSE).

<!-- sysruna-ecosystem-v022 -->
## Sysruna Agent-Native Control Plane (31 Modular Repositories)

Every module in the **[Sysruna](https://github.com/Sysruna)** ecosystem is **100% standalone**, vendor-neutral, licensed under **Apache-2.0**, and shares **byte-pinned `v0.2.2` Draft 2020-12 JSON Schema contracts**, **RFC 9457 Problem Details**, and **stateless MCP `2026-07-28`**. Compose any subset independently or orchestrate **29 registered downstream services** behind [`Sysruna/ereon`](https://github.com/Sysruna/ereon) (`factscan` incubates Stage-1 inside `siftdex`).

- **Identity & Secrets**: [`ufq-id`](https://github.com/Sysruna/ufq-id) · [`safedok`](https://github.com/Sysruna/safedok) · [`sigpass`](https://github.com/Sysruna/sigpass)
- **Governance, Evaluation, Grants & Discovery**: [`rolemd`](https://github.com/Sysruna/rolemd) · [`vestmd`](https://github.com/Sysruna/vestmd) · [`agentapis`](https://github.com/Sysruna/agentapis) · [`toolskim`](https://github.com/Sysruna/toolskim) · [`gorigate`](https://github.com/Sysruna/gorigate) · [`spanproof`](https://github.com/Sysruna/spanproof) · [`seednow`](https://github.com/Sysruna/seednow) · [`factscan`](https://github.com/Sysruna/factscan)
- **Memory, Kinship & Routing**: [`memseal`](https://github.com/Sysruna/memseal) · [`wayve`](https://github.com/Sysruna/wayve) · [`fromfive`](https://github.com/Sysruna/fromfive) · [`folkdex`](https://github.com/Sysruna/folkdex)
- **Execution, Browser, Voice, KVM, Spatial & Alerts**: [`kaged`](https://github.com/Sysruna/kaged) · [`leowser`](https://github.com/Sysruna/leowser) · [`clearsip`](https://github.com/Sysruna/clearsip) · [`knokup`](https://github.com/Sysruna/knokup) · [`brefin`](https://github.com/Sysruna/brefin) · [`cellvane`](https://github.com/Sysruna/cellvane) · [`siftdex`](https://github.com/Sysruna/siftdex) · [`keyhelm`](https://github.com/Sysruna/keyhelm) · [`tiltmo`](https://github.com/Sysruna/tiltmo)
- **Orchestration, Stage, Intents, Intake & Settlement**: [`ereon`](https://github.com/Sysruna/ereon) · [`syncdok`](https://github.com/Sysruna/syncdok) · [`relaypad`](https://github.com/Sysruna/relaypad) · [`vroker`](https://github.com/Sysruna/vroker) · [`mimeroom`](https://github.com/Sysruna/mimeroom) · [`podtap`](https://github.com/Sysruna/podtap) · [`askbay`](https://github.com/Sysruna/askbay)

Indexes: [Portal (`www.sysruna.com/oss`)](https://www.sysruna.com/oss) · [Org Profile](https://github.com/Sysruna) · [OSS Benchmarks](https://github.com/Sysruna/.github/blob/main/docs/OSS_BENCHMARKS.md) · [`llms.txt`](https://www.sysruna.com/llms.txt) · [`llms-full.txt`](https://www.sysruna.com/llms-full.txt)
<!-- /sysruna-ecosystem-v022 -->
