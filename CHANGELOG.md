# Changelog

## [0.2.2] — 2026-12-28

### Added
- Initial public release of the `Sysruna/gorigate` 5-crate Rust workspace matching the ~195 MB RSS sidecar budget (`sensor` 65 MB, `bus` 35 MB, `graph` 45 MB, `judge` 30 MB, `hold` 20 MB).
- `gorigate-sensor`: `bpf_ringbuf` event ordering, Recap LSM hook model, monotonic AgentLoupe `ChainId` cross-lineage provenance (`task -> inode -> cron exec -> socket`).
- `gorigate-bus`: Tiered broker config validator (NATS JetStream async fsync guardrail), OCSF `v1.8.0` (`class_uid=2004`), OTel GenAI `v1.42.0` dual-emission with privacy-by-default `capture_message_content=false`.
- `gorigate-graph`: Stateless MCP `2026-07-28` L7 header gate, OWASP ACS `v0.1` Fail-Closed override for consequential and unknown tools, A2A `v1.0` task-scoped delegation check, ATR static pre-filter, SQLite WAL provenance DDL.
- `gorigate-judge`: CaMeL data/control separation, sliding batch windows (`< 100` logs), heterogeneous `LLM-as-a-Fuser` calibration (`ECE < 7%`), `< 27s` breakout latency validator, 5-primitive memory lifecycle governance.
- `gorigate-hold`: Non-destructive `Pause & Checkpoint`, mandatory OOB WireGuard allowlist self-lockout guard, `CRIU checkpoint_only` enforcement, L0–L3 circuit breaker (`dry_run: true` default), OASIS CACAO `v2.0` + OpenC2 playbook generator.
- Integrated standalone HTTP/1.1 + Stateless MCP `2026-07-28` daemon (`gorigate`, default `:8800`) with `v0.2.2` hash-chained receipts and RFC 9457 `application/problem+json` errors.
- Shared byte-identical `v0.2.2` contract schemas and `tools/verify_contracts.py`.
