# AGENTS.md — Sysruna/gorigate

Machine-readable guide for AI coding & integration agents working with `Sysruna/gorigate` (`v0.2.2`, Apache-2.0, interfaces: `http, mcp`).

## Discovery & Surface
- `manifest/sysruna-service.json` — Machine-readable service manifest (`contracts_version: 0.2.2`, layer: `security`)
- `llms.txt` — LLM/agent discovery index
- `GET /health` — Liveness probe
- `POST /mcp` — Stateless MCP `2026-07-28` (`tools/list`: gorigate_status, gorigate_evaluate_fast, gorigate_trace_chain, gorigate_judge_async, gorigate_isolate_hold)
- `GET /llms.txt` · `GET /.well-known/sysruna-service.json` · `POST /v1/guardian/evaluate` (Fail-Closed)
- Ecosystem Onboarding: `GET /v1/onboarding/capabilities` (`Sysruna/ereon`) · `GET /api/onboarding/capabilities` (`Sysruna/syncdok`)

## Hard Rules
- **Immutable Contracts**: Never modify `schemas/contracts/*` or `contracts.lock.json` (`0.2.2`).
- **ToS Compliance**: Tier 0 (`browser-cookie`, `session-scrape`, `oauth-proxy`) is strictly prohibited across all Sysruna modules.
- **Zero-Secret Hygiene**: Never commit tokens, private IPs, or local credentials.
- **Fail-Closed & DCO**: Default to safe denial on unknown inputs; commit with `git commit -s` (`Signed-off-by:`).

## Local Verification
```bash
python3 tools/verify_contracts.py
cargo check --workspace && cargo test --workspace
```
