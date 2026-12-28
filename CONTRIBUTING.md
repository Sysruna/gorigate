# Contributing to `gorigate`

1. Keep Fast-Path (`<= 2 ms` p99) and Async-Path (`<= 15 s` / `< 27 s`) strictly decoupled.
2. Never change consequential or unknown tool defaults away from Fail-Closed (`DENY`).
3. Never permit production CRIU `restore` (keep `checkpoint_only`) or weaken `L0` `dry_run: true` defaults.
4. Keep `cargo test --workspace` green on unprivileged machines (mock privileged kernel/daemon interfaces).
5. Do not introduce private hostnames, private IPs, tokens, or secrets into commits.
6. Sign off every commit with `git commit -s` (DCO 1.1).

```bash
cargo check --workspace
cargo test --workspace
python3 tools/verify_contracts.py
```
