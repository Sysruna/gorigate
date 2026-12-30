# Security Policy — `gorigate`

[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/Sysruna/gorigate/badge)](https://securityscorecards.dev/viewer/?uri=github.com/Sysruna/gorigate)

Open a **private security advisory** on GitHub. Do not disclose vulnerabilities in public issues.

## Core Security Invariants
- Consequential and unknown/typosquatted tools fail **Closed (`DENY`)** on timeout, error, or missing method listing.
- Default autonomy is **`L0` (`dry_run: true`)**; `L3` auto-execution is permanently disabled.
- `CRIU` mode is strictly locked to **`checkpoint_only`** to prevent seccomp/capability bypasses on restore.
- Network quarantine requires an active, non-expired **Out-of-Band (OOB) WireGuard** management allowlist entry.
- Message content capture in OTel GenAI telemetry defaults to **`false`**.
