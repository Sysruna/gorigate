## Summary

<!-- Briefly describe the change and which crate(s) it touches. -->

## Checklist

- [ ] Fast Path (`<= 2 ms`) and Async Path (`<= 15 s` / `< 27 s`) remain strictly decoupled
- [ ] Consequential and unknown tools remain Fail-Closed (`DENY`)
- [ ] Default autonomy stays `L0` (`dry_run: true`) and CRIU mode stays `checkpoint_only`
- [ ] `cargo check --workspace` and `cargo test --workspace` pass
- [ ] `python3 tools/verify_contracts.py` passes with zero contract drift
- [ ] Every commit carries the DCO trailer `Signed-off-by: <author> <author email>` (`git commit -s`)
- [ ] SPDX license header (`Apache-2.0`) on every new source file; no secrets/private IPs in diff

## AI Disclosure & Human Verification Attestation

- [ ] AI tools were used to assist in drafting this PR (leave unchecked if 100% human-written)
- [ ] **Human Verification Attestation (Required)**: A human reviewer has verified all security invariants, policy defaults, and test results in this PR.
