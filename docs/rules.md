# Rule catalog

The built-in rules are intentionally high-signal lexical detectors. They
identify references that deserve review; they do not prove runtime reachability
or cryptographic correctness.

## Rule fields

- **Severity** describes the default triage priority.
- **Confidence** describes how directly the source matches the detector.
- **Quantum relevance** marks observations that help build a post-quantum migration inventory.
- **Remediation** is a starting point for the reviewing engineer, not an automatic fix.

Use the CLI for the authoritative catalog:

```bash
crypto-inventory rules list
crypto-inventory rules explain CRYPTO-ALG-SHA1
```

## Adding a rule

1. Add a stable `CRYPTO-*` identifier in `src/rules.rs`.
2. Give it a specific rationale, remediation, severity, and confidence.
3. Add a fixture or contract test covering the positive match.
4. Add a false-positive note to the README or rule documentation.
5. Run `cargo fmt --check`, `cargo test`, and `cargo clippy --all-targets --all-features -- -D warnings`.

Rules must never print full secret-like values. If a detector identifies
private-key material, it should return a redacted evidence marker and the file
location only.
