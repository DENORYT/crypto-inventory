# Contributing

Contributions should make the scanner more useful without making its claims
larger than its evidence.

## Before opening a pull request

```bash
cargo fmt --check
cargo test --all-targets --all-features
cargo clippy --all-targets --all-features -- -D warnings
```

## Adding a detector

Every detector should include:

1. A stable `CRYPTO-*` rule ID.
2. A positive fixture or contract test.
3. A rationale, severity, confidence, remediation, and false-positive note.
4. Redaction for secret-like values.
5. Documentation of what the rule does not prove.

Do not execute scanned code, import project modules, add network calls, or
load plugins from the scanned repository.
