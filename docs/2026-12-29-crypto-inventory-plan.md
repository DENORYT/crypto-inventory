# Crypto Inventory Implementation Plan

**Goal:** Build a Rust CLI that AppSec and platform teams can run in CI to inventory cryptographic usage, surface post-quantum migration work, and block newly introduced weak patterns.

**Audience:** Security engineers preparing for cryptographic-agility work, especially teams inventorying public-key cryptography and long-lived sensitive data before a post-quantum migration.

**Architecture:** A deterministic, offline lexical scanner produces normalized findings. Separate reporters render the same findings as a terminal table, versioned JSON, or SARIF. Baselines and severity thresholds provide practical CI adoption without claiming full cryptographic verification.

**Non-goals:** No target-code execution, network access, automatic remediation, runtime reachability proof, or post-quantum compliance certification.

## Product workflow

```text
crypto-inventory scan . --format table
crypto-inventory scan . --format sarif --output results.sarif --fail-on high
crypto-inventory baseline create . --output .crypto-inventory-baseline.json
crypto-inventory rules explain CRYPTO-TLS-001
```

## Implementation tasks

1. Define stable finding, rule, severity, confidence, report, and baseline models. Add tests for deterministic finding identity and JSON serialization.
2. Implement bounded repository discovery and redacted lexical detectors for algorithms, protocols, insecure randomness, key material, and post-quantum identifiers. Add fixture-driven tests.
3. Implement policy thresholding and baseline filtering. Add tests for new-versus-baselined findings and exit-code behavior.
4. Implement table, JSON, and SARIF reporters with stable ordering and tests for schema fields and source locations.
5. Add the Clap CLI, `scan`, `rules`, and `baseline` commands. Add integration tests for help, scanning a fixture repository, and CI failure thresholds.
6. Add adoption documentation, example policy/baseline files, GitHub Actions workflow, dual Rust-friendly licensing, and a public-ready README.

## Acceptance criteria

- Scans real repositories without executing repository code or using the network.
- Produces deterministic JSON and SARIF output.
- Redacts private-key bodies and long secret-like values.
- Finds high-signal weak crypto, TLS verification bypasses, and PQC-related usage.
- Supports `--fail-on` and baselines for CI adoption.
- Explains every finding through a stable rule ID.
- Documents limitations so users do not mistake inventory for a security audit.
