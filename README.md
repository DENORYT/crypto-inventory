# crypto-inventory

[![CI](https://img.shields.io/github/actions/workflow/status/DENORYT/crypto-inventory/ci.yml?branch=master&label=CI)](https://github.com/DENORYT/crypto-inventory/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/DENORYT/crypto-inventory)](https://github.com/DENORYT/crypto-inventory/releases)
[![License](https://img.shields.io/github/license/DENORYT/crypto-inventory)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.80%2B-orange)](https://www.rust-lang.org/)

Offline cryptographic inventory and crypto change control for teams preparing
for post-quantum migration.

`crypto-inventory` answers a practical question:

> Before we change our cryptography policy, where are the algorithms,
> protocols, key materials, and migration signals we need to review?

It scans source code and configuration without executing repository code or
using the network. The output is useful for AppSec, platform engineering, and
security architecture teams building a cryptographic inventory or a
post-quantum migration backlog.

## Why use it

- Find weak or retired algorithms before they become migration surprises.
- Identify TLS verification bypasses and private-key material in repositories.
- Locate post-quantum identifiers such as ML-KEM, ML-DSA, and SLH-DSA.
- Detect hard-coded algorithm choices that create crypto-agility debt.
- Export deterministic JSON or SARIF for CI and GitHub Code Scanning.
- Create a baseline so teams can fail on new findings without blocking legacy cleanup.
- Enforce a versioned TOML policy with owners, scoped exceptions, and expiry dates.
- Produce governance metadata that AppSec, platform, compliance, and cryptography teams can archive.

## Quick start

Requires Rust 1.80 or newer.

```bash
cargo install --git https://github.com/DENORYT/crypto-inventory --locked
crypto-inventory demo
crypto-inventory scan .
```

`crypto-inventory demo` is a zero-setup scan with embedded fixtures. It gives a
useful result before you point the tool at a real repository.

For pinned binary installs, use the [latest release](https://github.com/DENORYT/crypto-inventory/releases).

Scan a real repository:

```bash
crypto-inventory scan ../my-service --format table
crypto-inventory scan ../my-service --format json --output crypto-inventory.json
crypto-inventory scan ../my-service --format sarif --output results.sarif --fail-on high
crypto-inventory policy validate .crypto-inventory.toml
crypto-inventory scan ../my-service --policy .crypto-inventory.toml --format json --output crypto-inventory.json
```

Create a baseline for existing findings, then fail CI only on new findings:

```bash
crypto-inventory baseline create ../my-service --output .crypto-inventory-baseline.json
crypto-inventory scan ../my-service --baseline .crypto-inventory-baseline.json --fail-on high
```

For company-wide rollout, copy `policy.example.toml` to
`.crypto-inventory.toml`. Policies can deny rules, exclude known test paths,
and record exceptions with an owner, rationale, and expiry date. Expired
exceptions fail closed. The JSON report records the policy SHA-256 hash and
governance status so the artifact can be archived as migration evidence.

See [docs/company-adoption.md](docs/company-adoption.md) for the recommended
AppSec, platform, compliance, and cryptography-owner workflow.

Inspect the rule catalog:

```bash
crypto-inventory rules list
crypto-inventory rules explain CRYPTO-PQC-IDENTIFIER
```

## Example

Given this source:

```python
token = hashlib.sha1(user_id.encode()).hexdigest()
requests.get(endpoint, verify=False)
kem = "ML-KEM-768"
```

Run:

```bash
crypto-inventory scan examples/demo-app --format table
```

Example output:

```text
crypto-inventory 0.2.3 | 3 files | 6 findings | 1 quantum-relevant
SEVERITY  RULE                    LOCATION                  SUBJECT
--------- ----------------------- ------------------------- -------------------------
high      CRYPTO-ALG-SHA1        src/auth.py:1    SHA-1
critical  CRYPTO-TLS-VERIFY-OFF  src/auth.py:2    TLS verification disabled
info      CRYPTO-PQC-IDENTIFIER  src/auth.py:3    Post-quantum algorithm identifier
```

## Supported rule families

| Rule | What it finds | Default severity |
| --- | --- | --- |
| `CRYPTO-ALG-SHA1` | SHA-1 references | High |
| `CRYPTO-ALG-MD5` | MD5 references | High |
| `CRYPTO-MODE-ECB` | ECB-mode constructions | High |
| `CRYPTO-TLS-VERIFY-OFF` | Disabled TLS verification | Critical |
| `CRYPTO-PROTO-LEGACY-TLS` | SSLv3, TLS 1.0, or TLS 1.1 | High |
| `CRYPTO-RNG-INSECURE` | General-purpose RNG references | Medium |
| `CRYPTO-KEY-PRIVATE-PEM` | PEM private-key material | High |
| `CRYPTO-PQC-IDENTIFIER` | Post-quantum algorithm identifiers | Info |
| `CRYPTO-AGILITY-HARDCODED` | Hard-coded algorithm selection | Low |
| `CRYPTO-PUBKEY-ALGORITHM` | RSA, ECDSA, Ed25519, and DSA references | Info |
| `CRYPTO-KEX-ALGORITHM` | Key-exchange and curve references | Info |
| `CRYPTO-SIGNATURE-ALGORITHM` | JWT and signature algorithm references | Info |
| `CRYPTO-CERTIFICATE-PEM` | Certificate material | Info |

The scanner is intentionally transparent. Each result includes a stable rule
ID, source location, confidence, remediation, and whether it is relevant to
post-quantum migration planning.

## GitHub Actions

Use the native action when you want a pinned release with no Rust setup:

```yaml
name: Crypto inventory

on:
  pull_request:
  push:
    branches: [main, master]

permissions:
  contents: read
  security-events: write

jobs:
  crypto-inventory:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - uses: DENORYT/crypto-inventory@v0.2.3
        with:
          fail-on: high
          policy: .crypto-inventory.toml
          baseline: .crypto-inventory-baseline.json
      - name: Upload SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: crypto-inventory.sarif
```

The action downloads a release binary, runs offline, and fails the job when
the policy or severity threshold is violated. Pin a release tag in production.

You can also use the CLI directly:

```yaml
name: Crypto inventory

on:
  pull_request:
  push:
    branches: [main, master]

jobs:
  crypto-inventory:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - uses: dtolnay/rust-toolchain@stable
      - name: Scan cryptographic usage
        run: |
          cargo install --git https://github.com/DENORYT/crypto-inventory --locked
          crypto-inventory scan . --format sarif --output results.sarif --fail-on high
      - name: Upload SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: results.sarif
```

For an existing repository, start with `--fail-on critical`, review the
findings, create a baseline, and tighten the threshold as migration work lands.

## Pre-commit

Install the binary, then add this to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/DENORYT/crypto-inventory
    rev: v0.2.3
    hooks:
      - id: crypto-inventory
```

The same scanner can run before commit and in CI, so developers see the same
rule IDs and remediation guidance in both places.

## What this tool does not prove

This is a static inventory and triage tool, not a cryptographic audit. It does
not prove that code is reachable, that an algorithm is used at runtime, that a
key has sufficient entropy, or that a system is post-quantum ready. It does not
execute scanned code, inspect the network, or automatically rewrite crypto.

Findings are observations for a security engineer to review. A detected SHA-1
reference in a test fixture or compatibility protocol may need a different
decision than the same reference protecting authentication data.

## Privacy and safety

- Scanning is offline by default.
- Repository code is never imported, built, or executed.
- Private-key bodies are redacted from findings.
- Files larger than 5 MiB are skipped by default and mark the report incomplete.
- `.git`, `target`, `node_modules`, vendored directories, and common build caches are skipped.
- Output is deterministic for the same files and options.

## Development

```bash
cargo fmt --check
cargo test
cargo clippy --all-targets --all-features -- -D warnings
```

The project is MIT licensed. Contributions should include a fixture, a stable
rule explanation, and a note about false positives and limitations.
