# CI adoption guide

## Start with visibility

Run the scanner in SARIF mode without failing the build:

```bash
crypto-inventory scan . --format sarif --output results.sarif --fail-on critical
```

Review the results and classify compatibility uses, tests, and generated files.

## Add a baseline

Use a baseline when a repository already contains legacy cryptography:

```bash
crypto-inventory baseline create . --output .crypto-inventory-baseline.json
crypto-inventory scan . --baseline .crypto-inventory-baseline.json --fail-on high
```

The baseline identity is derived from the rule, normalized path, and subject.
Line changes do not automatically create a new finding, while a new rule or
new file does.

## Post-quantum migration workflow

1. Inventory public-key algorithms, certificates, key exchanges, and long-lived data paths.
2. Review every `CRYPTO-PQC-IDENTIFIER` observation and record the deployment context.
3. Use `CRYPTO-AGILITY-HARDCODED` findings to identify change surfaces.
4. Prioritize authentication, key exchange, signing, and sensitive data with long retention.
5. Add migration tests and keep the scanner in CI to prevent regression.

The tool does not certify a migration. A cryptography owner must review the
selected algorithms, parameter sets, interoperability, and operational rollout.
