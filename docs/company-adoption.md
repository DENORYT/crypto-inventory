# Company adoption guide

`crypto-inventory` is most valuable when it becomes a change-control step in
the software delivery process. The recommended operating model gives four
teams a useful artifact from the same scan.

## The company workflow

1. **Platform engineering** pins the binary or release in the shared CI template.
2. **AppSec** runs the first scan, reviews false positives, and creates a baseline.
3. **Security architecture** owns the policy and approves time-limited exceptions.
4. **Cryptography owners** use the JSON inventory to plan key-exchange, signature, certificate, and crypto-agility migrations.
5. **Compliance** archives the JSON report, policy hash, scan scope, and coverage status as evidence.
6. Every pull request is blocked when it introduces a new denied or high-severity finding.

## Governance policy

Copy `policy.example.toml` to `.crypto-inventory.toml` and tailor it to the
service:

```bash
cp policy.example.toml .crypto-inventory.toml
crypto-inventory policy validate .crypto-inventory.toml
crypto-inventory scan . \
  --policy .crypto-inventory.toml \
  --baseline .crypto-inventory-baseline.json \
  --format sarif \
  --output results.sarif
```

Policies support:

- A fail threshold owned by the service team.
- Explicit deny, report, and ignore actions by stable rule ID.
- Path exclusions that remain visible in the report.
- Exceptions with an owner, rationale, scoped paths, and an expiry date.
- A SHA-256 policy hash recorded in JSON for audit evidence.

Expired exceptions fail closed. An exception suppresses the CI gate but remains
visible in the report with its ID and status.

## Suggested rollout

### Week 1: discover

Run a full scan in SARIF and JSON mode. Review key material, public-key
algorithms, key exchange, certificates, and long-lived data paths first.

### Week 2: baseline

Create a baseline for existing findings. Do not ignore new findings simply to
make the first run green.

### Week 3: enforce

Add the policy file. Start with `fail_on = "critical"`, then move to `high`
after false positives have owners and expiry dates.

### Ongoing: migrate

Use the `crypto_agility`, `key_exchange_inventory`, `signature_inventory`, and
`post_quantum_inventory` signals to create migration work. Re-run the default
branch scan on a schedule and archive the JSON artifact.

## What leadership should expect

The tool answers “where do we need to review cryptography?” and “did this pull
request introduce a disallowed change?” It does not certify a system as
post-quantum ready or replace a cryptography review.
