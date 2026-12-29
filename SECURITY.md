# Security policy

## Scope

`crypto-inventory` is an offline static-analysis tool. Security reports about
the scanner itself, its report handling, or dependency vulnerabilities are in
scope.

The scanner's findings are intentionally not security proofs. A finding should
not be used as evidence that an application is exploitable without review.

## Reporting a vulnerability

Please use GitHub's private **Report a vulnerability** flow for this repository.
Do not post secrets, private keys, exploit credentials, or sensitive repository
content in a public issue.

Include the affected version, a minimal reproduction, and the expected versus
actual behavior. Please allow time for a fix before public disclosure.

## Safe handling

- Never include real private-key material in issues or pull requests.
- Use the redaction behavior in the scanner when sharing outputs.
- Revoke any credential that may have been scanned or published accidentally.
