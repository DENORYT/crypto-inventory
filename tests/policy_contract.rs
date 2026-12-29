use std::path::Path;

use crypto_inventory::{scan_content, Policy, Severity};

#[test]
fn policy_assigns_governance_status_and_honors_exceptions() {
    let policy = Policy::from_toml(
        r#"
version = 1
fail_on = "high"
owner = "platform-security"
service = "payments-api"
exclude = ["tests/**"]

[rule_actions]
"CRYPTO-ALG-SHA1" = "deny"
"CRYPTO-RNG-INSECURE" = "ignore"

[[exceptions]]
id = "EXC-2027-001"
rule = "CRYPTO-ALG-MD5"
paths = ["legacy/**"]
owner = "legacy-team"
rationale = "Required for an external protocol until migration completes."
expires = "2027-12-31"
"#,
    )
    .expect("valid policy");
    let mut findings = scan_content(
        Path::new("legacy/auth.py"),
        "hashlib.sha1(data)\nmd5(data)\nrandom.random()",
    );

    let evaluation = policy
        .apply(&mut findings, "2026-12-29")
        .expect("policy evaluation");

    assert_eq!(evaluation.owner.as_deref(), Some("platform-security"));
    assert_eq!(evaluation.service.as_deref(), Some("payments-api"));
    assert_eq!(evaluation.violations, 1);
    assert_eq!(evaluation.exceptions, 1);
    assert_eq!(evaluation.ignored, 1);
    assert_eq!(findings[0].policy_status, "denied");
    assert_eq!(findings[1].policy_status, "excepted");
    assert_eq!(findings[1].exception_id.as_deref(), Some("EXC-2027-001"));
    assert_eq!(findings[2].policy_status, "ignored");
    assert!(findings[0].blocks(Severity::High));
    assert!(!findings[1].blocks(Severity::High));
}

#[test]
fn expired_exceptions_fail_closed() {
    let policy = Policy::from_toml(
        r#"
version = 1

[[exceptions]]
id = "EXC-2020-001"
rule = "CRYPTO-ALG-SHA1"
paths = ["legacy/**"]
owner = "legacy-team"
rationale = "Temporary compatibility exception."
expires = "2020-12-31"
"#,
    )
    .expect("valid policy shape");
    let mut findings = scan_content(Path::new("legacy/auth.py"), "hashlib.sha1(data)");

    let error = policy
        .apply(&mut findings, "2026-12-29")
        .expect_err("expired exception");
    assert!(error.contains("EXC-2020-001"));
}

#[test]
fn rejects_unknown_rule_actions() {
    let error = Policy::from_toml(
        r#"
version = 1
[rule_actions]
"CRYPTO-NOT-A-REAL-RULE" = "deny"
"#,
    )
    .expect_err("unknown rule");

    assert!(error.contains("unknown rule"));
}
