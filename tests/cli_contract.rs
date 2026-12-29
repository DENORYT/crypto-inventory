use std::process::Command;

use tempfile::tempdir;

#[test]
fn scan_command_returns_ci_failure_for_high_findings() {
    let directory = tempdir().expect("temporary directory");
    std::fs::write(directory.path().join("auth.py"), "hashlib.sha1(data)\n").expect("fixture");

    let binary = std::env::var("CARGO_BIN_EXE_crypto-inventory").expect("binary path");
    let output = Command::new(binary)
        .args([
            "scan",
            directory.path().to_str().expect("UTF-8 path"),
            "--format",
            "json",
            "--fail-on",
            "high",
        ])
        .output()
        .expect("run scanner");

    assert_eq!(output.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("JSON report");
    assert_eq!(report["summary"]["high"], 1);
}

#[test]
fn scan_command_records_governance_policy_metadata() {
    let directory = tempdir().expect("temporary directory");
    std::fs::write(directory.path().join("auth.py"), "hashlib.sha1(data)\n")
        .expect("source fixture");
    let policy = directory.path().join("policy.toml");
    std::fs::write(
        &policy,
        r#"
version = 1
fail_on = "critical"
owner = "security-architecture"
service = "identity-api"
[rule_actions]
"CRYPTO-ALG-SHA1" = "deny"
"#,
    )
    .expect("policy fixture");

    let binary = std::env::var("CARGO_BIN_EXE_crypto-inventory").expect("binary path");
    let output = Command::new(binary)
        .args([
            "scan",
            directory.path().to_str().expect("UTF-8 path"),
            "--policy",
            policy.to_str().expect("UTF-8 policy path"),
            "--format",
            "json",
            "--fail-on",
            "critical",
        ])
        .output()
        .expect("run scanner");

    assert_eq!(output.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("JSON report");
    assert_eq!(report["governance"]["status"], "enforced");
    assert_eq!(report["governance"]["owner"], "security-architecture");
    assert_eq!(report["governance"]["service"], "identity-api");
    assert_eq!(report["findings"][0]["policy_status"], "denied");
}

#[test]
fn demo_command_returns_a_useful_first_result() {
    let binary = std::env::var("CARGO_BIN_EXE_crypto-inventory").expect("binary path");
    let output = Command::new(binary)
        .args(["demo", "--format", "json"])
        .output()
        .expect("run demo");

    assert_eq!(output.status.code(), Some(0));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("JSON report");
    assert!(report["summary"]["findings"].as_u64().unwrap_or_default() >= 3);
    assert_eq!(report["offline"], true);
}
