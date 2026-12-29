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
