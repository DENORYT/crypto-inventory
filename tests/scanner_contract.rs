use std::path::Path;

use crypto_inventory::{scan_content, Finding, Severity};
use tempfile::tempdir;

fn ids(findings: &[Finding]) -> Vec<&str> {
    findings
        .iter()
        .map(|finding| finding.rule_id.as_str())
        .collect()
}

#[test]
fn detects_weak_crypto_tls_bypass_and_pqc_inventory() {
    let findings = scan_content(
        Path::new("src/auth.py"),
        r#"
import hashlib
token = hashlib.sha1(user_id.encode()).hexdigest()
requests.get(endpoint, verify=False)
kem = "ML-KEM-768"
"#,
    );

    let finding_ids = ids(&findings);
    assert!(finding_ids.contains(&"CRYPTO-ALG-SHA1"));
    assert!(finding_ids.contains(&"CRYPTO-TLS-VERIFY-OFF"));
    assert!(finding_ids.contains(&"CRYPTO-PQC-IDENTIFIER"));
    assert_eq!(
        findings
            .iter()
            .find(|finding| finding.rule_id == "CRYPTO-ALG-SHA1")
            .expect("SHA-1 finding")
            .severity,
        Severity::High
    );
    let pqc = findings
        .iter()
        .find(|finding| finding.rule_id == "CRYPTO-PQC-IDENTIFIER")
        .expect("PQC finding");
    assert_eq!(pqc.asset_type, "algorithm");
    assert_eq!(pqc.migration_signal, "pqc");
}

#[test]
fn redacts_private_key_body_and_reports_key_material() {
    let findings = scan_content(
        Path::new("config/server.pem"),
        "-----BEGIN PRIVATE KEY-----\nvery-secret-key-material\n-----END PRIVATE KEY-----",
    );

    let finding = findings
        .iter()
        .find(|finding| finding.rule_id == "CRYPTO-KEY-PRIVATE-PEM")
        .expect("private-key finding");

    assert_eq!(finding.severity, Severity::High);
    assert_eq!(finding.evidence, "[redacted private-key material]");
    assert!(!finding.evidence.contains("very-secret"));
}

#[test]
fn returns_findings_in_stable_location_order() {
    let findings = scan_content(
        Path::new("src/crypto.js"),
        "const a = Math.random();\nconst b = crypto.createHash('md5');",
    );

    assert_eq!(findings[0].line, 1);
    assert_eq!(findings[1].line, 2);
    assert!(findings[0].column < findings[1].column || findings[0].line < findings[1].line);
}

#[test]
fn skips_build_directories_during_repository_scan() {
    let directory = tempdir().expect("temporary directory");
    std::fs::create_dir_all(directory.path().join("target")).expect("target directory");
    std::fs::create_dir_all(directory.path().join("src")).expect("src directory");
    std::fs::write(directory.path().join("target/bad.py"), "hashlib.sha1(data)")
        .expect("ignored fixture");
    std::fs::write(directory.path().join("src/good.py"), "print('safe')").expect("source fixture");

    let scan = crypto_inventory::scan_path(directory.path(), 1024).expect("scan repository");

    assert_eq!(scan.files_scanned, 1);
    assert!(scan.findings.is_empty());
}

#[test]
fn scans_a_single_file_with_a_non_empty_location() {
    let directory = tempdir().expect("temporary directory");
    let file = directory.path().join("auth.py");
    std::fs::write(&file, "hashlib.sha1(data)").expect("source fixture");

    let scan = crypto_inventory::scan_path(&file, 1024).expect("scan file");

    assert_eq!(scan.findings[0].path, "auth.py");
}

#[test]
fn handles_unicode_evidence_without_panicking() {
    let prefix = format!("{}aé", "é".repeat(59));
    let findings = scan_content(
        Path::new("src/国际化.py"),
        &format!("{prefix} hashlib.sha1(data)"),
    );

    assert_eq!(findings.len(), 1);
    assert!(findings[0].evidence.ends_with('…'));
}
