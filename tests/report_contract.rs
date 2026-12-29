use std::path::Path;

use crypto_inventory::{scan_content, Report, ReportFormat};

#[test]
fn json_report_is_versioned_and_contains_summary() {
    let findings = scan_content(Path::new("main.go"), "tls.Config{InsecureSkipVerify: true}");
    let report = Report::from_findings(".", 1, findings);
    let json = report.render(ReportFormat::Json).expect("JSON report");
    let value: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");

    assert_eq!(value["schema_version"], "1");
    assert_eq!(value["offline"], true);
    assert_eq!(value["summary"]["findings"], 1);
    assert_eq!(value["findings"][0]["rule_id"], "CRYPTO-TLS-VERIFY-OFF");
}

#[test]
fn sarif_report_contains_rule_and_source_location() {
    let findings = scan_content(Path::new("main.go"), "tls.Config{InsecureSkipVerify: true}");
    let report = Report::from_findings(".", 1, findings);
    let sarif = report.render(ReportFormat::Sarif).expect("SARIF report");
    let value: serde_json::Value = serde_json::from_str(&sarif).expect("valid SARIF");

    assert_eq!(value["version"], "2.1.0");
    assert_eq!(
        value["runs"][0]["results"][0]["ruleId"],
        "CRYPTO-TLS-VERIFY-OFF"
    );
    assert_eq!(
        value["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]
            ["uri"],
        "main.go"
    );
}
