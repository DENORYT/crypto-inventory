use std::path::Path;

use crypto_inventory::{scan_content, Baseline, Report};

#[test]
fn baseline_filters_existing_finding_but_keeps_new_rule() {
    let initial_findings = scan_content(
        Path::new("src/auth.py"),
        "hashlib.sha1(data)\nrequests.get(url, verify=False)",
    );
    let initial_report = Report::from_findings(".", 1, initial_findings);
    let baseline = Baseline::from_report(&initial_report);
    let updated_findings = scan_content(
        Path::new("src/auth.py"),
        "hashlib.sha1(data)\nrequests.get(url, verify=False)\nmd5(data)",
    );
    let updated_report = Report::from_findings(".", 1, updated_findings);
    let filtered = baseline.filter_new(&updated_report.findings);

    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].rule_id, "CRYPTO-ALG-MD5");
}
