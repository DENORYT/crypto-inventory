use crate::model::{Confidence, Finding, Severity};
use serde::{Deserialize, Serialize};
use serde_json::json;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportFormat {
    Table,
    Json,
    Sarif,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportSummary {
    pub findings: usize,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub info: usize,
    pub quantum_relevant: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Governance {
    pub status: String,
    pub policy_file: Option<String>,
    pub policy_sha256: Option<String>,
    pub owner: Option<String>,
    pub service: Option<String>,
    pub violations: usize,
    pub exceptions: usize,
    pub ignored: usize,
    pub excluded: usize,
}

impl Default for Governance {
    fn default() -> Self {
        Self {
            status: "unmanaged".to_string(),
            policy_file: None,
            policy_sha256: None,
            owner: None,
            service: None,
            violations: 0,
            exceptions: 0,
            ignored: 0,
            excluded: 0,
        }
    }
}

impl ReportSummary {
    pub fn from_findings(findings: &[Finding]) -> Self {
        let mut summary = Self {
            findings: findings.len(),
            critical: 0,
            high: 0,
            medium: 0,
            low: 0,
            info: 0,
            quantum_relevant: 0,
        };

        for finding in findings {
            match finding.severity {
                Severity::Critical => summary.critical += 1,
                Severity::High => summary.high += 1,
                Severity::Medium => summary.medium += 1,
                Severity::Low => summary.low += 1,
                Severity::Info => summary.info += 1,
            }
            if finding.quantum_relevance {
                summary.quantum_relevant += 1;
            }
        }

        summary
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    pub schema_version: String,
    pub tool: String,
    pub tool_version: String,
    pub root: String,
    pub offline: bool,
    pub files_scanned: usize,
    pub incomplete: bool,
    pub governance: Governance,
    pub summary: ReportSummary,
    pub findings: Vec<Finding>,
}

impl Report {
    pub fn from_findings(root: &str, files_scanned: usize, mut findings: Vec<Finding>) -> Self {
        findings.sort_by(crate::model::finding_order);
        Self {
            schema_version: "1".to_string(),
            tool: "crypto-inventory".to_string(),
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            root: root.to_string(),
            offline: true,
            files_scanned,
            incomplete: false,
            governance: Governance::default(),
            summary: ReportSummary::from_findings(&findings),
            findings,
        }
    }

    pub fn set_findings(&mut self, mut findings: Vec<Finding>) {
        findings.sort_by(crate::model::finding_order);
        self.summary = ReportSummary::from_findings(&findings);
        self.findings = findings;
    }

    pub fn render(&self, format: ReportFormat) -> Result<String, serde_json::Error> {
        match format {
            ReportFormat::Table => Ok(self.render_table()),
            ReportFormat::Json => serde_json::to_string_pretty(self),
            ReportFormat::Sarif => serde_json::to_string_pretty(&self.render_sarif()),
        }
    }

    fn render_table(&self) -> String {
        let mut output = String::new();
        output.push_str(&format!(
            "crypto-inventory {} | {} files | {} findings | {} quantum-relevant\n",
            self.tool_version,
            self.files_scanned,
            self.summary.findings,
            self.summary.quantum_relevant
        ));
        output.push_str("SEVERITY  RULE                    LOCATION                  SUBJECT\n");
        output.push_str("--------- ----------------------- ------------------------- -------------------------\n");
        for finding in &self.findings {
            output.push_str(&format!(
                "{:<9} {:<23} {}:{:<4} {:<25}\n",
                finding.severity, finding.rule_id, finding.path, finding.line, finding.subject
            ));
        }
        output
    }

    fn render_sarif(&self) -> serde_json::Value {
        let rules: Vec<serde_json::Value> = self
            .findings
            .iter()
            .map(|finding| {
                json!({
                    "id": finding.rule_id,
                    "name": finding.title,
                    "shortDescription": { "text": finding.title },
                    "help": { "text": finding.remediation }
                })
            })
            .collect();

        let results: Vec<serde_json::Value> = self
            .findings
            .iter()
            .map(|finding| {
                json!({
                    "ruleId": finding.rule_id,
                    "level": sarif_level(finding.severity),
                    "message": { "text": finding.message },
                    "properties": {
                        "category": finding.category,
                        "confidence": confidence_name(finding.confidence),
                        "quantum_relevance": finding.quantum_relevance,
                        "redacted": finding.redacted
                    },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": { "uri": finding.path },
                            "region": {
                                "startLine": finding.line,
                                "startColumn": finding.column
                            }
                        }
                    }]
                })
            })
            .collect();

        json!({
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": self.tool,
                        "version": self.tool_version,
                        "informationUri": "https://github.com/DENORYT/crypto-inventory",
                        "rules": rules
                    }
                },
                "results": results
            }]
        })
    }
}

fn sarif_level(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Info => "note",
    }
}

fn confidence_name(confidence: Confidence) -> &'static str {
    match confidence {
        Confidence::High => "high",
        Confidence::Medium => "medium",
        Confidence::Low => "low",
    }
}
