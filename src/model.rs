use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn rank(self) -> u8 {
        match self {
            Self::Info => 0,
            Self::Low => 1,
            Self::Medium => 2,
            Self::High => 3,
            Self::Critical => 4,
        }
    }

    pub fn meets(self, threshold: Self) -> bool {
        self.rank() >= threshold.rank()
    }
}

impl std::str::FromStr for Severity {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.to_ascii_lowercase().as_str() {
            "info" => Ok(Self::Info),
            "low" => Ok(Self::Low),
            "medium" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            "critical" => Ok(Self::Critical),
            _ => Err(format!("unknown severity: {value}")),
        }
    }
}

impl std::fmt::Display for Severity {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}", format!("{self:?}").to_ascii_lowercase())
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

impl std::fmt::Display for Confidence {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}", format!("{self:?}").to_ascii_lowercase())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Finding {
    pub rule_id: String,
    pub title: String,
    pub category: String,
    pub subject: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub path: String,
    pub line: usize,
    pub column: usize,
    pub evidence: String,
    pub redacted: bool,
    pub message: String,
    pub remediation: String,
    pub quantum_relevance: bool,
    pub asset_type: String,
    pub crypto_role: String,
    pub migration_signal: String,
    pub fingerprint: String,
    pub policy_status: String,
    pub exception_id: Option<String>,
}

impl Finding {
    pub fn baseline_key(&self) -> String {
        format!("{}:{}", self.rule_id, self.fingerprint)
    }

    pub fn blocks(&self, threshold: Severity) -> bool {
        match self.policy_status.as_str() {
            "ignored" | "excluded" | "excepted" => false,
            "denied" => true,
            _ => self.severity.meets(threshold),
        }
    }

    pub fn fingerprint_for(rule_id: &str, path: &str, subject: &str, evidence: &str) -> String {
        let input = format!("{}|{}|{}|{}", rule_id, path, subject, evidence);
        let digest = Sha256::digest(input.as_bytes());
        hex_digest(&digest)
    }
}

fn hex_digest(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub fn finding_order(left: &Finding, right: &Finding) -> Ordering {
    left.path
        .cmp(&right.path)
        .then(left.line.cmp(&right.line))
        .then(left.column.cmp(&right.column))
        .then(left.rule_id.cmp(&right.rule_id))
}
