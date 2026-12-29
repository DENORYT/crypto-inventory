use crate::{Finding, Report};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Baseline {
    pub schema_version: String,
    pub finding_ids: BTreeSet<String>,
}

impl Baseline {
    pub fn from_report(report: &Report) -> Self {
        Self {
            schema_version: "1".to_string(),
            finding_ids: report.findings.iter().map(Finding::baseline_key).collect(),
        }
    }

    pub fn filter_new(&self, findings: &[Finding]) -> Vec<Finding> {
        findings
            .iter()
            .filter(|finding| !self.finding_ids.contains(&finding.baseline_key()))
            .cloned()
            .collect()
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        let data = serde_json::to_vec_pretty(self).map_err(io::Error::other)?;
        fs::write(path, data)
    }

    pub fn load(path: &Path) -> io::Result<Self> {
        let data = fs::read(path)?;
        serde_json::from_slice(&data).map_err(io::Error::other)
    }
}
