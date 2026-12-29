use crate::model::{Finding, Severity};
use crate::rules::rules;
use globset::Glob;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::Path;

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum PolicyAction {
    Deny,
    Report,
    Ignore,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PolicyException {
    pub id: String,
    pub rule: String,
    pub paths: Vec<String>,
    pub owner: String,
    pub rationale: String,
    pub expires: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Policy {
    #[serde(default = "default_policy_version")]
    pub version: u8,
    #[serde(default)]
    pub fail_on: Option<Severity>,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub service: Option<String>,
    #[serde(default)]
    pub exclude: Vec<String>,
    #[serde(default)]
    pub rule_actions: BTreeMap<String, PolicyAction>,
    #[serde(default)]
    pub exceptions: Vec<PolicyException>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PolicyEvaluation {
    pub owner: Option<String>,
    pub service: Option<String>,
    pub violations: usize,
    pub exceptions: usize,
    pub ignored: usize,
    pub excluded: usize,
}

#[derive(Debug, Clone)]
pub struct PolicyDocument {
    pub policy: Policy,
    pub path: String,
    pub sha256: String,
}

impl Policy {
    pub fn from_toml(source: &str) -> Result<Self, String> {
        let policy: Self = toml::from_str(source).map_err(|error| error.to_string())?;
        policy.validate()?;
        Ok(policy)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.version != 1 {
            return Err(format!("unsupported policy version: {}", self.version));
        }

        for rule_id in self.rule_actions.keys() {
            ensure_known_rule(rule_id)?;
        }
        for exception in &self.exceptions {
            ensure_known_rule(&exception.rule)?;
            if exception.id.trim().is_empty()
                || exception.owner.trim().is_empty()
                || exception.rationale.trim().is_empty()
                || exception.paths.is_empty()
            {
                return Err(format!(
                    "exception {} is missing required governance fields",
                    exception.id
                ));
            }
            validate_date(&exception.expires)?;
            for path in &exception.paths {
                Glob::new(path)
                    .map_err(|error| format!("invalid exception path {path}: {error}"))?;
            }
        }
        for path in &self.exclude {
            Glob::new(path).map_err(|error| format!("invalid exclude path {path}: {error}"))?;
        }
        Ok(())
    }

    pub fn apply(&self, findings: &mut [Finding], today: &str) -> Result<PolicyEvaluation, String> {
        self.validate()?;
        validate_date(today)?;
        let mut evaluation = PolicyEvaluation {
            owner: self.owner.clone(),
            service: self.service.clone(),
            violations: 0,
            exceptions: 0,
            ignored: 0,
            excluded: 0,
        };

        for finding in findings {
            finding.policy_status = "reported".to_string();
            finding.exception_id = None;

            if matches_any(&self.exclude, &finding.path)? {
                finding.policy_status = "excluded".to_string();
                evaluation.excluded += 1;
                continue;
            }

            if let Some(exception) = self.exceptions.iter().find(|exception| {
                exception.rule.eq_ignore_ascii_case(&finding.rule_id)
                    && matches_any(&exception.paths, &finding.path).unwrap_or(false)
            }) {
                if exception.expires.as_str() < today {
                    return Err(format!(
                        "exception {} expired on {}",
                        exception.id, exception.expires
                    ));
                }
                finding.policy_status = "excepted".to_string();
                finding.exception_id = Some(exception.id.clone());
                evaluation.exceptions += 1;
                continue;
            }

            match self
                .rule_actions
                .get(&finding.rule_id)
                .copied()
                .unwrap_or(PolicyAction::Report)
            {
                PolicyAction::Deny => {
                    finding.policy_status = "denied".to_string();
                    evaluation.violations += 1;
                }
                PolicyAction::Report => {}
                PolicyAction::Ignore => {
                    finding.policy_status = "ignored".to_string();
                    evaluation.ignored += 1;
                }
            }
        }

        Ok(evaluation)
    }
}

impl PolicyDocument {
    pub fn load(path: &Path) -> io::Result<Self> {
        let source = fs::read_to_string(path)?;
        let policy = Policy::from_toml(&source).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid policy {}: {error}", path.display()),
            )
        })?;
        let digest = Sha256::digest(source.as_bytes());
        Ok(Self {
            policy,
            path: path.to_string_lossy().replace('\\', "/"),
            sha256: digest.iter().map(|byte| format!("{byte:02x}")).collect(),
        })
    }
}

fn default_policy_version() -> u8 {
    1
}

fn ensure_known_rule(rule_id: &str) -> Result<(), String> {
    if rules()
        .iter()
        .any(|rule| rule.id.eq_ignore_ascii_case(rule_id))
    {
        Ok(())
    } else {
        Err(format!("unknown rule in policy: {rule_id}"))
    }
}

fn matches_any(patterns: &[String], path: &str) -> Result<bool, String> {
    for pattern in patterns {
        let glob = Glob::new(pattern)
            .map_err(|error| format!("invalid policy path {pattern}: {error}"))?
            .compile_matcher();
        if glob.is_match(path) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn validate_date(value: &str) -> Result<(), String> {
    let bytes = value.as_bytes();
    if bytes.len() != 10
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || !bytes
            .iter()
            .enumerate()
            .all(|(index, byte)| index == 4 || index == 7 || byte.is_ascii_digit())
    {
        return Err(format!("invalid date, expected YYYY-MM-DD: {value}"));
    }
    Ok(())
}
