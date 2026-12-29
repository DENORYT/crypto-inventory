use chrono::Utc;
use clap::{Parser, Subcommand, ValueEnum};
use crypto_inventory::{
    explain, rules, Baseline, Governance, PolicyDocument, Report, ReportFormat, Severity,
};
use std::error::Error;
use std::fs;
use std::path::PathBuf;
use std::str::FromStr;

#[derive(Debug, Parser)]
#[command(name = "crypto-inventory")]
#[command(about = "Offline cryptographic inventory and crypto-agility triage")]
#[command(version)]
pub struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Scan a repository without executing its code or using the network.
    Scan {
        /// Repository or directory to scan.
        path: PathBuf,
        /// Output format.
        #[arg(long, value_enum, default_value_t = OutputFormat::Table)]
        format: OutputFormat,
        /// Write the report to a file instead of stdout.
        #[arg(long)]
        output: Option<PathBuf>,
        /// Fail when a finding meets this severity threshold.
        #[arg(long, default_value = "high")]
        fail_on: String,
        /// Ignore findings already present in this baseline.
        #[arg(long)]
        baseline: Option<PathBuf>,
        /// Apply a versioned TOML governance policy.
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Skip files larger than this many bytes.
        #[arg(long, default_value_t = 5_242_880)]
        max_file_size: u64,
    },
    /// Inspect the built-in rule catalog.
    Rules {
        #[command(subcommand)]
        command: RuleCommand,
    },
    /// Create a baseline from the current scan.
    Baseline {
        #[command(subcommand)]
        command: BaselineCommand,
    },
    /// Validate a company governance policy without scanning source code.
    Policy {
        #[command(subcommand)]
        command: PolicyCommand,
    },
    /// Run an embedded demo scan without needing a repository.
    Demo {
        /// Output format for the demo report.
        #[arg(long, value_enum, default_value_t = OutputFormat::Table)]
        format: OutputFormat,
    },
}

#[derive(Debug, Subcommand)]
enum RuleCommand {
    /// List all supported rules.
    List,
    /// Explain one rule and its expected follow-up.
    Explain { rule_id: String },
}

#[derive(Debug, Subcommand)]
enum BaselineCommand {
    Create {
        path: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
        #[arg(long, default_value_t = 5_242_880)]
        max_file_size: u64,
    },
}

#[derive(Debug, Subcommand)]
enum PolicyCommand {
    /// Parse and validate a policy file and its rule references.
    Validate { path: PathBuf },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum OutputFormat {
    Table,
    Json,
    Sarif,
}

impl From<OutputFormat> for ReportFormat {
    fn from(value: OutputFormat) -> Self {
        match value {
            OutputFormat::Table => Self::Table,
            OutputFormat::Json => Self::Json,
            OutputFormat::Sarif => Self::Sarif,
        }
    }
}

pub fn run() -> Result<i32, Box<dyn Error>> {
    let cli = Cli::parse();
    match cli.command {
        Command::Scan {
            path,
            format,
            output,
            fail_on,
            baseline,
            policy,
            max_file_size,
        } => run_scan(
            path,
            format.into(),
            output,
            fail_on,
            baseline,
            policy,
            max_file_size,
        ),
        Command::Rules { command } => run_rules(command),
        Command::Baseline { command } => run_baseline(command),
        Command::Policy { command } => run_policy(command),
        Command::Demo { format } => run_demo(format.into()),
    }
}

fn run_scan(
    path: PathBuf,
    format: ReportFormat,
    output: Option<PathBuf>,
    fail_on: String,
    baseline: Option<PathBuf>,
    policy_path: Option<PathBuf>,
    max_file_size: u64,
) -> Result<i32, Box<dyn Error>> {
    let mut threshold = Severity::from_str(&fail_on)?;
    let scan = crypto_inventory::scan_path(&path, max_file_size)?;
    let mut report = Report::from_findings(
        &path.display().to_string(),
        scan.files_scanned,
        scan.findings,
    );
    report.incomplete = scan.incomplete;

    if let Some(baseline_path) = baseline {
        let baseline = Baseline::load(&baseline_path)?;
        let filtered = baseline.filter_new(&report.findings);
        report.set_findings(filtered);
    }

    if let Some(policy_path) = policy_path {
        let document = PolicyDocument::load(&policy_path)?;
        let today = Utc::now().format("%Y-%m-%d").to_string();
        let evaluation = document.policy.apply(&mut report.findings, &today)?;
        if let Some(policy_threshold) = document.policy.fail_on {
            threshold = policy_threshold;
        }
        let blocking_findings = report
            .findings
            .iter()
            .filter(|finding| finding.blocks(threshold))
            .count();
        report.governance = Governance {
            status: "enforced".to_string(),
            policy_file: Some(document.path),
            policy_sha256: Some(document.sha256),
            owner: evaluation.owner,
            service: evaluation.service,
            violations: blocking_findings,
            exceptions: evaluation.exceptions,
            ignored: evaluation.ignored,
            excluded: evaluation.excluded,
        };
    }

    let rendered = report.render(format)?;
    if let Some(output_path) = output {
        fs::write(output_path, rendered)?;
    } else {
        println!("{rendered}");
    }

    if report.incomplete {
        return Ok(2);
    }
    if report
        .findings
        .iter()
        .any(|finding| finding.blocks(threshold))
    {
        return Ok(1);
    }
    Ok(0)
}

fn run_rules(command: RuleCommand) -> Result<i32, Box<dyn Error>> {
    match command {
        RuleCommand::List => {
            for rule in rules() {
                println!(
                    "{:<28} {:<9} {:<20} {}",
                    rule.id, rule.severity, rule.category, rule.title
                );
            }
        }
        RuleCommand::Explain { rule_id } => {
            let rule = explain(&rule_id).ok_or_else(|| format!("unknown rule: {rule_id}"))?;
            println!("{} — {}", rule.id, rule.title);
            println!("Category: {}", rule.category);
            println!("Severity: {}", rule.severity);
            println!("Confidence: {}", rule.confidence);
            println!("Quantum relevance: {}", rule.quantum_relevance);
            println!("Why it matters: {}", rule.rationale);
            println!("Recommended follow-up: {}", rule.remediation);
        }
    }
    Ok(0)
}

fn run_baseline(command: BaselineCommand) -> Result<i32, Box<dyn Error>> {
    match command {
        BaselineCommand::Create {
            path,
            output,
            max_file_size,
        } => {
            let scan = crypto_inventory::scan_path(&path, max_file_size)?;
            let report = Report::from_findings(
                &path.display().to_string(),
                scan.files_scanned,
                scan.findings,
            );
            Baseline::from_report(&report).save(&output)?;
            println!(
                "Wrote {} baseline entries to {}",
                report.findings.len(),
                output.display()
            );
            if scan.incomplete {
                return Ok(2);
            }
        }
    }
    Ok(0)
}

fn run_policy(command: PolicyCommand) -> Result<i32, Box<dyn Error>> {
    match command {
        PolicyCommand::Validate { path } => {
            let document = PolicyDocument::load(&path)?;
            println!(
                "Policy valid: {} (sha256: {})",
                document.path, document.sha256
            );
            if let Some(owner) = document.policy.owner {
                println!("Owner: {owner}");
            }
            if let Some(service) = document.policy.service {
                println!("Service: {service}");
            }
        }
    }
    Ok(0)
}

fn run_demo(format: ReportFormat) -> Result<i32, Box<dyn Error>> {
    let demo_files = [
        (
            "examples/demo-app/src/auth.py",
            include_str!("../examples/demo-app/src/auth.py"),
        ),
        (
            "examples/demo-app/src/legacy.js",
            include_str!("../examples/demo-app/src/legacy.js"),
        ),
        (
            "examples/demo-app/config/server.pem",
            include_str!("../examples/demo-app/config/server.pem"),
        ),
    ];
    let findings = demo_files
        .iter()
        .flat_map(|(path, content)| crypto_inventory::scan_content(path.as_ref(), content))
        .collect();
    let report = Report::from_findings("embedded demo", demo_files.len(), findings);
    println!("{}", report.render(format)?);
    Ok(0)
}
