use crate::model::{finding_order, Confidence, Finding, Severity};
use regex::Regex;
use std::sync::OnceLock;

#[derive(Debug, Clone)]
pub struct RuleInfo {
    pub id: &'static str,
    pub title: &'static str,
    pub category: &'static str,
    pub severity: Severity,
    pub confidence: Confidence,
    pub rationale: &'static str,
    pub remediation: &'static str,
    pub quantum_relevance: bool,
}

struct PatternRule {
    info: RuleInfo,
    pattern: Regex,
    subject: &'static str,
    message: &'static str,
    redact: bool,
}

fn pattern_rules() -> &'static [PatternRule] {
    static RULES: OnceLock<Vec<PatternRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        vec![
            PatternRule {
                info: RuleInfo {
                    id: "CRYPTO-ALG-SHA1",
                    title: "SHA-1 reference",
                    category: "algorithm",
                    severity: Severity::High,
                    confidence: Confidence::High,
                    rationale: "SHA-1 is unsuitable for new security-sensitive hashing and signatures.",
                    remediation: "Replace security-sensitive SHA-1 usage with a modern approved hash or signature scheme and document compatibility exceptions.",
                    quantum_relevance: false,
                },
                pattern: Regex::new(r"(?i)\bsha[-_ ]?1\b").expect("valid SHA-1 pattern"),
                subject: "SHA-1",
                message: "SHA-1 is referenced; review whether it protects security-sensitive data.",
                redact: false,
            },
            PatternRule {
                info: RuleInfo {
                    id: "CRYPTO-ALG-MD5",
                    title: "MD5 reference",
                    category: "algorithm",
                    severity: Severity::High,
                    confidence: Confidence::High,
                    rationale: "MD5 is collision-broken and should not protect security-sensitive data.",
                    remediation: "Replace MD5 with an approved modern algorithm or document a non-security compatibility use.",
                    quantum_relevance: false,
                },
                pattern: Regex::new(r"(?i)\bmd5\b").expect("valid MD5 pattern"),
                subject: "MD5",
                message: "MD5 is referenced; review whether it protects security-sensitive data.",
                redact: false,
            },
            PatternRule {
                info: RuleInfo {
                    id: "CRYPTO-MODE-ECB",
                    title: "ECB mode reference",
                    category: "mode",
                    severity: Severity::High,
                    confidence: Confidence::High,
                    rationale: "ECB reveals repeated plaintext blocks and is unsafe for most encryption use.",
                    remediation: "Use an authenticated encryption mode such as AES-GCM or ChaCha20-Poly1305.",
                    quantum_relevance: false,
                },
                pattern: Regex::new(r"(?i)(?:aes[-_/ ]?ecb|ecb[-_/ ]?aes|modes\.ecb\s*\()").expect("valid ECB pattern"),
                subject: "AES-ECB",
                message: "ECB mode is referenced; inspect the construction and migrate to authenticated encryption.",
                redact: false,
            },
            PatternRule {
                info: RuleInfo {
                    id: "CRYPTO-TLS-VERIFY-OFF",
                    title: "TLS certificate verification disabled",
                    category: "protocol",
                    severity: Severity::Critical,
                    confidence: Confidence::High,
                    rationale: "Disabling certificate or hostname verification enables man-in-the-middle attacks.",
                    remediation: "Keep certificate and hostname verification enabled. Use a managed trust store or an explicit test-only fixture.",
                    quantum_relevance: false,
                },
                pattern: Regex::new(r"(?i)(?:verify\s*=\s*false|insecureSkipVerify\s*:\s*true|rejectUnauthorized\s*:\s*false|_create_unverified_context|trust[-_ ]?all)").expect("valid TLS pattern"),
                subject: "TLS verification disabled",
                message: "TLS verification appears to be disabled.",
                redact: false,
            },
            PatternRule {
                info: RuleInfo {
                    id: "CRYPTO-PROTO-LEGACY-TLS",
                    title: "Legacy TLS or SSL protocol reference",
                    category: "protocol",
                    severity: Severity::High,
                    confidence: Confidence::High,
                    rationale: "SSLv3 and early TLS versions have known weaknesses and are retired by modern policy.",
                    remediation: "Require a current TLS version and document any compatibility boundary.",
                    quantum_relevance: false,
                },
                pattern: Regex::new(r"(?i)\b(?:SSLv3|TLSv1(?:\.0)?|TLSv1\.1)\b").expect("valid legacy TLS pattern"),
                subject: "Legacy TLS/SSL protocol",
                message: "A retired TLS or SSL protocol identifier is referenced.",
                redact: false,
            },
            PatternRule {
                info: RuleInfo {
                    id: "CRYPTO-RNG-INSECURE",
                    title: "Non-cryptographic randomness reference",
                    category: "randomness",
                    severity: Severity::Medium,
                    confidence: Confidence::Medium,
                    rationale: "General-purpose pseudo-random generators are not suitable for secrets, tokens, or key material.",
                    remediation: "Use the platform cryptographic RNG and verify the value is used in a security-sensitive context.",
                    quantum_relevance: false,
                },
                pattern: Regex::new(r"(?i)(?:\bMath\.random\s*\(|\brandom\.random\s*\(|\bjava\.util\.Random\b|\bmath/rand\b)").expect("valid RNG pattern"),
                subject: "Non-cryptographic RNG",
                message: "A general-purpose random generator is referenced; check whether it creates security-sensitive values.",
                redact: false,
            },
            PatternRule {
                info: RuleInfo {
                    id: "CRYPTO-KEY-PRIVATE-PEM",
                    title: "Private-key material in repository",
                    category: "key_material",
                    severity: Severity::High,
                    confidence: Confidence::High,
                    rationale: "Private-key material in source or configuration can expose credentials to every repository reader.",
                    remediation: "Remove the key, rotate it, and load secrets from a managed secret store or deployment mechanism.",
                    quantum_relevance: false,
                },
                pattern: Regex::new(r"-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----").expect("valid PEM pattern"),
                subject: "PEM private key",
                message: "Private-key material appears in a scanned file.",
                redact: true,
            },
            PatternRule {
                info: RuleInfo {
                    id: "CRYPTO-PQC-IDENTIFIER",
                    title: "Post-quantum cryptography identifier",
                    category: "post_quantum_inventory",
                    severity: Severity::Info,
                    confidence: Confidence::High,
                    rationale: "Post-quantum algorithm identifiers help teams map existing migration work and test coverage.",
                    remediation: "Record the deployment context, parameter set, interoperability plan, and cryptographic review owner.",
                    quantum_relevance: true,
                },
                pattern: Regex::new(r"(?i)\b(?:ml[-_ ]?kem|ml[-_ ]?dsa|slh[-_ ]?dsa|kyber|dilithium|sphincs\+?)\b").expect("valid PQC pattern"),
                subject: "Post-quantum algorithm identifier",
                message: "A post-quantum algorithm identifier was found; include it in the migration inventory.",
                redact: false,
            },
            PatternRule {
                info: RuleInfo {
                    id: "CRYPTO-AGILITY-HARDCODED",
                    title: "Hard-coded algorithm selection",
                    category: "crypto_agility",
                    severity: Severity::Low,
                    confidence: Confidence::Medium,
                    rationale: "Algorithm choices embedded in business logic make controlled migration and policy changes harder.",
                    remediation: "Move approved algorithms behind a versioned configuration or cryptographic abstraction with an explicit migration path.",
                    quantum_relevance: true,
                },
                pattern: Regex::new(r#"(?i)(?:algorithm|cipher|signature|key_exchange)\s*[:=]\s*[\"'][A-Za-z0-9._+/-]+[\"']"#).expect("valid agility pattern"),
                subject: "Hard-coded algorithm choice",
                message: "An algorithm choice appears hard-coded in a configuration or source expression.",
                redact: false,
            },
            PatternRule {
                info: RuleInfo {
                    id: "CRYPTO-PUBKEY-ALGORITHM",
                    title: "Public-key algorithm reference",
                    category: "algorithm_inventory",
                    severity: Severity::Info,
                    confidence: Confidence::Medium,
                    rationale: "Public-key algorithms are migration surfaces that need ownership, usage, and replacement planning.",
                    remediation: "Record whether the algorithm is used for signing, authentication, certificates, or key exchange, then assign a migration owner.",
                    quantum_relevance: true,
                },
                pattern: Regex::new(r"(?i)\b(?:RSA(?:[-_ ]?\d+)?|ECDSA|Ed25519|Ed448|DSA)\b").expect("valid public-key pattern"),
                subject: "Public-key algorithm",
                message: "A public-key algorithm reference was found; map its cryptographic role and migration owner.",
                redact: false,
            },
            PatternRule {
                info: RuleInfo {
                    id: "CRYPTO-KEX-ALGORITHM",
                    title: "Key-exchange algorithm reference",
                    category: "key_exchange_inventory",
                    severity: Severity::Info,
                    confidence: Confidence::Medium,
                    rationale: "Key exchange is a priority migration surface because long-lived encrypted data can face harvest-now-decrypt-later risk.",
                    remediation: "Record the protocol, parameter set, data lifetime, and plan for a reviewed post-quantum or hybrid migration.",
                    quantum_relevance: true,
                },
                pattern: Regex::new(r"(?i)\b(?:X25519|ECDH|Diffie[-_ ]Hellman|DH[-_ ]?\d{3,4}|P[-_ ]?256|secp256k1)\b").expect("valid key-exchange pattern"),
                subject: "Key-exchange algorithm",
                message: "A key-exchange reference was found; connect it to a migration and data-retention decision.",
                redact: false,
            },
            PatternRule {
                info: RuleInfo {
                    id: "CRYPTO-SIGNATURE-ALGORITHM",
                    title: "Signature algorithm reference",
                    category: "signature_inventory",
                    severity: Severity::Info,
                    confidence: Confidence::High,
                    rationale: "Signature algorithms affect identity, software updates, certificates, and long-lived trust decisions.",
                    remediation: "Record the signing purpose, verifier population, rotation path, and reviewed post-quantum migration option.",
                    quantum_relevance: true,
                },
                pattern: Regex::new(r"(?i)\b(?:RS256|PS256|ES256|EdDSA|SHA(?:256|384|512)withRSA)\b").expect("valid signature pattern"),
                subject: "Signature algorithm",
                message: "A signature algorithm reference was found; record ownership and migration dependencies.",
                redact: false,
            },
            PatternRule {
                info: RuleInfo {
                    id: "CRYPTO-CERTIFICATE-PEM",
                    title: "Certificate material in repository",
                    category: "certificate_inventory",
                    severity: Severity::Info,
                    confidence: Confidence::High,
                    rationale: "Certificates and trust anchors are operational migration assets, even when they are not private keys.",
                    remediation: "Record the certificate owner, issuance path, expiry, trust consumers, and post-quantum transition dependency.",
                    quantum_relevance: true,
                },
                pattern: Regex::new(r"-----BEGIN CERTIFICATE-----").expect("valid certificate pattern"),
                subject: "PEM certificate",
                message: "Certificate material was found; include its trust and rotation context in the inventory.",
                redact: true,
            },
        ]
    })
}

pub fn rules() -> Vec<RuleInfo> {
    pattern_rules()
        .iter()
        .map(|rule| rule.info.clone())
        .collect()
}

pub fn explain(rule_id: &str) -> Option<RuleInfo> {
    pattern_rules()
        .iter()
        .find(|rule| rule.info.id.eq_ignore_ascii_case(rule_id))
        .map(|rule| rule.info.clone())
}

pub fn scan_content(path: &std::path::Path, content: &str) -> Vec<Finding> {
    let path = path.to_string_lossy().replace('\\', "/");
    let mut findings = Vec::new();

    for (line_index, line) in content.lines().enumerate() {
        for rule in pattern_rules() {
            for matched in rule.pattern.find_iter(line) {
                let evidence = if rule.redact {
                    if rule.info.id == "CRYPTO-CERTIFICATE-PEM" {
                        "[redacted certificate material]".to_string()
                    } else {
                        "[redacted private-key material]".to_string()
                    }
                } else {
                    redact_evidence(line, matched.start(), matched.end())
                };
                let (asset_type, crypto_role, migration_signal) = metadata_for(rule.info.id);
                let fingerprint =
                    Finding::fingerprint_for(rule.info.id, &path, rule.subject, &evidence);

                findings.push(Finding {
                    rule_id: rule.info.id.to_string(),
                    title: rule.info.title.to_string(),
                    category: rule.info.category.to_string(),
                    subject: rule.subject.to_string(),
                    severity: rule.info.severity,
                    confidence: rule.info.confidence,
                    path: path.clone(),
                    line: line_index + 1,
                    column: matched.start() + 1,
                    evidence,
                    redacted: rule.redact,
                    message: rule.message.to_string(),
                    remediation: rule.info.remediation.to_string(),
                    quantum_relevance: rule.info.quantum_relevance,
                    asset_type: asset_type.to_string(),
                    crypto_role: crypto_role.to_string(),
                    migration_signal: migration_signal.to_string(),
                    fingerprint,
                    policy_status: "unreviewed".to_string(),
                    exception_id: None,
                });
            }
        }
    }

    findings.sort_by(finding_order);
    findings.dedup_by(|left, right| {
        left.rule_id == right.rule_id
            && left.path == right.path
            && left.line == right.line
            && left.column == right.column
    });
    findings
}

fn metadata_for(rule_id: &str) -> (&'static str, &'static str, &'static str) {
    match rule_id {
        "CRYPTO-ALG-SHA1" | "CRYPTO-ALG-MD5" => ("algorithm", "hash", "legacy"),
        "CRYPTO-MODE-ECB" => ("algorithm", "encryption", "legacy"),
        "CRYPTO-TLS-VERIFY-OFF" | "CRYPTO-PROTO-LEGACY-TLS" => ("protocol", "transport", "legacy"),
        "CRYPTO-RNG-INSECURE" => ("randomness", "key_material", "weakness"),
        "CRYPTO-KEY-PRIVATE-PEM" => ("key_material", "key_storage", "secret_exposure"),
        "CRYPTO-PQC-IDENTIFIER" => ("algorithm", "key_exchange", "pqc"),
        "CRYPTO-AGILITY-HARDCODED" => ("configuration", "algorithm_selection", "agility"),
        "CRYPTO-PUBKEY-ALGORITHM" => ("algorithm", "public_key", "pqc"),
        "CRYPTO-KEX-ALGORITHM" => ("algorithm", "key_exchange", "pqc"),
        "CRYPTO-SIGNATURE-ALGORITHM" => ("algorithm", "signature", "pqc"),
        "CRYPTO-CERTIFICATE-PEM" => ("certificate", "trust", "pqc"),
        _ => ("unknown", "unknown", "review"),
    }
}

fn redact_evidence(line: &str, start: usize, end: usize) -> String {
    const MAX_EVIDENCE: usize = 120;
    let matched = &line[start..end];
    if matched.len() > MAX_EVIDENCE {
        return format!(
            "{}…",
            matched.chars().take(MAX_EVIDENCE).collect::<String>()
        );
    }

    let compact = line.trim();
    if compact.len() <= MAX_EVIDENCE {
        compact.to_string()
    } else {
        format!(
            "{}…",
            compact.chars().take(MAX_EVIDENCE).collect::<String>()
        )
    }
}
