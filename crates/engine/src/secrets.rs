//! Narrow secret pattern detection inside IaC files (issue #7).
//!
//! Opt-in only. The scanner matches a fixed set of token shapes line by line and
//! never keeps the matched text: every finding carries a redacted preview.

use std::path::Path;
use std::sync::{Arc, OnceLock};

use regex::Regex;

use crate::{Finding, Severity, Status};

/// One secret pattern.
struct Pattern {
    id: &'static str,
    name: &'static str,
    severity: Severity,
    regex: &'static str,
    /// Capture group that holds the secret itself (0 = whole match).
    secret_group: usize,
}

const PATTERNS: &[Pattern] = &[
    Pattern {
        id: "RMN_SECRET_1",
        name: "AWS access key id found in IaC file",
        severity: Severity::High,
        regex: r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
        secret_group: 0,
    },
    Pattern {
        id: "RMN_SECRET_2",
        name: "GitHub token found in IaC file",
        severity: Severity::High,
        regex: r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b",
        secret_group: 0,
    },
    Pattern {
        id: "RMN_SECRET_3",
        name: "GitLab token found in IaC file",
        severity: Severity::High,
        regex: r"\bglpat-[A-Za-z0-9_\-]{20,}\b",
        secret_group: 0,
    },
    Pattern {
        id: "RMN_SECRET_4",
        name: "Slack token found in IaC file",
        severity: Severity::High,
        regex: r"\bxox[abprs]-[A-Za-z0-9\-]{10,}",
        secret_group: 0,
    },
    Pattern {
        id: "RMN_SECRET_5",
        name: "PEM private key found in IaC file",
        severity: Severity::High,
        regex: r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----",
        secret_group: 0,
    },
    Pattern {
        id: "RMN_SECRET_6",
        name: "JSON Web Token found in IaC file",
        severity: Severity::Medium,
        regex: r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}",
        secret_group: 0,
    },
    Pattern {
        id: "RMN_SECRET_7",
        name: "Credentials embedded in URL found in IaC file",
        severity: Severity::High,
        regex: r#"[A-Za-z][A-Za-z0-9+.\-]*://[^\s/:@'"]+:([^\s/:@'"]+)@"#,
        secret_group: 1,
    },
    Pattern {
        id: "RMN_SECRET_8",
        name: "Stripe secret key found in IaC file",
        severity: Severity::High,
        regex: r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b",
        secret_group: 0,
    },
    Pattern {
        id: "RMN_SECRET_9",
        name: "Hardcoded credential found in IaC file",
        severity: Severity::High,
        regex: r#"(?i)(?:password|passwd|pwd|secret_?(?:access_?)?key|client_secret|api_?key|auth_?token|access_?token)\s*["']?\s*[:=]\s*["']?([^\s"',;#\}\]]+)"#,
        secret_group: 1,
    },
];

/// Check ids emitted by the secret scanner, with their names.
pub fn secret_checks() -> Vec<(&'static str, &'static str)> {
    PATTERNS.iter().map(|p| (p.id, p.name)).collect()
}

fn compiled() -> &'static Vec<Regex> {
    static CELL: OnceLock<Vec<Regex>> = OnceLock::new();
    CELL.get_or_init(|| {
        PATTERNS
            .iter()
            .map(|p| Regex::new(p.regex).expect("secret regex"))
            .collect()
    })
}

fn skip_regex() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(
            r"(?i)(?:checkov|rustmaninoff):skip=(RMN_SECRET_[0-9]+|RMN_SECRET_\*|secrets|\*)",
        )
        .expect("skip regex")
    })
}

/// Kind of IaC file, which decides the comment syntax.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretFileKind {
    Terraform,
    Yaml,
    Json,
    Dockerfile,
}

/// Classify a path as an IaC file the secret scanner reads. Returns None for other files.
pub fn secret_file_kind(path: &Path) -> Option<SecretFileKind> {
    let name = path.file_name().and_then(|n| n.to_str())?;
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".dockerignore") {
        return None;
    }
    if lower == "dockerfile"
        || lower == "containerfile"
        || lower.starts_with("dockerfile.")
        || lower.starts_with("containerfile.")
        || lower.ends_with(".dockerfile")
    {
        return Some(SecretFileKind::Dockerfile);
    }
    if lower.ends_with(".tf") || lower.ends_with(".tofu") || lower.ends_with(".tfvars") {
        return Some(SecretFileKind::Terraform);
    }
    if lower.ends_with(".tf.json")
        || lower.ends_with(".tofu.json")
        || lower.ends_with(".tfvars.json")
    {
        return Some(SecretFileKind::Json);
    }
    if lower.ends_with(".yaml") || lower.ends_with(".yml") || lower == "kustomization" {
        return Some(SecretFileKind::Yaml);
    }
    None
}

/// Redact a secret: keep a short recognizable prefix, mask the rest.
pub fn redact(secret: &str) -> String {
    let chars: Vec<char> = secret.chars().collect();
    let keep = if chars.len() >= 12 { 4 } else { 0 };
    let mut out: String = chars[..keep].iter().collect();
    out.push_str("****");
    out
}

/// Return the byte index where the comment starts on a line, if any.
fn comment_start(line: &str, kind: SecretFileKind, in_block: &mut bool) -> Option<usize> {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut quote: Option<u8> = None;
    if *in_block {
        if let Some(end) = line.find("*/") {
            *in_block = false;
            i = end + 2;
        } else {
            return Some(0);
        }
    }
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' | b'\'' if kind != SecretFileKind::Dockerfile => quote = Some(b),
            b'#' if matches!(
                kind,
                SecretFileKind::Terraform | SecretFileKind::Yaml | SecretFileKind::Dockerfile
            ) =>
            {
                let prev_ok = i == 0 || bytes[i - 1].is_ascii_whitespace();
                if kind == SecretFileKind::Dockerfile || prev_ok {
                    return Some(i);
                }
            }
            b'/' if i + 1 < bytes.len()
                && bytes[i + 1] == b'/'
                && matches!(kind, SecretFileKind::Terraform | SecretFileKind::Json) =>
            {
                return Some(i);
            }
            b'/' if i + 1 < bytes.len()
                && bytes[i + 1] == b'*'
                && kind == SecretFileKind::Terraform =>
            {
                if let Some(end) = line[i + 2..].find("*/") {
                    i += 2 + end + 2;
                    continue;
                }
                *in_block = true;
                return Some(i);
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn is_placeholder(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    if value.starts_with('$')
        || value.starts_with('{')
        || value.starts_with('<')
        || value.starts_with('%')
        || value.starts_with('&')
        || value.starts_with('*')
        || value.contains("${")
        || value.contains("{{")
        || value.contains("((")
        || value.starts_with("var.")
        || value.starts_with("local.")
        || value.starts_with("module.")
        || lower.contains("redacted")
        || value.chars().all(|c| c == '*' || c == 'x' || c == 'X')
    {
        return true;
    }
    const WORDS: &[&str] = &[
        "changeme",
        "change_me",
        "change-me",
        "example",
        "placeholder",
        "dummy",
        "password",
        "secret",
        "null",
        "none",
        "true",
        "false",
        "todo",
        "your",
        "replace",
    ];
    if WORDS.iter().any(|w| lower.contains(w)) {
        return true;
    }
    if value.starts_with('!') {
        return true;
    }
    value.len() < 6
}

fn looks_like_reference(value: &str) -> bool {
    // Unquoted dotted identifiers are Terraform or template references.
    value.contains('.') && !value.contains('/')
}

/// Scan one IaC file for secret patterns. Findings never contain the raw secret.
pub fn scan_secrets(path: &Path, source: &str, kind: SecretFileKind) -> Vec<Finding> {
    let regexes = compiled();
    let file: Arc<str> = Arc::from(path.to_string_lossy().as_ref());
    let mut findings = Vec::new();
    let mut in_block = false;
    // Inline skip ids from a skip comment on its own line, applied to the next code line.
    let mut pending_skips: Vec<String> = Vec::new();
    for (idx, line) in source.lines().enumerate() {
        let lineno = idx + 1;
        let was_in_block = in_block;
        let cstart = comment_start(line, kind, &mut in_block);
        let (code, comment) = match cstart {
            Some(at) => (&line[..at], &line[at..]),
            None => (line, ""),
        };
        let line_skips: Vec<String> = skip_regex()
            .captures_iter(comment)
            .map(|c| c[1].to_ascii_uppercase())
            .collect();
        let comment_only = code.trim().is_empty() || was_in_block;
        if comment_only {
            if !line_skips.is_empty() {
                pending_skips.extend(line_skips);
            }
            // Secrets inside comments are ignored.
            continue;
        }
        let mut skips = std::mem::take(&mut pending_skips);
        skips.extend(line_skips);
        let mut taken: Vec<(usize, usize)> = Vec::new();
        for (pi, pattern) in PATTERNS.iter().enumerate() {
            for caps in regexes[pi].captures_iter(code) {
                let whole = caps.get(0).expect("match");
                let secret = caps.get(pattern.secret_group).unwrap_or(whole);
                if taken
                    .iter()
                    .any(|(s, e)| secret.start() < *e && *s < secret.end())
                {
                    continue;
                }
                let value = secret.as_str();
                if pattern.id == "RMN_SECRET_9"
                    && (is_placeholder(value) || looks_like_reference(value))
                {
                    continue;
                }
                if pattern.id == "RMN_SECRET_7" && is_placeholder(value) {
                    continue;
                }
                taken.push((whole.start(), whole.end()));
                let skipped = skips
                    .iter()
                    .any(|s| s == pattern.id || s == "RMN_SECRET_*" || s == "SECRETS" || s == "*");
                let preview = if pattern.id == "RMN_SECRET_5" {
                    "-----BEGIN **** PRIVATE KEY-----".to_string()
                } else {
                    redact(value)
                };
                findings.push(Finding {
                    check_id: Arc::from(pattern.id),
                    check_name: Arc::from(pattern.name),
                    category: Arc::from("SECRETS"),
                    severity: pattern.severity,
                    status: if skipped {
                        Status::Skipped
                    } else {
                        Status::Failed
                    },
                    resource_address: Arc::from(format!("secret:{preview}").as_str()),
                    resource_type: Arc::from("secret"),
                    resource_name: Arc::from(preview.as_str()),
                    framework: Arc::from("secrets"),
                    file: file.clone(),
                    start_line: lineno,
                    end_line: lineno,
                    guidelines: Some(Arc::from(
                        "https://rustmaninoff.dev/documentation.html#secrets",
                    )),
                    skip_reason: skipped.then(|| "inline skip".to_string()),
                });
            }
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redaction_never_returns_secret() {
        assert_eq!(redact("AKIAIOSFODNN7EXAMPLE"), "AKIA****");
        assert_eq!(redact("short"), "****");
    }

    #[test]
    fn comment_lines_are_skipped() {
        let src = "# AKIAIOSFODNN7EXAMPLE\nkey = \"AKIAIOSFODNN7EXAMPLE\"\n";
        let f = scan_secrets(Path::new("a.tf"), src, SecretFileKind::Terraform);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].start_line, 2);
    }
}
