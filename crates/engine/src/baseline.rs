//! Baseline suppression file format and matching (#58).
//!
//! Lets brownfield repositories adopt Rustmaninoff with exit code 0 on a
//! recorded set of legacy findings, while still failing on new findings or
//! when baseline entries are removed.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::eval::{Finding, Status};

pub const BASELINE_VERSION: u32 = 1;

fn default_version() -> u32 {
    BASELINE_VERSION
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineFile {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub entries: Vec<BaselineEntry>,
}

impl Default for BaselineFile {
    fn default() -> Self {
        Self {
            version: BASELINE_VERSION,
            entries: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct BaselineEntry {
    pub check_id: String,
    pub resource: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug)]
pub enum BaselineError {
    Invalid(String),
}

impl fmt::Display for BaselineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for BaselineError {}

/// Parse a YAML baseline file and validate its schema.
pub fn parse_baseline(yaml: &str) -> Result<BaselineFile, BaselineError> {
    let baseline: BaselineFile =
        serde_yaml::from_str(yaml).map_err(|err| BaselineError::Invalid(err.to_string()))?;
    if baseline.version != BASELINE_VERSION {
        return Err(BaselineError::Invalid(format!(
            "unsupported baseline version {} (expected {BASELINE_VERSION})",
            baseline.version
        )));
    }
    for (idx, entry) in baseline.entries.iter().enumerate() {
        if entry.check_id.trim().is_empty() {
            return Err(BaselineError::Invalid(format!(
                "baseline entry {idx} has an empty check_id"
            )));
        }
        if entry.resource.trim().is_empty() {
            return Err(BaselineError::Invalid(format!(
                "baseline entry {idx} has an empty resource"
            )));
        }
    }
    Ok(baseline)
}

/// Serialize a baseline file to deterministic YAML.
pub fn format_baseline(baseline: &BaselineFile) -> Result<String, BaselineError> {
    serde_yaml::to_string(baseline).map_err(|err| BaselineError::Invalid(err.to_string()))
}

/// Build a baseline snapshot from all currently failed findings.
///
/// Entries omit `file` when `(check_id, resource)` is unique across files so
/// refactoring file layouts does not churn the baseline. When the same
/// `(check_id, resource)` appears in multiple files (or for opt-in secret
/// findings, whose resource address is a redacted preview), `file` is recorded
/// as a forward-slash path relative to `scan_root`.
pub fn baseline_from_findings(findings: &[Finding], scan_root: Option<&Path>) -> BaselineFile {
    let failed: Vec<(&Finding, String)> = findings
        .iter()
        .filter(|finding| finding.status == Status::Failed)
        .map(|finding| (finding, normalize_finding_path(&finding.file, scan_root)))
        .collect();

    let mut files_per_key: BTreeMap<(&str, &str), BTreeSet<&str>> = BTreeMap::new();
    for (finding, rel) in &failed {
        files_per_key
            .entry((finding.check_id.as_ref(), finding.resource_address.as_ref()))
            .or_default()
            .insert(rel.as_str());
    }

    let mut entries: Vec<BaselineEntry> = failed
        .iter()
        .map(|(finding, rel)| {
            let multi_file = files_per_key
                .get(&(finding.check_id.as_ref(), finding.resource_address.as_ref()))
                .is_some_and(|files| files.len() > 1);
            let is_secret = finding.framework.as_ref() == "secrets";
            let file = if (multi_file || is_secret) && !rel.is_empty() {
                Some(rel.clone())
            } else {
                None
            };
            BaselineEntry {
                check_id: finding.check_id.to_string(),
                resource: finding.resource_address.to_string(),
                file,
                reason: None,
            }
        })
        .collect();

    entries.sort();
    entries.dedup();

    BaselineFile {
        version: BASELINE_VERSION,
        entries,
    }
}

/// Suppress matching failed findings using `baseline`. Returns the number of
/// findings converted from `Status::Failed` to `Status::Suppressed`.
pub fn apply_baseline(
    findings: &mut [Finding],
    baseline: &BaselineFile,
    scan_root: Option<&Path>,
) -> usize {
    if baseline.entries.is_empty() {
        return 0;
    }
    let mut suppressed = 0usize;
    for finding in findings.iter_mut() {
        if finding.status != Status::Failed {
            continue;
        }
        let rel = normalize_finding_path(&finding.file, scan_root);
        if let Some(entry) = baseline.entries.iter().find(|entry| {
            entry.check_id == finding.check_id.as_ref()
                && entry.resource == finding.resource_address.as_ref()
                && match entry.file.as_deref() {
                    Some(expected) => normalize_entry_path(expected) == rel,
                    None => true,
                }
        }) {
            finding.status = Status::Suppressed;
            finding.skip_reason = entry
                .reason
                .as_deref()
                .filter(|r| !r.trim().is_empty())
                .map(str::to_string)
                .or_else(|| Some("baseline".to_string()));
            suppressed += 1;
        }
    }
    suppressed
}

pub fn normalize_finding_path(file: &str, scan_root: Option<&Path>) -> String {
    let raw = Path::new(file);
    let relative = match scan_root {
        Some(root) => {
            let base = if root.is_file() {
                root.parent().unwrap_or(root)
            } else {
                root
            };
            if let Ok(stripped) = raw.strip_prefix(base) {
                stripped.to_path_buf()
            } else if let (Ok(canon_root), Ok(canon_file)) =
                (base.canonicalize(), raw.canonicalize())
            {
                canon_file
                    .strip_prefix(&canon_root)
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|_| raw.to_path_buf())
            } else {
                raw.to_path_buf()
            }
        }
        None => raw.to_path_buf(),
    };
    normalize_entry_path(&relative.to_string_lossy())
}

fn normalize_entry_path(path: &str) -> String {
    let replaced = path.replace('\\', "/");
    let mut trimmed = replaced.trim();
    while let Some(rest) = trimmed.strip_prefix("./") {
        trimmed = rest;
    }
    trimmed.to_string()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use crate::policy::Severity;

    use super::*;

    fn mk_finding(check_id: &str, resource: &str, file: &str, framework: &str) -> Finding {
        Finding {
            check_id: Arc::from(check_id),
            check_name: Arc::from("test check"),
            category: Arc::from("GENERAL"),
            severity: Severity::High,
            status: Status::Failed,
            resource_address: Arc::from(resource),
            resource_type: Arc::from("aws_s3_bucket"),
            resource_name: Arc::from("legacy"),
            framework: Arc::from(framework),
            file: Arc::from(file),
            start_line: 1,
            end_line: 3,
            guidelines: None,
            skip_reason: None,
        }
    }

    #[test]
    fn roundtrip_and_disambiguate_non_unique_resource() {
        let root = Path::new("/repo");
        let findings = vec![
            mk_finding(
                "CKV_AWS_18",
                "aws_s3_bucket.logs",
                "/repo/a/main.tf",
                "terraform",
            ),
            mk_finding(
                "CKV_AWS_18",
                "aws_s3_bucket.logs",
                "/repo/b/main.tf",
                "terraform",
            ),
            mk_finding(
                "CKV_AWS_20",
                "aws_s3_bucket.unique",
                "/repo/a/main.tf",
                "terraform",
            ),
        ];
        let baseline = baseline_from_findings(&findings, Some(root));
        assert_eq!(baseline.version, 1);
        assert_eq!(baseline.entries.len(), 3);
        assert_eq!(baseline.entries[0].file.as_deref(), Some("a/main.tf"));
        assert_eq!(baseline.entries[1].file.as_deref(), Some("b/main.tf"));
        assert_eq!(baseline.entries[2].file, None);

        let yaml = format_baseline(&baseline).expect("format");
        let parsed = parse_baseline(&yaml).expect("parse");
        assert_eq!(parsed, baseline);
    }

    #[test]
    fn apply_baseline_suppresses_matching_only() {
        let root = Path::new("/repo");
        let mut findings = vec![
            mk_finding(
                "CKV_AWS_18",
                "aws_s3_bucket.logs",
                "/repo/a/main.tf",
                "terraform",
            ),
            mk_finding(
                "CKV_AWS_18",
                "aws_s3_bucket.logs",
                "/repo/b/main.tf",
                "terraform",
            ),
        ];
        let baseline = BaselineFile {
            version: 1,
            entries: vec![BaselineEntry {
                check_id: "CKV_AWS_18".into(),
                resource: "aws_s3_bucket.logs".into(),
                file: Some("a/main.tf".into()),
                reason: Some("legacy bucket".into()),
            }],
        };
        let count = apply_baseline(&mut findings, &baseline, Some(root));
        assert_eq!(count, 1);
        assert_eq!(findings[0].status, Status::Suppressed);
        assert_eq!(findings[0].skip_reason.as_deref(), Some("legacy bucket"));
        assert_eq!(findings[1].status, Status::Failed);
    }

    #[test]
    fn secret_baseline_records_file_and_keeps_redacted_resource() {
        let root = Path::new("/repo");
        let findings = vec![mk_finding(
            "RMN_SECRET_1",
            "secret:AKIA****MPLE",
            "/repo/secrets.tf",
            "secrets",
        )];
        let baseline = baseline_from_findings(&findings, Some(root));
        assert_eq!(baseline.entries.len(), 1);
        assert_eq!(baseline.entries[0].resource, "secret:AKIA****MPLE");
        assert_eq!(baseline.entries[0].file.as_deref(), Some("secrets.tf"));
    }

    #[test]
    fn rejects_unsupported_version() {
        let err = parse_baseline("version: 99\nentries: []\n").unwrap_err();
        assert!(err.to_string().contains("unsupported baseline version 99"));
    }
}
