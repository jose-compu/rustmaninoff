//! GitHub Actions reporting: Markdown job summary and workflow command annotations.
//!
//! Finding fields come from scanned files, which a pull request controls, so every
//! piece of finding text is escaped: Markdown cells neutralize pipes, backticks,
//! HTML, and line breaks; workflow commands escape `%`, CR/LF (and `,` / `:` in
//! properties). Control and bidirectional override characters are stripped or
//! rendered as `U+XXXX` so they cannot hide or reorder text.

use std::path::Path;

use rustmaninoff_engine::{Finding, Severity, Status};
use rustmaninoff_ir::Diagnostic;

use crate::sarif::{sarif_message_is_redundant_resource, sarif_relative_uri};
use crate::VERSION;

pub const DEFAULT_ANNOTATION_LIMIT: usize = 10;
pub const MAX_ANNOTATION_LIMIT: usize = 1000;
pub const SUMMARY_ROWS: usize = 25;
const SUMMARY_PARSE_ERROR_ROWS: usize = 10;

/// Options for rendering a GitHub Actions Markdown job summary (`$GITHUB_STEP_SUMMARY`).
#[derive(Clone, Debug)]
pub struct GithubSummaryOptions<'a> {
    pub scan_root: Option<&'a Path>,
    pub scanned_files: usize,
    pub fail_on: Severity,
    pub sarif_file: Option<&'a str>,
    pub repository: Option<&'a str>,
    pub run_id: Option<&'a str>,
}

impl Default for GithubSummaryOptions<'_> {
    fn default() -> Self {
        Self {
            scan_root: None,
            scanned_files: 0,
            fail_on: Severity::High,
            sarif_file: None,
            repository: None,
            run_id: None,
        }
    }
}

/// Options for rendering GitHub Actions workflow command annotations.
#[derive(Clone, Debug)]
pub struct GithubAnnotationOptions<'a> {
    pub scan_root: Option<&'a Path>,
    pub fail_on: Severity,
    pub limit: usize,
}

impl Default for GithubAnnotationOptions<'_> {
    fn default() -> Self {
        Self {
            scan_root: None,
            fail_on: Severity::High,
            limit: DEFAULT_ANNOTATION_LIMIT,
        }
    }
}

fn is_bidi_control(c: char) -> bool {
    let k = c as u32;
    (0x202A..=0x202E).contains(&k) || (0x2066..=0x2069).contains(&k)
}

/// Clean untrusted text for single-line output: whitespace controls become spaces,
/// bidi controls become `U+XXXX`, and other control characters are dropped.
fn clean_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c == '\n' || c == '\r' || c == '\t' {
            out.push(' ');
        } else if is_bidi_control(c) {
            out.push_str(&format!("U+{:04X}", c as u32));
        } else if c.is_control() {
            // drop
        } else {
            out.push(c);
        }
    }
    out
}

/// Escape text for a Markdown inline code span inside a table cell.
/// Inside backticks, backslashes are literal, so only pipes, backticks, and
/// control/bidi characters are neutralized.
pub fn md_code_escape(s: &str) -> String {
    let cleaned = clean_text(s);
    let mut out = String::with_capacity(cleaned.len());
    for c in cleaned.chars() {
        match c {
            '|' => out.push_str("\\|"),
            '`' => out.push('\''),
            other => out.push(other),
        }
    }
    out
}

/// Escape text for a Markdown table cell or inline text.
pub fn md_escape(s: &str) -> String {
    let cleaned = clean_text(s);
    let mut out = String::with_capacity(cleaned.len());
    for c in cleaned.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '|' => out.push_str("\\|"),
            '`' => out.push_str("\\`"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '*' => out.push_str("\\*"),
            '_' => out.push_str("\\_"),
            '[' => out.push_str("\\["),
            ']' => out.push_str("\\]"),
            other => out.push(other),
        }
    }
    out
}

/// Escape the message body of a GitHub Actions workflow command.
pub fn cmd_escape_data(s: &str) -> String {
    let cleaned = clean_text(s);
    let mut out = String::with_capacity(cleaned.len());
    for c in cleaned.chars() {
        if c == '%' {
            out.push_str("%25");
        } else {
            out.push(c);
        }
    }
    out
}

/// Escape a workflow command property value (`file`, `title`).
pub fn cmd_escape_prop(s: &str) -> String {
    let cleaned = clean_text(s);
    let mut out = String::with_capacity(cleaned.len());
    for c in cleaned.chars() {
        match c {
            '%' => out.push_str("%25"),
            ':' => out.push_str("%3A"),
            ',' => out.push_str("%2C"),
            other => out.push(other),
        }
    }
    out
}

/// Annotation level: findings meeting `fail_on` are errors, other MEDIUM+ are
/// warnings, and LOW findings are notices.
pub fn annotation_level(severity: Severity, fail_on: Severity) -> &'static str {
    if severity >= fail_on {
        "error"
    } else if severity >= Severity::Medium {
        "warning"
    } else {
        "notice"
    }
}

fn failed_ordered(findings: &[Finding]) -> Vec<&Finding> {
    let mut failed: Vec<&Finding> = findings
        .iter()
        .filter(|finding| finding.status == Status::Failed)
        .collect();
    // Stable sort by severity descending (CRITICAL > HIGH > MEDIUM > LOW).
    failed.sort_by_key(|finding| std::cmp::Reverse(finding.severity));
    failed
}

fn is_safe_repo_slug(repo: &str) -> bool {
    let Some((owner, name)) = repo.split_once('/') else {
        return false;
    };
    !owner.is_empty()
        && !name.is_empty()
        && !name.contains('/')
        && owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn is_safe_run_id(run_id: &str) -> bool {
    !run_id.is_empty() && run_id.bytes().all(|b| b.is_ascii_digit())
}

/// Render a Markdown job summary suitable for `$GITHUB_STEP_SUMMARY`.
pub fn render_github_summary(
    findings: &[Finding],
    diagnostics: &[Diagnostic],
    options: &GithubSummaryOptions<'_>,
) -> String {
    let failed = failed_ordered(findings);
    let passed = findings
        .iter()
        .filter(|finding| finding.status == Status::Passed)
        .count();
    let skipped = findings
        .iter()
        .filter(|finding| finding.status == Status::Skipped)
        .count();
    let n_failed = failed.len();
    let n_diag = diagnostics.len();

    let mut out = String::new();
    out.push_str(&format!("## Rustmaninoff {VERSION}\n\n"));

    let file_word = if options.scanned_files == 1 {
        "file"
    } else {
        "files"
    };
    if passed > 0 || skipped > 0 || n_failed > 0 || n_diag > 0 {
        out.push_str(&format!(
            "Scanned {} {file_word} ({passed} passed, {n_failed} failed, {skipped} skipped",
            options.scanned_files
        ));
        if n_diag > 0 {
            let err_word = if n_diag == 1 {
                "parse error"
            } else {
                "parse errors"
            };
            out.push_str(&format!(", {n_diag} {err_word}"));
        }
        out.push_str(").\n\n");
    } else {
        out.push_str(&format!(
            "Scanned {} {file_word}.\n\n",
            options.scanned_files
        ));
    }

    if n_failed == 0 && n_diag == 0 {
        out.push_str("No findings.\n");
    } else {
        if n_failed > 0 {
            let c_critical = failed
                .iter()
                .filter(|f| f.severity == Severity::Critical)
                .count();
            let c_high = failed
                .iter()
                .filter(|f| f.severity == Severity::High)
                .count();
            let c_medium = failed
                .iter()
                .filter(|f| f.severity == Severity::Medium)
                .count();
            let c_low = failed
                .iter()
                .filter(|f| f.severity == Severity::Low)
                .count();

            out.push_str("| Severity | Findings |\n| --- | ---: |\n");
            out.push_str(&format!("| CRITICAL | {c_critical} |\n"));
            out.push_str(&format!("| HIGH | {c_high} |\n"));
            out.push_str(&format!("| MEDIUM | {c_medium} |\n"));
            out.push_str(&format!("| LOW | {c_low} |\n"));
            out.push_str(&format!("| **Total** | **{n_failed}** |\n\n"));
            out.push_str(&format!("Fail threshold: {}.\n\n", options.fail_on));

            let rows = n_failed.min(SUMMARY_ROWS);
            out.push_str(
                "| # | Severity | Check | Resource | Location | Message |\n| ---: | --- | --- | --- | --- | --- |\n",
            );
            for (idx, finding) in failed.iter().take(rows).enumerate() {
                let rel = sarif_relative_uri(&finding.file, options.scan_root);
                let line = finding.start_line.max(1);
                let loc = md_code_escape(&format!("{rel}:{line}"));
                let check = md_code_escape(&finding.check_id);
                let resource = md_code_escape(&finding.resource_address);
                let msg = md_escape(&finding.check_name);
                out.push_str(&format!(
                    "| {} | {} | `{check}` | `{resource}` | `{loc}` | {msg} |\n",
                    idx + 1,
                    finding.severity,
                ));
            }
            if n_failed > rows {
                let more = n_failed - rows;
                out.push_str(&format!(
                    "\n{more} more findings are in the job log and the reports.\n"
                ));
            }
        }

        if n_diag > 0 {
            if n_failed > 0 {
                out.push('\n');
            }
            out.push_str("### Parse errors\n\n");
            for diag in diagnostics.iter().take(SUMMARY_PARSE_ERROR_ROWS) {
                let file_str = diag.file.to_string_lossy();
                let rel = sarif_relative_uri(&file_str, options.scan_root);
                let loc = md_code_escape(&format!("{rel}:{}", diag.line.max(1)));
                let msg = md_escape(&diag.message);
                out.push_str(&format!("- `{loc}`: {msg}\n"));
            }
            if n_diag > SUMMARY_PARSE_ERROR_ROWS {
                let more = n_diag - SUMMARY_PARSE_ERROR_ROWS;
                out.push_str(&format!("- ... and {more} more parse errors.\n"));
            }
        }
    }

    let safe_repo = options.repository.filter(|r| is_safe_repo_slug(r));
    let safe_run_id = options.run_id.filter(|id| is_safe_run_id(id));

    out.push('\n');
    if let Some(sarif_file) = options.sarif_file.filter(|s| !s.is_empty()) {
        out.push_str(&format!("SARIF report: `{}`", md_code_escape(sarif_file)));
        if let Some(repo) = safe_repo {
            out.push_str(&format!(
                ". On public repositories and repositories with GitHub Code Security, uploaded results appear under [code scanning](https://github.com/{repo}/security/code-scanning)"
            ));
        }
        out.push_str(".\n\n");
    }
    if let (Some(repo), Some(run_id)) = (safe_repo, safe_run_id) {
        out.push_str(&format!(
            "[Workflow run](https://github.com/{repo}/actions/runs/{run_id})\n"
        ));
    }

    out
}

/// Render GitHub Actions workflow command annotations (`::error`, `::warning`, `::notice`),
/// highest severity first, capped at `options.limit`.
pub fn render_github_annotations(
    findings: &[Finding],
    diagnostics: &[Diagnostic],
    options: &GithubAnnotationOptions<'_>,
) -> String {
    let failed = failed_ordered(findings);
    let cap = options.limit.min(MAX_ANNOTATION_LIMIT);
    let mut out = String::new();
    let mut emitted = 0usize;

    for finding in &failed {
        if emitted >= cap {
            break;
        }
        let level = annotation_level(finding.severity, options.fail_on);
        let rel = sarif_relative_uri(&finding.file, options.scan_root);
        let file = cmd_escape_prop(&rel);
        let start = finding.start_line.max(1);
        let title = cmd_escape_prop(&format!(
            "Rustmaninoff {} ({})",
            finding.check_id, finding.severity
        ));
        let raw_msg =
            if sarif_message_is_redundant_resource(&finding.file, &finding.resource_address) {
                finding.check_name.to_string()
            } else {
                format!("{} ({})", finding.check_name, finding.resource_address)
            };
        let msg = cmd_escape_data(&raw_msg);
        if finding.end_line > start {
            out.push_str(&format!(
                "::{level} file={file},line={start},endLine={},title={title}::{msg}\n",
                finding.end_line
            ));
        } else {
            out.push_str(&format!(
                "::{level} file={file},line={start},title={title}::{msg}\n"
            ));
        }
        emitted += 1;
    }

    for diag in diagnostics {
        if emitted >= cap {
            break;
        }
        let file_str = diag.file.to_string_lossy();
        let rel = sarif_relative_uri(&file_str, options.scan_root);
        let file = cmd_escape_prop(&rel);
        let line = diag.line.max(1);
        let title = cmd_escape_prop("Rustmaninoff parse error");
        let msg = cmd_escape_data(&diag.message);
        out.push_str(&format!(
            "::error file={file},line={line},title={title}::{msg}\n"
        ));
        emitted += 1;
    }

    let total = failed.len() + diagnostics.len();
    if total > cap {
        let more = total - cap;
        out.push_str(&format!(
            "::notice title=Rustmaninoff::{more} more findings are not annotated (annotation limit {cap}). See the job summary and the reports.\n"
        ));
    }

    out
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Arc;

    use rustmaninoff_engine::{Finding, Severity, Status};
    use rustmaninoff_ir::Diagnostic;

    use super::*;

    fn sample_finding(
        id: &str,
        severity: Severity,
        status: Status,
        file: &str,
        start_line: usize,
        end_line: usize,
    ) -> Finding {
        Finding {
            check_id: Arc::from(id),
            check_name: Arc::from("Ensure resource is secure"),
            category: Arc::from("GENERAL_SECURITY"),
            severity,
            status,
            resource_address: Arc::from("aws_s3_bucket.example"),
            resource_type: Arc::from("aws_s3_bucket"),
            resource_name: Arc::from("example"),
            framework: Arc::from("terraform"),
            file: Arc::from(file),
            start_line,
            end_line,
            guidelines: None,
            skip_reason: None,
        }
    }

    #[test]
    fn md_escape_neutralizes_table_html_and_bidi() {
        let escaped = md_escape("a|b <script> [x] `y`\n\u{202E}z");
        assert!(escaped.contains("\\|"));
        assert!(escaped.contains("&lt;script&gt;"));
        assert!(escaped.contains("\\[x\\]"));
        assert!(escaped.contains("\\`y\\`"));
        assert!(escaped.contains("U+202E"));
        assert!(!escaped.contains('\n'));
    }

    #[test]
    fn workflow_command_escaping() {
        assert_eq!(cmd_escape_data("100% done\nnow"), "100%25 done now");
        assert_eq!(cmd_escape_prop("a,b:c%d"), "a%2Cb%3Ac%25d");
    }

    #[test]
    fn clean_summary_when_no_findings() {
        let out = render_github_summary(
            &[],
            &[],
            &GithubSummaryOptions {
                scanned_files: 12,
                sarif_file: Some("rustmaninoff.sarif"),
                repository: Some("jose-compu/rustmaninoff"),
                run_id: Some("123456"),
                ..Default::default()
            },
        );
        assert!(out.contains(&format!("## Rustmaninoff {VERSION}")));
        assert!(out.contains("Scanned 12 files."));
        assert!(out.contains("No findings."));
        assert!(out.contains("SARIF report: `rustmaninoff.sarif`"));
        assert!(out.contains("https://github.com/jose-compu/rustmaninoff/security/code-scanning"));
        assert!(out.contains("https://github.com/jose-compu/rustmaninoff/actions/runs/123456"));
    }

    #[test]
    fn summary_orders_by_severity_and_caps_rows() {
        let mut findings = vec![
            sample_finding("CKV_LOW", Severity::Low, Status::Failed, "a.tf", 1, 2),
            sample_finding("CKV_CRIT", Severity::Critical, Status::Failed, "b.tf", 5, 8),
            sample_finding("CKV_PASS", Severity::High, Status::Passed, "c.tf", 1, 1),
        ];
        for i in 0..30 {
            findings.push(sample_finding(
                &format!("CKV_HIGH_{i}"),
                Severity::High,
                Status::Failed,
                "many.tf",
                i + 1,
                i + 1,
            ));
        }
        let out = render_github_summary(
            &findings,
            &[],
            &GithubSummaryOptions {
                scanned_files: 3,
                fail_on: Severity::High,
                ..Default::default()
            },
        );
        assert!(out.contains("| CRITICAL | 1 |"));
        assert!(out.contains("| HIGH | 30 |"));
        assert!(out.contains("| LOW | 1 |"));
        assert!(out.contains("| **Total** | **32** |"));
        assert!(out.contains("Fail threshold: HIGH."));
        assert!(out.contains("| 1 | CRITICAL | `CKV_CRIT` | `aws_s3_bucket.example` | `b.tf:5` |"));
        assert!(out.contains("7 more findings are in the job log and the reports."));
        assert!(!out.contains("CKV_PASS"));
    }

    #[test]
    fn annotations_respect_levels_and_limit() {
        let findings = vec![
            sample_finding("CKV_LOW", Severity::Low, Status::Failed, "a.tf", 1, 1),
            sample_finding("CKV_MED", Severity::Medium, Status::Failed, "b.tf", 2, 5),
            sample_finding("CKV_HIGH", Severity::High, Status::Failed, "c.tf", 3, 3),
        ];
        let out = render_github_annotations(
            &findings,
            &[],
            &GithubAnnotationOptions {
                scan_root: None,
                fail_on: Severity::High,
                limit: 2,
            },
        );
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(
            lines[0].starts_with("::error file=c.tf,line=3,title=Rustmaninoff CKV_HIGH (HIGH)::")
        );
        assert!(lines[1].starts_with(
            "::warning file=b.tf,line=2,endLine=5,title=Rustmaninoff CKV_MED (MEDIUM)::"
        ));
        assert!(lines[2].contains("1 more findings are not annotated (annotation limit 2)"));
    }

    #[test]
    fn annotations_empty_without_failed_findings() {
        let passed = vec![sample_finding(
            "CKV_OK",
            Severity::High,
            Status::Passed,
            "a.tf",
            1,
            1,
        )];
        let out = render_github_annotations(&passed, &[], &GithubAnnotationOptions::default());
        assert!(out.is_empty());
    }

    #[test]
    fn summary_and_annotations_include_parse_errors() {
        let diags = vec![Diagnostic {
            file: PathBuf::from("broken.tf"),
            line: 9,
            message: "unexpected token".into(),
        }];
        let summary = render_github_summary(&[], &diags, &GithubSummaryOptions::default());
        assert!(summary.contains("1 parse error"));
        assert!(summary.contains("### Parse errors"));
        assert!(summary.contains("broken.tf:9"));
        let ann = render_github_annotations(&[], &diags, &GithubAnnotationOptions::default());
        assert!(ann.contains(
            "::error file=broken.tf,line=9,title=Rustmaninoff parse error::unexpected token"
        ));
    }
}
