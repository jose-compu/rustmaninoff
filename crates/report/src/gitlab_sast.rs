//! GitLab SAST security report (schema 15.x) for the merge request widget.

use std::collections::HashMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use rustmaninoff_engine::{Finding, Severity, Status};

use crate::sarif::{partial_fingerprint, sarif_relative_uri};
use crate::VERSION;

/// Version of the GitLab security report schema this output targets.
pub const GITLAB_SAST_SCHEMA_VERSION: &str = "15.2.1";

fn gitlab_severity(severity: Severity) -> &'static str {
    match severity {
        Severity::Low => "Low",
        Severity::Medium => "Medium",
        Severity::High => "High",
        Severity::Critical => "Critical",
    }
}

/// Format seconds since the Unix epoch as `yyyy-mm-ddThh:mm:ss` (UTC).
pub fn format_gitlab_time(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}",
        rem / 3_600,
        (rem % 3_600) / 60,
        rem % 60
    )
}

fn scan_time() -> String {
    if let Ok(value) = std::env::var("SOURCE_DATE_EPOCH") {
        if let Ok(secs) = value.trim().parse::<u64>() {
            return format_gitlab_time(secs);
        }
    }
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_gitlab_time(secs)
}

/// Render failed checks as a GitLab SAST report. Identifiers use the
/// analyzer-specific type `rustmaninoff_rule`; no CVE identifier is invented.
pub fn render_gitlab_sast(findings: &[Finding], scan_root: Option<&Path>) -> String {
    let now = scan_time();
    let tool = serde_json::json!({
        "id": "rustmaninoff",
        "name": "Rustmaninoff",
        "version": VERSION,
        "vendor": { "name": "Rustmaninoff" },
        "url": "https://github.com/jose-compu/rustmaninoff",
    });
    let mut occurrences: HashMap<(String, String, String), usize> = HashMap::new();
    let mut vulnerabilities = Vec::new();
    for finding in findings.iter().filter(|f| f.status == Status::Failed) {
        let file = sarif_relative_uri(&finding.file, scan_root);
        let key = (
            finding.check_id.to_string(),
            file.clone(),
            finding.resource_address.to_string(),
        );
        let occurrence = occurrences.entry(key).or_insert(0);
        let id = partial_fingerprint(
            &finding.check_id,
            &file,
            &finding.resource_address,
            *occurrence,
        );
        *occurrence += 1;
        let mut identifier = serde_json::json!({
            "type": "rustmaninoff_rule",
            "name": format!("Rustmaninoff {}", finding.check_id),
            "value": finding.check_id.as_ref(),
        });
        if let Some(url) = finding.guidelines.as_deref().and_then(|g| {
            g.split_whitespace()
                .find(|part| part.starts_with("https://"))
        }) {
            identifier["url"] = serde_json::json!(url);
        }
        let start = finding.start_line.max(1);
        vulnerabilities.push(serde_json::json!({
            "id": id,
            "category": "sast",
            "name": finding.check_name.as_ref(),
            "message": format!("{}: {}", finding.check_id, finding.check_name),
            "description": format!(
                "{} on resource {}",
                finding.check_name, finding.resource_address
            ),
            "severity": gitlab_severity(finding.severity),
            "scanner": { "id": "rustmaninoff", "name": "Rustmaninoff" },
            "location": {
                "file": file,
                "start_line": start,
                "end_line": finding.end_line.max(start),
            },
            "identifiers": [identifier],
        }));
    }
    let report = serde_json::json!({
        "version": GITLAB_SAST_SCHEMA_VERSION,
        "scan": {
            "analyzer": tool,
            "scanner": tool,
            "type": "sast",
            "start_time": now,
            "end_time": now,
            "status": "success",
        },
        "vulnerabilities": vulnerabilities,
    });
    let mut text = serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string());
    text.push('\n');
    text
}

#[cfg(test)]
mod tests {
    use super::format_gitlab_time;

    #[test]
    fn gitlab_time_formats_utc() {
        assert_eq!(format_gitlab_time(0), "1970-01-01T00:00:00");
        assert_eq!(format_gitlab_time(1_798_675_200), "2026-12-31T00:00:00");
        assert_eq!(format_gitlab_time(951_782_400), "2000-02-29T00:00:00");
    }
}
