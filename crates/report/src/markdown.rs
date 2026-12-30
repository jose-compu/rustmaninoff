//! Markdown report: failed checks grouped by file.

use std::collections::BTreeMap;
use std::path::Path;

use rustmaninoff_engine::{Finding, Status};
use rustmaninoff_ir::Diagnostic;

use crate::sarif::sarif_relative_uri;
use crate::{RenderOptions, VERSION};

fn cell(value: &str) -> String {
    value.replace('|', "\\|").replace(['\n', '\r'], " ")
}

/// Render one Markdown document. Failed checks are grouped by file (sorted by
/// path); baseline-suppressed checks appear only with `show_suppressed`.
pub fn render_markdown(
    findings: &[Finding],
    diagnostics: &[Diagnostic],
    scan_root: Option<&Path>,
    options: &RenderOptions,
) -> String {
    let count = |status: Status| findings.iter().filter(|f| f.status == status).count();
    let suppressed = count(Status::Suppressed);
    let mut out = String::new();
    out.push_str(&format!("# Rustmaninoff {VERSION} scan report\n\n"));
    out.push_str("| Passed | Failed | Skipped | Unknown | Parse errors |\n");
    out.push_str("| ---: | ---: | ---: | ---: | ---: |\n");
    out.push_str(&format!(
        "| {} | {} | {} | {} | {} |\n\n",
        count(Status::Passed),
        count(Status::Failed),
        count(Status::Skipped),
        count(Status::Unknown),
        diagnostics.len()
    ));
    if suppressed > 0 {
        out.push_str(&format!("Suppressed by baseline: {suppressed}\n\n"));
    }

    if !diagnostics.is_empty() {
        out.push_str("## Parse errors\n\n");
        for diagnostic in diagnostics {
            let file = sarif_relative_uri(&diagnostic.file.display().to_string(), scan_root);
            out.push_str(&format!(
                "- `{file}:{}`: {}\n",
                diagnostic.line,
                cell(&diagnostic.message)
            ));
        }
        out.push('\n');
    }

    let mut groups: BTreeMap<String, Vec<&Finding>> = BTreeMap::new();
    for finding in findings {
        if finding.status == Status::Failed {
            let file = sarif_relative_uri(&finding.file, scan_root);
            groups.entry(file).or_default().push(finding);
        }
    }
    let failed = count(Status::Failed);
    out.push_str(&format!("## Failed checks ({failed})\n\n"));
    if groups.is_empty() {
        out.push_str("No failed checks.\n");
    }
    for (file, mut items) in groups {
        items.sort_by(|a, b| {
            a.start_line
                .cmp(&b.start_line)
                .then(a.check_id.cmp(&b.check_id))
                .then(a.resource_address.cmp(&b.resource_address))
        });
        out.push_str(&format!("### `{file}`\n\n"));
        out.push_str("| Line | Severity | Check | Resource | Description |\n");
        out.push_str("| ---: | --- | --- | --- | --- |\n");
        for finding in items {
            let guide = finding.guidelines.as_deref().and_then(|g| {
                g.split_whitespace()
                    .find(|part| part.starts_with("https://"))
            });
            let check = match guide {
                Some(url) => format!("[{}]({url})", finding.check_id),
                None => finding.check_id.to_string(),
            };
            out.push_str(&format!(
                "| {} | {} | {} | `{}` | {} |\n",
                finding.start_line,
                finding.severity.as_str(),
                check,
                cell(&finding.resource_address),
                cell(&finding.check_name)
            ));
        }
        out.push('\n');
    }

    if options.show_suppressed && suppressed > 0 {
        out.push_str(&format!("## Suppressed checks ({suppressed})\n\n"));
        for finding in findings.iter().filter(|f| f.status == Status::Suppressed) {
            let file = sarif_relative_uri(&finding.file, scan_root);
            out.push_str(&format!(
                "- `{file}:{}` {} {} `{}`\n",
                finding.start_line,
                finding.severity.as_str(),
                finding.check_id,
                finding.resource_address
            ));
        }
    }
    out
}
