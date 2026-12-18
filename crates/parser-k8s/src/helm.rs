//! Render Helm 3 charts via `helm template` into Kubernetes IR.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::Command;

use rustmaninoff_ir::{Diagnostic, Framework, ParseOutput, Skip};

use crate::{parse_file_with_options, ParseOptions};

/// Options controlling Helm chart rendering.
#[derive(Clone, Debug, Default)]
pub struct HelmOptions {
    /// Extra values files passed to `helm template --values`.
    pub values_files: Vec<PathBuf>,
    /// Include Helm test hook resources instead of skipping them.
    pub include_helm_tests: bool,
    /// Allow `helm template --dependency-update` to fetch remote chart dependencies.
    pub allow_remote_charts: bool,
    /// Override the `helm` executable path (defaults to `helm` on `PATH`).
    pub helm_bin: Option<PathBuf>,
}

/// Render a Helm chart directory (containing `Chart.yaml`) into Kubernetes IR resources.
///
/// - If `helm` is missing from `PATH`, skips the chart with a diagnostic.
/// - Skips `CKV_K8S_21` (default namespace) on Helm-managed output, matching Checkov.
/// - Does not fetch remote chart dependencies unless `allow_remote_charts` is true.
pub fn render_chart(chart_dir: &Path, options: &HelmOptions) -> ParseOutput {
    let chart_yaml = chart_dir.join("Chart.yaml");
    let release_name = chart_release_name(chart_dir, &chart_yaml);
    let bin = options.helm_bin.as_deref().unwrap_or(Path::new("helm"));

    let mut cmd = Command::new(bin);
    cmd.arg("template").arg(&release_name).arg(chart_dir);
    for values in &options.values_files {
        cmd.arg("--values").arg(values);
    }
    if options.allow_remote_charts {
        cmd.arg("--dependency-update");
    }

    let output = match cmd.output() {
        Ok(output) => output,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return diagnostic_output(
                chart_yaml,
                "helm binary not found on PATH; skipping Helm chart",
            );
        }
        Err(err) => {
            return diagnostic_output(
                chart_yaml,
                &format!("failed to execute helm template: {err}"),
            );
        }
    };

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let message = if !options.allow_remote_charts && mentions_missing_deps(&stderr) {
            format!(
                "helm chart has unvendored dependencies and remote chart fetching is disabled by default (pass --helm-allow-remote to allow): {stderr}"
            )
        } else if stderr.is_empty() {
            format!("helm template failed with status {}", output.status)
        } else {
            format!("helm template failed: {stderr}")
        };
        return diagnostic_output(chart_yaml, &message);
    }

    let rendered = String::from_utf8_lossy(&output.stdout);
    parse_rendered_stream(
        chart_dir,
        &chart_yaml,
        &rendered,
        options.include_helm_tests,
    )
}

fn parse_rendered_stream(
    chart_dir: &Path,
    chart_yaml: &Path,
    rendered: &str,
    include_helm_tests: bool,
) -> ParseOutput {
    let mut combined = ParseOutput::default();
    let parse_opts = ParseOptions { include_helm_tests };

    for doc in split_helm_documents(rendered) {
        let trimmed = doc.trim();
        if trimmed.is_empty() {
            continue;
        }
        let doc_path =
            source_path_from_doc(chart_dir, trimmed).unwrap_or_else(|| chart_yaml.to_path_buf());
        let mut parsed = parse_file_with_options(&doc_path, &doc, parse_opts);
        for resource in &mut parsed.resources {
            resource.framework = Framework::Helm;
            // Match Checkov: Helm sets the release namespace at deploy time, so CKV_K8S_21
            // (default namespace) is skipped on Helm-managed output (#3).
            if !resource
                .skips
                .iter()
                .any(|skip| skip.check_id == "CKV_K8S_21" || skip.check_id == "*")
            {
                resource.skips.push(Skip {
                    check_id: "CKV_K8S_21".to_string(),
                    reason: Some("Helm sets namespace at install time".to_string()),
                });
            }
        }
        combined.resources.extend(parsed.resources);
        combined.diagnostics.extend(parsed.diagnostics);
        combined.edges.extend(parsed.edges);
    }

    combined
}

fn split_helm_documents(source: &str) -> Vec<String> {
    let mut docs = Vec::new();
    let mut current = String::new();
    for line in source.split_inclusive('\n') {
        if line.trim() == "---" {
            if !current.trim().is_empty() {
                docs.push(std::mem::take(&mut current));
            }
        } else {
            current.push_str(line);
        }
    }
    if !current.trim().is_empty() {
        docs.push(current);
    }
    docs
}

fn source_path_from_doc(chart_dir: &Path, doc: &str) -> Option<PathBuf> {
    for line in doc.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("# Source:") {
            let rel = rest.trim().replace('\\', "/");
            // Helm formats "# Source: <chart-name>/templates/foo.yaml".
            let without_chart = rel
                .split_once('/')
                .map(|(_, tail)| tail)
                .unwrap_or(rel.as_str());
            if !without_chart.is_empty() {
                return Some(chart_dir.join(without_chart));
            }
        }
        if !trimmed.starts_with('#') {
            break;
        }
    }
    None
}

fn chart_release_name(chart_dir: &Path, chart_yaml: &Path) -> String {
    let raw = fs::read_to_string(chart_yaml)
        .ok()
        .and_then(|text| serde_yaml::from_str::<serde_yaml::Value>(&text).ok())
        .and_then(|val| val.get("name").and_then(|v| v.as_str()).map(str::to_string))
        .or_else(|| {
            chart_dir
                .file_name()
                .and_then(|n| n.to_str())
                .map(str::to_string)
        })
        .unwrap_or_else(|| "release".to_string());

    let mut sanitized: String = raw
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    sanitized = sanitized.trim_matches('-').to_string();
    if sanitized.is_empty() {
        return "release".to_string();
    }
    sanitized.truncate(53);
    sanitized.trim_end_matches('-').to_string()
}

fn mentions_missing_deps(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("missing in charts/")
        || lower.contains("found in chart.yaml, but missing")
        || lower.contains("helm dependency")
}

fn diagnostic_output(file: PathBuf, message: &str) -> ParseOutput {
    ParseOutput {
        resources: Vec::new(),
        diagnostics: vec![Diagnostic {
            file,
            line: 1,
            message: message.to_string(),
        }],
        edges: Vec::new(),
    }
}
