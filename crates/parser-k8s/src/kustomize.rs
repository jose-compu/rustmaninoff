//! Build Kustomize overlays via `kustomize build` into Kubernetes IR.

use std::collections::BTreeSet;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::Command;

use rustmaninoff_ir::{Diagnostic, Framework, ParseOutput};

use crate::parse_file;

/// Kustomization file names recognized by `kustomize build`.
pub const KUSTOMIZATION_FILES: [&str; 3] =
    ["kustomization.yaml", "kustomization.yml", "Kustomization"];

/// Options controlling Kustomize overlay builds.
#[derive(Clone, Debug, Default)]
pub struct KustomizeOptions {
    /// Allow `kustomize build` to fetch remote bases, resources, and components.
    pub allow_remote: bool,
    /// Override the `kustomize` executable path (defaults to `kustomize` on `PATH`).
    pub kustomize_bin: Option<PathBuf>,
}

/// Result of building one kustomization directory.
pub struct KustomizeOutput {
    pub output: ParseOutput,
    /// Local files consumed by the build (manifests, nested kustomizations, patches).
    /// Empty when the build did not succeed.
    pub inputs: BTreeSet<PathBuf>,
}

/// Return the kustomization file in `dir`, if any.
pub fn kustomization_file(dir: &Path) -> Option<PathBuf> {
    KUSTOMIZATION_FILES
        .iter()
        .map(|name| dir.join(name))
        .find(|path| path.is_file())
}

/// Return true when `path` is a kustomization file name.
pub fn is_kustomization_file(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| KUSTOMIZATION_FILES.contains(&name))
}

/// Build a kustomization directory and parse the rendered Kubernetes manifests.
///
/// - If `kustomize` is missing from `PATH`, skips with a diagnostic.
/// - Remote bases, resources, and components are refused with a diagnostic unless
///   `allow_remote` is true. Nested local kustomizations are inspected too.
/// - Rendered resources carry the kustomization file as their path and `Framework::Kustomize`.
pub fn build_overlay(dir: &Path, options: &KustomizeOptions) -> KustomizeOutput {
    let kfile = kustomization_file(dir).unwrap_or_else(|| dir.join("kustomization.yaml"));

    if !options.allow_remote {
        let mut remote = Vec::new();
        collect_remote_refs(dir, &mut BTreeSet::new(), &mut remote);
        if !remote.is_empty() {
            remote.sort();
            remote.dedup();
            return KustomizeOutput {
                output: diagnostic_output(
                    &kfile,
                    &format!(
                        "kustomization references remote base(s) {} and remote fetching is disabled by default (pass --kustomize-allow-remote to allow); skipping kustomize build",
                        remote.join(", ")
                    ),
                ),
                inputs: BTreeSet::new(),
            };
        }
    }

    let bin = options
        .kustomize_bin
        .as_deref()
        .unwrap_or(Path::new("kustomize"));
    let result = Command::new(bin).arg("build").arg(dir).output();
    let output = match result {
        Ok(output) => output,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return KustomizeOutput {
                output: diagnostic_output(
                    &kfile,
                    "kustomize binary not found on PATH; skipping Kustomize overlay",
                ),
                inputs: BTreeSet::new(),
            };
        }
        Err(err) => {
            return KustomizeOutput {
                output: diagnostic_output(
                    &kfile,
                    &format!("failed to execute kustomize build: {err}"),
                ),
                inputs: BTreeSet::new(),
            };
        }
    };

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let message = if stderr.is_empty() {
            format!("kustomize build failed with status {}", output.status)
        } else {
            format!("kustomize build failed: {stderr}")
        };
        return KustomizeOutput {
            output: diagnostic_output(&kfile, &message),
            inputs: BTreeSet::new(),
        };
    }

    let rendered = String::from_utf8_lossy(&output.stdout);
    let mut parsed = parse_file(&kfile, &rendered);
    for resource in &mut parsed.resources {
        resource.framework = Framework::Kustomize;
    }
    let mut inputs = BTreeSet::new();
    collect_local_inputs(dir, &mut BTreeSet::new(), &mut inputs);
    KustomizeOutput {
        output: parsed,
        inputs,
    }
}

fn read_kustomization(dir: &Path) -> Option<serde_yaml::Value> {
    let path = kustomization_file(dir)?;
    let text = fs::read_to_string(path).ok()?;
    serde_yaml::from_str::<serde_yaml::Value>(&text).ok()
}

fn is_remote_ref(value: &str) -> bool {
    let lower = value.trim().to_ascii_lowercase();
    const PREFIXES: [&str; 11] = [
        "http://",
        "https://",
        "git::",
        "ssh://",
        "git@",
        "oci://",
        "github.com/",
        "gitlab.com/",
        "bitbucket.org/",
        "azuredevops/",
        "git://",
    ];
    PREFIXES.iter().any(|prefix| lower.starts_with(prefix))
        || lower.contains("::")
        || lower.contains("?ref=")
}

/// Local path entries referenced by a kustomization, as written.
fn local_entries(doc: &serde_yaml::Value) -> Vec<String> {
    let mut entries = Vec::new();
    let mut push_list = |key: &str| {
        if let Some(list) = doc.get(key).and_then(|v| v.as_sequence()) {
            for item in list {
                if let Some(text) = item.as_str() {
                    entries.push(text.to_string());
                } else if let Some(path) = item.get("path").and_then(|v| v.as_str()) {
                    entries.push(path.to_string());
                }
            }
        }
    };
    for key in [
        "resources",
        "bases",
        "components",
        "crds",
        "patchesStrategicMerge",
        "patches",
        "generators",
        "transformers",
        "configurations",
    ] {
        push_list(key);
    }
    if let Some(list) = doc.get("patchesJson6902").and_then(|v| v.as_sequence()) {
        for item in list {
            if let Some(path) = item.get("path").and_then(|v| v.as_str()) {
                entries.push(path.to_string());
            }
        }
    }
    entries
}

fn remote_entries(doc: &serde_yaml::Value) -> Vec<String> {
    let mut remote: Vec<String> = local_entries(doc)
        .into_iter()
        .filter(|entry| is_remote_ref(entry))
        .collect();
    if let Some(charts) = doc.get("helmCharts").and_then(|v| v.as_sequence()) {
        for chart in charts {
            if let Some(repo) = chart.get("repo").and_then(|v| v.as_str()) {
                if !repo.is_empty() {
                    remote.push(repo.to_string());
                }
            }
        }
    }
    remote
}

fn collect_remote_refs(dir: &Path, visited: &mut BTreeSet<PathBuf>, remote: &mut Vec<String>) {
    let key = dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
    if !visited.insert(key) {
        return;
    }
    let Some(doc) = read_kustomization(dir) else {
        return;
    };
    remote.extend(remote_entries(&doc));
    for entry in local_entries(&doc) {
        if is_remote_ref(&entry) {
            continue;
        }
        let target = dir.join(&entry);
        if target.is_dir() && kustomization_file(&target).is_some() {
            collect_remote_refs(&target, visited, remote);
        }
    }
}

fn collect_local_inputs(
    dir: &Path,
    visited: &mut BTreeSet<PathBuf>,
    inputs: &mut BTreeSet<PathBuf>,
) {
    let key = dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
    if !visited.insert(key.clone()) {
        return;
    }
    if let Some(kfile) = kustomization_file(dir) {
        inputs.insert(kfile.canonicalize().unwrap_or(kfile));
    }
    let Some(doc) = read_kustomization(dir) else {
        return;
    };
    for entry in local_entries(&doc) {
        if is_remote_ref(&entry) {
            continue;
        }
        let target = dir.join(&entry);
        if target.is_dir() {
            collect_local_inputs(&target, visited, inputs);
        } else if target.is_file() {
            inputs.insert(target.canonicalize().unwrap_or(target));
        }
    }
}

fn diagnostic_output(file: &Path, message: &str) -> ParseOutput {
    ParseOutput {
        resources: Vec::new(),
        diagnostics: vec![Diagnostic {
            file: file.to_path_buf(),
            line: 1,
            message: message.to_string(),
        }],
        edges: Vec::new(),
    }
}
