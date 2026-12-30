//! Output format goldens and the Markdown / GitLab SAST formats (0.15.0).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const ALL_OUTPUTS: &str = "cli,json,sarif,junit,markdown,gitlab-sast";
const FORMATS: &[(&str, &str)] = &[
    ("cli", "cli.txt"),
    ("json", "report.json"),
    ("sarif", "report.sarif"),
    ("junit", "report.junit.xml"),
    ("markdown", "report.md"),
    ("gitlab-sast", "gl-sast-report.json"),
];

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

fn golden_dir() -> PathBuf {
    repo_root().join("testdata/outputs/golden")
}

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("rustmaninoff-outputs-{tag}-{nanos}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Replace machine-specific absolute paths and the tool version so goldens are
/// stable across checkouts and only change when an output format changes.
fn normalize(blob: &str) -> String {
    let root = repo_root().to_string_lossy().replace('\\', "/");
    let blob = blob.replace('\\', "/").replace(&root, "TESTROOT");
    let version = env!("CARGO_PKG_VERSION");
    blob.replace(
        &format!("\"version\": \"{version}\""),
        "\"version\": \"VERSION\"",
    )
    .replace(
        &format!("# Rustmaninoff {version} scan report"),
        "# Rustmaninoff VERSION scan report",
    )
}

/// Run one scan of testdata/outputs from the repository root with every format,
/// each written to its own file in the output directory.
fn scan_all(out: &Path, extra: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rustmaninoff"));
    cmd.current_dir(repo_root())
        .env("SOURCE_DATE_EPOCH", "1767225600")
        .args([
            "scan",
            "testdata/outputs",
            "--fail-on",
            "LOW",
            "--output",
            ALL_OUTPUTS,
        ])
        .arg("--json-file")
        .arg(out.join("report.json"))
        .arg("--sarif-file")
        .arg(out.join("report.sarif"))
        .arg("--junit-file")
        .arg(out.join("report.junit.xml"))
        .arg("--markdown-file")
        .arg(out.join("report.md"))
        .arg("--gitlab-sast-file")
        .arg(out.join("gl-sast-report.json"))
        .args(extra);
    cmd.output().expect("run rustmaninoff")
}

fn collect(result: &Output, out: &Path) -> Vec<(&'static str, String)> {
    FORMATS
        .iter()
        .map(|(name, file)| {
            let blob = if *name == "cli" {
                String::from_utf8(result.stdout.clone()).unwrap()
            } else {
                fs::read_to_string(out.join(file))
                    .unwrap_or_else(|err| panic!("missing {file}: {err}"))
            };
            (*name, normalize(&blob))
        })
        .collect()
}

#[test]
fn all_formats_run_in_one_scan_and_match_goldens() {
    let out = temp_dir("goldens");
    let result = scan_all(&out, &[]);
    assert_eq!(result.status.code(), Some(1), "fixture has LOW+ failures");
    let update = std::env::var("UPDATE_GOLDEN").ok().as_deref() == Some("1");
    for (name, blob) in collect(&result, &out) {
        let golden_path = golden_dir().join(format!("{name}.golden"));
        if update {
            fs::write(&golden_path, &blob).unwrap();
            continue;
        }
        let golden = fs::read_to_string(&golden_path).unwrap_or_else(|err| {
            panic!(
                "missing golden {} (generate with UPDATE_GOLDEN=1): {err}",
                golden_path.display()
            )
        });
        assert_eq!(
            normalize(&golden),
            blob,
            "golden mismatch for {name}; set UPDATE_GOLDEN=1 to refresh"
        );
    }
    let _ = fs::remove_dir_all(&out);
}

#[test]
fn goldens_contain_no_absolute_paths_or_version() {
    for (name, _) in FORMATS {
        let golden = fs::read_to_string(golden_dir().join(format!("{name}.golden"))).unwrap();
        assert!(
            !golden.contains("/Users/"),
            "{name} golden has a local path"
        );
        assert!(!golden.contains("/home/"), "{name} golden has a local path");
        assert!(
            !golden.contains(env!("CARGO_PKG_VERSION")),
            "{name} golden embeds the tool version"
        );
    }
}

#[test]
fn gitlab_sast_report_has_widget_fields_and_no_cve() {
    let out = temp_dir("gitlab");
    let result = scan_all(&out, &[]);
    assert_eq!(result.status.code(), Some(1));
    let report: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(out.join("gl-sast-report.json")).unwrap())
            .unwrap();
    assert_eq!(report["version"], "15.2.1");
    assert_eq!(report["scan"]["type"], "sast");
    assert_eq!(report["scan"]["status"], "success");
    assert_eq!(report["scan"]["start_time"], "2026-01-01T00:00:00");
    for key in ["analyzer", "scanner"] {
        for field in ["id", "name", "version", "vendor"] {
            assert!(!report["scan"][key][field].is_null(), "scan.{key}.{field}");
        }
    }
    let vulns = report["vulnerabilities"].as_array().unwrap();
    assert!(!vulns.is_empty());
    let mut ids = std::collections::HashSet::new();
    let mut severities = std::collections::HashSet::new();
    for vuln in vulns {
        assert!(ids.insert(vuln["id"].as_str().unwrap().to_string()));
        let severity = vuln["severity"].as_str().unwrap();
        assert!(["Low", "Medium", "High", "Critical"].contains(&severity));
        severities.insert(severity.to_string());
        let file = vuln["location"]["file"].as_str().unwrap();
        assert!(
            !file.starts_with('/'),
            "location.file must be relative: {file}"
        );
        assert!(vuln["location"]["start_line"].as_u64().unwrap() >= 1);
        let identifiers = vuln["identifiers"].as_array().unwrap();
        assert!(!identifiers.is_empty());
        for identifier in identifiers {
            assert_eq!(identifier["type"], "rustmaninoff_rule");
        }
    }
    assert!(severities.contains("Critical"));
    assert!(severities.contains("Low"));
    let _ = fs::remove_dir_all(&out);
}

#[test]
fn markdown_groups_failed_checks_by_file() {
    let out = temp_dir("markdown");
    let result = scan_all(&out, &[]);
    assert_eq!(result.status.code(), Some(1));
    let md = fs::read_to_string(out.join("report.md")).unwrap();
    let headings: Vec<&str> = md.lines().filter(|line| line.starts_with("### ")).collect();
    assert_eq!(
        headings,
        vec![
            "### `Dockerfile`",
            "### `ebs.tf`",
            "### `legacy.tf`",
            "### `pod.yaml`"
        ]
    );
    assert!(md.contains("Container should not be privileged"));
    assert!(!md.contains("PASSED"));
    let _ = fs::remove_dir_all(&out);
}

#[test]
fn config_output_accepts_markdown_and_gitlab_sast() {
    let dir = temp_dir("config");
    for entry in fs::read_dir(repo_root().join("testdata/outputs")).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_file() {
            fs::copy(entry.path(), dir.join(entry.file_name())).unwrap();
        }
    }
    fs::write(
        dir.join(".rustmaninoff.yaml"),
        "output: [markdown, gitlab-sast]\nfail_on: LOW\n",
    )
    .unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_rustmaninoff"))
        .current_dir(&dir)
        .args(["scan", "."])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1));
    let stdout = String::from_utf8(result.stdout).unwrap();
    assert!(stdout.contains("# Rustmaninoff"));
    assert!(stdout.contains("## Failed checks"));
    assert!(stdout.contains("\"type\": \"sast\""));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn unknown_output_is_a_usage_error() {
    let result = Command::new(env!("CARGO_BIN_EXE_rustmaninoff"))
        .current_dir(repo_root())
        .args(["scan", "testdata/outputs", "--output", "pdf"])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(2));
}
