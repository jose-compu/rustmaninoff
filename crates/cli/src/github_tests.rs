use std::fs;
use std::path::PathBuf;

use clap::Parser;

use crate::{execute, Cli};

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "rustmaninoff-gh-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn github_summary_written_even_when_scan_fails() {
    let dir = temp_dir("fail");
    let tf = dir.join("main.tf");
    fs::write(
        &tf,
        r#"resource "aws_s3_bucket" "bad" {
  bucket = "example-public-bucket"
  acl    = "public-read"
}
"#,
    )
    .expect("write tf");
    let summary_path = dir.join("summary.md");
    let sarif_path = dir.join("out.sarif");

    let cli = Cli::parse_from([
        "rustmaninoff",
        "scan",
        dir.to_str().unwrap(),
        "--fail-on",
        "HIGH",
        "--output",
        "sarif",
        "--sarif-file",
        sarif_path.to_str().unwrap(),
        "--github-summary",
        summary_path.to_str().unwrap(),
        "--summary-sarif",
        "rustmaninoff.sarif",
        "--annotations",
        "--annotation-limit",
        "5",
    ]);

    let code = execute(cli).expect("execute");
    assert_eq!(code, 1, "expected scan failure exit code");

    let summary = fs::read_to_string(&summary_path).expect("summary written");
    assert!(summary.contains("## Rustmaninoff "));
    assert!(summary.contains("Scanned 1 file"));
    assert!(summary.contains("| Severity | Findings |"));
    assert!(summary.contains("Fail threshold: HIGH."));
    assert!(summary.contains("SARIF report: `rustmaninoff.sarif`"));

    let sarif = fs::read_to_string(&sarif_path).expect("sarif written");
    assert!(sarif.contains("rustmaninoffFingerprint/v1"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn github_summary_clean_scan_reports_no_findings() {
    let dir = temp_dir("clean");
    let tf = dir.join("empty.tf");
    fs::write(&tf, "# clean file\n").expect("write tf");
    let summary_path = dir.join("summary.md");

    let cli = Cli::parse_from([
        "rustmaninoff",
        "scan",
        dir.to_str().unwrap(),
        "--output",
        "json",
        "--json-file",
        dir.join("out.json").to_str().unwrap(),
        "--github-summary",
        summary_path.to_str().unwrap(),
    ]);

    let code = execute(cli).expect("execute");
    assert_eq!(code, 0);

    let summary = fs::read_to_string(&summary_path).expect("summary written");
    assert!(summary.contains("Scanned 1 file."));
    assert!(summary.contains("No findings."));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn annotation_limit_rejects_above_max() {
    let dir = temp_dir("limit");
    let cli = Cli::parse_from([
        "rustmaninoff",
        "scan",
        dir.to_str().unwrap(),
        "--annotations",
        "--annotation-limit",
        "1001",
    ]);
    let err = execute(cli).expect_err("should reject > 1000");
    assert!(err.to_string().contains("--annotation-limit"));
    let _ = fs::remove_dir_all(&dir);
}
