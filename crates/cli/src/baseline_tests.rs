//! End-to-end regression tests for YAML baselines and suppressions (#58).

use std::fs;
use std::path::{Path, PathBuf};

use clap::Parser;
use rustmaninoff_engine::{parse_baseline, Status};
use rustmaninoff_report::{render_json, render_sarif, render_text, RenderOptions, SarifOptions};

use crate::{execute, request_from_args, scan, Cli, Command};

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/baseline/brownfield")
}

fn secrets_fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/secrets")
}

fn temp_path(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "rustmaninoff-baseline-test-{}-{name}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn brownfield_fixture_fails_without_baseline_and_passes_with_baseline() {
    let dir = fixture_dir();
    let tmp = temp_path("brownfield");
    let baseline_path = tmp.join("baseline.yaml");

    // 1. Without baseline (override config by pointing to empty config), fixture fails with exit 1.
    let empty_cfg = tmp.join("empty.yaml");
    fs::write(&empty_cfg, "{}\n").unwrap();
    let cli_no_baseline = Cli::try_parse_from([
        "rustmaninoff",
        "scan",
        dir.to_str().unwrap(),
        "--config",
        empty_cfg.to_str().unwrap(),
    ])
    .unwrap();
    let Command::Scan(scan_args) = cli_no_baseline.command else {
        unreachable!();
    };
    let req_no_baseline = request_from_args(scan_args).unwrap();
    let res_no_baseline = scan(&req_no_baseline).unwrap();
    assert_eq!(res_no_baseline.exit_code, 1);
    assert!(
        res_no_baseline
            .findings
            .iter()
            .any(|f| f.status == Status::Failed && f.check_id.as_ref() == "CKV_AWS_3"),
        "expected CKV_AWS_3 failure on unencrypted aws_ebs_volume.legacy"
    );

    // 2. Create baseline via `rustmaninoff baseline create`.
    let cli_create = Cli::try_parse_from([
        "rustmaninoff",
        "baseline",
        "create",
        dir.to_str().unwrap(),
        "-o",
        baseline_path.to_str().unwrap(),
    ])
    .unwrap();
    assert_eq!(execute(cli_create).unwrap(), 0);
    let baseline_yaml = fs::read_to_string(&baseline_path).unwrap();
    let parsed = parse_baseline(&baseline_yaml).unwrap();
    assert_eq!(parsed.version, 1);
    assert!(!parsed.entries.is_empty());

    // Unique resource (`aws_ebs_volume.legacy`) omits `file`.
    let ebs_entry = parsed
        .entries
        .iter()
        .find(|e| e.check_id == "CKV_AWS_3" && e.resource == "aws_ebs_volume.legacy")
        .expect("CKV_AWS_3 entry");
    assert_eq!(ebs_entry.file, None);

    // Duplicate resource address across main.tf and env/prod/main.tf records `file`.
    let shared_files: Vec<Option<&str>> = parsed
        .entries
        .iter()
        .filter(|e| e.resource == "aws_s3_bucket.shared")
        .map(|e| e.file.as_deref())
        .collect();
    assert!(
        shared_files.contains(&Some("main.tf")) && shared_files.contains(&Some("env/prod/main.tf")),
        "expected file disambiguation for duplicate aws_s3_bucket.shared, got {shared_files:?}"
    );

    // 3. Scanning with `--baseline PATH` suppresses all recorded failures and returns exit 0.
    let cli_with_baseline = Cli::try_parse_from([
        "rustmaninoff",
        "scan",
        dir.to_str().unwrap(),
        "--config",
        empty_cfg.to_str().unwrap(),
        "--baseline",
        baseline_path.to_str().unwrap(),
    ])
    .unwrap();
    let Command::Scan(scan_args) = cli_with_baseline.command else {
        unreachable!();
    };
    let req_with = request_from_args(scan_args).unwrap();
    let res_with = scan(&req_with).unwrap();
    assert_eq!(res_with.exit_code, 0);
    assert_eq!(
        res_with
            .findings
            .iter()
            .filter(|f| f.status == Status::Failed)
            .count(),
        0
    );
    assert!(res_with
        .findings
        .iter()
        .any(|f| f.status == Status::Suppressed));

    // Default CLI text omits suppressed failure blocks; --show-suppressed prints them.
    let default_text = render_text(
        &res_with.findings,
        &res_with.diagnostics,
        &RenderOptions {
            show_passed: false,
            show_unknown: false,
            show_suppressed: false,
            compact: false,
        },
    );
    assert!(default_text.contains("Failed checks: 0"));
    assert!(default_text.contains("Suppressed checks:"));
    assert!(!default_text.contains("SUPPRESSED for resource:"));

    let shown_text = render_text(
        &res_with.findings,
        &res_with.diagnostics,
        &RenderOptions {
            show_passed: false,
            show_unknown: false,
            show_suppressed: true,
            compact: false,
        },
    );
    assert!(shown_text.contains("SUPPRESSED for resource: aws_ebs_volume.legacy"));

    // Default SARIF omits suppressed findings; --show-suppressed includes them with external suppression.
    let default_sarif: serde_json::Value = serde_json::from_str(&render_sarif(
        &res_with.findings,
        &SarifOptions {
            scan_root: Some(&req_with.path),
            show_suppressed: false,
        },
    ))
    .unwrap();
    assert_eq!(
        default_sarif["runs"][0]["results"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    let shown_sarif: serde_json::Value = serde_json::from_str(&render_sarif(
        &res_with.findings,
        &SarifOptions {
            scan_root: Some(&req_with.path),
            show_suppressed: true,
        },
    ))
    .unwrap();
    let sarif_results = shown_sarif["runs"][0]["results"].as_array().unwrap();
    assert!(!sarif_results.is_empty());
    assert!(sarif_results
        .iter()
        .all(|r| { r["suppressions"][0]["kind"].as_str() == Some("external") }));

    // JSON summary reports failed: 0 and suppressed > 0.
    let json_val: serde_json::Value =
        serde_json::from_str(&render_json(&res_with.findings, &res_with.diagnostics)).unwrap();
    assert_eq!(json_val["summary"]["failed"].as_u64(), Some(0));
    assert!(json_val["summary"]["suppressed"].as_u64().unwrap_or(0) > 0);

    // 4. Removing one entry from the baseline re-surfaces that finding and returns exit 1.
    let mut trimmed = parsed;
    trimmed
        .entries
        .retain(|e| !(e.check_id == "CKV_AWS_3" && e.resource == "aws_ebs_volume.legacy"));
    let trimmed_path = tmp.join("trimmed.yaml");
    fs::write(
        &trimmed_path,
        rustmaninoff_engine::format_baseline(&trimmed).unwrap(),
    )
    .unwrap();

    let cli_trimmed = Cli::try_parse_from([
        "rustmaninoff",
        "scan",
        dir.to_str().unwrap(),
        "--config",
        empty_cfg.to_str().unwrap(),
        "--baseline",
        trimmed_path.to_str().unwrap(),
    ])
    .unwrap();
    let Command::Scan(scan_args) = cli_trimmed.command else {
        unreachable!();
    };
    let req_trimmed = request_from_args(scan_args).unwrap();
    let res_trimmed = scan(&req_trimmed).unwrap();
    assert_eq!(res_trimmed.exit_code, 1);
    let resurfaced: Vec<&str> = res_trimmed
        .findings
        .iter()
        .filter(|f| f.status == Status::Failed)
        .map(|f| f.check_id.as_ref())
        .collect();
    assert_eq!(resurfaced, vec!["CKV_AWS_3"]);

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn config_baseline_key_and_scan_create_baseline_flag() {
    let dir = fixture_dir();
    let tmp = temp_path("config-key");
    let out_path = tmp.join("from-scan.yaml");

    // `--create-baseline PATH` on `scan` writes baseline and exits 0.
    let cli_create = Cli::try_parse_from([
        "rustmaninoff",
        "scan",
        dir.to_str().unwrap(),
        "--create-baseline",
        out_path.to_str().unwrap(),
    ])
    .unwrap();
    assert_eq!(execute(cli_create).unwrap(), 0);
    assert!(out_path.is_file());

    // Checked-in `.rustmaninoff.yaml` points to `.rustmaninoff-baseline.yaml` and yields exit 0.
    let cli_default = Cli::try_parse_from(["rustmaninoff", "scan", dir.to_str().unwrap()]).unwrap();
    let Command::Scan(scan_args) = cli_default.command else {
        unreachable!();
    };
    let req = request_from_args(scan_args).unwrap();
    let res = scan(&req).unwrap();
    assert_eq!(
        res.exit_code, 0,
        "checked-in brownfield fixture with .rustmaninoff.yaml baseline should exit 0"
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn baseline_suppresses_opt_in_secret_findings_without_leaking_raw_secrets() {
    let dir = secrets_fixture_dir();
    let tmp = temp_path("secrets");
    let baseline_path = tmp.join("secrets-baseline.yaml");

    let cli_create = Cli::try_parse_from([
        "rustmaninoff",
        "scan",
        dir.to_str().unwrap(),
        "--framework",
        "secrets",
        "--create-baseline",
        baseline_path.to_str().unwrap(),
    ])
    .unwrap();
    assert_eq!(execute(cli_create).unwrap(), 0);

    let yaml = fs::read_to_string(&baseline_path).unwrap();
    assert!(yaml.contains("RMN_SECRET_1"));
    assert!(
        !yaml.contains("AKIAQQQQWWWWEEEERRRR"),
        "baseline file must never store raw secret values"
    );
    assert!(
        !yaml.contains("ghp_NOTREALNOTREALNOTREALNOTREALNOTREA12"),
        "baseline file must never store raw GitHub tokens"
    );

    let cli_scan = Cli::try_parse_from([
        "rustmaninoff",
        "scan",
        dir.to_str().unwrap(),
        "--framework",
        "secrets",
        "--baseline",
        baseline_path.to_str().unwrap(),
    ])
    .unwrap();
    let Command::Scan(scan_args) = cli_scan.command else {
        unreachable!();
    };
    let req = request_from_args(scan_args).unwrap();
    let res = scan(&req).unwrap();
    assert_eq!(res.exit_code, 0);
    assert!(res
        .findings
        .iter()
        .any(|f| f.status == Status::Suppressed && f.check_id.as_ref() == "RMN_SECRET_1"));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn config_file_supports_remaining_cli_keys_and_cli_overrides() {
    let tmp = std::env::temp_dir().join(format!("rustmaninoff_cfg_keys_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    fs::write(tmp.join("vars.tfvars"), "encrypted = true\n").unwrap();
    fs::write(
        tmp.join("main.tf"),
        r#"
variable "encrypted" {
  type    = bool
  default = false
}

resource "aws_ebs_volume" "data" {
  availability_zone = "us-east-1a"
  encrypted         = var.encrypted
}
"#,
    )
    .unwrap();
    fs::write(
        tmp.join(".rustmaninoff.yaml"),
        r#"
checks:
  - CKV_AWS_3
  - CKV_AWS_189
soft_fail: true
output:
  - cli
  - json
var_files:
  - vars.tfvars
show_passed: true
"#,
    )
    .unwrap();

    let cli = Cli::try_parse_from(["rustmaninoff", "scan", tmp.to_str().unwrap()]).unwrap();
    let Command::Scan(args) = cli.command else {
        unreachable!();
    };
    let req = request_from_args(args).unwrap();
    assert_eq!(req.checks, vec!["CKV_AWS_3", "CKV_AWS_189"]);
    assert!(req.soft_fail);
    assert_eq!(req.outputs, vec!["cli", "json"]);
    assert!(req.show_passed);
    assert_eq!(req.var_files, vec![tmp.join("vars.tfvars")]);

    let res = scan(&req).unwrap();
    // var_files made CKV_AWS_3 pass, soft_fail keeps exit_code 0 even though CKV_AWS_189 fails.
    assert_eq!(res.exit_code, 0);
    assert!(res
        .findings
        .iter()
        .any(|f| f.check_id.as_ref() == "CKV_AWS_3" && f.status == Status::Passed));
    assert!(res
        .findings
        .iter()
        .any(|f| f.check_id.as_ref() == "CKV_AWS_189" && f.status == Status::Failed));

    // CLI --check and --output override config values.
    let cli_override = Cli::try_parse_from([
        "rustmaninoff",
        "scan",
        tmp.to_str().unwrap(),
        "--check",
        "CKV_AWS_3",
        "--output",
        "sarif",
    ])
    .unwrap();
    let Command::Scan(override_args) = cli_override.command else {
        unreachable!();
    };
    let override_req = request_from_args(override_args).unwrap();
    assert_eq!(override_req.checks, vec!["CKV_AWS_3"]);
    assert_eq!(override_req.outputs, vec!["sarif"]);

    let _ = fs::remove_dir_all(&tmp);
}
