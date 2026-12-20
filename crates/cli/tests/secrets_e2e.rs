//! Narrow secret patterns in IaC files (issue #7).

use std::fs;
use std::path::{Path, PathBuf};

use assert_cmd::cargo::cargo_bin_cmd;

fn fixture_source() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/secrets")
}

/// Slack and Stripe placeholder tokens are assembled at runtime and appended to a
/// temporary copy of the fixture, so the repository does not store strings that
/// match provider token formats.
fn slack_placeholder() -> String {
    ["xox", "b", "-123456789012", "-NOTREALNOTREALNOTREAL"].concat()
}

fn stripe_placeholder() -> String {
    ["sk", "_live", "_NOTREALNOTREALNOTREAL1234"].concat()
}

fn planted_tokens() -> Vec<String> {
    let mut v: Vec<String> = PLANTED.iter().map(|s| s.to_string()).collect();
    v.push(slack_placeholder());
    v.push(stripe_placeholder());
    v
}

fn copy_dir(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let target = dst.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), &target).unwrap();
        }
    }
}

static FIXTURE: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

fn fixture() -> PathBuf {
    FIXTURE
        .get_or_init(|| {
            let dir = temp_dir("fixture");
            copy_dir(&fixture_source(), &dir);
            let main = dir.join("main.tf");
            let mut text = fs::read_to_string(&main).unwrap();
            text.push_str(&format!(
                "\nlocals {{\n  slack_token = \"{}\"\n  stripe_key  = \"{}\"\n}}\n",
                slack_placeholder(),
                stripe_placeholder()
            ));
            fs::write(&main, text).unwrap();
            dir
        })
        .clone()
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "rustmaninoff-secrets-{tag}-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Raw planted values that must never appear in any output.
const PLANTED: &[&str] = &[
    "AKIAQQQQWWWWEEEERRRR",
    "AKIAZZZZXXXXCCCCVVVV",
    "wJalrXUtnFEMIK7MDENGbPxRfiCYNOTREALKEY1234",
    "ghp_NOTREALNOTREALNOTREALNOTREALNOTREA12",
    "glpat-NOTREALNOTREALNOTREAL",
    "N0tRealDbPassw0rd",
    "NOTREALSIGNATURENOTREAL",
    "TfvarsN0tRealPass",
    "K8sN0tRealPassw0rd",
    "CfnN0tRealPassw0rd",
    "NOTREALKEYMATERIALNOTREALKEYMATERIAL",
];

fn assert_redacted(label: &str, text: &str) {
    for secret in planted_tokens() {
        assert!(
            !text.contains(secret.as_str()),
            "{label} leaked planted secret"
        );
    }
}

fn run(args: &[&str]) -> (i32, String) {
    let mut cmd = cargo_bin_cmd!("rustmaninoff");
    cmd.arg("scan").arg(fixture());
    for arg in args {
        cmd.arg(arg);
    }
    let out = cmd.output().unwrap();
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.code().unwrap_or(-1), text)
}

#[test]
fn default_scan_does_not_report_secrets() {
    let (_, text) = run(&["--compact", "--show-passed"]);
    assert!(!text.contains("RMN_SECRET"), "{text}");
}

#[test]
fn framework_secrets_reports_planted_keys_redacted() {
    let (code, text) = run(&["--framework", "secrets", "--compact"]);
    assert_eq!(code, 1, "{text}");
    for id in 1..=9 {
        let id = format!("RMN_SECRET_{id} ");
        assert!(text.contains(&id), "missing {id} in {text}");
    }
    for file in [
        "main.tf",
        "prod.tfvars",
        "deploy.yaml",
        "stack.yaml",
        "Dockerfile",
    ] {
        assert!(text.contains(file), "missing {file} in {text}");
    }
    assert!(text.contains("secret:AKIA****"), "{text}");
    assert_redacted("cli", &text);
}

#[test]
fn secrets_flag_adds_secret_findings_to_default_scan() {
    let (_, text) = run(&["--secrets", "--compact"]);
    assert!(text.contains("RMN_SECRET_1"), "{text}");
    assert!(text.contains("CKV_"), "{text}");
    assert_redacted("cli --secrets", &text);
}

#[test]
fn commented_secrets_are_ignored() {
    let (_, text) = run(&["--framework", "secrets", "--compact"]);
    // main.tf line 5, deploy.yaml and Dockerfile comments hold AKIAQQQQWWWWEEEERRRR.
    assert!(!text.contains("main.tf:5 "), "{text}");
    assert!(!text.contains("deploy.yaml:6 "), "{text}");
    assert!(!text.contains("Dockerfile:2 "), "{text}");
}

#[test]
fn inline_skip_marks_secret_finding_skipped() {
    let (_, text) = run(&["--framework", "secrets"]);
    assert!(
        text.lines().any(|line| line.contains("main.tf:22")),
        "{text}"
    );
    let lines: Vec<&str> = text.lines().collect();
    let at = lines.iter().position(|l| l.contains("main.tf:22")).unwrap();
    assert!(lines[at - 1].contains("SKIPPED"), "{text}");
    assert!(lines[at - 2].contains("RMN_SECRET_1"), "{text}");
}

#[test]
fn allowlisted_paths_are_skipped() {
    let (_, text) = run(&[
        "--framework",
        "secrets",
        "--compact",
        "--secrets-allowlist",
        "examples/**",
    ]);
    assert!(!text.contains("examples/demo.tf"), "{text}");
    let (_, text) = run(&[
        "--framework",
        "secrets",
        "--compact",
        "--secrets-allowlist",
        "examples",
    ]);
    assert!(!text.contains("examples/demo.tf"), "{text}");
}

#[test]
fn every_output_format_is_redacted() {
    let dir = temp_dir("formats");
    let json = dir.join("out.json");
    let sarif = dir.join("out.sarif");
    let junit = dir.join("out.junit");
    let summary = dir.join("summary.md");
    let mut cmd = cargo_bin_cmd!("rustmaninoff");
    let out = cmd
        .arg("scan")
        .arg(fixture())
        .args(["--framework", "secrets"])
        .args(["--output", "cli,json,sarif,junit"])
        .arg("--json-file")
        .arg(&json)
        .arg("--sarif-file")
        .arg(&sarif)
        .arg("--junit-file")
        .arg(&junit)
        .arg("--github-summary")
        .arg(&summary)
        .arg("--annotations")
        .arg("--annotation-limit")
        .arg("50")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("::error"), "{stdout}");
    assert!(stdout.contains("RMN_SECRET_"), "{stdout}");
    assert_redacted("cli+annotations", &stdout);
    assert_redacted("stderr", &String::from_utf8_lossy(&out.stderr));
    for path in [&json, &sarif, &junit, &summary] {
        let text = fs::read_to_string(path).unwrap();
        assert!(
            text.contains("RMN_SECRET_"),
            "{} has no secret findings",
            path.display()
        );
        assert_redacted(&path.display().to_string(), &text);
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn config_file_can_enable_secrets_and_allowlist_paths() {
    let dir = temp_dir("config");
    let config = dir.join("config.yaml");
    fs::write(&config, "secrets: true\nsecrets_allowlist: [examples]\n").unwrap();
    let mut cmd = cargo_bin_cmd!("rustmaninoff");
    let out = cmd
        .arg("scan")
        .arg(fixture())
        .arg("--config")
        .arg(&config)
        .arg("--compact")
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("RMN_SECRET_1"), "{text}");
    assert!(!text.contains("examples/demo.tf"), "{text}");
    assert_redacted("config", &text);
    let _ = fs::remove_dir_all(&dir);
}
