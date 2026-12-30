use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use rustmaninoff_engine::Status;
use rustmaninoff_ir::Framework;
use rustmaninoff_parser_k8s::kustomize::{build_overlay, KustomizeOptions};

use crate::{scan, ScanRequest};

fn fixture(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("testdata/kustomize")
        .join(rel)
}

fn kustomize_request(path: PathBuf, frameworks: Vec<Framework>) -> ScanRequest {
    ScanRequest {
        path,
        frameworks,
        checks: Vec::new(),
        skip_checks: Vec::new(),
        fail_on: rustmaninoff_engine::Severity::High,
        external_dirs: Vec::new(),
        var_files: Vec::new(),
        show_unknown: false,
        show_passed: false,
        compact: false,
        soft_fail: false,
        outputs: vec!["cli".into()],
        json_file: None,
        sarif_file: None,
        junit_file: None,
        markdown_file: None,
        gitlab_sast_file: None,
        excluded: Vec::new(),
        plan_scope: rustmaninoff_parser_terraform::PlanScope::Changes,
        helm_values: Vec::new(),
        include_helm_tests: false,
        helm_allow_remote: false,
        kustomize_allow_remote: false,
        secrets: false,
        secrets_only: false,
        baseline: None,
        show_suppressed: false,
        secrets_allowlist: Vec::new(),
    }
}

fn failed_ids(result: &crate::ScanResult, address: &str) -> BTreeSet<String> {
    result
        .findings
        .iter()
        .filter(|f| f.status == Status::Failed && f.resource_address.as_ref() == address)
        .map(|f| f.check_id.to_string())
        .collect()
}

#[test]
fn local_overlay_fails_same_ids_as_built_yaml() {
    let overlay = fixture("app/overlays/prod");
    let built = fixture("built/prod.yaml");

    // Default scan auto-detects kustomization.yaml files and builds the overlay.
    let overlay_result = scan(&kustomize_request(
        overlay.clone(),
        vec![
            Framework::Terraform,
            Framework::CloudFormation,
            Framework::Kubernetes,
            Framework::Helm,
            Framework::Kustomize,
            Framework::Docker,
        ],
    ))
    .expect("scan overlay");
    assert!(
        overlay_result.diagnostics.is_empty(),
        "unexpected diagnostics: {:?}",
        overlay_result.diagnostics
    );

    let built_result =
        scan(&kustomize_request(built, vec![Framework::Kubernetes])).expect("scan built");
    assert!(built_result.diagnostics.is_empty());

    let overlay_failed = failed_ids(&overlay_result, "Deployment.prod-web");
    let built_failed = failed_ids(&built_result, "Deployment.prod-web");
    assert!(!built_failed.is_empty());
    assert_eq!(overlay_failed, built_failed);
    assert!(overlay_result
        .findings
        .iter()
        .any(|f| f.framework.as_ref() == "kustomize"));
    assert!(overlay_result
        .findings
        .iter()
        .all(|f| f.file.ends_with("overlays/prod/kustomization.yaml")));
}

#[test]
fn overlay_tree_reports_rendered_output_once() {
    let result = scan(&kustomize_request(
        fixture("app"),
        vec![Framework::Kubernetes, Framework::Kustomize],
    ))
    .expect("scan app");
    assert!(result.diagnostics.is_empty(), "{:?}", result.diagnostics);
    // The base is referenced by the overlay, so it is built through the overlay only.
    assert!(!result
        .findings
        .iter()
        .any(|f| f.resource_address.as_ref() == "Deployment.web"));
    let rendered: BTreeSet<&str> = result
        .findings
        .iter()
        .map(|f| f.resource_address.as_ref())
        .collect();
    assert_eq!(rendered, BTreeSet::from(["Deployment.prod-web"]));
}

#[test]
fn kustomize_framework_only_builds_overlay() {
    let result = scan(&kustomize_request(
        fixture("app/overlays/prod"),
        vec![Framework::Kustomize],
    ))
    .expect("scan kustomize only");
    assert!(result.diagnostics.is_empty(), "{:?}", result.diagnostics);
    assert!(!failed_ids(&result, "Deployment.prod-web").is_empty());
}

#[test]
fn remote_base_is_blocked_by_default_with_diagnostic() {
    let output = build_overlay(&fixture("remote"), &KustomizeOptions::default());
    assert!(output.output.resources.is_empty());
    assert_eq!(output.output.diagnostics.len(), 1);
    let message = &output.output.diagnostics[0].message;
    assert!(
        message.contains("--kustomize-allow-remote"),
        "got: {message}"
    );
    assert!(
        message.contains("https://github.com/example/remote-base"),
        "got: {message}"
    );

    let result = scan(&kustomize_request(
        fixture("remote"),
        vec![Framework::Kustomize],
    ))
    .expect("scan remote");
    assert_eq!(result.diagnostics.len(), 1);
}

#[test]
fn nested_remote_base_is_blocked_by_default() {
    let dir = std::env::temp_dir().join(format!(
        "rustmaninoff-kustomize-nested-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("base")).expect("mkdir base");
    std::fs::create_dir_all(dir.join("overlay")).expect("mkdir overlay");
    std::fs::write(
        dir.join("base/kustomization.yaml"),
        "resources:\n  - git::https://example.invalid/repo.git\n",
    )
    .expect("write base");
    std::fs::write(
        dir.join("overlay/kustomization.yaml"),
        "resources:\n  - ../base\n",
    )
    .expect("write overlay");
    let output = build_overlay(&dir.join("overlay"), &KustomizeOptions::default());
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(output.output.diagnostics.len(), 1);
    assert!(output.output.diagnostics[0]
        .message
        .contains("--kustomize-allow-remote"));
}

#[test]
fn missing_kustomize_binary_skips_with_diagnostic() {
    let output = build_overlay(
        &fixture("app/overlays/prod"),
        &KustomizeOptions {
            kustomize_bin: Some(PathBuf::from("nonexistent-kustomize-binary-xyz")),
            ..KustomizeOptions::default()
        },
    );
    assert!(output.output.resources.is_empty());
    assert!(output.inputs.is_empty());
    assert_eq!(output.output.diagnostics.len(), 1);
    assert!(
        output.output.diagnostics[0]
            .message
            .contains("kustomize binary not found"),
        "got: {}",
        output.output.diagnostics[0].message
    );
}
