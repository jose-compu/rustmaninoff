use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use rustmaninoff_engine::Status;
use rustmaninoff_ir::Framework;
use rustmaninoff_parser_k8s::helm::{render_chart, HelmOptions};
use rustmaninoff_report::{render_json, render_sarif, SarifOptions};

use crate::{scan, ScanRequest};

fn fixture(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("testdata/helm")
        .join(rel)
}

fn helm_request(path: PathBuf, frameworks: Vec<Framework>) -> ScanRequest {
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

#[test]
fn helm_chart_matches_rendered_manifests_and_skips_ckv_k8s_21() {
    let chart_dir = fixture("sample-chart");
    let rendered_file = fixture("rendered/deployment.yaml");

    // Default scan auto-detects Chart.yaml and renders with Helm 3.
    let chart_result = scan(&helm_request(
        chart_dir.clone(),
        vec![
            Framework::Terraform,
            Framework::CloudFormation,
            Framework::Kubernetes,
            Framework::Helm,
            Framework::Docker,
        ],
    ))
    .expect("scan chart");
    assert!(
        chart_result.diagnostics.is_empty(),
        "unexpected diagnostics: {:?}",
        chart_result.diagnostics
    );

    let rendered_result =
        scan(&helm_request(rendered_file, vec![Framework::Kubernetes])).expect("scan rendered");
    assert!(rendered_result.diagnostics.is_empty());

    let chart_failed: BTreeSet<String> = chart_result
        .findings
        .iter()
        .filter(|f| {
            f.status == Status::Failed
                && f.resource_address.as_ref() == "Deployment.sample-chart-web"
        })
        .map(|f| f.check_id.to_string())
        .collect();

    let mut rendered_failed: BTreeSet<String> = rendered_result
        .findings
        .iter()
        .filter(|f| {
            f.status == Status::Failed
                && f.resource_address.as_ref() == "Deployment.sample-chart-web"
        })
        .map(|f| f.check_id.to_string())
        .collect();

    // CKV_K8S_21 fails on the raw rendered manifest (no namespace), but is skipped on Helm output.
    assert!(rendered_failed.remove("CKV_K8S_21"));
    assert!(!chart_failed.contains("CKV_K8S_21"));
    assert!(chart_result.findings.iter().any(|f| {
        f.check_id.as_ref() == "CKV_K8S_21"
            && f.status == Status::Skipped
            && f.resource_address.as_ref() == "Deployment.sample-chart-web"
    }));
    assert!(!chart_failed.is_empty());
    assert_eq!(chart_failed, rendered_failed);

    // values.yaml must never produce findings (#107).
    assert!(
        !chart_result
            .findings
            .iter()
            .any(|f| f.file.contains("values.yaml")
                || f.resource_address.as_ref() == "Deployment.unnamed"),
        "values.yaml leaked into findings"
    );
}

#[test]
fn helm_framework_and_values_override_work() {
    let chart_dir = fixture("sample-chart");
    let mut req = helm_request(chart_dir.clone(), vec![Framework::Helm]);
    let default_res = scan(&req).expect("default helm scan");
    assert!(default_res.findings.iter().any(|f| {
        f.check_id.as_ref() == "CKV_K8S_16"
            && f.status == Status::Failed
            && f.framework.as_ref() == "helm"
    }));

    req.helm_values.push(chart_dir.join("override-values.yaml"));
    let override_res = scan(&req).expect("override helm scan");
    assert!(override_res.diagnostics.is_empty());
    assert!(override_res
        .findings
        .iter()
        .any(|f| { f.check_id.as_ref() == "CKV_K8S_16" && f.status == Status::Passed }));
}

#[test]
fn missing_helm_binary_skips_with_diagnostic() {
    let chart_dir = fixture("sample-chart");
    let output = render_chart(
        &chart_dir,
        &HelmOptions {
            helm_bin: Some(PathBuf::from("nonexistent-helm-binary-xyz")),
            ..HelmOptions::default()
        },
    );
    assert!(output.resources.is_empty());
    assert_eq!(output.diagnostics.len(), 1);
    assert!(
        output.diagnostics[0]
            .message
            .contains("helm binary not found"),
        "got: {}",
        output.diagnostics[0].message
    );
}

#[test]
fn remote_chart_dependencies_are_not_fetched_without_flag() {
    let dir = std::env::temp_dir().join(format!("rustmaninoff-helm-remote-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("templates")).expect("mkdir");
    std::fs::write(
        dir.join("Chart.yaml"),
        "apiVersion: v2\nname: remote-dep-test\nversion: 0.1.0\ndependencies:\n  - name: common\n    version: 1.0.0\n    repository: https://charts.example.invalid\n",
    )
    .expect("write Chart.yaml");
    std::fs::write(
        dir.join("templates/cm.yaml"),
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: demo\n",
    )
    .expect("write cm");

    let output = render_chart(&dir, &HelmOptions::default());
    let _ = std::fs::remove_dir_all(&dir);
    assert!(output.resources.is_empty());
    assert_eq!(output.diagnostics.len(), 1);
    assert!(
        output.diagnostics[0]
            .message
            .contains("--helm-allow-remote"),
        "got: {}",
        output.diagnostics[0].message
    );
}

#[test]
fn values_yaml_is_ignored_even_under_kubernetes_framework() {
    let values = fixture("sample-chart/values.yaml");
    let res = scan(&helm_request(values, vec![Framework::Kubernetes])).expect("scan values.yaml");
    assert!(res.diagnostics.is_empty());
    assert!(
        res.findings.is_empty(),
        "expected zero findings for values.yaml, got {:?}",
        res.findings.len()
    );
}

#[test]
fn helm_test_hooks_are_skipped_by_default_in_json_and_sarif_and_includable() {
    let chart_dir = fixture("sample-chart");
    let mut req = helm_request(chart_dir, vec![Framework::Helm]);
    let default_res = scan(&req).expect("default scan");

    let test_pod_findings: Vec<_> = default_res
        .findings
        .iter()
        .filter(|f| f.resource_address.as_ref() == "Pod.sample-chart-test-connection")
        .collect();
    assert!(!test_pod_findings.is_empty());
    assert!(
        test_pod_findings
            .iter()
            .all(|f| f.status == Status::Skipped),
        "helm test hook Pod should have zero FAILED results by default"
    );
    assert!(test_pod_findings
        .iter()
        .all(|f| f.skip_reason.as_deref() == Some("helm test hook")));

    let json = render_json(&default_res.findings, &default_res.diagnostics);
    assert!(json.contains("\"skip_reason\": \"helm test hook\""));

    let sarif = render_sarif(
        &default_res.findings,
        &SarifOptions {
            scan_root: Some(&req.path),
            show_suppressed: false,
        },
    );
    assert!(sarif.contains("\"suppressions\""));
    assert!(sarif.contains("\"justification\": \"helm test hook\""));

    // With --include-helm-tests, workload checks run and fail on the test hook Pod.
    req.include_helm_tests = true;
    let included_res = scan(&req).expect("included scan");
    assert!(included_res.findings.iter().any(|f| {
        f.resource_address.as_ref() == "Pod.sample-chart-test-connection"
            && f.status == Status::Failed
    }));
}

#[test]
fn standalone_helm_test_hook_pod_skipped_under_kubernetes_framework() {
    let dir = std::env::temp_dir().join(format!("rustmaninoff-helm-hook-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let tests_dir = dir.join("templates/tests");
    std::fs::create_dir_all(&tests_dir).expect("mkdir");
    std::fs::write(
        tests_dir.join("test-pod.yaml"),
        r#"apiVersion: v1
kind: Pod
metadata:
  name: probe-test
  annotations:
    helm.sh/hook: test-success
spec:
  containers:
    - name: probe
      image: busybox:1.36
"#,
    )
    .expect("write test-pod");

    let res = scan(&helm_request(dir.clone(), vec![Framework::Kubernetes])).expect("scan hook");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(!res.findings.is_empty());
    assert!(res.findings.iter().all(|f| f.status == Status::Skipped));
    assert!(res
        .findings
        .iter()
        .all(|f| f.skip_reason.as_deref() == Some("helm test hook")));
}
