use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use rustmaninoff_engine::{Severity, Status};
use rustmaninoff_ir::Framework;
use rustmaninoff_report::{
    render_json, render_junit, render_sarif, render_text, RenderOptions, SarifOptions,
};

use crate::{builtin_policies, scan, ScanRequest};

#[test]
fn builtin_pack_covers_at_least_160_policies_with_fixtures() {
    let policies = builtin_policies().expect("embedded policies");
    println!("builtin policies: {}", policies.len());
    assert!(
        policies.len() >= 550,
        "expected at least 550 builtin policies, found {}",
        policies.len()
    );
    for policy in &policies {
        let fixtures = policy
            .fixtures
            .as_ref()
            .unwrap_or_else(|| panic!("{} is missing fixtures", policy.id));
        let related: Vec<_> = policies
            .iter()
            .filter(|item| item.id == policy.id && item.framework == policy.framework)
            .cloned()
            .collect();
        println!(
            "check {} {}",
            policy.framework.map(|item| item.as_str()).unwrap_or("any"),
            policy.id
        );
        assert_fixture(policy, &related, &fixtures.fail, true);
        assert_fixture(policy, &related, &fixtures.pass, false);
    }
}

fn assert_fixture(
    policy: &rustmaninoff_engine::Policy,
    related: &[rustmaninoff_engine::Policy],
    source: &str,
    expect_fail: bool,
) {
    let framework = policy.framework.expect("framework");
    let name = match framework {
        Framework::Terraform => "fixture.tf",
        Framework::TerraformPlan => "fixture.tfplan.json",
        Framework::CloudFormation => "fixture.yaml",
        Framework::Kubernetes | Framework::Helm | Framework::Kustomize => "fixture.yaml",
        Framework::Docker => "Dockerfile",
        Framework::Secrets => "fixture.tf",
    };
    let output = match framework {
        Framework::Terraform => rustmaninoff_parser_terraform::parse_file(Path::new(name), source),
        Framework::TerraformPlan => {
            rustmaninoff_parser_terraform::parse_plan(Path::new(name), source)
        }
        Framework::CloudFormation => rustmaninoff_parser_cfn::parse_file(Path::new(name), source),
        Framework::Kubernetes | Framework::Helm | Framework::Kustomize => {
            rustmaninoff_parser_k8s::parse_file(Path::new(name), source)
        }
        Framework::Docker => rustmaninoff_parser_docker::parse_file(Path::new(name), source),
        Framework::Secrets => rustmaninoff_parser_terraform::parse_file(Path::new(name), source),
    };
    assert!(
        output.diagnostics.is_empty(),
        "{} fixture parse error: {:?} source:\n{source}",
        policy.id,
        output.diagnostics
    );
    assert!(
        !output.resources.is_empty(),
        "{} fixture produced no resources:\n{source}",
        policy.id
    );
    let mut findings = rustmaninoff_engine::evaluate(&output.resources, related);
    findings.extend(rustmaninoff_engine::evaluate_graph(
        &output.resources,
        &output.edges,
        related,
    ));
    let matched: Vec<_> = findings
        .iter()
        .filter(|finding| finding.check_id == policy.id)
        .collect();
    if expect_fail {
        assert!(
            matched
                .iter()
                .any(|finding| finding.status == Status::Failed),
            "{} fail fixture did not fail. statuses={:?}\n{source}",
            policy.id,
            matched
                .iter()
                .map(|finding| finding.status)
                .collect::<Vec<_>>()
        );
    } else {
        assert!(
            matched
                .iter()
                .any(|finding| finding.status == Status::Passed)
                || !output.resources.iter().any(|resource| {
                    policy
                        .resource_types
                        .iter()
                        .any(|resource_type| resource_type == &resource.resource_type)
                }),
            "{} pass fixture produced no passed result. statuses={:?}\n{source}",
            policy.id,
            matched
                .iter()
                .map(|finding| finding.status)
                .collect::<Vec<_>>()
        );
        assert!(
            matched
                .iter()
                .all(|finding| finding.status == Status::Passed),
            "{} pass fixture statuses={:?}\n{source}",
            policy.id,
            matched
                .iter()
                .map(|finding| finding.status)
                .collect::<Vec<_>>()
        );
    }
}

fn k8s_status(check_id: &str, yaml: &str) -> Status {
    let policies = builtin_policies().expect("embedded policies");
    let k8s_policies: Vec<_> = policies
        .iter()
        .filter(|p| p.id.as_ref() == check_id && p.framework == Some(Framework::Kubernetes))
        .cloned()
        .collect();
    assert_eq!(k8s_policies.len(), 1);
    let output = rustmaninoff_parser_k8s::parse_file(Path::new("fixture.yaml"), yaml);
    assert!(output.diagnostics.is_empty());
    let findings = rustmaninoff_engine::evaluate(&output.resources, &k8s_policies);
    findings
        .iter()
        .find(|f| f.check_id.as_ref() == check_id)
        .map(|f| f.status)
        .unwrap_or_else(|| panic!("no {check_id} finding"))
}

#[test]
fn ckv_k8s_34_tiller() {
    let pod = |labels: &str, containers: &str| {
        format!(
            "apiVersion: v1\nkind: Pod\nmetadata:\n  name: app\n  namespace: kube-system\n{labels}spec:\n{containers}"
        )
    };
    let app = "  containers:\n    - name: app\n      image: nginx:1.25\n";
    let tiller =
        "  containers:\n    - name: tiller\n      image: gcr.io/kubernetes-helm/tiller:v2.16.12\n";
    let init_tiller = "  initContainers:\n    - name: init\n      image: ghcr.io/helm/tiller:v2\n  containers:\n    - name: app\n      image: nginx:1.25\n";

    assert_eq!(k8s_status("CKV_K8S_34", &pod("", app)), Status::Passed);
    assert_eq!(k8s_status("CKV_K8S_34", &pod("", tiller)), Status::Failed);
    assert_eq!(
        k8s_status("CKV_K8S_34", &pod("", init_tiller)),
        Status::Failed
    );
    // Checkov's substring test is case-sensitive.
    let upper = "  containers:\n    - name: app\n      image: example/TILLER:1\n";
    assert_eq!(k8s_status("CKV_K8S_34", &pod("", upper)), Status::Passed);
    assert_eq!(
        k8s_status("CKV_K8S_34", &pod("  labels:\n    app: helm\n", app)),
        Status::Failed
    );
    assert_eq!(
        k8s_status("CKV_K8S_34", &pod("  labels:\n    name: tiller\n", app)),
        Status::Failed
    );
    assert_eq!(
        k8s_status(
            "CKV_K8S_34",
            &pod("  labels:\n    app: web\n    name: helm\n", app)
        ),
        Status::Passed
    );

    // Workloads: Checkov reads labels from the pod template, not the workload.
    let deployment = |outer: &str, inner: &str| {
        format!(
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n{outer}spec:\n  template:\n    metadata:\n{inner}    spec:\n      containers:\n        - name: web\n          image: nginx:1.25\n"
        )
    };
    assert_eq!(
        k8s_status(
            "CKV_K8S_34",
            &deployment("", "      labels:\n        app: helm\n")
        ),
        Status::Failed
    );
    assert_eq!(
        k8s_status(
            "CKV_K8S_34",
            &deployment(
                "  labels:\n    app: helm\n",
                "      labels:\n        app: web\n"
            )
        ),
        Status::Passed
    );
    let cronjob = "apiVersion: batch/v1\nkind: CronJob\nmetadata:\n  name: job\nspec:\n  schedule: \"* * * * *\"\n  jobTemplate:\n    spec:\n      template:\n        metadata:\n          labels:\n            name: tiller\n        spec:\n          containers:\n            - name: job\n              image: busybox:1\n";
    assert_eq!(k8s_status("CKV_K8S_34", cronjob), Status::Failed);
}

#[test]
fn ckv_k8s_35_env_from_secret() {
    let pod = |extra: &str| {
        format!(
            "apiVersion: v1\nkind: Pod\nmetadata:\n  name: app\n  namespace: prod\nspec:\n  containers:\n    - name: app\n      image: nginx:1.25\n{extra}"
        )
    };
    assert_eq!(k8s_status("CKV_K8S_35", &pod("")), Status::Passed);
    assert_eq!(
        k8s_status(
            "CKV_K8S_35",
            &pod("      envFrom:\n        - secretRef:\n            name: app-secret\n")
        ),
        Status::Failed
    );
    assert_eq!(
        k8s_status(
            "CKV_K8S_35",
            &pod("      envFrom:\n        - configMapRef:\n            name: app-config\n")
        ),
        Status::Passed
    );
    assert_eq!(
        k8s_status(
            "CKV_K8S_35",
            &pod("      env:\n        - name: TOKEN\n          valueFrom:\n            secretKeyRef:\n              name: db\n              key: password\n")
        ),
        Status::Failed
    );
    // The envFrom secret no longer trips CKV_K8S_34.
    assert_eq!(
        k8s_status(
            "CKV_K8S_34",
            &pod("      envFrom:\n        - secretRef:\n            name: app-secret\n")
        ),
        Status::Passed
    );
}

#[test]
fn ckv_k8s_147_event_qps() {
    let policies = builtin_policies().expect("embedded policies");
    let k8s_policies: Vec<_> = policies
        .iter()
        .filter(|p| p.id.as_ref() == "CKV_K8S_147" && p.framework == Some(Framework::Kubernetes))
        .cloned()
        .collect();
    assert_eq!(k8s_policies.len(), 1);

    let status = |command: &[&str]| {
        let yaml = format!(
            r#"
apiVersion: v1
kind: Pod
metadata:
  name: app
  namespace: kube-system
spec:
  containers:
    - name: app
      image: control:1
      command:
{}
"#,
            command
                .iter()
                .map(|item| format!("        - \"{item}\""))
                .collect::<Vec<_>>()
                .join("\n")
        );
        let output = rustmaninoff_parser_k8s::parse_file(Path::new("fixture.yaml"), &yaml);
        assert!(output.diagnostics.is_empty());
        let findings = rustmaninoff_engine::evaluate(&output.resources, &k8s_policies);
        findings
            .iter()
            .find(|f| f.check_id.as_ref() == "CKV_K8S_147")
            .map(|f| f.status)
            .unwrap_or_else(|| panic!("no CKV_K8S_147 finding"))
    };

    let init_status = |command: &[&str]| {
        let yaml = format!(
            r#"
apiVersion: v1
kind: Pod
metadata:
  name: app
  namespace: kube-system
spec:
  initContainers:
    - name: init
      image: control:1
      command:
{}
  containers:
    - name: app
      image: nginx:1
"#,
            command
                .iter()
                .map(|item| format!("        - \"{item}\""))
                .collect::<Vec<_>>()
                .join("\n")
        );
        let output = rustmaninoff_parser_k8s::parse_file(Path::new("fixture.yaml"), &yaml);
        assert!(output.diagnostics.is_empty());
        let findings = rustmaninoff_engine::evaluate(&output.resources, &k8s_policies);
        findings
            .iter()
            .find(|f| f.check_id.as_ref() == "CKV_K8S_147")
            .map(|f| f.status)
            .unwrap_or_else(|| panic!("no CKV_K8S_147 finding"))
    };

    assert_eq!(status(&["kubelet", "--event-qps=6"]), Status::Failed);
    assert_eq!(status(&["kubelet", "--event-qps=10"]), Status::Failed);
    assert_eq!(status(&["kubelet", "--event-qps=0"]), Status::Passed);
    assert_eq!(status(&["kubelet", "--event-qps=5"]), Status::Passed);
    assert_eq!(status(&["kubelet"]), Status::Passed);
    assert_eq!(status(&["nginx", "--event-qps=100"]), Status::Passed);
    assert_eq!(init_status(&["kubelet", "--event-qps=9"]), Status::Failed);
}

#[test]
fn ckv_aws_27_sse_or_kms() {
    let policies = builtin_policies().expect("embedded policies");
    let tf_policies: Vec<_> = policies
        .iter()
        .filter(|p| p.id.as_ref() == "CKV_AWS_27" && p.framework == Some(Framework::Terraform))
        .cloned()
        .collect();
    let cfn_policies: Vec<_> = policies
        .iter()
        .filter(|p| p.id.as_ref() == "CKV_AWS_27" && p.framework == Some(Framework::CloudFormation))
        .cloned()
        .collect();
    assert!(!tf_policies.is_empty());
    assert!(!cfn_policies.is_empty());

    let tf_source = r#"
resource "aws_sqs_queue" "sse" {
  sqs_managed_sse_enabled = true
}
resource "aws_sqs_queue" "kms" {
  kms_master_key_id = "alias/aws/sqs"
}
resource "aws_sqs_queue" "plain" {
  name = "plain"
}
resource "aws_sqs_queue" "disabled" {
  sqs_managed_sse_enabled = false
}
"#;
    let tf_out = rustmaninoff_parser_terraform::parse_file(Path::new("sqs.tf"), tf_source);
    assert!(tf_out.diagnostics.is_empty());
    let tf_findings = rustmaninoff_engine::evaluate(&tf_out.resources, &tf_policies);

    let status = |findings: &[rustmaninoff_engine::Finding], name: &str| {
        findings
            .iter()
            .find(|f| f.resource_name.as_ref() == name)
            .map(|f| f.status)
            .unwrap_or_else(|| panic!("no finding for {name}"))
    };
    assert_eq!(status(&tf_findings, "sse"), Status::Passed);
    assert_eq!(status(&tf_findings, "kms"), Status::Passed);
    assert_eq!(status(&tf_findings, "plain"), Status::Failed);
    assert_eq!(status(&tf_findings, "disabled"), Status::Failed);

    let cfn_source = r#"
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  Sse:
    Type: AWS::SQS::Queue
    Properties:
      SqsManagedSseEnabled: true
  Kms:
    Type: AWS::SQS::Queue
    Properties:
      KmsMasterKeyId: alias/aws/sqs
  Plain:
    Type: AWS::SQS::Queue
    Properties:
      QueueName: plain
  Disabled:
    Type: AWS::SQS::Queue
    Properties:
      SqsManagedSseEnabled: false
"#;
    let cfn_out = rustmaninoff_parser_cfn::parse_file(Path::new("sqs.yaml"), cfn_source);
    assert!(cfn_out.diagnostics.is_empty());
    let cfn_findings = rustmaninoff_engine::evaluate(&cfn_out.resources, &cfn_policies);
    assert_eq!(status(&cfn_findings, "Sse"), Status::Passed);
    assert_eq!(status(&cfn_findings, "Kms"), Status::Passed);
    assert_eq!(status(&cfn_findings, "Plain"), Status::Failed);
    assert_eq!(status(&cfn_findings, "Disabled"), Status::Failed);
}

#[test]
fn scan_reports_text_json_sarif_and_junit() {
    let dir = std::env::temp_dir().join(format!(
        "rustmaninoff-scan-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("main.tf"),
        r#"
resource "aws_ebs_volume" "bad" {
  availability_zone = "us-east-1a"
  size              = 8
  encrypted         = false
}
"#,
    )
    .unwrap();
    fs::write(
        dir.join("broken.tf"),
        "resource \"aws_ebs_volume\" \"bad\" {\n",
    )
    .unwrap();
    let request = ScanRequest {
        path: dir.clone(),
        frameworks: vec![
            Framework::Terraform,
            Framework::CloudFormation,
            Framework::Kubernetes,
            Framework::Docker,
        ],
        checks: vec!["CKV_AWS_3".into()],
        skip_checks: Vec::new(),
        fail_on: Severity::High,
        external_dirs: Vec::new(),
        var_files: Vec::new(),
        show_unknown: false,
        show_passed: true,
        compact: false,
        soft_fail: false,
        outputs: vec!["cli".into()],
        json_file: None,
        sarif_file: None,
        junit_file: None,
        markdown_file: None,
        gitlab_sast_file: None,
        excluded: vec![".git".into()],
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
    };
    let result = scan(&request).expect("scan");
    assert_eq!(result.exit_code, 1);
    assert!(result
        .diagnostics
        .iter()
        .any(|item| item.file.ends_with("broken.tf")));
    assert!(result.findings.iter().any(
        |finding| finding.check_id.as_ref() == "CKV_AWS_3" && finding.status == Status::Failed
    ));
    let options = RenderOptions {
        show_passed: true,
        show_unknown: false,
        show_suppressed: false,
        compact: false,
    };
    let text = render_text(&result.findings, &result.diagnostics, &options);
    let json = render_json(&result.findings, &result.diagnostics);
    let sarif = render_sarif(&result.findings, &SarifOptions::default());
    let junit = render_junit(&result.findings, &result.diagnostics);
    println!("{text}");
    assert!(text.contains("FAILED"));
    assert!(text.contains("CKV_AWS_3"));
    assert!(json.contains("\"failed_checks\""));
    assert!(sarif.contains("\"version\": \"2.1.0\""));
    assert!(junit.contains("<testsuite"));
    assert!(junit.contains("<failure"));
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn skip_comment_suppresses_a_failure() {
    let source = r#"
# checkov:skip=CKV_AWS_3:development volume
resource "aws_ebs_volume" "bad" {
  encrypted = false
}
"#;
    let output = rustmaninoff_parser_terraform::parse_file(Path::new("skipped.tf"), source);
    let policies = builtin_policies().unwrap();
    let related: Vec<_> = policies
        .into_iter()
        .filter(|policy| {
            policy.id.as_ref() == "CKV_AWS_3" && policy.framework == Some(Framework::Terraform)
        })
        .collect();
    let findings = rustmaninoff_engine::evaluate(&output.resources, &related);
    assert!(
        findings
            .iter()
            .any(|finding| finding.status == Status::Skipped),
        "{findings:?}"
    );
    assert!(findings
        .iter()
        .all(|finding| finding.status != Status::Failed));
}

fn docker_status(check_id: &str, dockerfile: &str) -> Status {
    let policies = builtin_policies().expect("embedded policies");
    let docker_policies: Vec<_> = policies
        .iter()
        .filter(|p| p.id.as_ref() == check_id && p.framework == Some(Framework::Docker))
        .cloned()
        .collect();
    assert_eq!(docker_policies.len(), 1);
    let output = rustmaninoff_parser_docker::parse_file(Path::new("Dockerfile"), dockerfile);
    assert!(output.diagnostics.is_empty());
    let findings = rustmaninoff_engine::evaluate(&output.resources, &docker_policies);
    findings
        .iter()
        .find(|f| f.check_id.as_ref() == check_id)
        .map(|f| f.status)
        .unwrap_or_else(|| panic!("no {check_id} finding"))
}

#[test]
fn ckv2_docker_1_sudo() {
    let df = |run: &str| format!("FROM ubuntu:24.04\n{run}\n");
    assert_eq!(
        docker_status("CKV2_DOCKER_1", &df("RUN apt-get update")),
        Status::Passed
    );
    assert_eq!(
        docker_status("CKV2_DOCKER_1", &df("RUN sudo apt-get update")),
        Status::Failed
    );
    assert_eq!(
        docker_status(
            "CKV2_DOCKER_1",
            &df("RUN apt-get update && sudo make install")
        ),
        Status::Failed
    );
    // A word that merely contains "sudo" is not sudo.
    assert_eq!(
        docker_status("CKV2_DOCKER_1", &df("RUN echo pseudo-sudoku")),
        Status::Passed
    );
    // Any RUN that fails fails the file, whichever position it has.
    assert_eq!(
        docker_status("CKV2_DOCKER_1", &df("RUN echo ok\nRUN sudo id")),
        Status::Failed
    );
    assert_eq!(
        docker_status("CKV2_DOCKER_1", &df("RUN sudo id\nRUN echo ok")),
        Status::Failed
    );
    // No RUN at all passes.
    assert_eq!(
        docker_status("CKV2_DOCKER_1", "FROM alpine:3.20\nUSER app\n"),
        Status::Passed
    );
}

#[test]
fn ckv2_docker_2_curl_insecure() {
    let df = |run: &str| format!("FROM alpine:3.20\n{run}\n");
    assert_eq!(
        docker_status("CKV2_DOCKER_2", &df("RUN curl -fsSL https://x.example/a")),
        Status::Passed
    );
    assert_eq!(
        docker_status("CKV2_DOCKER_2", &df("RUN curl -k https://x.example/a")),
        Status::Failed
    );
    assert_eq!(
        docker_status(
            "CKV2_DOCKER_2",
            &df("RUN curl --insecure https://x.example/a")
        ),
        Status::Failed
    );
    assert_eq!(
        docker_status("CKV2_DOCKER_2", &df("RUN curl -fsSLk https://x.example/a")),
        Status::Failed
    );
    // A long option that merely contains the letter k is not --insecure.
    assert_eq!(
        docker_status(
            "CKV2_DOCKER_2",
            &df("RUN curl --keepalive-time 5 https://x.example/a")
        ),
        Status::Passed
    );
    // The flag must belong to curl, before any pipe, ampersand or semicolon.
    assert_eq!(
        docker_status(
            "CKV2_DOCKER_2",
            &df("RUN curl https://x.example/a | tar -xk")
        ),
        Status::Passed
    );
    assert_eq!(
        docker_status(
            "CKV2_DOCKER_2",
            &df("RUN echo ok\nRUN curl -k https://x.example/a")
        ),
        Status::Failed
    );
    assert_eq!(
        docker_status(
            "CKV2_DOCKER_2",
            &df("RUN curl -k https://x.example/a\nRUN echo ok")
        ),
        Status::Failed
    );
    assert_eq!(
        docker_status("CKV2_DOCKER_2", "FROM alpine:3.20\nUSER app\n"),
        Status::Passed
    );
}

#[test]
fn ckv2_docker_run_regex_checks() {
    use Status::{Failed, Passed};
    // (check id, RUN command, expected). Each case is checked alone and next to a clean RUN
    // in both orders: any failing RUN fails the file, whatever its position.
    let cases: &[(&str, &str, Status)] = &[
        (
            "CKV2_DOCKER_3",
            "wget --no-check-certificate https://x.example/a",
            Failed,
        ),
        ("CKV2_DOCKER_3", "wget https://x.example/a", Passed),
        (
            "CKV2_DOCKER_3",
            "wget https://x.example/a | tar -x --no-check-certificate",
            Passed,
        ),
        (
            "CKV2_DOCKER_4",
            "pip install --trusted-host pypi.example.com requests",
            Failed,
        ),
        (
            "CKV2_DOCKER_4",
            "pip3 install --trusted-host pypi.example.com requests",
            Failed,
        ),
        ("CKV2_DOCKER_4", "pip install requests", Passed),
        (
            "CKV2_DOCKER_7",
            "apk add --allow-untrusted ./local.apk",
            Failed,
        ),
        ("CKV2_DOCKER_7", "apk add curl", Passed),
        (
            "CKV2_DOCKER_8",
            "apt-get install -y --allow-unauthenticated curl",
            Failed,
        ),
        ("CKV2_DOCKER_8", "apt-get install -y curl", Passed),
        ("CKV2_DOCKER_9", "yum install -y --nogpgcheck curl", Failed),
        ("CKV2_DOCKER_9", "dnf install -y --nogpgcheck curl", Failed),
        ("CKV2_DOCKER_9", "tdnf install -y --nogpgcheck curl", Failed),
        ("CKV2_DOCKER_9", "yum install -y curl", Passed),
        ("CKV2_DOCKER_10", "rpm -i --nosignature ./pkg.rpm", Failed),
        ("CKV2_DOCKER_10", "rpm -i --nodigest ./pkg.rpm", Failed),
        ("CKV2_DOCKER_10", "rpm -i --noverify ./pkg.rpm", Failed),
        ("CKV2_DOCKER_10", "rpm -i --nofiledigest ./pkg.rpm", Failed),
        ("CKV2_DOCKER_10", "rpm -i ./pkg.rpm", Passed),
        ("CKV2_DOCKER_11", "apt-get install --force-yes curl", Failed),
        ("CKV2_DOCKER_11", "apt-get install -y curl", Passed),
        ("CKV2_DOCKER_13", "npm config set strict-ssl false", Failed),
        ("CKV2_DOCKER_13", "npm set strict-ssl=false", Failed),
        (
            "CKV2_DOCKER_13",
            "yarn config set \"strict-ssl\" false",
            Failed,
        ),
        ("CKV2_DOCKER_13", "npm config set strict-ssl true", Passed),
        (
            "CKV2_DOCKER_15",
            "yum-config-manager --save --setopt=sslverify=false",
            Failed,
        ),
        (
            "CKV2_DOCKER_15",
            "dnf config-manager --save --setopt=SSLVerify=0",
            Failed,
        ),
        (
            "CKV2_DOCKER_15",
            "yum-config-manager --save --setopt=repo.sslverify=no",
            Failed,
        ),
        (
            "CKV2_DOCKER_15",
            "yum-config-manager --save --setopt=sslverify=true",
            Passed,
        ),
        (
            "CKV2_DOCKER_15",
            "yum-config-manager --add-repo https://x.example/a.repo",
            Passed,
        ),
        ("CKV2_DOCKER_17", "echo app:secret | chpasswd", Failed),
        ("CKV2_DOCKER_17", "chpasswd < /tmp/users", Failed),
        (
            "CKV2_DOCKER_17",
            "echo app:secret | chpasswd && true",
            Failed,
        ),
        ("CKV2_DOCKER_17", "adduser -D app", Passed),
        ("CKV2_DOCKER_17", "echo chpasswd-notes", Passed),
    ];
    for (id, run, expected) in cases {
        let layouts = [
            format!("FROM alpine:3.20\nRUN {run}\n"),
            format!("FROM alpine:3.20\nRUN echo ok\nRUN {run}\n"),
            format!("FROM alpine:3.20\nRUN {run}\nRUN echo ok\n"),
        ];
        for dockerfile in &layouts {
            assert_eq!(
                docker_status(id, dockerfile),
                *expected,
                "{id} on:\n{dockerfile}"
            );
        }
    }
    // No RUN at all passes every one of them.
    for id in [
        "CKV2_DOCKER_3",
        "CKV2_DOCKER_4",
        "CKV2_DOCKER_7",
        "CKV2_DOCKER_8",
        "CKV2_DOCKER_9",
        "CKV2_DOCKER_10",
        "CKV2_DOCKER_11",
        "CKV2_DOCKER_13",
        "CKV2_DOCKER_15",
        "CKV2_DOCKER_17",
    ] {
        assert_eq!(
            docker_status(id, "FROM alpine:3.20\nUSER app\n"),
            Passed,
            "{id}"
        );
    }
}

#[test]
fn dockerignore_next_to_a_dockerfile_is_not_a_dockerfile() {
    assert!(!crate::is_dockerfile_name(Path::new(
        "Dockerfile.dockerignore"
    )));
    assert!(!crate::is_dockerfile_name(Path::new(
        "app.Dockerfile.dockerignore"
    )));
    assert!(crate::is_dockerfile_name(Path::new("Dockerfile.prod")));
    assert!(crate::is_dockerfile_name(Path::new("app.Dockerfile")));
}

#[test]
fn ckv2_docker_env_arg_checks() {
    use Status::{Failed, Passed};
    let cases: &[(&str, &str, Status)] = &[
        ("CKV2_DOCKER_5", "ENV PYTHONHTTPSVERIFY=0", Failed),
        ("CKV2_DOCKER_5", "ENV PYTHONHTTPSVERIFY 0", Failed),
        ("CKV2_DOCKER_5", "ARG PYTHONHTTPSVERIFY=\"0\"", Failed),
        ("CKV2_DOCKER_5", "ENV A=1 PYTHONHTTPSVERIFY=0", Failed),
        (
            "CKV2_DOCKER_5",
            "RUN PYTHONHTTPSVERIFY=0 python app.py",
            Failed,
        ),
        ("CKV2_DOCKER_5", "ENV MYPYTHONHTTPSVERIFY=0", Passed),
        ("CKV2_DOCKER_5", "RUN PYTHONHTTPSVERIFY=0", Passed),
        (
            "CKV2_DOCKER_6",
            "ENV NODE_TLS_REJECT_UNAUTHORIZED=0",
            Failed,
        ),
        (
            "CKV2_DOCKER_6",
            "RUN NODE_TLS_REJECT_UNAUTHORIZED=0 node x.js",
            Failed,
        ),
        (
            "CKV2_DOCKER_6",
            "ENV NODE_TLS_REJECT_UNAUTHORIZED=1",
            Passed,
        ),
        ("CKV2_DOCKER_12", "ENV npm_config_strict_ssl=false", Failed),
        (
            "CKV2_DOCKER_12",
            "RUN NPM_CONFIG_STRICT_SSL=false npm ci",
            Failed,
        ),
        ("CKV2_DOCKER_12", "ENV NPM_CONFIG_STRICT_SSL=true", Passed),
        ("CKV2_DOCKER_14", "ENV GIT_SSL_NO_VERIFY=$ANY", Failed),
        ("CKV2_DOCKER_14", "ARG GIT_SSL_NO_VERIFY true", Failed),
        (
            "CKV2_DOCKER_14",
            "RUN export GIT_SSL_NO_VERIFY=1 && git clone https://x.example/r",
            Failed,
        ),
        ("CKV2_DOCKER_14", "ARG GIT_SSL_NO_VERIFY", Passed),
        (
            "CKV2_DOCKER_16",
            "ENV PIP_TRUSTED_HOST=pypi.example.com",
            Failed,
        ),
        (
            "CKV2_DOCKER_16",
            "RUN PIP_TRUSTED_HOST=pypi.example.com pip install x",
            Failed,
        ),
        (
            "CKV2_DOCKER_16",
            "ENV PIP_INDEX_URL=https://pypi.org/simple",
            Passed,
        ),
    ];
    for (id, line, expected) in cases {
        let alone = format!("FROM python:3.12-slim\n{line}\n");
        assert_eq!(docker_status(id, &alone), *expected, "{id}: {line}");
        let mixed = format!("FROM python:3.12-slim\nENV LANG=C.UTF-8\nRUN echo $HOME\n{line}\n");
        assert_eq!(docker_status(id, &mixed), *expected, "{id} mixed: {line}");
    }
    for id in [
        "CKV2_DOCKER_5",
        "CKV2_DOCKER_6",
        "CKV2_DOCKER_12",
        "CKV2_DOCKER_14",
        "CKV2_DOCKER_16",
    ] {
        assert_eq!(
            docker_status(id, "FROM alpine:3.20\n"),
            Passed,
            "{id} empty"
        );
    }
    // A `$VAR` elsewhere on a RUN line no longer hides a RUN regex finding.
    assert_eq!(
        docker_status(
            "CKV2_DOCKER_3",
            "FROM alpine:3.20\nRUN wget --no-check-certificate $URL\n"
        ),
        Failed
    );
}

fn tf_status(check_id: &str, source: &str, name: &str) -> Status {
    let policies: Vec<_> = builtin_policies()
        .expect("embedded policies")
        .into_iter()
        .filter(|p| p.id.as_ref() == check_id && p.framework == Some(Framework::Terraform))
        .collect();
    assert!(!policies.is_empty(), "{check_id} missing");
    let out = rustmaninoff_parser_terraform::parse_file(Path::new("main.tf"), source);
    assert!(out.diagnostics.is_empty(), "{:?}", out.diagnostics);
    rustmaninoff_engine::evaluate(&out.resources, &policies)
        .iter()
        .find(|f| f.check_id.as_ref() == check_id && f.resource_name.as_ref() == name)
        .map(|f| f.status)
        .unwrap_or_else(|| panic!("no {check_id} finding for {name}"))
}

#[test]
fn ckv_aws_milestone_080_edges() {
    use Status::{Failed, Passed};
    let mq = |engine: &str, version: &str| {
        format!("resource \"aws_mq_broker\" \"b\" {{\n  engine_type = \"{engine}\"\n  engine_version = \"{version}\"\n}}\n")
    };
    assert_eq!(
        tf_status("CKV_AWS_208", &mq("ActiveMQ", "5.18.4"), "b"),
        Passed
    );
    assert_eq!(
        tf_status("CKV_AWS_208", &mq("ActiveMQ", "5.9.1"), "b"),
        Failed
    );
    assert_eq!(
        tf_status("CKV_AWS_208", &mq("RabbitMQ", "3.11.20"), "b"),
        Passed
    );
    assert_eq!(
        tf_status("CKV_AWS_208", &mq("RabbitMQ", "3.8.6"), "b"),
        Failed
    );
    assert_eq!(
        tf_status("CKV_AWS_208", &mq("RabbitMQ", "3.13"), "b"),
        Passed
    );
    let pg = |engine: &str, version: &str| {
        format!("resource \"aws_db_instance\" \"d\" {{\n  engine = \"{engine}\"\n  engine_version = \"{version}\"\n}}\n")
    };
    for (engine, version, expected) in [
        ("postgres", "14.1", Passed),
        ("postgres", "12.6", Failed),
        ("postgres", "12.7", Passed),
        ("postgres", "11.12", Passed),
        ("postgres", "10.16", Failed),
        ("postgres", "9.6.22", Passed),
        ("postgres", "9.6.21", Failed),
        ("postgres", "9.6", Passed),
        ("postgres", "14", Passed),
        ("aurora-postgresql", "11.9", Passed),
        ("aurora-postgresql", "11.8", Failed),
        ("aurora-postgresql", "10.14", Passed),
        ("mysql", "5.7", Passed),
    ] {
        assert_eq!(
            tf_status("CKV_AWS_250", &pg(engine, version), "d"),
            expected,
            "{engine} {version}"
        );
    }
    let role = "resource \"aws_iam_role\" \"r\" {\n  managed_policy_arns = [\"arn:aws:iam::aws:policy/ReadOnlyAccess\", \"arn:aws:iam::aws:policy/AdministratorAccess\"]\n}\n";
    assert_eq!(tf_status("CKV_AWS_274", role, "r"), Failed);
    let amplify = "resource \"aws_iam_role\" \"r\" {\n  managed_policy_arns = [\"arn:aws:iam::aws:policy/AdministratorAccess-Amplify\"]\n}\n";
    assert_eq!(tf_status("CKV_AWS_274", amplify, "r"), Passed);
    let s3 = |principal: &str, condition: &str| {
        format!("resource \"aws_s3_bucket_policy\" \"p\" {{\n  bucket = \"b\"\n  policy = jsonencode({{\n    Statement = [{{\n      Effect = \"Allow\"\n      Principal = {principal}\n      Action = \"s3:GetObject\"\n      {condition}\n    }}]\n  }})\n}}\n")
    };
    assert_eq!(
        tf_status("CKV_AWS_70", &s3("{ AWS = [\"*\"] }", ""), "p"),
        Failed
    );
    assert_eq!(
        tf_status(
            "CKV_AWS_70",
            &s3("{ AWS = \"arn:aws:iam::123456789012:root\" }", ""),
            "p"
        ),
        Passed
    );
    assert_eq!(
        tf_status(
            "CKV_AWS_70",
            &s3(
                "\"*\"",
                "Condition = { ArnLike = { \"aws:PrincipalArn\" = \"arn:aws:iam::*\" } }"
            ),
            "p"
        ),
        Failed
    );
    assert_eq!(
        tf_status("CKV_AWS_70", &s3("\"*\"", "Condition = { ArnLike = { \"aws:PrincipalArn\" = \"arn:aws:iam::123456789012:role/x\" } }"), "p"),
        Passed
    );
    assert_eq!(
        tf_status(
            "CKV_AWS_70",
            &s3(
                "\"*\"",
                "Condition = { StringEquals = { \"aws:sourceVpce\" = \"vpce-1\" } }"
            ),
            "p"
        ),
        Passed
    );
    assert_eq!(
        tf_status(
            "CKV_AWS_70",
            &s3(
                "\"*\"",
                "Condition = { Bool = { \"aws:SecureTransport\" = \"true\" } }"
            ),
            "p"
        ),
        Failed
    );
}

fn write_tree(root: &Path, files: &[(&str, &str)]) {
    for (rel, body) in files {
        let path = root.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, body).unwrap();
    }
}

fn temp_root(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("rustmaninoff-{tag}-{nanos}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn scan_dir(root: &Path, checks: &[&str]) -> crate::ScanResult {
    let request = crate::ScanRequest {
        path: root.to_path_buf(),
        frameworks: vec![Framework::Terraform],
        checks: checks.iter().map(|c| c.to_string()).collect(),
        skip_checks: Vec::new(),
        external_dirs: Vec::new(),
        fail_on: Severity::Low,
        var_files: Vec::new(),
        show_unknown: true,
        show_passed: true,
        compact: false,
        soft_fail: true,
        outputs: Vec::new(),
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
    };
    crate::scan(&request).expect("scan")
}

fn addresses(result: &crate::ScanResult, check: &str, status: Status) -> Vec<String> {
    let mut out: Vec<String> = result
        .findings
        .iter()
        .filter(|f| f.check_id.as_ref() == check && f.status == status)
        .map(|f| f.resource_address.to_string())
        .collect();
    out.sort();
    out
}

const VOL: &str = "resource \"aws_ebs_volume\" \"v\" {\n  availability_zone = \"us-east-1a\"\n}\n";

#[test]
fn local_module_resources_fail_with_module_addresses() {
    let root = temp_root("module");
    write_tree(
        &root,
        &[
            (
                "main.tf",
                "module \"vol\" {\n  source = \"./mods/vol\"\n}\nmodule \"nested\" {\n  source = \"./mods/outer\"\n}\nmodule \"registry\" {\n  source = \"terraform-aws-modules/ebs/aws\"\n}\n",
            ),
            ("mods/vol/main.tf", VOL),
            ("mods/outer/main.tf", "module \"inner\" {\n  source = \"../vol\"\n}\n"),
        ],
    );
    let result = scan_dir(&root, &["CKV_AWS_3"]);
    assert_eq!(
        addresses(&result, "CKV_AWS_3", Status::Failed),
        vec![
            "module.nested.module.inner.aws_ebs_volume.v",
            "module.vol.aws_ebs_volume.v"
        ]
    );
    assert!(result.diagnostics.iter().any(|d| d
        .message
        .contains("registry and git modules are not loaded")));
    fs::remove_dir_all(&root).ok();
}

#[test]
fn missing_module_directory_is_a_diagnostic() {
    let root = temp_root("missing");
    write_tree(
        &root,
        &[(
            "main.tf",
            "module \"vol\" {\n  source = \"./mods/absent\"\n}\n",
        )],
    );
    let result = scan_dir(&root, &["CKV_AWS_3"]);
    assert_eq!(result.diagnostics.len(), 1);
    assert!(result.diagnostics[0].message.contains("not found"));
    fs::remove_dir_all(&root).ok();
}

#[test]
fn module_inputs_override_variable_defaults() {
    let root = temp_root("inputs");
    write_tree(
        &root,
        &[
            ("main.tf", "module \"a\" {\n  source = \"./m\"\n  enc = false\n}\nmodule \"b\" {\n  source = \"./m\"\n}\n"),
            (
                "m/main.tf",
                "variable \"enc\" {\n  default = true\n}\nresource \"aws_ebs_volume\" \"v\" {\n  availability_zone = \"us-east-1a\"\n  encrypted = var.enc\n}\n",
            ),
        ],
    );
    let result = scan_dir(&root, &["CKV_AWS_3"]);
    assert_eq!(
        addresses(&result, "CKV_AWS_3", Status::Failed),
        vec!["module.a.aws_ebs_volume.v"]
    );
    assert_eq!(
        addresses(&result, "CKV_AWS_3", Status::Passed),
        vec!["module.b.aws_ebs_volume.v"]
    );
    fs::remove_dir_all(&root).ok();
}

#[test]
fn static_count_and_for_each_expand_to_indexed_addresses() {
    let root = temp_root("expand");
    write_tree(
        &root,
        &[(
            "main.tf",
            "variable \"n\" {\n  default = 2\n}\n\
             resource \"aws_ebs_volume\" \"c\" {\n  count = var.n\n  availability_zone = \"us-east-1a\"\n  encrypted = count.index == 0\n}\n\
             resource \"aws_ebs_volume\" \"s\" {\n  for_each = toset([\"a\", \"b\"])\n  availability_zone = \"us-east-1a\"\n}\n\
             resource \"aws_ebs_volume\" \"m\" {\n  for_each = { one = true, two = false }\n  availability_zone = \"us-east-1a\"\n  encrypted = each.value\n}\n\
             resource \"aws_ebs_volume\" \"z\" {\n  count = 0\n  availability_zone = \"us-east-1a\"\n}\n\
             resource \"aws_ebs_volume\" \"u\" {\n  count = var.missing\n  availability_zone = \"us-east-1a\"\n}\n\
             module \"twice\" {\n  source = \"./m\"\n  count = 2\n}\n",
        ),
        ("m/main.tf", VOL)],
    );
    let result = scan_dir(&root, &["CKV_AWS_3"]);
    assert_eq!(
        addresses(&result, "CKV_AWS_3", Status::Failed),
        vec![
            "aws_ebs_volume.c[1]",
            "aws_ebs_volume.m[\"two\"]",
            "aws_ebs_volume.s[\"a\"]",
            "aws_ebs_volume.s[\"b\"]",
            "aws_ebs_volume.u",
            "module.twice[0].aws_ebs_volume.v",
            "module.twice[1].aws_ebs_volume.v",
        ]
    );
    assert_eq!(
        addresses(&result, "CKV_AWS_3", Status::Passed),
        vec!["aws_ebs_volume.c[0]", "aws_ebs_volume.m[\"one\"]"]
    );
    fs::remove_dir_all(&root).ok();
}

#[test]
fn references_through_locals_vars_and_modules_build_graph_edges() {
    let root = temp_root("refs");
    write_tree(
        &root,
        &[
            (
                "main.tf",
                "locals {\n  b = aws_s3_bucket.logs.id\n}\nresource \"aws_s3_bucket\" \"logs\" {\n  bucket = \"logs\"\n}\n\
                 resource \"aws_s3_bucket_logging\" \"l\" {\n  bucket = local.b\n  target_bucket = local.b\n  target_prefix = \"x\"\n}\n",
            ),
        ],
    );
    let result = scan_dir(&root, &["CKV2_AWS_S3_BUCKET_LOGGING"]);
    assert_eq!(
        addresses(&result, "CKV2_AWS_S3_BUCKET_LOGGING", Status::Passed),
        vec!["aws_s3_bucket.logs"]
    );
    fs::remove_dir_all(&root).ok();

    let root = temp_root("modrefs");
    write_tree(
        &root,
        &[
            (
                "main.tf",
                "module \"s3\" {\n  source = \"./mods/s3\"\n}\nresource \"aws_s3_bucket_logging\" \"l\" {\n  bucket = module.s3.bucket_id\n  target_bucket = module.s3.bucket_id\n  target_prefix = \"x\"\n}\n",
            ),
            (
                "mods/s3/main.tf",
                "resource \"aws_s3_bucket\" \"logs\" {\n  bucket = \"logs\"\n}\noutput \"bucket_id\" {\n  value = aws_s3_bucket.logs.id\n}\n",
            ),
        ],
    );
    let result = scan_dir(&root, &["CKV2_AWS_S3_BUCKET_LOGGING"]);
    assert_eq!(
        addresses(&result, "CKV2_AWS_S3_BUCKET_LOGGING", Status::Passed),
        vec!["module.s3.aws_s3_bucket.logs"]
    );
    fs::remove_dir_all(&root).ok();
}

#[test]
fn ckv_k8s_23_honors_pod_level_security_context() {
    use Status::{Failed, Passed};
    let pod = |pod_ctx: &str, container_ctx: &str| {
        format!(
            "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n{pod_ctx}  containers:\n    - name: app\n      image: nginx:1.25\n{container_ctx}"
        )
    };
    let pod_non_root = "  securityContext:\n    runAsNonRoot: true\n";
    let pod_user = "  securityContext:\n    runAsUser: 1000\n";
    let c_root_false = "      securityContext:\n        runAsNonRoot: false\n";
    let c_root_false_user =
        "      securityContext:\n        runAsNonRoot: false\n        runAsUser: 1000\n";
    let c_user_zero = "      securityContext:\n        runAsUser: 0\n";
    let cases: &[(&str, &str, Status)] = &[
        (pod_non_root, "", Passed),
        (pod_non_root, c_root_false, Failed),
        (pod_non_root, c_root_false_user, Passed),
        (pod_user, "", Passed),
        (pod_user, c_user_zero, Failed),
        ("", "", Failed),
        ("", c_root_false_user, Passed),
    ];
    for (pod_ctx, container_ctx, expected) in cases {
        assert_eq!(
            k8s_status("CKV_K8S_23", &pod(pod_ctx, container_ctx)),
            *expected,
            "pod={pod_ctx:?} container={container_ctx:?}"
        );
    }
    let statefulset = "apiVersion: apps/v1\nkind: StatefulSet\nmetadata:\n  name: vault\nspec:\n  template:\n    spec:\n      securityContext:\n        runAsNonRoot: true\n        runAsUser: 100\n      containers:\n        - name: vault\n          image: hashicorp/vault:1.15\n";
    assert_eq!(k8s_status("CKV_K8S_23", statefulset), Passed);
}

#[test]
fn ckv_aws_49_ignores_deny_statements() {
    use Status::{Failed, Passed};
    let doc = |statement: &str| {
        format!("data \"aws_iam_policy_document\" \"p\" {{\n  statement {{\n{statement}    resources = [\"*\"]\n  }}\n}}\n")
    };
    let cases: &[(&str, Status)] = &[
        ("    effect  = \"Deny\"\n    actions = [\"*\"]\n", Passed),
        (
            "    effect  = \"Deny\"\n    actions = [\"sqs:*\"]\n",
            Passed,
        ),
        ("    effect  = \"Allow\"\n    actions = [\"*\"]\n", Failed),
        ("    actions = [\"*\"]\n", Failed),
    ];
    for (statement, expected) in cases {
        assert_eq!(
            tf_status("CKV_AWS_49", &doc(statement), "p"),
            *expected,
            "{statement}"
        );
    }
}

#[test]
fn ckv_docker_7_skips_internal_stage_aliases() {
    use Status::{Failed, Passed};
    let pinned = "FROM ghcr.io/acme/base:1.0@sha256:abc AS builder\nFROM builder AS sdk\nFROM sdk AS server\nUSER app\n";
    assert_eq!(docker_status("CKV_DOCKER_7", pinned), Passed);
    let mixed_case = "FROM node:20 AS Build\nFROM build\nUSER app\n";
    assert_eq!(docker_status("CKV_DOCKER_7", mixed_case), Passed);
    let unknown_name = "FROM node:20 AS build\nFROM other\nUSER app\n";
    assert_eq!(docker_status("CKV_DOCKER_7", unknown_name), Failed);
}

#[test]
fn ckv_docker_10_accepts_variable_workdir() {
    use Status::{Failed, Passed};
    let df = |workdir: &str| format!("FROM alpine:3.20\nWORKDIR {workdir}\nUSER app\n");
    let cases: &[(&str, Status)] = &[
        ("$GOPATH/src/github.com/oauth2-proxy/oauth2-proxy", Passed),
        ("${APP_HOME}", Passed),
        ("\"$HOME/app\"", Passed),
        ("/app", Passed),
        ("C:\\app", Passed),
        ("app", Failed),
    ];
    for (workdir, expected) in cases {
        assert_eq!(
            docker_status("CKV_DOCKER_10", &df(workdir)),
            *expected,
            "{workdir}"
        );
    }
}

#[test]
fn dynamic_blocks_and_functions_reach_checks_through_modules() {
    let root = temp_root("dynamic");
    let ingress = "  dynamic \"ingress\" {\n    for_each = PORTS\n    content {\n      from_port   = ingress.value\n      to_port     = ingress.value\n      protocol    = \"tcp\"\n      cidr_blocks = [\"0.0.0.0/0\"]\n    }\n  }\n";
    let main = format!(
        "module \"sg\" {{\n  source = \"./mods/sg\"\n  ports  = concat([22], [443])\n  tags   = merge({{ team = \"core\" }}, {{ env = \"prod\" }})\n}}\nresource \"aws_security_group\" \"https_only\" {{\n  description = \"https\"\n{}}}\nresource \"aws_security_group\" \"unknown\" {{\n  description = \"outside\"\n{}}}\n",
        ingress.replace("PORTS", "toset([443])"),
        ingress.replace("PORTS", "var.from_outside")
    );
    let module = format!(
        "variable \"ports\" {{\n  default = []\n}}\nvariable \"tags\" {{\n  default = {{}}\n}}\nresource \"aws_security_group\" \"this\" {{\n  description = \"module\"\n  tags        = var.tags\n{}}}\n",
        ingress.replace("PORTS", "var.ports")
    );
    write_tree(&root, &[("main.tf", &main), ("mods/sg/main.tf", &module)]);
    let result = scan_dir(&root, &["CKV_AWS_24"]);
    assert_eq!(
        addresses(&result, "CKV_AWS_24", Status::Failed),
        vec!["module.sg.aws_security_group.this"]
    );
    assert_eq!(
        addresses(&result, "CKV_AWS_24", Status::Passed),
        vec!["aws_security_group.https_only"]
    );
    // An unknown for_each keeps the block unknown: neither pass nor fail.
    fs::remove_dir_all(&root).ok();
}
