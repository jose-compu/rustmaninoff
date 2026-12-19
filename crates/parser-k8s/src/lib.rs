//! Parse Kubernetes YAML, including multi-document streams and `List` objects.

use std::path::Path;

pub mod helm;
pub mod kustomize;

use rustmaninoff_ir::{
    extract_skip_comments, lookup, skips_between, skips_from_annotations, Edge, EdgeKind,
    Framework, ParseOutput, Resource, ResourceRef, Skip, Value,
};

/// Options controlling Kubernetes manifest parsing.
#[derive(Clone, Copy, Debug, Default)]
pub struct ParseOptions {
    /// When false (default), Helm test hook resources are marked SKIPPED with reason "helm test hook".
    pub include_helm_tests: bool,
}

pub fn parse_file(path: &Path, source: &str) -> ParseOutput {
    parse_file_with_options(path, source, ParseOptions::default())
}

pub fn parse_file_with_options(path: &Path, source: &str, options: ParseOptions) -> ParseOutput {
    let mut output = ParseOutput::default();
    let skips = extract_skip_comments(source);
    for (start_line, document) in split_documents(source) {
        let trimmed = document.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parsed = match serde_yaml::from_str::<serde_yaml::Value>(trimmed) {
            Ok(value) => Value::from_yaml(value),
            Err(err) => {
                output.diagnostics.push(rustmaninoff_ir::Diagnostic {
                    file: path.to_path_buf(),
                    line: start_line,
                    message: err.to_string(),
                });
                continue;
            }
        };
        // Checkov reads each document's own node marks, so a range stops at the
        // next separator instead of running to the end of the file (#119).
        let end_line = start_line + document.lines().count();
        push_value(
            path,
            end_line,
            &skips,
            start_line,
            parsed,
            options,
            &mut output,
        );
    }
    output
}

fn push_value(
    path: &Path,
    end_line: usize,
    skips: &[rustmaninoff_ir::LocatedSkip],
    start_line: usize,
    value: Value,
    options: ParseOptions,
    output: &mut ParseOutput,
) {
    match &value {
        Value::Array(items) => {
            for item in items.clone() {
                push_value(path, end_line, skips, start_line, item, options, output);
            }
        }
        Value::Object(_) if value.get("kind").and_then(Value::as_str) == Some("List") => {
            if let Some(Value::Array(items)) = value.get("items").cloned() {
                for item in items {
                    push_value(path, end_line, skips, start_line, item, options, output);
                }
            }
        }
        Value::Object(_) => {
            if let Some(resource) =
                resource_from_object(path, end_line, skips, start_line, value, options)
            {
                collect_k8s_edges(output, &resource);
                output.resources.push(resource);
            }
        }
        _ => {}
    }
}

fn collect_k8s_edges(output: &mut ParseOutput, resource: &Resource) {
    let from = ResourceRef::from_resource(resource);
    if let Some(Value::Array(items)) = resource
        .attributes
        .pointer("metadata.ownerReferences")
        .cloned()
    {
        for item in items {
            let Some(kind) = item.get("kind").and_then(Value::as_str) else {
                continue;
            };
            let Some(name) = item.get("name").and_then(Value::as_str) else {
                continue;
            };
            output.push_edge(
                Edge::new(from.clone(), ResourceRef::new(kind, name), EdgeKind::Owner)
                    .via("metadata.ownerReferences"),
            );
        }
    }
    let volumes = lookup(&resource.attributes, "_pod_spec.volumes");
    for volume in volumes.values {
        if let Some(claim) = volume
            .pointer("persistentVolumeClaim.claimName")
            .and_then(Value::as_str)
        {
            output.push_edge(
                Edge::new(
                    from.clone(),
                    ResourceRef::new("PersistentVolumeClaim", claim),
                    EdgeKind::Mount,
                )
                .via("spec.volumes"),
            );
        }
    }
}

/// Return true when a manifest is a Helm test hook (annotated `helm.sh/hook`
/// containing `test` / `test-*`, or located under `templates/tests/`).
pub fn is_helm_test_hook(path: &Path, attributes: &Value) -> bool {
    let normalized = path.to_string_lossy().replace('\\', "/");
    if normalized.starts_with("templates/tests/") || normalized.contains("/templates/tests/") {
        return true;
    }
    let hooks = lookup(attributes, "metadata.annotations.\"helm.sh/hook\"");
    for value in hooks.values {
        if let Some(text) = value.as_str() {
            if text.split(',').map(str::trim).any(|hook| {
                hook.eq_ignore_ascii_case("test") || hook.to_ascii_lowercase().starts_with("test-")
            }) {
                return true;
            }
        }
    }
    false
}

fn resource_from_object(
    path: &Path,
    end_line: usize,
    located: &[rustmaninoff_ir::LocatedSkip],
    start_line: usize,
    mut attributes: Value,
    options: ParseOptions,
) -> Option<Resource> {
    // A YAML document without top-level string apiVersion and kind is not a
    // Kubernetes manifest (e.g. Helm values.yaml, #107).
    let api_version = attributes.get("apiVersion")?.as_str()?;
    if api_version.is_empty() {
        return None;
    }
    let kind = attributes.get("kind")?.as_str()?.to_string();
    if kind.is_empty() {
        return None;
    }
    let name = attributes
        .pointer("metadata.name")
        .and_then(Value::as_str)
        .unwrap_or("unnamed")
        .to_string();
    let mut skips = skips_between(located, start_line, start_line.saturating_add(200));
    if let Some(metadata) = attributes.get("metadata") {
        skips.extend(skips_from_annotations(metadata));
    }
    if !options.include_helm_tests && is_helm_test_hook(path, &attributes) {
        skips.push(Skip {
            check_id: "*".to_string(),
            reason: Some("helm test hook".to_string()),
        });
    }
    if let Some(pod_spec) = pod_spec(&kind, &attributes) {
        let containers = merged_containers(&pod_spec);
        let non_root = Value::Bool(pod_runs_as_non_root(&pod_spec));
        let pod_metadata = pod_metadata(&kind, &attributes);
        if let Value::Object(map) = &mut attributes {
            map.insert("_pod_spec".to_string(), pod_spec);
            map.insert("_containers".to_string(), containers);
            map.insert("_runs_as_non_root".to_string(), non_root);
            if let Some(pod_metadata) = pod_metadata {
                map.insert("_pod_metadata".to_string(), pod_metadata);
            }
        }
    }
    Some(Resource {
        framework: Framework::Kubernetes,
        kind: rustmaninoff_ir::ResourceKind::Managed,
        resource_type: kind,
        name,
        attributes,
        file: path.to_path_buf(),
        start_line,
        end_line,
        skips,
    })
}

/// Path prefix of the pod template for a workload kind (`""` for a bare Pod).
fn pod_template_prefix(kind: &str) -> Option<&'static str> {
    match kind {
        "Pod" => Some(""),
        "Deployment"
        | "StatefulSet"
        | "DaemonSet"
        | "Job"
        | "ReplicaSet"
        | "ReplicationController" => Some("spec.template."),
        "CronJob" => Some("spec.jobTemplate.spec.template."),
        _ => None,
    }
}

fn pod_spec(kind: &str, attributes: &Value) -> Option<Value> {
    let path = format!("{}spec", pod_template_prefix(kind)?);
    lookup(attributes, &path).values.first().copied().cloned()
}

/// Metadata of the pod template (the Pod's own metadata for a bare Pod).
/// Checkov container checks read labels from here, not from the workload.
fn pod_metadata(kind: &str, attributes: &Value) -> Option<Value> {
    let path = format!("{}metadata", pod_template_prefix(kind)?);
    lookup(attributes, &path).values.first().copied().cloned()
}

fn merged_containers(pod_spec: &Value) -> Value {
    let mut containers = Vec::new();
    for key in ["containers", "initContainers", "ephemeralContainers"] {
        if let Some(Value::Array(items)) = pod_spec.get(key) {
            containers.extend(items.clone());
        }
    }
    Value::Array(containers)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Passed,
    Failed,
    Absent,
}

fn security_context(spec: &Value) -> Option<&Value> {
    match spec.get("securityContext") {
        Some(ctx @ Value::Object(_)) => Some(ctx),
        _ => None,
    }
}

fn truthy(value: &Value) -> bool {
    match value {
        Value::Bool(flag) => *flag,
        Value::Null => false,
        Value::Number(number) => number.as_f64().is_some_and(|n| n != 0.0),
        Value::String(text) => !text.is_empty(),
        Value::Array(items) => !items.is_empty(),
        Value::Object(map) => !map.is_empty(),
        Value::Unknown { .. } => true,
    }
}

fn run_as_non_root(spec: &Value) -> Verdict {
    match security_context(spec).and_then(|ctx| ctx.get("runAsNonRoot")) {
        Some(value) if truthy(value) => Verdict::Passed,
        Some(_) => Verdict::Failed,
        None => Verdict::Absent,
    }
}

fn run_as_user(spec: &Value) -> Verdict {
    match security_context(spec).and_then(|ctx| ctx.get("runAsUser")) {
        Some(Value::Number(number)) if number.as_i64().is_some_and(|uid| uid >= 1) => {
            Verdict::Passed
        }
        Some(_) => Verdict::Failed,
        None => Verdict::Absent,
    }
}

/// Effective non-root verdict for a pod spec, resolved as Checkov's CKV_K8S_23 does:
/// the pod-level securityContext applies to every container unless a container
/// overrides it (#109).
fn pod_runs_as_non_root(pod_spec: &Value) -> bool {
    let containers: Vec<&Value> = match pod_spec.get("containers") {
        Some(Value::Array(items)) => items.iter().collect(),
        _ => Vec::new(),
    };
    if run_as_non_root(pod_spec) == Verdict::Passed {
        return !containers
            .iter()
            .any(|c| run_as_non_root(c) == Verdict::Failed && run_as_user(c) != Verdict::Passed);
    }
    if run_as_user(pod_spec) == Verdict::Passed {
        return !containers.iter().any(|c| run_as_user(c) == Verdict::Failed);
    }
    containers
        .iter()
        .all(|c| run_as_non_root(c) == Verdict::Passed || run_as_user(c) == Verdict::Passed)
}

fn split_documents(source: &str) -> Vec<(usize, String)> {
    let mut docs = Vec::new();
    let mut start_line = 1usize;
    let mut current = String::new();
    for (line_no, line) in (1usize..).zip(source.split_inclusive('\n')) {
        if line.trim() == "---" && !current.trim().is_empty() {
            docs.push((start_line, std::mem::take(&mut current)));
            start_line = line_no + 1;
        } else if line.trim() == "---" {
            start_line = line_no + 1;
        } else {
            current.push_str(line);
        }
    }
    if !current.trim().is_empty() {
        docs.push((start_line, current));
    }
    docs
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustmaninoff_ir::lookup;

    #[test]
    fn deployment_containers_are_normalized() {
        let source = r#"
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: prod
  ownerReferences:
    - kind: ReplicaSet
      name: web-rs
spec:
  template:
    spec:
      volumes:
        - name: data
          persistentVolumeClaim:
            claimName: web-data
      containers:
        - name: web
          image: nginx:1.25
          securityContext:
            privileged: true
"#;
        let output = parse_file(Path::new("dep.yaml"), source);
        assert_eq!(output.resources.len(), 1);
        let privileged = lookup(
            &output.resources[0].attributes,
            "_containers.securityContext.privileged",
        );
        assert_eq!(privileged.values[0], &Value::Bool(true));
        assert!(output.edges.iter().any(|edge| {
            edge.kind == EdgeKind::Owner
                && edge.to.resource_type == "ReplicaSet"
                && edge.to.name == "web-rs"
        }));
        assert!(output.edges.iter().any(|edge| {
            edge.kind == EdgeKind::Mount
                && edge.to.resource_type == "PersistentVolumeClaim"
                && edge.to.name == "web-data"
        }));
    }

    #[test]
    fn pod_metadata_comes_from_the_pod_template() {
        let source = r#"
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  labels:
    app: outer
spec:
  template:
    metadata:
      labels:
        app: inner
    spec:
      containers:
        - name: web
          image: nginx:1.25
---
apiVersion: v1
kind: Pod
metadata:
  name: solo
  labels:
    name: solo
spec:
  containers:
    - name: web
      image: nginx:1.25
"#;
        let output = parse_file(Path::new("meta.yaml"), source);
        assert_eq!(output.resources.len(), 2);
        let deployment = lookup(&output.resources[0].attributes, "_pod_metadata.labels.app");
        assert_eq!(deployment.values[0], &Value::String("inner".into()));
        let pod = lookup(&output.resources[1].attributes, "_pod_metadata.labels.name");
        assert_eq!(pod.values[0], &Value::String("solo".into()));
    }

    #[test]
    fn dotted_annotation_key_via_quoted_lookup() {
        let source = r#"
apiVersion: v1
kind: Pod
metadata:
  name: web
  annotations:
    nginx.ingress.kubernetes.io/ssl-redirect: "true"
    nginx: "no"
spec:
  containers:
    - name: web
      image: nginx:1.25
"#;
        let output = parse_file(Path::new("pod.yaml"), source);
        assert_eq!(output.resources.len(), 1);
        let attrs = &output.resources[0].attributes;
        let quoted = lookup(
            attrs,
            "metadata.annotations.\"nginx.ingress.kubernetes.io/ssl-redirect\"",
        );
        assert_eq!(quoted.values.len(), 1);
        assert_eq!(quoted.values[0].as_str(), Some("true"));
        assert!(!quoted.missing);
        let unquoted = lookup(
            attrs,
            "metadata.annotations.nginx.ingress.kubernetes.io/ssl-redirect",
        );
        assert!(unquoted.missing || unquoted.values.is_empty());
    }

    #[test]
    fn earlier_documents_end_at_their_own_separator() {
        let source = "---\napiVersion: v1\nkind: Pod\nmetadata:\n  name: good\nspec:\n  containers:\n    - name: app\n      image: nginx:1.25\n---\napiVersion: v1\nkind: Pod\nmetadata:\n  name: bad\nspec:\n  containers:\n    - name: app\n      image: nginx:1.25\n";
        let output = parse_file(Path::new("multi.yaml"), source);
        assert_eq!(output.resources.len(), 2);
        let (good, bad) = (&output.resources[0], &output.resources[1]);
        assert_eq!((good.name.as_str(), good.start_line), ("good", 2));
        assert!(good.end_line <= 10, "good ends at {}", good.end_line);
        assert_eq!((bad.name.as_str(), bad.start_line), ("bad", 11));
        assert!(good.end_line < bad.start_line);
        assert_eq!(bad.end_line, 19);
    }

    #[test]
    fn splits_documents_and_lists() {
        let source = r#"
kind: List
apiVersion: v1
items:
  - kind: Pod
    apiVersion: v1
    metadata:
      name: a
    spec:
      containers:
        - name: a
          image: nginx:1.25
---
kind: Pod
apiVersion: v1
metadata:
  name: b
spec:
  containers:
    - name: b
      image: nginx:1.25
"#;
        let output = parse_file(Path::new("pods.yaml"), source);
        assert_eq!(output.resources.len(), 2, "{:?}", output.diagnostics);
    }
}

#[cfg(test)]
mod coverage;
