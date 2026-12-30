//! Rustmaninoff scans Terraform, CloudFormation, Kubernetes, and Dockerfiles for misconfigurations.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use clap::Parser;
use include_dir::{include_dir, Dir};
use rayon::prelude::*;
use rustmaninoff_engine::{
    apply_baseline, baseline_from_findings, evaluate, evaluate_graph, format_baseline,
    load_policy_dir, parse_baseline, BaselineFile, Policy, PolicyError, Severity,
};
use rustmaninoff_ir::{
    input_limit, Diagnostic, Framework, ParseOutput, MAX_POLICY_BYTES, MAX_SOURCE_BYTES,
};
use rustmaninoff_report::{
    render_github_annotations, render_github_summary, render_gitlab_sast, render_json,
    render_junit, render_markdown, render_sarif, render_text, GithubAnnotationOptions,
    GithubSummaryOptions, RenderOptions, SarifOptions, DEFAULT_ANNOTATION_LIMIT,
    MAX_ANNOTATION_LIMIT,
};
use serde::Deserialize;

static POLICIES: Dir<'_> = include_dir!("$CARGO_MANIFEST_DIR/policies");

const DEFAULT_EXCLUDES: &[&str] = &[
    ".git",
    ".terraform",
    ".terragrunt-cache",
    "node_modules",
    "vendor",
    "target",
];

#[derive(Debug, Parser)]
#[command(name = "rustmaninoff", version, about = "Fast IaC security scanner")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Parser)]
#[allow(clippy::large_enum_variant)]
pub enum Command {
    /// Scan a directory or file for misconfigurations.
    Scan(ScanArgs),
    /// Manage baseline suppression files for brownfield adoption.
    Baseline(BaselineArgs),
}

#[derive(Debug, Parser)]
pub struct BaselineArgs {
    #[command(subcommand)]
    pub command: BaselineCommand,
}

#[derive(Debug, Parser)]
pub enum BaselineCommand {
    /// Snapshot current failures into a YAML baseline file.
    Create(BaselineCreateArgs),
}

#[derive(Debug, Parser)]
pub struct BaselineCreateArgs {
    /// Directory or file to scan. Defaults to the current directory.
    pub path: Option<PathBuf>,
    /// Output baseline YAML path.
    #[arg(
        short = 'o',
        long = "output",
        default_value = ".rustmaninoff-baseline.yaml"
    )]
    pub output: PathBuf,
    /// Comma-separated frameworks: terraform,terraform_plan,cloudformation,kubernetes,helm,kustomize,docker,secrets.
    #[arg(long)]
    pub framework: Option<String>,
    /// Comma-separated check ids to run.
    #[arg(long)]
    pub check: Option<String>,
    /// Comma-separated check ids to skip.
    #[arg(long)]
    pub skip_check: Option<String>,
    /// Config file. Defaults to .rustmaninoff.yaml in the scan path.
    #[arg(long)]
    pub config: Option<PathBuf>,
    /// Minimum severity that fails the process: LOW, MEDIUM, HIGH, CRITICAL.
    #[arg(long)]
    pub fail_on: Option<String>,
    /// Directory of extra YAML policies. Repeatable.
    #[arg(long = "external-checks-dir")]
    pub external_checks_dir: Vec<PathBuf>,
    /// Terraform `.tfvars` / `.tfvars.json` file. Repeatable; later files override earlier ones.
    #[arg(long = "var-file")]
    pub var_file: Vec<PathBuf>,
    /// Terraform plan scan scope: `changes` (default) or `all`.
    #[arg(long, default_value = "changes")]
    pub plan_scope: String,
    /// Helm values YAML file. Repeatable; later files override earlier ones.
    #[arg(long = "helm-values")]
    pub helm_values: Vec<PathBuf>,
    /// Include Helm test hook resources (`helm.sh/hook: test` or under `templates/tests/`).
    #[arg(long)]
    pub include_helm_tests: bool,
    /// Allow Helm to fetch remote chart dependencies during rendering (disabled by default).
    #[arg(long)]
    pub helm_allow_remote: bool,
    /// Allow Kustomize to fetch remote bases, resources, and components (disabled by default).
    #[arg(long)]
    pub kustomize_allow_remote: bool,
    /// Also scan IaC files for narrow secret patterns (same as adding secrets to --framework).
    #[arg(long)]
    pub secrets: bool,
    /// Path or glob excluded from the secret scan. Repeatable.
    #[arg(long = "secrets-allowlist")]
    pub secrets_allowlist: Vec<String>,
}

#[derive(Debug, Parser)]
pub struct ScanArgs {
    /// Directory or file to scan. Defaults to the current directory.
    pub path: Option<PathBuf>,
    /// Comma-separated frameworks: terraform,terraform_plan,cloudformation,kubernetes,helm,kustomize,docker,secrets.
    /// secrets is opt-in and adds the narrow secret pattern scan; listed alone it runs only that scan.
    #[arg(long)]
    pub framework: Option<String>,
    /// Comma-separated check ids to run.
    #[arg(long)]
    pub check: Option<String>,
    /// Comma-separated check ids to skip.
    #[arg(long)]
    pub skip_check: Option<String>,
    /// Config file. Defaults to .rustmaninoff.yaml in the scan path.
    #[arg(long)]
    pub config: Option<PathBuf>,
    /// Comma-separated outputs: cli,json,sarif,junit,markdown,gitlab-sast (defaults to config `output` or `cli`).
    #[arg(long)]
    pub output: Option<String>,
    #[arg(long)]
    pub json_file: Option<PathBuf>,
    #[arg(long)]
    pub sarif_file: Option<PathBuf>,
    #[arg(long)]
    pub junit_file: Option<PathBuf>,
    /// Write the Markdown report to this file instead of stdout.
    #[arg(long)]
    pub markdown_file: Option<PathBuf>,
    /// Write the GitLab SAST report to this file instead of stdout.
    #[arg(long = "gitlab-sast-file")]
    pub gitlab_sast_file: Option<PathBuf>,
    /// Minimum severity that fails the process: LOW, MEDIUM, HIGH, CRITICAL.
    #[arg(long)]
    pub fail_on: Option<String>,
    /// Directory of extra YAML policies. Repeatable.
    #[arg(long = "external-checks-dir")]
    pub external_checks_dir: Vec<PathBuf>,
    /// Terraform `.tfvars` / `.tfvars.json` file. Repeatable; later files override earlier ones.
    #[arg(long = "var-file")]
    pub var_file: Vec<PathBuf>,
    #[arg(long)]
    pub show_unknown: bool,
    #[arg(long)]
    pub compact: bool,
    /// Report findings and return exit code 0.
    #[arg(long)]
    pub soft_fail: bool,
    /// Print passed checks in the text report.
    #[arg(long)]
    pub show_passed: bool,
    /// YAML baseline file listing legacy failures to suppress.
    #[arg(long, value_name = "PATH")]
    pub baseline: Option<PathBuf>,
    /// Snapshot current failures into a YAML baseline file at PATH and exit 0.
    #[arg(long = "create-baseline", value_name = "PATH")]
    pub create_baseline: Option<PathBuf>,
    /// Include baseline-suppressed findings in CLI text and SARIF output.
    #[arg(long)]
    pub show_suppressed: bool,
    /// Terraform plan scan scope: `changes` (default) or `all`.
    #[arg(long, default_value = "changes")]
    pub plan_scope: String,
    /// Helm values YAML file. Repeatable; later files override earlier ones.
    #[arg(long = "helm-values")]
    pub helm_values: Vec<PathBuf>,
    /// Include Helm test hook resources (`helm.sh/hook: test` or under `templates/tests/`).
    #[arg(long)]
    pub include_helm_tests: bool,
    /// Allow Helm to fetch remote chart dependencies during rendering (disabled by default).
    #[arg(long)]
    pub helm_allow_remote: bool,
    /// Allow Kustomize to fetch remote bases, resources, and components (disabled by default).
    #[arg(long)]
    pub kustomize_allow_remote: bool,
    /// Also scan IaC files for narrow secret patterns (same as adding secrets to --framework).
    #[arg(long)]
    pub secrets: bool,
    /// Path or glob excluded from the secret scan. Repeatable.
    #[arg(long = "secrets-allowlist")]
    pub secrets_allowlist: Vec<String>,
    /// Write a Markdown job summary to PATH (for example `$GITHUB_STEP_SUMMARY`).
    #[arg(long)]
    pub github_summary: Option<PathBuf>,
    /// SARIF file path to link in the GitHub job summary (defaults to `--sarif-file`).
    #[arg(long)]
    pub summary_sarif: Option<String>,
    /// Emit GitHub Actions inline annotations (`::error`, `::warning`, `::notice`).
    #[arg(long)]
    pub annotations: bool,
    /// Maximum number of inline annotations per run (0 to 1000).
    #[arg(long, default_value_t = DEFAULT_ANNOTATION_LIMIT)]
    pub annotation_limit: usize,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum OutputConfig {
    One(String),
    Many(Vec<String>),
}

#[derive(Debug, Deserialize)]
struct FileConfig {
    #[serde(default)]
    frameworks: Option<Vec<String>>,
    #[serde(default)]
    checks: Vec<String>,
    #[serde(default)]
    skip_checks: Vec<String>,
    #[serde(default)]
    fail_on: Option<String>,
    #[serde(default)]
    excluded_paths: Vec<String>,
    #[serde(default)]
    external_checks_dirs: Vec<PathBuf>,
    #[serde(default)]
    var_files: Vec<PathBuf>,
    #[serde(default)]
    show_unknown: bool,
    #[serde(default)]
    show_passed: bool,
    #[serde(default)]
    show_suppressed: bool,
    #[serde(default)]
    compact: bool,
    #[serde(default)]
    soft_fail: bool,
    #[serde(default)]
    output: Option<OutputConfig>,
    #[serde(default)]
    helm_values: Vec<PathBuf>,
    #[serde(default)]
    include_helm_tests: bool,
    #[serde(default)]
    helm_allow_remote: bool,
    #[serde(default)]
    kustomize_allow_remote: bool,
    #[serde(default)]
    secrets: bool,
    #[serde(default)]
    secrets_allowlist: Vec<String>,
    #[serde(default)]
    baseline: Option<PathBuf>,
}

#[derive(Clone, Debug)]
pub struct ScanRequest {
    pub path: PathBuf,
    pub frameworks: Vec<Framework>,
    pub checks: Vec<String>,
    pub skip_checks: Vec<String>,
    pub fail_on: Severity,
    pub external_dirs: Vec<PathBuf>,
    pub var_files: Vec<PathBuf>,
    pub show_unknown: bool,
    pub show_passed: bool,
    pub compact: bool,
    pub soft_fail: bool,
    pub outputs: Vec<String>,
    pub json_file: Option<PathBuf>,
    pub sarif_file: Option<PathBuf>,
    pub junit_file: Option<PathBuf>,
    pub markdown_file: Option<PathBuf>,
    pub gitlab_sast_file: Option<PathBuf>,
    pub excluded: Vec<String>,
    pub plan_scope: rustmaninoff_parser_terraform::PlanScope,
    pub helm_values: Vec<PathBuf>,
    pub include_helm_tests: bool,
    pub helm_allow_remote: bool,
    pub kustomize_allow_remote: bool,
    /// Run the opt-in narrow secret pattern scan.
    pub secrets: bool,
    /// --framework secrets alone: run only the secret scan.
    pub secrets_only: bool,
    pub baseline: Option<PathBuf>,
    pub show_suppressed: bool,
    pub secrets_allowlist: Vec<String>,
}

pub struct ScanResult {
    pub findings: Vec<rustmaninoff_engine::Finding>,
    pub diagnostics: Vec<Diagnostic>,
    pub scanned_files: usize,
    pub exit_code: i32,
}

#[derive(Clone, Debug, Default)]
struct GithubReportOptions {
    summary_path: Option<PathBuf>,
    summary_sarif: Option<String>,
    annotations: bool,
    annotation_limit: usize,
}

pub fn execute(cli: Cli) -> anyhow::Result<i32> {
    match cli.command {
        Command::Scan(args) => {
            if args.annotation_limit > MAX_ANNOTATION_LIMIT {
                anyhow::bail!(
                    "--annotation-limit must be between 0 and {MAX_ANNOTATION_LIMIT} (got {})",
                    args.annotation_limit
                );
            }
            let create_baseline = args.create_baseline.clone();
            let github_opts = GithubReportOptions {
                summary_path: args.github_summary.clone(),
                summary_sarif: args.summary_sarif.clone(),
                annotations: args.annotations,
                annotation_limit: args.annotation_limit,
            };
            let mut request = request_from_args(args)?;
            if let Some(baseline_out) = create_baseline {
                request.baseline = None;
                let result = scan(&request)?;
                let count = write_baseline_file(&baseline_out, &result.findings, &request.path)?;
                println!(
                    "Wrote {count} baseline entries to {}",
                    baseline_out.display()
                );
                return Ok(0);
            }
            let result = scan(&request)?;
            emit(&request, &result, &github_opts)?;
            Ok(result.exit_code)
        }
        Command::Baseline(baseline_args) => match baseline_args.command {
            BaselineCommand::Create(args) => {
                let output = args.output;
                let scan_args = ScanArgs {
                    path: args.path,
                    framework: args.framework,
                    check: args.check,
                    skip_check: args.skip_check,
                    config: args.config,
                    output: None,
                    json_file: None,
                    sarif_file: None,
                    junit_file: None,
                    markdown_file: None,
                    gitlab_sast_file: None,
                    fail_on: args.fail_on,
                    external_checks_dir: args.external_checks_dir,
                    var_file: args.var_file,
                    show_unknown: false,
                    compact: false,
                    soft_fail: true,
                    show_passed: false,
                    baseline: None,
                    create_baseline: None,
                    show_suppressed: false,
                    plan_scope: args.plan_scope,
                    helm_values: args.helm_values,
                    include_helm_tests: args.include_helm_tests,
                    helm_allow_remote: args.helm_allow_remote,
                    kustomize_allow_remote: args.kustomize_allow_remote,
                    secrets: args.secrets,
                    secrets_allowlist: args.secrets_allowlist,
                    github_summary: None,
                    summary_sarif: None,
                    annotations: false,
                    annotation_limit: DEFAULT_ANNOTATION_LIMIT,
                };
                let mut request = request_from_args(scan_args)?;
                request.baseline = None;
                let result = scan(&request)?;
                let count = write_baseline_file(&output, &result.findings, &request.path)?;
                println!("Wrote {count} baseline entries to {}", output.display());
                Ok(0)
            }
        },
    }
}

pub fn scan(request: &ScanRequest) -> anyhow::Result<ScanResult> {
    // Load the built-in policies while files are discovered, parsed and expanded.
    let policy_loader = std::thread::spawn(|| {
        let _ = shared_policies();
    });
    let files = discover(&request.path, &request.excluded);
    let secrets_only = request.secrets_only;
    let chart_roots = if !secrets_only && request.frameworks.contains(&Framework::Helm) {
        discover_helm_charts(&request.path, &files)
    } else {
        Vec::new()
    };
    let kustomize_roots = if !secrets_only && request.frameworks.contains(&Framework::Kustomize) {
        discover_kustomize_roots(&request.path, &files)
    } else {
        Vec::new()
    };
    let kustomize_outputs: Vec<rustmaninoff_parser_k8s::kustomize::KustomizeOutput> =
        if kustomize_roots.is_empty() {
            Vec::new()
        } else {
            let opts = rustmaninoff_parser_k8s::kustomize::KustomizeOptions {
                allow_remote: request.kustomize_allow_remote,
                kustomize_bin: None,
            };
            kustomize_roots
                .par_iter()
                .map(|dir| rustmaninoff_parser_k8s::kustomize::build_overlay(dir, &opts))
                .collect()
        };
    // Raw manifests consumed by a successful Kustomize build are reported through the
    // rendered output, so they are not scanned again as plain Kubernetes files.
    let kustomize_inputs: std::collections::BTreeSet<PathBuf> = kustomize_outputs
        .iter()
        .flat_map(|item| item.inputs.iter().cloned())
        .collect();
    let kustomize_enabled = request.frameworks.contains(&Framework::Kustomize);
    let k8s_opts = rustmaninoff_parser_k8s::ParseOptions {
        include_helm_tests: request.include_helm_tests,
    };
    let tf_ctx = terraform_eval_context(request)?;
    let parsed: Vec<(PathBuf, String, ParseOutput)> = files
        .par_iter()
        .filter(|_| !secrets_only)
        .filter_map(|path| {
            let in_helm_chart = chart_roots.iter().any(|root| path.starts_with(root));
            if kustomize_enabled && rustmaninoff_parser_k8s::kustomize::is_kustomization_file(path)
            {
                return None;
            }
            if !kustomize_inputs.is_empty()
                && kustomize_inputs.contains(&path.canonicalize().unwrap_or_else(|_| path.clone()))
            {
                return None;
            }
            classify_and_parse(
                path,
                &request.frameworks,
                &tf_ctx,
                request.plan_scope,
                k8s_opts,
                in_helm_chart,
            )
            .map(|(source, output)| (path.clone(), source, output))
        })
        .collect();
    let mut scanned_files = parsed.len() + chart_roots.len() + kustomize_roots.len();
    let (tf_files, mut parsed): (Vec<(PathBuf, String)>, Vec<ParseOutput>) = parsed
        .into_iter()
        .map(|(path, source, output)| ((path, source), output))
        .unzip();
    parsed.extend(kustomize_outputs.into_iter().map(|item| item.output));
    if request.frameworks.contains(&Framework::Terraform) {
        rustmaninoff_parser_terraform::expand_scan(&tf_files, &mut parsed, &tf_ctx);
    }
    if !chart_roots.is_empty() {
        let helm_opts = rustmaninoff_parser_k8s::helm::HelmOptions {
            values_files: request.helm_values.clone(),
            include_helm_tests: request.include_helm_tests,
            allow_remote_charts: request.helm_allow_remote,
            helm_bin: None,
        };
        let helm_outputs: Vec<ParseOutput> = chart_roots
            .par_iter()
            .map(|chart_dir| rustmaninoff_parser_k8s::helm::render_chart(chart_dir, &helm_opts))
            .collect();
        parsed.extend(helm_outputs);
    }
    let mut resources = Vec::new();
    let mut diagnostics = Vec::new();
    let mut edges = Vec::new();
    for output in parsed {
        resources.extend(output.resources);
        diagnostics.extend(output.diagnostics);
        edges.extend(output.edges);
    }
    let _ = policy_loader.join();
    let policies = select_policies(request)?;
    let mut findings = evaluate(&resources, policies.as_ref());
    findings.extend(evaluate_graph(&resources, &edges, policies.as_ref()));
    if request.secrets {
        let (secret_findings, secret_files) = scan_secret_files(request, &files, secrets_only);
        findings.extend(secret_findings);
        if secrets_only {
            scanned_files = secret_files;
        }
    }
    if let Some(baseline_path) = &request.baseline {
        let baseline = load_baseline(baseline_path)?;
        apply_baseline(&mut findings, &baseline, Some(&request.path));
    }
    let failing = findings.iter().any(|finding| {
        finding.status == rustmaninoff_engine::Status::Failed && finding.severity >= request.fail_on
    });
    let exit_code = if request.soft_fail {
        0
    } else if failing || !diagnostics.is_empty() {
        1
    } else {
        0
    };
    Ok(ScanResult {
        findings,
        diagnostics,
        scanned_files,
        exit_code,
    })
}

fn request_from_args(args: ScanArgs) -> anyhow::Result<ScanRequest> {
    let raw_path = args.path.clone().unwrap_or_else(|| PathBuf::from("."));
    let path = raw_path.canonicalize().unwrap_or(raw_path);
    let config_dir = args
        .config
        .as_deref()
        .and_then(|p| p.parent().filter(|parent| !parent.as_os_str().is_empty()))
        .map(Path::to_path_buf)
        .unwrap_or_else(|| {
            if path.is_file() {
                path.parent().unwrap_or(&path).to_path_buf()
            } else {
                path.clone()
            }
        });
    let config = load_config(args.config.as_deref(), &path)?;
    let frameworks = match &args.framework {
        Some(value) => parse_frameworks(value)?,
        None => match config.as_ref().and_then(|item| item.frameworks.clone()) {
            Some(values) => values
                .iter()
                .map(|value| {
                    Framework::parse(value)
                        .ok_or_else(|| anyhow::anyhow!("unknown framework '{value}'"))
                })
                .collect::<anyhow::Result<Vec<_>>>()?,
            None => vec![
                Framework::Terraform,
                Framework::CloudFormation,
                Framework::Kubernetes,
                Framework::Helm,
                Framework::Kustomize,
                Framework::Docker,
            ],
        },
    };
    let secrets_requested = args.secrets
        || config.as_ref().is_some_and(|item| item.secrets)
        || frameworks.contains(&Framework::Secrets);
    let secrets_only = secrets_requested
        && !frameworks.is_empty()
        && frameworks.iter().all(|item| *item == Framework::Secrets);
    let mut frameworks = frameworks;
    frameworks.retain(|item| *item != Framework::Secrets);
    if secrets_only {
        frameworks = vec![
            Framework::Terraform,
            Framework::CloudFormation,
            Framework::Kubernetes,
            Framework::Helm,
            Framework::Kustomize,
            Framework::Docker,
        ];
    }
    let mut secrets_allowlist = config
        .as_ref()
        .map(|item| item.secrets_allowlist.clone())
        .unwrap_or_default();
    secrets_allowlist.extend(args.secrets_allowlist);
    let fail_on = args
        .fail_on
        .as_deref()
        .or_else(|| config.as_ref().and_then(|item| item.fail_on.as_deref()))
        .unwrap_or("HIGH");
    let fail_on =
        Severity::parse(fail_on).ok_or_else(|| anyhow::anyhow!("unknown severity '{fail_on}'"))?;
    let mut skip_checks = config
        .as_ref()
        .map(|item| item.skip_checks.clone())
        .unwrap_or_default();
    if let Some(value) = &args.skip_check {
        skip_checks.extend(split_csv(value));
    }
    let mut external_dirs = config
        .as_ref()
        .map(|item| item.external_checks_dirs.clone())
        .unwrap_or_default();
    external_dirs.extend(args.external_checks_dir);
    let mut excluded = DEFAULT_EXCLUDES
        .iter()
        .map(|item| (*item).to_string())
        .collect::<Vec<_>>();
    if let Some(config) = &config {
        excluded.extend(config.excluded_paths.clone());
    }
    let plan_scope = parse_plan_scope(&args.plan_scope)?;
    let mut helm_values = config
        .as_ref()
        .map(|item| item.helm_values.clone())
        .unwrap_or_default();
    helm_values.extend(args.helm_values);
    let include_helm_tests =
        args.include_helm_tests || config.as_ref().is_some_and(|item| item.include_helm_tests);
    let helm_allow_remote =
        args.helm_allow_remote || config.as_ref().is_some_and(|item| item.helm_allow_remote);
    let kustomize_allow_remote = args.kustomize_allow_remote
        || config
            .as_ref()
            .is_some_and(|item| item.kustomize_allow_remote);
    let checks = match args.check.as_deref() {
        Some(value) => split_csv(value),
        None => config
            .as_ref()
            .map(|item| item.checks.clone())
            .unwrap_or_default(),
    };
    let mut var_files = config
        .as_ref()
        .map(|item| {
            item.var_files
                .iter()
                .map(|p| {
                    if p.is_absolute() {
                        p.clone()
                    } else {
                        config_dir.join(p)
                    }
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    var_files.extend(args.var_file);
    let outputs = match args.output.as_deref() {
        Some(value) => split_csv(value),
        None => {
            let from_cfg = config
                .as_ref()
                .and_then(|item| item.output.as_ref())
                .map(|cfg| match cfg {
                    OutputConfig::One(value) => split_csv(value),
                    OutputConfig::Many(values) => {
                        values.iter().flat_map(|item| split_csv(item)).collect()
                    }
                })
                .unwrap_or_default();
            if from_cfg.is_empty() {
                vec!["cli".to_string()]
            } else {
                from_cfg
            }
        }
    };
    let show_suppressed =
        args.show_suppressed || config.as_ref().is_some_and(|item| item.show_suppressed);
    Ok(ScanRequest {
        path,
        frameworks,
        checks,
        skip_checks,
        fail_on,
        external_dirs,
        var_files,
        show_unknown: args.show_unknown || config.as_ref().is_some_and(|item| item.show_unknown),
        show_passed: args.show_passed || config.as_ref().is_some_and(|item| item.show_passed),
        compact: args.compact || config.as_ref().is_some_and(|item| item.compact),
        soft_fail: args.soft_fail || config.as_ref().is_some_and(|item| item.soft_fail),
        outputs,
        json_file: args.json_file,
        sarif_file: args.sarif_file,
        junit_file: args.junit_file,
        markdown_file: args.markdown_file,
        gitlab_sast_file: args.gitlab_sast_file,
        excluded,
        plan_scope,
        helm_values,
        include_helm_tests,
        helm_allow_remote,
        kustomize_allow_remote,
        secrets: secrets_requested,
        secrets_only,
        baseline: args.baseline.or_else(|| {
            config.as_ref().and_then(|item| {
                item.baseline.as_ref().map(|p| {
                    if p.is_absolute() {
                        p.clone()
                    } else {
                        config_dir.join(p)
                    }
                })
            })
        }),
        show_suppressed,
        secrets_allowlist,
    })
}

pub(crate) fn parse_plan_scope(
    value: &str,
) -> anyhow::Result<rustmaninoff_parser_terraform::PlanScope> {
    match value {
        "changes" => Ok(rustmaninoff_parser_terraform::PlanScope::Changes),
        "all" => Ok(rustmaninoff_parser_terraform::PlanScope::All),
        other => anyhow::bail!("unknown plan scope '{other}' (expected 'changes' or 'all')"),
    }
}

fn terraform_eval_context(
    request: &ScanRequest,
) -> anyhow::Result<rustmaninoff_parser_terraform::EvalContext> {
    let mut ctx = rustmaninoff_parser_terraform::EvalContext::from_env();
    for path in &request.var_files {
        let source = fs::read_to_string(path)
            .map_err(|err| anyhow::anyhow!("failed to read {}: {err}", path.display()))?;
        let values = rustmaninoff_parser_terraform::parse_tfvars(&source)
            .map_err(|err| anyhow::anyhow!("invalid tfvars {}: {err}", path.display()))?;
        ctx.merge_variables(values);
    }
    Ok(ctx)
}

fn load_config(explicit: Option<&Path>, scan_path: &Path) -> anyhow::Result<Option<FileConfig>> {
    let path = if let Some(explicit) = explicit {
        explicit.to_path_buf()
    } else {
        let candidate = scan_path.join(".rustmaninoff.yaml");
        if candidate.is_file() {
            candidate
        } else {
            return Ok(None);
        }
    };
    let meta = fs::symlink_metadata(&path)
        .map_err(|err| anyhow::anyhow!("failed to read {}: {err}", path.display()))?;
    if meta.file_type().is_symlink() {
        anyhow::bail!("refusing to read symlink config {}", path.display());
    }
    if meta.len() > MAX_POLICY_BYTES {
        anyhow::bail!("config {} exceeds 1MB", path.display());
    }
    let text = fs::read_to_string(&path)
        .map_err(|err| anyhow::anyhow!("failed to read {}: {err}", path.display()))?;
    if let Some(message) = input_limit(&text) {
        anyhow::bail!("config {}: {message}", path.display());
    }
    let config = serde_yaml::from_str(&text)
        .map_err(|err| anyhow::anyhow!("invalid config {}: {err}", path.display()))?;
    Ok(Some(config))
}

fn load_baseline(path: &Path) -> anyhow::Result<BaselineFile> {
    let meta = fs::symlink_metadata(path)
        .map_err(|err| anyhow::anyhow!("failed to read baseline {}: {err}", path.display()))?;
    if meta.file_type().is_symlink() {
        anyhow::bail!("refusing to read symlink baseline {}", path.display());
    }
    if meta.len() > MAX_SOURCE_BYTES {
        anyhow::bail!("baseline {} exceeds 10MB", path.display());
    }
    let text = fs::read_to_string(path)
        .map_err(|err| anyhow::anyhow!("failed to read baseline {}: {err}", path.display()))?;
    if let Some(message) = input_limit(&text) {
        anyhow::bail!("baseline {}: {message}", path.display());
    }
    parse_baseline(&text)
        .map_err(|err| anyhow::anyhow!("invalid baseline {}: {err}", path.display()))
}

fn write_baseline_file(
    path: &Path,
    findings: &[rustmaninoff_engine::Finding],
    scan_root: &Path,
) -> anyhow::Result<usize> {
    let baseline = baseline_from_findings(findings, Some(scan_root));
    let count = baseline.entries.len();
    let yaml = format_baseline(&baseline)
        .map_err(|err| anyhow::anyhow!("failed to serialize baseline: {err}"))?;
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent)
            .map_err(|err| anyhow::anyhow!("failed to create {}: {err}", parent.display()))?;
    }
    fs::write(path, yaml)
        .map_err(|err| anyhow::anyhow!("failed to write {}: {err}", path.display()))?;
    Ok(count)
}

fn parse_frameworks(value: &str) -> anyhow::Result<Vec<Framework>> {
    split_csv(value)
        .into_iter()
        .map(|item| {
            Framework::parse(&item).ok_or_else(|| anyhow::anyhow!("unknown framework '{item}'"))
        })
        .collect()
}

fn split_csv(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_string)
        .collect()
}

fn discover(root: &Path, excluded: &[String]) -> Vec<PathBuf> {
    let mut files = Vec::new();
    if root.is_file() {
        return vec![root.to_path_buf()];
    }
    walk(root, excluded, &mut files);
    files
}

fn walk(dir: &Path, excluded: &[String], out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_symlink() {
            continue;
        }
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if excluded.iter().any(|item| item == name.as_ref()) {
            continue;
        }
        if file_type.is_dir() {
            walk(&path, excluded, out);
        } else if file_type.is_file() && is_candidate(&path) {
            out.push(path);
        }
    }
}

fn is_candidate(path: &Path) -> bool {
    if is_dockerfile_name(path) {
        return true;
    }
    match path.extension().and_then(|ext| ext.to_str()) {
        Some("tf" | "tofu" | "tfvars" | "json" | "yaml" | "yml") => true,
        _ => {
            let name = path.to_string_lossy();
            name.ends_with(".tf.json")
                || name.ends_with(".tofu.json")
                || path.file_name().and_then(|n| n.to_str()) == Some("Kustomization")
        }
    }
}

pub(crate) fn is_dockerfile_name(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    // `Dockerfile.dockerignore` is BuildKit's per-Dockerfile ignore file, not a Dockerfile (#113).
    if lower.ends_with(".dockerignore") {
        return false;
    }
    lower == "dockerfile"
        || lower == "containerfile"
        || lower.starts_with("dockerfile.")
        || lower.starts_with("containerfile.")
        || lower.ends_with(".dockerfile")
}

fn discover_helm_charts(scan_root: &Path, files: &[PathBuf]) -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = files
        .iter()
        .filter(|path| path.file_name().and_then(|n| n.to_str()) == Some("Chart.yaml"))
        .filter_map(|path| path.parent().map(Path::to_path_buf))
        .collect();
    if roots.is_empty()
        && scan_root.is_file()
        && scan_root.file_name().and_then(|n| n.to_str()) == Some("Chart.yaml")
    {
        if let Some(parent) = scan_root.parent() {
            roots.push(parent.to_path_buf());
        }
    }
    roots.sort();
    roots.dedup();
    // Skip vendored subcharts under <parent>/charts/; helm template renders them with the parent.
    let all = roots.clone();
    roots
        .into_iter()
        .filter(|dir| {
            !all.iter()
                .any(|parent| parent != dir && dir.starts_with(parent.join("charts")))
        })
        .collect()
}

fn discover_kustomize_roots(scan_root: &Path, files: &[PathBuf]) -> Vec<PathBuf> {
    use rustmaninoff_parser_k8s::kustomize::{is_kustomization_file, kustomization_file};
    let mut dirs: Vec<PathBuf> = files
        .iter()
        .filter(|path| is_kustomization_file(path))
        .filter_map(|path| path.parent().map(Path::to_path_buf))
        .collect();
    if dirs.is_empty() && scan_root.is_file() && is_kustomization_file(scan_root) {
        if let Some(parent) = scan_root.parent() {
            dirs.push(parent.to_path_buf());
        }
    }
    dirs.sort();
    dirs.dedup();
    let canon = |p: &Path| p.canonicalize().unwrap_or_else(|_| p.to_path_buf());
    let known: std::collections::BTreeSet<PathBuf> = dirs.iter().map(|d| canon(d)).collect();
    // A kustomization referenced by another one (as a base, resource, or component)
    // is built as part of that parent, so only unreferenced roots are built.
    let mut referenced = std::collections::BTreeSet::new();
    for dir in &dirs {
        let Some(kfile) = kustomization_file(dir) else {
            continue;
        };
        let Ok(text) = fs::read_to_string(&kfile) else {
            continue;
        };
        let Ok(doc) = serde_yaml::from_str::<serde_yaml::Value>(&text) else {
            continue;
        };
        for key in ["resources", "bases", "components"] {
            let Some(list) = doc.get(key).and_then(|v| v.as_sequence()) else {
                continue;
            };
            for item in list {
                let Some(entry) = item.as_str() else {
                    continue;
                };
                if entry.contains("://") || entry.contains("::") {
                    continue;
                }
                let target = canon(&dir.join(entry));
                if target.is_dir() && known.contains(&target) && target != canon(dir) {
                    referenced.insert(target);
                }
            }
        }
    }
    dirs.into_iter()
        .filter(|dir| !referenced.contains(&canon(dir)))
        .collect()
}

fn classify_and_parse(
    path: &Path,
    frameworks: &[Framework],
    tf_ctx: &rustmaninoff_parser_terraform::EvalContext,
    plan_scope: rustmaninoff_parser_terraform::PlanScope,
    k8s_opts: rustmaninoff_parser_k8s::ParseOptions,
    in_helm_chart: bool,
) -> Option<(String, ParseOutput)> {
    let meta = fs::symlink_metadata(path).ok()?;
    let file_type = meta.file_type();
    if file_type.is_symlink() || !file_type.is_file() {
        return None;
    }
    if meta.len() > MAX_SOURCE_BYTES {
        return Some((
            String::new(),
            skipped_file(path, "file exceeds 10MB and was skipped"),
        ));
    }
    let source = fs::read_to_string(path).ok()?;
    if source.len() as u64 > MAX_SOURCE_BYTES {
        return Some((
            String::new(),
            skipped_file(path, "file exceeds 10MB and was skipped"),
        ));
    }
    if let Some(message) = input_limit(&source) {
        return Some((String::new(), skipped_file(path, message)));
    }
    let kind = detect(path, &source)?;
    if in_helm_chart && kind == Framework::Kubernetes {
        return None;
    }
    if !frameworks.contains(&kind) {
        return None;
    }
    let output = match kind {
        Framework::Terraform => {
            rustmaninoff_parser_terraform::parse_file_with_context(path, &source, tf_ctx)
        }
        Framework::TerraformPlan => {
            rustmaninoff_parser_terraform::parse_plan_with_scope(path, &source, plan_scope)
        }
        Framework::CloudFormation => rustmaninoff_parser_cfn::parse_file(path, &source),
        Framework::Kubernetes => {
            rustmaninoff_parser_k8s::parse_file_with_options(path, &source, k8s_opts)
        }
        Framework::Helm | Framework::Kustomize | Framework::Secrets => return None,
        Framework::Docker => rustmaninoff_parser_docker::parse_file(path, &source),
    };
    Some((source, output))
}

fn skipped_file(path: &Path, message: &str) -> ParseOutput {
    ParseOutput {
        resources: Vec::new(),
        diagnostics: vec![Diagnostic {
            file: path.to_path_buf(),
            line: 1,
            message: message.to_string(),
        }],
        edges: Vec::new(),
    }
}

fn detect(path: &Path, source: &str) -> Option<Framework> {
    if is_dockerfile_name(path) {
        return Some(Framework::Docker);
    }
    let name = path.to_string_lossy();
    if name.ends_with(".tf")
        || name.ends_with(".tf.json")
        || name.ends_with(".tofu")
        || name.ends_with(".tofu.json")
    {
        return Some(Framework::Terraform);
    }
    let trimmed = source.trim_start();
    if trimmed.contains("AWSTemplateFormatVersion") || has_cfn_resources(trimmed) {
        return Some(Framework::CloudFormation);
    }
    if trimmed.contains("\nkind:")
        || trimmed.starts_with("kind:")
        || trimmed.contains("apiVersion:")
    {
        return Some(Framework::Kubernetes);
    }
    if name.ends_with(".tfplan.json")
        || (name.ends_with(".json") && rustmaninoff_parser_terraform::looks_like_plan(source))
    {
        return Some(Framework::TerraformPlan);
    }
    if name.ends_with(".json") && trimmed.contains("\"resource\"") {
        return Some(Framework::Terraform);
    }
    None
}

fn has_cfn_resources(source: &str) -> bool {
    source.contains("\nResources:")
        || source.starts_with("Resources:")
        || source.contains("\"Resources\"")
}

pub fn builtin_policies() -> Result<Vec<Policy>, PolicyError> {
    Ok(shared_policies()?.to_vec())
}

fn shared_policies() -> Result<&'static [Policy], PolicyError> {
    static CACHE: OnceLock<Result<Vec<Policy>, String>> = OnceLock::new();
    match CACHE.get_or_init(load_builtin_policies) {
        Ok(policies) => Ok(policies.as_slice()),
        Err(err) => Err(PolicyError::Invalid(err.clone())),
    }
}

fn load_builtin_policies() -> Result<Vec<Policy>, String> {
    let mut policies = Vec::new();
    collect_embedded(&POLICIES, &mut policies).map_err(|err| err.to_string())?;
    policies.sort_by(|left, right| left.id.cmp(&right.id).then(left.name.cmp(&right.name)));
    Ok(policies)
}

fn select_policies(request: &ScanRequest) -> anyhow::Result<std::borrow::Cow<'static, [Policy]>> {
    let shared = shared_policies().map_err(|err| anyhow::anyhow!(err.to_string()))?;
    if request.external_dirs.is_empty()
        && request.checks.is_empty()
        && request.skip_checks.is_empty()
    {
        return Ok(std::borrow::Cow::Borrowed(shared));
    }
    let mut policies = shared.to_vec();
    for dir in &request.external_dirs {
        policies.extend(load_policy_dir(dir).map_err(|err| anyhow::anyhow!(err.to_string()))?);
    }
    if !request.checks.is_empty() {
        policies.retain(|policy| {
            request
                .checks
                .iter()
                .any(|id| policy.id.as_ref() == id.as_str())
        });
    }
    if !request.skip_checks.is_empty() {
        policies.retain(|policy| {
            !request
                .skip_checks
                .iter()
                .any(|id| policy.id.as_ref() == id.as_str())
        });
    }
    Ok(std::borrow::Cow::Owned(policies))
}

fn collect_embedded(dir: &Dir<'_>, out: &mut Vec<Policy>) -> Result<(), PolicyError> {
    for entry in dir.entries() {
        match entry {
            include_dir::DirEntry::Dir(child) => collect_embedded(child, out)?,
            include_dir::DirEntry::File(file) => {
                let path = file.path();
                let ext = path.extension().and_then(|ext| ext.to_str()).unwrap_or("");
                if ext != "yaml" && ext != "yml" {
                    continue;
                }
                let text = file.contents_utf8().ok_or_else(|| {
                    PolicyError::Invalid(format!("{} is not utf-8", path.display()))
                })?;
                let policy = rustmaninoff_engine::parse_policy(text)
                    .map_err(|err| PolicyError::Invalid(format!("{}: {err}", path.display())))?;
                out.push(policy);
            }
        }
    }
    Ok(())
}

fn emit(
    request: &ScanRequest,
    result: &ScanResult,
    github: &GithubReportOptions,
) -> anyhow::Result<()> {
    let options = RenderOptions {
        show_passed: request.show_passed,
        show_unknown: request.show_unknown,
        show_suppressed: request.show_suppressed,
        compact: request.compact,
    };
    for output in &request.outputs {
        match output.as_str() {
            "cli" | "text" => {
                print!(
                    "{}",
                    render_text(&result.findings, &result.diagnostics, &options)
                );
            }
            "json" => write_output(
                &render_json(&result.findings, &result.diagnostics),
                request.json_file.as_deref(),
            )?,
            "sarif" => write_output(
                &render_sarif(
                    &result.findings,
                    &SarifOptions {
                        scan_root: Some(&request.path),
                        show_suppressed: request.show_suppressed,
                    },
                ),
                request.sarif_file.as_deref(),
            )?,
            "junit" => write_output(
                &render_junit(&result.findings, &result.diagnostics),
                request.junit_file.as_deref(),
            )?,
            "markdown" => write_output(
                &render_markdown(
                    &result.findings,
                    &result.diagnostics,
                    Some(&request.path),
                    &options,
                ),
                request.markdown_file.as_deref(),
            )?,
            "gitlab-sast" => write_output(
                &render_gitlab_sast(&result.findings, Some(&request.path)),
                request.gitlab_sast_file.as_deref(),
            )?,
            other => anyhow::bail!("unknown output '{other}'"),
        }
    }
    if github.annotations {
        print!(
            "{}",
            render_github_annotations(
                &result.findings,
                &result.diagnostics,
                &GithubAnnotationOptions {
                    scan_root: Some(&request.path),
                    fail_on: request.fail_on,
                    limit: github.annotation_limit,
                },
            )
        );
    }
    if let Some(summary_path) = &github.summary_path {
        let sarif_ref = github
            .summary_sarif
            .as_deref()
            .or_else(|| request.sarif_file.as_deref().and_then(|path| path.to_str()));
        let repo = std::env::var("GITHUB_REPOSITORY").ok();
        let run_id = std::env::var("GITHUB_RUN_ID").ok();
        let markdown = render_github_summary(
            &result.findings,
            &result.diagnostics,
            &GithubSummaryOptions {
                scan_root: Some(&request.path),
                scanned_files: result.scanned_files,
                fail_on: request.fail_on,
                sarif_file: sarif_ref,
                repository: repo.as_deref(),
                run_id: run_id.as_deref(),
            },
        );
        append_output(&markdown, summary_path)?;
    }
    Ok(())
}

/// Scan IaC files for narrow secret patterns (opt-in, issue #7).
///
/// Returns the findings and the number of files read. Files are limited to the
/// frameworks selected for the scan unless the secret scan runs alone.
fn scan_secret_files(
    request: &ScanRequest,
    files: &[PathBuf],
    secrets_only: bool,
) -> (Vec<rustmaninoff_engine::Finding>, usize) {
    use rustmaninoff_engine::{secret_file_kind, SecretFileKind};
    let fw = &request.frameworks;
    let allow_tf = secrets_only || fw.contains(&Framework::Terraform);
    let allow_docker = secrets_only || fw.contains(&Framework::Docker);
    let allow_yaml = secrets_only
        || fw.contains(&Framework::Kubernetes)
        || fw.contains(&Framework::Helm)
        || fw.contains(&Framework::Kustomize)
        || fw.contains(&Framework::CloudFormation);
    let allow_json = allow_tf || allow_yaml;
    let root = if request.path.is_file() {
        request
            .path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| request.path.clone())
    } else {
        request.path.clone()
    };
    let selected: Vec<(PathBuf, SecretFileKind)> = files
        .iter()
        .filter_map(|path| {
            let kind = secret_file_kind(path)?;
            let allowed = match kind {
                SecretFileKind::Terraform => allow_tf,
                SecretFileKind::Dockerfile => allow_docker,
                SecretFileKind::Yaml => allow_yaml,
                SecretFileKind::Json => allow_json,
            };
            if !allowed {
                return None;
            }
            let rel = path
                .strip_prefix(&root)
                .unwrap_or(path)
                .to_string_lossy()
                .replace('\\', "/");
            if request
                .secrets_allowlist
                .iter()
                .any(|pattern| allowlist_matches(pattern, &rel))
            {
                return None;
            }
            Some((path.clone(), kind))
        })
        .collect();
    let count = selected.len();
    let mut findings: Vec<rustmaninoff_engine::Finding> = selected
        .par_iter()
        .filter_map(|(path, kind)| {
            let meta = fs::symlink_metadata(path).ok()?;
            if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_SOURCE_BYTES {
                return None;
            }
            let source = fs::read_to_string(path).ok()?;
            if input_limit(&source).is_some() {
                return None;
            }
            Some(rustmaninoff_engine::scan_secrets(path, &source, *kind))
        })
        .flatten()
        .collect();
    if !request.checks.is_empty() {
        findings.retain(|finding| {
            request
                .checks
                .iter()
                .any(|id| finding.check_id.as_ref() == id.as_str())
        });
    }
    if !request.skip_checks.is_empty() {
        findings.retain(|finding| {
            !request
                .skip_checks
                .iter()
                .any(|id| finding.check_id.as_ref() == id.as_str())
        });
    }
    findings.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then(a.start_line.cmp(&b.start_line))
            .then(a.check_id.cmp(&b.check_id))
    });
    (findings, count)
}

/// Match an allowlist entry against a scan-root-relative path.
///
/// An entry matches the full relative path, a path prefix directory, any single
/// path component, or a glob where `*` stays inside one segment and `**` spans segments.
fn allowlist_matches(pattern: &str, rel: &str) -> bool {
    let pattern = pattern
        .trim()
        .trim_start_matches("./")
        .trim_end_matches('/');
    if pattern.is_empty() {
        return false;
    }
    if pattern == rel || rel.starts_with(&format!("{pattern}/")) {
        return true;
    }
    if !pattern.contains('*') {
        return !pattern.contains('/') && rel.split('/').any(|part| part == pattern);
    }
    let anchored = if pattern.contains('/') {
        pattern.to_string()
    } else {
        format!("**/{pattern}")
    };
    glob_match(anchored.as_bytes(), rel.as_bytes())
}

/// Glob match on bytes: wildcards stay within one path segment, a double star spans segments.
fn glob_match(pattern: &[u8], text: &[u8]) -> bool {
    if pattern.is_empty() {
        return text.is_empty();
    }
    match pattern[0] {
        b'*' if pattern.len() > 1 && pattern[1] == b'*' => {
            let rest = if pattern.len() > 2 && pattern[2] == b'/' {
                &pattern[3..]
            } else {
                &pattern[2..]
            };
            if glob_match(rest, text) {
                return true;
            }
            for i in 0..text.len() {
                if glob_match(rest, &text[i + 1..]) {
                    return true;
                }
            }
            false
        }
        b'*' => {
            if glob_match(&pattern[1..], text) {
                return true;
            }
            let mut i = 0;
            while i < text.len() && text[i] != b'/' {
                if glob_match(&pattern[1..], &text[i + 1..]) {
                    return true;
                }
                i += 1;
            }
            false
        }
        b'?' => !text.is_empty() && text[0] != b'/' && glob_match(&pattern[1..], &text[1..]),
        c => !text.is_empty() && text[0] == c && glob_match(&pattern[1..], &text[1..]),
    }
}

fn append_output(text: &str, path: &Path) -> anyhow::Result<()> {
    use std::io::Write;
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|err| anyhow::anyhow!("failed to open {}: {err}", path.display()))?;
    file.write_all(text.as_bytes())
        .map_err(|err| anyhow::anyhow!("failed to write {}: {err}", path.display()))
}

fn write_output(text: &str, path: Option<&Path>) -> anyhow::Result<()> {
    match path {
        Some(path) => fs::write(path, text)
            .map_err(|err| anyhow::anyhow!("failed to write {}: {err}", path.display())),
        None => {
            println!("{text}");
            Ok(())
        }
    }
}

#[cfg(test)]
mod baseline_tests;
#[cfg(test)]
mod coverage;
#[cfg(test)]
mod github_tests;
#[cfg(test)]
mod helm_tests;
#[cfg(test)]
mod kustomize_tests;
#[cfg(test)]
mod pack_tests;
#[cfg(test)]
mod plan_sensitive_tests;
#[cfg(test)]
mod plan_tests;
#[cfg(test)]
mod safety_tests;
