# Changelog

## 0.15.0 - 2026-12-30

Output schemas with golden files, plus two new output formats: Markdown and GitLab SAST. Closes ROADMAP milestone 0.14.0 (output schemas, plus two more formats), shipped as 0.15.0 because 0.14.0 was already released.

### Added

- Golden files for CLI text, JSON, SARIF 2.1.0, JUnit, Markdown, and GitLab SAST under `testdata/outputs/golden/`, produced by one fixed scan of `testdata/outputs/` (Terraform, Kubernetes, and a Dockerfile). `crates/cli/tests/outputs_e2e.rs` reruns that scan and fails on any diff. Absolute checkout paths are normalized to `TESTROOT`, the tool version to `VERSION`, and the GitLab SAST scan time is fixed with `SOURCE_DATE_EPOCH`, so the goldens only change when an output format changes. Refresh them on purpose with `UPDATE_GOLDEN=1`.
- [docs/outputs.md](docs/outputs.md): the six formats, their file flags, exit codes `0` / `1` / `2`, severities, and the field list and schema version of JSON, SARIF 2.1.0, and JUnit.
- `--output markdown`: one Markdown document with a summary table and the failed checks grouped by file (one table per file with line, severity, check id, resource, and description), plus parse errors. `--markdown-file PATH` writes it to a file.
- `--output gitlab-sast`: a GitLab SAST security report (schema version `15.2.1`) for the merge request security widget. Each failed check becomes a vulnerability with a stable id, severity mapped to `Low`, `Medium`, `High`, or `Critical`, and `location.file` / `start_line` / `end_line` relative to the scan root. Identifiers use the analyzer type `rustmaninoff_rule`; no CVE identifier is invented. `--gitlab-sast-file PATH` writes it to a file (for example `gl-sast-report.json`).
- Both new formats are documented in `docs/outputs.md` next to the golden files, and are accepted in the `output` key of `.rustmaninoff.yaml` and in the GitHub Action `output` input (see ACTION.md).
- Minor closer: `--output cli,json,sarif,junit,markdown,gitlab-sast` runs in one scan and every golden matches.

Catalog unchanged: **577** misconfiguration checks, plus 9 opt-in secret patterns.

## 0.14.0 - 2026-12-28

Baselines for brownfield adoption and the remaining `.rustmaninoff.yaml` config keys. Closes [#58](https://github.com/jose-compu/rustmaninoff/issues/58) and ROADMAP milestone 0.11.0.

### Added

- YAML baseline file format (`version: 1`, `entries`) where each entry records `check_id`, `resource` address, and optional `file` path (automatically included when the resource address is not unique across scanned files or for secret findings).
- `rustmaninoff baseline create [PATH] -o .rustmaninoff-baseline.yaml` and `rustmaninoff scan --create-baseline PATH` to snapshot current failures into a baseline file and exit 0.
- `--baseline PATH` (and `baseline: PATH` in `.rustmaninoff.yaml`) to suppress matching failures from the failure count and exit code so existing repos can land CI without fixing legacy findings first.
- `--show-suppressed` (and `show_suppressed: true` in `.rustmaninoff.yaml`) to include baseline-suppressed findings in CLI text and SARIF 2.1.0 output (omitted from the failure count and default output).
- Baseline suppression for opt-in secret findings (`RMN_SECRET_*`), recording the redacted resource preview and file path without ever writing raw secret values into the baseline file.
- Remaining `.rustmaninoff.yaml` config keys for previously CLI-only flags: `checks`, `soft_fail`, `output` (string or list), `var_files`, `show_passed`, `show_suppressed`, and `baseline`. CLI flags continue to override or extend config values.
- Regression fixture under `testdata/baseline/brownfield/` and end-to-end tests proving a brownfield repo exits 0 under its baseline, exits 1 when any baseline entry is removed, and suppresses opt-in secret findings without leaking raw tokens.

Catalog unchanged: **577** misconfiguration checks, plus 9 opt-in secret patterns.

## 0.13.0 - 2026-12-20

Opt-in narrow secret patterns in IaC files.

### Added

- Narrow secret pattern scan ([#7](https://github.com/jose-compu/rustmaninoff/issues/7)), off by default. Enable it with `--framework secrets` (secret scan only when listed alone, combined with other frameworks otherwise), `--secrets`, `--framework ...,secrets`, or `secrets: true` in `.rustmaninoff.yaml`.
- Nine fixed patterns over `.tf`, `.tofu`, `.tfvars`, `.tf.json`, `.tfvars.json`, Kubernetes and CloudFormation YAML, and Dockerfiles: `RMN_SECRET_1` AWS access key ids (`AKIA` / `ASIA`), `RMN_SECRET_2` GitHub tokens, `RMN_SECRET_3` GitLab tokens, `RMN_SECRET_4` Slack tokens, `RMN_SECRET_5` PEM private key headers, `RMN_SECRET_6` JWT shape (MEDIUM), `RMN_SECRET_7` `user:password@` URLs, `RMN_SECRET_8` Stripe secret and restricted keys, and `RMN_SECRET_9` hardcoded credential assignments. References and placeholder values are not reported as hardcoded credentials.
- Redaction: findings carry only a redacted preview such as `secret:AKIA****`. The matched value is never written to CLI, JSON, SARIF, JUnit, the GitHub Actions job summary, or inline PR annotations, which all receive secret findings through the existing reporters.
- Comments are skipped. Inline skips (`# checkov:skip=RMN_SECRET_1:reason`, `rustmaninoff:skip=RMN_SECRET_*`, `rustmaninoff:skip=secrets`) on the same or previous line mark the finding skipped. `--secrets-allowlist PATH_OR_GLOB` (repeatable) and `secrets_allowlist` in the config exclude paths. `--check` and `--skip-check` apply to the `RMN_SECRET_*` ids.
- Fixtures under `testdata/secrets/` with planted keys in Terraform, tfvars, Kubernetes, CloudFormation, and Dockerfile files, and end-to-end tests proving a default scan does not report them and that no output format prints a planted value.

Out of scope: entropy scoring, git history scanning, and Trivy secret rule parity. Baseline suppression arrives with the baseline file.

Catalog unchanged: **577** misconfiguration checks, plus 9 opt-in secret patterns.

## 0.12.0 - 2026-12-19

Kustomize overlay rendering.

### Added

- Kustomize overlay rendering ([#3](https://github.com/jose-compu/rustmaninoff/issues/3)): `Framework::Kustomize` and `--framework kustomize`. Directories with `kustomization.yaml`, `kustomization.yml`, or `Kustomization` are auto-detected in default scans and built with `kustomize build` when `kustomize` is on `PATH`. Only kustomizations that no other kustomization references (overlay roots) are built.
- Rendered manifests are evaluated with the `CKV_K8S_*` checks and reported on the overlay kustomization file with framework `kustomize`. Raw manifests consumed by a successful build are not scanned again as plain Kubernetes files.
- Remote bases, resources, and components (`https://`, `http://`, `git::`, `ssh://`, `git@`, `oci://`, host shorthands such as `github.com/`, and `helmCharts` repositories), including those in nested local bases, are refused with a diagnostic unless `--kustomize-allow-remote` (or `kustomize_allow_remote: true` in `.rustmaninoff.yaml`) is set.
- A missing `kustomize` binary, or a failed `kustomize build`, produces a diagnostic instead of a crash; the raw manifests are still scanned as Kubernetes.
- Fixtures under `testdata/kustomize/`: a local overlay fails the same `CKV_K8S_*` ids as the built YAML, a remote base is blocked by default, and a missing binary yields a diagnostic.

Catalog unchanged: **577** checks.

## 0.11.0 - 2026-12-18

GitHub Actions reporting for every scan: Markdown job summaries, inline PR annotations, and cleaner SARIF fingerprints.

### Added

- GitHub Actions Markdown job summary via `--github-summary PATH` (and `--summary-sarif PATH`): renders scanned file and check counts, a severity breakdown table, the top 25 failed findings ordered by severity, parse errors when present, and links to the SARIF report / GitHub Code Scanning and workflow run. Always written even when the scan fails with exit code 1.
- Inline PR and workflow annotations via `--annotations` and `--annotation-limit N` (default `10`, max `1000`): emits `::error`, `::warning`, and `::notice` workflow commands with file, line, `endLine`, check ID, and resource, plus one overflow notice when findings exceed the limit.
- All untrusted finding text in job summaries and workflow commands is escaped (table pipes, HTML, backticks, control characters, bidirectional overrides, and workflow command property delimiters).
- GitHub Action (`action.yml`) inputs `summary` (default `true`), `annotations` (default `true`), `annotation-limit` (default `10`), and `findings` output with the failed check count.
- Stable, line-number-independent `partialFingerprints["rustmaninoffFingerprint/v1"]` on every SARIF 2.1.0 result so moving lines above a resource does not close and reopen Code Scanning alerts.

### Changed

- SARIF 2.1.0 output deduplicates exact duplicate findings, includes `endLine` on multi-line regions, and defaults rule `helpUri` to `https://rustmaninoff.dev/`.
- Rustmaninoff's own CI `scan` job dogfoods `--github-summary` and `--annotations`.

Catalog unchanged: **577** checks.

## 0.10.0 - 2026-12-18

Helm 3 chart rendering, strict Kubernetes manifest detection, and default skipping of Helm test hooks.

### Added

- Helm 3 chart rendering ([#3](https://github.com/jose-compu/rustmaninoff/issues/3)): detects `Chart.yaml` in default scans (and via `--framework helm`), renders charts with `helm template` using default values plus repeatable `--helm-values` files, and evaluates the rendered manifests against Kubernetes checks.
- Skips `CKV_K8S_21` (default namespace) on Helm-managed output, matching Checkov.
- Skips Helm charts with a diagnostic when the `helm` binary is missing from `PATH`.
- Remote chart dependency fetching is disabled by default; pass `--helm-allow-remote` (or `helm_allow_remote: true` in `.rustmaninoff.yaml`) to allow `helm template --dependency-update`.
- Helm test hook skipping ([#108](https://github.com/jose-compu/rustmaninoff/issues/108)): resources annotated `helm.sh/hook` containing `test` (including `test-success`, `test-failure`) or located under `templates/tests/` are skipped by default and reported as `SKIPPED` with reason `helm test hook` in CLI, JSON, and SARIF 2.1.0 (`suppressions[].justification`). Pass `--include-helm-tests` (or `include_helm_tests: true`) to scan them.

### Fixed

- Kubernetes parser now requires top-level string `apiVersion` and `kind` on every document ([#107](https://github.com/jose-compu/rustmaninoff/issues/107)). Helm `values.yaml` and other non-manifest YAML files no longer produce `Deployment.unnamed` false positives.

Catalog unchanged: **577** checks.

## 0.9.2 - 2026-12-17

Terraform static evaluation goes further, and the CI benchmark gate is steadier.

### Added

- `dynamic` blocks are expanded when their `for_each` is statically known (a literal, a variable default, a local or a module input). Checks see the generated nested blocks, including `iterator` names and `.key` / `.value`. An unknown `for_each` keeps the block unknown, with no crash.
- Static evaluation of common Terraform functions: `merge`, `lookup`, `length`, `format`, `concat`, `tostring`, `tonumber`, `tobool`, `coalesce`, `coalescelist`, `lower`, `upper`, `trimspace`, `join`, `split`, `keys`, `values`, `contains`, `compact`, `flatten`, `distinct`, `element`, `toset`, `tolist` and `tomap`. A call with an unknown argument stays unknown.

### Changed

- The CI benchmark samples the baseline and pull request binaries interleaved, 7 runs each. A regression must be above 15% and at least 3 ms slower, and a failing scenario is re-measured once with twice the samples before the job fails.
- `docs/fidelity.md` lists the evaluated expressions and the known limits.

Catalog unchanged: **577** checks.

## 0.9.1 - 2026-12-17

False-positive fixes found on real repositories.

### Fixed

- `CKV_K8S_23` honors the pod-level `securityContext` as Checkov does: `runAsNonRoot: true` or `runAsUser >= 1` on the pod applies to every container that does not override it ([#109](https://github.com/jose-compu/rustmaninoff/issues/109)).
- `CKV_AWS_49` ignores `Deny` statements. Only `Allow` statements (the default when `effect` is omitted) with a `*` action fail ([#110](https://github.com/jose-compu/rustmaninoff/issues/110)).
- `CKV_DOCKER_7` no longer flags `FROM builder` when `builder` is a stage alias declared earlier in the same Dockerfile (case-insensitive) ([#111](https://github.com/jose-compu/rustmaninoff/issues/111)).
- `CKV_DOCKER_10` accepts `WORKDIR` paths that start with a variable, such as `$GOPATH/src/app` or `${APP_HOME}` ([#114](https://github.com/jose-compu/rustmaninoff/issues/114)).
- Multi-document Kubernetes YAML: each document's line range now ends at its own `---` separator instead of the end of the file, so findings, SARIF regions and skip windows stay inside the document ([#119](https://github.com/jose-compu/rustmaninoff/issues/119)).

Each fix has a regression test. Catalog unchanged: **577** checks.

## 0.9.0 — 2026-12-14

Closes milestone 0.9.0 ([#17](https://github.com/jose-compu/rustmaninoff/issues/17), [#19](https://github.com/jose-compu/rustmaninoff/issues/19)).

### Added

- Local modules: `module` blocks with a `./` or `../` source are expanded, including nested modules and module `count` / `for_each` (`module.twice[0]`, `module.each["x"]`). Resources are reported as `module.<name>.<type>.<resource>`.
- Module inputs override variable defaults and are evaluated in resource expressions.
- Static `count` expands to `type.name[0]`, `type.name[1]`, ...; static `for_each` (set, list or map of literals) expands to `type.name["key"]`. `count.index`, `each.key` and `each.value` are resolved in attributes. `count = 0` yields no resource. An unknown `count` or `for_each` keeps a single resource.
- Graph edges from references that go through `var`, `local` or `module.<name>` (for example a logging resource that points at `module.s3.bucket_id`).

### Changed

- Plan scans report child-module resources in Checkov's format (`module.child.aws_s3_bucket.logs` instead of `aws_s3_bucket.module.child.logs`).
- A module directory that a local module calls is reported through its module instances, not also as a standalone copy.

### Diagnostics

- Registry and git module sources are not loaded and produce a diagnostic. There is no network access.
- A local module whose directory is missing, or a module without a literal `source`, produces a diagnostic. The scan continues.

Catalog unchanged: **577** checks.

## 0.8.0 — 2026-12-12

Closes milestone 0.8.0.

### Added

- Dockerfile parser: `ENV` and `ARG` instructions are attributes (`ENV.value`, `ARG.value`, raw text), and each `RUN` keeps its raw text in `RUN.value`.
- `CKV2_DOCKER_5`, `6`, `12`, `14`, `16` with Checkov's regexes: `PYTHONHTTPSVERIFY=0`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `NPM_CONFIG_STRICT_SSL=false`, `GIT_SSL_NO_VERIFY` and `PIP_TRUSTED_HOST` set by `ENV`, `ARG`, or on a `RUN` line (including `export`). Docker graph coverage is 17/17.
- Terraform `CKV_AWS_34` (CloudFront `allow-all` viewer protocol), `70` (S3 policy with a `*` principal and no narrowing condition), `121` (Config aggregator in all regions), `192` (WAFv2 Log4j managed rule), `208` (MQ broker version), `250` (RDS PostgreSQL `log_fdw` versions), `256` (DLM cross-region copy with CMK), `274` (AdministratorAccess attachment), `342` (WAF rule without action), `375` (S3 ACL global view), `385` (SNS cross-account principal without condition), `387` (SQS public wildcard). Each has pass and fail fixtures. `CKV_AWS_34` existed only for CloudFormation before.
- `docs/fidelity.md`: separate rows for the 928-id Terraform resource directory (all clouds, 352/928) and `CKV_AWS_*` (352/361); an "expressible" column; an engine-exclusion table naming the missing feature for `CKV_AWS_45`, `165`, `287`–`290`, `355`, `379`, `393` and `CKV2_K8S_1`–`6`.

### Changed

- `CKV2_DOCKER_1`–`17` `RUN` conditions read `RUN.value`, so a `$VAR` elsewhere on the line no longer turns a finding into unknown.
- Policy regexes compile on first use instead of at load time, so a larger catalog does not add startup time to every scan.
- The Terraform coverage rows count Terraform policies only; a CloudFormation-only id no longer counts toward Terraform coverage.

### Fixed

- `Dockerfile.dockerignore` (and any `*.dockerignore`) is no longer discovered as a Dockerfile ([#113](https://github.com/jose-compu/rustmaninoff/issues/113)).

Existing scans can report new findings under the new ids. Catalog: **577** checks (Terraform 385, CloudFormation 51, Kubernetes 113, Docker 28).

## 0.7.3 — 2026-12-11

- Ten new Dockerfile graph checks with Checkov's meaning. A `RUN` instruction fails when it:
  - runs `wget` with `--no-check-certificate` (`CKV2_DOCKER_3`);
  - runs `pip` or `pip3` with `--trusted-host` (`CKV2_DOCKER_4`);
  - runs `apk` with `--allow-untrusted` (`CKV2_DOCKER_7`);
  - runs `apt-get` with `--allow-unauthenticated` (`CKV2_DOCKER_8`) or `--force-yes` (`CKV2_DOCKER_11`);
  - runs `dnf`, `tdnf` or `yum` with `--nogpgcheck` (`CKV2_DOCKER_9`);
  - runs `rpm` with `--nodigest`, `--nosignature`, `--noverify` or `--nofiledigest` (`CKV2_DOCKER_10`);
  - sets `strict-ssl` to false with `npm` or `yarn` (`CKV2_DOCKER_13`);
  - sets `sslverify` to false with `yum-config-manager` or `dnf config-manager` (`CKV2_DOCKER_15`);
  - runs `chpasswd` (`CKV2_DOCKER_17`).
  Line continuations are joined with a space, so a flag on a continued line is seen.
- `docs/fidelity.md`: Docker graph coverage is **12/17 (70.6%)**, up from 2/17. The remaining five (`CKV2_DOCKER_5`, `6`, `12`, `14`, `16`) read `ENV`/`ARG` values and stay on the roadmap. Docker attribute stays **11/11**.
- Built-in catalog is **560** checks (Terraform 373, CloudFormation 51, Kubernetes 113, Docker 23). Existing Dockerfile scans can report new findings under these ids.

## 0.7.2 — 2026-12-10

- CI runs only the tests a change affects. `scripts/affected.py` maps changed files to workspace crates and adds every crate that depends on them; `Cargo.toml`, `Cargo.lock`, `.github/`, `testdata/`, `tools/` (the Checkov snapshot), `benchmarks/` and any unmapped path force a full run. Doc-only changes run no Rust jobs.
- A daily scheduled run executes the full suite, and skips when `main` has not changed since the last successful full run. `workflow_dispatch` always runs it.
- `checkov-compare` and the dogfood scan moved into `ci.yml`. One release build is shared by checkov-compare, the scan and the benchmark; the benchmark reuses a cached `main` baseline binary instead of rebuilding it. Rust builds use `Swatinem/rust-cache`, tests use `cargo nextest`, and the Checkov virtualenv is cached.
- New `ci-ok` job: the single gate, failing when any needed job failed or was cancelled. Pull requests cancel superseded runs, and branch pushes no longer duplicate the pull request run.
- Every third-party action in the workflows is pinned to a commit SHA.
- Opt-in pre-push hook: `git config core.hooksPath .githooks` runs the same affected selection locally.
- No check behavior changes. Catalog stays at **550**.

## 0.7.1 — 2026-12-10

- The Docker parity claim is now honest. The earlier "Docker 11/11" counted only Checkov's attribute checks (`CKV_DOCKER_1`–`11`). Checkov also ships 17 Dockerfile graph checks (`CKV2_DOCKER_*`). `docs/fidelity.md` now reports attribute and graph checks as separate rows: Docker graph **2/17**, Kubernetes graph **0/6**, Terraform graph **16/196**. Docker attribute stays **11/11** and Kubernetes attribute stays **113/113**.
- `scripts/fetch_checkov_ids.py` scrapes the graph-check YAML into separate `docker_graph`, `kubernetes_graph` and `terraform_graph` buckets of `tools/checkov-ids/snapshot.json`. `--graph-only` adds them without refreshing the pinned attribute buckets.
- New check `CKV2_DOCKER_1` ("Ensure that sudo isn't used"): a `RUN` that starts with `sudo ` or contains ` sudo ` fails.
- New check `CKV2_DOCKER_2` ("Ensure that certificate validation isn't disabled with curl"): a `RUN` whose `curl` command carries `--insecure` or a short option group with `k` (before any pipe, ampersand or semicolon) fails. Line continuations are joined with a space.
- Built-in catalog is **550** checks (Terraform 373, CloudFormation 51, Kubernetes 113, Docker 13). The remaining 15 `CKV2_DOCKER_*` ids are boxes in milestone 0.8.0.

## 0.7.0 — 2026-12-08

- Milestone **0.7.0** (finish the pinned Kubernetes attribute pack) is closed, 12 of 12.
- `docs/fidelity.md` is regenerated. Kubernetes shows **113/113 (100.0%)** with no id dropped from the denominator. Docker stays **11/11**. Built-in catalog is **548** checks.
- The `CKV_K8S_1–7` row is removed from the divergence table. Those ids are `PodSecurityPolicy` checks in Checkov and in Rustmaninoff, so they were never a divergence. A new "Kubernetes claim" section states the bar.
- No check behavior changes. Workflow input examples now show `0.7.0`.

## 0.6.12 — 2026-12-02

- `CKV_K8S_34` now matches Checkov ("Ensure that Tiller (Helm v2) is not deployed"). It fails a container whose image contains `tiller`, or a pod template labeled `app: helm` or `name: tiller`. Workloads are judged by their pod-template labels, not their own. Init containers are included.
- `CKV_K8S_35` now also fails a container that loads a secret through `envFrom.secretRef`, as Checkov does. That rule used to live under `CKV_K8S_34`; move any matching skip to `CKV_K8S_35`.
- The Kubernetes parser exposes the pod-template metadata as `_pod_metadata` for policies.
- `docs/fidelity.md` no longer lists `CKV_K8S_34` as a divergence. Built-in catalog is **548** checks. Kubernetes exact ids are **113/113**. Milestone **0.7.0** stays open (**10 of 12**).

## 0.6.11 — 2026-11-29

- `CKV_K8S_147` fails a container whose command is `kubelet` and whose `--event-qps` integer is greater than 5. A value of 5 or less, a missing flag, and a command that is not `kubelet` still pass. The same rule applies to init containers.
- Milestone **0.7.0** stays open (**9 of 12**). Built-in catalog is **548** checks. Kubernetes exact ids are **113/113 (100.0%)**. `CKV_K8S_34` is next (meaning divergence, not a missing id).

## 0.6.10 — 2026-11-28

- `CKV_AWS_27` passes an SQS queue when `sqs_managed_sse_enabled` is true or `kms_master_key_id` is set. A queue with neither, or with managed SSE false and no KMS key, still fails. `AWS::SQS::Queue` uses the same rule for `SqsManagedSseEnabled` and `KmsMasterKeyId`.
- Milestone **0.7.0** stays open (**8 of 12**). Built-in catalog is **547** checks. Kubernetes coverage is **112/113 (99.1%)**. `CKV_K8S_147` is next.

## 0.6.9 — 2026-11-27

- `CKV_K8S_32` fails a `PodSecurityPolicy` when annotation `seccomp.security.alpha.kubernetes.io/defaultProfileName` is missing or does not contain `docker/default` or `runtime/default`. A policy annotated `docker/default` passes. Other Kubernetes kinds are unchanged.
- Milestone **0.7.0** stays open (**8 of 12**). Built-in catalog is **547** checks. Kubernetes coverage is **112/113 (99.1%)**. `CKV_K8S_147` is next.

## 0.6.8 — 2026-11-26

- Re-ran `scripts/bench.sh` and appended `benchmarks/history.json` with the **0.6.8** release binary on a Linux x86_64 runner (2026-11-26). Updated the README and the GitHub Pages site to cite the latest row instead of stale **0.4.0** figures. Added `scripts/workspace_version.py` for history labels.
- No policy or engine changes. Milestone **0.7.0** stays open (7 of 12 boxes). Built-in catalog is **546** checks. `CKV_K8S_32` is next.

## 0.6.7 — 2026-11-26

- `CKV_K8S_151` fails a `kubelet` command when a token after `--tls-cipher-suites=` is not on Checkov's strong-cipher list. An unset flag still passes. Other workloads still pass. The check reads `command`, not `args`.
- Milestone **0.7.0** stays open (7 of 12 boxes). Built-in catalog is **546** checks. `CKV_K8S_32` is next.

## 0.6.6 — 2026-11-26

- `CKV_K8S_105` fails a `kube-apiserver` command when a token after `--tls-cipher-suites=` is not on Checkov's strong-cipher list. An unset flag still passes. Other workloads still pass. The check reads `command`, not `args`.
- Engine operator `csv_within` validates comma-separated tokens after `=` on command items matching a prefix.
- Milestone **0.7.0** stays open (6 of 12 boxes). Built-in catalog is **545** checks. `CKV_K8S_151` is next.

## 0.6.5 — 2026-11-25

- `starting_with`, `ending_with`, and `contains` (and their negations) match any item of a command or args array. A prefix or a substring inside a longer argument matches. Scalar strings are unchanged.
- Milestone **0.7.0** stays open (5 of 12 boxes). Built-in catalog is **544** checks. `CKV_K8S_105` is next.

## 0.6.4 — 2026-11-24

- `CKV_K8S_154` fails an Ingress when the same annotation name contains `snippet` and the value contains `alias`. Both substrings must be on the same annotation.
- Milestone **0.7.0** stays open. Built-in catalog is **544** checks.

## 0.6.3 — 2026-11-24

- `CKV_K8S_153` fails an Ingress when any annotation name contains `snippet`. The value is ignored, so a snippet that does not run Lua still fails.
- Milestone **0.7.0** stays open. Built-in catalog is **543** checks.

## 0.6.2 — 2026-11-23

- `CKV_K8S_152` fails an Ingress when an annotation name contains `snippet` and the value matches Checkov's Lua pattern for CVE-2021-25742. Snippet keys are matched by substring, not a fixed name list.
- On a map of scalar annotation values, `no_element` exposes each entry's `key` and `value` to the `where` clause. Object-valued map entries are unchanged.
- Milestone **0.7.0** stays open. Built-in catalog is **542** checks.

## 0.6.1 — 2026-11-22

- An attribute path may wrap one key in double quotes so dots and slashes stay part of the name (Kubernetes annotation keys). Unquoted paths are unchanged.
- Milestone **0.7.0** stays open. Built-in catalog remains **541** checks.

## 0.6.0 — 2026-11-21

- The README Action section and [ACTION.md](ACTION.md) now show how to scan a saved Terraform plan JSON (`terraform show -json`, then `--framework terraform_plan`). A default directory scan does not select `terraform_plan`, so plan files in the tree are not scanned.
- Milestone **0.6.0** is closed ([#83](https://github.com/jose-compu/rustmaninoff/issues/83)). Scanner and parser behavior unchanged. Built-in catalog remains **541** checks. Workspace crates and Action default `version` are **0.6.0**.

## 0.5.6 — 2026-11-20

- `docs/fidelity.md` documents what an opt-in Terraform plan scan covers; `scripts/coverage_inventory.py` keeps that section on refresh.
- Committed plan JSON fixtures back each claim; parser tests load those files. Parser behavior unchanged.
- Built-in catalog remains **541** checks. Workspace crates and Action default `version` are **0.5.6**.

## 0.5.5 — 2026-11-19

### Added

- Terraform plan scans follow explicit `depends_on` links and attribute or configuration references whose value is another resource address in the plan (including `configuration` references after Terraform resolves a value to a name). Companion `CKV2_*` checks run on those edges ([#81](https://github.com/jose-compu/rustmaninoff/issues/81)).
- A string that only matches another resource's name is not treated as a graph edge. Resources this apply does not create or update stay out of the default scan; `--plan-scope all` still includes them.

### Changed

- Unknown plan leaves still do not fail the process. Sensitive values stay redacted as `(sensitive value)`. The built-in catalog remains **541** checks.
- Workspace crates and the Action default `version` pin are 0.5.5.

## 0.5.4 — 2026-11-19

### Fixed

- Default `terraform_plan` scans report only resources this apply creates or updates (including replace). Attributes come from `resource_changes[].change.after`. Unchanged, read-only, and delete-only resources are skipped ([#80](https://github.com/jose-compu/rustmaninoff/issues/80)).
- `--plan-scope all` keeps the previous whole-state plan scan (0.5.0 through 0.5.3 behavior).

### Changed

- Unknown plan leaves still do not fail the process. Sensitive values stay redacted as `(sensitive value)`.
- Workspace `homepage` is the project site; unused workspace `readme` is removed so `cargo test` and publish no longer warn ([#85](https://github.com/jose-compu/rustmaninoff/issues/85)).
- Workspace crates and the Action default `version` pin are 0.5.4.

## 0.5.3 — 2026-11-18

### Fixed

- SARIF `artifactLocation.uri` values are relative to the scan root with forward slashes, `uriBaseId` `%SRCROOT%`, and `originalUriBaseIds` for GitHub code scanning preview ([#84](https://github.com/jose-compu/rustmaninoff/issues/84)).
- SARIF result messages use the check name only; resource addresses move to result properties when they add context. Redundant Docker file labels are no longer duplicated in the message.
- Each SARIF rule carries an `informationUri` (Checkov or project docs link); the tool driver `informationUri` is `https://github.com/jose-compu/rustmaninoff`.

### Changed

- Workspace crates and the Action default `version` pin are 0.5.3.

## 0.5.2 — 2026-11-18

### Added

- CI benchmark regression gate on every pull request and on pushes to `main`: compares release binaries on fixed corpora (pinned Terraform module, Kubernetes, CloudFormation, Dockerfiles, Terraform plan JSON), writes the table to the job summary and one sticky PR comment, warns above 5% slower, fails above 15% (configurable in `benchmarks/regression_thresholds.json`). Main-branch medians are stored as workflow artifacts ([#89](https://github.com/jose-compu/rustmaninoff/issues/89)).
- Five Terraform AWS resource checks from the 0.8.0 queue: `CKV_AWS_61`, `CKV_AWS_93`, `CKV_AWS_112`, `CKV_AWS_113`, `CKV_AWS_213` (IAM assume-role scope, S3 policy lockout guard, Session Manager encryption and logging, ELB TLS policy hardening).

### Changed

- Built-in catalog: **541** checks (was 536). Terraform AWS exact overlap: **341 / 928** (`docs/fidelity.md`).
- Workspace crates and the Action default `version` pin are 0.5.2.

## 0.5.1 — 2026-11-17

### Added

- Terraform plan scanning redacts attributes Terraform marks sensitive (`sensitive_values`, `before_sensitive`, and `after_sensitive` in `resource_changes`, and `sensitive_values` on planned resources). Redacted values become the fixed placeholder `(sensitive value)` in the scan IR before checks run, so they cannot surface in CLI, JSON, SARIF, or JUnit output.

### Changed

- Workspace crates and the Action default `version` pin are 0.5.1.

### Notes

- This is not a secrets scanner: only provider-schema–marked sensitive values are redacted. Keep plan artifacts out of logs and CI output; unmarked values remain your pipeline’s responsibility.
## 0.5.0 — 2026-11-17

### Added

- Opt-in Terraform plan scanning: `rustmaninoff scan --framework terraform_plan` on a `terraform show -json` file.
- Planned resources and child-module resources use the existing Terraform checks. Data sources use the same `data.<type>` type as HCL.
- Values marked unknown in the plan do not fail the process.
- Tag `v*` pushes publish workspace crates to crates.io via `.github/workflows/publish.yml` (dependency order, skip already-published versions).

### Changed

- Workspace crates and the Action default `version` pin are 0.5.0.

### Unchanged

- 536 built-in checks. Docker 100%, Kubernetes 93.8%, Terraform AWS resource ids 36.2% (`docs/fidelity.md`).
- Default scan frameworks are still Terraform, CloudFormation, Kubernetes, and Docker.

## 0.4.4 — 2026-11-03

### Fixed

- GitHub Action input validation: bash `=~` patterns no longer embed a literal space (word-split broke path/sarif/args checks with exit 2).

### Changed

- Workspace crates are **0.4.4**.
- Action default `version` pin is **0.4.4**.

## 0.4.3 — 2026-11-03

### Changed

- Action Marketplace `description` shortened to ≤125 characters.
- Workspace crates are **0.4.3**; Action default `version` pin is **0.4.3**.

## 0.4.2 — 2026-11-03

### Changed

- Workspace crates are **0.4.2**.
- Action default `version` pin is `0.4.2`.
- Marketplace/docs refresh: Action install guidance, SEO, and [ACTION.md](ACTION.md) on the published listing README path.

## 0.4.1 — 2026-11-02

### Security

- GitHub Action (`action.yml`): pass all inputs via environment variables (no `${{ inputs.* }}` interpolation into the shell script body), validate `version` / `path` / `fail-on` / `output` / `sarif-file` / `args`, and verify the downloaded archive against the published `.sha256` before install.

### Changed

- Workspace crates are **0.4.1**.
- Action default `version` pin is `0.4.1`.

## 0.4.0 — 2026-11-02

### Added

- Catalog depth: **536** built-in checks. Docker **100%** and Kubernetes **93.8%** of pinned Checkov ids ([docs/fidelity.md](docs/fidelity.md)).
- `CKV_DOCKER_11` (unique multistage `FROM` aliases) via parser `_from_aliases` + engine `unique` operator.
- Additional Kubernetes PSP/RBAC/control-plane and Terraform AWS / `CKV2_AWS_*` attribute checks.
- Reproducible benches: `benchmarks/corpus/`, `scripts/bench.sh`, `benchmarks/history.json` (#41).
- Checkov comparison CI: `testdata/checkov-compare/`, `scripts/compare_checkov.py`, `.github/workflows/checkov-compare.yml` (#43).

### Changed

- Workspace crates are **0.4.0**.
- README timing claims refreshed against the published synthetic corpus (medians of three runs).

### Still out of scope / follow-ups

- Helm, Kustomize, Terraform plan JSON, local modules (v0.5).
- Baseline/suppressions and Marketplace listing (v0.6).
- Remaining K8s nginx/cipher gaps and TF IAM semantic checks (documented in fidelity).

## 0.3.0 — 2026-11-02

### Added

- Resource graph IR (`Edge`, `EdgeKind`, `ResourceRef`) on `ParseOutput`.
- Static edge emission from Terraform (`depends_on`, traversals), CloudFormation (`Ref` / `GetAtt` / `DependsOn`), and Kubernetes (`ownerReferences`, PVC mounts).
- Graph policy dialect `cond_type: connection` (plus `filter` alias) and `evaluate_graph` second pass.
- First-wave Terraform `CKV2_AWS_*` checks (S3 logging, S3 public access block, IAM role attachment, open SG ingress companion) — **185** built-in policies total.
- Terraform variable / local evaluation: defaults, `TF_VAR_*`, repeatable `--var-file`, same-file `locals`, simple `${var.x}` / `${local.x}` templates.
- OpenTofu `.tofu` / `.tofu.json` treated as Terraform HCL.

### Changed

- Workspace crates are **0.3.0**.
- Attribute fast path unchanged; graph checks run as a separate pass.

### Still out of scope / follow-ups

- Local module expansion, registry modules, plan JSON (`#17`, `#18`).
- Graph edge enrichment from resolved interpolations (`#19`).
- Helm, Kustomize, secrets, Azure/GCP catalog depth.

## 0.2.0 — 2026-10-15

### Added

- Terraform `data` sources in the HCL/JSON parsers. Data sources are IR resources with kind `data` and type `data.TYPE`.
- Dockerfile parser crate `rustmaninoff-parser-docker` and `--framework docker`.
- Docker checks `CKV_DOCKER_1`–`CKV_DOCKER_4` (pinned FROM tag, non-root USER, COPY vs ADD, HEALTHCHECK).
- Additional Terraform, CloudFormation, and Kubernetes attribute checks (181 built-in total).
- LinkedIn release banner template (`img/linkedin-release-banner.jpg`, `scripts/render-linkedin-banner.py`).

### Changed

- Workspace crates are **0.2.0**.
- Interpolations remain unknown. Graph checks, plan JSON, Helm, and Kustomize are still out of scope.
