# Rustmaninoff roadmap

Current release: **0.15.0** (2026-12-30). Built-in catalog: **577** checks (Terraform 385, CloudFormation 51, Kubernetes 113, Docker 28). Kubernetes attribute ids: **113/113** (graph checks 0/6, all named engine exclusions). Docker attribute ids: **11/11**; Docker graph ids: **17/17**. Terraform `CKV_AWS_*` resource ids: **352/361** (100% of expressible ids; nine named exclusions). Milestones **0.7.0**, **0.8.0**, **0.9.0**, **0.10.0**, **0.11.0** and **0.14.0** are closed. Open milestone: **0.12.0**.

This file is the queue for patch releases toward 1.0.0. Tick a box in the same commit that ships the work.

Position, unchanged: Checkov-compatible CKV policies, one Rust binary, fast. Run it next to Trivy. Trivy keeps CVEs, image layers, and SBOMs. Rustmaninoff does not grow a vulnerability database ([#8](https://github.com/jose-compu/rustmaninoff/issues/8) is closed as out of scope).

## How a patch ships

1. Take the first unchecked box under the earliest open milestone (today that is [0.12.0](#0120--terraform-modules-and-full-expression-evaluation)).
2. Ship it as the next **patch** (`0.7.1`, `0.7.2`, …). One box, one release.
3. Tick the box in this file in that same release.
4. When every box in a milestone is ticked, the next release is the **minor** that closes it (`0.7.0`, then `0.8.0`, …). The minor is the close, not a second copy of the work.
5. A patch may also take the first item in [Patch-level backlog](#patch-level-backlog) when the next milestone box is blocked on a missing fact (for example a Checkov id whose operator does not exist yet). Record the block in [docs/fidelity.md](docs/fidelity.md) and move on. Do not skip ahead to a later milestone.
6. Do not tag `1.0.0` until every line in [1.0.0 exit criteria](#100-exit-criteria) is checked.
7. A new framework, output format, or scan mode waits for its minor. Individual checks, fixes, false positives, speed, docs, and hardening stay on the patch train.

### Version scheme

| Bump | When | Example |
| --- | --- | --- |
| Patch `0.x.Y` | A fix, a false positive, a speed or docs change, hardening, or one new check inside the open milestone. This is the default patch release. | `0.5.2` ships the CI benchmark |
| Minor `0.X.0` | The open milestone's boxes are all ticked, or the release adds a framework, an output format, or a scan mode | `0.6.0` closes plan-scan hardening; `0.10.0` adds Helm |
| `1.0.0` | The exit criteria below are all true | Stable CLI, stable library API, parity thresholds |

Before 1.0, a minor may change library crate APIs. A patch may not. After 1.0, library breaks wait for `2.0.0`. CLI flags and the JSON, SARIF, and JUnit schemas follow the same rule once 1.0 ships.

## Current position (0.15.0)

Do not re-schedule this work.

| Already shipped | Where |
| --- | --- |
| Terraform (`.tf`, `.tf.json`, OpenTofu `.tofu`), CloudFormation, Kubernetes, Dockerfiles | 0.2 |
| CLI text, JSON, SARIF 2.1.0, JUnit; exit codes `0` / `1` / `2`; `--fail-on`, `--soft-fail` | 0.2; Markdown and GitLab SAST added in 0.15.0, with golden files for all six formats |
| Inline skips: `# checkov:skip=` and `checkov.io/skip` | 0.2 |
| `.rustmaninoff.yaml` (frameworks, `skip_checks`, `fail_on`, `excluded_paths`, `external_checks_dirs`, `show_unknown`, `compact`) and `--config` | 0.3 era CLI |
| `--external-checks-dir` for extra YAML policies | CLI today |
| Resource graph, `cond_type: connection`, first-wave `CKV2_AWS_*` | 0.3.0 ([#1](https://github.com/jose-compu/rustmaninoff/issues/1)) |
| Variables, locals, `TF_VAR_*`, `--var-file`, simple `${var.x}` / `${local.x}` | 0.3.0 ([#16](https://github.com/jose-compu/rustmaninoff/issues/16)) |
| 536 built-in checks, each with a pass and a fail fixture (`crates/cli/src/pack_tests.rs`) | 0.4.0 |
| CI benchmark regression gate + Docker/plan bench corpora | 0.5.2 ([#89](https://github.com/jose-compu/rustmaninoff/issues/89)) |
| Terraform AWS `CKV_AWS_61`, `CKV_AWS_93`, `CKV_AWS_112`, `CKV_AWS_113`, `CKV_AWS_213` | 0.5.2 (toward 0.8.0) |
| Benches (`benchmarks/`, `scripts/bench.sh`), fidelity table, Checkov-compare CI | 0.4.0 ([#41](https://github.com/jose-compu/rustmaninoff/issues/41), [#42](https://github.com/jose-compu/rustmaninoff/issues/42), [#43](https://github.com/jose-compu/rustmaninoff/issues/43)) |
| GitHub Action, pre-commit hook, Homebrew tap `jose-compu/tap`, GHCR image, crates.io publish on `v*` | 0.4.x–0.5.0 ([#28](https://github.com/jose-compu/rustmaninoff/issues/28)) |
| Release archives: `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `aarch64-apple-darwin`, `x86_64-apple-darwin` | `.github/workflows/release.yml` |
| Opt-in `terraform_plan` on `terraform show -json` (planned values, child modules, data sources, `after_unknown` does not fail the process) | 0.5.0 ([#18](https://github.com/jose-compu/rustmaninoff/issues/18)) |
| Terraform-marked sensitive plan values redacted to `(sensitive value)` before checks and reports | 0.5.1 |
| Catalog **548**; Kubernetes exact ids **113/113**; `CKV_K8S_147` (`flag_at_most` for kubelet `--event-qps`) | 0.6.11 |
| `CKV_K8S_34` matches Checkov's Tiller check; `envFrom` secrets move to `CKV_K8S_35`; `_pod_metadata` | 0.6.12 |
| Milestone 0.7.0 closed: `docs/fidelity.md` regenerated, Kubernetes attribute ids 113/113 with no divergence, Docker attribute ids 11/11 | 0.7.0 |
| Fidelity table splits attribute and graph checks (Docker graph 2/17, Kubernetes graph 0/6, Terraform graph 16/196); `CKV2_DOCKER_1`, `CKV2_DOCKER_2` | 0.7.1 |
| CI runs affected tests on pull requests and `main`, a daily full run, one `ci-ok` gate, SHA-pinned actions | 0.7.2 |
| Ten Dockerfile graph checks (`CKV2_DOCKER_3`, `4`, `7`–`11`, `13`, `15`, `17`); Docker graph 12/17 | 0.7.3 |
| Terraform `dynamic` blocks with a known `for_each`, static `merge` / `lookup` / `length` / `format` and other common functions; steadier CI benchmark gate | 0.9.2 |
| False-positive fixes: `CKV_K8S_23` pod-level `securityContext`, `CKV_AWS_49` `Deny`, `CKV_DOCKER_7` stage aliases, `CKV_DOCKER_10` variable `WORKDIR`, multi-document YAML line ranges (#109, #110, #111, #114, #119) | 0.9.1 |
| Milestone 0.9.0 closed: local modules, static `count` / `for_each`, resolved-reference graph edges, Checkov-style module addresses | 0.9.0 |
| Milestone 0.8.0 closed: `ENV`/`ARG` in the Dockerfile IR and `CKV2_DOCKER_5`, `6`, `12`, `14`, `16` (Docker graph 17/17); twelve Terraform AWS ids; fidelity rows split (928-id directory vs `CKV_AWS_*`); named engine exclusions for nine AWS ids and `CKV2_K8S_1`–`6`; `Dockerfile.dockerignore` fix (#113) | 0.8.0 |

577 checks break down as Terraform 385, CloudFormation 51, Kubernetes 113, Docker 28. Families: `CKV_AWS` 416 (Terraform and CloudFormation files together), `CKV_K8S` 113, `CKV_DOCKER` 11, `CKV2_AWS` 20, `CKV2_DOCKER` 17.

The pinned catalog is `tools/checkov-ids/snapshot.json`, scraped from `bridgecrewio/checkov` by `scripts/fetch_checkov_ids.py`. Attribute buckets: Dockerfile, Kubernetes, and every Terraform **resource** check (the file is named `terraform_aws`, the directory scraped is `checkov/terraform/checks/resource/`). Since 0.7.1 it also has three graph-check buckets, scraped from the `graph_checks` YAML: `docker_graph` (17), `kubernetes_graph` (6) and `terraform_graph` (196). Graph and attribute checks are reported on separate rows. CloudFormation is not in the scrape.

| Surface in that snapshot | Checkov ids | Exact id in Rustmaninoff | Coverage |
| --- | ---: | ---: | ---: |
| Docker attribute (`CKV_DOCKER_*`) | 11 | 11 | 100% |
| Docker graph (`CKV2_DOCKER_*`) | 17 | 17 | 100% |
| Kubernetes graph (`CKV2_K8S_*`) | 6 | 0 | 0% (6 named engine exclusions) |
| Terraform graph (`CKV2_*`, all clouds) | 196 | 16 | 8.2% |
| Kubernetes attribute | 113 | 113 | 100% |
| Whole Terraform resource directory | 928 | 352 | 37.9% |
| `CKV_AWS_*` inside that directory | 361 | 352 | 97.5% (100% of expressible; 9 named exclusions) |
| `CKV_AZURE_*` | 242 | 0 | none |
| `CKV_GCP_*` | 123 | 0 | none |
| Other clouds in the same directory | 202 | 0 | none (see below) |

Since 0.8.0 [docs/fidelity.md](docs/fidelity.md) has one row for the whole 928-id Terraform resource directory (352/928, 37.9%) and one for `CKV_AWS_*` (352/361). Both rows count Terraform policies only. The other 202 ids with zero coverage are `CKV_ALI` 40, `CKV_YC` 24, `CKV_OCI` 22, `CKV_NCP` 22, `CKV_PAN` 14, `CKV_TC` 14, `CKV_GIT` 6, `CKV_LIN` 5, `CKV_GLB` 4, `CKV_OPENSTACK` 4, `CKV_DIO` 4, `CKV_OKTA` 1, plus 41 `CKV_K8S_*` ids that also appear in the Terraform resource tree (40 of those 41 already exist on the Kubernetes side). Those smaller clouds are not scheduled below.

Every snapshot Kubernetes id is present in the built-in pack, and none is a meaning divergence (`CKV_K8S_34` matches Checkov since 0.6.12; the stale `CKV_K8S_1–7` row left fidelity.md in 0.7.0, since those are `PodSecurityPolicy` checks in Checkov too).

No `CKV_AWS_*` Terraform resource id is missing without a reason. Nine are named engine exclusions in fidelity.md: `CKV_AWS_45` (secret detection), `CKV_AWS_165` (Checkov always passes), `CKV_AWS_287`–`290` and `CKV_AWS_355` (Cloudsplaining IAM action database), `CKV_AWS_379` (multi-resource S3 lookup) and `CKV_AWS_393` (ordered first-match statement walk). The six Kubernetes graph checks are exclusions too: they need edges between Kubernetes resources (`roleRef` to Role, Pod to NetworkPolicy selectors).

Four of the 20 `CKV2_AWS_*` policies use local names rather than a published id: `CKV2_AWS_IAM_POLICY_ATTACHMENT`, `CKV2_AWS_S3_BUCKET_LOGGING`, `CKV2_AWS_S3_BUCKET_PUBLIC_ACCESS`, `CKV2_AWS_SECURITY_GROUP_INGRESS`.

CloudFormation's 51 policies are mostly `CKV_AWS_*_2` files. That suffix is local. `CKV_AWS_34` also has a Terraform policy since 0.8.0. CloudFormation is absent from the snapshot because it was never scraped.

Known engine limits that later boxes depend on:

- Quoted attribute paths can match dotted annotation names (shipped in 0.6.1). Map annotation walks for scalar entries shipped in 0.6.2 (`CKV_K8S_152`). `CKV_K8S_153` shipped in 0.6.3; `CKV_K8S_154` shipped in 0.6.4. Array `starting_with` and substring `contains` across command or args items shipped in 0.6.5. `csv_within` shipped in 0.6.6 for `CKV_K8S_105`; `CKV_K8S_151` shipped in 0.6.7 on `csv_within` (kubelet, same cipher list as `CKV_K8S_105`). `flag_at_most` shipped in 0.6.11 for `CKV_K8S_147`.
- `CKV_K8S_95` is an approximation (a few exact `--request-timeout=` strings), not Checkov's duration grammar.
- `_pod_metadata` (pod-template metadata) shipped in 0.6.12 for `CKV_K8S_34`.
- Default plan scans report resources the plan creates or updates (attributes from `change.after`); `--plan-scope all` keeps the whole `planned_values` walk ([#80](https://github.com/jose-compu/rustmaninoff/issues/80) shipped in 0.5.4).
- Plan graph edges follow `depends_on` and address references, not resolved names that merely match ([#81](https://github.com/jose-compu/rustmaninoff/issues/81) shipped in 0.5.5).
- SARIF relative paths and rule help links ship in 0.5.3 ([#84](https://github.com/jose-compu/rustmaninoff/issues/84)); GitHub Code Scanning can open matched files.
- `dynamic` blocks with a known `for_each` and common functions (`merge`, `lookup`, `length`, `format`, ...) are evaluated since 0.9.2. `for` expressions, `try` / `can` and other functions stay unknown.
- Local modules, `count`, and `for_each` are expanded since 0.9.0 ([#17](https://github.com/jose-compu/rustmaninoff/issues/17)). References through `var`, `local` and module outputs become graph edges since 0.9.0 ([#19](https://github.com/jose-compu/rustmaninoff/issues/19)).
- Helm (0.10.0) and Kustomize (0.12.0) frameworks are shipped ([#3](https://github.com/jose-compu/rustmaninoff/issues/3)).
- There is no baseline file ([#58](https://github.com/jose-compu/rustmaninoff/issues/58)).
- There is no `SECURITY.md`, no `rust-version` field, and no Windows target. CI uses `dtolnay/rust-toolchain@stable`. The README build line says Rust 1.95 or newer.

## Next patch

The CI benchmark box ([#89](https://github.com/jose-compu/rustmaninoff/issues/89)) shipped in 0.5.2 and stays required. Milestones 0.7.0, 0.8.0 and 0.9.0 are closed. Milestone 0.10.0 (Helm and Kustomize) closed in 0.12.0. The next patch takes the first open box of [0.11.0](#0110--baselines-and-the-rest-of-the-config-file).

## Milestones

Each box is one patch unless the text says it is the minor closer.

| Milestone | Status at 0.7.0 | Blocks 1.0.0? |
| --- | --- | --- |
| [0.6.0](#060--plan-scans-and-sarif-that-match-the-ci-artifact) | Closed in 0.6.0 | Yes — shipped |
| [0.7.0](#070--finish-the-pinned-kubernetes-attribute-pack) | Closed in 0.7.0 | Yes — shipped |
| [0.8.0](#080--close-the-20-missing-terraform-aws-resource-ids) | Open; 5 of 20 missing AWS ids shipped early in 0.5.2 | Yes |
| [0.9.0](#090--local-modules-count-and-for_each) | Closed in 0.9.0 | Yes, shipped |
| [0.10.0](#0100--helm-then-kustomize) | Closed in 0.12.0 ([#3](https://github.com/jose-compu/rustmaninoff/issues/3)) | Yes, shipped |
| [0.11.0](#0110--baselines-and-the-rest-of-the-config-file) | Not started ([#58](https://github.com/jose-compu/rustmaninoff/issues/58)) | Yes |
| [0.12.0](#0120--cloudformation-with-a-denominator) | Not started | Only the denominator and id-scheme note |
| [0.13.0](#0130--graph-checks-with-a-published-count) | Not started ([#1](https://github.com/jose-compu/rustmaninoff/issues/1)) | Only the published count; plan-path `CKV2` already runs |
| [0.14.0](#0140--output-schemas-plus-two-more-formats) | Closed in 0.15.0 | Only JSON / SARIF / JUnit goldens, shipped |
| [0.15.0](#0150--terraform-azure-starter-pack) | Not started | No |
| [0.16.0](#0160--terraform-gcp-starter-pack) | Not started | No |
| [0.17.0](#0170--speed-on-a-large-repository) | Not started; CI gate already shipped in 0.5.2 | The CI gate is already required; the larger corpus is not |
| [0.18.0](#0180--library-api-and-msrv) | Not started | Yes |
| [0.19.0](#0190--docs-security-policy-and-the-project-site) | Not started (duplicate `## Refresh` heading is already gone) | Yes |
| [0.20.0](#0200--windows-and-extra-packages) | Not started | Only that ACTION.md and `release.yml` agree |
| [0.21.0](#0210--narrow-secret-patterns-in-iac-files) | Not started ([#7](https://github.com/jose-compu/rustmaninoff/issues/7)) | No |
| [0.22.0](#0220--compliance-filters-over-checks-we-already-have) | Not started ([#10](https://github.com/jose-compu/rustmaninoff/issues/10)) | No |

### 0.6.0 — Plan scans and SARIF that match the CI artifact

Goal: a plan scan reports resources that the plan is creating or updating, graph checks run when the plan still shows the relationship, and GitHub code scanning can open the file. Sensitive redaction stays as 0.5.1 left it. Required for 1.0. **Closed in 0.6.0.**

- [x] SARIF locations are relative to the scan root, with forward slashes and `uriBaseId` `%SRCROOT%`. The message stays the check name. Set `informationUri` to `https://github.com/jose-compu/rustmaninoff`. Fixture: an absolute path under the scan root ([#84](https://github.com/jose-compu/rustmaninoff/issues/84)). Shipped in 0.5.3.
- [x] `terraform_plan` reads attributes from `resource_changes[].change.after`. Default actions are `create` and `update` (including replace). Skip `no-op`, `read`, and pure `delete`. `--plan-scope all` keeps today's whole-state behavior. Unknown leaves stay unknown ([#80](https://github.com/jose-compu/rustmaninoff/issues/80)). Shipped in 0.5.4.
- [x] Emit plan edges for `depends_on` and for planned values that are another resource address. Run the existing `CKV2_*` pass on those resources. Do not invent an edge from a name that merely matches ([#81](https://github.com/jose-compu/rustmaninoff/issues/81)). Shipped in 0.5.5.
- [x] Add the plan fixtures from [#82](https://github.com/jose-compu/rustmaninoff/issues/82) (managed resource, data source, child-module address, `after_unknown`, delete versus create, sensitive redaction) and a plan section in `docs/fidelity.md`. Shipped in 0.5.6.
- [x] Copy the plan workflow from [ACTION.md](ACTION.md) into the README Action section. State that a default directory scan does not pick up plan files. Close [#83](https://github.com/jose-compu/rustmaninoff/issues/83) when both docs and the dogfood workflow agree. Shipped in 0.6.0.
- [x] Minor closer: the five boxes above are ticked, `cargo test --workspace` is green, and a plan with one new public bucket and one unchanged public bucket fails only the new bucket. Shipped in 0.6.0.

### 0.7.0 — Finish the pinned Kubernetes attribute pack

Goal: every id in the Kubernetes snapshot is implemented, or fidelity.md records it as an intentional divergence and the coverage denominator drops that id. Docker attribute checks stay at 11/11; do not add Docker checks that are not in the snapshot. Docker graph checks are tracked in 0.8.0. Required for 1.0. **Closed in 0.7.0.**

- [x] Attribute lookup accepts keys that contain dots, so annotation names can match. Shipped in 0.6.1.
- [x] `CKV_K8S_152` with pass and fail fixtures. Shipped in 0.6.2.
- [x] `CKV_K8S_153` with pass and fail fixtures. Shipped in 0.6.3.
- [x] `CKV_K8S_154` with pass and fail fixtures. Shipped in 0.6.4.
- [x] Match `starting_with` (and the substring form the check needs) across items of a command or args array. Shipped in 0.6.5.
- [x] `CKV_K8S_105` with pass and fail fixtures. Shipped in 0.6.6.
- [x] `CKV_K8S_151` with pass and fail fixtures. Shipped in 0.6.7.
- [x] `CKV_K8S_32` with pass and fail fixtures. Shipped in 0.6.9.
- [x] `CKV_K8S_147` with pass and fail fixtures. Shipped in 0.6.11.
- [x] `CKV_K8S_34`: either match Checkov's Tiller check, or keep the current meaning, give it the id Checkov uses for that meaning, and write the divergence into fidelity.md so the old id is not counted as coverage. Shipped in 0.6.12 (matches Checkov; the `envFrom` secret rule moved to `CKV_K8S_35`).
- [x] Regenerate `docs/fidelity.md`. Kubernetes shows 100%, or 100% of the ids that remain after documented divergences. Checkov-compare stays green. Shipped in 0.7.0 (113/113, no divergence).
- [x] Minor closer: the Kubernetes attribute row meets that bar and Docker attribute checks are still 11/11. Shipped in 0.7.0. This did not claim graph-check parity; see 0.8.0.

### 0.8.0 — Close the 20 missing Terraform AWS resource ids (closed in 0.8.0)

Goal: each missing `CKV_AWS_*` resource id is either a real check with fixtures, or a row in fidelity.md that names the engine limit. Required for 1.0. The fidelity table still labels the 928-id directory as AWS; split that first so later patches are aimed at the 20, not at Azure. This milestone also carries the Dockerfile graph checks (`CKV2_DOCKER_*`), so the Docker claim covers attribute and graph checks and not only the attribute row.

- [x] Fidelity table separates attribute checks from graph checks, and the Docker "11/11" wording says attribute only. Shipped in 0.7.1.
- [x] `CKV2_DOCKER_1` (sudo) and `CKV2_DOCKER_2` (curl certificate validation) with pass and fail fixtures. Shipped in 0.7.1.
- [x] Dockerfile graph checks `CKV2_DOCKER_3` (wget), `4` (pip `--trusted-host`), `7` (apk `--allow-untrusted`), `8` (apt-get `--allow-unauthenticated`), `9` (dnf, tdnf, yum `--nogpgcheck`), `10` (rpm signature options), `11` (apt-get `--force-yes`), `13` (npm and yarn `strict-ssl false`), `15` (yum and dnf `sslverify`) and `17` (`chpasswd`): `RUN` regex checks that fit the current attribute operators. Shipped together in 0.7.3, each with pass and fail fixtures and a table-driven edge test.
- [x] Dockerfile graph checks `CKV2_DOCKER_5`, `6`, `12`, `14` and `16` (environment variables set with `ENV` or `ARG`, or `export` inside `RUN`): `ENV` and `ARG` values are in the Dockerfile attributes. Shipped in 0.8.0.
- [x] Minor closer for Docker: `docs/fidelity.md` shows 17/17 for `CKV2_DOCKER_*`. Shipped in 0.8.0.
- [x] Decide the Kubernetes graph checks (`CKV2_K8S_1`–`6`, 0/6): all six are named engine exclusions in `docs/fidelity.md` (they need edges between Kubernetes resources). Decided in 0.8.0.
- [x] Split the fidelity table: one row for the 928-id Terraform resource directory (352/928), one row for `CKV_AWS_*` (352/361). README aligned. Shipped in 0.8.0.
- [x] `CKV_AWS_61`
- [x] `CKV_AWS_70` (0.8.0)
- [x] `CKV_AWS_93`
- [x] `CKV_AWS_112`
- [x] `CKV_AWS_113`
- [x] `CKV_AWS_121` (0.8.0)
- [x] `CKV_AWS_165` (0.8.0: named engine exclusion in fidelity.md)
- [x] `CKV_AWS_192` (0.8.0)
- [x] `CKV_AWS_208` (0.8.0)
- [x] `CKV_AWS_213`
- [x] `CKV_AWS_250` (0.8.0)
- [x] `CKV_AWS_256` (0.8.0)
- [x] `CKV_AWS_274` (0.8.0)
- [x] `CKV_AWS_342` (0.8.0)
- [x] `CKV_AWS_355` (0.8.0: named engine exclusion in fidelity.md)
- [x] `CKV_AWS_375` (0.8.0)
- [x] `CKV_AWS_379` (0.8.0: named engine exclusion in fidelity.md)
- [x] `CKV_AWS_385` (0.8.0)
- [x] `CKV_AWS_387` (0.8.0)
- [x] `CKV_AWS_393` (0.8.0: named engine exclusion in fidelity.md)
- [x] Policy-document walk for IAM JSON: `no_element` over decoded `policy.Statement` already walks statements (used by `CKV_AWS_70`, `385`, `387`). The Cloudsplaining ids below need an IAM action database the walker does not have, so they are named exclusions. Decided in 0.8.0.
- [x] `CKV_AWS_45` (0.8.0: named engine exclusion in fidelity.md)
- [x] `CKV_AWS_287` (0.8.0: named engine exclusion in fidelity.md)
- [x] `CKV_AWS_288` (0.8.0: named engine exclusion in fidelity.md)
- [x] `CKV_AWS_289` (0.8.0: named engine exclusion in fidelity.md)
- [x] `CKV_AWS_290` (0.8.0: named engine exclusion in fidelity.md)
- [x] Minor closer: fidelity.md shows 352/361 with nine explicit exclusions; coverage of expressible ids is 100%. Shipped in 0.8.0.

If a listed id cannot be expressed, document the missing operator in fidelity.md, tick that id's box with the exclusion, and do not invent a check that fails the wrong resources. The policy-document box is the intended home for the five IAM ids; only exclude one of them if that walker still cannot express it.

### 0.9.0 — Local modules, count, and for_each (closed in 0.9.0)

Goal: a child module and a static `count` / `for_each` fail the same CKV id as the expanded resource. No network on the default path. Required for 1.0.

- [x] Expand local module sources (`./` and `../`) into resources. Registry and git sources stay unloaded and produce a diagnostic ([#17](https://github.com/jose-compu/rustmaninoff/issues/17)). Shipped in 0.9.0.
- [x] Expand a static `count` into distinct resource addresses ([#17](https://github.com/jose-compu/rustmaninoff/issues/17)). Addresses are `type.name[0]`. Shipped in 0.9.0.
- [x] Expand a static `for_each` (list or map of literals) into distinct resource addresses ([#17](https://github.com/jose-compu/rustmaninoff/issues/17)). Addresses are `type.name["key"]`. Shipped in 0.9.0.
- [x] When `count` or `for_each` is unknown, keep a single unknown resource and do not fail the process ([#17](https://github.com/jose-compu/rustmaninoff/issues/17)). Shipped in 0.9.0.
- [x] Build graph edges from resolved interpolations that point at another resource in the same scan ([#19](https://github.com/jose-compu/rustmaninoff/issues/19)). References through `var`, `local` and `module` outputs link to the resource. Shipped in 0.9.0.
- [x] Fixture: a child module with an unencrypted volume fails `CKV_AWS_3` (or whichever id the in-tree check is), and the same file with the module directory missing is a diagnostic, not a crash ([#17](https://github.com/jose-compu/rustmaninoff/issues/17)). Covered by `local_module_resources_fail_with_module_addresses` and `missing_module_directory_is_a_diagnostic`. Shipped in 0.9.0.
- [x] Minor closer: those fixtures pass and a scan still does not contact the Terraform registry. Shipped in 0.9.0.

### 0.10.0 — Helm, then Kustomize

Goal: `--framework helm` renders a chart to Kubernetes resources and reuses `CKV_K8S_*`. `--framework kustomize` builds a local overlay the same way. Both are required for 1.0. The minor closes when both are done. Tracked under [#3](https://github.com/jose-compu/rustmaninoff/issues/3). Open Helm false-positive issues to keep in mind when this lands: [#107](https://github.com/jose-compu/rustmaninoff/issues/107), [#108](https://github.com/jose-compu/rustmaninoff/issues/108).

- [x] `Framework::Helm` and `--framework helm`. `Chart.yaml` selects the chart. Missing `helm` on `PATH` is a diagnostic, not a crash ([#3](https://github.com/jose-compu/rustmaninoff/issues/3)).
- [x] `--helm-values` (repeatable) passed through to `helm template`. Default values file is used when present ([#3](https://github.com/jose-compu/rustmaninoff/issues/3)).
- [x] Refuse a chart install or repo update. Remote charts render only when the caller passes an explicit flag, and that flag stays off in CI examples ([#3](https://github.com/jose-compu/rustmaninoff/issues/3)).
- [x] Skip `CKV_K8S_21` (default namespace) on Helm-rendered resources, matching Checkov ([#3](https://github.com/jose-compu/rustmaninoff/issues/3)).
- [x] Fixture chart: rendered manifests and `helm template` output fail the same `CKV_K8S_*` ids ([#3](https://github.com/jose-compu/rustmaninoff/issues/3)).
- [x] `--framework kustomize`. `kustomization.yaml` is built with `kustomize` on `PATH`. Missing binary is a diagnostic. No remote base fetch unless a flag asks for it ([#3](https://github.com/jose-compu/rustmaninoff/issues/3)).
- [x] Fixture: a local kustomize overlay fails the same ids as the built YAML ([#3](https://github.com/jose-compu/rustmaninoff/issues/3)).
- [x] Minor closer: both frameworks are accepted by the CLI and the Action `args` allowlist, and Helm and Kustomize are included in the default framework list, next to Terraform, CloudFormation, Kubernetes, and Docker.

### 0.11.0 — Baselines and the rest of the config file (closed in 0.14.0)

Goal: an existing repo can adopt the scanner without failing on a recorded set of legacy findings. Inline skips and `--skip-check` stay as they are. Required for 1.0. Tracked under [#58](https://github.com/jose-compu/rustmaninoff/issues/58).

- [x] Baseline file format (YAML): one entry is check id plus resource address, plus the file path when the address is not unique (shipped in 0.14.0, [#58](https://github.com/jose-compu/rustmaninoff/issues/58)).
- [x] `--baseline PATH` suppresses matching failures from the exit code (shipped in 0.14.0, [#58](https://github.com/jose-compu/rustmaninoff/issues/58)).
- [x] `rustmaninoff baseline create` (or `scan --create-baseline`) writes that file from the current failures (shipped in 0.14.0, [#58](https://github.com/jose-compu/rustmaninoff/issues/58)).
- [x] `.rustmaninoff.yaml` accepts `baseline` (shipped in 0.14.0, [#58](https://github.com/jose-compu/rustmaninoff/issues/58)).
- [x] `--show-suppressed` prints suppressed failures. Default output omits them from the failure count and still returns exit 0 when nothing unsuppressed fails (shipped in 0.14.0, [#58](https://github.com/jose-compu/rustmaninoff/issues/58)).
- [x] Fixture: exit 0 with the baseline, exit 1 after one entry is removed (shipped in 0.14.0, [#58](https://github.com/jose-compu/rustmaninoff/issues/58)).
- [x] Config keys for the flags that are CLI-only today: `checks`, `soft_fail`, `output`, `var_files`, `show_passed`. Document them next to the existing keys (shipped in 0.14.0).
- [x] README section: generate a baseline, land the Action, delete entries over time (shipped in 0.14.0, [#58](https://github.com/jose-compu/rustmaninoff/issues/58)).
- [x] Minor closer: the fixture is in CI and the README section matches the flags (shipped in 0.14.0).

### 0.12.0 — CloudFormation, with a denominator

Goal: publish how many Checkov CloudFormation attribute ids exist, then add or realign one id per patch until coverage of the ones the dialect can express is at least 80%. The 51 current policies stay. The `_2` suffix gets a written explanation. Does not block 1.0 beyond the first two boxes (the denominator and the id-scheme note), which are also listed in the exit criteria as docs.

- [ ] Teach `scripts/fetch_checkov_ids.py` to scrape `checkov/cloudformation/checks/` (attribute checks, not graph). Refresh the snapshot.
- [ ] Add a CloudFormation row to `docs/fidelity.md` with the scraped count, the exact overlap, and a sentence on why current files use a `_2` suffix.
- [ ] Reach 80% of scraped CloudFormation attribute ids that the current dialect can express. Each patch adds or realigns one id and its fixtures. Leave this box unchecked until the percentage is true. Ids that need a missing operator are exclusions in fidelity.md and do not count against the 80%.
- [ ] Minor closer: the row shows at least 80% and `pack_tests` still requires fixtures on every built-in policy.

### 0.13.0 — Graph checks with a published count

Goal: the snapshot includes Terraform graph checks, the four local `CKV2` names are aligned or documented, and exact `CKV2_AWS_*` coverage grows by one id per patch until 40 published ids exist or the scraped AWS graph set runs out. The 20 policies already in tree count toward 40 once their ids are published Checkov ids. Does not block 1.0 except where 0.6 already runs today's `CKV2` set on plans. First-wave graph work lives under [#1](https://github.com/jose-compu/rustmaninoff/issues/1).

- [ ] Scrape `checkov/terraform/checks/graph_checks/` (and the Kubernetes graph directory if it has ids) into the snapshot. Publish the count in fidelity.md ([#1](https://github.com/jose-compu/rustmaninoff/issues/1)).
- [ ] Map `CKV2_AWS_IAM_POLICY_ATTACHMENT`, `CKV2_AWS_S3_BUCKET_LOGGING`, `CKV2_AWS_S3_BUCKET_PUBLIC_ACCESS`, and `CKV2_AWS_SECURITY_GROUP_INGRESS` onto published ids, or document them as local aliases and stop counting them in the overlap ([#1](https://github.com/jose-compu/rustmaninoff/issues/1)).
- [ ] Reach 40 exact `CKV2_AWS_*` ids, one new id per patch, each with fixtures. Leave this box unchecked until the count is 40 or the scraped set is exhausted ([#1](https://github.com/jose-compu/rustmaninoff/issues/1)).
- [ ] Minor closer: fidelity.md shows that count and the plan-scan path from 0.6 still runs the graph pass.

### 0.14.0 — Output schemas, plus two more formats (closed in 0.15.0)

Goal: JSON, SARIF, and JUnit have golden files so a patch cannot change them quietly. Markdown and GitLab SAST are new formats (their arrival is this minor). CycloneDX stays out; see [Out of scope](#out-of-scope). Golden files for the three existing formats are required for 1.0. Markdown and GitLab SAST do not block 1.0.

- [x] Check in golden JSON, SARIF 2.1.0, and JUnit for one fixed fixture scan. CI fails on a diff (shipped in 0.15.0).
- [x] Write the field list for those three formats in `docs/fidelity.md` or a short `docs/outputs.md` (schema versions, exit codes, which severities appear).
- [x] `--output markdown`: one human-readable file, failed checks grouped by file.
- [x] `--output gitlab-sast`: GitLab's SAST report schema, enough for a GitLab MR widget. Map severity and file/line. Do not invent a CVE field.
- [x] Document both new formats next to the golden files.
- [x] Minor closer: `cli,json,sarif,junit,markdown,gitlab-sast` all run in one scan and the goldens match.

### 0.15.0 — Terraform Azure starter pack

Goal: the HCL parser already accepts any resource type. Add the first 20 `CKV_AZURE_*` ids from the snapshot, one per patch. Further Azure ids continue as patches after this minor and do not block 1.0. Does not block 1.0.

- [ ] `CKV_AZURE_1`
- [ ] `CKV_AZURE_2`
- [ ] `CKV_AZURE_3`
- [ ] `CKV_AZURE_4`
- [ ] `CKV_AZURE_5`
- [ ] `CKV_AZURE_6`
- [ ] `CKV_AZURE_7`
- [ ] `CKV_AZURE_8`
- [ ] `CKV_AZURE_9`
- [ ] `CKV_AZURE_10`
- [ ] `CKV_AZURE_11`
- [ ] `CKV_AZURE_12`
- [ ] `CKV_AZURE_13`
- [ ] `CKV_AZURE_14`
- [ ] `CKV_AZURE_15`
- [ ] `CKV_AZURE_16`
- [ ] `CKV_AZURE_17`
- [ ] `CKV_AZURE_18`
- [ ] `CKV_AZURE_19`
- [ ] `CKV_AZURE_20`
- [ ] Fidelity row for `CKV_AZURE_*` (20 / 242 at the close, unless an id was excluded with a reason).
- [ ] Minor closer: those 20 exist with fixtures, or excluded ids are named and replaced by the next snapshot id so the pack still holds 20 checks.

### 0.16.0 — Terraform GCP starter pack

Same rule as Azure. The snapshot has no `CKV_GCP_5` or `CKV_GCP_19`; the list below is the first 20 ids that do exist. Does not block 1.0. Further GCP ids stay on the patch train after the minor.

- [ ] `CKV_GCP_1`
- [ ] `CKV_GCP_2`
- [ ] `CKV_GCP_3`
- [ ] `CKV_GCP_4`
- [ ] `CKV_GCP_6`
- [ ] `CKV_GCP_7`
- [ ] `CKV_GCP_8`
- [ ] `CKV_GCP_9`
- [ ] `CKV_GCP_10`
- [ ] `CKV_GCP_11`
- [ ] `CKV_GCP_12`
- [ ] `CKV_GCP_13`
- [ ] `CKV_GCP_14`
- [ ] `CKV_GCP_15`
- [ ] `CKV_GCP_16`
- [ ] `CKV_GCP_17`
- [ ] `CKV_GCP_18`
- [ ] `CKV_GCP_20`
- [ ] `CKV_GCP_21`
- [ ] `CKV_GCP_22`
- [ ] Fidelity row for `CKV_GCP_*`.
- [ ] Minor closer: 20 GCP checks with fixtures, exclusions replaced from the snapshot so the pack still holds 20.

### 0.17.0 — Speed on a large repository

Goal: widen the corpus after the CI regression job ([#89](https://github.com/jose-compu/rustmaninoff/issues/89)) is already required. The README and the site cite the latest row in `benchmarks/history.json` (0.6.8 release binary, 43 ms median on 1,540 resources, 2026-11-26, Linux x86_64 runner). Older rows stay; new runs append and do not rewrite old rows. The CI gate itself is not this milestone. Does not block 1.0 beyond the exit-criteria line for that gate.

- [ ] Pin a second public repository (larger than `terraform-aws-modules/terraform-aws-s3-bucket@v4.1.2`) in `scripts/bench.sh`, with a commit SHA. The CI job may keep using the smaller pinned sample until this lands.
- [ ] Record wall time and peak RSS for the synthetic corpus and that repository in `benchmarks/history.json`.
- [ ] Minor closer: `./scripts/bench.sh` fills both rows. Do not add a second CI budget. The 5% / 15% job from [#89](https://github.com/jose-compu/rustmaninoff/issues/89) is the gate.

### 0.18.0 — Library API and MSRV

Goal: the crates people can depend on have a written compatibility rule, and CI compiles with the stated minimum compiler. Required for 1.0.

Public crates today, all versioned together at the workspace version: `rustmaninoff-ir`, `rustmaninoff-engine`, `rustmaninoff-parser-terraform`, `rustmaninoff-parser-cfn`, `rustmaninoff-parser-k8s`, `rustmaninoff-parser-docker`, `rustmaninoff-report`, and the `rustmaninoff` CLI library (`scan`, `execute`, `builtin_policies`).

- [ ] Set `rust-version` in the workspace to the README floor (1.95 today, or a lower version if CI proves one). Add a CI job that uses that toolchain, not only `@stable`.
- [ ] Write `docs/msrv.md`: patch releases keep the MSRV, a minor may raise it, 1.0 holds it until 1.x minors.
- [ ] Write `docs/semver.md`: before 1.0, minors may break those crates; patches may not. From 1.0, breaks wait for 2.0. CLI flags and the three original output schemas follow the same split. New formats added at a minor are stable at the next minor.
- [ ] List the supported public functions (parse, evaluate, evaluate_graph, render_text / render_json / render_sarif / render_junit, scan) in `docs/semver.md`. Anything else public is unsupported until it is added to that list.
- [ ] CI check that fails when a supported signature changes on a pull request that does not bump the minor (a committed rustdoc dump or `cargo public-api` diff is enough).
- [ ] Minor closer: both docs exist, `rust-version` matches CI, and the signature check runs.

### 0.19.0 — Docs, security policy, and the project site

Goal: a new user can install, scan, suppress, and report a vulnerability without reading the crate source. Required for 1.0.

- [ ] `SECURITY.md`: where to report, which versions receive fixes (the latest 0.x minor, and 1.x once it exists), and a statement that the scanner does not phone home.
- [ ] `CONTRIBUTING.md`: how to add one check (YAML, pass and fail fixtures, `python3 scripts/coverage_inventory.py`, `cargo test -p rustmaninoff`).
- [x] Remove the duplicated `## Refresh` heading in `docs/fidelity.md`. Already gone on `main` as of 0.6.11.
- [ ] Example directory of one external policy under `examples/`, matching the dialect already listed in the README (operators, `missing: pass|fail|unknown`, `connection`). A file that does not parse fails the process with exit code 2 and the file path in the error.
- [ ] Project site roadmap page matches this file's milestone list and does not list CVE scanning as a 1.0 goal. Canonical URL: [rustmaninoff.dev/roadmap.html](https://rustmaninoff.dev/roadmap.html) (also published on the `docs` branch). As of 0.6.11 the site still says 0.7.0's next boxes are `CKV_K8S_32` and `CKV_K8S_147`, and it still says 25 missing AWS ids.
- [ ] Minor closer: those pages are linked from the README and from the site footer nav.

### 0.20.0 — Windows and extra packages

Goal: the release workflow, the Action, and the README name the same operating systems. Adding Windows is this milestone. Scoop and a `.deb` are the extra packages. An apt repository (a signed feed, not a single `.deb` attached to the GitHub Release) stays out until a user asks. Does not block 1.0 if ACTION.md already says Windows runners are unsupported; the exit criteria only require that the document and the workflow agree. This milestone is still the work that adds Windows.

- [ ] `release.yml`: `x86_64-pc-windows-msvc` archive and checksum, same as the Unix tarballs (zip if tar is a poor fit for that target).
- [ ] Action: select that archive on Windows. `uname` is not how Windows runners identify themselves today (`action.yml` only matches `Linux` and `Darwin`).
- [ ] README and ACTION.md list the runner OS/arch pairs the Action accepts.
- [ ] Scoop manifest in `jose-compu/homebrew-tap` or a scoop bucket the README links, updated from the release workflow the way Homebrew already is.
- [ ] Attach a `.deb` built from the Linux gnu binary to the GitHub Release. Document `dpkg -i`. Do not stand up an apt repository in this milestone.
- [ ] Minor closer: a Windows runner completes the Action on a fixture repo, and the Linux `.deb` installs the same version as the tarball.

### 0.21.0 — Narrow secret patterns in IaC files

Goal: opt-in detection of a fixed set of token shapes inside files the scanner already parses. This is [#7](https://github.com/jose-compu/rustmaninoff/issues/7). It is not a secrets product: no entropy scoring, no git history, no Trivy rule parity. Does not block 1.0. Schedule it only after 0.11 baselines exist, so a brownfield run can suppress the new findings.

- [x] `--framework secrets` off by default (shipped in 0.13.0, also `--secrets` and `secrets: true`; Stripe keys and hardcoded credential assignments included). Patterns: AWS access key id (`AKIA`), GitHub tokens, GitLab tokens, Slack tokens, PEM private keys, JWT shape, and `user:password@` URLs ([#7](https://github.com/jose-compu/rustmaninoff/issues/7)).
- [x] Findings go through the existing reporters (shipped in 0.13.0, including the GitHub job summary and inline annotations). The matched secret is redacted in CLI, JSON, SARIF, and JUnit ([#7](https://github.com/jose-compu/rustmaninoff/issues/7)).
- [x] Honor inline skips and the baseline file ([#7](https://github.com/jose-compu/rustmaninoff/issues/7)). Inline skips and `secrets_allowlist` paths shipped in 0.13.0; baseline file support shipped in 0.14.0.
- [x] Fixtures with planted tokens fail (shipped in 0.13.0); a scan of the same fixture with the framework omitted does not report them ([#7](https://github.com/jose-compu/rustmaninoff/issues/7)).
- [x] Minor closer: the redaction fixture proves the raw token is absent from every output format.

### 0.22.0 — Compliance filters over checks we already have

Goal: `--compliance` selects a named subset of implemented CKV ids. This is [#10](https://github.com/jose-compu/rustmaninoff/issues/10). Built-ins stay YAML. Rego is not part of this milestone. Does not block 1.0.

- [ ] One map, CIS AWS foundations, from control id to CKV ids that exist in tree. Controls whose checks are missing are listed as unsupported in the command output, not silently passed ([#10](https://github.com/jose-compu/rustmaninoff/issues/10)).
- [ ] `--compliance cis-aws` (name to be the map's id) intersects with `--check` / `--skip-check` ([#10](https://github.com/jose-compu/rustmaninoff/issues/10)).
- [ ] Document the map and the unsupported controls ([#10](https://github.com/jose-compu/rustmaninoff/issues/10)).
- [ ] Minor closer: a fixture that fails only the checks in the map, and passes a resource that would fail a CKV id outside the map.

## 1.0.0 exit criteria

Tag `1.0.0` when every line below is true. Milestones marked as not blocking 1.0 may still be open.

- [ ] CLI: `rustmaninoff scan` flags that exist in 0.5.1 are unchanged in name and meaning: `path`, `--framework`, `--check`, `--skip-check`, `--config`, `--output`, `--json-file`, `--sarif-file`, `--junit-file`, `--fail-on`, `--external-checks-dir`, `--var-file`, `--show-unknown`, `--compact`, `--soft-fail`, `--show-passed`. Exit codes remain 0 (below the threshold), 1 (finding at or above `--fail-on`, or a file failed to parse), 2 (usage or a policy file that did not parse).
- [ ] Flags added on the way (baseline, plan scope, Helm values, compliance, secrets, new output names) are in the README and stay stable across 1.x patches.
- [ ] JSON, SARIF 2.1.0, and JUnit goldens from 0.14 match on the 1.0 commit. SARIF locations are repo-relative (0.6).
- [ ] `docs/semver.md` and `docs/msrv.md` exist. `rust-version` is set. CI compiles with that toolchain. The supported public function list is enforced.
- [ ] Parity, measured by `scripts/coverage_inventory.py` against the snapshot committed on the 1.0 tag: Docker attribute ids 100% (reported apart from Docker graph ids); Kubernetes attribute ids 100% after documented divergences are removed from the denominator; every `CKV_AWS_*` Terraform resource id from the 0.6.11 missing list (20 ids) is implemented or named as an exclusion; the fidelity table no longer calls the 928-id directory "AWS"; Docker graph checks (`CKV2_DOCKER_*`) are implemented or named as an exclusion, and no page claims Docker parity from the attribute row alone.
- [ ] Plan scan: create/update scope is the default, `--plan-scope all` remains, sensitive values stay redacted, and fidelity.md has the plan section from 0.6.
- [x] Local module expansion works with no network (0.9). Helm and Kustomize rendering work with no implicit remote fetch (0.10).
- [ ] `--baseline` can hold a fixture repo at exit 0, and deleting an entry brings that finding back (0.11).
- [ ] CloudFormation and graph sections of fidelity.md publish a scraped denominator (the first boxes of 0.12 and 0.13), even if the 80% and 40-id targets are still open.
- [ ] `SECURITY.md` and `CONTRIBUTING.md` exist. The project site roadmap describes these milestones and does not offer CVE scanning.
- [ ] `cargo test --workspace` is green, including `builtin_pack_covers_at_least_160_policies_with_fixtures` (every built-in policy still has pass and fail fixtures). `cargo fmt` and `cargo clippy --workspace --all-targets -- -D warnings` are green, with no unused-readme or redundant-homepage warning ([#85](https://github.com/jose-compu/rustmaninoff/issues/85)).
- [ ] The CI benchmark ([#89](https://github.com/jose-compu/rustmaninoff/issues/89)) runs on the 1.0 commit. No scenario is more than 15% slower than the `main` baseline from the same runner unless that pull request explains the regression and changes the threshold in the same change. A result more than 5% slower is visible as a warning. `./scripts/bench.sh` still runs on the synthetic corpus.
- [ ] ACTION.md and `release.yml` list the same OS/arch pairs. Each listed pair has a release archive. Pairs the Action refuses are named in ACTION.md.
- [ ] Latest minor and the 1.0 tag itself are the only versions `SECURITY.md` promises to fix.

## Patch-level backlog

Any of these can ship on a day when the next milestone box is a one-check port that turns out to be blocked, or alongside a patch if it is a single-file fix. Do not let the backlog jump the queue when the next milestone box is ready.

- [x] On the next version bump, clear the Cargo warnings in [#85](https://github.com/jose-compu/rustmaninoff/issues/85): drop unused workspace `readme` (keep the CLI readme), point workspace `homepage` at `https://jose-compu.github.io/rustmaninoff/`. Shipped in 0.5.4.
- [ ] `CKV_K8S_95`: match Checkov's duration grammar, or narrow the fidelity note if the approximation is the intended behavior. One patch.
- [ ] Multi-document Kubernetes YAML: `end_line` for earlier documents must not extend to EOF ([#119](https://github.com/jose-compu/rustmaninoff/issues/119)).
- [x] Dockerfile discovery must not treat `Dockerfile.dockerignore` as a Dockerfile ([#113](https://github.com/jose-compu/rustmaninoff/issues/113)). Shipped in 0.8.0.
- [ ] Each Checkov-compare disagreement: fix the check, or add one row to the divergence table. One disagreement per patch. Open reports today: [#107](https://github.com/jose-compu/rustmaninoff/issues/107), [#108](https://github.com/jose-compu/rustmaninoff/issues/108), [#109](https://github.com/jose-compu/rustmaninoff/issues/109), [#110](https://github.com/jose-compu/rustmaninoff/issues/110), [#111](https://github.com/jose-compu/rustmaninoff/issues/111), [#114](https://github.com/jose-compu/rustmaninoff/issues/114).
- [ ] False positives reported against a published CKV id: one id per patch, with a fixture that used to fail and now passes. Same open set as the line above, plus any new report.
- [ ] Speed: a CI benchmark failure (median more than 15% slower, [#89](https://github.com/jose-compu/rustmaninoff/issues/89)) is fixed in the next patch, or that same patch explains the regression and updates the threshold. Do not merge an unexplained fail.
- [ ] Confirm the GitHub Marketplace listing still resolves for `jose-compu/rustmaninoff` and close [#33](https://github.com/jose-compu/rustmaninoff/issues/33) if the page is the current Action. The README already links it.
- [ ] Launch notes ([#34](https://github.com/jose-compu/rustmaninoff/issues/34) and children [#35](https://github.com/jose-compu/rustmaninoff/issues/35)–[#39](https://github.com/jose-compu/rustmaninoff/issues/39), [#44](https://github.com/jose-compu/rustmaninoff/issues/44)–[#46](https://github.com/jose-compu/rustmaninoff/issues/46)) are writing and outreach. They are not version bumps. Do not cut a release only to post them.

## Parked frameworks

Checkov has these runners. They are not milestones. Issues [#5](https://github.com/jose-compu/rustmaninoff/issues/5) and [#6](https://github.com/jose-compu/rustmaninoff/issues/6) already defer them. Reopen a milestone only after 1.0, and only if a user asks: Ansible, ARM, Bicep, Serverless, OpenAPI, SAM, CDK, GitHub Actions workflows, GitLab CI, Azure Pipelines, CircleCI, Bitbucket Pipelines, Argo Workflows, and the smaller clouds listed in the coverage table (Alibaba, Yandex, OCI, NCP, Palo Alto, Tencent, Linode, DigitalOcean, OpenStack, Okta).

Live Kubernetes cluster scanning stays deferred ([#9](https://github.com/jose-compu/rustmaninoff/issues/9)). Point cluster users at Trivy or kubectl.

## Out of scope

- Image and filesystem CVE scanning, vulnerability databases, license feeds, and SBOM output, including CycloneDX ([#8](https://github.com/jose-compu/rustmaninoff/issues/8)).
- A general secrets product: entropy, git history, or parity with Trivy's secret catalog. The narrow opt-in patterns in 0.21 are the whole of that idea.
- Implicit network during a scan: Terraform module registry, Helm repos, and Kustomize remote bases stay off unless a flag is set, and the flag stays out of the default CI examples.
- Phone-home, policy downloads, and a hosted backend.

## Tracking

- This file is the patch queue. GitHub epics: [#1](https://github.com/jose-compu/rustmaninoff/issues/1), [#2](https://github.com/jose-compu/rustmaninoff/issues/2), [#3](https://github.com/jose-compu/rustmaninoff/issues/3), [#11](https://github.com/jose-compu/rustmaninoff/issues/11).
- Fidelity numbers: [docs/fidelity.md](docs/fidelity.md). Regenerate with `python3 scripts/coverage_inventory.py -o docs/fidelity.md` after a snapshot refresh.
- Site copy of the milestone list: [rustmaninoff.dev/roadmap.html](https://rustmaninoff.dev/roadmap.html) (source on the `docs` branch). After this file lands, that page still needs a follow-up so it no longer lists `CKV_K8S_32` / `CKV_K8S_147` as open or "25 missing" AWS ids.
