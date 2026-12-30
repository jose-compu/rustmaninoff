# Output formats

Rustmaninoff writes scan results in six formats. Select them with `--output` (comma-separated) or with the `output` key in `.rustmaninoff.yaml` (a string or a list). The default is `cli`.

| Format | `--output` value | Default destination | File flag |
| --- | --- | --- | --- |
| CLI text | `cli` (alias `text`) | stdout | none |
| JSON | `json` | stdout | `--json-file PATH` |
| SARIF 2.1.0 | `sarif` | stdout | `--sarif-file PATH` |
| JUnit XML | `junit` | stdout | `--junit-file PATH` |
| Markdown | `markdown` | stdout | `--markdown-file PATH` |
| GitLab SAST | `gitlab-sast` | stdout | `--gitlab-sast-file PATH` |

When several formats go to stdout in one scan they are printed one after another, so give each format its own file flag when you request more than one machine-readable format:

~~~sh
rustmaninoff scan . --output cli,json,sarif,junit,markdown,gitlab-sast \
  --json-file rustmaninoff.json \
  --sarif-file rustmaninoff.sarif \
  --junit-file rustmaninoff.junit.xml \
  --markdown-file rustmaninoff.md \
  --gitlab-sast-file gl-sast-report.json
~~~

## Exit codes

Exit codes do not depend on the output format.

| Code | Meaning |
| --- | --- |
| `0` | No failed check at or above `--fail-on` (default `HIGH`) and no parse error. Also returned when `--soft-fail` is set, and when a baseline suppresses every failure. |
| `1` | At least one failed check at or above `--fail-on`, or at least one file that failed to parse. |
| `2` | Usage error, for example an unknown `--output` value or an unreadable config file. |

## Severities

Every check has one severity: `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL`. Check statuses are `PASSED`, `FAILED`, `SKIPPED` (inline skip), `SUPPRESSED` (matched by a baseline), and `UNKNOWN` (an interpolation the engine cannot resolve). Unknown results never fail the process.

## Golden files

`testdata/outputs/golden/` holds one golden file per format for a single fixed scan of `testdata/outputs/` (Terraform, Kubernetes, and a Dockerfile) run with `--fail-on LOW` and `--output cli,json,sarif,junit,markdown,gitlab-sast`:

| Golden | Format |
| --- | --- |
| `cli.golden` | CLI text |
| `json.golden` | JSON |
| `sarif.golden` | SARIF 2.1.0 |
| `junit.golden` | JUnit XML |
| `markdown.golden` | Markdown |
| `gitlab-sast.golden` | GitLab SAST |

`crates/cli/tests/outputs_e2e.rs` reruns that scan and fails on any diff, so a patch cannot change an output format quietly. The goldens are normalized: the absolute checkout path is replaced by `TESTROOT`, the tool version by `VERSION`, and the GitLab SAST scan time is fixed with `SOURCE_DATE_EPOCH=1767225600`. Refresh them on purpose with `UPDATE_GOLDEN=1 cargo test -p rustmaninoff --test outputs_e2e` and review the diff.

## JSON

No schema version field; the document carries the tool version.

| Field | Content |
| --- | --- |
| `tool` | `rustmaninoff` |
| `version` | Tool version |
| `results.failed_checks` | Failed checks |
| `results.passed_checks` | Passed checks |
| `results.skipped_checks` | Checks skipped inline |
| `results.unknown_checks` | Checks with an unresolved value |
| `results.suppressed_checks` | Checks suppressed by a baseline (present only when at least one check is suppressed) |
| `results.parse_errors` | `file`, `line`, `message` for each file that failed to parse |
| `summary` | Counts: `failed`, `passed`, `skipped`, `unknown`, `parse_errors`, and `suppressed` when present |

Each check object has `check_id`, `check_name`, `check_result` (status), `severity`, `resource`, `file_path`, `file_line_range` (`[start, end]`), `guideline`, `skip_reason`, and `framework`.

## SARIF 2.1.0

Schema: SARIF 2.1.0 (`version` is `2.1.0`, `$schema` points at the OASIS SARIF 2.1.0 schema).

| Field | Content |
| --- | --- |
| `runs[0].tool.driver.name` / `version` | `rustmaninoff` and the tool version |
| `runs[0].tool.driver.rules[]` | One rule per reported check: `id`, `name`, `shortDescription`, `helpUri` |
| `runs[0].results[]` | Failed and skipped checks (plus suppressed checks with `--show-suppressed`). Passed and unknown checks are not included. |
| `results[].level` | `error` for `HIGH` and `CRITICAL`, `warning` for `MEDIUM`, `note` for `LOW`; skipped checks add a `suppressions` entry with `kind` `inSource` |
| `results[].locations[].physicalLocation` | `artifactLocation.uri` relative to the scan root with `uriBaseId` `%SRCROOT%`, and `region.startLine` |
| `results[].partialFingerprints` | `rustmaninoffFingerprint/v1`, stable across runs |
| `runs[0].originalUriBaseIds["%SRCROOT%"]` | `file://` URI of the scan root |

## JUnit XML

No schema version. One `<testsuite name="rustmaninoff">` with `tests` (checks plus parse errors) and `failures` (failed checks plus parse errors).

| Element | Content |
| --- | --- |
| `<testcase classname=FILE name="CHECK_ID RESOURCE">` | One per check |
| `<failure message="CHECK_NAME (SEVERITY)"/>` | Present when the check failed |
| `<skipped/>` | Present for skipped, suppressed, and unknown checks |
| `<testcase classname="parse">` | One per parse error, always with a `<failure>` |

A passed check is a `<testcase>` with no child element.

## Markdown

One human-readable Markdown document:

- A title with the tool version and a summary table (passed, failed, skipped, unknown, parse errors), plus the baseline-suppressed count when there is one.
- A `## Parse errors` section when a file failed to parse.
- `## Failed checks (N)`, then one `### FILE` section per file (sorted by path) with a table of line, severity, check id (linked to its guideline when it has one), resource, and description.
- `## Suppressed checks` only with `--show-suppressed`.

Only failed checks are listed, so the file reads as a review summary.

## GitLab SAST

JSON that follows the GitLab SAST security report schema, version `15.2.1`, with the fields the merge request security widget needs.

| Field | Content |
| --- | --- |
| `version` | `15.2.1` (report schema version) |
| `scan.analyzer` / `scan.scanner` | `id`, `name`, `version` (tool version), `vendor.name`, `url` |
| `scan.type` | `sast` |
| `scan.status` | `success` |
| `scan.start_time` / `scan.end_time` | UTC `yyyy-mm-ddThh:mm:ss`; set `SOURCE_DATE_EPOCH` for a fixed value |
| `vulnerabilities[]` | One entry per failed check |
| `vulnerabilities[].id` | Stable hash of check id, file, resource, and occurrence |
| `vulnerabilities[].severity` | `Low`, `Medium`, `High`, `Critical` mapped from `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` |
| `vulnerabilities[].location` | `file` relative to the scan root, `start_line`, `end_line` |
| `vulnerabilities[].identifiers[]` | One identifier of type `rustmaninoff_rule` whose `value` is the check id. No CVE identifier is invented. |

GitLab CI example:

~~~yaml
rustmaninoff:
  image: ghcr.io/jose-compu/rustmaninoff:0.15.0
  script:
    - rustmaninoff scan . --output gitlab-sast --gitlab-sast-file gl-sast-report.json
  artifacts:
    reports:
      sast: gl-sast-report.json
~~~
