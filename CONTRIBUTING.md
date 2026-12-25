# Contributing

Thanks for helping. This page covers the common case: adding or fixing one check.

## Set up

```sh
cargo build --workspace
cargo test --workspace
git config core.hooksPath .githooks   # optional pre-push hook, see "Tests and CI"
```

Rust 1.95 or newer. `cargo-nextest` is optional; the hook and CI use it when present.

## Add one check

1. Find the Checkov id you are matching (for example `CKV_K8S_34`, or a graph check such as `CKV2_DOCKER_1`). Use the same id and the same meaning as Checkov.
2. Add `crates/cli/policies/<framework>/<ID>.yaml` with `metadata` (id, name, category, severity, framework), `resource_types`, a `definition`, and `fixtures` with one `fail` and one `pass` example. Every built-in policy must have both fixtures; the test `builtin_pack_covers_at_least_160_policies_with_fixtures` enforces it.
3. Add a focused test in `crates/cli/src/pack_tests.rs` for the edges that matter (a missing attribute, several items, a near miss that must still pass).
4. Regenerate the fidelity report: `python3 scripts/coverage_inventory.py -o docs/fidelity.md`.
5. Run `cargo fmt --all`, `cargo clippy --workspace --all-targets -- -D warnings` and `cargo test -p rustmaninoff`.

Attribute checks (`CKV_*`) and graph checks (`CKV2_*`) are reported on separate rows of `docs/fidelity.md`. Do not claim parity from one row for the other.

## Tests and CI

- Pull requests and pushes to `main` run only the tests the change affects. `scripts/affected.py` maps changed files to crates plus the crates that depend on them. `Cargo.toml`, `Cargo.lock`, `.github/`, `testdata/`, `tools/`, `benchmarks/` and any file it does not recognise force a full run. Documentation-only changes run no Rust jobs.
- A scheduled run executes the full suite every day when `main` changed since the last full run. You can also start it by hand with the `workflow_dispatch` trigger of the `ci` workflow.
- `ci-ok` is the single gate job. It fails when any needed job failed or was cancelled.
- The opt-in hook (`git config core.hooksPath .githooks`) runs the same selection before `git push`. Skip it once with `git push --no-verify`.
- Pin every third-party action to a commit SHA.

## Pull requests

Keep one change per pull request, write the title and description in English, and say which Checkov check or behavior you matched. Do not edit old `CHANGELOG.md` sections.
