#!/usr/bin/env python3
"""Inventory rustmaninoff vs pinned Checkov CKV IDs for the fidelity table (#42).

Reads `tools/checkov-ids/snapshot.json` when present. Emits Markdown to stdout.
"""

from __future__ import annotations

import argparse
import json
import re
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
POLICIES = ROOT / "crates" / "cli" / "policies"
SNAPSHOT = ROOT / "tools" / "checkov-ids" / "snapshot.json"

# Known intentional ID / semantics divergences (document, do not hide).
# Kubernetes has none: every snapshot id carries Checkov's meaning.
DIVERGENCES: list[tuple[str, str]] = []

# Snapshot ids that the engine cannot express today. Each is named with the exact missing feature and
# is removed from the denominator of the "expressible" percentage; the raw percentage is still shown.
EXCLUSIONS: dict[str, str] = {
    "CKV_AWS_45": "Secret detection in Lambda environment values (Checkov runs detect-secrets AWS and general plugins). No secret detector in the engine; narrow secret patterns are milestone 0.21.0.",
    "CKV_AWS_165": "Checkov's check always returns PASSED (the field cannot be set on `aws_dynamodb_global_table`). There is no failing case to port.",
    "CKV_AWS_287": "Cloudsplaining credentials-exposure analysis: needs the IAM action database (access level per action). The engine walks policy statements but has no action catalog.",
    "CKV_AWS_288": "Cloudsplaining data-exfiltration analysis: needs the IAM action database. Same limit as `CKV_AWS_287`.",
    "CKV_AWS_289": "Cloudsplaining permissions-management analysis: needs the IAM action database and resource-constraint rules. Same limit as `CKV_AWS_287`.",
    "CKV_AWS_290": "Cloudsplaining write-access analysis: needs the IAM action database. Same limit as `CKV_AWS_287`.",
    "CKV_AWS_355": "Cloudsplaining `all_allowed_unrestricted_actions`: needs to know which actions support resource-level restriction (IAM action database).",
    "CKV_AWS_379": "Joins `aws_s3_bucket_acl` to the public access block, website configuration, bucket policy and `aws_iam_policy_document` of the same bucket by name, with an ordered decision. Connection conditions cannot express that lookup.",
    "CKV_AWS_393": "Ordered first-match walk: Checkov decides on the first statement (a statement without a GitHub OIDC principal passes the whole role) and parses `sub` claim values. The engine has no ordered first-match operator.",
    "CKV2_K8S_1": "Needs a RoleBinding/ClusterRoleBinding to Role/ClusterRole edge (`roleRef` to `metadata.name`, across manifests). The Kubernetes parser builds no resource edges.",
    "CKV2_K8S_2": "Same RoleBinding to Role edge as `CKV2_K8S_1`.",
    "CKV2_K8S_3": "Same RoleBinding to Role edge as `CKV2_K8S_1`.",
    "CKV2_K8S_4": "Same RoleBinding to Role edge as `CKV2_K8S_1`.",
    "CKV2_K8S_5": "Same RoleBinding to Role edge as `CKV2_K8S_1`.",
    "CKV2_K8S_6": "Needs a Pod/Deployment to NetworkPolicy edge through label selectors. The Kubernetes parser builds no resource edges.",
}


def policy_ids() -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    for path in sorted(POLICIES.rglob("*.yaml")):
        rows.append((path.parent.name, path.stem))
    return rows


def family(check_id: str) -> str:
    if check_id.startswith("CKV2_"):
        return "CKV2"
    for prefix in ("CKV_AWS_", "CKV_AZURE_", "CKV_GCP_", "CKV_K8S_", "CKV_DOCKER_", "CKV_"):
        if check_id.startswith(prefix):
            return prefix.rstrip("_")
        if prefix != "CKV_" and check_id.startswith(prefix.rstrip("_") + "_"):
            return prefix.rstrip("_")
    return "other"


def load_snapshot() -> dict[str, list[str]] | None:
    if not SNAPSHOT.is_file():
        return None
    data = json.loads(SNAPSHOT.read_text())
    return {k: list(v) for k, v in data.get("ids", {}).items()}


def our_ids_by_claim() -> dict[str, set[str]]:
    """Map fidelity claim buckets to our policy ids."""
    rows = policy_ids()
    buckets: dict[str, set[str]] = defaultdict(set)
    for fw, cid in rows:
        # Attribute checks and graph checks (CKV2_*) are separate claim surfaces.
        if cid.startswith("CKV_DOCKER_"):
            buckets["docker"].add(cid)
        if cid.startswith("CKV2_DOCKER_"):
            buckets["docker_graph"].add(cid)
        if cid.startswith("CKV_K8S_"):
            buckets["kubernetes"].add(cid)
        if cid.startswith("CKV2_K8S_"):
            buckets["kubernetes_graph"].add(cid)
        if fw == "terraform" and cid.startswith("CKV2_"):
            buckets["terraform_graph"].add(cid)
        if fw == "terraform" and not cid.startswith("CKV2_"):
            buckets["terraform_aws"].add(cid)
            if cid.startswith("CKV_AWS_"):
                buckets["terraform_ckv_aws"].add(cid)
        if fw == "terraform":
            buckets["terraform_all"].add(cid)
        if fw == "cloudformation":
            buckets["cloudformation"].add(cid)
    return buckets


def pct(n: int, d: int) -> str:
    if d == 0:
        return "n/a"
    return f"{(100.0 * n / d):.1f}%"


def render_markdown(rows: list[tuple[str, str]], snapshot: dict[str, list[str]] | None) -> str:
    by_fw: dict[str, list[str]] = defaultdict(list)
    by_fam: dict[str, int] = defaultdict(int)
    for fw, cid in rows:
        by_fw[fw].append(cid)
        by_fam[family(cid)] += 1

    lines = [
        "# Checkov fidelity / coverage",
        "",
        f"Generated by `scripts/coverage_inventory.py` from `{POLICIES.relative_to(ROOT)}`",
        f"and `{SNAPSHOT.relative_to(ROOT)}` (when present).",
        "",
        f"**Built-in checks (rustmaninoff):** {len(rows)}",
        "",
        "## By framework directory",
        "",
        "| Framework | Count |",
        "| --- | ---: |",
    ]
    for fw in sorted(by_fw):
        lines.append(f"| {fw} | {len(by_fw[fw])} |")

    lines += [
        "",
        "## By CKV family",
        "",
        "| Family | Count |",
        "| --- | ---: |",
    ]
    for fam in sorted(by_fam):
        lines.append(f"| {fam} | {by_fam[fam]} |")

    if snapshot:
        ours = our_ids_by_claim()
        lines += [
            "",
            "## Coverage vs pinned Checkov catalog",
            "",
            "Denominator = Checkov check `id` values scraped from bridgecrewio/checkov (see snapshot meta).",
            "Numerator = exact id match in rustmaninoff builtins (same CKV string).",
            "Attribute checks (`CKV_*`) and graph checks (`CKV2_*`) are counted apart: a percentage on one",
            "surface says nothing about the other.",
            "",
            "Excluded ids (named below with the missing engine feature) are counted in the raw coverage and",
            "removed from the denominator of the expressible coverage.",
            "",
            "| Claim surface | Checkov IDs | rustmaninoff exact | Coverage | Excluded | Coverage of expressible ids |",
            "| --- | ---: | ---: | ---: | ---: | ---: |",
        ]
        claims = [
            ("docker attribute (`CKV_DOCKER_*`)", "docker"),
            ("docker graph (`CKV2_DOCKER_*`)", "docker_graph"),
            ("kubernetes attribute (`CKV_K8S_*`)", "kubernetes"),
            ("kubernetes graph (`CKV2_K8S_*`)", "kubernetes_graph"),
            ("terraform resource directory (all clouds, `checkov/terraform/checks/resource/`)", "terraform_aws"),
            ("terraform `CKV_AWS_*` resource checks", "terraform_ckv_aws"),
            ("terraform graph (`CKV2_*`, all clouds)", "terraform_graph"),
        ]
        if "terraform_ckv_aws" not in snapshot:
            snapshot = dict(snapshot)
            snapshot["terraform_ckv_aws"] = [
                cid for cid in snapshot.get("terraform_aws", []) if cid.startswith("CKV_AWS_")
            ]
        for label, key in claims:
            checkov = set(snapshot.get(key, []))
            have = ours.get(key, set()) & checkov
            excluded = {cid for cid in checkov - have if cid in EXCLUSIONS}
            lines.append(
                f"| {label} | {len(checkov)} | {len(have)} | {pct(len(have), len(checkov))} "
                f"| {len(excluded)} | {pct(len(have), len(checkov) - len(excluded))} |"
            )

        # Missing samples (short)
        lines += ["", "## Sample gaps (exact id missing)", ""]
        for label, key, limit in (
            ("docker attribute", "docker", 20),
            ("docker graph", "docker_graph", 20),
            ("kubernetes attribute", "kubernetes", 15),
            ("kubernetes graph", "kubernetes_graph", 15),
            ("terraform `CKV_AWS_*`", "terraform_ckv_aws", 30),
        ):
            checkov = set(snapshot.get(key, []))
            missing = sorted(checkov - ours.get(key, set()) - set(EXCLUSIONS))
            lines.append(f"### {label} ({len(missing)} missing)")
            lines.append("")
            if not missing:
                lines.append("_None._")
            else:
                lines.append(", ".join(f"`{m}`" for m in missing[:limit]))
                if len(missing) > limit:
                    lines.append(f"… and {len(missing) - limit} more.")
            lines.append("")

        lines += [
            "## Engine exclusions",
            "",
            "These snapshot ids are not implemented because the engine lacks the named feature. They are not",
            "approximated with a check that would fail the wrong resources.",
            "",
            "| Id | Missing engine feature |",
            "| --- | --- |",
        ]
        for cid, detail in sorted(EXCLUSIONS.items(), key=lambda item: (item[0].split("_")[0], int(item[0].rsplit("_", 1)[1]))):
            lines.append(f"| `{cid}` | {detail} |")
        lines.append("")

    lines += [
        "## Docker claim",
        "",
        "Docker attribute checks (`CKV_DOCKER_*`, 11) and Dockerfile graph checks (`CKV2_DOCKER_*`, 17,",
        "YAML under `checkov/dockerfile/checks/graph_checks`) are both complete, counted on separate rows",
        "above. Graph checks read `RUN` lines plus `ENV` and `ARG` values with Checkov's regexes; line",
        "continuations are joined with a space.",
        "",
        "## Kubernetes claim",
        "",
        "Every Kubernetes attribute id (`CKV_K8S_*`) in the snapshot is implemented with Checkov's meaning, and no id is",
        "dropped from the denominator. Kubernetes graph checks (`CKV2_K8S_*`) are a separate row; all six are named engine exclusions above (they need edges between Kubernetes resources). `CKV_K8S_1`–`CKV_K8S_7` are `PodSecurityPolicy` checks, as in",
        "Checkov; the pod and workload equivalents are separate ids (`CKV_K8S_16`–`20`, `23`, `28`).",
        "`docs/fidelity.md` is regenerated by this script; the checkov-compare CI job runs whenever Rust code or shared fixtures change.",
        "",
        "## Known result / id divergences",
        "",
        "| Topic | Detail |",
        "| --- | --- |",
    ]
    for cid, detail in DIVERGENCES:
        lines.append(f"| `{cid}` | {detail} |")
    lines += [
        "| Unknown interpolations | rustmaninoff never fails the process on `Unknown`; Checkov may guess or fail differently. |",
        "| Graph (`CKV2_*`) | First-wave AWS and all `CKV2_DOCKER_*`; not the full Checkov Terraform graph pack. |",
        "| Helm / secrets / CVE | Intentional product gaps (see ROADMAP). |",
        "",
        "## Plan scan",
        "",
        "Opt-in `terraform_plan` runs the same check ids as the HCL path for resources the plan emits. The built-in catalog count is unchanged.",
        "",
        "| Fixture | Claim | Scope |",
        "| --- | --- | --- |",
        "| `testdata/terraform-plan/s3_public_fail.tfplan.json` | Created bucket with public ACL fails `CKV_AWS_20` | Default (`changes`: creates and updates) |",
        "| `testdata/terraform-plan/fidelity/managed_private_create.tfplan.json` | Created private bucket does not fail `CKV_AWS_20` | Default |",
        "| `testdata/terraform-plan/fidelity/data_ami.tfplan.json` | Data source has `data.` type prefix; omitted from default scope | Default skips; `--plan-scope all` includes |",
        "| `testdata/terraform-plan/fidelity/child_module_bucket.tfplan.json` | Child-module address keeps `module.<name>.<resource>` prefix | Default |",
        "| `testdata/terraform-plan/fidelity/after_unknown_acl.tfplan.json` | Unknown `acl` does not fail the check | Default |",
        "| `testdata/terraform-plan/fidelity/scope_actions.tfplan.json` | Default scope: only create and update; all scope: also no-op and read, not delete | Default vs `--plan-scope all` |",
        "| `testdata/terraform-plan/s3_public_fail_sensitive_tag.tfplan.json` | Sensitive leaves show `(sensitive value)`, not cleartext | Default |",
        "| `testdata/terraform-plan/s3_public_fail.tf` | Same `CKV_AWS_20` failure as the public plan fixture (locked by `plan_and_tf_twin_share_check_id`) | HCL path |",
        "",
        "**Modules:** local modules (`./`, `../`) are expanded since 0.9.0, with Checkov-style `module.<name>.<type>.<resource>` addresses.\n\n**Expressions:** static evaluation covers variables, locals, module inputs, `count` / `for_each`, `dynamic` blocks whose `for_each` is known (since 0.9.2), and the functions `merge`, `lookup`, `length`, `format`, `concat`, `tostring`, `tonumber`, `tobool`, `coalesce`, `coalescelist`, `lower`, `upper`, `trimspace`, `join`, `split`, `keys`, `values`, `contains`, `compact`, `flatten`, `distinct`, `element`, `toset`, `tolist`, `tomap` (since 0.9.2).\n\n**Known limits:** other functions, `for` expressions, `try` / `can`, `format` flags and widths, and attributes of other resources or data sources stay unknown. A `dynamic` block over an unknown `for_each` stays unknown (neither pass nor fail); over a set, `key` is the list position.\n\n**Not claimed:** registry and git Terraform modules; binary plan files (JSON only); Helm and Kustomize; a default directory scan picking up `*.tfplan.json`; inventing a graph link from a name that only matches another resource.",
        "",
        "## Refresh",
        "",
        "```sh",
        "python3 scripts/fetch_checkov_ids.py   # refresh tools/checkov-ids/snapshot.json",
        "python3 scripts/coverage_inventory.py -o docs/fidelity.md",
        "```",
        "",
    ]
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-o", "--output", type=Path, help="Write Markdown here")
    args = parser.parse_args()
    md = render_markdown(policy_ids(), load_snapshot())
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(md + "\n")
    else:
        print(md)


if __name__ == "__main__":
    main()
