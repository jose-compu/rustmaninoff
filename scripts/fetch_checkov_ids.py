#!/usr/bin/env python3
"""Refresh tools/checkov-ids/snapshot.json from bridgecrewio/checkov@main."""

from __future__ import annotations

import argparse
import json
import re
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEST = ROOT / "tools" / "checkov-ids"
TREE_URL = "https://api.github.com/repos/bridgecrewio/checkov/git/trees/main?recursive=1"
RAW = "https://raw.githubusercontent.com/bridgecrewio/checkov/main/"
ID_RE = re.compile(r'id\s*=\s*"(CKV[_2][^"]+)"')
# Graph checks are YAML files with `metadata: id: "CKV2_..."`.
GRAPH_ID_RE = re.compile(r'^\s*id:\s*["\']?(CKV2?_[A-Za-z0-9_]+)', re.MULTILINE)
UA = {"User-Agent": "rustmaninoff-fetch-checkov-ids", "Accept": "application/vnd.github+json"}


def get_json(url: str) -> dict:
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req) as resp:
        return json.load(resp)


def get_text(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": UA["User-Agent"]})
    with urllib.request.urlopen(req) as resp:
        return resp.read().decode()


def graph_groups(tree: list[dict]) -> dict[str, list[str]]:
    """Graph-check YAML files, one bucket per framework (separate from attribute checks)."""
    yamls = [
        t["path"]
        for t in tree
        if t["type"] == "blob" and "/graph_checks/" in t["path"] and t["path"].endswith(".yaml")
    ]
    prefixes = {
        "docker_graph": "checkov/dockerfile/checks/graph_checks/",
        "kubernetes_graph": "checkov/kubernetes/checks/graph_checks/",
        "terraform_graph": "checkov/terraform/checks/graph_checks/",
    }
    return {name: [p for p in yamls if p.startswith(prefix)] for name, prefix in prefixes.items()}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--graph-only",
        action="store_true",
        help="Fetch only the graph-check buckets and keep the pinned attribute buckets as they are",
    )
    args = parser.parse_args()
    tree = get_json(TREE_URL)["tree"]
    paths = [t["path"] for t in tree if t["type"] == "blob" and t["path"].endswith(".py")]
    groups = {
        "docker": [
            p
            for p in paths
            if p.startswith("checkov/dockerfile/checks/")
            and not p.endswith("__init__.py")
            and "/graph_checks/" not in p
        ],
        "kubernetes": [
            p
            for p in paths
            if p.startswith("checkov/kubernetes/checks/")
            and not p.endswith("__init__.py")
            and "/graph_checks/" not in p
        ],
        "terraform_aws": [
            p
            for p in paths
            if p.startswith("checkov/terraform/checks/resource/")
            and not p.endswith("__init__.py")
        ],
    }

    def ids_for(path: str) -> list[str]:
        regex = GRAPH_ID_RE if path.endswith(".yaml") else ID_RE
        return regex.findall(get_text(RAW + path))

    out: dict[str, list[str]] = {}
    if args.graph_only:
        old = json.loads((DEST / "snapshot.json").read_text())
        out = {k: list(v) for k, v in old["ids"].items()}
        groups = {}
    groups.update(graph_groups(tree))
    for name, plist in groups.items():
        found: list[str] = []
        with ThreadPoolExecutor(24) as pool:
            futs = [pool.submit(ids_for, p) for p in plist]
            for fut in as_completed(futs):
                found.extend(fut.result())
        out[name] = sorted(set(found))
        print(f"{name}: {len(plist)} files -> {len(out[name])} ids")

    DEST.mkdir(parents=True, exist_ok=True)
    payload = {
        "meta": {
            "source": "bridgecrewio/checkov@main",
            "purpose": "Fidelity denominator for docs/fidelity.md (#42)",
            "graph_note": "*_graph buckets hold Checkov graph-check ids (YAML under graph_checks/); they are counted apart from attribute checks",
        },
        "ids": dict(sorted(out.items())),
    }
    (DEST / "snapshot.json").write_text(json.dumps(payload, indent=2) + "\n")
    for key, ids in out.items():
        (DEST / f"{key}.txt").write_text("\n".join(ids) + "\n")
    print(f"wrote {DEST}")


if __name__ == "__main__":
    main()
