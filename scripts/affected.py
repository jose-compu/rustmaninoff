#!/usr/bin/env python3
"""Select the tests a change needs. Shared by CI (.github/workflows/ci.yml) and .githooks/pre-push.

Maps changed files to workspace crates, adds every crate that depends on them
(reverse dependencies from `cargo metadata`), and forces a full run when a
global file changes. Unknown paths also force a full run, so a new kind of
file is never silently skipped.

Output (`--format github` appends to $GITHUB_OUTPUT; `--format shell` prints):
  full=true|false     run the whole suite
  rust=true|false     any Rust test, clippy or build is needed
  python=true|false   scripts/ unit tests are needed
  packages=-p a -p b  cargo package selection (`--workspace` when full)
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Any change here can affect every crate or every check: run everything.
FULL_TRIGGERS = [
    "Cargo.lock",
    "Cargo.toml",
    "rust-toolchain",
    "rust-toolchain.toml",
    ".cargo/*",
    ".config/*",
    ".github/*",
    ".githooks/*",
    "scripts/affected.py",
    "testdata/*",
    "tools/*",
    "benchmarks/*",
]
# Changes that need no test run at all.
NO_TESTS = [
    "*.md",
    "docs/*",
    "LICENSE*",
    ".gitignore",
    ".gitattributes",
]
PYTHON = ["scripts/*"]


def match(path: str, patterns: list[str]) -> bool:
    return any(fnmatch.fnmatch(path, pattern) for pattern in patterns)


def workspace() -> tuple[dict[str, str], dict[str, set[str]]]:
    """Return {crate dir: crate name} and {crate: crates that depend on it}."""
    meta = json.loads(
        subprocess.check_output(
            ["cargo", "metadata", "--no-deps", "--format-version", "1", "--offline"],
            cwd=ROOT,
        )
    )
    names = {pkg["name"] for pkg in meta["packages"]}
    dirs: dict[str, str] = {}
    rdeps: dict[str, set[str]] = {name: set() for name in names}
    for pkg in meta["packages"]:
        crate_dir = Path(pkg["manifest_path"]).parent.relative_to(ROOT).as_posix()
        dirs[crate_dir] = pkg["name"]
        for dep in pkg["dependencies"]:
            if dep["name"] in names:
                rdeps[dep["name"]].add(pkg["name"])
    return dirs, rdeps


def with_dependents(crates: set[str], rdeps: dict[str, set[str]]) -> set[str]:
    out = set(crates)
    todo = list(crates)
    while todo:
        for parent in rdeps.get(todo.pop(), ()):
            if parent not in out:
                out.add(parent)
                todo.append(parent)
    return out


def select(changed: list[str]) -> dict[str, object]:
    dirs, rdeps = workspace()
    crates: set[str] = set()
    full = python = False
    reasons: list[str] = []
    for path in changed:
        if match(path, FULL_TRIGGERS):
            full = True
            reasons.append(f"global: {path}")
            continue
        crate = next((name for d, name in dirs.items() if path.startswith(d + "/")), None)
        if crate:
            crates.add(crate)
        elif match(path, PYTHON):
            python = True
        elif match(path, NO_TESTS):
            continue
        else:
            full = True
            reasons.append(f"unmapped: {path}")
    if full:
        return {
            "full": True,
            "rust": True,
            "python": True,
            "packages": "--workspace",
            "reasons": reasons,
        }
    selected = sorted(with_dependents(crates, rdeps))
    return {
        "full": False,
        "rust": bool(selected),
        "python": python,
        "packages": " ".join(f"-p {name}" for name in selected),
        "reasons": reasons,
    }


def changed_files(base: str, include_worktree: bool) -> list[str]:
    files = subprocess.check_output(
        ["git", "diff", "--name-only", f"{base}...HEAD"], cwd=ROOT, text=True
    ).split()
    if include_worktree:
        files += subprocess.check_output(
            ["git", "diff", "--name-only", "HEAD"], cwd=ROOT, text=True
        ).split()
        files += subprocess.check_output(
            ["git", "ls-files", "--others", "--exclude-standard"], cwd=ROOT, text=True
        ).split()
    return sorted(set(files))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base", help="git ref to diff against (merge base with HEAD)")
    parser.add_argument("--full", action="store_true", help="force the full suite")
    parser.add_argument("--worktree", action="store_true", help="also count uncommitted changes")
    parser.add_argument("--format", choices=["github", "shell", "json"], default="shell")
    parser.add_argument("files", nargs="*", help="changed files (instead of --base)")
    args = parser.parse_args()

    if args.full:
        result = select(["Cargo.lock"])
        result["reasons"] = ["forced full run"]
    else:
        files = args.files or (changed_files(args.base, args.worktree) if args.base else [])
        if not files and not args.base:
            parser.error("pass --base, --full, or a file list")
        result = select(files)

    if args.format == "json":
        print(json.dumps(result, indent=2))
        return 0
    quote = "'" if args.format == "shell" else ""
    lines = [
        f"full={str(result['full']).lower()}",
        f"rust={str(result['rust']).lower()}",
        f"python={str(result['python']).lower()}",
        f"packages={quote}{result['packages']}{quote}",
    ]
    for reason in result["reasons"][:5]:
        print(f"# {reason}", file=sys.stderr)
    if args.format == "github":
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
            out.write("\n".join(lines) + "\n")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
