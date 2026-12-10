#!/usr/bin/env python3
"""Unit tests for scripts/affected.py (run: python3 scripts/test_affected.py -v)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import affected  # noqa: E402


class SelectTests(unittest.TestCase):
    def test_docs_only_runs_nothing(self) -> None:
        out = affected.select(["README.md", "docs/fidelity.md", "CHANGELOG.md"])
        self.assertFalse(out["full"])
        self.assertFalse(out["rust"])
        self.assertFalse(out["python"])

    def test_leaf_crate_selects_itself_and_the_cli(self) -> None:
        out = affected.select(["crates/parser-docker/src/lib.rs"])
        self.assertFalse(out["full"])
        self.assertEqual(out["packages"], "-p rustmaninoff -p rustmaninoff-parser-docker")

    def test_ir_change_selects_every_dependent(self) -> None:
        out = affected.select(["crates/ir/src/lib.rs"])
        self.assertEqual(out["packages"].count("-p "), 8)

    def test_policy_yaml_selects_the_cli(self) -> None:
        out = affected.select(["crates/cli/policies/docker/CKV2_DOCKER_1.yaml"])
        self.assertEqual(out["packages"], "-p rustmaninoff")

    def test_global_files_force_full(self) -> None:
        for path in (
            "Cargo.lock",
            ".github/workflows/ci.yml",
            "testdata/terraform-plan/golden/sensitive_matrix.json.golden",
            "tools/checkov-ids/snapshot.json",
        ):
            out = affected.select([path])
            self.assertTrue(out["full"], path)
            self.assertEqual(out["packages"], "--workspace")

    def test_unmapped_path_forces_full(self) -> None:
        self.assertTrue(affected.select(["action.yml"])["full"])

    def test_python_script_only(self) -> None:
        out = affected.select(["scripts/bench_ci_compare.py"])
        self.assertTrue(out["python"])
        self.assertFalse(out["rust"])


if __name__ == "__main__":
    unittest.main()
