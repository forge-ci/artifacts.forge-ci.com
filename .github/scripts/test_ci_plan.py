"""Unit tests for `.github/scripts/ci_plan.py` (`GEN-043f`/`GEN-043g`)."""

# pyright: strict

from __future__ import annotations

import dataclasses
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import ModuleType

SCRIPT_PATH = Path(__file__).resolve().parent / "ci_plan.py"


def _load_ci_plan_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("artifacts_ci_plan", SCRIPT_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"failed to load module spec from {SCRIPT_PATH}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


_CI_PLAN = _load_ci_plan_module()


class ArtifactsCiPlanTest(unittest.TestCase):
    def test_empty_inputs_fail_safe_to_running_lint(self) -> None:
        plan = _CI_PLAN.build_plan(skip_lint="", attested="", trusted="")
        self.assertTrue(plan.run_lint)
        self.assertIn("attested=False", plan.summary)
        self.assertIn("trusted=False", plan.summary)

    def test_skip_lint_true_disables_lint(self) -> None:
        plan = _CI_PLAN.build_plan(skip_lint="true", attested="true", trusted="true")
        self.assertFalse(plan.run_lint)
        self.assertIn("attested=True trusted=True", plan.summary)

    def test_skip_lint_case_and_whitespace_insensitive(self) -> None:
        plan = _CI_PLAN.build_plan(skip_lint=" TRUE ", attested="true", trusted="true")
        self.assertFalse(plan.run_lint)

    def test_unrecognized_skip_value_fails_safe_to_running_lint(self) -> None:
        plan = _CI_PLAN.build_plan(skip_lint="yes", attested="false", trusted="false")
        self.assertTrue(plan.run_lint)

    def test_plan_dataclass_is_frozen(self) -> None:
        plan = _CI_PLAN.build_plan(skip_lint="false", attested="false", trusted="false")
        self.assertTrue(dataclasses.is_dataclass(plan))
        with self.assertRaises(dataclasses.FrozenInstanceError):
            plan.run_lint = False

    def test_main_writes_compact_plan_to_github_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            out_file = Path(tmpdir) / "github_output.txt"
            rc = _CI_PLAN.main(
                [
                    "--skip-lint",
                    "true",
                    "--attested",
                    "true",
                    "--trusted",
                    "true",
                    "--github-output",
                    str(out_file),
                ]
            )
            self.assertEqual(rc, 0)
            lines = out_file.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 1)
            self.assertTrue(lines[0].startswith("plan="))
            payload = json.loads(lines[0].removeprefix("plan="))
            self.assertIs(payload["run_lint"], False)
            self.assertIsInstance(payload["summary"], str)


if __name__ == "__main__":
    unittest.main()
