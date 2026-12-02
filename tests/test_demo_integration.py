"""Integration test: the packaged demonstration must pass every check."""

import json
import shutil
import unittest
from pathlib import Path

from retire.demo import run_demo
from retire.model import read_json


class TestDemoIntegration(unittest.TestCase):
    def test_full_demo_all_checks_pass(self):
        out = Path(__file__).resolve().parent / "_tmp_test_runs" / "demo"
        shutil.rmtree(out.parent, ignore_errors=True)
        rc = run_demo(out_root=out)
        self.assertEqual(rc, 0)
        result = read_json(out / "demo-result.json")
        self.assertTrue(result["all_checks_passed"],
                        [c for c in result["checks"] if not c["ok"]])
        self.assertGreaterEqual(result["total"], 35)
        self.assertTrue((out / "DEMO_REPORT.md").exists())
        self.assertTrue((out / "evidence" / "credential-comparison.md").exists())
        self.assertTrue((out / "05-whole-decommission" / "whole-disk-certificate.json").exists())
        self.assertTrue((out / "06-whole-refusal-main" / "whole-disk-refusal.json").exists())


if __name__ == "__main__":
    unittest.main()
