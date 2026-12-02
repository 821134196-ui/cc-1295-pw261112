"""CLI smoke tests driving `retire.cli.main` in-process."""

import shutil
import unittest
from pathlib import Path

from _helpers import BS, make_disk, safety_manifest, write_manifest  # type: ignore
from retire.cli import main


class TestCli(unittest.TestCase):
    def setUp(self):
        self.root = Path(__file__).resolve().parent / "_tmp_test_runs" / self._testMethodName
        shutil.rmtree(self.root, ignore_errors=True)
        self.root.mkdir(parents=True)
        self.d = self.root / "scn"
        make_disk(self.d, 8, bs=BS)
        write_manifest(self.d, safety_manifest())

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def test_plan_execute_verify_cli_roundtrip(self):
        inputs = self.d / "inputs.json"
        self.assertEqual(main(["plan", "--inputs", str(inputs)]), 0)
        plan = self.d / "plan.json"
        self.assertTrue(plan.exists())
        self.assertTrue((self.d / "plan.md").exists())

        self.assertEqual(main(["execute", "--plan", str(plan)]), 0)
        receipts = self.d / "receipts.jsonl"
        self.assertTrue(receipts.exists())
        self.assertTrue((self.d / "execution-report.json").exists())

        self.assertEqual(
            main(["verify", "--plan", str(plan),
                  "--receipts", str(receipts),
                  "--disk", str(self.d / "disk.img")]),
            0,
        )

    def test_validate_stale_plan_returns_nonzero(self):
        self.assertEqual(main(["plan", "--inputs", str(self.d / "inputs.json")]), 0)
        # Corrupt a block after planning.
        with (self.d / "disk.img").open("r+b") as fh:
            fh.seek(1 * BS)
            fh.write(b"\xAB" * BS)
            fh.flush()
        rc = main(["validate", "--plan", str(self.d / "plan.json")])
        self.assertEqual(rc, 3)

    def test_execute_stale_plan_returns_safety_exit_code(self):
        self.assertEqual(main(["plan", "--inputs", str(self.d / "inputs.json")]), 0)
        with (self.d / "disk.img").open("r+b") as fh:
            fh.seek(1 * BS)
            fh.write(b"\xCD" * BS)
            fh.flush()
        rc = main(["execute", "--plan", str(self.d / "plan.json")])
        self.assertEqual(rc, 2)


if __name__ == "__main__":
    unittest.main()
