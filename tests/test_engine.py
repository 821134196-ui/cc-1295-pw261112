"""End-to-end engine tests on real disk files with fault injection."""

import hashlib
import os
import shutil
import unittest
from pathlib import Path

from _helpers import BS, make_disk, manifest, safety_manifest, write_manifest  # type: ignore
from retire.disk import DiskImage, ShortWriteLayer, ZeroWriteLayer, block_content
from retire.execute import execute_plan, verify_credentials
from retire.model import read_json, read_jsonl, sha256_hex, write_json, write_jsonl
from retire.plan import build_plan, save_plan, validate_plan


class EngineTestBase(unittest.TestCase):
    def setUp(self):
        self.root = Path(__file__).resolve().parent / "_tmp_test_runs" / self._testMethodName
        shutil.rmtree(self.root, ignore_errors=True)
        self.root.mkdir(parents=True)
        self.key = b"unit-test-signing-key-0123456789abcdef"

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def build(self, name: str, man: dict, nb: int, bs: int = BS,
              seed: str = "unit") -> Path:
        d = self.root / name
        make_disk(d, nb, bs=bs, seed=seed)
        write_manifest(d, man)
        return d

    def plan_and_run(self, d: Path, man_path: Path | None = None,
                     layer=None, key=None, artifacts=None):
        plan = build_plan(man_path or (d / "inputs.json"))
        save_plan(plan, d / "plan.json")
        rep = execute_plan(
            plan,
            artifacts_dir=artifacts or d,
            plan_path=d / "plan.json",
            write_layer=layer,
            sign_key=key if key is not None else self.key,
        )
        return plan, rep


class TestPointwiseHappyPath(EngineTestBase):
    def test_releases_only_proven_free_ranges_and_preserves_pins(self):
        d = self.build("scn", safety_manifest(), nb=8)
        plan, rep = self.plan_and_run(d)
        self.assertEqual(rep["status"], "completed", rep.get("abort"))
        self.assertEqual(rep["totals"]["completed"], 2)
        self.assertEqual(rep["totals"]["released_blocks"], 3)

        ver = verify_credentials(
            plan=plan, receipts_path=d / "receipts.jsonl",
            disk_path=d / "disk.img", sign_key=self.key,
        )
        self.assertTrue(ver["ok"], ver)

        with DiskImage(d / "disk.img", BS, read_only=True) as disk:
            zero = hashlib.sha256(bytes(BS)).hexdigest()
            # Released blocks are all-zero.
            for lbn in (1, 6, 7):
                self.assertEqual(disk.block_hash(lbn), zero)
            # Every protected block is byte-identical to plan time.
            for p in plan["protected"]:
                self.assertEqual(disk.block_hash(int(p["lbn"])), p["hash"],
                                 f"protected block {p['lbn']} changed")
        self.assertTrue(rep["preservation"]["all_preserved"])
        self.assertEqual(rep["preservation"]["checked_blocks"], 5)

        # Receipts are sealed and chain-linked.
        recs = read_jsonl(d / "receipts.jsonl")
        self.assertEqual(len(recs), 2)
        self.assertEqual(recs[0]["prev_receipt_hash"],
                         "0" * 64)
        self.assertEqual(recs[1]["prev_receipt_hash"], recs[0]["receipt_hash"])
        for rec in recs:
            self.assertIn("signature", rec)

    def test_tampered_receipt_fails_verification(self):
        d = self.build("scn", safety_manifest(), nb=8)
        plan, rep = self.plan_and_run(d)
        recs = read_jsonl(d / "receipts.jsonl")
        recs[0]["after_hash"] = "0" * 64
        tampered = d / "tampered.jsonl"
        write_jsonl(tampered, recs)
        ver = verify_credentials(
            plan=plan, receipts_path=tampered,
            disk_path=d / "disk.img", sign_key=self.key,
        )
        self.assertFalse(ver["ok"])


class TestShortWrites(EngineTestBase):
    def test_random_short_writes_are_retried_and_verified(self):
        d = self.build("scn", safety_manifest(), nb=8)
        plan = build_plan(d / "inputs.json")
        save_plan(plan, d / "plan.json")
        layer = ShortWriteLayer(max_chunk=7, min_chunk=1, seed=42, randomize=True)
        rep = execute_plan(plan, artifacts_dir=d, plan_path=d / "plan.json",
                           write_layer=layer, sign_key=self.key)
        self.assertEqual(rep["status"], "completed", rep.get("abort"))
        self.assertGreater(rep["totals"]["short_writes"], 20)
        self.assertGreater(rep["totals"]["syscalls"], 3)
        ver = verify_credentials(plan=plan, receipts_path=d / "receipts.jsonl",
                                 disk_path=d / "disk.img", sign_key=self.key)
        self.assertTrue(ver["ok"], ver)
        self.assertTrue(rep["preservation"]["all_preserved"])

    def test_zero_progress_layer_aborts_without_receipts(self):
        d = self.build("scn", safety_manifest(), nb=8)
        plan = build_plan(d / "inputs.json")
        rep = execute_plan(plan, artifacts_dir=d, plan_path=d / "plan.json",
                           write_layer=ZeroWriteLayer(), sign_key=self.key)
        self.assertEqual(rep["status"], "aborted")
        self.assertEqual(rep["abort"]["stage"], "write")
        self.assertEqual(list((d / "receipts").glob("*.json")), [])


class TestPlanInvalidation(EngineTestBase):
    def test_content_change_after_plan_blocks_execution(self):
        d = self.build("scn", safety_manifest(), nb=8)
        plan = build_plan(d / "inputs.json")
        save_plan(plan, d / "plan.json")

        # Mutate a block inside the first planned interval (LBN 1).
        old = plan["disk"]["block_hashes"][1]
        mutated = block_content(1, BS, seed="external-change")
        with DiskImage(d / "disk.img", BS) as disk:
            disk.write_all_at(1 * BS, mutated)
            disk.sync()
            new = disk.block_hash(1)
        self.assertNotEqual(old, new)

        val = validate_plan(plan, inputs_path=d / "inputs.json",
                            disk_path=d / "disk.img")
        self.assertFalse(val["valid"])
        self.assertTrue(any(r.startswith("DISK_CONTENT_CHANGED") for r in val["reasons"]))

        before = sha256_hex((d / "disk.img").read_bytes())
        rep = execute_plan(plan, artifacts_dir=d / "stale",
                           plan_path=d / "plan.json", sign_key=self.key)
        after = sha256_hex((d / "disk.img").read_bytes())
        self.assertEqual(rep["status"], "plan_invalid")
        self.assertEqual(before, after)  # zero writes by the tool

        # Replan picks up the new content and succeeds.
        plan2 = build_plan(d / "inputs.json")
        rep2 = execute_plan(plan2, artifacts_dir=d / "run2",
                            plan_path=d / "plan.json", sign_key=self.key)
        self.assertEqual(rep2["status"], "completed", rep2.get("abort"))
        ver = verify_credentials(plan=plan2, receipts_path=d / "run2" / "receipts.jsonl",
                                 disk_path=d / "disk.img", sign_key=self.key)
        self.assertTrue(ver["ok"], ver)

    def test_new_snapshot_after_plan_refuses_and_preserves(self):
        d = self.build("scn", safety_manifest(), nb=8)
        plan = build_plan(d / "inputs.json")
        save_plan(plan, d / "plan.json")
        baseline_6 = plan["disk"]["block_hashes"][6]
        baseline_7 = plan["disk"]["block_hashes"][7]

        man = read_json(d / "inputs.json")
        man["snapshots"].append({"id": "snap-new", "created_at": "2026-12-01T00:00:00Z",
                                 "pinned": [{"start": 6, "length": 2}]})
        write_json(d / "inputs.json", man)

        val = validate_plan(plan, inputs_path=d / "inputs.json",
                            disk_path=d / "disk.img")
        self.assertFalse(val["valid"])
        self.assertTrue(any("NEW_SNAPSHOT_PIN" in r for r in val["reasons"]))

        rep = execute_plan(plan, artifacts_dir=d / "stale",
                           plan_path=d / "plan.json", sign_key=self.key)
        self.assertEqual(rep["status"], "refused")
        with DiskImage(d / "disk.img", BS, read_only=True) as disk:
            self.assertEqual(disk.block_hash(6), baseline_6)
            self.assertEqual(disk.block_hash(7), baseline_7)

        plan2 = build_plan(d / "inputs.json")
        self.assertEqual([[i["start_lbn"], i["end_lbn"]] for i in plan2["intervals"]],
                         [[1, 2]])
        rep2 = execute_plan(plan2, artifacts_dir=d / "run2",
                            plan_path=d / "plan2.json", sign_key=self.key)
        self.assertEqual(rep2["status"], "completed", rep2.get("abort"))
        with DiskImage(d / "disk.img", BS, read_only=True) as disk:
            self.assertEqual(disk.block_hash(6), baseline_6)
            self.assertEqual(disk.block_hash(7), baseline_7)
            self.assertEqual(disk.block_hash(1),
                             hashlib.sha256(bytes(BS)).hexdigest())


class TestWholeDisk(EngineTestBase):
    def test_whole_disk_certificate_on_fully_free_volume(self):
        m = manifest(
            nb=4,
            files=[
                {"path": "/v/a", "state": "deleted", "deleted_at": "2026-10-01T00:00:00Z",
                 "extents": [{"start": 0, "length": 2}]},
                {"path": "/v/b", "state": "deleted", "deleted_at": "2026-10-02T00:00:00Z",
                 "extents": [{"start": 2, "length": 2}]},
            ],
        )
        d = self.build("decom", m, nb=4)
        plan = build_plan(d / "inputs.json", strategy="whole-disk")
        save_plan(plan, d / "plan-whole.json")
        self.assertTrue(plan["whole_disk"]["admissible"])
        rep = execute_plan(plan, artifacts_dir=d, plan_path=d / "plan-whole.json",
                           sign_key=self.key)
        self.assertEqual(rep["status"], "completed", rep.get("abort"))
        cert = read_json(d / "whole-disk-certificate.json")
        self.assertNotEqual(cert["pre_image"]["whole_file_sha256"],
                            cert["post_image"]["whole_file_sha256"])
        ver = verify_credentials(plan=plan,
                                  certificate_path=d / "whole-disk-certificate.json",
                                  disk_path=d / "disk.img", sign_key=self.key)
        self.assertTrue(ver["ok"], ver)
        with DiskImage(d / "disk.img", BS, read_only=True) as disk:
            self.assertEqual(disk.hash_whole_file(),
                             cert["post_image"]["whole_file_sha256"])

    def test_whole_disk_refused_when_snapshots_exist(self):
        d = self.build("shared", safety_manifest(), nb=8)
        plan = build_plan(d / "inputs.json", strategy="whole-disk")
        save_plan(plan, d / "plan-whole.json")
        self.assertFalse(plan["whole_disk"]["admissible"])
        before = sha256_hex((d / "disk.img").read_bytes())
        rep = execute_plan(plan, artifacts_dir=d, plan_path=d / "plan-whole.json",
                            sign_key=self.key)
        after = sha256_hex((d / "disk.img").read_bytes())
        self.assertEqual(rep["status"], "refused")
        self.assertEqual(before, after)
        self.assertTrue((d / "whole-disk-refusal.json").exists())


if __name__ == "__main__":
    unittest.main()
