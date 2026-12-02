"""End-to-end demonstration of the directory-retirement tool.

Runs six isolated experiments under one output directory:

01 pointwise happy path        — plan -> execute on a REAL disk file -> receipts
02 underlying short writes     — randomized short-write fault layer + naive control
03 block content change        — stale plan rejected, zero writes, replan succeeds
04 snapshot added after plan   — stale plan rejected, new pin preserved, replan
05 whole-disk overwrite         — fully decommissioned volume -> certificate
06 whole-disk refusal          — whole strategy refused while snapshots exist

Every assertion is collected; ``DEMO_REPORT.md`` and ``demo-result.json`` are
written with the full evidence and the pointwise-vs-whole credential comparison.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

from .credentials import verify_receipt_chain
from .disk import DiskImage, ShortWriteLayer, block_content
from .execute import execute_plan, verify_credentials
from .model import (
    compact_stamp,
    read_json,
    sha256_hex,
    utc_now_iso,
    write_json,
)
from .plan import build_plan, save_plan, validate_plan
from .references import analyze_request
from .scenario import (
    MAIN_BLOCK_SIZE,
    MAIN_BLOCKS,
    MAIN_EXPECTED,
    MAIN_EXPECTED_AFTER_NEW_SNAPSHOT,
    NEW_SNAPSHOT,
    build_scenario,
    copy_scenario,
    main_manifest,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def sha256_file(path: str | Path) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _ranges(analysis) -> list[list[int]]:
    return [[iv.start_lbn, iv.end_lbn] for iv in analysis.intervals]


def run_demo(out_root: str | Path | None = None) -> int:
    started = utc_now_iso()
    if out_root is None:
        out = REPO_ROOT / "out" / f"demo-{compact_stamp()}"
    else:
        out = Path(out_root)
    out.mkdir(parents=True, exist_ok=True)

    checks: list[dict[str, Any]] = []
    evidence: dict[str, Any] = {}

    def check(cid: str, name: str, ok: bool, detail: Any = "") -> bool:
        rec = {"id": cid, "name": name, "ok": bool(ok), "detail": detail}
        checks.append(rec)
        tag = "PASS" if ok else "FAIL"
        print(f"  [{tag}] {cid} {name}" + (f" — {detail}" if isinstance(detail, str) and detail else ""))
        return bool(ok)

    # Signing key shared by all credentials in this demo run.
    key_path = out / "signing-key.bin"
    key = os.urandom(32)
    key_path.write_bytes(key)
    os.chmod(key_path, 0o600)

    print(f"== dir-retire demonstration ==\noutput: {out}")

    # ------------------------------------------------------------------
    # 00: pristine template scenario + reference-model self-check
    # ------------------------------------------------------------------
    print("\n[00] Building pristine main scenario (real disk file)...")
    template = out / "00-template"
    tmpl = build_scenario(template, kind="main")
    bs = MAIN_BLOCK_SIZE
    analysis = analyze_request(main_manifest(), MAIN_BLOCKS)
    check(
        "D01",
        "reference analysis reproduces expected eligible intervals",
        _ranges(analysis) == MAIN_EXPECTED["eligible_intervals"],
        {"got": _ranges(analysis), "expected": MAIN_EXPECTED["eligible_intervals"]},
    )
    check(
        "D02",
        "snapshot/live/deadline pin sets match the designed block map",
        analysis.pinned_lbns == MAIN_EXPECTED["pinned_lbns"]
        and [l for l in analysis.pinned_lbns
             if any("snapshot" in r for r in analysis.blocks[l].pin_reasons)]
        == MAIN_EXPECTED["snapshot_pinned_lbns"],
        {"pinned": analysis.pinned_lbns},
    )
    check(
        "D03",
        "disk image is a real regular file with the declared size",
        template.joinpath("disk.img").is_file()
        and template.joinpath("disk.img").stat().st_size == MAIN_BLOCKS * bs,
        {"size_bytes": template.joinpath("disk.img").stat().st_size,
         "sha256": sha256_file(template / "disk.img")},
    )
    evidence["template"] = {
        "dir": str(template),
        "disk_sha256": sha256_file(template / "disk.img"),
        "block_map": tmpl["layout"] and read_json(template / "layout.json")["block_map"],
    }

    def fresh_copy(name: str) -> Path:
        dst = out / name
        copy_scenario(template, dst)
        return dst

    # ------------------------------------------------------------------
    # 01: happy-path pointwise execution with signed receipts
    # ------------------------------------------------------------------
    print("\n[01] Pointwise happy path (real writes, per-interval receipts)...")
    e0 = fresh_copy("01-pointwise")
    plan0 = build_plan(e0 / "inputs.json", strategy="pointwise")
    save_plan(plan0, e0 / "plan.json")
    disk_before_e0 = sha256_file(e0 / "disk.img")
    rep0 = execute_plan(
        plan0, artifacts_dir=e0, plan_path=e0 / "plan.json", sign_key=key
    )
    disk_after_e0 = sha256_file(e0 / "disk.img")
    ver0 = verify_credentials(
        plan=plan0,
        receipts_path=e0 / "receipts.jsonl",
        disk_path=e0 / "disk.img",
        sign_key=key,
    )
    check("E0-1", "pointwise execution completed all 4 intervals",
          rep0["status"] == "completed" and rep0["totals"]["completed"] == 4,
          rep0["status"])
    check("E0-2", "exactly 11 blocks / 45056 bytes released",
          rep0["totals"]["released_blocks"] == 11
          and rep0["totals"]["released_bytes"] == 11 * bs, rep0["totals"])
    check("E0-3", "independent credential verification passes", ver0["ok"],
          {"failed_checks": [c for c in ver0["checks"] if c.get("ok") is False]})
    check("E0-4", "all 13 protected blocks preserved byte-for-byte",
          rep0["preservation"]["all_preserved"]
          and rep0["preservation"]["checked_blocks"] == 13,
          {"checked": rep0["preservation"]["checked_blocks"]})
    check("E0-5", "receipt chain + HMAC signatures seal-verified",
          all(r["seal_ok"] and r["chain_ok"] for r in
              verify_receipt_chain(read_jsonl_safe(e0 / "receipts.jsonl"), key=key)))
    check("E0-6", "disk file content changed (wiped) while protected ranges held",
          disk_before_e0 != disk_after_e0,
          {"before": disk_before_e0[:24], "after": disk_after_e0[:24]})
    evidence["e0_pointwise"] = {
        "dir": str(e0), "plan_id": plan0["plan_id"],
        "disk_before_sha256": disk_before_e0, "disk_after_sha256": disk_after_e0,
        "totals": rep0["totals"], "verification_ok": ver0["ok"],
        "receipt_chain_tip": rep0["receipt_chain_tip"],
    }

    # CLI smoke test: the exact command a user/verifier would run.
    cli_proc = subprocess.run(
        [sys.executable, "-m", "retire", "verify",
         "--plan", str(e0 / "plan.json"),
         "--receipts", str(e0 / "receipts.jsonl"),
         "--disk", str(e0 / "disk.img"),
         "--sign-key", str(key_path)],
        cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=120,
    )
    try:
        cli_json = json.loads(cli_proc.stdout)
        cli_ok = cli_proc.returncode == 0 and cli_json.get("ok") is True
    except Exception:  # noqa: BLE001
        cli_ok = False
        cli_json = {"stdout": cli_proc.stdout[-2000:], "stderr": cli_proc.stderr[-2000:]}
    check("E0-7", "CLI `python3 -m retire verify` exits 0 and reports ok",
          cli_ok, {"returncode": cli_proc.returncode})
    evidence["e0_cli_verify"] = {"returncode": cli_proc.returncode,
                                 "report_ok": cli_json.get("ok") if isinstance(cli_json, dict) else None}

    # ------------------------------------------------------------------
    # 02: underlying short writes (fault injection) + naive control
    # ------------------------------------------------------------------
    print("\n[02] Short-write fault injection...")
    e1 = fresh_copy("02-short-write")
    plan1 = build_plan(e1 / "inputs.json", strategy="pointwise")
    save_plan(plan1, e1 / "plan.json")
    layer1 = ShortWriteLayer(max_chunk=128, min_chunk=1, seed=20261203, randomize=True)
    rep1 = execute_plan(
        plan1, artifacts_dir=e1, plan_path=e1 / "plan.json",
        write_layer=layer1, sign_key=key,
    )
    ver1 = verify_credentials(
        plan=plan1, receipts_path=e1 / "receipts.jsonl",
        disk_path=e1 / "disk.img", sign_key=key,
    )
    check("E1-1", "engine survives randomized short writes and completes",
          rep1["status"] == "completed" and ver1["ok"],
          {"status": rep1["status"], "verify_ok": ver1["ok"]})
    check("E1-2", "short-write layer actually fired (many short syscall returns)",
          rep1["totals"]["short_writes"] > 50 and rep1["totals"]["syscalls"] > 11,
          rep1["totals"])
    check("E1-3", "read-back + preservation still hold under short writes",
          rep1["preservation"]["all_preserved"],
          {"preserved": rep1["preservation"]["checked_blocks"]})

    # Hard-fault path: a zero-progress layer must produce a failed/aborted run
    # and never a false success.
    e1b = fresh_copy("02b-zero-writer")
    plan1b = build_plan(e1b / "inputs.json")
    save_plan(plan1b, e1b / "plan.json")
    from .disk import ZeroWriteLayer

    rep1b = execute_plan(
        plan1b, artifacts_dir=e1b, plan_path=e1b / "plan.json",
        write_layer=ZeroWriteLayer(), sign_key=key,
    )
    receipt_files = list((e1b / "receipts").glob("*.json")) if (e1b / "receipts").exists() else []
    check("E1-4", "zero-progress underlying layer aborts loudly (no receipt issued)",
          rep1b["status"] == "aborted"
          and rep1b.get("abort", {}).get("stage") == "write"
          and receipt_files == [],
          {"status": rep1b["status"], "abort": rep1b.get("abort"),
           "receipt_files": len(receipt_files)})
    evidence["e1b_zero_writer"] = {"status": rep1b["status"], "abort": rep1b.get("abort")}

    # Negative control: a NAIVE single pwrite against the same short layer.
    # Then prove that the resulting partial (short) modification invalidates
    # the original plan, execution is refused, and a replan recovers safely.
    nc = out / "02-naive-control"
    copy_scenario(template, nc)
    plan_nc = build_plan(nc / "inputs.json", strategy="pointwise")
    save_plan(plan_nc, nc / "plan-before.json")
    with DiskImage(nc / "disk.img", bs) as d:
        naive_layer = ShortWriteLayer(max_chunk=128, seed=7, randomize=False)
        payload = bytes(bs) * 2  # full I0 length
        written = naive_layer.pwrite(d.fd, payload, 5 * bs)  # one call only
        d.sync()
        back = d.read_at(5 * bs, len(payload))
        residual_nonzero = sum(1 for b in back if b != 0)
    naive = {
        "interval": "I00 [5,7)",
        "requested_bytes": len(payload),
        "one_shot_pwrite_returned": written,
        "residual_nonzero_bytes_after_naive_write": residual_nonzero,
        "readback_would_detect": residual_nonzero > 1000,
        "lesson": "a single write() is unsafe under short writes; the engine "
                  "loops to completion and verifies every byte",
    }
    write_json(nc / "naive-control.json", naive)
    check("E1-5", "naive one-shot write leaves most bytes unwritten (detected by read-back)",
          naive["readback_would_detect"], naive)

    val_nc = validate_plan(plan_nc, inputs_path=nc / "inputs.json",
                           disk_path=nc / "disk.img")
    write_json(nc / "invalidation-after-partial-short-write.json", val_nc)
    nc_disk_check = next(c for c in val_nc["checks"] if c["name"] == "disk_content")
    check("E1-6", "partial short write changes block content -> original plan invalidated",
          (not val_nc["valid"])
          and any(r.startswith("DISK_CONTENT_CHANGED") for r in val_nc["reasons"])
          and 5 in nc_disk_check.get("changed_lbns", []),
          {"reasons": val_nc["reasons"],
           "changed_lbns": nc_disk_check.get("changed_lbns")})
    rep_nc_bad = execute_plan(
        plan_nc, artifacts_dir=nc / "stale-run", plan_path=nc / "plan-before.json",
        sign_key=key,
    )
    check("E1-7", "execution after partial short write is refused (no compounding writes)",
          rep_nc_bad["status"] == "plan_invalid", rep_nc_bad["status"])
    plan_nc2 = build_plan(nc / "inputs.json", strategy="pointwise")
    save_plan(plan_nc2, nc / "plan-after-replan.json")
    rep_nc2 = execute_plan(
        plan_nc2, artifacts_dir=nc / "run-replan",
        plan_path=nc / "plan-after-replan.json", sign_key=key,
    )
    ver_nc2 = verify_credentials(
        plan=plan_nc2, receipts_path=nc / "run-replan" / "receipts.jsonl",
        disk_path=nc / "disk.img", sign_key=key,
    )
    check("E1-8", "replan after partial-write damage completes and verifies",
          rep_nc2["status"] == "completed" and ver_nc2["ok"],
          {"status": rep_nc2["status"], "verify_ok": ver_nc2["ok"]})
    naive["invalidation_reasons"] = val_nc["reasons"]
    naive["refused_status"] = rep_nc_bad["status"]
    naive["replan_status"] = rep_nc2["status"]
    evidence["e1_short_write"] = {"totals": rep1["totals"], "naive_control": naive}

    # ------------------------------------------------------------------
    # 03: block content mutation after planning -> plan invalidation
    # ------------------------------------------------------------------
    print("\n[03] Block content change invalidates the plan...")
    e2 = fresh_copy("03-content-change")
    plan2_pre = build_plan(e2 / "inputs.json", strategy="pointwise")
    save_plan(plan2_pre, e2 / "plan-before.json")
    mut_lbn = 10
    old_hash = plan2_pre["disk"]["block_hashes"][mut_lbn]
    mutated = block_content(mut_lbn, bs, seed="EXTERNAL-MUTATION-0xDEAD")
    with DiskImage(e2 / "disk.img", bs) as d:
        d.write_all_at(mut_lbn * bs, mutated)
        d.sync()
        new_hash = d.block_hash(mut_lbn)
    mutation = {"lbn": mut_lbn, "old_hash": old_hash, "new_hash": new_hash}
    write_json(e2 / "mutation.json", mutation)
    check("E2-1", "external block mutation changes its hash", old_hash != new_hash, mutation)

    val2 = validate_plan(plan2_pre, inputs_path=e2 / "inputs.json",
                          disk_path=e2 / "disk.img")
    write_json(e2 / "invalidation.json", val2)
    disk_check2 = next(c for c in val2["checks"] if c["name"] == "disk_content")
    check("E2-2", "validation flags DISK_CONTENT_CHANGED with the mutated LBN",
          (not val2["valid"])
          and any(r.startswith("DISK_CONTENT_CHANGED") for r in val2["reasons"])
          and mut_lbn in disk_check2.get("changed_lbns", []),
          {"reasons": val2["reasons"], "changed_lbns": disk_check2.get("changed_lbns")})

    whole_before = sha256_file(e2 / "disk.img")
    rep2_bad = execute_plan(
        plan2_pre, artifacts_dir=e2 / "stale-run", plan_path=e2 / "plan-before.json",
        sign_key=key,
    )
    whole_after = sha256_file(e2 / "disk.img")
    with DiskImage(e2 / "disk.img", bs, read_only=True) as d:
        block_after_attempt = d.block_hash(mut_lbn)
    check("E2-3", "stale plan execution is refused before any write",
          rep2_bad["status"] == "plan_invalid", rep2_bad["status"])
    check("E2-4", "refused attempt wrote zero bytes (mutated content intact)",
          whole_before == whole_after and block_after_attempt == new_hash,
          {"whole_unchanged": whole_before == whole_after})

    # Replan against the new state and execute.
    plan2 = build_plan(e2 / "inputs.json", strategy="pointwise")
    save_plan(plan2, e2 / "plan-after-replan.json")
    check("E2-5", "replan keeps the same release intervals (refs unchanged)",
          [iv["interval_id"] and [iv["start_lbn"], iv["end_lbn"]]
           for iv in plan2["intervals"]]
          == [[5, 7], [9, 12], [13, 14], [19, 24]])
    rep2 = execute_plan(
        plan2, artifacts_dir=e2 / "run-replan",
        plan_path=e2 / "plan-after-replan.json", sign_key=key,
    )
    ver2 = verify_credentials(
        plan=plan2, receipts_path=e2 / "run-replan" / "receipts.jsonl",
        disk_path=e2 / "disk.img", sign_key=key,
    )
    check("E2-6", "replanned execution verifies and wipes the mutated interval",
          rep2["status"] == "completed" and ver2["ok"],
          {"status": rep2["status"], "verify_ok": ver2["ok"]})
    evidence["e2_content_change"] = {
        "mutation": mutation, "validation_reasons": val2["reasons"],
        "refused_status": rep2_bad["status"],
        "zero_write_proof": {"whole_before": whole_before, "whole_after": whole_after},
        "replan_status": rep2["status"], "replan_verify_ok": ver2["ok"],
    }

    # ------------------------------------------------------------------
    # 04: a NEW snapshot appears after the plan -> plan invalidation + safety
    # ------------------------------------------------------------------
    print("\n[04] New snapshot added after planning...")
    e3 = fresh_copy("04-snapshot-add")
    plan3_pre = build_plan(e3 / "inputs.json", strategy="pointwise")
    save_plan(plan3_pre, e3 / "plan-before.json")
    baseline_22 = plan3_pre["disk"]["block_hashes"][22]
    baseline_23 = plan3_pre["disk"]["block_hashes"][23]

    man3 = read_json(e3 / "inputs.json")
    man3["snapshots"].append(NEW_SNAPSHOT)
    write_json(e3 / "inputs.json", man3)

    val3 = validate_plan(plan3_pre, inputs_path=e3 / "inputs.json",
                          disk_path=e3 / "disk.img")
    write_json(e3 / "invalidation.json", val3)
    ref_check3 = next(c for c in val3["checks"] if c["name"] == "reference_safety")
    violated_lbns = sorted({v["lbn"] for v in ref_check3.get("violations", [])})
    check("E3-1", "validation detects inputs change and NEW_SNAPSHOT_PIN overlap",
          (not val3["valid"])
          and any("INPUTS_CHANGED" in r for r in val3["reasons"])
          and any("NEW_SNAPSHOT_PIN" in r for r in val3["reasons"])
          and 22 in violated_lbns and 23 in violated_lbns,
          {"reasons": val3["reasons"], "violated_lbns": violated_lbns})

    rep3_bad = execute_plan(
        plan3_pre, artifacts_dir=e3 / "stale-run", plan_path=e3 / "plan-before.json",
        sign_key=key,
    )
    with DiskImage(e3 / "disk.img", bs, read_only=True) as d:
        after_22 = d.block_hash(22)
        after_23 = d.block_hash(23)
    check("E3-2", "execution refuses the stale plan (status=refused)",
          rep3_bad["status"] == "refused", rep3_bad["status"])
    check("E3-3", "newly pinned blocks 22/23 remain byte-identical after refusal",
          after_22 == baseline_22 and after_23 == baseline_23,
          {"lbn22_unchanged": after_22 == baseline_22,
           "lbn23_unchanged": after_23 == baseline_23})

    plan3 = build_plan(e3 / "inputs.json", strategy="pointwise")
    save_plan(plan3, e3 / "plan-after-replan.json")
    new_ranges = [[iv["start_lbn"], iv["end_lbn"]] for iv in plan3["intervals"]]
    check("E3-4", "replan splits/shrinks intervals around the new snapshot pins",
          new_ranges == MAIN_EXPECTED_AFTER_NEW_SNAPSHOT["eligible_intervals"],
          {"got": new_ranges,
           "expected": MAIN_EXPECTED_AFTER_NEW_SNAPSHOT["eligible_intervals"]})
    protected_lbns = {p["lbn"]: p for p in plan3["protected"]}
    check("E3-5", "new snapshot blocks 22/23 are registered protected with original hashes",
          22 in protected_lbns and 23 in protected_lbns
          and protected_lbns[22]["hash"] == baseline_22
          and protected_lbns[23]["hash"] == baseline_23
          and any("snap-new" in r for r in protected_lbns[22]["pin_reasons"]),
          {"pinned_22_reasons": protected_lbns.get(22, {}).get("pin_reasons")})

    rep3 = execute_plan(
        plan3, artifacts_dir=e3 / "run-replan",
        plan_path=e3 / "plan-after-replan.json", sign_key=key,
    )
    ver3 = verify_credentials(
        plan=plan3, receipts_path=e3 / "run-replan" / "receipts.jsonl",
        disk_path=e3 / "disk.img", sign_key=key,
    )
    with DiskImage(e3 / "disk.img", bs, read_only=True) as d:
        final_22 = d.block_hash(22)
        final_23 = d.block_hash(23)
    check("E3-6", "replan execution completes and verifies",
          rep3["status"] == "completed" and ver3["ok"],
          {"status": rep3["status"], "verify_ok": ver3["ok"]})
    check("E3-7", "ALL snapshot blocks (old snap-base/weekly + new snap-new) preserved",
          rep3["preservation"]["all_preserved"]
          and final_22 == baseline_22 and final_23 == baseline_23
          and rep3["preservation"]["checked_blocks"] == 15,
          {"protected_checked": rep3["preservation"]["checked_blocks"]})
    evidence["e3_snapshot_add"] = {
        "validation_reasons": val3["reasons"],
        "violated_lbns": violated_lbns,
        "refused_status": rep3_bad["status"],
        "replan_ranges": new_ranges,
        "replan_status": rep3["status"],
        "replan_verify_ok": ver3["ok"],
        "new_snapshot_blocks_preserved": {
            22: final_22 == baseline_22, 23: final_23 == baseline_23},
    }

    # ------------------------------------------------------------------
    # 05: whole-disk overwrite credential on a fully decommissioned volume
    # ------------------------------------------------------------------
    print("\n[05] Whole-disk overwrite certificate (decommission scenario)...")
    e4 = out / "05-whole-decommission"
    build_scenario(e4, kind="decom")
    plan4 = build_plan(e4 / "inputs.json", strategy="whole-disk")
    save_plan(plan4, e4 / "plan-whole.json")
    check("E4-1", "whole-disk plan admissible: zero pinned blocks",
          plan4["whole_disk"]["admissible"] is True
          and plan4["intervals"][0]["start_lbn"] == 0
          and plan4["intervals"][0]["end_lbn"] == 8,
          plan4["whole_disk"])
    rep4 = execute_plan(
        plan4, artifacts_dir=e4, plan_path=e4 / "plan-whole.json", sign_key=key
    )
    cert_path = e4 / "whole-disk-certificate.json"
    cert4 = read_json(cert_path)
    ver4 = verify_credentials(
        plan=plan4, certificate_path=cert_path,
        disk_path=e4 / "disk.img", sign_key=key,
    )
    current_whole = sha256_file(e4 / "disk.img")
    check("E4-2", "whole-disk overwrite completed with full read-back",
          rep4["status"] == "completed" and ver4["ok"],
          {"status": rep4["status"], "verify_ok": ver4["ok"]})
    check("E4-3", "certificate binds distinct pre/post whole-disk hashes",
          cert4["pre_image"]["whole_file_sha256"] != cert4["post_image"]["whole_file_sha256"]
          and cert4["post_image"]["whole_file_sha256"] == current_whole
          and cert4["post_image"]["whole_file_sha256"] == rep4["certificate"]["post_sha256"],
          {"pre": cert4["pre_image"]["whole_file_sha256"][:20],
           "post": cert4["post_image"]["whole_file_sha256"][:20]})
    check("E4-4", "certificate self-hash + HMAC verify",
          all(c["ok"] for c in ver4["checks"] if c["name"] == "whole_disk_certificate"))
    evidence["e4_whole"] = {
        "dir": str(e4), "certificate": str(cert_path),
        "cert_id": cert4["certificate_id"],
        "pre_sha256": cert4["pre_image"]["whole_file_sha256"],
        "post_sha256": cert4["post_image"]["whole_file_sha256"],
        "write_stats": cert4["write"],
        "verification_ok": ver4["ok"],
    }

    # ------------------------------------------------------------------
    # 06: whole-disk strategy must be REFUSED on the snapshot-bearing disk
    # ------------------------------------------------------------------
    print("\n[06] Whole-disk safety interlock on the shared snapshot disk...")
    e5 = fresh_copy("06-whole-refusal-main")
    plan5 = build_plan(e5 / "inputs.json", strategy="whole-disk")
    save_plan(plan5, e5 / "plan-whole.json")
    check("E5-1", "whole-disk plan marked inadmissible for snapshot disk",
          plan5["whole_disk"]["admissible"] is False
          and plan5["whole_disk"]["pinned_block_count"] == 13,
          plan5["whole_disk"])
    disk_before_e5 = sha256_file(e5 / "disk.img")
    rep5 = execute_plan(
        plan5, artifacts_dir=e5, plan_path=e5 / "plan-whole.json", sign_key=key
    )
    disk_after_e5 = sha256_file(e5 / "disk.img")
    refusal = read_json(e5 / "whole-disk-refusal.json")
    check("E5-2", "engine refuses whole-disk overwrite (status=refused)",
          rep5["status"] == "refused" and refusal["status"] == "refused",
          rep5["status"])
    check("E5-3", "refusal performed zero writes to the disk file",
          disk_before_e5 == disk_after_e5,
          {"disk_sha_unchanged": disk_before_e5 == disk_after_e5})
    evidence["e5_whole_refusal"] = {
        "status": rep5["status"],
        "reasons": rep5["validation"]["reasons"],
        "disk_sha256_before": disk_before_e5,
        "disk_sha256_after": disk_after_e5,
    }

    # ------------------------------------------------------------------
    # Aggregate result + reports
    # ------------------------------------------------------------------
    all_passed = all(c["ok"] for c in checks)
    result = {
        "schema": "dir-retire/demo-result/v1",
        "generated_at": utc_now_iso(),
        "started_at": started,
        "out_dir": str(out),
        "all_checks_passed": all_passed,
        "passed": sum(1 for c in checks if c["ok"]),
        "total": len(checks),
        "checks": checks,
        "evidence": evidence,
    }
    write_json(out / "demo-result.json", result)
    (out / "DEMO_REPORT.md").write_text(
        render_demo_report(result, evidence), encoding="utf-8"
    )
    (out / "evidence").mkdir(parents=True, exist_ok=True)
    write_credential_comparison(out, evidence)

    print(f"\n== result: {result['passed']}/{result['total']} checks passed; "
          f"all_passed={all_passed} ==")
    print(f"report: {out / 'DEMO_REPORT.md'}")
    print(f"json  : {out / 'demo-result.json'}")
    return 0 if all_passed else 1


def read_jsonl_safe(path: Path) -> list[dict[str, Any]]:
    from .model import read_jsonl

    return read_jsonl(path)


def write_credential_comparison(out: Path, ev: dict[str, Any]) -> None:
    e0 = ev["e0_pointwise"]
    e4 = ev["e4_whole"]
    e1 = ev["e1_short_write"]
    md = f"""# 验证凭据对比 / Verification credentials: pointwise vs whole-disk

## 逐区间处理 Pointwise interval-by-interval（场景 01，主共享磁盘）

- 凭据形态：每个可释放区间一张密封收据 `receipts/I00.json … I03.json`，
  并按 `prev_receipt_hash` 串成哈希链（`receipts.jsonl`），本演示用
  `signing-key.bin` 做 HMAC-SHA256 签名。
- 每张收据绑定：区间 LBN/字节范围、计划期 `before_hash` 与逐块哈希、
  写后 `after_hash` 与逐块哈希、写入系统调用数/短写次数/fsync/读回结果、
  当时的引用依据。
- 本次运行：{e0['totals']['completed']} 张收据，释放
  {e0['totals']['released_blocks']} 块 / {e0['totals']['released_bytes']} 字节，
  短写重试统计 `{e0['totals']}`；链尖 `{e0['receipt_chain_tip'][:24]}…`。
- 独立验证：`python3 -m retire verify --plan 01-pointwise/plan.json \
  --receipts 01-pointwise/receipts.jsonl --disk 01-pointwise/disk.img \
  --sign-key signing-key.bin` → `ok: true`（CLI 子进程退出码 0）。
- 同时给出**保留凭据**：`execution-report.json` 的
  `preservation.checks` 对全部 13 个受保护块逐一比对计划期哈希，
  `all_preserved=true`——即快照仍用到的区间字节未变。
- 短写实验（场景 02）在随机短写层下产生
  `short_writes={e1['totals']['short_writes']}` 次短返回，引擎重试后
  全部读回通过；朴素单次 `write()` 对照只写入
  `{e1['naive_control']['one_shot_pwrite_returned']}` /
  {e1['naive_control']['requested_bytes']} 字节，残留非零字节
  {e1['naive_control']['residual_nonzero_bytes_after_naive_write']}，
  证明“重试 + 读回凭据”不可省略。

**能证明**：哪几个精确区间被覆写、每个区间写前内容指纹与写后全零、
短写被完整重试、链与签名防篡改、所有引用保护区间原样保留。
**不能单独证明**：整盘每一个字节都被覆写（它按设计跳过受保护区间；
但“已释放区间全擦 + 受保护区间全保留”的并集覆盖了全部块的去向）。

## 整盘覆盖 Whole-disk overwrite（场景 05，完全退役卷）

- 凭据形态：单张 `whole-disk-certificate.json`（`cert_hash` 自哈希 +
  HMAC 签名），覆盖 `[0, disk_size)` 整个真实磁盘文件。
- 证书绑定：覆写前整盘 SHA-256 与 Merkle 根、覆写后整盘 SHA-256 与
  逐块哈希、填充字节、写入统计、fsync、全文件读回验证。
- 本次运行：证书 `{e4['cert_id']}`；
  pre `{e4['pre_sha256'][:32]}…`；
  post `{e4['post_sha256'][:32]}…`；
  写入统计 `{e4['write_stats']}`；独立验证 `ok={e4['verification_ok']}`。
- 验证命令：`python3 -m retire verify --plan 05-whole-decommission/plan-whole.json \
  --certificate 05-whole-decommission/whole-disk-certificate.json \
  --disk 05-whole-decommission/disk.img --sign-key signing-key.bin`。

**能证明**：一条紧凑的全局凭据——整个磁盘映像在操作前后的指纹，
且读回确认全部为填充模式；适合整机/整卷退役的合规留痕。
**不能证明**：哪些具体区间曾持有何种数据（只有聚合前哈希）；
并且它会摧毁快照/活文件数据——因此工具在仍有 13 个受保护块的主磁盘上
**拒绝**整盘覆盖（场景 06，`whole-disk-refusal.json`，磁盘哈希前后不变）。

## 横向对比

| 维度 | 整盘覆盖 Whole-disk | 逐区间 Pointwise |
|---|---|---|
| 作用范围 | 整个磁盘文件，无差别 | 仅引用分析证明可释放的区间 |
| 凭据粒度 | 1 张全局证书（前/后整盘哈希） | 每区间 1 张收据 + 哈希链 + 保留清单 |
| 快照/共享块安全 | 要求零引用，否则引擎拒绝 | 天然保留所有 pinned 区间并逐块出证 |
| 短写韧性 | 重试循环 + 全文件读回才发证 | 每区间重试 + 区间读回 + 逐收据 |
| 计划失效检测 | 同一套指纹/引用校验 | 同一套指纹/引用校验，且写前二次核对 |
| 可独立验证性 | 重算整盘哈希即可 | 逐收据重算 + 链/签名 + 保护块比对 |
| 适用场景 | 整卷报废/退役、无活动快照 | 目录级在线退役、共享块与快照并存 |
"""
    (out / "evidence" / "credential-comparison.md").write_text(md, encoding="utf-8")


def render_demo_report(result: dict[str, Any], ev: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append("# 目录退役工具 — 端到端验证报告 / Directory Retirement Demo Report")
    lines.append("")
    lines.append(f"- 生成时间 Generated: `{result['generated_at']}`")
    lines.append(f"- 输出目录 Output: `{result['out_dir']}`")
    lines.append(
        f"- 总检查 Result: **{result['passed']}/{result['total']} passed**, "
        f"all_checks_passed=**{result['all_checks_passed']}**"
    )
    lines.append("")
    lines.append("## 1. 场景与引用模型 / Scenario block map")
    lines.append("")
    lines.append("真实磁盘文件 `00-template/disk.img`：24 × 4096 B = 98304 B。"
                 "块归属（来自 inputs.json 的文件 extent、shared_blocks 共享表、"
                 "snapshots 钉住区间的并集）：")
    lines.append("")
    lines.append("| LBN | 实际引用 Actual references |")
    lines.append("|---|---|")
    for lbn, tag in ev["template"]["block_map"].items():
        safe_tag = str(tag).replace("|", "\\|")
        lines.append(f"| {lbn} | {safe_tag} |")
    lines.append("")
    lines.append("判定结果：可释放区间 `[5,7) [9,12) [13,14) [19,24)`"
                 "（11 块）；受保护 13 块——活文件 0-4/8/12，"
                 "期限未成熟的删除文件块 7，快照钉住 14-18（12 还被共享表中"
                 "的活文件 data.db 引用）。")
    lines.append("")
    lines.append("## 2. 检查结果 / Checks")
    lines.append("")
    lines.append("| ID | 检查 Check | 结果 | 证据 Detail |")
    lines.append("|---|---|---|---|")
    for c in result["checks"]:
        detail = c["detail"]
        if not isinstance(detail, str):
            detail = json.dumps(detail, ensure_ascii=False, sort_keys=True)
        detail = detail.replace("|", "\\|").replace("\n", " ")
        if len(detail) > 220:
            detail = detail[:220] + "…"
        lines.append(f"| {c['id']} | {c['name']} | "
                     f"{'✅ PASS' if c['ok'] else '❌ FAIL'} | `{detail}` |")
    lines.append("")
    lines.append("## 3. 三类计划失效实验 / Plan invalidation")
    lines.append("")
    lines.append("1. **底层短写（E1）**：`ShortWriteLayer` 把每次 pwrite 截断到 "
                 "1–128 字节随机上限，引擎的 `write_all_at` 循环重试并统计短写；"
                 "全部区间写后读回一致，保护块哈希不变。零进度写层在写阶段"
                 "中止且不发收据（E1-4）；朴素单次写对照留下大量"
                 "未写字节（E1-5）；进一步把这次“部分短写”视为崩溃/非重试写者"
                 "造成的盘上变更，原计划校验立即报 `DISK_CONTENT_CHANGED` 并定位 "
                 "LBN 5（E1-6），执行拒绝追加写入（E1-7），重计划后完成擦除与"
                 "验证（E1-8）——短写既由重试循环吸收，其造成的部分落盘也会"
                 "使旧计划失效并可安全恢复。")
    lines.append("2. **块内容变更（E2）**：计划生成后改写 LBN 10；"
                 "`validate_plan` 报告 `DISK_CONTENT_CHANGED` 并定位 LBN；"
                 "执行在任何写之前以 `plan_invalid` 中止，磁盘哈希尝试前后一致；"
                 "重新生成计划后执行+验证通过。")
    lines.append("3. **快照新增（E3）**：计划后加入 `snap-new` 钉住 [22,24)；"
                 "校验同时报 `INPUTS_CHANGED` 与 `NEW_SNAPSHOT_PIN`（冲突 LBN 22/23）；"
                 "执行以 `refused` 中止且 22/23 字节不变；重计划把末区间收缩为 "
                 "`[19,22)`，新快照块登记为受保护并在执行后逐块比对一致。")
    lines.append("")
    lines.append("## 4. 两种策略的验证凭据 / Credentials")
    lines.append("")
    lines.append("详见 [`evidence/credential-comparison.md`](evidence/credential-comparison.md)。"
                 "核心区别：逐区间给出每区间前后哈希收据+哈希链+HMAC 与"
                 "保护块保留清单（细粒度、可选择性保留）；整盘覆盖给出单张"
                 "前后整盘哈希证书（全局、强聚合，但要求零引用，否则工具拒绝）。")
    lines.append("")
    lines.append("## 5. 复现 / Reproduce")
    lines.append("")
    lines.append("```bash")
    lines.append("# 一键演示（生成全部产物与本报告）")
    lines.append("python3 run_demo.sh")
    lines.append("")
    lines.append("# 或分步使用")
    lines.append("python3 -m retire scenario --dir /tmp/scn --kind main")
    lines.append("python3 -m retire plan --inputs /tmp/scn/inputs.json")
    lines.append("python3 -m retire execute --plan /tmp/scn/plan.json --sign-key key.bin")
    lines.append("python3 -m retire verify --plan /tmp/scn/plan.json "
                 "--receipts /tmp/scn/receipts.jsonl --disk /tmp/scn/disk.img")
    lines.append("")
    lines.append("# 自动化测试")
    lines.append("python3 -m unittest discover -s tests -v")
    lines.append("```")
    lines.append("")
    lines.append("## 6. 产物索引 / Artifacts")
    lines.append("")
    for rel, desc in [
        ("00-template/", "原始主场景（inputs.json + 真实 disk.img + layout.json）"),
        ("01-pointwise/", "标准逐区间执行：plan.json/plan.md、receipts/、receipts.jsonl、execution-report.json"),
        ("02-short-write/", "随机短写故障注入下的逐区间执行与收据"),
        ("02-naive-control/", "朴素单次写短写对照 + 部分短写后计划失效/拒绝/重计划恢复"),
        ("02b-zero-writer/", "零进度写层的失败中止记录"),
        ("03-content-change/", "内容变更失效：invalidation.json、stale-run/、plan-after-replan.json、run-replan/"),
        ("04-snapshot-add/", "快照新增失效：invalidation.json、stale-run/、plan-after-replan.json、run-replan/"),
        ("05-whole-decommission/", "整盘覆盖：plan-whole.json、whole-disk-certificate.json"),
        ("06-whole-refusal-main/", "主磁盘整盘覆盖拒绝：whole-disk-refusal.json"),
        ("evidence/credential-comparison.md", "两种凭据的横向对比与实测哈希"),
        ("demo-result.json", "全部检查的结构化结果"),
        ("signing-key.bin", "本运行 HMAC 签名密钥（演示用，权限 600）"),
    ]:
        lines.append(f"- `{rel}` — {desc}")
    lines.append("")
    return "\n".join(lines) + "\n"
