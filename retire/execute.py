"""Execution engines and independent credential verification.

Safety sequence for every interval (pointwise strategy):

1. Re-validate the whole plan against the *current* manifest and disk; stale
   plans (changed inputs, drifted content, new snapshots) abort with zero
   writes.
2. Immediately before each write, re-run reference analysis and re-check the
   interval's blocks against the current reference map (last-line guard).
3. Re-read the interval and bind to the plan's recorded ``before_hash``.
4. Write through the short-write-retrying :class:`DiskImage` loop, fsync,
   then read back and verify every byte equals the wipe pattern.
5. Emit a sealed, chain-linked receipt.

After all intervals, every plan-protected block is re-hashed and compared to
its plan-time fingerprint, producing the preservation evidence that proves
snapshot-used intervals were never touched.

Whole-disk strategy instead emits one certificate covering the entire file;
it is refused unless reference analysis proves zero pinned blocks.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .credentials import seal, verify_receipt_chain, verify_seal
from .disk import DiskImage, WriteStats
from .model import (
    GENESIS_HASH,
    SCHEMA_CERTIFICATE,
    SCHEMA_REPORT,
    SCHEMA_RECEIPT,
    SCHEMA_VERIFICATION,
    load_manifest_raw,
    read_json,
    read_jsonl,
    sha256_hex,
    utc_now_iso,
    write_json,
    write_jsonl,
)
from .plan import validate_plan
from .references import analyze_request


def _resolve_disk(plan: dict[str, Any], disk_path: str | Path | None) -> Path:
    return Path(disk_path) if disk_path else Path(plan["disk"]["path"])


def _write_report(artifacts_dir: Path, report: dict[str, Any]) -> Path:
    return write_json(artifacts_dir / "execution-report.json", report)


def execute_plan(
    plan: dict[str, Any],
    *,
    artifacts_dir: str | Path,
    plan_path: str | Path | None = None,
    inputs_path: str | Path | None = None,
    disk_path: str | Path | None = None,
    write_layer: Any = None,
    sign_key: bytes | None = None,
) -> dict[str, Any]:
    artifacts = Path(artifacts_dir)
    artifacts.mkdir(parents=True, exist_ok=True)
    if plan.get("strategy") == "whole-disk":
        return _execute_whole(
            plan,
            artifacts=artifacts,
            plan_path=plan_path,
            inputs_path=inputs_path,
            disk_path=disk_path,
            write_layer=write_layer,
            sign_key=sign_key,
        )
    return _execute_pointwise(
        plan,
        artifacts=artifacts,
        plan_path=plan_path,
        inputs_path=inputs_path,
        disk_path=disk_path,
        write_layer=write_layer,
        sign_key=sign_key,
    )


# ---------------------------------------------------------------------------
# Pointwise / interval-by-interval
# ---------------------------------------------------------------------------


def _execute_pointwise(
    plan: dict[str, Any],
    *,
    artifacts: Path,
    plan_path: str | Path | None,
    inputs_path: str | Path | None,
    disk_path: str | Path | None,
    write_layer: Any,
    sign_key: bytes | None,
) -> dict[str, Any]:
    started = utc_now_iso()
    disk_resolved = _resolve_disk(plan, disk_path)
    bs = int(plan["disk"]["block_size"])

    validation = validate_plan(
        plan, inputs_path=inputs_path, disk_path=disk_resolved
    )
    base_report: dict[str, Any] = {
        "schema": SCHEMA_REPORT,
        "strategy": "pointwise",
        "plan_id": plan.get("plan_id"),
        "started_at": started,
        "disk": {"path": str(disk_resolved), "block_size": bs},
        "validation": validation,
    }
    if not validation["valid"]:
        status = (
            "refused"
            if any(
                "NEW_SNAPSHOT_PIN" in r or "REFERENCE_SAFETY" in r
                for r in validation["reasons"]
            )
            else "plan_invalid"
        )
        report = {
            **base_report,
            "status": status,
            "finished_at": utc_now_iso(),
            "writes_performed": 0,
            "message": "plan failed fresh validation; no bytes were written",
        }
        _write_report(artifacts, report)
        return report

    # Fresh reference map for the per-interval, immediately-before-write guard.
    inputs_resolved = inputs_path or (plan.get("request") or {}).get("inputs_file")
    fresh_manifest, _ = load_manifest_raw(inputs_resolved)
    with DiskImage(disk_resolved, block_size=bs, read_only=True) as ro:
        block_count = ro.block_count
    analysis = analyze_request(fresh_manifest, block_count)

    receipts: list[dict[str, Any]] = []
    receipt_summaries: list[dict[str, Any]] = []
    totals = {
        "intervals": len(plan["intervals"]),
        "completed": 0,
        "released_blocks": 0,
        "released_bytes": 0,
        "syscalls": 0,
        "short_writes": 0,
        "fsyncs": 0,
    }
    abort: dict[str, Any] | None = None
    chain_prev = GENESIS_HASH

    receipts_dir = artifacts / "receipts"
    receipts_dir.mkdir(parents=True, exist_ok=True)

    with DiskImage(
        disk_resolved, block_size=bs, write_layer=write_layer
    ) as disk:
        fill = int(plan["wipe"]["fill_byte"])
        for iv in plan["intervals"]:
            iid = iv["interval_id"]
            s_lbn, e_lbn = int(iv["start_lbn"]), int(iv["end_lbn"])
            start_byte, end_byte = int(iv["start_byte"]), int(iv["end_byte"])
            length = end_byte - start_byte

            # Last-line reference guard against the CURRENT reference map.
            pinned_now = [
                lbn for lbn in range(s_lbn, e_lbn) if analysis.blocks[lbn].pinned
            ]
            if pinned_now:
                abort = {
                    "stage": "reference_recheck",
                    "interval_id": iid,
                    "reason": "interval became pinned after plan was built",
                    "pinned_lbns": pinned_now,
                    "pin_reasons": [
                        analysis.blocks[l].pin_reasons for l in pinned_now
                    ],
                }
                break

            current = disk.read_at(start_byte, length)
            current_hash = sha256_hex(current)
            wiped_pattern = bytes([fill]) * length

            if current == wiped_pattern:
                outcome = "already_erased"
                write_stats = WriteStats(requested_bytes=length)
                after_bytes = current
            else:
                if current_hash != iv["before_hash"]:
                    abort = {
                        "stage": "content_binding",
                        "interval_id": iid,
                        "reason": "current interval bytes do not match plan before_hash",
                        "expected_before_hash": iv["before_hash"],
                        "actual_current_hash": current_hash,
                    }
                    break
                payload = bytes([fill]) * length
                try:
                    write_stats = disk.write_all_at(start_byte, payload)
                    disk.sync()
                    write_stats.fsyncs = 1
                except Exception as exc:  # noqa: BLE001
                    abort = {
                        "stage": "write",
                        "interval_id": iid,
                        "reason": f"write fault: {exc}",
                    }
                    break
                after_bytes = disk.read_at(start_byte, length)
                if after_bytes != payload:
                    mismatch = sum(
                        1 for a, b in zip(after_bytes, payload) if a != b
                    )
                    abort = {
                        "stage": "readback_verify",
                        "interval_id": iid,
                        "reason": "read-back does not match wipe pattern",
                        "mismatching_bytes": mismatch,
                    }
                    break
                outcome = "erased_verified"

            after_block_hashes = [
                sha256_hex(disk.read_block(lbn))
                for lbn in range(s_lbn, e_lbn)
            ]
            after_hash = sha256_hex(after_bytes)
            receipt_body = {
                "schema": SCHEMA_RECEIPT,
                "receipt_id": f"R-{plan['plan_id'][5:]}-{iid}",
                "plan_id": plan["plan_id"],
                "strategy": "pointwise",
                "status": outcome,
                "issued_at": utc_now_iso(),
                "interval_id": iid,
                "interval_index": iv["index"],
                "range": {
                    "start_lbn": s_lbn,
                    "end_lbn": e_lbn,
                    "start_byte": start_byte,
                    "end_byte": end_byte,
                    "block_count": e_lbn - s_lbn,
                },
                "wipe": plan["wipe"],
                "before_hash": iv["before_hash"],
                "before_block_hashes": iv["block_hashes"],
                "after_hash": after_hash,
                "after_block_hashes": after_block_hashes,
                "write": {
                    **write_stats.to_dict(),
                    "fsync": bool(write_stats.fsyncs),
                    "readback_verified": True,
                    "write_layer": getattr(
                        disk.write_layer, "name", type(disk.write_layer).__name__
                    ),
                },
                "reference_basis": iv.get("release_basis", {}),
                "rechecked_against_current_refs": True,
                "prev_receipt_hash": chain_prev,
            }
            sealed = seal(receipt_body, hash_field="receipt_hash", key=sign_key)
            write_json(receipts_dir / f"{iid}.json", sealed)
            receipts.append(sealed)
            receipt_summaries.append(
                {
                    "receipt_id": sealed["receipt_id"],
                    "interval_id": iid,
                    "status": outcome,
                    "receipt_hash": sealed["receipt_hash"],
                    "after_hash": after_hash,
                }
            )
            chain_prev = sealed["receipt_hash"]
            totals["completed"] += 1
            totals["released_blocks"] += e_lbn - s_lbn
            totals["released_bytes"] += length
            totals["syscalls"] += write_stats.syscalls
            totals["short_writes"] += write_stats.short_writes
            totals["fsyncs"] += 1

        # Preservation evidence: every plan-protected block must be unchanged.
        preservation = []
        all_preserved = True
        for p in plan.get("protected") or []:
            lbn = int(p["lbn"])
            actual = disk.block_hash(lbn)
            ok = actual == p["hash"]
            all_preserved = all_preserved and ok
            preservation.append(
                {
                    "lbn": lbn,
                    "ok": ok,
                    "expected_hash": p["hash"],
                    "actual_hash": actual,
                    "pin_reasons": p.get("pin_reasons", []),
                }
            )

    write_jsonl(artifacts / "receipts.jsonl", receipts)
    finished = utc_now_iso()
    status = "completed" if abort is None else "aborted"
    report = {
        **base_report,
        "status": status,
        "finished_at": finished,
        "artifacts": {
            "receipts_jsonl": str(artifacts / "receipts.jsonl"),
            "receipts_dir": str(receipts_dir),
        },
        "totals": totals,
        "receipts": receipt_summaries,
        "receipt_chain_tip": chain_prev if receipts else GENESIS_HASH,
        "preservation": {
            "checked_blocks": len(preservation),
            "all_preserved": all_preserved,
            "checks": preservation,
        },
        "abort": abort,
        "credentials": {
            "kind": "per-interval-receipts",
            "receipt_count": len(receipts),
            "signed": sign_key is not None,
            "receipts_jsonl": str(artifacts / "receipts.jsonl"),
            "verify_command": (
                "python3 -m retire verify "
                f"--plan {plan_path or '<plan.json>'} "
                f"--receipts {artifacts / 'receipts.jsonl'} "
                f"--disk {disk_resolved}"
                + (" --sign-key <key>" if sign_key is not None else "")
            ),
        },
    }
    _write_report(artifacts, report)
    return report


def _execute_whole(
    plan: dict[str, Any],
    *,
    artifacts: Path,
    plan_path: str | Path | None,
    inputs_path: str | Path | None,
    disk_path: str | Path | None,
    write_layer: Any,
    sign_key: bytes | None,
) -> dict[str, Any]:
    started = utc_now_iso()
    disk_resolved = _resolve_disk(plan, disk_path)
    bs = int(plan["disk"]["block_size"])
    validation = validate_plan(
        plan, inputs_path=inputs_path, disk_path=disk_resolved
    )
    base: dict[str, Any] = {
        "schema": SCHEMA_REPORT,
        "strategy": "whole-disk",
        "plan_id": plan.get("plan_id"),
        "started_at": started,
        "disk": {"path": str(disk_resolved), "block_size": bs},
        "validation": validation,
    }
    admissible = bool((plan.get("whole_disk") or {}).get("admissible"))

    if not validation["valid"] or not admissible:
        ref_violations = any(
            "NEW_SNAPSHOT_PIN" in r or "REFERENCE_SAFETY" in r
            for r in validation["reasons"]
        )
        report = {
            **base,
            "status": "refused" if ref_violations or not admissible else "plan_invalid",
            "finished_at": utc_now_iso(),
            "writes_performed": 0,
            "message": (
                "whole-disk overwrite refused: the volume still contains "
                "reference-pinned blocks (active snapshots/live files/immature "
                "deletions). Use strategy=pointwise to release only proven-free "
                "intervals."
            ),
            "whole_disk_admissible_in_plan": admissible,
        }
        write_json(artifacts / "whole-disk-refusal.json", report)
        _write_report(artifacts, report)
        return report

    fill = int(plan["wipe"]["fill_byte"])
    total_stats = WriteStats()
    with DiskImage(
        disk_resolved, block_size=bs, write_layer=write_layer
    ) as disk:
        pre_hash = disk.hash_whole_file()
        expected_pre = (plan["disk"].get("whole_file_sha256") or "").removeprefix(
            "sha256:"
        )
        if pre_hash != expected_pre:
            report = {
                **base,
                "status": "aborted",
                "finished_at": utc_now_iso(),
                "abort": {
                    "stage": "pre_content_binding",
                    "reason": "whole-disk pre-image hash differs from plan",
                    "expected": expected_pre,
                    "actual": pre_hash,
                },
            }
            _write_report(artifacts, report)
            return report

        chunk_size = 1 << 16
        offset = 0
        while offset < disk.size:
            n = min(chunk_size, disk.size - offset)
            stats = disk.write_all_at(offset, bytes([fill]) * n)
            total_stats.requested_bytes += stats.requested_bytes
            total_stats.written_bytes += stats.written_bytes
            total_stats.syscalls += stats.syscalls
            total_stats.short_writes += stats.short_writes
            offset += n
        disk.sync()
        total_stats.fsyncs = 1

        # Full read-back verification.
        verified = True
        mismatch_bytes = 0
        off = 0
        while off < disk.size:
            n = min(1 << 20, disk.size - off)
            chunk = disk.read_at(off, n)
            if chunk != bytes([fill]) * n:
                verified = False
                mismatch_bytes += sum(1 for a, b in zip(chunk, bytes([fill]) * n) if a != b)
            off += n
        post_hash = disk.hash_whole_file()
        post_merkle = disk.merkle_root()
        post_block_hashes = disk.block_hashes()

    if not verified:
        report = {
            **base,
            "status": "aborted",
            "finished_at": utc_now_iso(),
            "abort": {"stage": "readback_verify", "mismatching_bytes": mismatch_bytes},
        }
        _write_report(artifacts, report)
        return report

    cert_body = {
        "schema": SCHEMA_CERTIFICATE,
        "certificate_id": f"CERT-{plan['plan_id'][5:]}",
        "plan_id": plan["plan_id"],
        "issued_at": utc_now_iso(),
        "strategy": "whole-disk",
        "scope": "entire disk file [0, size)",
        "disk": {
            "path": str(disk_resolved),
            "size_bytes": disk.size,
            "block_size": bs,
            "block_count": disk.block_count,
        },
        "wipe": plan["wipe"],
        "pre_image": {
            "whole_file_sha256": pre_hash,
            "merkle_root": plan["disk"]["disk_digest"].removeprefix("sha256:"),
        },
        "post_image": {
            "whole_file_sha256": post_hash,
            "merkle_root": post_merkle,
            "block_hashes": post_block_hashes,
        },
        "write": {**total_stats.to_dict(), "fsync": True, "readback_verified": True,
                  "write_layer": getattr(disk.write_layer, "name", "unknown")},
        "admissibility_basis": plan.get("whole_disk", {}).get("admissibility"),
    }
    cert = seal(cert_body, hash_field="cert_hash", key=sign_key)
    cert_path = write_json(artifacts / "whole-disk-certificate.json", cert)
    report = {
        **base,
        "status": "completed",
        "finished_at": utc_now_iso(),
        "artifacts": {"certificate": str(cert_path)},
        "totals": {
            "released_blocks": disk.block_count,
            "released_bytes": disk.size,
            **total_stats.to_dict(),
        },
        "certificate": {
            "certificate_id": cert["certificate_id"],
            "cert_hash": cert["cert_hash"],
            "path": str(cert_path),
            "signed": sign_key is not None,
            "pre_sha256": pre_hash,
            "post_sha256": post_hash,
        },
        "message": "whole-disk overwrite verified by full-file read-back",
    }
    _write_report(artifacts, report)
    return report


# ---------------------------------------------------------------------------
# Independent verification of credentials against the current disk
# ---------------------------------------------------------------------------


def verify_credentials(
    *,
    plan: dict[str, Any] | None = None,
    plan_path: str | Path | None = None,
    receipts_path: str | Path | None = None,
    certificate_path: str | Path | None = None,
    disk_path: str | Path | None = None,
    sign_key: bytes | None = None,
) -> dict[str, Any]:
    if plan is None and plan_path is not None:
        plan = read_json(plan_path)
    if plan is None:
        raise ValueError("verify_credentials requires a plan or plan_path")
    disk_resolved = _resolve_disk(plan, disk_path)
    bs = int(plan["disk"]["block_size"])
    checks: list[dict[str, Any]] = []
    ok = True

    plan_iv = {iv["interval_id"]: iv for iv in plan.get("intervals", [])}

    if receipts_path:
        receipts = read_jsonl(receipts_path)
        expected_count = len(plan.get("intervals", []))
        count_ok = len(receipts) == expected_count
        if not count_ok:
            ok = False
            checks.append(
                {
                    "name": "receipt_count",
                    "ok": False,
                    "expected": expected_count,
                    "actual": len(receipts),
                }
            )
        chain_results = verify_receipt_chain(receipts, key=sign_key)
        checks.append({"name": "receipt_chain", "results": chain_results})
        if any(not r["seal_ok"] or not r["chain_ok"] for r in chain_results):
            ok = False
        with DiskImage(disk_resolved, block_size=bs, read_only=True) as disk:
            for rec in receipts:
                rng = rec["range"]
                length = rng["end_byte"] - rng["start_byte"]
                current = disk.read_at(rng["start_byte"], length)
                after_match = sha256_hex(current) == rec["after_hash"]
                fill = int(rec["wipe"]["fill_byte"])
                pattern_match = current == bytes([fill]) * length
                iv = plan_iv.get(rec["interval_id"])
                binding_match = iv is not None and rec["before_hash"] == iv["before_hash"]
                block_after_ok = all(
                    sha256_hex(disk.read_block(lbn)) == h
                    for lbn, h in zip(
                        range(rng["start_lbn"], rng["end_lbn"]),
                        rec.get("after_block_hashes", []),
                    )
                )
                rec_ok = after_match and pattern_match and binding_match and block_after_ok
                ok = ok and rec_ok
                checks.append(
                    {
                        "name": "interval_receipt",
                        "receipt_id": rec.get("receipt_id"),
                        "interval_id": rec.get("interval_id"),
                        "disk_after_hash_match": after_match,
                        "disk_pattern_match": pattern_match,
                        "plan_before_binding_match": binding_match,
                        "per_block_after_hash_match": block_after_ok,
                        "ok": rec_ok,
                    }
                )

    if certificate_path:
        cert = read_json(certificate_path)
        seal_ok, seal_msg = verify_seal(
            cert, hash_field="cert_hash", key=sign_key
        )
        with DiskImage(disk_resolved, block_size=bs, read_only=True) as disk:
            current_whole = disk.hash_whole_file()
            fill = int(cert["wipe"]["fill_byte"])
            pattern_ok = True
            mismatch = 0
            off = 0
            while off < disk.size:
                n = min(1 << 20, disk.size - off)
                chunk = disk.read_at(off, n)
                expected = bytes([fill]) * n
                if chunk != expected:
                    pattern_ok = False
                    mismatch += sum(1 for a, b in zip(chunk, expected) if a != b)
                off += n
        post_match = current_whole == cert["post_image"]["whole_file_sha256"]
        pre_binding = True
        if plan.get("strategy") == "whole-disk":
            pre_binding = (
                cert["pre_image"]["whole_file_sha256"]
                == (plan["disk"].get("whole_file_sha256") or "").removeprefix("sha256:")
            )
        cert_ok = seal_ok and post_match and pattern_ok and pre_binding
        ok = ok and cert_ok
        checks.append(
            {
                "name": "whole_disk_certificate",
                "certificate_id": cert.get("certificate_id"),
                "seal_ok": seal_ok,
                "seal_detail": seal_msg,
                "current_post_hash_match": post_match,
                "current_disk_all_pattern": pattern_ok,
                "pattern_mismatch_bytes": mismatch,
                "pre_image_matches_plan": pre_binding,
                "ok": cert_ok,
            }
        )

    # Preservation of protected (snapshot/live) blocks.
    preservation = []
    with DiskImage(disk_resolved, block_size=bs, read_only=True) as disk:
        for p in plan.get("protected") or []:
            actual = disk.block_hash(int(p["lbn"]))
            p_ok = actual == p["hash"]
            ok = ok and p_ok
            preservation.append(
                {
                    "lbn": p["lbn"],
                    "ok": p_ok,
                    "expected_hash": p["hash"],
                    "actual_hash": actual,
                }
            )
    if preservation:
        checks.append({"name": "protected_blocks_preserved", "checks": preservation})

    return {
        "schema": SCHEMA_VERIFICATION,
        "verified_at": utc_now_iso(),
        "plan_id": plan.get("plan_id"),
        "disk": str(disk_resolved),
        "ok": ok,
        "checks": checks,
    }
