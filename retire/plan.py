"""Retirement plan: construction, serialization and stale-plan validation.

A plan binds the intended work to a concrete state fingerprint:

* ``inputs_digest`` — SHA-256 of the canonical request manifest (files, shared
  blocks, snapshots, deadline);
* ``disk_digest`` — Merkle root of per-block SHA-256 hashes of the disk file
  at planning time, plus the full per-block hash list;
* per-interval ``before_hash`` / ``block_hashes`` — content binding used
  immediately before each write.

:func:`validate_plan` re-derives every fingerprint from the *current* inputs
and disk and re-runs reference analysis, so short-write-adjacent drift, block
content changes and newly added snapshots all invalidate the plan before a
single write is issued.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from . import __version__, TOOL_NAME
from .disk import DiskImage
from .model import (
    SCHEMA_PLAN,
    canonical_json,
    compact_stamp,
    digest_obj,
    load_manifest_raw,
    read_json,
    resolve_relative,
    sha256_hex,
    utc_now_iso,
    write_json,
)
from .references import RefAnalysis, analyze_request, summarize_reference


def _byte_range(bs: int, start_lbn: int, end_lbn: int) -> dict[str, int]:
    return {
        "start_lbn": start_lbn,
        "end_lbn": end_lbn,
        "start_byte": start_lbn * bs,
        "end_byte": end_lbn * bs,
        "block_count": end_lbn - start_lbn,
    }


def build_plan(
    inputs: str | Path | dict[str, Any],
    *,
    strategy: str = "pointwise",
    wipe_fill: int = 0,
    plan_path: str | Path | None = None,
) -> dict[str, Any]:
    """Build a plan from a manifest path (or manifest dict + base dir).

    If ``inputs`` is a dict, ``plan_path`` (or ``inputs_base_dir``) is used
    to resolve a relative disk path; pass ``plan_path`` pointing inside the
    scenario directory in that case.
    """
    if strategy not in ("pointwise", "whole-disk"):
        raise ValueError(f"unknown strategy {strategy!r}")
    if not 0 <= wipe_fill <= 0xFF:
        raise ValueError("wipe_fill must be a byte in [0,255]")

    base_dir: Path | None = None
    raw_manifest: dict[str, Any]
    inputs_file: str | None = None
    if isinstance(inputs, (str, Path)):
        raw_manifest, manifest_path = load_manifest_raw(inputs)
        base_dir = manifest_path.parent
        inputs_file = str(manifest_path)
    else:
        raw_manifest = dict(inputs)
        if plan_path is not None:
            base_dir = Path(plan_path).resolve().parent
        inputs_file = raw_manifest.get("_inputs_file")

    disk_cfg = raw_manifest.get("disk") or {}
    bs = int(disk_cfg.get("block_size", 4096))
    disk_ref = disk_cfg.get("path") or disk_cfg.get("image")
    if not disk_ref:
        raise ValueError("manifest.disk.path is required")
    if base_dir is not None:
        disk_path = resolve_relative(base_dir, disk_ref)
    else:
        disk_path = Path(disk_ref).resolve()

    with DiskImage(disk_path, block_size=bs, read_only=True) as disk:
        block_count = disk.block_count
        if int(disk_cfg.get("size", disk.size)) != disk.size:
            # Not fatal if omitted; if present it must agree.
            if "size" in disk_cfg and int(disk_cfg["size"]) != disk.size:
                raise ValueError(
                    f"manifest disk.size={disk_cfg['size']} != file size {disk.size}"
                )
        analysis = analyze_request(raw_manifest, block_count)

        # One pass over the disk: per-block hashes + per-interval content hashes.
        from .references import Interval

        # For whole-disk strategy the single span covers the whole disk
        # regardless of eligibility; admissibility is reported separately.
        target_intervals: list[Interval] = (
            [Interval(0, block_count)]
            if strategy == "whole-disk"
            else list(analysis.intervals)
        )

        interval_of_lbn: dict[int, int] = {}
        interval_hashers: dict[int, Any] = {}
        for idx, iv in enumerate(target_intervals):
            interval_hashers[idx] = hashlib.sha256()
            for lbn in range(iv.start_lbn, iv.end_lbn):
                interval_of_lbn[lbn] = idx

        block_hashes: list[str] = []
        for lbn in range(block_count):
            data = disk.read_block(lbn)
            block_hashes.append(sha256_hex(data))
            idx = interval_of_lbn.get(lbn)
            if idx is not None:
                interval_hashers[idx].update(data)

        disk_merkle = disk.merkle_root(block_hashes)
        whole_file_hash = disk.hash_whole_file()

    inputs_digest = digest_obj(raw_manifest)
    stamp = compact_stamp()
    plan_id = f"plan-{stamp}-{inputs_digest[7:15]}"

    intervals_out: list[dict[str, Any]] = []
    for idx, iv in enumerate(target_intervals):
        iid = f"I{idx:02d}"
        member_hashes = [
            block_hashes[lbn] for lbn in range(iv.start_lbn, iv.end_lbn)
        ]
        # Reference basis for the interval's blocks.
        holders: list[dict[str, Any]] = []
        reasons: list[str] = []
        for lbn in range(iv.start_lbn, iv.end_lbn):
            info = analysis.blocks[lbn]
            for owner in info.owners:
                d = owner.to_dict()
                if d not in holders:
                    holders.append(d)
            if info.eligibility_reason(analysis.deadline_iso) not in reasons:
                reasons.append(info.eligibility_reason(analysis.deadline_iso))
        intervals_out.append(
            {
                "interval_id": iid,
                "index": idx,
                **_byte_range(bs, iv.start_lbn, iv.end_lbn),
                "before_hash": interval_hashers[idx].hexdigest(),
                "block_hashes": member_hashes,
                "release_basis": {
                    "eligible": all(
                        analysis.blocks[l].eligible
                        for l in range(iv.start_lbn, iv.end_lbn)
                    ),
                    "reasons": reasons,
                    "holders": holders,
                },
            }
        )

    protected = []
    for lbn in analysis.pinned_lbns:
        info = analysis.blocks[lbn]
        protected.append(
            {
                "lbn": lbn,
                "byte_start": lbn * bs,
                "hash": block_hashes[lbn],
                "pin_reasons": info.pin_reasons,
                "owners": [o.to_dict() for o in info.owners],
            }
        )

    admissible = not analysis.pinned_lbns
    plan: dict[str, Any] = {
        "schema": SCHEMA_PLAN,
        "plan_id": plan_id,
        "created_at": utc_now_iso(),
        "tool": {"name": TOOL_NAME, "version": __version__},
        "strategy": strategy,
        "wipe": {"fill_byte": wipe_fill, "pattern": "zeros" if wipe_fill == 0 else f"byte-0x{wipe_fill:02x}"},
        "request": {
            "inputs_file": str(Path(inputs_file).resolve()) if inputs_file else None,
            "inputs_digest": inputs_digest,
            "deletion_deadline": analysis.deadline_iso,
        },
        "disk": {
            "path": str(disk_path),
            "block_size": bs,
            "size": block_count * bs,
            "block_count": block_count,
            "disk_digest": "sha256:" + disk_merkle,
            "whole_file_sha256": "sha256:" + whole_file_hash,
            "block_hashes": block_hashes,
        },
        "reference_summary": summarize_reference(analysis),
        "intervals": intervals_out,
        "protected": protected,
        "whole_disk": (
            {
                "scope": "whole-disk",
                "admissible": admissible,
                "admissibility": (
                    "no live files, active snapshots or un-matured deletions "
                    "reference any block"
                    if admissible
                    else "whole-disk overwrite would destroy pinned blocks; "
                    "use strategy=pointwise or retire a fully unreferenced volume"
                ),
                "pinned_block_count": len(analysis.pinned_lbns),
            }
            if strategy == "whole-disk"
            else None
        ),
    }
    return plan


def save_plan(plan: dict[str, Any], plan_path: str | Path) -> Path:
    p = write_json(plan_path, plan)
    md_path = p.with_suffix(".md")
    from .report import render_plan_markdown

    md_path.write_text(render_plan_markdown(plan), encoding="utf-8")
    return p


def _load_fresh_inputs(plan: dict[str, Any], inputs_path: str | Path | None):
    if inputs_path is not None:
        return load_manifest_raw(inputs_path)
    stored = (plan.get("request") or {}).get("inputs_file")
    if stored and Path(stored).exists():
        return load_manifest_raw(stored)
    raise ValueError(
        "no inputs path available: pass --inputs or keep plan.request.inputs_file"
    )


def validate_plan(
    plan: dict[str, Any],
    *,
    inputs_path: str | Path | None = None,
    disk_path: str | Path | None = None,
) -> dict[str, Any]:
    """Re-check a plan against current inputs + disk. Returns a report dict."""
    checks: list[dict[str, Any]] = []
    reasons: list[str] = []

    # Schema / identity -----------------------------------------------------
    schema_ok = plan.get("schema") == SCHEMA_PLAN
    checks.append(
        {"name": "plan_schema", "ok": schema_ok, "expected": SCHEMA_PLAN,
         "actual": plan.get("schema")}
    )
    if not schema_ok:
        reasons.append("PLAN_SCHEMA_MISMATCH")

    # Inputs fingerprint ----------------------------------------------------
    raw_manifest: dict[str, Any] | None = None
    manifest_path_resolved: Path | None = None
    inputs_ok = False
    expected_digest = (plan.get("request") or {}).get("inputs_digest")
    try:
        raw_manifest, manifest_path_resolved = _load_fresh_inputs(plan, inputs_path)
        actual_digest = digest_obj(raw_manifest)
        inputs_ok = actual_digest == expected_digest
        checks.append(
            {
                "name": "inputs_digest",
                "ok": inputs_ok,
                "expected": expected_digest,
                "actual": actual_digest,
                "inputs_file": str(manifest_path_resolved),
            }
        )
        if not inputs_ok:
            reasons.append("INPUTS_CHANGED: request manifest differs from plan time")
    except Exception as exc:  # noqa: BLE001 - report any load failure
        checks.append({"name": "inputs_digest", "ok": False, "error": str(exc)})
        reasons.append(f"INPUTS_UNREADABLE: {exc}")

    # Disk content fingerprint ---------------------------------------------
    disk_cfg = plan.get("disk") or {}
    bs = int(disk_cfg.get("block_size", 4096))
    path = Path(disk_path) if disk_path else Path(disk_cfg["path"])
    disk_check: dict[str, Any] = {"name": "disk_content", "ok": False}
    changed_lbns: list[int] = []
    merkle_ok = False
    try:
        with DiskImage(path, block_size=bs, read_only=True) as disk:
            current_hashes = disk.block_hashes()
            current_root = disk.merkle_root(current_hashes)
            plan_hashes = disk_cfg.get("block_hashes") or []
            changed_lbns = [
                lbn
                for lbn in range(min(len(plan_hashes), len(current_hashes)))
                if plan_hashes[lbn] != current_hashes[lbn]
            ]
            if len(plan_hashes) != len(current_hashes):
                changed_lbns.extend(
                    range(len(plan_hashes), max(len(plan_hashes), len(current_hashes)))
                )
            expected_root = (disk_cfg.get("disk_digest") or "").removeprefix("sha256:")
            merkle_ok = current_root == expected_root and not changed_lbns
            disk_check.update(
                ok=merkle_ok,
                expected_merkle_root=expected_root,
                actual_merkle_root=current_root,
                changed_block_count=len(changed_lbns),
                changed_lbns=changed_lbns[:64],
            )
            if not merkle_ok:
                reasons.append(
                    f"DISK_CONTENT_CHANGED: blocks {changed_lbns[:16]}"
                    + (" ..." if len(changed_lbns) > 16 else "")
                )
    except Exception as exc:  # noqa: BLE001
        disk_check["error"] = str(exc)
        reasons.append(f"DISK_UNREADABLE: {exc}")
    checks.append(disk_check)

    # Reference safety against CURRENT inputs -------------------------------
    ref_check: dict[str, Any] = {"name": "reference_safety", "ok": False}
    violations: list[dict[str, Any]] = []
    current_intervals: list[dict[str, Any]] = []
    if raw_manifest is not None:
        try:
            with DiskImage(path, block_size=bs, read_only=True) as disk:
                block_count = disk.block_count
            analysis = analyze_request(raw_manifest, block_count)
            current_intervals = [iv.to_dict() for iv in analysis.intervals]
            violations = analysis.overlap_violations(plan.get("intervals") or [])
            ref_ok = not violations
            ref_check.update(
                ok=ref_ok,
                violations=violations,
                current_safe_intervals=current_intervals,
                current_pinned_lbns=analysis.pinned_lbns,
                warnings=analysis.warnings,
            )
            if violations:
                snap_violations = [
                    v for v in violations if any("snapshot" in r for r in v["pin_reasons"])
                ]
                if snap_violations:
                    hit = sorted({v["lbn"] for v in snap_violations})
                    reasons.append(
                        "NEW_SNAPSHOT_PIN: planned blocks now pinned by active "
                        f"snapshots at LBNs {hit[:16]}"
                    )
                else:
                    hit = sorted({v["lbn"] for v in violations})
                    reasons.append(
                        f"REFERENCE_SAFETY_VIOLATION: planned blocks no longer "
                        f"releasable at LBNs {hit[:16]}"
                    )
        except Exception as exc:  # noqa: BLE001
            ref_check["error"] = str(exc)
            reasons.append(f"REFERENCE_ANALYSIS_FAILED: {exc}")
    checks.append(ref_check)

    valid = not reasons and all(c.get("ok") for c in checks if "ok" in c)
    return {
        "schema": "dir-retire/plan-validation/v1",
        "checked_at": utc_now_iso(),
        "plan_id": plan.get("plan_id"),
        "valid": valid,
        "reasons": reasons,
        "checks": checks,
        "current_safe_intervals": current_intervals,
    }
