"""Deterministic demonstration scenarios.

``build_main_scenario`` creates the rich shared-reference disk used by the
pointwise safety demonstration: live files, matured and deadline-gated deleted
files, shared blocks with mixed holders, and two active snapshots.

``build_decommission_scenario`` creates a fully unreferenced volume suitable
for the whole-disk overwrite credential demonstration.

Every scenario writes a *real* disk image file (filled via real pwrite) plus
``inputs.json`` and a ``layout.json`` describing the expected classification.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

from .disk import create_disk_file
from .model import write_json

MAIN_BLOCK_SIZE = 4096
MAIN_BLOCKS = 24
DEADLINE = "2026-11-20T00:00:00Z"
SCENARIO_NOW = "2026-12-03T00:00:00Z"


def main_manifest() -> dict[str, Any]:
    """The canonical mixed-reference request (block map documented in README)."""
    return {
        "schema": "dir-retire/request/v1",
        "name": "main-shared-snapshot-scenario",
        "now": SCENARIO_NOW,
        "deletion_deadline": DEADLINE,
        "disk": {"path": "disk.img", "block_size": MAIN_BLOCK_SIZE,
                 "size": MAIN_BLOCKS * MAIN_BLOCK_SIZE},
        "files": [
            {"path": "/srv/app/bin/app", "state": "live",
             "extents": [{"start": 0, "length": 2}, {"start": 8, "length": 1}]},
            {"path": "/srv/app/data.db", "state": "live",
             "extents": [{"start": 2, "length": 2}]},
            {"path": "/etc/retire/retire.conf", "state": "live",
             "extents": [{"start": 4, "length": 1}]},
            {"path": "/trash/old-audit.log", "state": "deleted",
             "deleted_at": "2026-10-01T00:00:00Z",
             "extents": [{"start": 5, "length": 2}]},
            {"path": "/trash/old-cache.tmp", "state": "deleted",
             "deleted_at": "2026-11-25T00:00:00Z",
             "extents": [{"start": 7, "length": 1}]},
            {"path": "/trash/old-export.bin", "state": "deleted",
             "deleted_at": "2026-09-15T00:00:00Z",
             "extents": [{"start": 9, "length": 3}]},
            {"path": "/trash/old-snap-like.dat", "state": "deleted",
             "deleted_at": "2026-08-01T00:00:00Z",
             "extents": [{"start": 19, "length": 2}]},
        ],
        "shared_blocks": [
            {
                "block": 12,
                "holders": ["file:/srv/app/data.db", "file:/trash/old-export.bin"],
                "refcount": 2,
                "note": "dedup chunk shared by a LIVE db and a deleted export",
            },
            {
                "block": 13,
                "holders": ["file:/trash/old-audit.log", "file:/trash/old-export.bin"],
                "refcount": 2,
                "note": "shared only by two matured deleted files -> releasable",
            },
            {
                "block": 14,
                "holders": ["snapshot:snap-base", "file:/trash/old-audit.log"],
                "refcount": 2,
                "note": "shared with an active snapshot -> protected",
            },
            {
                "block": 15,
                "holders": ["snapshot:snap-base", "snapshot:snap-weekly"],
                "refcount": 2,
                "note": "shared by two active snapshots -> protected",
            },
        ],
        "snapshots": [
            {"id": "snap-base", "created_at": "2026-10-15T00:00:00Z",
             "pinned": [{"start": 14, "length": 2}, {"start": 18, "length": 1}]},
            {"id": "snap-weekly", "created_at": "2026-11-10T00:00:00Z",
             "pinned": [{"start": 16, "length": 2}, {"start": 15, "length": 1}]},
        ],
    }


# Expected classification of the main scenario (used by demo assertions/tests).
MAIN_EXPECTED = {
    "eligible_intervals": [[5, 7], [9, 12], [13, 14], [19, 24]],
    "eligible_lbns": [5, 6, 9, 10, 11, 13, 19, 20, 21, 22, 23],
    "pinned_lbns": [0, 1, 2, 3, 4, 7, 8, 12, 14, 15, 16, 17, 18],
    "snapshot_pinned_lbns": [14, 15, 16, 17, 18],
    "live_pinned_lbns": [0, 1, 2, 3, 4, 8, 12],
    "deadline_gated_lbns": [7],
}

NEW_SNAPSHOT = {
    "id": "snap-new",
    "created_at": "2026-12-01T00:00:00Z",
    "pinned": [{"start": 22, "length": 2}],
}
# After adding snap-new: [22,23] move from eligible to pinned.
MAIN_EXPECTED_AFTER_NEW_SNAPSHOT = {
    "eligible_intervals": [[5, 7], [9, 12], [13, 14], [19, 22]],
    "newly_pinned_lbns": [22, 23],
}


def decommission_manifest() -> dict[str, Any]:
    return {
        "schema": "dir-retire/request/v1",
        "name": "fully-decommissioned-volume",
        "now": SCENARIO_NOW,
        "deletion_deadline": DEADLINE,
        "disk": {"path": "disk.img", "block_size": MAIN_BLOCK_SIZE,
                 "size": 8 * MAIN_BLOCK_SIZE},
        "files": [
            {"path": "/retire-volume/data-0.bin", "state": "deleted",
             "deleted_at": "2026-10-01T00:00:00Z",
             "extents": [{"start": 0, "length": 4}]},
            {"path": "/retire-volume/data-1.bin", "state": "deleted",
             "deleted_at": "2026-10-02T00:00:00Z",
             "extents": [{"start": 4, "length": 2}]},
        ],
        "shared_blocks": [
            {"block": 6,
             "holders": ["file:/retire-volume/data-0.bin",
                         "file:/retire-volume/data-1.bin"],
             "refcount": 2},
        ],
        "snapshots": [],
    }


DECOM_EXPECTED = {"eligible_intervals": [[0, 8]], "pinned_lbns": []}


def build_scenario(root: str | Path, kind: str = "main", seed: str | None = None) -> dict[str, Any]:
    """Materialize a scenario directory with disk.img + inputs.json + layout.json."""
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    if kind == "main":
        manifest = main_manifest()
        expected = MAIN_EXPECTED
        seed = seed or "main-shared-v1"
    elif kind == "decom":
        manifest = decommission_manifest()
        expected = DECOM_EXPECTED
        seed = seed or "decom-v1"
    else:
        raise ValueError(f"unknown scenario kind {kind!r}")

    bs = int(manifest["disk"]["block_size"])
    size = int(manifest["disk"]["size"])
    create_disk_file(root / "disk.img", size, bs)
    write_json(root / "inputs.json", manifest)
    write_json(
        root / "layout.json",
        {
            "kind": kind,
            "seed": seed,
            "block_size": bs,
            "block_count": size // bs,
            "expected": expected,
            "block_map": _block_map(manifest),
        },
    )
    return {"dir": root, "inputs": root / "inputs.json",
            "disk": root / "disk.img", "layout": root / "layout.json",
            "manifest": manifest, "expected": expected}


def _block_map(manifest: dict[str, Any]) -> dict[str, str]:
    """Human-readable per-block owner legend for layout.json / reports."""
    legend: dict[int, list[str]] = {}

    def mark(lbn: int, tag: str) -> None:
        legend.setdefault(lbn, []).append(tag)

    disk_cfg = manifest.get("disk") or {}
    bs = int(disk_cfg.get("block_size", 4096))
    block_count = int(disk_cfg.get("size", 0)) // bs or 0

    for f in manifest.get("files", []):
        state = f.get("state", "live")
        tag = f"{state}:{f['path']}"
        for ext in f.get("extents") or []:
            if "block" in ext:
                mark(int(ext["block"]), tag)
            else:
                for lbn in range(int(ext["start"]), int(ext["start"]) + int(ext["length"])):
                    mark(lbn, tag)
    for sb in manifest.get("shared_blocks") or []:
        lbns = [int(sb["block"])] if "block" in sb else list(
            range(int(sb["start"]), int(sb["start"]) + int(sb["length"])))
        for lbn in lbns:
            mark(lbn, "shared:" + ",".join(str(h) for h in sb.get("holders", [])))
    for s in manifest.get("snapshots") or []:
        for pin in s.get("pinned") or []:
            for lbn in range(int(pin["start"]), int(pin["start"]) + int(pin["length"])):
                mark(lbn, f"snapshot:{s['id']}")
    for lbn in range(block_count):
        legend.setdefault(lbn, [])
    return {
        str(lbn): " | ".join(tags) if tags else "（无引用 / unallocated free）"
        for lbn, tags in sorted(legend.items())
    }


def copy_scenario(src: str | Path, dst: str | Path) -> Path:
    """Copy a materialized scenario (including the real disk file) to dst."""
    dst = Path(dst)
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst)
    return dst
