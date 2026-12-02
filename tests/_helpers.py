"""Shared helpers for dir-retire tests (stdlib unittest only)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from retire.disk import create_disk_file  # noqa: E402
from retire.model import write_json  # noqa: E402

BS = 512  # small block size keeps fault-injection syscall counts tiny


def make_disk(directory: Path, nb: int, bs: int = BS, seed: str = "test-seed") -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    return create_disk_file(directory / "disk.img", nb * bs, bs)


def write_manifest(directory: Path, manifest: dict) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    return write_json(directory / "inputs.json", manifest)


def manifest(
    *,
    nb: int = 8,
    bs: int = BS,
    deadline: str | None = "2026-11-20T00:00:00Z",
    files: list | None = None,
    shared: list | None = None,
    snaps: list | None = None,
) -> dict:
    return {
        "schema": "dir-retire/request/v1",
        "name": "unit-scenario",
        "now": "2026-12-03T00:00:00Z",
        "deletion_deadline": deadline,
        "disk": {"path": "disk.img", "block_size": bs, "size": nb * bs},
        "files": files or [],
        "shared_blocks": shared or [],
        "snapshots": snaps or [],
    }


def safety_manifest() -> dict:
    """8 blocks:

    0 live file (pinned)
    1 matured deleted file (eligible, interval [1,2))
    2 deleted past... deleted_at 2026-11-25 > deadline 11-20 (deadline-gated)
    3,4 pinned by snapshot s1 [3,5)
    5 shared by matured deleted /trash/a and snapshot s1 -> pinned
    6,7 unreferenced free (eligible, interval [6,8))
    """
    return manifest(
        nb=8,
        files=[
            {"path": "/live/app", "state": "live", "extents": [{"start": 0, "length": 1}]},
            {"path": "/trash/a", "state": "deleted", "deleted_at": "2026-10-01T00:00:00Z",
             "extents": [{"start": 1, "length": 1}]},
            {"path": "/trash/b", "state": "deleted", "deleted_at": "2026-11-25T00:00:00Z",
             "extents": [{"start": 2, "length": 1}]},
        ],
        shared=[
            {"block": 5,
             "holders": ["file:/trash/a", "snapshot:s1"],
             "refcount": 2},
        ],
        snaps=[
            {"id": "s1", "created_at": "2026-11-01T00:00:00Z",
             "pinned": [{"start": 3, "length": 2}]},
        ],
    )
