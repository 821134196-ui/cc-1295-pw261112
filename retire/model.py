"""Data model helpers: canonical serialization, digests, timestamps, manifest I/O.

The retirement *request* is a JSON document with four reference inputs:

* ``files``         — directory files with block extents and lifecycle state;
* ``shared_blocks`` — the sharing/dedup inventory (block -> holders);
* ``snapshots``     — active snapshots and the ranges they pin;
* ``deletion_deadline`` — the maturity cutoff for deleted files.

All hashing uses SHA-256 over canonical (sorted-key, compact) JSON so that a
plan fingerprint is stable across re-serializations of the same semantics.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
from pathlib import Path
from typing import Any

SCHEMA_REQUEST = "dir-retire/request/v1"
SCHEMA_PLAN = "dir-retire/plan/v1"
SCHEMA_RECEIPT = "dir-retire/receipt/v1"
SCHEMA_CERTIFICATE = "dir-retire/whole-disk-certificate/v1"
SCHEMA_REPORT = "dir-retire/execution-report/v1"
SCHEMA_VERIFICATION = "dir-retire/verification-report/v1"

GENESIS_HASH = "0" * 64


def canonical_json(obj: Any) -> bytes:
    """Deterministic JSON encoding used for fingerprints and seal hashes."""
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def digest_obj(obj: Any) -> str:
    """``sha256:<hex>`` fingerprint of a JSON-compatible object."""
    return "sha256:" + sha256_hex(canonical_json(obj))


def utc_now() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


def utc_now_iso() -> str:
    return utc_now().strftime("%Y-%m-%dT%H:%M:%SZ")


def compact_stamp() -> str:
    return utc_now().strftime("%Y%m%dT%H%M%SZ")


def parse_ts(value: str | _dt.datetime | None) -> _dt.datetime | None:
    """Parse an ISO-8601 timestamp (trailing ``Z`` accepted) into aware UTC."""
    if value is None:
        return None
    if isinstance(value, _dt.datetime):
        d = value
    else:
        s = str(value).strip()
        if not s:
            return None
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        try:
            d = _dt.datetime.fromisoformat(s)
        except ValueError as exc:
            raise ValueError(f"invalid ISO-8601 timestamp {value!r}: {exc}") from exc
    if d.tzinfo is None:
        d = d.replace(tzinfo=_dt.timezone.utc)
    return d.astimezone(_dt.timezone.utc)


def load_manifest_raw(path: str | Path) -> tuple[dict[str, Any], Path]:
    """Load the request manifest as a raw dict (digest is over this)."""
    p = Path(path).resolve()
    with p.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise ValueError(f"manifest {p} must contain a JSON object")
    return data, p


def resolve_relative(base_dir: Path, value: str | Path) -> Path:
    """Resolve a path from the manifest/plan directory if not absolute."""
    p = Path(value)
    return p if p.is_absolute() else (base_dir / p).resolve()


def write_json(path: str | Path, obj: Any, *, indent: int = 2) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(p.name + ".tmp")
    with tmp.open("w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=indent, ensure_ascii=False)
        fh.write("\n")
        fh.flush()
        import os

        os.fsync(fh.fileno())
    tmp.replace(p)
    return p


def read_json(path: str | Path) -> dict[str, Any]:
    with Path(path).open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise ValueError(f"expected JSON object in {path}")
    return data


def write_jsonl(path: str | Path, records: list[dict[str, Any]]) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("w", encoding="utf-8") as fh:
        for rec in records:
            fh.write(json.dumps(rec, sort_keys=True, ensure_ascii=False) + "\n")
        fh.flush()
        import os

        os.fsync(fh.fileno())
    return p


def append_jsonl(path: str | Path, record: dict[str, Any]) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n")
        fh.flush()
        import os

        os.fsync(fh.fileno())


def read_jsonl(path: str | Path) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    with Path(path).open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                out.append(json.loads(line))
    return out
