"""Reference resolution and release-range computation.

The allowed release range is *defined by actual references*.  We union every
reference source in the request:

1. file extent maps (each file's allocated block ranges);
2. the shared-block / dedup inventory (explicit holder lists + refcounts);
3. active snapshots (ranges they pin, plus snapshot holders in the shared table).

A block is releasable only when **every** reference to it is a deleted file
whose deletion has matured at/before ``deletion_deadline`` and no active
snapshot or external holder pins it.  Anything else is protected and never
appears in a plan interval.  Coalesced consecutive releasable blocks become
maximal block-aligned intervals.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .errors import ManifestError
from .model import parse_ts


@dataclass(frozen=True)
class RefOwner:
    """One reference holder of a block."""

    kind: str  # "file" | "snapshot" | "external"
    id: str
    state: str = "live"  # files: "live" | "deleted" | "unknown"
    deleted_at: str | None = None

    def key(self) -> tuple[str, str]:
        return (self.kind, self.id)

    def label(self) -> str:
        if self.kind == "file":
            return f"file:{self.id}"
        if self.kind == "snapshot":
            return f"snapshot:{self.id}"
        return f"external:{self.id}"

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {"kind": self.kind, "id": self.id}
        if self.kind == "file":
            d["state"] = self.state
            if self.deleted_at:
                d["deleted_at"] = self.deleted_at
        return d


@dataclass
class BlockInfo:
    lbn: int
    owners: list[RefOwner] = field(default_factory=list)
    pin_reasons: list[str] = field(default_factory=list)

    @property
    def pinned(self) -> bool:
        return bool(self.pin_reasons)

    @property
    def eligible(self) -> bool:
        return not self.pin_reasons

    def eligibility_reason(self, deadline_iso: str | None) -> str:
        if self.pin_reasons:
            return "pinned: " + "; ".join(self.pin_reasons)
        if not self.owners:
            return "no references (unallocated/free block)"
        return (
            "all holders are deleted files matured at/before "
            f"deletion_deadline={deadline_iso}"
        )


@dataclass
class Interval:
    """A maximal coalesced run of eligible blocks: LBN range [start, end)."""

    start_lbn: int
    end_lbn: int

    @property
    def block_count(self) -> int:
        return self.end_lbn - self.start_lbn

    def to_dict(self) -> dict[str, Any]:
        return {
            "start_lbn": self.start_lbn,
            "end_lbn": self.end_lbn,
            "block_count": self.block_count,
        }


@dataclass
class RefAnalysis:
    block_size: int
    block_count: int
    deadline_iso: str | None
    blocks: dict[int, BlockInfo]
    intervals: list[Interval]
    warnings: list[str]

    @property
    def eligible_lbns(self) -> list[int]:
        return [lbn for lbn, b in sorted(self.blocks.items()) if b.eligible]

    @property
    def pinned_lbns(self) -> list[int]:
        return [lbn for lbn, b in sorted(self.blocks.items()) if b.pinned]

    def interval_for_lbn(self, lbn: int) -> Interval | None:
        for iv in self.intervals:
            if iv.start_lbn <= lbn < iv.end_lbn:
                return iv
        return None

    def overlap_violations(self, intervals: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Return planned intervals whose blocks are no longer eligible now."""
        violations: list[dict[str, Any]] = []
        for iv in intervals:
            for lbn in range(int(iv["start_lbn"]), int(iv["end_lbn"])):
                info = self.blocks.get(lbn)
                if info is None or info.pinned:
                    violations.append(
                        {
                            "interval_id": iv.get("interval_id"),
                            "lbn": lbn,
                            "pin_reasons": info.pin_reasons if info else ["block out of range"],
                        }
                    )
        return violations


def owner_from_ref(ref: Any) -> RefOwner:
    """Parse a holder reference.

    Accepted forms:
      * ``"file:/path"``, ``"snapshot:snap-1"``, ``"external:pool"``;
      * a bare string (treated as a file path, state unknown -> conservative);
      * an object ``{"kind": "file", "id": "...", "state": ...,
        "deleted_at": ...}`` (also accepts ``type`` in place of ``kind``).
    """
    if isinstance(ref, str):
        if ":" in ref and ref.split(":", 1)[0] in ("file", "snapshot", "external"):
            kind, ident = ref.split(":", 1)
            return RefOwner(kind=kind, id=ident)
        return RefOwner(kind="file", id=ref, state="unknown")
    if isinstance(ref, dict):
        kind = ref.get("kind") or ref.get("type") or "file"
        ident = ref.get("id") or ref.get("path") or ref.get("name")
        if not ident:
            raise ManifestError(f"holder reference missing id: {ref!r}")
        return RefOwner(
            kind=str(kind),
            id=str(ident),
            state=str(ref.get("state", "live" if kind == "file" else "live")),
            deleted_at=ref.get("deleted_at"),
        )
    raise ManifestError(f"unsupported holder reference: {ref!r}")


def _iter_range(entry: dict[str, Any], what: str) -> list[int]:
    """Expand a range entry that uses either ``block`` or ``start``/``length``."""
    if "block" in entry:
        block = entry["block"]
        if not isinstance(block, int) or block < 0:
            raise ManifestError(f"{what}: invalid block {block!r}")
        return [block]
    start = entry.get("start")
    length = entry.get("length")
    if start is None or length is None:
        raise ManifestError(
            f"{what}: range needs 'block' or ('start','length'), got {entry!r}"
        )
    start, length = int(start), int(length)
    if start < 0 or length <= 0:
        raise ManifestError(f"{what}: invalid range start={start} length={length}")
    return list(range(start, start + length))


def coalesce(lbns: list[int]) -> list[Interval]:
    if not lbns:
        return []
    ordered = sorted(set(lbns))
    out: list[Interval] = []
    start = prev = ordered[0]
    for lbn in ordered[1:]:
        if lbn == prev + 1:
            prev = lbn
            continue
        out.append(Interval(start, prev + 1))
        start = prev = lbn
    out.append(Interval(start, prev + 1))
    return out


def analyze_request(manifest: dict[str, Any], block_count: int) -> RefAnalysis:
    """Compute the reference map and the safe release intervals."""
    if block_count <= 0:
        raise ManifestError("block_count must be positive")
    disk_cfg = manifest.get("disk") or {}
    bs = int(disk_cfg.get("block_size", 4096))
    deadline_raw = manifest.get("deletion_deadline")
    deadline = parse_ts(deadline_raw)
    deadline_iso = deadline.strftime("%Y-%m-%dT%H:%M:%SZ") if deadline else None

    owners_by_block: dict[int, dict[tuple[str, str], RefOwner]] = {
        lbn: {} for lbn in range(block_count)
    }
    warnings: list[str] = []
    file_meta: dict[str, RefOwner] = {}

    def add(lbn: int, owner: RefOwner) -> None:
        if not (0 <= lbn < block_count):
            raise ManifestError(
                f"reference {owner.label()} points at block {lbn} outside "
                f"disk with {block_count} blocks"
            )
        bucket = owners_by_block[lbn]
        existing = bucket.get(owner.key())
        if existing is None:
            bucket[owner.key()] = owner
        else:
            # Merge lifecycle metadata (a file may appear via extents and the
            # shared table with slightly different detail).
            if existing.state == "unknown" and owner.state != "unknown":
                bucket[owner.key()] = owner

    # 1) File extent maps --------------------------------------------------
    files = manifest.get("files") or []
    known_file_ids: set[str] = set()
    for f in files:
        if not isinstance(f, dict):
            raise ManifestError(f"invalid file entry: {f!r}")
        path = f.get("path") or f.get("id")
        if not path:
            raise ManifestError(f"file entry missing path: {f!r}")
        path = str(path)
        if path in file_meta:
            # Same path declared twice with potentially different lifecycle
            # would make holder resolution ambiguous; reject rather than
            # merge (fail-closed).
            raise ManifestError(
                f"duplicate files[] entry for {path!r}: each file path must "
                "be declared exactly once so its live/deleted lifecycle and "
                "deleted_at are unambiguous"
            )
        known_file_ids.add(path)
        state = str(f.get("state", "live"))
        deleted_at = f.get("deleted_at")
        if state == "deleted" and not deleted_at:
            warnings.append(
                f"file {path} is state=deleted but has no deleted_at; "
                "treating its blocks as protected (fail-closed)"
            )
        owner = RefOwner(
            kind="file", id=path, state=state,
            deleted_at=str(deleted_at) if deleted_at else None,
        )
        file_meta[path] = owner
        for ext in f.get("extents") or []:
            for lbn in _iter_range(ext, f"file {path} extent"):
                add(lbn, owner)

    # 2) Shared-block / dedup inventory -----------------------------------
    for entry in manifest.get("shared_blocks") or []:
        if not isinstance(entry, dict):
            raise ManifestError(f"invalid shared_blocks entry: {entry!r}")
        lbns = _iter_range(entry, "shared_blocks")
        holders = entry.get("holders") or []
        parsed_holders = [owner_from_ref(h) for h in holders]
        declared = entry.get("refcount")
        if declared is not None and int(declared) != len(parsed_holders):
            warnings.append(
                f"shared block {entry.get('block', entry)} declares "
                f"refcount={declared} but lists {len(parsed_holders)} holders; "
                "using the union of listed references (fail-closed)"
            )
        for owner in parsed_holders:
            # The shared table names holders by path/id; lifecycle (live vs
            # deleted+matured) is authoritative in files[].  Without this
            # resolution a string "file:/trash/x" would default to live and
            # over-pin a block that is actually releasable.
            if owner.kind == "file" and owner.id in file_meta:
                owner = file_meta[owner.id]
            if owner.kind == "file" and owner.id not in known_file_ids:
                warnings.append(
                    f"shared-block holder {owner.label()} is not present in "
                    "files[]; still counting it as a reference (fail-closed)"
                )
            for lbn in lbns:
                add(lbn, owner)

    # 3) Active snapshots --------------------------------------------------
    for snap in manifest.get("snapshots") or []:
        if not isinstance(snap, dict):
            raise ManifestError(f"invalid snapshot entry: {snap!r}")
        sid = snap.get("id") or snap.get("name")
        if not sid:
            raise ManifestError(f"snapshot entry missing id: {snap!r}")
        if snap.get("active", True) is False:
            warnings.append(f"snapshot {sid} is inactive and ignored")
            continue
        snap_owner = RefOwner(kind="snapshot", id=str(sid))
        ranges = list(snap.get("pinned") or [])
        for block in snap.get("pinned_blocks") or []:
            ranges.append({"block": block})
        if not ranges:
            warnings.append(f"active snapshot {sid} has no pinned ranges")
        for rng in ranges:
            for lbn in _iter_range(rng, f"snapshot {sid} pin"):
                add(lbn, snap_owner)

    # 4) Classify every block ---------------------------------------------
    blocks: dict[int, BlockInfo] = {}
    for lbn in range(block_count):
        owners = list(owners_by_block[lbn].values())
        info = BlockInfo(lbn=lbn, owners=sorted(owners, key=lambda o: o.key()))
        for owner in info.owners:
            if owner.kind == "snapshot":
                info.pin_reasons.append(
                    f"active snapshot {owner.id} pins block {lbn}"
                )
            elif owner.kind == "external":
                info.pin_reasons.append(
                    f"external holder {owner.id} references block {lbn}"
                )
            else:  # file
                if owner.state == "deleted":
                    if owner.deleted_at is None:
                        info.pin_reasons.append(
                            f"deleted file {owner.id} block {lbn} lacks "
                            "deleted_at (retention unknown)"
                        )
                        continue
                    deleted = parse_ts(owner.deleted_at)
                    if deadline is None:
                        # No deadline configured: deletion is considered mature.
                        continue
                    if deleted is None or deleted > deadline:
                        info.pin_reasons.append(
                            f"deleted file {owner.id} deleted_at="
                            f"{owner.deleted_at} is after deletion_deadline="
                            f"{deadline_iso} (retention not matured) at block {lbn}"
                        )
                else:
                    info.pin_reasons.append(
                        f"live file {owner.id} references block {lbn}"
                    )
        blocks[lbn] = info

    eligible = [lbn for lbn, info in blocks.items() if info.eligible]
    intervals = coalesce(eligible)
    return RefAnalysis(
        block_size=bs,
        block_count=block_count,
        deadline_iso=deadline_iso,
        blocks=blocks,
        intervals=intervals,
        warnings=warnings,
    )


def summarize_reference(analysis: RefAnalysis) -> dict[str, Any]:
    """JSON-serializable reference summary for plans and reports."""
    pinned_by_snapshot: list[dict[str, Any]] = []
    pinned_by_live_file: list[dict[str, Any]] = []
    pinned_by_deadline: list[dict[str, Any]] = []
    pinned_by_other: list[dict[str, Any]] = []
    for lbn in analysis.pinned_lbns:
        info = analysis.blocks[lbn]
        entry = {"lbn": lbn, "reasons": info.pin_reasons}
        joined = " | ".join(info.pin_reasons)
        if "snapshot" in joined:
            pinned_by_snapshot.append(entry)
        if "live file" in joined:
            pinned_by_live_file.append(entry)
        if "after deletion_deadline" in joined or "lacks deleted_at":
            pinned_by_deadline.append(entry)
        if "external" in joined:
            pinned_by_other.append(entry)
    return {
        "block_size": analysis.block_size,
        "total_blocks": analysis.block_count,
        "eligible_blocks": len(analysis.eligible_lbns),
        "pinned_blocks": len(analysis.pinned_lbns),
        "deletion_deadline": analysis.deadline_iso,
        "intervals": [iv.to_dict() for iv in analysis.intervals],
        "pinned_by_snapshot": pinned_by_snapshot,
        "pinned_by_live_file": pinned_by_live_file,
        "pinned_by_deadline": pinned_by_deadline,
        "pinned_by_external": pinned_by_other,
        "warnings": analysis.warnings,
    }
