"""Real simulated disk: a regular file operated with pread/pwrite/fsync.

The disk is *not* an in-memory byte array: it is an actual file on disk
(optionally sparse) that the engine reads, writes and fsyncs through normal
OS calls.  A :class:`WriteLayer` sits between the engine and ``os.pwrite``
so the demonstration can inject underlying short writes / stuck writers /
I/O errors while every byte still lands in the real file and is read back.
"""

from __future__ import annotations

import errno
import hashlib
import os
import random
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from .errors import WriteFaultError
from .model import sha256_hex


class WriteLayer(Protocol):
    name: str

    def pwrite(self, fd: int, buf: bytes, offset: int) -> int: ...


class OsWriteLayer:
    """The honest default: one ``os.pwrite`` per call."""

    name = "os-pwrite"

    def pwrite(self, fd: int, buf: bytes, offset: int) -> int:
        return os.pwrite(fd, buf, offset)


@dataclass
class ShortWriteLayer:
    """Fault injection: emulate a layer that accepts only ``max_chunk`` bytes.

    Each underlying call writes at most ``cap`` bytes (``cap`` chosen
    deterministically from a PRNG when ``randomize`` is set, otherwise the
    fixed ``max_chunk``).  The caller sees a short return relative to the
    full buffer it requested — exactly the condition a robust write loop
    must retry through.  All accepted bytes are written to the real fd.
    """

    max_chunk: int = 64
    seed: int | None = None
    min_chunk: int = 1
    randomize: bool = False
    name: str = "short-write-fault"

    def __post_init__(self) -> None:
        if self.max_chunk < 1:
            raise ValueError("max_chunk must be >= 1")
        if self.min_chunk < 1 or self.min_chunk > self.max_chunk:
            raise ValueError("min_chunk must be within [1, max_chunk]")
        self._rng = random.Random(self.seed)
        self.calls = 0
        self.bytes_accepted = 0
        self.short_events = 0

    def _cap(self, requested: int) -> int:
        if not self.randomize:
            return min(requested, self.max_chunk)
        upper = min(requested, self.max_chunk)
        lower = min(self.min_chunk, upper)
        return self._rng.randint(lower, upper)

    def pwrite(self, fd: int, buf: bytes, offset: int) -> int:
        cap = self._cap(len(buf))
        chunk = buf[:cap]
        n = os.pwrite(fd, chunk, offset)
        self.calls += 1
        self.bytes_accepted += n
        if n < len(buf):
            self.short_events += 1
        return n


@dataclass
class ZeroWriteLayer:
    """Fault injection: an underlying layer that makes no progress (returns 0)."""

    name = "zero-write-fault"
    calls: int = 0

    def pwrite(self, fd: int, buf: bytes, offset: int) -> int:
        self.calls += 1
        return 0


@dataclass
class EioWriteLayer:
    """Fault injection: the underlying layer fails with EIO after ``after`` calls."""

    after: int = 0
    name = "eio-write-fault"
    calls: int = 0

    def pwrite(self, fd: int, buf: bytes, offset: int) -> int:
        self.calls += 1
        if self.calls > self.after:
            raise OSError(errno.EIO, "simulated underlying I/O error")
        return os.pwrite(fd, buf, offset)


def make_layer(spec: str | None) -> WriteLayer | None:
    """Build a fault layer from a CLI spec.

    Forms: ``none``/``os``, ``short:<max_chunk>``,
    ``random-short:<seed>:<min>:<max>``, ``zero``, ``eio[:after]``.
    """
    if not spec or spec in ("none", "os", "default"):
        return OsWriteLayer()
    parts = spec.split(":")
    kind = parts[0]
    if kind == "short":
        return ShortWriteLayer(max_chunk=int(parts[1]) if len(parts) > 1 else 64)
    if kind == "random-short":
        seed = int(parts[1]) if len(parts) > 1 else 1
        lo = int(parts[2]) if len(parts) > 2 else 1
        hi = int(parts[3]) if len(parts) > 3 else 64
        return ShortWriteLayer(
            max_chunk=hi, min_chunk=lo, seed=seed, randomize=True
        )
    if kind == "zero":
        return ZeroWriteLayer()
    if kind == "eio":
        return EioWriteLayer(after=int(parts[1]) if len(parts) > 1 else 0)
    raise ValueError(f"unknown write fault spec: {spec!r}")


@dataclass
class WriteStats:
    requested_bytes: int = 0
    written_bytes: int = 0
    syscalls: int = 0
    short_writes: int = 0
    fsyncs: int = 0

    def to_dict(self) -> dict[str, int]:
        return {
            "requested_bytes": self.requested_bytes,
            "written_bytes": self.written_bytes,
            "syscalls": self.syscalls,
            "short_writes": self.short_writes,
            "fsyncs": self.fsyncs,
        }


def block_content(lbn: int, block_size: int, seed: str = "dir-retire-sim") -> bytes:
    """Deterministic, block-distinct content for a simulated disk block."""
    marker = f"DIR-RETIRE-SIM v1 seed={seed} lbn={lbn:06d}\n".encode("ascii")
    body = bytearray()
    counter = 0
    while len(body) < block_size:
        body.extend(
            hashlib.sha256(f"{seed}|block|{lbn}|{counter}".encode()).digest()
        )
        counter += 1
    block = bytes(body[:block_size])
    if len(marker) <= block_size:
        block = marker + block[len(marker) :]
    return block


def create_disk_file(
    path: str | Path,
    size: int,
    block_size: int,
    content_for_block: Any | None = None,
) -> Path:
    """Create a real disk-image file of ``size`` bytes and fill every block.

    ``content_for_block(lbn) -> bytes`` defaults to deterministic
    :func:`block_content`.  The file is created/truncated, extended with
    ``ftruncate`` and written through real ``pwrite`` calls, then fsynced.
    """
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    if size % block_size != 0:
        raise ValueError("disk size must be a multiple of block_size")
    if content_for_block is None:
        content_for_block = lambda lbn: block_content(lbn, block_size)  # noqa: E731
    fd = os.open(str(p), os.O_RDWR | os.O_CREAT | os.O_TRUNC, 0o644)
    try:
        os.ftruncate(fd, size)
        nb = size // block_size
        for lbn in range(nb):
            data = content_for_block(lbn)
            if len(data) != block_size:
                raise ValueError(
                    f"content for block {lbn} is {len(data)} bytes, "
                    f"expected {block_size}"
                )
            view = memoryview(data)
            off = lbn * block_size
            while view:
                n = os.pwrite(fd, view, off)
                if n <= 0:
                    raise WriteFaultError(f"failed to seed block {lbn}")
                off += n
                view = view[n:]
        os.fsync(fd)
    finally:
        os.close(fd)
    return p


class DiskImage:
    """A block-addressed view over a real disk file."""

    def __init__(
        self,
        path: str | Path,
        block_size: int = 4096,
        write_layer: WriteLayer | None = None,
        read_only: bool = False,
    ):
        self.path = Path(path)
        self.block_size = block_size
        flags = os.O_RDONLY if read_only else os.O_RDWR
        self.fd = os.open(str(self.path), flags)
        try:
            st = os.fstat(self.fd)
        except Exception:
            os.close(self.fd)
            raise
        self.size = st.st_size
        if self.size % block_size != 0:
            raise ValueError(
                f"disk {self.path} size {self.size} not a multiple of "
                f"block_size {block_size}"
            )
        self.block_count = self.size // block_size
        self.write_layer = write_layer or OsWriteLayer()
        self.read_only = read_only

    def close(self) -> None:
        if getattr(self, "fd", None) is not None:
            os.close(self.fd)
            self.fd = None  # type: ignore[assignment]

    def __enter__(self) -> "DiskImage":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    # -- raw reads ---------------------------------------------------------

    def read_at(self, offset: int, length: int) -> bytes:
        """Read exactly ``length`` bytes at ``offset`` (retry short reads)."""
        if offset < 0 or length < 0 or offset + length > self.size:
            raise ValueError(
                f"read out of bounds: offset={offset} length={length} size={self.size}"
            )
        chunks: list[bytes] = []
        remaining = length
        off = offset
        while remaining > 0:
            try:
                chunk = os.pread(self.fd, remaining, off)
            except InterruptedError:
                continue
            if not chunk:
                raise WriteFaultError(
                    f"unexpected EOF reading {length} bytes at {offset}"
                )
            chunks.append(chunk)
            off += len(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def read_block(self, lbn: int) -> bytes:
        if not (0 <= lbn < self.block_count):
            raise IndexError(f"lbn {lbn} out of range [0, {self.block_count})")
        return self.read_at(lbn * self.block_size, self.block_size)

    def block_hash(self, lbn: int) -> str:
        return sha256_hex(self.read_block(lbn))

    def block_hashes(self) -> list[str]:
        return [self.block_hash(lbn) for lbn in range(self.block_count)]

    def hash_range(self, start_lbn: int, end_lbn: int) -> str:
        """SHA-256 over the concatenated raw bytes of blocks [start, end)."""
        h = hashlib.sha256()
        for lbn in range(start_lbn, end_lbn):
            h.update(self.read_block(lbn))
        return h.hexdigest()

    def hash_whole_file(self) -> str:
        h = hashlib.sha256()
        off = 0
        while off < self.size:
            chunk = self.read_at(off, min(1 << 20, self.size - off))
            h.update(chunk)
            off += len(chunk)
        return h.hexdigest()

    def merkle_root(self, leaves: list[str] | None = None) -> str:
        """Merkle root over per-block SHA-256 hex leaves."""
        if leaves is None:
            leaves = self.block_hashes()
        level = [bytes.fromhex(x) for x in leaves]
        if not level:
            return sha256_hex(b"")
        while len(level) > 1:
            nxt: list[bytes] = []
            for i in range(0, len(level), 2):
                if i + 1 < len(level):
                    nxt.append(hashlib.sha256(level[i] + level[i + 1]).digest())
                else:
                    # Odd node: duplicate it so the tree is balanced.
                    nxt.append(hashlib.sha256(level[i] + level[i]).digest())
            level = nxt
        return level[0].hex()

    # -- writes ------------------------------------------------------------

    def write_all_at(self, offset: int, data: bytes) -> WriteStats:
        """Write all of ``data`` at ``offset``, retrying underlying short writes.

        A zero-length return or a persistent error aborts with
        :class:`WriteFaultError` instead of looping forever.
        """
        if self.read_only:
            raise PermissionError("disk opened read-only")
        if offset < 0 or offset + len(data) > self.size:
            raise ValueError(
                f"write out of bounds: offset={offset} len={len(data)} "
                f"size={self.size}"
            )
        stats = WriteStats(requested_bytes=len(data))
        view = memoryview(data)
        cur = offset
        while view:
            try:
                n = self.write_layer.pwrite(self.fd, bytes(view), cur)
            except InterruptedError:
                continue
            except OSError as exc:
                raise WriteFaultError(
                    f"write failed at byte {cur}: {exc}"
                ) from exc
            stats.syscalls += 1
            if n == 0:
                raise WriteFaultError(
                    f"underlying write made no progress at byte {cur} "
                    f"(layer={self.write_layer.name})"
                )
            if n < len(view):
                stats.short_writes += 1
            if n > len(view):
                raise WriteFaultError(
                    f"underlying write returned {n} > requested {len(view)}"
                )
            stats.written_bytes += n
            cur += n
            view = view[n:]
        return stats

    def sync(self) -> None:
        if self.read_only:
            return
        os.fsync(self.fd)
        # Count fsyncs via a lightweight attribute on the image when tracked.
        self._fsync_count = getattr(self, "_fsync_count", 0) + 1  # type: ignore[attr-defined]

    @property
    def fsync_count(self) -> int:
        return getattr(self, "_fsync_count", 0)
