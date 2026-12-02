"""Verification credentials: sealed per-interval receipts and whole-disk certs.

Each credential is a JSON record whose ``receipt_hash``/``cert_hash`` is the
SHA-256 of the canonical encoding of all other fields.  Receipts additionally
form a hash chain via ``prev_receipt_hash``.  An optional HMAC-SHA256 key
(``signature``) binds the credential to a signer; verification can run
without the key for hash/chain/disk checks and with the key for authenticity.
"""

from __future__ import annotations

import hashlib
import hmac
from typing import Any

from .model import GENESIS_HASH, canonical_json, sha256_hex


def seal(record: dict[str, Any], *, hash_field: str, key: bytes | None = None) -> dict[str, Any]:
    """Return a copy of ``record`` with ``hash_field`` (and optional signature)."""
    body = {
        k: v
        for k, v in record.items()
        if k not in ("receipt_hash", "cert_hash", "signature")
    }
    digest = sha256_hex(canonical_json(body))
    sealed = dict(body)
    sealed[hash_field] = digest
    if key is not None:
        sealed["signature"] = hmac.new(
            key, digest.encode("ascii"), hashlib.sha256
        ).hexdigest()
    return sealed


def verify_seal(
    record: dict[str, Any], *, hash_field: str, key: bytes | None = None
) -> tuple[bool, str]:
    """Verify the self-hash and optional HMAC of a sealed record."""
    claimed = record.get(hash_field)
    if not claimed:
        return False, f"missing {hash_field}"
    body = {
        k: v
        for k, v in record.items()
        if k not in ("receipt_hash", "cert_hash", "signature")
    }
    expected = sha256_hex(canonical_json(body))
    if not hmac.compare_digest(str(claimed), expected):
        return False, f"{hash_field} mismatch (record tampered or malformed)"
    sig = record.get("signature")
    if sig:
        if key is None:
            return True, "self-hash ok; HMAC signature present but no key supplied"
        expected_sig = hmac.new(
            key, str(claimed).encode("ascii"), hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(str(sig), expected_sig):
            return False, "HMAC signature mismatch"
        return True, "self-hash and HMAC signature ok"
    if key is not None:
        return False, "key supplied but record has no HMAC signature"
    return True, "self-hash ok (no signature)"


def verify_receipt_chain(
    receipts: list[dict[str, Any]], *, key: bytes | None = None
) -> list[dict[str, Any]]:
    """Verify seals and the prev-hash chain. Returns per-receipt check results."""
    results: list[dict[str, Any]] = []
    prev = GENESIS_HASH
    for i, rec in enumerate(receipts):
        rid = rec.get("receipt_id", f"#{i}")
        ok, msg = verify_seal(rec, hash_field="receipt_hash", key=key)
        chain_ok = rec.get("prev_receipt_hash") == prev
        if not chain_ok:
            ok = False
            msg = f"{msg}; chain link broken: prev={rec.get('prev_receipt_hash')} expected={prev}"
        results.append(
            {
                "receipt_id": rid,
                "index": i,
                "seal_ok": ok and "mismatch" not in msg and "signature mismatch" not in msg,
                "chain_ok": chain_ok,
                "detail": msg,
            }
        )
        prev = rec.get("receipt_hash") or prev
    return results


def load_signing_key(path: str | None) -> bytes | None:
    if not path:
        return None
    with open(path, "rb") as fh:
        return fh.read()
