"""Out-of-band signed Merkle-root checkpoint witness for receiptd ledgers.

Closes the local-host-compromise gap by exporting a compact, Ed25519-signed
witness bundle that binds a ledger's receipt range (1..to_seq), Merkle root,
and head hash. Publishing this bundle out-of-band (e.g. git tag, CI artifact,
S3 Object Lock, or transparency log) lets offline verifiers detect tail
truncation or history rewrites even if local `ledger_state.json` is forged.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .crypto import (
    SigningKey,
    canonical_json_subset,
    get_pubkey_id,
    merkle_root,
    verify_ed25519,
)

WITNESS_SIGNABLE_FIELDS = (
    "from_seq",
    "head_hash",
    "merkle_root",
    "pubkey_id",
    "to_seq",
    "ts",
    "v",
)


def _read_receipt_hashes(ledger_path: Path) -> list[tuple[int, str]]:
    if not ledger_path.is_file():
        raise FileNotFoundError(f"Ledger not found: {ledger_path}")
    out: list[tuple[int, str]] = []
    with ledger_path.open("r", encoding="utf-8") as handle:
        for line_num, line in enumerate(handle, 1):
            stripped = line.strip()
            if not stripped:
                continue
            entry = json.loads(stripped)
            if not isinstance(entry, dict):
                raise ValueError(f"Line {line_num} is not a JSON object")
            if entry.get("type") == "checkpoint":
                continue
            seq = int(entry.get("seq", len(out) + 1))
            r_hash = str(entry.get("hash") or entry.get("receipt_sha256") or "")
            if not r_hash:
                raise ValueError(f"Receipt #{seq} is missing hash")
            out.append((seq, r_hash))
    return out


def create_witness(
    ledger_path: Path,
    sk: SigningKey,
    *,
    ts: str | None = None,
) -> dict[str, Any]:
    """Create a signed out-of-band witness bundle sealing all receipts in ledger_path."""
    receipts = _read_receipt_hashes(ledger_path)
    if not receipts:
        raise ValueError("Cannot create witness for an empty ledger")

    seqs = [seq for seq, _ in receipts]
    hashes = [h for _, h in receipts]
    bundle: dict[str, Any] = {
        "v": 1,
        "type": "receiptd.witness",
        "ts": ts or datetime.now(timezone.utc).isoformat(),
        "from_seq": seqs[0],
        "to_seq": seqs[-1],
        "receipt_count": len(receipts),
        "merkle_root": merkle_root(hashes),
        "head_hash": hashes[-1],
        "pubkey_id": get_pubkey_id(sk),
    }
    msg = canonical_json_subset(bundle, WITNESS_SIGNABLE_FIELDS)
    bundle["sig"] = sk.sign(msg)
    return bundle


def verify_witness(
    witness: dict[str, Any],
    ledger_path: Path,
    *,
    public_key: str,
) -> tuple[bool, str]:
    """Verify a signed witness bundle against a ledger file.

    Returns `(ok, detail_message)`. Fails closed on any signature mismatch,
    tail truncation, head-hash mismatch, or Merkle-root divergence.
    """
    sig = witness.get("sig")
    if not isinstance(sig, str) or not sig:
        return False, "Witness bundle is unsigned (missing sig)"

    msg = canonical_json_subset(witness, WITNESS_SIGNABLE_FIELDS)
    if not verify_ed25519(public_key, sig, msg):
        return False, "Invalid Ed25519 signature on witness bundle"

    try:
        receipts = _read_receipt_hashes(ledger_path)
    except Exception as exc:
        return False, f"Failed to read ledger: {exc}"

    from_seq = int(witness.get("from_seq", 0))
    to_seq = int(witness.get("to_seq", 0))
    expected_root = str(witness.get("merkle_root", ""))
    expected_head = str(witness.get("head_hash", ""))

    by_seq = {seq: h for seq, h in receipts}
    if len(receipts) < to_seq or to_seq not in by_seq:
        return (
            False,
            f"Ledger tail truncation detected: witness seals up to sequence #{to_seq}, "
            f"but ledger only has {len(receipts)} receipts",
        )

    range_hashes: list[str] = []
    for seq in range(from_seq, to_seq + 1):
        if seq not in by_seq:
            return False, f"Witness range {from_seq}..{to_seq} missing receipt sequence #{seq}"
        range_hashes.append(by_seq[seq])

    actual_head = by_seq[to_seq]
    if actual_head != expected_head:
        return (
            False,
            f"Witness head hash mismatch at sequence #{to_seq}: "
            f"expected {expected_head[:16]}..., got {actual_head[:16]}...",
        )

    actual_root = merkle_root(range_hashes)
    if actual_root != expected_root:
        return (
            False,
            f"Witness Merkle root mismatch for range {from_seq}..{to_seq}: "
            f"expected {expected_root[:16]}..., got {actual_root[:16]}...",
        )

    return True, f"WITNESS VALID: sequences {from_seq}..{to_seq} match signed Merkle root {expected_root[:16]}..."
