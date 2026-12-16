"""Cross-language parity tests between Python receiptd ledger and Rust receiptd-verify."""
from __future__ import annotations

import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path

import pytest

from receiptd.crypto import get_signing_key, sha256_hex
from receiptd.ledger import (
    GENESIS_HASH,
    build_signed_checkpoint,
    build_signed_receipt,
    record_ledger_anchor,
)

RUST_BIN = Path(__file__).resolve().parent.parent / "rust" / "receiptd-verify" / "target" / "release" / "receiptd-verify"


@pytest.mark.skipif(not RUST_BIN.is_file(), reason="rust/receiptd-verify release binary not built")
def test_rust_verifier_matches_python_ledger_and_catches_tamper(tmp_path: Path):
    key_dir = tmp_path / "keys"
    sk = get_signing_key(key_dir=key_dir)
    ledger = tmp_path / "receipts.jsonl"

    prev = GENESIS_HASH
    receipts: list[dict] = []
    for seq in range(1, 4):
        rec = build_signed_receipt(
            sk=sk,
            seq=seq,
            ts=datetime.now(timezone.utc).isoformat(),
            session_id="rust-parity",
            tool="Bash",
            args_sha256=sha256_hex(f"cmd-{seq}".encode("utf-8")),
            decision="allow" if seq != 2 else "deny",
            rule_ids=[] if seq != 2 else ["POL-01"],
            blast_radius=10 if seq != 2 else 95,
            reason="allowed" if seq != 2 else "blocked",
            policy_sha256=sha256_hex(b"policy"),
            prev_hash=prev,
        )
        prev = rec["hash"]
        receipts.append(rec)

    cp = build_signed_checkpoint(
        sk=sk,
        from_seq=1,
        to_seq=3,
        leaf_hashes=[r["hash"] for r in receipts],
        prev_checkpoint_hash=GENESIS_HASH,
    )
    entries = [*receipts, cp]
    ledger.write_text("\n".join(json.dumps(e) for e in entries) + "\n", encoding="utf-8")
    record_ledger_anchor(3, receipts[-1]["hash"], ledger_path=ledger, key_dir=key_dir, sk=sk)

    ok = subprocess.run(
        [str(RUST_BIN), "--ledger", str(ledger), "--key-dir", str(key_dir), "--json"],
        capture_output=True,
        text=True,
    )
    assert ok.returncode == 0, ok.stdout + ok.stderr
    parsed = json.loads(ok.stdout)
    assert parsed["verdict"] == "AUTHENTIC"
    assert parsed["receipts"] == 3
    assert parsed["checkpoints"] == 1

    # 1-byte mutation in receipt #2 must fail closed with exit 2 and name #2
    tampered = tmp_path / "tampered.jsonl"
    tampered.write_text(
        ledger.read_text(encoding="utf-8").replace('"deny"', '"allow"', 1),
        encoding="utf-8",
    )
    bad = subprocess.run(
        [str(RUST_BIN), "--ledger", str(tampered), "--key-dir", str(key_dir), "--allow-unanchored"],
        capture_output=True,
        text=True,
    )
    assert bad.returncode == 2
    assert "#2" in bad.stdout
