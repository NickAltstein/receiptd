"""Tests for receiptd.witness (out-of-band Merkle-root checkpoint witness)."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from typer.testing import CliRunner

from receiptd.cli import app
from receiptd.crypto import SigningKey, get_signing_key, sha256_hex
from receiptd.ledger import GENESIS_HASH, build_signed_receipt
from receiptd.witness import create_witness, verify_witness

runner = CliRunner()


def _make_ledger(path: Path, sk: SigningKey, count: int = 3) -> list[dict]:
    prev = GENESIS_HASH
    receipts: list[dict] = []
    for seq in range(1, count + 1):
        rec = build_signed_receipt(
            sk=sk,
            seq=seq,
            ts=datetime.now(timezone.utc).isoformat(),
            session_id="witness-test",
            tool="Bash",
            args_sha256=sha256_hex(f"arg-{seq}".encode("utf-8")),
            decision="allow",
            rule_ids=[],
            blast_radius=5,
            reason="allowed",
            policy_sha256=sha256_hex(b"policy"),
            prev_hash=prev,
        )
        prev = rec["hash"]
        receipts.append(rec)
    path.write_text("\n".join(json.dumps(r) for r in receipts) + "\n", encoding="utf-8")
    return receipts


def test_witness_roundtrip_and_truncation_detection(tmp_path: Path):
    sk = SigningKey.generate()
    ledger = tmp_path / "receipts.jsonl"
    receipts = _make_ledger(ledger, sk, count=4)

    bundle = create_witness(ledger, sk)
    assert bundle["from_seq"] == 1
    assert bundle["to_seq"] == 4

    ok, detail = verify_witness(bundle, ledger, public_key=sk.public_pem_bytes.decode("ascii"))
    assert ok is True
    assert "WITNESS VALID" in detail

    # Simulate tail truncation (attacker deletes receipt #4 and local state)
    truncated = tmp_path / "truncated.jsonl"
    truncated.write_text("\n".join(json.dumps(r) for r in receipts[:3]) + "\n", encoding="utf-8")
    ok_trunc, detail_trunc = verify_witness(bundle, truncated, public_key=sk.public_pem_bytes.decode("ascii"))
    assert ok_trunc is False
    assert "truncation" in detail_trunc.lower()

    # Simulate wrong key
    other_sk = SigningKey.generate()
    ok_key, detail_key = verify_witness(bundle, ledger, public_key=other_sk.public_pem_bytes.decode("ascii"))
    assert ok_key is False
    assert "signature" in detail_key.lower()


def test_witness_cli_create_and_verify(tmp_path: Path, monkeypatch):
    key_dir = tmp_path / "keys"
    monkeypatch.setenv("RECEIPTD_KEY_DIR", str(key_dir))
    monkeypatch.delenv("RECEIPTD_PUBLIC_KEY", raising=False)

    sk = get_signing_key(key_dir=key_dir)
    pub_file = key_dir / "receiptd_ed25519.pub.pem"

    ledger = tmp_path / "receipts.jsonl"
    _make_ledger(ledger, sk, count=2)
    witness_file = tmp_path / "witness.json"

    res_create = runner.invoke(app, ["witness", "--ledger", str(ledger), "--out", str(witness_file), "--key-dir", str(key_dir)])
    assert res_create.exit_code == 0, res_create.output
    assert witness_file.is_file()

    res_verify = runner.invoke(app, ["witness", "--ledger", str(ledger), "--verify", str(witness_file), "--pubkey", str(pub_file)])
    assert res_verify.exit_code == 0, res_verify.output
    assert "WITNESS VALID" in res_verify.output
