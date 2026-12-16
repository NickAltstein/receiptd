#!/usr/bin/env python3
"""Head-to-head cold-start ledger verification benchmark: Python vs Rust.

Generates a signed synthetic receiptd ledger (default 50 receipts) and compares:
  1. `python3 tools/verify_standalone.py --ledger ... --allow-unanchored`
  2. `rust/receiptd-verify/target/release/receiptd-verify --ledger ... --allow-unanchored`

Reports median, mean, p95, p99 latency in milliseconds and speedup ratio.
"""
from __future__ import annotations

import argparse
import json
import os
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from receiptd.crypto import get_signing_key, sha256_hex
from receiptd.ledger import GENESIS_HASH, build_signed_receipt


def _summarize(samples: list[float], decimals: int = 2) -> dict[str, float]:
    s = sorted(samples)
    n = len(s)
    return {
        "median_ms": round(statistics.median(s), decimals),
        "mean_ms": round(statistics.mean(s), decimals),
        "p95_ms": round(s[min(n - 1, int(n * 0.95))], decimals),
        "p99_ms": round(s[min(n - 1, int(n * 0.99))], decimals),
    }


def _generate_ledger(ledger_path: Path, key_dir: Path, count: int) -> Path:
    old = os.environ.get("RECEIPTD_KEY_DIR")
    os.environ["RECEIPTD_KEY_DIR"] = str(key_dir)
    try:
        sk = get_signing_key()
    finally:
        if old is None:
            os.environ.pop("RECEIPTD_KEY_DIR", None)
        else:
            os.environ["RECEIPTD_KEY_DIR"] = old

    prev = GENESIS_HASH
    lines: list[str] = []
    policy_hash = sha256_hex(b"benchmark-policy")
    for seq in range(1, count + 1):
        rec = build_signed_receipt(
            sk=sk,
            seq=seq,
            ts=datetime.now(timezone.utc).isoformat(),
            session_id="bench-session",
            tool="Bash",
            args_sha256=sha256_hex(f"cmd-{seq}".encode("utf-8")),
            decision="allow" if seq % 5 != 0 else "deny",
            rule_ids=[] if seq % 5 != 0 else ["POL-01"],
            blast_radius=10 if seq % 5 != 0 else 90,
            reason="allowed" if seq % 5 != 0 else "blocked",
            policy_sha256=policy_hash,
            prev_hash=prev,
        )
        prev = rec["hash"]
        lines.append(json.dumps(rec))
    ledger_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    pub_path = key_dir / "receiptd_ed25519.pub.pem"
    return pub_path


def _bench_cmd(cmd: list[str], iterations: int) -> list[float]:
    samples: list[float] = []
    for _ in range(iterations):
        t0 = time.perf_counter()
        res = subprocess.run(cmd, capture_output=True, text=True)
        t1 = time.perf_counter()
        if res.returncode != 0:
            raise RuntimeError(f"Command failed ({res.returncode}): {' '.join(cmd)}\n{res.stderr}\n{res.stdout}")
        samples.append((t1 - t0) * 1000.0)
    return samples


def main() -> int:
    parser = argparse.ArgumentParser(description="Benchmark Python vs Rust receiptd ledger verification")
    parser.add_argument("--receipts", type=int, default=50)
    parser.add_argument("--iterations", type=int, default=30)
    parser.add_argument(
        "--rust-bin",
        default=str(Path(__file__).resolve().parent.parent / "rust" / "receiptd-verify" / "target" / "release" / "receiptd-verify"),
    )
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    py_script = repo_root / "tools" / "verify_standalone.py"
    rust_bin = Path(args.rust_bin)
    if not rust_bin.is_file():
        print(f"Rust binary not found at {rust_bin}. Build it with: cargo build --release --manifest-path rust/receiptd-verify/Cargo.toml", file=sys.stderr)
        return 2

    with tempfile.TemporaryDirectory(prefix="receiptd-rust-bench-") as tmp:
        tmp_path = Path(tmp)
        key_dir = tmp_path / "keys"
        ledger = tmp_path / "receipts.jsonl"
        pub_path = _generate_ledger(ledger, key_dir, args.receipts)

        py_cmd = [sys.executable, str(py_script), "--ledger", str(ledger), "--pubkey", str(pub_path), "--allow-unanchored"]
        rs_cmd = [str(rust_bin), "--ledger", str(ledger), "--pubkey", str(pub_path), "--allow-unanchored"]

        # Warmup
        _bench_cmd(py_cmd, 2)
        _bench_cmd(rs_cmd, 2)

        py_samples = _bench_cmd(py_cmd, args.iterations)
        rs_samples = _bench_cmd(rs_cmd, args.iterations)

    py_stats = _summarize(py_samples)
    rs_stats = _summarize(rs_samples)
    speedup = round(py_stats["median_ms"] / max(rs_stats["median_ms"], 0.001), 2)

    report = {
        "receipts": args.receipts,
        "iterations": args.iterations,
        "python_verify_standalone": py_stats,
        "rust_receiptd_verify": rs_stats,
        "median_speedup_x": speedup,
    }
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
