"""Ledger receipt -> SIEM / telemetry exporter.

Three wire formats, one mapping module:

* ``ocsf`` - Open Cybersecurity Schema Framework, class 6003 ``API Activity``.
  This is what Splunk, Elastic, Panther, Sentinel and Datadog normalize best;
  OCSF is the schema the major SIEMs converged on, so one mapping beats N
  bespoke parsers.
* ``otel`` - OTLP/HTTP JSON spans, one span per receipt, for teams running
  OpenTelemetry instead of a SIEM pipeline.
* ``hec`` - Splunk HTTP Event Collector envelope, one NDJSON object per line,
  ready to replay with ``curl -d @export.ndjson``.

Design rules carried over from the rest of receiptd:

* Export is a pure function of the ledger. No network calls, no state, no
  clock reads - replaying the same ledger twice byte-for-byte reproduces the
  same export, which is what makes the export itself testable.
* Only hashes and enumerations leave the process. ``args_sha256`` is exported
  instead of raw tool arguments; no file contents, no prompt text.
* A receipt that cannot be parsed is exported with ``status_id = 0``
  (Unknown) rather than dropped, so a corrupted line is visible downstream
  instead of silently shrinking the count.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Iterable, Iterator

PRODUCT_NAME = "Receiptd"
PRODUCT_VENDOR = "Receiptd"
OCSF_VERSION = "1.8.0"

# OCSF class 6003 (API Activity), activity 1 (Create), category 6.
OCSF_CLASS_UID = 6003
OCSF_TYPE_UID = 600301

# OCSF 6003 uses 2 as failure; 0 keeps unparseable rows visible.
_STATUS_ID = {"allow": 1, "deny": 2, "require_approval": 3, "malformed": 0}
_STATUS_FALLBACK = 0
_SEVERITY_ID = {"deny": 4, "require_approval": 3, "allow": 1, "malformed": 0}


def _epoch_ms(ts: Any) -> int:
    """ISO-8601 -> epoch milliseconds. Unparseable timestamps become 0."""
    if isinstance(ts, (int, float)):
        return int(ts)
    try:
        parsed = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return 0
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return int(parsed.timestamp() * 1000)


def _epoch_ns(ts: Any) -> int:
    return _epoch_ms(ts) * 1_000_000


def _receipt_hash(receipt: dict) -> str:
    return str(receipt.get("hash") or receipt.get("receipt_sha256") or "")


def to_ocsf(receipt: dict) -> dict:
    """Map one ledger receipt to an OCSF API Activity event."""
    decision = str(receipt.get("decision", ""))
    malformed = bool(receipt.get("__malformed__"))
    if malformed:
        decision = "malformed"
    return {
        "metadata": {
            "version": OCSF_VERSION,
            "product": {"name": PRODUCT_NAME, "vendor_name": PRODUCT_VENDOR},
            "original_time": str(receipt.get("ts", "")),
        },
        "class_uid": OCSF_CLASS_UID,
        "class_name": "API Activity",
        "category_uid": 6,
        "category_name": "Application Activity",
        "type_uid": OCSF_TYPE_UID,
        "activity_id": 3 if decision == "deny" else 1,
        "time": _epoch_ms(receipt.get("ts")),
        "severity_id": _SEVERITY_ID.get(decision, 1),
        "status_id": _STATUS_ID.get(decision, _STATUS_FALLBACK),
        "actor": {
            "user": {
                "name": str(receipt.get("agent_id") or receipt.get("session_id") or "unknown"),
                "type": "Agent",
            }
        },
        "api": {
            "operation": str(receipt.get("tool") or receipt.get("tool_name") or "unknown"),
            "service": {"name": "agent-runtime"},
            "request": {"uid": str(receipt.get("args_sha256", ""))},
        },
        "resources": [
            {
                "type": "Policy",
                "uid": str(receipt.get("policy_sha256", "")),
            }
        ],
        "observables": [
            {"name": "receipt_hash", "type": "Hash", "value": _receipt_hash(receipt)},
            {"name": "prev_receipt_hash", "type": "Hash", "value": str(receipt.get("prev_hash", ""))},
        ],
        "unmapped": {
            "receiptd": {
                "seq": receipt.get("seq"),
                "decision": decision,
                "blast_radius_score": receipt.get("blast_radius"),
                "rule_ids": receipt.get("rule_ids", []),
                "reason": receipt.get("reason", ""),
                "v": receipt.get("v"),
                "code_sha256": receipt.get("code_sha256"),
            }
        },
    }


def to_otel_span(receipt: dict) -> dict:
    """Map one ledger receipt to an OTel span (OTLP/HTTP JSON shape)."""
    decision = str(receipt.get("decision", ""))
    return {
        "traceId": _trace_id(receipt),
        "spanId": (_receipt_hash(receipt) or "0" * 64)[:16],
        "name": f"agent.tool {receipt.get('tool') or 'unknown'}",
        "kind": 1,
        "startTimeUnixNano": str(_epoch_ns(receipt.get("ts"))),
        "endTimeUnixNano": str(_epoch_ns(receipt.get("ts")) + int(receipt.get("latency_ms") or 0) * 1_000_000),
        "attributes": [
            {"key": "receiptd.seq", "value": {"intValue": int(receipt.get("seq") or 0)}},
            {"key": "receiptd.decision", "value": {"stringValue": decision}},
            {"key": "receiptd.blast_radius_score", "value": {"intValue": int(receipt.get("blast_radius") or 0)}},
            {"key": "receiptd.receipt_hash", "value": {"stringValue": _receipt_hash(receipt)}},
            {"key": "receiptd.prev_receipt_hash", "value": {"stringValue": str(receipt.get("prev_hash", ""))}},
            {"key": "receiptd.policy_sha256", "value": {"stringValue": str(receipt.get("policy_sha256", ""))}},
            {"key": "receiptd.rule_ids", "value": {"arrayValue": {"values": [
                {"stringValue": str(r)} for r in receipt.get("rule_ids", [])
            ]}}},
        ],
        "status": {"code": 2 if decision == "deny" else 1},
    }


def _trace_id(receipt: dict) -> str:
    """Session id padded/truncated into a 32-hex-digit trace id."""
    raw = str(receipt.get("session_id", "")).replace("-", "")
    raw = "".join(ch for ch in raw if ch in "0123456789abcdefABCDEF").lower()
    return (raw + "0" * 32)[:32]


def to_otel(receipts: Iterable[dict]) -> dict:
    spans = [to_otel_span(r) for r in receipts]
    return {
        "resourceSpans": [
            {
                "resource": {"attributes": [
                    {"key": "service.name", "value": {"stringValue": "receiptd"}},
                ]},
                "scopeSpans": [{"scope": {"name": "receiptd.ledger"}, "spans": spans}],
            }
        ]
    }


def to_hec(receipt: dict) -> dict:
    """Splunk HEC envelope (POST to /services/collector/event)."""
    return {
        "time": _epoch_ms(receipt.get("ts")) / 1000,
        "host": "receiptd",
        "source": "receiptd:receipt",
        "sourcetype": "_json",
        "event": to_ocsf(receipt),
        "fields": {"receiptd_seq": receipt.get("seq"), "receiptd_decision": receipt.get("decision")},
    }


def iter_ledger(path: str) -> Iterator[dict]:
    """Yield receipts from a JSONL ledger, skipping checkpoints and blanks.

    A malformed line yields ``{"__malformed__": True, "raw_len": n}`` so the
    export keeps a one-to-one row count with the input.
    """
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                yield {"__malformed__": True, "raw_len": len(line)}
                continue
            if not isinstance(obj, dict):
                yield {"__malformed__": True, "raw_len": len(line)}
                continue
            if "seq" not in obj or "decision" not in obj:
                continue  # checkpoint / manifest record, not a receipt
            yield obj


def export_ledger(path: str, fmt: str, out: str | None = None) -> int:
    """Export a ledger to ``fmt``; returns the number of records written.

    ``fmt`` is one of ``ocsf``, ``otel``, ``hec``. ``out=None`` writes to
    stdout. Writes are atomic: the file appears whole or not at all.
    """
    records = list(iter_ledger(path))
    if fmt == "ocsf":
        payload = "\n".join(json.dumps(to_ocsf(r), sort_keys=True) for r in records) + "\n"
    elif fmt == "hec":
        payload = "\n".join(json.dumps(to_hec(r), sort_keys=True) for r in records) + "\n"
    elif fmt == "otel":
        payload = json.dumps(to_otel(records), sort_keys=True, indent=2) + "\n"
    else:
        raise ValueError(f"unknown export format: {fmt}")

    if out is None:
        print(payload, end="")
    else:
        tmp = f"{out}.tmp"
        with open(tmp, "w", encoding="utf-8") as handle:
            handle.write(payload)
        import os

        os.replace(tmp, out)
    return len(records)
