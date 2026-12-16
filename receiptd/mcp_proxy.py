"""Fail-closed MCP (Model Context Protocol) stdio proxy for receiptd.

Sits between any MCP client (Claude Code, Cursor, Codex, custom agents) and
an upstream MCP server speaking newline-delimited JSON-RPC 2.0 over stdio.

Every `tools/call` request is:
  1. Normalized to a receiptd PreToolUse payload (`tool_name = mcp__<server>__<tool>`).
  2. Evaluated through `evaluate_payload` against the loaded HookPolicy.
  3. Signed with Ed25519 and appended to the hash-chained ledger.
  4. Forwarded to the upstream MCP server only when decision == "allow".

Any parse error, policy load failure, or signing failure fails closed:
the upstream server is never called and a JSON-RPC error (-32001) is returned.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, TextIO

from .crypto import SigningKey, canonical_json, get_signing_key, sha256_hex
from .hooks.claude_code_gate import (
    HookPolicy,
    default_policy_path,
    evaluate_payload,
    load_policy_file,
)
from .ledger import (
    append_ledger_entry,
    build_signed_receipt,
    build_unsigned_signing_error_receipt,
    lock_ledger,
    read_ledger_state,
    record_ledger_anchor,
)

MCP_POLICY_DENIED_CODE = -32001


def normalize_mcp_tool_call(
    request: dict[str, Any],
    *,
    server_name: str,
    session_id: str = "mcp-default",
) -> dict[str, Any]:
    """Convert an MCP JSON-RPC `tools/call` request into a receiptd hook payload."""
    params = request.get("params")
    if not isinstance(params, dict):
        raise ValueError("MCP tools/call params must be a JSON object")
    raw_tool = params.get("name")
    if not isinstance(raw_tool, str) or not raw_tool.strip():
        raise ValueError("MCP tools/call params.name must be a non-empty string")
    arguments = params.get("arguments", {})
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        raise ValueError("MCP tools/call params.arguments must be a JSON object")

    safe_server = server_name.strip().replace(" ", "_") or "mcp"
    tool_name = f"mcp__{safe_server}__{raw_tool.strip()}"
    return {
        "tool_name": tool_name,
        "tool_input": arguments,
        "session_id": session_id,
    }


def make_jsonrpc_deny_response(
    request_id: Any,
    *,
    reason: str,
    rule_ids: list[str],
    receipt_seq: int | None = None,
) -> dict[str, Any]:
    """Build a JSON-RPC 2.0 error response for a policy-blocked MCP tool call."""
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {
            "code": MCP_POLICY_DENIED_CODE,
            "message": f"Blocked by receiptd policy: {reason}",
            "data": {
                "decision": "deny",
                "rule_ids": rule_ids,
                "receipt_seq": receipt_seq,
            },
        },
    }


class MCPPolicyGate:
    """Evaluates and records signed receipts for MCP `tools/call` frames."""

    def __init__(
        self,
        *,
        server_name: str,
        ledger_path: Path,
        policy_path: Path | None = None,
        session_id: str = "mcp-default",
        key_dir: Path | None = None,
    ) -> None:
        self.server_name = server_name
        self.ledger_path = Path(ledger_path)
        self.session_id = session_id
        self.key_dir = Path(key_dir) if key_dir else None

        chosen_policy = Path(policy_path) if policy_path else default_policy_path()
        self.policy_path = chosen_policy
        self.policy: HookPolicy | None = None
        self.policy_sha256: str = ""
        self.policy_error: str | None = None
        try:
            raw_bytes, loaded = load_policy_file(chosen_policy)
            self.policy = loaded
            self.policy_sha256 = sha256_hex(raw_bytes)
        except Exception as exc:
            self.policy_error = f"Policy load failure: {exc}"

    def _load_key(self) -> SigningKey | None:
        old = os.environ.get("RECEIPTD_KEY_DIR")
        if self.key_dir is not None:
            os.environ["RECEIPTD_KEY_DIR"] = str(self.key_dir)
        try:
            return get_signing_key()
        except Exception:
            return None
        finally:
            if self.key_dir is not None:
                if old is None:
                    os.environ.pop("RECEIPTD_KEY_DIR", None)
                else:
                    os.environ["RECEIPTD_KEY_DIR"] = old

    def inspect_frame(self, raw_line: str) -> tuple[bool, dict[str, Any] | None]:
        """Inspect one JSON-RPC line from the MCP client.

        Returns `(forward_to_upstream, optional_error_response)`.
        Non-`tools/call` frames (initialize, tools/list, notifications) pass through.
        Malformed JSON or policy/signing errors on `tools/call` fail closed.
        """
        try:
            msg = json.loads(raw_line)
        except json.JSONDecodeError as exc:
            return False, make_jsonrpc_deny_response(
                None,
                reason=f"Malformed JSON-RPC frame: {exc}",
                rule_ids=["MCP-PARSE-ERROR"],
            )

        if not isinstance(msg, dict):
            return False, make_jsonrpc_deny_response(
                None,
                reason="JSON-RPC frame must be an object",
                rule_ids=["MCP-PARSE-ERROR"],
            )

        if msg.get("method") != "tools/call":
            return True, None

        req_id = msg.get("id")
        try:
            payload = normalize_mcp_tool_call(
                msg,
                server_name=self.server_name,
                session_id=self.session_id,
            )
        except ValueError as exc:
            return False, make_jsonrpc_deny_response(
                req_id,
                reason=str(exc),
                rule_ids=["MCP-INVALID-PARAMS"],
            )

        if self.policy is None:
            blocked = True
            score = 100
            triggered = ["POL-00:POLICY_LOAD_FAILED"]
            reason = self.policy_error or "Policy not loaded"
        else:
            try:
                blocked, score, triggered = evaluate_payload(
                    payload,
                    self.policy,
                    protected_paths=(
                        self.policy_path.resolve(),
                        self.ledger_path.resolve().parent,
                    ),
                )
                reason = f"triggered rules: {', '.join(triggered)}" if blocked else "allowed"
            except Exception as exc:
                blocked = True
                score = 100
                triggered = ["POL-00:EVAL_ERROR"]
                reason = f"Policy evaluation error: {exc}"

        sk = self._load_key()
        args_sha256 = sha256_hex(canonical_json(payload["tool_input"]))
        ts = datetime.now(timezone.utc).isoformat()

        with lock_ledger(self.ledger_path):
            prev_hash, _, receipt_count, _, _ = read_ledger_state(self.ledger_path)
            seq = receipt_count + 1
            if sk is None:
                # Fail closed: signing failure always forces deny.
                blocked = True
                triggered = list(dict.fromkeys(triggered + ["SIGNING_ERROR"]))
                reason = "Signing key unavailable (fail-closed)"
                rec = build_unsigned_signing_error_receipt(
                    v=1,
                    seq=seq,
                    ts=ts,
                    session_id=self.session_id,
                    tool=payload["tool_name"],
                    args_sha256=args_sha256,
                    rule_ids=triggered,
                    blast_radius=100,
                    reason=reason,
                    policy_sha256=self.policy_sha256,
                    prev_hash=prev_hash,
                )
                append_ledger_entry(self.ledger_path, rec)
            else:
                decision = "deny" if blocked else "allow"
                rec = build_signed_receipt(
                    sk=sk,
                    v=1,
                    seq=seq,
                    ts=ts,
                    session_id=self.session_id,
                    tool=payload["tool_name"],
                    args_sha256=args_sha256,
                    decision=decision,
                    rule_ids=triggered,
                    blast_radius=score,
                    reason=reason,
                    policy_sha256=self.policy_sha256,
                    prev_hash=prev_hash,
                )
                append_ledger_entry(self.ledger_path, rec)
                record_ledger_anchor(
                    seq,
                    rec["hash"],
                    ledger_path=self.ledger_path,
                    key_dir=self.key_dir,
                    sk=sk,
                )

        if blocked:
            return False, make_jsonrpc_deny_response(
                req_id,
                reason=reason,
                rule_ids=triggered,
                receipt_seq=seq,
            )
        return True, None


def run_stdio_proxy(
    upstream_cmd: list[str],
    *,
    gate: MCPPolicyGate,
    client_in: TextIO | None = None,
    client_out: TextIO | None = None,
) -> int:
    """Spawn upstream MCP server and proxy newline-delimited JSON-RPC frames."""
    cin = client_in or sys.stdin
    cout = client_out or sys.stdout
    out_lock = threading.Lock()

    proc = subprocess.Popen(
        upstream_cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=sys.stderr,
        text=True,
        bufsize=1,
    )
    assert proc.stdin is not None and proc.stdout is not None

    def _pump_upstream() -> None:
        assert proc.stdout is not None
        for line in proc.stdout:
            with out_lock:
                cout.write(line)
                cout.flush()

    pump = threading.Thread(target=_pump_upstream, daemon=True)
    pump.start()

    try:
        for raw_line in cin:
            stripped = raw_line.strip()
            if not stripped:
                continue
            allow, err_resp = gate.inspect_frame(stripped)
            if allow:
                proc.stdin.write(stripped + "\n")
                proc.stdin.flush()
            elif err_resp is not None:
                with out_lock:
                    cout.write(json.dumps(err_resp, separators=(",", ":")) + "\n")
                    cout.flush()
    finally:
        try:
            proc.stdin.close()
        except OSError:
            pass
        pump.join(timeout=5)
        proc.wait(timeout=5)

    return int(proc.returncode or 0)
