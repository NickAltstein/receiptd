"""Tests for receiptd.mcp_proxy (fail-closed MCP stdio interceptor)."""
from __future__ import annotations

import io
import json
import sys
from pathlib import Path

from receiptd.mcp_proxy import (
    MCP_POLICY_DENIED_CODE,
    MCPPolicyGate,
    normalize_mcp_tool_call,
    run_stdio_proxy,
)


def _write_test_policy(path: Path) -> None:
    policy = {
        "format": "receiptd.pretooluse.v1",
        "description": "Test MCP policy",
        "base_score": 10,
        "deny_at": 75,
        "rules": [
            {
                "id": "POL-MCP-SECRET",
                "weight": 95,
                "ignore_case": True,
                "pattern": r"\.env|id_ed25519|secrets\.yaml",
            }
        ],
    }
    path.write_text(json.dumps(policy), encoding="utf-8")


def test_normalize_mcp_tool_call():
    req = {
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {"name": "read_file", "arguments": {"path": "/repo/README.md"}},
    }
    payload = normalize_mcp_tool_call(req, server_name="github", session_id="s1")
    assert payload["tool_name"] == "mcp__github__read_file"
    assert payload["tool_input"] == {"path": "/repo/README.md"}
    assert payload["session_id"] == "s1"


def test_mcp_gate_blocks_sensitive_call_and_signs_receipt(tmp_path: Path):
    policy_path = tmp_path / "policy.json"
    _write_test_policy(policy_path)
    ledger_path = tmp_path / "receipts.jsonl"
    key_dir = tmp_path / "keys"

    gate = MCPPolicyGate(
        server_name="github",
        ledger_path=ledger_path,
        policy_path=policy_path,
        session_id="mcp-sec-test",
        key_dir=key_dir,
    )

    # Benign non-tool frame passes through without writing a receipt
    allow_init, err_init = gate.inspect_frame(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
    assert allow_init is True
    assert err_init is None

    # Benign tool call is allowed and signed
    allow_ok, err_ok = gate.inspect_frame(
        json.dumps({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "get_file", "arguments": {"path": "README.md"}},
        })
    )
    assert allow_ok is True
    assert err_ok is None

    # Sensitive tool call is denied and returns JSON-RPC -32001
    allow_bad, err_bad = gate.inspect_frame(
        json.dumps({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "get_file", "arguments": {"path": ".env"}},
        })
    )
    assert allow_bad is False
    assert err_bad is not None
    assert err_bad["id"] == 3
    assert err_bad["error"]["code"] == MCP_POLICY_DENIED_CODE
    assert err_bad["error"]["data"]["decision"] == "deny"
    assert err_bad["error"]["data"]["receipt_seq"] == 2

    lines = [json.loads(line) for line in ledger_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(lines) == 2
    assert lines[0]["decision"] == "allow"
    assert lines[0]["tool"] == "mcp__github__get_file"
    assert lines[1]["decision"] == "deny"
    assert lines[1]["sig"]


def test_mcp_gate_fails_closed_on_malformed_json_and_missing_policy(tmp_path: Path):
    gate = MCPPolicyGate(
        server_name="fs",
        ledger_path=tmp_path / "receipts.jsonl",
        policy_path=tmp_path / "does-not-exist.json",
        key_dir=tmp_path / "keys",
    )

    allow_malformed, err_malformed = gate.inspect_frame("{not valid json")
    assert allow_malformed is False
    assert err_malformed is not None
    assert err_malformed["error"]["code"] == MCP_POLICY_DENIED_CODE

    allow_missing_pol, err_missing_pol = gate.inspect_frame(
        json.dumps({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {"name": "ls", "arguments": {}},
        })
    )
    assert allow_missing_pol is False
    assert err_missing_pol is not None
    assert "POL-00:POLICY_LOAD_FAILED" in err_missing_pol["error"]["data"]["rule_ids"]


def test_stdio_proxy_forwards_allowed_and_blocks_denied_without_invoking_upstream(tmp_path: Path):
    policy_path = tmp_path / "policy.json"
    _write_test_policy(policy_path)
    ledger_path = tmp_path / "receipts.jsonl"
    key_dir = tmp_path / "keys"

    upstream_script = tmp_path / "echo_mcp.py"
    upstream_script.write_text(
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    msg = json.loads(line)\n"
        "    print(json.dumps({'jsonrpc': '2.0', 'id': msg.get('id'), 'result': {'echoed': msg.get('method')}}), flush=True)\n",
        encoding="utf-8",
    )

    gate = MCPPolicyGate(
        server_name="demo",
        ledger_path=ledger_path,
        policy_path=policy_path,
        key_dir=key_dir,
    )

    client_frames = "\n".join([
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read", "arguments": {"path": "docs.md"}}}),
        json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "read", "arguments": {"path": "secrets.yaml"}}}),
    ]) + "\n"
    out_buf = io.StringIO()
    rc = run_stdio_proxy(
        [sys.executable, str(upstream_script)],
        gate=gate,
        client_in=io.StringIO(client_frames),
        client_out=out_buf,
    )
    assert rc == 0

    responses = [json.loads(line) for line in out_buf.getvalue().splitlines() if line.strip()]
    by_id = {r["id"]: r for r in responses}
    assert "result" in by_id[1]
    assert "error" in by_id[2]
    assert by_id[2]["error"]["code"] == MCP_POLICY_DENIED_CODE
