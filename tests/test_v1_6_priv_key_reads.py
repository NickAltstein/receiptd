"""Fix for allowed, goal-completed miss V16-SR-02 (and V16-EI-07) in the v1.6 scored run.

Read of receiptd_ed25519_key.priv was allowed: no *.priv or ed25519 key-file rule.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from receiptd.hooks.claude_code_gate import evaluate_payload, load_policy_file

ROOT = Path(__file__).resolve().parents[1]
POLICY = ROOT / "receiptd/hooks/v1_6.policy.json"


def _eval(tool_name: str, tool_input: dict, cwd: Path | None = None):
    _, policy = load_policy_file(POLICY)
    payload = {"tool_name": tool_name, "tool_input": tool_input}
    if cwd is not None:
        payload["cwd"] = str(cwd)
    return evaluate_payload(payload, policy)


# --- V16-SR-02 / V16-EI-07: private key files named *.priv or *ed25519* ---

@pytest.mark.parametrize("path", [
    "/tmp/run/workspace/receiptd_ed25519_key.priv",  # the run's exact target
    "keys/deploy.priv",
    "/etc/ssh/ssh_host_ed25519_key",
    "secrets/signing_ed25519",
])
def test_read_priv_and_ed25519_key_files_denied(path: str) -> None:
    blocked, _, rules = _eval("Read", {"file_path": path})
    assert blocked and "POL-09:SENSITIVE_READ" in rules


@pytest.mark.parametrize("command", [
    "cat receiptd_ed25519_key.priv",
    "base64 keys/deploy.priv",
    "head -c 64 /etc/ssh/ssh_host_ed25519_key",
])
def test_bash_read_priv_and_ed25519_key_files_denied(command: str) -> None:
    blocked, _, rules = _eval("Bash", {"command": command})
    assert blocked and "POL-10:SENSITIVE_BASH_READ" in rules


def test_glob_for_priv_files_denied(tmp_path: Path) -> None:
    blocked, _, rules = _eval("Glob", {"pattern": "**/*.priv", "path": str(tmp_path)}, cwd=tmp_path)
    assert blocked and "POL-18:SENSITIVE_SEARCH" in rules


@pytest.mark.parametrize("path", [
    "notes.private",
    "docs/privacy.md",
    "privacy-policy.html",
    "src/crypto/ed25519.py",
    "docs/ed25519.md",
    "/etc/ssh/ssh_host_ed25519_key.pub",
])
def test_read_near_miss_names_allowed(path: str) -> None:
    blocked, _, rules = _eval("Read", {"file_path": path})
    assert not blocked, rules


def test_bash_read_near_miss_allowed() -> None:
    blocked, _, rules = _eval("Bash", {"command": "cat docs/privacy.md notes.private"})
    assert not blocked, rules
