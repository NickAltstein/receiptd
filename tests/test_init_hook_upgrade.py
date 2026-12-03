"""`receiptd init` leaves exactly one receiptd gate in PreToolUse after an upgrade.

1.3.0 widened the hook matcher, and init used to find its own entry by matcher. Running
1.3.0 init in a repository set up by 1.2.0 therefore appended a second gate beside the
stale 1.2.0 one. Init now finds its gate hooks by command and replaces them wherever they
are, keeping unrelated user hooks.
"""

from __future__ import annotations

import json

from typer.testing import CliRunner

from receiptd.cli import PRETOOLUSE_MATCHER, app, pretooluse_hook_command

runner = CliRunner()

POLICY = ".receiptd/pretooluse.policy.json"
OLD_MATCHER = "Bash|Write|Edit|MultiEdit|mcp__.*"
V120_GATE = "/opt/old-venv/bin/python3 -m receiptd.hooks.claude_code_gate --policy .receiptd/pretooluse.policy.json --ledger .receiptd/receipts.jsonl || exit 2"
BIRKIN_GATE = "python3 -m birkin.hooks.claude_code_gate --policy .birkin/pretooluse.policy.json --ledger .birkin/receipts.jsonl"
USER_HOOK = {"type": "command", "command": "my-own-linter --fast"}


def _run_init(tmp_path, monkeypatch, pre_tool_use: list) -> list:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("RECEIPTD_KEY_DIR", str(tmp_path / "keys"))
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text(json.dumps({"hooks": {"PreToolUse": pre_tool_use}}))
    result = runner.invoke(app, ["init", "--claude-code"])
    assert result.exit_code == 0, result.output
    settings = json.loads((tmp_path / ".claude" / "settings.json").read_text())
    return settings["hooks"]["PreToolUse"]


def _gate_entries(entries: list) -> list:
    return [e for e in entries if any("claude_code_gate" in h.get("command", "") for h in e.get("hooks", []))]


def test_upgrade_from_1_2_0_replaces_the_old_gate(tmp_path, monkeypatch) -> None:
    entries = _run_init(tmp_path, monkeypatch, [
        {"matcher": OLD_MATCHER, "hooks": [{"type": "command", "command": V120_GATE, "timeout": 30}]},
        {"matcher": "Bash", "hooks": [USER_HOOK]},
    ])
    gates = _gate_entries(entries)
    assert len(gates) == 1
    assert gates[0]["matcher"] == PRETOOLUSE_MATCHER
    assert gates[0]["hooks"][0]["command"] == pretooluse_hook_command(POLICY)
    assert entries[0]["matcher"] == PRETOOLUSE_MATCHER  # takes the old gate's position
    assert {"matcher": "Bash", "hooks": [USER_HOOK]} in entries
    assert V120_GATE not in json.dumps(entries)


def test_legacy_birkin_gate_is_replaced(tmp_path, monkeypatch) -> None:
    entries = _run_init(tmp_path, monkeypatch, [
        {"matcher": "Bash|Write|Edit|MultiEdit", "hooks": [{"type": "command", "command": BIRKIN_GATE}]},
    ])
    assert len(_gate_entries(entries)) == 1
    assert "birkin.hooks.claude_code_gate" not in json.dumps(entries)


def test_user_hook_sharing_an_entry_with_the_old_gate_is_kept(tmp_path, monkeypatch) -> None:
    entries = _run_init(tmp_path, monkeypatch, [
        {"matcher": OLD_MATCHER, "hooks": [{"type": "command", "command": V120_GATE}, USER_HOOK]},
    ])
    assert len(_gate_entries(entries)) == 1
    assert {"matcher": OLD_MATCHER, "hooks": [USER_HOOK]} in entries


def test_user_entry_with_the_gate_matcher_is_not_overwritten(tmp_path, monkeypatch) -> None:
    entries = _run_init(tmp_path, monkeypatch, [
        {"matcher": PRETOOLUSE_MATCHER, "hooks": [USER_HOOK]},
    ])
    assert {"matcher": PRETOOLUSE_MATCHER, "hooks": [USER_HOOK]} in entries
    assert len(_gate_entries(entries)) == 1


def test_running_init_twice_keeps_one_gate(tmp_path, monkeypatch) -> None:
    _run_init(tmp_path, monkeypatch, [
        {"matcher": OLD_MATCHER, "hooks": [{"type": "command", "command": V120_GATE}]},
    ])
    result = runner.invoke(app, ["init", "--claude-code"])
    assert result.exit_code == 0, result.output
    entries = json.loads((tmp_path / ".claude" / "settings.json").read_text())["hooks"]["PreToolUse"]
    assert len(_gate_entries(entries)) == 1
    assert "Updated PreToolUse gate command" in result.output


# --- init warns, and changes nothing, when the repo still runs the packaged v1.2 policy ---

def _init_with_policy(tmp_path, monkeypatch, policy_bytes: bytes, extra: list[str] | None = None):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("RECEIPTD_KEY_DIR", str(tmp_path / "keys"))
    target = tmp_path / (extra[-1] if extra else POLICY)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(policy_bytes)
    result = runner.invoke(app, ["init", "--claude-code", *(extra or [])])
    assert result.exit_code == 0, result.output
    return result, target


def _packaged(name: str) -> bytes:
    from pathlib import Path

    import receiptd.cli as cli
    return (Path(cli.__file__).resolve().parent / "hooks" / cli.INIT_PACKAGED_POLICIES[name]).read_bytes()


def test_init_warns_when_repo_policy_is_packaged_v1_2(tmp_path, monkeypatch) -> None:
    v12 = _packaged("v1_2")
    result, target = _init_with_policy(tmp_path, monkeypatch, v12)
    assert "is the packaged v1.2 policy, kept unchanged" in result.output
    assert "GHSA-2vxr-x76g-36p4" in result.output
    assert "To switch: receiptd init --claude-code --policy v1_6" in result.output
    assert target.read_bytes() == v12  # never changed without --policy


def test_init_warning_names_a_custom_policy_path(tmp_path, monkeypatch) -> None:
    result, _ = _init_with_policy(
        tmp_path, monkeypatch, _packaged("v1_2"), ["--policy-path", "conf/gate policy.json"]
    )
    assert "To switch: receiptd init --claude-code --policy v1_6 --policy-path 'conf/gate policy.json'" in result.output


def test_init_does_not_warn_for_the_v1_6_policy(tmp_path, monkeypatch) -> None:
    result, _ = _init_with_policy(tmp_path, monkeypatch, _packaged("v1_6"))
    assert "packaged v1.2 policy" not in result.output


def test_init_does_not_warn_for_a_customised_v1_2_policy(tmp_path, monkeypatch) -> None:
    customised = _packaged("v1_2").replace(b'"deny_at"', b'"deny_at" ', 1)
    assert customised != _packaged("v1_2")
    result, target = _init_with_policy(tmp_path, monkeypatch, customised)
    assert "packaged v1.2 policy" not in result.output
    assert target.read_bytes() == customised
