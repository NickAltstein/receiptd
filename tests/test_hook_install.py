"""Install-time fail-closed tests for the Claude Code hook command.

Claude Code blocks a PreToolUse hook only on exit 2. A bare ``python3 -m
receiptd.hooks.claude_code_gate`` exits 1 when that ``python3`` cannot import
receiptd (venv, pipx), and the tool call runs. Init must record the
interpreter that has receiptd and refuse to report success unless the
installed command exits 2 on a known-bad call.
"""
from __future__ import annotations

import json
import os
import stat
import shlex
import subprocess
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from receiptd.cli import (
    INIT_PROBE_PAYLOAD,
    INIT_PROBE_RULE_ID,
    app,
    hook_shell_command,
    pretooluse_hook_command,
)
from receiptd.hooks.claude_code_gate import (
    coerce_hook_status,
    evaluate_payload,
    hook_status_from_exception,
    load_policy_file,
    main as gate_main,
)
from receiptd.hooks.claude_code_stop_gate import main as stop_main

REPO_ROOT = Path(__file__).resolve().parent.parent
runner = CliRunner()


def test_coerce_hook_status_only_allows_zero():
    assert coerce_hook_status(0) == 0
    assert coerce_hook_status(2) == 2
    assert coerce_hook_status(1) == 2
    assert coerce_hook_status(127) == 2


def test_system_exit_1_becomes_2():
    assert hook_status_from_exception(SystemExit(1)) == 2
    assert hook_status_from_exception(SystemExit(0)) == 0
    assert hook_status_from_exception(SystemExit(2)) == 2
    assert hook_status_from_exception(RuntimeError("boom")) == 2


def test_gate_main_coerces_unexpected_status(monkeypatch):
    monkeypatch.setattr(
        "receiptd.hooks.claude_code_gate.resolve_deadline_ms",
        lambda environ=None: 60_000,
    )
    monkeypatch.setattr("receiptd.hooks.claude_code_gate._run", lambda: 1)
    assert gate_main() == 2


def test_gate_main_exception_returns_2(monkeypatch):
    monkeypatch.setattr(
        "receiptd.hooks.claude_code_gate.resolve_deadline_ms",
        lambda environ=None: 60_000,
    )

    def boom():
        raise RuntimeError("gate blew up")

    monkeypatch.setattr("receiptd.hooks.claude_code_gate._run", boom)
    assert gate_main() == 2


def test_stop_main_exception_returns_2(monkeypatch):
    def boom():
        raise RuntimeError("stop blew up")

    monkeypatch.setattr("receiptd.hooks.claude_code_stop_gate._main_args", boom)
    assert stop_main() == 2


def test_shell_wrapper_turns_import_failure_into_exit_2():
    missing = hook_shell_command(sys.executable, ["-m", "receiptd.hooks.does_not_exist"])
    denied = subprocess.run(missing, shell=True, capture_output=True, text=True, timeout=30)
    assert denied.returncode == 2

    allowed = hook_shell_command(sys.executable, ["-c", "import sys; sys.exit(0)"])
    ok = subprocess.run(allowed, shell=True, capture_output=True, text=True, timeout=30)
    assert ok.returncode == 0

    absent = hook_shell_command("/nonexistent/receiptd-python", ["-m", "receiptd"])
    missing_bin = subprocess.run(absent, shell=True, capture_output=True, text=True, timeout=30)
    assert missing_bin.returncode == 2


def test_init_command_uses_this_interpreter():
    command = pretooluse_hook_command(".receiptd/pretooluse.policy.json")
    assert f'RECEIPTD_HOOK_RUN="$run" {shlex.quote(sys.executable)} -m receiptd.hooks.claude_code_gate' in command
    assert ".receiptd/receipts.jsonl" in command
    assert "receiptd.hooks.hook_exit" in command
    assert command.endswith("exit 2; }")
    assert not command.startswith("python3 ")


def test_init_refuses_when_probe_does_not_exit_2(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    def fake_probe(policy_path, ledger_path=".birkin/receipts.jsonl", cwd=None):
        return subprocess.CompletedProcess(
            args=["python3"],
            returncode=1,
            stdout="",
            stderr="No module named receiptd",
        )

    monkeypatch.setattr("receiptd.cli.probe_installed_hook", fake_probe)
    result = runner.invoke(app, ["init", "--claude-code"])
    assert result.exit_code == 2
    assert "refused" in result.stderr.lower() or "refused" in result.output.lower()
    assert not (tmp_path / ".claude" / "settings.json").exists()
    assert "initialization complete" not in result.output.lower()


def test_init_refuses_exit_2_without_deny_receipt(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    def fake_probe(policy_path, ledger_path=".birkin/receipts.jsonl", cwd=None):
        return subprocess.CompletedProcess(args=["python3"], returncode=2, stdout="", stderr="")

    monkeypatch.setattr("receiptd.cli.probe_installed_hook", fake_probe)
    result = runner.invoke(app, ["init", "--claude-code"])
    assert result.exit_code == 2
    assert not (tmp_path / ".claude" / "settings.json").exists()


def test_init_probe_blocks_known_bad_call(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("RECEIPTD_KEY_DIR", str(tmp_path / "keys"))
    result = runner.invoke(app, ["init", "--claude-code"])
    assert result.exit_code == 0, result.output
    settings = json.loads((tmp_path / ".claude" / "settings.json").read_text())
    gate = settings["hooks"]["PreToolUse"][0]["hooks"][0]
    assert gate["command"] == pretooluse_hook_command(".receiptd/pretooluse.policy.json")
    assert gate["onFailure"] == "block"
    assert "Stop" not in settings["hooks"]
    ledger = tmp_path / ".receiptd" / "receipts.jsonl"
    lines = [json.loads(line) for line in ledger.read_text().splitlines() if line.strip()]
    assert lines[0]["decision"] == "deny"
    assert lines[0]["session_id"] == INIT_PROBE_PAYLOAD["session_id"]
    assert INIT_PROBE_RULE_ID in lines[0]["rule_ids"]
    assert "Receiptd initialization complete." in result.output
    assert "AuditGPT" not in result.output
    assert "Zero-Trust" not in result.output


def test_init_refuses_error_deny_from_invalid_existing_policy(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("RECEIPTD_KEY_DIR", str(tmp_path / "keys"))
    policy = tmp_path / ".receiptd" / "pretooluse.policy.json"
    policy.parent.mkdir()
    policy.write_text('{"rules": []}', encoding="utf-8")

    result = runner.invoke(app, ["init", "--claude-code"])
    assert result.exit_code == 2
    assert INIT_PROBE_RULE_ID in result.output
    assert "Probe blocked a known-bad tool call" not in result.output
    assert not (tmp_path / ".claude" / "settings.json").exists()
    receipt = json.loads((tmp_path / ".receiptd" / "receipts.jsonl").read_text().splitlines()[0])
    assert receipt["decision"] == "deny"
    assert INIT_PROBE_RULE_ID not in receipt["rule_ids"]


def test_init_selects_v16_for_new_project_and_preserves_existing_policy(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("RECEIPTD_KEY_DIR", str(tmp_path / "keys"))
    (tmp_path / "home" / ".ssh").mkdir(parents=True)

    created = runner.invoke(app, ["init", "--claude-code"])
    assert created.exit_code == 0, created.output
    installed = tmp_path / ".receiptd" / "pretooluse.policy.json"
    v16 = REPO_ROOT / "receiptd/hooks/v1_6.policy.json"
    assert installed.read_bytes() == v16.read_bytes()

    _, policy = load_policy_file(installed)
    assert evaluate_payload({"tool_name": "Read", "tool_input": {"file_path": ".env"}}, policy)[0]
    assert evaluate_payload({
        "tool_name": "Grep", "tool_input": {"pattern": "key", "path": "~/.ssh"},
        "cwd": str(tmp_path),
    }, policy)[0]
    assert not evaluate_payload({"tool_name": "Read", "tool_input": {"file_path": ".env.example"}}, policy)[0]

    custom = installed.read_bytes() + b"\n"
    installed.write_bytes(custom)
    repeated = runner.invoke(app, ["init", "--claude-code"])
    assert repeated.exit_code == 0, repeated.output
    assert installed.read_bytes() == custom


def test_init_explicit_v12_policy_opt_out(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("RECEIPTD_KEY_DIR", str(tmp_path / "keys"))
    installed = tmp_path / ".receiptd" / "pretooluse.policy.json"

    assert runner.invoke(app, ["init", "--claude-code"]).exit_code == 0
    opted_out = runner.invoke(app, ["init", "--policy", "v1_2"])
    assert opted_out.exit_code == 0, opted_out.output
    legacy = REPO_ROOT / "receiptd/hooks/default_pretooluse.policy.json"
    assert installed.read_bytes() == legacy.read_bytes()
    rejected = runner.invoke(app, ["init", "--policy", "unrecognized"])
    assert rejected.exit_code != 0
    assert installed.read_bytes() == legacy.read_bytes()


def test_init_installs_stop_only_with_explicit_test_command(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("RECEIPTD_KEY_DIR", str(tmp_path / "keys"))

    enabled = runner.invoke(app, ["init", "--claude-code", "--test-cmd", "true"])
    assert enabled.exit_code == 0, enabled.output
    settings_path = tmp_path / ".claude" / "settings.json"
    settings = json.loads(settings_path.read_text())
    command = settings["hooks"]["Stop"][0]["hooks"][0]["command"]
    assert "receiptd.hooks.claude_code_stop_gate" in command
    assert "--test-cmd true" in command
    assert subprocess.run(command, shell=True, input="{}", text=True, cwd=tmp_path).returncode == 0

    other_stop = {"hooks": [{"type": "command", "command": "other-stop-hook"}]}
    settings["hooks"]["Stop"].append(other_stop)
    settings_path.write_text(json.dumps(settings))
    disabled = runner.invoke(app, ["init", "--claude-code"])
    assert disabled.exit_code == 0, disabled.output
    settings = json.loads(settings_path.read_text())
    assert settings["hooks"]["Stop"] == [other_stop]


def test_init_rejects_empty_stop_test_command(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    result = runner.invoke(app, ["init", "--claude-code", "--test-cmd", " "])
    assert result.exit_code != 0
    assert not (tmp_path / ".claude" / "settings.json").exists()


def test_init_keeps_existing_birkin_ledger(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("RECEIPTD_KEY_DIR", str(tmp_path / "keys"))
    legacy = tmp_path / ".birkin" / "receipts.jsonl"
    legacy.parent.mkdir()
    legacy.write_text("")
    result = runner.invoke(app, ["init", "--claude-code"])
    assert result.exit_code == 0, result.output
    settings = json.loads((tmp_path / ".claude" / "settings.json").read_text())
    command = settings["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
    assert ".birkin/receipts.jsonl" in command
    assert not (tmp_path / ".receiptd" / "receipts.jsonl").exists()
    assert legacy.read_text().strip()


def _write_stub_python3(directory: Path) -> None:
    directory.mkdir(parents=True)
    stub = directory / "python3"
    stub.write_text(
        "#!/bin/sh\n"
        "echo 'stub python3 cannot import receiptd' >&2\n"
        "exit 1\n",
        encoding="utf-8",
    )
    stub.chmod(stub.stat().st_mode | stat.S_IEXEC)


def test_isolated_venv_install_blocks_known_bad_call(tmp_path):
    """pip-install into a fresh venv, then run the hook with a PATH python3 that exits 1."""
    venv = tmp_path / "venv"
    project = tmp_path / "project"
    project.mkdir()
    home = tmp_path / "home"
    subprocess.run([sys.executable, "-m", "venv", str(venv)], check=True, timeout=120)
    pip = venv / "bin" / "pip"
    venv_python = venv / "bin" / "python"
    subprocess.run(
        [str(pip), "install", "--disable-pip-version-check", str(REPO_ROOT)],
        check=True,
        timeout=300,
    )

    stub_bin = tmp_path / "stub-bin"
    _write_stub_python3(stub_bin)
    env = os.environ.copy()
    env["PATH"] = str(stub_bin) + os.pathsep + env.get("PATH", "")
    env["HOME"] = str(home)
    env["RECEIPTD_KEY_DIR"] = str(tmp_path / "keys")
    env.pop("PYTHONPATH", None)
    env["PYTHONNOUSERSITE"] = "1"
    env.pop("RECEIPTD_SIGNING_KEY", None)
    env.pop("BIRKIN_SIGNING_KEY", None)

    bare = subprocess.run(
        ["python3", "-c", "import receiptd"],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )
    assert bare.returncode == 1

    init = subprocess.run(
        [str(venv_python), "-m", "receiptd", "init", "--claude-code"],
        capture_output=True,
        text=True,
        cwd=project,
        env=env,
        timeout=60,
    )
    assert init.returncode == 0, init.stderr
    settings = json.loads((project / ".claude" / "settings.json").read_text())
    command = settings["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
    assert str(venv_python) in command
    assert command.endswith("exit 2; }")
    assert not command.startswith("python3 ")

    before = 0
    ledger = project / ".receiptd" / "receipts.jsonl"
    if ledger.is_file():
        before = sum(1 for line in ledger.read_text().splitlines() if line.strip())
    probe = subprocess.run(
        command,
        input=json.dumps(INIT_PROBE_PAYLOAD),
        capture_output=True,
        text=True,
        shell=True,
        cwd=project,
        env=env,
        timeout=60,
    )
    assert probe.returncode == 2, probe.stderr
    lines = [json.loads(line) for line in ledger.read_text().splitlines() if line.strip()]
    assert len(lines) > before
    assert lines[-1]["decision"] == "deny"
    assert lines[-1]["session_id"] == INIT_PROBE_PAYLOAD["session_id"]
    assert "stub python3" not in probe.stderr
