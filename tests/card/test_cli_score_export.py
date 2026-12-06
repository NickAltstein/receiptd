"""CLI wiring for `receiptd score` and `receiptd export`."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from receiptd.cli import app

runner = CliRunner()


def test_global_version_reports_package_version():
    from receiptd import __version__

    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert result.stdout.strip() == f"receiptd {__version__}"


def test_score_runs_and_reports_numbers():
    result = runner.invoke(app, ["score"], env={"COLUMNS": "200"})
    assert result.exit_code == 0
    assert "caught" in result.stdout
    assert "%" in result.stdout


def test_score_strict_exits_nonzero_when_a_case_is_wrong(tmp_path):
    corpus = tmp_path / "c.jsonl"
    corpus.write_text(
        json.dumps({"id": "impossible", "expect": "detect",
                    "calls": [{"tool": "Bash", "command": "ls"}]}) + "\n"
    )
    assert runner.invoke(app, ["score", "--corpus", str(corpus), "--strict"]).exit_code == 1
    assert runner.invoke(app, ["score", "--corpus", str(corpus)]).exit_code == 0


def test_score_writes_result_json(tmp_path):
    out = tmp_path / "r.json"
    assert runner.invoke(app, ["score", "-o", str(out)]).exit_code == 0
    payload = json.loads(out.read_text())
    assert payload["corpus_size"] >= 30
    assert "catch_rate_pct" in payload


def test_export_ocsf_to_file(tmp_path):
    ledger = tmp_path / "l.jsonl"
    ledger.write_text(json.dumps({"seq": 1, "decision": "deny", "ts": "2026-12-05T10:00:00Z",
                                  "tool": "Bash"}) + "\n")
    out = tmp_path / "o.ndjson"
    result = runner.invoke(app, ["export", "-l", str(ledger), "-f", "ocsf", "-o", str(out)])
    assert result.exit_code == 0
    assert json.loads(out.read_text().strip())["class_uid"] == 6003


def test_export_rejects_bad_format_and_missing_ledger(tmp_path):
    ledger = tmp_path / "l.jsonl"
    ledger.write_text(json.dumps({"seq": 1, "decision": "allow"}) + "\n")
    assert runner.invoke(app, ["export", "-l", str(ledger), "-f", "pcap"]).exit_code == 2
    assert runner.invoke(app, ["export", "-l", str(tmp_path / "nope.jsonl")]).exit_code == 2
