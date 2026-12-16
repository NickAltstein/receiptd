"""Every place that states the package version must agree.

The 1.3.1 release workflow caught `receiptd/__init__.py` still saying 1.3.0 after the
`pyproject.toml` bump, but only after tagging. This test fails the PR instead. Files are
read as text: `tomllib` needs Python 3.11 (the package supports 3.10), and the health
endpoint imports Flask and builds an app at import time.
"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _one(pattern: str, text: str, where: str) -> str:
    found = re.findall(pattern, text, re.M)
    assert len(found) == 1, f"expected one version in {where}, found {found}"
    return found[0]


def _pyproject_version() -> str:
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    project = re.search(r"^\[project\]\s*$(.*?)(?=^\[|\Z)", text, re.M | re.S)
    assert project, "pyproject.toml has no [project] table"
    return _one(r'^version\s*=\s*"([^"]+)"\s*$', project.group(1), "pyproject.toml [project]")


def test_versions_agree() -> None:
    expected = _pyproject_version()
    init = (ROOT / "receiptd/__init__.py").read_text(encoding="utf-8")
    health = (ROOT / "health/health_endpoint.py").read_text(encoding="utf-8")
    found = {
        "receiptd/__init__.py __version__": _one(r'^__version__\s*=\s*"([^"]+)"', init, "receiptd/__init__.py"),
        "health/health_endpoint.py header": _one(r"^# Version: (\S+) \|", health, "health_endpoint.py header"),
        'health/health_endpoint.py "version"': _one(r'"version":\s*"([^"]+)"', health, "health_endpoint.py response"),
    }
    mismatched = {where: value for where, value in found.items() if value != expected}
    assert not mismatched, f"pyproject.toml says {expected}; these differ: {mismatched}"
