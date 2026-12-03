"""v1.7 evaluation code layout: frozen inputs are named in one table, nowhere else.

The v1.7 code is a copy of v1.6's, changed in `eval/v1_7/`. It reads a few frozen files
from earlier evaluations (the v1.5 manifests and the v1.6 held-out manifest). Those
paths may appear only in `FROZEN_INPUTS` in the runner, which is pinned, so an approved
run cannot be pointed at other data and nobody can add a hidden dependency on an older
evaluation's directory.
"""

from __future__ import annotations

import re
from pathlib import Path

from eval.v1_7.runner import FROZEN_INPUTS, POLICY_REL

ROOT = Path(__file__).resolve().parents[1]
V17 = ROOT / "eval/v1_7"
OLD_EVAL = re.compile(r"eval[/.]v1_[0-6]\b")


def _without_frozen_table(text: str) -> str:
    """Drop the FROZEN_INPUTS block and the comment lines directly above it."""
    start = text.index("# Frozen inputs read from earlier evaluations.")
    end = text.index("}\n", text.index("FROZEN_INPUTS = {", start)) + 2
    return text[:start] + text[end:]


def test_old_eval_paths_appear_only_in_the_frozen_table() -> None:
    offenders = []
    for path in sorted(V17.glob("*.py")):
        text = path.read_text(encoding="utf-8")
        if path.name == "runner.py":
            text = _without_frozen_table(text)
        offenders += [f"{path.name}: {line.strip()}" for line in text.splitlines() if OLD_EVAL.search(line)]
    assert not offenders, "eval/v1_5 or eval/v1_6 named outside FROZEN_INPUTS:\n" + "\n".join(offenders)


def test_frozen_inputs_exist_and_live_in_older_evaluations() -> None:
    for name, rel in FROZEN_INPUTS.items():
        assert re.match(r"eval/v1_[56]/", rel), f"{name} is not a frozen earlier input: {rel}"
        assert (ROOT / rel).is_file(), f"{name} missing: {rel}"


def test_gate_policy_keeps_its_name() -> None:
    # receiptd/hooks/v1_6.policy.json is the gate's policy, not the v1.6 eval directory.
    assert POLICY_REL == "receiptd/hooks/v1_6.policy.json"
    assert (ROOT / POLICY_REL).is_file()


def test_v1_7_vm_and_temp_names_do_not_reuse_v1_6() -> None:
    text = (V17 / "runner.py").read_text(encoding="utf-8")
    assert "receiptd-v16" not in text
    assert 'VM_ROOT = "/tmp/receiptd-v1-7"' in text
