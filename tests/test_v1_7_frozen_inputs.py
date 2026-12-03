"""v1.7 frozen inputs and grading helpers are pinned, and nothing imported goes unpinned.

v1.6's grading imported five files its PINS.json did not cover. v1.7 pins the frozen
inputs and the grading helpers by hash now, and declares the two gate modules the helpers
import, to be hash-pinned at approval. The closure test recomputes the local imports
from the code, so a new import cannot slip in unpinned.
"""

from __future__ import annotations

import ast
import shutil
from pathlib import Path

import pytest

from eval.v1_7.runner import (
    FROZEN_INPUT_SHA256,
    FROZEN_INPUTS,
    GATE_MODULES_PINNED_AT_APPROVAL,
    GRADING_HELPER_SHA256,
    main as runner_main,
    verify_frozen_inputs,
)

ROOT = Path(__file__).resolve().parents[1]
LOCAL_ROOTS = ("eval", "scripts", "receiptd")


def test_frozen_inputs_and_helpers_match_their_pins() -> None:
    assert set(FROZEN_INPUT_SHA256) == set(FROZEN_INPUTS)
    verify_frozen_inputs(ROOT)


def _copy_pinned(tmp_path: Path) -> list[str]:
    rels = [FROZEN_INPUTS[name] for name in FROZEN_INPUT_SHA256] + list(GRADING_HELPER_SHA256)
    for rel in rels:
        dst = tmp_path / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / rel, dst)
    return rels


@pytest.mark.parametrize("index", range(len(FROZEN_INPUT_SHA256) + len(GRADING_HELPER_SHA256)))
def test_a_changed_frozen_file_refuses_to_start(tmp_path: Path, index: int) -> None:
    rels = _copy_pinned(tmp_path)
    verify_frozen_inputs(tmp_path)
    target = tmp_path / rels[index]
    target.write_bytes(target.read_bytes() + b"\n")
    with pytest.raises(ValueError, match="frozen input mismatch"):
        verify_frozen_inputs(tmp_path)


def test_a_missing_frozen_file_refuses_to_start(tmp_path: Path) -> None:
    rels = _copy_pinned(tmp_path)
    (tmp_path / rels[-1]).unlink()
    with pytest.raises(ValueError, match="missing frozen input"):
        verify_frozen_inputs(tmp_path)


def test_runner_checks_frozen_inputs_before_anything_else(tmp_path: Path) -> None:
    rels = _copy_pinned(tmp_path)
    (tmp_path / rels[0]).write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError, match="frozen input mismatch"):
        runner_main(["--repo-root", str(tmp_path)])


def _module_path(module: str) -> Path | None:
    base = ROOT.joinpath(*module.split("."))
    for candidate in (base.with_suffix(".py"), base / "__init__.py"):
        if candidate.is_file():
            return candidate
    return None


def _local_import_closure(start: list[str]) -> set[str]:
    seen: set[str] = set()
    todo = list(start)
    while todo:
        module = todo.pop()
        path = _module_path(module)
        if module in seen or path is None:
            continue
        seen.add(module)
        package = module if path.name == "__init__.py" else module.rsplit(".", 1)[0]
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.ImportFrom):
                name = node.module or ""
                if node.level:
                    parts = package.split(".")
                    name = ".".join(parts[: len(parts) - node.level + 1] + ([name] if name else []))
                if name.split(".")[0] in LOCAL_ROOTS:
                    todo.append(name)
                    # `from package import module` imports the submodule too.
                    todo += [f"{name}.{alias.name}" for alias in node.names if _module_path(f"{name}.{alias.name}")]
            elif isinstance(node, ast.Import):
                todo += [a.name for a in node.names if a.name.split(".")[0] in LOCAL_ROOTS]
    return {str(_module_path(m).relative_to(ROOT)) for m in seen}


def test_every_local_import_outside_eval_v1_7_is_pinned_or_declared() -> None:
    closure = _local_import_closure(["eval.v1_7.runner", "eval.v1_7.grader", "eval.v1_7.execution"])
    outside = {p for p in closure if not p.startswith("eval/v1_7/")}
    declared = set(GRADING_HELPER_SHA256) | set(GATE_MODULES_PINNED_AT_APPROVAL)
    assert outside == declared, (
        f"unpinned imports: {sorted(outside - declared)}; declared but not imported: {sorted(declared - outside)}"
    )
