# Release Checklist — `receiptd==1.4.0`

**Status:** Prepared on `main`, awaiting owner approval before publishing to PyPI or tagging. Do **not** publish or push tags without explicit approval.

---

## 1. Version Consistency Check

Verified by `pytest tests/test_version_alignment.py` (passed):

| Location | Expected | Verified Value |
| --- | --- | --- |
| `pyproject.toml` (`[project].version`) | `1.4.0` | `1.4.0` |
| `receiptd/__init__.py` (`__version__`) | `1.4.0` | `1.4.0` |
| `health/health_endpoint.py` (header & response) | `1.4.0` | `1.4.0` |
| `CHANGELOG.md` | `[1.4.0]` entry | Verified |

---

## 2. Build Artifacts Check (`uv build`)

Verified clean build (`receiptd-1.4.0-py3-none-any.whl` 201 KB, `receiptd-1.4.0.tar.gz` 263 KB):
- Contains `receiptd/card/bypass_corpus.jsonl` (42 vectors)
- Contains `receiptd/exporters.py` (`receiptd export`)
- Contains `receiptd/hooks/v1_6.policy.json` (and `default_pretooluse`, `v1_3`..`v1_5`)
- Contains `birkin/` compatibility shim
- Excludes ops/deploy scripts, tests, and eval logs from the wheel.

---

## 3. Pre-Publish Verification Gates

```bash
uv run --python 3.12 --with-editable . --with pytest pytest -q   # expects 887 passed
uv run --python 3.12 --with-editable . receiptd score --strict   # expects 30/33 (90.9%), 0 FP
uv build --out-dir dist/
```

**Note on standing latency threshold:** Cold-hook latency (`docs/eval/cold-hook-latency.md`) is currently **FAILING** the standing `p50 <= 25 ms` threshold (`47.8 ms` allow / `47.6 ms` deny after lazy-import optimization; `p95` passes at `51.1 ms / 51.2 ms`). Owner decision on Option A vs Option B in `docs/eval/cold-hook-latency.md` is pending.

---

## 4. Publish Command (STOP — Owner Approval Required)

Once approved by the repository owner (either via GitHub Actions trusted publisher on tag push or manual `twine upload`):

```bash
# Option A: Tag-triggered GitHub Release workflow (recommended — generates SLSA attestation)
git tag -a v1.4.0 -m "Release receiptd 1.4.0"
git push origin main --tags

# Option B: Direct PyPI upload
uv build --out-dir dist/
twine upload dist/receiptd-1.4.0*
```

After PyPI publishes `1.4.0`, update `README.md`, `CHANGELOG.md`, and `docs/HIRING_BRIEF.md` to remove the "unreleased" qualifier for `1.4.0` and `receiptd score` / `receiptd export`.
