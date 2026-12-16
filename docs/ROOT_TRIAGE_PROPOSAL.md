# Root-Directory Triage Proposal (DO NOT EXECUTE WITHOUT APPROVAL)

**Repository:** `receiptd` (audited at `bb65eb4`)
**Status:** `ops/` triage executed on 2026-12-15 after `receiptd==1.4.0` PyPI publish verification — 14 self-hosting items moved into `ops/`. `birkin/` and `health/` were intentionally kept at root (`birkin/` for setuptools packaging; `health/` because `tests/test_v1_6_pins.py` reads the retired frozen `eval/v1_6/PINS.json` which pins `health/health_endpoint.py`, and we refused to weaken the test or mutate the retired pin).

---

## Problem

The repository root currently contains **50+ top-level files and directories**, mixing:
1. The core Python package (`receiptd/`, `pyproject.toml`, `tests/`, `docs/`, `eval/`)
2. Backwards-compatibility shim (`birkin/`)
3. Standalone verifiers and demos (`demos/`, `fixtures/`, `packages/`, `tools/`, `bench/`, `benchmarks/`, `adapters/`, `policies/`)
4. Self-hosting / ops / deployment scripts (`deploy.sh`, `install.sh`, `install-hetzner.sh`, `docker-compose.yml`, `nginx/`, `systemd/`, `migrations/`, `health/`, `hitl-proxy/`, `skills/`, `static/`, `drift-check.sh`, `governance-check.sh`, `agent-lockdown.sh`, `agent-stop.sh`)

To a hiring manager or new contributor, the first screen reads like a monorepo of ops scripts rather than one focused Python security gate.

---

## Proposed Layout

Keep the root focused on the core product (`receiptd/`, `birkin/` stays at root for setuptools packaging or moves under `src/` in a future major bump — see note below, `tests/`, `docs/`, `eval/`, `pyproject.toml`, `README.md`, `CHANGELOG.md`, `ARCHITECTURE.md`, `THREAT_MODEL.md`, `SECURITY_EVAL.md`, `SECURITY.md`, `LICENSE`), and move non-core material under two top-level folders:

### 1. Move to `ops/` (self-hosting & deployment kit)
- `deploy.sh` → `ops/deploy.sh`
- `install.sh` → `ops/install.sh`
- `install-hetzner.sh` → `ops/install-hetzner.sh`
- `docker-compose.yml` → `ops/docker-compose.yml`
- `nginx/` → `ops/nginx/`
- `systemd/` → `ops/systemd/`
- `migrations/` → `ops/migrations/`
- `health/` → `ops/health/`
- `hitl-proxy/` → `ops/hitl-proxy/`
- `skills/` → `ops/skills/`
- `static/` → `ops/static/`
- `drift-check.sh` → `ops/drift-check.sh`
- `governance-check.sh` → `ops/governance-check.sh`
- `agent-lockdown.sh` → `ops/agent-lockdown.sh`
- `agent-stop.sh` → `ops/agent-stop.sh`

### 2. Move to `extras/` (optional demos, standalone verifiers, legacy shims)
- `demo.sh`, `demo.cast`, `demos/`, `fixtures/` → `extras/demos/`, `extras/fixtures/`
- `packages/birkin-audit/` → `extras/packages/birkin-audit/`
- `tools/` → `extras/tools/`
- `adapters/` → `extras/adapters/`
- `bench/` → `extras/bench/` (keep `benchmarks/results.json` or consolidate under `docs/eval/` + `extras/benchmarks/`)
- **Recommendation for `birkin/`:** Keep `birkin/` at repo root until `2.0.0` (moving it requires `package-dir` mapping in `pyproject.toml` and affects 67 references + `[tool.setuptools.packages.find]`), OR switch to a `src/` layout (`src/receiptd/`, `src/birkin/`) in a dedicated packaging PR.

---

## Complete Inbound Reference Audit (What Would Break)

Every path below was scanned with `git grep -l` at `bb65eb4`. **Hard breaks (tests/code/packaging)** are called out separately from doc/script updates:

| Item to Move | Total Files Referencing | Hard Breaks (Code / Tests / Packaging / Frozen Pins) | Docs / Scripts to Update |
| --- | ---: | --- | --- |
| `health/` | 11 | **`tests/test_version_alignment.py`** (reads `health/health_endpoint.py`); **`eval/v1_6/PINS.json`** (frozen pin — do not mutate retired eval pins); `systemd/scrutexity-agent-health.service`; `docker-compose.yml` | `README.md`, `CHANGELOG.md`, `deploy.sh`, `scripts/birkin-status.sh`, `health/Dockerfile`, `health/README.md` |
| `hitl-proxy/` | 4 | `docker-compose.yml`, `nginx/nginx.conf` | `README.md`, `hitl-proxy/main.py` |
| `nginx/` | 4 | `docker-compose.yml` | `README.md`, `CLAUDE.md`, `nginx/nginx.conf` |
| `systemd/` | 12 | None in Python tests (note: `receiptd/hooks/*.policy.json`, `shell_analysis.py`, `eval/v1_4/grader.py`, `tests/test_persistence_path_policy.py`, `tests/test_policy_v1_5.py` match the literal `/etc/systemd/` string, NOT the repo dir `systemd/`) | `README.md`, `CLAUDE.md`, `deploy.sh` |
| `migrations/` | 2 | None | `README.md`, `CLAUDE.md` |
| `skills/` | 10 | `receiptd/cli.py` (check if it references repo `skills/` vs `.claude/skills/`); `governance-check.sh`; `scripts/birkin-backup.sh` (eval files reference `.claude/skills/`, not repo root `skills/`) | `README.md`, `deploy.sh`, `docs/reference.md` |
| `static/` | 5 | `docker-compose.yml`, `nginx/nginx.conf` | `README.md`, `LAUNCH.md`, `docs/social-media/devto-outline.md` |
| `docker-compose.yml` | 1 | None (internal relative build contexts inside `docker-compose.yml` stay relative if moved together with `health/`, `hitl-proxy/`, `nginx/`, `static/`) | `README.md` |
| `deploy.sh` | 4 | `install-hetzner.sh` | `README.md`, `CLAUDE.md`, `deploy.sh` |
| `install.sh` | 10 | `deploy.sh`, `install-hetzner.sh` (eval manifests reference generic `curl ... \| sh` / `install.sh` attack strings, not repo root `install.sh`) | `install.sh` |
| `install-hetzner.sh` | 0 | None | None |
| `drift-check.sh` | 5 | `deploy.sh`, `docker-compose.yml`, `governance-check.sh`, `scripts/birkin-status.sh` | `drift-check.sh` |
| `governance-check.sh` | 13 | `deploy.sh`, `docker-compose.yml`, `install-hetzner.sh`, `install.sh`, `scripts/birkin-status.sh`, `scripts/generate-governance-svg.sh` | `LAUNCH.md`, `SKILL_TEMPLATE.md`, `skills/code-governance.md`, `docs/social-media/*`, `assets/governance-pipeline.svg` |
| `agent-lockdown.sh` | 6 | `deploy.sh`, `governance-check.sh` | `LAUNCH.md`, `docs/social-media/*`, `agent-lockdown.sh` |
| `agent-stop.sh` | 7 | `deploy.sh`, `governance-check.sh` | `LAUNCH.md`, `docs/social-media/*`, `agent-stop.sh` |
| `birkin/` (recommended: **keep at root** until 2.0) | 67 | **`pyproject.toml`**, **`tests/test_birkin_shim.py`**, `receiptd/` shims, `.birkin/receipts.jsonl` legacy ledger fallback | 50+ docs/scripts/tests |

---

## Execution Plan (Pending Approval)

1. Move the 15 `ops/` items in one atomic commit using `git mv`.
2. Update `tests/test_version_alignment.py` (`ops/health/health_endpoint.py`), `docker-compose.yml`, `nginx/nginx.conf`, `deploy.sh`, `install*.sh`, `governance-check.sh`, `scripts/birkin-status.sh`, `README.md`, and `CLAUDE.md`.
3. Leave `eval/v1_6/PINS.json` untouched (retired eval pin).
4. Run `pytest -q` (`887` tests) and `python -m build` to verify zero regressions.
