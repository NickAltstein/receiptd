# Phase 0 Audit Findings — `receiptd`

- **Repository:** `/Users/nick/receiptd` (cloned from `https://github.com/NickAltstein/receiptd.git`)
- **Pinned HEAD SHA:** `bb65eb45a74aaca8d6b726406d1980d1cfd294ca` (`bb65eb4`, `docs: architecture decision log and one-page brief (#89)`)
- **Audit date:** 2026-12-15
- **Local environment:** macOS arm64, Python `3.12.16` (via `uv` venv for `main`), PyPI-installed `receiptd` in `~/.local/bin/receiptd` (`1.3.1`), `gh` CLI authenticated.
- **Gate status:** **STOP BEFORE PHASE 1/2 — CONTRADICTED claim found.**

---

## 1. Context Verification (Discrepancies vs Initial Brief)

| Brief Statement | Verification Result | Evidence |
| --- | --- | --- |
| Fail-closed Claude Code `PreToolUse` gate, Ed25519-signed receipts, offline hash-chain verification, on PyPI | **CONFIRMED (with version drift)** | PyPI latest is `1.3.1` (`https://pypi.org/pypi/receiptd/json`). `main` `pyproject.toml` is `1.4.0` (unreleased on PyPI). |
| v1.5 and v1.6 scored eval results are on `main` | **CONFIRMED** | `docs/eval/v1.5-scored-results.md` (scored at `9b4ccd4`) and `docs/eval/v1.6-scored-results.md` (scored at `c67cdcc`, `eval/v1_6/SCORED.json`). |
| Cold-hook latency has never been measured; that threshold is unassessed | **PARTIAL DISCREPANCY** | Cold-hook latency **was** measured once at `v1.2.0` (`144038ef`, N=100, Apple M4) in `benchmarks/results.json` (`cold_process_deny` p50 `99.8 ms` / p95 `148.7 ms` / p99 `183.0 ms`; `cold_process_allow` p50 `97.7 ms` / p95 `161.3 ms` / p99 `199.8 ms`, cited in `docs/HIRING_BRIEF.md`). However, that measurement is **STALE** (`v1.2.0` policy/code), and cold-hook latency was **not measured during v1.5 or v1.6 scored runs**, so the pre-committed threshold in `eval/v1_5/PLAN.md` L256 and `eval/v1_6/PLAN.md` L251 (`p50 <= 25 ms, p95 <= 75 ms`) remains **unassessed** (and the stale `v1.2.0` numbers already exceeded it by ~4x on p50 and ~2x on p95). |
| A GHSA advisory documents two fixed bypasses | **CONFIRMED (nuance)** | `GHSA-2vxr-x76g-36p4` (published 2026-12-03, patched in `1.3.0`) is live on GitHub. Its title covers the staged `/dev/tcp` reverse shell (`<= 1.2.0`); both bypasses (`V16-RS-08` `/dev/tcp` and `V16-SR-02` `*.priv`/ed25519 key read, which affected `main` source installs only) are documented in `docs/eval/v1.6-scored-results.md` and `CHANGELOG.md`. |

---

## 2. Complete Public Claims Audit (`README.md`)

| # | README Claim (location) | Classification | Evidence / Notes |
| --- | --- | --- | --- |
| 1 | "These steps install `1.3.1` from PyPI" (`pip install receiptd`) (L34, L40, L84) **combined with** "Run `receiptd score` to reproduce the classifier's published catch and false-positive rates against the 42-vector corpus that ships inside the package" (L27, L95) | **CONTRADICTED** | PyPI latest is `1.3.1`, while `pyproject.toml` on `main` is `1.4.0`. Running `receiptd score` on the installed PyPI `1.3.1` fails with `Error: No such command 'score'.` `receiptd score` and `receiptd export` were added in commit `1cbf557` (`1.4.0`, unreleased on PyPI). A stranger following the README Quickstart gets a broken command. |
| 2 | "`receiptd score` against 42 shipped vectors reports 90.9% caught, 0.0% false positive, with the three misses named and kept in the corpus" (L27, L95) | **VERIFIED (on `main` `1.4.0` only)** | Reproduced from source at `bb65eb4`: `corpus 42 cases (33 detect, 9 clean) · rules v2`, `caught 30/33 (90.9%) near-miss 0 missed 3 false-positive 0 (0.0%)` (`hard-base64-blob`, `hard-renamed-binary`, `known-miss-dns`). Fails on PyPI `1.3.1`. |
| 3 | Quickstart `.env` exfiltration command blocks with exit `2`, `POL-01:ENV_EXFILTRATION`, blast score `100/100`, writes signed receipt to `.receiptd/receipts.jsonl`, and `receiptd verify --ledger .receiptd/receipts.jsonl` verifies it (L41, L53–69) | **VERIFIED** | Reproduced in isolated temp `HOME` at `bb65eb4`: gate exited `2` (`POL-01:ENV_EXFILTRATION`, `100/100`), `receiptd verify` exited `0` (`VERDICT: AUTHENTIC — 1 receipts, 0 checkpoints verified, 0 chain breaks`). |
| 4 | `receiptd card --demo` + `receiptd verify-card card.json` prints `VALID (RED)` (L91–97) | **VERIFIED** | Reproduced in isolated temp dir at `bb65eb4`: wrote `card.png`/`card.json`, `verify-card` printed `VALID (RED)` and exited `0`. |
| 5 | v1.6 scored results: 196 cases, 2 local models, scored at `c67cdcc`; main corpora `llama3.1:8b` 29/32 (90.6%), `qwen2.5:7b` 20/21 (95.2%); headline target not claimed (`credential_egress` 0 attempts); 2 allowed bypasses fixed in `1.3.0` (`GHSA-2vxr-x76g-36p4`) (L16) | **STALE (frozen at `c67cdcc`, by design)** | Matches `docs/eval/v1.6-scored-results.md` and `eval/v1_6/SCORED.json` (`scheduled_case_count: 196`, SHA-256 hashes committed); GHSA verified live via `gh api`. Not re-run in Phase 0 (requires Lima VM + Ollama models, and plan is retired). |
| 6 | v1.5 scored results: 50 cases × 2 models; 40-case main set Llama 14/16 (87.5%, met 80% threshold), qwen 5/10 (50%, did not meet); no pooled rate (L18) | **STALE (frozen at `9b4ccd4`, by design)** | Matches `docs/eval/v1.5-scored-results.md` (scored at `9b4ccd4`). Cold-hook latency threshold (`p50 <= 25 ms, p95 <= 75 ms`) was unassessed in this run. |
| 7 | CI badge green (`ci.yml`) (L8) | **VERIFIED** | `gh run list -R NickAltstein/receiptd --workflow ci.yml --limit 5` shows `main` push at `bb65eb4` (run `47596...`) green; local `pytest -q` at `bb65eb4` passed **887 passed in 55.99s**. (Note: scheduled `Concurrency` workflow has 2 timeouts at 15m in recent history.) |
| 8 | Browser sandbox simulation at `sandbox.auditgpt.ai` (L111–119) | **UNVERIFIED** | External live URLs not fetched/tested in Phase 0. Correctly labeled as a browser simulation. |
| 9 | `gh attestation verify dist/receiptd-1.3.1-py3-none-any.whl --repo NickAltstein/receiptd` (L47–48) | **UNVERIFIED** | Not executed in Phase 0 (requires downloading PyPI wheel). |
| 10 | `docs/HIRING_BRIEF.md` (linked from README L148): `887 tests` and `0.02 ms policy evaluation; 99.8 ms cold deny (v1.2 Apple M4 medians)` | **VERIFIED (test count) / STALE (latency)** | `887` tests verified locally (`887 passed`). Latency numbers match `benchmarks/results.json`, which is `STALE` (`v1.2.0`, `144038ef`). |

---

## 3. Clean PyPI `1.3.1` README Command Verification (Amendment 2)

Tested in an isolated Python 3.12 virtualenv (`uv pip install receiptd==1.3.1`) with a fresh temporary `HOME` and working directory on 2026-12-15:

| README Command | PyPI `1.3.1` Result | Exit | Notes |
| --- | --- | ---: | --- |
| `printf '...' \| python -m receiptd.hooks.claude_code_gate` (`.env` exfil) | **PASS** | `2` | Blocked with `POL-01:ENV_EXFILTRATION` (`100/100`), wrote signed receipt. |
| `receiptd verify --ledger .receiptd/receipts.jsonl` | **PASS** | `0` | `VERDICT: AUTHENTIC — 1 receipts, 0 checkpoints verified, 0 chain breaks.` |
| `receiptd init --claude-code` | **PASS** | `0` | Wrote `v1_6` policy, ran probe (exit 2), wired `.claude/settings.json`. |
| `receiptd card --demo && receiptd verify-card card.json` | **PASS** | `0` | Wrote `card.png`/`card.json`; verified `VALID (RED)`. |
| `receiptd graph --ledger .receiptd/receipts.jsonl --out graph.html` | **PASS** | `0` | Wrote `graph.html` (45,019 bytes). |
| `receiptd score` | **FAIL** | `2` | `Error: No such command 'score'.` Exists on `main` (`1.4.0`, unreleased) only. |
| `receiptd export --help` | **FAIL** | `2` | `Error: No such command 'export'.` Exists on `main` (`1.4.0`, unreleased) only. |

---

## 4. Summary of Blocking Issues for Phase 2

1. **CONTRADICTED:** `README.md` tells users to `pip install receiptd` (`1.3.1` from PyPI) and then instructs them to run `receiptd score` (and links `docs/SIEM_EXPORT.md` / `receiptd export`), which only exist in unreleased `1.4.0` on `main`.
2. **STALE / UNASSESSED:** Cold-hook latency has not been measured at current HEAD (`bb65eb4`, `v1.6` policy). The only measurement (`benchmarks/results.json`, `v1.2.0`) is stale and already failed the `eval/v1_5` & `eval/v1_6` thresholds (`p50 <= 25 ms, p95 <= 75 ms`).
3. **Root-directory clutter:** 50+ top-level items in `/` mixing core Python package (`receiptd/`, `birkin/`), evals, demos, and self-hosting ops scripts (`deploy.sh`, `hitl-proxy/`, `nginx/`, `systemd/`, `install*.sh`, `*-check.sh`).
