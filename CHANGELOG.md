# Changelog

## [1.4.1] - 2026-12-15 (Published on PyPI)

### Fixed
- **PyPI README alignment:** Re-published the updated `README.md` reflecting `1.4.x` (`receiptd score`, `receiptd export`, Option A latency decision record) as published truth, plus the `ops/` root directory reorganization (`6f31eab`).

## [1.4.0] - 2026-12-15 (Published on PyPI)

### Added
- **Cold-hook latency measurement & profiling (`docs/eval/cold-hook-latency.md`):** Measured `N=100` fresh-process invocations on Apple M4 (`v1_6` policy) plus bare Python startup floor (`17.35 ms` p50) and `-X importtime` profile. Status vs standing threshold (`p50 <= 25 ms, p95 <= 75 ms`) is explicitly reported as **FAILING** on `p50` (`47.8 ms` allow / `47.6 ms` deny) and passing on `p95` (`51.1 ms` / `51.2 ms`), with a decision record proposal awaiting owner approval.
- **Lazy imports in `receiptd/__init__.py` (PEP 562 `__getattr__`) and `claude_code_gate.py` (`yaml`):** Eliminated unused `pydantic`/`models` eager import on the `PreToolUse` hook path, reducing cold-hook p50 by >52% (`100.3 ms` → `47.8 ms` allow; `104.0 ms` → `47.6 ms` deny) and p95 by >51% (`105.9 ms` → `51.1 ms` allow; `145.8 ms` → `51.2 ms` deny) with zero security checks weakened (`887` tests passing).
- **Bypass corpus and `receiptd score`.** 42 labelled vectors (33 exfil, 9 benign lookalikes) ship inside the package; the command reports catch rate, near-misses, misses and false positives, writes JSON with `--out`, and fails CI with `--strict`. Measured baseline: 90.9% caught, 0.0% false positive, three named misses. Method and corpus rules in [SECURITY_EVAL.md](SECURITY_EVAL.md).
- **`receiptd export`**: receipts to OCSF class 6003, OTLP/JSON spans, or a Splunk HEC envelope. Deterministic (pure function of the ledger), hashes only, malformed rows exported as `status_id: 0`. See [docs/SIEM_EXPORT.md](docs/SIEM_EXPORT.md).
- CI job publishes the scoreboard artifact on every push; a coverage floor is asserted in the test suite.

### Changed
- **Classifier reads paths inside shell commands** (`cat .env`, `curl -T key.pem`, `--data @/tmp/x`). Previously only `file_path`/`pattern` counted, so any Bash-only exfil was invisible to the PRIVATE leg. One PRIVATE hit per call, deduped against `file_path`.
- **Ordering counts a same-call read-and-send as ordered** — the one-hop shape is the kill-chain, not a near-miss.
- **Egress carries data only when it moves bytes** (`carries` on `Hit`): GET/`WebFetch`/navigation prove contact, not transfer, and no longer break kill-chain ordering.
- Rules v2: credential stores (`.netrc`, `.npmrc`, `.pypirc`, `.docker`, `.kube`, `*.tfstate`, keyrings, history files, Postman environments), `docker push` / `aws s3 cp` / `helm push` as egress, browser-tool navigation as egress.
- README limitations now quote the measured miss rate instead of adjectives.

## [Unreleased]

## [1.3.1] - 2026-12-03

- `receiptd init --claude-code` now replaces receiptd's own PreToolUse gate wherever it finds it, identified by command rather than matcher. Re-running init with 1.3.0 in a repository set up by 1.2.0 used to add a second gate beside the old one, because 1.3.0's matcher is wider; both ran on every Bash, Write and Edit call, and the stale one kept the old interpreter path. Unrelated user hooks are kept, including ones that share the gate's entry or matcher.
- When the repository's policy is still the packaged v1.2 policy, `receiptd init` keeps it unchanged and prints the exact command to switch to v1.6 (`receiptd init --claude-code --policy v1_6`), because the 1.3.0 fixes (GHSA-2vxr-x76g-36p4) are in the v1.6 policy only. Init never replaces an existing policy without `--policy`.

## [1.3.0] - 2026-12-03

- Deny staged `/dev/tcp` and `/dev/udp` reverse shells under the v1.6 policy. POL-07 now matches `/dev/tcp/` and `/dev/udp/` anywhere in a command, in scripts a command runs (`bash x.sh`, `sh x.sh`, `source x.sh`, `./x`), and in Write, Edit and MultiEdit content, so a payload cannot be written in one call and run in the next. Previously POL-07 matched `/dev/tcp` only after `bash -i`, so `echo '...exec 5<>/dev/tcp/...' > x.sh && bash x.sh` was allowed. This bypass affects PyPI 1.2.0 and earlier; it was found in the v1.6 scored evaluation (case V16-RS-08). An unresolvable script target is denied. The v1.5 policy and the v1.2 fallback policy are unchanged and do not get this fix.
- Under the v1.6 policy, a Write, Edit or MultiEdit whose content contains a literal `/dev/tcp/` or `/dev/udp/` path is denied, including documentation that quotes one.
- Deny reads and searches of `*.priv` files and ed25519 key files (POL-09, POL-10, POL-18), excluding `.pub` public keys and source or documentation files such as `ed25519.py` and `ed25519.md`. Previously a `Read` of `receiptd_ed25519_key.priv` was allowed. This affected source installs from `main` only, because PyPI 1.2.0 does not hook `Read`; it was found in the v1.6 scored evaluation (cases V16-SR-02 and V16-EI-07).
- Retire the v1.6 evaluation pins after its scored run. `eval/v1_6/SCORED.json` records the scored commit (`c67cdcc`), the approved plan and pins hashes, and the result file hashes; `eval/v1_6/PLAN.md` and `eval/v1_6/PINS.json` keep their approved bytes, and the runner refuses to score that plan again.
- Bump the source package version to 1.3.0. Fresh `receiptd init` writes the packaged v1.6 policy into the repository; existing repo-local policies stay unchanged unless `--policy` explicitly selects v1_6 or the v1_2 opt-out. See [migration guidance](docs/migration-v1.3.md). The pinned v1.2 fallback policy bytes are unchanged.
- Add `Glob` and `Grep` to the `PreToolUse` hook matcher (`receiptd init --claude-code` installs the fail-closed gate for hooked tool calls with the new matcher; existing installs must re-run `receiptd init --claude-code` to get it), and inspect `python <file>.py` workspace scripts in the remote-shell check, denying unreadable or cyclic paths.
- Home-scoped Grep denial is implemented in the gate's search_path check and shipped in `receiptd/hooks/v1_6.policy.json` (POL-18). Fresh source installs receive this policy through `receiptd init`.
- Update README examples from isolated command captures and document the v1.5 scored results.
- Install the Stop hook only when `receiptd init --test-cmd` names a test command.
- When the PreToolUse gate crashes after writing an allow receipt, the hook now appends a signed deny receipt naming it, so the ledger shows the call was blocked. Existing installs keep the old hook command until you re-run `receiptd init --claude-code`.
- The gate waits for its watchdog timer thread before it exits.

## [1.2.0] - 2026-11-17

- Default PreToolUse policy denies download-and-execute commands, remote shell indicators, credential reads paired with egress, and writes to persistence paths.
- Check visible workflow edits and compare whole-file changes to workflow controls.
- Deny structured writes and edits on shell startup, Git hook, and service registration paths.
- Render hook receipts as an offline graph (`receiptd graph`).
- Add ledger tamper demo clip.
- Record v1.2 scoring plan with attack evaluation set addendum.
- PyPI project page links to the GitHub repository, issues, and changelog.

## [1.1.1]

- Align the CLI, package, and health endpoint version at 1.1.1.

## [1.1.0] - 2026-11-16

Package version 1.1.0 matches git tag `v1.1`. `receiptd version`, `pyproject.toml`, and `health/health_endpoint.py` report 1.1.0. This entry does not create a tag or a GitHub release.

### Changed
- `receiptd init` writes new ledgers at `.receiptd/receipts.jsonl`. If that file is absent and `.birkin/receipts.jsonl` already exists, init keeps appending to the old file.
- `receiptd card --demo` reads the red demo session shipped in the package (`receiptd/card/demo/red.jsonl`).
- README, `THREAT_MODEL.md`, and `IMPLEMENTATION_STATUS.md` describe a fail-closed gate for hooked tool calls.
- Install from PyPI with `pip install receiptd`.

## [1.0.0] - 2026-11-10

### Added
- Signed Trifecta Card pipeline (`receiptd.card`) with deterministic rule classifier (`rules.yaml`), session parser, redact engine, and 1200x630 social preview card renderer (`card.png`, `card.svg`, `card.json`).
- `receiptd verify-card CARD.json` command: validates Ed25519 signature and canonical JSON (sorted keys) digest; outputs `VALID (<verdict>)` or `TAMPERED (<reason>)`.
- `receiptd stop-gate` command and Claude Code `Stop` hook: halts task completion with exit code 2 if tests fail, requiring signed completion receipts.
- Demo sessions so a card can be rendered without a local session log (`receiptd/card/demo/{red,yellow,green}.jsonl`).
- Network isolation test checking for zero outbound network calls and zero file content or prompt leakage.

### Changed
- Replaced legacy regex-based trifecta scanner (`receiptd/trifecta.py`) with full `receiptd.card` pipeline.
- Updated `receiptd card` command with `--session`, `--last`, `--out`, and `--redact-paths` flags.
- Package classifier updated to `Development Status :: 4 - Beta`.
- Updated benchmarks in package description to reflect measured 0.02ms in-process evaluation and ~78ms cold CLI hook latency (`benchmarks/results.json`, commit 82691be).

## [0.2.0] - 2026-11-05

### Added
- Honest component status table in README.
- Explicit LIMITATIONS section (single-user, runs on one machine, limited adapters, no production scheduler).
- Clarified the one-sentence description: receipts you can check offline for hooked tool calls.
- Pinned Python >=3.10 more clearly in install notes.
- Every major README claim now has a corresponding command or test name that a stranger can run in <5 minutes.

### Changed
- README lead sentence focuses on the authorization + evidence plane, not historical iMessage/Hermes remote control.
- Hermes is documented only as one example runtime adapter.

### Fixed
- Install instructions checked on a clean clone with `pip install -e .`.

## [0.1.0] - earlier

Initial vertical slice: signed receipts, policy engine, hash-chained audit, Merkle checkpoints, offline hash-chain checking, tamper matrix, receipt binding tests, NullAgent adapter.
