# Architecture

How a tool call is decided, what is load-bearing, and why each choice was made
over the alternative it beat. The sequence view of the happy path is in
[reference.md](docs/reference.md#core-architecture); this document is the module map,
the failure paths, and the decision log.

## Shape

```
Claude Code ──stdin JSON──▶ claude_code_gate (hook process)
                              │  deadline watchdog (5s default)
                              │  policy bytes ──▶ sha256 ──▶ receipt
                              ├─ evaluate_payload → (allow | deny, score, rules)
                              └─ receipt ──▶ ledger.append (flock, prev_hash)
                                             └─▶ anchor sign (~/.receiptd/ledger_state.json)
exit 0 allow │ exit 2 deny ─────────────────▶ Claude Code runs / blocks the call
```

Four modules carry the guarantees, and each one is deliberately small:

| Module | Responsibility | What it must never do |
|---|---|---|
| `receiptd/hooks/claude_code_gate.py` | Read stdin, load policy bytes, evaluate rules, decide, sign, append, exit 0/2 | Call a model, touch the network, exit anything but 0 or 2 |
| `receiptd/ledger.py` | Append-only JSONL, `flock` around every write, chain `prev_hash`, Merkle checkpoint, signed anchor | Rewrite or reorder an existing line |
| `receiptd/verify.py` | Recompute every hash and signature offline, report `AUTHENTIC` / `TAMPERED` | Trust the ledger's own metadata |
| `receiptd/hooks/hook_exit.py` | When the shell converts a gate crash into exit 2, append a deny receipt naming the allow receipt it overrides | Decide whether the call runs |

The card (`receiptd/card/`) is a separate, read-only surface: it parses existing
session logs and classifies them after the fact. It shares no state with the
gate and cannot influence a decision.

## Failure paths

The design constraint is that a hook which exits 0 executes the tool. Every
failure has to end in 2.

| Failure | Path | Result |
|---|---|---|
| Empty or non-object stdin | rejected before policy evaluation | exit 2, stderr only — no receipt, because there is no payload to bind one to |
| Policy missing / unreadable / invalid | `PolicyLoadError` → `POLICY_MISSING` / `POLICY_UNREADABLE` / `POLICY_INVALID` | exit 2, receipt records the policy digest (empty if the bytes were absent) |
| Signing key unavailable | unsigned deny receipt (`build_unsigned_signing_error_receipt`) | exit 2; the ledger shows the call was blocked, not that it was signed |
| Gate hangs | watchdog thread fires at the deadline, writes an unsigned `HOOK_DEADLINE_EXCEEDED` deny, then `os._exit(2)` | exit 2 before Claude Code's own hook timeout can let the call through |
| Gate crashes *after* writing an allow receipt | wrapper runs `hook_exit.py`, then exits 2 | call is blocked; ledger contains both receipts, the deny naming the allow it overrides (`tests/test_hook_exit_receipt.py`) |
| Concurrent sessions | `flock` on the ledger and on the anchor state file | writes serialize; `seq` stays monotonic |

The watchdog has a second function: `_CTX["finished"]` is set under the ledger
lock in the same block as the final write, so a gate that finishes 200ms before
the deadline is not killed mid-append.

## Trust boundary

```
untrusted bytes ──▶ model ──▶ tool call ──▶ │ gate │ ──▶ tool executes
                                             │
                        signing key + ledger + verifier live here
```

The model is not trusted to decide anything the gate can check. The gate reads
canonicalized JSON (sorted keys), not prose, so "you are allowed to do this" in
an injected document changes nothing. The adversary model and the uncovered
cases are in [THREAT_MODEL.md](THREAT_MODEL.md).

## Decision log

Each entry is a decision that was actually made, the alternative it beat, and
what the decision costs. Costs are stated so a reviewer can push on them.

### D1 — Hook, not reverse proxy

**Chosen:** a `PreToolUse` hook that the runtime invokes before execution.
**Over:** an HTTP proxy or a wrapper shell that every tool call must route through.
**Why:** the proxy only governs traffic that uses it; the hook is fired by the
runtime itself, so coverage is exactly the tool set the runtime hooks, with no
per-tool integration and no network hop. In the recorded v1.2 Apple M4 benchmark,
policy evaluation was 0.02 ms median and the full in-process path was 0.037 ms.
**Cost:** coverage stops at the hook surface (`WebFetch`, direct subprocesses
and non-Claude-Code runtimes are outside it — stated in the threat model), the
cold deny path measured 99.8 ms median in that benchmark, and the gate must exist on the
machine to be enforced at all.

### D2 — Exit code 2 as the block signal

**Chosen:** `exit 2`.
**Over:** exit 1, a JSON verdict on stdout, a marker file.
**Why:** it is the hard-block signal this command hook uses; Claude Code also
supports a structured JSON `permissionDecision: "deny"` on exit 0. Exit 2 lets
the shell wrapper preserve a block when the Python process returns a failure.
**Cost:** exit 2 cannot by itself distinguish a policy deny from a crash, so `hook_exit.py` exists
to make crashes visible in the ledger as deny receipts. A hook that is not
installed or matched never runs; `receiptd init` writes `|| exit 2`, configures
`onFailure: block`, and probes the interpreter before reporting success.

### D3 — Ed25519 over HMAC

**Chosen:** Ed25519 signatures, public key exported with `receiptd pubkey`.
**Over:** HMAC-SHA256 with a shared secret.
**Why:** a verifier can check receipts it never had a secret for, so verification
can happen on another machine, in CI, or by a third party, which is the whole
point of an offline artifact.
**Cost:** the private key sits on the host it audits, so anyone who can read
`~/.receiptd/receiptd_ed25519.pem` can sign. HMAC would have the same exposure
with worse distribution.

### D4 — Append-only JSONL over SQLite

**Chosen:** one canonical-JSON object per line, `O_APPEND`-style writes under
`flock`.
**Over:** the earlier SQLite audit-table design. The `birkin` package is now a
compatibility shim to Receiptd, not a second SQLite ledger.
**Why:** a signed hash chain detects changed or reordered rows; JSONL is
diffable, copyable to another host, and needs no schema migration to read later.
**Cost:** no queries and no indices; `verify` is a full scan; the ledger grows
without bound until the operator rotates it.

### D5 — Local signed anchor over a transparency log

**Chosen:** after each append, `record_ledger_anchor` signs
`{ledger_path, last_seq, last_hash}` into `~/.receiptd/ledger_state.json` under
its own lock, atomic replace, `0600`.
**Over:** publishing the tip to Rekor, a transparency log, or a remote witness.
**Why:** zero network dependency, works air-gapped, and catches a wholesale
ledger replacement or truncation locally.
**Cost:** the anchor is on the same host, so a root adversary defeats anchor and
ledger together. Remote anchoring is roadmap, not shipped.

### D6 — Deterministic rules over an LLM judge

**Chosen:** regex and glob rules over the canonical payload, scores summed to a
blast-radius number, deny at a threshold.
**Over:** a judge model scoring each call.
**Why:** no tokens, no latency spike, and the same input produces the same
verdict on every machine — which is what makes the receipts reproducible and the
evals meaningful.
**Cost:** a miss space by construction. Paid for on the card side with a
published corpus and a measured 9.1% miss rate ([SECURITY_EVAL.md](SECURITY_EVAL.md)),
and on the gate side with the versioned attack manifests under `eval/`.

### D7 — Bounded deadline with a deny receipt

**Chosen:** 5s default deadline (`RECEIPTD_HOOK_DEADLINE_MS`, clamped 100ms–30s),
watchdog denies and exits 2.
**Over:** letting the hook run as long as it needs.
**Why:** the gate records a denial and exits 2 within its own deadline, rather
than depending solely on Claude Code's outer timeout and `onFailure: block`.
**Cost:** a legitimately slow evaluation is denied rather than delayed, and the
deadline receipt is unsigned because key loading may be the thing that hung.

### D8 — Offline, zero-network card

**Chosen:** the card reads local `*.jsonl` session logs and makes no network call.
**Over:** uploading sessions for server-side analysis.
**Why:** the logs contain paths, hosts and prompts; a local run is the difference
between someone trying it and someone not.
**Cost:** no cross-machine corpus without the user shipping files, and no
server-side rule updates.

### D9 — OCSF as the export schema

**Chosen:** OCSF class 6003 (API Activity), plus OTLP and a HEC envelope.
**Over:** a bespoke `receiptd.json` event.
**Why:** SIEMs already normalize OCSF; one mapping beats N parsers and land the
receipts where correlation happens.
**Cost:** the mapping has to be maintained against OCSF versions, and the receipt
has fields OCSF has no slot for (they go in `unmapped.receiptd`).

## Invariants worth testing

These are the properties a change must not break, each with its test:

| Invariant | Test |
|---|---|
| Every gate failure path exits 2 | `tests/test_claude_code_gate.py`, `tests/test_gate_deadline.py`, `tests/test_gate_execution_boundary.py` |
| A receipt binds to the policy and code that produced it | `tests/test_receipt_binding.py`, `tests/test_agent_gate_hashes.py` |
| One byte changed anywhere flips the verifier | `tests/test_tamper_matrix.py` |
| Concurrent sessions keep a monotonic chain | `tests/test_signing_key_race.py` |
| Stopping is refused while tests fail | `tests/test_stop_gate.py` |
| Export is deterministic and lossless | `tests/card/test_score_and_export.py` |

## Repository map

| Path | Contents |
|---|---|
| `receiptd/hooks/` | Gate, stop gate, hook-exit recorder, shell analysis, session scope, versioned policies |
| `receiptd/` | Ledger, crypto, verifier, CLI, exporters |
| `receiptd/card/` | Offline classifier, rules, corpus, renderers |
| `eval/v1_*`, `docs/eval/` | Gate attack manifests, benign sessions, scored results |
| `benchmarks/` | Hook overhead benchmark, trifecta examples |
| `birkin/` | Compatibility shim for the pre-rename package |
