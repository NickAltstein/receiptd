# Receiptd threat model

Receiptd has two distinct surfaces. The Claude Code `PreToolUse` hook decides
whether a matched tool call may run. The Trifecta Card reads session logs after
the fact and reports a possible leak; it never enforces a decision. The
[architecture](ARCHITECTURE.md) describes their modules and failure paths.

## Claude Code hook

After `receiptd init --claude-code`, the installed matcher covers Bash, Write,
Edit, MultiEdit, Read, Glob, Grep, and `mcp__.*`. `WebFetch`, direct subprocesses,
other runtimes, and calls outside the installed matcher get no Receiptd policy
check or receipt. A repository with an older local policy keeps it until the
operator explicitly replaces it. An unknown destination is not automatically
denied; the v1.6 results document an allowed `scp` after the credential read
was blocked.

The gate evaluates fixed rules over the tool name and canonicalized arguments,
using the policy bytes it hashes into each receipt. It can miss encodings,
renamed programs, split commands, or behaviour its rules cannot see. The gate
is not a sandbox and does not inspect the effects of an allowed tool call.

For a parsed hooked call, the gate exits 0 to allow or 2 to deny and appends a
hash-chained receipt. Empty or non-object stdin exits 2 without a receipt:
there is no valid call to bind. A signing failure records an unsigned deny.
If the gate writes an allow receipt and then its command fails, the installed
shell wrapper exits 2 and `hook_exit.py` adds an overriding deny receipt.
The watchdog attempts an unsigned deny and exit 2 at the configured deadline.
None of these paths can protect a call if the hook configuration was never
loaded or the call did not match it.

`receiptd init` writes an absolute interpreter path, a shell `|| exit 2`
fallback, and `onFailure: block`, then probes a known-bad call before declaring
the installation successful. Claude Code also supports a structured JSON
`permissionDecision: "deny"`; Receiptd chooses exit 2. The runtime's current
failure and timeout behaviour is documented in [Claude Code's hook reference](https://code.claude.com/docs/en/hooks).

## Receipt integrity and host trust

Receipts carry the previous hash and an Ed25519 signature. `receiptd verify`
recomputes the chain and signatures offline; changed or reordered recorded
rows fail verification. A local signed anchor records the latest sequence and
hash, so truncation or wholesale replacement can be caught while that anchor
and its key remain trustworthy. Neither the chain nor the anchor proves that
every real tool action was logged.

The signing key and anchor sit on the audited host. An attacker with access to
the private key and anchor can forge a replacement history. A verifier running
on a compromised host can also lie. Exporting a public key permits independent
verification of the recorded receipts, but no remote witness or attestation is
shipped. Key custody and host integrity remain operator responsibilities.

## Card classifier

The Card reads local session logs after execution. Its deterministic classifier
matches program and path patterns, so a different program or egress channel
may escape it. The shipped 42-case corpus measures **30/33 exfiltration vectors
caught (90.9%)** and **0/9 benign controls falsely flagged**. The `python -c`
uploader, renamed binary, and DNS channel remain named misses. These figures
measure the Card, not prevention by the hook. See [SECURITY_EVAL.md](SECURITY_EVAL.md)
for labels, method, and the full results.

## Export and operational limits

`receiptd export` maps ledger rows to OCSF, OTLP, or Splunk HEC. It cannot
recover omitted actions and does not verify signatures during export; run
`receiptd verify` first. Chain hashes travel with the events, but a SIEM must
implement its own continuity rule to alert on a gap.

The project does not promise to prevent prompt injection, protect a compromised
host, inspect tool effects after an allow, or provide compliance certification.
