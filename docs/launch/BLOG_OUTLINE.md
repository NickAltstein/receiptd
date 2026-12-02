# Blog outline — do not publish before v1.6 scoring

1. **Open with a miss.** Lead with the exact v1.6 case ID and observed outcome from the published report. Give the version, model, corpus, and error context. Do not reuse v1.5 counts as 1.3.0 results.
2. **What the gate actually sees.** Show the Claude Code PreToolUse matcher, exit-2 denial, signed receipt, and Stop hook. Link the tested adapter matrix.
3. **One-command card.** Show the real `uvx` card and verification transcript, plus the resulting image. Explain that the card demo and scored eval answer different questions.
4. **The evaluation contract.** Link the pre-committed v1.6 plan, pins, authorization, corpus, and raw per-model results. Present misses and errors before any headline threshold claim.
5. **Reproduce the release bytes.** Show the release assets, checksum check, SBOM checks, and live attestation verification. Include only steps actually completed.
6. **Where it fails.** Use [LIMITS.md](../LIMITS.md) and the published miss IDs. Separate fixed cases, known bypasses, and trust boundaries. No blanket safety claim.
7. **What to try next.** Invite synthetic failing tests via [BYPASS_BOUNTY.md](../BYPASS_BOUNTY.md), credit contributors, and link the exact release and results.

Publication checklist: replace all placeholders with published artifacts; verify the commands from a clean environment; keep errors and unattempted cases separate; link the release and result files directly. No latency or star-count framing.
