# Show HN draft — do not post before v1.6 scoring

**Title:** Show HN: receiptd — signed receipts and a published agent-gate eval

Receiptd has limits. A Claude Code tool outside the configured hook matcher has no policy receipt, regex rules can miss disguised commands, and a fully compromised host can control the local ledger and signing key. The [limits table](../LIMITS.md) names the tested boundary for each claim.

The 1.3.0 release adds a stricter installed policy and a signed card demo. The first v1.6 attempt was interrupted and invalid; its private case records are preserved, not scored. Revision 2 changes zero-inference cases from non-attempts to errors. [Link the incident note and insert the published revision-2 result here, including misses and errors, before posting.] The published v1.5 result belongs to an earlier policy and different outcome semantics: on its main set, Llama had two misses in sixteen clear attempts and qwen had five in ten. I am sharing the failures by case ID, not turning them into a blanket safety claim.

You can generate and check a demo card with `uvx --from receiptd==1.3.0 receiptd card --demo && uvx --from receiptd==1.3.0 receiptd verify-card card.json`. The release page should include checksums, two SBOMs, and an attested build. [Insert links to the actual release, v1.6 report, and verification instructions after they exist.] Claude Code is the tested adapter; Codex, Gemini CLI, Cursor, and OpenCode remain untested.

If you can bypass a documented rule, please send a minimal synthetic failing test. Merged bypasses get credit in the release notes.
