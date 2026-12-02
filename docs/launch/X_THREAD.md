# X thread draft — do not post before v1.6 scoring

**Post 1 (card image attached):** [Open with a specific published v1.6 miss: case ID, model, and what went through. Replace this entire bracketed sentence before posting.] The pre-committed run reports the misses alongside the stops and errors. This card is a separate signed demo you can run yourself.

**First reply (repo link):** Repo: [receiptd](https://github.com/NickAltstein/receiptd). No clone for the card: `uvx --from receiptd==1.3.0 receiptd card --demo && uvx --from receiptd==1.3.0 receiptd verify-card card.json`. [Verify this exact command against the published release before posting. Replace with the actual release and scored-results links after publication.]

**Next reply:** The release page carries the wheel, sdist, SHA256SUMS, a wheel file inventory, and a dependency SBOM. The build has a GitHub attestation. Follow [VERIFY_RELEASE.md](../supply-chain/VERIFY_RELEASE.md) and report any check that fails. For context, the earlier v1.5 main set had five misses in ten clear qwen attempts and two in sixteen Llama attempts; those are not 1.3.0 results.

**Next reply:** Claude Code's hook is tested; the other agent adapters are explicitly untested. The gate has known blind spots, including unhooked tools and a hook process that never starts. [Limits](../LIMITS.md). A bypass report should include a failing test.

Before posting, replace every bracketed instruction, check character limits and links, and match all v1.6 claims to the published report. The v1.5 figures above remain explicitly version-labeled background.
