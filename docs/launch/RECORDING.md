# 90-second recording shot list

Record a real terminal. Do not paste staged output, omit a failed command, or splice a clean verdict onto a different ledger. Use synthetic fixtures only. The release command below is a launch target; verify it against published 1.3.0 before recording.

1. **0–20 seconds: no-clone card.** In an empty directory, show the command and the generated card image. Run both subcommands through `uvx` so the second one does not depend on a globally installed executable:

   ```bash
   uvx --from receiptd==1.3.0 receiptd card --demo && uvx --from receiptd==1.3.0 receiptd verify-card card.json
   ```

2. **20–65 seconds: one-byte tamper.** In a checkout of this repository with `receiptd` installed, run the existing synthetic fixture demonstration. It creates a temporary project, exercises deny and allow hooks, checks the original ledger, changes one byte, and checks it again:

   ```bash
   CLIP_FAST=1 bash demos/clip.sh
   ```

   Keep the visible terminal on the real command output. The script asserts the original `AUTHENTIC` check and the changed ledger's `TAMPER DETECTED` result before printing its summaries. Do not describe the shell script as a no-clone install.

3. **65–90 seconds: evidence and limits.** Show the published release assets and the scored-results document in the browser. Name the version and one published miss verbatim. Keep `docs/LIMITS.md` visible briefly. Do not add a success rate, latency claim, or screenshot that was not produced by this run.

The exact release command and the live attestation path remain **UNVERIFIED** until 1.3.0 is published and the first release workflow completes. Time the dry run before recording; shorten the shot list if the real commands take longer.
