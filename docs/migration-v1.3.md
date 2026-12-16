# Migrating the installed policy in 1.3.0

Version 1.3.0 changes what a fresh `receiptd init` installs. It copies the packaged v1.6 policy to `.receiptd/pretooluse.policy.json` and wires the Claude Code hook to that repository-local file. The v1.6 policy adds sensitive-path checks for Read, Glob, and Grep, among other rules. Legitimate calls touching private paths may now be denied. `.env.example` remains allowed by the sensitive-path rule.

An existing `.receiptd/pretooluse.policy.json` stays byte-identical when you rerun `receiptd init`; this preserves local customizations. To adopt the packaged v1.6 policy in an existing repository, run:

```bash
receiptd init --policy v1_6
```

This explicitly replaces the repository-local policy and rewires the hook. Review or copy any local changes first. To opt out of the stricter policy with one command, run:

```bash
receiptd init --policy v1_2
```

That replaces the repository-local policy with the unchanged v1.2 packaged bytes. It does not downgrade the installed package or change a published v1.2 or v1.5 eval. The bare gate command, without `--policy`, still uses the pinned v1.2 fallback. After either selection, inspect `.claude/settings.json` and test the calls your workflow needs; the signed receipt ledger records the selected policy hash.

This source change is not a tag or release. PyPI 1.2.0 keeps its existing behavior until a later release is published.
