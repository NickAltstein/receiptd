# Claude Code adapter

From the repository you want to protect, run:

```bash
receiptd init --claude-code
```

The existing `init` command writes a Claude Code `PreToolUse` command hook. Its matcher is `Bash|Write|Edit|MultiEdit|Read|Glob|Grep|mcp__.*`. For each matched call, the gate evaluates the repository-local policy before the tool runs and writes a signed receipt. A blocked call exits `2`; the hook-install tests exercise that exit status. An allowed call exits `0`. A tool outside the matcher is outside this hook's coverage.

To install the optional `Stop` hook, give `init` an explicit test command:

```bash
receiptd init --claude-code --test-cmd 'pytest -q'
```

The Stop hook runs that command when Claude Code attempts to stop. A failing check can block completion with exit `2` and a signed rejection receipt. Without `--test-cmd`, `init` does not install the Stop hook.

These behaviors are exercised by the repository's hook-install and gate tests. This directory contains documentation only.
