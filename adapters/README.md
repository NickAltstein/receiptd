# Agent adapters

Receiptd has one tested agent integration: the Claude Code hooks installed by `receiptd init --claude-code`. The other agents below have no adapter or integration test in this repository.

| Agent | Hook API | Status |
| --- | --- | --- |
| Claude Code | `PreToolUse` command hook; optional `Stop` hook | Tested by the repository's hook-install and gate tests. See [Claude Code](claude-code/README.md). |
| Codex | No receiptd hook mapping implemented | Untested: no adapter or integration test. |
| Gemini CLI | No receiptd hook mapping implemented | Untested: no adapter or integration test. |
| Cursor | No receiptd hook mapping implemented | Untested: no adapter or integration test. |
| OpenCode | No receiptd hook mapping implemented | Untested: no adapter or integration test. |

This matrix describes the repository's tested coverage. It makes no claim about the hook features offered by the other agents.
