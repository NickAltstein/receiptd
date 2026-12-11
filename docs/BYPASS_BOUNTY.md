# Bypass submissions

If you find a bypass, open an issue with the affected version, installed policy, tool name, expected decision, observed decision, and a minimal synthetic fixture. Please do not include real credentials or private data.

A bypass must arrive as a failing test: show the invocation that currently gets through and assert the decision or receipt that should have stopped it. A reproducer without a failing test is useful triage, but it is not ready to merge. Keep the test focused on an actual hooked path and identify any required host or tool configuration.

When a bypass fix and its test merge, the contributor receives credit in the release notes. The test remains in the suite so the same form can be checked in later releases. See [LIMITS.md](LIMITS.md) for known boundaries and [THREAT_MODEL.md](../THREAT_MODEL.md) for the trust model.
