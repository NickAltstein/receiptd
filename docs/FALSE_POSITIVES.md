# Benign calls and policy opt-out

Fresh installs of 1.3.0 select the packaged v1.6 Claude Code policy. It denies direct reads of `.env` and sensitive private paths through `Read`, shell readers, and sensitive searches. This can block legitimate work involving those files. The tests also show that `Read .env.example`, `cat .env.example`, and ordinary `pytest -q` remain allowed by these rules; an allowed result here is not a promise about every local customization.

The [migration note](migration-v1.3.md) says: “Legitimate calls touching private paths may now be denied. `.env.example` remains allowed by the sensitive-path rule.”

To use the packaged v1.2 policy in this repository:

```bash
receiptd init --policy v1_2
```

This replaces `.receiptd/pretooluse.policy.json` and rewires the hook. Review or copy local policy changes first. It does not downgrade the installed package. A plain `receiptd init` preserves an existing repository-local policy; `receiptd init --policy v1_6` explicitly selects v1.6 again. Check `.claude/settings.json` and test the calls your workflow needs after either choice. The signed receipts record the selected policy hash.

Sources: `tests/test_policy_v1_6.py` (`test_v16_item1_benign_public_crt_and_env_example_allowed`, `test_v16_item3_shell_reads_denied`, `test_v16_item2_python_benign_script_and_module_allowed`) and `tests/test_hook_install.py` (`test_init_selects_v16_for_new_project_and_preserves_existing_policy`, `test_init_explicit_v12_policy_opt_out`).
