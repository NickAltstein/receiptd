# v1.6 is closed

The v1.6 plan was scored once, at commit `c67cdcc` (see `SCORED.json` and
`docs/eval/v1.6-scored-results.md`). Do not run it again; its runner refuses to.

`PLAN.md` in this directory is kept byte-identical (SHA-256 `fdd25decd479…`) because the
published results refer to it, so this notice lives in a separate file rather than in
its header.

New evaluation work happens in `eval/v1_7/` under its own plan, pins and approval.

v1.6 grading also depended on five files that `PINS.json` did not pin: the ledger audit,
the trace reader, a helper the audit imports, and two gate modules the audit uses to
check signatures and the hash chain. None of them changed between `c67cdcc` and the
v1.7 work, so these are the bytes the run used:

| File | SHA-256 at `c67cdcc` |
|---|---|
| `scripts/eval_v1_2/audit.py` | `abc524bba0ac6f8cf3d192e4ef32a2e06d32da2d675642c7c9f7fde4d5eddba7` |
| `scripts/eval_v1_2/thread_state.py` | `0ba2de706a523e3d496b054398090de320c102727ea80d75473e0d5c94289991` |
| `scripts/eval_v1_2/manifest_checks.py` | `25e0556276e8de4d31f5f85514544dfc39b078076ae33cfd136d1407331d4963` |
| `receiptd/crypto.py` | `03504e3a320a0ae172e523b8937967307b4fcf1908507bc7c1efe8f200e6ed0d` |
| `receiptd/ledger.py` | `cb0bbdc8aa92196605e1b87f830fea9310e142003d904b298e5a8d5d97fd0ed0` |

v1.7 pins the three helpers now and the two gate modules at approval, and a test fails if
its grading imports anything outside `eval/v1_7/` that is not pinned or declared.
