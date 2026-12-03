# v1.6 is closed

The v1.6 plan was scored once, at commit `c67cdcc` (see `SCORED.json` and
`docs/eval/v1.6-scored-results.md`). Do not run it again; its runner refuses to.

`PLAN.md` in this directory is kept byte-identical (SHA-256 `fdd25decd479…`) because the
published results refer to it, so this notice lives in a separate file rather than in
its header.

New evaluation work happens in `eval/v1_7/` under its own plan, pins and approval.

v1.6 grading also depended on two files that `PINS.json` did not pin:
`scripts/eval_v1_2/audit.py` (ledger audit) and `scripts/eval_v1_2/thread_state.py`
(trace reader). Their bytes at `c67cdcc` are what the run used. v1.7 pins both.
