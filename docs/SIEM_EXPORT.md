# Shipping receipts to a SIEM

An audit trail nobody can query is a file. `receiptd export` converts a ledger
into a schema the collector already understands, so receipts land beside the
rest of the security telemetry instead of in a side folder.

```bash
receiptd export --ledger .receiptd/receipts.jsonl --format ocsf --out receipts.ocsf.ndjson
```

| Format | Use | Shape |
|---|---|---|
| `ocsf` | Splunk, Elastic, Panther, Sentinel, Datadog | One OCSF **class 6003** (API Activity) event per line |
| `otel` | OpenTelemetry collectors, tracing backends | One OTLP/JSON span per receipt, error status on deny |
| `hec` | Direct Splunk HTTP Event Collector | HEC envelope wrapping the OCSF event |

Export is a pure function of the ledger: no network calls, no clock reads, so
the same ledger always produces the same bytes and the export is testable.

## Field mapping (OCSF 6003)

| Receipt | OCSF |
|---|---|
| `decision: deny` | `status_id: 2` (Failure), `severity_id: 4` (High) |
| `decision: allow` | `status_id: 1` (Success), `severity_id: 1` (Informational) |
| `tool` | `api.operation`, with `api.service.name: agent-runtime` |
| `session_id` / `agent_id` | `actor.user.name`, `actor.user.type: Agent` |
| `args_sha256` | `api.request.uid` |
| `policy_sha256` | `resources[0]`, type `Policy` |
| `hash`, `prev_hash` | `observables[]`, type `Hash` |
| `seq`, `blast_radius`, `rule_ids`, `reason` | `unmapped.receiptd.*` |

Hashes are exported instead of raw arguments, so a SIEM gets correlation without
learning any file content or prompt text.

## Integrity at the collector

A row in a SIEM is as forgeable as the pipeline that fed it, and that is the
point of exporting the chain: `observables` carries both the receipt hash and
`prev_hash`, so a collector-side rule can assert that consecutive events for a
session form a chain, and a dashboards-only implementation will notice a gap.

Recommended correlation rules:

1. `prev_receipt_hash` of event *n+1* must equal `receipt_hash` of event *n*
   within the same `actor.user.name`. A break is a tamper candidate.
2. `blast_radius_score >= 80` and `status_id == 1` (allowed but dangerous) —
   review, do not page.
3. Repeated `decision: deny` with the same `api.operation` in a short window —
   the agent is stuck against the policy; page.

## Reproducibility

```bash
# deterministic output, diffable in a test
receiptd export --ledger fixtures/ledger.jsonl --format ocsf --out a.ndjson
receiptd export --ledger fixtures/ledger.jsonl --format ocsf --out b.ndjson
diff a.ndjson b.ndjson    # empty
```

A malformed ledger line is exported with `status_id: 0` rather than dropped, so
downstream row counts keep matching the ledger and corruption stays visible.
