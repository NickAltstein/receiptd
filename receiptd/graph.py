"""Offline HTML view of a hook ledger."""

import base64
import json
import re
from datetime import datetime, timedelta
from html import escape
from pathlib import Path

from .crypto import get_pubkey_id
from .models import AgentIdentity

LOGO_PATH = Path(__file__).resolve().parent / "card" / "assets" / "lockup.png"
LOGO_BLACK_PATH = LOGO_PATH.with_name("lockup-black.png")

IDENTIFIER = re.compile(r"[A-Za-z0-9_:-]{1,128}")
HEX = re.compile(r"[a-fA-F0-9]{64}")
TIMESTAMP = re.compile(r"[0-9T:Z.+-]{10,40}")
SIGNATURE = re.compile(r"[A-Za-z0-9+/=_-]{1,256}")
HOOK_REASONS = {"allowed", "receiptd: signing unavailable"}


def _field(value, pattern, length=None):
    if isinstance(value, str) and pattern.fullmatch(value):
        return escape(value[:length])
    return "Unavailable"


def _summary(rows, key, pattern):
    return ", ".join(dict.fromkeys(_field(row.get(key), pattern) for row in rows)) or "Unavailable"


def _policy_name_row(rows):
    """Hook receipts record only the policy hash; show a name row only when one is recorded."""
    names = [row.get("policy_name") for row in rows]
    if not any(isinstance(name, str) and IDENTIFIER.fullmatch(name) for name in names):
        return ""
    return f"<dt>Policy name</dt><dd>{_summary(rows, 'policy_name', IDENTIFIER)}</dd>\n"


def _identity_block(rows):
    blocks = {}
    for row in rows:
        if not isinstance(row.get("identity"), dict):
            continue
        try:
            identity = AgentIdentity.model_validate(row["identity"])
            if not identity.verify() or identity.session_id != row.get("session_id"):
                continue
            signer = get_pubkey_id(identity.public_key)
        except (TypeError, ValueError):
            continue
        blocks[identity.signature] = (
            f'<p>Signed identity: {_field(identity.agent_id, IDENTIFIER)} · '
            f'{_field(identity.runtime, re.compile(r"[A-Za-z0-9_.-]+"))} · '
            f'{_field(identity.policy, re.compile(r"[A-Za-z0-9_.@-]+"))} · '
            f'expires {_field(identity.expires_at, TIMESTAMP)} · '
            f'signer <code>{_field(signer, HEX)}</code></p>'
        )
    return "".join(blocks.values())


def _logo_img() -> str:
    """Inline the packaged lockup so the page stays a single offline file.

    Black lockup on light backgrounds, white lockup when the viewer prefers
    dark. If the black variant is missing, the white one is used for both.
    """
    try:
        white = base64.b64encode(LOGO_PATH.read_bytes()).decode("ascii")
    except OSError:
        return ""
    try:
        black = base64.b64encode(LOGO_BLACK_PATH.read_bytes()).decode("ascii")
    except OSError:
        black = white
    return ('<picture><source media="(prefers-color-scheme: dark)" '
            f'srcset="data:image/png;base64,{white}">'
            f'<img class="logo" src="data:image/png;base64,{black}" '
            'alt="Receiptd" width="110" height="28"></picture>')


def _display_ts(value) -> str:
    """Readable UTC time for a receipt timestamp; the raw value stays in datetime=."""
    raw = _field(value, TIMESTAMP)
    if raw == "Unavailable":
        return raw
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return raw
    if parsed.utcoffset() != timedelta(0):
        return raw
    return f'<time datetime="{raw}">{parsed:%Y-%m-%d %H:%M:%S}.{parsed.microsecond // 1000:03d} UTC</time>'


STYLE = """
:root { color-scheme: light dark;
  --bg: #f6f8fa; --surface: #ffffff; --border: #d0d7de; --divider: #eaeef2;
  --fg: #1f2328; --muted: #59636e; --mono-bg: #f6f8fa;
  --ok: #1a7f37; --ok-bg: #dafbe1; --bad: #cf222e; --bad-bg: #ffebe9;
  --warn: #9a6700; --warn-bg: #fff8c5; }
@media (prefers-color-scheme: dark) { :root {
  --bg: #0d1117; --surface: #161b22; --border: #30363d; --divider: #21262d;
  --fg: #e6edf3; --muted: #8b949e; --mono-bg: #0d1117;
  --ok: #3fb950; --ok-bg: rgba(46,160,67,.15); --bad: #f85149; --bad-bg: rgba(248,81,73,.15);
  --warn: #d29922; --warn-bg: rgba(187,128,9,.15); } }
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--fg);
  font: 14px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif; }
code, .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12.5px; }
main { max-width: 64rem; margin: 0 auto; padding: 32px 24px 48px; }
p, dd, code, pre { overflow-wrap: anywhere; }
.top { display: flex; align-items: center; justify-content: space-between; gap: 16px; margin-bottom: 24px; }
.brand { display: flex; align-items: center; gap: 12px; }
.brand h1 { margin: 0; font-size: 20px; font-weight: 600; letter-spacing: -.01em; }
.logo { display: block; flex: none; height: 28px; width: auto; }
.brand .sep { width: 1px; height: 20px; background: var(--border); }
.counts { margin: 0; color: var(--muted); }
.panel { background: var(--surface); border: 1px solid var(--border); border-radius: 6px; }
.status { display: flex; align-items: center; gap: 10px; margin: 0; padding: 12px 16px;
  border-bottom: 1px solid var(--border); border-radius: 6px 6px 0 0; }
.status.ok { background: var(--ok-bg); } .status.bad { background: var(--bad-bg); }
.status .dot { width: 8px; height: 8px; border-radius: 50%; flex: none; }
.status.ok .dot { background: var(--ok); } .status.bad .dot { background: var(--bad); }
.status a { color: inherit; margin-left: auto; font-size: 13px; }
dl.meta { display: grid; grid-template-columns: 9rem 1fr; gap: 10px 16px; margin: 0; padding: 16px; }
dl.meta dt { color: var(--muted); font-size: 12px; font-weight: 500; text-transform: uppercase; letter-spacing: .04em; padding-top: 1px; }
dl.meta dd { margin: 0; }
.notes { padding: 0 16px 4px; } .notes p { margin: 0 0 12px; }
.notice { margin: 0 16px 16px; padding: 10px 12px; border-radius: 6px; background: var(--warn-bg); color: var(--fg); }
h2.section { font-size: 12px; font-weight: 600; color: var(--muted); text-transform: uppercase;
  letter-spacing: .04em; margin: 32px 0 8px; }
ol.receipts { list-style: none; margin: 0; padding: 0; }
.receipt { padding: 14px 16px; border-top: 1px solid var(--divider); }
.receipt:first-child { border-top: 0; }
.receipt.after { opacity: .6; }
.row { display: grid; grid-template-columns: 2.5rem 1fr auto; align-items: center; gap: 12px; }
.idx { color: var(--muted); font-variant-numeric: tabular-nums; }
.title { display: flex; align-items: center; gap: 10px; min-width: 0; }
.tool { font-weight: 600; }
.badge { display: inline-block; padding: 1px 8px; border-radius: 999px; font-size: 12px; font-weight: 500;
  border: 1px solid transparent; white-space: nowrap; }
.badge.allow { color: var(--ok); background: var(--ok-bg); }
.badge.deny, .badge.broken { color: var(--bad); background: var(--bad-bg); }
.badge.after { color: var(--warn); background: var(--warn-bg); }
.badge.unknown { color: var(--muted); border-color: var(--border); }
.when { color: var(--muted); font-size: 13px; font-variant-numeric: tabular-nums; text-align: right; }
.sub { margin: 4px 0 0 calc(2.5rem + 12px); color: var(--muted); font-size: 13px; }
.sub code { color: var(--fg); }
details { margin: 8px 0 0 calc(2.5rem + 12px); }
summary { cursor: pointer; color: var(--muted); font-size: 13px; }
details dl.meta { padding: 8px 0 0; grid-template-columns: 8rem 1fr; }
pre { white-space: pre-wrap; background: var(--mono-bg); border: 1px solid var(--divider); border-radius: 6px;
  padding: 10px 12px; margin: 8px 0 0; }
@media (max-width: 640px) {
  dl.meta { grid-template-columns: 1fr; gap: 2px 0; } dl.meta dd { margin-bottom: 8px; }
  .row { grid-template-columns: 2rem 1fr; } .when { grid-column: 2; text-align: left; }
  .sub, details { margin-left: calc(2rem + 12px); } .top { flex-wrap: wrap; } }
"""


def render_graph(snapshot: str, passed: bool, failure: int | None, show_args: bool) -> str:
    rows = []
    for line in snapshot.split("\n"):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except ValueError:
            row = {}
        if not isinstance(row, dict):
            row = {}
        if row.get("type") != "checkpoint":
            rows.append(row)

    allowed = sum(row.get("decision") == "allow" for row in rows)
    denied = sum(row.get("decision") == "deny" for row in rows)
    status = "pass" if passed else (
        f"fail at receipt {failure}" if failure is not None else "fail (ledger-level check)"
    )
    jump = (f'<a href="#receipt-{failure}">Go to receipt {failure}</a>'
            if not passed and failure is not None else "")
    warning = (
        '<p class="notice"><strong>Stored arguments are included. Check before sharing.</strong></p>'
        if show_args else ""
    )
    timeline = []
    for index, row in enumerate(rows, 1):
        decision = row.get("decision")
        label = "allowed" if decision == "allow" else "denied" if decision == "deny" else "Unavailable"
        kind = "allow" if decision == "allow" else "deny" if decision == "deny" else "unknown"
        classes = f"receipt {kind}"
        state = ""
        if failure is not None:
            if index == failure:
                state = '<span class="badge broken">chain broken here</span>'
            elif index > failure:
                state = '<span class="badge after">unverifiable after break</span>'
                classes += " after"
        rules = row.get("rule_ids")
        rule_names = ", ".join(_field(rule, IDENTIFIER) for rule in rules) if isinstance(rules, list) else ""
        reason = row.get("reason")
        if decision == "deny":
            if isinstance(reason, str) and reason in HOOK_REASONS:
                reason_text = escape(reason)
            elif rule_names:
                reason_text = f"Matched rule <code>{rule_names}</code>"
            else:
                reason_text = "Reason unavailable"
        else:
            reason_text = ""
        args = ""
        if show_args and "tool_input" in row:
            args = f"<pre>{escape(json.dumps(row['tool_input'], indent=2))}</pre>"
        sub = f'<p class="sub">{reason_text}</p>' if reason_text else ""
        timeline.append(f'''
<li id="receipt-{index}" class="{classes}">
<div class="row"><span class="idx">{index:02d}</span>
<span class="title"><span class="tool">{_field(row.get("tool") or row.get("tool_name"), IDENTIFIER)}</span>
<span class="badge {kind}">{label}</span>{state}</span>
<span class="when">{_display_ts(row.get("ts"))}</span></div>{sub}
<details><summary>Receipt details</summary><dl class="meta">
<dt>Receipt hash</dt><dd><code>{_field(row.get("hash") or row.get("receipt_sha256"), HEX)}</code></dd>
<dt>Prior hash</dt><dd><code>{_field(row.get("prev_hash") or row.get("prev_receipt_hash"), HEX)}</code></dd>
<dt>Signature prefix</dt><dd><code>{_field(row.get("sig"), SIGNATURE, 12)}</code></dd>
<dt>Arguments hash</dt><dd><code>{_field(row.get("args_sha256"), HEX)}</code></dd>
</dl>{args}</details></li>''')

    logo = _logo_img()
    # The lockup already reads "Receiptd"; the heading names the page.
    heading = "Session ledger" if logo else "receiptd session"
    brand = f'{logo}<span class="sep"></span><h1>{heading}</h1>' if logo else f"<h1>{heading}</h1>"
    return f'''<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline'">
<title>receiptd session</title>
<style>{STYLE}</style></head><body><main>
<header class="top"><div class="brand">{brand}</div>
<p class="counts">{len(rows)} receipts · {allowed} allowed · {denied} denied</p></header>
<section class="panel">
<p class="status {"ok" if passed else "bad"}"><span class="dot"></span>
<span>Signatures and hash chain checked: <strong>{status}</strong></span>{jump}</p>
<dl class="meta">
<dt>Session ID</dt><dd>{_summary(rows, "session_id", IDENTIFIER)}</dd>
{_policy_name_row(rows)}<dt>Policy hash</dt><dd><code>{_summary(rows, "policy_sha256", HEX)}</code></dd>
<dt>Signer key ID</dt><dd><code>{_summary(rows, "pubkey_id", HEX)}</code></dd>
</dl>{warning}<div class="notes">{_identity_block(rows)}</div></section>
<h2 class="section">Receipts</h2>
<ol class="receipts panel">{"".join(timeline)}</ol></main></body></html>
'''
