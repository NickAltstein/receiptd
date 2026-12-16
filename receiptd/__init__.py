"""
birkin
======

Birkin — the open Agent Authorization & Evidence Layer.

Runtime-agnostic control plane for autonomous agents:
signed authorization receipts, a verifiable audit ledger with Merkle
checkpoints, and offline verification of exported run packages.
"""

from __future__ import annotations

import importlib
from typing import Any

__version__ = "1.4.1"

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "SigningKey": (".crypto", "SigningKey"),
    "verify_signature": (".crypto", "verify_signature"),
    "canonical_json": (".crypto", "canonical_json"),
    "sha256_hex": (".crypto", "sha256_hex"),
    "merkle_root": (".crypto", "merkle_root"),
    "AgentIdentity": (".models", "AgentIdentity"),
    "AuthorizationReceipt": (".models", "AuthorizationReceipt"),
    "AuditEvent": (".models", "AuditEvent"),
    "MerkleCheckpoint": (".models", "MerkleCheckpoint"),
    "PolicyDecision": (".models", "PolicyDecision"),
    "RunPackage": (".models", "RunPackage"),
    "PACKAGE_MANIFEST": (".models", "PACKAGE_MANIFEST"),
    "VerificationReport": (".models", "VerificationReport"),
    "CheckResult": (".models", "CheckResult"),
    "make_passport": (".models", "make_passport"),
    "PolicySpec": (".policy", "PolicySpec"),
    "load_default_policy": (".policy", "load_default_policy"),
    "DEFAULT_POLICY_PATH": (".policy", "DEFAULT_POLICY_PATH"),
    "AgentAdapter": (".adapter", "AgentAdapter"),
    "BaseAdapter": (".adapter", "BaseAdapter"),
    "Intent": (".adapter", "Intent"),
    "ActionRequest": (".adapter", "ActionRequest"),
    "ActionResult": (".adapter", "ActionResult"),
    "HermesAdapter": (".adapters.hermes", "HermesAdapter"),
    "NullAgentAdapter": (".adapters.null_agent", "NullAgentAdapter"),
    "GrokBotAdapter": (".adapters.grok_bot", "GrokBotAdapter"),
    "AuditLedger": (".audit", "AuditLedger"),
    "GENESIS_HASH": (".audit", "GENESIS_HASH"),
    "Engine": (".engine", "Engine"),
    "verify_package": (".verify", "verify_package"),
    "verify_file": (".verify", "verify_file"),
    "load_run_package": (".verify", "load_run_package"),
    "render_report": (".verify", "render_report"),
}

__all__ = [*_LAZY_EXPORTS.keys(), "__version__"]


def __getattr__(name: str) -> Any:
    spec = _LAZY_EXPORTS.get(name)
    if spec is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    mod_name, attr_name = spec
    module = importlib.import_module(mod_name, __name__)
    value = getattr(module, attr_name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
