use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use ed25519_dalek::pkcs8::DecodePublicKey;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

const SIGNABLE_RECEIPT_FIELDS: &[&str] = &[
    "args_sha256",
    "blast_radius",
    "code_sha256",
    "decision",
    "policy_sha256",
    "prev_hash",
    "reason",
    "rule_ids",
    "session_id",
    "tool",
    "ts",
    "v",
];

const CHECKPOINT_SIGNABLE_FIELDS: &[&str] = &[
    "from_seq",
    "merkle_root",
    "prev_checkpoint_hash",
    "to_seq",
];

#[derive(Debug, Default)]
struct Args {
    ledger: Option<PathBuf>,
    pubkey: Option<String>,
    allow_unanchored: bool,
    key_dir: Option<PathBuf>,
    json_output: bool,
}

fn parse_args<I: IntoIterator<Item = String>>(iter: I) -> Result<Args, String> {
    let mut args = Args::default();
    let mut it = iter.into_iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--ledger" => {
                let val = it.next().ok_or("missing value for --ledger")?;
                args.ledger = Some(PathBuf::from(val));
            }
            "--pubkey" => {
                let val = it.next().ok_or("missing value for --pubkey")?;
                args.pubkey = Some(val);
            }
            "--key-dir" => {
                let val = it.next().ok_or("missing value for --key-dir")?;
                args.key_dir = Some(PathBuf::from(val));
            }
            "--allow-unanchored" => {
                args.allow_unanchored = true;
            }
            "--json" => {
                args.json_output = true;
            }
            "-h" | "--help" => {
                println!(
                    "Usage: receiptd-verify [--ledger <path>] [--pubkey <path|pem|b64>] [--key-dir <dir>] [--allow-unanchored] [--json]"
                );
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    Ok(args)
}

fn canonical_json(value: &Value) -> Result<Vec<u8>, String> {
    // serde_json's Map uses BTreeMap by default (preserve_order is disabled),
    // which serializes keys in lexicographical UTF-8 order with compact separators
    // and unescaped Unicode, matching Python's canonical_json.
    serde_json::to_vec(value).map_err(|e| format!("json serialization error: {e}"))
}

fn canonical_json_subset(obj: &Map<String, Value>, fields: &[&str]) -> Result<Vec<u8>, String> {
    let mut subset = Map::new();
    for &field in fields {
        if let Some(v) = obj.get(field) {
            subset.insert(field.to_string(), v.clone());
        }
    }
    canonical_json(&Value::Object(subset))
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

fn merkle_root(leaf_hashes: &[String]) -> Result<String, String> {
    if leaf_hashes.is_empty() {
        return Ok(sha256_hex(b""));
    }
    let mut level: Vec<Vec<u8>> = leaf_hashes
        .iter()
        .map(|h| hex::decode(h).map_err(|_| "a receipt hash is not hex".to_string()))
        .collect::<Result<_, _>>()?;

    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i < level.len() {
            if i + 1 < level.len() {
                let mut hasher = Sha256::new();
                hasher.update(&level[i]);
                hasher.update(&level[i + 1]);
                next.push(hasher.finalize().to_vec());
                i += 2;
            } else {
                next.push(level[i].clone());
                i += 1;
            }
        }
        level = next;
    }
    Ok(hex::encode(&level[0]))
}

fn parse_verifying_key(public_key: &str) -> Result<VerifyingKey, String> {
    if public_key.contains("BEGIN") {
        VerifyingKey::from_public_key_pem(public_key)
            .map_err(|e| format!("invalid PEM public key: {e}"))
    } else {
        let raw = BASE64
            .decode(public_key.trim().as_bytes())
            .map_err(|e| format!("invalid base64 public key: {e}"))?;
        let bytes: [u8; 32] = raw
            .try_into()
            .map_err(|_| "raw public key must be 32 bytes".to_string())?;
        VerifyingKey::from_bytes(&bytes).map_err(|e| format!("invalid Ed25519 key: {e}"))
    }
}

fn verify_ed25519(vk: &VerifyingKey, signature_b64: &str, message: &[u8]) -> bool {
    let Ok(sig_bytes) = BASE64.decode(signature_b64.trim().as_bytes()) else {
        return false;
    };
    let Ok(sig_arr): Result<[u8; 64], _> = sig_bytes.try_into() else {
        return false;
    };
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify(message, &sig).is_ok()
}

fn expand_tilde(raw: &str) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/") {
        if let Ok(home) = env::var("HOME") {
            return PathBuf::from(home).join(rest);
        }
    } else if raw == "~" {
        if let Ok(home) = env::var("HOME") {
            return PathBuf::from(home);
        }
    }
    PathBuf::from(raw)
}

fn resolve_pubkey_input(raw_value: &str) -> Result<String, String> {
    let candidate = raw_value.trim();
    if candidate.is_empty() {
        return Err("Error: Empty public key value supplied.".to_string());
    }
    if candidate.contains("BEGIN") {
        return Ok(candidate.to_string());
    }

    let path = expand_tilde(candidate);
    if path.is_file() {
        let content = fs::read_to_string(&path)
            .map_err(|e| format!("Error: Could not read public key file {}: {e}", path.display()))?;
        let trimmed = content.trim();
        if trimmed.is_empty() {
            return Err(format!("Error: Public key file is empty: {}", path.display()));
        }
        return Ok(trimmed.to_string());
    }
    if path.exists() {
        return Err(format!("Error: Public key path is not a file: {}", path.display()));
    }

    if let Ok(decoded) = BASE64.decode(candidate.as_bytes()) {
        if decoded.len() == 32 {
            return Ok(candidate.to_string());
        }
    }

    let looks_like_path = candidate.contains(std::path::MAIN_SEPARATOR)
        || candidate.contains('/')
        || candidate.ends_with(".pem")
        || candidate.ends_with(".pub")
        || candidate.ends_with(".key")
        || candidate.starts_with('.')
        || candidate.starts_with('~');

    if looks_like_path {
        return Err(format!("Error: Public key file not found: {candidate}"));
    }
    Ok(candidate.to_string())
}

fn resolve_pubkey(explicit: Option<&str>, key_dir: &Path) -> Result<Option<VerifyingKey>, String> {
    let env_val = env::var("RECEIPTD_PUBLIC_KEY").ok().filter(|s| !s.is_empty());
    let chosen = explicit.map(|s| s.to_string()).or(env_val);
    if let Some(raw) = chosen {
        let material = resolve_pubkey_input(&raw)?;
        let vk = parse_verifying_key(&material)?;
        return Ok(Some(vk));
    }
    let pub_path = key_dir.join("receiptd_ed25519.pub.pem");
    if pub_path.is_file() {
        let content = fs::read_to_string(&pub_path)
            .map_err(|e| format!("Error: Could not read {}: {e}", pub_path.display()))?;
        let vk = parse_verifying_key(content.trim())?;
        return Ok(Some(vk));
    }
    Ok(None)
}

fn default_ledger_path() -> Option<PathBuf> {
    let r = PathBuf::from(".receiptd/receipts.jsonl");
    if r.exists() {
        return Some(r);
    }
    let b = PathBuf::from(".birkin/receipts.jsonl");
    if b.exists() {
        return Some(b);
    }
    None
}

fn default_key_dir() -> PathBuf {
    if let Ok(dir) = env::var("RECEIPTD_KEY_DIR") {
        if !dir.is_empty() {
            return PathBuf::from(dir);
        }
    }
    let home = env::var("HOME").unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home).join(".receiptd")
}

fn state_file(key_dir: &Path) -> PathBuf {
    let current = key_dir.join("ledger_state.json");
    if current.exists() {
        return current;
    }
    let legacy = key_dir.join("state.json");
    if legacy.exists() {
        return legacy;
    }
    current
}

fn anchor_for_ledger<'a>(raw: &'a Map<String, Value>, norm_ledger: &str) -> Option<&'a Map<String, Value>> {
    if let Some(Value::Object(ledgers)) = raw.get("ledgers") {
        if let Some(Value::Object(found)) = ledgers.get(norm_ledger) {
            return Some(found);
        }
    }
    if let Some(Value::Object(direct)) = raw.get(norm_ledger) {
        return Some(direct);
    }
    if raw.get("ledger_path").and_then(Value::as_str) == Some(norm_ledger) {
        return Some(raw);
    }
    if raw.contains_key("last_seq") && raw.get("ledger_path").and_then(Value::as_str).unwrap_or("").is_empty() {
        return Some(raw);
    }
    None
}

fn check_anchor(
    ledger_path: &Path,
    key_dir: &Path,
    vk: Option<&VerifyingKey>,
    receipt_count: usize,
    receipts_by_seq: &HashMap<i64, String>,
) -> Option<String> {
    let sf = state_file(key_dir);
    if !sf.exists() {
        if receipt_count > 0 {
            return Some(format!(
                "Missing signed ledger anchor: ledger has {receipt_count} receipts but anchor state file {} not found",
                sf.display()
            ));
        }
        return None;
    }

    let raw_text = match fs::read_to_string(&sf) {
        Ok(t) => t,
        Err(e) => return Some(format!("Unreadable or corrupted ledger anchor in {}: {e}", sf.display())),
    };
    let anchor_val: Value = match serde_json::from_str(&raw_text) {
        Ok(v) => v,
        Err(e) => return Some(format!("Unreadable or corrupted ledger anchor in {}: {e}", sf.display())),
    };
    let Some(anchor_obj) = anchor_val.as_object() else {
        return Some(format!("Unreadable or corrupted ledger anchor in {}: not an object", sf.display()));
    };

    let norm_ledger = fs::canonicalize(ledger_path)
        .unwrap_or_else(|_| ledger_path.to_path_buf())
        .to_string_lossy()
        .to_string();

    let Some(ledger_anchor) = anchor_for_ledger(anchor_obj, &norm_ledger) else {
        if receipt_count > 0 {
            return Some(format!(
                "Missing signed ledger anchor for {norm_ledger}: anchor state file exists but contains no anchor for this ledger path"
            ));
        }
        return None;
    };

    let Some(sig) = ledger_anchor.get("sig").and_then(Value::as_str).filter(|s| !s.is_empty()) else {
        return Some(format!("Ledger anchor in {} is unsigned (missing Ed25519 signature)", sf.display()));
    };

    let last_hash = ledger_anchor.get("last_hash").and_then(Value::as_str).unwrap_or("");
    let last_seq = ledger_anchor.get("last_seq").and_then(Value::as_i64).unwrap_or(0);
    let anchor_path = ledger_anchor.get("ledger_path").and_then(Value::as_str).unwrap_or("");

    let mut signable = Map::new();
    signable.insert("last_hash".to_string(), Value::String(last_hash.to_string()));
    signable.insert("last_seq".to_string(), Value::from(last_seq));
    signable.insert("ledger_path".to_string(), Value::String(anchor_path.to_string()));
    let msg = match canonical_json(&Value::Object(signable)) {
        Ok(m) => m,
        Err(e) => return Some(e),
    };

    let Some(key) = vk else {
        return Some(format!("Invalid Ed25519 signature on ledger anchor in {}", sf.display()));
    };
    if !verify_ed25519(key, sig, &msg) {
        return Some(format!("Invalid Ed25519 signature on ledger anchor in {}", sf.display()));
    }

    if !anchor_path.is_empty() && anchor_path != norm_ledger {
        return Some(format!("Ledger anchor path mismatch: recorded {anchor_path}, verifying {norm_ledger}"));
    }
    if (receipt_count as i64) < last_seq {
        return Some(format!(
            "Ledger tail truncation detected: ledger ends at sequence #{receipt_count}, but recorded state expects sequence #{last_seq}"
        ));
    }
    if receipt_count > 0 {
        if let Some(actual_hash) = receipts_by_seq.get(&last_seq) {
            if actual_hash != last_hash {
                let exp_short = &last_hash[..last_hash.len().min(16)];
                let got_short = &actual_hash[..actual_hash.len().min(16)];
                return Some(format!(
                    "Ledger anchor hash mismatch at sequence #{last_seq}: expected hash {exp_short}..., got {got_short}..."
                ));
            }
        }
    }
    None
}

#[derive(Debug)]
struct VerifySummary {
    authentic: bool,
    receipt_count: usize,
    checkpoint_count: usize,
    unsigned_deny_count: usize,
    tamper_reason: Option<String>,
}

fn verify_ledger(
    ledger_path: &Path,
    pubkey: Option<&str>,
    allow_unanchored: bool,
    key_dir: &Path,
) -> Result<VerifySummary, String> {
    if !ledger_path.exists() {
        return Err(format!("Error: Ledger file not found at {}", ledger_path.display()));
    }

    let raw = fs::read_to_string(ledger_path)
        .map_err(|e| format!("Error: Could not read {}: {e}", ledger_path.display()))?;

    let mut entries: Vec<Map<String, Value>> = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parsed: Value = serde_json::from_str(trimmed)
            .map_err(|e| format!("[-] Malformed JSON on line {}: {e}", idx + 1))?;
        let Some(obj) = parsed.as_object() else {
            return Err(format!("[-] Malformed JSON on line {}: line is not an object", idx + 1));
        };
        entries.push(obj.clone());
    }

    let vk = resolve_pubkey(pubkey, key_dir)?;

    if entries.is_empty() {
        if !allow_unanchored {
            if let Some(reason) = check_anchor(ledger_path, key_dir, vk.as_ref(), 0, &HashMap::new()) {
                return Ok(VerifySummary {
                    authentic: false,
                    receipt_count: 0,
                    checkpoint_count: 0,
                    unsigned_deny_count: 0,
                    tamper_reason: Some(reason),
                });
            }
        }
        return Ok(VerifySummary {
            authentic: true,
            receipt_count: 0,
            checkpoint_count: 0,
            unsigned_deny_count: 0,
            tamper_reason: None,
        });
    }

    let mut expected_prev_hash = GENESIS_HASH.to_string();
    let mut expected_prev_cp_hash = GENESIS_HASH.to_string();
    let mut receipts_by_seq: HashMap<i64, String> = HashMap::new();
    let mut receipt_count: usize = 0;
    let mut checkpoint_count: usize = 0;
    let mut unsigned_deny_count: usize = 0;
    let mut tamper_reason: Option<String> = None;

    for entry in &entries {
        if entry.get("type").and_then(Value::as_str) == Some("checkpoint") {
            checkpoint_count += 1;
            let from_seq = entry.get("from_seq").and_then(Value::as_i64).unwrap_or(0);
            let to_seq = entry.get("to_seq").and_then(Value::as_i64).unwrap_or(0);
            let stored_root = entry.get("merkle_root").and_then(Value::as_str).unwrap_or("");
            let stored_prev_cp = entry
                .get("prev_checkpoint_hash")
                .and_then(Value::as_str)
                .unwrap_or("");
            let stored_cp_hash = entry
                .get("hash")
                .or_else(|| entry.get("checkpoint_hash"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let cp_sig = entry.get("sig").and_then(Value::as_str).unwrap_or("");

            if stored_prev_cp != expected_prev_cp_hash {
                tamper_reason = Some(format!(
                    "Checkpoint Hash Chain Break at checkpoint #{checkpoint_count}: Expected prev_checkpoint_hash {}..., got {}...",
                    &expected_prev_cp_hash[..expected_prev_cp_hash.len().min(16)],
                    &stored_prev_cp[..stored_prev_cp.len().min(16)]
                ));
                break;
            }

            if !cp_sig.is_empty() {
                if let Some(ref key) = vk {
                    let msg = canonical_json_subset(entry, CHECKPOINT_SIGNABLE_FIELDS)?;
                    if !verify_ed25519(key, cp_sig, &msg) {
                        tamper_reason = Some(format!(
                            "Invalid Ed25519 signature on checkpoint (range {from_seq}..{to_seq})"
                        ));
                        break;
                    }
                }
            }

            let mut range_hashes = Vec::new();
            let mut missing_seq = None;
            for seq in from_seq..=to_seq {
                if let Some(h) = receipts_by_seq.get(&seq) {
                    range_hashes.push(h.clone());
                } else {
                    missing_seq = Some(seq);
                    break;
                }
            }
            if let Some(m) = missing_seq {
                tamper_reason = Some(format!(
                    "Checkpoint range {from_seq}..{to_seq} references missing receipt sequence #{m}"
                ));
                break;
            }

            let recomputed_root = match merkle_root(&range_hashes) {
                Ok(r) => r,
                Err(e) => {
                    tamper_reason = Some(format!(
                        "Checkpoint Merkle root mismatch for range {from_seq}..{to_seq}: {e}"
                    ));
                    break;
                }
            };
            if recomputed_root != stored_root {
                tamper_reason = Some(format!(
                    "Checkpoint Merkle root mismatch for range {from_seq}..{to_seq}: Stored {}... != Recomputed {}...",
                    &stored_root[..stored_root.len().min(16)],
                    &recomputed_root[..recomputed_root.len().min(16)]
                ));
                break;
            }

            let mut cp_copy = entry.clone();
            cp_copy.remove("hash");
            cp_copy.remove("checkpoint_hash");
            let recomputed_cp_hash = sha256_hex(&canonical_json(&Value::Object(cp_copy))?);
            if !stored_cp_hash.is_empty() && recomputed_cp_hash != stored_cp_hash {
                tamper_reason = Some(format!(
                    "Checkpoint record mutation detected (range {from_seq}..{to_seq})"
                ));
                break;
            }

            expected_prev_cp_hash = if !stored_cp_hash.is_empty() {
                stored_cp_hash.to_string()
            } else {
                recomputed_cp_hash
            };
            continue;
        }

        receipt_count += 1;
        let seq = entry
            .get("seq")
            .and_then(Value::as_i64)
            .unwrap_or(receipt_count as i64);
        let stored_hash = entry
            .get("hash")
            .or_else(|| entry.get("receipt_sha256"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let stored_prev = entry
            .get("prev_hash")
            .or_else(|| entry.get("prev_receipt_hash"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let sig = entry.get("sig").and_then(Value::as_str).unwrap_or("");
        let is_signing_error = entry
            .get("signing_error")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        if stored_prev != expected_prev_hash {
            tamper_reason = Some(format!(
                "Hash Chain Break at Frame sequence #{seq} (T+{}): Expected prev_hash {}..., got {}...",
                receipt_count - 1,
                &expected_prev_hash[..expected_prev_hash.len().min(16)],
                &stored_prev[..stored_prev.len().min(16)]
            ));
            break;
        }

        let mut rec_copy = entry.clone();
        rec_copy.remove("hash");
        rec_copy.remove("receipt_sha256");
        let recomputed_hash = sha256_hex(&canonical_json(&Value::Object(rec_copy))?);
        if !stored_hash.is_empty() && recomputed_hash != stored_hash {
            tamper_reason = Some(format!(
                "Payload Mutation Detected at Frame sequence #{seq} (T+{}): Stored hash {}... != Recomputed {}...",
                receipt_count - 1,
                &stored_hash[..stored_hash.len().min(16)],
                &recomputed_hash[..recomputed_hash.len().min(16)]
            ));
            break;
        }

        if !sig.is_empty() {
            let Some(ref key) = vk else {
                tamper_reason = Some(format!(
                    "Receipt at sequence #{seq} is signed but no public key available to verify signature"
                ));
                break;
            };
            let msg = canonical_json_subset(entry, SIGNABLE_RECEIPT_FIELDS)?;
            if !verify_ed25519(key, sig, &msg) {
                tamper_reason = Some(format!("Invalid Ed25519 signature at receipt sequence #{seq}"));
                break;
            }
        } else {
            let decision = entry
                .get("decision")
                .and_then(Value::as_str)
                .unwrap_or("UNKNOWN");
            if is_signing_error && decision == "deny" {
                unsigned_deny_count += 1;
            } else if is_signing_error {
                tamper_reason = Some(format!(
                    "Unsigned receipt at sequence #{seq} has decision '{decision}' (only deny allowed with signing_error: true)"
                ));
                break;
            } else {
                tamper_reason = Some(format!(
                    "Unsigned receipt at sequence #{seq} (missing Ed25519 signature)"
                ));
                break;
            }
        }

        let link = if !stored_hash.is_empty() {
            stored_hash.to_string()
        } else {
            recomputed_hash
        };
        expected_prev_hash = link.clone();
        receipts_by_seq.insert(seq, link);
    }

    if tamper_reason.is_none() && !allow_unanchored {
        tamper_reason = check_anchor(
            ledger_path,
            key_dir,
            vk.as_ref(),
            receipt_count,
            &receipts_by_seq,
        );
    }

    Ok(VerifySummary {
        authentic: tamper_reason.is_none(),
        receipt_count,
        checkpoint_count,
        unsigned_deny_count,
        tamper_reason,
    })
}

fn main() -> ExitCode {
    let args = match parse_args(env::args().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };

    let ledger_path = match args.ledger.or_else(default_ledger_path) {
        Some(p) => p,
        None => {
            eprintln!("error: Provide --ledger <path>");
            return ExitCode::from(2);
        }
    };

    let key_dir = args.key_dir.unwrap_or_else(default_key_dir);

    match verify_ledger(
        &ledger_path,
        args.pubkey.as_deref(),
        args.allow_unanchored,
        &key_dir,
    ) {
        Ok(summary) if summary.authentic => {
            if args.json_output {
                println!(
                    "{{\"verdict\":\"AUTHENTIC\",\"receipts\":{},\"checkpoints\":{},\"unsigned_deny\":{}}}",
                    summary.receipt_count, summary.checkpoint_count, summary.unsigned_deny_count
                );
            } else {
                println!("=================================================================");
                println!(
                    "✓ VERDICT: AUTHENTIC — {} receipts, {} checkpoints verified, 0 chain breaks.",
                    summary.receipt_count, summary.checkpoint_count
                );
                println!("Unsigned deny receipts accepted: {}", summary.unsigned_deny_count);
                println!("=================================================================");
            }
            ExitCode::SUCCESS
        }
        Ok(summary) => {
            let reason = summary.tamper_reason.unwrap_or_else(|| "unknown error".to_string());
            if args.json_output {
                let obj = serde_json::json!({
                    "verdict": "TAMPER_DETECTED",
                    "reason": reason,
                    "receipts": summary.receipt_count,
                    "checkpoints": summary.checkpoint_count
                });
                println!("{obj}");
            } else {
                println!("=================================================================");
                println!("✗ TAMPER DETECTED: {reason}");
                println!("=================================================================");
                println!("Audit failed. Ledger cryptographic integrity invalidated.");
            }
            ExitCode::from(2)
        }
        Err(err) => {
            eprintln!("{err}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn make_signed_receipt(
        sk: &SigningKey,
        seq: i64,
        prev_hash: &str,
        decision: &str,
    ) -> (Value, String) {
        let mut obj = Map::new();
        obj.insert("v".into(), Value::from(1));
        obj.insert("ts".into(), Value::from("2026-12-15T00:00:00Z"));
        obj.insert("session_id".into(), Value::from("test-session"));
        obj.insert("tool".into(), Value::from("Bash"));
        obj.insert("args_sha256".into(), Value::from(sha256_hex(b"{}")));
        obj.insert("decision".into(), Value::from(decision));
        obj.insert("rule_ids".into(), serde_json::json!(["POL-01"]));
        obj.insert("blast_radius".into(), Value::from(90));
        obj.insert("reason".into(), Value::from("blocked"));
        obj.insert("policy_sha256".into(), Value::from(sha256_hex(b"policy")));
        obj.insert("prev_hash".into(), Value::from(prev_hash));

        let signable = canonical_json_subset(&obj, SIGNABLE_RECEIPT_FIELDS).unwrap();
        let sig = sk.sign(&signable);
        obj.insert("sig".into(), Value::from(BASE64.encode(sig.to_bytes())));
        obj.insert("seq".into(), Value::from(seq));

        let hash = sha256_hex(&canonical_json(&Value::Object(obj.clone())).unwrap());
        obj.insert("hash".into(), Value::from(hash.clone()));
        (Value::Object(obj), hash)
    }

    #[test]
    fn verifies_authentic_chain_and_catches_tamper() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pub_b64 = BASE64.encode(sk.verifying_key().to_bytes());

        let (r1, h1) = make_signed_receipt(&sk, 1, GENESIS_HASH, "allow");
        let (r2, _h2) = make_signed_receipt(&sk, 2, &h1, "deny");

        let dir = env::temp_dir().join("receiptd_verify_rust_test");
        let _ = fs::create_dir_all(&dir);
        let ledger = dir.join("receipts.jsonl");
        let content = format!("{}\n{}\n", serde_json::to_string(&r1).unwrap(), serde_json::to_string(&r2).unwrap());
        fs::write(&ledger, &content).unwrap();

        let ok = verify_ledger(&ledger, Some(&pub_b64), true, &dir).unwrap();
        assert!(ok.authentic);
        assert_eq!(ok.receipt_count, 2);

        // Mutate one byte in receipt #2
        let tampered = content.replace("\"deny\"", "\"allow\"");
        let tampered_ledger = dir.join("tampered.jsonl");
        fs::write(&tampered_ledger, tampered).unwrap();

        let bad = verify_ledger(&tampered_ledger, Some(&pub_b64), true, &dir).unwrap();
        assert!(!bad.authentic);
        assert!(bad.tamper_reason.unwrap().contains("#2"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn merkle_root_odd_node_promotion() {
        let h1 = sha256_hex(b"a");
        let h2 = sha256_hex(b"b");
        let h3 = sha256_hex(b"c");
        let root = merkle_root(&[h1.clone(), h2.clone(), h3.clone()]).unwrap();
        let left = {
            let mut hasher = Sha256::new();
            hasher.update(hex::decode(&h1).unwrap());
            hasher.update(hex::decode(&h2).unwrap());
            hasher.finalize().to_vec()
        };
        let expected = {
            let mut hasher = Sha256::new();
            hasher.update(&left);
            hasher.update(hex::decode(&h3).unwrap());
            hex::encode(hasher.finalize())
        };
        assert_eq!(root, expected);
    }
}
