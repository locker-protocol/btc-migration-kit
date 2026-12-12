//! The audit log (E2): JSON lines, appended only.
//!
//! Each line is one JSON object with sorted members and no spaces:
//!
//! ```text
//! {"event":{...},"policy":"<64 hex>","prev":"<64 hex>","seq":0,"time":1797000000}
//! ```
//!
//! `seq` counts from 0; `time` is the Unix time the entry was written; `prev` is the SHA-256 of the
//! previous line's exact bytes (64 zeros for the first line); `policy` the digest of the policy in
//! force. The log's head is the SHA-256 of its last line. A checkpoint is an entry whose event is
//! `{"kind": "checkpoint", "key": "<x-only>", "signature": "<BIP 340>"}`, a signature by an approver
//! of `SHA256(T || T || prev)` with `T = SHA256("bmk/custody-log-checkpoint/1")`: the approver
//! vouches for everything before it.
//!
//! Verifying redoes the chain: a changed, removed, inserted or reordered line breaks it at the
//! first place it differs. Whoever holds the file can still rewrite it whole from some line on; a
//! checkpoint signed by someone else, or a head published elsewhere, is what shows that.

use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::secp256k1::{schnorr, Keypair, Message, Secp256k1, SecretKey, XOnlyPublicKey};
use serde_json::{json, Map, Value};

use crate::policy::Approver;
use crate::{sha256, tagged_hash};

const CHECKPOINT_TAG: &[u8] = b"bmk/custody-log-checkpoint/1";
/// The `prev` of the first line.
pub const GENESIS: [u8; 32] = [0; 32];

/// The line of an entry: its JSON with sorted members and no spaces (no newline).
pub fn line(seq: u64, time: u64, prev: &[u8; 32], policy: &[u8; 32], event: &Value) -> String {
    json!({
        "seq": seq,
        "time": time,
        "prev": prev.to_lower_hex_string(),
        "policy": policy.to_lower_hex_string(),
        "event": event,
    })
    .to_string()
}

/// The head of a log: the SHA-256 of its last line, or [`GENESIS`] when it is empty.
pub fn head_of(text: &str) -> [u8; 32] {
    text.lines().rfind(|l| !l.is_empty()).map_or(GENESIS, |l| sha256(l.as_bytes()))
}

/// The next line to append to `text` (the log so far): its sequence number follows the last one,
/// its `prev` is the head.
pub fn next_line(text: &str, time: u64, policy: &[u8; 32], event: &Value) -> Result<String, String> {
    let last = text.lines().rfind(|l| !l.is_empty());
    let seq = match last {
        None => 0,
        Some(l) => {
            let v: Value = serde_json::from_str(l).map_err(|_| "the log's last line is not JSON".to_string())?;
            v["seq"].as_u64().ok_or("the log's last line has no seq")? + 1
        }
    };
    Ok(line(seq, time, &head_of(text), policy, event))
}

/// The message a checkpoint signs: the tagged hash of the log's head before it.
pub fn checkpoint_message(prev: &[u8; 32]) -> [u8; 32] {
    tagged_hash(CHECKPOINT_TAG, prev)
}

/// The event of a checkpoint of the log whose head is `prev`, signed with `secret`.
pub fn checkpoint_event(prev: &[u8; 32], secret: &SecretKey) -> Value {
    let secp = Secp256k1::signing_only();
    let keypair = Keypair::from_secret_key(&secp, secret);
    let sig = secp.sign_schnorr_no_aux_rand(&Message::from_digest(checkpoint_message(prev)), &keypair);
    json!({
        "kind": "checkpoint",
        "key": keypair.x_only_public_key().0.serialize().to_lower_hex_string(),
        "signature": sig.serialize().to_lower_hex_string(),
    })
}

/// What verifying a log finds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogReport {
    pub entries: u64,
    /// The SHA-256 of the last line.
    pub head: [u8; 32],
    /// Checkpoints whose signature holds and whose key is an approver's: (seq, approver name).
    pub checkpoints: Vec<(u64, String)>,
    /// Where the policy in force changed: (seq, policy digest hex).
    pub policies: Vec<(u64, String)>,
    /// The problems, in order; empty when the log holds.
    pub problems: Vec<String>,
}

impl LogReport {
    pub fn ok(&self) -> bool {
        self.problems.is_empty()
    }
}

/// Verifies a log against the approvers who may sign its checkpoints.
pub fn verify(text: &str, approvers: &[Approver]) -> LogReport {
    let mut report =
        LogReport { entries: 0, head: GENESIS, checkpoints: Vec::new(), policies: Vec::new(), problems: Vec::new() };
    let mut prev = GENESIS;
    let mut last_time = 0;
    let mut last_policy = String::new();
    for (n, l) in text.split('\n').enumerate() {
        if l.is_empty() {
            if n + 1 != text.split('\n').count() {
                report.problems.push(format!("line {}: empty", n + 1));
            }
            continue;
        }
        let seq = n as u64;
        let v: Value = match serde_json::from_str(l) {
            Ok(v) => v,
            Err(_) => {
                report.problems.push(format!("line {}: not JSON", n + 1));
                break;
            }
        };
        let o: &Map<String, Value> = match v.as_object() {
            Some(o) if o.len() == 5 => o,
            _ => {
                report.problems.push(format!("line {}: not an entry of five members", n + 1));
                break;
            }
        };
        // The line must be exactly the canonical form of its content: no member can be rewritten
        // in another spelling.
        if serde_json::to_string(&v).ok().as_deref() != Some(l) {
            report.problems.push(format!("line {}: not in canonical form", n + 1));
            break;
        }
        if o.get("seq").and_then(Value::as_u64) != Some(seq) {
            report.problems.push(format!("line {}: seq {:?}, expected {seq}", n + 1, o.get("seq")));
            break;
        }
        if o.get("prev").and_then(Value::as_str) != Some(prev.to_lower_hex_string().as_str()) {
            report.problems.push(format!("line {}: its prev is not the SHA-256 of the line before it", n + 1));
            break;
        }
        let time = o.get("time").and_then(Value::as_u64).unwrap_or(0);
        if time < last_time {
            report.problems.push(format!("line {}: its time is before the previous entry's", n + 1));
            break;
        }
        last_time = time;
        let policy = o.get("policy").and_then(Value::as_str).unwrap_or_default().to_string();
        if policy != last_policy {
            report.policies.push((seq, policy.clone()));
            last_policy = policy;
        }
        let event = &o["event"];
        if event["kind"] == "checkpoint" {
            let key = <[u8; 32]>::from_hex(event["key"].as_str().unwrap_or_default())
                .ok()
                .and_then(|k| XOnlyPublicKey::from_slice(&k).ok());
            let sig = <[u8; 64]>::from_hex(event["signature"].as_str().unwrap_or_default())
                .ok()
                .and_then(|s| schnorr::Signature::from_slice(&s).ok());
            let holds = match (key, sig) {
                (Some(k), Some(s)) => Secp256k1::verification_only()
                    .verify_schnorr(&s, &Message::from_digest(checkpoint_message(&prev)), &k)
                    .is_ok(),
                _ => false,
            };
            match key.and_then(|k| approvers.iter().find(|a| a.key == k)) {
                Some(a) if holds => report.checkpoints.push((seq, a.name.clone())),
                Some(_) => report.problems.push(format!("line {}: a checkpoint whose signature does not hold", n + 1)),
                None => report.problems.push(format!("line {}: a checkpoint by a key no approver holds", n + 1)),
            }
        }
        prev = sha256(l.as_bytes());
        report.entries += 1;
    }
    report.head = prev;
    report
}
