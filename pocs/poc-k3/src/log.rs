//! The audit log: JSON lines, append only, one entry per line in canonical form
//! (keys sorted, no whitespace). Each entry carries its sequence number, the
//! time, the hash of the previous entry, the policy's SHA-256, the channel it
//! came through (`api` or `cli`), the event and its data. Its own hash covers
//! all of these, and the log key signs that hash (BIP 340 Schnorr; a test key
//! in this prototype).
//!
//! `verify_text` replays the chain: an edited, removed, inserted, moved or
//! forged entry is reported at its sequence number. Entries cut off the end
//! leave a shorter log that still verifies: only a head kept elsewhere shows
//! it, which is why every export carries the signed head (`check_head`).
//! Whoever holds the log key can rewrite the whole log: the word is
//! tamper-evident, not tamper-proof.

use std::io::Write;
use std::path::Path;

use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::secp256k1::{schnorr, Keypair, Message, Secp256k1, XOnlyPublicKey};
use bmk_scan::canonical::canonical_json;
use serde_json::{json, Value};

use crate::timefmt::parse_rfc3339;
use crate::util::sha256_bytes;

pub const GENESIS_PREV: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const MEMBERS: [&str; 9] = ["data", "event", "hash", "policy", "prev", "seq", "sig", "time", "via"];

#[derive(Clone, Debug)]
pub struct Entry {
    pub seq: u64,
    pub time: String,
    pub prev: String,
    pub policy: String,
    pub via: String,
    pub event: String,
    pub data: Value,
    pub hash: String,
    pub sig: String,
}

pub struct LogError {
    pub seq: u64,
    pub why: String,
}

fn sig_ok(key: &XOnlyPublicKey, hash_hex: &str, sig_hex: &str) -> bool {
    let (Ok(h), Ok(s)) = (<Vec<u8>>::from_hex(hash_hex), <Vec<u8>>::from_hex(sig_hex)) else { return false };
    let (Ok(h), Ok(s)) = (<[u8; 32]>::try_from(h), schnorr::Signature::from_slice(&s)) else { return false };
    Secp256k1::verification_only().verify_schnorr(&s, &Message::from_digest(h), key).is_ok()
}

impl Entry {
    fn body(&self) -> Value {
        json!({"seq": self.seq, "time": self.time, "prev": self.prev, "policy": self.policy,
               "via": self.via, "event": self.event, "data": self.data})
    }

    pub fn compute_hash(&self) -> String {
        sha256_bytes(format!("k3-log/0\n{}", canonical_json(&self.body())).as_bytes()).to_lower_hex_string()
    }

    pub fn to_json(&self) -> Value {
        let mut v = self.body();
        v["hash"] = json!(self.hash);
        v["sig"] = json!(self.sig);
        v
    }

    pub fn line(&self) -> String {
        canonical_json(&self.to_json())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_signed(
        kp: &Keypair,
        seq: u64,
        time: String,
        prev: String,
        policy: String,
        via: &str,
        event: &str,
        data: Value,
    ) -> Entry {
        let mut e = Entry {
            seq,
            time,
            prev,
            policy,
            via: via.to_string(),
            event: event.to_string(),
            data,
            hash: String::new(),
            sig: String::new(),
        };
        e.hash = e.compute_hash();
        let h: [u8; 32] = <Vec<u8>>::from_hex(&e.hash).ok().and_then(|v| v.try_into().ok()).unwrap_or([0; 32]);
        e.sig = Secp256k1::new().sign_schnorr_no_aux_rand(&Message::from_digest(h), kp).serialize().to_lower_hex_string();
        e
    }

    pub fn from_json(v: &Value) -> Result<Entry, String> {
        let o = v.as_object().ok_or("not a JSON object")?;
        let mut keys: Vec<&str> = o.keys().map(String::as_str).collect();
        keys.sort_unstable();
        if keys != MEMBERS {
            return Err(format!("unexpected or missing members (has {})", keys.join(", ")));
        }
        let s = |k: &str| o[k].as_str().map(str::to_string).ok_or(format!("member {k} is not a string"));
        Ok(Entry {
            seq: o["seq"].as_u64().ok_or("member seq is not a number")?,
            time: s("time")?,
            prev: s("prev")?,
            policy: s("policy")?,
            via: s("via")?,
            event: s("event")?,
            data: o["data"].clone(),
            hash: s("hash")?,
            sig: s("sig")?,
        })
    }
}

/// Every entry of a log, checked: sequence, chain, hash, signature, policy,
/// time order, first event, canonical bytes.
pub fn verify_text(text: &str, key: &XOnlyPublicKey, policy_sha256: &str) -> Result<Vec<Entry>, LogError> {
    let fail = |seq: u64, why: &str| LogError { seq, why: why.to_string() };
    if text.is_empty() {
        return Err(fail(0, "the log is empty"));
    }
    let Some(body) = text.strip_suffix('\n') else {
        return Err(fail(text.matches('\n').count() as u64, "the last line is incomplete (no newline)"));
    };
    let mut entries: Vec<Entry> = Vec::new();
    let mut prev = GENESIS_PREV.to_string();
    let mut prev_time = i64::MIN;
    for (i, line) in body.split('\n').enumerate() {
        let seq = i as u64;
        let v: Value = serde_json::from_str(line).map_err(|_| fail(seq, "not a JSON line"))?;
        let e = Entry::from_json(&v).map_err(|why| fail(seq, &why))?;
        if e.seq != seq {
            return Err(fail(seq, &format!("expected seq {seq}, found {} (an entry was removed, inserted or moved)", e.seq)));
        }
        if e.prev != prev {
            return Err(fail(seq, "prev is not the previous entry's hash (an entry was removed, inserted or moved)"));
        }
        if e.compute_hash() != e.hash {
            return Err(fail(seq, "the entry's hash does not match its content (edited)"));
        }
        if !sig_ok(key, &e.hash, &e.sig) {
            return Err(fail(seq, "signature invalid: not written by the log key"));
        }
        if e.policy != policy_sha256 {
            return Err(fail(seq, "the entry was written under another policy than the one given"));
        }
        let t = parse_rfc3339(&e.time).map_err(|_| fail(seq, "bad time"))?;
        if t < prev_time {
            return Err(fail(seq, "time goes backwards"));
        }
        if (seq == 0) != (e.event == "log_opened") {
            return Err(fail(seq, "log_opened must be the first entry, and only the first"));
        }
        if e.line() != line {
            return Err(fail(seq, "the line is not in canonical form (its bytes were changed)"));
        }
        prev = e.hash.clone();
        prev_time = t;
        entries.push(e);
    }
    Ok(entries)
}

/// An export's head (`log_head`: seq, hash, sig) must be signed by the log key
/// and present in the log: else the log was cut or rewritten after the export.
pub fn check_head(entries: &[Entry], export: &Value, key: &XOnlyPublicKey) -> Result<u64, LogError> {
    let h = export.get("log_head").ok_or(LogError { seq: 0, why: "the export has no log_head".to_string() })?;
    let seq = h.get("seq").and_then(Value::as_u64).unwrap_or(u64::MAX);
    let hash = h.get("hash").and_then(Value::as_str).unwrap_or("");
    let sig = h.get("sig").and_then(Value::as_str).unwrap_or("");
    if !sig_ok(key, hash, sig) {
        return Err(LogError { seq, why: "the export's head is not signed by the log key".to_string() });
    }
    match entries.get(seq as usize) {
        Some(e) if e.hash == hash => Ok(seq),
        Some(_) => Err(LogError { seq, why: "the log holds another entry at the export's head (rewritten)".to_string() }),
        None => Err(LogError {
            seq,
            why: format!("the log ends at seq {} before the export's head (entries cut off)", entries.len() as i64 - 1),
        }),
    }
}

pub fn append(path: &Path, e: &Entry) -> Result<(), String> {
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(path)
        .map_err(|err| format!("{}: {err}", path.display()))?;
    f.write_all(format!("{}\n", e.line()).as_bytes()).map_err(|err| format!("{}: {err}", path.display()))?;
    f.sync_all().map_err(|err| format!("{}: {err}", path.display()))
}

/// Test helper: the log altered as an intruder without the log key could.
pub fn tamper(text: &str, what: &str, seq: usize, forger: &Keypair) -> Result<String, String> {
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    let parse = |l: &str| serde_json::from_str::<Value>(l).map_err(|e| e.to_string());
    let get = |lines: &Vec<String>, i: usize| lines.get(i).cloned().ok_or(format!("no line {i}"));
    match what {
        "edit" | "edit-rehash" => {
            let mut v = parse(&get(&lines, seq)?)?;
            let data = &mut v["data"];
            if let Some(t) = data.get("total_sats").and_then(Value::as_u64) {
                data["total_sats"] = json!(t - 1);
            } else if data.get("approver").is_some() {
                data["approver"] = json!("mallory");
            } else {
                data["edited"] = json!(true);
            }
            if what == "edit-rehash" {
                v["hash"] = json!(Entry::from_json(&v)?.compute_hash());
            }
            lines[seq] = canonical_json(&v);
        }
        "delete" => {
            get(&lines, seq)?;
            lines.remove(seq);
        }
        "swap" => {
            get(&lines, seq + 1)?;
            lines.swap(seq, seq + 1);
        }
        "truncate" => lines.truncate(seq),
        "extra-member" => {
            let mut v = parse(&get(&lines, seq)?)?;
            v["note"] = json!("added later");
            lines[seq] = canonical_json(&v);
        }
        "forge-append" => {
            let last = Entry::from_json(&parse(lines.last().ok_or("empty log")?)?)?;
            let e = Entry::new_signed(
                forger,
                last.seq + 1,
                last.time.clone(),
                last.hash.clone(),
                last.policy.clone(),
                "cli",
                "approval_recorded",
                json!({"batch": 1, "approver": "mallory"}),
            );
            lines.push(e.line());
        }
        other => return Err(format!("--what {other}: edit, edit-rehash, delete, swap, truncate, extra-member, forge-append")),
    }
    Ok(lines.iter().map(|l| format!("{l}\n")).collect())
}
