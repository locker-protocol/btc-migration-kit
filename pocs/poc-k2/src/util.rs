//! Small helpers: command-line options, files, JSON, digests.

use std::collections::BTreeMap;

use bitcoin::hashes::{sha256, Hash};
use bitcoin::hex::DisplayHex;
use serde_json::Value;

/// `--key value` options and bare `--flag`s.
pub struct Args {
    values: BTreeMap<String, String>,
    flags: Vec<String>,
}

impl Args {
    pub fn parse(items: &[String], known_flags: &[&str]) -> Result<Self, String> {
        let mut values = BTreeMap::new();
        let mut flags = Vec::new();
        let mut i = 0;
        while i < items.len() {
            let k = items[i].strip_prefix("--").ok_or_else(|| format!("unexpected argument {}", items[i]))?;
            if known_flags.contains(&k) {
                flags.push(k.to_string());
                i += 1;
                continue;
            }
            let v = items.get(i + 1).ok_or_else(|| format!("--{k} needs a value"))?;
            if values.insert(k.to_string(), v.clone()).is_some() {
                return Err(format!("--{k} is given twice"));
            }
            i += 2;
        }
        Ok(Args { values, flags })
    }

    pub fn get(&self, k: &str) -> Result<&str, String> {
        self.values.get(k).map(String::as_str).ok_or_else(|| format!("--{k} is required"))
    }

    pub fn opt(&self, k: &str) -> Option<&str> {
        self.values.get(k).map(String::as_str)
    }

    pub fn flag(&self, k: &str) -> bool {
        self.flags.iter().any(|f| f == k)
    }

    pub fn num<T: std::str::FromStr>(&self, k: &str, default: T) -> Result<T, String> {
        match self.opt(k) {
            None => Ok(default),
            Some(v) => v.parse().map_err(|_| format!("--{k} must be a number")),
        }
    }
}

pub fn read_bytes(path: &str) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("{path}: {e}"))
}

pub fn read_text(path: &str) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))
}

pub fn write_bytes(path: &str, bytes: &[u8]) -> Result<(), String> {
    std::fs::write(path, bytes).map_err(|e| format!("{path}: {e}"))
}

pub fn read_json(path: &str) -> Result<Value, String> {
    let bytes = read_bytes(path)?;
    serde_json::from_slice(&bytes).map_err(|e| format!("{path}: not JSON ({e})"))
}

pub fn write_json(path: &str, v: &Value) -> Result<(), String> {
    let text = serde_json::to_string_pretty(v).map_err(|e| e.to_string())? + "\n";
    std::fs::write(path, text).map_err(|e| format!("{path}: {e}"))
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    sha256::Hash::hash(bytes).as_byte_array().to_lower_hex_string()
}

/// SHA-256 of the compact JSON of `v` without its `digest` member. serde_json
/// sorts object keys here (no `preserve_order`), so the text is canonical
/// enough for a prototype; the kit's report uses its own canonical form.
pub fn digest_of(v: &Value) -> String {
    let mut copy = v.clone();
    if let Some(o) = copy.as_object_mut() {
        o.remove("digest");
    }
    sha256_hex(serde_json::to_string(&copy).unwrap_or_default().as_bytes())
}

/// Checks the `digest` member of a document written by this tool.
pub fn check_digest(v: &Value, what: &str) -> Result<(), String> {
    let stated = v.get("digest").and_then(Value::as_str).ok_or_else(|| format!("{what}: no digest"))?;
    if stated != digest_of(v) {
        return Err(format!("{what}: its digest does not match its content (edited after it was written?)"));
    }
    Ok(())
}

pub fn str_of<'a>(v: &'a Value, k: &str, what: &str) -> Result<&'a str, String> {
    v.get(k).and_then(Value::as_str).ok_or_else(|| format!("{what}: missing string \"{k}\""))
}

pub fn u64_of(v: &Value, k: &str, what: &str) -> Result<u64, String> {
    v.get(k).and_then(Value::as_u64).ok_or_else(|| format!("{what}: missing number \"{k}\""))
}

pub fn arr_of<'a>(v: &'a Value, k: &str, what: &str) -> Result<&'a Vec<Value>, String> {
    v.get(k).and_then(Value::as_array).ok_or_else(|| format!("{what}: missing array \"{k}\""))
}

pub fn btc(sats: u64) -> String {
    format!("{}.{:08}", sats / 100_000_000, sats % 100_000_000)
}
