//! Small helpers: command-line options, files, hex, digests, test key files.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;

use bitcoin::hashes::{sha256, Hash};
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey, XOnlyPublicKey};
use serde_json::{json, Value};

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

pub fn read_json(path: &str) -> Result<Value, String> {
    let bytes = read_bytes(path)?;
    serde_json::from_slice(&bytes).map_err(|e| format!("{path}: not JSON ({e})"))
}

pub fn write_bytes(path: &str, bytes: &[u8]) -> Result<(), String> {
    std::fs::write(path, bytes).map_err(|e| format!("{path}: {e}"))
}

pub fn pretty(v: &Value) -> String {
    serde_json::to_string_pretty(v).unwrap_or_default() + "\n"
}

pub fn write_json(path: &str, v: &Value) -> Result<(), String> {
    write_bytes(path, pretty(v).as_bytes())
}

/// A file only its owner can read (mode 0600), created or replaced.
pub fn write_private(path: &str, bytes: &[u8]) -> Result<(), String> {
    let _ = std::fs::remove_file(path);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("{path}: {e}"))?;
    f.write_all(bytes).map_err(|e| format!("{path}: {e}"))
}

pub fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    sha256::Hash::hash(bytes).to_byte_array()
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    sha256_bytes(bytes).to_lower_hex_string()
}

pub fn hex32(s: &str, what: &str) -> Result<[u8; 32], String> {
    let v = Vec::<u8>::from_hex(s).map_err(|_| format!("{what}: not hex"))?;
    v.try_into().map_err(|_| format!("{what}: not 32 bytes"))
}

pub fn xonly(s: &str, what: &str) -> Result<XOnlyPublicKey, String> {
    XOnlyPublicKey::from_slice(&hex32(s, what)?).map_err(|_| format!("{what}: not a valid x-only public key"))
}

pub fn xonly_hex(k: &XOnlyPublicKey) -> String {
    k.serialize().to_lower_hex_string()
}

/// `n` random bytes from the operating system.
pub fn random_bytes(n: usize) -> Result<Vec<u8>, String> {
    let mut f = std::fs::File::open("/dev/urandom").map_err(|e| format!("/dev/urandom: {e}"))?;
    let mut buf = vec![0u8; n];
    f.read_exact(&mut buf).map_err(|e| format!("/dev/urandom: {e}"))?;
    Ok(buf)
}

/// A test key file written by `k3-approver keygen`: `{"name", "secret", "key"}`.
/// Test material for regtest only.
pub fn read_key_file(path: &str) -> Result<(String, Keypair), String> {
    let v = read_json(path)?;
    let name = v.get("name").and_then(Value::as_str).ok_or_else(|| format!("{path}: no name"))?.to_string();
    let secret = v.get("secret").and_then(Value::as_str).ok_or_else(|| format!("{path}: no secret"))?;
    let sk = SecretKey::from_slice(&hex32(secret, "key file secret")?).map_err(|_| format!("{path}: bad secret"))?;
    let kp = Keypair::from_secret_key(&Secp256k1::new(), &sk);
    let stated = v.get("key").and_then(Value::as_str).ok_or_else(|| format!("{path}: no key"))?;
    if xonly_hex(&kp.x_only_public_key().0) != stated {
        return Err(format!("{path}: the public key does not match the secret"));
    }
    Ok((name, kp))
}

pub fn key_file_json(name: &str, kp: &Keypair) -> Value {
    json!({
        "name": name,
        "secret": kp.secret_key().secret_bytes().to_lower_hex_string(),
        "key": xonly_hex(&kp.x_only_public_key().0),
        "note": "test key of a POC-K3 run, for regtest only",
    })
}

pub fn btc(sats: u64) -> String {
    format!("{}.{:08}", sats / 100_000_000, sats % 100_000_000)
}
