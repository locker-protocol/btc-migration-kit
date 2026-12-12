//! The policy file (E1), `custody-policy/1`:
//!
//! ```text
//! {
//!   "format": "custody-policy/1",
//!   "network": "bitcoin",
//!   "limits": {
//!     "max_sats_per_tx": 500000000,
//!     "max_sats_per_batch": 2000000000,
//!     "max_feerate_sat_vb": 150,
//!     "max_fee_sats_per_tx": 200000,
//!     "windows_utc": ["Mon-Fri 08:00-18:00"]
//!   },
//!   "destinations": { "allowed_descriptors": ["wsh(sortedmulti(2,[a1b2c3d4/48h/0h/0h/2h]xpub.../0/*,...))"] },
//!   "approvals": {
//!     "policy_quorum": 2,
//!     "plan_quorum": 2,
//!     "approvers": [{ "name": "Treasury", "key": "<x-only public key, 64 hex>" }]
//!   }
//! }
//! ```
//!
//! Every member is required and no other is read: an unknown or misspelt member is refused, never
//! ignored. `windows_utc` lists when a plan may run, as `Mon-Fri 08:00-18:00` or `Sat 10:00-12:00`
//! (UTC, start included, end excluded); an empty list means at any time. A destination is compared
//! as miniscript writes it back, with its checksum, so two spellings of one descriptor match. The
//! policy's digest is the SHA-256 of the file's exact bytes: that is what approvers sign.

use std::collections::BTreeSet;
use std::str::FromStr;

use bitcoin::hex::FromHex;
use bitcoin::secp256k1::XOnlyPublicKey;
use bitcoin::Network;
use miniscript::{Descriptor, DescriptorPublicKey, ForEachKey as _};
use serde_json::{Map, Value};

use crate::sha256;

pub const FORMAT: &str = "custody-policy/1";
/// A policy is a small file.
pub const MAX_POLICY_BYTES: usize = 1 << 20;

/// An approver: a name for the log and the reports, and an x-only key (BIP 340).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Approver {
    pub name: String,
    pub key: XOnlyPublicKey,
}

/// When a plan may run: some days of the week, from `start` included to `end` excluded, in minutes
/// after midnight UTC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    /// Monday first.
    pub days: [bool; 7],
    pub start: u16,
    pub end: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    pub max_sats_per_tx: u64,
    pub max_sats_per_batch: u64,
    pub max_feerate_sat_vb: u64,
    pub max_fee_sats_per_tx: u64,
    /// Empty: at any time.
    pub windows: Vec<Window>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub network: Network,
    pub limits: Limits,
    /// As miniscript writes them back, with their checksums.
    pub allowed_destinations: Vec<String>,
    pub policy_quorum: usize,
    pub plan_quorum: usize,
    pub approvers: Vec<Approver>,
    /// SHA-256 of the file's bytes.
    pub digest: [u8; 32],
}

const DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

fn err(at: &str, what: impl Into<String>) -> String {
    format!("policy refused: {at}: {}", what.into())
}

/// The members of `v` at `at`, refusing any member not in `allowed` and requiring every one of them.
fn object<'a>(v: &'a Value, at: &str, allowed: &[&str]) -> Result<&'a Map<String, Value>, String> {
    let o = v.as_object().ok_or_else(|| err(at, "not an object"))?;
    for k in o.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(err(&format!("{at}.{k}"), "unknown member"));
        }
    }
    for k in allowed {
        if !o.contains_key(*k) {
            return Err(err(&format!("{at}.{k}"), "missing"));
        }
    }
    Ok(o)
}

fn positive(o: &Map<String, Value>, at: &str, k: &str) -> Result<u64, String> {
    o[k].as_u64().filter(|n| *n > 0).ok_or_else(|| err(&format!("{at}.{k}"), "not a positive integer"))
}

/// Parses `Mon-Fri 08:00-18:00`, `Sat 10:00-12:00`, `Mon,Wed 09:00-10:30`.
pub fn parse_window(text: &str) -> Result<Window, String> {
    let bad = || format!("window {text:?}: expected days and hours, such as Mon-Fri 08:00-18:00");
    let (days_text, hours) = text.trim().split_once(' ').ok_or_else(bad)?;
    let mut days = [false; 7];
    for part in days_text.split(',') {
        let index = |d: &str| DAYS.iter().position(|x| *x == d).ok_or_else(bad);
        match part.split_once('-') {
            Some((a, b)) => {
                let (a, b) = (index(a)?, index(b)?);
                if a > b {
                    return Err(bad());
                }
                for d in &mut days[a..=b] {
                    *d = true;
                }
            }
            None => days[index(part)?] = true,
        }
    }
    let minutes = |t: &str| -> Result<u16, String> {
        let (h, m) = t.split_once(':').ok_or_else(bad)?;
        if h.len() != 2 || m.len() != 2 {
            return Err(bad());
        }
        let (h, m): (u16, u16) = (h.parse().map_err(|_| bad())?, m.parse().map_err(|_| bad())?);
        if h > 24 || m > 59 || (h == 24 && m != 0) {
            return Err(bad());
        }
        Ok(h * 60 + m)
    };
    let (s, e) = hours.trim().split_once('-').ok_or_else(bad)?;
    let (start, end) = (minutes(s)?, minutes(e)?);
    if start >= end {
        return Err(format!("window {text:?}: the start must come before the end (a window does not cross midnight)"));
    }
    Ok(Window { days, start, end })
}

/// A window as text, the form [`parse_window`] reads: runs of days as ranges (`Mon-Fri`), others
/// listed (`Mon,Wed`), then the hours.
pub fn window_text(w: &Window) -> String {
    let mut parts = Vec::new();
    let mut d = 0;
    while d < 7 {
        if !w.days[d] {
            d += 1;
            continue;
        }
        let start = d;
        while d + 1 < 7 && w.days[d + 1] {
            d += 1;
        }
        parts.push(if d > start { format!("{}-{}", DAYS[start], DAYS[d]) } else { DAYS[start].to_string() });
        d += 1;
    }
    let hm = |m: u16| format!("{:02}:{:02}", m / 60, m % 60);
    format!("{} {}-{}", parts.join(","), hm(w.start), hm(w.end))
}

/// Whether the Unix time `t` falls in `w`.
pub fn in_window(w: &Window, t: u64) -> bool {
    let day = ((t / 86_400 + 3) % 7) as usize; // 1970-01-01 was a Thursday: Monday is 0
    let minute = ((t % 86_400) / 60) as u16;
    w.days[day] && minute >= w.start && minute < w.end
}

/// A descriptor as miniscript writes it back (with its checksum).
pub fn normalize_descriptor(text: &str, network: Network) -> Result<String, String> {
    let d = Descriptor::<DescriptorPublicKey>::from_str(text).map_err(|e| format!("not a descriptor: {e}"))?;
    let mut wrong_network = false;
    d.for_each_key(|k| {
        let test = match k {
            DescriptorPublicKey::XPub(x) => Some(x.xkey.network == bitcoin::NetworkKind::Test),
            DescriptorPublicKey::MultiXPub(x) => Some(x.xkey.network == bitcoin::NetworkKind::Test),
            DescriptorPublicKey::Single(_) => None,
        };
        if let Some(test) = test {
            wrong_network |= test != (network != Network::Bitcoin);
        }
        true
    });
    if wrong_network {
        return Err("its extended keys are not of the policy's network".to_string());
    }
    Ok(d.to_string())
}

/// Parses a policy file; its digest is the SHA-256 of `bytes`.
pub fn parse(bytes: &[u8]) -> Result<Policy, String> {
    if bytes.len() > MAX_POLICY_BYTES {
        return Err(format!("policy refused: larger than {MAX_POLICY_BYTES} bytes"));
    }
    let v: Value = serde_json::from_slice(bytes)
        .map_err(|e| format!("policy refused: not JSON (line {}, column {})", e.line(), e.column()))?;
    let top = object(&v, "policy", &["format", "network", "limits", "destinations", "approvals"])?;
    if top["format"] != FORMAT {
        return Err(err("policy.format", format!("expected {FORMAT}")));
    }
    let network = match top["network"].as_str() {
        Some("bitcoin") => Network::Bitcoin,
        Some("testnet") => Network::Testnet,
        Some("testnet4") => Network::Testnet4,
        Some("signet") => Network::Signet,
        Some("regtest") => Network::Regtest,
        _ => return Err(err("policy.network", "expected bitcoin, testnet, testnet4, signet or regtest")),
    };

    let l = object(
        &top["limits"],
        "policy.limits",
        &["max_sats_per_tx", "max_sats_per_batch", "max_feerate_sat_vb", "max_fee_sats_per_tx", "windows_utc"],
    )?;
    let windows = l["windows_utc"]
        .as_array()
        .ok_or_else(|| err("policy.limits.windows_utc", "not a list"))?
        .iter()
        .enumerate()
        .map(|(i, w)| {
            let text = w.as_str().ok_or_else(|| err(&format!("policy.limits.windows_utc[{i}]"), "not text"))?;
            parse_window(text).map_err(|e| err(&format!("policy.limits.windows_utc[{i}]"), e))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let limits = Limits {
        max_sats_per_tx: positive(l, "policy.limits", "max_sats_per_tx")?,
        max_sats_per_batch: positive(l, "policy.limits", "max_sats_per_batch")?,
        max_feerate_sat_vb: positive(l, "policy.limits", "max_feerate_sat_vb")?,
        max_fee_sats_per_tx: positive(l, "policy.limits", "max_fee_sats_per_tx")?,
        windows,
    };
    if limits.max_sats_per_tx > limits.max_sats_per_batch {
        return Err(err("policy.limits", "max_sats_per_tx is above max_sats_per_batch"));
    }

    let d = object(&top["destinations"], "policy.destinations", &["allowed_descriptors"])?;
    let list = d["allowed_descriptors"]
        .as_array()
        .ok_or_else(|| err("policy.destinations.allowed_descriptors", "not a list"))?;
    if list.is_empty() {
        return Err(err("policy.destinations.allowed_descriptors", "empty: no plan could pass"));
    }
    let mut allowed_destinations = Vec::new();
    for (i, x) in list.iter().enumerate() {
        let at = format!("policy.destinations.allowed_descriptors[{i}]");
        let text = x.as_str().ok_or_else(|| err(&at, "not text"))?;
        let normal = normalize_descriptor(text, network).map_err(|e| err(&at, e))?;
        if allowed_destinations.contains(&normal) {
            return Err(err(&at, "listed twice"));
        }
        allowed_destinations.push(normal);
    }

    let a = object(&top["approvals"], "policy.approvals", &["policy_quorum", "plan_quorum", "approvers"])?;
    let mut approvers = Vec::new();
    let (mut names, mut keys) = (BTreeSet::new(), BTreeSet::new());
    for (i, x) in
        a["approvers"].as_array().ok_or_else(|| err("policy.approvals.approvers", "not a list"))?.iter().enumerate()
    {
        let at = format!("policy.approvals.approvers[{i}]");
        let o = object(x, &at, &["name", "key"])?;
        let name = o["name"]
            .as_str()
            .filter(|n| !n.trim().is_empty() && n.len() <= 64)
            .ok_or_else(|| err(&format!("{at}.name"), "not a name of 1 to 64 characters"))?;
        let raw = <[u8; 32]>::from_hex(o["key"].as_str().unwrap_or_default())
            .map_err(|_| err(&format!("{at}.key"), "not 32 bytes of hex"))?;
        let key =
            XOnlyPublicKey::from_slice(&raw).map_err(|_| err(&format!("{at}.key"), "not an x-only public key"))?;
        if !names.insert(name.to_string()) {
            return Err(err(&format!("{at}.name"), "listed twice"));
        }
        if !keys.insert(raw) {
            return Err(err(&format!("{at}.key"), "listed twice: one key is one approver"));
        }
        approvers.push(Approver { name: name.to_string(), key });
    }
    let quorum = |k: &str| -> Result<usize, String> {
        let q = positive(a, "policy.approvals", k)? as usize;
        if q > approvers.len() {
            return Err(err(&format!("policy.approvals.{k}"), format!("{q}, above the {} approvers", approvers.len())));
        }
        Ok(q)
    };
    Ok(Policy {
        network,
        limits,
        allowed_destinations,
        policy_quorum: quorum("policy_quorum")?,
        plan_quorum: quorum("plan_quorum")?,
        approvers,
        digest: sha256(bytes),
    })
}
