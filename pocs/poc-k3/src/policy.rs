//! The custodian's policy file (TOML): network, cap per batch, fee limits,
//! allowed hours, allowed destinations, approvers with a quorum and amount
//! thresholds, and the public key of the audit log. Its SHA-256 goes into every
//! log entry; it is evaluated when a batch is added, before the PSBT is created
//! and before the broadcast.

use bitcoin::secp256k1::XOnlyPublicKey;
use bitcoin::Network;
use bmk_inputs::descriptors::{parse_descriptor, SingleForm};
use miniscript::descriptor::DescriptorType;
use miniscript::{Descriptor, DescriptorPublicKey};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::plan::{PlanInfo, PlanOut};
use crate::timefmt::{fmt_rfc3339, minute_of_day, weekday, DAYS};
use crate::util::{read_bytes, sha256_hex, xonly, xonly_hex};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyFile {
    pub policy: Meta,
    pub limits: Limits,
    pub destinations: Destinations,
    pub approvals: Approvals,
    pub log: LogCfg,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Meta {
    pub version: u32,
    pub name: String,
    pub network: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub max_sats_per_batch: u64,
    pub max_fee_sats_per_batch: u64,
    pub max_feerate_sat_vb: f64,
    pub windows_utc: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Destinations {
    pub allowed_descriptors: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approvals {
    pub quorum: u32,
    pub approvers: Vec<ApproverCfg>,
    #[serde(default)]
    pub thresholds: Vec<Threshold>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApproverCfg {
    pub name: String,
    pub key: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Threshold {
    pub above_sats: u64,
    pub quorum: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogCfg {
    pub key: String,
}

/// `Mon-Fri 08:00-18:00`, `Sat 10:00-12:00`, `Mon,Wed 09:00-17:00` (UTC; the
/// end may be 24:00; a window never crosses midnight, write two instead).
pub struct Window {
    days: [bool; 7],
    start: u32,
    end: u32,
}

impl Window {
    fn parse(text: &str) -> Result<Window, String> {
        let bad = |why: &str| format!("policy window \"{text}\": {why}");
        let (day_part, hours) = text.split_once(' ').ok_or_else(|| bad("expected DAYS HH:MM-HH:MM"))?;
        let day = |d: &str| DAYS.iter().position(|x| *x == d).ok_or_else(|| bad("days are Mon to Sun"));
        let mut days = [false; 7];
        for item in day_part.split(',') {
            match item.split_once('-') {
                Some((a, b)) => {
                    let (mut i, b) = (day(a)?, day(b)?);
                    loop {
                        days[i] = true;
                        if i == b {
                            break;
                        }
                        i = (i + 1) % 7;
                    }
                }
                None => days[day(item)?] = true,
            }
        }
        let hm = |x: &str| -> Result<u32, String> {
            let (h, m) = x.split_once(':').ok_or_else(|| bad("times are HH:MM"))?;
            let (h, m): (u32, u32) = (h.parse().map_err(|_| bad("bad hour"))?, m.parse().map_err(|_| bad("bad minute"))?);
            if h > 24 || m > 59 || h * 60 + m > 1440 {
                return Err(bad("time out of range"));
            }
            Ok(h * 60 + m)
        };
        let (s, e) = hours.split_once('-').ok_or_else(|| bad("expected HH:MM-HH:MM"))?;
        let (start, end) = (hm(s)?, hm(e)?);
        if start >= end {
            return Err(bad("a window ends after it starts (write two windows to cross midnight)"));
        }
        Ok(Window { days, start, end })
    }

    fn contains(&self, t: i64) -> bool {
        self.days[weekday(t)] && (self.start..self.end).contains(&minute_of_day(t))
    }
}

pub struct Policy {
    pub file: PolicyFile,
    pub sha256: String,
    pub network: Network,
    pub approvers: Vec<(String, XOnlyPublicKey)>,
    pub log_key: XOnlyPublicKey,
    windows: Vec<Window>,
    destinations: Vec<Descriptor<DescriptorPublicKey>>,
}

/// One rule of the policy applied to one batch.
#[derive(Clone)]
pub struct Rule {
    pub rule: &'static str,
    pub ok: bool,
    pub detail: String,
}

impl Rule {
    pub fn json(&self) -> Value {
        json!({"rule": self.rule, "ok": self.ok, "detail": self.detail})
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// A batch is added: caps, fees, network, destinations.
    Add,
    /// Before the PSBT is created: the same, plus the allowed hours (the
    /// custody layer adds the quorum).
    Psbt,
    /// Before the broadcast: the same as `Psbt` (the custody layer adds the
    /// transaction's checks).
    Broadcast,
}

impl Policy {
    pub fn load(path: &str) -> Result<Policy, String> {
        Policy::from_bytes(&read_bytes(path)?)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Policy, String> {
        let text = std::str::from_utf8(bytes).map_err(|_| "policy: not UTF-8")?;
        let file: PolicyFile = toml::from_str(text).map_err(|e| format!("policy: {e}"))?;
        if file.policy.version != 1 {
            return Err("policy: only version 1 is known".to_string());
        }
        let network = match file.policy.network.as_str() {
            "regtest" => Network::Regtest,
            "signet" => Network::Signet,
            "testnet" => Network::Testnet,
            _ => return Err("policy: this prototype runs on regtest, signet or testnet only".to_string()),
        };
        let a = &file.approvals;
        let mut approvers = Vec::new();
        for (i, ap) in a.approvers.iter().enumerate() {
            let key = xonly(&ap.key, &format!("policy approver {i}"))?;
            if approvers.iter().any(|(n, k)| *n == ap.name || *k == key) {
                return Err(format!("policy: approver {i} repeats a name or a key"));
            }
            approvers.push((ap.name.clone(), key));
        }
        let n = approvers.len() as u32;
        if a.quorum == 0 || a.quorum > n || a.thresholds.iter().any(|t| t.quorum == 0 || t.quorum > n) {
            return Err(format!("policy: every quorum must be from 1 to the {n} approvers"));
        }
        let log_key = xonly(&file.log.key, "policy log key")?;
        if approvers.iter().any(|(_, k)| *k == log_key) {
            return Err("policy: the log key must not be an approver's key".to_string());
        }
        let l = &file.limits;
        if l.max_sats_per_batch == 0 || l.max_feerate_sat_vb.is_nan() || l.max_feerate_sat_vb <= 0.0 {
            return Err("policy: the limits must be positive".to_string());
        }
        let windows = l.windows_utc.iter().map(|w| Window::parse(w)).collect::<Result<Vec<_>, _>>()?;
        if windows.is_empty() {
            return Err("policy: at least one window of allowed hours is needed".to_string());
        }
        let mut destinations = Vec::new();
        for (i, text) in file.destinations.allowed_descriptors.iter().enumerate() {
            let what = format!("policy destination {i}");
            let parsed = parse_descriptor(text, network, &what).map_err(|e| e.to_string())?;
            for single in parsed.singles {
                let SingleForm::Miniscript(d) = single.form else {
                    return Err(format!("{what}: addr(), raw() and rawtr() are not destinations here"));
                };
                if matches!(d.desc_type(), DescriptorType::Tr | DescriptorType::Bare) {
                    return Err(format!("{what}: P2TR and bare scripts are exposed on receipt, not destinations"));
                }
                destinations.push(d);
            }
        }
        if destinations.is_empty() {
            return Err("policy: at least one allowed destination descriptor is needed".to_string());
        }
        Ok(Policy { sha256: sha256_hex(bytes), file, network, approvers, log_key, windows, destinations })
    }

    /// Approvals a batch moving `total` sats needs: the base quorum, raised by
    /// every threshold the amount is above.
    pub fn quorum_for(&self, total: u64) -> u32 {
        let a = &self.file.approvals;
        a.thresholds.iter().filter(|t| total > t.above_sats).map(|t| t.quorum).fold(a.quorum, u32::max)
    }

    pub fn in_window(&self, t: i64) -> bool {
        self.windows.iter().any(|w| w.contains(t))
    }

    pub fn approver_name(&self, key: &XOnlyPublicKey) -> Option<&str> {
        self.approvers.iter().find(|(_, k)| k == key).map(|(n, _)| n.as_str())
    }

    fn destination_of(&self, out: &PlanOut) -> Option<usize> {
        self.destinations.iter().position(|d| {
            d.at_derivation_index(out.derivation_index).map(|x| x.script_pubkey()).ok().as_ref()
                == Some(&out.txout.script_pubkey)
        })
    }

    /// The rules of the policy for one batch at one stage, at time `now`.
    pub fn evaluate(&self, plan: &PlanInfo, stage: Stage, now: i64) -> Vec<Rule> {
        let l = &self.file.limits;
        let mut r = vec![
            Rule {
                rule: "network",
                ok: plan.network == self.file.policy.network,
                detail: format!("plan on {}, policy on {}", plan.network, self.file.policy.network),
            },
            Rule {
                rule: "cap per batch",
                ok: plan.total_in <= l.max_sats_per_batch,
                detail: format!("{} sats to move, cap {} sats", plan.total_in, l.max_sats_per_batch),
            },
            Rule {
                rule: "fee cap",
                ok: plan.fee <= l.max_fee_sats_per_batch,
                detail: format!("fee {} sats, cap {} sats", plan.fee, l.max_fee_sats_per_batch),
            },
        ];
        let rate = plan.fee as f64 / plan.vsize_estimate.max(1) as f64;
        r.push(Rule {
            rule: "fee rate cap",
            ok: rate <= l.max_feerate_sat_vb && plan.feerate <= l.max_feerate_sat_vb,
            detail: format!("{rate:.2} sat/vB, cap {} sat/vB", l.max_feerate_sat_vb),
        });
        for (i, o) in plan.outputs.iter().enumerate() {
            let hit = self.destination_of(o);
            r.push(Rule {
                rule: "destination allowed",
                ok: hit.is_some(),
                detail: match hit {
                    Some(d) => format!("output {i}: {} is allowed descriptor {d} at index {}", o.address, o.derivation_index),
                    None => format!("output {i}: {} derives from no allowed descriptor", o.address),
                },
            });
        }
        if stage != Stage::Add {
            r.push(Rule {
                rule: "allowed hours",
                ok: self.in_window(now),
                detail: format!(
                    "{} UTC is a {}; windows {}",
                    fmt_rfc3339(now),
                    DAYS[weekday(now)],
                    l.windows_utc.join(", ")
                ),
            });
        }
        r
    }

    /// What the log's first entry pins.
    pub fn summary(&self) -> Value {
        let a = &self.file.approvals;
        let l = &self.file.limits;
        json!({
            "name": self.file.policy.name,
            "sha256": self.sha256,
            "network": self.file.policy.network,
            "approvers": self.approvers.iter().map(|(n, k)| json!({"name": n, "key": xonly_hex(k)})).collect::<Vec<_>>(),
            "quorum": a.quorum,
            "thresholds": a.thresholds.iter().map(|t| json!({"above_sats": t.above_sats, "quorum": t.quorum})).collect::<Vec<_>>(),
            "max_sats_per_batch": l.max_sats_per_batch,
            "max_fee_sats_per_batch": l.max_fee_sats_per_batch,
            "windows_utc": l.windows_utc,
            "allowed_descriptors": self.file.destinations.allowed_descriptors,
            "log_key": xonly_hex(&self.log_key),
        })
    }
}
