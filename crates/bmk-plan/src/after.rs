//! After the migration (F1 to F3 of the study of 2026-12-08), from two exposure reports of the same
//! wallet, read before the plan and after its transactions confirmed (`exposure-report/1`, as
//! `bmk scan` writes them):
//!
//! * **F1**: every planned output is there, with its script and amount, with at least the asked
//!   confirmations; every spent output is gone; the kept outputs did not move and kept their level;
//! * **F2**: the totals per level, before and after;
//! * **F3**: any output found on a migrated script is an alert: a deposit to an address the plan
//!   left, which is exposed. Running the check again later watches those scripts.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::Plan;

/// One check of the verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AfterCheck {
    /// What was checked.
    pub name: &'static str,
    /// Whether it held.
    pub ok: bool,
    /// For which output, and with what value.
    pub detail: String,
}

/// Count and value of the outputs at one level, before and after.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LevelChange {
    /// The level, as the report names it.
    pub level: String,
    /// `(outputs, sats)` before.
    pub before: (u64, u64),
    /// `(outputs, sats)` after.
    pub after: (u64, u64),
}

/// The verification.
#[derive(Clone, Debug)]
pub struct After {
    /// Every check, in order.
    pub checks: Vec<AfterCheck>,
    /// F2: the totals per level.
    pub levels: Vec<LevelChange>,
    /// F3: outputs found on a migrated script (`<txid>:<vout>`).
    pub deposits_on_migrated_scripts: Vec<String>,
}

impl After {
    /// Whether every check held and no deposit reached a migrated script.
    pub fn ok(&self) -> bool {
        self.checks.iter().all(|c| c.ok) && self.deposits_on_migrated_scripts.is_empty()
    }
}

const LEVELS: [&str; 4] = ["EXPOSED_AT_REST", "UNDETERMINED", "EXPOSED_ON_SPEND", "NOT_EXPOSED"];

fn tip(report: &Value) -> u64 {
    report["facts"]["tip"]["height"].as_u64().unwrap_or(0)
}

fn outputs(report: &Value) -> BTreeMap<String, &Value> {
    report["outputs"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|o| Some((o["outpoint"].as_str()?.to_string(), o)))
        .collect()
}

fn totals(report: &Value, level: &str) -> (u64, u64) {
    let t = &report["summary"]["by_level"][level];
    (t["outputs"].as_u64().unwrap_or(0), t["value_sats"].as_u64().unwrap_or(0))
}

/// Verifies the migration of `plan` from the reports `before` and `after`.
pub fn verify(plan: &Plan, before: &Value, after: &Value, min_confirmations: u64) -> After {
    verify_value(&plan.to_value(), before, after, min_confirmations)
}

/// Verifies the migration of a plan given as the JSON [`Plan::to_value`] writes (`migration-plan/1`).
pub fn verify_value(plan: &Value, before: &Value, after: &Value, min_confirmations: u64) -> After {
    let mut checks = Vec::new();
    let mut add = |name: &'static str, ok: bool, detail: String| checks.push(AfterCheck { name, ok, detail });
    let (tip_before, tip_after) = (tip(before), tip(after));
    add("the second report was read at a later tip", tip_after > tip_before, format!("{tip_before} then {tip_after}"));
    let outs_before = outputs(before);
    let outs_after = outputs(after);
    let list = |v: &Value| v.as_array().cloned().unwrap_or_default();

    let mut migrated = BTreeSet::new();
    for t in list(&plan["transactions"]) {
        // The txid the plan fixed before signing; without one (a legacy input, whose scriptSig
        // holds its signature), a planned output is found by its script, fresh when planned, and
        // its exact amount.
        let txid = t["txid"].as_str().map(str::to_string);
        for i in list(&t["inputs"]) {
            let op = i["outpoint"].as_str().unwrap_or_default().to_string();
            add("a spent output is gone", !outs_after.contains_key(&op), op);
        }
        for (vout, o) in list(&t["outputs"]).iter().enumerate() {
            let want_value = o["value_sats"].as_u64().unwrap_or(0);
            let (op, got) = match &txid {
                Some(id) => {
                    let op = format!("{id}:{vout}");
                    let got = outs_after.get(&op).copied();
                    (op, got)
                }
                None => {
                    let found: Vec<(&String, &&Value)> = outs_after
                        .iter()
                        .filter(|(_, g)| {
                            g["script_pubkey"] == o["script_pubkey"] && g["value_sats"].as_u64() == Some(want_value)
                        })
                        .collect();
                    match found.as_slice() {
                        [(op, g)] => (format!("{op} (found by script and amount: no txid before signing)"), Some(**g)),
                        [] => {
                            (format!("output {vout} (no txid before signing; none found by script and amount)"), None)
                        }
                        _ => (
                            format!("output {vout} (no txid before signing; several found by script and amount)"),
                            None,
                        ),
                    }
                }
            };
            let script_ok = got.and_then(|g| g["script_pubkey"].as_str()) == o["script_pubkey"].as_str();
            let value_ok = got.and_then(|g| g["value_sats"].as_u64()) == Some(want_value);
            let height = got.and_then(|g| g["height"].as_u64()).unwrap_or(0);
            let confirmations = if height == 0 || height > tip_after { 0 } else { tip_after - height + 1 };
            add(
                "a planned output arrived, script and amount, confirmed enough",
                script_ok && value_ok && confirmations >= min_confirmations,
                format!("{op}: {want_value} sats, {confirmations} confirmation(s), {min_confirmations} asked"),
            );
            if let Some(from) = o["from_script"].as_str() {
                migrated.insert(from.to_string());
            }
        }
    }
    for k in list(&plan["kept"]) {
        let op = k["outpoint"].as_str().unwrap_or_default().to_string();
        let level_before = outs_before.get(&op).and_then(|o| o["level"].as_str());
        let level_after = outs_after.get(&op).and_then(|o| o["level"].as_str());
        add(
            "a kept output did not move and kept its level",
            level_before.is_some() && level_before == level_after,
            match (level_before, level_after) {
                (Some(b), Some(a)) if a == b => format!("{op}: {a}"),
                (Some(b), Some(a)) => format!("{op}: {b} before, {a} after"),
                (Some(b), None) => format!("{op}: {b} before, gone after"),
                (None, _) => format!("{op}: not in the report before"),
            },
        );
    }

    let deposits_on_migrated_scripts = outs_after
        .iter()
        .filter(|(_, o)| o["script_pubkey"].as_str().is_some_and(|s| migrated.contains(s)))
        .map(|(op, _)| op.clone())
        .collect();
    let levels = LEVELS
        .iter()
        .map(|l| LevelChange { level: (*l).to_string(), before: totals(before, l), after: totals(after, l) })
        .collect();
    After { checks, levels, deposits_on_migrated_scripts }
}
