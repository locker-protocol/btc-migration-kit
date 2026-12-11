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
    let mut checks = Vec::new();
    let mut add = |name: &'static str, ok: bool, detail: String| checks.push(AfterCheck { name, ok, detail });
    let (tip_before, tip_after) = (tip(before), tip(after));
    add("the second report was read at a later tip", tip_after > tip_before, format!("{tip_before} then {tip_after}"));
    let outs_before = outputs(before);
    let outs_after = outputs(after);

    for t in &plan.transactions {
        let txid = t.unsigned_tx.compute_txid();
        for i in &t.inputs {
            let op = i.candidate.outpoint.to_string();
            add("a spent output is gone", !outs_after.contains_key(&op), op);
        }
        for (vout, o) in t.outputs.iter().enumerate() {
            let op = format!("{txid}:{vout}");
            let got = outs_after.get(&op);
            let script_ok =
                got.and_then(|g| g["script_pubkey"].as_str()) == Some(o.script_pubkey.to_hex_string().as_str());
            let value_ok = got.and_then(|g| g["value_sats"].as_u64()) == Some(o.value.to_sat());
            let height = got.and_then(|g| g["height"].as_u64()).unwrap_or(0);
            let confirmations = if height == 0 || height > tip_after { 0 } else { tip_after - height + 1 };
            add(
                "a planned output arrived, script and amount, confirmed enough",
                script_ok && value_ok && confirmations >= min_confirmations,
                format!("{op}: {} sats, {confirmations} confirmation(s), {min_confirmations} asked", o.value.to_sat()),
            );
        }
    }
    for k in &plan.kept {
        let op = k.outpoint.to_string();
        let level_before = outs_before.get(&op).and_then(|o| o["level"].as_str());
        let level_after = outs_after.get(&op).and_then(|o| o["level"].as_str());
        add(
            "a kept output did not move and kept its level",
            level_before.is_some() && level_before == level_after,
            format!("{op}: {level_after:?}"),
        );
    }

    let migrated: BTreeSet<String> =
        plan.transactions.iter().flat_map(|t| t.outputs.iter().map(|o| o.from_script.to_hex_string())).collect();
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
