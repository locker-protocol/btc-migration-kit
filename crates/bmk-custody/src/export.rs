//! Exports for reporting (E4, lot M4e): one batch, the plan with the reports before it and, once
//! its transactions are confirmed, after it, written as JSON (`custody-export/1`) and as CSV, each
//! tied to the head of the audit log.
//!
//! The JSON holds the batch transaction by transaction (each output moved, its level before, the
//! destination it went to and, with the report after, where it arrived and with how many
//! confirmations), the outputs kept and why, the totals per level before and after, the check after
//! the migration, the digests of the policy, the plan and the reports, the head of the log (which
//! must verify) and its own digest, the SHA-256 of its canonical form. The CSV has one row per
//! output, moved or kept, with the plan's digest and the log's head on every row, so that a row
//! copied into another sheet still says where it comes from.

use std::collections::BTreeMap;

use bitcoin::hashes::{sha256, Hash};
use bitcoin::hex::DisplayHex;
use serde_json::{json, Value};

use crate::log;
use crate::policy::Policy;

pub const FORMAT: &str = "custody-export/1";
const LEVELS: [&str; 4] = ["EXPOSED_AT_REST", "UNDETERMINED", "EXPOSED_ON_SPEND", "NOT_EXPOSED"];

/// What an export is made from.
pub struct ExportInput<'a> {
    pub plan: &'a Value,
    pub before: &'a Value,
    /// The report after the migration, and the confirmations each planned output needs.
    pub after: Option<(&'a Value, u64)>,
    pub policy: &'a Policy,
    pub log_text: &'a str,
    /// The Unix time of the export.
    pub at: u64,
}

/// An export: its JSON (with its digest) and its CSV.
#[derive(Clone, Debug, PartialEq)]
pub struct Export {
    pub json: Value,
    pub csv: String,
}

fn report_holds(r: &Value) -> bool {
    bmk_scan::canonical::report_digest(r) == r["digest"].as_str().unwrap_or_default()
}

fn totals(r: &Value) -> Value {
    let by = &r["summary"]["by_level"];
    Value::Object(
        LEVELS
            .iter()
            .map(|l| {
                let t = &by[*l];
                (
                    (*l).to_string(),
                    json!({ "outputs": t["outputs"].as_u64().unwrap_or(0), "value_sats": t["value_sats"].as_u64().unwrap_or(0) }),
                )
            })
            .collect(),
    )
}

/// A CSV field: quoted when it holds a comma, a quote or a line break, and never read by a
/// spreadsheet as a formula.
pub fn csv_field(s: &str) -> String {
    let s = if s.starts_with(['=', '+', '-', '@']) { format!("'{s}") } else { s.to_string() };
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

/// Makes the export. Refused when the plan or a report was changed after it was made, when the plan
/// was not made from the report before, or when the log does not verify against the policy.
pub fn export(i: &ExportInput) -> Result<Export, String> {
    let plan_digest = crate::engine::plan_digest(i.plan).map_err(|e| format!("plan refused: {e}"))?;
    if !report_holds(i.before) {
        return Err("report before refused: its digest is not the SHA-256 of its content".to_string());
    }
    if i.plan["context"]["report_digest"] != i.before["digest"] {
        return Err("report before refused: the plan was not made from it".to_string());
    }
    if let Some((after, _)) = i.after {
        if !report_holds(after) {
            return Err("report after refused: its digest is not the SHA-256 of its content".to_string());
        }
    }
    let log = log::verify(i.log_text, &i.policy.approvers);
    if !log.ok() {
        return Err(format!("the log does not hold, no export: {}", log.problems[0]));
    }
    let head = log.head.to_lower_hex_string();
    let plan_hex = plan_digest.to_lower_hex_string();

    let before_outputs: BTreeMap<&str, &Value> = i.before["outputs"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|o| Some((o["outpoint"].as_str()?, o)))
        .collect();
    let after_outputs: Vec<&Value> =
        i.after.map(|(a, _)| a["outputs"].as_array().into_iter().flatten().collect()).unwrap_or_default();
    let tip_after = i.after.and_then(|(a, _)| a["facts"]["tip"]["height"].as_u64()).unwrap_or(0);
    let check = i.after.map(|(a, min)| bmk_plan::after::verify_value(i.plan, i.before, a, min));

    let mut rows = vec![
        "kind,transaction,txid,outpoint,value_sats,level_before,address,destination_index,destination_script,arrived_outpoint,confirmations,plan_digest,log_head"
            .to_string(),
    ];
    let mut transactions = Vec::new();
    for (n, t) in i.plan["transactions"].as_array().into_iter().flatten().enumerate() {
        let txid = t["txid"].as_str().unwrap_or_default();
        let mut moved = Vec::new();
        for input in t["inputs"].as_array().into_iter().flatten() {
            let outpoint = input["outpoint"].as_str().unwrap_or_default();
            let script = input["script_pubkey"].as_str().unwrap_or_default();
            let output = t["outputs"].as_array().into_iter().flatten().find(|o| o["from_script"] == script);
            let dest_script = output.and_then(|o| o["script_pubkey"].as_str()).unwrap_or_default();
            let dest_index = output.and_then(|o| o["index"].as_u64());
            let dest_value = output.and_then(|o| o["value_sats"].as_u64());
            // Where the destination output arrived: its script, fresh when planned, and its amount.
            let arrived = after_outputs
                .iter()
                .find(|o| o["script_pubkey"] == dest_script && o["value_sats"].as_u64() == dest_value);
            let arrived_outpoint = arrived.and_then(|o| o["outpoint"].as_str());
            let confirmations = arrived
                .and_then(|o| o["height"].as_u64())
                .filter(|h| *h > 0 && *h <= tip_after)
                .map(|h| tip_after - h + 1);
            let address = before_outputs.get(outpoint).and_then(|o| o["address"].as_str()).unwrap_or_default();
            let value = input["value_sats"].as_u64().unwrap_or(0);
            let level = input["level"].as_str().unwrap_or_default();
            rows.push(
                [
                    "moved".to_string(),
                    n.to_string(),
                    txid.to_string(),
                    outpoint.to_string(),
                    value.to_string(),
                    level.to_string(),
                    address.to_string(),
                    dest_index.map(|d| d.to_string()).unwrap_or_default(),
                    dest_script.to_string(),
                    arrived_outpoint.unwrap_or_default().to_string(),
                    confirmations.map(|c| c.to_string()).unwrap_or_default(),
                    plan_hex.clone(),
                    head.clone(),
                ]
                .iter()
                .map(|f| csv_field(f))
                .collect::<Vec<_>>()
                .join(","),
            );
            moved.push(json!({
                "outpoint": outpoint,
                "value_sats": value,
                "level_before": level,
                "address": address,
                "destination_index": dest_index,
                "destination_script": dest_script,
                "arrived_outpoint": arrived_outpoint,
                "confirmations": confirmations,
            }));
        }
        transactions.push(json!({
            "index": n,
            "txid": t["txid"],
            "fee_sats": t["fee_sats"],
            "moved": moved,
        }));
    }
    let mut kept = Vec::new();
    for k in i.plan["kept"].as_array().into_iter().flatten() {
        let outpoint = k["outpoint"].as_str().unwrap_or_default();
        let o = before_outputs.get(outpoint);
        let value = o.and_then(|o| o["value_sats"].as_u64()).unwrap_or(0);
        let level = o.and_then(|o| o["level"].as_str()).unwrap_or_default();
        let address = o.and_then(|o| o["address"].as_str()).unwrap_or_default();
        let reason = k["reason"].as_str().unwrap_or_default();
        rows.push(
            [
                format!("kept: {reason}"),
                String::new(),
                String::new(),
                outpoint.to_string(),
                value.to_string(),
                level.to_string(),
                address.to_string(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                plan_hex.clone(),
                head.clone(),
            ]
            .iter()
            .map(|f| csv_field(f))
            .collect::<Vec<_>>()
            .join(","),
        );
        kept.push(
            json!({ "outpoint": outpoint, "value_sats": value, "level": level, "address": address, "reason": reason }),
        );
    }

    let mut doc = json!({
        "format": FORMAT,
        "time": i.at,
        "network": i.plan["context"]["network"],
        "policy_digest": i.policy.digest.to_lower_hex_string(),
        "log": { "head": head, "entries": log.entries, "checkpoints": log.checkpoints.len() },
        "plan_digest": plan_hex,
        "report_before_digest": i.before["digest"],
        "report_after_digest": i.after.map(|(a, _)| a["digest"].clone()),
        "transactions": transactions,
        "kept": kept,
        "exposure": { "before": totals(i.before), "after": i.after.map(|(a, _)| totals(a)) },
        "after_check": check.map(|c| json!({
            "ok": c.ok(),
            "checks": c.checks.iter().map(|k| json!({ "name": k.name, "ok": k.ok, "detail": k.detail })).collect::<Vec<_>>(),
            "deposits_on_migrated_scripts": c.deposits_on_migrated_scripts,
        })),
    });
    let digest = sha256::Hash::hash(bmk_scan::canonical::canonical_json(&doc).as_bytes()).to_string();
    doc["digest"] = Value::String(digest);
    let mut csv = rows.join("\n");
    csv.push('\n');
    Ok(Export { json: doc, csv })
}

/// Whether an export's JSON still has the digest of its content.
pub fn digest_holds(doc: &Value) -> bool {
    let mut content = doc.clone();
    let Some(d) = content.as_object_mut().and_then(|o| o.remove("digest")) else { return false };
    d.as_str()
        == Some(sha256::Hash::hash(bmk_scan::canonical::canonical_json(&content).as_bytes()).to_string().as_str())
}
