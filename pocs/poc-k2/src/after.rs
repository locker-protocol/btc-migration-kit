//! `k2 after`: the migration seen on chain, from two exposure reports of the
//! same wallet (before the plan, after the transaction confirmed): the planned
//! outputs arrived with their amounts, the old outputs are gone, no output is
//! left on a migrated script, the kept outputs did not move; and the change of
//! the totals per level.

use std::collections::BTreeMap;

use serde_json::{json, Value};

use crate::psbtx::load_plan;
use crate::util::{arr_of, btc, read_json, str_of, u64_of, write_json, Args};

const LEVELS: [&str; 4] = ["EXPOSED_AT_REST", "UNDETERMINED", "EXPOSED_ON_SPEND", "NOT_EXPOSED"];

fn outputs_by_outpoint(report: &Value, what: &str) -> Result<BTreeMap<String, Value>, String> {
    let mut m = BTreeMap::new();
    for o in arr_of(report, "outputs", what)? {
        m.insert(str_of(o, "outpoint", what)?.to_string(), o.clone());
    }
    Ok(m)
}

fn totals(report: &Value, level: &str) -> (u64, u64) {
    let t = report.get("summary").and_then(|s| s.get("by_level")).and_then(|b| b.get(level));
    let n = t.and_then(|t| t.get("outputs")).and_then(Value::as_u64).unwrap_or(0);
    let v = t.and_then(|t| t.get("value_sats")).and_then(Value::as_u64).unwrap_or(0);
    (n, v)
}

pub fn run(a: &Args) -> Result<(), String> {
    let plan = load_plan(a.get("plan")?)?;
    let before = read_json(a.get("before")?)?;
    let after = read_json(a.get("after")?)?;
    let txid = a.get("txid")?;
    let mut checks = Vec::new();
    let mut add = |name: &str, ok: bool, detail: String| {
        checks.push(json!({"check": name, "ok": ok, "detail": detail}));
        ok
    };
    let mut all =
        add("the broadcast transaction is the plan's", txid == plan.tx.compute_txid().to_string(), txid.to_string());
    let tip_b = before
        .get("facts")
        .and_then(|f| f.get("tip"))
        .and_then(|t| t.get("height"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let tip_a = after
        .get("facts")
        .and_then(|f| f.get("tip"))
        .and_then(|t| t.get("height"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    all &= add("the second report was read at a later tip", tip_a > tip_b, format!("{tip_b} then {tip_a}"));
    let hist = after.get("facts").and_then(|f| f.get("history")).and_then(Value::as_str).unwrap_or("");
    let outs_b = outputs_by_outpoint(&before, "report before")?;
    let outs_a = outputs_by_outpoint(&after, "report after")?;

    for (i, inp) in plan.inputs.iter().enumerate() {
        let op = inp.outpoint.to_string();
        all &= add("an old output is gone", !outs_a.contains_key(&op), format!("input {i}: {op}"));
    }
    for (o, po) in plan.outputs.iter().enumerate() {
        let op = format!("{txid}:{o}");
        let got = outs_a.get(&op);
        let value_ok = got.and_then(|g| g.get("value_sats")).and_then(Value::as_u64) == Some(po.txout.value.to_sat());
        let spk_ok = got.and_then(|g| g.get("script_pubkey")).and_then(Value::as_str)
            == Some(po.txout.script_pubkey.to_hex_string().as_str());
        let height = got.and_then(|g| g.get("height")).and_then(Value::as_u64).unwrap_or(0);
        let level = got.and_then(|g| g.get("level")).and_then(Value::as_str).unwrap_or("absent");
        all &= add(
            "a planned output arrived (script and amount), confirmed",
            value_ok && spk_ok && height > tip_b && height <= tip_a,
            format!("{op}: {} BTC at height {height}, level {level}", btc(po.txout.value.to_sat())),
        );
        if hist == "complete" {
            all &= add(
                "a fresh hash-committed destination is EXPOSED_ON_SPEND (complete history)",
                level == "EXPOSED_ON_SPEND",
                format!("{op}: {level}"),
            );
        }
    }
    let migrated: Vec<String> = plan.inputs.iter().map(|i| i.prevout.script_pubkey.to_hex_string()).collect();
    let left: Vec<&String> = outs_a
        .iter()
        .filter(|(_, v)| {
            v.get("script_pubkey").and_then(Value::as_str).is_some_and(|s| migrated.iter().any(|m| m == s))
        })
        .map(|(k, _)| k)
        .collect();
    all &= add("no output left on a migrated script", left.is_empty(), format!("{} left", left.len()));
    for k in arr_of(&plan.json, "kept", "plan")? {
        let op = str_of(k, "outpoint", "plan kept")?;
        let lb = outs_b.get(op).and_then(|v| v.get("level")).and_then(Value::as_str);
        let la = outs_a.get(op).and_then(|v| v.get("level")).and_then(Value::as_str);
        all &= add("a kept output did not move and kept its level", lb.is_some() && lb == la, format!("{op}: {la:?}"));
    }

    let mut table = Vec::new();
    eprintln!("k2 after: totals per level, before (tip {tip_b}) and after (tip {tip_a}):");
    for level in LEVELS {
        let (nb, vb) = totals(&before, level);
        let (na, va) = totals(&after, level);
        eprintln!("  {level:<17} {nb:>3} outputs {:>14} BTC  ->  {na:>3} outputs {:>14} BTC", btc(vb), btc(va));
        table.push(json!({"level": level, "before": {"outputs": nb, "value_sats": vb}, "after": {"outputs": na, "value_sats": va}}));
    }
    let fee = u64_of(&plan.json, "fee_sats", "plan")?;
    let moved: u64 = plan.inputs.iter().map(|i| i.prevout.value.to_sat()).sum();
    let v = json!({"ok": all, "txid": txid, "moved_sats": moved, "fee_sats": fee, "checks": checks, "by_level": table});
    write_json(a.get("out")?, &v)?;
    if !all {
        for c in v["checks"].as_array().into_iter().flatten().filter(|c| c["ok"] == false) {
            eprintln!("k2 after: FAILED: {} ({})", c["check"], c["detail"]);
        }
        return Err("the chain does not show the planned migration".to_string());
    }
    eprintln!(
        "k2 after: {} checks passed; {} BTC moved for a fee of {fee} sats",
        v["checks"].as_array().map_or(0, Vec::len),
        btc(moved)
    );
    Ok(())
}
