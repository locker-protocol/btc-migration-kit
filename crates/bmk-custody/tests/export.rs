//! The exports for reporting (lot M4e), five test classes, on the plans and reports of the migration
//! vectors of M2g (vectors/migration/).

use std::path::{Path, PathBuf};
use std::process::Command;

use bitcoin::hex::DisplayHex;
use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
use bmk_custody::export::{csv_field, digest_holds, export, ExportInput, FORMAT};
use bmk_custody::log::{checkpoint_event, head_of, next_line};
use bmk_custody::policy::{parse, Policy};
use serde_json::{json, Value};

const AT: u64 = 1_797_240_600;

fn case(id: &str) -> Value {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/migration/migration-vectors-1.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(p).expect("vectors")).expect("JSON");
    v["cases"].as_array().expect("cases").iter().find(|c| c["id"] == id).expect(id).clone()
}

fn parsed(text: &Value) -> Value {
    serde_json::from_str(text.as_str().expect("text")).expect("JSON")
}

fn key(i: u8) -> String {
    let sk = SecretKey::from_slice(&[i; 32]).expect("key");
    Keypair::from_secret_key(&Secp256k1::new(), &sk).x_only_public_key().0.serialize().to_lower_hex_string()
}

fn policy_text(c: &Value) -> String {
    serde_json::to_string_pretty(&json!({
        "format": "custody-policy/1",
        "network": "regtest",
        "limits": { "max_sats_per_tx": 10_000_000, "max_sats_per_batch": 10_000_000, "max_feerate_sat_vb": 50,
                    "max_fee_sats_per_tx": 100_000, "windows_utc": [] },
        "destinations": { "allowed_descriptors": [c["destination"]] },
        "approvals": { "policy_quorum": 1, "plan_quorum": 1, "approvers": [{ "name": "A", "key": key(11) }] },
    }))
    .expect("policy")
}

fn policy(c: &Value) -> Policy {
    parse(policy_text(c).as_bytes()).expect("policy")
}

/// A log of two checks and a checkpoint by approver A.
fn log_of(p: &Policy) -> String {
    let mut log = String::new();
    for t in [1, 2] {
        log.push_str(&next_line(&log, t, &p.digest, &json!({ "kind": "plan-checked" })).expect("line"));
        log.push('\n');
    }
    let head = head_of(&log);
    let sk = SecretKey::from_slice(&[11; 32]).expect("key");
    log.push_str(&next_line(&log, 3, &p.digest, &checkpoint_event(&head, &sk)).expect("line"));
    log.push('\n');
    log
}

fn run(c: &Value, with_after: bool) -> Result<bmk_custody::export::Export, String> {
    let p = policy(c);
    let (plan, before) = (parsed(&c["plan"]["text"]), parsed(&c["report"]));
    let after = parsed(&c["after"]["report"]);
    export(&ExportInput {
        plan: &plan,
        before: &before,
        after: with_after.then_some((&after, 6)),
        policy: &p,
        log_text: &log_of(&p),
        at: AT,
    })
}

#[test]
fn passing_a_batch_exports_each_output_moved_and_kept_with_where_it_arrived_tied_to_the_log() {
    let c = case("wpkh-at-rest");
    let e = run(&c, true).expect("export");
    let j = &e.json;
    assert_eq!(j["format"], FORMAT);
    assert_eq!(j["plan_digest"], parsed(&c["plan"]["text"])["digest"]);
    let moved = j["transactions"][0]["moved"].as_array().expect("moved");
    assert_eq!(moved.len(), 2);
    let txid = c["finalized"][0]["txid"].as_str().expect("txid");
    for m in moved {
        assert_eq!(m["level_before"], "EXPOSED_AT_REST");
        assert_eq!(m["destination_index"], 1);
        assert_eq!(m["arrived_outpoint"], format!("{txid}:0"));
        assert_eq!(m["confirmations"], 6);
    }
    let reasons: Vec<&str> = j["kept"].as_array().expect("kept").iter().filter_map(|k| k["reason"].as_str()).collect();
    assert_eq!(reasons, ["exposed_on_spend", "small"]);
    assert_eq!(j["after_check"]["ok"], true);
    assert_eq!(j["log"]["head"], head_of(&log_of(&policy(&c))).to_lower_hex_string());
    assert_eq!((j["log"]["entries"].clone(), j["log"]["checkpoints"].clone()), (json!(3), json!(1)));
    assert!(digest_holds(j));
    let rows: Vec<&str> = e.csv.lines().collect();
    assert_eq!(rows.len(), 1 + 2 + 2, "a header, two outputs moved, two kept");
    let head = j["log"]["head"].as_str().expect("head");
    let plan = j["plan_digest"].as_str().expect("plan");
    for r in &rows[1..] {
        assert!(r.ends_with(&format!(",{plan},{head}")), "{r}");
    }
}

#[test]
fn breaking_a_changed_report_a_plan_of_another_report_a_changed_plan_or_a_broken_log_gives_no_export() {
    let c = case("wpkh-at-rest");
    let p = policy(&c);
    let (plan, before) = (parsed(&c["plan"]["text"]), parsed(&c["report"]));
    let input = |plan: &Value, before: &Value, log: &str| {
        export(&ExportInput { plan, before, after: None, policy: &p, log_text: log, at: AT })
    };
    let log = log_of(&p);
    let mut changed = before.clone();
    changed["outputs"][0]["value_sats"] = json!(1);
    assert!(input(&plan, &changed, &log).expect_err("report").contains("report before refused"));
    let other = parsed(&case("mixed-script-types")["plan"]["text"]);
    assert!(input(&other, &before, &log).expect_err("other plan").contains("not made from it"));
    let mut tampered = plan.clone();
    tampered["transactions"][0]["fee_sats"] = json!(1);
    assert!(input(&tampered, &before, &log).expect_err("plan").contains("plan refused"));
    let broken = log.replacen("plan-checked", "plan-checkeD", 1);
    assert!(input(&plan, &before, &broken).expect_err("log").contains("the log does not hold"));
}

#[test]
fn neutral_the_same_batch_exports_the_same_bytes_and_without_the_report_after_nothing_is_said_of_arrival() {
    let c = case("wpkh-at-rest");
    assert_eq!(run(&c, true).expect("a"), run(&c, true).expect("b"));
    let e = run(&c, false).expect("export");
    assert!(
        e.json["report_after_digest"].is_null()
            && e.json["after_check"].is_null()
            && e.json["exposure"]["after"].is_null()
    );
    for m in e.json["transactions"][0]["moved"].as_array().expect("moved") {
        assert!(m["arrived_outpoint"].is_null() && m["confirmations"].is_null());
    }
    // The moved and kept outputs do not depend on the report after.
    let with = run(&c, true).expect("export");
    assert_eq!(e.json["kept"], with.json["kept"]);
}

#[test]
fn inverse_a_deposit_after_the_migration_fails_the_export_s_check_and_a_changed_export_loses_its_digest() {
    let c = case("deposit-after-migration");
    let e = run(&c, true).expect("export");
    assert_eq!(e.json["after_check"]["ok"], false);
    assert_eq!(e.json["after_check"]["deposits_on_migrated_scripts"].as_array().map(Vec::len), Some(1));
    let mut changed = e.json.clone();
    changed["kept"][0]["value_sats"] = json!(0);
    assert!(!digest_holds(&changed));
    assert_eq!(csv_field("=HYPERLINK(1)"), "'=HYPERLINK(1)", "never a formula");
    assert_eq!(csv_field("a,b"), "\"a,b\"");
    assert_eq!(csv_field("say \"x\""), "\"say \"\"x\"\"\"");
}

#[test]
fn derived_a_legacy_input_s_output_is_found_by_script_and_amount_and_the_totals_are_the_reports() {
    let c = case("mixed-script-types");
    let plan = parsed(&c["plan"]["text"]);
    assert!(plan["transactions"][0]["txid"].is_null(), "a P2PKH input: no txid before signing");
    let e = run(&c, true).expect("export");
    let txid = c["finalized"][0]["txid"].as_str().expect("txid");
    // One fresh destination per migrated script: three scripts, three outputs of the transaction.
    let mut arrived: Vec<String> = e.json["transactions"][0]["moved"]
        .as_array()
        .expect("moved")
        .iter()
        .map(|m| m["arrived_outpoint"].as_str().expect("found by script and amount").to_string())
        .collect();
    arrived.sort();
    assert_eq!(arrived, [format!("{txid}:0"), format!("{txid}:1"), format!("{txid}:2")]);
    let before = parsed(&c["report"]);
    for (level, t) in e.json["exposure"]["before"].as_object().expect("totals") {
        assert_eq!(t["value_sats"], before["summary"]["by_level"][level]["value_sats"], "{level}");
    }
    assert!(e.csv.lines().all(|l| l.split(',').count() == 13), "13 columns on every row");
}

fn dir(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("export-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("dir");
    d
}

#[test]
fn passing_the_command_writes_both_files_and_logs_the_export() {
    let d = dir("cli");
    let c = case("wpkh-at-rest");
    let p = policy(&c);
    let s = |x: &Path| x.display().to_string();
    let w = |name: &str, text: &str| {
        let f = d.join(name);
        std::fs::write(&f, text).expect("write");
        s(&f)
    };
    let (policy_f, plan_f, before_f, after_f) = (
        w("policy.json", &policy_text(&c)),
        w("plan.json", c["plan"]["text"].as_str().expect("plan")),
        w("before.json", c["report"].as_str().expect("report")),
        w("after.json", c["after"]["report"].as_str().expect("after")),
    );
    let log_f = w("audit.log", &log_of(&p));
    let (json_f, csv_f) = (s(&d.join("export.json")), s(&d.join("export.csv")));
    let o = Command::new(env!("CARGO_BIN_EXE_bmk-custody"))
        .args(["export", "--plan", &plan_f, "--before", &before_f, "--after", &after_f, "--policy", &policy_f])
        .args(["--log", &log_f, "--out-json", &json_f, "--out-csv", &csv_f])
        .output()
        .expect("run");
    assert_eq!(o.status.code(), Some(0), "{}", String::from_utf8_lossy(&o.stderr));
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(&json_f).expect("json")).expect("JSON");
    assert!(digest_holds(&doc));
    assert_eq!(std::fs::read_to_string(&csv_f).expect("csv").lines().count(), 5);
    let log = std::fs::read_to_string(&log_f).expect("log");
    let last: Value = serde_json::from_str(log.lines().last().expect("line")).expect("JSON");
    assert_eq!(
        (last["event"]["kind"].clone(), last["event"]["export"].clone()),
        (json!("exported"), doc["digest"].clone())
    );
    assert!(bmk_custody::log::verify(&log, &p.approvers).ok());
    let o = Command::new(env!("CARGO_BIN_EXE_bmk-custody"))
        .args([
            "export",
            "--plan",
            &plan_f,
            "--before",
            &before_f,
            "--policy",
            &policy_f,
            "--out-json",
            &json_f,
            "--out-csv",
            &csv_f,
        ])
        .output()
        .expect("run");
    assert_eq!(o.status.code(), Some(2), "an export is tied to a log: --log is required");
}
