//! `bmk plan`, from a scan of a synthetic regtest wallet, in the five classes.
//!
//! Test keys only, from fixed seeds: anyone can recompute them. The facts are synthetic, not chain
//! data.

use std::path::PathBuf;
use std::process::{Command, Output};

use bitcoin::bip32::{DerivationPath, Xpriv, Xpub};
use bitcoin::hex::DisplayHex as _;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::NetworkKind;
use miniscript::{Descriptor, DescriptorPublicKey};
use serde_json::{json, Value};
use std::str::FromStr as _;

fn bmk(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bmk")).args(args).output().unwrap()
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap_or(-1)
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("bmk-migrate-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn xpriv(seed: u8) -> Xpriv {
    Xpriv::new_master(NetworkKind::Test, &[seed; 32]).unwrap()
}

/// `wpkh(<tpub of seed>/0/*)`.
fn wpkh(seed: u8) -> String {
    format!("wpkh({}/0/*)", Xpub::from_priv(&Secp256k1::new(), &xpriv(seed)))
}

fn script(descriptor: &str, index: u32) -> String {
    Descriptor::<DescriptorPublicKey>::from_str(descriptor)
        .unwrap()
        .at_derivation_index(index)
        .unwrap()
        .script_pubkey()
        .to_hex_string()
}

fn key(seed: u8, index: u32) -> String {
    let path = DerivationPath::from_str(&format!("m/0/{index}")).unwrap();
    let child = xpriv(seed).derive_priv(&Secp256k1::new(), &path).unwrap();
    child.private_key.public_key(&Secp256k1::new()).serialize().to_lower_hex_string()
}

const WALLET: u8 = 1;
const DEST: u8 = 2;

/// The wallet: index 0 holds two outputs and its key is published (at rest); index 1 one untouched
/// output (on spend); index 2 a small output whose key is published. The destination's index 0
/// already has history.
fn facts(history: &str, extra_published: &[String]) -> Value {
    let w = wpkh(WALLET);
    let utxo = |n: u8, s: String, v: u64| json!({ "outpoint": format!("{}:{n}", "a1".repeat(32)), "script_pubkey": s, "value_sats": v, "height": 150 });
    let mut published = vec![json!({ "key": key(WALLET, 0) }), json!({ "key": key(WALLET, 2) })];
    published.extend(extra_published.iter().map(|k| json!({ "key": k })));
    json!({
        "format": "chain-facts/1",
        "network": "regtest",
        "tip": { "height": 300, "hash": format!("{}{}", "00".repeat(30), "012c") },
        "history": history,
        "bip360_active": false,
        "source": "synthetic regtest example, not chain data",
        "utxos": [utxo(0, script(&w, 0), 30_000), utxo(1, script(&w, 0), 20_000), utxo(2, script(&w, 1), 50_000), utxo(3, script(&w, 2), 800)],
        "scripts": [{ "script_pubkey": script(&wpkh(DEST), 0), "tx_count": 1, "spend_count": 0 }],
        "published_keys": published,
    })
}

/// Writes the facts, scans the wallet and the destination, and returns (dir, facts path, report path).
fn scanned(name: &str, history: &str, extra_published: &[String]) -> (PathBuf, String, String) {
    let d = dir(name);
    let f = d.join("facts.json");
    std::fs::write(&f, serde_json::to_string_pretty(&facts(history, extra_published)).unwrap()).unwrap();
    let r = d.join("report.json");
    let o = bmk(&[
        "scan",
        "--network",
        "regtest",
        "--facts",
        f.to_str().unwrap(),
        "--descriptor",
        &wpkh(WALLET),
        "--descriptor",
        &wpkh(DEST),
        "--out",
        r.to_str().unwrap(),
    ]);
    assert_eq!(code(&o), 0, "scan: {}", stderr(&o));
    (d, f.to_str().unwrap().to_string(), r.to_str().unwrap().to_string())
}

fn plan(facts: &str, report: &str, out: &str, extra: &[&str]) -> Output {
    let mut args = vec!["plan", "--report", report, "--facts", facts, "--network", "regtest", "--descriptor"];
    let w = wpkh(WALLET);
    let dest = wpkh(DEST);
    args.extend([w.as_str(), "--destination", dest.as_str(), "--fee-rate", "2", "--max-fee", "10000", "--out", out]);
    args.extend(extra);
    bmk(&args)
}

fn read(path: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn passing_the_outputs_at_rest_move_to_the_first_fresh_destination_and_the_others_stay() {
    let (d, f, r) = scanned("passing", "complete", &[]);
    let p = d.join("plan.json").to_str().unwrap().to_string();
    let o = plan(&f, &r, &p, &[]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let v = read(&p);
    let t = &v["transactions"][0];
    let moved: Vec<&str> = t["inputs"].as_array().unwrap().iter().map(|i| i["outpoint"].as_str().unwrap()).collect();
    assert_eq!(moved, [format!("{}:0", "a1".repeat(32)), format!("{}:1", "a1".repeat(32))]);
    assert_eq!(t["outputs"][0]["index"], 1, "the destination's index 0 has history");
    assert_eq!(t["outputs"][0]["script_pubkey"], script(&wpkh(DEST), 1));
    let kept: Vec<(String, String)> = v["kept"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| (k["outpoint"].as_str().unwrap()[65..].to_string(), k["reason"].as_str().unwrap().to_string()))
        .collect();
    assert_eq!(kept, [("2".to_string(), "exposed_on_spend".to_string()), ("3".to_string(), "small".to_string())]);
    assert!(stderr(&o).contains("plan: 1 transaction(s), 2 output(s) moving, 2 kept"), "{}", stderr(&o));
}

#[test]
fn breaking_an_unscanned_or_taproot_destination_a_changed_report_partial_facts_or_a_fee_over_the_cap_is_refused() {
    let (d, f, r) = scanned("breaking", "complete", &[]);
    let p = d.join("plan.json").to_str().unwrap().to_string();
    let tr = format!("tr({}/0/*)", Xpub::from_priv(&Secp256k1::new(), &xpriv(DEST)));
    let mut args = vec![
        "plan",
        "--report",
        &r,
        "--facts",
        &f,
        "--network",
        "regtest",
        "--fee-rate",
        "2",
        "--max-fee",
        "10000",
        "--out",
        &p,
    ];
    let w = wpkh(WALLET);
    args.extend(["--descriptor", w.as_str(), "--destination", tr.as_str()]);
    let o = bmk(&args);
    assert_eq!(code(&o), 3, "{}", stderr(&o));
    assert!(stderr(&o).contains("not one the report's scan derived"), "{}", stderr(&o));
    // Scanned, a tr() destination is still refused: its output shows its key once paid.
    let tr_report = d.join("tr-report.json");
    let o = bmk(&[
        "scan",
        "--network",
        "regtest",
        "--facts",
        &f,
        "--descriptor",
        &w,
        "--descriptor",
        &tr,
        "--out",
        tr_report.to_str().unwrap(),
    ]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let mut args3 = vec![
        "plan",
        "--report",
        tr_report.to_str().unwrap(),
        "--facts",
        &f,
        "--network",
        "regtest",
        "--fee-rate",
        "2",
        "--max-fee",
        "10000",
        "--out",
        &p,
    ];
    args3.extend(["--descriptor", w.as_str(), "--destination", tr.as_str()]);
    let o = bmk(&args3);
    assert_eq!(code(&o), 3, "{}", stderr(&o));
    assert!(stderr(&o).contains("a tr() destination is refused"), "{}", stderr(&o));
    let unscanned = wpkh(9);
    let mut args2 = vec![
        "plan",
        "--report",
        &r,
        "--facts",
        &f,
        "--network",
        "regtest",
        "--fee-rate",
        "2",
        "--max-fee",
        "10000",
        "--out",
        &p,
    ];
    args2.extend(["--descriptor", w.as_str(), "--destination", unscanned.as_str()]);
    assert_eq!(code(&bmk(&args2)), 3);
    // One byte of the report changed: its digest no longer holds.
    let changed = d.join("changed.json");
    std::fs::write(&changed, std::fs::read_to_string(&r).unwrap().replacen("30000", "30001", 1)).unwrap();
    let o = plan(&f, changed.to_str().unwrap(), &p, &[]);
    assert_eq!(code(&o), 3);
    assert!(stderr(&o).contains("digest"), "{}", stderr(&o));
    let (_, partial_facts, partial_report) = scanned("breaking-partial", "partial", &[]);
    let o = plan(&partial_facts, &partial_report, &p, &[]);
    assert_eq!(code(&o), 4, "{}", stderr(&o));
    assert!(stderr(&o).contains("complete history"), "{}", stderr(&o));
    let dest = wpkh(DEST);
    let mut capped = vec![
        "plan",
        "--report",
        &r,
        "--facts",
        &f,
        "--network",
        "regtest",
        "--fee-rate",
        "2",
        "--max-fee",
        "10",
        "--out",
        &p,
    ];
    capped.extend(["--descriptor", w.as_str(), "--destination", dest.as_str()]);
    let o = bmk(&capped);
    assert_eq!(code(&o), 3);
    assert!(stderr(&o).contains("above the cap"), "{}", stderr(&o));
}

#[test]
fn neutral_the_same_inputs_give_the_same_plan_byte_for_byte() {
    let (d, f, r) = scanned("neutral", "complete", &[]);
    let (a, b) = (d.join("a.json").to_str().unwrap().to_string(), d.join("b.json").to_str().unwrap().to_string());
    assert_eq!(code(&plan(&f, &r, &a, &[])), 0);
    assert_eq!(code(&plan(&f, &r, &b, &[])), 0);
    assert_eq!(std::fs::read(&a).unwrap(), std::fs::read(&b).unwrap());
}

#[test]
fn inverse_small_outputs_move_when_asked_and_clusters_split_into_transactions() {
    let (d, f, r) = scanned("inverse", "complete", &[]);
    let p = d.join("plan.json").to_str().unwrap().to_string();
    assert_eq!(code(&plan(&f, &r, &p, &["--include-small"])), 0);
    let v = read(&p);
    assert!(v["transactions"][0]["inputs"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i["outpoint"].as_str().unwrap().ends_with(":3")));
    let labels = d.join("labels.jsonl");
    std::fs::write(
        &labels,
        format!(
            "{}\n{}\n",
            json!({ "type": "output", "ref": format!("{}:0", "a1".repeat(32)), "label": "salary" }),
            json!({ "type": "output", "ref": format!("{}:3", "a1".repeat(32)), "label": "savings" })
        ),
    )
    .unwrap();
    let linked = plan(&f, &r, &p, &["--include-small", "--labels", labels.to_str().unwrap()]);
    assert!(stderr(&linked).contains("links the clusters salary, savings"), "{}", stderr(&linked));
    let o = plan(&f, &r, &p, &["--include-small", "--labels", labels.to_str().unwrap(), "--per-cluster"]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!(read(&p)["transactions"].as_array().unwrap().len(), 2);
}

#[test]
fn derived_the_plan_names_its_report_and_destination_and_refuses_a_published_destination_key() {
    let (d, f, r) = scanned("derived", "complete", &[]);
    let p = d.join("plan.json").to_str().unwrap().to_string();
    assert_eq!(code(&plan(&f, &r, &p, &[])), 0);
    let v = read(&p);
    assert_eq!(v["context"]["report_digest"], read(&r)["digest"]);
    assert_eq!(v["context"]["first_fresh_index"], 1);
    assert!(v["context"]["destination"].as_str().unwrap().starts_with(&wpkh(DEST)));
    assert_eq!(v["format"], "migration-plan/1");
    // The key of the destination's index 1 is published: that index is not fresh.
    let (_, f2, r2) = scanned("derived-published", "complete", &[key(DEST, 1)]);
    let o = plan(&f2, &r2, &p, &[]);
    assert_eq!(code(&o), 3, "{}", stderr(&o));
    assert!(stderr(&o).contains("destination index 1 is not fresh"), "{}", stderr(&o));
}
