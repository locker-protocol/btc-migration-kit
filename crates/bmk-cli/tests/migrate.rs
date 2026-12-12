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

/// The transaction that funds the wallet's four outputs (its input is made up: the facts are synthetic).
fn funding() -> bitcoin::Transaction {
    use bitcoin::hashes::Hash as _;
    let w = wpkh(WALLET);
    let out = |i: u32, v: u64| bitcoin::TxOut {
        value: bitcoin::Amount::from_sat(v),
        script_pubkey: Descriptor::<DescriptorPublicKey>::from_str(&w)
            .unwrap()
            .at_derivation_index(i)
            .unwrap()
            .script_pubkey(),
    };
    bitcoin::Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![bitcoin::TxIn {
            previous_output: bitcoin::OutPoint { txid: bitcoin::Txid::from_byte_array([0x55; 32]), vout: 0 },
            ..Default::default()
        }],
        output: vec![out(0, 30_000), out(0, 20_000), out(1, 50_000), out(2, 800)],
    }
}

fn txid() -> String {
    funding().compute_txid().to_string()
}

/// The wallet: index 0 holds two outputs and its key is published (at rest); index 1 one untouched
/// output (on spend); index 2 a small output whose key is published. The destination's index 0
/// already has history.
fn facts(history: &str, extra_published: &[String]) -> Value {
    let w = wpkh(WALLET);
    let utxo = |n: u8, s: String, v: u64| json!({ "outpoint": format!("{}:{n}", txid()), "script_pubkey": s, "value_sats": v, "height": 150 });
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
    assert_eq!(moved, [format!("{}:0", txid()), format!("{}:1", txid())]);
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
            json!({ "type": "output", "ref": format!("{}:0", txid()), "label": "salary" }),
            json!({ "type": "output", "ref": format!("{}:3", txid()), "label": "savings" })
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

mod flow {
    use bitcoin::psbt::Psbt;

    use super::*;

    fn s(p: &std::path::Path) -> String {
        p.to_str().unwrap().to_string()
    }

    /// A plan of the passing case, the funding transaction in a file, and the PSBT for `signer`.
    fn planned(name: &str, signer: &str) -> (PathBuf, String, String, String, PathBuf) {
        let (d, f, r) = scanned(name, "complete", &[]);
        let p = s(&d.join("plan.json"));
        assert_eq!(code(&plan(&f, &r, &p, &[])), 0);
        let prev = d.join("prev.txt");
        std::fs::write(&prev, format!("{}\n", bitcoin::consensus::encode::serialize_hex(&funding()))).unwrap();
        let out = d.join("psbt");
        let o = bmk(&["psbt", "--plan", &p, "--prev-txs", &s(&prev), "--signer", signer, "--out-dir", &s(&out)]);
        assert_eq!(code(&o), 0, "{}", stderr(&o));
        (d, f, r, p, out)
    }

    fn signed(psbt_path: &std::path::Path, seed: u8) -> Psbt {
        let mut psbt = Psbt::deserialize(&std::fs::read(psbt_path).unwrap()).unwrap();
        let _ = psbt.sign(&xpriv(seed), &Secp256k1::new());
        psbt
    }

    #[test]
    fn passing_the_whole_migration_runs_from_the_plan_to_the_check_after_it() {
        let (d, _, r, p, out) = planned("flow-passing", "bitcoin-core");
        let answer = d.join("answer.psbt");
        std::fs::write(&answer, signed(&out.join("tx-0.psbt"), WALLET).serialize()).unwrap();
        let tx_hex = d.join("tx.hex");
        let o = bmk(&[
            "finalize",
            "--plan",
            &p,
            "--psbt",
            &s(&out.join("tx-0.psbt")),
            "--answer",
            &s(&answer),
            "--out",
            &s(&tx_hex),
        ]);
        assert_eq!(code(&o), 0, "{}", stderr(&o));
        let tx: bitcoin::Transaction =
            bitcoin::consensus::encode::deserialize_hex(std::fs::read_to_string(&tx_hex).unwrap().trim()).unwrap();
        assert_eq!(tx.compute_txid().to_string(), read(&p)["transactions"][0]["txid"].as_str().unwrap());
        assert!(stderr(&o).contains("2 signature(s) kept"), "one per input: {}", stderr(&o));

        // The chain after the migration: the planned output confirmed at 305, the kept ones still there.
        let mut after_facts = facts("complete", &[]);
        let dest_script = script(&wpkh(DEST), 1);
        after_facts["tip"] = json!({ "height": 310, "hash": format!("{}{}", "00".repeat(30), "0136") });
        let kept: Vec<Value> = after_facts["utxos"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|u| {
                u["outpoint"].as_str().unwrap().ends_with(":2") || u["outpoint"].as_str().unwrap().ends_with(":3")
            })
            .cloned()
            .collect();
        let mut utxos = kept;
        utxos.push(json!({ "outpoint": format!("{}:0", tx.compute_txid()), "script_pubkey": dest_script, "value_sats": tx.output[0].value.to_sat(), "height": 305 }));
        after_facts["utxos"] = json!(utxos);
        let f2 = d.join("facts-after.json");
        std::fs::write(&f2, serde_json::to_string_pretty(&after_facts).unwrap()).unwrap();
        let r2 = d.join("report-after.json");
        assert_eq!(
            code(&bmk(&[
                "scan",
                "--network",
                "regtest",
                "--facts",
                &s(&f2),
                "--descriptor",
                &wpkh(WALLET),
                "--descriptor",
                &wpkh(DEST),
                "--out",
                &s(&r2)
            ])),
            0
        );
        let o = bmk(&["after", "--plan", &p, "--before", &r, "--after", &s(&r2), "--min-confirmations", "6"]);
        assert_eq!(code(&o), 0, "{}", stderr(&o));
        assert!(!stderr(&o).contains("FAIL"), "{}", stderr(&o));
        // INVERSE of the confirmations: one more asked than the chain has.
        let o = bmk(&["after", "--plan", &p, "--before", &r, "--after", &s(&r2), "--min-confirmations", "7"]);
        assert_eq!(code(&o), 7, "{}", stderr(&o));
    }

    #[test]
    fn breaking_a_missing_previous_transaction_or_an_answer_with_another_transaction_is_refused() {
        let (d, _, _, p, out) = planned("flow-breaking", "bitcoin-core");
        let o = bmk(&["psbt", "--plan", &p, "--signer", "bitcoin-core", "--out-dir", &s(&d.join("again"))]);
        assert_eq!(code(&o), 3);
        assert!(stderr(&o).contains("full previous transaction"), "{}", stderr(&o));
        let mut other = signed(&out.join("tx-0.psbt"), WALLET);
        other.unsigned_tx.output[0].value -= bitcoin::Amount::from_sat(1_000);
        let answer = d.join("other.psbt");
        std::fs::write(&answer, other.serialize()).unwrap();
        let o = bmk(&[
            "finalize",
            "--plan",
            &p,
            "--psbt",
            &s(&out.join("tx-0.psbt")),
            "--answer",
            &s(&answer),
            "--out",
            &s(&d.join("tx.hex")),
        ]);
        assert_eq!(code(&o), 7, "{}", stderr(&o));
        assert!(stderr(&o).contains("another transaction"), "{}", stderr(&o));
        assert!(!d.join("tx.hex").exists(), "nothing written when refused");
        let o = bmk(&["psbt", "--plan", &p, "--signer", "trezor", "--out-dir", &s(&d.join("x"))]);
        assert_eq!(code(&o), 2);
    }

    #[test]
    fn neutral_the_same_plan_gives_the_same_psbt() {
        let (d, _, _, p, out) = planned("flow-neutral", "bitcoin-core");
        let prev = d.join("prev.txt");
        let again = d.join("again");
        assert_eq!(
            code(&bmk(&[
                "psbt",
                "--plan",
                &p,
                "--prev-txs",
                &s(&prev),
                "--signer",
                "bitcoin-core",
                "--out-dir",
                &s(&again)
            ])),
            0
        );
        assert_eq!(std::fs::read(out.join("tx-0.psbt")).unwrap(), std::fs::read(again.join("tx-0.psbt")).unwrap());
    }

    #[test]
    fn inverse_a_signer_answers_by_the_qr_code_it_reads_and_the_answer_is_read_back() {
        let (d, _, _, p, out) = planned("flow-inverse", "jade");
        assert!(std::fs::read_to_string(out.join("tx-0.ur.txt")).unwrap().starts_with("UR:CRYPTO-PSBT/"));
        let parts = bmk_transport::ur_encode(
            &signed(&out.join("tx-0.psbt"), WALLET).serialize(),
            bmk_transport::UrType::CryptoPsbt,
            80,
            2,
        )
        .unwrap();
        let answer = d.join("answer.ur.txt");
        std::fs::write(&answer, parts.join("\n")).unwrap();
        let o = bmk(&[
            "finalize",
            "--plan",
            &p,
            "--psbt",
            &s(&out.join("tx-0.psbt")),
            "--answer",
            &s(&answer),
            "--out",
            &s(&d.join("tx.hex")),
        ]);
        assert_eq!(code(&o), 0, "{}", stderr(&o));
        let (_, _, _, _, coldcard) = planned("flow-inverse-bbqr", "coldcard-q");
        assert!(std::fs::read_to_string(coldcard.join("tx-0.bbqr.txt")).unwrap().starts_with("B$ZP"));
    }

    /// A custodian's policy for the plan of `planned`: regtest, any hour, the destination of the
    /// tests, two approvers (keys 11 and 12), both needed for the policy and for a plan.
    fn custody_files(d: &std::path::Path, plan: &str, plan_approvers: &[u8]) -> (String, String, String) {
        use bmk_custody::approval::{Approval, Subject};
        let key = |i: u8| {
            bitcoin::secp256k1::Keypair::from_secret_key(
                &Secp256k1::new(),
                &bitcoin::secp256k1::SecretKey::from_slice(&[i; 32]).unwrap(),
            )
            .x_only_public_key()
            .0
            .serialize()
            .to_lower_hex_string()
        };
        let policy = json!({
            "format": "custody-policy/1",
            "network": "regtest",
            "limits": { "max_sats_per_tx": 1_000_000, "max_sats_per_batch": 1_000_000, "max_feerate_sat_vb": 10,
                        "max_fee_sats_per_tx": 10_000, "windows_utc": [] },
            "destinations": { "allowed_descriptors": [wpkh(DEST)] },
            "approvals": { "policy_quorum": 2, "plan_quorum": 2,
                           "approvers": [{ "name": "A", "key": key(11) }, { "name": "B", "key": key(12) }] },
        });
        let policy_bytes = serde_json::to_vec_pretty(&policy).unwrap();
        let policy_path = d.join("policy.json");
        std::fs::write(&policy_path, &policy_bytes).unwrap();
        let plan_digest = bmk_custody::engine::plan_digest(&read(plan)).unwrap();
        let sk = |i: u8| bitcoin::secp256k1::SecretKey::from_slice(&[i; 32]).unwrap();
        let mut lines = vec![
            Approval::sign(Subject::Policy(bmk_custody::sha256(&policy_bytes)), &sk(11)).to_line(),
            Approval::sign(Subject::Policy(bmk_custody::sha256(&policy_bytes)), &sk(12)).to_line(),
        ];
        lines.extend(plan_approvers.iter().map(|i| Approval::sign(Subject::Plan(plan_digest), &sk(*i)).to_line()));
        let approvals = d.join("approvals.jsonl");
        std::fs::write(&approvals, lines.join("\n") + "\n").unwrap();
        (s(&policy_path), s(&approvals), s(&d.join("audit.log")))
    }

    #[test]
    fn breaking_a_custodian_s_policy_stops_psbt_and_finalize_until_its_quorum_approves_and_logs_each_step() {
        let (d, _, _, p, _) = planned("flow-custody", "bitcoin-core");
        let prev = s(&d.join("prev.txt"));
        let (policy, approvals, log) = custody_files(&d, &p, &[11]);
        let gated = s(&d.join("gated"));
        let o = bmk(&[
            "psbt",
            "--plan",
            &p,
            "--prev-txs",
            &prev,
            "--signer",
            "bitcoin-core",
            "--out-dir",
            &gated,
            "--policy",
            &policy,
            "--approvals",
            &approvals,
            "--log",
            &log,
        ]);
        assert_eq!(code(&o), 7, "one plan approval of two: {}", stderr(&o));
        assert!(!d.join("gated").join("tx-0.psbt").exists(), "nothing written when refused");
        let o = bmk(&[
            "psbt",
            "--plan",
            &p,
            "--prev-txs",
            &prev,
            "--signer",
            "bitcoin-core",
            "--out-dir",
            &gated,
            "--approvals",
            &approvals,
        ]);
        assert_eq!(code(&o), 2, "--approvals goes with --policy: {}", stderr(&o));
        let (policy, approvals, log) = custody_files(&d, &p, &[11, 12]);
        let o = bmk(&[
            "psbt",
            "--plan",
            &p,
            "--prev-txs",
            &prev,
            "--signer",
            "bitcoin-core",
            "--out-dir",
            &gated,
            "--policy",
            &policy,
            "--approvals",
            &approvals,
            "--log",
            &log,
        ]);
        assert_eq!(code(&o), 0, "{}", stderr(&o));
        let answer = d.join("answer.psbt");
        std::fs::write(&answer, signed(&d.join("gated").join("tx-0.psbt"), WALLET).serialize()).unwrap();
        let o = bmk(&[
            "finalize",
            "--plan",
            &p,
            "--psbt",
            &s(&d.join("gated").join("tx-0.psbt")),
            "--answer",
            &s(&answer),
            "--out",
            &s(&d.join("tx.hex")),
            "--policy",
            &policy,
            "--approvals",
            &approvals,
            "--log",
            &log,
        ]);
        assert_eq!(code(&o), 0, "{}", stderr(&o));
        let text = std::fs::read_to_string(&log).unwrap();
        let kinds: Vec<String> = text
            .lines()
            .map(|l| serde_json::from_str::<Value>(l).unwrap()["event"]["kind"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(kinds, ["plan-checked", "plan-checked", "psbts-written", "plan-checked", "finalized"]);
        let policy_parsed = bmk_custody::policy::parse(&std::fs::read(&policy).unwrap()).unwrap();
        let report = bmk_custody::log::verify(&text, &policy_parsed.approvers);
        assert!(report.ok(), "{:?}", report.problems);
        // Without --policy, nothing of the custodian mode runs: the same PSBT as before.
        assert_eq!(
            std::fs::read(d.join("gated").join("tx-0.psbt")).unwrap(),
            std::fs::read(d.join("psbt").join("tx-0.psbt")).unwrap()
        );
    }

    #[test]
    fn derived_the_psbt_proves_each_amount_and_carries_the_derivations() {
        let (_, _, _, _, out) = planned("flow-derived", "bitcoin-core");
        let psbt = Psbt::deserialize(&std::fs::read(out.join("tx-0.psbt")).unwrap()).unwrap();
        for input in &psbt.inputs {
            assert_eq!(input.non_witness_utxo.as_ref().map(|t| t.compute_txid().to_string()), Some(txid()));
            assert!(input.witness_utxo.is_some());
            assert_eq!(input.bip32_derivation.len(), 1);
        }
        assert_eq!(
            psbt.outputs[0].bip32_derivation.len(),
            1,
            "the destination's derivation, for the signer to recognise it"
        );
        assert_eq!(
            bmk_transport::read_psbt(std::fs::read_to_string(out.join("tx-0.psbt.txt")).unwrap().as_bytes()).unwrap(),
            std::fs::read(out.join("tx-0.psbt")).unwrap()
        );
    }
}
