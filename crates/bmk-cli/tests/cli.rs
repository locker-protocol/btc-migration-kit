//! The `bmk` command line, five test classes: `passing`, `breaking` (every
//! refusal has its exit code and never repeats a secret), `neutral`, `inverse`,
//! `derived` (the written report agrees with the schema, its digest and the
//! examples).
//!
//! Temporary files go under Cargo's per-target temporary directory.

#[path = "../../bmk-scan/tests/schema_check/mod.rs"]
mod schema_check;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::str::FromStr;

use bitcoin::absolute::LockTime;
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{Secp256k1, SecretKey};
use bitcoin::transaction::Version;
use bitcoin::{
    Address, Amount, CompressedPublicKey, Network, OutPoint, PublicKey, ScriptBuf, Sequence, Transaction, TxIn, TxOut,
    Txid, Witness,
};
use serde_json::{json, Value};

const SCHEMA: &str = include_str!("../../../schema/exposure-report-1.schema.json");

fn bmk(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bmk")).args(args).output().expect("run bmk")
}

fn tmp(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("bmk-cli-tests");
    std::fs::create_dir_all(&dir).unwrap();
    dir.join(name)
}

fn examples_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples")
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).to_string()
}

fn code(o: &Output) -> i32 {
    o.status.code().expect("exit code")
}

// The example: six regtest outputs, one per rule a holder meets most often.
// Synthetic data, built here; `BMK_WRITE_EXAMPLES=1` rewrites the files.

fn key(n: u8) -> PublicKey {
    let mut secret = [0u8; 32];
    secret[31] = n;
    PublicKey::new(SecretKey::from_slice(&secret).unwrap().public_key(&Secp256k1::new()))
}

fn p2wpkh(n: u8) -> ScriptBuf {
    ScriptBuf::new_p2wpkh(&CompressedPublicKey(key(n).inner).wpubkey_hash())
}

fn one_of_one(n: u8) -> ScriptBuf {
    bitcoin::blockdata::script::Builder::new()
        .push_int(1)
        .push_key(&key(n))
        .push_int(1)
        .push_opcode(bitcoin::opcodes::all::OP_CHECKMULTISIG)
        .into_script()
}

fn p2mr_root() -> [u8; 32] {
    let leaf = bmk_core_leaf();
    *leaf.node_hashes().last().unwrap()
}

fn bmk_core_leaf() -> bmk_core::leaf::RevealedLeaf {
    let mut script = vec![0x20];
    script.extend(key(6).inner.x_only_public_key().0.serialize());
    script.push(0xac);
    bmk_core::leaf::RevealedLeaf::new(0xc0, script, vec![[0x6b; 32]]).unwrap()
}

/// (label, scriptPubKey, value, expected level)
fn example_outputs() -> Vec<(&'static str, ScriptBuf, u64, &'static str)> {
    let secp = Secp256k1::verification_only();
    let p2tr = Address::p2tr(&secp, key(4).inner.x_only_public_key().0, None, Network::Regtest).script_pubkey();
    let mut p2mr = vec![0x52, 0x20];
    p2mr.extend(p2mr_root());
    vec![
        ("p2wpkh, key published by a P2PKH spend", p2wpkh(1), 150_000, "EXPOSED_AT_REST"),
        ("p2wpkh, nothing found", p2wpkh(2), 250_000, "EXPOSED_ON_SPEND"),
        ("p2pkh, spent from twice", ScriptBuf::new_p2pkh(&key(3).pubkey_hash()), 350_000, "EXPOSED_AT_REST"),
        ("p2tr", p2tr, 450_000, "EXPOSED_AT_REST"),
        ("p2mr, before BIP 360 activation", ScriptBuf::from_bytes(p2mr), 550_000, "EXPOSED_ON_SPEND"),
        (
            "p2wsh, script revealed by a P2SH-P2WSH spend",
            ScriptBuf::new_p2wsh(&one_of_one(5).wscript_hash()),
            650_000,
            "EXPOSED_AT_REST",
        ),
    ]
}

fn spend(prevout_txid: u8, script_sig: ScriptBuf, witness: Vec<Vec<u8>>) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint { txid: Txid::from_byte_array([prevout_txid; 32]), vout: 0 },
            script_sig,
            sequence: Sequence::MAX,
            witness: Witness::from_slice(&witness),
        }],
        output: vec![TxOut { value: Amount::from_sat(1_000), script_pubkey: p2wpkh(9) }],
    }
}

fn example_files() -> (String, String) {
    let outputs = example_outputs();
    let addresses: Vec<String> = outputs
        .iter()
        .map(|(label, s, _, _)| format!("{}  # {label}", Address::from_script(s, Network::Regtest).unwrap()))
        .collect();
    let address_text = format!(
        "# Synthetic regtest example (README.md, section Example). Not chain data.\n{}\n",
        addresses.join("\n")
    );
    // Key 1 published by spending a P2PKH output of the same key.
    let p2pkh_spend = spend(
        0xa1,
        bitcoin::blockdata::script::Builder::new()
            .push_slice(<&bitcoin::script::PushBytes>::try_from(&[0x30u8; 71][..]).unwrap())
            .push_key(&key(1))
            .into_script(),
        vec![],
    );
    // The 1-of-1 witness script of key 5 revealed through P2SH-P2WSH.
    let wsh = ScriptBuf::new_p2wsh(&one_of_one(5).wscript_hash());
    let nested_spend = spend(
        0xa2,
        bitcoin::blockdata::script::Builder::new()
            .push_slice(<&bitcoin::script::PushBytes>::try_from(wsh.as_bytes()).unwrap())
            .into_script(),
        vec![vec![], vec![0x30; 71], one_of_one(5).to_bytes()],
    );
    let utxos: Vec<Value> = outputs
        .iter()
        .enumerate()
        .map(|(i, (_, s, v, _))| {
            json!({ "outpoint": format!("{}:{i}", "e0".repeat(32)), "script_pubkey": s.to_hex_string(), "value_sats": v, "height": 250 })
        })
        .collect();
    let facts = json!({
        "format": "chain-facts/1",
        "network": "regtest",
        "tip": { "height": 300, "hash": format!("{}{}", "00".repeat(30), "012c") },
        "history": "complete",
        "bip360_active": false,
        "source": "synthetic regtest example, not chain data",
        "utxos": utxos,
        "scripts": [
            { "script_pubkey": outputs[2].1.to_hex_string(), "tx_count": 4, "spend_count": 2, "first_spend": { "txid": "c3".repeat(32), "height": 120 } }
        ],
        "transactions": [
            { "txid": p2pkh_spend.compute_txid().to_string(), "height": 100, "hex": serialize_hex(&p2pkh_spend),
              "prevout_scripts": [ ScriptBuf::new_p2pkh(&key(1).pubkey_hash()).to_hex_string() ] },
            { "txid": nested_spend.compute_txid().to_string(), "height": 110, "hex": serialize_hex(&nested_spend),
              "prevout_scripts": [ ScriptBuf::new_p2sh(&wsh.script_hash()).to_hex_string() ] }
        ]
    });
    (format!("{}\n", serde_json::to_string_pretty(&facts).unwrap()), address_text)
}

#[test]
fn derived_examples_are_current_and_scan_as_documented() {
    let (facts, addresses) = example_files();
    let facts_path = examples_dir().join("regtest-facts.json");
    let addresses_path = examples_dir().join("regtest-addresses.txt");
    if std::env::var("BMK_WRITE_EXAMPLES").as_deref() == Ok("1") {
        std::fs::write(&facts_path, &facts).unwrap();
        std::fs::write(&addresses_path, &addresses).unwrap();
    }
    assert_eq!(std::fs::read_to_string(&facts_path).unwrap(), facts, "examples/regtest-facts.json is stale");
    assert_eq!(std::fs::read_to_string(&addresses_path).unwrap(), addresses, "examples/regtest-addresses.txt is stale");
    let out = tmp("example-report.json");
    let o = bmk(&[
        "scan",
        "--network",
        "regtest",
        "--facts",
        facts_path.to_str().unwrap(),
        "--addresses",
        addresses_path.to_str().unwrap(),
        "--out",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let report: Value = serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    for (label, script, value, level) in example_outputs() {
        let found = report["outputs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["script_pubkey"] == json!(script.to_hex_string()))
            .unwrap();
        assert_eq!(found["level"], json!(level), "{label}");
        assert_eq!(found["value_sats"], json!(value), "{label}");
    }
    let schema: Value = serde_json::from_str(SCHEMA).unwrap();
    let errors = schema_check::errors(&schema, &report);
    assert!(errors.is_empty(), "{errors:#?}");
    assert_eq!(report["digest"], json!(bmk_scan::canonical::report_digest(&report)));
}

/// The example facts and addresses, written for one test under names of its own: the tests run in parallel, and a
/// file another test rewrites while this one reads it is read empty or cut.
fn write_examples_to_tmp(test: &str) -> (PathBuf, PathBuf) {
    let (facts, addresses) = example_files();
    let f = tmp(&format!("{test}-facts.json"));
    let a = tmp(&format!("{test}-addresses.txt"));
    std::fs::write(&f, facts).unwrap();
    std::fs::write(&a, addresses).unwrap();
    (f, a)
}

#[test]
fn passing_scan_writes_the_report_and_a_summary() {
    let (f, a) = write_examples_to_tmp("passing_scan_writes_the_report_and_a_summary");
    let out = tmp("passing-report.json");
    let o = bmk(&[
        "scan",
        "--network",
        "regtest",
        "--facts",
        f.to_str().unwrap(),
        "--addresses",
        a.to_str().unwrap(),
        "--out",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert!(o.stdout.is_empty());
    let err = stderr(&o);
    assert!(err.contains("EXPOSED_AT_REST") && err.contains("no exposure found on chain up to the tip"));
    assert!(err.contains("anyone can spend"));
    let report: Value = serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    assert_eq!(report["summary"]["total"]["outputs"], json!(6));
    let v = bmk(&["vectors"]);
    assert_eq!(code(&v), 0, "{}", stderr(&v));
    assert!(stderr(&v).contains("11 script vectors and 4 Appendix A rows run, 0 failures"), "{}", stderr(&v));
    // A reference vector file of the same schema, written here, runs too.
    let reference = tmp("synthetic-vectors.json");
    std::fs::write(&reference, synthetic_vectors("EXPOSED_ON_SPEND").to_string()).unwrap();
    let v = bmk(&["vectors", "--reference", reference.to_str().unwrap()]);
    assert_eq!(code(&v), 0, "{}", stderr(&v));
    assert!(stderr(&v).contains("reference vectors: 1 run"), "{}", stderr(&v));
}

/// A reference vector file in the schema of `test_vectors.json`, with one
/// script vector (a P2PKH output, complete history, nothing published).
fn synthetic_vectors(expected: &str) -> Value {
    json!({
        "schema_version": 1,
        "script_vectors": [{
            "id": "synthetic-1",
            "script_pubkey": "76a91489abcdefabbaabbaabbaabbaabbaabbaabbaabba88ac",
            "expected": expected,
            "evidence": { "complete": true, "bip360_active": false, "own_spend_count": null,
                          "published_keys": [], "revealed_scripts": [], "revealed_leaves": [] }
        }],
        "history_vectors": [],
        "classification_vectors": [],
        "extraction_vectors": [],
        "appendix_a_actions": { "EXPOSED_AT_REST": "MIGRATE", "EXPOSED_ON_SPEND": "SWEEP_WHEN_SPENDING",
                                "NOT_EXPOSED": "NONE", "UNDETERMINED": "MIGRATE" }
    })
}

#[test]
fn breaking_every_refusal_has_its_exit_code_and_repeats_no_secret() {
    let (f, a) = write_examples_to_tmp("breaking_every_refusal_has_its_exit_code_and_repeats_no_secret");
    let (f, a) = (f.to_str().unwrap().to_string(), a.to_str().unwrap().to_string());
    // Usage: no input, bad network, zero or oversize gap limit, unknown option.
    assert_eq!(code(&bmk(&["scan", "--network", "regtest", "--facts", &f])), 2);
    assert_eq!(code(&bmk(&["scan", "--network", "mainnet", "--facts", &f, "--addresses", &a])), 2);
    for gap in ["0", "100001", "4294967295"] {
        let o = bmk(&["scan", "--network", "regtest", "--facts", &f, "--addresses", &a, "--gap-limit", gap]);
        assert_eq!(code(&o), 2, "{gap}");
        assert!(stderr(&o).contains("--gap-limit must be from 1 to 100000"), "{}", stderr(&o));
    }
    let o = bmk(&["scan", "--frobnicate"]);
    assert_eq!(code(&o), 2);
    assert!(stderr(&o).contains("--frobnicate"), "a harmless argument is still shown: {}", stderr(&o));
    // Input: a private key is refused and not repeated.
    let xprv = "tprv8ZgxMBicQKsPd7Uf69XL1XwhmjHopUGep8GuEiJDZmbQz6o58LninorQAfcKZWARbtRtfnLcJ5MQ2AtHcQJCCRUcMRvmDUjyEmNUWwx8UbK";
    let o = bmk(&["scan", "--network", "regtest", "--facts", &f, "--descriptor", &format!("wpkh({xprv}/0/*)")]);
    assert_eq!(code(&o), 3);
    assert!(!stderr(&o).contains(&xprv[10..40]));
    let wif_file = tmp("wif.txt");
    std::fs::write(&wif_file, "cVt4o7BGAig1UXywgGSmARhxMdzP5qvQsxKkSsc1XEkw3tDTQFpy\n").unwrap();
    let o = bmk(&["scan", "--network", "regtest", "--facts", &f, "--addresses", wif_file.to_str().unwrap()]);
    assert_eq!(code(&o), 3);
    assert!(!stderr(&o).contains("cVt4o7BGAig1UXyw"));
    // Facts: missing, malformed, or for another network.
    assert_eq!(
        code(&bmk(&["scan", "--network", "regtest", "--facts", "/nonexistent/facts.json", "--addresses", &a])),
        4
    );
    let broken = tmp("broken-facts.json");
    std::fs::write(&broken, "{\"format\": \"chain-facts/1\"}").unwrap();
    assert_eq!(
        code(&bmk(&["scan", "--network", "regtest", "--facts", broken.to_str().unwrap(), "--addresses", &a])),
        4
    );
    let other = tmp("signet-facts.json");
    std::fs::write(&other, std::fs::read_to_string(&f).unwrap().replace("\"regtest\"", "\"signet\"")).unwrap();
    assert_eq!(code(&bmk(&["scan", "--network", "regtest", "--facts", other.to_str().unwrap(), "--addresses", &a])), 4);
    // Output: the report cannot be written.
    let o = bmk(&[
        "scan",
        "--network",
        "regtest",
        "--facts",
        &f,
        "--addresses",
        &a,
        "--out",
        "/nonexistent/dir/report.json",
    ]);
    assert_eq!(code(&o), 5);
    // Vectors: a reference file whose expectation is wrong fails.
    let altered = tmp("altered-vectors.json");
    std::fs::write(&altered, synthetic_vectors("EXPOSED_AT_REST").to_string()).unwrap();
    let o = bmk(&["vectors", "--reference", altered.to_str().unwrap()]);
    assert_eq!(code(&o), 6, "{}", stderr(&o));
    assert!(stderr(&o).contains("FAIL synthetic-1"), "{}", stderr(&o));
}

#[test]
fn breaking_a_recovery_phrase_given_anywhere_is_refused_and_never_repeated() {
    let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let (f, a) = write_examples_to_tmp("breaking_a_recovery_phrase_given_anywhere_is_refused_and_never_repeated");
    let (f, a) = (f.to_str().unwrap().to_string(), a.to_str().unwrap().to_string());
    let seed = tmp("seed.txt");
    std::fs::write(&seed, format!("{phrase}\n")).unwrap();
    let seed = seed.to_str().unwrap().to_string();
    let wrapped_file = tmp("seed-in-wsh.txt");
    std::fs::write(&wrapped_file, format!("# descriptors\nwsh({phrase})\n")).unwrap();
    let wrapped_file = wrapped_file.to_str().unwrap().to_string();
    let (seed, a) = (seed.as_str(), a.as_str());
    let base = ["scan", "--network", "regtest", "--facts", f.as_str()];
    let wrapped = format!("wsh({phrase})");
    let nested = format!("sh({phrase})");
    let cases: Vec<(Vec<&str>, i32)> = vec![
        (vec!["--descriptor", phrase], 3),
        (vec!["--descriptor", wrapped.as_str()], 3),
        (vec!["--descriptor", nested.as_str()], 3),
        (vec!["--descriptor-file", seed], 3),
        (vec!["--descriptor-file", wrapped_file.as_str()], 3),
        (vec!["--xpub", phrase], 3),
        (vec!["--addresses", a, "--disclosed-xpub", phrase], 3),
        (vec!["--addresses", seed], 3),
        (vec!["--addresses", a, "--signed-message", seed], 3),
        (vec!["--addresses", a, "--gap-limit", phrase], 2),
    ];
    let mut runs: Vec<(Vec<String>, i32)> = cases
        .into_iter()
        .map(|(extra, expected)| (base.iter().chain(extra.iter()).map(|s| s.to_string()).collect(), expected))
        .collect();
    // Typed without quotes: twelve separate arguments.
    let mut unquoted: Vec<String> = base.iter().map(|s| s.to_string()).collect();
    unquoted.push("--descriptor".to_string());
    unquoted.extend(phrase.split(' ').map(str::to_string));
    runs.push((unquoted, 2));
    // Given as the path of the facts file.
    runs.push((["scan", "--network", "regtest", "--addresses", a, "--facts", phrase].map(str::to_string).to_vec(), 4));
    for (args, expected) in runs {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let o = bmk(&args);
        let all = format!("{}{}", String::from_utf8_lossy(&o.stdout), stderr(&o));
        assert_eq!(code(&o), expected, "{args:?}: {all}");
        assert!(!all.contains("abandon") && !all.contains("about"), "{args:?}: {all}");
    }
    // A private key given where an argument cannot be read is not repeated either.
    let xprv = "xprv9xgqHN7yz9MwCkxsBPN5qetuNdQSUttZNKw1dcYTV4mkaAFiBVGQziHs3NRSWMkCzvgjEe3n9xV8oYywvM8at9yRqyaZVz6TYYhX98VjsUk";
    let o = bmk(&["scan", xprv]);
    assert_eq!(code(&o), 2);
    assert!(!stderr(&o).contains(&xprv[4..30]), "{}", stderr(&o));
}

#[test]
fn neutral_file_and_standard_output_reports_are_identical() {
    let (f, a) = write_examples_to_tmp("neutral_file_and_standard_output_reports_are_identical");
    let out = tmp("neutral-report.json");
    let args = ["scan", "--network", "regtest", "--facts", f.to_str().unwrap(), "--addresses", a.to_str().unwrap()];
    let to_stdout = bmk(&args);
    assert_eq!(code(&to_stdout), 0);
    let mut with_out = args.to_vec();
    with_out.extend(["--out", out.to_str().unwrap()]);
    assert_eq!(code(&bmk(&with_out)), 0);
    assert_eq!(std::fs::read(&out).unwrap(), to_stdout.stdout);
    let mut dash = args.to_vec();
    dash.extend(["--out", "-"]);
    assert_eq!(bmk(&dash).stdout, to_stdout.stdout);
}

#[test]
fn inverse_help_and_version_print_no_report() {
    for args in [&["--help"][..], &["--version"][..], &["scan", "--help"][..]] {
        let o = bmk(args);
        assert_eq!(code(&o), 0);
        let text = String::from_utf8_lossy(&o.stdout);
        assert!(!text.contains("\"format\""));
    }
    assert!(String::from_utf8_lossy(&bmk(&["--help"]).stdout).contains("Exit codes"));
}

#[test]
fn derived_outputs_of_the_tool_carry_no_word_of_assurance() {
    let (f, a) = write_examples_to_tmp("derived_outputs_of_the_tool_carry_no_word_of_assurance");
    let o = bmk(&["scan", "--network", "regtest", "--facts", f.to_str().unwrap(), "--addresses", a.to_str().unwrap()]);
    assert_eq!(code(&o), 0);
    let report: Value = serde_json::from_slice(&o.stdout).unwrap();
    let mut texts = vec![stderr(&o), String::from_utf8_lossy(&bmk(&["--help"]).stdout).to_string()];
    texts.push(report["notice"].as_str().unwrap().to_string());
    texts.extend(report["warnings"].as_array().unwrap().iter().map(|w| w.as_str().unwrap().to_string()));
    for t in texts {
        let lower = t.to_lowercase();
        assert!(!lower.contains("protected") && !lower.contains("safe"), "{t}");
    }
}

#[test]
fn derived_bmk_vectors_runs_the_145_embedded_reference_vectors() {
    let v = bmk(&["vectors"]);
    assert_eq!(v.status.code(), Some(0), "{}", stderr(&v));
    assert!(stderr(&v).contains("reference vectors, embedded (commit 148e9618): 145 run"), "{}", stderr(&v));
    assert!(stderr(&v).contains("60 classification targets, 4 Appendix A rows, 0 failures"), "{}", stderr(&v));
}

#[test]
fn passing_report_pdf_writes_the_pdf_of_a_report_and_cassant_refuses_an_edited_one() {
    let report = tmp("pdf-report.json");
    let facts = examples_dir().join("regtest-facts.json");
    let addresses = examples_dir().join("regtest-addresses.txt");
    let o = bmk(&[
        "scan",
        "--network",
        "regtest",
        "--facts",
        facts.to_str().unwrap(),
        "--addresses",
        addresses.to_str().unwrap(),
        "--out",
        report.to_str().unwrap(),
    ]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let pdf = tmp("report.pdf");
    let o = bmk(&["report-pdf", "--report", report.to_str().unwrap(), "--out", pdf.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert!(std::fs::read(&pdf).unwrap().starts_with(b"%PDF-1.4\n"));
    let mut v: Value = serde_json::from_str(&std::fs::read_to_string(&report).unwrap()).unwrap();
    v["outputs"][0]["value_sats"] = serde_json::json!(1);
    let edited = tmp("pdf-report-edited.json");
    std::fs::write(&edited, v.to_string()).unwrap();
    let o = bmk(&["report-pdf", "--report", edited.to_str().unwrap(), "--out", tmp("edited.pdf").to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(3), "{}", stderr(&o));
    assert!(stderr(&o).contains("digest"), "{}", stderr(&o));
}

/// Account keys of three masters (the "abandon ... about" phrase and two more), at `path`.
fn coldcard_keys(path: &str) -> Vec<(String, bitcoin::bip32::Xpub)> {
    use bitcoin::bip32::{DerivationPath, Xpriv, Xpub};
    use bitcoin::hex::FromHex;
    let abandon = Vec::<u8>::from_hex("5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4").unwrap();
    let secp = Secp256k1::new();
    [abandon, vec![0x11; 32], vec![0x22; 32]]
        .iter()
        .map(|seed| {
            let m = Xpriv::new_master(Network::Bitcoin, seed).unwrap();
            let fp = Xpub::from_priv(&secp, &m).fingerprint().to_string().to_uppercase();
            let x = Xpub::from_priv(&secp, &m.derive_priv(&secp, &DerivationPath::from_str(path).unwrap()).unwrap());
            (fp, x)
        })
        .collect()
}

/// The Coldcard generic export of the "abandon" device (bip84 and bip48_2 sections, as the
/// firmware writes them), a 2-of-3 P2WSH setup file whose first key is `device_key`, and the first
/// receive addresses of the bip84 account and of the wallet (the latter built by hand: sorted keys
/// in a CHECKMULTISIG script, P2WSH).
fn coldcard_files(device_key: &bitcoin::bip32::Xpub) -> (Value, String, String, String) {
    use bitcoin::bip32::DerivationPath;
    let secp = Secp256k1::new();
    let acct84 = &coldcard_keys("m/84h/0h/0h")[0].1;
    let ms = coldcard_keys("m/48h/0h/0h/2h");
    let first = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu";
    let export = json!({
        "chain": "BTC", "xfp": "73C5DA0A", "account": 0,
        "bip84": {"name": "p2wpkh", "deriv": "m/84h/0h/0h", "xfp": acct84.fingerprint().to_string().to_uppercase(),
                  "xpub": acct84.to_string(), "first": first},
        "bip48_2": {"name": "p2wsh", "deriv": "m/48h/0h/0h/2h", "xfp": ms[0].1.fingerprint().to_string().to_uppercase(),
                    "xpub": ms[0].1.to_string(),
                    "desc": format!("wsh(sortedmulti(M,[73c5da0a/48h/0h/0h/2h]{}/0/*,...))", ms[0].1)},
    });
    let mut setup = String::from("# Coldcard Multisig setup file (created on 73C5DA0A)\n#\nName: Vault\nPolicy: 2 of 3\nFormat: P2WSH\n\nDerivation: m/48'/0'/0'/2'\n\n");
    let keys: Vec<(String, bitcoin::bip32::Xpub)> =
        ms.iter().enumerate().map(|(i, (fp, x))| (fp.clone(), if i == 0 { *device_key } else { *x })).collect();
    for (fp, x) in &keys {
        setup.push_str(&format!("{fp}: {x}\n"));
    }
    let mut pks: Vec<PublicKey> = keys
        .iter()
        .map(|(_, x)| {
            PublicKey::new(x.derive_pub(&secp, &DerivationPath::from_str("m/0/0").unwrap()).unwrap().public_key)
        })
        .collect();
    pks.sort_by_key(|k| k.to_bytes());
    let mut b = bitcoin::script::Builder::new().push_int(2);
    for k in &pks {
        b = b.push_key(k);
    }
    let script = b.push_int(3).push_opcode(bitcoin::opcodes::all::OP_CHECKMULTISIG).into_script();
    (export, setup, first.to_string(), Address::p2wsh(&script, Network::Bitcoin).to_string())
}

fn scan_coldcard(name: &str, export: &Value, setup: Option<&str>, addresses: &[&str]) -> Output {
    let utxos: Vec<Value> = addresses
        .iter()
        .enumerate()
        .map(|(i, a)| {
            let spk = Address::from_str(a).unwrap().assume_checked().script_pubkey();
            json!({"outpoint": format!("{}:0", format!("{:02x}", i + 1).repeat(32)), "script_pubkey": spk.to_hex_string(),
                   "value_sats": 50000, "height": 899000})
        })
        .collect();
    let facts = json!({
        "format": "chain-facts/1", "network": "bitcoin",
        "tip": {"height": 900000, "hash": "00".repeat(32)}, "history": "partial", "bip360_active": false, "utxos": utxos,
    });
    let export_path = tmp(&format!("{name}-export.json"));
    let facts_path = tmp(&format!("{name}-facts.json"));
    std::fs::write(&export_path, export.to_string()).unwrap();
    std::fs::write(&facts_path, facts.to_string()).unwrap();
    let mut args = vec![
        "scan".to_string(),
        "--network".into(),
        "bitcoin".into(),
        "--facts".into(),
        facts_path.to_str().unwrap().into(),
        "--descriptor-file".into(),
        export_path.to_str().unwrap().into(),
    ];
    if let Some(text) = setup {
        let setup_path = tmp(&format!("{name}-setup.txt"));
        std::fs::write(&setup_path, text).unwrap();
        args.extend(["--descriptor-file".to_string(), setup_path.to_str().unwrap().to_string()]);
    }
    bmk(&args.iter().map(String::as_str).collect::<Vec<_>>())
}

#[test]
fn passing_a_coldcard_export_and_its_multisig_setup_file_are_scanned_together() {
    let device = coldcard_keys("m/48h/0h/0h/2h")[0].1;
    let (export, setup, first, wallet_first) = coldcard_files(&device);
    let o = scan_coldcard("cc-both", &export, Some(&setup), &[&first, &wallet_first]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let report: Value = serde_json::from_slice(&o.stdout).expect("report");
    let addresses: Vec<&str> =
        report["outputs"].as_array().unwrap().iter().map(|o| o["address"].as_str().unwrap()).collect();
    assert!(addresses.contains(&first.as_str()) && addresses.contains(&wallet_first.as_str()), "{addresses:?}");
    let warnings = report["warnings"].as_array().expect("warnings");
    assert!(!warnings.iter().any(|w| w.as_str().is_some_and(|w| w.contains("bip48_2"))), "{warnings:?}");
}

#[test]
fn inverse_without_its_setup_file_the_export_s_multisig_section_is_named_in_a_warning() {
    let device = coldcard_keys("m/48h/0h/0h/2h")[0].1;
    let (export, _, first, wallet_first) = coldcard_files(&device);
    let o = scan_coldcard("cc-alone", &export, None, &[&first, &wallet_first]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let report: Value = serde_json::from_slice(&o.stdout).expect("report");
    assert_eq!(report["outputs"].as_array().expect("outputs").len(), 1, "the wallet's output is not the export's");
    assert_eq!(report["outputs"][0]["address"], first.as_str());
    assert_eq!(report["inputs"][0]["key_fingerprints"], json!(["73c5da0a"]));
    let warnings = report["warnings"].as_array().expect("warnings");
    assert!(
        warnings.iter().any(|w| w
            .as_str()
            .is_some_and(|w| w.contains("bip48_2") && w.contains("not scanned") && w.contains("multisig setup file"))),
        "{warnings:?}"
    );
}

#[test]
fn breaking_a_setup_file_that_gives_the_device_another_key_is_refused_with_exit_3() {
    let stranger = coldcard_keys("m/48h/0h/1h/2h")[1].1;
    let (export, setup, first, _) = coldcard_files(&stranger);
    let o = scan_coldcard("cc-contradiction", &export, Some(&setup), &[&first]);
    assert_eq!(code(&o), 3, "{}", stderr(&o));
    assert!(stderr(&o).contains("contradict"), "{}", stderr(&o));
    assert!(!stderr(&o).contains("xpub6"), "no key is repeated");
}
