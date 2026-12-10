//! `bmk-facts tables`, end to end through the command (lot M1b), five test classes: the records of
//! a chain-wide index joined to facts read at the same height, and what the scan makes of them.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::str::FromStr;

use bitcoin::hashes::{sha256, Hash};
use bitcoin::hex::DisplayHex;
use bitcoin::{Address, Network, ScriptBuf};
use bmk_core::facts_json::parse_facts;
use bmk_core::hashes::hash160;
use bmk_inputs::descriptors::parse_descriptor;
use serde_json::{json, Value};

const HEIGHT: u32 = 975019;

fn dir(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("facts-cli").join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("dir");
    d
}

/// Tables in the format of btc-exposure-index, built at `HEIGHT`, holding `key_hashes`.
fn write_tables(d: &Path, key_hashes: &[[u8; 20]]) -> PathBuf {
    let t = d.join("btc-exposure-index-975019");
    std::fs::create_dir_all(&t).expect("tables dir");
    let mut recs: Vec<Vec<u8>> = key_hashes.iter().map(|h| h.to_vec()).collect();
    recs.sort();
    recs.dedup();
    std::fs::write(t.join("pubkey_hash_index.bin"), recs.concat()).expect("write");
    std::fs::write(t.join("script_hash_index_20.bin"), b"").expect("write");
    std::fs::write(t.join("script_hash_index_32.bin"), b"").expect("write");
    std::fs::write(t.join("last_indexed_height"), format!("{HEIGHT}\n")).expect("write");
    let mut sums = String::new();
    for f in ["pubkey_hash_index.bin", "script_hash_index_20.bin", "script_hash_index_32.bin", "last_indexed_height"] {
        let h = sha256::Hash::hash(&std::fs::read(t.join(f)).expect("read"));
        sums.push_str(&format!("{}  {f}\n", h.to_byte_array().to_lower_hex_string()));
    }
    std::fs::write(t.join("SHA256SUMS"), sums).expect("sums");
    t
}

fn p2wpkh(i: u8) -> ([u8; 20], ScriptBuf) {
    let mut k = [i; 33];
    k[0] = 0x02;
    let h = hash160(&k);
    (h, ScriptBuf::from_bytes([vec![0x00, 0x14], h.to_vec()].concat()))
}

/// Facts at `height` with one unspent output on each script.
fn write_facts(d: &Path, height: u32, scripts: &[&ScriptBuf]) -> PathBuf {
    let utxos: Vec<Value> = scripts
        .iter()
        .enumerate()
        .map(|(i, s)| {
            json!({"outpoint": format!("{}:0", format!("{:02x}", i + 1).repeat(32)), "script_pubkey": s.to_hex_string(),
                   "value_sats": 10_000, "height": 100})
        })
        .collect();
    let facts = json!({
        "format": "chain-facts/1", "network": "regtest",
        "tip": {"height": height, "hash": "00".repeat(32)}, "history": "partial", "bip360_active": false,
        "utxos": utxos,
    });
    let p = d.join(format!("facts-{height}.json"));
    std::fs::write(&p, facts.to_string()).expect("facts");
    p
}

fn tables_cmd(tables: &Path, facts: &Path, out: &Path) -> (i32, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_bmk-facts"))
        .arg("tables")
        .arg("--tables")
        .arg(tables)
        .arg("--facts")
        .arg(facts)
        .arg("--out")
        .arg(out)
        .output()
        .expect("run bmk-facts");
    (o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stderr).into_owned())
}

fn read(p: &Path) -> Value {
    serde_json::from_str(&std::fs::read_to_string(p).expect("read")).expect("json")
}

#[test]
fn passant_a_record_of_the_index_reaches_the_facts_and_the_scan_finds_the_output_exposed() {
    let d = dir("passant");
    let (h, script) = p2wpkh(1);
    let tables = write_tables(&d, &[h]);
    let facts = write_facts(&d, HEIGHT, &[&script]);
    let out = d.join("out.json");
    let (code, err) = tables_cmd(&tables, &facts, &out);
    assert_eq!(code, 0, "{err}");
    let v = read(&out);
    assert_eq!(
        v["indexed_commitments"],
        json!([{"lookup": "key_hash", "hash": h.to_lower_hex_string(), "table": "pubkey_hash_index.bin", "index_height": HEIGHT}])
    );
    assert_eq!(v["provenance"]["mode"], "tables");
    assert_eq!(v["provenance"]["scripts_asked"], 0);

    let text = std::fs::read_to_string(&out).expect("read");
    let parsed = parse_facts(&text).expect("the kit's parser reads what bmk-facts wrote");
    let address = Address::from_script(&script, Network::Regtest).expect("address");
    let desc = parse_descriptor(&format!("addr({address})"), Network::Regtest, "a").expect("descriptor");
    let info = bmk_scan::FactsInfo { meta: parsed.meta.clone(), sha256: "00".repeat(32) };
    let report = bmk_scan::scan(
        &[bmk_scan::ScanInput::Descriptor { parsed: desc }],
        &bmk_scan::Declarations::default(),
        &parsed.index,
        &info,
        &bmk_scan::ScanOptions::new(Network::Regtest, 20),
    )
    .expect("scan")
    .to_value();
    assert_eq!(report["outputs"][0]["level"], "EXPOSED_AT_REST");
    assert_eq!(report["outputs"][0]["evidence"][0]["table"], "pubkey_hash_index.bin");
}

#[test]
fn cassant_facts_of_another_height_or_tampered_tables_are_refused_and_nothing_is_written() {
    let d = dir("cassant");
    let (h, script) = p2wpkh(1);
    let tables = write_tables(&d, &[h]);
    let other = write_facts(&d, HEIGHT - 1, &[&script]);
    let out = d.join("out.json");
    let (code, err) = tables_cmd(&tables, &other, &out);
    assert_eq!(code, 4, "{err}");
    assert!(err.contains("cannot be joined"), "{err}");
    assert!(!out.exists());

    let facts = write_facts(&d, HEIGHT, &[&script]);
    let mut bytes = std::fs::read(tables.join("pubkey_hash_index.bin")).expect("read");
    bytes[19] ^= 1;
    std::fs::write(tables.join("pubkey_hash_index.bin"), bytes).expect("write");
    let (code, err) = tables_cmd(&tables, &facts, &out);
    assert_eq!(code, 4, "{err}");
    assert!(err.contains("refused"), "{err}");
    assert!(!out.exists());
}

#[test]
fn neutre_joining_the_same_tables_twice_lists_each_record_once() {
    let d = dir("neutre");
    let (h, script) = p2wpkh(1);
    let tables = write_tables(&d, &[h]);
    let facts = write_facts(&d, HEIGHT, &[&script]);
    let once = d.join("once.json");
    let twice = d.join("twice.json");
    assert_eq!(tables_cmd(&tables, &facts, &once).0, 0);
    let (code, err) = tables_cmd(&tables, &once, &twice);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("0 new record"), "{err}");
    assert_eq!(read(&once), read(&twice));
    parse_facts(&std::fs::read_to_string(&twice).expect("read")).expect("still accepted by the parser");
}

#[test]
fn inverse_an_output_the_tables_do_not_hold_gets_no_record_and_stays_undetermined() {
    let d = dir("inverse");
    let (h, _) = p2wpkh(1);
    let (_, other) = p2wpkh(2);
    let tables = write_tables(&d, &[h]);
    let facts = write_facts(&d, HEIGHT, &[&other]);
    let out = d.join("out.json");
    assert_eq!(tables_cmd(&tables, &facts, &out).0, 0);
    let v = read(&out);
    assert_eq!(v["indexed_commitments"], json!([]));
    // An absence from the tables is no evidence: the history stays partial.
    assert_eq!(v["history"], "partial");
    let parsed = parse_facts(&std::fs::read_to_string(&out).expect("read")).expect("facts");
    let address = Address::from_script(&other, Network::Regtest).expect("address");
    let desc = parse_descriptor(&format!("addr({address})"), Network::Regtest, "a").expect("descriptor");
    let info = bmk_scan::FactsInfo { meta: parsed.meta.clone(), sha256: "00".repeat(32) };
    let report = bmk_scan::scan(
        &[bmk_scan::ScanInput::Descriptor { parsed: desc }],
        &bmk_scan::Declarations::default(),
        &parsed.index,
        &info,
        &bmk_scan::ScanOptions::new(Network::Regtest, 20),
    )
    .expect("scan")
    .to_value();
    assert_eq!(report["outputs"][0]["level"], "UNDETERMINED");
}

#[test]
fn derive_the_record_written_is_the_witness_program_of_bip_173_for_the_generator_key() {
    // BIP 173's example: the compressed generator point G pays to bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4,
    // whose witness program is 751e76e8199196d454941c45d1b3a323f1433bd6.
    let g = bitcoin::hex::FromHex::from_hex("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
    let g: Vec<u8> = g.expect("hex");
    let h = hash160(&g);
    assert_eq!(h.to_lower_hex_string(), "751e76e8199196d454941c45d1b3a323f1433bd6");
    let script = Address::from_str("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")
        .expect("address")
        .assume_checked()
        .script_pubkey();
    let d = dir("derive");
    let tables = write_tables(&d, &[h]);
    let facts = write_facts(&d, HEIGHT, &[&script]);
    let out = d.join("out.json");
    assert_eq!(tables_cmd(&tables, &facts, &out).0, 0);
    let v = read(&out);
    assert_eq!(v["indexed_commitments"][0]["hash"], "751e76e8199196d454941c45d1b3a323f1433bd6");
}
