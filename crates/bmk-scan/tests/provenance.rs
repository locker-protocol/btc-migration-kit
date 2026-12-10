//! Provenance of the facts and records of a chain-wide index in the report (lot M1b), five classes.
mod schema_check;

use bitcoin::hex::DisplayHex;
use bitcoin::Network;
use bmk_core::facts_json::parse_facts;
use bmk_core::hashes::hash160;
use bmk_inputs::addresses::parse_address_list;
use bmk_scan::report::{EvidenceReport, Report};
use bmk_scan::{scan, Declarations, FactsInfo, ScanInput, ScanOptions};
use serde_json::{json, Value};

const SCHEMA: &str = include_str!("../../../schema/exposure-report-1.schema.json");
// The compressed key of the generator: a valid point.
const G: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

fn key() -> Vec<u8> {
    <Vec<u8> as bitcoin::hex::FromHex>::from_hex(G).expect("hex")
}

fn address() -> bitcoin::Address {
    let pk = bitcoin::CompressedPublicKey::from_slice(&key()).expect("key");
    bitcoin::Address::p2wpkh(&pk, Network::Regtest)
}

fn facts(provenance: Option<Value>, indexed: bool) -> Value {
    let spk = address().script_pubkey();
    let mut v = json!({
        "format": "chain-facts/1", "network": "regtest",
        "tip": {"height": 100, "hash": "00".repeat(32)}, "history": "partial", "bip360_active": false,
        "utxos": [{"outpoint": format!("{}:0", "11".repeat(32)), "script_pubkey": spk.to_hex_string(), "value_sats": 5000, "height": 50}],
    });
    if let Some(p) = provenance {
        v["provenance"] = p;
    }
    if indexed {
        v["indexed_commitments"] = json!([{"lookup": "key_hash", "hash": hash160(&key()).to_lower_hex_string(), "table": "pubkey_hash_index.bin", "index_height": 100}]);
    }
    v
}

fn provenance(remote: bool) -> Value {
    json!({
        "mode": "light", "server_kind": "electrum", "server": if remote { "203.0.113.7:50001" } else { "127.0.0.1:50001" },
        "software": "electrs/0.12.0", "remote": remote, "scripts_asked": 40, "neighbour_scripts_asked": 12,
        "merkle_proofs_checked": 3, "unconfirmed_ignored": 0
    })
}

fn report_of(v: &Value) -> Report {
    let parsed = parse_facts(&v.to_string()).expect("facts");
    let info = FactsInfo { meta: parsed.meta.clone(), sha256: "00".repeat(32) };
    let entries = parse_address_list(&address().to_string(), Network::Regtest, "address list 1").expect("addresses");
    scan(
        &[ScanInput::Addresses { entries, file_sha256: "00".repeat(32) }],
        &Declarations::default(),
        &parsed.index,
        &info,
        &ScanOptions::new(Network::Regtest, 20),
    )
    .expect("scan")
}

fn schema_errors(r: &Report) -> Vec<String> {
    let schema: Value = serde_json::from_str(SCHEMA).expect("schema");
    schema_check::errors(&schema, &r.to_value())
}

#[test]
fn passant_facts_from_a_remote_server_bring_a_warning_naming_it() {
    let r = report_of(&facts(Some(provenance(true)), false));
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("another machine") && w.contains("203.0.113.7:50001") && w.contains("40 script")),
        "{:?}",
        r.warnings
    );
    assert_eq!(r.facts.provenance.as_ref().map(|p| p.remote), Some(true));
}

#[test]
fn inverse_facts_from_the_user_s_own_server_bring_no_such_warning() {
    let r = report_of(&facts(Some(provenance(false)), false));
    assert!(!r.warnings.iter().any(|w| w.contains("another machine")), "{:?}", r.warnings);
}

#[test]
fn neutre_the_provenance_changes_no_level_and_no_output() {
    let a = report_of(&facts(None, true));
    let b = report_of(&facts(Some(provenance(false)), true));
    assert_eq!(serde_json::to_value(&a.outputs).expect("a"), serde_json::to_value(&b.outputs).expect("b"));
    assert!(a.facts.provenance.is_none());
}

#[test]
fn derive_a_report_with_a_provenance_and_an_index_record_meets_the_schema() {
    let r = report_of(&facts(Some(provenance(true)), true));
    let ev = &r.outputs[0].evidence;
    assert!(ev.iter().any(|e| matches!(e, EvidenceReport::DerivedIndexRecord { table, index_height: 100, .. } if table == "pubkey_hash_index.bin")), "{ev:?}");
    assert_eq!(r.outputs[0].level, bmk_core::Level::ExposedAtRest);
    let errors = schema_errors(&r);
    assert!(errors.is_empty(), "{errors:?}");
}

#[test]
fn cassant_the_schema_refuses_a_report_whose_provenance_names_an_unknown_mode() {
    let r = report_of(&facts(Some(provenance(false)), false));
    let mut v = r.to_value();
    v["facts"]["provenance"]["mode"] = json!("rumour");
    let schema: Value = serde_json::from_str(SCHEMA).expect("schema");
    assert!(!schema_check::errors(&schema, &v).is_empty());
    v["facts"]["provenance"]["mode"] = json!("light");
    v["facts"]["provenance"]["server"] = json!("x".repeat(257));
    assert!(!schema_check::errors(&schema, &v).is_empty());
}
