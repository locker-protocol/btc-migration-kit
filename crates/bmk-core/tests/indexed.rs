//! Records of a chain-wide index (`indexed_commitments`) and the `provenance` member of a facts
//! document (lot M1b), five test classes.
mod common;

use bitcoin::hex::DisplayHex;
use bmk_core::facts::{Disclosure, IndexTable};
use bmk_core::facts_json::{parse_facts, FactsError, ParsedFacts};
use bmk_core::hashes::{hash160, p2sh_p2wpkh_hash};
use bmk_core::{classify, Evidence, Level, Lookup};
use common::*;
use serde_json::{json, Value};

const TIP_HASH: &str = "000000000000000000000000000000000000000000000000000000000000beef";

fn base(history: &str) -> Value {
    json!({
        "format": "chain-facts/1",
        "network": "bitcoin",
        "tip": { "height": 975019, "hash": TIP_HASH },
        "history": history,
        "bip360_active": false
    })
}

fn parse(v: &Value) -> Result<ParsedFacts, FactsError> {
    parse_facts(&v.to_string())
}

fn refused(v: &Value) -> FactsError {
    match parse(v) {
        Ok(_) => panic!("accepted: {v}"),
        Err(e) => e,
    }
}

fn record(lookup: &str, hash: &[u8], table: &str) -> Value {
    json!({ "lookup": lookup, "hash": hash.to_lower_hex_string(), "table": table, "index_height": 975019 })
}

fn provenance() -> Value {
    json!({
        "mode": "light", "server_kind": "electrum", "server": "127.0.0.1:50001", "software": "electrs/0.12.0",
        "remote": false, "scripts_asked": 12, "neighbour_scripts_asked": 4, "merkle_proofs_checked": 7,
        "unconfirmed_ignored": 1
    })
}

#[test]
fn passing_an_index_record_of_the_key_hash_makes_a_p2pkh_output_exposed_at_rest() {
    let key = key02(G_X);
    let mut v = base("partial");
    v["indexed_commitments"] = json!([record("key_hash", &hash160(&key), "pubkey_hash_index.bin")]);
    let parsed = parse(&v).expect("facts");
    let c = classify(&p2pkh(&key), &parsed.index);
    assert_eq!(c.level, Level::ExposedAtRest);
    assert!(c.evidence.iter().any(|e| matches!(e,
        Evidence::Derived { sighting, .. } if sighting.disclosure == Disclosure::Indexed { table: IndexTable::PubkeyHash, index_height: 975019 } && sighting.at.is_none())));
    assert_eq!(parsed.meta.counts.indexed_commitments, 1);
}

#[test]
fn passing_a_wrapped_key_hash_record_covers_the_p2sh_p2wpkh_output() {
    let key = key02(G_X);
    let wrapped = p2sh_p2wpkh_hash(&hash160(&key));
    let mut v = base("partial");
    v["indexed_commitments"] = json!([record("wrapped_key_hash", &wrapped, "pubkey_hash_index.bin")]);
    let parsed = parse(&v).expect("facts");
    let redeem = [vec![0x00, 0x14], hash160(&key).to_vec()].concat();
    assert_eq!(classify(&p2sh(&redeem), &parsed.index).level, Level::ExposedAtRest);
}

#[test]
fn breaking_a_record_in_the_wrong_table_is_refused() {
    let mut v = base("partial");
    v["indexed_commitments"] = json!([record("key_hash", &[7u8; 20], "script_hash_index_20.bin")]);
    let e = refused(&v);
    assert_eq!(e.at, "indexed_commitments[0].table");
}

#[test]
fn breaking_hostile_or_malformed_records_are_refused_with_their_location() {
    let cases: Vec<(Value, &str)> = vec![
        (record("key_hash", &[7u8; 32], "pubkey_hash_index.bin"), "indexed_commitments[0].hash"),
        (record("tap_node", &[7u8; 32], "script_hash_index_32.bin"), "indexed_commitments[0].lookup"),
        (record("script_sha256", &[7u8; 20], "script_hash_index_32.bin"), "indexed_commitments[0].hash"),
        (
            json!({ "lookup": "key_hash", "hash": "00".repeat(20), "table": "pubkey_hash_index.bin", "index_height": 975020 }),
            "indexed_commitments[0].index_height",
        ),
        (
            json!({ "lookup": "key_hash", "hash": "00".repeat(20), "table": "other.bin", "index_height": 1 }),
            "indexed_commitments[0].table",
        ),
    ];
    for (rec, at) in cases {
        let mut v = base("partial");
        v["indexed_commitments"] = json!([rec]);
        assert_eq!(refused(&v).at, at, "{v}");
    }
    let mut v = base("partial");
    v["indexed_commitments"] = json!([
        record("key_hash", &[7u8; 20], "pubkey_hash_index.bin"),
        record("key_hash", &[7u8; 20], "pubkey_hash_index.bin")
    ]);
    assert_eq!(refused(&v).at, "indexed_commitments[1]");
}

#[test]
fn breaking_a_provenance_with_an_unknown_mode_or_an_overlong_text_is_refused() {
    let mut v = base("partial");
    let mut p = provenance();
    p["mode"] = json!("rumour");
    v["provenance"] = p;
    assert_eq!(refused(&v).at, "provenance.mode");
    let mut p = provenance();
    p["software"] = json!("x".repeat(257));
    v["provenance"] = p;
    assert_eq!(refused(&v).at, "provenance.software");
    let mut p = provenance();
    p["neighbour_scripts_asked"] = json!(13);
    v["provenance"] = p;
    assert_eq!(refused(&v).at, "provenance.neighbour_scripts_asked");
}

#[test]
fn neutral_a_program_absent_from_the_tables_stays_undetermined_under_partial_history() {
    // The index checks the derived condition only within its stated limits: no record is no
    // evidence, never EXPOSED_ON_SPEND.
    let mut v = base("partial");
    v["indexed_commitments"] = json!([record("key_hash", &hash160(&key02(G2_X)), "pubkey_hash_index.bin")]);
    let parsed = parse(&v).expect("facts");
    assert_eq!(classify(&p2wpkh(&key02(G_X)), &parsed.index).level, Level::Undetermined);
}

#[test]
fn neutral_a_provenance_changes_no_level() {
    let key = key02(G_X);
    let mut a = base("complete");
    a["indexed_commitments"] = json!([record("key_hash", &hash160(&key), "pubkey_hash_index.bin")]);
    let mut b = a.clone();
    b["provenance"] = provenance();
    let (pa, pb) = (parse(&a).expect("a"), parse(&b).expect("b"));
    for s in [p2pkh(&key), p2wpkh(&key02(G2_X))] {
        assert_eq!(classify(&s, &pa.index).level, classify(&s, &pb.index).level);
    }
    assert!(pa.meta.provenance.is_none());
    assert_eq!(pb.meta.provenance.as_ref().map(|p| p.scripts_asked), Some(12));
}

#[test]
fn inverse_the_tables_never_answer_for_a_p2mr_root_nor_a_structural_output() {
    assert!(!IndexTable::ScriptHash32.answers(&Lookup::TapNode([1; 32])));
    let mut v = base("partial");
    v["indexed_commitments"] = json!([record("script_sha256", &[9u8; 32], "script_hash_index_32.bin")]);
    let parsed = parse(&v).expect("facts");
    // A P2MR output whose root happens to equal the recorded value is not matched by the record.
    assert_eq!(classify(&p2mr(&[9u8; 32]), &parsed.index).level, Level::Undetermined);
    // A P2WSH output with that program is.
    assert_eq!(classify(&spk([vec![0x00, 0x20], vec![9u8; 32]].concat()), &parsed.index).level, Level::ExposedAtRest);
}

#[test]
fn derived_every_lookup_kind_maps_to_the_table_of_the_index_document() {
    let expected = [
        ("key_hash", "pubkey_hash_index.bin", 20),
        ("wrapped_key_hash", "pubkey_hash_index.bin", 20),
        ("script_hash", "script_hash_index_20.bin", 20),
        ("wrapped_script_hash", "script_hash_index_20.bin", 20),
        ("script_sha256", "script_hash_index_32.bin", 32),
    ];
    for (kind, table, width) in expected {
        let mut v = base("partial");
        v["indexed_commitments"] = json!([record(kind, &vec![3u8; width], table)]);
        assert!(parse(&v).is_ok(), "{kind} in {table}");
        for other in ["pubkey_hash_index.bin", "script_hash_index_20.bin", "script_hash_index_32.bin"]
            .iter()
            .filter(|t| **t != table)
        {
            let mut w = base("partial");
            w["indexed_commitments"] = json!([record(kind, &vec![3u8; width], other)]);
            assert!(parse(&w).is_err(), "{kind} accepted in {other}");
        }
    }
    for t in [IndexTable::PubkeyHash, IndexTable::ScriptHash20, IndexTable::ScriptHash32] {
        assert_eq!(IndexTable::from_file_name(t.file_name()), Some(t));
    }
}
