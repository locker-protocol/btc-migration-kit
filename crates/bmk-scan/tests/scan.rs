//! The scan and its report, five test classes each: `passing`, `breaking`,
//! `neutral`, `inverse`, `derived`.

mod schema_check;

use bitcoin::base64::engine::general_purpose::STANDARD;
use bitcoin::base64::Engine;
use bitcoin::bip32::ChildNumber;
use bitcoin::hashes::Hash;
use bitcoin::hex::DisplayHex;
use bitcoin::secp256k1::{Message, Secp256k1, SecretKey};
use bitcoin::sign_message::signed_msg_hash;
use bitcoin::{Address, Network, Script, ScriptBuf};
use bmk_core::facts::{ChainTip, Lookup, Sighting, SpendCount, Utxo};
use bmk_core::facts_json::parse_facts;
use bmk_core::{Action, ChainFacts, EvidenceIndex, Level};
use bmk_inputs::addresses::{parse_address_list, AddressEntry};
use bmk_inputs::descriptors::{parse_descriptor, Deriver};
use bmk_inputs::disclosure::{parse_disclosed_xpub, parse_signed_message};
use bmk_inputs::xpub::{parse_extended_key, parse_xpub};
use bmk_scan::canonical::{canonical_json, report_digest};
use bmk_scan::report::{AttributeReport, EvidenceReport, Report, NOTICE};
use bmk_scan::{scan, Declarations, FactsInfo, ScanError, ScanInput, ScanOptions, MAX_GAP_LIMIT};
use serde_json::{json, Value};

const BIP84_ZPUB: &str =
    "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs";
const BIP84_ROOT_ZPUB: &str =
    "zpub6jftahH18ngZxLmXaKw3GSZzZsszmt9WqedkyZdezFtWRFBZqsQH5hyUmb4pCEeZGmVfQuP5bedXTB8is6fTv19U1GQRyQUKQGUTzyHACMF";
const SCHEMA: &str = include_str!("../../../schema/exposure-report-1.schema.json");
const TIP_HASH: &str = "00000000000000000001aa00000000000000000000000000000000000000beef";

struct Wallet {
    receive: Vec<ScriptBuf>,
    change: Vec<ScriptBuf>,
    receive_keys: Vec<[u8; 32]>,
}

fn wallet() -> Wallet {
    let parsed = parse_xpub(BIP84_ZPUB, Network::Bitcoin, "w").unwrap();
    let singles = &parsed.descriptors[0].1.singles;
    let deriver = Deriver::default();
    let mut w = Wallet { receive: vec![], change: vec![], receive_keys: vec![] };
    for i in 0..80 {
        let r = deriver.derive(&singles[0], i, "w").unwrap();
        w.receive.push(r.script_pubkey);
        w.receive_keys.push(r.keys[0]);
        w.change.push(deriver.derive(&singles[1], i, "w").unwrap().script_pubkey);
    }
    w
}

fn xpub_input() -> ScanInput {
    ScanInput::Xpub { parsed: parse_xpub(BIP84_ZPUB, Network::Bitcoin, "extended public key 1").unwrap() }
}

fn txid(n: u32) -> String {
    format!("{n:064x}")
}

fn utxo(n: u32, script: &ScriptBuf, value: u64, height: u32) -> Value {
    json!({ "outpoint": format!("{}:0", txid(n)), "script_pubkey": script.to_hex_string(), "value_sats": value, "height": height })
}

fn facts(history: &str, utxos: Vec<Value>, extra: Value) -> String {
    let mut v = json!({
        "format": "chain-facts/1",
        "network": "bitcoin",
        "tip": { "height": 975019, "hash": TIP_HASH },
        "history": history,
        "bip360_active": false,
        "utxos": utxos
    });
    for (k, val) in extra.as_object().cloned().unwrap_or_default() {
        v[k] = val;
    }
    serde_json::to_string_pretty(&v).unwrap()
}

fn run(
    inputs: &[ScanInput],
    declarations: &Declarations,
    facts_text: &str,
    gap_limit: u32,
) -> Result<Report, ScanError> {
    let parsed = parse_facts(facts_text).expect("facts");
    let info =
        FactsInfo::new(parsed.meta.clone(), bmk_core::hashes::sha256(facts_text.as_bytes()).to_lower_hex_string());
    scan(inputs, declarations, &parsed.index, &info, &ScanOptions::new(Network::Bitcoin, gap_limit))
}

/// Three outputs: receive 0 (its key published elsewhere), receive 1 (nothing
/// known), change 0 (spent from before).
fn standard_facts(w: &Wallet, history: &str) -> String {
    let key0 = w.receive_keys[0][..].to_lower_hex_string();
    facts(
        history,
        vec![
            utxo(1, &w.receive[0], 100_000, 900_000),
            utxo(2, &w.receive[1], 200_000, 900_001),
            utxo(3, &w.change[0], 300_000, 900_002),
        ],
        json!({
            "scripts": [
                { "script_pubkey": w.change[0].to_hex_string(), "tx_count": 3, "spend_count": 1, "first_spend": { "txid": txid(9), "height": 950_000 } }
            ],
            "published_keys": [ { "key": key0, "txid": txid(7), "height": 960_000 } ]
        }),
    )
}

fn output<'a>(r: &'a Report, script: &ScriptBuf) -> &'a bmk_scan::report::OutputReport {
    r.outputs.iter().find(|o| o.script_pubkey == script.to_hex_string()).expect("output reported")
}

mod report {
    use super::*;

    #[test]
    fn passing_each_unspent_output_gets_level_action_evidence_and_source() {
        let w = wallet();
        let r = run(&[xpub_input()], &Declarations::default(), &standard_facts(&w, "complete"), 20).unwrap();
        assert_eq!(r.outputs.len(), 3);
        let a = output(&r, &w.receive[0]);
        assert_eq!((a.level, a.action), (Level::ExposedAtRest, Action::Migrate));
        assert!(
            matches!(&a.evidence[0], EvidenceReport::DerivedPublishedKey { txid: Some(t), height: Some(960_000), .. } if *t == txid(7))
        );
        assert_eq!(a.source.derivation_index, Some(0));
        assert_eq!(a.address.as_deref(), Some("bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"));
        let b = output(&r, &w.receive[1]);
        assert_eq!((b.level, b.action), (Level::ExposedOnSpend, Action::SweepWhenSpending));
        assert_eq!(b.evidence, vec![EvidenceReport::DerivedConditionNotMet { tip_height: 975_019 }]);
        let c = output(&r, &w.change[0]);
        assert_eq!(c.level, Level::ExposedAtRest);
        assert!(matches!(&c.evidence[0], EvidenceReport::OwnSpendCount { count: 1, height: Some(950_000), .. }));
        assert_eq!(r.facts.tip.height, 975_019);
        assert_eq!(r.facts.tip.hash, TIP_HASH);
        assert_eq!(r.tool.version, env!("CARGO_PKG_VERSION"));
        assert_eq!(r.standard.bip362, "0.8.1");
        let at_rest = &r.summary.by_level["EXPOSED_AT_REST"];
        assert_eq!((at_rest.outputs, at_rest.value_sats), (2, 400_000));
        assert_eq!(r.summary.by_level["EXPOSED_ON_SPEND"].value_sats, 200_000);
    }

    #[test]
    fn breaking_another_network_or_a_zero_gap_limit_is_refused() {
        let w = wallet();
        let text = standard_facts(&w, "complete").replace("\"bitcoin\"", "\"testnet\"");
        assert!(matches!(
            run(&[xpub_input()], &Declarations::default(), &text, 20),
            Err(ScanError::NetworkMismatch { .. })
        ));
        let text = standard_facts(&w, "complete");
        assert_eq!(run(&[xpub_input()], &Declarations::default(), &text, 0).unwrap_err(), ScanError::GapLimitZero);
    }

    #[test]
    fn neutral_reports_differ_only_by_the_facts_digest_whatever_the_order_of_facts_and_runs() {
        let w = wallet();
        let text = standard_facts(&w, "complete");
        let first = run(&[xpub_input()], &Declarations::default(), &text, 20).unwrap();
        let again = run(&[xpub_input()], &Declarations::default(), &text, 20).unwrap();
        assert_eq!(first.to_json_pretty(), again.to_json_pretty());
        let mut reordered: Value = serde_json::from_str(&text).unwrap();
        reordered["utxos"].as_array_mut().unwrap().reverse();
        let compact = serde_json::to_string(&reordered).unwrap();
        let other = run(&[xpub_input()], &Declarations::default(), &compact, 20).unwrap();
        // The facts file's digest differs, and so does the report's, which covers it.
        assert_ne!(first.facts.sha256, other.facts.sha256);
        assert_ne!(first.digest, other.digest);
        let masked = |r: &Report| {
            let mut v = r.to_value();
            v["facts"]["sha256"] = json!("");
            v["digest"] = json!("");
            serde_json::to_string_pretty(&v).unwrap()
        };
        assert_eq!(masked(&first), masked(&other));
    }

    #[test]
    fn inverse_outputs_of_scripts_outside_the_inputs_are_not_reported() {
        let w = wallet();
        let stranger = script_of("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa");
        let text = facts("complete", vec![utxo(1, &w.receive[1], 5, 1), utxo(2, &stranger, 7, 1)], json!({}));
        let r = run(&[xpub_input()], &Declarations::default(), &text, 20).unwrap();
        assert_eq!(r.outputs.len(), 1);
        assert!(r.warnings.iter().any(|w| w.starts_with("1 unspent output(s) of the facts belong to none")));
    }

    #[test]
    fn derived_the_report_matches_its_schema_totals_and_digest() {
        let w = wallet();
        let r = run(&[xpub_input()], &Declarations::default(), &standard_facts(&w, "partial"), 20).unwrap();
        let text = r.to_json_pretty();
        let parsed: Value = serde_json::from_str(&text).unwrap();
        let schema: Value = serde_json::from_str(SCHEMA).unwrap();
        let errors = schema_check::errors(&schema, &parsed);
        assert!(errors.is_empty(), "{errors:#?}");
        // The digest, recomputed from the written text.
        let mut without = parsed.clone();
        without.as_object_mut().unwrap().remove("digest");
        let digest =
            format!("sha256:{}", bmk_core::hashes::sha256(canonical_json(&without).as_bytes()).to_lower_hex_string());
        assert_eq!(parsed["digest"], json!(digest));
        assert_eq!(report_digest(&parsed), digest);
        // Totals are the sums over the outputs.
        let sum: u64 = r.outputs.iter().map(|o| o.value_sats).sum();
        assert_eq!(r.summary.total.value_sats, sum);
        let per_level: u64 = r.summary.by_level.values().map(|t| t.value_sats).sum();
        assert_eq!(per_level, sum);
        for (level, t) in &r.summary.by_level {
            let n = r.outputs.iter().filter(|o| o.level.as_str() == level).count() as u64;
            assert_eq!(t.outputs, n);
        }
        // No word of assurance anywhere in the report's prose.
        let mut words = Vec::new();
        prose(&parsed, &mut words);
        assert!(words.len() > 20);
        for w in words {
            let lower = w.to_lowercase();
            assert!(!lower.contains("protected") && !lower.contains("safe"), "{w}");
        }
    }

    #[test]
    fn derived_the_version_named_in_the_notice_schema_and_readme_is_the_crate_constant() {
        let named = format!("BIP 362 version {}", bmk_core::BIP362_VERSION);
        assert!(NOTICE.starts_with(&format!("Levels follow {named} ")), "{NOTICE}");
        let schema: Value = serde_json::from_str(SCHEMA).unwrap();
        assert!(schema["description"].as_str().unwrap().contains(&named));
        let readme = include_str!("../../../README.md");
        assert!(readme.contains(&named));
        let w = wallet();
        let r = run(&[xpub_input()], &Declarations::default(), &standard_facts(&w, "complete"), 20).unwrap();
        assert_eq!((r.standard.bip362.as_str(), r.notice.as_str()), (bmk_core::BIP362_VERSION, NOTICE));
    }
}

/// An address list input of any scripts, addresses or not.
fn scripts_input(scripts: &[ScriptBuf]) -> ScanInput {
    let entries = scripts
        .iter()
        .enumerate()
        .map(|(i, s)| AddressEntry { line: i + 1, address: String::new(), script_pubkey: s.clone() })
        .collect();
    ScanInput::Addresses { entries, file_sha256: "00".repeat(32) }
}

mod schema {
    //! The schema holds every evidence and attribute the scan writes, and
    //! ties each level to its Appendix A action key.
    use super::*;

    /// A leaf `OP_TRUE` and the P2MR output whose tree is that leaf alone.
    fn p2mr_leaf() -> (Vec<u8>, ScriptBuf) {
        let script = vec![0x51];
        let leaf_hash = bitcoin::taproot::TapLeafHash::from_script(
            Script::from_bytes(&script),
            bitcoin::taproot::LeafVersion::TapScript,
        );
        let mut p2mr = vec![0x52, 0x20];
        p2mr.extend(leaf_hash.to_byte_array());
        (script, ScriptBuf::from_bytes(p2mr))
    }

    /// Two reports that together hold every evidence rule, both attributes
    /// and both declarations: one on complete history, one on partial.
    fn reports() -> Vec<Report> {
        let w = wallet();
        let secp = Secp256k1::new();
        let key5 = bitcoin::PublicKey::new(SecretKey::from_slice(&[5; 32]).unwrap().public_key(&secp));
        let signed = ScriptBuf::new_p2wpkh(&bitcoin::CompressedPublicKey(key5.inner).wpubkey_hash());
        let g = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        let valid_tr = ScriptBuf::from_hex(&format!("5120{g}")).unwrap();
        let invalid_tr = ScriptBuf::from_hex(&format!("5120{}", "ff".repeat(32))).unwrap();
        let unknown = ScriptBuf::from_hex("5210751e76e8199196d454941c45d1b3a323").unwrap();
        let ms = ScriptBuf::from_hex(&format!("5121{key5}51ae")).unwrap();
        let wsh = ScriptBuf::new_p2wsh(&ms.wscript_hash());
        let (leaf_script, p2mr) = p2mr_leaf();
        let extra = [signed.clone(), valid_tr.clone(), invalid_tr.clone(), unknown.clone(), wsh.clone(), p2mr.clone()];
        let mut utxos = vec![
            utxo(1, &w.receive[0], 100_000, 900_000),
            utxo(2, &w.receive[1], 200_000, 900_001),
            utxo(3, &w.change[0], 300_000, 900_002),
        ];
        for (i, s) in extra.iter().enumerate() {
            utxos.push(utxo(10 + i as u32, s, 1_000 + i as u64, 900_010));
        }
        let key0 = w.receive_keys[0][..].to_lower_hex_string();
        let complete = facts(
            "complete",
            utxos,
            json!({
                "scripts": [ { "script_pubkey": w.change[0].to_hex_string(), "spend_count": 1 } ],
                "published_keys": [ { "key": key0, "txid": txid(7), "height": 960_000 } ],
                "revealed_scripts": [ { "script": ms.to_hex_string(), "txid": txid(8), "height": 960_001 } ],
                "revealed_leaves": [ { "leaf_version": 192, "script": leaf_script.to_lower_hex_string(), "path": [], "txid": txid(9), "height": 960_002 } ]
            }),
        );
        let mut declarations = Declarations::default();
        declarations.xpubs.push(parse_disclosed_xpub(BIP84_ZPUB, Network::Bitcoin, "d").unwrap());
        declarations.signed_messages.push(super::signed_message_attribute::message_for(5).signed_messages.remove(0));
        let inputs = [xpub_input(), scripts_input(&extra)];
        let a = run(&inputs, &declarations, &complete, 20).unwrap();
        let b = run(&inputs, &declarations, &standard_facts(&w, "partial"), 20).unwrap();
        vec![a, b]
    }

    #[test]
    fn passing_reports_holding_every_evidence_and_attribute_match_the_schema() {
        let schema: Value = serde_json::from_str(SCHEMA).unwrap();
        let mut rules = std::collections::BTreeSet::new();
        let mut attributes = std::collections::BTreeSet::new();
        for r in reports() {
            let v = r.to_value();
            let errors = schema_check::errors(&schema, &v);
            assert!(errors.is_empty(), "{errors:#?}");
            for o in v["outputs"].as_array().unwrap() {
                for e in o["evidence"].as_array().unwrap() {
                    rules.insert(e["rule"].as_str().unwrap().to_string());
                }
                for a in o["attributes"].as_array().unwrap() {
                    let via = a.get("via").and_then(Value::as_str).unwrap_or("");
                    attributes.insert(format!("{}{}", a["kind"].as_str().unwrap(), via));
                }
            }
            assert_eq!(v["declarations"].as_array().unwrap().len(), 2);
        }
        let all_rules: std::collections::BTreeSet<String> = [
            "structural_public_key",
            "no_valid_public_key",
            "unrecognized_script",
            "own_spend_count",
            "derived_published_key",
            "derived_revealed_script",
            "derived_revealed_leaf",
            "derived_condition_not_met",
            "partial_history",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(rules, all_rules);
        let all_attributes: std::collections::BTreeSet<String> = [
            "p2mr_pre_activation",
            "out_of_band_disclosureextended_public_key",
            "out_of_band_disclosuresigned_message",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(attributes, all_attributes);
    }

    #[test]
    fn breaking_a_level_with_another_action_key_breaks_the_schema() {
        let schema: Value = serde_json::from_str(SCHEMA).unwrap();
        let report = reports().remove(0).to_value();
        assert!(schema_check::errors(&schema, &report).is_empty());
        let level_of = |level: &str| {
            report["outputs"].as_array().unwrap().iter().position(|o| o["level"] == json!(level)).unwrap()
        };
        let cases: Vec<(String, Value)> = vec![
            (format!("/outputs/{}/action", level_of("EXPOSED_AT_REST")), json!("SWEEP_WHEN_SPENDING")),
            (format!("/outputs/{}/action", level_of("EXPOSED_ON_SPEND")), json!("MIGRATE")),
            (format!("/outputs/{}/action", level_of("UNDETERMINED")), json!("NONE")),
            ("/summary/by_level/NOT_EXPOSED/action".to_string(), json!("MIGRATE")),
            ("/summary/by_level/UNDETERMINED/action".to_string(), json!("SWEEP_WHEN_SPENDING")),
            ("/summary/by_level/EXPOSED_AT_REST/action".to_string(), json!("NONE")),
        ];
        for (pointer, wrong) in cases {
            let mut altered = report.clone();
            *altered.pointer_mut(&pointer).unwrap() = wrong;
            assert!(!schema_check::errors(&schema, &altered).is_empty(), "{pointer} accepted");
        }
        // NOT_EXPOSED with any key other than NONE.
        let mut altered = report.clone();
        altered["outputs"][0]["level"] = json!("NOT_EXPOSED");
        altered["outputs"][0]["action"] = json!("MIGRATE");
        assert!(!schema_check::errors(&schema, &altered).is_empty());
    }

    #[test]
    fn neutral_the_level_action_ties_accept_the_report_as_written() {
        let schema: Value = serde_json::from_str(SCHEMA).unwrap();
        for r in reports() {
            let mut v = r.to_value();
            assert!(schema_check::errors(&schema, &v).is_empty());
            // Reordering outputs or members changes nothing for the schema.
            v["outputs"].as_array_mut().unwrap().reverse();
            assert!(schema_check::errors(&schema, &v).is_empty());
        }
    }

    #[test]
    fn inverse_an_output_without_level_or_with_an_unknown_level_is_refused() {
        let schema: Value = serde_json::from_str(SCHEMA).unwrap();
        let report = reports().remove(0).to_value();
        let mut no_level = report.clone();
        no_level["outputs"][0].as_object_mut().unwrap().remove("level");
        assert!(!schema_check::errors(&schema, &no_level).is_empty());
        let mut unknown = report.clone();
        unknown["outputs"][0]["level"] = json!("EXPOSED");
        assert!(!schema_check::errors(&schema, &unknown).is_empty());
    }

    #[test]
    fn derived_the_schema_ties_equal_level_action_and_the_by_level_totals() {
        let schema: Value = serde_json::from_str(SCHEMA).unwrap();
        for level in Level::ALL {
            let tie = &schema["properties"]["summary"]["properties"]["by_level"]["properties"][level.as_str()];
            assert_eq!(tie["properties"]["action"]["const"], json!(level.action().as_str()));
            let branch = schema["$defs"]["output"]["allOf"]
                .as_array()
                .unwrap()
                .iter()
                .find(|b| b["if"]["properties"]["level"]["const"] == json!(level.as_str()))
                .unwrap();
            assert_eq!(branch["then"]["properties"]["action"]["const"], json!(level.action().as_str()));
        }
        for r in reports() {
            for (name, totals) in &r.summary.by_level {
                assert_eq!(totals.action, name.parse::<Level>().unwrap().action());
            }
        }
    }
}

fn script_of(address: &str) -> ScriptBuf {
    address.parse::<Address<_>>().unwrap().require_network(Network::Bitcoin).unwrap().script_pubkey()
}

/// Object keys and prose strings (those with a space) of a JSON value: the
/// places a word of assurance could hide. Hex, addresses and ids are left out.
fn prose(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(s) if s.contains(' ') => out.push(s.clone()),
        Value::Array(items) => items.iter().for_each(|i| prose(i, out)),
        Value::Object(map) => {
            for (k, val) in map {
                out.push(k.clone());
                prose(val, out);
            }
        }
        _ => {}
    }
}

mod gap_limit {
    use super::*;

    fn derived_receive(r: &Report) -> u64 {
        r.inputs[0].scripts
    }

    #[test]
    fn passing_used_scripts_extend_the_scan() {
        let w = wallet();
        let text = facts("complete", vec![utxo(1, &w.receive[15], 1, 1), utxo(2, &w.receive[30], 2, 1)], json!({}));
        let r = run(&[xpub_input()], &Declarations::default(), &text, 20).unwrap();
        assert_eq!(r.outputs.len(), 2);
        assert_eq!(output(&r, &w.receive[30]).source.derivation_index, Some(30));
    }

    #[test]
    fn passing_a_gap_limit_of_one_derives_one_past_the_last_used() {
        let w = wallet();
        let text = facts("complete", vec![utxo(1, &w.receive[0], 1, 1), utxo(2, &w.receive[2], 1, 1)], json!({}));
        let r = run(&[xpub_input()], &Declarations::default(), &text, 1).unwrap();
        // receive: 0 used, 1 unused, stop; change: 0 unused, stop.
        assert_eq!(derived_receive(&r), 3);
        assert_eq!(r.outputs.len(), 1);
    }

    #[test]
    fn passing_a_script_used_only_by_its_transaction_count_extends_the_scan() {
        let w = wallet();
        let far = vec![utxo(1, &w.receive[30], 5, 1)];
        let used = json!({ "scripts": [ { "script_pubkey": w.receive[15].to_hex_string(), "tx_count": 1 } ] });
        let with = run(&[xpub_input()], &Declarations::default(), &facts("complete", far.clone(), used), 20).unwrap();
        assert_eq!(with.outputs.len(), 1);
        assert_eq!(with.outputs[0].source.derivation_index, Some(30));
        let without = run(&[xpub_input()], &Declarations::default(), &facts("complete", far, json!({})), 20).unwrap();
        assert!(without.outputs.is_empty());
    }

    #[test]
    fn breaking_a_zero_or_oversize_gap_limit_is_refused() {
        let w = wallet();
        let text = standard_facts(&w, "complete");
        assert_eq!(run(&[xpub_input()], &Declarations::default(), &text, 0).unwrap_err(), ScanError::GapLimitZero);
        for gap in [MAX_GAP_LIMIT + 1, u32::MAX] {
            assert_eq!(
                run(&[xpub_input()], &Declarations::default(), &text, gap).unwrap_err(),
                ScanError::GapLimitTooLarge
            );
        }
        assert_eq!(MAX_GAP_LIMIT, 100_000);
    }

    /// Facts in which every script has a history: a hostile source that would
    /// make a ranged descriptor derive without end.
    struct EverythingUsed(EvidenceIndex);

    impl ChainFacts for EverythingUsed {
        fn network(&self) -> Network {
            self.0.network()
        }
        fn tip(&self) -> ChainTip {
            self.0.tip()
        }
        fn bip360_active(&self) -> bool {
            self.0.bip360_active()
        }
        fn history_complete(&self, s: &Script) -> bool {
            self.0.history_complete(s)
        }
        fn spend_count(&self, s: &Script) -> Option<SpendCount> {
            self.0.spend_count(s)
        }
        fn lookup(&self, q: &Lookup) -> Option<Sighting> {
            self.0.lookup(q)
        }
        fn unspent_outputs(&self, s: &Script) -> Vec<Utxo> {
            self.0.unspent_outputs(s)
        }
        fn script_used(&self, _: &Script) -> bool {
            true
        }
    }

    #[test]
    fn breaking_facts_that_mark_every_script_used_stop_at_the_index_limit_with_a_warning() {
        let w = wallet();
        let text = facts("complete", vec![utxo(1, &w.receive[3], 1, 1)], json!({}));
        let parsed = parse_facts(&text).unwrap();
        let info = FactsInfo::new(parsed.meta.clone(), "00".repeat(32));
        let facts = EverythingUsed(parsed.index);
        let mut options = ScanOptions::new(Network::Bitcoin, 20);
        options.max_derivation_index = 30;
        let r = scan(&[xpub_input()], &Declarations::default(), &facts, &info, &options).unwrap();
        // Receive and change chains: indexes 0 to 30 each, then a warning per chain.
        assert_eq!(r.inputs[0].scripts, 62);
        assert_eq!(r.warnings.iter().filter(|w| w.contains("derivation stopped at index 30")).count(), 2);
        assert_eq!(r.outputs.len(), 1);
        // The default limit is the last unhardened index.
        assert_eq!(ScanOptions::new(Network::Bitcoin, 20).max_derivation_index, bmk_scan::MAX_DERIVATION_INDEX);
    }

    #[test]
    fn neutral_a_larger_gap_limit_adds_only_unused_scripts() {
        let w = wallet();
        let text = standard_facts(&w, "complete");
        let small = run(&[xpub_input()], &Declarations::default(), &text, 5).unwrap();
        let large = run(&[xpub_input()], &Declarations::default(), &text, 50).unwrap();
        assert_eq!(small.outputs, large.outputs);
        assert!(large.inputs[0].scripts > small.inputs[0].scripts);
    }

    #[test]
    fn inverse_a_used_script_beyond_the_gap_is_not_reached() {
        let w = wallet();
        let text = facts("complete", vec![utxo(1, &w.receive[0], 1, 1), utxo(2, &w.receive[40], 2, 1)], json!({}));
        let r = run(&[xpub_input()], &Declarations::default(), &text, 20).unwrap();
        assert_eq!(r.outputs.len(), 1);
        assert!(r.outputs.iter().all(|o| o.source.derivation_index != Some(40)));
    }

    #[test]
    fn derived_derived_counts_follow_last_used_plus_one_plus_gap() {
        let w = wallet();
        // The used index must be within reach (below the gap limit), otherwise
        // the scan stops before it (see the inverse test above).
        for (used, gap) in [(0u32, 20u32), (2, 3), (19, 20)] {
            let text = facts("complete", vec![utxo(1, &w.receive[used as usize], 1, 1)], json!({}));
            let r = run(&[xpub_input()], &Declarations::default(), &text, gap).unwrap();
            let expected = u64::from(used + 1 + gap) + u64::from(gap);
            assert_eq!(derived_receive(&r), expected, "used {used} gap {gap}");
        }
    }
}

mod declared_xpub_attribute {
    use super::*;

    fn declared(key: &str) -> Declarations {
        let mut d = Declarations::default();
        d.xpubs.push(parse_disclosed_xpub(key, Network::Bitcoin, "d").unwrap());
        d
    }

    fn marked(o: &bmk_scan::report::OutputReport) -> bool {
        o.attributes
            .iter()
            .any(|a| matches!(a, AttributeReport::OutOfBandDisclosure { via, .. } if via == "extended_public_key"))
    }

    #[test]
    fn passing_a_declared_account_key_marks_every_output_of_its_descriptor() {
        let w = wallet();
        let r = run(&[xpub_input()], &declared(BIP84_ZPUB), &standard_facts(&w, "complete"), 20).unwrap();
        assert!(r.outputs.iter().all(marked));
        assert_eq!(r.summary.out_of_band_disclosure.outputs, 3);
        match &r.outputs[0].attributes[0] {
            AttributeReport::OutOfBandDisclosure { chain_derived, advice, .. } => {
                assert!(!chain_derived);
                assert_eq!(*advice, Action::Migrate);
            }
            other => panic!("unexpected attribute {other:?}"),
        }
    }

    #[test]
    fn breaking_a_declared_root_key_does_not_mark_hardened_accounts() {
        let w = wallet();
        let input = ScanInput::Descriptor {
            parsed: parse_descriptor(
                &format!(
                    "wpkh([73c5da0a/84h/0h/0h]{}/<0;1>/*)",
                    parse_extended_key(BIP84_ZPUB, Network::Bitcoin, "k").unwrap().xpub
                ),
                Network::Bitcoin,
                "descriptor 1",
            )
            .unwrap(),
        };
        let r = run(&[input], &declared(BIP84_ROOT_ZPUB), &standard_facts(&w, "complete"), 20).unwrap();
        assert_eq!(r.outputs.len(), 3);
        assert!(!r.outputs.iter().any(marked));
        assert_eq!(r.declarations[0].outputs, 0);
    }

    #[test]
    fn neutral_the_attribute_never_changes_level_or_action() {
        let w = wallet();
        let text = standard_facts(&w, "partial");
        let plain = run(&[xpub_input()], &Declarations::default(), &text, 20).unwrap();
        let declared = run(&[xpub_input()], &declared(BIP84_ZPUB), &text, 20).unwrap();
        for (a, b) in plain.outputs.iter().zip(&declared.outputs) {
            assert_eq!((a.level, a.action, &a.evidence), (b.level, b.action, &b.evidence));
        }
        assert_eq!(plain.summary.by_level, declared.summary.by_level);
    }

    #[test]
    fn neutral_input_order_changes_neither_the_attributes_nor_the_declaration_counts() {
        // The same script from a single-key descriptor and from the extended
        // key: the declaration reaches it whichever input comes first.
        let w = wallet();
        let receive0_key = "0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c";
        let single = ScanInput::Descriptor {
            parsed: parse_descriptor(&format!("wpkh({receive0_key})"), Network::Bitcoin, "s").unwrap(),
        };
        let text = standard_facts(&w, "complete");
        let a = run(&[single.clone(), xpub_input()], &declared(BIP84_ZPUB), &text, 20).unwrap();
        let b = run(&[xpub_input(), single], &declared(BIP84_ZPUB), &text, 20).unwrap();
        assert_eq!(a.outputs.len(), b.outputs.len());
        for (x, y) in a.outputs.iter().zip(&b.outputs) {
            assert_eq!(x.outpoint, y.outpoint);
            assert_eq!((&x.attributes, x.level, &x.evidence), (&y.attributes, y.level, &y.evidence));
        }
        assert!(marked(output(&a, &w.receive[0])) && marked(output(&b, &w.receive[0])));
        assert_eq!(a.declarations, b.declarations);
        assert_eq!(a.declarations[0].outputs, 3);
        assert_eq!(a.summary, b.summary);
        // The script counts as holding unspent outputs for both inputs that yield it.
        assert_eq!((a.inputs[0].scripts_with_unspent_outputs, a.inputs[1].scripts_with_unspent_outputs), (1, 3));
        assert_eq!(output(&a, &w.receive[0]).source.input, 0);
        assert_eq!(output(&b, &w.receive[0]).source.input, 0);
    }

    #[test]
    fn inverse_the_receive_chain_key_does_not_mark_change_outputs() {
        let w = wallet();
        let secp = Secp256k1::verification_only();
        let account = parse_extended_key(BIP84_ZPUB, Network::Bitcoin, "k").unwrap().xpub;
        let receive_chain = account.ckd_pub(&secp, ChildNumber::from_normal_idx(0).unwrap()).unwrap();
        let r =
            run(&[xpub_input()], &declared(&receive_chain.to_string()), &standard_facts(&w, "complete"), 20).unwrap();
        assert!(marked(output(&r, &w.receive[0])));
        assert!(marked(output(&r, &w.receive[1])));
        assert!(!marked(output(&r, &w.change[0])));
    }

    #[test]
    fn derived_declaration_counts_equal_marked_outputs() {
        let w = wallet();
        let r = run(&[xpub_input()], &declared(BIP84_ZPUB), &standard_facts(&w, "complete"), 20).unwrap();
        let n = r.outputs.iter().filter(|o| marked(o)).count() as u64;
        assert_eq!(r.declarations[0].outputs, n);
        assert_eq!(
            r.declarations[0].reference,
            parse_extended_key(BIP84_ZPUB, Network::Bitcoin, "k").unwrap().xpub.fingerprint().to_string()
        );
    }
}

mod signed_message_attribute {
    use super::*;

    fn secret_key(n: u8) -> SecretKey {
        SecretKey::from_slice(&[n; 32]).unwrap()
    }

    fn public(n: u8) -> bitcoin::PublicKey {
        bitcoin::PublicKey::new(secret_key(n).public_key(&Secp256k1::new()))
    }

    pub(super) fn message_for(n: u8) -> Declarations {
        let secp = Secp256k1::new();
        let text = "proof of ownership";
        let digest = Message::from_digest(signed_msg_hash(text).to_byte_array());
        let (recid, compact) = secp.sign_ecdsa_recoverable(&digest, &secret_key(n)).serialize_compact();
        let mut sig = vec![31 + recid.to_i32() as u8];
        sig.extend(compact);
        let armored = format!(
            "-----BEGIN BITCOIN SIGNED MESSAGE-----\n{text}\n-----BEGIN SIGNATURE-----\n{}\n{}\n-----END BITCOIN SIGNED MESSAGE-----\n",
            Address::p2pkh(public(n), Network::Bitcoin),
            STANDARD.encode(sig)
        );
        let mut d = Declarations::default();
        d.signed_messages.push(parse_signed_message(&armored, Network::Bitcoin, "m").unwrap());
        d
    }

    fn list_input(addresses: &[String]) -> ScanInput {
        let text = addresses.join("\n");
        ScanInput::Addresses {
            entries: parse_address_list(&text, Network::Bitcoin, "address list 1").unwrap(),
            file_sha256: bmk_core::hashes::sha256(text.as_bytes()).to_lower_hex_string(),
        }
    }

    fn marked(o: &bmk_scan::report::OutputReport) -> bool {
        o.attributes
            .iter()
            .any(|a| matches!(a, AttributeReport::OutOfBandDisclosure { via, .. } if via == "signed_message"))
    }

    fn scripts(n: u8) -> (ScriptBuf, ScriptBuf) {
        let wpkh = Address::p2wpkh(&bitcoin::CompressedPublicKey(public(n).inner), Network::Bitcoin).script_pubkey();
        let pkh = Address::p2pkh(public(n), Network::Bitcoin).script_pubkey();
        (wpkh, pkh)
    }

    #[test]
    fn passing_the_recovered_key_marks_outputs_committing_to_it() {
        let (wpkh, pkh) = scripts(5);
        let (other, _) = scripts(6);
        let addresses: Vec<String> = [&wpkh, &pkh, &other]
            .iter()
            .map(|s| Address::from_script(s, Network::Bitcoin).unwrap().to_string())
            .collect();
        let text =
            facts("complete", vec![utxo(1, &wpkh, 10, 1), utxo(2, &pkh, 20, 1), utxo(3, &other, 30, 1)], json!({}));
        let r = run(&[list_input(&addresses)], &message_for(5), &text, 20).unwrap();
        assert!(marked(output(&r, &wpkh)));
        assert!(marked(output(&r, &pkh)));
        assert!(!marked(output(&r, &other)));
        assert_eq!(r.declarations[0].outputs, 2);
    }

    #[test]
    fn breaking_a_message_for_a_key_outside_the_inputs_marks_nothing() {
        let (wpkh, _) = scripts(6);
        let address = Address::from_script(&wpkh, Network::Bitcoin).unwrap().to_string();
        let text = facts("complete", vec![utxo(1, &wpkh, 10, 1)], json!({}));
        let r = run(&[list_input(&[address])], &message_for(9), &text, 20).unwrap();
        assert!(!r.outputs.iter().any(marked));
        assert_eq!(r.summary.out_of_band_disclosure.outputs, 0);
    }

    #[test]
    fn neutral_the_attribute_never_changes_level_or_action() {
        let (wpkh, pkh) = scripts(5);
        let addresses: Vec<String> =
            [&wpkh, &pkh].iter().map(|s| Address::from_script(s, Network::Bitcoin).unwrap().to_string()).collect();
        let text = facts("complete", vec![utxo(1, &wpkh, 10, 1), utxo(2, &pkh, 20, 1)], json!({}));
        let plain = run(&[list_input(&addresses)], &Declarations::default(), &text, 20).unwrap();
        let declared = run(&[list_input(&addresses)], &message_for(5), &text, 20).unwrap();
        for (a, b) in plain.outputs.iter().zip(&declared.outputs) {
            assert_eq!((a.level, a.action), (b.level, b.action));
            assert_eq!(a.level, Level::ExposedOnSpend);
        }
    }

    #[test]
    fn inverse_a_key_hidden_in_an_unrevealed_script_is_not_seen_from_an_address() {
        let k = public(5);
        let ms = parse_descriptor(&format!("wsh(multi(1,{k},{}))", public(6)), Network::Bitcoin, "d").unwrap();
        let derived = Deriver::default().derive(&ms.singles[0], 0, "d").unwrap();
        let address = Address::from_script(&derived.script_pubkey, Network::Bitcoin).unwrap().to_string();
        let text = facts("complete", vec![utxo(1, &derived.script_pubkey, 10, 1)], json!({}));
        let r = run(&[list_input(&[address])], &message_for(5), &text, 20).unwrap();
        assert!(!marked(&r.outputs[0]));
    }

    #[test]
    fn derived_the_descriptor_key_list_finds_what_the_address_cannot() {
        let k = public(5);
        let ms =
            parse_descriptor(&format!("wsh(multi(1,{k},{}))", public(6)), Network::Bitcoin, "descriptor 1").unwrap();
        let derived = Deriver::default().derive(&ms.singles[0], 0, "d").unwrap();
        let text = facts("complete", vec![utxo(1, &derived.script_pubkey, 10, 1)], json!({}));
        let r = run(&[ScanInput::Descriptor { parsed: ms }], &message_for(5), &text, 20).unwrap();
        assert!(marked(&r.outputs[0]));
    }
}

mod p2mr_attribute {
    use super::*;

    fn p2mr() -> ScriptBuf {
        let mut s = vec![0x52, 0x20];
        s.extend([0x42; 32]);
        ScriptBuf::from_bytes(s)
    }

    fn run_with(script: &ScriptBuf, active: bool) -> Report {
        let address = Address::from_script(script, Network::Bitcoin).unwrap().to_string();
        let input = ScanInput::Addresses {
            entries: parse_address_list(&address, Network::Bitcoin, "a").unwrap(),
            file_sha256: "00".repeat(32),
        };
        let text = facts("complete", vec![utxo(1, script, 10, 1)], json!({})).replace(
            "\"bip360_active\": false",
            if active { "\"bip360_active\": true" } else { "\"bip360_active\": false" },
        );
        run(&[input], &Declarations::default(), &text, 20).unwrap()
    }

    fn flagged(r: &Report) -> bool {
        r.outputs[0].attributes.iter().any(|a| matches!(a, AttributeReport::P2mrPreActivation { .. }))
    }

    #[test]
    fn passing_a_p2mr_output_before_activation_is_flagged_and_warned() {
        let r = run_with(&p2mr(), false);
        assert!(flagged(&r));
        assert_eq!(r.summary.p2mr_pre_activation.outputs, 1);
        assert!(r.warnings.iter().any(|w| w.contains("anyone can spend")));
    }

    #[test]
    fn breaking_a_v2_program_of_another_length_is_undetermined_and_not_flagged() {
        let mut s = vec![0x52, 0x10];
        s.extend([0x42; 16]);
        let r = run_with(&ScriptBuf::from_bytes(s), false);
        assert!(!flagged(&r));
        assert_eq!(r.outputs[0].level, Level::Undetermined);
    }

    #[test]
    fn neutral_activation_changes_the_flag_only() {
        let (before, after) = (run_with(&p2mr(), false), run_with(&p2mr(), true));
        assert_eq!(
            (before.outputs[0].level, before.outputs[0].action),
            (after.outputs[0].level, after.outputs[0].action)
        );
        assert_eq!(before.outputs[0].level, Level::ExposedOnSpend);
    }

    #[test]
    fn inverse_after_activation_no_flag() {
        assert!(!flagged(&run_with(&p2mr(), true)));
    }

    #[test]
    fn derived_summary_counts_the_flagged_outputs() {
        let r = run_with(&p2mr(), false);
        let n = r
            .outputs
            .iter()
            .filter(|o| o.attributes.iter().any(|a| matches!(a, AttributeReport::P2mrPreActivation { .. })))
            .count();
        assert_eq!(r.summary.p2mr_pre_activation.outputs, n as u64);
        let schema: Value = serde_json::from_str(SCHEMA).unwrap();
        assert!(schema_check::errors(&schema, &r.to_value()).is_empty());
    }
}
