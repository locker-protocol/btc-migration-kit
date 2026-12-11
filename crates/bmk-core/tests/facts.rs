//! The JSON facts document (`chain-facts/1`), five test classes per module.

mod common;

use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hashes::Hash;
use bitcoin::hex::DisplayHex;
use bitcoin::{Network, OutPoint, Txid};
use bmk_core::facts::Disclosure;
use bmk_core::facts_json::{parse_facts, FactsError, ParsedFacts};
use bmk_core::{classify, ChainFacts, DerivedVia, Evidence, Level, TxRef};
use common::*;
use serde_json::{json, Value};

const TIP_HASH: &str = "000000000000000000000000000000000000000000000000000000000000beef";
const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

fn base(history: &str) -> Value {
    json!({
        "format": "chain-facts/1",
        "network": "bitcoin",
        "tip": { "height": 1000, "hash": TIP_HASH },
        "history": history,
        "bip360_active": false
    })
}

fn parse(v: &Value) -> Result<ParsedFacts, FactsError> {
    parse_facts(&v.to_string())
}

fn txid_hex(n: u8) -> String {
    format!("{n:02x}").repeat(32)
}

fn outpoint(n: u8, vout: u32) -> OutPoint {
    OutPoint { txid: Txid::from_byte_array([n; 32]), vout }
}

fn sample() -> Value {
    let k = key02(G_X);
    let mut v = base("complete");
    v["source"] = json!("hand-written test facts");
    v["utxos"] = json!([
        { "outpoint": format!("{}:0", txid_hex(1)), "script_pubkey": p2pkh(&k).to_hex_string(), "value_sats": 5000, "height": 900 },
        { "outpoint": format!("{}:1", txid_hex(2)), "script_pubkey": p2wpkh(&key02(G2_X)).to_hex_string(), "value_sats": 7000, "height": 901 }
    ]);
    v["scripts"] = json!([
        { "script_pubkey": p2pkh(&k).to_hex_string(), "tx_count": 3, "spend_count": 1, "first_spend": { "txid": txid_hex(3), "height": 950 } },
        { "script_pubkey": p2wpkh(&key02(G2_X)).to_hex_string(), "tx_count": 1, "spend_count": 0 }
    ]);
    v["published_keys"] = json!([{ "key": h(G3_X).to_lower_hex_string(), "txid": txid_hex(4), "height": 10 }]);
    v
}

fn refused_at(v: &Value) -> FactsError {
    match parse(v) {
        Ok(_) => panic!("accepted: {v}"),
        Err(e) => e,
    }
}

fn refused(mutate: impl Fn(&mut Value)) -> FactsError {
    let mut v = sample();
    mutate(&mut v);
    refused_at(&v)
}

mod document {
    use super::*;

    #[test]
    fn passing_a_valid_document_parses_and_answers() {
        let parsed = parse(&sample()).expect("valid facts");
        let f = &parsed.index;
        assert_eq!(f.network(), Network::Bitcoin);
        assert_eq!(f.tip().height, 1000);
        assert_eq!(f.tip().hash.to_string(), TIP_HASH);
        assert_eq!(parsed.meta.counts.utxos, 2);
        assert_eq!(parsed.meta.counts.published_keys, 1);
        assert_eq!(parsed.meta.source.as_deref(), Some("hand-written test facts"));
        let k = key02(G_X);
        let c = classify(&p2pkh(&k), f);
        assert_eq!(c.level, Level::ExposedAtRest);
        match &c.evidence[0] {
            Evidence::OwnSpendCount { count: 1, first_spend: Some(r) } => {
                assert_eq!(r.height, 950);
                assert_eq!(r.txid.to_string(), txid_hex(3));
            }
            other => panic!("unexpected evidence {other:?}"),
        }
        assert_eq!(classify(&p2wpkh(&key02(G2_X)), f).level, Level::ExposedOnSpend);
        assert_eq!(classify(&p2wpkh(&key02(G3_X)), f).level, Level::ExposedAtRest);
        assert_eq!(f.unspent_outputs(&p2pkh(&k)).len(), 1);
        assert!(f.script_used(&p2pkh(&k)));
        assert!(f.script_used(&p2wpkh(&key02(G2_X))));
        assert!(!f.script_used(&p2wpkh(&key02(G3_X))));
        // A script known only by its transaction count is used (gap limit).
        let mut v = sample();
        v["scripts"] = json!([
            { "script_pubkey": p2tr(&x32(G_X)).to_hex_string(), "tx_count": 2 },
            { "script_pubkey": p2tr(&x32(G2_X)).to_hex_string(), "tx_count": 0 }
        ]);
        let f = parse(&v).unwrap().index;
        assert!(f.script_used(&p2tr(&x32(G_X))));
        assert!(!f.script_used(&p2tr(&x32(G2_X))));
    }

    #[test]
    fn breaking_malformed_or_inconsistent_documents_are_refused() {
        let spend_tx = tx(vec![input(push(&key02(G_X)), vec![])], vec![output(p2wpkh(&key02(G_X)))]);
        let spend_txid = spend_tx.compute_txid().to_string();
        let spend_hex = serialize_hex(&spend_tx);
        let tx_entry = json!({ "txid": spend_txid, "height": 5, "hex": spend_hex, "prevout_scripts": ["51"] });
        type Mutation = Box<dyn Fn(&mut Value)>;
        let cases: Vec<(&str, Mutation)> = vec![
            ("format", Box::new(|v| v["format"] = json!("chain-facts/2"))),
            ("unexpected", Box::new(|v| v["unexpected"] = json!(1))),
            ("network", Box::new(|v| v["network"] = json!("mainnet"))),
            ("tip.hash", Box::new(|v| v["tip"]["hash"] = json!("beef"))),
            (
                "history",
                Box::new(|v| {
                    v.as_object_mut().unwrap().remove("history");
                }),
            ),
            ("history", Box::new(|v| v["history"] = json!("mostly"))),
            (
                "bip360_active",
                Box::new(|v| {
                    v.as_object_mut().unwrap().remove("bip360_active");
                }),
            ),
            ("bip360_active", Box::new(|v| v["bip360_active"] = json!("no"))),
            ("tip.height", Box::new(|v| v["tip"]["height"] = json!(-1))),
            ("tip.height", Box::new(|v| v["tip"]["height"] = json!(4_294_967_296u64))),
            ("utxos", Box::new(|v| v["utxos"] = json!(null))),
            ("utxos[0].height", Box::new(|v| v["utxos"][0]["height"] = json!(1001))),
            ("utxos[0].value_sats", Box::new(|v| v["utxos"][0]["value_sats"] = json!(2_100_000_000_000_001u64))),
            ("utxos[0].value_sats", Box::new(|v| v["utxos"][0]["value_sats"] = json!(1.5))),
            (
                "utxos[1].value_sats",
                Box::new(|v| {
                    v["utxos"][0]["value_sats"] = json!(2_000_000_000_000_000u64);
                    v["utxos"][1]["value_sats"] = json!(200_000_000_000_000u64);
                }),
            ),
            ("utxos[1].outpoint", Box::new(|v| v["utxos"][1]["outpoint"] = v["utxos"][0]["outpoint"].clone())),
            ("utxos[0].outpoint", Box::new(|v| v["utxos"][0]["outpoint"] = json!("nonsense"))),
            ("utxos[0].script_pubkey", Box::new(|v| v["utxos"][0]["script_pubkey"] = json!("abc"))),
            (
                "scripts[1].script_pubkey",
                Box::new(|v| v["scripts"][1]["script_pubkey"] = v["scripts"][0]["script_pubkey"].clone()),
            ),
            (
                "scripts[1].first_spend",
                Box::new(|v| v["scripts"][1]["first_spend"] = json!({ "txid": txid_hex(9), "height": 1 })),
            ),
            (
                "scripts[0].first_spend",
                Box::new(|v| {
                    v["scripts"][0].as_object_mut().unwrap().remove("spend_count");
                }),
            ),
            ("scripts[0].first_spend.height", Box::new(|v| v["scripts"][0]["first_spend"]["height"] = json!(5000))),
            ("published_keys[0].key", Box::new(|v| v["published_keys"][0]["key"] = json!("02".repeat(20)))),
            (
                "published_keys[0]",
                Box::new(|v| {
                    v["published_keys"][0].as_object_mut().unwrap().remove("height");
                }),
            ),
            ("published_keys[0].height", Box::new(|v| v["published_keys"][0]["height"] = json!(1001))),
            (
                "revealed_leaves[0].leaf_version",
                Box::new(|v| v["revealed_leaves"] = json!([{ "leaf_version": 193, "script": "51", "path": [] }])),
            ),
            (
                "revealed_leaves[0].path[0]",
                Box::new(|v| {
                    v["revealed_leaves"] = json!([{ "leaf_version": 192, "script": "51", "path": ["00".repeat(31)] }])
                }),
            ),
            (
                "revealed_leaves[0].path",
                Box::new(|v| {
                    v["revealed_leaves"] =
                        json!([{ "leaf_version": 192, "script": "51", "path": vec!["00".repeat(32); 129] }])
                }),
            ),
            ("source", Box::new(|v| v["source"] = json!("x".repeat(5000)))),
        ];
        for (at, mutate) in &cases {
            let e = refused(mutate);
            assert_eq!(e.at, *at, "{e}");
        }
        let tx_cases: Vec<(&str, Value)> = vec![
            ("transactions[0].txid", {
                let mut t = tx_entry.clone();
                t["txid"] = json!(txid_hex(1));
                t
            }),
            ("transactions[0].hex", {
                let mut t = tx_entry.clone();
                t["hex"] = json!(format!("{spend_hex}00"));
                t
            }),
            ("transactions[0].hex", {
                let mut t = tx_entry.clone();
                t["hex"] = json!(&spend_hex[..20]);
                t
            }),
            ("transactions[0].prevout_scripts", {
                let mut t = tx_entry.clone();
                t["prevout_scripts"] = json!([]);
                t
            }),
            ("transactions[0].prevout_scripts[0]", {
                let mut t = tx_entry.clone();
                t["prevout_scripts"] = json!([null]);
                t
            }),
            ("transactions[0].height", {
                let mut t = tx_entry.clone();
                t["height"] = json!(2000);
                t
            }),
        ];
        for (at, entry) in tx_cases {
            let mut v = sample();
            v["transactions"] = json!([entry]);
            let e = parse(&v).err().unwrap_or_else(|| panic!("accepted {at}"));
            assert_eq!(e.at, at, "{e}");
        }
        let mut v = sample();
        v["transactions"] = json!([tx_entry.clone(), tx_entry]);
        assert_eq!(parse(&v).err().unwrap().at, "transactions[1].txid");
        // A non-JSON document, or one nested too deeply, is refused as a whole.
        assert!(parse_facts("not json").unwrap_err().message.contains("not valid JSON"));
        assert!(parse_facts(&"[".repeat(10_000)).is_err());
        assert_eq!(parse_facts("[]").unwrap_err().message, "the document must be a JSON object");
    }

    #[test]
    fn breaking_a_misspelt_member_is_refused_at_its_location_in_every_object() {
        let spend = tx(vec![input(vec![], vec![])], vec![output(p2wpkh(&key02(G_X)))]);
        let mut full = sample();
        full["revealed_scripts"] = json!([{ "script": "51", "txid": txid_hex(5), "height": 20 }]);
        full["revealed_leaves"] =
            json!([{ "leaf_version": 192, "script": "51", "path": [], "txid": txid_hex(6), "height": 21 }]);
        full["transactions"] = json!([tx_entry(&spend, 30, &[Some(spk(vec![0x51]).as_script())])]);
        parse(&full).expect("the document before the misspelling is valid");
        let places: [(&str, &[&str]); 9] = [
            ("tip.heigth", &["tip"]),
            ("utxos[0].value_sat", &["utxos", "0"]),
            ("scripts[0].spend_cout", &["scripts", "0"]),
            ("scripts[0].first_spend.txi", &["scripts", "0", "first_spend"]),
            ("published_keys[0].hieght", &["published_keys", "0"]),
            ("revealed_scripts[0].scirpt", &["revealed_scripts", "0"]),
            ("revealed_leaves[0].paths", &["revealed_leaves", "0"]),
            ("transactions[0].prevouts", &["transactions", "0"]),
            ("bip360_actve", &[]),
        ];
        for (at, object) in places {
            let mut v = full.clone();
            let mut target = &mut v;
            for step in object {
                target = match step.parse::<usize>() {
                    Ok(i) => &mut target[i],
                    Err(_) => &mut target[*step],
                };
            }
            let name = at.rsplit(['.', ']']).next().unwrap();
            target[name] = json!(1);
            let e = refused_at(&v);
            assert_eq!((e.at.as_str(), e.message.as_str()), (at, "unknown member"), "{e}");
        }
    }

    #[test]
    fn breaking_no_value_and_no_odd_member_name_is_ever_repeated() {
        const WIF: &str = "KyZpNDKnfs94vbrwhJneDi77V6jF64PWPF8x5cdJb8ifgg2DUc9d";
        type Mutation = Box<dyn Fn(&mut Value)>;
        let cases: Vec<(&str, Mutation)> = vec![
            ("network", Box::new(|v| v["network"] = json!(PHRASE))),
            ("history", Box::new(|v| v["history"] = json!(PHRASE))),
            ("tip.height", Box::new(|v| v["tip"]["height"] = json!(PHRASE))),
            ("tip.hash", Box::new(|v| v["tip"]["hash"] = json!(PHRASE))),
            ("utxos[0].outpoint", Box::new(|v| v["utxos"][0]["outpoint"] = json!(PHRASE))),
            ("published_keys[0].key", Box::new(|v| v["published_keys"][0]["key"] = json!(WIF))),
            ("", Box::new(|v| v[PHRASE] = json!(1))),
            ("", Box::new(|v| v[WIF] = json!(1))),
            ("scripts[0]", Box::new(|v| v["scripts"][0][PHRASE] = json!(true))),
        ];
        for (at, mutate) in &cases {
            let e = refused(mutate);
            assert_eq!(e.at, *at, "{e}");
            let shown = e.to_string();
            assert!(!shown.contains("abandon") && !shown.contains("about") && !shown.contains("KyZpNDKn"), "{shown}");
        }
        // A member given twice: refused by position, named by nothing it holds.
        let text = sample().to_string().replacen(
            "\"history\":\"complete\"",
            "\"history\":\"complete\",\"history\":\"partial\"",
            1,
        );
        assert_ne!(text, sample().to_string());
        let e = parse_facts(&text).unwrap_err();
        assert!(e.at.starts_with("line 1, column "), "{e}");
        assert_eq!(e.message, "a member appears twice in the same object");
    }

    #[test]
    fn neutral_order_whitespace_and_ignored_keys_do_not_change_answers() {
        let v = sample();
        let mut reordered = v.clone();
        reordered["utxos"].as_array_mut().unwrap().reverse();
        reordered["scripts"].as_array_mut().unwrap().reverse();
        reordered["published_keys"] = json!([
            { "key": h(G3_X).to_lower_hex_string(), "txid": txid_hex(5), "height": 20 },
            { "key": "02".to_string() + &"ff".repeat(32) },
            { "key": h(G3_X).to_lower_hex_string(), "txid": txid_hex(4), "height": 10 }
        ]);
        let a = parse_facts(&serde_json::to_string_pretty(&v).unwrap()).unwrap();
        let b = parse(&reordered).unwrap();
        assert_eq!(b.meta.counts.ignored_keys, 1);
        for s in [p2pkh(&key02(G_X)), p2wpkh(&key02(G2_X)), p2wpkh(&key02(G3_X)), p2pkh(&key02(G3_X))] {
            assert_eq!(classify(&s, &a.index), classify(&s, &b.index));
        }
        // The same problem at another place gives the same words at another location.
        let mut x = sample();
        x["utxos"][1]["height"] = json!(1001);
        let mut y = sample();
        y["utxos"][0]["height"] = json!(1001);
        let (ex, ey) = (refused_at(&x), refused_at(&y));
        assert_eq!(ex.message, ey.message);
        assert_eq!((ex.at.as_str(), ey.at.as_str()), ("utxos[1].height", "utxos[0].height"));
    }

    #[test]
    fn inverse_partial_history_turns_on_spend_into_undetermined() {
        let mut v = sample();
        let s = p2wpkh(&key02(G2_X));
        assert_eq!(classify(&s, &parse(&v).unwrap().index).level, Level::ExposedOnSpend);
        v["history"] = json!("partial");
        assert_eq!(classify(&s, &parse(&v).unwrap().index).level, Level::Undetermined);
    }

    #[test]
    fn derived_raw_transactions_and_extracted_evidence_agree() {
        // The genesis coinbase transaction, as rust-bitcoin knows it.
        let genesis = bitcoin::blockdata::constants::genesis_block(Network::Bitcoin);
        let coinbase = &genesis.txdata[0];
        assert_eq!(
            coinbase.compute_txid().to_string(),
            "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b"
        );
        let mut raw = base("complete");
        raw["transactions"] = json!([tx_entry(coinbase, 0, &[None])]);
        let mut extracted = base("complete");
        extracted["published_keys"] =
            json!([{ "key": GENESIS_KEY, "txid": coinbase.compute_txid().to_string(), "height": 0 }]);
        let a = parse(&raw).unwrap();
        let b = parse(&extracted).unwrap();
        let genesis_address = p2pkh(&h(GENESIS_KEY));
        assert_eq!(classify(&genesis_address, &a.index), classify(&genesis_address, &b.index));
        assert_eq!(classify(&genesis_address, &a.index).level, Level::ExposedAtRest);
        let compressed = {
            let enc = bmk_core::keys::six_encodings(&x32(&h(GENESIS_KEY)[1..33].to_lower_hex_string())).unwrap();
            enc[0].1.clone()
        };
        assert_eq!(classify(&p2wpkh(&compressed), &a.index).level, Level::ExposedAtRest);
    }
}

mod revealed_entries {
    use super::*;

    fn leaf_entry(lf: &bmk_core::leaf::RevealedLeaf, at: Option<(u8, u32)>) -> Value {
        let mut e = json!({
            "leaf_version": lf.version(),
            "script": lf.script().to_lower_hex_string(),
            "path": lf.path().iter().map(|h| h.to_lower_hex_string()).collect::<Vec<_>>()
        });
        if let Some((n, height)) = at {
            e["txid"] = json!(txid_hex(n));
            e["height"] = json!(height);
        }
        e
    }

    #[test]
    fn passing_revealed_scripts_and_leaves_open_their_outputs_with_txid_height_and_depth() {
        let ms = multisig(2, &[&key02(G_X), &key02(G2_X)]);
        let lf = leaf(checksig_leaf(&x32(G3_X)), vec![[0x0c; 32], [0x0d; 32]]);
        let mut v = base("complete");
        v["revealed_scripts"] = json!([{ "script": ms.to_lower_hex_string(), "txid": txid_hex(0x51), "height": 510 }]);
        v["revealed_leaves"] = json!([leaf_entry(&lf, Some((0x52, 520)))]);
        let f = parse(&v).unwrap().index;
        for (s, via) in [
            (p2sh(&ms), DerivedVia::RevealedScriptHash),
            (p2sh(&p2wsh(&ms).into_bytes()), DerivedVia::P2shP2wsh),
            (p2wsh(&ms), DerivedVia::RevealedWitnessScript),
        ] {
            let c = classify(&s, &f);
            assert_eq!(c.level, Level::ExposedAtRest);
            match &c.evidence[..] {
                [Evidence::Derived { via: got, sighting }] => {
                    assert_eq!(*got, via);
                    assert_eq!(sighting.at, Some(txref(0x51, 510)));
                    assert!(matches!(sighting.disclosure, Disclosure::RevealedScript { .. }));
                }
                other => panic!("unexpected evidence {other:?}"),
            }
        }
        for (depth, node) in lf.node_hashes().iter().enumerate() {
            let c = classify(&p2mr(node), &f);
            assert_eq!(c.level, Level::ExposedAtRest, "depth {depth}");
            match &c.evidence[..] {
                [Evidence::Derived { via: DerivedVia::RevealedLeafPath, sighting }] => {
                    assert_eq!(sighting.at, Some(txref(0x52, 520)));
                    assert!(matches!(
                        sighting.disclosure,
                        Disclosure::RevealedLeaf { depth: d, leaf_version: 0xc0, .. } if usize::from(d) == depth
                    ));
                }
                other => panic!("unexpected evidence {other:?}"),
            }
        }
        // The keys they push are published.
        for x in [G_X, G2_X, G3_X] {
            assert_eq!(classify(&p2pkh(&key02(x)), &f).level, Level::ExposedAtRest);
        }
    }

    #[test]
    fn breaking_bad_revealed_entries_are_refused_at_their_location() {
        let cases: Vec<(&str, &str, Value)> = vec![
            ("revealed_scripts[0].script", "revealed_scripts", json!([{ "script": "abc" }])),
            ("revealed_scripts[0]", "revealed_scripts", json!([{ "script": "51", "txid": txid_hex(1) }])),
            (
                "revealed_scripts[0].height",
                "revealed_scripts",
                json!([{ "script": "51", "txid": txid_hex(1), "height": 1001 }]),
            ),
            ("revealed_scripts[0].txid", "revealed_scripts", json!([{ "script": "51", "txid": "11", "height": 1 }])),
            (
                "revealed_leaves[0].leaf_version",
                "revealed_leaves",
                json!([{ "leaf_version": 193, "script": "51", "path": [] }]),
            ),
            (
                "revealed_leaves[0].leaf_version",
                "revealed_leaves",
                json!([{ "leaf_version": 256, "script": "51", "path": [] }]),
            ),
            (
                "revealed_leaves[0].script",
                "revealed_leaves",
                json!([{ "leaf_version": 192, "script": "5", "path": [] }]),
            ),
            (
                "revealed_leaves[0].path[1]",
                "revealed_leaves",
                json!([{ "leaf_version": 192, "script": "51", "path": ["00".repeat(32), "00".repeat(33)] }]),
            ),
            (
                "revealed_leaves[0].path",
                "revealed_leaves",
                json!([{ "leaf_version": 192, "script": "51", "path": vec!["00".repeat(32); 129] }]),
            ),
            ("revealed_leaves[0].path", "revealed_leaves", json!([{ "leaf_version": 192, "script": "51" }])),
        ];
        for (at, member, value) in cases {
            let mut v = base("complete");
            v[member] = value;
            assert_eq!(refused_at(&v).at, at);
        }
    }

    #[test]
    fn neutral_entry_order_does_not_matter_and_a_128_hash_path_is_accepted() {
        let a = multisig(1, &[&key02(G_X)]);
        let b = multisig(1, &[&key02(G2_X)]);
        let long = leaf(checksig_leaf(&x32(G3_X)), path_of(128));
        let short = leaf(vec![0x51], vec![[0x0e; 32]]);
        let mut v = base("complete");
        v["revealed_scripts"] = json!([{ "script": a.to_lower_hex_string() }, { "script": b.to_lower_hex_string() }]);
        v["revealed_leaves"] = json!([leaf_entry(&long, Some((7, 70))), leaf_entry(&short, None)]);
        let mut w = v.clone();
        w["revealed_scripts"].as_array_mut().unwrap().reverse();
        w["revealed_leaves"].as_array_mut().unwrap().reverse();
        let (fv, fw) = (parse(&v).unwrap().index, parse(&w).unwrap().index);
        let root = *long.node_hashes().last().unwrap();
        for s in [p2sh(&a), p2wsh(&b), p2mr(&root), p2mr(short.node_hashes().last().unwrap())] {
            assert_eq!(classify(&s, &fv), classify(&s, &fw));
            assert_eq!(classify(&s, &fv).level, Level::ExposedAtRest);
        }
    }

    #[test]
    fn inverse_scripts_and_leaves_are_not_matched_against_each_other() {
        let s = checksig_leaf(&x32(G2_X));
        let as_leaf = leaf(s.clone(), vec![]);
        let mut scripts_only = base("complete");
        scripts_only["revealed_scripts"] = json!([{ "script": s.to_lower_hex_string() }]);
        let f = parse(&scripts_only).unwrap().index;
        assert_eq!(classify(&p2mr(&as_leaf.leaf_hash()), &f).level, Level::ExposedOnSpend);
        let mut leaves_only = base("complete");
        leaves_only["revealed_leaves"] = json!([leaf_entry(&as_leaf, None)]);
        let f = parse(&leaves_only).unwrap().index;
        assert_eq!(classify(&p2sh(&s), &f).level, Level::ExposedOnSpend);
        assert_eq!(classify(&p2wsh(&s), &f).level, Level::ExposedOnSpend);
    }

    #[test]
    fn derived_listed_entries_and_the_raw_spends_that_reveal_them_agree() {
        // A P2WSH spend listed in transactions, and the same script listed in
        // revealed_scripts with the same txid and height.
        let ms = multisig(2, &[&key02(G_X), &key02(G2_X)]);
        let spend = tx(vec![input(vec![], vec![vec![], b"a".to_vec(), b"b".to_vec(), ms.clone()])], vec![]);
        let mut raw = base("complete");
        raw["transactions"] = json!([tx_entry(&spend, 300, &[Some(p2wsh(&ms).as_script())])]);
        let mut listed = base("complete");
        listed["revealed_scripts"] =
            json!([{ "script": ms.to_lower_hex_string(), "txid": spend.compute_txid().to_string(), "height": 300 }]);
        let (a, b) = (parse(&raw).unwrap().index, parse(&listed).unwrap().index);
        for s in [p2sh(&ms), p2sh(&p2wsh(&ms).into_bytes())] {
            assert_eq!(classify(&s, &a), classify(&s, &b));
        }
        assert_eq!(classify(&p2wsh(&ms), &a).level, classify(&p2wsh(&ms), &b).level);
        // A P2TR script-path spend, and the same leaf in revealed_leaves.
        let lf = leaf(checksig_leaf(&x32(G3_X)), vec![[0x0f; 32]]);
        let mut control = vec![0xc0];
        control.extend(x32(G_X));
        control.extend([0x0f; 32]);
        let spend = tx(vec![input(vec![], vec![lf.script().to_vec(), control])], vec![]);
        let mut raw = base("complete");
        raw["transactions"] = json!([tx_entry(&spend, 310, &[Some(p2tr(&x32(G2_X)).as_script())])]);
        let mut listed = base("complete");
        let mut e = leaf_entry(&lf, None);
        e["txid"] = json!(spend.compute_txid().to_string());
        e["height"] = json!(310);
        listed["revealed_leaves"] = json!([e]);
        let (a, b) = (parse(&raw).unwrap().index, parse(&listed).unwrap().index);
        let root = p2mr(lf.node_hashes().last().unwrap());
        assert_eq!(classify(&root, &a), classify(&root, &b));
    }
}

mod listed_spends {
    //! Confirmed spends that publish no key and reveal no script still count
    //! (BIP 362 0.8.1, "Classification Under Partial History").
    use super::*;

    fn utxo(n: u8, script: &bitcoin::Script) -> Value {
        json!({ "outpoint": format!("{}:0", txid_hex(n)), "script_pubkey": script.to_hex_string(), "value_sats": 1000, "height": 400 })
    }

    /// A spend of `script` that publishes nothing: empty scriptSig and witness.
    fn bare_spend(prevout: u8) -> bitcoin::Transaction {
        tx(vec![input_from(outpoint(prevout, 0), vec![], vec![])], vec![output(p2wpkh(&key02(G3_X)))])
    }

    #[test]
    fn passing_a_listed_spend_counts_even_when_it_publishes_and_reveals_nothing() {
        let ms = multisig(1, &[&key02(G2_X)]);
        for target in [p2wpkh(&key02(G_X)), p2pkh(&key02(G_X)), p2sh(&ms), p2wsh(&ms)] {
            let spend = bare_spend(0x71);
            let mut v = base("complete");
            v["utxos"] = json!([utxo(0x61, &target)]);
            v["transactions"] = json!([tx_entry(&spend, 500, &[Some(target.as_script())])]);
            let f = parse(&v).unwrap().index;
            let c = classify(&target, &f);
            assert_eq!(c.level, Level::ExposedAtRest, "{target:?}");
            assert_eq!(
                c.evidence,
                vec![Evidence::OwnSpendCount {
                    count: 1,
                    first_spend: Some(TxRef { txid: spend.compute_txid(), height: 500 })
                }]
            );
            assert!(f.script_used(&target));
        }
    }

    #[test]
    fn breaking_counts_and_first_spends_that_contradict_the_listed_spends_are_refused() {
        let target = p2wpkh(&key02(G_X));
        let (early, late) = (bare_spend(0x71), bare_spend(0x72));
        let unrelated = tx(vec![input_from(outpoint(0x73, 0), vec![], vec![])], vec![]);
        let mut v = base("complete");
        v["transactions"] = json!([
            tx_entry(&early, 500, &[Some(target.as_script())]),
            tx_entry(&late, 600, &[Some(target.as_script())]),
            tx_entry(&unrelated, 550, &[Some(spk(vec![0x51]).as_script())])
        ]);
        let script = target.to_hex_string();
        let cases: Vec<(&str, Value)> = vec![
            ("scripts[0].spend_count", json!({ "script_pubkey": script, "spend_count": 0 })),
            ("scripts[0].spend_count", json!({ "script_pubkey": script, "spend_count": 1 })),
            ("scripts[0].tx_count", json!({ "script_pubkey": script, "tx_count": 1 })),
            (
                "scripts[0].first_spend",
                json!({ "script_pubkey": script, "spend_count": 2, "first_spend": { "txid": late.compute_txid().to_string(), "height": 600 } }),
            ),
            (
                "scripts[0].first_spend.txid",
                json!({ "script_pubkey": script, "spend_count": 2, "first_spend": { "txid": unrelated.compute_txid().to_string(), "height": 400 } }),
            ),
            (
                "scripts[0].first_spend.height",
                json!({ "script_pubkey": script, "spend_count": 2, "first_spend": { "txid": early.compute_txid().to_string(), "height": 450 } }),
            ),
        ];
        for (at, entry) in cases {
            let mut w = v.clone();
            w["scripts"] = json!([entry]);
            let e = refused_at(&w);
            assert_eq!(e.at, at, "{e}");
        }
        // Without a scripts entry, or with one that agrees, it is accepted.
        parse(&v).unwrap();
        let mut w = v.clone();
        w["scripts"] = json!([{ "script_pubkey": script, "tx_count": 2, "spend_count": 5,
            "first_spend": { "txid": early.compute_txid().to_string(), "height": 500 } }]);
        parse(&w).unwrap();
    }

    #[test]
    fn neutral_coinbase_inputs_are_not_spends_and_p2mr_spends_never_suffice() {
        let coinbase = tx(vec![coinbase_input(vec![0x01, 0x02])], vec![output(p2wpkh(&key02(G_X)))]);
        let root = p2mr(&[0x5e; 32]);
        let p2mr_spend = tx(vec![input_from(outpoint(0x74, 0), vec![], vec![])], vec![]);
        let mut v = base("complete");
        v["transactions"] =
            json!([tx_entry(&coinbase, 100, &[None]), tx_entry(&p2mr_spend, 200, &[Some(root.as_script())])]);
        let f = parse(&v).unwrap().index;
        assert_eq!(f.spend_count(&p2wpkh(&key02(G_X))), None);
        assert!(f.script_used(&p2wpkh(&key02(G_X))));
        assert_eq!(f.spend_count(&root).map(|c| c.count), Some(1));
        assert_eq!(classify(&root, &f).level, Level::ExposedOnSpend);
        // The order of the listed transactions changes nothing.
        let mut w = v.clone();
        w["transactions"].as_array_mut().unwrap().reverse();
        let g = parse(&w).unwrap().index;
        for s in [p2wpkh(&key02(G_X)), root.clone()] {
            assert_eq!(classify(&s, &f), classify(&s, &g));
        }
    }

    #[test]
    fn inverse_a_spend_of_another_script_changes_nothing() {
        let target = p2wpkh(&key02(G_X));
        let other = p2wpkh(&key02(G2_X));
        let mut v = base("complete");
        v["utxos"] = json!([utxo(0x61, &target)]);
        v["transactions"] = json!([tx_entry(&bare_spend(0x71), 500, &[Some(other.as_script())])]);
        let f = parse(&v).unwrap().index;
        let c = classify(&target, &f);
        assert_eq!(c.level, Level::ExposedOnSpend);
        assert_eq!(c.evidence, vec![Evidence::DerivedConditionNotMet { tip_height: 1000 }]);
        assert_eq!(classify(&other, &f).level, Level::ExposedAtRest);
    }

    #[test]
    fn derived_counted_spends_equal_a_declared_spend_count() {
        let target = p2pkh(&key02(G_X));
        let (early, late) = (bare_spend(0x71), bare_spend(0x72));
        let first = TxRef { txid: early.compute_txid(), height: 500 };
        let mut counted = base("complete");
        counted["transactions"] = json!([
            tx_entry(&late, 600, &[Some(target.as_script())]),
            tx_entry(&early, 500, &[Some(target.as_script())])
        ]);
        let mut both = counted.clone();
        both["scripts"] = json!([{ "script_pubkey": target.to_hex_string(), "spend_count": 2 }]);
        let mut declared = base("complete");
        declared["scripts"] = json!([{ "script_pubkey": target.to_hex_string(), "spend_count": 2,
            "first_spend": { "txid": first.txid.to_string(), "height": 500 } }]);
        let expected = vec![Evidence::OwnSpendCount { count: 2, first_spend: Some(first) }];
        for v in [counted, both, declared] {
            let c = classify(&target, &parse(&v).unwrap().index);
            assert_eq!((c.level, c.evidence), (Level::ExposedAtRest, expected.clone()));
        }
    }
}

mod cross_checks {
    //! Listed transactions must agree with the unspent outputs, with each
    //! other, and entries are not repeated.
    use super::*;

    /// A funding transaction with two outputs, at height 100.
    fn funding() -> bitcoin::Transaction {
        tx(vec![input(vec![], vec![])], vec![output(p2wpkh(&key02(G_X))), output(p2wpkh(&key02(G2_X)))])
    }

    fn consistent() -> (Value, bitcoin::Transaction, bitcoin::Transaction) {
        let fund = funding();
        let spend = tx(vec![input_from(OutPoint { txid: fund.compute_txid(), vout: 1 }, vec![], vec![])], vec![]);
        let mut v = base("complete");
        v["utxos"] = json!([{ "outpoint": format!("{}:0", fund.compute_txid()),
            "script_pubkey": p2wpkh(&key02(G_X)).to_hex_string(), "value_sats": 1000, "height": 100 }]);
        v["transactions"] = json!([
            tx_entry(&fund, 100, &[Some(spk(vec![0x51]).as_script())]),
            tx_entry(&spend, 120, &[Some(p2wpkh(&key02(G2_X)).as_script())])
        ]);
        (v, fund, spend)
    }

    #[test]
    fn passing_listed_creations_and_spends_that_agree_are_accepted() {
        let (v, _, _) = consistent();
        let f = parse(&v).unwrap().index;
        assert_eq!(f.unspent_outputs(&p2wpkh(&key02(G_X))).len(), 1);
        assert_eq!(classify(&p2wpkh(&key02(G2_X)), &f).level, Level::ExposedAtRest);
        assert_eq!(classify(&p2wpkh(&key02(G_X)), &f).level, Level::ExposedOnSpend);
    }

    #[test]
    fn breaking_contradictions_between_utxos_and_transactions_are_refused() {
        let (v, fund, spend) = consistent();
        let spend_of_utxo =
            tx(vec![input_from(OutPoint { txid: fund.compute_txid(), vout: 0 }, vec![], vec![])], vec![]);
        let double = tx(
            vec![input_from(OutPoint { txid: fund.compute_txid(), vout: 1 }, vec![], vec![])],
            vec![output(p2wpkh(&key02(G3_X)))],
        );
        type Mutation = Box<dyn Fn(&mut Value)>;
        let cases: Vec<(&str, &str, Mutation)> = vec![
            (
                "transactions[2]",
                "spends utxos[0]",
                Box::new(move |v| {
                    v["transactions"].as_array_mut().unwrap().push(tx_entry(
                        &spend_of_utxo,
                        130,
                        &[Some(p2wpkh(&key02(G_X)).as_script())],
                    ))
                }),
            ),
            (
                "transactions[2]",
                "same output",
                Box::new(move |v| {
                    v["transactions"].as_array_mut().unwrap().push(tx_entry(
                        &double,
                        130,
                        &[Some(p2wpkh(&key02(G2_X)).as_script())],
                    ))
                }),
            ),
            (
                "transactions[1].prevout_scripts[0]",
                "differs",
                Box::new(|v| v["transactions"][1]["prevout_scripts"][0] = json!(p2wpkh(&key02(G3_X)).to_hex_string())),
            ),
            ("transactions[1].height", "below", Box::new(|v| v["transactions"][1]["height"] = json!(90))),
            (
                "utxos[0].script_pubkey",
                "differs",
                Box::new(|v| v["utxos"][0]["script_pubkey"] = json!(p2wpkh(&key02(G3_X)).to_hex_string())),
            ),
            ("utxos[0].value_sats", "differs", Box::new(|v| v["utxos"][0]["value_sats"] = json!(999))),
            ("utxos[0].height", "differs", Box::new(|v| v["utxos"][0]["height"] = json!(101))),
            (
                "utxos[0].outpoint",
                "no such output",
                Box::new(move |v| v["utxos"][0]["outpoint"] = json!(format!("{}:7", fund.compute_txid()))),
            ),
        ];
        assert!(spend.input[0].previous_output.vout == 1);
        for (at, words, mutate) in &cases {
            let mut w = v.clone();
            mutate(&mut w);
            let e = refused_at(&w);
            assert_eq!(e.at, *at, "{e}");
            assert!(e.message.contains(words), "{e}");
        }
    }

    #[test]
    fn breaking_entries_repeated_in_every_member_are_refused() {
        let key = json!({ "key": key02(G_X).to_lower_hex_string(), "txid": txid_hex(8), "height": 80 });
        let script = json!({ "script": "51", "txid": txid_hex(8), "height": 80 });
        let lf = json!({ "leaf_version": 192, "script": "51", "path": ["ab".repeat(32)] });
        for (member, entry, at) in [
            ("published_keys", key, "published_keys[1]"),
            ("revealed_scripts", script, "revealed_scripts[1]"),
            ("revealed_leaves", lf, "revealed_leaves[1]"),
        ] {
            let mut v = base("complete");
            v[member] = json!([entry.clone(), entry]);
            let e = refused_at(&v);
            assert_eq!(e.at, at, "{e}");
            assert!(e.message.starts_with("repeats an earlier entry"), "{e}");
        }
    }

    #[test]
    fn neutral_the_same_key_script_or_leaf_in_two_transactions_is_accepted_and_the_earliest_kept() {
        let k = key02(G_X).to_lower_hex_string();
        let mut v = base("complete");
        v["published_keys"] = json!([
            { "key": k, "txid": txid_hex(9), "height": 90 },
            { "key": k, "txid": txid_hex(8), "height": 80 },
            { "key": k }
        ]);
        v["revealed_scripts"] = json!([{ "script": "51", "txid": txid_hex(9), "height": 90 }, { "script": "51" }]);
        v["revealed_leaves"] = json!([
            { "leaf_version": 192, "script": "51", "path": [] },
            { "leaf_version": 192, "script": "51", "path": [], "txid": txid_hex(7), "height": 70 }
        ]);
        let f = parse(&v).unwrap().index;
        match &classify(&p2pkh(&key02(G_X)), &f).evidence[0] {
            Evidence::Derived { sighting, .. } => assert_eq!(sighting.at, Some(txref(8, 80))),
            other => panic!("unexpected evidence {other:?}"),
        }
        assert_eq!(classify(&p2sh(&[0x51]), &f).level, Level::ExposedAtRest);
    }

    #[test]
    fn inverse_another_output_of_a_listed_transaction_may_be_spent_while_one_stays_unspent() {
        // The utxo is output 0 of the funding transaction; output 1 is spent.
        let (v, fund, spend) = consistent();
        assert_eq!(spend.input[0].previous_output, OutPoint { txid: fund.compute_txid(), vout: 1 });
        let f = parse(&v).unwrap().index;
        assert_eq!(
            f.unspent_outputs(&p2wpkh(&key02(G_X)))[0].outpoint,
            OutPoint { txid: fund.compute_txid(), vout: 0 }
        );
        assert!(f.unspent_outputs(&p2wpkh(&key02(G2_X))).is_empty());
    }

    #[test]
    fn derived_the_listed_transactions_and_a_declared_tx_count_mark_the_same_scripts_used() {
        let fund = funding();
        let mut listed = base("complete");
        listed["transactions"] = json!([tx_entry(&fund, 100, &[Some(spk(vec![0x51]).as_script())])]);
        let mut declared = base("complete");
        declared["scripts"] = json!([
            { "script_pubkey": p2wpkh(&key02(G_X)).to_hex_string(), "tx_count": 1 },
            { "script_pubkey": p2wpkh(&key02(G2_X)).to_hex_string(), "tx_count": 1 }
        ]);
        let (a, b) = (parse(&listed).unwrap().index, parse(&declared).unwrap().index);
        for s in [p2wpkh(&key02(G_X)), p2wpkh(&key02(G2_X)), p2wpkh(&key02(G3_X))] {
            assert_eq!(a.script_used(&s), b.script_used(&s), "{s:?}");
        }
        assert!(a.script_used(&p2wpkh(&key02(G_X))));
        assert!(!a.script_used(&p2wpkh(&key02(G3_X))));
    }
}
