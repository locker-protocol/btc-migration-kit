//! Properties of the core over generated inputs (proptest, lot M1b), five classes. The same entry
//! points are the targets of `fuzz/` (libFuzzer, nightly), which these properties stand in for in
//! the stable pass.
mod common;

use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
use bmk_core::facts::{History, TxRef};
use bmk_core::facts_json::parse_facts;
use bmk_core::hashes::hash160;
use bmk_core::script::decode;
use bmk_core::{classify, recognize, Level};
use common::*;
use proptest::prelude::*;

fn key_of(seed: [u8; 32]) -> Option<PublicKey> {
    SecretKey::from_slice(&seed).ok().map(|sk| PublicKey::from_secret_key(&Secp256k1::new(), &sk))
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    #[test]
    fn passing_a_published_key_exposes_its_p2pkh_and_p2wpkh_outputs(seed in any::<[u8; 32]>()) {
        if let Some(pk) = key_of(seed) {
            let mut facts = complete();
            facts.publish_key(&pk.serialize(), false, Some(TxRef { txid: bitcoin::Txid::from_raw_hash(bitcoin::hashes::Hash::all_zeros()), height: 1 }));
            prop_assert_eq!(classify(&p2pkh(&pk.serialize()), &facts).level, Level::ExposedAtRest);
            prop_assert_eq!(classify(&p2wpkh(&pk.serialize()), &facts).level, Level::ExposedAtRest);
            // And under its uncompressed encoding too (one of the six).
            prop_assert_eq!(classify(&p2pkh(&pk.serialize_uncompressed()), &facts).level, Level::ExposedAtRest);
        }
    }

    #[test]
    fn breaking_the_facts_parser_never_panics_on_arbitrary_text(text in ".{0,400}") {
        let _ = parse_facts(&text);
    }

    #[test]
    fn breaking_the_facts_parser_never_panics_on_a_damaged_document(cut in 0usize..400, byte in any::<u8>(), at in 0usize..400) {
        let doc = r#"{"format":"chain-facts/1","network":"regtest","tip":{"height":10,"hash":"0000000000000000000000000000000000000000000000000000000000000001"},"history":"partial","bip360_active":false,"utxos":[{"outpoint":"1111111111111111111111111111111111111111111111111111111111111111:0","script_pubkey":"0014751e76e8199196d454941c45d1b3a323f1433bd6","value_sats":5,"height":3}],"scripts":[{"script_pubkey":"0014751e76e8199196d454941c45d1b3a323f1433bd6","spend_count":2}]}"#;
        let mut bytes = doc.as_bytes()[..cut.min(doc.len())].to_vec();
        if !bytes.is_empty() {
            let i = at % bytes.len();
            bytes[i] = byte;
        }
        if let Ok(text) = String::from_utf8(bytes) {
            let _ = parse_facts(&text);
        }
    }

    #[test]
    fn neutral_any_script_gets_a_level_and_never_not_exposed(script in proptest::collection::vec(any::<u8>(), 0..120)) {
        for facts in [complete(), partial()] {
            let c = classify(&spk(script.clone()), &facts);
            prop_assert_ne!(c.level, Level::NotExposed);
            prop_assert!(!c.evidence.is_empty());
        }
    }

    #[test]
    fn inverse_a_p2wpkh_output_whose_key_is_published_nowhere_is_never_exposed_at_rest(seed in any::<[u8; 32]>()) {
        if let Some(pk) = key_of(seed) {
            let s = p2wpkh(&pk.serialize());
            prop_assert_eq!(classify(&s, &complete()).level, Level::ExposedOnSpend);
            prop_assert_eq!(classify(&s, &partial()).level, Level::Undetermined);
        }
    }

    #[test]
    fn derived_decoding_never_reads_past_the_script_and_a_witness_program_round_trips(script in proptest::collection::vec(any::<u8>(), 0..120), program in proptest::collection::vec(any::<u8>(), 2..=40), version in 0u8..=16) {
        let d = decode(&script);
        let pushed: usize = d.instructions.iter().map(|i| 1 + i.data.map_or(0, <[u8]>::len)).sum();
        prop_assert!(pushed <= script.len());
        // A witness program of any version and length 2 to 40 is recognised as one.
        let op = if version == 0 { 0 } else { 0x50 + version };
        let mut wp = vec![op, program.len() as u8];
        wp.extend_from_slice(&program);
        let name = recognize(&wp).name();
        prop_assert!(matches!(name, "p2wpkh" | "p2wsh" | "p2tr" | "p2mr" | "witness_unknown"), "{}", name);
        prop_assert_eq!(hash160(&program).len(), 20);
    }
}

#[test]
fn neutral_the_two_indexes_of_the_properties_differ_only_by_their_history() {
    assert_eq!(complete().history(), History::Complete);
    assert_eq!(partial().history(), History::Partial);
}
