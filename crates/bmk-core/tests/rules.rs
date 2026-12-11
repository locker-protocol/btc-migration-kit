//! The classifier's rules, five test classes each.
//!
//! Test names start with their class:
//! * `passing`: the rule fires where it must;
//! * `breaking`: bad or hostile input is refused or classed UNDETERMINED, never a wrong level;
//! * `neutral`: what must not change does not;
//! * `inverse`: the opposite case, the rule does not fire;
//! * `derived`: a property derived from another source agrees (BIP vectors, rust-bitcoin, a second computation).

mod common;

use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{Secp256k1, XOnlyPublicKey};
use bitcoin::taproot::{LeafVersion, TapLeafHash, TapNodeHash, TaprootBuilder};
use bitcoin::{Address, Network, ScriptBuf};
use bmk_core::classify::{script_commits_to_key, DerivedVia};
use bmk_core::extract::{extract, revealed_by_script_path, ScriptPath};
use bmk_core::facts::{Disclosure, History, Lookup};
use bmk_core::keys::{sec_key_x, six_encodings, xonly_key_x, KeyEncoding};
use bmk_core::script::{decode, recognize, witness_program, ScriptType};
use bmk_core::{classify, ChainFacts, Evidence, EvidenceIndex, Level};
use common::*;

fn rest() -> Level {
    Level::ExposedAtRest
}
fn on_spend() -> Level {
    Level::ExposedOnSpend
}
fn undetermined() -> Level {
    Level::Undetermined
}

fn control_p2tr(internal: &[u8; 32], path: &[[u8; 32]]) -> Vec<u8> {
    let mut c = vec![0xc0];
    c.extend(internal);
    for p in path {
        c.extend(p);
    }
    c
}

fn control_p2mr(path: &[[u8; 32]]) -> Vec<u8> {
    let mut c = vec![0xc1];
    for p in path {
        c.extend(p);
    }
    c
}

mod p2pk {
    use super::*;

    #[test]
    fn passing_valid_key_is_exposed_at_rest_from_the_script_alone() {
        for key in [key02(G_X), h(GENESIS_KEY)] {
            let c = classify(&p2pk(&key), &partial());
            assert_eq!(c.level, rest());
            assert_eq!(c.evidence, vec![Evidence::StructuralPublicKey { valid_keys: 1 }]);
        }
    }

    #[test]
    fn breaking_invalid_or_truncated_keys_are_undetermined() {
        let mut off_curve = vec![0x04];
        off_curve.extend(h(G_X));
        off_curve.extend([0u8; 32]);
        let mut wrong_parity = six_encodings(&x32(G_X)).unwrap()[4].1.clone();
        wrong_parity[0] = 0x07;
        let mut x_too_big = vec![0x02];
        x_too_big.extend([0xff; 32]);
        let mut bad_prefix = vec![0x05];
        bad_prefix.extend(h(G_X));
        for key in [off_curve, wrong_parity, x_too_big, bad_prefix] {
            let c = classify(&p2pk(&key), &complete());
            assert_eq!(c.level, undetermined());
            assert_eq!(c.evidence, vec![Evidence::NoValidPublicKey]);
        }
        // A push that claims 33 bytes but ends early, and a script of one
        // megabyte ending in OP_CHECKSIG.
        let mut truncated = vec![0x21];
        truncated.extend(&key02(G_X)[..20]);
        assert_eq!(level(&spk(truncated), &complete()), undetermined());
        let mut big = vec![0x4e, 0xff, 0xff, 0xff, 0x7f];
        big.extend(vec![0u8; 1 << 20]);
        big.push(0xac);
        assert_eq!(level(&spk(big), &complete()), undetermined());
    }

    #[test]
    fn neutral_history_counts_and_push_form_do_not_change_the_level() {
        let key = key02(G_X);
        let mut f = partial();
        spends(&mut f, &p2pk(&key), 7);
        f.publish_key(&key02(G3_X), false, None);
        assert_eq!(level(&p2pk(&key), &f), rest());
        assert_eq!(level(&p2pk(&key), &complete()), rest());
        let mut non_minimal = vec![0x4c, 0x21];
        non_minimal.extend(&key);
        non_minimal.push(0xac);
        assert_eq!(level(&spk(non_minimal), &partial()), rest());
    }

    #[test]
    fn inverse_not_p2pk_shapes_do_not_get_the_structural_level() {
        let key = key02(G_X);
        // The key's hash form, with nothing published: no structural level.
        assert_eq!(level(&p2pkh(&key), &complete()), on_spend());
        // A key push without OP_CHECKSIG, or with an extra opcode.
        assert_eq!(level(&spk(push(&key)), &complete()), undetermined());
        let mut extra = p2pk(&key).into_bytes();
        extra.push(0xac);
        assert_eq!(level(&spk(extra), &complete()), undetermined());
    }

    #[test]
    fn derived_matches_rust_bitcoin_and_the_bip_vector() {
        let genesis = bitcoin::blockdata::constants::genesis_block(Network::Bitcoin);
        let coinbase_out = &genesis.txdata[0].output[0].script_pubkey;
        assert_eq!(coinbase_out, &p2pk(&h(GENESIS_KEY)));
        assert!(coinbase_out.is_p2pk());
        assert_eq!(recognize(coinbase_out.as_bytes()), ScriptType::P2pk { key: h(GENESIS_KEY) });
        let pk = bitcoin::PublicKey::from_slice(&key02(G_X)).unwrap();
        assert_eq!(ScriptBuf::new_p2pk(&pk), p2pk(&key02(G_X)));
        assert_eq!(level(&ScriptBuf::new_p2pk(&pk), &complete()), rest());
    }
}

mod p2ms {
    use super::*;

    #[test]
    fn passing_bare_multisig_with_a_valid_key_is_exposed_at_rest() {
        let one_of_two = multisig(1, &[&key02(G_X), &key02(G2_X)]);
        let c = classify(&spk(one_of_two), &partial());
        assert_eq!(c.level, rest());
        assert_eq!(c.evidence, vec![Evidence::StructuralPublicKey { valid_keys: 2 }]);
        let mut bad = vec![0x02];
        bad.extend([0xff; 32]);
        let two_of_two_one_valid = multisig(2, &[&key02(G_X), &bad]);
        assert_eq!(level(&spk(two_of_two_one_valid), &partial()), rest());
    }

    #[test]
    fn breaking_malformed_multisig_is_undetermined() {
        let mut bad = vec![0x02];
        bad.extend([0xff; 32]);
        let k = key02(G_X);
        let cases: Vec<Vec<u8>> = vec![
            multisig(1, &[&bad]),
            vec![0x00, 0x00, 0xae],
            {
                let mut s = vec![0x51];
                s.extend(push(&k));
                s.extend([0x52, 0xae]);
                s
            },
            {
                let mut s = vec![0x52];
                s.extend(push(&k));
                s.extend([0x51, 0xae]);
                s
            },
            {
                let mut s = vec![0x51];
                s.extend(push(&h(G_X)));
                s.extend([0x51, 0xae]);
                s
            },
        ];
        for s in cases {
            assert_eq!(level(&spk(s), &complete()), undetermined());
        }
    }

    #[test]
    fn neutral_repeated_keys_and_history_do_not_change_the_level() {
        let k = key02(G_X);
        let repeated = spk(multisig(2, &[&k, &k]));
        let mut f = complete();
        spends(&mut f, &repeated, 3);
        assert_eq!(level(&repeated, &f), rest());
        assert_eq!(level(&repeated, &partial()), rest());
    }

    #[test]
    fn inverse_the_same_script_behind_a_hash_is_not_structural() {
        let ms = multisig(1, &[&key02(G_X), &key02(G2_X)]);
        assert_eq!(level(&p2sh(&ms), &complete()), on_spend());
        assert_eq!(level(&p2wsh(&ms), &complete()), on_spend());
    }

    #[test]
    fn derived_matches_rust_bitcoin_builder_and_predicate() {
        let k1 = bitcoin::PublicKey::from_slice(&key02(G_X)).unwrap();
        let k2 = bitcoin::PublicKey::from_slice(&key02(G2_X)).unwrap();
        let built = bitcoin::blockdata::script::Builder::new()
            .push_int(1)
            .push_key(&k1)
            .push_key(&k2)
            .push_int(2)
            .push_opcode(bitcoin::opcodes::all::OP_CHECKMULTISIG)
            .into_script();
        assert_eq!(built, spk(multisig(1, &[&key02(G_X), &key02(G2_X)])));
        assert!(built.is_multisig());
        assert!(matches!(recognize(built.as_bytes()), ScriptType::P2ms { required: 1, .. }));
    }
}

mod p2pkh {
    use super::*;

    #[test]
    fn passing_own_spend_or_published_key_gives_exposed_at_rest() {
        let k = key02(G_X);
        let mut f = partial();
        spends(&mut f, &p2pkh(&k), 3);
        let c = classify(&p2pkh(&k), &f);
        assert_eq!(c.level, rest());
        assert!(matches!(c.evidence[0], Evidence::OwnSpendCount { count: 3, .. }));

        let mut f = partial();
        let funding = tx(vec![input(vec![], vec![])], vec![output(p2pk(&k))]);
        f.add_transaction(&funding, &[Some(bitcoin::Script::from_bytes(&[0x51]))], Some(txref(9, 500))).unwrap();
        let c = classify(&p2pkh(&k), &f);
        assert_eq!(c.level, rest());
        match &c.evidence[0] {
            Evidence::Derived { via, sighting } => {
                assert_eq!(*via, DerivedVia::PublishedKeyHash);
                assert_eq!(sighting.at, Some(txref(9, 500)));
                assert_eq!(
                    sighting.disclosure,
                    Disclosure::PublishedKey { x: x32(G_X), encoding: KeyEncoding::CompressedEvenY }
                );
            }
            other => panic!("unexpected evidence {other:?}"),
        }
    }

    #[test]
    fn breaking_invalid_published_keys_and_near_templates_never_open_it() {
        let k = key02(G_X);
        let mut f = complete();
        let mut bad = vec![0x02];
        bad.extend([0xff; 32]);
        assert!(!f.publish_key(&bad, false, None));
        assert_eq!(f.ignored_keys(), 1);
        assert_eq!(level(&p2pkh(&k), &f), on_spend());
        let mut longer = p2pkh(&k).into_bytes();
        longer.push(0x00);
        assert_eq!(level(&spk(longer), &f), undetermined());
        spends(&mut f, &p2pkh(&k), u64::MAX);
        assert_eq!(level(&p2pkh(&k), &f), rest());
    }

    #[test]
    fn neutral_unrelated_evidence_and_insertion_order_do_not_matter() {
        let k = key02(G_X);
        let mut f = complete();
        f.publish_key(&key02(G3_X), false, Some(txref(1, 1)));
        f.reveal_script(&[0x51], Some(txref(1, 1)));
        assert_eq!(level(&p2pkh(&k), &f), on_spend());
        // The same key published in two transactions: the earliest is kept,
        // whatever the order of insertion.
        let mut a = complete();
        a.publish_key(&k, false, Some(txref(5, 50)));
        a.publish_key(&k, false, Some(txref(4, 40)));
        let mut b = complete();
        b.publish_key(&k, false, Some(txref(4, 40)));
        b.publish_key(&k, false, Some(txref(5, 50)));
        assert_eq!(classify(&p2pkh(&k), &a), classify(&p2pkh(&k), &b));
        let sighting = a.lookup(&Lookup::KeyHash(bmk_core::hashes::hash160(&k))).unwrap();
        assert_eq!(sighting.at, Some(txref(4, 40)));
    }

    #[test]
    fn inverse_no_spend_no_publication_complete_history_is_exposed_on_spend() {
        let k = key02(G_X);
        let mut f = complete();
        spends(&mut f, &p2pkh(&k), 0);
        let c = classify(&p2pkh(&k), &f);
        assert_eq!(c.level, on_spend());
        assert_eq!(c.evidence, vec![Evidence::DerivedConditionNotMet { tip_height: 1000 }]);
    }

    #[test]
    fn derived_genesis_address_is_exposed_by_the_genesis_coinbase_key() {
        // 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa has never been spent from, but
        // its key is in the P2PK output of the genesis coinbase (BIP 362, Rationale).
        let genesis = bitcoin::blockdata::constants::genesis_block(Network::Bitcoin);
        let coinbase = &genesis.txdata[0];
        let mut f = complete();
        f.add_transaction(coinbase, &[None], Some(bmk_core::TxRef { txid: coinbase.compute_txid(), height: 0 }))
            .unwrap();
        let address: Address<_> = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa".parse().unwrap();
        let script = address.require_network(Network::Bitcoin).unwrap().script_pubkey();
        assert_eq!(script, p2pkh(&h(GENESIS_KEY)));
        let pk = bitcoin::PublicKey::from_slice(&h(GENESIS_KEY)).unwrap();
        assert_eq!(ScriptBuf::new_p2pkh(&pk.pubkey_hash()), script);
        let c = classify(&script, &f);
        assert_eq!(c.level, rest());
        match &c.evidence[0] {
            Evidence::Derived { sighting, .. } => {
                assert_eq!(sighting.at.map(|t| t.height), Some(0));
                assert!(matches!(
                    sighting.disclosure,
                    Disclosure::PublishedKey { encoding: KeyEncoding::UncompressedEvenY, .. }
                        | Disclosure::PublishedKey { encoding: KeyEncoding::UncompressedOddY, .. }
                ));
            }
            other => panic!("unexpected evidence {other:?}"),
        }
    }
}

mod p2sh {
    use super::*;

    #[test]
    fn passing_revealed_script_wrapped_script_wrapped_key_and_own_spend() {
        let ms = multisig(2, &[&key02(G_X), &key02(G2_X)]);
        let k = key02(G3_X);
        let mut f = complete();
        f.reveal_script(&ms, Some(txref(1, 10)));
        assert_eq!(
            classify(&p2sh(&ms), &f)
                .evidence
                .iter()
                .filter_map(|e| match e {
                    Evidence::Derived { via, .. } => Some(*via),
                    _ => None,
                })
                .collect::<Vec<_>>(),
            vec![DerivedVia::RevealedScriptHash]
        );
        let c = classify(&p2sh(&p2wsh(&ms).into_bytes()), &f);
        assert_eq!(c.level, rest());
        assert!(c.evidence.iter().any(|e| matches!(e, Evidence::Derived { via: DerivedVia::P2shP2wsh, .. })));
        f.publish_key(&k, false, Some(txref(2, 20)));
        let c = classify(&p2sh(&p2wpkh(&k).into_bytes()), &f);
        assert_eq!(c.level, rest());
        assert!(c.evidence.iter().any(|e| matches!(e, Evidence::Derived { via: DerivedVia::P2shP2wpkh, .. })));
        let other = p2sh(&[0x52]);
        let mut g = partial();
        spends(&mut g, &other, 1);
        assert_eq!(level(&other, &g), rest());
    }

    #[test]
    fn breaking_scripts_outside_spends_do_not_count_as_revealed() {
        let ms = multisig(2, &[&key02(G_X), &key02(G2_X)]);
        // The script pushed in an OP_RETURN output is not revealed.
        let mut op_return = vec![0x6a];
        op_return.extend(push(&ms));
        let mut f = complete();
        f.add_transaction(
            &tx(vec![input(vec![], vec![])], vec![output(spk(op_return))]),
            &[Some(bitcoin::Script::from_bytes(&[0x51]))],
            None,
        )
        .unwrap();
        assert_eq!(level(&p2sh(&ms), &f), on_spend());
        // The same bytes revealed as a leaf do not open P2SH or P2SH-P2WSH.
        let leaf_script = checksig_leaf(&x32(G2_X));
        let mut f = complete();
        f.reveal_leaf(&leaf(leaf_script.clone(), vec![[1; 32]]), None);
        assert_eq!(level(&p2sh(&leaf_script), &f), on_spend());
        assert_eq!(level(&p2sh(&p2wsh(&leaf_script).into_bytes()), &f), on_spend());
        // A redeem script pushed after a truncated push is never decoded.
        let mut script_sig = vec![0x4c, 0xff];
        script_sig.extend(push(&ms));
        let spend = tx(vec![input(script_sig, vec![])], vec![]);
        let mut f = complete();
        f.add_transaction(&spend, &[Some(p2sh(&ms).as_script())], None).unwrap();
        assert_eq!(level(&p2sh(&ms), &f), on_spend());
    }

    #[test]
    fn neutral_unrelated_reveals_do_not_change_the_level() {
        let ms = multisig(2, &[&key02(G_X), &key02(G2_X)]);
        let mut f = complete();
        f.reveal_script(&[0x51], None);
        f.reveal_script(&multisig(1, &[&key02(G3_X)]), None);
        assert_eq!(level(&p2sh(&ms), &f), on_spend());
        let mut g = partial();
        g.reveal_script(&[0x51], None);
        assert_eq!(level(&p2sh(&ms), &g), undetermined());
    }

    #[test]
    fn inverse_nothing_revealed_gives_on_spend_or_undetermined() {
        let ms = multisig(2, &[&key02(G_X), &key02(G2_X)]);
        assert_eq!(level(&p2sh(&ms), &complete()), on_spend());
        assert_eq!(level(&p2sh(&ms), &partial()), undetermined());
    }

    #[test]
    fn derived_commitments_match_rust_bitcoin() {
        let ms = spk(multisig(2, &[&key02(G_X), &key02(G2_X)]));
        assert_eq!(ScriptBuf::new_p2sh(&ms.script_hash()), p2sh(ms.as_bytes()));
        let cpk = bitcoin::CompressedPublicKey::from_slice(&key02(G3_X)).unwrap();
        assert_eq!(Address::p2shwpkh(&cpk, Network::Bitcoin).script_pubkey(), p2sh(&p2wpkh(&key02(G3_X)).into_bytes()));
        assert_eq!(Address::p2shwsh(&ms, Network::Bitcoin).script_pubkey(), p2sh(&p2wsh(ms.as_bytes()).into_bytes()));
        let mut f = complete();
        f.reveal_script(ms.as_bytes(), None);
        f.publish_key(&key02(G3_X), false, None);
        assert_eq!(level(&Address::p2shwsh(&ms, Network::Bitcoin).script_pubkey(), &f), rest());
        assert_eq!(level(&Address::p2shwpkh(&cpk, Network::Bitcoin).script_pubkey(), &f), rest());
    }
}

mod p2wpkh {
    use super::*;

    #[test]
    fn passing_published_key_xonly_key_or_own_spend_gives_exposed_at_rest() {
        let k = key02(G_X);
        let mut f = complete();
        f.publish_key(&k, false, None);
        assert_eq!(level(&p2wpkh(&k), &f), rest());
        // The x-coordinate published as a P2TR output key covers both points.
        let mut f = complete();
        f.add_transaction(
            &tx(vec![input(vec![], vec![])], vec![output(p2tr(&x32(G_X)))]),
            &[Some(bitcoin::Script::from_bytes(&[0x51]))],
            None,
        )
        .unwrap();
        assert_eq!(level(&p2wpkh(&k), &f), rest());
        let mut odd = vec![0x03];
        odd.extend(h(G_X));
        assert_eq!(level(&p2wpkh(&odd), &f), rest());
        let mut f = partial();
        spends(&mut f, &p2wpkh(&k), 1);
        assert_eq!(level(&p2wpkh(&k), &f), rest());
    }

    #[test]
    fn breaking_a_32_byte_witness_item_is_not_a_key_and_bad_programs_are_undetermined() {
        let k = key02(G_X);
        let spend = tx(vec![input(vec![], vec![h(G_X)])], vec![]);
        let mut f = complete();
        f.add_transaction(&spend, &[Some(p2wpkh(&k).as_script())], None).unwrap();
        assert_eq!(level(&p2wpkh(&k), &f), on_spend());
        let mut v0_21 = vec![0x00, 0x15];
        v0_21.extend([0x11; 21]);
        assert_eq!(level(&spk(v0_21), &f), undetermined());
    }

    #[test]
    fn neutral_any_encoding_of_the_point_opens_every_encoding() {
        let enc = six_encodings(&x32(G_X)).unwrap();
        for (_, published) in enc.iter() {
            let mut f = complete();
            f.publish_key(published, false, None);
            for (_, target) in enc.iter() {
                assert_eq!(level(&p2wpkh(target), &f), rest());
            }
        }
    }

    #[test]
    fn inverse_nothing_published_complete_history_is_exposed_on_spend() {
        assert_eq!(level(&p2wpkh(&key02(G_X)), &complete()), on_spend());
        let mut f = complete();
        f.publish_key(&key02(G2_X), false, None);
        assert_eq!(level(&p2wpkh(&key02(G_X)), &f), on_spend());
    }

    #[test]
    fn derived_matches_rust_bitcoin_address() {
        let cpk = bitcoin::CompressedPublicKey::from_slice(&key02(G_X)).unwrap();
        let script = Address::p2wpkh(&cpk, Network::Bitcoin).script_pubkey();
        assert_eq!(script, p2wpkh(&key02(G_X)));
        assert_eq!(ScriptBuf::new_p2wpkh(&cpk.wpubkey_hash()), script);
        assert!(matches!(recognize(script.as_bytes()), ScriptType::P2wpkh { .. }));
    }
}

mod p2wsh {
    use super::*;

    #[test]
    fn passing_revealed_witness_script_nested_reveal_or_own_spend() {
        let ms = multisig(2, &[&key02(G_X), &key02(G2_X)]);
        let spend = tx(vec![input(vec![], vec![vec![], b"sig1".to_vec(), b"sig2".to_vec(), ms.clone()])], vec![]);
        let mut f = complete();
        f.add_transaction(&spend, &[Some(p2wsh(&ms).as_script())], Some(txref(3, 30))).unwrap();
        let c = classify(&p2wsh(&ms), &f);
        assert_eq!(c.level, rest());
        assert!(c
            .evidence
            .iter()
            .any(|e| matches!(e, Evidence::Derived { via: DerivedVia::RevealedWitnessScript, .. })));
        // The same script spent through P2SH-P2WSH opens the native P2WSH output.
        let nested = p2wsh(&ms).into_bytes();
        let spend = tx(vec![input(push(&nested), vec![vec![], b"sig".to_vec(), ms.clone()])], vec![]);
        let mut f = complete();
        f.add_transaction(&spend, &[Some(p2sh(&nested).as_script())], None).unwrap();
        assert_eq!(level(&p2wsh(&ms), &f), rest());
        let mut f = partial();
        spends(&mut f, &p2wsh(&ms), 2);
        assert_eq!(level(&p2wsh(&ms), &f), rest());
    }

    #[test]
    fn breaking_a_witness_item_that_does_not_hash_to_the_program_reveals_nothing() {
        let ms = multisig(2, &[&key02(G_X), &key02(G2_X)]);
        // The matching script is not the last item.
        let spend = tx(vec![input(vec![], vec![ms.clone(), vec![0x51]])], vec![]);
        let mut f = complete();
        f.add_transaction(&spend, &[Some(p2wsh(&ms).as_script())], None).unwrap();
        assert_eq!(level(&p2wsh(&ms), &f), on_spend());
        assert_eq!(level(&p2wsh(&[0x51]), &f), on_spend());
    }

    #[test]
    fn neutral_published_keys_do_not_rebuild_a_hidden_script() {
        let ms = multisig(2, &[&key02(G_X), &key02(G2_X)]);
        let mut f = complete();
        f.publish_key(&key02(G_X), false, None);
        f.publish_key(&key02(G2_X), false, None);
        assert_eq!(level(&p2wsh(&ms), &f), on_spend());
    }

    #[test]
    fn inverse_nothing_revealed_gives_on_spend_or_undetermined() {
        let ms = multisig(2, &[&key02(G_X), &key02(G2_X)]);
        assert_eq!(level(&p2wsh(&ms), &complete()), on_spend());
        assert_eq!(level(&p2wsh(&ms), &partial()), undetermined());
    }

    #[test]
    fn derived_matches_rust_bitcoin_and_a_script_needing_no_signature_discloses() {
        let ms = spk(multisig(2, &[&key02(G_X), &key02(G2_X)]));
        assert_eq!(ScriptBuf::new_p2wsh(&ms.wscript_hash()), p2wsh(ms.as_bytes()));
        let mut f = complete();
        f.reveal_script(&[0x51], None);
        assert_eq!(level(&ScriptBuf::new_p2wsh(&spk(vec![0x51]).wscript_hash()), &f), rest());
    }
}

mod p2tr_key_path {
    use super::*;

    #[test]
    fn passing_valid_output_key_is_exposed_at_rest_with_no_history() {
        let c = classify(&p2tr(&x32(G_X)), &partial());
        assert_eq!(c.level, rest());
        assert_eq!(c.evidence, vec![Evidence::StructuralPublicKey { valid_keys: 1 }]);
    }

    #[test]
    fn breaking_invalid_output_keys_and_other_v1_programs_are_undetermined() {
        assert_eq!(level(&p2tr(&[0xff; 32]), &complete()), undetermined());
        let p = x32("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f");
        assert_eq!(level(&p2tr(&p), &complete()), undetermined());
        assert_eq!(level(&spk(h("51024e73")), &complete()), undetermined());
    }

    #[test]
    fn neutral_history_and_published_keys_do_not_change_the_level() {
        let out = p2tr(&x32(G_X));
        let mut f = complete();
        spends(&mut f, &out, 4);
        f.publish_key(&key02(G_X), false, None);
        assert_eq!(level(&out, &f), rest());
        assert_eq!(level(&out, &partial()), rest());
    }

    #[test]
    fn inverse_other_lengths_are_not_p2tr() {
        let mut v1_31 = vec![0x51, 0x1f];
        v1_31.extend(&h(G_X)[..31]);
        assert_eq!(level(&spk(v1_31), &complete()), undetermined());
    }

    #[test]
    fn derived_bip86_tweaked_output_from_rust_bitcoin() {
        let secp = Secp256k1::verification_only();
        let internal = XOnlyPublicKey::from_slice(&h(G2_X)).unwrap();
        let script = ScriptBuf::new_p2tr(&secp, internal, None);
        assert!(script.is_p2tr());
        let c = classify(&script, &partial());
        assert!(matches!(c.script_type, ScriptType::P2tr { .. }));
        assert_eq!(c.level, rest());
    }
}

mod p2tr_script_path {
    use super::*;

    fn script_path_spend(witness: Vec<Vec<u8>>) -> EvidenceIndex {
        let mut f = complete();
        let spend = tx(vec![input(vec![], witness)], vec![]);
        f.add_transaction(&spend, &[Some(p2tr(&x32(G_X)).as_script())], Some(txref(6, 60))).unwrap();
        f
    }

    #[test]
    fn passing_publishes_the_internal_key_and_reveals_the_leaf_and_path() {
        let g2 = x32(G2_X);
        let lf = leaf(checksig_leaf(&g2), vec![[0x33; 32]]);
        let root = *lf.node_hashes().last().unwrap();
        let genesis_x: [u8; 32] = h(GENESIS_KEY)[1..33].try_into().unwrap();
        let f = script_path_spend(vec![
            b"sig".to_vec(),
            genesis_x.to_vec(),
            checksig_leaf(&g2),
            control_p2tr(&x32(G3_X), &[[0x33; 32]]),
        ]);
        // A 32-byte witness argument that is a valid x-coordinate is published.
        let genesis_compressed = six_encodings(&genesis_x).unwrap()[0].1.clone();
        assert_eq!(level(&p2wpkh(&genesis_compressed), &f), rest());
        // The internal key (3G) is published: its hash forms are exposed, in
        // every encoding (here compressed, uncompressed and hybrid).
        let g3 = six_encodings(&x32(G3_X)).unwrap();
        assert_eq!(level(&p2wpkh(&key02(G3_X)), &f), rest());
        assert_eq!(level(&p2pkh(&g3[3].1), &f), rest());
        assert_eq!(level(&p2pkh(&g3[4].1), &f), rest());
        // The leaf and path give the root of a P2MR output.
        let c = classify(&p2mr(&root), &f);
        assert_eq!(c.level, rest());
        match &c.evidence[0] {
            Evidence::Derived { via: DerivedVia::RevealedLeafPath, sighting } => {
                assert_eq!(sighting.at, Some(txref(6, 60)));
                assert!(matches!(sighting.disclosure, Disclosure::RevealedLeaf { depth: 1, leaf_version: 0xc0, .. }));
            }
            other => panic!("unexpected evidence {other:?}"),
        }
        // The leaf's own key (2G) is published too.
        assert_eq!(level(&p2pkh(&key02(G2_X)), &f), rest());
    }

    #[test]
    fn breaking_malformed_control_blocks_reveal_nothing() {
        let g2 = x32(G2_X);
        let mut long_control = control_p2tr(&x32(G3_X), &[]);
        long_control.push(0);
        let mut too_deep = control_p2tr(&x32(G3_X), &[]);
        too_deep.extend(vec![0x44; 32 * 129]);
        for witness in [
            vec![checksig_leaf(&g2), long_control],
            vec![checksig_leaf(&g2)],
            vec![checksig_leaf(&g2), too_deep],
            vec![checksig_leaf(&g2), vec![0xc0; 20]],
        ] {
            let f = script_path_spend(witness);
            assert_eq!(level(&p2wpkh(&key02(G3_X)), &f), on_spend());
            assert_eq!(level(&p2mr(&leaf(checksig_leaf(&g2), vec![]).leaf_hash()), &f), on_spend());
        }
        // An internal key that is not on the curve is not published, but the leaf is still revealed.
        let f = script_path_spend(vec![checksig_leaf(&g2), control_p2tr(&[0xff; 32], &[])]);
        assert_eq!(level(&p2mr(&leaf(checksig_leaf(&g2), vec![]).leaf_hash()), &f), rest());
    }

    #[test]
    fn passing_a_control_block_with_128_path_hashes_still_reveals_its_leaf() {
        // m = 128 is the largest path BIP 341 and BIP 362 allow.
        let g2 = x32(G2_X);
        let control = control_p2tr(&x32(G3_X), &path_of(128));
        assert_eq!(control.len(), 33 + 32 * 128);
        let f = script_path_spend(vec![checksig_leaf(&g2), control]);
        let root = *leaf(checksig_leaf(&g2), path_of(128)).node_hashes().last().unwrap();
        let c = classify(&p2mr(&root), &f);
        assert_eq!(c.level, rest());
        assert!(matches!(
            &c.evidence[0],
            Evidence::Derived { sighting, .. } if matches!(sighting.disclosure, Disclosure::RevealedLeaf { depth: 128, .. })
        ));
        assert_eq!(level(&p2wpkh(&key02(G3_X)), &f), rest());
    }

    #[test]
    fn neutral_an_annex_does_not_change_what_is_revealed() {
        let g2 = x32(G2_X);
        let control = control_p2tr(&x32(G3_X), &[[0x33; 32]]);
        let plain = extract(
            &tx(vec![input(vec![], vec![checksig_leaf(&g2), control.clone()])], vec![]),
            &[Some(p2tr(&x32(G_X)).as_script())],
        )
        .unwrap();
        let annexed = extract(
            &tx(vec![input(vec![], vec![checksig_leaf(&g2), control, b"\x50annex".to_vec()])], vec![]),
            &[Some(p2tr(&x32(G_X)).as_script())],
        )
        .unwrap();
        assert_eq!(plain, annexed);
        assert_eq!(plain.revealed_leaves.len(), 1);
    }

    #[test]
    fn inverse_a_key_path_spend_reveals_no_leaf_and_no_internal_key() {
        let f = script_path_spend(vec![vec![0x22; 64]]);
        assert_eq!(level(&p2wpkh(&key02(G3_X)), &f), on_spend());
        let reveal = revealed_by_script_path(ScriptPath::Taproot, &[&[0x22; 64]]);
        assert!(reveal.is_none());
    }

    #[test]
    fn derived_control_block_from_rust_bitcoin_taproot_builder() {
        let secp = Secp256k1::verification_only();
        let internal = XOnlyPublicKey::from_slice(&h(G3_X)).unwrap();
        let script_a = spk(checksig_leaf(&x32(G_X)));
        let script_b = spk(checksig_leaf(&x32(G2_X)));
        let info = TaprootBuilder::new()
            .add_leaf(1, script_a.clone())
            .unwrap()
            .add_leaf(1, script_b)
            .unwrap()
            .finalize(&secp, internal)
            .unwrap();
        let control = info.control_block(&(script_a.clone(), LeafVersion::TapScript)).unwrap().serialize();
        let reveal = revealed_by_script_path(ScriptPath::Taproot, &[script_a.as_bytes(), &control]).unwrap();
        assert_eq!(reveal.internal_key, Some(internal.serialize()));
        let root = info.merkle_root().unwrap().to_byte_array();
        assert_eq!(*reveal.leaf.node_hashes().last().unwrap(), root);
        assert_eq!(
            reveal.leaf.leaf_hash(),
            TapLeafHash::from_script(&script_a, LeafVersion::TapScript).to_byte_array()
        );
        // That root, moved to a P2MR output, is exposed once the P2TR spend is confirmed.
        let mut f = complete();
        f.reveal_leaf(&reveal.leaf, None);
        assert_eq!(level(&p2mr(&root), &f), rest());
    }
}

mod p2mr {
    use super::*;

    #[test]
    fn neutral_a_depth_zero_leaf_spent_with_its_signature_reveals_its_root_as_before() {
        // BIP 360 0.13.0 runs a depth-zero leaf like any other, so its spend now carries a
        // signature before the script and the one-byte control block; the leaf is revealed all
        // the same.
        let script = checksig_leaf(&x32(G2_X));
        let depth_zero = leaf(script.clone(), vec![]).leaf_hash();
        let spend = tx(vec![input(vec![], vec![vec![0x11; 64], script, vec![0xc1]])], vec![]);
        let mut f = complete();
        f.add_transaction(&spend, &[Some(p2mr(&depth_zero).as_script())], None).unwrap();
        assert_eq!(level(&p2mr(&depth_zero), &f), rest());
    }

    #[test]
    fn derived_the_texts_state_the_bip_360_version_of_the_code() {
        assert_eq!(bmk_core::BIP360_VERSION, "0.13.0");
        for (name, text) in [
            ("README.md", include_str!("../../../README.md")),
            ("THREAT-MODEL.md", include_str!("../../../THREAT-MODEL.md")),
            ("classify.rs", include_str!("../src/classify.rs")),
        ] {
            assert!(
                text.contains(bmk_core::BIP360_VERSION),
                "{name} does not name BIP 360 {}",
                bmk_core::BIP360_VERSION
            );
            assert!(!text.contains("0.12.1"), "{name} still names BIP 360 0.12.1");
        }
    }

    #[test]
    fn passing_leaf_and_path_revealed_elsewhere_rebuild_the_root_and_branches() {
        let lf = leaf(checksig_leaf(&x32(G2_X)), vec![[0x01; 32], [0x02; 32]]);
        let nodes = lf.node_hashes();
        let mut f = complete();
        f.reveal_leaf(&lf, Some(txref(8, 80)));
        for (depth, node) in nodes.iter().enumerate() {
            let c = classify(&p2mr(node), &f);
            assert_eq!(c.level, rest(), "depth {depth}");
            assert!(matches!(
                &c.evidence[0],
                Evidence::Derived { sighting, .. }
                    if matches!(sighting.disclosure, Disclosure::RevealedLeaf { depth: d, .. } if usize::from(d) == depth)
            ));
        }
        // The same leaf revealed by a confirmed P2MR spend of another output.
        let spend =
            tx(vec![input(vec![], vec![b"sig".to_vec(), lf.script().to_vec(), control_p2mr(lf.path())])], vec![]);
        let mut g = complete();
        g.add_transaction(&spend, &[Some(p2mr(&[0x99; 32]).as_script())], Some(txref(8, 81))).unwrap();
        assert_eq!(level(&p2mr(nodes.last().unwrap()), &g), rest());
    }

    #[test]
    fn passing_a_control_block_with_128_path_hashes_still_reveals_its_leaf() {
        // m = 128 is the largest path BIP 360 and BIP 362 allow; 129 is refused.
        let script = checksig_leaf(&x32(G2_X));
        let root = *leaf(script.clone(), path_of(128)).node_hashes().last().unwrap();
        let control = control_p2mr(&path_of(128));
        assert_eq!(control.len(), 1 + 32 * 128);
        let spend = tx(vec![input(vec![], vec![script, control])], vec![]);
        let mut f = complete();
        f.add_transaction(&spend, &[Some(p2mr(&[0x99; 32]).as_script())], None).unwrap();
        assert_eq!(level(&p2mr(&root), &f), rest());
        assert!(bmk_core::leaf::RevealedLeaf::new(0xc0, vec![0x51], path_of(128)).is_ok());
        assert!(bmk_core::leaf::RevealedLeaf::new(0xc0, vec![0x51], path_of(129)).is_err());
    }

    #[test]
    fn breaking_bad_control_bytes_paths_and_bare_counts_never_give_exposed_at_rest() {
        let script = checksig_leaf(&x32(G2_X));
        let depth_zero = leaf(script.clone(), vec![]).leaf_hash();
        let spend = tx(vec![input(vec![], vec![script.clone(), vec![0xc0]])], vec![]);
        let mut f = complete();
        f.add_transaction(&spend, &[Some(p2mr(&depth_zero).as_script())], None).unwrap();
        assert_eq!(level(&p2mr(&depth_zero), &f), on_spend());
        let mut deep = vec![0xc1];
        deep.extend(vec![0x44; 32 * 129]);
        let spend = tx(vec![input(vec![], vec![script, deep])], vec![]);
        let mut f = complete();
        f.add_transaction(&spend, &[Some(p2mr(&depth_zero).as_script())], None).unwrap();
        assert_eq!(level(&p2mr(&depth_zero), &f), on_spend());
        let mut f = partial();
        spends(&mut f, &p2mr(&depth_zero), 5);
        let c = classify(&p2mr(&depth_zero), &f);
        assert_eq!(c.level, undetermined());
        assert_eq!(c.evidence, vec![Evidence::PartialHistory { spend_count: Some(5) }]);
    }

    #[test]
    fn neutral_a_published_leaf_key_or_unknown_leaf_version_changes_nothing_extra() {
        let lf = leaf(checksig_leaf(&x32(G2_X)), vec![[0x09; 32]]);
        let root = *lf.node_hashes().last().unwrap();
        let mut f = complete();
        f.publish_key(&key02(G2_X), false, None);
        assert_eq!(level(&p2mr(&root), &f), on_spend());
        // Under the rules implemented, a leaf of an unknown version still discloses.
        let future = bmk_core::leaf::RevealedLeaf::new(0xc2, checksig_leaf(&x32(G2_X)), vec![[0x09; 32]]).unwrap();
        let mut f = complete();
        f.reveal_leaf(&future, None);
        assert_eq!(level(&p2mr(future.node_hashes().last().unwrap()), &f), rest());
    }

    #[test]
    fn inverse_siblings_do_not_match_and_counts_with_complete_history_give_on_spend() {
        let sibling = [0x0a; 32];
        let lf = leaf(checksig_leaf(&x32(G2_X)), vec![sibling]);
        let mut f = complete();
        f.reveal_leaf(&lf, None);
        assert_eq!(level(&p2mr(&sibling), &f), on_spend());
        let mut g = complete();
        spends(&mut g, &p2mr(&sibling), 3);
        assert_eq!(level(&p2mr(&sibling), &g), on_spend());
    }

    #[test]
    fn derived_root_matches_rust_bitcoin_and_the_long_leaf_vector() {
        let script = spk(checksig_leaf(&x32(G2_X)));
        let sibling = [0x77; 32];
        let lf = leaf(script.to_bytes(), vec![sibling]);
        let ours = *lf.node_hashes().last().unwrap();
        let theirs = TapNodeHash::from_node_hashes(
            TapNodeHash::from(TapLeafHash::from_script(&script, LeafVersion::TapScript)),
            TapNodeHash::from_byte_array(sibling),
        );
        assert_eq!(ours, theirs.to_byte_array());
        // A 253-byte leaf needs the CompactSize fd fd 00 (reference vector E-z).
        let long = leaf([vec![0x61; 252], vec![0x51]].concat(), vec![]);
        assert_eq!(long.leaf_hash(), x32("81b9997148ec31ee086c9ab98247787b46490839ca993367c18414b061703a94"));
        assert_eq!(
            long.leaf_hash(),
            TapLeafHash::from_script(&spk([vec![0x61; 252], vec![0x51]].concat()), LeafVersion::TapScript)
                .to_byte_array()
        );
    }
}

mod other_witness_and_nonstandard {
    use super::*;

    #[test]
    fn passing_unassigned_programs_and_nonstandard_scripts_are_undetermined() {
        for s in [
            "60285fbf4c95ba1cba1cba1cba1cba1cba1cba1cba1cba1cba1cba1cba1cba1cba1cba1cba1cba1cba1c",
            "5210751e76e8199196d454941c45d1b3a323",
            "51024e73",
            "00021122",
            "6a",
            "",
            "ac",
        ] {
            let c = classify(&spk(h(s)), &complete());
            assert_eq!(c.level, undetermined(), "{s}");
            assert_eq!(c.evidence, vec![Evidence::UnrecognizedScript], "{s}");
        }
    }

    #[test]
    fn breaking_random_scripts_never_panic_and_follow_recognition() {
        let mut rng = Rng::new(362);
        let f = complete();
        for _ in 0..20_000 {
            let s = spk(rng.script());
            let c = classify(&s, &f);
            match c.script_type {
                ScriptType::WitnessUnknown { .. } | ScriptType::NonStandard => assert_eq!(c.level, undetermined()),
                ScriptType::P2pkh { .. }
                | ScriptType::P2sh { .. }
                | ScriptType::P2wpkh { .. }
                | ScriptType::P2wsh { .. }
                | ScriptType::P2mr { .. } => {
                    assert_eq!(c.level, on_spend())
                }
                _ => assert!(c.level == rest() || c.level == undetermined()),
            }
            assert_ne!(c.level, Level::NotExposed);
        }
    }

    #[test]
    fn neutral_no_evidence_makes_an_unrecognized_type_exposed() {
        let unknown = spk(h("5210751e76e8199196d454941c45d1b3a323"));
        let mut f = complete();
        spends(&mut f, &unknown, 9);
        f.publish_key(&key02(G_X), false, None);
        f.reveal_script(&[0x51], None);
        assert_eq!(level(&unknown, &f), undetermined());
        let mut op_return = vec![0x6a];
        op_return.extend(push(&key02(G_X)));
        assert_eq!(level(&spk(op_return), &f), undetermined());
    }

    #[test]
    fn inverse_assigned_programs_are_recognized() {
        assert!(matches!(recognize(&p2wpkh(&key02(G_X)).into_bytes()), ScriptType::P2wpkh { .. }));
        assert!(matches!(recognize(&p2wsh(&[0x51]).into_bytes()), ScriptType::P2wsh { .. }));
        assert!(matches!(recognize(&p2tr(&x32(G_X)).into_bytes()), ScriptType::P2tr { .. }));
        assert!(matches!(recognize(&p2mr(&[1; 32]).into_bytes()), ScriptType::P2mr { .. }));
    }

    #[test]
    fn derived_witness_program_detection_agrees_with_rust_bitcoin() {
        let mut rng = Rng::new(141);
        let mut checked = 0;
        for _ in 0..20_000 {
            let len = 4 + rng.below(39) as usize;
            let mut s = rng.bytes(len);
            if rng.below(2) == 0 {
                s[0] = [0x00, 0x51, 0x52, 0x60, 0x4f][rng.below(5) as usize];
                s[1] = (len - 2) as u8;
            }
            let ours = witness_program(&s).map(|(v, p)| (v, p.to_vec()));
            let theirs = spk(s.clone()).witness_version().map(|v| (v.to_num(), s[2..].to_vec()));
            assert_eq!(ours, theirs, "{s:02x?}");
            checked += 1;
        }
        assert_eq!(checked, 20_000);
    }
}

mod published_key_encodings {
    use super::*;
    use num_bigint::BigUint;
    use num_traits::{One, Zero};

    #[test]
    fn passing_an_xonly_key_opens_all_six_encodings_and_their_wrappers() {
        let mut f = complete();
        assert!(f.publish_key(&h(G_X), true, None));
        for (_, e) in six_encodings(&x32(G_X)).unwrap().iter() {
            assert_eq!(level(&p2pkh(e), &f), rest());
            assert_eq!(level(&p2wpkh(e), &f), rest());
            assert_eq!(level(&p2sh(&p2wpkh(e).into_bytes()), &f), rest());
        }
    }

    #[test]
    fn breaking_invalid_encodings_are_ignored() {
        let mut f = complete();
        let good = six_encodings(&x32(G_X)).unwrap();
        let mut wrong_parity = good[4].1.clone();
        wrong_parity[0] = 0x07;
        let mut off_curve = good[2].1.clone();
        off_curve[64] ^= 1;
        let mut prefix_05 = good[0].1.clone();
        prefix_05[0] = 0x05;
        let mut compressed_04 = good[0].1.clone();
        compressed_04[0] = 0x04;
        let mut non_residue = [0u8; 32];
        non_residue[31] = 5;
        for bad in [wrong_parity, off_curve, prefix_05, compressed_04, non_residue.to_vec(), vec![0x02; 20]] {
            assert!(!f.publish_key(&bad, true, None), "{bad:02x?}");
        }
        assert_eq!(f.ignored_keys(), 6);
        assert_eq!(f.lookup_count(), 0);
        assert_eq!(level(&p2pkh(&key02(G_X)), &f), on_spend());
    }

    #[test]
    fn neutral_every_encoding_of_a_point_gives_the_same_lookups() {
        let reference = {
            let mut f = complete();
            f.publish_key(&h(G_X), true, None);
            f
        };
        for (_, e) in six_encodings(&x32(G_X)).unwrap().iter() {
            let mut f = complete();
            f.publish_key(e, false, None);
            assert_eq!(f.lookup_count(), reference.lookup_count());
            for (_, target) in six_encodings(&x32(G_X)).unwrap().iter() {
                let q = Lookup::KeyHash(bmk_core::hashes::hash160(target));
                assert_eq!(f.lookup(&q), reference.lookup(&q));
            }
        }
    }

    #[test]
    fn inverse_other_points_and_32_byte_script_sig_pushes_do_not_open_it() {
        let mut f = complete();
        f.publish_key(&key02(G3_X), false, None);
        assert_eq!(level(&p2pkh(&key02(G_X)), &f), on_spend());
        let spend = tx(vec![input(push(&h(G_X)), vec![])], vec![output(spk(push(&h(G_X))))]);
        let mut f = complete();
        f.add_transaction(&spend, &[Some(bitcoin::Script::from_bytes(&[0x51]))], None).unwrap();
        assert_eq!(level(&p2wpkh(&key02(G_X)), &f), on_spend());
    }

    #[test]
    fn derived_six_encodings_match_an_independent_big_integer_computation() {
        let p = BigUint::parse_bytes(b"fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f", 16).unwrap();
        for x_hex in [G_X, G2_X, G3_X, &h(GENESIS_KEY)[1..33].iter().map(|b| format!("{b:02x}")).collect::<String>()] {
            let x = BigUint::parse_bytes(x_hex.as_bytes(), 16).unwrap();
            let rhs = (x.modpow(&BigUint::from(3u8), &p) + BigUint::from(7u8)) % &p;
            let y = rhs.modpow(&((&p + BigUint::one()) >> 2), &p);
            assert_eq!(y.modpow(&BigUint::from(2u8), &p), rhs, "x is on the curve");
            let (even, odd) = if (&y % 2u8).is_zero() { (y.clone(), &p - &y) } else { (&p - &y, y.clone()) };
            let be = |n: &BigUint| {
                let b = n.to_bytes_be();
                let mut out = vec![0u8; 32 - b.len()];
                out.extend(b);
                out
            };
            let xb = be(&x);
            let expected = [
                [vec![0x02], xb.clone()].concat(),
                [vec![0x03], xb.clone()].concat(),
                [vec![0x04], xb.clone(), be(&even)].concat(),
                [vec![0x04], xb.clone(), be(&odd)].concat(),
                [vec![0x06], xb.clone(), be(&even)].concat(),
                [vec![0x07], xb.clone(), be(&odd)].concat(),
            ];
            let ours: Vec<Vec<u8>> = six_encodings(&x32(&xb.iter().map(|b| format!("{b:02x}")).collect::<String>()))
                .unwrap()
                .iter()
                .map(|(_, e)| e.clone())
                .collect();
            assert_eq!(ours, expected.to_vec());
            for e in &expected {
                assert_eq!(sec_key_x(e).map(|k| k.to_vec()), Some(xb.clone()));
            }
            assert_eq!(xonly_key_x(&xb).map(|k| k.to_vec()), Some(xb.clone()));
        }
    }
}

mod partial_history {
    use super::*;

    fn hash_outputs() -> Vec<ScriptBuf> {
        let ms = multisig(2, &[&key02(G_X), &key02(G2_X)]);
        vec![p2pkh(&key02(G_X)), p2wpkh(&key02(G_X)), p2sh(&ms), p2wsh(&ms), p2mr(&[0x42; 32])]
    }

    #[test]
    fn passing_partial_history_without_evidence_is_undetermined() {
        for s in hash_outputs() {
            let c = classify(&s, &partial());
            assert_eq!(c.level, undetermined());
            assert_eq!(c.evidence, vec![Evidence::PartialHistory { spend_count: None }]);
        }
    }

    #[test]
    fn breaking_a_zero_count_from_an_address_index_never_gives_on_spend() {
        for s in hash_outputs() {
            let mut f = partial();
            spends(&mut f, &s, 0);
            assert_eq!(level(&s, &f), undetermined());
        }
        let mut f = partial();
        spends(&mut f, &p2mr(&[0x42; 32]), 1);
        assert_eq!(level(&p2mr(&[0x42; 32]), &f), undetermined());
    }

    #[test]
    fn neutral_a_positive_count_is_enough_with_partial_history() {
        for s in hash_outputs().into_iter().take(4) {
            let mut f = partial();
            spends(&mut f, &s, 1);
            assert_eq!(level(&s, &f), rest());
        }
    }

    #[test]
    fn inverse_complete_history_gives_exposed_on_spend() {
        for s in hash_outputs() {
            assert_eq!(level(&s, &complete()), on_spend());
            assert!(complete().history_complete(&s));
            assert!(!partial().history_complete(&s));
        }
    }

    #[test]
    fn derived_adding_evidence_never_lowers_a_level() {
        // Evidence only accumulates: once EXPOSED_AT_REST, always EXPOSED_AT_REST;
        // otherwise the level either stays or becomes EXPOSED_AT_REST.
        let mut rng = Rng::new(7);
        let targets = hash_outputs();
        let mut moved = 0;
        for round in 0..200 {
            let mut f = if round % 2 == 0 { complete() } else { partial() };
            let mut counts = [0u64; 5];
            let mut before: Vec<Level> = targets.iter().map(|t| level(t, &f)).collect();
            for _ in 0..12 {
                match rng.below(4) {
                    0 => {
                        f.publish_key(&[h(G_X), h(G2_X), h(G3_X)][rng.below(3) as usize], true, None);
                    }
                    1 => f.reveal_script(&multisig(2, &[&key02(G_X), &key02(G2_X)]), None),
                    2 => f.reveal_leaf(&leaf(vec![0x51], vec![]), None),
                    _ => {
                        let i = rng.below(5) as usize;
                        counts[i] += rng.below(3);
                        spends(&mut f, &targets[i], counts[i]);
                    }
                }
                let after: Vec<Level> = targets.iter().map(|t| level(t, &f)).collect();
                for (b, a) in before.iter().zip(&after) {
                    assert!(a == b || *a == rest(), "{b:?} became {a:?}");
                    if a != b {
                        moved += 1;
                    }
                }
                before = after;
            }
        }
        assert!(moved > 0, "the random evidence never changed a level");
    }
}

mod p2mr_pre_activation_flag {
    use super::*;

    fn with_activation(active: bool, history: History) -> EvidenceIndex {
        EvidenceIndex::new(Network::Bitcoin, tip(), history, active)
    }

    #[test]
    fn passing_a_v2_32_byte_output_is_flagged_before_activation() {
        let c = classify(&p2mr(&[0x42; 32]), &with_activation(false, History::Complete));
        assert!(c.p2mr_pre_activation);
        assert_eq!(c.level, on_spend());
    }

    #[test]
    fn breaking_other_v2_and_v3_programs_are_not_flagged_and_undetermined() {
        for s in [h("5210751e76e8199196d454941c45d1b3a323"), {
            let mut v = vec![0x53, 0x20];
            v.extend([0x42; 32]);
            v
        }] {
            let c = classify(&spk(s), &with_activation(false, History::Complete));
            assert!(!c.p2mr_pre_activation);
            assert_eq!(c.level, undetermined());
        }
    }

    #[test]
    fn neutral_the_flag_never_changes_the_level() {
        let lf = leaf(vec![0x51], vec![[0x03; 32]]);
        let root = *lf.node_hashes().last().unwrap();
        for history in [History::Complete, History::Partial] {
            for revealed in [false, true] {
                let mut levels = Vec::new();
                for active in [false, true] {
                    let mut f = with_activation(active, history);
                    if revealed {
                        f.reveal_leaf(&lf, None);
                    }
                    levels.push(level(&p2mr(&root), &f));
                }
                assert_eq!(levels[0], levels[1]);
            }
        }
    }

    #[test]
    fn inverse_after_activation_or_for_other_types_no_flag() {
        assert!(!classify(&p2mr(&[0x42; 32]), &with_activation(true, History::Complete)).p2mr_pre_activation);
        for s in [p2tr(&x32(G_X)), p2wsh(&[0x51]), p2pkh(&key02(G_X))] {
            assert!(!classify(&s, &with_activation(false, History::Complete)).p2mr_pre_activation);
        }
    }

    #[test]
    fn derived_a_bc1z_address_round_trips_to_the_same_classification() {
        let script = p2mr(&[0x42; 32]);
        let address = Address::from_script(&script, Network::Bitcoin).unwrap();
        assert!(address.to_string().starts_with("bc1z"));
        let back = address.to_string().parse::<Address<_>>().unwrap().require_network(Network::Bitcoin).unwrap();
        assert_eq!(back.script_pubkey(), script);
        let f = with_activation(false, History::Complete);
        assert_eq!(classify(&back.script_pubkey(), &f), classify(&script, &f));
    }
}

mod p2sh_extraction {
    use super::*;

    fn revealed(prevout: &ScriptBuf, script_sig: Vec<u8>, witness: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
        let t = tx(vec![input(script_sig, witness)], vec![]);
        extract(&t, &[Some(prevout.as_script())]).unwrap().revealed_scripts.into_iter().collect()
    }

    #[test]
    fn passing_the_matching_push_or_small_integer_is_the_redeem_script() {
        let ms = multisig(1, &[&key02(G_X)]);
        assert_eq!(revealed(&p2sh(&ms), [push(b"sig"), push(&ms)].concat(), vec![]), vec![ms.clone()]);
        // Pre-BIP16 form: OP_1 contributes the item 0x01 (reference vector E-w).
        let p2pk_script = p2pk(&key02(G_X)).into_bytes();
        assert_eq!(revealed(&p2sh(&[0x01]), [push(&p2pk_script), vec![0x75, 0x51]].concat(), vec![]), vec![vec![0x01]]);
        // OP_1NEGATE contributes 0x81, OP_0 the empty item.
        assert_eq!(revealed(&p2sh(&[0x81]), vec![0x4f], vec![]), vec![vec![0x81]]);
        assert_eq!(revealed(&p2sh(&[]), vec![0x00], vec![]), vec![Vec::<u8>::new()]);
    }

    #[test]
    fn breaking_no_match_or_a_truncated_script_sig_reveals_nothing() {
        let ms = multisig(1, &[&key02(G_X)]);
        assert!(revealed(&p2sh(&ms), push(b"not it"), vec![]).is_empty());
        assert!(revealed(&p2sh(&ms), [vec![0x4d, 0xff, 0xff], push(&ms)].concat(), vec![]).is_empty());
        assert!(revealed(&p2sh(&ms), vec![], vec![ms.clone()]).is_empty());
    }

    #[test]
    fn neutral_other_opcodes_between_items_are_ignored() {
        // 01 51 01 52 75: pushes 0x51 and 0x52, then OP_DROP (reference vector E-ad).
        assert_eq!(revealed(&p2sh(&[0x51]), h("0151015275"), vec![]), vec![vec![0x51]]);
        assert_eq!(revealed(&p2sh(&[0x52]), h("0151015275"), vec![]), vec![vec![0x52]]);
    }

    #[test]
    fn inverse_a_p2wpkh_redeem_script_reveals_no_witness_script() {
        let redeem = p2wpkh(&key02(G_X)).into_bytes();
        let got = revealed(&p2sh(&redeem), push(&redeem), vec![b"sig".to_vec(), key02(G_X)]);
        assert_eq!(got, vec![redeem]);
        // A P2WSH spend's witness is not read as a P2SH scriptSig.
        let ms = multisig(1, &[&key02(G_X)]);
        assert!(revealed(&p2wsh(&ms), push(&ms), vec![vec![0x51]]).is_empty());
    }

    #[test]
    fn derived_script_decoding_agrees_with_rust_bitcoin() {
        let mut rng = Rng::new(16);
        for _ in 0..20_000 {
            let s = rng.script();
            let ours: Vec<(u8, Option<Vec<u8>>)> =
                decode(&s).instructions.iter().map(|i| (i.opcode, i.data.map(<[u8]>::to_vec))).collect();
            let mut theirs = Vec::new();
            let script = spk(s.clone());
            let mut pos = 0usize;
            for ins in script.instructions() {
                match ins {
                    Ok(bitcoin::script::Instruction::PushBytes(p)) => {
                        theirs.push((s[pos], Some(p.as_bytes().to_vec())));
                        pos +=
                            1 + match s[pos] {
                                0x4c => 1,
                                0x4d => 2,
                                0x4e => 4,
                                _ => 0,
                            } + p.len();
                    }
                    Ok(bitcoin::script::Instruction::Op(op)) => {
                        theirs.push((op.to_u8(), None));
                        pos += 1;
                    }
                    Err(_) => break,
                }
            }
            assert_eq!(ours, theirs, "{s:02x?}");
        }
    }
}

mod off_chain_key_commitment {
    use super::*;

    #[test]
    fn passing_scripts_committing_to_the_key_are_found() {
        let x = x32(G_X);
        for s in [
            p2pk(&key02(G_X)),
            p2pkh(&key02(G_X)),
            p2wpkh(&key02(G_X)),
            p2sh(&p2wpkh(&key02(G_X)).into_bytes()),
            p2tr(&x),
        ] {
            assert!(script_commits_to_key(&s, &x), "{s:?}");
        }
    }

    #[test]
    fn breaking_an_invalid_x_commits_to_nothing() {
        assert!(!script_commits_to_key(&p2tr(&[0xff; 32]), &[0xff; 32]));
    }

    #[test]
    fn neutral_any_encoding_of_the_point_is_found() {
        for (_, e) in six_encodings(&x32(G_X)).unwrap().iter() {
            assert!(script_commits_to_key(&p2pkh(e), &x32(G_X)));
        }
    }

    #[test]
    fn inverse_hidden_scripts_and_other_keys_are_not_found() {
        let x = x32(G_X);
        assert!(!script_commits_to_key(&p2wsh(&multisig(1, &[&key02(G_X)])), &x));
        assert!(!script_commits_to_key(&p2pkh(&key02(G2_X)), &x));
    }

    #[test]
    fn derived_agrees_with_the_classifier_once_the_key_is_published() {
        // Half the scripts are built to commit to G, in every form and
        // encoding; the other half are random. For a hash-committed script,
        // committing to G must be the same as being opened by G's publication;
        // a key form that holds G must be EXPOSED_AT_REST.
        let x = x32(G_X);
        let mut published = complete();
        published.publish_x(&x, None);
        let empty = complete();
        let encodings = six_encodings(&x).unwrap();
        let mut rng = Rng::new(99);
        let (mut committing, mut hash_forms) = (0, 0);
        for _ in 0..2_000 {
            let s = if rng.below(2) == 0 {
                let e = &encodings[rng.below(6) as usize].1;
                match rng.below(6) {
                    0 => p2pkh(e),
                    1 => p2wpkh(e),
                    2 => p2sh(&p2wpkh(e).into_bytes()),
                    3 => p2pk(e),
                    4 => p2tr(&x),
                    _ => spk(multisig(1, &[&key02(G2_X), e])),
                }
            } else {
                spk(rng.script())
            };
            let commits = script_commits_to_key(&s, &x);
            committing += usize::from(commits);
            if recognize(s.as_bytes()).is_hash_committed() {
                hash_forms += 1;
                let opened = level(&s, &empty) == on_spend() && level(&s, &published) == rest();
                assert_eq!(commits, opened, "{s:?}");
            } else if commits {
                assert_eq!(level(&s, &published), rest(), "{s:?}");
            }
        }
        // About half are built to commit, half of those in a hash form.
        assert!(committing >= 800, "only {committing} scripts commit to G");
        assert!(hash_forms >= 400, "only {hash_forms} hash-committed scripts");
    }
}

mod published_key_sources {
    //! Where a key is published (BIP 362, "Published"): whole witness
    //! elements, `scriptSig` pushes (a coinbase's included), 32-byte witness
    //! arguments of script-path spends, and pushes of revealed scripts. These
    //! tests need no file outside the repository.
    use super::*;
    use bitcoin::secp256k1::{Message, SecretKey};
    use bitcoin::{CompressedPublicKey, Transaction, Witness};
    use bmk_core::keys::x_of;

    fn confirmed(t: &Transaction, prevouts: &[Option<&bitcoin::Script>]) -> EvidenceIndex {
        let mut f = complete();
        f.add_transaction(t, prevouts, Some(txref(0x21, 700))).unwrap();
        f
    }

    fn opened_at(c: &bmk_core::Classification) -> Option<bmk_core::TxRef> {
        match c.evidence.first() {
            Some(Evidence::Derived { sighting, .. }) => sighting.at,
            _ => None,
        }
    }

    #[test]
    fn passing_witness_elements_coinbase_pushes_script_path_arguments_and_revealed_scripts_publish() {
        // A P2WPKH spend: [signature, key]. Nothing else carries the key.
        let k = key02(G_X);
        let f = confirmed(
            &tx(vec![input(vec![], vec![b"sig".to_vec(), k.clone()])], vec![]),
            &[Some(p2wpkh(&k).as_script())],
        );
        for s in [p2pkh(&k), p2sh(&p2wpkh(&k).into_bytes())] {
            let c = classify(&s, &f);
            assert_eq!(c.level, rest());
            assert_eq!(opened_at(&c), Some(txref(0x21, 700)));
        }
        // A P2SH-P2WPKH spend: the scriptSig pushes the redeem script, the witness the key.
        let k2 = key02(G2_X);
        let redeem = p2wpkh(&k2).into_bytes();
        let f = confirmed(
            &tx(vec![input(push(&redeem), vec![b"sig".to_vec(), k2.clone()])], vec![]),
            &[Some(p2sh(&redeem).as_script())],
        );
        assert_eq!(level(&p2pkh(&k2), &f), rest());
        assert_eq!(level(&p2wpkh(&k2), &f), rest());
        // A coinbase whose scriptSig pushes a key.
        let k3 = key02(G3_X);
        let coinbase = tx(vec![coinbase_input([push(&[0x01, 0x02, 0x03]), push(&k3)].concat())], vec![]);
        let f = confirmed(&coinbase, &[None]);
        assert_eq!(level(&p2pkh(&k3), &f), rest());
        // A 32-byte witness argument of a P2MR script-path spend (3G; the leaf holds 2G).
        let script = checksig_leaf(&x32(G2_X));
        let lf = leaf(script.clone(), vec![[0x31; 32]]);
        let f = confirmed(
            &tx(vec![input(vec![], vec![h(G3_X), script, control_p2mr(lf.path())])], vec![]),
            &[Some(p2mr(lf.node_hashes().last().unwrap()).as_script())],
        );
        assert_eq!(level(&p2wpkh(&key02(G3_X)), &f), rest());
        // A revealed 2-of-2 witness script publishes both of its keys.
        let ms = multisig(2, &[&key02(G_X), &key02(G2_X)]);
        let f = confirmed(
            &tx(vec![input(vec![], vec![vec![], b"s1".to_vec(), b"s2".to_vec(), ms.clone()])], vec![]),
            &[Some(p2wsh(&ms).as_script())],
        );
        assert_eq!(level(&p2pkh(&key02(G_X)), &f), rest());
        assert_eq!(level(&p2wpkh(&key02(G2_X)), &f), rest());
        // The same through revealed_scripts of the index, without a transaction.
        let mut g = complete();
        g.reveal_script(&ms, None);
        assert_eq!(level(&p2pkh(&key02(G2_X)), &g), rest());
    }

    #[test]
    fn breaking_32_byte_items_and_invalid_keys_outside_script_paths_publish_nothing() {
        let x = h(G_X);
        let mut off_curve = vec![0x02];
        off_curve.extend([0xff; 32]);
        let other = p2wpkh(&key02(G2_X));
        for (script_sig, witness) in [
            (vec![], vec![b"sig".to_vec(), x.clone()]),
            (push(&x), vec![]),
            (vec![], vec![b"sig".to_vec(), off_curve.clone()]),
            (push(&off_curve), vec![]),
        ] {
            let f = confirmed(&tx(vec![input(script_sig, witness)], vec![]), &[Some(other.as_script())]);
            assert_eq!(level(&p2wpkh(&key02(G_X)), &f), on_spend());
            assert_eq!(level(&p2pkh(&key02(G_X)), &f), on_spend());
        }
        // A 32-byte item in a P2WSH witness is not an x-only key.
        let script = vec![0x75, 0x51];
        let f = confirmed(
            &tx(vec![input(vec![], vec![x.clone(), script.clone()])], vec![]),
            &[Some(p2wsh(&script).as_script())],
        );
        assert_eq!(level(&p2wpkh(&key02(G_X)), &f), on_spend());
        // A coinbase pushing a 32-byte x-coordinate publishes nothing.
        let f = confirmed(&tx(vec![coinbase_input(push(&x))], vec![]), &[None]);
        assert_eq!(level(&p2pkh(&key02(G_X)), &f), on_spend());
    }

    #[test]
    fn neutral_where_a_key_appears_and_how_often_do_not_change_what_it_opens() {
        let k = key02(G_X);
        let sources: Vec<(Transaction, ScriptBuf)> = vec![
            (tx(vec![input(vec![], vec![b"sig".to_vec(), k.clone()])], vec![]), p2wpkh(&k)),
            (tx(vec![input([push(b"sig"), push(&k)].concat(), vec![])], vec![]), p2pkh(&k)),
            (tx(vec![input(vec![], vec![])], vec![output(p2pk(&k))]), spk(vec![0x51])),
            (tx(vec![coinbase_input(push(&k))], vec![]), spk(vec![0x51])),
        ];
        for (t, prevout) in &sources {
            let coinbase = t.input[0].previous_output.is_null();
            let f = confirmed(t, &[(!coinbase).then_some(prevout.as_script())]);
            for s in [p2pkh(&k), p2wpkh(&k), p2sh(&p2wpkh(&k).into_bytes())] {
                assert_eq!(level(&s, &f), rest());
            }
        }
        // The same transaction added twice gives the same index.
        let (t, prevout) = &sources[0];
        let once = confirmed(t, &[Some(prevout.as_script())]);
        let mut twice = once.clone();
        twice.add_transaction(t, &[Some(prevout.as_script())], Some(txref(0x21, 700))).unwrap();
        assert_eq!(once.lookup_count(), twice.lookup_count());
        assert_eq!(classify(&p2pkh(&k), &once), classify(&p2pkh(&k), &twice));
    }

    #[test]
    fn inverse_a_published_key_opens_only_the_hash_forms_of_its_own_point() {
        let k = key02(G_X);
        let f = confirmed(
            &tx(vec![input(vec![], vec![b"sig".to_vec(), k.clone()])], vec![]),
            &[Some(p2wpkh(&k).as_script())],
        );
        for other in [key02(G2_X), key02(G3_X)] {
            assert_eq!(level(&p2pkh(&other), &f), on_spend());
            assert_eq!(level(&p2wpkh(&other), &f), on_spend());
        }
        // No script is rebuilt from the key alone.
        assert_eq!(level(&p2wsh(&multisig(1, &[&k])), &f), on_spend());
        assert_eq!(level(&p2sh(&multisig(1, &[&k])), &f), on_spend());
    }

    #[test]
    fn derived_a_witness_built_by_rust_bitcoin_publishes_the_key_rust_bitcoin_hashes() {
        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(&[0x42; 32]).unwrap();
        let pk = CompressedPublicKey(sk.public_key(&secp));
        let signature = bitcoin::ecdsa::Signature::sighash_all(secp.sign_ecdsa(&Message::from_digest([7; 32]), &sk));
        let spent = ScriptBuf::new_p2wpkh(&pk.wpubkey_hash());
        let mut spend = tx(vec![input(vec![], vec![])], vec![]);
        spend.input[0].witness = Witness::p2wpkh(&signature, &pk.0);
        let extracted = extract(&spend, &[Some(spent.as_script())]).unwrap();
        assert_eq!(extracted.direct_keys.iter().copied().collect::<Vec<_>>(), vec![x_of(&pk.0)]);
        let f = confirmed(&spend, &[Some(spent.as_script())]);
        assert_eq!(level(&Address::p2pkh(pk, Network::Bitcoin).script_pubkey(), &f), rest());
        assert_eq!(level(&Address::p2shwpkh(&pk, Network::Bitcoin).script_pubkey(), &f), rest());
        assert_eq!(level(&Address::p2wpkh(&pk, Network::Bitcoin).script_pubkey(), &f), rest());
    }
}

mod levels_and_actions {
    //! The action key of each level (BIP 362, Appendix A).
    use super::*;
    use bmk_core::Action;
    use serde_json::json;
    use std::str::FromStr;

    const TEXT_VECTORS: &str = include_str!("../../../vectors/bip362-0.8.1-text.json");

    #[test]
    fn passing_each_level_carries_its_appendix_a_action_key() {
        assert_eq!(Level::ExposedAtRest.action(), Action::Migrate);
        assert_eq!(Level::ExposedOnSpend.action(), Action::SweepWhenSpending);
        assert_eq!(Level::NotExposed.action(), Action::NoAction);
        assert_eq!(Level::Undetermined.action(), Action::Migrate);
        for (facts, script, expected) in [
            (complete(), p2pk(&key02(G_X)), (Level::ExposedAtRest, Action::Migrate)),
            (complete(), p2pkh(&key02(G_X)), (Level::ExposedOnSpend, Action::SweepWhenSpending)),
            (partial(), p2pkh(&key02(G_X)), (Level::Undetermined, Action::Migrate)),
        ] {
            let c = classify(&script, &facts);
            assert_eq!((c.level, c.action()), expected);
        }
    }

    #[test]
    fn breaking_unknown_level_and_action_names_are_refused() {
        for name in ["", "exposed_at_rest", "EXPOSED", "NOT EXPOSED", "EXPOSED_AT_REST ", "MIGRATE", "EXPOSED_ON"] {
            assert!(Level::from_str(name).is_err(), "{name:?}");
            assert!(serde_json::from_value::<Level>(json!(name)).is_err(), "{name:?}");
        }
        for name in ["", "migrate", "SWEEP", "NO_ACTION", "EXPOSED_AT_REST"] {
            assert!(serde_json::from_value::<Action>(json!(name)).is_err(), "{name:?}");
        }
    }

    #[test]
    fn neutral_names_agree_across_as_str_display_and_serde_and_the_order_is_fixed() {
        assert_eq!(Level::ALL, [Level::ExposedAtRest, Level::ExposedOnSpend, Level::NotExposed, Level::Undetermined]);
        for level in Level::ALL {
            let name = level.as_str();
            assert_eq!(level.to_string(), name);
            assert_eq!(serde_json::to_value(level).unwrap(), json!(name));
            assert_eq!(Level::from_str(name).unwrap(), level);
            assert_eq!(serde_json::from_value::<Level>(json!(name)).unwrap(), level);
            let action = level.action();
            assert_eq!(action.to_string(), action.as_str());
            assert_eq!(serde_json::to_value(action).unwrap(), json!(action.as_str()));
            assert_eq!(serde_json::from_value::<Action>(json!(action.as_str())).unwrap(), action);
        }
    }

    #[test]
    fn inverse_only_not_exposed_maps_to_none_and_it_is_never_assigned() {
        let none: Vec<Level> = Level::ALL.into_iter().filter(|l| l.action() == Action::NoAction).collect();
        assert_eq!(none, vec![Level::NotExposed]);
        let mut evidence = complete();
        evidence.publish_key(&h(G_X), true, None);
        evidence.reveal_script(&[0x51], None);
        evidence.reveal_leaf(&leaf(vec![0x51], vec![]), None);
        let all_facts = [complete(), partial(), evidence];
        let mut rng = Rng::new(4);
        for _ in 0..5_000 {
            let s = spk(rng.script());
            for facts in &all_facts {
                assert_ne!(level(&s, facts), Level::NotExposed);
            }
        }
    }

    #[test]
    fn derived_the_mapping_equals_appendix_a_copied_from_the_bip_text() {
        let copied: serde_json::Value = serde_json::from_str(TEXT_VECTORS).unwrap();
        let rows = copied["appendix_a"].as_array().unwrap();
        assert_eq!(rows.len(), 4);
        for row in rows {
            let level = Level::from_str(row["level"].as_str().unwrap()).unwrap();
            assert_eq!(level.action().as_str(), row["action"].as_str().unwrap());
        }
        let (run, _) = bmk_core::vectors::run_text_vectors(TEXT_VECTORS).unwrap();
        assert_eq!(run.appendix_a, 4);
        assert!(run.failures.is_empty(), "{:?}", run.failures);
    }
}
