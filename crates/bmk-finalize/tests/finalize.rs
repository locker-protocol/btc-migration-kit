//! M2d: signatures in, transaction out, single key and multisig, in the five classes.
//!
//! Test keys only, from fixed seeds: anyone can recompute them.

use std::str::FromStr as _;

use bitcoin::absolute::LockTime;
use bitcoin::bip32::{Xpriv, Xpub};
use bitcoin::hashes::Hash as _;
use bitcoin::psbt::Psbt;
use bitcoin::secp256k1::{All, Secp256k1};
use bitcoin::transaction::Version;
use bitcoin::{Amount, NetworkKind, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
use bmk_finalize::{finalize, Expected, ExpectedInput, FinalizeError};
use miniscript::descriptor::DefiniteDescriptorKey;
use miniscript::psbt::PsbtInputExt as _;
use miniscript::{Descriptor, DescriptorPublicKey};

fn secp() -> Secp256k1<All> {
    Secp256k1::new()
}

fn xpriv(seed: u8) -> Xpriv {
    Xpriv::new_master(NetworkKind::Test, &[seed; 32]).unwrap()
}

fn xpub(seed: u8) -> Xpub {
    Xpub::from_priv(&secp(), &xpriv(seed))
}

fn definite(text: &str, index: u32) -> Descriptor<DefiniteDescriptorKey> {
    Descriptor::<DescriptorPublicKey>::from_str(text).unwrap().at_derivation_index(index).unwrap()
}

fn wpkh(seed: u8) -> String {
    format!("wpkh([{}]{}/0/*)", xpriv(seed).fingerprint(&secp()), xpub(seed))
}

fn multisig() -> String {
    let k = |s: u8| format!("[{}]{}/0/*", xpriv(s).fingerprint(&secp()), xpub(s));
    format!("wsh(sortedmulti(2,{},{},{}))", k(11), k(12), k(13))
}

/// A plan of one transaction spending `descriptors` (one 100,000-sat output each) to one output.
fn plan(descriptors: &[Descriptor<DefiniteDescriptorKey>]) -> (Psbt, Expected) {
    let fee = Amount::from_sat(1_000);
    let inputs: Vec<ExpectedInput> = descriptors
        .iter()
        .map(|d| ExpectedInput {
            prevout: TxOut { value: Amount::from_sat(100_000), script_pubkey: d.script_pubkey() },
            descriptor: d.clone(),
        })
        .collect();
    let total: Amount = inputs.iter().map(|i| i.prevout.value).sum();
    let unsigned_tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: (0..inputs.len())
            .map(|n| TxIn {
                previous_output: OutPoint { txid: Txid::from_byte_array([n as u8 + 1; 32]), vout: 0 },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            })
            .collect(),
        output: vec![TxOut { value: total - fee, script_pubkey: definite(&wpkh(99), 4).script_pubkey() }],
    };
    let mut psbt = Psbt::from_unsigned_tx(unsigned_tx.clone()).unwrap();
    for (n, i) in inputs.iter().enumerate() {
        psbt.inputs[n].witness_utxo = Some(i.prevout.clone());
        psbt.inputs[n].update_with_descriptor_unchecked(&i.descriptor).unwrap();
    }
    (psbt, Expected { unsigned_tx, inputs, fee, max_fee: Amount::from_sat(5_000) })
}

/// The answer of the signer holding `seed`: the PSBT signed by its key, nothing else.
fn signed_by(psbt: &Psbt, seed: u8) -> Psbt {
    let mut answer = psbt.clone();
    // A signer that holds no key of an input leaves it unsigned.
    let _ = answer.sign(&xpriv(seed), &secp());
    answer
}

#[test]
fn passing_a_single_key_input_finalizes_and_holds_to_the_plan() {
    let (base, expected) = plan(&[definite(&wpkh(1), 0)]);
    let done = finalize(&base, &[signed_by(&base, 1)], &expected).unwrap();
    assert_eq!(done.tx.compute_txid(), expected.unsigned_tx.compute_txid());
    assert!(done.checks.iter().all(|c| c.ok));
    assert_eq!(done.signed.len(), 1);
    assert_eq!(done.signed[0].fingerprint, Some(xpriv(1).fingerprint(&secp()).to_string()));
}

#[test]
fn passing_a_two_of_three_multisig_finalizes_from_two_separate_answers() {
    let (base, expected) = plan(&[definite(&multisig(), 3)]);
    let answers = [signed_by(&base, 11), signed_by(&base, 13)];
    let done = finalize(&base, &answers, &expected).unwrap();
    assert_eq!(done.signed.len(), 2);
    let fingerprints: Vec<String> = done.signed.iter().filter_map(|s| s.fingerprint.clone()).collect();
    assert!(fingerprints.contains(&xpriv(11).fingerprint(&secp()).to_string()));
    assert!(fingerprints.contains(&xpriv(13).fingerprint(&secp()).to_string()));
    assert_eq!(done.tx.input[0].witness.len(), 4, "empty element, two signatures, the witness script");
}

#[test]
fn breaking_a_signer_that_returns_another_transaction_is_refused() {
    let (base, expected) = plan(&[definite(&wpkh(1), 0)]);
    let mut other = signed_by(&base, 1);
    other.unsigned_tx.output[0].value -= Amount::from_sat(1_000);
    assert_eq!(finalize(&base, &[other], &expected).unwrap_err(), FinalizeError::OtherTransaction { answer: Some(0) });
}

#[test]
fn breaking_a_tampered_signature_or_a_missing_cosigner_is_refused() {
    let (base, expected) = plan(&[definite(&wpkh(1), 0)]);
    let mut tampered = signed_by(&base, 1);
    let (pk, mut sig) = tampered.inputs[0].partial_sigs.iter().next().map(|(k, s)| (*k, *s)).unwrap();
    let mut der = sig.signature.serialize_compact();
    der[10] ^= 1;
    sig.signature = bitcoin::secp256k1::ecdsa::Signature::from_compact(&der).unwrap();
    tampered.inputs[0].partial_sigs.insert(pk, sig);
    match finalize(&base, &[tampered], &expected) {
        Err(FinalizeError::Refused { checks }) => assert!(checks.iter().any(|c| !c.ok && c.name.starts_with("ECDSA"))),
        other => panic!("{other:?}"),
    }
    let (base, expected) = plan(&[definite(&multisig(), 3)]);
    match finalize(&base, &[signed_by(&base, 12)], &expected) {
        Err(FinalizeError::Refused { checks }) => {
            assert!(checks.iter().any(|c| !c.ok && c.name.starts_with("finalized by miniscript")))
        }
        other => panic!("one signature of two: {other:?}"),
    }
}

#[test]
fn breaking_a_fee_above_the_cap_blocks() {
    let (base, mut expected) = plan(&[definite(&wpkh(1), 0)]);
    expected.max_fee = Amount::from_sat(999);
    match finalize(&base, &[signed_by(&base, 1)], &expected) {
        Err(FinalizeError::Refused { checks }) => assert!(checks.iter().any(|c| !c.ok && c.name.starts_with("fee"))),
        other => panic!("{other:?}"),
    }
}

#[test]
fn neutral_signatures_by_foreign_keys_and_final_fields_are_ignored_not_trusted() {
    let (base, expected) = plan(&[definite(&wpkh(1), 0)]);
    let mut answer = signed_by(&base, 1);
    // A signature by key 2, which the input's script does not use.
    let (other_base, _) = plan(&[definite(&wpkh(2), 0)]);
    let foreign = signed_by(&other_base, 2);
    let (fk, fs) = foreign.inputs[0].partial_sigs.iter().next().map(|(k, s)| (*k, *s)).unwrap();
    answer.inputs[0].partial_sigs.insert(fk, fs);
    answer.inputs[0].final_script_witness = Some(Witness::from_slice(&[[0u8; 3]]));
    let done = finalize(&base, &[answer], &expected).unwrap();
    assert_eq!(done.signed.len(), 1);
    assert_eq!(done.ignored.len(), 2, "{:?}", done.ignored);
    assert_ne!(done.tx.input[0].witness, Witness::from_slice(&[[0u8; 3]]));
}

#[test]
fn inverse_the_same_signature_given_twice_counts_once() {
    let (base, expected) = plan(&[definite(&multisig(), 3)]);
    let one = signed_by(&base, 11);
    match finalize(&base, &[one.clone(), one], &expected) {
        Err(FinalizeError::Refused { .. }) => {}
        other => panic!("the same cosigner twice is not two cosigners: {other:?}"),
    }
}

#[test]
fn derived_every_check_names_its_input_and_the_txid_is_fixed_by_the_plan() {
    let (base, expected) = plan(&[definite(&wpkh(1), 0), definite(&multisig(), 1)]);
    let answers = [signed_by(&base, 1), signed_by(&base, 11), signed_by(&base, 12)];
    let done = finalize(&base, &answers, &expected).unwrap();
    assert_eq!(done.tx.compute_txid(), expected.unsigned_tx.compute_txid());
    assert!(done.checks.iter().any(|c| c.detail == "input 1"));
    assert!(done.checks.iter().any(|c| c.name == "txid equals the one the plan fixed before signing"));
    assert!(done
        .checks
        .iter()
        .any(|c| c.name == "the transaction is the plan's once its scriptSigs and witnesses are set aside"));
    let message = FinalizeError::OtherTransaction { answer: Some(2) }.to_string();
    assert_eq!(message, "answer 2 is not the plan's transaction: the signer returned another transaction");
}
