//! M2b: PSBT versions 0 and 2, in the five classes.

use bitcoin::absolute::LockTime;
use bitcoin::hashes::Hash as _;
use bitcoin::psbt::raw::{Key, ProprietaryKey};
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid};
use bmk_psbt::{convert, for_signer, read, write, PsbtError, PsbtVersion, QrPreference, Signer, SignerSource};
use psbt_v2::{InputBuilder, RequiredHeightLockTime};

fn tx(outputs: usize) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![
            TxIn {
                previous_output: OutPoint { txid: Txid::from_byte_array([7; 32]), vout: 1 },
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                ..TxIn::default()
            },
            TxIn {
                previous_output: OutPoint { txid: Txid::from_byte_array([8; 32]), vout: 0 },
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                ..TxIn::default()
            },
        ],
        output: (0..outputs)
            .map(|i| TxOut {
                value: Amount::from_sat(10_000 + i as u64),
                script_pubkey: ScriptBuf::from_bytes([&[0x00, 0x14][..], &[i as u8; 20]].concat()),
            })
            .collect(),
    }
}

/// A version 0 PSBT, as rust-bitcoin writes it, with a witness UTXO on input 0.
fn v0(outputs: usize) -> Vec<u8> {
    let mut p = bitcoin::psbt::Psbt::from_unsigned_tx(tx(outputs)).unwrap();
    p.inputs[0].witness_utxo = Some(TxOut {
        value: Amount::from_sat(50_000),
        script_pubkey: ScriptBuf::from_bytes([&[0x00, 0x14][..], &[9; 20]].concat()),
    });
    p.serialize()
}

/// The same PSBT with an unknown global field and a proprietary one.
fn v0_with_unknowns() -> Vec<u8> {
    let mut p = bitcoin::psbt::Psbt::deserialize(&v0(2)).unwrap();
    p.unknown.insert(Key { type_value: 0x60, key: vec![1, 2] }, vec![0xaa, 0xbb]);
    p.proprietary.insert(ProprietaryKey { prefix: b"bmk".to_vec(), subtype: 1, key: vec![] }, vec![9]);
    p.serialize()
}

fn unsigned_tx_of_v0(bytes: &[u8]) -> Transaction {
    bitcoin::psbt::Psbt::deserialize(bytes).unwrap().unsigned_tx
}

#[test]
fn passing_a_version_0_psbt_reads_as_such_and_writes_back_byte_for_byte() {
    let bytes = v0(3);
    let read = read(&bytes).unwrap();
    assert_eq!(read.version, PsbtVersion::V0);
    let written = write(read.psbt, PsbtVersion::V0, false).unwrap();
    assert_eq!(written.bytes, bytes);
    assert!(written.degraded.unwrap().is_empty());
}

#[test]
fn passing_a_version_2_psbt_converts_to_version_0_with_the_same_transaction() {
    let v2 = convert(&v0(3), PsbtVersion::V2, false).unwrap().bytes;
    assert_eq!(read(&v2).unwrap().version, PsbtVersion::V2);
    let back = convert(&v2, PsbtVersion::V0, false).unwrap();
    assert_eq!(unsigned_tx_of_v0(&back.bytes), tx(3));
    assert_eq!(back.bytes, v0(3));
}

#[test]
fn breaking_bytes_that_are_no_psbt_are_refused_with_both_reasons() {
    for bytes in [&b"psbt\xff"[..], b"psbt\xff\x00\x00", b"not a psbt", &[]] {
        match read(bytes) {
            Err(PsbtError::Unreadable { as_v0, as_v2 }) => assert!(!as_v0.is_empty() && !as_v2.is_empty()),
            other => panic!("{bytes:?}: {other:?}"),
        }
    }
    // Trailing bytes after a valid PSBT.
    let mut trailing = v0(1);
    trailing.push(0);
    assert!(matches!(read(&trailing), Err(PsbtError::Unreadable { .. })));
}

#[test]
fn breaking_a_version_2_lock_time_is_never_dropped_silently() {
    let mut psbt = read(&v0(2)).unwrap().psbt;
    let outpoint = OutPoint { txid: Txid::from_byte_array([7; 32]), vout: 1 };
    psbt.inputs[0] = InputBuilder::new(&outpoint)
        .minimum_required_height_based_lock_time(RequiredHeightLockTime::from_consensus(800_000).unwrap())
        .build();
    let refused = write(psbt.clone(), PsbtVersion::V0, false);
    assert!(matches!(&refused, Err(PsbtError::WouldDegrade(what)) if what.contains("1 input")), "{refused:?}");
    let allowed = write(psbt, PsbtVersion::V0, true).unwrap();
    assert_eq!(allowed.degraded.unwrap().lock_time_inputs, 1);
    assert_eq!(unsigned_tx_of_v0(&allowed.bytes).lock_time, LockTime::from_height(800_000).unwrap());
}

#[test]
fn neutral_unknown_and_proprietary_fields_are_kept_through_both_versions() {
    let bytes = v0_with_unknowns();
    assert_eq!(convert(&bytes, PsbtVersion::V0, false).unwrap().bytes, bytes);
    let v2 = convert(&bytes, PsbtVersion::V2, false).unwrap().bytes;
    let back = bitcoin::psbt::Psbt::deserialize(&convert(&v2, PsbtVersion::V0, false).unwrap().bytes).unwrap();
    assert_eq!(back.unknown.get(&Key { type_value: 0x60, key: vec![1, 2] }), Some(&vec![0xaa, 0xbb]));
    assert_eq!(back.proprietary.len(), 1);
}

#[test]
fn inverse_version_0_to_2_to_0_is_the_identity_and_2_to_0_to_2_too() {
    for outputs in [1, 4, 30] {
        let bytes = v0(outputs);
        let v2 = convert(&bytes, PsbtVersion::V2, false).unwrap().bytes;
        assert_eq!(convert(&v2, PsbtVersion::V0, false).unwrap().bytes, bytes);
        let v0_again = convert(&v2, PsbtVersion::V0, false).unwrap().bytes;
        assert_eq!(convert(&v0_again, PsbtVersion::V2, false).unwrap().bytes, v2);
    }
}

#[test]
fn derived_every_signer_gets_version_0_and_a_named_transport() {
    for signer in Signer::ALL {
        assert_eq!(Signer::from_name(signer.name()), Some(signer));
        let written = for_signer(&convert(&v0(2), PsbtVersion::V2, false).unwrap().bytes, signer, false).unwrap();
        assert_eq!(read(&written.bytes).unwrap().version, PsbtVersion::V0, "{}", signer.name());
        // A row without a verified source keeps the safe default.
        if signer.source() == SignerSource::Unverified {
            assert_eq!(signer.qr(), QrPreference::UrCryptoPsbt, "{}", signer.name());
        }
    }
    assert_eq!(Signer::ColdcardQ.qr(), QrPreference::Bbqr);
    assert_eq!(Signer::ColdcardMk4.qr(), QrPreference::FileOnly);
    assert_eq!(Signer::from_name("trezor"), None);
}

#[test]
fn derived_errors_name_their_cause() {
    assert_eq!(
        PsbtError::WouldDegrade("the lock time requirements of 1 input(s)".into()).to_string(),
        "writing version 0 would lose the lock time requirements of 1 input(s)"
    );
    assert_eq!(
        PsbtError::Unreadable { as_v0: "a".into(), as_v2: "b".into() }.to_string(),
        "not a readable PSBT: as version 0, a; as version 2, b"
    );
}

mod properties {
    use proptest::prelude::*;

    use super::*;

    proptest! {
        // The stable twin of the `psbt` fuzz target.
        #[test]
        fn breaking_arbitrary_bytes_never_panic(data in proptest::collection::vec(any::<u8>(), 0..1024)) {
            let mut bytes = b"psbt\xff".to_vec();
            bytes.extend(data);
            let _ = read(&bytes);
        }

        #[test]
        fn inverse_any_plan_size_round_trips(outputs in 1usize..200) {
            let bytes = v0(outputs);
            let v2 = convert(&bytes, PsbtVersion::V2, false).unwrap().bytes;
            prop_assert_eq!(convert(&v2, PsbtVersion::V0, false).unwrap().bytes, bytes);
        }
    }
}
