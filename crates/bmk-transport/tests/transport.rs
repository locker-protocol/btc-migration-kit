//! M2c: every transport of a PSBT, in the five classes.

use bitcoin::absolute::LockTime;
use bitcoin::hashes::Hash as _;
use bitcoin::psbt::Psbt;
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Txid};
use bmk_transport::{
    bbqr_encode, read_psbt, single_qr_text, to_base64, ur_encode, BbqrDecoder, BbqrEncoding, Progress, TransportError,
    UrDecoder, UrType, MAX_PSBT_BYTES, PSBT_MAGIC, SINGLE_QR_MAX_CHARS, UR_MAX_PARTS,
};

/// An unsigned PSBT of one input and `outputs` P2WPKH outputs (about 31 bytes each).
fn psbt(outputs: usize) -> Vec<u8> {
    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint { txid: Txid::from_byte_array([7; 32]), vout: 1 },
            ..TxIn::default()
        }],
        output: (0..outputs)
            .map(|i| TxOut {
                value: Amount::from_sat(1_000 + i as u64),
                script_pubkey: ScriptBuf::from_bytes([&[0x00, 0x14][..], &[(i % 251) as u8; 20]].concat()),
            })
            .collect(),
    };
    Psbt::from_unsigned_tx(tx).unwrap().serialize()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn ur_decode_all<'a>(frames: impl IntoIterator<Item = &'a String>) -> Result<Vec<u8>, TransportError> {
    let mut d = UrDecoder::new();
    for f in frames {
        d.receive(f)?;
    }
    Ok(d.message()?.expect("complete"))
}

fn bbqr_decode_all<'a>(parts: impl IntoIterator<Item = &'a String>) -> Result<Vec<u8>, TransportError> {
    let mut d = BbqrDecoder::new();
    for p in parts {
        d.receive(p)?;
    }
    Ok(d.message().expect("complete").to_vec())
}

#[test]
fn passing_a_psbt_reads_from_binary_base64_and_hex() {
    let p = psbt(3);
    assert_eq!(read_psbt(&p).unwrap(), p);
    assert_eq!(read_psbt(to_base64(&p).as_bytes()).unwrap(), p);
    assert_eq!(read_psbt(hex(&p).as_bytes()).unwrap(), p);
    assert_eq!(read_psbt(hex(&p).to_uppercase().as_bytes()).unwrap(), p);
}

#[test]
fn passing_ur_frames_of_both_types_give_back_the_psbt() {
    let p = psbt(40);
    for ur_type in [UrType::Psbt, UrType::CryptoPsbt] {
        let frames = ur_encode(&p, ur_type, 120, 0).unwrap();
        assert!(frames.len() > 1, "a multipart code");
        assert!(frames[0].starts_with(&format!("UR:{}/1-", ur_type.as_str().to_uppercase())));
        let mut d = UrDecoder::new();
        let mut last = None;
        for f in &frames {
            last = Some(d.receive(f).unwrap());
        }
        assert_eq!(last, Some(Progress::Complete));
        assert_eq!(d.ur_type(), Some(ur_type));
        assert_eq!(d.message().unwrap().unwrap(), p);
    }
}

#[test]
fn passing_bbqr_parts_in_each_encoding_give_back_the_psbt() {
    let p = psbt(60);
    for encoding in [BbqrEncoding::Zlib, BbqrEncoding::Base32, BbqrEncoding::Hex] {
        let parts = bbqr_encode(&p, encoding, 10).unwrap();
        assert!(parts.len() > 1, "{encoding:?}: a multipart code");
        assert!(parts.iter().all(|part| part.starts_with("B$") && &part[3..4] == "P"));
        assert_eq!(bbqr_decode_all(&parts).unwrap(), p, "{encoding:?}");
    }
}

#[test]
fn breaking_a_ur_frame_announcing_too_many_fragments_is_refused_before_decoding() {
    // The fragment itself is junk: the count is refused first, so the fountain decoder never
    // sizes anything by it.
    let frame = format!(
        "ur:psbt/1-{}/lpadaxcfaxjstaxhdclaxwmfmdeiamecsdsemgtvsjzcncygrkowtrontzschgezokstswkkscfmklrtauteyrtrwwpcp",
        UR_MAX_PARTS + 1
    );
    assert_eq!(
        UrDecoder::new().receive(&frame),
        Err(TransportError::UrTooManyParts { announced: UR_MAX_PARTS + 1, limit: UR_MAX_PARTS })
    );
    let huge = "ur:crypto-psbt/7-5000000/lpatayaxcfaxjstaxhdclax";
    assert!(matches!(UrDecoder::new().receive(huge), Err(TransportError::UrTooManyParts { announced: 5_000_000, .. })));
}

#[test]
fn breaking_texts_that_are_not_a_psbt_are_refused() {
    let p = psbt(2);
    assert_eq!(read_psbt(b"hello"), Err(TransportError::UnknownText));
    assert_eq!(read_psbt(&[0xff, 0xfe, 0x00]), Err(TransportError::UnknownText));
    assert_eq!(read_psbt(b"cHNidP8!!!!"), Err(TransportError::InvalidBase64));
    assert_eq!(read_psbt(b"70736274ffzz"), Err(TransportError::InvalidHex));
    // Base64 of other bytes that happens to start like a PSBT is still checked for the magic.
    let mut not_magic = p.clone();
    not_magic[4] = 0x00;
    assert_eq!(read_psbt(hex(&not_magic).as_bytes()), Err(TransportError::UnknownText));
    let mut large = PSBT_MAGIC.to_vec();
    large.resize(MAX_PSBT_BYTES + 1, 0);
    assert_eq!(read_psbt(&large), Err(TransportError::TooLarge { len: MAX_PSBT_BYTES + 1, limit: MAX_PSBT_BYTES }));
    assert!(matches!(ur_encode(b"not a psbt", UrType::Psbt, 120, 0), Err(TransportError::NotAPsbt)));
    assert!(matches!(bbqr_encode(b"not a psbt", BbqrEncoding::Zlib, 10), Err(TransportError::NotAPsbt)));
    assert!(matches!(ur_encode(&p, UrType::Psbt, 5, 0), Err(TransportError::Parameter(_))));
    assert!(matches!(bbqr_encode(&p, BbqrEncoding::Zlib, 41), Err(TransportError::Parameter(_))));
}

#[test]
fn breaking_frames_of_another_type_or_message_are_refused() {
    assert_eq!(
        UrDecoder::new().receive("ur:crypto-seed/oeadgdstaslplabghydrpfmkbggufgludprfgmaosomnyl"),
        Err(TransportError::UrType("crypto-seed".to_string()))
    );
    let p = psbt(40);
    let psbt_frames = ur_encode(&p, UrType::Psbt, 120, 0).unwrap();
    let crypto_frames = ur_encode(&p, UrType::CryptoPsbt, 120, 0).unwrap();
    let mut d = UrDecoder::new();
    d.receive(&psbt_frames[0]).unwrap();
    assert_eq!(d.receive(&crypto_frames[1]), Err(TransportError::UrMixedFrames));
    let other = ur_encode(&psbt(80), UrType::Psbt, 120, 0).unwrap();
    assert_eq!(d.receive(&other[1]), Err(TransportError::UrMixedFrames));
    // A BBQr part whose header names a transaction (T) instead of a PSBT (P).
    let mut part = bbqr_encode(&p, BbqrEncoding::Hex, 10).unwrap().remove(0);
    part.replace_range(3..4, "T");
    assert_eq!(BbqrDecoder::new().receive(&part), Err(TransportError::BbqrFileType('T')));
}

#[test]
fn neutral_lost_duplicated_and_reordered_frames_change_nothing() {
    let p = psbt(40);
    let frames = ur_encode(&p, UrType::Psbt, 120, 40).unwrap();
    let pure = frames.len() - 40;
    // Two pure frames never seen, every other frame twice, in reverse order: the fountain frames
    // rebuild what is missing.
    let kept: Vec<&String> =
        frames.iter().enumerate().filter(|(i, _)| *i != 1 && *i != pure - 1).flat_map(|(_, f)| [f, f]).rev().collect();
    assert_eq!(ur_decode_all(kept).unwrap(), p);
    let parts = bbqr_encode(&p, BbqrEncoding::Zlib, 8).unwrap();
    let shuffled: Vec<&String> = parts.iter().rev().chain(parts.iter()).collect();
    let mut d = BbqrDecoder::new();
    for part in shuffled {
        if d.message().is_none() {
            d.receive(part).unwrap();
        }
    }
    assert_eq!(d.message().unwrap(), &p[..]);
}

#[test]
fn neutral_white_space_and_case_change_nothing() {
    let p = psbt(3);
    let b64 = to_base64(&p);
    let wrapped: String = b64.as_bytes().chunks(20).map(|c| String::from_utf8_lossy(c).into_owned() + "\n  ").collect();
    assert_eq!(read_psbt(wrapped.as_bytes()).unwrap(), p);
    let frames = ur_encode(&p, UrType::CryptoPsbt, 50, 0).unwrap();
    let lower: Vec<String> = frames.iter().map(|f| format!("  {}\n", f.to_lowercase())).collect();
    assert_eq!(ur_decode_all(&lower).unwrap(), p);
}

#[test]
fn inverse_encode_then_decode_is_the_identity_for_every_transport_and_size() {
    for outputs in [1, 5, 50, 300] {
        let p = psbt(outputs);
        for ur_type in [UrType::Psbt, UrType::CryptoPsbt] {
            for fragment in [60, 120, 400] {
                assert_eq!(ur_decode_all(&ur_encode(&p, ur_type, fragment, 3).unwrap()).unwrap(), p);
            }
        }
        for encoding in [BbqrEncoding::Zlib, BbqrEncoding::Base32, BbqrEncoding::Hex] {
            for version in [5, 20, 40] {
                assert_eq!(bbqr_decode_all(&bbqr_encode(&p, encoding, version).unwrap()).unwrap(), p);
            }
        }
    }
}

#[test]
fn inverse_a_short_psbt_travels_as_one_qr_of_base64_and_reads_back() {
    let short = psbt(3);
    let text = single_qr_text(&short).unwrap();
    assert_eq!(read_psbt(text.as_bytes()).unwrap(), short);
    // A single-part UR (`ur:psbt/<bytewords>`) is read too.
    let single = ur_encode(&short, UrType::Psbt, 2000, 0).unwrap();
    assert_eq!(single.len(), 1);
    assert_eq!(ur_decode_all(&single).unwrap(), short);
    let long = psbt(200);
    assert!(to_base64(&long).len() > SINGLE_QR_MAX_CHARS);
    assert_eq!(single_qr_text(&long), None);
}

#[test]
fn derived_frame_counts_follow_the_size_and_the_qr_version() {
    let p = psbt(100);
    let cbor_len = p.len() + 3;
    let frames = ur_encode(&p, UrType::Psbt, 120, 0).unwrap();
    assert_eq!(frames.len(), cbor_len.div_ceil(120).max(1), "about one pure frame per 120 bytes");
    assert!(frames
        .iter()
        .all(|f| f.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || "-:/".contains(c))));
    let small = bbqr_encode(&p, BbqrEncoding::Hex, 5).unwrap().len();
    let large = bbqr_encode(&p, BbqrEncoding::Hex, 25).unwrap().len();
    assert!(small > large, "smaller QR versions need more parts: {small} and {large}");
    let zlib = bbqr_encode(&p, BbqrEncoding::Zlib, 5).unwrap().len();
    assert!(zlib < small, "zlib packs the repetitive outputs: {zlib} and {small}");
}

#[test]
fn derived_errors_name_their_cause() {
    let texts = [
        (TransportError::NotAPsbt, "not a PSBT: the bytes do not start with the PSBT magic"),
        (TransportError::TooLarge { len: 9, limit: 8 }, "PSBT of 9 bytes refused: the limit is 8 bytes"),
        (
            TransportError::UrTooManyParts { announced: 12, limit: 10 },
            "UR frame announcing 12 fragments refused: the limit is 10",
        ),
        (TransportError::UrType("x".to_string()), "UR type \"x\" is not a PSBT (psbt or crypto-psbt expected)"),
        (TransportError::BbqrFileType('T'), "BBQr file type 'T' is not a PSBT (P expected)"),
    ];
    for (error, text) in texts {
        assert_eq!(error.to_string(), text);
    }
}

mod properties {
    use proptest::prelude::*;

    use super::*;

    proptest! {
        // The stable twin of the `transport` fuzz target: arbitrary bytes and frames are refused or
        // accepted, never a panic.
        #[test]
        fn breaking_arbitrary_input_never_panics_a_decoder(data in proptest::collection::vec(any::<u8>(), 0..2048)) {
            let _ = read_psbt(&data);
            let text = String::from_utf8_lossy(&data);
            let mut ur = UrDecoder::new();
            let mut bbqr = BbqrDecoder::new();
            for frame in text.lines() {
                let _ = ur.receive(frame);
                let _ = bbqr.receive(frame);
            }
            let _ = ur.message();
        }

        #[test]
        fn breaking_frames_with_any_announced_count_never_panic(seq in 0usize..20_000, count in 0usize..10_000_000, body in "[a-z]{0,80}") {
            let mut d = UrDecoder::new();
            let r = d.receive(&format!("ur:psbt/{seq}-{count}/{body}"));
            if count > UR_MAX_PARTS {
                prop_assert_eq!(r, Err(TransportError::UrTooManyParts { announced: count, limit: UR_MAX_PARTS }));
            }
        }

        #[test]
        fn inverse_any_psbt_size_round_trips_by_ur_and_bbqr(outputs in 1usize..120, fragment in 30usize..300) {
            let p = psbt(outputs);
            prop_assert_eq!(ur_decode_all(&ur_encode(&p, UrType::Psbt, fragment, 2).unwrap()).unwrap(), p.clone());
            prop_assert_eq!(bbqr_decode_all(&bbqr_encode(&p, BbqrEncoding::Zlib, 12).unwrap()).unwrap(), p);
        }
    }
}
