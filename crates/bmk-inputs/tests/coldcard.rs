//! Coldcard's generic JSON export (lot M1c), five test classes. Keys and addresses: the test
//! vectors of BIP 44, 49 and 84 (phrase "abandon ... about", master fingerprint 73c5da0a).
use bitcoin::Network;
use bmk_inputs::coldcard::{is_coldcard_export, parse_coldcard_export};
use bmk_inputs::descriptors::{parse_descriptor_file, parse_descriptor_file_noting, Deriver};
use serde_json::{json, Value};

const BIP84_ZPUB: &str =
    "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs";
const BIP84_FIRST: &str = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu";
const BIP49_YPUB: &str =
    "ypub6Ww3ibxVfGzLrAH1PNcjyAWenMTbbAosGNB6VvmSEgytSER9azLDWCxoJwW7Ke7icmizBMXrzBx9979FfaHxHcrArf3zbeJJJUZPf663zsP";
const BIP49_FIRST: &str = "37VucYSaXLCAsxYyAPfbSi9eh4iEcbShgf";
const BIP44_XPUB: &str =
    "xpub6BosfCnifzxcFwrSzQiqu2DBVTshkCXacvNsWGYJVVhhawA7d4R5WSWGFNbi8Aw6ZRc1brxMyWMzG3DSSSSoekkudhUd9yLb6qx39T9nMdj";
const BIP44_FIRST: &str = "1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA";

fn export() -> Value {
    json!({
        "chain": "BTC", "xfp": "73C5DA0A", "account": 0,
        "bip44": {"name": "p2pkh", "deriv": "m/44'/0'/0'", "xfp": "73C5DA0A", "xpub": BIP44_XPUB, "first": BIP44_FIRST},
        "bip49": {"name": "p2sh-p2wpkh", "deriv": "m/49'/0'/0'", "xfp": "73C5DA0A", "xpub": BIP49_YPUB, "first": BIP49_FIRST},
        "bip84": {"name": "p2wpkh", "deriv": "m/84'/0'/0'", "xfp": "73C5DA0A", "xpub": BIP84_ZPUB, "first": BIP84_FIRST},
        "bip48_2": {"name": "p2wsh", "deriv": "m/48'/0'/0'/2'", "xpub": BIP84_ZPUB}
    })
}

#[test]
fn passant_the_three_single_key_sections_become_descriptors_with_their_origin() {
    let e = parse_coldcard_export(&export().to_string(), Network::Bitcoin, "export").expect("export");
    assert_eq!(e.xfp.to_string(), "73c5da0a");
    let names: Vec<&str> = e.descriptors.iter().map(|(n, _)| *n).collect();
    assert_eq!(names, vec!["bip44", "bip49", "bip84"]);
    for (_, d) in &e.descriptors {
        assert_eq!(d.fingerprints, vec!["73c5da0a".to_string()]);
        assert_eq!(d.singles.len(), 2, "receive and change chains");
    }
}

#[test]
fn cassant_an_export_whose_key_does_not_give_its_first_address_is_refused() {
    let mut v = export();
    v["bip84"]["first"] = json!(BIP44_FIRST);
    let e = parse_coldcard_export(&v.to_string(), Network::Bitcoin, "export").expect_err("refused");
    assert!(e.input.contains("bip84") && e.message.contains("first"), "{e}");
    assert!(!e.to_string().contains(BIP84_ZPUB));
    let mut v = export();
    v["bip84"]["deriv"] = json!("m/84'/0'/0'/0");
    assert!(parse_coldcard_export(&v.to_string(), Network::Bitcoin, "export").is_err());
    let mut v = export();
    v["bip49"]["xprv"] = json!("xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi");
    let e = parse_coldcard_export(&v.to_string(), Network::Bitcoin, "export").expect_err("refused");
    assert!(e.message.contains("private key material"));
}

#[test]
fn neutre_the_multisig_sections_are_left_out_and_counted_not_read() {
    let e = parse_coldcard_export(&export().to_string(), Network::Bitcoin, "export").expect("export");
    assert_eq!(e.left_out, vec!["bip48_2".to_string()]);
    let mut v = export();
    v.as_object_mut().expect("object").remove("bip48_2");
    let e2 = parse_coldcard_export(&v.to_string(), Network::Bitcoin, "export").expect("export");
    assert_eq!(e.descriptors, e2.descriptors);
    // The file reader passes the names on, so that the scan can warn.
    let (_, left_out) = parse_descriptor_file_noting(&export().to_string(), Network::Bitcoin, "f").expect("file");
    assert_eq!(left_out, vec!["bip48_2".to_string()]);
    let (_, none) = parse_descriptor_file_noting(&v.to_string(), Network::Bitcoin, "f").expect("file");
    assert!(none.is_empty());
}

#[test]
fn inverse_an_export_for_mainnet_is_refused_on_testnet_and_listdescriptors_is_not_an_export() {
    assert!(parse_coldcard_export(&export().to_string(), Network::Testnet, "export").is_err());
    assert!(!is_coldcard_export(r#"{"wallet_name":"w","descriptors":[]}"#));
    assert!(is_coldcard_export(&export().to_string()));
}

#[test]
fn derive_the_descriptor_file_reader_takes_the_export_and_derives_the_bip_vectors_addresses() {
    let parsed = parse_descriptor_file(&export().to_string(), Network::Bitcoin, "file").expect("file");
    assert_eq!(parsed.len(), 3);
    let deriver = Deriver::default();
    let firsts: Vec<String> = parsed
        .iter()
        .map(|p| {
            let d = deriver.derive(&p.singles[0], 0, "d").expect("derive");
            bitcoin::Address::from_script(&d.script_pubkey, Network::Bitcoin).expect("address").to_string()
        })
        .collect();
    assert_eq!(firsts, vec![BIP44_FIRST, BIP49_FIRST, BIP84_FIRST]);
}
