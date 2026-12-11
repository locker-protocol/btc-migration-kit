//! Coldcard's generic JSON export and its multisig setup file (lot M1c, then the reading of the
//! multisig sections), five test classes. Keys: the BIP 39 phrase "abandon ... about" (master
//! fingerprint 73c5da0a, the vectors of BIP 44, 49 and 84), and two more masters for the
//! cosigners. The fixtures are written as the firmware writes them (`export.py`,
//! `generate_generic_export`; `multisig.py`, `render_export`).
use std::str::FromStr;

use bitcoin::bip32::{DerivationPath, Xpriv, Xpub};
use bitcoin::hex::FromHex;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::{Address, Network, PublicKey, ScriptBuf};
use bmk_inputs::coldcard::{is_coldcard_export, parse_coldcard_export};
use bmk_inputs::coldcard_multisig::{is_coldcard_multisig, parse_coldcard_multisig, MultisigFormat};
use bmk_inputs::descriptors::{
    parse_descriptor_file, parse_descriptor_file_noting, resolve_cosigner_sections, Deriver,
};
use serde_json::{json, Value};

/// BIP 39 seed of "abandon abandon ... about", empty passphrase.
const ABANDON_SEED: &str = "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4";
const BIP84_ZPUB: &str =
    "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs";
const BIP84_FIRST: &str = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu";
const BIP49_FIRST: &str = "37VucYSaXLCAsxYyAPfbSi9eh4iEcbShgf";
const BIP44_FIRST: &str = "1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA";

fn master(seed: &[u8]) -> Xpriv {
    Xpriv::new_master(Network::Bitcoin, seed).expect("master")
}

fn abandon() -> Xpriv {
    master(&Vec::<u8>::from_hex(ABANDON_SEED).expect("hex"))
}

fn xpub_at(m: &Xpriv, path: &str) -> Xpub {
    let secp = Secp256k1::new();
    Xpub::from_priv(&secp, &m.derive_priv(&secp, &DerivationPath::from_str(path).expect("path")).expect("derive"))
}

/// The SLIP-132 form of `x` under `version` (the export's `_pub`).
fn slip132(x: &Xpub, version: [u8; 4]) -> String {
    let mut b = x.encode();
    b[..4].copy_from_slice(&version);
    bitcoin::base58::encode_check(&b)
}

fn checksum(desc: &str) -> String {
    let mut e = miniscript::descriptor::checksum::Engine::new();
    e.input(desc).expect("descriptor characters");
    format!("{desc}#{}", e.checksum())
}

fn single(name: &str, deriv: &str, open: &str, close: &str, first: &str, pub_version: Option<[u8; 4]>) -> Value {
    let x = xpub_at(&abandon(), deriv);
    let origin = deriv.trim_start_matches("m/");
    let mut s = json!({
        "name": name, "xfp": x.fingerprint().to_string().to_uppercase(), "deriv": deriv, "xpub": x.to_string(),
        "desc": checksum(&format!("{open}[73c5da0a/{origin}]{x}/<0;1>/*{close}")), "first": first,
    });
    if let Some(v) = pub_version {
        s["_pub"] = json!(slip132(&x, v));
    }
    s
}

fn cosigner(deriv: &str, wrap: fn(&str) -> String, pub_version: Option<[u8; 4]>) -> Value {
    let x = xpub_at(&abandon(), deriv);
    let origin = deriv.trim_start_matches("m/");
    let mut s = json!({
        "name": "", "xfp": x.fingerprint().to_string().to_uppercase(), "deriv": deriv, "xpub": x.to_string(),
        "desc": wrap(&format!("sortedmulti(M,[73c5da0a/{origin}]{x}/0/*,...)")),
    });
    if let Some(v) = pub_version {
        s["_pub"] = json!(slip132(&x, v));
    }
    s
}

/// The generic export of the "abandon" device, account 0, as the firmware writes it.
fn export() -> Value {
    let m = abandon();
    let secp = Secp256k1::new();
    json!({
        "chain": "BTC", "xfp": "73C5DA0A", "account": 0, "xpub": Xpub::from_priv(&secp, &m).to_string(),
        "bip44": single("p2pkh", "m/44h/0h/0h", "pkh(", ")", BIP44_FIRST, None),
        "bip49": single("p2sh-p2wpkh", "m/49h/0h/0h", "sh(wpkh(", "))", BIP49_FIRST, Some([0x04, 0x9d, 0x7c, 0xb2])),
        "bip84": single("p2wpkh", "m/84h/0h/0h", "wpkh(", ")", BIP84_FIRST, Some([0x04, 0xb2, 0x47, 0x46])),
        "bip48_1": cosigner("m/48h/0h/0h/1h", |i| format!("sh(wsh({i}))"), Some([0x02, 0x95, 0xb4, 0x3f])),
        "bip48_2": cosigner("m/48h/0h/0h/2h", |i| format!("wsh({i})"), Some([0x02, 0xaa, 0x7e, 0xd3])),
        "bip45": cosigner("m/45h", |i| format!("sh({i})"), None),
    })
}

/// The three cosigners of a 2-of-3 P2WSH wallet at m/48'/0'/0'/2': the "abandon" device and two
/// more masters. Returns (master fingerprint, account key) in that order.
fn wallet_keys() -> Vec<(String, Xpub)> {
    [abandon(), master(&[0x11; 32]), master(&[0x22; 32])]
        .iter()
        .map(|m| {
            let secp = Secp256k1::new();
            let fp = Xpub::from_priv(&secp, m).fingerprint().to_string().to_uppercase();
            (fp, xpub_at(m, "m/48h/0h/0h/2h"))
        })
        .collect()
}

/// A multisig setup file as the firmware writes it.
fn setup_file(keys: &[(String, Xpub)], policy: &str, format: Option<&str>, deriv: &str) -> String {
    let mut t = String::from("# Coldcard Multisig setup file (created on 73C5DA0A)\n#\nName: Vault\n");
    t.push_str(&format!("Policy: {policy}\n"));
    if let Some(f) = format {
        t.push_str(&format!("Format: {f}\n"));
    }
    t.push_str(&format!("\nDerivation: {deriv}\n\n"));
    for (fp, x) in keys {
        t.push_str(&format!("{fp}: {x}\n"));
    }
    t
}

fn first_address(d: &bmk_inputs::descriptors::ParsedDescriptor) -> String {
    let derived = Deriver::default().derive(&d.singles[0], 0, "d").expect("derive");
    Address::from_script(&derived.script_pubkey, Network::Bitcoin).expect("address").to_string()
}

#[test]
fn passing_the_single_key_sections_become_descriptors_and_the_multisig_sections_cosigner_keys() {
    let e = parse_coldcard_export(&export().to_string(), Network::Bitcoin, "export").expect("export");
    assert_eq!(e.xfp.to_string(), "73c5da0a");
    let names: Vec<&str> = e.descriptors.iter().map(|(n, _)| *n).collect();
    assert_eq!(names, vec!["bip44", "bip49", "bip84"]);
    for (_, d) in &e.descriptors {
        assert_eq!(d.fingerprints, vec!["73c5da0a".to_string()]);
        assert_eq!(d.singles.len(), 2, "receive and change chains");
    }
    assert_eq!(e.cosigner_names(), vec!["bip45", "bip48_1", "bip48_2"]);
    let p2wsh = &e.cosigners[2];
    assert_eq!((p2wsh.format, p2wsh.master.to_string()), (MultisigFormat::P2wsh, "73c5da0a".to_string()));
    assert_eq!(p2wsh.xpub, xpub_at(&abandon(), "m/48h/0h/0h/2h"));
}

#[test]
fn passing_a_multisig_setup_file_becomes_a_sortedmulti_wallet_and_covers_the_export_s_section() {
    let file = setup_file(&wallet_keys(), "2 of 3", Some("P2WSH"), "m/48'/0'/0'/2'");
    let w = parse_coldcard_multisig(&file, Network::Bitcoin, "setup").expect("setup file");
    assert_eq!((w.m, w.n, w.format, w.name.as_deref()), (2, 3, MultisigFormat::P2wsh, Some("Vault")));
    assert!(w.descriptor_text.starts_with("wsh(sortedmulti(2,[73c5da0a/48h/0h/0h/2h]xpub"), "{}", w.descriptor_text);
    assert_eq!(w.descriptor.singles.len(), 2, "receive and change chains");
    assert_eq!(w.descriptor.fingerprints.len(), 3);
    let files = vec![
        parse_descriptor_file_noting(&export().to_string(), Network::Bitcoin, "file 1").expect("export"),
        parse_descriptor_file_noting(&file, Network::Bitcoin, "file 2").expect("setup"),
    ];
    let uncovered = resolve_cosigner_sections(&files, &["file 1".into(), "file 2".into()]).expect("consistent");
    assert_eq!(uncovered, vec![vec!["bip45".to_string(), "bip48_1".to_string()], vec![]]);
}

#[test]
fn breaking_an_export_that_contradicts_itself_is_refused_without_repeating_a_key() {
    let check = |mutate: &dyn Fn(&mut Value), want: &str| {
        let mut v = export();
        mutate(&mut v);
        let e = parse_coldcard_export(&v.to_string(), Network::Bitcoin, "export").expect_err(want);
        assert!(e.message.contains(want), "{want}: {e}");
        assert!(!e.to_string().contains("xpub6") && !e.to_string().contains("zpub"), "{e}");
    };
    check(&|v| v["bip84"]["first"] = json!(BIP44_FIRST), "first");
    // The firmware writes the fingerprint of the section's own key: the master's is a contradiction.
    check(&|v| v["bip84"]["xfp"] = json!("73C5DA0A"), "fingerprint of its");
    check(&|v| v["bip49"]["desc"] = v["bip84"]["desc"].clone(), "desc");
    check(&|v| v["bip48_2"]["desc"] = v["bip48_1"]["desc"].clone(), "template");
    check(&|v| v["bip84"]["deriv"] = json!("m/84'/0'/0'/0"), "hardened account path");
    check(&|v| v["bip48_2"]["deriv"] = json!("m/48h/0h/0h/1h"), "script type");
    check(&|v| v["bip84"]["xpub"] = v["bip44"]["xpub"].clone(), "fingerprint of its");
    let mut v = export();
    v["bip49"]["xprv"] = json!("xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi");
    let e = parse_coldcard_export(&v.to_string(), Network::Bitcoin, "export").expect_err("refused");
    assert!(e.message.contains("private key material"));
}

#[test]
fn breaking_a_setup_file_that_breaks_its_own_statements_is_refused_by_line() {
    let keys = wallet_keys();
    let d = "m/48'/0'/0'/2'";
    let refused = |text: String, want: &str| {
        let e = parse_coldcard_multisig(&text, Network::Bitcoin, "setup").expect_err(want);
        assert!(e.message.contains(want), "{want}: {e}");
        assert!(!e.to_string().contains("xpub6"), "{e}");
    };
    refused(setup_file(&keys, "3 of 2", Some("P2WSH"), d), "1 <= M <= N <= 15");
    refused(setup_file(&keys, "2 of 4", Some("P2WSH"), d), "N of its Policy");
    refused(setup_file(&keys, "2 of 3", Some("P2SH-P2WSH"), d), "script type");
    refused(setup_file(&keys, "2 of 3", None, d), "P2SH wallet takes no BIP 48 path");
    refused(setup_file(&keys, "2 of 3", Some("P2TR"), d), "Format");
    let account_keys: Vec<(String, Xpub)> = [abandon(), master(&[0x11; 32]), master(&[0x22; 32])]
        .iter()
        .zip(&keys)
        .map(|(m, (fp, _))| (fp.clone(), xpub_at(m, "m/48h/0h/0h")))
        .collect();
    refused(setup_file(&account_keys, "2 of 3", Some("P2WSH"), "m/48'/0'/0'"), "script type as its fourth step");
    refused(setup_file(&keys, "2 of 3", Some("P2WSH"), "m/48'/0'/0'/2'/0"), "depth");
    let mut twice = keys.clone();
    twice[2] = twice[0].clone();
    refused(setup_file(&twice, "2 of 3", Some("P2WSH"), d), "twice");
    let no_deriv = setup_file(&keys, "2 of 3", Some("P2WSH"), d).replace(&format!("Derivation: {d}"), "");
    refused(no_deriv, "before any Derivation");
    let bare = setup_file(&keys, "2 of 3", Some("P2WSH"), d).replace(&format!("{}: ", keys[1].0), "");
    refused(bare, "without its master fingerprint");
}

#[test]
fn breaking_a_setup_file_that_gives_this_device_another_key_contradicts_the_export() {
    let mut keys = wallet_keys();
    keys[0].1 = xpub_at(&master(&[0x33; 32]), "m/48h/0h/0h/2h");
    let file = setup_file(&keys, "2 of 3", Some("P2WSH"), "m/48'/0'/0'/2'");
    let files = vec![
        parse_descriptor_file_noting(&export().to_string(), Network::Bitcoin, "file 1").expect("export"),
        parse_descriptor_file_noting(&file, Network::Bitcoin, "file 2").expect("setup"),
    ];
    let e = resolve_cosigner_sections(&files, &["file 1".into(), "file 2".into()]).expect_err("contradiction");
    assert!(e.input.contains("bip48_2") && e.message.contains("file 2") && e.message.contains("contradict"), "{e}");
}

#[test]
fn neutral_comments_spelling_and_key_order_do_not_change_the_wallet() {
    let keys = wallet_keys();
    let plain = setup_file(&keys, "2 of 3", Some("P2WSH"), "m/48'/0'/0'/2'");
    let base = parse_coldcard_multisig(&plain, Network::Bitcoin, "a").expect("plain");
    let mut reordered = keys.clone();
    reordered.reverse();
    let noisy = setup_file(&reordered, "2/3", Some("p2wsh"), "m/48h/0h/0h/2h")
        .replace("Name: Vault", "NAME: Vault  # the family vault\n# a comment line\n   ")
        .replace("Policy", "policy");
    let other = parse_coldcard_multisig(&noisy, Network::Bitcoin, "b").expect("noisy");
    assert_eq!(first_address(&base.descriptor), first_address(&other.descriptor), "sortedmulti ignores key order");
    let alias = setup_file(&keys, "2 of 3", Some("p2wsh-p2sh"), "m/48'/0'/0'/1'");
    let modern = setup_file(&keys, "2 of 3", Some("p2sh-p2wsh"), "m/48'/0'/0'/1'");
    let keys1: Vec<(String, Xpub)> = [abandon(), master(&[0x11; 32]), master(&[0x22; 32])]
        .iter()
        .zip(&keys)
        .map(|(m, (fp, _))| (fp.clone(), xpub_at(m, "m/48h/0h/0h/1h")))
        .collect();
    let swap = |t: String| keys.iter().zip(&keys1).fold(t, |t, (a, b)| t.replace(&a.1.to_string(), &b.1.to_string()));
    let a = parse_coldcard_multisig(&swap(alias), Network::Bitcoin, "alias").expect("alias");
    let b = parse_coldcard_multisig(&swap(modern), Network::Bitcoin, "modern").expect("modern");
    assert_eq!(a.descriptor_text, b.descriptor_text, "the old alias names the same format");
    // Removing the multisig sections leaves the single-key descriptors as they were.
    let mut v = export();
    for n in ["bip45", "bip48_1", "bip48_2"] {
        v.as_object_mut().expect("object").remove(n);
    }
    let with = parse_coldcard_export(&export().to_string(), Network::Bitcoin, "e").expect("export");
    let without = parse_coldcard_export(&v.to_string(), Network::Bitcoin, "e").expect("export");
    assert_eq!(with.descriptors, without.descriptors);
    assert!(without.cosigners.is_empty());
}

#[test]
fn inverse_formats_and_networks_are_told_apart() {
    assert!(parse_coldcard_export(&export().to_string(), Network::Testnet, "export").is_err());
    assert!(!is_coldcard_export(r#"{"wallet_name":"w","descriptors":[]}"#));
    assert!(is_coldcard_export(&export().to_string()));
    let file = setup_file(&wallet_keys(), "2 of 3", Some("P2WSH"), "m/48'/0'/0'/2'");
    assert!(is_coldcard_multisig(&file));
    assert!(!is_coldcard_multisig(&export().to_string()));
    assert!(!is_coldcard_multisig("wpkh([73c5da0a/84h/0h/0h]xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rGSJdHsMAa9eLvJh5MFbKhQknpUYNSYWfTxjJGbFtRr/0/*)"));
    // Without a setup file, or with one of another format, the section stays uncovered.
    let export_file = parse_descriptor_file_noting(&export().to_string(), Network::Bitcoin, "f").expect("export");
    let alone = resolve_cosigner_sections(std::slice::from_ref(&export_file), &["f".into()]).expect("alone");
    assert_eq!(alone, vec![vec!["bip45".to_string(), "bip48_1".to_string(), "bip48_2".to_string()]]);
    let other_path: Vec<(String, Xpub)> = [abandon(), master(&[0x11; 32])]
        .iter()
        .map(|m| (Xpub::from_priv(&Secp256k1::new(), m).fingerprint().to_string(), xpub_at(m, "m/48h/0h/1h/2h")))
        .collect();
    let setup = setup_file(&other_path, "1 of 2", Some("P2WSH"), "m/48'/0'/1'/2'");
    let files = vec![export_file, parse_descriptor_file_noting(&setup, Network::Bitcoin, "g").expect("setup")];
    let res = resolve_cosigner_sections(&files, &["f".into(), "g".into()]).expect("another account");
    assert_eq!(res[0].len(), 3, "account 1 covers none of the account 0 sections");
}

#[test]
fn derived_the_fixture_is_the_bip_vectors_and_the_wallet_address_is_recomputed_by_hand() {
    // The export's single-key sections give the first addresses of BIP 44, 49 and 84, and its
    // bip84 key is the BIP 84 account key.
    let parsed = parse_descriptor_file(&export().to_string(), Network::Bitcoin, "file").expect("file");
    let firsts: Vec<String> = parsed.iter().map(first_address).collect();
    assert_eq!(firsts, vec![BIP44_FIRST, BIP49_FIRST, BIP84_FIRST]);
    assert_eq!(export()["bip84"]["_pub"], json!(BIP84_ZPUB));
    // The 2-of-3 wallet's first receive address, built without miniscript: the three keys at
    // /0/0, sorted (BIP 67), in OP_2 <k> <k> <k> OP_3 OP_CHECKMULTISIG, paid to by P2WSH.
    let keys = wallet_keys();
    let w =
        parse_coldcard_multisig(&setup_file(&keys, "2 of 3", Some("P2WSH"), "m/48'/0'/0'/2'"), Network::Bitcoin, "w")
            .expect("wallet");
    let secp = Secp256k1::new();
    let mut pks: Vec<PublicKey> = keys
        .iter()
        .map(|(_, x)| {
            let child = x.derive_pub(&secp, &DerivationPath::from_str("m/0/0").expect("path")).expect("child");
            PublicKey::new(child.public_key)
        })
        .collect();
    pks.sort_by_key(|k| k.to_bytes());
    let mut b = bitcoin::script::Builder::new().push_int(2);
    for k in &pks {
        b = b.push_key(k);
    }
    let script: ScriptBuf = b.push_int(3).push_opcode(bitcoin::opcodes::all::OP_CHECKMULTISIG).into_script();
    assert_eq!(first_address(&w.descriptor), Address::p2wsh(&script, Network::Bitcoin).to_string());
}
