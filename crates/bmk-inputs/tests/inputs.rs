//! Scan inputs, five test classes each:
//! `passing` (the rule fires), `breaking` (bad or hostile input is refused, never
//! echoed), `neutral` (what must not change does not), `inverse` (the rule does
//! not fire), `derived` (agrees with another source: BIP 84, 86 and 49 test
//! vectors, rust-bitcoin).

use std::str::FromStr;

use bitcoin::base64::engine::general_purpose::STANDARD;
use bitcoin::base64::Engine;
use bitcoin::bip32::{ChildNumber, Xpub};
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{Message, Secp256k1, SecretKey};
use bitcoin::sign_message::{signed_msg_hash, MessageSignature};
use bitcoin::{Address, Network};
use bmk_inputs::addresses::parse_address_list;
use bmk_inputs::descriptors::{parse_descriptor, parse_descriptor_file, Deriver};
use bmk_inputs::disclosure::{parse_disclosed_xpub, parse_signed_message, xkey_derivable_from};
use bmk_inputs::secrets::contains_private_key;
use bmk_inputs::xpub::{parse_extended_key, parse_xpub, XpubKind};
use bmk_inputs::InputError;

/// BIP 84 test vectors: account 0 key and addresses.
const BIP84_ZPUB: &str =
    "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs";
const BIP84_RECEIVE_0: &str = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu";
const BIP84_RECEIVE_1: &str = "bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g";
const BIP84_CHANGE_0: &str = "bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el";
const BIP84_RECEIVE_0_KEY: &str = "0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c";
const BIP84_ROOT_ZPUB: &str =
    "zpub6jftahH18ngZxLmXaKw3GSZzZsszmt9WqedkyZdezFtWRFBZqsQH5hyUmb4pCEeZGmVfQuP5bedXTB8is6fTv19U1GQRyQUKQGUTzyHACMF";
/// BIP 86 test vectors.
const BIP86_XPUB: &str =
    "xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ";
const BIP86_RECEIVE_0: &str = "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr";
const BIP86_RECEIVE_1: &str = "bc1p4qhjn9zdvkux4e44uhx8tc55attvtyu358kutcqkudyccelu0was9fqzwh";
const BIP86_CHANGE_0: &str = "bc1p3qkhfews2uk44qtvauqyr2ttdsw7svhkl9nkm9s9c3x4ax5h60wqwruhk7";
/// BIP 49 test vectors (testnet, SLIP-132 `upub`).
const BIP49_UPUB: &str =
    "upub5EFU65HtV5TeiSHmZZm7FUffBGy8UKeqp7vw43jYbvZPpoVsgU93oac7Wk3u6moKegAEWtGNF8DehrnHtv21XXEMYRUocHqguyjknFHYfgY";
const BIP49_RECEIVE_0: &str = "2Mww8dCYPUpKHofjgcXcBCEGmniw9CoaiD2";

fn spk(address: &str, network: Network) -> bitcoin::ScriptBuf {
    Address::from_str(address).unwrap().require_network(network).unwrap().script_pubkey()
}

fn xpub_of(zpub: &str) -> Xpub {
    parse_extended_key(zpub, Network::Bitcoin, "t").unwrap().xpub
}

mod descriptors {
    use super::*;

    #[test]
    fn passing_a_ranged_multipath_descriptor_derives_receive_and_change() {
        let account = xpub_of(BIP84_ZPUB);
        let d =
            parse_descriptor(&format!("wpkh([73c5da0a/84h/0h/0h]{account}/<0;1>/*)"), Network::Bitcoin, "d").unwrap();
        assert_eq!(d.singles.len(), 2);
        assert!(d.singles.iter().all(|s| s.ranged));
        assert_eq!(d.fingerprints, vec!["73c5da0a".to_string()]);
        assert_eq!(d.checksum.len(), 8);
        let deriver = Deriver::default();
        let r0 = deriver.derive(&d.singles[0], 0, "d").unwrap();
        assert_eq!(r0.script_pubkey, spk(BIP84_RECEIVE_0, Network::Bitcoin));
        assert_eq!(r0.index, Some(0));
        let key = bitcoin::PublicKey::from_str(BIP84_RECEIVE_0_KEY).unwrap();
        assert_eq!(r0.keys, vec![bmk_core::keys::x_of(&key.inner)]);
        assert_eq!(deriver.derive(&d.singles[1], 0, "d").unwrap().script_pubkey, spk(BIP84_CHANGE_0, Network::Bitcoin));
    }

    #[test]
    fn breaking_private_keys_wrong_networks_hardened_steps_and_bad_checksums_are_refused() {
        let account = xpub_of(BIP84_ZPUB);
        let xprv = "xprv9xgqHN7yz9MwCkxsBPN5qetuNdQSUttZNKw1dcYTV4mkaAFiBVGQziHs3NRSWMkCzvgjEe3n9xV8oYywvM8at9yRqyaZVz6TYYhX98VjsUk";
        let e = parse_descriptor(&format!("wpkh({xprv}/0/*)"), Network::Bitcoin, "d").unwrap_err();
        assert!(e.message.contains("private key"));
        assert!(!e.to_string().contains(xprv) && !e.to_string().contains(&xprv[..20]));
        let wif = "KyZpNDKnfs94vbrwhJneDi77V6jF64PWPF8x5cdJb8ifgg2DUc9d";
        let e = parse_descriptor(&format!("wpkh({wif})"), Network::Bitcoin, "d").unwrap_err();
        assert!(!e.to_string().contains(wif));
        assert!(parse_descriptor(&format!("wpkh({account}/0/*)"), Network::Testnet, "d").is_err());
        assert!(parse_descriptor(&format!("wpkh({account}/0h/*)"), Network::Bitcoin, "d").is_err());
        assert!(parse_descriptor(&format!("wpkh({account}/0/*h)"), Network::Bitcoin, "d").is_err());
        let good = parse_descriptor(&format!("wpkh({account}/0/*)"), Network::Bitcoin, "d").unwrap();
        let wrong_checksum = if good.checksum.starts_with('q') { "pppppppp" } else { "qqqqqqqq" };
        assert!(parse_descriptor(&format!("wpkh({account}/0/*)#{wrong_checksum}"), Network::Bitcoin, "d").is_err());
        assert!(parse_descriptor("wpkh(", Network::Bitcoin, "d").is_err());
        assert!(parse_descriptor(&"wsh(".repeat(2000), Network::Bitcoin, "d").is_err());
    }

    #[test]
    fn neutral_checksum_presence_and_spacing_do_not_change_the_scripts() {
        let account = xpub_of(BIP84_ZPUB);
        let plain = parse_descriptor(&format!("wpkh({account}/0/*)"), Network::Bitcoin, "d").unwrap();
        let with_checksum =
            parse_descriptor(&format!("  wpkh({account}/0/*)#{}  ", plain.checksum), Network::Bitcoin, "d").unwrap();
        assert_eq!(plain, with_checksum);
    }

    #[test]
    fn inverse_a_descriptor_without_wildcard_is_not_ranged() {
        let d = parse_descriptor(&format!("pk({BIP84_RECEIVE_0_KEY})"), Network::Bitcoin, "d").unwrap();
        assert_eq!(d.singles.len(), 1);
        assert!(!d.singles[0].ranged);
        let r = Deriver::default().derive(&d.singles[0], 7, "d").unwrap();
        assert_eq!(r.index, None);
        assert!(r.script_pubkey.is_p2pk());
    }

    #[test]
    fn derived_bip86_and_core_listdescriptors_export_agree_with_the_bips() {
        let json = format!(
            r#"{{"wallet_name":"w","descriptors":[{{"desc":"tr({BIP86_XPUB}/0/*)","timestamp":1,"active":true,"internal":false,"range":[0,999],"next":0}},{{"desc":"tr({BIP86_XPUB}/1/*)","active":true,"internal":true}}]}}"#
        );
        let parsed = parse_descriptor_file(&json, Network::Bitcoin, "f").unwrap();
        assert_eq!(parsed.len(), 2);
        let deriver = Deriver::default();
        let r0 = deriver.derive(&parsed[0].singles[0], 0, "f").unwrap();
        let r1 = deriver.derive(&parsed[0].singles[0], 1, "f").unwrap();
        let c0 = deriver.derive(&parsed[1].singles[0], 0, "f").unwrap();
        assert_eq!(r0.script_pubkey, spk(BIP86_RECEIVE_0, Network::Bitcoin));
        assert_eq!(r1.script_pubkey, spk(BIP86_RECEIVE_1, Network::Bitcoin));
        assert_eq!(c0.script_pubkey, spk(BIP86_CHANGE_0, Network::Bitcoin));
        // BIP 86: internal key of the first receiving address.
        assert_eq!(
            bitcoin::hex::DisplayHex::to_lower_hex_string(&r0.keys[0][..]),
            "cc8a4bc64d897bddc5fbc2f670f7a8ba0b386779106cf1223c6fc5d7cd6fc115"
        );
        let text = format!("# exported\n\ntr({BIP86_XPUB}/0/*)\ntr({BIP86_XPUB}/1/*)\n");
        let from_text = parse_descriptor_file(&text, Network::Bitcoin, "f").unwrap();
        assert_eq!(from_text, parsed);
    }
}

mod xpub {
    use super::*;

    #[test]
    fn passing_slip132_versions_pick_their_script_type() {
        assert_eq!(parse_xpub(BIP84_ZPUB, Network::Bitcoin, "x").unwrap().descriptors.len(), 1);
        assert_eq!(parse_xpub(BIP84_ZPUB, Network::Bitcoin, "x").unwrap().descriptors[0].0, "wpkh");
        let plain = parse_xpub(BIP86_XPUB, Network::Bitcoin, "x").unwrap();
        let names: Vec<&str> = plain.descriptors.iter().map(|(n, _)| *n).collect();
        assert_eq!(names, vec!["pkh", "sh_wpkh", "wpkh", "tr"]);
        assert_eq!(parse_xpub(BIP49_UPUB, Network::Testnet, "x").unwrap().descriptors[0].0, "sh_wpkh");
    }

    #[test]
    fn breaking_private_multisig_mangled_and_wrong_network_keys_are_refused() {
        let zprv = "zprvAdG4iTXWBoARxkkzNpNh8r6Qag3irQB8PzEMkAFeTRXxHpbF9z4QgEvBRmfvqWvGp42t42nvgGpNgYSJA9iefm1yYNZKEm7z6qUWCroSQnE";
        let e = parse_xpub(zprv, Network::Bitcoin, "x").unwrap_err();
        assert!(!e.to_string().contains(&zprv[..20]));
        assert!(parse_xpub(BIP84_ZPUB, Network::Testnet, "x").is_err());
        let mut mangled = BIP84_ZPUB.to_string();
        mangled.replace_range(10..11, if &BIP84_ZPUB[10..11] == "a" { "b" } else { "a" });
        assert!(parse_xpub(&mangled, Network::Bitcoin, "x").is_err());
        assert!(parse_xpub(&format!("{BIP84_ZPUB}/0/*"), Network::Bitcoin, "x").is_err());
        // A SLIP-132 multisig version (Zpub): built from the same key with its version bytes changed.
        let mut data = bitcoin::base58::decode_check(BIP84_ZPUB).unwrap();
        data[..4].copy_from_slice(&[0x02, 0xaa, 0x7e, 0xd3]);
        let zpub_multisig = bitcoin::base58::encode_check(&data);
        let e = parse_xpub(&zpub_multisig, Network::Bitcoin, "x").unwrap_err();
        assert!(e.message.contains("multisig"));
        assert_eq!(parse_extended_key(&zpub_multisig, Network::Bitcoin, "x").unwrap().kind, XpubKind::Multisig);
    }

    #[test]
    fn neutral_an_origin_changes_fingerprints_but_not_scripts() {
        let bare = parse_xpub(BIP84_ZPUB, Network::Bitcoin, "x").unwrap();
        let with_origin = parse_xpub(&format!("[73c5da0a/84h/0h/0h]{BIP84_ZPUB}"), Network::Bitcoin, "x").unwrap();
        let deriver = Deriver::default();
        for i in 0..3 {
            assert_eq!(
                deriver.derive(&bare.descriptors[0].1.singles[0], i, "x").unwrap().script_pubkey,
                deriver.derive(&with_origin.descriptors[0].1.singles[0], i, "x").unwrap().script_pubkey
            );
        }
        assert!(bare.descriptors[0].1.fingerprints.is_empty());
        assert_eq!(with_origin.descriptors[0].1.fingerprints, vec!["73c5da0a".to_string()]);
    }

    #[test]
    fn inverse_a_plain_xpub_is_not_limited_to_one_script_type() {
        let plain = parse_xpub(BIP86_XPUB, Network::Bitcoin, "x").unwrap();
        assert_eq!(plain.key.kind, XpubKind::AnySingleKey);
        assert_eq!(plain.descriptors.len(), 4);
    }

    #[test]
    fn derived_bip84_and_bip49_addresses() {
        let deriver = Deriver::default();
        let z = parse_xpub(BIP84_ZPUB, Network::Bitcoin, "x").unwrap();
        let single = &z.descriptors[0].1.singles;
        assert_eq!(deriver.derive(&single[0], 0, "x").unwrap().script_pubkey, spk(BIP84_RECEIVE_0, Network::Bitcoin));
        assert_eq!(deriver.derive(&single[0], 1, "x").unwrap().script_pubkey, spk(BIP84_RECEIVE_1, Network::Bitcoin));
        assert_eq!(deriver.derive(&single[1], 0, "x").unwrap().script_pubkey, spk(BIP84_CHANGE_0, Network::Bitcoin));
        let u = parse_xpub(BIP49_UPUB, Network::Testnet, "x").unwrap();
        assert_eq!(
            deriver.derive(&u.descriptors[0].1.singles[0], 0, "x").unwrap().script_pubkey,
            spk(BIP49_RECEIVE_0, Network::Testnet)
        );
    }
}

mod addresses {
    use super::*;

    #[test]
    fn passing_each_address_becomes_its_script() {
        let list = parse_address_list(
            &format!("{BIP84_RECEIVE_0}\n{BIP86_RECEIVE_0} # taproot\n1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa\n"),
            Network::Bitcoin,
            "a",
        )
        .unwrap();
        assert_eq!(list.len(), 3);
        assert_eq!(list[1].line, 2);
        assert!(list[1].script_pubkey.is_p2tr());
        assert!(list[2].script_pubkey.is_p2pkh());
    }

    #[test]
    fn breaking_private_keys_garbage_and_other_networks_are_refused_without_echo() {
        let wif = "KyZpNDKnfs94vbrwhJneDi77V6jF64PWPF8x5cdJb8ifgg2DUc9d";
        let e = parse_address_list(&format!("{BIP84_RECEIVE_0}\n{wif}\n"), Network::Bitcoin, "a").unwrap_err();
        assert_eq!(e.input, "a, line 2");
        assert!(!e.to_string().contains(wif));
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let e = parse_address_list(phrase, Network::Bitcoin, "a").unwrap_err();
        assert!(!e.to_string().contains("abandon"));
        assert!(parse_address_list(BIP49_RECEIVE_0, Network::Bitcoin, "a").is_err());
        assert!(parse_address_list(&"1".repeat(500), Network::Bitcoin, "a").is_err());
        assert!(parse_address_list("# only a comment\n\n", Network::Bitcoin, "a").is_err());
        let mut bad_checksum = BIP84_RECEIVE_0.to_string();
        bad_checksum.pop();
        bad_checksum.push('q');
        assert!(parse_address_list(&bad_checksum, Network::Bitcoin, "a").is_err());
    }

    #[test]
    fn neutral_comments_blank_lines_crlf_and_duplicates_do_not_change_the_set() {
        let a = parse_address_list(&format!("{BIP84_RECEIVE_0}\n{BIP84_RECEIVE_1}\n"), Network::Bitcoin, "a").unwrap();
        let b = parse_address_list(
            &format!("# header\r\n\r\n  {BIP84_RECEIVE_0}  \r\n{BIP84_RECEIVE_1}\r\n{BIP84_RECEIVE_0}\r\n"),
            Network::Bitcoin,
            "a",
        )
        .unwrap();
        let scripts =
            |l: &[bmk_inputs::addresses::AddressEntry]| l.iter().map(|e| e.script_pubkey.clone()).collect::<Vec<_>>();
        assert_eq!(scripts(&a), scripts(&b));
    }

    #[test]
    fn inverse_text_after_an_address_must_be_a_comment() {
        assert!(parse_address_list(&format!("{BIP84_RECEIVE_0} label"), Network::Bitcoin, "a").is_err());
        assert!(parse_address_list(&format!("{BIP84_RECEIVE_0} #label"), Network::Bitcoin, "a").is_ok());
    }

    #[test]
    fn derived_address_scripts_match_rust_bitcoin_constructors() {
        let list = parse_address_list(BIP84_RECEIVE_0, Network::Bitcoin, "a").unwrap();
        let key = bitcoin::CompressedPublicKey::from_str(BIP84_RECEIVE_0_KEY).unwrap();
        assert_eq!(list[0].script_pubkey, Address::p2wpkh(&key, Network::Bitcoin).script_pubkey());
    }
}

mod private_key_material {
    use super::*;

    #[test]
    fn passing_wif_and_extended_private_keys_are_detected() {
        assert!(contains_private_key("KyZpNDKnfs94vbrwhJneDi77V6jF64PWPF8x5cdJb8ifgg2DUc9d"));
        assert!(contains_private_key("cULrpoZGXiuC19Uhvykx7NugygA3k86b3hmdCeyvHYQZSxojGyXJ"));
        assert!(contains_private_key(
            "wpkh(xprv9xgqHN7yz9MwCkxsBPN5qetuNdQSUttZNKw1dcYTV4mkaAFiBVGQziHs3NRSWMkCzvgjEe3n9xV8oYywvM8at9yRqyaZVz6TYYhX98VjsUk/0/*)"
        ));
    }

    #[test]
    fn breaking_parser_messages_are_never_shown_since_they_may_quote_the_input() {
        // miniscript's own message would quote these fragments; ours does not.
        let account = xpub_of(BIP84_ZPUB);
        for (text, words) in [
            (format!("wsh(multi(2,{account}/0/*,secretword))"), vec!["secretword"]),
            (format!("wpkh({account}/0/*,extra)"), vec!["extra"]),
            ("frobnicate(02aa)".to_string(), vec!["frobnicate"]),
            ("wsh(pk(hunter2hunter2))".to_string(), vec!["hunter2"]),
            (format!("sh(wpkh({account}/0/*)"), vec![]),
        ] {
            let e = parse_descriptor(&text, Network::Bitcoin, "descriptor 1").unwrap_err();
            let shown = e.to_string();
            assert!(!shown.contains(&account.to_string()[..20]), "{shown}");
            for w in words {
                assert!(!shown.contains(w), "{shown}");
            }
        }
        let e = parse_descriptor("wpkh(02aa)\u{e9}", Network::Bitcoin, "d").unwrap_err();
        assert_eq!(e.message, "character 11 is not allowed in a descriptor");
        let e = parse_descriptor(&format!("sh(wpkh({account}/0/*)"), Network::Bitcoin, "d").unwrap_err();
        assert_eq!(e.message, "its parentheses or braces do not balance");
    }

    #[test]
    fn neutral_public_material_is_not_flagged() {
        for s in [BIP84_ZPUB, BIP86_XPUB, BIP84_RECEIVE_0, "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", BIP84_RECEIVE_0_KEY] {
            assert!(!contains_private_key(s), "{s}");
        }
    }

    #[test]
    fn inverse_a_wif_with_a_broken_checksum_is_not_a_key() {
        assert!(!contains_private_key("KyZpNDKnfs94vbrwhJneDi77V6jF64PWPF8x5cdJb8ifgg2DUc9e"));
    }

    #[test]
    fn derived_detection_agrees_with_rust_bitcoin_wif_parsing() {
        let secp = Secp256k1::new();
        for i in 1u8..=20 {
            let sk = SecretKey::from_slice(&[i; 32]).unwrap();
            for network in [Network::Bitcoin, Network::Testnet] {
                for compressed in [true, false] {
                    let key = bitcoin::PrivateKey { compressed, network: network.into(), inner: sk };
                    let wif = key.to_wif();
                    assert!(contains_private_key(&format!("pk({wif})")), "{i}");
                    let _ = key.public_key(&secp);
                }
            }
        }
    }
}

mod declared_xpub {
    use super::*;

    fn account() -> Xpub {
        xpub_of(BIP84_ZPUB)
    }

    fn xkey_of(descriptor: &str) -> miniscript::descriptor::DescriptorXKey<Xpub> {
        let d = parse_descriptor(descriptor, Network::Bitcoin, "d").unwrap();
        d.singles[0].xkeys().remove(0)
    }

    #[test]
    fn passing_the_descriptor_key_itself_or_a_key_on_its_path_discloses() {
        let secp = Secp256k1::verification_only();
        let x = xkey_of(&format!("wpkh({}/0/*)", account()));
        let declared = parse_disclosed_xpub(BIP84_ZPUB, Network::Bitcoin, "x").unwrap();
        assert!(xkey_derivable_from(&x, &declared.key, &secp));
        let receive_chain = account().ckd_pub(&secp, ChildNumber::from_normal_idx(0).unwrap()).unwrap();
        let declared = parse_disclosed_xpub(&receive_chain.to_string(), Network::Bitcoin, "x").unwrap();
        assert!(xkey_derivable_from(&x, &declared.key, &secp));
    }

    #[test]
    fn breaking_the_root_key_does_not_disclose_hardened_accounts() {
        let secp = Secp256k1::verification_only();
        let x = xkey_of(&format!("wpkh([73c5da0a/84h/0h/0h]{}/0/*)", account()));
        let root = parse_disclosed_xpub(BIP84_ROOT_ZPUB, Network::Bitcoin, "x").unwrap();
        assert!(!xkey_derivable_from(&x, &root.key, &secp));
        assert!(parse_disclosed_xpub("not a key", Network::Bitcoin, "x").is_err());
        assert!(parse_disclosed_xpub(BIP84_ZPUB, Network::Testnet, "x").is_err());
    }

    #[test]
    fn neutral_slip132_and_bip32_forms_of_a_declared_key_are_the_same_key() {
        let secp = Secp256k1::verification_only();
        let x = xkey_of(&format!("wpkh({}/0/*)", account()));
        let a = parse_disclosed_xpub(BIP84_ZPUB, Network::Bitcoin, "x").unwrap();
        let b = parse_disclosed_xpub(&account().to_string(), Network::Bitcoin, "x").unwrap();
        assert_eq!(a.key.xpub, b.key.xpub);
        assert_eq!(xkey_derivable_from(&x, &a.key, &secp), xkey_derivable_from(&x, &b.key, &secp));
    }

    #[test]
    fn inverse_a_sibling_chain_or_another_account_does_not_disclose() {
        let secp = Secp256k1::verification_only();
        let x = xkey_of(&format!("wpkh({}/0/*)", account()));
        let change_chain = account().ckd_pub(&secp, ChildNumber::from_normal_idx(1).unwrap()).unwrap();
        let declared = parse_disclosed_xpub(&change_chain.to_string(), Network::Bitcoin, "x").unwrap();
        assert!(!xkey_derivable_from(&x, &declared.key, &secp));
        let other = parse_disclosed_xpub(BIP86_XPUB, Network::Bitcoin, "x").unwrap();
        assert!(!xkey_derivable_from(&x, &other.key, &secp));
    }

    #[test]
    fn derived_a_declared_parent_is_found_by_fingerprint_and_by_origins() {
        let secp = Secp256k1::verification_only();
        let child = account().ckd_pub(&secp, ChildNumber::from_normal_idx(5).unwrap()).unwrap();
        // Descriptor key = account/5, declared = account: parent fingerprint path.
        let x = xkey_of(&format!("wpkh({child}/0/*)"));
        let declared = parse_disclosed_xpub(BIP84_ZPUB, Network::Bitcoin, "x").unwrap();
        assert!(xkey_derivable_from(&x, &declared.key, &secp));
        // Same with both origins written out, two unhardened steps apart.
        let grandchild = child.ckd_pub(&secp, ChildNumber::from_normal_idx(7).unwrap()).unwrap();
        let x = xkey_of(&format!("wpkh([73c5da0a/84h/0h/0h/5/7]{grandchild}/*)"));
        let declared =
            parse_disclosed_xpub(&format!("[73c5da0a/84h/0h/0h]{BIP84_ZPUB}"), Network::Bitcoin, "x").unwrap();
        assert!(xkey_derivable_from(&x, &declared.key, &secp));
        assert_eq!(grandchild, account().derive_pub(&secp, &[ChildNumber::from(5), ChildNumber::from(7)]).unwrap());
    }
}

mod signed_message {
    use super::*;

    pub(super) fn sign(message: &str, secret: u8, header_base: u8) -> String {
        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(&[secret; 32]).unwrap();
        let digest = Message::from_digest(signed_msg_hash(message).to_byte_array());
        let (recid, compact) = secp.sign_ecdsa_recoverable(&digest, &sk).serialize_compact();
        let mut sig = vec![header_base + recid.to_i32() as u8];
        sig.extend(compact);
        STANDARD.encode(sig)
    }

    pub(super) fn armored(message: &str, address: &str, signature: &str) -> String {
        format!("-----BEGIN BITCOIN SIGNED MESSAGE-----\n{message}\n-----BEGIN SIGNATURE-----\n{address}\n{signature}\n-----END BITCOIN SIGNED MESSAGE-----\n")
    }

    fn key(secret: u8) -> bitcoin::PublicKey {
        let secp = Secp256k1::new();
        bitcoin::PublicKey::new(SecretKey::from_slice(&[secret; 32]).unwrap().public_key(&secp))
    }

    pub(super) fn p2wpkh_address(secret: u8) -> String {
        Address::p2wpkh(&bitcoin::CompressedPublicKey(key(secret).inner), Network::Bitcoin).to_string()
    }

    #[test]
    fn passing_the_key_is_recovered_for_p2wpkh_and_p2pkh_addresses() {
        let m = parse_signed_message(
            &armored("I own this", &p2wpkh_address(3), &sign("I own this", 3, 39)),
            Network::Bitcoin,
            "s",
        )
        .unwrap();
        assert_eq!(m.public_key, key(3));
        let p2pkh = Address::p2pkh(key(4), Network::Bitcoin).to_string();
        let text = format!(
            "-----BEGIN BITCOIN SIGNED MESSAGE-----\nline one\nline two\n-----BEGIN BITCOIN SIGNATURE-----\n{p2pkh}\n{}\n-----END BITCOIN SIGNATURE-----\n",
            sign("line one\nline two", 4, 31)
        );
        assert_eq!(parse_signed_message(&text, Network::Bitcoin, "s").unwrap().public_key, key(4));
    }

    #[test]
    fn breaking_altered_text_wrong_address_and_garbage_are_refused() {
        let sig = sign("I own this", 3, 39);
        assert!(parse_signed_message(&armored("I own that", &p2wpkh_address(3), &sig), Network::Bitcoin, "s").is_err());
        assert!(parse_signed_message(&armored("I own this", &p2wpkh_address(5), &sig), Network::Bitcoin, "s").is_err());
        assert!(parse_signed_message(&armored("I own this", &p2wpkh_address(3), "!!!"), Network::Bitcoin, "s").is_err());
        assert!(parse_signed_message("no armor at all", Network::Bitcoin, "s").is_err());
        let mut bad_header = STANDARD.decode(&sig).unwrap();
        bad_header[0] = 50;
        assert!(parse_signed_message(
            &armored("I own this", &p2wpkh_address(3), &STANDARD.encode(bad_header)),
            Network::Bitcoin,
            "s"
        )
        .is_err());
    }

    #[test]
    fn neutral_crlf_line_endings_give_the_same_key() {
        let text = armored("I own this", &p2wpkh_address(3), &sign("I own this", 3, 39)).replace('\n', "\r\n");
        assert_eq!(parse_signed_message(&text, Network::Bitcoin, "s").unwrap().public_key, key(3));
    }

    #[test]
    fn inverse_a_taproot_address_is_not_read_as_bip137() {
        let secp = Secp256k1::verification_only();
        let tr = Address::p2tr(&secp, key(3).inner.x_only_public_key().0, None, Network::Bitcoin).to_string();
        let e = parse_signed_message(&armored("I own this", &tr, &sign("I own this", 3, 39)), Network::Bitcoin, "s")
            .unwrap_err();
        assert!(e.message.contains("BIP 322"));
    }

    #[test]
    fn derived_recovery_agrees_with_rust_bitcoin_message_signature() {
        let sig_b64 = sign("hello", 6, 31);
        let ours = parse_signed_message(
            &armored("hello", &Address::p2pkh(key(6), Network::Bitcoin).to_string(), &sig_b64),
            Network::Bitcoin,
            "s",
        )
        .unwrap();
        let theirs = MessageSignature::from_base64(&sig_b64)
            .unwrap()
            .recover_pubkey(&Secp256k1::verification_only(), signed_msg_hash("hello"))
            .unwrap();
        assert_eq!(ours.public_key, theirs);
    }
}

mod recovery_phrase {
    //! A recovery phrase given where public data is expected is refused before
    //! parsing, and no word of it is ever repeated.
    use super::signed_message::{armored, p2wpkh_address, sign};
    use super::*;
    use bmk_inputs::secrets::{arguments_hold_secret, contains_recovery_phrase, find_secret, is_phrase_word, Secret};

    /// Mnemonics of the BIP 39 test vectors (12, 12, 18 and 24 words).
    const PHRASES: [&str; 4] = [
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        "legal winner thank year wave sausage worth useful legal winner thank yellow",
        "letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter always",
        "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote",
    ];

    fn no_word_repeated(e: &InputError, phrase: &str) -> bool {
        let shown = e.to_string();
        phrase.split_whitespace().all(|w| !shown.contains(w))
    }

    #[test]
    fn passing_phrases_are_recognized_however_they_are_written() {
        for phrase in PHRASES {
            assert_eq!(find_secret(phrase), Some(Secret::RecoveryPhrase), "{phrase}");
            let words: Vec<&str> = phrase.split_whitespace().collect();
            let numbered: String = words.iter().enumerate().map(|(i, w)| format!("{}. {w}\n", i + 1)).collect();
            let mut capitalized = phrase.to_string();
            capitalized[..1].make_ascii_uppercase();
            for form in [numbered, words.join(","), capitalized, phrase.to_uppercase()] {
                assert!(contains_recovery_phrase(&form), "{form}");
            }
            assert!(arguments_hold_secret(&words));
        }
    }

    #[test]
    fn breaking_a_phrase_is_refused_in_every_input_and_no_word_is_repeated() {
        let phrase = PHRASES[0];
        let b = Network::Bitcoin;
        let refused: Vec<InputError> = vec![
            parse_descriptor(phrase, b, "descriptor 1").unwrap_err(),
            parse_descriptor(&format!("wsh({phrase})"), b, "descriptor 1").unwrap_err(),
            parse_descriptor(&format!("sh({phrase})"), b, "descriptor 1").unwrap_err(),
            parse_descriptor(&format!("my seed is {phrase}"), b, "descriptor 1").unwrap_err(),
            parse_descriptor(&format!("wsh({})", phrase.replace(' ', ",")), b, "descriptor 1").unwrap_err(),
            parse_descriptor_file(&format!("# exported\n{phrase}\n"), b, "descriptor file 1").unwrap_err(),
            parse_descriptor_file(&format!(r#"{{"descriptors":[{{"desc":"{phrase}"}}]}}"#), b, "descriptor file 1")
                .unwrap_err(),
            parse_xpub(phrase, b, "extended public key 1").unwrap_err(),
            parse_disclosed_xpub(phrase, b, "disclosed extended public key 1").unwrap_err(),
            parse_address_list(&format!("{BIP84_RECEIVE_0}\n{phrase}\n"), b, "address list 1").unwrap_err(),
            parse_signed_message(phrase, b, "signed message 1").unwrap_err(),
            parse_signed_message(&armored("I own this", phrase, &sign("I own this", 3, 39)), b, "signed message 1")
                .unwrap_err(),
            parse_signed_message(&armored("I own this", &p2wpkh_address(3), phrase), b, "signed message 1")
                .unwrap_err(),
        ];
        for e in &refused {
            assert!(e.message.contains("recovery phrase"), "{e}");
            assert!(no_word_repeated(e, phrase), "{e}");
        }
        // Fewer than 12 words in a descriptor are no phrase, and are not repeated either.
        let short = "abandon abandon abandon abandon about";
        for text in [format!("wsh({short})"), format!("wsh({})", short.replace(' ', ","))] {
            let e = parse_descriptor(&text, b, "descriptor 1").unwrap_err();
            assert!(no_word_repeated(&e, short), "{e}");
        }
    }

    #[test]
    fn neutral_prose_where_prose_belongs_is_accepted() {
        // Prose of fourteen short words has the shape of a phrase: comments and
        // the text of a signed message are prose, and are neither checked nor shown.
        let prose = "the funds were moved from this wallet after the hardware device broke during travel";
        assert!(contains_recovery_phrase(prose));
        let account = xpub_of(BIP84_ZPUB);
        let file = format!("# {prose}\nwpkh({account}/0/*)\n");
        assert_eq!(parse_descriptor_file(&file, Network::Bitcoin, "f").unwrap().len(), 1);
        let list = format!("# {prose}\n{BIP84_RECEIVE_0} # {prose}\n");
        assert_eq!(parse_address_list(&list, Network::Bitcoin, "a").unwrap().len(), 1);
        let m = parse_signed_message(&armored(prose, &p2wpkh_address(3), &sign(prose, 3, 39)), Network::Bitcoin, "s")
            .unwrap();
        assert_eq!(m.address, p2wpkh_address(3));
        let eleven: Vec<&str> = PHRASES[0].split_whitespace().take(11).collect();
        assert!(!contains_recovery_phrase(&eleven.join(" ")));
        assert!(!arguments_hold_secret(&eleven));
    }

    #[test]
    fn inverse_public_inputs_never_look_like_a_phrase() {
        let account = xpub_of(BIP84_ZPUB);
        let mut samples: Vec<String> = [
            BIP84_ZPUB,
            BIP86_XPUB,
            BIP49_UPUB,
            BIP84_ROOT_ZPUB,
            BIP84_RECEIVE_0,
            BIP86_RECEIVE_0,
            BIP49_RECEIVE_0,
            "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
            "BC1QCR8TE4KR609GCAWUTMRZA0J4XV80JY8Z306FYU",
            BIP84_RECEIVE_0_KEY,
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        samples.push(format!("wsh(and_v(v:pk([73c5da0a/84h/0h/0h]{account}/0/*),or_d(pk({account}/1/*),older(144))))"));
        samples.push(format!("wsh(sortedmulti(2,{account}/0/*,{account}/1/*,{account}/2/*))"));
        samples.push(sign("hello", 6, 31));
        let mut state = 0x2545_f491_4f6c_dd1du64;
        for _ in 0..2_000 {
            let mut hex = String::new();
            for _ in 0..40 {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                hex.push_str(&format!("{:02x}", state as u8));
            }
            samples.push(hex);
        }
        for s in &samples {
            assert_eq!(find_secret(s), None, "{s}");
        }
        for token in ["", "ab", "Ab", "abcdefghi", "ABCDEFGHI", "aBc", "abC", "ab1", "a-b"] {
            assert!(!is_phrase_word(token), "{token:?}");
        }
    }

    #[test]
    fn derived_every_word_of_the_bip39_vectors_has_the_word_form_and_both_detectors_agree() {
        for phrase in PHRASES {
            let words: Vec<&str> = phrase.split_whitespace().collect();
            assert!(matches!(words.len(), 12 | 18 | 24));
            assert!(words.iter().all(|w| is_phrase_word(w)), "{phrase}");
            for n in [11, 12, 13] {
                let first: Vec<&str> = words.iter().copied().cycle().take(n).collect();
                assert_eq!(arguments_hold_secret(&first), contains_recovery_phrase(&first.join(" ")), "{n}");
                assert_eq!(contains_recovery_phrase(&first.join(" ")), n >= 12, "{n}");
            }
        }
    }
}

mod own_forms {
    //! `addr()` and `raw()` (BIP 385), `combo()` (BIP 384) and `rawtr()`
    //! (BIP 394), which Bitcoin Core writes in `listdescriptors` exports. The
    //! scripts expected are those of the BIPs' test vectors.
    use super::*;
    use bitcoin::key::TweakedPublicKey;
    use bitcoin::secp256k1::XOnlyPublicKey;
    use bitcoin::ScriptBuf;

    /// The key of the BIP 384 and BIP 394 vectors: compressed, uncompressed, x-only.
    const KEY_03: &str = "03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd";
    const KEY_04: &str = "04a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd5b8dec5235a0fa8722476c7709c02559e3aa73aa03918ba2d492eea75abea235";
    const XONLY: &str = "a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd";
    /// The extended public key of the BIP 384 and BIP 394 vectors.
    const VECTOR_XPUB: &str =
        "xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL";

    fn derived(parsed: &bmk_inputs::descriptors::ParsedDescriptor, single: usize, index: u32) -> String {
        Deriver::default().derive(&parsed.singles[single], index, "d").unwrap().script_pubkey.to_hex_string()
    }

    fn scripts(descriptor: &str) -> Vec<String> {
        let parsed = parse_descriptor(descriptor, Network::Bitcoin, "d").unwrap();
        (0..parsed.singles.len()).map(|s| derived(&parsed, s, 0)).collect()
    }

    #[test]
    fn passing_each_form_gives_the_scripts_of_its_bip() {
        assert_eq!(scripts("raw(deadbeef)"), ["deadbeef"]);
        assert_eq!(
            scripts("raw(a9149a4d9901d6af519b2a23d4a2f51650fcba87ce7b87)"),
            ["a9149a4d9901d6af519b2a23d4a2f51650fcba87ce7b87"]
        );
        assert_eq!(
            scripts("addr(3PUNyaW7M55oKWJ3kDukwk9bsKvryra15j)"),
            ["a914eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee87"]
        );
        assert_eq!(
            scripts(&format!("combo({KEY_03})")),
            [
                "2103a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bdac",
                "76a9149a1c78a507689f6f54b847ad1cef1e614ee23f1e88ac",
                "00149a1c78a507689f6f54b847ad1cef1e614ee23f1e",
                "a91484ab21b1b2fd065d4504ff693d832434b6108d7b87",
            ]
        );
        assert_eq!(
            scripts(&format!("combo({KEY_04})")),
            [format!("41{KEY_04}ac"), "76a914b5bd079c4d57cc7fc28ecf8213a6b791625b818388ac".to_string()]
        );
        assert_eq!(
            scripts(&format!("combo([01234567]{VECTOR_XPUB})")),
            [
                "2102d2b36900396c9282fa14628566582f206a5dd0bcc8d5e892611806cafb0301f0ac",
                "76a91431a507b815593dfc51ffc7245ae7e5aee304246e88ac",
                "001431a507b815593dfc51ffc7245ae7e5aee304246e",
                "a9142aafb926eb247cb18240a7f4c07983ad1f37922687",
            ]
        );
        for key in [XONLY.to_string(), KEY_03.to_string(), format!("02{XONLY}")] {
            assert_eq!(scripts(&format!("rawtr({key})")), [format!("5120{XONLY}")]);
        }
        let ranged = parse_descriptor(&format!("rawtr({VECTOR_XPUB}/<0;1>/*)"), Network::Bitcoin, "d").unwrap();
        assert_eq!(ranged.singles.len(), 2);
        assert!(ranged.singles.iter().all(|s| s.ranged));
        let receive: Vec<String> = (0..3).map(|i| derived(&ranged, 0, i)).collect();
        assert_eq!(
            receive,
            [
                "51208145454b87fc9ec3557478d6eadc2aea290b50f3c469b828abeb542ae8f8849d",
                "5120377ad06450813b5f7e10bc94b8b662513398c2d83086f8e67349a00909a5a5a4",
                "51200a862a965e930b917327d4d08e6309aeb6a4fb0970e133c8ea0d034de04cc3b0",
            ]
        );
        let change: Vec<String> = (0..3).map(|i| derived(&ranged, 1, i)).collect();
        assert_eq!(
            change,
            [
                "5120095e95d8c50ae3f3fea93fa8e983f710489f60ff681a658c06eba64622c824b1",
                "51207512d6bd74e24eeb1ad752d5be800adc5886ded11c5293a9a701db83658b526a",
                "5120cc9fd211dc0a1c8bb7a106ff831be0e253bc992f21d08fb8a6fd43fae51b9b89",
            ]
        );
        // A Bitcoin Core export that mixes them with a miniscript descriptor.
        let json = format!(
            r#"{{"descriptors":[{{"desc":"wpkh({BIP84_RECEIVE_0_KEY})"}},{{"desc":"addr({BIP84_RECEIVE_0})"}},{{"desc":"combo({KEY_03})"}},{{"desc":"raw(deadbeef)"}},{{"desc":"rawtr({XONLY})"}}]}}"#
        );
        let parsed = parse_descriptor_file(&json, Network::Bitcoin, "f").unwrap();
        assert_eq!(parsed.iter().map(|p| p.singles.len()).collect::<Vec<_>>(), vec![1, 1, 4, 1, 1]);
        assert!(parsed.iter().all(|p| p.checksum.len() == 8));
    }

    #[test]
    fn breaking_nested_malformed_or_secret_forms_are_refused() {
        let tpub = parse_extended_key(BIP49_UPUB, Network::Testnet, "k").unwrap().xpub.to_string();
        let cases: Vec<(String, &str)> = vec![
            ("sh(raw(deadbeef))".to_string(), "only at the top level"),
            ("wsh(raw(deadbeef))".to_string(), "only at the top level"),
            ("sh(addr(3PUNyaW7M55oKWJ3kDukwk9bsKvryra15j))".to_string(), "only at the top level"),
            ("wsh(addr(3PUNyaW7M55oKWJ3kDukwk9bsKvryra15j))".to_string(), "only at the top level"),
            (format!("sh(combo({KEY_03}))"), "only at the top level"),
            (format!("wsh(combo({KEY_03}))"), "only at the top level"),
            (format!("sh(rawtr({XONLY}))"), "only at the top level"),
            (format!("wsh(rawtr({XONLY}))"), "only at the top level"),
            ("raw(asdf)".to_string(), "hexadecimal"),
            ("addr(asdf)".to_string(), "no valid Bitcoin address"),
            (format!("addr({BIP49_RECEIVE_0})"), "another network"),
            (format!("combo(pkh({KEY_03}))"), "one argument"),
            (format!("rawtr(pk({XONLY}))"), "one argument"),
            (format!("rawtr({XONLY},77aab6e066f8a7419c5ab714c12c67d25007ed55a43cadcacb4d7a970a093f11)"), "needs one"),
            ("rawtr()".to_string(), "needs one"),
            ("rawtr(0000000000000000000000000000000000000000000000000000000000000005)".to_string(), "needs one"),
            (format!("rawtr({KEY_04})"), "uncompressed"),
            (format!("combo({XONLY})"), "x-only"),
            (format!("rawtr({VECTOR_XPUB}/0/*h)"), "hardened"),
            (format!("combo({VECTOR_XPUB}/0h/*)"), "hardened"),
            (format!("rawtr({tpub}/0/*)"), "another network"),
            ("raw(deadbeef)#qqqqqqqq".to_string(), "checksum"),
            ("rawtr(L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1)".to_string(), "private key material"),
            (
                "combo(xprvA2JDeKCSNNZky6uBCviVfJSKyQ1mDYahRjijr5idH2WwLsEd4Hsb2Tyh8RfQMuPh7f7RtyzTtdrbdqqsunu5Mm3wDvUAKRHSC34sJ7in334/*)"
                    .to_string(),
                "private key material",
            ),
        ];
        for (text, words) in cases {
            let e = parse_descriptor(&text, Network::Bitcoin, "d").unwrap_err();
            assert!(e.message.contains(words), "{text}: {e}");
            assert!(!e.to_string().contains("L4rK1yDt") && !e.to_string().contains("xprvA2JD"), "{e}");
        }
    }

    #[test]
    fn neutral_checksums_spacing_and_hex_case_do_not_change_the_scripts() {
        for d in [
            "raw(deadbeef)".to_string(),
            "addr(3PUNyaW7M55oKWJ3kDukwk9bsKvryra15j)".to_string(),
            format!("combo({KEY_03})"),
            format!("rawtr({XONLY})"),
            format!("rawtr({VECTOR_XPUB}/0/*)"),
        ] {
            let plain = parse_descriptor(&d, Network::Bitcoin, "d").unwrap();
            let with = parse_descriptor(&format!("  {d}#{}  ", plain.checksum), Network::Bitcoin, "d").unwrap();
            assert_eq!(plain, with);
            assert!(miniscript::descriptor::checksum::verify_checksum(&format!("{d}#{}", plain.checksum)).is_ok());
        }
        assert_eq!(
            parse_descriptor("raw(DEADBEEF)", Network::Bitcoin, "d").unwrap(),
            parse_descriptor("raw(deadbeef)", Network::Bitcoin, "d").unwrap()
        );
    }

    #[test]
    fn inverse_rawtr_is_not_tweaked_and_an_uncompressed_combo_has_no_segwit_script() {
        // tr() tweaks its key (BIP 386); rawtr() takes the output key as it is (BIP 394).
        let tweaked = "512077aab6e066f8a7419c5ab714c12c67d25007ed55a43cadcacb4d7a970a093f11";
        assert_eq!(scripts(&format!("tr({XONLY})")), [tweaked]);
        assert_ne!(scripts(&format!("rawtr({XONLY})")), [tweaked]);
        assert_eq!(scripts(&format!("rawtr({})", &tweaked[4..])), [tweaked]);
        let uncompressed = parse_descriptor(&format!("combo({KEY_04})"), Network::Bitcoin, "d").unwrap();
        assert_eq!(uncompressed.singles.len(), 2);
        assert!(uncompressed.singles.iter().all(|s| !s.ranged));
        let a = parse_descriptor(&format!("addr({BIP84_RECEIVE_0})"), Network::Bitcoin, "d").unwrap();
        assert!(!a.singles[0].ranged && a.singles[0].xkeys().is_empty());
        let d = Deriver::default().derive(&a.singles[0], 5, "d").unwrap();
        assert_eq!((d.keys.len(), d.index), (0, None));
    }

    #[test]
    fn derived_combo_equals_its_miniscript_descriptors_and_rawtr_equals_rust_bitcoin() {
        let account = xpub_of(BIP84_ZPUB);
        let key = format!("{account}/<0;1>/*");
        let combo = parse_descriptor(&format!("combo({key})"), Network::Bitcoin, "d").unwrap();
        assert_eq!(combo.singles.len(), 8);
        let mut expected = Vec::new();
        for form in [format!("pk({key})"), format!("pkh({key})"), format!("wpkh({key})"), format!("sh(wpkh({key}))")] {
            expected.extend(parse_descriptor(&form, Network::Bitcoin, "d").unwrap().singles);
        }
        let deriver = Deriver::default();
        for i in 0..3 {
            for (ours, theirs) in combo.singles.iter().zip(&expected) {
                assert_eq!(deriver.derive(ours, i, "d").unwrap(), deriver.derive(theirs, i, "d").unwrap());
            }
        }
        let secp = Secp256k1::verification_only();
        let rawtr = parse_descriptor(&format!("rawtr({account}/0/*)"), Network::Bitcoin, "d").unwrap();
        for i in 0..3 {
            let d = deriver.derive(&rawtr.singles[0], i, "d").unwrap();
            let x = XOnlyPublicKey::from_slice(&d.keys[0]).unwrap();
            assert_eq!(d.script_pubkey, ScriptBuf::new_p2tr_tweaked(TweakedPublicKey::dangerous_assume_tweaked(x)));
            let child = account.derive_pub(&secp, &[ChildNumber::from(0), ChildNumber::from(i)]).unwrap();
            assert_eq!(x, child.public_key.x_only_public_key().0);
        }
        assert_eq!(
            scripts(&format!("addr({BIP84_RECEIVE_0})")),
            [spk(BIP84_RECEIVE_0, Network::Bitcoin).to_hex_string()]
        );
    }
}
