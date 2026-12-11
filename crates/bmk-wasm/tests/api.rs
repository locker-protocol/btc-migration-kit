//! The functions behind the WebAssembly exports, natively (lot L1d1). The module itself, built by
//! wasm/build.mjs, is held to `bmk scan` byte for byte by wasm/module.test.mjs.
//!
//!   passing  the packaged regtest example scans into the report bmk-scan writes, six outputs;
//!   breaking  a secret in the list, a list of another network, facts of another network, an unknown
//!            network: refused by name, and no refusal repeats the input;
//!   neutral   the same inputs give the same report; the module says what it is (BIP versions, tables);
//!   inverse  the parsed list gives back the addresses and the scripts one by one, and a single address
//!            classified alone gets the level the scan gives it;
//!   derived  the report's two SHA-256 are those of the two texts, and the label is the command line's.

use bmk_wasm::api;

const FACTS: &str = include_str!("../../../examples/regtest-facts.json");
const ADDRESSES: &str = include_str!("../../../examples/regtest-addresses.txt");

fn report() -> serde_json::Value {
    serde_json::from_str(&api::scan_address_list(FACTS, ADDRESSES, "regtest").unwrap()).unwrap()
}

fn sha256_hex(bytes: &[u8]) -> String {
    use bitcoin::hashes::{sha256, Hash};
    sha256::Hash::hash(bytes).to_string()
}

#[test]
fn passing_the_regtest_example_scans_into_the_kits_report() {
    let text = api::scan_address_list(FACTS, ADDRESSES, "regtest").unwrap();
    assert!(text.ends_with('\n'), "the command line ends its report with a newline");
    let value: serde_json::Value = serde_json::from_str(&text).unwrap();
    let outputs = value["outputs"].as_array().unwrap();
    assert_eq!(outputs.len(), 6);
    assert_eq!(value["network"], "regtest");
}

#[test]
fn breaking_secrets_other_networks_and_unknown_networks_are_refused_by_name() {
    let wif = "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA";
    let refused = api::scan_address_list(FACTS, &format!("{wif}\n"), "regtest").unwrap_err();
    assert!(refused.starts_with("input refused:"), "{refused}");
    assert!(!refused.contains(wif), "a refusal never repeats the input");
    let mainnet = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4\n";
    assert!(api::scan_address_list(FACTS, mainnet, "regtest").unwrap_err().starts_with("input refused:"));
    assert!(api::scan_address_list(FACTS, ADDRESSES, "signet").unwrap_err().starts_with("input refused:"));
    assert_eq!(
        api::scan_address_list(FACTS, ADDRESSES, "litecoin").unwrap_err(),
        "the network must be bitcoin, testnet, testnet4, signet or regtest"
    );
    assert!(api::scan_address_list("{", ADDRESSES, "regtest").unwrap_err().starts_with("facts refused:"));
    assert!(api::classify_address(FACTS, "not an address", "regtest")
        .unwrap_err()
        .contains("not a valid Bitcoin address"));
}

#[test]
fn neutral_the_same_inputs_give_the_same_report_and_the_module_says_what_it_is() {
    assert_eq!(
        api::scan_address_list(FACTS, ADDRESSES, "regtest"),
        api::scan_address_list(FACTS, ADDRESSES, "regtest")
    );
    let info: serde_json::Value = serde_json::from_str(&api::kit_info()).unwrap();
    assert_eq!(info["module"], "bmk-wasm");
    assert_eq!(info["bip362"], bmk_core::BIP362_VERSION);
    assert_eq!(info["bip360"], bmk_core::BIP360_VERSION);
    assert_eq!(info["small_tables"], cfg!(feature = "small-tables"));
}

#[test]
fn inverse_the_parsed_list_gives_back_each_address_and_one_address_classifies_as_in_the_scan() {
    let parsed: serde_json::Value = serde_json::from_str(&api::parse_addresses(ADDRESSES, "regtest").unwrap()).unwrap();
    let entries = parsed.as_array().unwrap();
    assert_eq!(entries.len(), 6);
    let first = entries[0]["address"].as_str().unwrap();
    assert_eq!(first, "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080");
    assert_eq!(entries[0]["script_pubkey"], "0014751e76e8199196d454941c45d1b3a323f1433bd6");
    let alone: serde_json::Value =
        serde_json::from_str(&api::classify_address(FACTS, first, "regtest").unwrap()).unwrap();
    let scanned = report()["outputs"].as_array().unwrap().iter().find(|o| o["address"] == first).cloned().unwrap();
    assert_eq!(alone["level"], scanned["level"]);
}

#[test]
fn derived_the_report_names_the_hashes_of_its_two_texts_and_the_command_lines_label() {
    let text = serde_json::to_string(&report()).unwrap();
    assert!(text.contains(&sha256_hex(FACTS.as_bytes())), "the facts' SHA-256");
    assert!(text.contains(&sha256_hex(ADDRESSES.as_bytes())), "the list's SHA-256");
    assert!(text.contains(api::LABEL));
    assert_eq!(api::LABEL, "address list 1");
}
