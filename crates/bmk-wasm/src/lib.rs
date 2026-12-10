//! The kit's classification core in a browser page (lot L1d1, from POC-R3).
//!
//! The kit's own crates (bmk-core, bmk-inputs, bmk-scan) compiled to `wasm32-unknown-unknown` and
//! exposed through wasm-bindgen by `wasm/build.mjs`, which pins the tools, writes `wasm/pkg/` and
//! its manifest of hashes, and rebuilds from scratch to compare (`--check`). This crate adds no rule:
//! it hands the page's text to the kit's parsers and returns the kit's report, the same bytes
//! `bmk scan` writes for the same inputs. No I/O and no network here: the page reads its packaged
//! files and asks servers; this module only parses, classifies and reports.
//!
//! The crate is a member of the kit's workspace on purpose: cargo hashes a path dependency outside
//! the workspace by its absolute path, which changes the code from one folder to another (POC-R3's
//! rebuild probe); as a member, two checkouts build the same bytes.
//!
//! The work is done by the plain functions of [`api`], which the tests call natively; the exports
//! only turn their refusals into JavaScript errors. A refusal is a fixed text built from the kit's
//! own messages, which never repeat an input.

use wasm_bindgen::prelude::*;

pub mod api {
    //! The functions behind the exports, in plain Rust: `Ok` the JSON text, `Err` the refusal.

    use std::str::FromStr;

    use bitcoin::address::NetworkUnchecked;
    use bitcoin::hex::DisplayHex;
    use bitcoin::{Address, Network};
    use bmk_core::facts_json::{network_name, parse_facts, parse_network};
    use bmk_inputs::addresses::parse_address_list;
    use bmk_scan::{scan, Declarations, FactsInfo, ScanError, ScanInput, ScanOptions};

    /// The command line's default gap limit. Address lists are not ranged; the scan checks it anyway.
    pub const GAP_LIMIT: u32 = 20;

    /// The label the command line gives to its first `--addresses` input, so that the report (and its
    /// digest) is the same as the command line's.
    pub const LABEL: &str = "address list 1";

    fn network(name: &str) -> Result<Network, String> {
        parse_network(name)
            .ok_or_else(|| "the network must be bitcoin, testnet, testnet4, signet or regtest".to_string())
    }

    fn facts_refused(e: impl core::fmt::Display) -> String {
        format!("facts refused: {e}")
    }

    fn input_refused(e: impl core::fmt::Display) -> String {
        format!("input refused: {e}")
    }

    /// What this module is, as one JSON object: its name and version, the BIP versions the kit
    /// follows, and whether libsecp256k1 was built with its small tables.
    pub fn kit_info() -> String {
        serde_json::json!({
          "module": env!("CARGO_PKG_NAME"),
          "module_version": env!("CARGO_PKG_VERSION"),
          "bip362": bmk_core::BIP362_VERSION,
          "bip362_text_commit": bmk_core::BIP362_TEXT_COMMIT,
          "bip360": bmk_core::BIP360_VERSION,
          "small_tables": cfg!(feature = "small-tables"),
        })
        .to_string()
    }

    /// Classifies the outputs of one address with bmk-core alone: the level, its action key, the
    /// script type, how many pieces of evidence, and the P2MR pre-activation flag, as JSON. The
    /// address is parsed by rust-bitcoin, without the kit's input checks (those live in bmk-inputs).
    pub fn classify_address(facts_json: &str, address: &str, network_name_in: &str) -> Result<String, String> {
        let net = network(network_name_in)?;
        let address = Address::<NetworkUnchecked>::from_str(address)
            .map_err(|_| "not a valid Bitcoin address".to_string())?
            .require_network(net)
            .map_err(|_| "an address for another network".to_string())?;
        let parsed = parse_facts(facts_json).map_err(facts_refused)?;
        if parsed.meta.network != net {
            return Err(format!(
                "facts refused: the facts describe {}, but the scan is for {}",
                network_name(parsed.meta.network),
                network_name(net)
            ));
        }
        let c = bmk_core::classify(&address.script_pubkey(), &parsed.index);
        Ok(serde_json::json!({
          "level": c.level.as_str(),
          "action": c.action().as_str(),
          "script_type": c.script_type.name(),
          "evidence": c.evidence.len(),
          "p2mr_pre_activation": c.p2mr_pre_activation,
        })
        .to_string())
    }

    /// Parses an address list with the kit's rules (one address per line, `#` comments, the secret
    /// refusals, the network check, duplicates kept once) and returns its entries as JSON:
    /// `[{"line", "address", "script_pubkey"}]`.
    pub fn parse_addresses(address_list: &str, network_name: &str) -> Result<String, String> {
        let net = network(network_name)?;
        let entries = parse_address_list(address_list, net, LABEL).map_err(input_refused)?;
        let out: Vec<serde_json::Value> = entries
      .iter()
      .map(|e| serde_json::json!({ "line": e.line, "address": e.address, "script_pubkey": e.script_pubkey.to_hex_string() }))
      .collect();
        Ok(serde_json::Value::Array(out).to_string())
    }

    /// Scans one address list against one facts document, as
    /// `bmk scan --network N --facts F --addresses A` does, and returns the report exactly as the
    /// command line writes it (indented JSON, final newline). The two SHA-256 the report records are
    /// taken over the UTF-8 bytes of the two texts, as the command line takes them over the files.
    pub fn scan_address_list(facts_json: &str, address_list: &str, network_name: &str) -> Result<String, String> {
        let net = network(network_name)?;
        let entries = parse_address_list(address_list, net, LABEL).map_err(input_refused)?;
        let file_sha256 = bmk_core::hashes::sha256(address_list.as_bytes()).to_lower_hex_string();
        let inputs = vec![ScanInput::Addresses { entries, file_sha256 }];
        let parsed = parse_facts(facts_json).map_err(facts_refused)?;
        let info =
            FactsInfo::new(parsed.meta.clone(), bmk_core::hashes::sha256(facts_json.as_bytes()).to_lower_hex_string());
        let options = ScanOptions::new(net, GAP_LIMIT);
        let report = scan(&inputs, &Declarations::default(), &parsed.index, &info, &options).map_err(|e| match e {
            ScanError::NetworkMismatch { .. } => facts_refused(e),
            ScanError::Input(e) => input_refused(e),
            other => other.to_string(),
        })?;
        Ok(report.to_json_pretty())
    }
}

fn js(refusal: String) -> JsError {
    JsError::new(&refusal)
}

/// [`api::kit_info`].
#[wasm_bindgen]
pub fn kit_info() -> String {
    api::kit_info()
}

/// [`api::classify_address`].
#[wasm_bindgen]
pub fn classify_address(facts_json: &str, address: &str, network_name: &str) -> Result<String, JsError> {
    api::classify_address(facts_json, address, network_name).map_err(js)
}

/// [`api::parse_addresses`].
#[wasm_bindgen]
pub fn parse_addresses(address_list: &str, network_name: &str) -> Result<String, JsError> {
    api::parse_addresses(address_list, network_name).map_err(js)
}

/// [`api::scan_address_list`].
#[wasm_bindgen]
pub fn scan_address_list(facts_json: &str, address_list: &str, network_name: &str) -> Result<String, JsError> {
    api::scan_address_list(facts_json, address_list, network_name).map_err(js)
}
