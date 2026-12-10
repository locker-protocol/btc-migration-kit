//! Address lists: one address per line; blank lines and lines starting with
//! `#` are skipped; an address may be followed by a `# comment`.

use std::collections::BTreeSet;
use std::str::FromStr;

use bitcoin::address::NetworkUnchecked;
use bitcoin::{Address, Network, ScriptBuf};

use crate::secrets::{contains_private_key, contains_recovery_phrase, Secret};
use crate::InputError;

/// Longest address accepted, in characters.
pub const MAX_ADDRESS_LEN: usize = 100;

/// One address of a list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressEntry {
    /// Line number, from 1.
    pub line: usize,
    /// The address as written.
    pub address: String,
    /// Its `scriptPubKey`.
    pub script_pubkey: ScriptBuf,
}

/// The part of a line before its `# comment`, if any (a `#` at the start of
/// the line or after a space or tab).
fn before_comment(line: &str) -> &str {
    match line.char_indices().find(|&(i, c)| c == '#' && (i == 0 || line[..i].ends_with([' ', '\t']))) {
        Some((i, _)) => &line[..i],
        None => line,
    }
}

/// Parses an address list for `network`. Duplicates are kept once, at their
/// first line.
///
/// A line holding private key material is refused, comment included; a line
/// whose content before its comment looks like a recovery phrase is refused
/// too. Comments are never parsed nor repeated.
pub fn parse_address_list(text: &str, network: Network, label: &str) -> Result<Vec<AddressEntry>, InputError> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for (i, raw) in text.lines().enumerate() {
        let line_no = i + 1;
        let at = || format!("{label}, line {line_no}");
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if contains_private_key(line) {
            return Err(InputError::new(at(), Secret::PrivateKey.refusal()));
        }
        if contains_recovery_phrase(before_comment(line)) {
            return Err(InputError::new(at(), Secret::RecoveryPhrase.refusal()));
        }
        let mut tokens = line.split_whitespace();
        let token = tokens.next().unwrap_or_default();
        if let Some(rest) = tokens.next() {
            if !rest.starts_with('#') {
                return Err(InputError::new(at(), "expected one address, optionally followed by a # comment"));
            }
        }
        if token.len() > MAX_ADDRESS_LEN {
            return Err(InputError::new(at(), "too long to be an address"));
        }
        let unchecked = Address::<NetworkUnchecked>::from_str(token)
            .map_err(|_| InputError::new(at(), "not a valid Bitcoin address"))?;
        let address =
            unchecked.require_network(network).map_err(|_| InputError::new(at(), "an address for another network"))?;
        let script_pubkey = address.script_pubkey();
        if seen.insert(script_pubkey.clone()) {
            out.push(AddressEntry { line: line_no, address: token.to_string(), script_pubkey });
        }
    }
    if out.is_empty() {
        return Err(InputError::new(label, "contains no address"));
    }
    Ok(out)
}
