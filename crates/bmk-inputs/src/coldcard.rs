//! Coldcard's "generic JSON" wallet export (Advanced/Tools, Export Wallet, Generic JSON; lot M1c):
//! one object with the master fingerprint `xfp` and one section per single-key account type,
//! `bip44` (P2PKH), `bip49` (P2SH-P2WPKH), `bip84` (P2WPKH) and `bip86` (P2TR when the firmware
//! writes it), each with the account's `deriv` path, its `xpub` and, in recent firmware, a `desc`
//! descriptor and the `first` receive address.
//!
//! Each section becomes a descriptor with both chains (`/<0;1>/*`) and the key origin
//! `[xfp/deriv]`. When the section gives `first`, the descriptor's receive address at index 0 must
//! be that address: an export whose key does not give its own first address is refused. The
//! multisig sections (`bip45`, `bip48_1`, `bip48_2`) name one cosigner's key, not a wallet: they are
//! left out and named, so that the scan can warn that the multisig wallet needs its own descriptor.
//! Error messages are fixed texts naming the section, never its values.

use std::str::FromStr;

use bitcoin::bip32::{DerivationPath, Fingerprint, Xpub};
use bitcoin::{Address, Network};
use serde_json::Value;

use crate::descriptors::{parse_descriptor, Deriver, ParsedDescriptor};
use crate::secrets::{contains_private_key, Secret};
use crate::xpub::parse_extended_key;
use crate::InputError;

/// The single-key sections read, with their descriptor template and BIP 44 purpose.
const SECTIONS: [(&str, &str, &str, u32); 4] = [
    ("bip44", "pkh(", ")", 44),
    ("bip49", "sh(wpkh(", "))", 49),
    ("bip84", "wpkh(", ")", 84),
    ("bip86", "tr(", ")", 86),
];

/// The multisig sections: one cosigner's key each, left out.
const MULTISIG_SECTIONS: [&str; 3] = ["bip45", "bip48_1", "bip48_2"];

/// A parsed export.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ColdcardExport {
    /// The master key fingerprint.
    pub xfp: Fingerprint,
    /// One descriptor per section read, with the section's name.
    pub descriptors: Vec<(&'static str, ParsedDescriptor)>,
    /// Sections left out (multisig cosigner keys).
    pub left_out: Vec<String>,
}

/// Whether `text` looks like a Coldcard generic export (a JSON object with `xfp` and a `bip84` or
/// `bip44` section), so that callers can tell it from `listdescriptors` output.
pub fn is_coldcard_export(text: &str) -> bool {
    serde_json::from_str::<Value>(text).ok().is_some_and(|v| {
        v.get("xfp").is_some() && (v.get("bip84").is_some() || v.get("bip44").is_some() || v.get("bip49").is_some())
    })
}

/// Parses a Coldcard generic JSON export for `network`.
pub fn parse_coldcard_export(text: &str, network: Network, label: &str) -> Result<ColdcardExport, InputError> {
    if contains_private_key(text) {
        return Err(InputError::new(label, Secret::PrivateKey.refusal()));
    }
    let v: Value = serde_json::from_str(text)
        .map_err(|e| InputError::new(label, format!("not valid JSON (line {}, column {})", e.line(), e.column())))?;
    let xfp_text =
        v.get("xfp").and_then(Value::as_str).ok_or_else(|| InputError::new(label, "no \"xfp\" master fingerprint"))?;
    let xfp = Fingerprint::from_str(xfp_text).map_err(|_| InputError::new(label, "\"xfp\" is not 8 hex digits"))?;
    let deriver = Deriver::default();
    let mut descriptors = Vec::new();
    for (name, open, close, purpose) in SECTIONS {
        let Some(section) = v.get(name) else { continue };
        let at = format!("{label}, section {name}");
        let deriv =
            section.get("deriv").and_then(Value::as_str).ok_or_else(|| InputError::new(&at, "no \"deriv\" path"))?;
        let path =
            DerivationPath::from_str(deriv).map_err(|_| InputError::new(&at, "\"deriv\" is not a BIP 32 path"))?;
        let steps: Vec<_> = path.into_iter().collect();
        if steps.first().map(|c| u32::from(**c) & 0x7fff_ffff) != Some(purpose) || steps.iter().any(|c| c.is_normal()) {
            return Err(InputError::new(&at, "\"deriv\" is not a hardened account path of this section's purpose"));
        }
        let key_text =
            section.get("xpub").and_then(Value::as_str).ok_or_else(|| InputError::new(&at, "no \"xpub\""))?;
        let key: Xpub = parse_extended_key(key_text, network, &at)?.xpub;
        if section.get("xfp").and_then(Value::as_str).is_some_and(|f| !f.eq_ignore_ascii_case(xfp_text)) {
            return Err(InputError::new(&at, "its \"xfp\" differs from the export's"));
        }
        let origin = deriv.trim_start_matches("m/").replace('\'', "h");
        let text = format!("{open}[{xfp}/{origin}]{key}/<0;1>/*{close}");
        let parsed = parse_descriptor(&text, network, &at)?;
        if let Some(first) = section.get("first").and_then(Value::as_str) {
            let receive = &parsed.singles[0];
            let d = deriver.derive(receive, 0, &at)?;
            let address =
                Address::from_script(&d.script_pubkey, network).map_err(|_| InputError::new(&at, "no address"))?;
            if address.to_string() != first {
                return Err(InputError::new(
                    &at,
                    "its key does not give its own \"first\" address: the export is refused",
                ));
            }
        }
        descriptors.push((name, parsed));
    }
    let left_out: Vec<String> =
        MULTISIG_SECTIONS.iter().filter(|n| v.get(**n).is_some()).map(|n| (*n).to_string()).collect();
    if descriptors.is_empty() {
        return Err(InputError::new(label, "no single-key section (bip44, bip49, bip84, bip86) to read"));
    }
    Ok(ColdcardExport { xfp, descriptors, left_out })
}
