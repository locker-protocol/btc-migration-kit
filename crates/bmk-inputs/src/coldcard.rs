//! Coldcard's "generic JSON" wallet export (Advanced/Tools, Export Wallet, Generic JSON; lot M1c),
//! as the firmware writes it (`export.py`, `generate_generic_export`): one object with the master
//! fingerprint `xfp`, and one section per account type. Each section has its `deriv` path, its
//! extended public key `xpub` (BIP 32 form; `_pub` holds the SLIP-132 form), the fingerprint `xfp`
//! of that key (the section's own node, not the master), and a `desc`.
//!
//! Single-key sections, `bip44` (P2PKH), `bip49` (P2SH-P2WPKH), `bip84` (P2WPKH), and `bip86`
//! (P2TR) where present, become a descriptor with both chains (`/<0;1>/*`) and the key origin
//! `[xfp/deriv]`. What the section states is checked: the `deriv` is a hardened account path of its
//! purpose; the section's `xfp` is its key's fingerprint; its `desc`, when given, is the
//! descriptor built here; its `first` receive address, when given, is the descriptor's address at
//! index 0. Any disagreement refuses the export.
//!
//! Multisig sections, `bip45` (P2SH), `bip48_1` (P2SH-P2WSH) and `bip48_2` (P2WSH), give the
//! device's own cosigner key and a template, `sortedmulti(M,<this key>,...)`: they cannot become a
//! wallet alone. Each is read and checked the same way (fingerprint, depth, BIP 48 script type,
//! the template naming this key at this path), and kept as a [`CosignerSection`]: a Coldcard
//! multisig setup file given with it ([`crate::coldcard_multisig`]) supplies the wallet, and its
//! key for this device must be this one ([`crate::descriptors::resolve_cosigner_sections`]).
//! Error messages are fixed texts naming the section, never its values.

use std::str::FromStr;

use bitcoin::bip32::{ChildNumber, DerivationPath, Fingerprint, Xpub};
use bitcoin::{Address, Network};
use serde_json::Value;

use crate::coldcard_multisig::MultisigFormat;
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

/// The multisig sections, with their format and purpose (45 or 48).
const MULTISIG_SECTIONS: [(&str, MultisigFormat, u32); 3] = [
    ("bip45", MultisigFormat::P2sh, 45),
    ("bip48_1", MultisigFormat::P2shP2wsh, 48),
    ("bip48_2", MultisigFormat::P2wsh, 48),
];

/// The device's own key for a multisig path: one cosigner of a wallet the export does not describe.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct CosignerSection {
    /// The section's name (`bip48_2`, ...).
    pub name: &'static str,
    /// The wallet format the section is for.
    pub format: MultisigFormat,
    /// The device's master fingerprint (the export's `xfp`).
    pub master: Fingerprint,
    /// The path from the master key.
    pub deriv: DerivationPath,
    /// The key at that path.
    pub xpub: Xpub,
}

/// A parsed export.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ColdcardExport {
    /// The master key fingerprint.
    pub xfp: Fingerprint,
    /// One descriptor per single-key section read, with the section's name.
    pub descriptors: Vec<(&'static str, ParsedDescriptor)>,
    /// The multisig sections, read and checked: the device's cosigner keys.
    pub cosigners: Vec<CosignerSection>,
}

impl ColdcardExport {
    /// The names of the multisig sections.
    pub fn cosigner_names(&self) -> Vec<String> {
        self.cosigners.iter().map(|c| c.name.to_string()).collect()
    }
}

/// Whether `text` looks like a Coldcard generic export (a JSON object with `xfp` and a `bip84`,
/// `bip44` or `bip49` section), so that callers can tell it from `listdescriptors` output.
pub fn is_coldcard_export(text: &str) -> bool {
    serde_json::from_str::<Value>(text).ok().is_some_and(|v| {
        v.get("xfp").is_some() && (v.get("bip84").is_some() || v.get("bip44").is_some() || v.get("bip49").is_some())
    })
}

/// A descriptor as Coldcard writes it, reduced for comparison: no checksum, lowercase, `h` for
/// hardened steps.
fn normalized(desc: &str) -> String {
    desc.split('#').next().unwrap_or_default().trim().to_ascii_lowercase().replace('\'', "h")
}

/// The section's path, checked: hardened steps only, starting with `purpose`.
fn section_path(section: &Value, purpose: u32, at: &str) -> Result<(String, DerivationPath), InputError> {
    let deriv = section.get("deriv").and_then(Value::as_str).ok_or_else(|| InputError::new(at, "no \"deriv\" path"))?;
    let path = DerivationPath::from_str(deriv).map_err(|_| InputError::new(at, "\"deriv\" is not a BIP 32 path"))?;
    let steps: Vec<_> = path.into_iter().collect();
    if steps.first().map(|c| u32::from(**c) & 0x7fff_ffff) != Some(purpose) || steps.iter().any(|c| c.is_normal()) {
        return Err(InputError::new(at, "\"deriv\" is not a hardened account path of this section's purpose"));
    }
    Ok((deriv.trim_start_matches("m/").replace('\'', "h"), path))
}

/// The section's key, checked against its depth and its stated fingerprint.
fn section_key(
    section: &Value,
    path: &DerivationPath,
    network: Network,
    at: &str,
) -> Result<(String, Xpub), InputError> {
    let key_text = section.get("xpub").and_then(Value::as_str).ok_or_else(|| InputError::new(at, "no \"xpub\""))?;
    let key: Xpub = parse_extended_key(key_text, network, at)?.xpub;
    if usize::from(key.depth) != path.len() {
        return Err(InputError::new(at, "its key's depth is not the length of its \"deriv\""));
    }
    // The firmware writes the fingerprint of the section's own key (its node), not the master's.
    if let Some(f) = section.get("xfp").and_then(Value::as_str) {
        if !f.eq_ignore_ascii_case(&key.fingerprint().to_string()) {
            return Err(InputError::new(at, "its \"xfp\" is not the fingerprint of its \"xpub\""));
        }
    }
    Ok((key_text.to_string(), key))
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
        let (origin, path) = section_path(section, purpose, &at)?;
        let (_, key) = section_key(section, &path, network, &at)?;
        let text = format!("{open}[{xfp}/{origin}]{key}/<0;1>/*{close}");
        if let Some(desc) = section.get("desc").and_then(Value::as_str) {
            if normalized(desc) != normalized(&text) {
                return Err(InputError::new(&at, "its \"desc\" is not the descriptor of its key and path"));
            }
        }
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
    let mut cosigners = Vec::new();
    for (name, format, purpose) in MULTISIG_SECTIONS {
        let Some(section) = v.get(name) else { continue };
        let at = format!("{label}, section {name}");
        let (origin, path) = section_path(section, purpose, &at)?;
        if let Some(t) = format.bip48_script_type() {
            if path.into_iter().nth(3) != Some(&ChildNumber::Hardened { index: t }) {
                return Err(InputError::new(&at, "its BIP 48 script type is not this section's"));
            }
        }
        let (_, key) = section_key(section, &path, network, &at)?;
        // The firmware's template: wrapper(sortedmulti(M,[master/deriv]xpub/0/*,...)).
        if let Some(desc) = section.get("desc").and_then(Value::as_str) {
            let expected = normalized(&format.wrap(&format!("sortedmulti(M,[{xfp}/{origin}]{key}/0/*,...)")));
            if normalized(desc) != expected {
                return Err(InputError::new(&at, "its \"desc\" template does not name this key at this path"));
            }
        }
        cosigners.push(CosignerSection { name, format, master: xfp, deriv: path, xpub: key });
    }
    if descriptors.is_empty() && cosigners.is_empty() {
        return Err(InputError::new(label, "no section (bip44, bip49, bip84, bip86, bip45, bip48_1, bip48_2) to read"));
    }
    Ok(ColdcardExport { xfp, descriptors, cosigners })
}
