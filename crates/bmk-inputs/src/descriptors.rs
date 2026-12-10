//! Output descriptors (BIP 380 to 386) and Bitcoin Core `listdescriptors`
//! exports.
//!
//! `pk`, `pkh`, `wpkh`, `sh`, `wsh`, `tr`, `multi`, `sortedmulti` and
//! miniscript are read by the `miniscript` crate. The four top-level forms it
//! does not read are handled here, as Bitcoin Core writes them in the exports
//! of watch-only and migrated wallets:
//!
//! * `addr(ADDRESS)` and `raw(HEX)` (BIP 385): one fixed `scriptPubKey`;
//! * `rawtr(KEY)` (BIP 386): a P2TR output whose output key is `KEY` itself,
//!   without a tweak;
//! * `combo(KEY)` (BIP 384): the `pk` and `pkh` scripts of `KEY` and, when it
//!   is compressed (extended keys always are), its `wpkh` and `sh(wpkh)`
//!   scripts.
//!
//! Error messages are fixed texts, with at most a character position computed
//! here: the parser's own message is never shown, since it may quote the
//! input, which can be a mistyped secret.

use std::str::FromStr;

use bitcoin::address::NetworkUnchecked;
use bitcoin::bip32::{ChildNumber, Xpub};
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::key::TweakedPublicKey;
use bitcoin::secp256k1::{Secp256k1, VerifyOnly};
use bitcoin::{Address, Network, NetworkKind, ScriptBuf};
use bmk_core::keys::{x_of, XCoord};
use miniscript::descriptor::checksum::{verify_checksum, Engine, Error as ChecksumError};
use miniscript::descriptor::{DescriptorXKey, SinglePub, SinglePubKey, Wildcard};
use miniscript::{Descriptor, DescriptorPublicKey, ForEachKey};
use serde_json::Value;

use crate::secrets::{contains_private_key, find_secret, Secret};
use crate::InputError;

/// What one derivation path of a descriptor computes.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SingleForm {
    /// A descriptor the `miniscript` crate reads, with one derivation path per key.
    Miniscript(Descriptor<DescriptorPublicKey>),
    /// `addr(ADDRESS)` or `raw(HEX)`: one fixed `scriptPubKey`.
    Script(ScriptBuf),
    /// `rawtr(KEY)`: P2TR outputs whose output key is the key itself.
    RawTr(DescriptorPublicKey),
}

/// A descriptor with one derivation path per key (multipath `<a;b>` keys are
/// split into one single descriptor per path).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SingleDescriptor {
    /// What it computes.
    pub form: SingleForm,
    /// Whether it has a wildcard (`/*`).
    pub ranged: bool,
}

impl SingleDescriptor {
    /// Every key expression of the descriptor.
    pub fn keys(&self) -> Vec<DescriptorPublicKey> {
        match &self.form {
            SingleForm::Miniscript(d) => {
                let mut out = Vec::new();
                d.for_each_key(|k| {
                    out.push(k.clone());
                    true
                });
                out
            }
            SingleForm::RawTr(k) => vec![k.clone()],
            SingleForm::Script(_) => Vec::new(),
        }
    }

    /// The extended public keys of the descriptor, with their origin and path.
    pub fn xkeys(&self) -> Vec<DescriptorXKey<Xpub>> {
        self.keys()
            .into_iter()
            .filter_map(|k| match k {
                DescriptorPublicKey::XPub(x) => Some(x),
                _ => None,
            })
            .collect()
    }
}

/// A parsed descriptor input.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ParsedDescriptor {
    /// The descriptor checksum (BIP 380) of its public form.
    pub checksum: String,
    /// Master key fingerprints named in key origins, as lowercase hex.
    pub fingerprints: Vec<String>,
    /// One entry per derivation path.
    pub singles: Vec<SingleDescriptor>,
}

/// Top-level forms read here rather than by `miniscript`.
const OWN_FORMS: [&str; 4] = ["addr", "raw", "rawtr", "combo"];

fn has_hardened_step(x: &DescriptorXKey<Xpub>) -> bool {
    x.wildcard == Wildcard::Hardened || x.derivation_path.into_iter().any(ChildNumber::is_hardened)
}

/// The BIP 380 checksum of a descriptor written without one.
fn checksum_of(descriptor: &str) -> String {
    let mut engine = Engine::new();
    match engine.input(descriptor) {
        Ok(()) => engine.checksum(),
        Err(_) => String::new(),
    }
}

/// A fixed description of a checksum problem; at most a position is computed.
fn checksum_problem(text: &str, error: ChecksumError) -> String {
    match error {
        ChecksumError::InvalidCharacter { pos, .. } => {
            let position = text.get(..pos).map_or(pos, |s| s.chars().count()) + 1;
            format!("character {position} is not allowed in a descriptor")
        }
        ChecksumError::InvalidChecksumLength { .. } => "its checksum, after #, is not 8 characters long".to_string(),
        ChecksumError::InvalidChecksum { .. } => "its checksum does not match the descriptor".to_string(),
    }
}

/// Whether one of the forms read here appears inside another expression.
fn nested_own_form(body: &str) -> bool {
    OWN_FORMS.iter().any(|name| {
        let pattern = format!("{name}(");
        body.match_indices(&pattern).any(|(at, _)| at > 0 && body[..at].ends_with(['(', ',', '{', ':']))
    })
}

/// A fixed description of why `miniscript` refused a descriptor, from what can
/// be computed here without quoting it.
fn descriptor_problem(body: &str) -> String {
    let mut depth: i64 = 0;
    for c in body.chars() {
        match c {
            '(' | '{' => depth += 1,
            ')' | '}' => {
                depth -= 1;
                if depth < 0 {
                    break;
                }
            }
            _ => {}
        }
    }
    if depth != 0 {
        return "its parentheses or braces do not balance".to_string();
    }
    if !body.contains('(') {
        return "it is not a script expression such as wpkh(...); an extended public key alone is not a descriptor"
            .to_string();
    }
    if nested_own_form(body) {
        return "addr(), raw(), rawtr() and combo() are read only at the top level".to_string();
    }
    "it is not a valid public output descriptor (BIP 380 to 386); the parser's own message is not shown, since it \
     may quote the input"
        .to_string()
}

/// `name(argument)` for one of the forms read here, when the whole body is one.
fn own_form(body: &str) -> Option<(&'static str, &str)> {
    OWN_FORMS
        .iter()
        .find_map(|name| body.strip_prefix(name)?.strip_prefix('(')?.strip_suffix(')').map(|inner| (*name, inner)))
}

fn split(descriptor: Descriptor<DescriptorPublicKey>, label: &str) -> Result<Vec<SingleDescriptor>, InputError> {
    Ok(descriptor
        .into_single_descriptors()
        .map_err(|_| InputError::new(label, "its multipath key expressions do not have the same number of paths"))?
        .into_iter()
        .map(|d| SingleDescriptor { ranged: d.has_wildcard(), form: SingleForm::Miniscript(d) })
        .collect())
}

fn parse_own_form(
    name: &str,
    argument: &str,
    network: Network,
    label: &str,
) -> Result<(Vec<SingleDescriptor>, String), InputError> {
    if argument.contains(['(', ')', '{', '}']) {
        return Err(InputError::new(label, format!("{name}() takes one argument, not an expression")));
    }
    match name {
        "addr" => {
            let address = Address::<NetworkUnchecked>::from_str(argument)
                .map_err(|_| InputError::new(label, "addr() holds no valid Bitcoin address"))?
                .require_network(network)
                .map_err(|_| InputError::new(label, "addr() holds an address for another network"))?;
            let single = SingleDescriptor { form: SingleForm::Script(address.script_pubkey()), ranged: false };
            Ok((vec![single], format!("addr({argument})")))
        }
        "raw" => {
            let bytes = Vec::<u8>::from_hex(argument)
                .map_err(|_| InputError::new(label, "raw() holds no even-length hexadecimal script"))?;
            let rendered = format!("raw({})", bytes.to_lower_hex_string());
            Ok((
                vec![SingleDescriptor { form: SingleForm::Script(ScriptBuf::from_bytes(bytes)), ranged: false }],
                rendered,
            ))
        }
        "rawtr" => {
            let key = DescriptorPublicKey::from_str(argument)
                .map_err(|_| InputError::new(label, "rawtr() needs one x-only, compressed or extended public key"))?;
            if let DescriptorPublicKey::Single(SinglePub { key: SinglePubKey::FullKey(pk), .. }) = &key {
                if !pk.compressed {
                    return Err(InputError::new(label, "rawtr() does not take an uncompressed key"));
                }
            }
            let rendered = format!("rawtr({key})");
            let singles = key
                .into_single_keys()
                .into_iter()
                .map(|k| SingleDescriptor { ranged: k.has_wildcard(), form: SingleForm::RawTr(k) })
                .collect();
            Ok((singles, rendered))
        }
        _ => {
            let key = DescriptorPublicKey::from_str(argument).map_err(|_| {
                InputError::new(label, "combo() needs one compressed, uncompressed or extended public key")
            })?;
            let compressed = match &key {
                DescriptorPublicKey::Single(SinglePub { key: SinglePubKey::XOnly(_), .. }) => {
                    return Err(InputError::new(label, "combo() does not take an x-only key"));
                }
                DescriptorPublicKey::Single(SinglePub { key: SinglePubKey::FullKey(pk), .. }) => pk.compressed,
                _ => true,
            };
            let mut forms = vec![format!("pk({argument})"), format!("pkh({argument})")];
            if compressed {
                forms.push(format!("wpkh({argument})"));
                forms.push(format!("sh(wpkh({argument}))"));
            }
            let mut singles = Vec::new();
            for form in forms {
                let descriptor = Descriptor::<DescriptorPublicKey>::from_str(&form)
                    .map_err(|_| InputError::new(label, "combo() holds a key that cannot be used in its scripts"))?;
                singles.extend(split(descriptor, label)?);
            }
            Ok((singles, format!("combo({key})")))
        }
    }
}

/// Parses one public output descriptor for `network`.
pub fn parse_descriptor(text: &str, network: Network, label: &str) -> Result<ParsedDescriptor, InputError> {
    if let Some(secret) = find_secret(text) {
        return Err(InputError::new(label, secret.refusal()));
    }
    let text = text.trim();
    let body = verify_checksum(text).map_err(|e| InputError::new(label, checksum_problem(text, e)))?;
    let (singles, checksum) = match own_form(body) {
        Some((name, argument)) => {
            let (singles, rendered) = parse_own_form(name, argument, network, label)?;
            (singles, checksum_of(&rendered))
        }
        None => {
            let descriptor = Descriptor::<DescriptorPublicKey>::from_str(text)
                .map_err(|_| InputError::new(label, descriptor_problem(body)))?;
            let rendered = descriptor.to_string();
            let checksum = rendered.rsplit_once('#').map(|(_, c)| c.to_string()).unwrap_or_default();
            (split(descriptor, label)?, checksum)
        }
    };
    let mut wrong_network = false;
    let mut hardened = false;
    let mut fingerprints = Vec::new();
    for single in &singles {
        for key in single.keys() {
            let origin = match &key {
                DescriptorPublicKey::Single(s) => s.origin.clone(),
                DescriptorPublicKey::XPub(x) => {
                    hardened |= has_hardened_step(x);
                    wrong_network |= x.xkey.network != NetworkKind::from(network);
                    x.origin.clone()
                }
                DescriptorPublicKey::MultiXPub(x) => {
                    hardened |= x.wildcard == Wildcard::Hardened
                        || x.derivation_paths.paths().iter().any(|p| p.into_iter().any(ChildNumber::is_hardened));
                    wrong_network |= x.xkey.network != NetworkKind::from(network);
                    x.origin.clone()
                }
            };
            if let Some((fp, _)) = origin {
                fingerprints.push(fp.to_string());
            }
        }
    }
    if wrong_network {
        return Err(InputError::new(label, "an extended public key in it belongs to another network"));
    }
    if hardened {
        return Err(InputError::new(
            label,
            "it derives a hardened step after an extended public key, which needs the private key",
        ));
    }
    fingerprints.sort();
    fingerprints.dedup();
    Ok(ParsedDescriptor { checksum, fingerprints, singles })
}

/// Parses a file of descriptors: Bitcoin Core's `listdescriptors` output (a
/// JSON object with a `descriptors` array whose items carry `desc`), a Coldcard
/// generic JSON export (see [`crate::coldcard`]), a Coldcard multisig setup file
/// (see [`crate::coldcard_multisig`]), or plain text with one descriptor per line
/// (blank lines and lines starting with `#` are skipped).
pub fn parse_descriptor_file(text: &str, network: Network, label: &str) -> Result<Vec<ParsedDescriptor>, InputError> {
    parse_descriptor_file_noting(text, network, label).map(|f| f.descriptors)
}

/// A descriptor file as read, with what a Coldcard file says beyond its descriptors.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct DescriptorFile {
    /// The descriptors (possibly none, for a Coldcard export that holds only multisig sections).
    pub descriptors: Vec<ParsedDescriptor>,
    /// A Coldcard export's multisig sections: the device's cosigner keys.
    pub cosigner_sections: Vec<crate::coldcard::CosignerSection>,
    /// A Coldcard multisig setup file: the wallet, its format and its keys.
    pub multisig: Option<crate::coldcard_multisig::ColdcardMultisig>,
}

/// [`parse_descriptor_file`], keeping what a Coldcard file says beyond its descriptors.
pub fn parse_descriptor_file_noting(text: &str, network: Network, label: &str) -> Result<DescriptorFile, InputError> {
    if contains_private_key(text) {
        return Err(InputError::new(label, Secret::PrivateKey.refusal()));
    }
    let trimmed = text.trim_start();
    let mut out = Vec::new();
    // A Coldcard generic JSON export (M1c) is read as the descriptors of its sections.
    if trimmed.starts_with('{') && crate::coldcard::is_coldcard_export(trimmed) {
        let export = crate::coldcard::parse_coldcard_export(trimmed, network, label)?;
        return Ok(DescriptorFile {
            descriptors: export.descriptors.into_iter().map(|(_, d)| d).collect(),
            cosigner_sections: export.cosigners,
            multisig: None,
        });
    }
    // A Coldcard multisig setup file is one wallet.
    if !trimmed.starts_with('{') && crate::coldcard_multisig::is_coldcard_multisig(trimmed) {
        let wallet = crate::coldcard_multisig::parse_coldcard_multisig(text, network, label)?;
        return Ok(DescriptorFile {
            descriptors: vec![wallet.descriptor.clone()],
            cosigner_sections: Vec::new(),
            multisig: Some(wallet),
        });
    }
    if trimmed.starts_with('{') {
        let root: Value = serde_json::from_str(trimmed).map_err(|e| {
            InputError::new(label, format!("not valid JSON (line {}, column {})", e.line(), e.column()))
        })?;
        let items = root
            .get("descriptors")
            .and_then(Value::as_array)
            .ok_or_else(|| InputError::new(label, "expected a \"descriptors\" array, as listdescriptors writes"))?;
        for (i, item) in items.iter().enumerate() {
            let item_label = format!("{label}, descriptors[{i}]");
            let desc = item
                .get("desc")
                .and_then(Value::as_str)
                .ok_or_else(|| InputError::new(&item_label, "missing \"desc\" string"))?;
            out.push(parse_descriptor(desc, network, &item_label)?);
        }
    } else {
        for (i, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            out.push(parse_descriptor(line, network, &format!("{label}, line {}", i + 1))?);
        }
    }
    if out.is_empty() {
        return Err(InputError::new(label, "contains no descriptor"));
    }
    Ok(DescriptorFile { descriptors: out, cosigner_sections: Vec::new(), multisig: None })
}

/// For each file, the names of its Coldcard multisig sections that no multisig setup file among
/// `files` covers. A section is covered by a setup file of its format that lists the device's
/// master fingerprint at the section's path: that key must be the section's, or the files
/// contradict each other and the whole input is refused. `labels[i]` names `files[i]`.
pub fn resolve_cosigner_sections(files: &[DescriptorFile], labels: &[String]) -> Result<Vec<Vec<String>>, InputError> {
    let wallets: Vec<(usize, &crate::coldcard_multisig::ColdcardMultisig)> =
        files.iter().enumerate().filter_map(|(i, f)| f.multisig.as_ref().map(|w| (i, w))).collect();
    let mut uncovered = Vec::with_capacity(files.len());
    for (i, f) in files.iter().enumerate() {
        let mut names = Vec::new();
        for s in &f.cosigner_sections {
            let mut covered = false;
            for (j, w) in &wallets {
                for c in w.cosigners.iter().filter(|c| c.xfp == s.master && c.deriv == s.deriv) {
                    if w.format != s.format || c.xpub != s.xpub {
                        return Err(InputError::new(
                            format!("{}, section {}", labels[i], s.name),
                            format!(
                                "{} lists this device at this path with another key or format: the files contradict each other",
                                labels[*j]
                            ),
                        ));
                    }
                    covered = true;
                }
            }
            if !covered {
                names.push(s.name.to_string());
            }
        }
        uncovered.push(names);
    }
    Ok(uncovered)
}

/// One derived output script.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct DerivedScript {
    /// The `scriptPubKey`.
    pub script_pubkey: ScriptBuf,
    /// x-coordinates of every public key the script uses, when known.
    pub keys: Vec<XCoord>,
    /// The derivation index, for ranged descriptors.
    pub index: Option<u32>,
}

/// Derives scripts from descriptors. Holds one verification context.
pub struct Deriver {
    secp: Secp256k1<VerifyOnly>,
}

impl Default for Deriver {
    fn default() -> Self {
        Deriver { secp: Secp256k1::verification_only() }
    }
}

impl Deriver {
    /// The verification context, for callers that derive keys themselves.
    pub fn secp(&self) -> &Secp256k1<VerifyOnly> {
        &self.secp
    }

    /// Derives the script of `single` at `index` (ignored if not ranged).
    pub fn derive(&self, single: &SingleDescriptor, index: u32, label: &str) -> Result<DerivedScript, InputError> {
        let cannot = || InputError::new(label, format!("cannot derive index {index}"));
        let at = single.ranged.then_some(index);
        match &single.form {
            SingleForm::Miniscript(d) => {
                let derived = d.derived_descriptor(&self.secp, index).map_err(|_| cannot())?;
                let keys = derived.iter_pk().map(|pk| x_of(&pk.inner)).collect();
                Ok(DerivedScript { script_pubkey: derived.script_pubkey(), keys, index: at })
            }
            SingleForm::Script(script) => {
                Ok(DerivedScript { script_pubkey: script.clone(), keys: Vec::new(), index: None })
            }
            SingleForm::RawTr(key) => {
                let definite = key.clone().at_derivation_index(index).map_err(|_| cannot())?;
                let (xonly, _) = definite.derive_public_key(&self.secp).inner.x_only_public_key();
                let script_pubkey = ScriptBuf::new_p2tr_tweaked(TweakedPublicKey::dangerous_assume_tweaked(xonly));
                Ok(DerivedScript { script_pubkey, keys: vec![xonly.serialize()], index: at })
            }
        }
    }
}
