//! Coldcard's multisig setup file (Settings, Multisig Wallets, export; also what Sparrow and other
//! coordinators write for it): the wallet itself, where Coldcard's generic export only gives the
//! device's own cosigner key for each multisig path (its `bip45`, `bip48_1` and `bip48_2` sections
//! hold a descriptor template, `sortedmulti(M,<this key>,...)`).
//!
//! ```text
//! # Coldcard Multisig setup file (created on 73C5DA0A)
//! #
//! Name: Vault
//! Policy: 2 of 3
//! Format: P2WSH
//!
//! Derivation: m/48'/0'/0'/2'
//!
//! 73C5DA0A: xpub6E...
//! 0F056943: xpub6F...
//! ```
//!
//! Read as Coldcard reads it (firmware `multisig.py`, `from_simple_text`): `#` starts a comment
//! (unless a digit follows it), labels are case-insensitive, `Policy` accepts `2 of 3`, `2/3`,
//! `2,3`; `Format` is `p2sh` (the default), `p2wsh`, `p2sh-p2wsh` or its old alias `p2wsh-p2sh`;
//! a `Derivation` line applies to the keys that follow it; each key line is the cosigner's master
//! fingerprint (8 hex digits), a colon, and its extended public key.
//!
//! The file becomes one descriptor, `sortedmulti` (BIP 67, as Coldcard signs) with both chains
//! (`/<0;1>/*`) and each key's origin. What the file states is checked: 1 <= M <= N <= 15; N keys;
//! no key twice; each key's depth is the length of its derivation; a BIP 48 path names the script
//! type of the format (`1'` for P2SH-P2WSH, `2'` for P2WSH), and a P2SH wallet takes no BIP 48
//! path. A key without its fingerprint, or before any `Derivation` line, is refused: the origin is
//! part of what a signer checks. Error messages are fixed texts naming the line, never its values.

use std::collections::BTreeSet;
use std::str::FromStr;

use bitcoin::bip32::{ChildNumber, DerivationPath, Fingerprint, Xpub};
use bitcoin::Network;

use crate::descriptors::{parse_descriptor, ParsedDescriptor};
use crate::secrets::{contains_private_key, Secret};
use crate::xpub::parse_extended_key;
use crate::InputError;

/// Most keys in a Coldcard multisig wallet (and in a P2SH `CHECKMULTISIG` script of compressed
/// keys that fits 520 bytes).
pub const MAX_SIGNERS: usize = 15;

/// The script type of a multisig wallet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum MultisigFormat {
    /// `sh(sortedmulti(...))` (BIP 45 paths).
    P2sh,
    /// `sh(wsh(sortedmulti(...)))` (BIP 48 script type 1).
    P2shP2wsh,
    /// `wsh(sortedmulti(...))` (BIP 48 script type 2).
    P2wsh,
}

impl MultisigFormat {
    /// The format a `Format:` value names, as Coldcard spells them.
    pub fn from_label(label: &str) -> Option<Self> {
        match label.trim().to_ascii_lowercase().as_str() {
            "p2sh" => Some(MultisigFormat::P2sh),
            "p2wsh" => Some(MultisigFormat::P2wsh),
            "p2sh-p2wsh" | "p2wsh-p2sh" => Some(MultisigFormat::P2shP2wsh),
            _ => None,
        }
    }

    /// The BIP 48 script type of the format, if BIP 48 defines one.
    pub fn bip48_script_type(self) -> Option<u32> {
        match self {
            MultisigFormat::P2shP2wsh => Some(1),
            MultisigFormat::P2wsh => Some(2),
            MultisigFormat::P2sh => None,
        }
    }

    /// The descriptor around `inner` (a `sortedmulti(...)` expression).
    pub fn wrap(self, inner: &str) -> String {
        match self {
            MultisigFormat::P2sh => format!("sh({inner})"),
            MultisigFormat::P2shP2wsh => format!("sh(wsh({inner}))"),
            MultisigFormat::P2wsh => format!("wsh({inner})"),
        }
    }
}

/// One cosigner of a multisig wallet.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Cosigner {
    /// Its master key fingerprint.
    pub xfp: Fingerprint,
    /// The derivation from that master key to `xpub`.
    pub deriv: DerivationPath,
    /// Its extended public key at `deriv`.
    pub xpub: Xpub,
}

/// A parsed multisig setup file.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ColdcardMultisig {
    /// The wallet's name, if the file gives one.
    pub name: Option<String>,
    /// Signatures required.
    pub m: usize,
    /// Keys in the wallet.
    pub n: usize,
    /// Script type.
    pub format: MultisigFormat,
    /// The keys, in the file's order.
    pub cosigners: Vec<Cosigner>,
    /// The wallet as a descriptor.
    pub descriptor: ParsedDescriptor,
    /// The descriptor's text, without checksum.
    pub descriptor_text: String,
}

fn is_xfp_label(label: &str) -> bool {
    label.len() == 8 && label.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The line without its comment: `#` at the start drops the line; elsewhere it cuts the line,
/// unless a digit follows it.
fn strip_comment(line: &str) -> Option<&str> {
    match line.find('#') {
        Some(0) => None,
        Some(i) if !line[i + 1..].starts_with(|c: char| c.is_ascii_digit()) => Some(&line[..i]),
        _ => Some(line),
    }
}

/// Whether `text` looks like a Coldcard multisig setup file: a `Policy:` line and at least one key
/// line labelled by a fingerprint.
pub fn is_coldcard_multisig(text: &str) -> bool {
    let mut policy = false;
    let mut key = false;
    for line in text.lines().filter_map(strip_comment) {
        if let Some((label, _)) = line.trim().split_once(':') {
            let label = label.trim();
            policy |= label.eq_ignore_ascii_case("policy");
            key |= is_xfp_label(label);
        }
    }
    policy && key
}

/// `M` and `N` of a `Policy:` value (`2 of 3`, `2/3`, `2,3`, `2 3`).
fn parse_policy(value: &str) -> Option<(usize, usize)> {
    let mut numbers = value.split(|c: char| !c.is_ascii_digit()).filter(|s| !s.is_empty());
    let m = numbers.next()?.parse().ok()?;
    let n = numbers.next()?.parse().ok()?;
    if numbers.next().is_some() {
        return None;
    }
    Some((m, n))
}

/// The path written with `h` for hardened steps, without the leading `m`: `48h/0h/0h/2h`.
fn origin_path(path: &DerivationPath) -> String {
    path.into_iter()
        .map(|c| match c {
            ChildNumber::Hardened { index } => format!("{index}h"),
            ChildNumber::Normal { index } => format!("{index}"),
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Checks a key's derivation against the wallet's format (BIP 48 script type, BIP 45 for P2SH).
fn check_path_format(path: &DerivationPath, format: MultisigFormat, at: &str) -> Result<(), InputError> {
    let steps: Vec<ChildNumber> = path.into_iter().copied().collect();
    if steps.first() != Some(&ChildNumber::Hardened { index: 48 }) {
        return Ok(());
    }
    let stated = match steps.get(3) {
        Some(ChildNumber::Hardened { index }) => *index,
        _ => return Err(InputError::new(at, "a BIP 48 path needs a hardened script type as its fourth step")),
    };
    match format.bip48_script_type() {
        Some(t) if t == stated => Ok(()),
        Some(_) => Err(InputError::new(at, "its BIP 48 script type does not match the file's Format")),
        None => Err(InputError::new(at, "a P2SH wallet takes no BIP 48 path (BIP 48 defines P2SH-P2WSH and P2WSH)")),
    }
}

/// Parses a Coldcard multisig setup file for `network`.
pub fn parse_coldcard_multisig(text: &str, network: Network, label: &str) -> Result<ColdcardMultisig, InputError> {
    if contains_private_key(text) {
        return Err(InputError::new(label, Secret::PrivateKey.refusal()));
    }
    let mut name = None;
    let mut policy: Option<(usize, usize)> = None;
    let mut format = MultisigFormat::P2sh;
    let mut deriv: Option<DerivationPath> = None;
    let mut cosigners: Vec<Cosigner> = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let at = format!("{label}, line {}", i + 1);
        let Some(line) = strip_comment(raw) else { continue };
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            if line.contains("pub") {
                return Err(InputError::new(&at, "a key without its master fingerprint; write it as XFP: key"));
            }
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        match key.to_ascii_lowercase().as_str() {
            "name" => name = Some(value.to_string()),
            "policy" => {
                let (m, n) = parse_policy(value).ok_or_else(|| InputError::new(&at, "Policy is not \"M of N\""))?;
                if !(1 <= m && m <= n && n <= MAX_SIGNERS) {
                    return Err(InputError::new(&at, "Policy needs 1 <= M <= N <= 15"));
                }
                if policy.replace((m, n)).is_some() {
                    return Err(InputError::new(&at, "a second Policy line"));
                }
            }
            "format" => {
                format = MultisigFormat::from_label(value)
                    .ok_or_else(|| InputError::new(&at, "Format is not p2sh, p2wsh or p2sh-p2wsh"))?;
            }
            "derivation" => {
                let path = DerivationPath::from_str(value)
                    .map_err(|_| InputError::new(&at, "Derivation is not a BIP 32 path"))?;
                deriv = Some(path);
            }
            k if is_xfp_label(k) => {
                let xfp = Fingerprint::from_str(k).map_err(|_| InputError::new(&at, "not a fingerprint"))?;
                let path = deriv
                    .clone()
                    .ok_or_else(|| InputError::new(&at, "a key before any Derivation line: its origin is unknown"))?;
                let parsed = parse_extended_key(value, network, &at)?;
                if parsed.origin.is_some() {
                    return Err(InputError::new(&at, "a key line takes the key alone, its origin comes from the file"));
                }
                if usize::from(parsed.xpub.depth) != path.len() {
                    return Err(InputError::new(&at, "the key's depth is not the length of its Derivation"));
                }
                cosigners.push(Cosigner { xfp, deriv: path, xpub: parsed.xpub });
            }
            _ => {}
        }
    }
    let (m, n) = policy.ok_or_else(|| InputError::new(label, "no Policy line"))?;
    if cosigners.len() != n {
        return Err(InputError::new(label, "the number of keys is not the N of its Policy"));
    }
    let mut seen = BTreeSet::new();
    for (i, c) in cosigners.iter().enumerate() {
        let at = format!("{label}, key {}", i + 1);
        if !seen.insert(c.xpub.encode()) {
            return Err(InputError::new(&at, "the same key twice"));
        }
        check_path_format(&c.deriv, format, &at)?;
    }
    let keys: Vec<String> = cosigners
        .iter()
        .map(|c| {
            let origin = origin_path(&c.deriv);
            let origin = if origin.is_empty() { c.xfp.to_string() } else { format!("{}/{origin}", c.xfp) };
            format!("[{origin}]{}/<0;1>/*", c.xpub)
        })
        .collect();
    let descriptor_text = format.wrap(&format!("sortedmulti({m},{})", keys.join(",")));
    let descriptor = parse_descriptor(&descriptor_text, network, label)?;
    Ok(ColdcardMultisig { name, m, n, format, cosigners, descriptor, descriptor_text })
}
