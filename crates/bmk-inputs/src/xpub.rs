//! Extended public keys, in BIP 32 form or with SLIP-132 version bytes, turned
//! into the usual single-key descriptors.
//!
//! * `xpub` / `tpub` (no script type in the version): `pkh`, `sh(wpkh)`,
//!   `wpkh` and `tr` descriptors, since the key alone does not tell which one
//!   the wallet used;
//! * `ypub` / `upub`: `sh(wpkh)` (BIP 49);
//! * `zpub` / `vpub`: `wpkh` (BIP 84);
//! * `Ypub`, `Zpub`, `Upub`, `Vpub` (multisig): refused, since the other keys
//!   and the threshold are needed; give the wallet's descriptor instead.
//!
//! Each descriptor covers the receive and change chains (`/<0;1>/*`).

use std::str::FromStr;

use bitcoin::base58;
use bitcoin::bip32::{DerivationPath, Fingerprint, Xpub};
use bitcoin::{Network, NetworkKind};

use crate::descriptors::{parse_descriptor, ParsedDescriptor};
use crate::secrets::find_secret;
use crate::InputError;

/// The script types a SLIP-132 version implies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum XpubKind {
    /// Plain BIP 32 version: every single-key type.
    AnySingleKey,
    /// P2SH-P2WPKH (BIP 49).
    NestedSegwit,
    /// P2WPKH (BIP 84).
    NativeSegwit,
    /// A SLIP-132 multisig version.
    Multisig,
}

const VERSIONS: [([u8; 4], NetworkKind, XpubKind); 10] = [
    ([0x04, 0x88, 0xb2, 0x1e], NetworkKind::Main, XpubKind::AnySingleKey),
    ([0x04, 0x9d, 0x7c, 0xb2], NetworkKind::Main, XpubKind::NestedSegwit),
    ([0x04, 0xb2, 0x47, 0x46], NetworkKind::Main, XpubKind::NativeSegwit),
    ([0x02, 0x95, 0xb4, 0x3f], NetworkKind::Main, XpubKind::Multisig),
    ([0x02, 0xaa, 0x7e, 0xd3], NetworkKind::Main, XpubKind::Multisig),
    ([0x04, 0x35, 0x87, 0xcf], NetworkKind::Test, XpubKind::AnySingleKey),
    ([0x04, 0x4a, 0x52, 0x62], NetworkKind::Test, XpubKind::NestedSegwit),
    ([0x04, 0x5f, 0x1c, 0xf6], NetworkKind::Test, XpubKind::NativeSegwit),
    ([0x02, 0x42, 0x89, 0xef], NetworkKind::Test, XpubKind::Multisig),
    ([0x02, 0x57, 0x54, 0x83], NetworkKind::Test, XpubKind::Multisig),
];

/// An extended public key with its optional `[fingerprint/path]` origin.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ExtendedKey {
    /// The key, in standard BIP 32 form.
    pub xpub: Xpub,
    /// What its version implies.
    pub kind: XpubKind,
    /// The key origin, if given.
    pub origin: Option<(Fingerprint, DerivationPath)>,
    /// The origin as written (`[d34db33f/84h/0h/0h]`), or empty.
    pub origin_text: String,
}

/// Parses `[origin]key`, where `key` is an extended public key with BIP 32 or
/// SLIP-132 version bytes, for `network`.
pub fn parse_extended_key(text: &str, network: Network, label: &str) -> Result<ExtendedKey, InputError> {
    if let Some(secret) = find_secret(text) {
        return Err(InputError::new(label, secret.refusal()));
    }
    let text = text.trim();
    let (origin_text, key) = match text.strip_prefix('[') {
        Some(rest) => {
            let (inside, key) =
                rest.split_once(']').ok_or_else(|| InputError::new(label, "key origin is missing its closing ]"))?;
            (format!("[{inside}]"), key)
        }
        None => (String::new(), text),
    };
    let origin = if origin_text.is_empty() {
        None
    } else {
        let inside = &origin_text[1..origin_text.len() - 1];
        let (fp, path) = inside.split_once('/').unwrap_or((inside, ""));
        let fingerprint = Fingerprint::from_str(fp)
            .map_err(|_| InputError::new(label, "key origin fingerprint is not 8 hex digits"))?;
        let path = if path.is_empty() { "m".to_string() } else { format!("m/{path}") };
        let path = DerivationPath::from_str(&path)
            .map_err(|_| InputError::new(label, "key origin path is not a BIP 32 path"))?;
        Some((fingerprint, path))
    };
    if key.contains('/') {
        return Err(InputError::new(
            label,
            "give the account key without a derivation suffix; use a descriptor for other paths",
        ));
    }
    let mut data =
        base58::decode_check(key).map_err(|_| InputError::new(label, "not a base58check extended public key"))?;
    if data.len() != 78 {
        return Err(InputError::new(label, "an extended key is 78 bytes"));
    }
    let version: [u8; 4] = [data[0], data[1], data[2], data[3]];
    let (kind_network, kind) = VERSIONS
        .iter()
        .find(|(v, _, _)| *v == version)
        .map(|(_, n, k)| (*n, *k))
        .ok_or_else(|| InputError::new(label, "unknown extended public key version"))?;
    if kind_network != NetworkKind::from(network) {
        return Err(InputError::new(label, "the key belongs to another network"));
    }
    let standard = match kind_network {
        NetworkKind::Main => [0x04, 0x88, 0xb2, 0x1e],
        NetworkKind::Test => [0x04, 0x35, 0x87, 0xcf],
    };
    data[..4].copy_from_slice(&standard);
    let xpub = Xpub::decode(&data).map_err(|_| InputError::new(label, "not a valid extended public key"))?;
    Ok(ExtendedKey { xpub, kind, origin, origin_text })
}

/// The descriptors an extended public key stands for.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct XpubInput {
    /// The key.
    pub key: ExtendedKey,
    /// `(script type name, descriptor)` pairs.
    pub descriptors: Vec<(&'static str, ParsedDescriptor)>,
}

/// Parses an extended public key and builds its single-key descriptors.
pub fn parse_xpub(text: &str, network: Network, label: &str) -> Result<XpubInput, InputError> {
    let key = parse_extended_key(text, network, label)?;
    let templates: &[(&str, &str, &str)] = match key.kind {
        XpubKind::AnySingleKey => {
            &[("pkh", "pkh(", ")"), ("sh_wpkh", "sh(wpkh(", "))"), ("wpkh", "wpkh(", ")"), ("tr", "tr(", ")")]
        }
        XpubKind::NestedSegwit => &[("sh_wpkh", "sh(wpkh(", "))")],
        XpubKind::NativeSegwit => &[("wpkh", "wpkh(", ")")],
        XpubKind::Multisig => return Err(InputError::new(
            label,
            "is a SLIP-132 multisig key; the other keys and the threshold are needed, so give the wallet's descriptor",
        )),
    };
    let expression = format!("{}{}/<0;1>/*", key.origin_text, key.xpub);
    let mut descriptors = Vec::new();
    for (name, open, close) in templates {
        let text = format!("{open}{expression}{close}");
        descriptors.push((*name, parse_descriptor(&text, network, &format!("{label} ({name})"))?));
    }
    Ok(XpubInput { key, descriptors })
}
