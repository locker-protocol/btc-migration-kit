//! Off-chain disclosures the user declares (requirement A3). BIP 362 keeps
//! them outside the levels ("Out-of-Band Disclosure"): they are reported as a
//! separate signal, labelled as not derived from the chain, and never change
//! a level.
//!
//! * An extended public key given to a third party discloses every key that
//!   can be derived from it, that is every non-hardened descendant.
//! * A published BIP 137 signed message discloses the key it was signed with,
//!   which can be recovered from the signature.

use std::str::FromStr;

use bitcoin::address::NetworkUnchecked;
use bitcoin::base64::engine::general_purpose::STANDARD;
use bitcoin::base64::Engine;
use bitcoin::bip32::{ChildNumber, Xpub};
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::ecdsa::{RecoverableSignature, RecoveryId};
use bitcoin::secp256k1::{Message, Secp256k1, Verification};
use bitcoin::sign_message::signed_msg_hash;
use bitcoin::{Address, CompressedPublicKey, Network, PublicKey, ScriptBuf};
use bmk_core::keys::{x_of, XCoord};
use miniscript::descriptor::DescriptorXKey;

use crate::secrets::{contains_private_key, contains_recovery_phrase, Secret};
use crate::xpub::{parse_extended_key, ExtendedKey};
use crate::InputError;

/// An extended public key the user declares as given to a third party.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct DisclosedXpub {
    /// The key.
    pub key: ExtendedKey,
}

/// Parses a declared extended public key (BIP 32 or SLIP-132 versions,
/// multisig versions included, optional `[fingerprint/path]` origin).
pub fn parse_disclosed_xpub(text: &str, network: Network, label: &str) -> Result<DisclosedXpub, InputError> {
    Ok(DisclosedXpub { key: parse_extended_key(text, network, label)? })
}

fn same_key(a: &Xpub, b: &Xpub) -> bool {
    a.public_key == b.public_key && a.chain_code == b.chain_code
}

/// Whether every key a descriptor derives from `xkey` (an extended key and the
/// unhardened steps after it) can be derived from the declared key, that is
/// whether the declared key is the descriptor key, a key along its path, or an
/// ancestor reachable by unhardened steps (known from the parent fingerprint
/// or from both key origins).
pub fn xkey_derivable_from<C: Verification>(
    xkey: &DescriptorXKey<Xpub>,
    declared: &ExtendedKey,
    secp: &Secp256k1<C>,
) -> bool {
    let d = &declared.xpub;
    let x = &xkey.xkey;
    let mut current = *x;
    if same_key(&current, d) {
        return true;
    }
    for step in &xkey.derivation_path {
        if step.is_hardened() {
            return false;
        }
        match current.ckd_pub(secp, *step) {
            Ok(next) => current = next,
            Err(_) => return false,
        }
        if same_key(&current, d) {
            return true;
        }
    }
    if x.depth == d.depth.wrapping_add(1) && x.parent_fingerprint == d.fingerprint() && x.child_number.is_normal() {
        if let Ok(child) = d.ckd_pub(secp, x.child_number) {
            if same_key(&child, x) {
                return true;
            }
        }
    }
    if let (Some((x_fp, x_path)), Some((d_fp, d_path))) = (&xkey.origin, &declared.origin) {
        let x_steps: &[ChildNumber] = x_path.as_ref();
        let d_steps: &[ChildNumber] = d_path.as_ref();
        if x_fp == d_fp && x_steps.len() > d_steps.len() && x_steps[..d_steps.len()] == *d_steps {
            let rest = &x_steps[d_steps.len()..];
            if rest.iter().all(ChildNumber::is_normal) {
                if let Ok(derived) = d.derive_pub(secp, &rest) {
                    return same_key(&derived, x);
                }
            }
        }
    }
    if let Some((x_fp, x_path)) = &xkey.origin {
        let x_steps: &[ChildNumber] = x_path.as_ref();
        if d.depth == 0 && *x_fp == d.fingerprint() && x_steps.iter().all(ChildNumber::is_normal) {
            if let Ok(derived) = d.derive_pub(secp, &x_steps) {
                return same_key(&derived, x);
            }
        }
    }
    false
}

/// A published signed message, and the key recovered from it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SignedMessage {
    /// The address the message was signed for.
    pub address: String,
    /// The recovered public key (compressed form).
    pub public_key: PublicKey,
    /// Its x-coordinate.
    pub x: XCoord,
}

const BEGIN_MESSAGE: &str = "-----BEGIN BITCOIN SIGNED MESSAGE-----";
const BEGIN_SIGNATURE: [&str; 2] = ["-----BEGIN SIGNATURE-----", "-----BEGIN BITCOIN SIGNATURE-----"];
const END_MARKERS: [&str; 2] = ["-----END BITCOIN SIGNED MESSAGE-----", "-----END BITCOIN SIGNATURE-----"];

/// The parts of an armored signed message: (message, address, base64
/// signature, the lines after the signature header as written).
fn split_armor(text: &str) -> Option<(String, String, String, String)> {
    let text = text.replace("\r\n", "\n");
    let lines: Vec<&str> = text.split('\n').collect();
    let begin = lines.iter().position(|l| l.trim() == BEGIN_MESSAGE)?;
    let sig_header = begin + 1 + lines[begin + 1..].iter().position(|l| BEGIN_SIGNATURE.contains(&l.trim()))?;
    let message = lines[begin + 1..sig_header].join("\n");
    let tail = lines[sig_header + 1..].join("\n");
    let mut rest = lines[sig_header + 1..].iter().map(|l| l.trim()).filter(|l| !l.is_empty());
    let address = rest.next()?.to_string();
    let mut signature = String::new();
    for line in rest {
        if END_MARKERS.contains(&line) {
            return Some((message, address, signature, tail));
        }
        signature.push_str(line);
    }
    None
}

/// Recovers the public key of a BIP 137 signature over `message`.
pub fn recover_bip137_key(message: &str, signature: &[u8]) -> Option<bitcoin::secp256k1::PublicKey> {
    if signature.len() != 65 || !(27..=42).contains(&signature[0]) {
        return None;
    }
    let recid = RecoveryId::from_i32(i32::from((signature[0] - 27) & 3)).ok()?;
    let sig = RecoverableSignature::from_compact(&signature[1..], recid).ok()?;
    let digest = Message::from_digest(signed_msg_hash(message).to_byte_array());
    Secp256k1::verification_only().recover_ecdsa(&digest, &sig).ok()
}

/// Parses an armored signed message (`-----BEGIN BITCOIN SIGNED MESSAGE-----`,
/// the message, `-----BEGIN SIGNATURE-----` or `-----BEGIN BITCOIN SIGNATURE-----`,
/// the address, the base64 signature, an end marker), recovers the key and
/// checks that the address commits to it (P2PKH, P2WPKH or P2SH-P2WPKH).
///
/// Private key material anywhere in the text is refused. A recovery phrase is
/// refused where the address and the signature are expected, or in a text
/// with no armor; the signed message itself is prose and is not checked for
/// one. No part of the text is ever repeated in an error.
pub fn parse_signed_message(text: &str, network: Network, label: &str) -> Result<SignedMessage, InputError> {
    if contains_private_key(text) {
        return Err(InputError::new(label, Secret::PrivateKey.refusal()));
    }
    let Some((message, address_text, signature_b64, tail)) = split_armor(text) else {
        // Without armor there is no signed prose to set aside.
        if !text.contains(BEGIN_MESSAGE) && contains_recovery_phrase(text) {
            return Err(InputError::new(label, Secret::RecoveryPhrase.refusal()));
        }
        return Err(InputError::new(
            label,
            "expected an armored signed message: message, signature header, address, signature, end marker",
        ));
    };
    if contains_recovery_phrase(&tail) {
        return Err(InputError::new(label, Secret::RecoveryPhrase.refusal()));
    }
    let address = Address::<NetworkUnchecked>::from_str(&address_text)
        .map_err(|_| InputError::new(label, "the address line is not a valid Bitcoin address"))?
        .require_network(network)
        .map_err(|_| InputError::new(label, "the address belongs to another network"))?;
    let signature =
        STANDARD.decode(signature_b64.as_bytes()).map_err(|_| InputError::new(label, "the signature is not base64"))?;
    let key = recover_bip137_key(&message, &signature)
        .ok_or_else(|| InputError::new(label, "the signature is not a valid BIP 137 signature"))?;
    let compressed = CompressedPublicKey(key);
    let candidates = [
        ScriptBuf::new_p2pkh(&PublicKey::new(key).pubkey_hash()),
        ScriptBuf::new_p2pkh(&PublicKey::new_uncompressed(key).pubkey_hash()),
        ScriptBuf::new_p2wpkh(&compressed.wpubkey_hash()),
        ScriptBuf::new_p2sh(&ScriptBuf::new_p2wpkh(&compressed.wpubkey_hash()).script_hash()),
    ];
    let script = address.script_pubkey();
    if !candidates.contains(&script) {
        let hint = if script.is_p2tr() || script.is_p2wsh() || script.is_p2sh() {
            " (only BIP 137 signatures for P2PKH, P2WPKH and P2SH-P2WPKH addresses are read; BIP 322 is not yet)"
        } else {
            " (the message text must be exactly the one signed)"
        };
        return Err(InputError::new(label, format!("the recovered key does not match the address{hint}")));
    }
    Ok(SignedMessage { address: address_text, public_key: PublicKey::new(key), x: x_of(&key) })
}
