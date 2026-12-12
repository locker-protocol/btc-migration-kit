//! Approvals: BIP 340 signatures by an approver over a policy or a plan.
//!
//! The message signed is the tagged hash `SHA256(T || T || kind || digest)` with
//! `T = SHA256("bmk/custody-approval/1")`, `kind` one byte (`0x01` a policy, `0x02` a plan) and
//! `digest` the 32 bytes of the document's digest (a policy's: the SHA-256 of its file; a plan's:
//! its `digest` member, the SHA-256 of its canonical JSON). An approval of a policy never counts
//! for a plan of the same digest, nor the reverse. Signatures are made without auxiliary
//! randomness (BIP 340 allows it): the same approver, document and key give the same signature.
//!
//! An approvals file holds one JSON object per line:
//! `{"kind": "plan", "digest": "<64 hex>", "key": "<64 hex>", "signature": "<128 hex>"}`.

use std::collections::BTreeSet;

use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::secp256k1::{schnorr, Keypair, Message, Secp256k1, SecretKey, XOnlyPublicKey};
use serde_json::{json, Value};

use crate::policy::Approver;
use crate::tagged_hash;

const TAG: &[u8] = b"bmk/custody-approval/1";

/// What an approval is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Subject {
    /// A policy, by the SHA-256 of its file.
    Policy([u8; 32]),
    /// A plan, by its digest.
    Plan([u8; 32]),
}

impl Subject {
    fn kind(&self) -> (&'static str, u8, &[u8; 32]) {
        match self {
            Subject::Policy(d) => ("policy", 1, d),
            Subject::Plan(d) => ("plan", 2, d),
        }
    }
}

/// The 32 bytes an approval signs.
pub fn message(subject: &Subject) -> [u8; 32] {
    let (_, kind, digest) = subject.kind();
    let mut data = Vec::with_capacity(33);
    data.push(kind);
    data.extend_from_slice(digest);
    tagged_hash(TAG, &data)
}

/// One approval.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Approval {
    pub subject: Subject,
    pub key: XOnlyPublicKey,
    pub signature: [u8; 64],
}

impl Approval {
    /// Signs `subject` with `secret`.
    pub fn sign(subject: Subject, secret: &SecretKey) -> Approval {
        let secp = Secp256k1::signing_only();
        let keypair = Keypair::from_secret_key(&secp, secret);
        let signature = secp.sign_schnorr_no_aux_rand(&Message::from_digest(message(&subject)), &keypair).serialize();
        Approval { subject, key: keypair.x_only_public_key().0, signature }
    }

    /// Whether the signature holds.
    pub fn holds(&self) -> bool {
        let Ok(sig) = schnorr::Signature::from_slice(&self.signature) else { return false };
        Secp256k1::verification_only()
            .verify_schnorr(&sig, &Message::from_digest(message(&self.subject)), &self.key)
            .is_ok()
    }

    /// The line of an approvals file.
    pub fn to_line(&self) -> String {
        let (kind, _, digest) = self.subject.kind();
        json!({
            "kind": kind,
            "digest": digest.to_lower_hex_string(),
            "key": self.key.serialize().to_lower_hex_string(),
            "signature": self.signature.to_lower_hex_string(),
        })
        .to_string()
    }

    /// Reads a line of an approvals file.
    pub fn from_line(line: &str) -> Result<Approval, String> {
        let v: Value = serde_json::from_str(line).map_err(|_| "an approval is not JSON".to_string())?;
        let o = v.as_object().ok_or("an approval is not an object")?;
        if o.len() != 4 {
            return Err("an approval has members other than kind, digest, key and signature".to_string());
        }
        let digest = <[u8; 32]>::from_hex(o.get("digest").and_then(Value::as_str).unwrap_or_default())
            .map_err(|_| "an approval's digest is not 32 bytes of hex")?;
        let subject = match o.get("kind").and_then(Value::as_str) {
            Some("policy") => Subject::Policy(digest),
            Some("plan") => Subject::Plan(digest),
            _ => return Err("an approval's kind is neither policy nor plan".to_string()),
        };
        let key = <[u8; 32]>::from_hex(o.get("key").and_then(Value::as_str).unwrap_or_default())
            .ok()
            .and_then(|k| XOnlyPublicKey::from_slice(&k).ok())
            .ok_or("an approval's key is not an x-only public key")?;
        let signature = <[u8; 64]>::from_hex(o.get("signature").and_then(Value::as_str).unwrap_or_default())
            .map_err(|_| "an approval's signature is not 64 bytes of hex")?;
        Ok(Approval { subject, key, signature })
    }
}

/// Reads an approvals file: one approval per non-empty line.
pub fn parse_file(text: &str) -> Result<Vec<Approval>, String> {
    text.lines()
        .enumerate()
        .filter(|(_, l)| !l.trim().is_empty())
        .map(|(n, l)| Approval::from_line(l.trim()).map_err(|e| format!("approvals, line {}: {e}", n + 1)))
        .collect()
}

/// What a set of approvals gives for one subject.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Quorum {
    /// The approvers whose valid signature counts, each once, in the policy's order.
    pub approved_by: Vec<String>,
    /// Signatures for this subject that do not hold.
    pub invalid: usize,
    /// Valid signatures by keys the policy does not list.
    pub unknown_keys: usize,
    pub needed: usize,
}

impl Quorum {
    pub fn met(&self) -> bool {
        self.approved_by.len() >= self.needed
    }
}

/// Counts the approvers of `subject` among `approvals`. Approvals of another subject are not
/// looked at; an approver counts once however many times they signed.
pub fn quorum(subject: &Subject, approvals: &[Approval], approvers: &[Approver], needed: usize) -> Quorum {
    let mut signed = BTreeSet::new();
    let (mut invalid, mut unknown_keys) = (0, 0);
    for a in approvals.iter().filter(|a| a.subject == *subject) {
        if !a.holds() {
            invalid += 1;
        } else if approvers.iter().any(|p| p.key == a.key) {
            signed.insert(a.key.serialize());
        } else {
            unknown_keys += 1;
        }
    }
    let approved_by =
        approvers.iter().filter(|p| signed.contains(&p.key.serialize())).map(|p| p.name.clone()).collect();
    Quorum { approved_by, invalid, unknown_keys, needed }
}
