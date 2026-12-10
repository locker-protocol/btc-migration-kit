//! Approvals. An approver signs, with a BIP 340 Schnorr key the policy lists, a
//! statement naming the network, the policy (its SHA-256), the log instance
//! (the hash of its first entry), the batch, the plan (digest and txid), what
//! it spends and every payment. The custodian rebuilds the statement from its
//! own copy of the plan: a signature over anything else (another batch, plan,
//! policy, log or amount) does not verify.

use std::fmt::Write;

use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::secp256k1::{schnorr, Keypair, Message, Secp256k1, XOnlyPublicKey};

use crate::plan::PlanInfo;
use crate::util::sha256_bytes;

pub const FORMAT: &str = "k3-approval/0";

pub fn statement(policy_sha256: &str, log_id: &str, batch: u64, plan: &PlanInfo) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "k3 approval: I approve this migration batch");
    let _ = writeln!(s, "network: {}", plan.network);
    let _ = writeln!(s, "policy: {policy_sha256}");
    let _ = writeln!(s, "log: {log_id}");
    let _ = writeln!(s, "batch: {batch}");
    let _ = writeln!(s, "plan: {}", plan.digest);
    let _ = writeln!(s, "txid: {}", plan.txid);
    let _ = writeln!(s, "spends: {} outputs, {} sats", plan.inputs.len(), plan.total_in);
    for o in &plan.outputs {
        let _ = writeln!(s, "pays: {} sats to {}", o.txout.value.to_sat(), o.address);
    }
    let _ = writeln!(s, "fee: {} sats", plan.fee);
    s
}

fn message(statement: &str) -> Message {
    Message::from_digest(sha256_bytes(format!("{FORMAT}\n{statement}").as_bytes()))
}

pub fn statement_sha256(statement: &str) -> String {
    sha256_bytes(statement.as_bytes()).to_lower_hex_string()
}

pub fn sign(kp: &Keypair, statement: &str) -> String {
    Secp256k1::new().sign_schnorr_no_aux_rand(&message(statement), kp).serialize().to_lower_hex_string()
}

pub fn verify(key: &XOnlyPublicKey, sig_hex: &str, statement: &str) -> bool {
    let Ok(bytes) = Vec::<u8>::from_hex(sig_hex) else { return false };
    let Ok(sig) = schnorr::Signature::from_slice(&bytes) else { return false };
    Secp256k1::verification_only().verify_schnorr(&sig, &message(statement), key).is_ok()
}
