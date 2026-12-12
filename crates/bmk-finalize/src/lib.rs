//! From the signers' answers to a transaction that can be broadcast (C3 and C4 of the study of
//! 2026-12-08).
//!
//! Nothing of a signer's PSBT is trusted but its signatures, and each one only once verified:
//!
//! * **C3, at each answer**: the answer is the plan's transaction byte for byte (version 0: the
//!   unsigned transaction); each signature is by a key of the input's descriptor, of sighash type
//!   `ALL` (`DEFAULT` or `ALL` for Taproot), and verifies against a sighash recomputed here from
//!   the plan's previous outputs (BIP 143 for segwit v0, the legacy algorithm otherwise, BIP 341
//!   and 342 for Taproot). Verified signatures are copied into the kit's own unsigned PSBT, which
//!   carries the derivations and scripts; miniscript then finalizes it, its interpreter checking
//!   every input again, and refuses an input whose threshold is not met;
//! * **C4, before any broadcast**: the finalized transaction has the plan's inputs, sequences,
//!   outputs (scripts and amounts), version and lock time; once its scriptSigs and witnesses are set
//!   aside it is the plan's unsigned transaction; when every input is segwit, its txid is the one
//!   the plan fixed before signing (a legacy input's scriptSig holds its signature, so no txid is
//!   fixed then); and its fee is the plan's and under the cap. Any difference blocks.
//!
//! The previous outputs given here must be proven by the caller: read again from the person's own
//! node, or carried by the full previous transaction, which this crate checks against the txid
//! when the PSBT holds it.

use core::fmt;

use bitcoin::consensus::encode::serialize;
use bitcoin::hashes::Hash as _;
use bitcoin::psbt::Psbt;
use bitcoin::secp256k1::{Message, Secp256k1, XOnlyPublicKey};
use bitcoin::sighash::{EcdsaSighashType, Prevouts, SighashCache, TapSighashType};
use bitcoin::{Amount, ScriptBuf, Transaction, TxOut, Witness};
use miniscript::descriptor::{DefiniteDescriptorKey, DescriptorType};
use miniscript::psbt::PsbtExt as _;
use miniscript::{Descriptor, ForEachKey as _};

/// What the plan says of one input.
#[derive(Clone, Debug)]
pub struct ExpectedInput {
    /// The output it spends, proven by the caller.
    pub prevout: TxOut,
    /// The descriptor, at its index, that produces the output's script.
    pub descriptor: Descriptor<DefiniteDescriptorKey>,
}

/// What the plan says of the transaction.
#[derive(Clone, Debug)]
pub struct Expected {
    /// The unsigned transaction of the plan.
    pub unsigned_tx: Transaction,
    /// Its inputs, in order.
    pub inputs: Vec<ExpectedInput>,
    /// The plan's fee.
    pub fee: Amount,
    /// The cap.
    pub max_fee: Amount,
}

/// One check, as the report lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Check {
    /// What was checked.
    pub name: &'static str,
    /// Whether it held.
    pub ok: bool,
    /// For which input or output, and with what value.
    pub detail: String,
}

/// A verified signature and who made it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signed {
    /// The input.
    pub input: usize,
    /// The key, serialized (33 bytes for ECDSA, 32 for Schnorr).
    pub key: Vec<u8>,
    /// The fingerprint of the key's origin, when the kit's PSBT records it.
    pub fingerprint: Option<String>,
}

/// The finalized transaction and the record of how it was checked.
#[derive(Clone, Debug)]
pub struct Finalized {
    /// The transaction, ready for `testmempoolaccept` then broadcast.
    pub tx: Transaction,
    /// Every check, in order.
    pub checks: Vec<Check>,
    /// Every signature kept.
    pub signed: Vec<Signed>,
    /// What the answers carried that was not used (signatures by other keys, final fields).
    pub ignored: Vec<String>,
}

/// Why no transaction comes out.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FinalizeError {
    /// An answer, or the kit's own PSBT, is not the plan's transaction.
    OtherTransaction {
        /// Which PSBT: `None` for the kit's own, else the answer's position.
        answer: Option<usize>,
    },
    /// A check failed; every check made is listed.
    Refused {
        /// The checks, the failed ones among them.
        checks: Vec<Check>,
    },
}

impl fmt::Display for FinalizeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OtherTransaction { answer: None } => write!(f, "the kit's PSBT is not the plan's transaction"),
            Self::OtherTransaction { answer: Some(n) } => {
                write!(f, "answer {n} is not the plan's transaction: the signer returned another transaction")
            }
            Self::Refused { checks } => {
                let failed: Vec<String> =
                    checks.iter().filter(|c| !c.ok).map(|c| format!("{} ({})", c.name, c.detail)).collect();
                write!(f, "refused: {}", failed.join("; "))
            }
        }
    }
}

impl std::error::Error for FinalizeError {}

fn add(checks: &mut Vec<Check>, name: &'static str, ok: bool, detail: String) {
    checks.push(Check { name, ok, detail });
}

fn is_legacy(d: &Descriptor<DefiniteDescriptorKey>) -> bool {
    matches!(
        d.desc_type(),
        DescriptorType::Bare | DescriptorType::Sh | DescriptorType::Pkh | DescriptorType::ShSortedMulti
    )
}

/// Verifies the answers' signatures, finalizes the kit's own PSBT `base` and holds the result to
/// the plan.
pub fn finalize(base: &Psbt, answers: &[Psbt], expected: &Expected) -> Result<Finalized, FinalizeError> {
    let plan_bytes = serialize(&expected.unsigned_tx);
    if serialize(&base.unsigned_tx) != plan_bytes {
        return Err(FinalizeError::OtherTransaction { answer: None });
    }
    for (n, a) in answers.iter().enumerate() {
        if serialize(&a.unsigned_tx) != plan_bytes {
            return Err(FinalizeError::OtherTransaction { answer: Some(n) });
        }
    }
    let secp = Secp256k1::verification_only();
    let mut checks = Vec::new();
    let mut ignored = Vec::new();
    let mut signed = Vec::new();
    let mut fin = base.clone();
    let tx = &expected.unsigned_tx;
    let prevouts: Vec<TxOut> = expected.inputs.iter().map(|i| i.prevout.clone()).collect();
    let mut cache = SighashCache::new(tx);

    for (i, inp) in expected.inputs.iter().enumerate() {
        add(
            &mut checks,
            "the kit's PSBT carries the plan's previous output",
            base.inputs[i].witness_utxo.as_ref() == Some(&inp.prevout) || base.inputs[i].non_witness_utxo.is_some(),
            format!("input {i}"),
        );
        if let Some(prev) = &base.inputs[i].non_witness_utxo {
            let outpoint = tx.input[i].previous_output;
            let ok =
                prev.compute_txid() == outpoint.txid && prev.output.get(outpoint.vout as usize) == Some(&inp.prevout);
            add(
                &mut checks,
                "the full previous transaction hashes to the outpoint's txid and holds the amount",
                ok,
                format!("input {i}"),
            );
        }
        let derived = inp.descriptor.derived_descriptor(&secp);
        let mut keys = Vec::new();
        derived.for_each_key(|k| {
            keys.push(*k);
            true
        });
        for (n, a) in answers.iter().enumerate() {
            let theirs = &a.inputs[i];
            if theirs.final_script_witness.is_some() || theirs.final_script_sig.is_some() {
                ignored.push(format!(
                    "answer {n}, input {i}: a final scriptSig or witness, rebuilt here from checked signatures"
                ));
            }
            if inp.descriptor.desc_type() == DescriptorType::Tr {
                verify_taproot(
                    i,
                    n,
                    theirs,
                    &keys,
                    &prevouts,
                    &mut cache,
                    &secp,
                    &mut fin,
                    &mut checks,
                    &mut signed,
                    &mut ignored,
                );
                continue;
            }
            let Ok(script_code) = inp.descriptor.script_code() else {
                add(&mut checks, "input type supported", false, format!("input {i}"));
                continue;
            };
            for (pk, sig) in &theirs.partial_sigs {
                if !keys.contains(pk) {
                    ignored.push(format!("answer {n}, input {i}: a signature by a key the script does not use"));
                    continue;
                }
                let all = sig.sighash_type == EcdsaSighashType::All;
                add(&mut checks, "sighash type ALL", all, format!("input {i}: {}", sig.sighash_type));
                let digest = if is_legacy(&inp.descriptor) {
                    cache
                        .legacy_signature_hash(i, &script_code, EcdsaSighashType::All.to_u32())
                        .map(|h| h.to_byte_array())
                } else {
                    cache
                        .p2wsh_signature_hash(i, &script_code, inp.prevout.value, EcdsaSighashType::All)
                        .map(|h| h.to_byte_array())
                };
                let ok = all
                    && digest
                        .map(|d| secp.verify_ecdsa(&Message::from_digest(d), &sig.signature, &pk.inner).is_ok())
                        .unwrap_or(false);
                add(&mut checks, "ECDSA signature valid for the plan's sighash", ok, format!("input {i}"));
                if ok && fin.inputs[i].partial_sigs.insert(*pk, *sig).is_none() {
                    let fingerprint = base.inputs[i].bip32_derivation.get(&pk.inner).map(|(f, _)| f.to_string());
                    signed.push(Signed { input: i, key: pk.to_bytes(), fingerprint });
                }
            }
        }
    }
    if checks.iter().any(|c| !c.ok) {
        return Err(FinalizeError::Refused { checks });
    }
    if let Err(errors) = fin.finalize_mut(&secp) {
        let text: Vec<String> = errors.iter().map(ToString::to_string).collect();
        add(&mut checks, "finalized by miniscript, every input checked by its interpreter", false, text.join("; "));
        return Err(FinalizeError::Refused { checks });
    }
    add(&mut checks, "finalized by miniscript, every input checked by its interpreter", true, String::new());
    let final_tx = fin.extract_tx_unchecked_fee_rate();
    hold_to_plan(&final_tx, expected, &prevouts, &mut checks);
    if checks.iter().any(|c| !c.ok) {
        return Err(FinalizeError::Refused { checks });
    }
    Ok(Finalized { tx: final_tx, checks, signed, ignored })
}

#[allow(clippy::too_many_arguments)]
fn verify_taproot(
    i: usize,
    n: usize,
    theirs: &bitcoin::psbt::Input,
    keys: &[bitcoin::PublicKey],
    prevouts: &[TxOut],
    cache: &mut SighashCache<&Transaction>,
    secp: &Secp256k1<bitcoin::secp256k1::VerifyOnly>,
    fin: &mut Psbt,
    checks: &mut Vec<Check>,
    signed: &mut Vec<Signed>,
    ignored: &mut Vec<String>,
) {
    let type_ok = |t: TapSighashType| matches!(t, TapSighashType::Default | TapSighashType::All);
    if let Some(sig) = theirs.tap_key_sig {
        let spk = &prevouts[i].script_pubkey;
        let ok = type_ok(sig.sighash_type)
            && XOnlyPublicKey::from_slice(&spk.as_bytes()[2..34]).is_ok_and(|q| {
                cache.taproot_key_spend_signature_hash(i, &Prevouts::All(prevouts), sig.sighash_type).is_ok_and(|h| {
                    secp.verify_schnorr(&sig.signature, &Message::from_digest(h.to_byte_array()), &q).is_ok()
                })
            });
        add(
            checks,
            "Schnorr key-path signature valid for the plan's sighash",
            ok,
            format!("input {i}: {}", sig.sighash_type),
        );
        if ok && fin.inputs[i].tap_key_sig.replace(sig).is_none() {
            signed.push(Signed { input: i, key: spk.as_bytes()[2..34].to_vec(), fingerprint: None });
        }
    }
    let xonly: Vec<XOnlyPublicKey> = keys.iter().map(|k| XOnlyPublicKey::from(k.inner)).collect();
    for (&(key, leaf), sig) in &theirs.tap_script_sigs {
        if !xonly.contains(&key) {
            ignored.push(format!("answer {n}, input {i}: a script-path signature by a key the tree does not use"));
            continue;
        }
        let ok = type_ok(sig.sighash_type)
            && cache
                .taproot_script_spend_signature_hash(i, &Prevouts::All(prevouts), leaf, sig.sighash_type)
                .is_ok_and(|h| {
                    secp.verify_schnorr(&sig.signature, &Message::from_digest(h.to_byte_array()), &key).is_ok()
                });
        add(
            checks,
            "Schnorr script-path signature valid for the plan's sighash",
            ok,
            format!("input {i}: {}", sig.sighash_type),
        );
        if ok && fin.inputs[i].tap_script_sigs.insert((key, leaf), *sig).is_none() {
            let fingerprint = fin.inputs[i].tap_key_origins.get(&key).map(|(_, (f, _))| f.to_string());
            signed.push(Signed { input: i, key: key.serialize().to_vec(), fingerprint });
        }
    }
}

/// C4: the finalized transaction is the plan's.
fn hold_to_plan(final_tx: &Transaction, expected: &Expected, prevouts: &[TxOut], checks: &mut Vec<Check>) {
    let plan = &expected.unsigned_tx;
    let mut bare = final_tx.clone();
    for txin in &mut bare.input {
        txin.script_sig = ScriptBuf::new();
        txin.witness = Witness::new();
    }
    add(
        checks,
        "the transaction is the plan's once its scriptSigs and witnesses are set aside",
        bare.compute_txid() == plan.compute_txid(),
        bare.compute_txid().to_string(),
    );
    // The txid the plan fixed before signing, when every input is segwit: a P2SH-wrapped input
    // counted with the push of its redeem script. A legacy input's scriptSig holds its signature.
    if expected.inputs.iter().all(|i| i.descriptor.desc_type().segwit_version().is_some()) {
        let mut shape = plan.clone();
        for (txin, i) in shape.input.iter_mut().zip(&expected.inputs) {
            txin.script_sig = i.descriptor.unsigned_script_sig();
        }
        add(
            checks,
            "txid equals the one the plan fixed before signing",
            final_tx.compute_txid() == shape.compute_txid(),
            final_tx.compute_txid().to_string(),
        );
    }
    add(
        checks,
        "version and lock time are the plan's",
        final_tx.version == plan.version && final_tx.lock_time == plan.lock_time,
        String::new(),
    );
    let inputs_ok = final_tx.input.len() == plan.input.len()
        && final_tx
            .input
            .iter()
            .zip(&plan.input)
            .all(|(f, p)| f.previous_output == p.previous_output && f.sequence == p.sequence);
    add(
        checks,
        "inputs are the plan's (outpoints and sequences)",
        inputs_ok,
        format!("{} inputs", final_tx.input.len()),
    );
    add(
        checks,
        "outputs are the plan's (scripts and amounts), no output added",
        final_tx.output == plan.output,
        format!("{} outputs", final_tx.output.len()),
    );
    let sum_in: Amount = prevouts.iter().map(|p| p.value).sum();
    let sum_out: Amount = final_tx.output.iter().map(|o| o.value).sum();
    let fee = sum_in.checked_sub(sum_out);
    add(
        checks,
        "fee equals the plan's and is under its cap",
        fee == Some(expected.fee) && expected.fee <= expected.max_fee,
        format!("{} sats", fee.map(|f| f.to_sat()).unwrap_or(0)),
    );
}
