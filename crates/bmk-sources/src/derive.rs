//! The wallet's scripts, derived with the kit's own `Deriver` and the same gap
//! limit rule as the kit's scan, so that the facts a source writes cover
//! exactly the scripts the scan will look up. The source answers "used?" for a
//! batch of scripts at a time.

use bitcoin::ScriptBuf;
use bmk_core::hashes::{hash160, p2sh_p2wpkh_hash, p2sh_p2wsh_hash, sha256};
use bmk_core::keys::{six_encodings, XCoord};
use bmk_inputs::descriptors::{Deriver, ParsedDescriptor, SingleDescriptor, SingleForm};
use miniscript::descriptor::DescriptorType;

/// Highest unhardened derivation index.
const MAX_INDEX: u32 = 0x7fff_ffff;

pub struct WalletScript {
    pub script: ScriptBuf,
    /// x-coordinates of the keys the script uses.
    pub keys: Vec<XCoord>,
    /// The redeem or witness script of a script-hash output.
    pub inner: Option<ScriptBuf>,
}

fn derive_one(deriver: &Deriver, single: &SingleDescriptor, index: u32) -> Result<WalletScript, String> {
    let d = deriver.derive(single, index, "descriptor").map_err(|e| e.to_string())?;
    let inner = match &single.form {
        SingleForm::Miniscript(desc) => {
            let derived = desc.derived_descriptor(deriver.secp(), index).map_err(|e| e.to_string())?;
            match derived.desc_type() {
                DescriptorType::Sh
                | DescriptorType::Wsh
                | DescriptorType::ShWsh
                | DescriptorType::ShSortedMulti
                | DescriptorType::WshSortedMulti
                | DescriptorType::ShWshSortedMulti => derived.explicit_script().ok(),
                _ => None,
            }
        }
        _ => None,
    };
    Ok(WalletScript { script: d.script_pubkey, keys: d.keys, inner })
}

/// The source's answer to "which of these scripts are used?", one flag per script.
pub type UsedScripts<'a> = dyn FnMut(&[ScriptBuf]) -> Result<Vec<bool>, String> + 'a;

/// Derives every script of the descriptors. A ranged descriptor is derived
/// until `gap_limit` consecutive scripts after the last used one are unused.
pub fn derive_wallet(
    parsed: &[ParsedDescriptor],
    gap_limit: u32,
    used: &mut UsedScripts<'_>,
) -> Result<Vec<WalletScript>, String> {
    let deriver = Deriver::default();
    let mut out = Vec::new();
    for p in parsed {
        for single in &p.singles {
            if !single.ranged {
                let ws = derive_one(&deriver, single, 0)?;
                used(std::slice::from_ref(&ws.script))?;
                out.push(ws);
                continue;
            }
            let mut next: u64 = 0;
            let mut last_used: Option<u64> = None;
            loop {
                let end = last_used.map_or(u64::from(gap_limit), |u| u + 1 + u64::from(gap_limit));
                let end = end.min(u64::from(MAX_INDEX) + 1);
                if next >= end {
                    break;
                }
                let batch: Vec<WalletScript> =
                    (next..end).map(|i| derive_one(&deriver, single, i as u32)).collect::<Result<_, _>>()?;
                let scripts: Vec<ScriptBuf> = batch.iter().map(|w| w.script.clone()).collect();
                let flags = used(&scripts)?;
                for (k, (ws, f)) in batch.into_iter().zip(flags).enumerate() {
                    if f {
                        last_used = Some(next + k as u64);
                    }
                    out.push(ws);
                }
                next = end;
            }
        }
    }
    Ok(out)
}

fn p2pkh(h: &[u8; 20]) -> ScriptBuf {
    let mut s = vec![0x76, 0xa9, 0x14];
    s.extend_from_slice(h);
    s.extend_from_slice(&[0x88, 0xac]);
    ScriptBuf::from_bytes(s)
}

fn p2wpkh(h: &[u8; 20]) -> ScriptBuf {
    let mut s = vec![0x00, 0x14];
    s.extend_from_slice(h);
    ScriptBuf::from_bytes(s)
}

fn p2sh(h: &[u8; 20]) -> ScriptBuf {
    let mut s = vec![0xa9, 0x14];
    s.extend_from_slice(h);
    s.push(0x87);
    ScriptBuf::from_bytes(s)
}

fn p2wsh(h: &[u8; 32]) -> ScriptBuf {
    let mut s = vec![0x00, 0x20];
    s.extend_from_slice(h);
    ScriptBuf::from_bytes(s)
}

/// The scripts in which the key `x` would be published or committed to by
/// hash, other than through a revealed script: P2PK and P2PKH under each of the
/// six SEC encodings, P2WPKH and P2SH-P2WPKH under the two compressed ones,
/// and a P2TR output whose output key is `x` itself.
pub fn key_neighbours(x: &XCoord) -> Vec<ScriptBuf> {
    let mut out = Vec::new();
    if let Some(encodings) = six_encodings(x) {
        for (_, e) in encodings.iter() {
            let kh = hash160(e);
            out.push(p2pkh(&kh));
            let mut pk = vec![e.len() as u8];
            pk.extend_from_slice(e);
            pk.push(0xac);
            out.push(ScriptBuf::from_bytes(pk));
            if e.len() == 33 {
                out.push(p2wpkh(&kh));
                out.push(p2sh(&p2sh_p2wpkh_hash(&kh)));
            }
        }
    }
    let mut tr = vec![0x51, 0x20];
    tr.extend_from_slice(x);
    out.push(ScriptBuf::from_bytes(tr));
    out
}

/// The three outputs that commit to the script `s`: P2SH, P2WSH and P2SH-P2WSH.
pub fn script_neighbours(s: &ScriptBuf) -> Vec<ScriptBuf> {
    let bytes = s.as_bytes();
    vec![p2sh(&hash160(bytes)), p2wsh(&sha256(bytes)), p2sh(&p2sh_p2wsh_hash(bytes))]
}
