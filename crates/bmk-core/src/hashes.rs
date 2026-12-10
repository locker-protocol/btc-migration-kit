//! The hash functions the derived condition of BIP 362 compares against.

use bitcoin::hashes::{hash160, sha256, Hash, HashEngine};

/// `HASH160(data)`: RIPEMD-160 of SHA-256, as committed to by P2PKH, P2WPKH and P2SH.
pub fn hash160(data: &[u8]) -> [u8; 20] {
    hash160::Hash::hash(data).to_byte_array()
}

/// `SHA256(data)`, as committed to by P2WSH.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    sha256::Hash::hash(data).to_byte_array()
}

/// BIP 340 tagged hash: `SHA256(SHA256(tag) || SHA256(tag) || data)`.
pub fn tagged_hash(tag: &[u8], data: &[u8]) -> [u8; 32] {
    let tag_hash = sha256::Hash::hash(tag).to_byte_array();
    let mut engine = sha256::Hash::engine();
    engine.input(&tag_hash);
    engine.input(&tag_hash);
    engine.input(data);
    sha256::Hash::from_engine(engine).to_byte_array()
}

/// Script hash of the P2SH-P2WPKH redeem script `0x0014 || key_hash`.
pub fn p2sh_p2wpkh_hash(key_hash: &[u8; 20]) -> [u8; 20] {
    let mut redeem = [0u8; 22];
    redeem[0] = 0x00;
    redeem[1] = 0x14;
    redeem[2..].copy_from_slice(key_hash);
    hash160(&redeem)
}

/// Script hash of the P2SH-P2WSH redeem script `0x0020 || SHA256(script)`.
pub fn p2sh_p2wsh_hash(script: &[u8]) -> [u8; 20] {
    let mut redeem = [0u8; 34];
    redeem[0] = 0x00;
    redeem[1] = 0x20;
    redeem[2..].copy_from_slice(&sha256(script));
    hash160(&redeem)
}

/// Bitcoin CompactSize encoding of `n`.
pub fn compact_size(n: u64) -> Vec<u8> {
    if n < 0xfd {
        vec![n as u8]
    } else if n <= 0xffff {
        let mut out = vec![0xfd];
        out.extend_from_slice(&(n as u16).to_le_bytes());
        out
    } else if n <= 0xffff_ffff {
        let mut out = vec![0xfe];
        out.extend_from_slice(&(n as u32).to_le_bytes());
        out
    } else {
        let mut out = vec![0xff];
        out.extend_from_slice(&n.to_le_bytes());
        out
    }
}
