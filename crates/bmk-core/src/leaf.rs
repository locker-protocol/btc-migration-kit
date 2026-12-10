//! Revealed leaves and the Merkle hashes they let anyone recompute.
//!
//! BIP 362 ("Terminology", "Revealed"): a script-path spend of a P2TR or P2MR
//! output reveals the leaf script, its leaf version (first byte of the control
//! block with its lowest bit cleared) and its Merkle path (the `m` 32-byte
//! hashes at the end of the control block, `0 <= m <= 128`).
//!
//! A P2MR output meets the derived condition when its Merkle root equals the
//! leaf hash of a revealed leaf or any branch hash computed along that leaf's
//! path (BIP 362, "EXPOSED_AT_REST", derived condition). Sibling hashes of the
//! path are not themselves computed from the leaf and do not match.

use crate::hashes::{compact_size, tagged_hash};

/// Largest Merkle path length allowed by BIP 341 and BIP 360.
pub const MAX_PATH_LEN: usize = 128;

/// A leaf revealed by a confirmed script-path spend.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RevealedLeaf {
    version: u8,
    script: Vec<u8>,
    path: Vec<[u8; 32]>,
}

/// Why a leaf cannot be built.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LeafError {
    /// The leaf version has its lowest bit set.
    OddLeafVersion(u8),
    /// The Merkle path has more than 128 hashes.
    PathTooLong(usize),
}

impl core::fmt::Display for LeafError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            LeafError::OddLeafVersion(v) => write!(f, "leaf version {v:#04x} has its lowest bit set"),
            LeafError::PathTooLong(n) => write!(f, "Merkle path of {n} hashes exceeds {MAX_PATH_LEN}"),
        }
    }
}

impl std::error::Error for LeafError {}

impl RevealedLeaf {
    /// Builds a revealed leaf. The version must be even and the path at most 128 hashes.
    pub fn new(version: u8, script: Vec<u8>, path: Vec<[u8; 32]>) -> Result<Self, LeafError> {
        if version & 1 != 0 {
            return Err(LeafError::OddLeafVersion(version));
        }
        if path.len() > MAX_PATH_LEN {
            return Err(LeafError::PathTooLong(path.len()));
        }
        Ok(RevealedLeaf { version, script, path })
    }

    /// The leaf version.
    pub fn version(&self) -> u8 {
        self.version
    }

    /// The leaf script.
    pub fn script(&self) -> &[u8] {
        &self.script
    }

    /// The Merkle path, from the leaf towards the root.
    pub fn path(&self) -> &[[u8; 32]] {
        &self.path
    }

    /// The tapleaf hash `k_0 = hash_TapLeaf(v || compact_size(len(s)) || s)`.
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut data = Vec::with_capacity(1 + 9 + self.script.len());
        data.push(self.version);
        data.extend_from_slice(&compact_size(self.script.len() as u64));
        data.extend_from_slice(&self.script);
        tagged_hash(b"TapLeaf", &data)
    }

    /// `k_0` to `k_m`: the leaf hash, then each branch hash computed along the
    /// path, in lexicographic order of the two children (BIP 341, BIP 360).
    /// Sibling hashes are deliberately not included.
    pub fn node_hashes(&self) -> Vec<[u8; 32]> {
        let mut out = Vec::with_capacity(self.path.len() + 1);
        let mut current = self.leaf_hash();
        out.push(current);
        for sibling in &self.path {
            let mut data = [0u8; 64];
            if current < *sibling {
                data[..32].copy_from_slice(&current);
                data[32..].copy_from_slice(sibling);
            } else {
                data[..32].copy_from_slice(sibling);
                data[32..].copy_from_slice(&current);
            }
            current = tagged_hash(b"TapBranch", &data);
            out.push(current);
        }
        out
    }
}
