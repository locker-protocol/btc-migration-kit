//! BIP 360 (P2MR) construction, version 0.12.1: a script tree, its Merkle root,
//! the output (`OP_2 <root>`), its bech32m address and one control block per leaf.
//!
//! The hashes are the BIP 341 ones (TapLeaf, TapBranch with the two children in
//! lexicographic order); the output commits to the root itself, with no internal
//! key and no tweak; a control block is one control byte (leaf version, low bit
//! set) followed by the Merkle path, `1 + 32m` bytes.

use bitcoin::address::{Address, KnownHrp};
use bitcoin::{ScriptBuf, WitnessProgram, WitnessVersion};
use bmk_core::hashes::{compact_size, tagged_hash};

/// Largest depth of a leaf (BIP 341 and BIP 360).
pub const MAX_DEPTH: usize = 128;
/// Leaf version of tapscript (BIP 342).
pub const TAPSCRIPT: u8 = 0xc0;

/// A script tree: a leaf, or a branch of two subtrees.
#[derive(Clone, Debug)]
pub enum Tree {
    /// A leaf script with its leaf version.
    Leaf {
        /// Leaf version (even).
        version: u8,
        /// Leaf script.
        script: Vec<u8>,
    },
    /// Two subtrees.
    Branch(Box<Tree>, Box<Tree>),
}

impl Tree {
    /// A tapscript leaf.
    pub fn leaf(script: Vec<u8>) -> Tree {
        Tree::Leaf { version: TAPSCRIPT, script }
    }

    /// A branch.
    pub fn branch(a: Tree, b: Tree) -> Tree {
        Tree::Branch(Box::new(a), Box::new(b))
    }
}

/// One leaf of a built tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Leaf {
    /// Leaf version.
    pub version: u8,
    /// Leaf script.
    pub script: Vec<u8>,
    /// `hash_TapLeaf(version || compact_size(len) || script)`.
    pub leaf_hash: [u8; 32],
    /// The sibling at each level, from the leaf up (deepest first).
    pub path: Vec<[u8; 32]>,
}

impl Leaf {
    /// The P2MR control block: `version | 1`, then the path.
    pub fn control_block(&self) -> Vec<u8> {
        let mut c = Vec::with_capacity(1 + 32 * self.path.len());
        c.push(self.version | 1);
        for h in &self.path {
            c.extend_from_slice(h);
        }
        c
    }
}

/// A P2MR output built from a script tree.
#[derive(Clone, Debug)]
pub struct P2mr {
    /// The Merkle root, which is the witness program.
    pub root: [u8; 32],
    /// The leaves, depth first, left before right.
    pub leaves: Vec<Leaf>,
}

/// Why a tree cannot be built.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BuildError {
    /// A leaf version with its low bit set.
    OddLeafVersion(u8),
    /// A leaf deeper than 128.
    TooDeep,
    /// A tree of one leaf (depth zero), refused for receiving: BIP 360 0.12 let anyone spend
    /// it, 0.13.0 runs its script again, and a wallet should not bet on a rule that moved once.
    DepthZero,
}

impl core::fmt::Display for BuildError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            BuildError::OddLeafVersion(v) => write!(f, "leaf version {v:#04x} has its low bit set"),
            BuildError::TooDeep => write!(f, "a leaf is deeper than {MAX_DEPTH}"),
            BuildError::DepthZero => {
                write!(f, "a tree of one leaf is refused for receiving: BIP 360 changed its rule once (0.12 let anyone spend it)")
            }
        }
    }
}

/// `hash_TapLeaf(v || compact_size(len(s)) || s)`.
pub fn tapleaf_hash(version: u8, script: &[u8]) -> [u8; 32] {
    let mut data = Vec::with_capacity(1 + 9 + script.len());
    data.push(version);
    data.extend_from_slice(&compact_size(script.len() as u64));
    data.extend_from_slice(script);
    tagged_hash(b"TapLeaf", &data)
}

/// `hash_TapBranch(min(a, b) || max(a, b))`.
pub fn tapbranch_hash(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let (l, r) = if a < b { (a, b) } else { (b, a) };
    let mut data = [0u8; 64];
    data[..32].copy_from_slice(l);
    data[32..].copy_from_slice(r);
    tagged_hash(b"TapBranch", &data)
}

/// The root a leaf and its control block give (BIP 360, Script Validation).
pub fn root_from_control(leaf_hash: [u8; 32], control: &[u8]) -> [u8; 32] {
    let mut k = leaf_hash;
    for e in control[1..].chunks_exact(32) {
        let mut sibling = [0u8; 32];
        sibling.copy_from_slice(e);
        k = tapbranch_hash(&k, &sibling);
    }
    k
}

impl P2mr {
    /// Builds the output of any tree, a single leaf included (the vectors have one).
    pub fn build(tree: &Tree) -> Result<P2mr, BuildError> {
        let mut leaves = Vec::new();
        let root = walk(tree, 0, &mut leaves)?;
        Ok(P2mr { root, leaves })
    }

    /// Builds an output to receive coins: a tree of one leaf is refused, whatever the version
    /// of BIP 360 (0.12 made it spendable by anyone, pull request 2388 reverted that in 0.13.0).
    pub fn build_for_receiving(tree: &Tree) -> Result<P2mr, BuildError> {
        let out = P2mr::build(tree)?;
        if out.leaves.len() == 1 {
            return Err(BuildError::DepthZero);
        }
        Ok(out)
    }

    /// `OP_2 OP_PUSHBYTES_32 <root>`.
    pub fn script_pubkey(&self) -> ScriptBuf {
        let mut s = vec![0x52, 0x20];
        s.extend_from_slice(&self.root);
        ScriptBuf::from_bytes(s)
    }

    /// The bech32m address of witness version 2 (`bc1z`, `tb1z`, `bcrt1z`).
    pub fn address(&self, hrp: KnownHrp) -> String {
        let program = WitnessProgram::new(WitnessVersion::V2, &self.root).expect("a 32-byte program is valid");
        Address::from_witness_program(program, hrp).to_string()
    }
}

fn walk(node: &Tree, depth: usize, out: &mut Vec<Leaf>) -> Result<[u8; 32], BuildError> {
    if depth > MAX_DEPTH {
        return Err(BuildError::TooDeep);
    }
    match node {
        Tree::Leaf { version, script } => {
            if version & 1 != 0 {
                return Err(BuildError::OddLeafVersion(*version));
            }
            let leaf_hash = tapleaf_hash(*version, script);
            out.push(Leaf { version: *version, script: script.clone(), leaf_hash, path: Vec::new() });
            Ok(leaf_hash)
        }
        Tree::Branch(a, b) => {
            let start = out.len();
            let ha = walk(a, depth + 1, out)?;
            let mid = out.len();
            let hb = walk(b, depth + 1, out)?;
            for leaf in &mut out[start..mid] {
                leaf.path.push(hb);
            }
            for leaf in &mut out[mid..] {
                leaf.path.push(ha);
            }
            Ok(tapbranch_hash(&ha, &hb))
        }
    }
}
