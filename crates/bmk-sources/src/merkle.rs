//! Merkle inclusion proofs (`blockchain.transaction.get_merkle` of the Electrum protocol): a
//! transaction id, its position in the block and the sibling hashes from the leaf upwards give the
//! block's Merkle root, which the block header commits to.

use bitcoin::hashes::{sha256d, Hash};
use bitcoin::{TxMerkleNode, Txid};

/// Longest branch accepted: a block of 2^32 transactions has a branch of 32 hashes.
pub const MAX_BRANCH: usize = 32;

/// The Merkle root that `txid` at `position` and `branch` lead to, or `None` if the branch is
/// longer than [`MAX_BRANCH`] or the position does not fit it.
pub fn root_from_branch(txid: &Txid, position: u64, branch: &[[u8; 32]]) -> Option<TxMerkleNode> {
    if branch.len() > MAX_BRANCH || (branch.len() < 64 && position >> branch.len() != 0) {
        return None;
    }
    let mut current = txid.to_byte_array();
    let mut pos = position;
    for sibling in branch {
        let mut data = [0u8; 64];
        if pos & 1 == 0 {
            data[..32].copy_from_slice(&current);
            data[32..].copy_from_slice(sibling);
        } else {
            data[..32].copy_from_slice(sibling);
            data[32..].copy_from_slice(&current);
        }
        current = sha256d::Hash::hash(&data).to_byte_array();
        pos >>= 1;
    }
    Some(TxMerkleNode::from_byte_array(current))
}

/// Whether `txid` is in the block whose header has `merkle_root`.
///
/// A proof alone cannot tell a transaction from an inner node of the tree when the "transaction"
/// is 64 bytes long (the concatenation of two child hashes): callers refuse transactions whose
/// serialization without witness is 64 bytes ([`is_64_byte_transaction`]).
pub fn proves_inclusion(txid: &Txid, position: u64, branch: &[[u8; 32]], merkle_root: &TxMerkleNode) -> bool {
    root_from_branch(txid, position, branch).is_some_and(|r| r == *merkle_root)
}

/// Whether `tx`, serialized without its witness, is 64 bytes: such a transaction could pose as an
/// inner node of a Merkle tree, so a Merkle proof cannot vouch for it.
pub fn is_64_byte_transaction(tx: &bitcoin::Transaction) -> bool {
    tx.base_size() == 64
}
