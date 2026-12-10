//! The chain facts the classifier needs, behind one trait.
//!
//! Every source of chain data (a JSON facts document today; a local Electrum
//! server, Bitcoin Core or an index of published keys in later versions)
//! implements [`ChainFacts`]. The classifier asks it questions only in terms of
//! the commitments a `scriptPubKey` carries, so a source never needs to know why
//! a question is asked.
//!
//! Facts describe the best chain up to one tip, given by its height and hash.
//! Unconfirmed transactions and stale blocks are never facts (BIP 362).

use bitcoin::hashes::Hash;
use bitcoin::{Amount, BlockHash, Network, OutPoint, Script, ScriptBuf, Txid};
use serde::{Deserialize, Serialize};

use crate::keys::{KeyEncoding, XCoord};

/// The block the facts were read at.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ChainTip {
    /// Height of the tip.
    pub height: u32,
    /// Hash of the tip.
    pub hash: BlockHash,
}

/// A confirmed transaction, by id and block height.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TxRef {
    /// Transaction id.
    pub txid: Txid,
    /// Height of the block that confirms it.
    pub height: u32,
}

/// Confirmed spends of outputs with one `scriptPubKey` (an aggregate count).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpendCount {
    /// Number of confirmed spends.
    pub count: u64,
    /// The first confirmed spend as the source names it, or else the earliest
    /// spend among the transactions it lists; `None` when it names none.
    pub first_spend: Option<TxRef>,
}

/// Whether the derived condition was checked against every confirmed
/// transaction up to the tip.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum History {
    /// Every confirmed transaction up to the tip was examined.
    Complete,
    /// Only part of the history was examined (for example an address-indexed source).
    Partial,
}

/// An unspent output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Utxo {
    /// The output.
    pub outpoint: OutPoint,
    /// Its value.
    pub value: Amount,
    /// Its `scriptPubKey`.
    pub script_pubkey: ScriptBuf,
    /// Height of the block that created it.
    pub height: u32,
}

/// A question about the derived condition of BIP 362: is there a published key
/// or a revealed script or leaf whose hash equals this commitment?
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Lookup {
    /// `HASH160(e)` for `e` one of the six encodings of a published key
    /// (P2PKH and P2WPKH key hashes).
    KeyHash([u8; 20]),
    /// `HASH160(0x0014 || HASH160(e))` (P2SH-P2WPKH).
    WrappedKeyHash([u8; 20]),
    /// `HASH160(S)` for a revealed script `S` (P2SH).
    ScriptHash([u8; 20]),
    /// `HASH160(0x0020 || SHA256(S))` for a revealed script `S` (P2SH-P2WSH).
    WrappedScriptHash([u8; 20]),
    /// `SHA256(S)` for a revealed script `S` (P2WSH).
    ScriptSha256([u8; 32]),
    /// The leaf hash of a revealed leaf, or a branch hash computed along its
    /// Merkle path (P2MR).
    TapNode([u8; 32]),
}

/// What made a commitment match.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Disclosure {
    /// A published public key, in the encoding whose hash matched.
    PublishedKey {
        /// x-coordinate of the key.
        x: XCoord,
        /// Encoding whose hash matched.
        encoding: KeyEncoding,
    },
    /// A revealed redeem script or witness script.
    RevealedScript {
        /// `SHA256` of the script, to identify it.
        script_sha256: [u8; 32],
    },
    /// A record of a chain-wide index of published keys and revealed scripts (the tables of
    /// `btc-exposure-index`), which says that the commitment was disclosed on chain at or below the
    /// index's height, without saying where.
    Indexed {
        /// The table that holds the record.
        table: IndexTable,
        /// The height the index was built at.
        index_height: u32,
    },
    /// A revealed leaf and Merkle path.
    RevealedLeaf {
        /// The leaf hash `k_0`.
        leaf_hash: [u8; 32],
        /// The leaf version.
        leaf_version: u8,
        /// How many path steps from the leaf the matching hash is (0 for the leaf hash).
        depth: u8,
    },
}

/// The tables of a chain-wide index of published keys (format of `btc-exposure-index`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum IndexTable {
    /// `pubkey_hash_index.bin`: key hashes and P2SH-P2WPKH hashes of published keys.
    PubkeyHash,
    /// `script_hash_index_20.bin`: P2SH programs of revealed scripts.
    ScriptHash20,
    /// `script_hash_index_32.bin`: P2WSH programs of revealed scripts.
    ScriptHash32,
}

impl IndexTable {
    /// The file name of the table.
    pub fn file_name(self) -> &'static str {
        match self {
            IndexTable::PubkeyHash => "pubkey_hash_index.bin",
            IndexTable::ScriptHash20 => "script_hash_index_20.bin",
            IndexTable::ScriptHash32 => "script_hash_index_32.bin",
        }
    }

    /// The table a file name names.
    pub fn from_file_name(name: &str) -> Option<IndexTable> {
        [IndexTable::PubkeyHash, IndexTable::ScriptHash20, IndexTable::ScriptHash32]
            .into_iter()
            .find(|t| t.file_name() == name)
    }

    /// Whether the table can hold the answer to `lookup` (the table of each kind of commitment).
    pub fn answers(self, lookup: &Lookup) -> bool {
        matches!(
            (self, lookup),
            (IndexTable::PubkeyHash, Lookup::KeyHash(_) | Lookup::WrappedKeyHash(_))
                | (IndexTable::ScriptHash20, Lookup::ScriptHash(_) | Lookup::WrappedScriptHash(_))
                | (IndexTable::ScriptHash32, Lookup::ScriptSha256(_))
        )
    }
}

/// A match for a [`Lookup`], with the transaction that published or revealed it
/// when the source knows it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Sighting {
    /// What matched.
    pub disclosure: Disclosure,
    /// Where it was published or revealed.
    pub at: Option<TxRef>,
}

impl Sighting {
    /// Ordering used to keep one sighting per commitment: the earliest known
    /// transaction first, then the transaction id, then the disclosure itself.
    /// The choice depends only on the facts, never on the order they were read.
    pub fn precedence(&self) -> (u32, [u8; 32], &Disclosure) {
        match &self.at {
            Some(at) => (at.height, at.txid.to_byte_array(), &self.disclosure),
            None => (u32::MAX, [0xff; 32], &self.disclosure),
        }
    }
}

/// Chain facts, up to one tip.
pub trait ChainFacts {
    /// The network the facts describe.
    fn network(&self) -> Network;

    /// The tip the facts were read at.
    fn tip(&self) -> ChainTip;

    /// Whether BIP 360 is active at the tip. It changes no level: it only sets
    /// the pre-activation flag of witness version 2, 32-byte outputs.
    fn bip360_active(&self) -> bool;

    /// Whether the derived condition was checked against every confirmed
    /// transaction up to the tip for this `scriptPubKey`. A source that
    /// answers `true` also answers [`ChainFacts::spend_count`] with every
    /// confirmed spend of a P2PKH, P2WPKH, P2SH or P2WSH `scriptPubKey`, so
    /// that a spend which published no key and revealed no script still
    /// counts (BIP 362, "Classification Under Partial History").
    fn history_complete(&self, script_pubkey: &Script) -> bool;

    /// The aggregate count of confirmed spends of outputs with this
    /// `scriptPubKey`, if the source has it.
    fn spend_count(&self, script_pubkey: &Script) -> Option<SpendCount>;

    /// A published key or revealed script or leaf that matches `query`.
    fn lookup(&self, query: &Lookup) -> Option<Sighting>;

    /// The unspent outputs with this `scriptPubKey` at the tip.
    fn unspent_outputs(&self, script_pubkey: &Script) -> Vec<Utxo>;

    /// Whether the facts show any history for this `scriptPubKey` (used for the
    /// gap limit of ranged descriptors).
    fn script_used(&self, script_pubkey: &Script) -> bool;
}
