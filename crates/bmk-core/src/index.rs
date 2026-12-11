//! An in-memory index of chain facts, built from published keys, revealed
//! scripts, revealed leaves and confirmed transactions.
//!
//! Every derived commitment of BIP 362 is computed once, when evidence is
//! added: the six encodings of each published key with their `HASH160` and
//! P2SH-P2WPKH wrapping, the `HASH160`, P2SH-P2WSH wrapping and `SHA256` of each
//! revealed script, and the leaf and branch hashes along each revealed path.

use std::collections::btree_map::Entry;
use std::collections::BTreeMap;

use bitcoin::{Network, Script, ScriptBuf, Transaction};

use crate::extract::{extract, keys_in_revealed_leaf, keys_in_revealed_script, ExtractError, Extracted};
use crate::facts::{ChainFacts, ChainTip, Disclosure, History, IndexTable, Lookup, Sighting, SpendCount, TxRef, Utxo};
use crate::hashes::{hash160, p2sh_p2wpkh_hash, p2sh_p2wsh_hash, sha256};
use crate::keys::{key_x, six_encodings, XCoord};
use crate::leaf::RevealedLeaf;

/// In-memory chain facts. Implements [`ChainFacts`].
#[derive(Clone, Debug)]
pub struct EvidenceIndex {
    network: Network,
    tip: ChainTip,
    history: History,
    bip360_active: bool,
    lookups: BTreeMap<Lookup, Sighting>,
    spend_counts: BTreeMap<ScriptBuf, SpendCount>,
    tx_counts: BTreeMap<ScriptBuf, u64>,
    utxos: BTreeMap<ScriptBuf, Vec<Utxo>>,
    ignored_keys: usize,
}

impl EvidenceIndex {
    /// An empty index for `network` at `tip`.
    pub fn new(network: Network, tip: ChainTip, history: History, bip360_active: bool) -> Self {
        EvidenceIndex {
            network,
            tip,
            history,
            bip360_active,
            lookups: BTreeMap::new(),
            spend_counts: BTreeMap::new(),
            tx_counts: BTreeMap::new(),
            utxos: BTreeMap::new(),
            ignored_keys: 0,
        }
    }

    fn insert(&mut self, query: Lookup, sighting: Sighting) {
        match self.lookups.entry(query) {
            Entry::Vacant(slot) => {
                slot.insert(sighting);
            }
            Entry::Occupied(mut slot) => {
                if sighting.precedence() < slot.get().precedence() {
                    slot.insert(sighting);
                }
            }
        }
    }

    /// Records a published key given by its x-coordinate. Returns `false` (and
    /// records nothing) if `x` is not the x-coordinate of a point on the curve.
    pub fn publish_x(&mut self, x: &XCoord, at: Option<TxRef>) -> bool {
        let Some(encodings) = six_encodings(x) else {
            return false;
        };
        for (encoding, bytes) in encodings {
            let key_hash = hash160(&bytes);
            let disclosure = Disclosure::PublishedKey { x: *x, encoding };
            self.insert(Lookup::KeyHash(key_hash), Sighting { disclosure: disclosure.clone(), at });
            self.insert(Lookup::WrappedKeyHash(p2sh_p2wpkh_hash(&key_hash)), Sighting { disclosure, at });
        }
        true
    }

    /// Records a published key in any encoding (SEC, or x-only when
    /// `allow_xonly` is set). An invalid key is ignored and counted.
    pub fn publish_key(&mut self, bytes: &[u8], allow_xonly: bool, at: Option<TxRef>) -> bool {
        match key_x(bytes, allow_xonly) {
            Some(x) => self.publish_x(&x, at),
            None => {
                self.ignored_keys += 1;
                false
            }
        }
    }

    /// Records a revealed redeem script or witness script, and the keys it publishes.
    pub fn reveal_script(&mut self, script: &[u8], at: Option<TxRef>) {
        let script_sha256 = sha256(script);
        let disclosure = Disclosure::RevealedScript { script_sha256 };
        self.insert(Lookup::ScriptHash(hash160(script)), Sighting { disclosure: disclosure.clone(), at });
        self.insert(
            Lookup::WrappedScriptHash(p2sh_p2wsh_hash(script)),
            Sighting { disclosure: disclosure.clone(), at },
        );
        self.insert(Lookup::ScriptSha256(script_sha256), Sighting { disclosure, at });
        for x in keys_in_revealed_script(script) {
            self.publish_x(&x, at);
        }
    }

    /// Records a revealed leaf (its leaf hash and every branch hash along its
    /// path), and the keys it publishes.
    pub fn reveal_leaf(&mut self, leaf: &RevealedLeaf, at: Option<TxRef>) {
        let nodes = leaf.node_hashes();
        let leaf_hash = nodes[0];
        for (depth, node) in nodes.into_iter().enumerate() {
            let disclosure = Disclosure::RevealedLeaf {
                leaf_hash,
                leaf_version: leaf.version(),
                depth: u8::try_from(depth).unwrap_or(u8::MAX),
            };
            self.insert(Lookup::TapNode(node), Sighting { disclosure, at });
        }
        for x in keys_in_revealed_leaf(leaf) {
            self.publish_x(&x, at);
        }
    }

    /// Records a record of a chain-wide index for `query`: the commitment was disclosed on chain at
    /// or below `index_height`, where, the index does not say. Returns `false` (and records nothing)
    /// if `table` cannot hold that kind of commitment.
    pub fn index_record(&mut self, query: Lookup, table: IndexTable, index_height: u32) -> bool {
        if !table.answers(&query) {
            return false;
        }
        self.insert(query, Sighting { disclosure: Disclosure::Indexed { table, index_height }, at: None });
        true
    }

    /// Records everything one transaction contributes.
    pub fn add_extracted(&mut self, extracted: &Extracted, at: Option<TxRef>) {
        for x in &extracted.direct_keys {
            self.publish_x(x, at);
        }
        for script in &extracted.revealed_scripts {
            self.reveal_script(script, at);
        }
        for leaf in &extracted.revealed_leaves {
            self.reveal_leaf(leaf, at);
        }
    }

    /// Extracts and records the evidence of one confirmed transaction.
    pub fn add_transaction(
        &mut self,
        tx: &Transaction,
        prevout_scripts: &[Option<&Script>],
        at: Option<TxRef>,
    ) -> Result<(), ExtractError> {
        let extracted = extract(tx, prevout_scripts)?;
        self.add_extracted(&extracted, at);
        Ok(())
    }

    /// Records the aggregate spend count of a `scriptPubKey`.
    pub fn set_spend_count(&mut self, script_pubkey: ScriptBuf, count: SpendCount) {
        self.spend_counts.insert(script_pubkey, count);
    }

    /// Records the number of confirmed transactions involving a `scriptPubKey`.
    pub fn set_tx_count(&mut self, script_pubkey: ScriptBuf, count: u64) {
        self.tx_counts.insert(script_pubkey, count);
    }

    /// Records an unspent output.
    pub fn add_utxo(&mut self, utxo: Utxo) {
        self.utxos.entry(utxo.script_pubkey.clone()).or_default().push(utxo);
    }

    /// Number of published key entries ignored because they are not valid points.
    pub fn ignored_keys(&self) -> usize {
        self.ignored_keys
    }

    /// Number of distinct commitments the index can answer.
    pub fn lookup_count(&self) -> usize {
        self.lookups.len()
    }

    /// Every unspent output in the index, ordered by `scriptPubKey`.
    pub fn all_utxos(&self) -> impl Iterator<Item = &Utxo> {
        self.utxos.values().flatten()
    }

    /// The history coverage.
    pub fn history(&self) -> History {
        self.history
    }

    /// Every derived commitment recorded, in order: the hashes a chain-wide table of published
    /// keys and revealed scripts would hold for this evidence, before its funded filter.
    pub fn lookups(&self) -> impl Iterator<Item = &Lookup> {
        self.lookups.keys()
    }

    /// Every derived commitment recorded with the sighting kept for it: the disclosure of
    /// highest precedence and the transaction where it was seen, if known.
    pub fn sightings(&self) -> impl Iterator<Item = (&Lookup, &Sighting)> {
        self.lookups.iter()
    }
}

impl ChainFacts for EvidenceIndex {
    fn network(&self) -> Network {
        self.network
    }

    fn tip(&self) -> ChainTip {
        self.tip
    }

    fn bip360_active(&self) -> bool {
        self.bip360_active
    }

    fn history_complete(&self, _script_pubkey: &Script) -> bool {
        self.history == History::Complete
    }

    fn spend_count(&self, script_pubkey: &Script) -> Option<SpendCount> {
        self.spend_counts.get(script_pubkey).copied()
    }

    fn lookup(&self, query: &Lookup) -> Option<Sighting> {
        self.lookups.get(query).cloned()
    }

    fn unspent_outputs(&self, script_pubkey: &Script) -> Vec<Utxo> {
        self.utxos.get(script_pubkey).cloned().unwrap_or_default()
    }

    fn script_used(&self, script_pubkey: &Script) -> bool {
        self.utxos.contains_key(script_pubkey)
            || self.tx_counts.get(script_pubkey).is_some_and(|n| *n > 0)
            || self.spend_counts.get(script_pubkey).is_some_and(|c| c.count > 0)
    }
}
