//! The offline chain facts source: a JSON document, format `chain-facts/1`.
//!
//! The document is described in `docs/FACTS-FORMAT.md`. This module parses it
//! from a string the caller has already read; it performs no I/O. Parsing is
//! strict, so that a malformed or self-contradicting document never yields a
//! level: unknown or repeated members, heights above the tip, values above 21
//! million bitcoin, malformed transactions, transaction ids that do not match
//! their transaction, missing prevout scripts, entries listed twice, and
//! listed transactions that contradict the unspent outputs, each other or the
//! per-script counts are all refused, with the location of the problem.
//!
//! Error messages name a location (`scripts[0].spend_count`, or a line and
//! column) and say what is wrong in fixed words. They never repeat a value of
//! the document, nor a member name that is not a plain identifier.
//!
//! The confirmed spends that the listed transactions make are counted: every
//! non-coinbase input spends an output with the `scriptPubKey` its prevout
//! script gives (BIP 362, "Classification Under Partial History": a spend
//! confirmed under earlier rules may publish no key and reveal no script, yet
//! a positive count establishes `EXPOSED_AT_REST` for P2PKH, P2WPKH, P2SH and
//! P2WSH).

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use bitcoin::consensus::encode::deserialize;
use bitcoin::hashes::Hash;
use bitcoin::hex::FromHex;
use bitcoin::{Amount, BlockHash, Network, OutPoint, ScriptBuf, Transaction, TxOut, Txid};
use serde::Deserialize;
use serde_json::Value;

use crate::facts::{ChainTip, History, IndexTable, Lookup, SpendCount, TxRef, Utxo};
use crate::index::EvidenceIndex;
use crate::leaf::{RevealedLeaf, MAX_PATH_LEN};

/// The value of the `format` field this version reads.
pub const FACTS_FORMAT: &str = "chain-facts/1";

/// Longest `source` description accepted, in bytes.
pub const MAX_SOURCE_LEN: usize = 4096;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FactsDoc {
    format: String,
    network: String,
    tip: TipDoc,
    history: History,
    bip360_active: bool,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    utxos: Vec<UtxoDoc>,
    #[serde(default)]
    scripts: Vec<ScriptDoc>,
    #[serde(default)]
    published_keys: Vec<KeyDoc>,
    #[serde(default)]
    revealed_scripts: Vec<RevealedScriptDoc>,
    #[serde(default)]
    revealed_leaves: Vec<LeafDoc>,
    #[serde(default)]
    transactions: Vec<TxDoc>,
    #[serde(default)]
    indexed_commitments: Vec<IndexedDoc>,
    #[serde(default)]
    provenance: Option<ProvenanceDoc>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IndexedDoc {
    lookup: String,
    hash: String,
    table: String,
    index_height: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProvenanceDoc {
    mode: String,
    server_kind: String,
    server: String,
    #[serde(default)]
    software: Option<String>,
    remote: bool,
    scripts_asked: u64,
    neighbour_scripts_asked: u64,
    merkle_proofs_checked: u64,
    unconfirmed_ignored: u64,
}

/// Where a facts document says its facts come from (the `provenance` member, written by the
/// sources of `bmk-facts`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Provenance {
    /// `light`, `full` or `tables`.
    pub mode: String,
    /// The kind of server asked.
    pub server_kind: String,
    /// Its address, or the tables' directory.
    pub server: String,
    /// What it says it runs.
    pub software: Option<String>,
    /// Whether it is on another machine than the one the facts were written on.
    pub remote: bool,
    /// Scripts it was asked about.
    pub scripts_asked: u64,
    /// Of those, neighbour scripts.
    pub neighbour_scripts_asked: u64,
    /// Listed transactions checked against their block header by a Merkle proof.
    pub merkle_proofs_checked: u64,
    /// History entries left out because they were not confirmed at the tip.
    pub unconfirmed_ignored: u64,
}

/// Longest text accepted in a `provenance` member, in bytes.
pub const MAX_PROVENANCE_TEXT: usize = 256;

/// The provenance modes this version reads.
pub const PROVENANCE_MODES: [&str; 4] = ["light", "full", "utxo-set", "tables"];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TipDoc {
    height: u32,
    hash: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UtxoDoc {
    outpoint: String,
    script_pubkey: String,
    value_sats: u64,
    height: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScriptDoc {
    script_pubkey: String,
    #[serde(default)]
    tx_count: Option<u64>,
    #[serde(default)]
    spend_count: Option<u64>,
    #[serde(default)]
    first_spend: Option<TxRefDoc>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TxRefDoc {
    txid: String,
    height: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyDoc {
    key: String,
    #[serde(default)]
    txid: Option<String>,
    #[serde(default)]
    height: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevealedScriptDoc {
    script: String,
    #[serde(default)]
    txid: Option<String>,
    #[serde(default)]
    height: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LeafDoc {
    leaf_version: u8,
    script: String,
    path: Vec<String>,
    #[serde(default)]
    txid: Option<String>,
    #[serde(default)]
    height: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TxDoc {
    txid: String,
    height: u32,
    hex: String,
    prevout_scripts: Vec<Option<String>>,
}

/// A facts document that cannot be used. `at` locates the offending member
/// (for example `transactions[2].txid`), or gives a line and column when the
/// problem has no member to name.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct FactsError {
    /// Where the problem is.
    pub at: String,
    /// What is wrong.
    pub message: String,
}

impl core::fmt::Display for FactsError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if self.at.is_empty() {
            f.write_str(&self.message)
        } else {
            write!(f, "{}: {}", self.at, self.message)
        }
    }
}

impl std::error::Error for FactsError {}

fn err(at: impl Into<String>, message: impl Into<String>) -> FactsError {
    FactsError { at: at.into(), message: message.into() }
}

/// The shape the strict parser expects, used only to locate the problem once
/// the strict parse has failed. It mirrors the `serde` structures above.
#[derive(Clone, Copy)]
enum Shape {
    Text,
    /// A non-negative integer up to the given bound.
    Integer(u64),
    Flag,
    OneOf(&'static [&'static str]),
    OrNull(&'static Shape),
    List(&'static Shape),
    /// Members: name, whether required, shape.
    Object(&'static [(&'static str, bool, Shape)]),
}

const TEXT: Shape = Shape::Text;
const HEIGHT: Shape = Shape::Integer(u32::MAX as u64);
const COUNT: Shape = Shape::Integer(u64::MAX);
const BYTE: Shape = Shape::Integer(u8::MAX as u64);
const OPT_TEXT: Shape = Shape::OrNull(&TEXT);
const OPT_HEIGHT: Shape = Shape::OrNull(&HEIGHT);
const OPT_COUNT: Shape = Shape::OrNull(&COUNT);
const TIP: Shape = Shape::Object(&[("height", true, HEIGHT), ("hash", true, TEXT)]);
const TXREF: Shape = Shape::Object(&[("txid", true, TEXT), ("height", true, HEIGHT)]);
const OPT_TXREF: Shape = Shape::OrNull(&TXREF);
const UTXO: Shape = Shape::Object(&[
    ("outpoint", true, TEXT),
    ("script_pubkey", true, TEXT),
    ("value_sats", true, COUNT),
    ("height", true, HEIGHT),
]);
const SCRIPT: Shape = Shape::Object(&[
    ("script_pubkey", true, TEXT),
    ("tx_count", false, OPT_COUNT),
    ("spend_count", false, OPT_COUNT),
    ("first_spend", false, OPT_TXREF),
]);
const KEY: Shape = Shape::Object(&[("key", true, TEXT), ("txid", false, OPT_TEXT), ("height", false, OPT_HEIGHT)]);
const REVEALED_SCRIPT: Shape =
    Shape::Object(&[("script", true, TEXT), ("txid", false, OPT_TEXT), ("height", false, OPT_HEIGHT)]);
const HASHES: Shape = Shape::List(&TEXT);
const LEAF: Shape = Shape::Object(&[
    ("leaf_version", true, BYTE),
    ("script", true, TEXT),
    ("path", true, HASHES),
    ("txid", false, OPT_TEXT),
    ("height", false, OPT_HEIGHT),
]);
const PREVOUTS: Shape = Shape::List(&OPT_TEXT);
const TX: Shape = Shape::Object(&[
    ("txid", true, TEXT),
    ("height", true, HEIGHT),
    ("hex", true, TEXT),
    ("prevout_scripts", true, PREVOUTS),
]);
const INDEXED: Shape = Shape::Object(&[
    (
        "lookup",
        true,
        Shape::OneOf(&["key_hash", "wrapped_key_hash", "script_hash", "wrapped_script_hash", "script_sha256"]),
    ),
    ("hash", true, TEXT),
    ("table", true, Shape::OneOf(&["pubkey_hash_index.bin", "script_hash_index_20.bin", "script_hash_index_32.bin"])),
    ("index_height", true, HEIGHT),
]);
const PROVENANCE: Shape = Shape::Object(&[
    ("mode", true, Shape::OneOf(&PROVENANCE_MODES)),
    ("server_kind", true, TEXT),
    ("server", true, TEXT),
    ("software", false, OPT_TEXT),
    ("remote", true, Shape::Flag),
    ("scripts_asked", true, COUNT),
    ("neighbour_scripts_asked", true, COUNT),
    ("merkle_proofs_checked", true, COUNT),
    ("unconfirmed_ignored", true, COUNT),
]);
const INDEXED_LIST: Shape = Shape::List(&INDEXED);
const OPT_PROVENANCE: Shape = Shape::OrNull(&PROVENANCE);
const UTXOS: Shape = Shape::List(&UTXO);
const SCRIPTS: Shape = Shape::List(&SCRIPT);
const KEYS: Shape = Shape::List(&KEY);
const REVEALED_SCRIPTS: Shape = Shape::List(&REVEALED_SCRIPT);
const LEAVES: Shape = Shape::List(&LEAF);
const TXS: Shape = Shape::List(&TX);
const DOCUMENT: Shape = Shape::Object(&[
    ("format", true, TEXT),
    ("network", true, TEXT),
    ("tip", true, TIP),
    ("history", true, Shape::OneOf(&["complete", "partial"])),
    ("bip360_active", true, Shape::Flag),
    ("source", false, OPT_TEXT),
    ("utxos", false, UTXOS),
    ("scripts", false, SCRIPTS),
    ("published_keys", false, KEYS),
    ("revealed_scripts", false, REVEALED_SCRIPTS),
    ("revealed_leaves", false, LEAVES),
    ("transactions", false, TXS),
    ("indexed_commitments", false, INDEXED_LIST),
    ("provenance", false, OPT_PROVENANCE),
]);

fn member_path(at: &str, name: &str) -> String {
    if at.is_empty() {
        name.to_string()
    } else {
        format!("{at}.{name}")
    }
}

/// An unknown member is named only when its name is a short plain identifier,
/// like a misspelt member; any other name is not repeated.
fn unknown_member(at: &str, name: &str) -> FactsError {
    let plain = !name.is_empty() && name.len() <= 32 && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if plain {
        err(member_path(at, name), "unknown member")
    } else {
        err(at, "a member has a name that is not one of this object's members (the name is not repeated here)")
    }
}

/// The first place where `value` departs from `shape`, in a fixed order.
fn locate(value: &Value, shape: &Shape, at: &str) -> Option<FactsError> {
    match *shape {
        Shape::Text => (!value.is_string()).then(|| err(at, "expected a string")),
        Shape::Integer(max) => match value.as_u64() {
            Some(n) if n <= max => None,
            _ if max == u64::MAX => Some(err(at, "expected a non-negative integer")),
            _ => Some(err(at, format!("expected an integer from 0 to {max}"))),
        },
        Shape::Flag => (!value.is_boolean()).then(|| err(at, "expected true or false")),
        Shape::OneOf(options) => match value.as_str() {
            Some(s) if options.contains(&s) => None,
            _ => Some(err(at, format!("expected one of: {}", options.join(", ")))),
        },
        Shape::OrNull(inner) => {
            if value.is_null() {
                None
            } else {
                locate(value, inner, at)
            }
        }
        Shape::List(inner) => match value.as_array() {
            None => Some(err(at, "expected an array")),
            Some(items) => items.iter().enumerate().find_map(|(i, item)| locate(item, inner, &format!("{at}[{i}]"))),
        },
        Shape::Object(members) => {
            let Some(map) = value.as_object() else {
                return Some(if at.is_empty() {
                    err(at, "the document must be a JSON object")
                } else {
                    err(at, "expected an object")
                });
            };
            for (name, item) in map {
                match members.iter().find(|(n, _, _)| n == name) {
                    Some((_, _, member)) => {
                        if let Some(problem) = locate(item, member, &member_path(at, name)) {
                            return Some(problem);
                        }
                    }
                    None => return Some(unknown_member(at, name)),
                }
            }
            members
                .iter()
                .find(|(name, required, _)| *required && !map.contains_key(*name))
                .map(|(name, _, _)| err(member_path(at, name), "missing"))
        }
    }
}

/// Turns a failed strict parse into a located error that repeats nothing of
/// the document.
fn explain(text: &str, error: &serde_json::Error) -> FactsError {
    let position = format!("line {}, column {}", error.line(), error.column());
    let value: Value = match serde_json::from_str(text) {
        Ok(value) => value,
        Err(_) => return err(position, "not valid JSON, or nested too deeply"),
    };
    if let Some(problem) = locate(&value, &DOCUMENT, "") {
        return problem;
    }
    if error.to_string().starts_with("duplicate field") {
        return err(position, "a member appears twice in the same object");
    }
    err(position, "not a valid facts document")
}

/// Counts of what a facts document contains.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct FactsCounts {
    /// Unspent outputs listed.
    pub utxos: usize,
    /// Script entries listed.
    pub scripts: usize,
    /// Published key entries listed.
    pub published_keys: usize,
    /// Published key entries ignored because they are not valid points.
    pub ignored_keys: usize,
    /// Revealed script entries listed.
    pub revealed_scripts: usize,
    /// Revealed leaf entries listed.
    pub revealed_leaves: usize,
    /// Raw transactions listed.
    pub transactions: usize,
    /// Records of a chain-wide index listed.
    pub indexed_commitments: usize,
}

/// What a facts document says about itself.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct FactsMeta {
    /// The `format` field.
    pub format: String,
    /// The network.
    pub network: Network,
    /// The tip the facts were read at.
    pub tip: ChainTip,
    /// History coverage.
    pub history: History,
    /// Whether BIP 360 is active at the tip.
    pub bip360_active: bool,
    /// Free text describing how the facts were produced.
    pub source: Option<String>,
    /// Entry counts.
    pub counts: FactsCounts,
    /// Where the facts come from, when the document says.
    pub provenance: Option<Provenance>,
}

/// A parsed facts document.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct ParsedFacts {
    /// The facts, ready for the classifier.
    pub index: EvidenceIndex,
    /// What the document says about itself.
    pub meta: FactsMeta,
}

fn hex_bytes(at: &str, s: &str) -> Result<Vec<u8>, FactsError> {
    Vec::<u8>::from_hex(s).map_err(|_| err(at, "not an even-length hexadecimal string"))
}

fn hex32(at: &str, s: &str) -> Result<[u8; 32], FactsError> {
    let bytes = hex_bytes(at, s)?;
    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| err(at, "must be 32 bytes"))
}

fn txid(at: &str, s: &str) -> Result<Txid, FactsError> {
    if s.len() != 64 {
        return Err(err(at, "a transaction id is 64 hexadecimal characters"));
    }
    Txid::from_str(s).map_err(|_| err(at, "not a transaction id"))
}

fn check_height(at: &str, height: u32, tip: &ChainTip) -> Result<(), FactsError> {
    if height > tip.height {
        return Err(err(at, format!("height {height} is above the tip height {}", tip.height)));
    }
    Ok(())
}

fn optional_ref(
    at: &str,
    txid_field: &Option<String>,
    height: Option<u32>,
    tip: &ChainTip,
) -> Result<Option<TxRef>, FactsError> {
    match (txid_field, height) {
        (None, None) => Ok(None),
        (Some(t), Some(h)) => {
            check_height(&format!("{at}.height"), h, tip)?;
            Ok(Some(TxRef { txid: txid(&format!("{at}.txid"), t)?, height: h }))
        }
        _ => Err(err(at, "txid and height must be given together")),
    }
}

/// Parses the network names this tool accepts.
pub fn parse_network(s: &str) -> Option<Network> {
    match s {
        "bitcoin" => Some(Network::Bitcoin),
        "testnet" => Some(Network::Testnet),
        "testnet4" => Some(Network::Testnet4),
        "signet" => Some(Network::Signet),
        "regtest" => Some(Network::Regtest),
        _ => None,
    }
}

/// The name of a network as this tool writes it.
pub fn network_name(network: Network) -> &'static str {
    match network {
        Network::Bitcoin => "bitcoin",
        Network::Testnet => "testnet",
        Network::Testnet4 => "testnet4",
        Network::Signet => "signet",
        Network::Regtest => "regtest",
    }
}

/// One `scripts[]` entry, kept until the listed transactions are counted.
struct Declared {
    entry: usize,
    script_pubkey: ScriptBuf,
    tx_count: Option<u64>,
    spend_count: Option<u64>,
    first_spend: Option<TxRef>,
}

/// One `transactions[]` entry, decoded.
struct Listed {
    at: String,
    tx: Transaction,
    txref: TxRef,
    prevouts: Vec<Option<ScriptBuf>>,
}

/// What the listed transactions show about one `scriptPubKey`.
#[derive(Default)]
struct Listing {
    /// Inputs that spend an output with this script.
    spends: u64,
    /// The earliest of those spends, by height then transaction id.
    earliest_spend: Option<TxRef>,
    /// Listed transactions that fund or spend this script.
    txids: BTreeSet<Txid>,
}

fn earlier(a: &TxRef, b: &TxRef) -> bool {
    (a.height, a.txid.to_byte_array()) < (b.height, b.txid.to_byte_array())
}

/// Parses a facts document.
pub fn parse_facts(text: &str) -> Result<ParsedFacts, FactsError> {
    let doc: FactsDoc = serde_json::from_str(text).map_err(|e| explain(text, &e))?;
    if doc.format != FACTS_FORMAT {
        return Err(err("format", format!("expected \"{FACTS_FORMAT}\"")));
    }
    let network = parse_network(&doc.network)
        .ok_or_else(|| err("network", "expected bitcoin, testnet, testnet4, signet or regtest"))?;
    if doc.tip.hash.len() != 64 {
        return Err(err("tip.hash", "a block hash is 64 hexadecimal characters"));
    }
    let tip = ChainTip {
        height: doc.tip.height,
        hash: BlockHash::from_str(&doc.tip.hash).map_err(|_| err("tip.hash", "not a block hash"))?,
    };
    if let Some(source) = &doc.source {
        if source.len() > MAX_SOURCE_LEN {
            return Err(err("source", format!("longer than {MAX_SOURCE_LEN} bytes")));
        }
    }
    let mut index = EvidenceIndex::new(network, tip, doc.history, doc.bip360_active);
    let mut counts = FactsCounts::default();

    let mut utxos = Vec::with_capacity(doc.utxos.len());
    let mut utxo_entry: BTreeMap<OutPoint, usize> = BTreeMap::new();
    let mut total = Amount::ZERO;
    for (i, u) in doc.utxos.iter().enumerate() {
        let at = format!("utxos[{i}]");
        let outpoint = OutPoint::from_str(&u.outpoint)
            .map_err(|_| err(format!("{at}.outpoint"), "expected <txid>:<output index>"))?;
        if utxo_entry.insert(outpoint, i).is_some() {
            return Err(err(format!("{at}.outpoint"), "listed twice"));
        }
        let value = Amount::from_sat(u.value_sats);
        if value > Amount::MAX_MONEY {
            return Err(err(format!("{at}.value_sats"), "above 21,000,000 BTC"));
        }
        total = total
            .checked_add(value)
            .filter(|t| *t <= Amount::MAX_MONEY)
            .ok_or_else(|| err(format!("{at}.value_sats"), "the unspent outputs add up to more than 21,000,000 BTC"))?;
        check_height(&format!("{at}.height"), u.height, &tip)?;
        let script_pubkey = ScriptBuf::from_bytes(hex_bytes(&format!("{at}.script_pubkey"), &u.script_pubkey)?);
        utxos.push(Utxo { outpoint, value, script_pubkey, height: u.height });
        counts.utxos += 1;
    }

    let mut declared = Vec::with_capacity(doc.scripts.len());
    let mut seen_scripts = BTreeSet::new();
    for (i, s) in doc.scripts.iter().enumerate() {
        let at = format!("scripts[{i}]");
        let script_pubkey = ScriptBuf::from_bytes(hex_bytes(&format!("{at}.script_pubkey"), &s.script_pubkey)?);
        if !seen_scripts.insert(script_pubkey.clone()) {
            return Err(err(format!("{at}.script_pubkey"), "listed twice"));
        }
        let first_spend = match (s.spend_count, &s.first_spend) {
            (None, Some(_)) => return Err(err(format!("{at}.first_spend"), "given without spend_count")),
            (Some(0), Some(_)) => return Err(err(format!("{at}.first_spend"), "given with a spend_count of 0")),
            (_, Some(r)) => {
                check_height(&format!("{at}.first_spend.height"), r.height, &tip)?;
                Some(TxRef { txid: txid(&format!("{at}.first_spend.txid"), &r.txid)?, height: r.height })
            }
            (_, None) => None,
        };
        declared.push(Declared {
            entry: i,
            script_pubkey,
            tx_count: s.tx_count,
            spend_count: s.spend_count,
            first_spend,
        });
        counts.scripts += 1;
    }

    let mut seen_keys = BTreeSet::new();
    for (i, k) in doc.published_keys.iter().enumerate() {
        let at = format!("published_keys[{i}]");
        let bytes = hex_bytes(&format!("{at}.key"), &k.key)?;
        if !matches!(bytes.len(), 32 | 33 | 65) {
            return Err(err(format!("{at}.key"), "a public key is 32, 33 or 65 bytes"));
        }
        let at_ref = optional_ref(&at, &k.txid, k.height, &tip)?;
        if !seen_keys.insert((bytes.clone(), at_ref)) {
            return Err(err(&at, "repeats an earlier entry: same key, txid and height"));
        }
        if !index.publish_key(&bytes, true, at_ref) {
            counts.ignored_keys += 1;
        }
        counts.published_keys += 1;
    }

    let mut seen_revealed = BTreeSet::new();
    for (i, s) in doc.revealed_scripts.iter().enumerate() {
        let at = format!("revealed_scripts[{i}]");
        let script = hex_bytes(&format!("{at}.script"), &s.script)?;
        let at_ref = optional_ref(&at, &s.txid, s.height, &tip)?;
        if !seen_revealed.insert((script.clone(), at_ref)) {
            return Err(err(&at, "repeats an earlier entry: same script, txid and height"));
        }
        index.reveal_script(&script, at_ref);
        counts.revealed_scripts += 1;
    }

    let mut seen_leaves = BTreeSet::new();
    for (i, l) in doc.revealed_leaves.iter().enumerate() {
        let at = format!("revealed_leaves[{i}]");
        if l.path.len() > MAX_PATH_LEN {
            return Err(err(format!("{at}.path"), format!("more than {MAX_PATH_LEN} hashes")));
        }
        let path = l
            .path
            .iter()
            .enumerate()
            .map(|(j, h)| hex32(&format!("{at}.path[{j}]"), h))
            .collect::<Result<Vec<_>, _>>()?;
        let script = hex_bytes(&format!("{at}.script"), &l.script)?;
        let leaf = RevealedLeaf::new(l.leaf_version, script, path)
            .map_err(|e| err(format!("{at}.leaf_version"), e.to_string()))?;
        let at_ref = optional_ref(&at, &l.txid, l.height, &tip)?;
        if !seen_leaves.insert((leaf.clone(), at_ref)) {
            return Err(err(&at, "repeats an earlier entry: same leaf, path, txid and height"));
        }
        index.reveal_leaf(&leaf, at_ref);
        counts.revealed_leaves += 1;
    }

    let mut listed = Vec::with_capacity(doc.transactions.len());
    let mut listed_entry: BTreeMap<Txid, usize> = BTreeMap::new();
    for (i, t) in doc.transactions.iter().enumerate() {
        let at = format!("transactions[{i}]");
        let declared_txid = txid(&format!("{at}.txid"), &t.txid)?;
        check_height(&format!("{at}.height"), t.height, &tip)?;
        let bytes = hex_bytes(&format!("{at}.hex"), &t.hex)?;
        let tx: Transaction =
            deserialize(&bytes).map_err(|e| err(format!("{at}.hex"), format!("not a serialized transaction: {e}")))?;
        if tx.compute_txid() != declared_txid {
            return Err(err(format!("{at}.txid"), "does not match the transaction"));
        }
        if listed_entry.insert(declared_txid, i).is_some() {
            return Err(err(format!("{at}.txid"), "listed twice"));
        }
        if t.prevout_scripts.len() != tx.input.len() {
            return Err(err(
                format!("{at}.prevout_scripts"),
                format!("{} entries for {} inputs", t.prevout_scripts.len(), tx.input.len()),
            ));
        }
        let mut prevouts = Vec::with_capacity(t.prevout_scripts.len());
        for (j, (p, input)) in t.prevout_scripts.iter().zip(&tx.input).enumerate() {
            let pat = format!("{at}.prevout_scripts[{j}]");
            match p {
                Some(h) => prevouts.push(Some(ScriptBuf::from_bytes(hex_bytes(&pat, h)?))),
                None if input.previous_output.is_null() => prevouts.push(None),
                None => return Err(err(pat, "null is allowed only for a coinbase input")),
            }
        }
        listed.push(Listed { at, tx, txref: TxRef { txid: declared_txid, height: t.height }, prevouts });
        counts.transactions += 1;
    }

    // The listed transactions must agree with the unspent outputs and with
    // each other.
    let mut created: BTreeMap<OutPoint, (usize, &TxOut)> = BTreeMap::new();
    for (k, l) in listed.iter().enumerate() {
        for (vout, out) in l.tx.output.iter().enumerate() {
            created.insert(OutPoint { txid: l.txref.txid, vout: vout as u32 }, (k, out));
        }
    }
    for (i, u) in utxos.iter().enumerate() {
        let at = format!("utxos[{i}]");
        match created.get(&u.outpoint) {
            Some(&(k, out)) => {
                let by = &listed[k].at;
                if out.script_pubkey != u.script_pubkey {
                    return Err(err(format!("{at}.script_pubkey"), format!("differs from the output {by} creates")));
                }
                if out.value != u.value {
                    return Err(err(format!("{at}.value_sats"), format!("differs from the output {by} creates")));
                }
                if listed[k].txref.height != u.height {
                    return Err(err(format!("{at}.height"), format!("differs from the height of {by}")));
                }
            }
            None => {
                if let Some(&k) = listed_entry.get(&u.outpoint.txid) {
                    return Err(err(format!("{at}.outpoint"), format!("transactions[{k}] has no such output")));
                }
            }
        }
    }
    let mut spent: BTreeMap<OutPoint, (usize, usize)> = BTreeMap::new();
    for (k, l) in listed.iter().enumerate() {
        for (j, input) in l.tx.input.iter().enumerate() {
            let outpoint = input.previous_output;
            if outpoint.is_null() {
                continue;
            }
            if let Some(&i) = utxo_entry.get(&outpoint) {
                return Err(err(&l.at, format!("input {j} spends utxos[{i}], which is listed as unspent")));
            }
            if let Some((k2, j2)) = spent.insert(outpoint, (k, j)) {
                return Err(err(
                    &l.at,
                    format!("input {j} spends the same output as input {j2} of transactions[{k2}]"),
                ));
            }
            if let Some(&(kc, out)) = created.get(&outpoint) {
                if l.prevouts[j].as_ref() != Some(&out.script_pubkey) {
                    return Err(err(
                        format!("{}.prevout_scripts[{j}]", l.at),
                        format!("differs from the output it spends, created by transactions[{kc}]"),
                    ));
                }
                if l.txref.height < listed[kc].txref.height {
                    return Err(err(
                        format!("{}.height", l.at),
                        format!("below the height of transactions[{kc}], whose output input {j} spends"),
                    ));
                }
            }
        }
    }

    // Evidence, and the spends and transactions the listing shows per script.
    let mut listing: BTreeMap<ScriptBuf, Listing> = BTreeMap::new();
    for l in &listed {
        let refs: Vec<Option<&bitcoin::Script>> = l.prevouts.iter().map(|p| p.as_deref()).collect();
        index.add_transaction(&l.tx, &refs, Some(l.txref)).map_err(|e| err(&l.at, e.to_string()))?;
        for (input, prevout) in l.tx.input.iter().zip(&l.prevouts) {
            let Some(script) = prevout.as_ref().filter(|_| !input.previous_output.is_null()) else {
                continue;
            };
            let entry = listing.entry(script.clone()).or_default();
            entry.spends += 1;
            if entry.earliest_spend.as_ref().is_none_or(|e| earlier(&l.txref, e)) {
                entry.earliest_spend = Some(l.txref);
            }
            entry.txids.insert(l.txref.txid);
        }
        for out in &l.tx.output {
            listing.entry(out.script_pubkey.clone()).or_default().txids.insert(l.txref.txid);
        }
    }

    // A declared count may exceed what the listing shows (the listing need not
    // be every transaction), never fall below it.
    let mut declared_scripts = BTreeSet::new();
    for d in &declared {
        let at = format!("scripts[{}]", d.entry);
        let shown = listing.get(&d.script_pubkey);
        let listed_spends = shown.map_or(0, |s| s.spends);
        let listed_txs = shown.map_or(0, |s| s.txids.len() as u64);
        if let Some(n) = d.tx_count.filter(|n| *n < listed_txs) {
            return Err(err(
                format!("{at}.tx_count"),
                format!("{n} is lower than the {listed_txs} listed transactions that fund or spend this script"),
            ));
        }
        if let Some(n) = d.spend_count.filter(|n| *n < listed_spends) {
            return Err(err(
                format!("{at}.spend_count"),
                format!("{n} is lower than the {listed_spends} spends of this script in the listed transactions"),
            ));
        }
        if let Some(first) = d.first_spend {
            if let Some(earliest) = shown.and_then(|s| s.earliest_spend).filter(|e| e.height < first.height) {
                return Err(err(
                    format!("{at}.first_spend"),
                    format!("a listed transaction spends this script at height {}, before it", earliest.height),
                ));
            }
            if let Some(&k) = listed_entry.get(&first.txid) {
                let l = &listed[k];
                let spends_it =
                    l.tx.input
                        .iter()
                        .zip(&l.prevouts)
                        .any(|(input, p)| !input.previous_output.is_null() && p.as_ref() == Some(&d.script_pubkey));
                if !spends_it {
                    return Err(err(
                        format!("{at}.first_spend.txid"),
                        format!("names {}, which spends no output with this script", l.at),
                    ));
                }
                if l.txref.height != first.height {
                    return Err(err(
                        format!("{at}.first_spend.height"),
                        format!("differs from the height of {}", l.at),
                    ));
                }
            }
        }
        let tx_count = d.tx_count.or((listed_txs > 0).then_some(listed_txs));
        if let Some(n) = tx_count {
            index.set_tx_count(d.script_pubkey.clone(), n);
        }
        let spend_count = d.spend_count.or((listed_spends > 0).then_some(listed_spends));
        if let Some(count) = spend_count {
            let first_spend = d.first_spend.or(shown.and_then(|s| s.earliest_spend));
            index.set_spend_count(d.script_pubkey.clone(), SpendCount { count, first_spend });
        }
        declared_scripts.insert(d.script_pubkey.clone());
    }
    for (script, shown) in listing.into_iter().filter(|(s, _)| !declared_scripts.contains(s)) {
        index.set_tx_count(script.clone(), shown.txids.len() as u64);
        if shown.spends > 0 {
            index.set_spend_count(script, SpendCount { count: shown.spends, first_spend: shown.earliest_spend });
        }
    }
    for utxo in utxos {
        index.add_utxo(utxo);
    }

    // Records of a chain-wide index: a commitment disclosed at or below the index's height.
    let mut seen_indexed = BTreeSet::new();
    for (i, x) in doc.indexed_commitments.iter().enumerate() {
        let at = format!("indexed_commitments[{i}]");
        let width = match x.lookup.as_str() {
            "key_hash" | "wrapped_key_hash" | "script_hash" | "wrapped_script_hash" => 20,
            "script_sha256" => 32,
            _ => {
                return Err(err(
                    format!("{at}.lookup"),
                    "expected one of: key_hash, wrapped_key_hash, script_hash, wrapped_script_hash, script_sha256",
                ))
            }
        };
        let bytes = hex_bytes(&format!("{at}.hash"), &x.hash)?;
        if bytes.len() != width {
            return Err(err(format!("{at}.hash"), format!("a {} is {width} bytes", x.lookup)));
        }
        let lookup = match x.lookup.as_str() {
            "key_hash" => Lookup::KeyHash(bytes.as_slice().try_into().expect("20 bytes")),
            "wrapped_key_hash" => Lookup::WrappedKeyHash(bytes.as_slice().try_into().expect("20 bytes")),
            "script_hash" => Lookup::ScriptHash(bytes.as_slice().try_into().expect("20 bytes")),
            "wrapped_script_hash" => Lookup::WrappedScriptHash(bytes.as_slice().try_into().expect("20 bytes")),
            _ => Lookup::ScriptSha256(bytes.as_slice().try_into().expect("32 bytes, checked above")),
        };
        let table = IndexTable::from_file_name(&x.table).ok_or_else(|| err(format!("{at}.table"), "not a table"))?;
        check_height(&format!("{at}.index_height"), x.index_height, &tip)?;
        if !index.index_record(lookup, table, x.index_height) {
            return Err(err(format!("{at}.table"), format!("{} does not hold a {}", x.table, x.lookup)));
        }
        if !seen_indexed.insert(lookup) {
            return Err(err(&at, "repeats an earlier entry: same lookup and hash"));
        }
        counts.indexed_commitments += 1;
    }

    let provenance = match doc.provenance {
        None => None,
        Some(p) => {
            if !PROVENANCE_MODES.contains(&p.mode.as_str()) {
                return Err(err("provenance.mode", format!("expected one of: {}", PROVENANCE_MODES.join(", "))));
            }
            for (name, text) in
                [("server_kind", Some(&p.server_kind)), ("server", Some(&p.server)), ("software", p.software.as_ref())]
            {
                if text.is_some_and(|t| t.len() > MAX_PROVENANCE_TEXT) {
                    return Err(err(format!("provenance.{name}"), format!("longer than {MAX_PROVENANCE_TEXT} bytes")));
                }
            }
            if p.neighbour_scripts_asked > p.scripts_asked {
                return Err(err("provenance.neighbour_scripts_asked", "above scripts_asked"));
            }
            Some(Provenance {
                mode: p.mode,
                server_kind: p.server_kind,
                server: p.server,
                software: p.software,
                remote: p.remote,
                scripts_asked: p.scripts_asked,
                neighbour_scripts_asked: p.neighbour_scripts_asked,
                merkle_proofs_checked: p.merkle_proofs_checked,
                unconfirmed_ignored: p.unconfirmed_ignored,
            })
        }
    };

    let meta = FactsMeta {
        format: doc.format,
        network,
        tip,
        history: doc.history,
        bip360_active: doc.bip360_active,
        source: doc.source,
        counts,
        provenance,
    };
    Ok(ParsedFacts { index, meta })
}
