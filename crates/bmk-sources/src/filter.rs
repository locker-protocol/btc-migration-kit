//! The compact filter a person without a node downloads once (lot K2): every derived commitment
//! that the tables of a chain-wide index hold (see [`crate::tables`]), in a binary fuse filter whose
//! cells carry a fingerprint and the height of a block that published the commitment.
//!
//! A commitment that was added is always found, with its height: the filter has no false negative.
//! Another is reported present with probability 2^-`fp_bits`; its height is then meaningless, and
//! reading that block, which does not publish it, shows the false positive. The checker asks for
//! that one block and never names an address, a script or a hash.
//!
//! The table is the 3-wise binary fuse filter of Graf and Lemire ("Binary Fuse Filters: Fast and
//! Smaller Than Xor Filters", 2022), about 1.125 cells per entry for large sets. Each cell holds
//! `fingerprint | height << fp_bits`, the XOR of a key's three cells giving back its own.
//!
//! A publisher keeps a filter current with updates: a file of the commitments that became held
//! in a range of blocks, anchored on the last block of the file before it ([`FilterSet`]), and lists
//! the files in a manifest it signs ([`crate::manifest`]).
//!
//! A commitment's key is the first 8 bytes, little-endian, of
//! `SHA256(salt (8 bytes, little-endian) || kind (1 byte) || commitment)`. Distinct commitments can
//! share a 64-bit key (about one chance in six among the 2.4 billion of the main network): the
//! builder then takes the next salt, so the keys of one file are always distinct.
//!
//! File layout (little-endian):
//!
//! | Field | Bytes |
//! | --- | --- |
//! | magic `BMKBF\0\x01\0` | 8 |
//! | network name length, then the name (ASCII) | 1 + n |
//! | `fp_bits` (8 or 16), `height_bits` (24) | 1 + 1 |
//! | salt, seed | 8 + 8 |
//! | segment length, segment count length, array length | 4 + 4 + 4 |
//! | entries | 8 |
//! | first and last height of the blocks covered (first is 0 for a base file) | 4 + 4 |
//! | for an update, the hash of the block below its first (the anchor) | 32 |
//! | the hash of each block, first to last | 32 each |
//! | the cells, `(fp_bits + height_bits) / 8` bytes each | |

use std::collections::BTreeMap;

use bitcoin::hashes::Hash;
use bitcoin::{BlockHash, Network};
use bmk_core::facts::Lookup;
use bmk_core::facts_json::{network_name, parse_network};
use bmk_core::hashes::sha256;

const MAGIC: &[u8; 8] = b"BMKBF\x00\x01\x00";
/// Bits of the stored height: blocks up to 16,777,215.
pub const HEIGHT_BITS: u8 = 24;
/// Seeds tried for one set of keys before the build gives up (a failure is about one in a
/// hundred per seed for a large set).
const SEED_TRIES: u32 = 1000;
/// Salts tried before the build gives up on distinct keys.
const SALT_TRIES: u64 = 64;

fn mask(bits: u8) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    }
}

/// MurmurHash3's 64-bit finalizer.
fn mix(mut h: u64) -> u64 {
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    h = h.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    h ^= h >> 33;
    h
}

fn fingerprint(h: u64, bits: u8) -> u64 {
    (h ^ (h >> 32)) & mask(bits)
}

/// The kind byte of a commitment, part of its key.
pub fn kind_byte(lookup: &Lookup) -> u8 {
    match lookup {
        Lookup::KeyHash(_) => 1,
        Lookup::WrappedKeyHash(_) => 2,
        Lookup::ScriptHash(_) => 3,
        Lookup::WrappedScriptHash(_) => 4,
        Lookup::ScriptSha256(_) => 5,
        Lookup::TapNode(_) => 6,
    }
}

fn commitment_bytes(lookup: &Lookup) -> &[u8] {
    match lookup {
        Lookup::KeyHash(h) | Lookup::WrappedKeyHash(h) | Lookup::ScriptHash(h) | Lookup::WrappedScriptHash(h) => h,
        Lookup::ScriptSha256(h) | Lookup::TapNode(h) => h,
    }
}

/// The 64-bit key of a commitment under `salt`.
pub fn lookup_key(salt: u64, lookup: &Lookup) -> u64 {
    let mut data = Vec::with_capacity(41);
    data.extend_from_slice(&salt.to_le_bytes());
    data.push(kind_byte(lookup));
    data.extend_from_slice(commitment_bytes(lookup));
    u64::from_le_bytes(sha256(&data)[..8].try_into().expect("8 bytes"))
}

/// The geometry of a binary fuse table of arity 3 for `size` keys, as the reference
/// implementation computes it (`binary_fuse8_allocate`).
fn geometry(size: u32) -> (u32, u32, u32) {
    let segment_length = if size == 0 {
        4
    } else {
        let exp = ((size as f64).ln() / 3.33f64.ln() + 2.25).floor();
        (1u32 << (exp.max(0.0) as u32).min(18)).min(262_144)
    };
    let size_factor = if size <= 1 { 0.0 } else { (0.875 + 0.25 * 1_000_000f64.ln() / (size as f64).ln()).max(1.125) };
    let capacity = if size <= 1 { 0 } else { (size as f64 * size_factor).round() as u32 };
    let init_segment_count = capacity.div_ceil(segment_length).saturating_sub(2);
    let array_length = (init_segment_count + 2) * segment_length;
    let segment_count = array_length.div_ceil(segment_length);
    let segment_count = if segment_count <= 2 { 1 } else { segment_count - 2 };
    let array_length = (segment_count + 2) * segment_length;
    (segment_length, segment_count * segment_length, array_length)
}

/// A built binary fuse table with a value stored with each key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FuseTable {
    pub seed: u64,
    pub segment_length: u32,
    pub segment_count_length: u32,
    pub fp_bits: u8,
    pub cells: Vec<u64>,
}

impl FuseTable {
    fn positions(&self, h: u64) -> [usize; 3] {
        let h0 = ((u128::from(h) * u128::from(self.segment_count_length)) >> 64) as u32;
        let mask = self.segment_length - 1;
        let h1 = (h0 + self.segment_length) ^ ((h >> 18) as u32 & mask);
        let h2 = (h0 + 2 * self.segment_length) ^ (h as u32 & mask);
        [h0 as usize, h1 as usize, h2 as usize]
    }

    /// Builds the table. `keys` must be distinct; `values[i]` (at most `HEIGHT_BITS` bits) goes
    /// with `keys[i]`.
    pub fn build(keys: &[u64], values: &[u32], fp_bits: u8) -> Result<FuseTable, String> {
        if keys.len() != values.len() {
            return Err("as many values as keys are needed".into());
        }
        if !matches!(fp_bits, 8 | 16) {
            return Err("the fingerprint is 8 or 16 bits".into());
        }
        if values.iter().any(|v| u64::from(*v) > mask(HEIGHT_BITS)) {
            return Err(format!("a value needs more than {HEIGHT_BITS} bits"));
        }
        let mut sorted = keys.to_vec();
        sorted.sort_unstable();
        if sorted.windows(2).any(|w| w[0] == w[1]) {
            return Err("two entries share a key".into());
        }
        let n = u32::try_from(keys.len()).map_err(|_| "too many entries for one table".to_string())?;
        let (segment_length, segment_count_length, array_length) = geometry(n);
        let total = array_length as usize;
        let mut seed: u64 = 0x626d_6b5f_6675_7365;
        for _ in 0..SEED_TRIES {
            let mut table = FuseTable { seed, segment_length, segment_count_length, fp_bits, cells: Vec::new() };
            let hashes: Vec<u64> = keys.iter().map(|k| mix(k.wrapping_add(seed))).collect();
            let mut count = vec![0u32; total];
            let mut xor_index = vec![0u64; total];
            for (i, &h) in hashes.iter().enumerate() {
                for p in table.positions(h) {
                    count[p] += 1;
                    xor_index[p] ^= i as u64;
                }
            }
            let mut queue: Vec<usize> = (0..total).filter(|&p| count[p] == 1).collect();
            let mut stack: Vec<(usize, usize)> = Vec::with_capacity(keys.len());
            while let Some(p) = queue.pop() {
                if count[p] != 1 {
                    continue;
                }
                let i = xor_index[p] as usize;
                stack.push((i, p));
                for q in table.positions(hashes[i]) {
                    count[q] -= 1;
                    xor_index[q] ^= i as u64;
                    if count[q] == 1 {
                        queue.push(q);
                    }
                }
            }
            if stack.len() == keys.len() {
                let mut cells = vec![0u64; total];
                for &(i, p) in stack.iter().rev() {
                    let h = hashes[i];
                    let [a, b, c] = table.positions(h);
                    let target = fingerprint(h, fp_bits) | (u64::from(values[i]) << fp_bits);
                    cells[p] = 0;
                    cells[p] = target ^ cells[a] ^ cells[b] ^ cells[c];
                }
                table.cells = cells;
                return Ok(table);
            }
            seed = mix(seed ^ 0x9e37_79b9_7f4a_7c15);
        }
        Err(format!("the table could not be built with {SEED_TRIES} seeds"))
    }

    /// The value stored with `key` if the table holds it (or, with probability 2^-`fp_bits`,
    /// if it does not).
    pub fn get(&self, key: u64) -> Option<u32> {
        if self.cells.is_empty() {
            return None;
        }
        let h = mix(key.wrapping_add(self.seed));
        let [a, b, c] = self.positions(h);
        let v = self.cells[a] ^ self.cells[b] ^ self.cells[c];
        if v & mask(self.fp_bits) == fingerprint(h, self.fp_bits) {
            Some(((v >> self.fp_bits) & mask(HEIGHT_BITS)) as u32)
        } else {
            None
        }
    }

    /// Bytes of one serialized cell.
    pub fn cell_bytes(&self) -> usize {
        (usize::from(self.fp_bits) + usize::from(HEIGHT_BITS)) / 8
    }
}

/// A compact filter file. A base file covers blocks 0 to `last`; an update covers `first` to `last`
/// and is anchored on the hash of block `first - 1`, the last block of the file before it. Each
/// file holds the commitments that became held in its range: published and funded as the matching
/// type, by its last block and not before its first. The height stored with a commitment is the
/// block that published it, which can lie in an earlier file of the set (a key published long
/// before an output paid it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilterFile {
    pub network: Network,
    pub salt: u64,
    pub entries: u64,
    pub first: u32,
    pub last: u32,
    /// The hash of block `first - 1`, for an update; `None` for a base file.
    pub anchor: Option<BlockHash>,
    /// The hash of each block from `first` to `last`.
    pub hashes: Vec<BlockHash>,
    pub table: FuseTable,
}

impl FilterFile {
    /// Builds the base filter of `entries` (each commitment with the height of a block that
    /// publishes it) for a chain whose block hashes, from height 0, are `hashes`.
    pub fn build(
        network: Network,
        entries: &BTreeMap<Lookup, u32>,
        hashes: Vec<BlockHash>,
        fp_bits: u8,
    ) -> Result<FilterFile, String> {
        Self::build_keyed(network, entries, 0, None, hashes, fp_bits, lookup_key)
    }

    /// Builds the update of blocks `first` to `first + hashes.len() - 1`, anchored on `anchor`,
    /// the hash of block `first - 1`.
    pub fn build_update(
        network: Network,
        entries: &BTreeMap<Lookup, u32>,
        first: u32,
        anchor: BlockHash,
        hashes: Vec<BlockHash>,
        fp_bits: u8,
    ) -> Result<FilterFile, String> {
        if first == 0 {
            return Err("an update starts after block 0".into());
        }
        Self::build_keyed(network, entries, first, Some(anchor), hashes, fp_bits, lookup_key)
    }

    /// [`Self::build`] and [`Self::build_update`] with another key function, so that a test can
    /// make two commitments share a key under one salt. The file is read with [`lookup_key`] only.
    #[doc(hidden)]
    pub fn build_keyed(
        network: Network,
        entries: &BTreeMap<Lookup, u32>,
        first: u32,
        anchor: Option<BlockHash>,
        hashes: Vec<BlockHash>,
        fp_bits: u8,
        key: impl Fn(u64, &Lookup) -> u64,
    ) -> Result<FilterFile, String> {
        let count = u32::try_from(hashes.len()).map_err(|_| "too many blocks".to_string())?;
        let last =
            count.checked_sub(1).and_then(|n| first.checked_add(n)).ok_or("the filter needs at least one block")?;
        if (first == 0) != anchor.is_none() {
            return Err("a base file has no anchor, an update has one".into());
        }
        if let Some((lookup, h)) = entries.iter().find(|(_, h)| **h > last) {
            return Err(format!("{lookup:?} is said published at height {h}, past the filter's last block {last}"));
        }
        let values: Vec<u32> = entries.values().copied().collect();
        for salt in 0..SALT_TRIES {
            let keys: Vec<u64> = entries.keys().map(|l| key(salt, l)).collect();
            let mut sorted = keys.clone();
            sorted.sort_unstable();
            if sorted.windows(2).any(|w| w[0] == w[1]) {
                continue;
            }
            let table = FuseTable::build(&keys, &values, fp_bits)?;
            return Ok(FilterFile { network, salt, entries: keys.len() as u64, first, last, anchor, hashes, table });
        }
        Err(format!("no salt among {SALT_TRIES} gives distinct keys"))
    }

    /// The height stored with `lookup`, if the filter reports it present.
    pub fn lookup(&self, lookup: &Lookup) -> Option<u32> {
        self.table.get(lookup_key(self.salt, lookup))
    }

    /// The hash of the block at `height`, if the file covers it.
    pub fn hash_at(&self, height: u32) -> Option<BlockHash> {
        let i = height.checked_sub(self.first)?;
        self.hashes.get(i as usize).copied()
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(96 + 32 * self.hashes.len() + self.table.cells.len() * self.table.cell_bytes());
        out.extend_from_slice(MAGIC);
        let name = network_name(self.network).as_bytes();
        out.push(name.len() as u8);
        out.extend_from_slice(name);
        out.push(self.table.fp_bits);
        out.push(HEIGHT_BITS);
        out.extend_from_slice(&self.salt.to_le_bytes());
        out.extend_from_slice(&self.table.seed.to_le_bytes());
        out.extend_from_slice(&self.table.segment_length.to_le_bytes());
        out.extend_from_slice(&self.table.segment_count_length.to_le_bytes());
        out.extend_from_slice(&(self.table.cells.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.entries.to_le_bytes());
        out.extend_from_slice(&self.first.to_le_bytes());
        out.extend_from_slice(&self.last.to_le_bytes());
        if let Some(anchor) = &self.anchor {
            out.extend_from_slice(anchor.as_byte_array());
        }
        for h in &self.hashes {
            out.extend_from_slice(h.as_byte_array());
        }
        let w = self.table.cell_bytes();
        for c in &self.table.cells {
            out.extend_from_slice(&c.to_le_bytes()[..w]);
        }
        out
    }

    /// Reads a filter file. Every field is checked before it is used: a downloaded file is
    /// refused, never trusted to index past its own bytes.
    pub fn from_bytes(b: &[u8]) -> Result<FilterFile, String> {
        let mut pos = 0usize;
        let mut take = |n: usize| -> Result<&[u8], String> {
            let end = pos.checked_add(n).filter(|e| *e <= b.len()).ok_or("filter file: truncated")?;
            let slice = &b[pos..end];
            pos = end;
            Ok(slice)
        };
        if take(8)? != MAGIC {
            return Err("filter file: not a filter of this format (magic)".into());
        }
        let name_len = usize::from(take(1)?[0]);
        let name = std::str::from_utf8(take(name_len)?).map_err(|_| "filter file: network name")?;
        let network = parse_network(name).ok_or("filter file: unknown network")?;
        let fp_bits = take(1)?[0];
        let height_bits = take(1)?[0];
        if !matches!(fp_bits, 8 | 16) || height_bits != HEIGHT_BITS {
            return Err("filter file: unsupported fingerprint or height width".into());
        }
        let u32_at = |s: &[u8]| u32::from_le_bytes(s.try_into().expect("4 bytes"));
        let u64_at = |s: &[u8]| u64::from_le_bytes(s.try_into().expect("8 bytes"));
        let salt = u64_at(take(8)?);
        let seed = u64_at(take(8)?);
        let segment_length = u32_at(take(4)?);
        let segment_count_length = u32_at(take(4)?);
        let array_length = u32_at(take(4)?);
        let entries = u64_at(take(8)?);
        let first = u32_at(take(4)?);
        let last = u32_at(take(4)?);
        let size = u32::try_from(entries).map_err(|_| "filter file: entry count")?;
        if (segment_length, segment_count_length, array_length) != geometry(size) {
            return Err("filter file: the table's geometry is not the one of its entry count".into());
        }
        if last < first {
            return Err("filter file: its last block is below its first".into());
        }
        let anchor =
            if first > 0 { Some(BlockHash::from_byte_array(take(32)?.try_into().expect("32 bytes"))) } else { None };
        let blocks = (last - first) as usize + 1;
        let mut hashes = Vec::with_capacity(blocks.min(1 << 24));
        for _ in 0..blocks {
            hashes.push(BlockHash::from_byte_array(take(32)?.try_into().expect("32 bytes")));
        }
        let w = (usize::from(fp_bits) + usize::from(HEIGHT_BITS)) / 8;
        let cell_area = take(array_length as usize * w)?;
        if pos != b.len() {
            return Err("filter file: trailing bytes".into());
        }
        let cells = cell_area
            .chunks_exact(w)
            .map(|ch| {
                let mut le = [0u8; 8];
                le[..w].copy_from_slice(ch);
                u64::from_le_bytes(le)
            })
            .collect();
        let table = FuseTable { seed, segment_length, segment_count_length, fp_bits, cells };
        Ok(FilterFile { network, salt, entries, first, last, anchor, hashes, table })
    }
}

/// A base file and the updates that follow it, checked to form one chain: the base covers block
/// 0, each update starts at the block after the file before it and is anchored on that file's last
/// block, all of one network.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilterSet {
    files: Vec<FilterFile>,
}

impl FilterSet {
    pub fn new(files: Vec<FilterFile>) -> Result<FilterSet, String> {
        let base = files.first().ok_or("a filter set needs a base file")?;
        if base.first != 0 {
            return Err("the first file of a set must be a base file, from block 0".into());
        }
        for pair in files.windows(2) {
            let (before, after) = (&pair[0], &pair[1]);
            if after.network != base.network {
                return Err("the files of a set are not all of one network".into());
            }
            if after.first != before.last + 1 {
                return Err(format!(
                    "an update starts at block {}, the file before it ends at {}",
                    after.first, before.last
                ));
            }
            if after.anchor != before.hashes.last().copied() {
                return Err(format!(
                    "the update from block {} is anchored on another block {} than the file before it ends with",
                    after.first, before.last
                ));
            }
        }
        Ok(FilterSet { files })
    }

    pub fn files(&self) -> &[FilterFile] {
        &self.files
    }

    pub fn network(&self) -> Network {
        self.files[0].network
    }

    /// The last block the set covers.
    pub fn last(&self) -> u32 {
        self.files[self.files.len() - 1].last
    }

    /// The hash of the block at `height`, if the set covers it.
    pub fn hash_at(&self, height: u32) -> Option<BlockHash> {
        self.files.iter().find_map(|f| f.hash_at(height))
    }

    /// The height each file stores with `lookup`, for the files that report it present.
    pub fn lookup(&self, lookup: &Lookup) -> Vec<u32> {
        self.files.iter().filter_map(|f| f.lookup(lookup)).collect()
    }
}
