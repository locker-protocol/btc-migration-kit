//! The compact filter file a user downloads once: every commitment of BIP 362
//! published in a block range, in an XOR table whose cells carry an 8- or
//! 16-bit fingerprint and the height of the block that first published the
//! commitment, plus the hash of every block of the range so that a block read
//! to confirm a hit can be checked.
//!
//! Layout (little-endian): magic `BMKXF\0\x01\0`; network name (length byte,
//! ASCII); fp_bits, value_bits (one byte each); seed (u64); block_len (u32);
//! entries (u64); first and last height (u32 each); one 32-byte hash per block
//! of the range; then the cells, `ceil((fp_bits + value_bits) / 8)` bytes each.

use bitcoin::hashes::Hash;
use bitcoin::{BlockHash, Network};
use bmk_core::facts_json::{network_name, parse_network};

use crate::chain::RangeData;
use crate::xor::XorTable;

const MAGIC: &[u8; 8] = b"BMKXF\x00\x01\x00";

pub struct FilterFile {
    pub network: Network,
    pub first: u32,
    pub last: u32,
    pub hashes: Vec<BlockHash>,
    pub entries: u64,
    pub table: XorTable,
}

impl FilterFile {
    pub fn build(network: Network, range: &RangeData, fp_bits: u8, value_bits: u8) -> FilterFile {
        let mut pairs: Vec<(u64, u32)> = range.entries.iter().map(|(k, h)| (*k, *h)).collect();
        pairs.sort_unstable();
        let keys: Vec<u64> = pairs.iter().map(|p| p.0).collect();
        let values: Vec<u32> = pairs.iter().map(|p| p.1).collect();
        let table = XorTable::build(&keys, &values, fp_bits, value_bits);
        FilterFile {
            network,
            first: range.from,
            last: range.to,
            hashes: range.hashes.clone(),
            entries: keys.len() as u64,
            table,
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(MAGIC);
        let name = network_name(self.network).as_bytes();
        out.push(name.len() as u8);
        out.extend_from_slice(name);
        out.push(self.table.fp_bits);
        out.push(self.table.value_bits);
        out.extend_from_slice(&self.table.seed.to_le_bytes());
        out.extend_from_slice(&self.table.block_len.to_le_bytes());
        out.extend_from_slice(&self.entries.to_le_bytes());
        out.extend_from_slice(&self.first.to_le_bytes());
        out.extend_from_slice(&self.last.to_le_bytes());
        for h in &self.hashes {
            out.extend_from_slice(h.as_byte_array());
        }
        self.table.write_cells(&mut out);
        out
    }

    pub fn from_bytes(b: &[u8]) -> Result<FilterFile, String> {
        let mut pos = 0usize;
        let mut take = |n: usize| -> Result<&[u8], String> {
            if b.len() < pos + n {
                return Err("filter file: truncated".into());
            }
            pos += n;
            Ok(&b[pos - n..pos])
        };
        if take(8)? != MAGIC {
            return Err("filter file: bad magic".into());
        }
        let name_len = usize::from(take(1)?[0]);
        let name = String::from_utf8(take(name_len)?.to_vec()).map_err(|_| "filter file: network")?;
        let network = parse_network(&name).ok_or("filter file: unknown network")?;
        let fp_bits = take(1)?[0];
        let value_bits = take(1)?[0];
        // A cell is at most one u64: a wider header would make the reader index past its
        // buffer (a downloaded file must never crash the checker).
        if fp_bits == 0 || u32::from(fp_bits) + u32::from(value_bits) > 64 {
            return Err("filter file: fingerprint and value widths do not fit a 64-bit cell".into());
        }
        let seed = u64::from_le_bytes(take(8)?.try_into().expect("8"));
        let block_len = u32::from_le_bytes(take(4)?.try_into().expect("4"));
        let entries = u64::from_le_bytes(take(8)?.try_into().expect("8"));
        let first = u32::from_le_bytes(take(4)?.try_into().expect("4"));
        let last = u32::from_le_bytes(take(4)?.try_into().expect("4"));
        if last < first {
            return Err("filter file: bad range".into());
        }
        if block_len == 0 {
            return Err("filter file: empty table".into());
        }
        let mut hashes = Vec::new();
        for _ in first..=last {
            let raw: [u8; 32] = take(32)?.try_into().expect("32");
            hashes.push(BlockHash::from_byte_array(raw));
        }
        let count = 3 * block_len as usize;
        let rest = &b[pos..];
        let cells = XorTable::read_cells(rest, count, fp_bits, value_bits).ok_or("filter file: bad cell area")?;
        Ok(FilterFile { network, first, last, hashes, entries, table: XorTable { seed, block_len, fp_bits, value_bits, cells } })
    }

    /// The height stored with `key`, if the filter reports it present.
    pub fn get(&self, key: u64) -> Option<u32> {
        self.table.get(key).map(|v| v as u32)
    }

    pub fn hash_at(&self, height: u32) -> Option<BlockHash> {
        if height < self.first || height > self.last {
            return None;
        }
        self.hashes.get((height - self.first) as usize).copied()
    }
}
