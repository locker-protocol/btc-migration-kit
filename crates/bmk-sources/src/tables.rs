//! The tables of a chain-wide index of published keys, in the format of `btc-exposure-index`
//! (its `docs/extraction-rules.md`, section 5): header-less files of fixed-width records, sorted by
//! unsigned byte order, without duplicates; one lookup is a binary search over the file.
//!
//! | File | Width | Holds |
//! | --- | --- | --- |
//! | `pubkey_hash_index.bin` | 20 | key hashes K_i(x) funded as P2PKH or P2WPKH, wrapped hashes W_i(x) funded as P2SH |
//! | `script_hash_index_20.bin` | 20 | funded P2SH programs of revealed scripts (P2SH and P2SH-P2WSH forms) |
//! | `script_hash_index_32.bin` | 32 | funded P2WSH programs of revealed scripts |
//!
//! Before any lookup, every file is checked against the `SHA256SUMS` of the tables' directory: a
//! table whose digest differs is refused, never read. The index checks the derived condition only
//! within the limits its document lists (section 11.2): a program found is evidence of exposure; a
//! program not found is no evidence of anything, so facts written from tables say
//! `history: partial`, and the kit gives `UNDETERMINED` where no other evidence exists (section
//! 11.4 of that document; BIP 362, fail-closed rule).

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use bitcoin::hashes::{sha256, Hash, HashEngine};
use bitcoin::hex::DisplayHex;
use bmk_core::classify::derived_lookups;
use bmk_core::facts::Lookup;
use bmk_core::recognize;

/// The three tables.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Table {
    PubkeyHash,
    ScriptHash20,
    ScriptHash32,
}

impl Table {
    pub const ALL: [Table; 3] = [Table::PubkeyHash, Table::ScriptHash20, Table::ScriptHash32];

    pub fn file_name(self) -> &'static str {
        match self {
            Table::PubkeyHash => "pubkey_hash_index.bin",
            Table::ScriptHash20 => "script_hash_index_20.bin",
            Table::ScriptHash32 => "script_hash_index_32.bin",
        }
    }

    pub fn width(self) -> usize {
        match self {
            Table::ScriptHash32 => 32,
            _ => 20,
        }
    }
}

/// The table and the 20- or 32-byte value a derived-condition lookup reads, if the tables can
/// answer it. P2MR roots (leaf and branch hashes) are not answered: the tables keep TapLeaf and
/// TapBranch hashes only where they equal a funded P2WSH program.
pub fn table_of(lookup: &Lookup) -> Option<(Table, Vec<u8>)> {
    match lookup {
        Lookup::KeyHash(h) | Lookup::WrappedKeyHash(h) => Some((Table::PubkeyHash, h.to_vec())),
        Lookup::ScriptHash(h) | Lookup::WrappedScriptHash(h) => Some((Table::ScriptHash20, h.to_vec())),
        Lookup::ScriptSha256(h) => Some((Table::ScriptHash32, h.to_vec())),
        Lookup::TapNode(_) => None,
    }
}

/// The name a facts document gives a lookup kind.
pub fn lookup_kind(lookup: &Lookup) -> &'static str {
    match lookup {
        Lookup::KeyHash(_) => "key_hash",
        Lookup::WrappedKeyHash(_) => "wrapped_key_hash",
        Lookup::ScriptHash(_) => "script_hash",
        Lookup::WrappedScriptHash(_) => "wrapped_script_hash",
        Lookup::ScriptSha256(_) => "script_sha256",
        Lookup::TapNode(_) => "tap_node",
    }
}

struct Opened {
    file: File,
    records: u64,
}

/// Tables checked against their published digests, ready for lookups.
pub struct IndexTables {
    dir: PathBuf,
    height: u32,
    tables: BTreeMap<Table, Opened>,
    /// SHA-256 of each file checked, hex.
    pub digests: BTreeMap<String, String>,
    /// Lookups made.
    pub lookups: u64,
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let mut f = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut engine = sha256::Hash::engine();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf).map_err(|e| format!("{}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        engine.input(&buf[..n]);
    }
    Ok(sha256::Hash::from_engine(engine).to_byte_array().to_lower_hex_string())
}

/// `<64 hex>  <name>` lines (two spaces, or a space and `*`).
fn parse_sums(text: &str) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    for (i, line) in text.lines().enumerate().filter(|(_, l)| !l.trim().is_empty()) {
        let (hash, name) =
            line.split_at_checked(64).ok_or_else(|| format!("SHA256SUMS line {}: not a sum line", i + 1))?;
        let name = name
            .strip_prefix("  ")
            .or_else(|| name.strip_prefix(" *"))
            .ok_or_else(|| format!("SHA256SUMS line {}: not a sum line", i + 1))?;
        if !hash.bytes().all(|b| b.is_ascii_hexdigit()) || name.is_empty() || name.contains('/') {
            return Err(format!("SHA256SUMS line {}: not a sum line", i + 1));
        }
        if out.insert(name.to_string(), hash.to_ascii_lowercase()).is_some() {
            return Err(format!("SHA256SUMS line {}: {name} listed twice", i + 1));
        }
    }
    Ok(out)
}

impl IndexTables {
    /// Opens the tables of `dir`: `SHA256SUMS` must list the three tables and `last_indexed_height`,
    /// and every file must match its sum.
    pub fn open(dir: &Path) -> Result<Self, String> {
        let sums_path = dir.join("SHA256SUMS");
        let sums =
            parse_sums(&std::fs::read_to_string(&sums_path).map_err(|e| format!("{}: {e}", sums_path.display()))?)?;
        let mut digests = BTreeMap::new();
        let names: Vec<&str> = Table::ALL.iter().map(|t| t.file_name()).chain(["last_indexed_height"]).collect();
        for name in names {
            let want = sums.get(name).ok_or_else(|| format!("SHA256SUMS does not list {name}"))?;
            let got = sha256_file(&dir.join(name))?;
            if &got != want {
                return Err(format!("{name}: its SHA-256 is {got}, SHA256SUMS says {want}; the tables are refused"));
            }
            digests.insert(name.to_string(), got);
        }
        let h = std::fs::read_to_string(dir.join("last_indexed_height"))
            .map_err(|e| format!("last_indexed_height: {e}"))?;
        let height: u32 = h.trim().parse().map_err(|_| "last_indexed_height: not a height".to_string())?;
        let mut tables = BTreeMap::new();
        for t in Table::ALL {
            let path = dir.join(t.file_name());
            let file = File::open(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            let len = file.metadata().map_err(|e| format!("{}: {e}", path.display()))?.len();
            if len % t.width() as u64 != 0 {
                return Err(format!(
                    "{}: {len} bytes is not a whole number of {}-byte records",
                    t.file_name(),
                    t.width()
                ));
            }
            tables.insert(t, Opened { file, records: len / t.width() as u64 });
        }
        Ok(IndexTables { dir: dir.to_path_buf(), height, tables, digests, lookups: 0 })
    }

    /// The height the tables were built at.
    pub fn height(&self) -> u32 {
        self.height
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Records in a table.
    pub fn records(&self, t: Table) -> u64 {
        self.tables[&t].records
    }

    /// Whether `value` is a record of `t` (binary search; at most 64 reads).
    pub fn contains(&mut self, t: Table, value: &[u8]) -> Result<bool, String> {
        if value.len() != t.width() {
            return Err(format!("a lookup in {} takes {} bytes", t.file_name(), t.width()));
        }
        self.lookups += 1;
        let opened = self.tables.get_mut(&t).expect("every table is opened");
        let (mut lo, mut hi) = (0u64, opened.records);
        let mut rec = vec![0u8; t.width()];
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            opened.file.seek(SeekFrom::Start(mid * t.width() as u64)).map_err(|e| e.to_string())?;
            opened.file.read_exact(&mut rec).map_err(|e| e.to_string())?;
            match rec.as_slice().cmp(value) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return Ok(true),
            }
        }
        Ok(false)
    }

    /// The derived-condition lookups of `script_pubkey` that the tables answer with a record.
    pub fn hits(&mut self, script_pubkey: &[u8]) -> Result<Vec<(Lookup, Table)>, String> {
        let mut out = Vec::new();
        for (_, lookup) in derived_lookups(&recognize(script_pubkey)) {
            if let Some((t, value)) = table_of(&lookup) {
                if self.contains(t, &value)? {
                    out.push((lookup, t));
                }
            }
        }
        Ok(out)
    }
}
