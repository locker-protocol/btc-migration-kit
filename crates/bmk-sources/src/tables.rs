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
//! The kit also writes tables in this format from its own index (see [`build_tables`] and
//! [`write_tables`]): the same three files and the same funded filter, computed from the outputs a
//! transaction really spends rather than from the shape of its inputs.
//!
//! Before any lookup, every file is checked against the `SHA256SUMS` of the tables' directory: a
//! table whose digest differs is refused, never read. The index checks the derived condition only
//! within the limits its document lists (section 11.2): a program found is evidence of exposure; a
//! program not found is no evidence of anything, so facts written from tables say
//! `history: partial`, and the kit gives `UNDETERMINED` where no other evidence exists (section
//! 11.4 of that document; BIP 362, fail-closed rule).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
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

/// The funded sets of section 4 of the index's rules: the program of every output created on the
/// chain, spent or not, by type. Types are recognised by their exact bytes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Funded {
    pub p2pkh: BTreeSet<[u8; 20]>,
    pub p2wpkh: BTreeSet<[u8; 20]>,
    pub p2sh: BTreeSet<[u8; 20]>,
    pub p2wsh: BTreeSet<[u8; 32]>,
}

impl Funded {
    /// Adds the program of an output, if its script is P2PKH, P2WPKH, P2SH or P2WSH.
    pub fn add(&mut self, script_pubkey: &[u8]) {
        match script_pubkey {
            [0x76, 0xa9, 0x14, program @ .., 0x88, 0xac] => {
                if let Ok(h) = <[u8; 20]>::try_from(program) {
                    self.p2pkh.insert(h);
                }
            }
            [0xa9, 0x14, program @ .., 0x87] => {
                if let Ok(h) = <[u8; 20]>::try_from(program) {
                    self.p2sh.insert(h);
                }
            }
            [0x00, 0x14, program @ ..] => {
                if let Ok(h) = <[u8; 20]>::try_from(program) {
                    self.p2wpkh.insert(h);
                }
            }
            [0x00, 0x20, program @ ..] => {
                if let Ok(h) = <[u8; 32]>::try_from(program) {
                    self.p2wsh.insert(h);
                }
            }
            _ => {}
        }
    }
}

/// The records of the three tables, sorted and without duplicates.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BuiltTables {
    pub pubkey_hash: BTreeSet<[u8; 20]>,
    pub script_hash_20: BTreeSet<[u8; 20]>,
    pub script_hash_32: BTreeSet<[u8; 32]>,
}

impl BuiltTables {
    /// The records of `t`, in file order.
    pub fn records(&self, t: Table) -> Vec<&[u8]> {
        match t {
            Table::PubkeyHash => self.pubkey_hash.iter().map(|r| &r[..]).collect(),
            Table::ScriptHash20 => self.script_hash_20.iter().map(|r| &r[..]).collect(),
            Table::ScriptHash32 => self.script_hash_32.iter().map(|r| &r[..]).collect(),
        }
    }
}

/// The three tables of section 5 of the index's rules, from the derived commitments of the
/// published keys and revealed scripts (an [`bmk_core::EvidenceIndex`]'s lookups) and the funded
/// sets: each commitment is kept only where it is funded as the matching type.
///
/// | Commitment | Kept if funded as | Table |
/// | --- | --- | --- |
/// | key hash `K_i(x)` | P2PKH or P2WPKH | `pubkey_hash_index.bin` |
/// | wrapped key hash `W_i(x)` | P2SH | `pubkey_hash_index.bin` |
/// | `HASH160(S)`, `HASH160(0x0020 ‖ SHA256(S))` | P2SH | `script_hash_index_20.bin` |
/// | `SHA256(S)`, a leaf or branch hash | P2WSH | `script_hash_index_32.bin` |
pub fn build_tables<'a>(lookups: impl IntoIterator<Item = &'a Lookup>, funded: &Funded) -> BuiltTables {
    let mut out = BuiltTables::default();
    for lookup in lookups {
        match lookup {
            Lookup::KeyHash(h) if funded.p2pkh.contains(h) || funded.p2wpkh.contains(h) => {
                out.pubkey_hash.insert(*h);
            }
            Lookup::WrappedKeyHash(h) if funded.p2sh.contains(h) => {
                out.pubkey_hash.insert(*h);
            }
            Lookup::ScriptHash(h) | Lookup::WrappedScriptHash(h) if funded.p2sh.contains(h) => {
                out.script_hash_20.insert(*h);
            }
            Lookup::ScriptSha256(h) | Lookup::TapNode(h) if funded.p2wsh.contains(h) => {
                out.script_hash_32.insert(*h);
            }
            _ => {}
        }
    }
    out
}

/// Writes `tables` at `height` into `dir`, which must be new or empty: the three tables,
/// `last_indexed_height`, then `SHA256SUMS` listing the four. Each file is written under a
/// temporary name, synced and renamed, `SHA256SUMS` last, so a directory with a `SHA256SUMS` has
/// all its files. Returns the SHA-256 of each file, hex.
pub fn write_tables(dir: &Path, tables: &BuiltTables, height: u32) -> Result<BTreeMap<String, String>, String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    if std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?.next().is_some() {
        return Err(format!("{}: not empty; the tables are written into a new directory", dir.display()));
    }
    let write = |name: &str, chunks: &[&[u8]]| -> Result<String, String> {
        let tmp = dir.join(format!("{name}.tmp"));
        let mut f = File::create(&tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
        let mut engine = sha256::Hash::engine();
        for chunk in chunks {
            f.write_all(chunk).map_err(|e| format!("{}: {e}", tmp.display()))?;
            engine.input(chunk);
        }
        f.sync_all().map_err(|e| format!("{}: {e}", tmp.display()))?;
        std::fs::rename(&tmp, dir.join(name)).map_err(|e| format!("{}: {e}", tmp.display()))?;
        Ok(sha256::Hash::from_engine(engine).to_byte_array().to_lower_hex_string())
    };
    let mut digests = BTreeMap::new();
    let mut sums = String::new();
    for t in Table::ALL {
        let digest = write(t.file_name(), &tables.records(t))?;
        sums.push_str(&format!("{digest}  {}\n", t.file_name()));
        digests.insert(t.file_name().to_string(), digest);
    }
    let height_line = format!("{height}\n");
    let digest = write("last_indexed_height", &[height_line.as_bytes()])?;
    sums.push_str(&format!("{digest}  last_indexed_height\n"));
    digests.insert("last_indexed_height".to_string(), digest);
    write("SHA256SUMS", &[sums.as_bytes()])?;
    Ok(digests)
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
