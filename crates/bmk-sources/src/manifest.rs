//! The signed manifest of a compact filter set (lot K2): the list of the files a publisher
//! offers, a base and its updates, each with its range, the hash of its last block, its size and
//! its SHA-256; signed with the publisher's key, so that a person who downloads the files from
//! anywhere can check that they are the publisher's.
//!
//! The manifest is a JSON document of fixed members (unknown or repeated members are refused):
//!
//! ```text
//! {"format": "bmk-filter-manifest/1", "network": "bitcoin",
//!  "files": [{"name": "base.bmkbf", "first": 0, "last": 975019, "last_hash": "<64 hex>",
//!             "bytes": 2100000000, "sha256": "<64 hex>"}, ...]}
//! ```
//!
//! Its signature, in the file next to it named after it with `.sig` added, is a BIP 340 Schnorr
//! signature (128 hex characters) of the tagged hash `SHA256(T || T || manifest bytes)`, where
//! `T = SHA256("bmk/filter-manifest/1")`, by the publisher's x-only key. The checker is given that
//! key; the manifest names no key of its own, so a manifest cannot vouch for itself.
//!
//! Loading checks, in this order: the signature over the exact bytes read, then each file's size
//! and SHA-256 before it is parsed, then that each file's header says what the manifest says, then
//! that the files form one chain ([`FilterSet::new`]).

use std::path::Path;

use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::secp256k1::{schnorr, Keypair, Message, Secp256k1, SecretKey, XOnlyPublicKey};
use bitcoin::{BlockHash, Network};
use bmk_core::facts_json::{network_name, parse_network};
use bmk_core::hashes::sha256;
use serde_json::{json, Map, Value};

use crate::filter::{FilterFile, FilterSet};

pub const FORMAT: &str = "bmk-filter-manifest/1";
const TAG: &[u8] = b"bmk/filter-manifest/1";
/// A manifest is small: a base and a few hundred updates.
const MAX_MANIFEST_BYTES: u64 = 1 << 20;

/// One file of a manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestFile {
    pub name: String,
    pub first: u32,
    pub last: u32,
    pub last_hash: BlockHash,
    pub bytes: u64,
    pub sha256: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub network: Network,
    pub files: Vec<ManifestFile>,
}

/// The tagged hash a manifest's signature commits to.
pub fn message(manifest_bytes: &[u8]) -> [u8; 32] {
    let tag = sha256(TAG);
    let mut data = Vec::with_capacity(64 + manifest_bytes.len());
    data.extend_from_slice(&tag);
    data.extend_from_slice(&tag);
    data.extend_from_slice(manifest_bytes);
    sha256(&data)
}

/// Signs the bytes of a manifest with the publisher's secret key.
pub fn sign(manifest_bytes: &[u8], secret: &SecretKey) -> [u8; 64] {
    let secp = Secp256k1::new();
    let keypair = Keypair::from_secret_key(&secp, secret);
    let msg = Message::from_digest(message(manifest_bytes));
    secp.sign_schnorr_no_aux_rand(&msg, &keypair).serialize()
}

/// Checks a manifest's signature by `publisher`.
pub fn verify(manifest_bytes: &[u8], signature: &[u8; 64], publisher: &XOnlyPublicKey) -> Result<(), String> {
    let secp = Secp256k1::verification_only();
    let sig = schnorr::Signature::from_slice(signature).map_err(|_| "manifest signature: malformed".to_string())?;
    let msg = Message::from_digest(message(manifest_bytes));
    secp.verify_schnorr(&sig, &msg, publisher)
        .map_err(|_| "manifest signature: not the publisher's signature of this manifest".to_string())
}

/// Whether `name` is a plain file name, read next to the manifest.
fn plain_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name != "."
        && name != ".."
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

impl ManifestFile {
    /// Describes a filter file.
    pub fn of(name: &str, bytes: &[u8], file: &FilterFile) -> Result<ManifestFile, String> {
        if !plain_name(name) {
            return Err(format!("{name}: a manifest lists plain file names (letters, digits, '.', '-', '_')"));
        }
        let last_hash = *file.hashes.last().ok_or("a filter file covers at least one block")?;
        Ok(ManifestFile {
            name: name.to_string(),
            first: file.first,
            last: file.last,
            last_hash,
            bytes: bytes.len() as u64,
            sha256: sha256(bytes),
        })
    }
}

impl Manifest {
    /// The manifest's bytes: the one form that is signed, a line of JSON in a fixed member order.
    pub fn to_bytes(&self) -> Vec<u8> {
        let files: Vec<Value> = self
            .files
            .iter()
            .map(|f| {
                json!({
                    "name": f.name, "first": f.first, "last": f.last, "last_hash": f.last_hash.to_string(),
                    "bytes": f.bytes, "sha256": f.sha256.to_lower_hex_string()
                })
            })
            .collect();
        let doc = json!({"format": FORMAT, "network": network_name(self.network), "files": files});
        let mut out = serde_json::to_vec(&doc).expect("a JSON value serializes");
        out.push(b'\n');
        out
    }

    /// Reads a manifest. Unknown, missing or mistyped members are refused.
    pub fn parse(bytes: &[u8]) -> Result<Manifest, String> {
        let text = std::str::from_utf8(bytes).map_err(|_| "manifest: not UTF-8")?;
        let doc: Value = serde_json::from_str(text).map_err(|e| format!("manifest: not JSON ({e})"))?;
        let obj = doc.as_object().ok_or("manifest: not an object")?;
        only(obj, &["format", "network", "files"], "manifest")?;
        if obj.get("format").and_then(Value::as_str) != Some(FORMAT) {
            return Err(format!("manifest: the format is not {FORMAT}"));
        }
        let network =
            obj.get("network").and_then(Value::as_str).and_then(parse_network).ok_or("manifest: unknown network")?;
        let list = obj.get("files").and_then(Value::as_array).ok_or("manifest: files is not a list")?;
        let mut files = Vec::with_capacity(list.len());
        for (i, f) in list.iter().enumerate() {
            let at = format!("manifest: files[{i}]");
            let o = f.as_object().ok_or_else(|| format!("{at}: not an object"))?;
            only(o, &["name", "first", "last", "last_hash", "bytes", "sha256"], &at)?;
            let name = o.get("name").and_then(Value::as_str).ok_or_else(|| format!("{at}.name"))?;
            if !plain_name(name) {
                return Err(format!("{at}.name: not a plain file name"));
            }
            let int = |k: &str| o.get(k).and_then(Value::as_u64).ok_or_else(|| format!("{at}.{k}"));
            let height = |k: &str| int(k).and_then(|v| u32::try_from(v).map_err(|_| format!("{at}.{k}")));
            let hex32 = |k: &str| -> Result<[u8; 32], String> {
                let s = o.get(k).and_then(Value::as_str).ok_or_else(|| format!("{at}.{k}"))?;
                <[u8; 32]>::from_hex(s).map_err(|_| format!("{at}.{k}: not 32 bytes of hex"))
            };
            let last_hash = o
                .get("last_hash")
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<BlockHash>().ok())
                .ok_or_else(|| format!("{at}.last_hash"))?;
            files.push(ManifestFile {
                name: name.to_string(),
                first: height("first")?,
                last: height("last")?,
                last_hash,
                bytes: int("bytes")?,
                sha256: hex32("sha256")?,
            });
        }
        if files.is_empty() {
            return Err("manifest: no file".into());
        }
        Ok(Manifest { network, files })
    }
}

fn only(obj: &Map<String, Value>, allowed: &[&str], at: &str) -> Result<(), String> {
    match obj.keys().find(|k| !allowed.contains(&k.as_str())) {
        Some(k) if k.len() <= 32 && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') => {
            Err(format!("{at}: unknown member {k}"))
        }
        Some(_) => Err(format!("{at}: an unknown member")),
        None => Ok(()),
    }
}

/// Loads the filter set a signed manifest lists, checking the signature by `publisher`, then each
/// file, then the chain. The files are read from the manifest's directory.
pub fn load_set(manifest_path: &Path, publisher: &XOnlyPublicKey) -> Result<FilterSet, String> {
    let len = std::fs::metadata(manifest_path).map_err(|e| format!("{}: {e}", manifest_path.display()))?.len();
    if len > MAX_MANIFEST_BYTES {
        return Err("manifest: larger than 1 MiB".into());
    }
    let bytes = std::fs::read(manifest_path).map_err(|e| format!("{}: {e}", manifest_path.display()))?;
    let sig_path = manifest_path.with_file_name(format!(
        "{}.sig",
        manifest_path.file_name().and_then(|n| n.to_str()).ok_or("manifest: a file name is needed")?
    ));
    let sig_text = std::fs::read_to_string(&sig_path).map_err(|e| format!("{}: {e}", sig_path.display()))?;
    let signature = <[u8; 64]>::from_hex(sig_text.trim()).map_err(|_| "manifest signature: not 64 bytes of hex")?;
    verify(&bytes, &signature, publisher)?;
    let manifest = Manifest::parse(&bytes)?;
    let dir = manifest_path.parent().unwrap_or_else(|| Path::new("."));
    let mut files = Vec::with_capacity(manifest.files.len());
    for m in &manifest.files {
        let path = dir.join(&m.name);
        let size = std::fs::metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?.len();
        if size != m.bytes {
            return Err(format!("{}: {size} bytes, the manifest says {}", m.name, m.bytes));
        }
        let data = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        if sha256(&data) != m.sha256 {
            return Err(format!("{}: its SHA-256 is not the manifest's; the file is refused", m.name));
        }
        let file = FilterFile::from_bytes(&data).map_err(|e| format!("{}: {e}", m.name))?;
        if file.network != manifest.network
            || file.first != m.first
            || file.last != m.last
            || file.hashes.last() != Some(&m.last_hash)
        {
            return Err(format!("{}: its header does not say what the manifest says", m.name));
        }
        files.push(file);
    }
    FilterSet::new(files)
}

/// Reads a publisher's secret key: 64 hex characters in a file that only its owner can read.
pub fn read_secret_key(path: &Path) -> Result<SecretKey, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?.permissions().mode();
        if mode & 0o077 != 0 {
            return Err(format!("{}: readable by others than its owner (chmod 600)", path.display()));
        }
    }
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let bytes =
        <[u8; 32]>::from_hex(text.trim()).map_err(|_| "the secret key file: not 32 bytes of hex".to_string())?;
    SecretKey::from_slice(&bytes).map_err(|_| "the secret key file: not a valid secret key".to_string())
}

/// The x-only public key of a secret key.
pub fn public_key(secret: &SecretKey) -> XOnlyPublicKey {
    Keypair::from_secret_key(&Secp256k1::signing_only(), secret).x_only_public_key().0
}

/// Parses a publisher key given as 64 hex characters.
pub fn parse_publisher_key(hex: &str) -> Result<XOnlyPublicKey, String> {
    let bytes = <[u8; 32]>::from_hex(hex).map_err(|_| "the publisher key: not 32 bytes of hex".to_string())?;
    XOnlyPublicKey::from_slice(&bytes).map_err(|_| "the publisher key: not a valid x-only key".to_string())
}
