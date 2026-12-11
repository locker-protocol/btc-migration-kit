//! PSBT versions for the btc-migration-kit.
//!
//! Bitcoin Core 32 creates PSBT version 2 (BIP 370) by default, while a part of the signers in
//! service read only version 0 (BIP 174): the libraries of SeedSigner, Krux and Specter DIY had
//! no version 2 at the time of writing. The kit therefore **writes version 0 by default**, reads
//! both, converts for the signer in use, and keeps the fields it does not know (BIP 174 requires
//! it).
//!
//! Version 0 cannot hold everything version 2 can: per-input lock time requirements collapse into
//! one lock time, and the modifiable flags of a PSBT still under construction are dropped. A
//! conversion to version 0 says what it loses ([`Written::degraded`]), and [`write`] refuses to
//! lose anything unless asked.

mod signer;

pub use psbt_v2::{Degraded, Psbt};
pub use signer::{QrPreference, Signer, SignerSource};

use core::fmt;

/// A PSBT version this crate reads and writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PsbtVersion {
    /// BIP 174, with a global unsigned transaction.
    V0,
    /// BIP 370, with per-input and per-output transaction fields.
    V2,
}

/// A PSBT read from bytes, and the version it was written in.
#[derive(Debug)]
pub struct ReadPsbt {
    /// The PSBT, in the version-independent model of `psbt-v2`.
    pub psbt: Psbt,
    /// The version of the bytes it came from.
    pub version: PsbtVersion,
}

/// A PSBT written in a version, and what the version could not hold.
#[derive(Debug)]
pub struct Written {
    /// The serialized PSBT.
    pub bytes: Vec<u8>,
    /// What a version 0 encoding lost; empty for version 2.
    pub degraded: Option<Degraded>,
}

/// Why a PSBT could not be read or written.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PsbtError {
    /// The bytes are a PSBT of neither version 0 nor version 2; both decoders' reasons.
    Unreadable {
        /// Why the version 0 decoder refused.
        as_v0: String,
        /// Why the version 2 decoder refused.
        as_v2: String,
    },
    /// The per-input lock time requirements conflict: no single lock time satisfies them.
    LockTime(String),
    /// Writing version 0 would lose information, and that was not allowed.
    WouldDegrade(String),
}

impl fmt::Display for PsbtError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreadable { as_v0, as_v2 } => {
                write!(f, "not a readable PSBT: as version 0, {as_v0}; as version 2, {as_v2}")
            }
            Self::LockTime(e) => write!(f, "conflicting lock time requirements: {e}"),
            Self::WouldDegrade(what) => write!(f, "writing version 0 would lose {what}"),
        }
    }
}

impl std::error::Error for PsbtError {}

/// Reads a PSBT of version 0 or 2. A version 0 PSBT carries its version implicitly (no version
/// field, or 0) and a global unsigned transaction; a version 2 PSBT carries version 2 and none.
pub fn read(bytes: &[u8]) -> Result<ReadPsbt, PsbtError> {
    let as_v0 = match psbt_v2::PsbtV0::deserialize(bytes) {
        Ok(v0) => return Ok(ReadPsbt { psbt: v0.into_psbt(), version: PsbtVersion::V0 }),
        Err(e) => e.to_string(),
    };
    match Psbt::deserialize_unresolved(bytes) {
        Ok(psbt) => Ok(ReadPsbt { psbt, version: PsbtVersion::V2 }),
        Err(e) => Err(PsbtError::Unreadable { as_v0, as_v2: e.to_string() }),
    }
}

/// Writes `psbt` in `version`. For version 0, `allow_degraded` says whether information version 0
/// cannot hold may be dropped; the loss is reported either way.
pub fn write(psbt: Psbt, version: PsbtVersion, allow_degraded: bool) -> Result<Written, PsbtError> {
    match version {
        PsbtVersion::V2 => Ok(Written { bytes: psbt.serialize(), degraded: None }),
        PsbtVersion::V0 => {
            let v0 = psbt_v2::PsbtV0::from_psbt(psbt).map_err(|e| PsbtError::LockTime(e.to_string()))?;
            let degraded = v0.degraded();
            if !degraded.is_empty() && !allow_degraded {
                return Err(PsbtError::WouldDegrade(describe(&degraded)));
            }
            Ok(Written { bytes: v0.serialize(), degraded: Some(degraded) })
        }
    }
}

/// Reads a PSBT of either version and writes it in `version`.
pub fn convert(bytes: &[u8], version: PsbtVersion, allow_degraded: bool) -> Result<Written, PsbtError> {
    write(read(bytes)?.psbt, version, allow_degraded)
}

/// Writes a PSBT in the version `signer` reads.
pub fn for_signer(bytes: &[u8], signer: Signer, allow_degraded: bool) -> Result<Written, PsbtError> {
    convert(bytes, signer.psbt_version(), allow_degraded)
}

fn describe(d: &Degraded) -> String {
    let mut parts = Vec::new();
    if d.lock_time_inputs > 0 {
        parts.push(format!("the lock time requirements of {} input(s)", d.lock_time_inputs));
    }
    if d.tx_modifiable_flags.is_some() {
        parts.push("the modifiable flags".to_string());
    }
    if parts.is_empty() {
        parts.push("version 2 metadata".to_string());
    }
    parts.join(" and ")
}
