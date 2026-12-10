//! Public keys as BIP 362 defines them: points on secp256k1 in any of their
//! encodings, identified by their x-coordinate.
//!
//! BIP 362 ("Terminology") counts a public key in compressed (`02`, `03`),
//! uncompressed (`04`), hybrid (`06`, `07`) or x-only form, and an x-only key
//! stands for both points with that x-coordinate. The derived condition then
//! matches the six SEC encodings of those two points.

use bitcoin::secp256k1::{Parity, PublicKey, XOnlyPublicKey};
use serde::{Deserialize, Serialize};

/// The 32-byte x-coordinate of a public key.
pub type XCoord = [u8; 32];

/// One of the six SEC encodings of the two points that share an x-coordinate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyEncoding {
    /// `02 || x`, the point with even y.
    CompressedEvenY,
    /// `03 || x`, the point with odd y.
    CompressedOddY,
    /// `04 || x || y`, even y.
    UncompressedEvenY,
    /// `04 || x || y`, odd y.
    UncompressedOddY,
    /// `06 || x || y`, even y.
    HybridEvenY,
    /// `07 || x || y`, odd y.
    HybridOddY,
}

impl KeyEncoding {
    /// The six encodings, in a fixed order.
    pub const ALL: [KeyEncoding; 6] = [
        KeyEncoding::CompressedEvenY,
        KeyEncoding::CompressedOddY,
        KeyEncoding::UncompressedEvenY,
        KeyEncoding::UncompressedOddY,
        KeyEncoding::HybridEvenY,
        KeyEncoding::HybridOddY,
    ];

    /// Name used in reports.
    pub fn as_str(self) -> &'static str {
        match self {
            KeyEncoding::CompressedEvenY => "compressed_even_y",
            KeyEncoding::CompressedOddY => "compressed_odd_y",
            KeyEncoding::UncompressedEvenY => "uncompressed_even_y",
            KeyEncoding::UncompressedOddY => "uncompressed_odd_y",
            KeyEncoding::HybridEvenY => "hybrid_even_y",
            KeyEncoding::HybridOddY => "hybrid_odd_y",
        }
    }
}

/// Returns the x-coordinate of a valid SEC encoding (33 bytes with prefix `02`
/// or `03`, or 65 bytes with prefix `04`, `06` or `07`). Hybrid encodings must
/// carry the parity of y in their prefix. Any other input returns `None`.
pub fn sec_key_x(bytes: &[u8]) -> Option<XCoord> {
    let well_formed = match bytes.len() {
        33 => matches!(bytes[0], 0x02 | 0x03),
        65 => matches!(bytes[0], 0x04 | 0x06 | 0x07),
        _ => false,
    };
    if !well_formed {
        return None;
    }
    // libsecp256k1 checks that x and y are field elements, that the point is on
    // the curve, and for hybrid encodings that the prefix matches the parity of y.
    let key = PublicKey::from_slice(bytes).ok()?;
    Some(x_of(&key))
}

/// Returns the x-coordinate if `bytes` is 32 bytes and a valid x-only key
/// (an x below the field size for which `x^3 + 7` is a square).
pub fn xonly_key_x(bytes: &[u8]) -> Option<XCoord> {
    if bytes.len() != 32 {
        return None;
    }
    let key = XOnlyPublicKey::from_slice(bytes).ok()?;
    Some(key.serialize())
}

/// Returns the x-coordinate of `bytes` read as an SEC key, or also as an x-only
/// key when `allow_xonly` is set.
pub fn key_x(bytes: &[u8], allow_xonly: bool) -> Option<XCoord> {
    if allow_xonly && bytes.len() == 32 {
        xonly_key_x(bytes)
    } else {
        sec_key_x(bytes)
    }
}

/// The x-coordinate of a parsed public key.
pub fn x_of(key: &PublicKey) -> XCoord {
    let compressed = key.serialize();
    let mut x = [0u8; 32];
    x.copy_from_slice(&compressed[1..33]);
    x
}

/// The six SEC encodings of the two points with x-coordinate `x`, or `None` if
/// `x` is not the x-coordinate of a point on the curve.
pub fn six_encodings(x: &XCoord) -> Option<[(KeyEncoding, Vec<u8>); 6]> {
    let xonly = XOnlyPublicKey::from_slice(x).ok()?;
    let even = xonly.public_key(Parity::Even);
    let odd = xonly.public_key(Parity::Odd);
    let even_full = even.serialize_uncompressed();
    let odd_full = odd.serialize_uncompressed();
    let mut hybrid_even = even_full;
    hybrid_even[0] = 0x06;
    let mut hybrid_odd = odd_full;
    hybrid_odd[0] = 0x07;
    Some([
        (KeyEncoding::CompressedEvenY, even.serialize().to_vec()),
        (KeyEncoding::CompressedOddY, odd.serialize().to_vec()),
        (KeyEncoding::UncompressedEvenY, even_full.to_vec()),
        (KeyEncoding::UncompressedOddY, odd_full.to_vec()),
        (KeyEncoding::HybridEvenY, hybrid_even.to_vec()),
        (KeyEncoding::HybridOddY, hybrid_odd.to_vec()),
    ])
}
