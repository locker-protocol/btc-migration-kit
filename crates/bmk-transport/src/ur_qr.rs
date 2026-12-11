//! Animated UR QR codes (BCR-2020-005 fountain codes) carrying a PSBT as one CBOR byte string.
//!
//! The Blockchain Commons registry names the type `psbt` (tag 40310) and deprecates
//! `crypto-psbt` (tag 310), which it recommends reading but no longer writing. Many signers in
//! service still write and read only `crypto-psbt`: both are read here, and the writer chooses.

use crate::text::checked;
use crate::{Progress, TransportError};

/// The most fragments a UR frame may announce. At the default 120-byte fragments that is a
/// message of 1.2 MB, far more than a camera reads in practice.
pub const UR_MAX_PARTS: usize = 10_000;

/// The UR type a PSBT travels under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UrType {
    /// `ur:psbt`, the current name in the registry.
    Psbt,
    /// `ur:crypto-psbt`, deprecated by the registry and still the one many signers use.
    CryptoPsbt,
}

impl UrType {
    /// The type as it appears after `ur:`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Psbt => "psbt",
            Self::CryptoPsbt => "crypto-psbt",
        }
    }

    fn parse(s: &str) -> Result<Self, TransportError> {
        match s {
            "psbt" => Ok(Self::Psbt),
            "crypto-psbt" => Ok(Self::CryptoPsbt),
            other => Err(TransportError::UrType(other.to_string())),
        }
    }
}

/// A CBOR byte string (major type 2) of definite length holding `payload`.
fn cbor_bytes(payload: &[u8]) -> Vec<u8> {
    let n = payload.len();
    let mut out = Vec::with_capacity(n + 5);
    match n {
        0..=23 => out.push(0x40 | n as u8),
        24..=0xff => out.extend_from_slice(&[0x58, n as u8]),
        0x100..=0xffff => {
            out.push(0x59);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        _ => {
            out.push(0x5a);
            out.extend_from_slice(&(n as u32).to_be_bytes());
        }
    }
    out.extend_from_slice(payload);
    out
}

/// The bytes of one CBOR byte string of definite length, optionally behind the tag 310 or 40310,
/// with nothing after it.
fn cbor_unwrap_bytes(cbor: &[u8]) -> Result<Vec<u8>, TransportError> {
    let err = |m: &str| TransportError::Cbor(m.to_string());
    let mut b = cbor;
    if b.starts_with(&[0xd9, 0x01, 0x36]) || b.starts_with(&[0xd9, 0x9d, 0x76]) {
        b = &b[3..];
    }
    let (&first, rest) = b.split_first().ok_or_else(|| err("empty"))?;
    if first >> 5 != 2 {
        return Err(err("not a CBOR byte string"));
    }
    let (len, body) = match first & 0x1f {
        n @ 0..=23 => (usize::from(n), rest),
        24 => (usize::from(*rest.first().ok_or_else(|| err("truncated"))?), &rest[1..]),
        25 => {
            let n: [u8; 2] = rest.get(..2).ok_or_else(|| err("truncated"))?.try_into().expect("2 bytes");
            (usize::from(u16::from_be_bytes(n)), &rest[2..])
        }
        26 => {
            let n: [u8; 4] = rest.get(..4).ok_or_else(|| err("truncated"))?.try_into().expect("4 bytes");
            (u32::from_be_bytes(n) as usize, &rest[4..])
        }
        _ => return Err(err("a byte string of indefinite or 64-bit length")),
    };
    if body.len() != len {
        return Err(TransportError::Cbor(format!("a byte string announcing {len} bytes, {} present", body.len())));
    }
    Ok(body.to_vec())
}

/// The frames of an animated UR QR code carrying `psbt`: the pure fragments of at most
/// `max_fragment_len` bytes, then `extra` mixed fountain frames, so that a camera that misses
/// frames still completes the message. Upper case, which the QR alphanumeric mode packs tighter.
pub fn ur_encode(
    psbt: &[u8],
    ur_type: UrType,
    max_fragment_len: usize,
    extra: usize,
) -> Result<Vec<String>, TransportError> {
    if !(10..=2000).contains(&max_fragment_len) {
        return Err(TransportError::Parameter("UR fragments of 10 to 2,000 bytes"));
    }
    let psbt = checked(psbt.to_vec())?;
    let payload = cbor_bytes(&psbt);
    let mut encoder = ur::Encoder::new(&payload, max_fragment_len, ur_type.as_str())
        .map_err(|e| TransportError::Ur(e.to_string()))?;
    let count = encoder.fragment_count();
    if count > UR_MAX_PARTS {
        return Err(TransportError::UrTooManyParts { announced: count, limit: UR_MAX_PARTS });
    }
    (0..count + extra)
        .map(|_| encoder.next_part().map(|p| p.to_ascii_uppercase()).map_err(|e| TransportError::Ur(e.to_string())))
        .collect()
}

/// `(type, announced fragment count)` of a frame, or `(type, None)` for a single-part UR.
fn frame_header(frame: &str) -> Result<(UrType, Option<usize>), TransportError> {
    let rest = frame.strip_prefix("ur:").ok_or_else(|| TransportError::Ur("not a UR".to_string()))?;
    let mut fields = rest.splitn(3, '/');
    let ur_type = UrType::parse(fields.next().unwrap_or_default())?;
    let second = fields.next().ok_or_else(|| TransportError::Ur("no payload".to_string()))?;
    if fields.next().is_none() {
        return Ok((ur_type, None));
    }
    let bad = || TransportError::Ur("bad sequence".to_string());
    let (seq, count) = second.split_once('-').ok_or_else(bad)?;
    let _: usize = seq.parse().map_err(|_| bad())?;
    let count: usize = count.parse().map_err(|_| bad())?;
    if count > UR_MAX_PARTS {
        return Err(TransportError::UrTooManyParts { announced: count, limit: UR_MAX_PARTS });
    }
    Ok((ur_type, Some(count)))
}

/// Reads the frames of a UR QR code, in any order, duplicates and losses included, and gives back
/// the PSBT. Each frame is checked before the fountain decoder sees it: its type, and the number of
/// fragments it announces.
#[derive(Default)]
pub struct UrDecoder {
    decoder: ur::Decoder,
    first: Option<(UrType, Option<usize>)>,
    received: usize,
    single: Option<Vec<u8>>,
}

impl UrDecoder {
    /// A decoder that has read nothing.
    pub fn new() -> Self {
        Self::default()
    }

    /// Reads one frame, as a QR reader gives it (either case, surrounding white space ignored).
    pub fn receive(&mut self, frame: &str) -> Result<Progress, TransportError> {
        let frame = frame.trim().to_ascii_lowercase();
        let header = frame_header(&frame)?;
        match self.first {
            None => self.first = Some(header),
            Some(first) if first != header => return Err(TransportError::UrMixedFrames),
            Some(_) => {}
        }
        self.received += 1;
        match header.1 {
            None => {
                let (_, payload) = ur::decode(&frame).map_err(|e| TransportError::Ur(e.to_string()))?;
                self.single = Some(payload);
                Ok(Progress::Complete)
            }
            Some(expected) => {
                self.decoder.receive(&frame).map_err(|e| TransportError::Ur(e.to_string()))?;
                if self.decoder.complete() {
                    Ok(Progress::Complete)
                } else {
                    Ok(Progress::InProgress { received: self.received, expected })
                }
            }
        }
    }

    /// The UR type of the frames read, once one is read.
    pub fn ur_type(&self) -> Option<UrType> {
        self.first.map(|(t, _)| t)
    }

    /// The PSBT, once every fragment is known; `None` before.
    pub fn message(&self) -> Result<Option<Vec<u8>>, TransportError> {
        let cbor = match &self.single {
            Some(payload) => payload.clone(),
            None => match self.decoder.message().map_err(|e| TransportError::Ur(e.to_string()))? {
                Some(payload) => payload,
                None => return Ok(None),
            },
        };
        checked(cbor_unwrap_bytes(&cbor)?).map(Some)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cbor_round_trips_at_each_length_form() {
        for n in [0usize, 23, 24, 255, 256, 65_535, 65_536] {
            let payload = vec![0x5a; n];
            assert_eq!(cbor_unwrap_bytes(&cbor_bytes(&payload)).unwrap(), payload, "{n}");
        }
        let mut tagged = vec![0xd9, 0x01, 0x36];
        tagged.extend(cbor_bytes(b"abc"));
        assert_eq!(cbor_unwrap_bytes(&tagged).unwrap(), b"abc");
        assert!(cbor_unwrap_bytes(&[0x43, 0x01]).is_err());
        assert!(cbor_unwrap_bytes(&[0x5f]).is_err());
        assert!(cbor_unwrap_bytes(&[0x01]).is_err());
    }
}
