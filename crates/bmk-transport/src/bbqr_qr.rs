//! Animated BBQr QR codes (Coinkite, public domain): a short header, then the data in base32 or
//! hex, optionally compressed with zlib. Coldcard Q and Krux display and read it, SeedSigner
//! reads it, and so do Sparrow and a dozen other wallets.

use bbqr::continuous_join::{ContinuousJoinResult, ContinuousJoiner};
use bbqr::encode::Encoding;
use bbqr::file_type::FileType;
use bbqr::qr::Version;
use bbqr::split::{Split, SplitOptions};

use crate::text::checked;
use crate::{Progress, TransportError};

/// How a BBQr code carries its bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BbqrEncoding {
    /// zlib, then base32: the shortest, and what Coldcard writes.
    Zlib,
    /// base32 without compression.
    Base32,
    /// hex.
    Hex,
}

impl BbqrEncoding {
    fn inner(self) -> Encoding {
        match self {
            Self::Zlib => Encoding::Zlib,
            Self::Base32 => Encoding::Base32,
            Self::Hex => Encoding::Hex,
        }
    }
}

/// The parts of a BBQr code carrying `psbt`, each sized for a QR code of version at most
/// `max_version` (1 to 40; smaller codes are easier for a camera).
pub fn bbqr_encode(psbt: &[u8], encoding: BbqrEncoding, max_version: u8) -> Result<Vec<String>, TransportError> {
    let max_version =
        Version::try_from(max_version).map_err(|_| TransportError::Parameter("a QR version of 1 to 40"))?;
    let psbt = checked(psbt.to_vec())?;
    let options = SplitOptions { encoding: encoding.inner(), max_version, ..SplitOptions::default() };
    let split =
        Split::try_from_data(&psbt, FileType::Psbt, options).map_err(|e| TransportError::Bbqr(e.to_string()))?;
    Ok(split.parts)
}

/// Reads the parts of a BBQr code in any order and gives back the PSBT.
#[derive(Default)]
pub struct BbqrDecoder {
    joiner: ContinuousJoiner,
    received: usize,
    data: Option<Vec<u8>>,
}

impl BbqrDecoder {
    /// A decoder that has read nothing.
    pub fn new() -> Self {
        Self::default()
    }

    /// Reads one part, as a QR reader gives it (surrounding white space ignored).
    pub fn receive(&mut self, part: &str) -> Result<Progress, TransportError> {
        let part = part.trim();
        // The file type is the fourth character of the header `B$` + encoding + type.
        match part.as_bytes().get(3) {
            Some(b'P') | None => {}
            Some(&other) => return Err(TransportError::BbqrFileType(char::from(other))),
        }
        self.received += 1;
        match self.joiner.add_part(part.to_string()).map_err(|e| TransportError::Bbqr(e.to_string()))? {
            ContinuousJoinResult::Complete(joined) => {
                if joined.file_type != FileType::Psbt {
                    return Err(TransportError::BbqrFileType(char::from(joined.file_type.as_byte())));
                }
                self.data = Some(checked(joined.data)?);
                Ok(Progress::Complete)
            }
            ContinuousJoinResult::InProgress { parts_left } => {
                Ok(Progress::InProgress { received: self.received, expected: self.received + parts_left })
            }
            ContinuousJoinResult::NotStarted => Ok(Progress::InProgress { received: self.received, expected: 0 }),
        }
    }

    /// The PSBT, once every part is read; `None` before.
    pub fn message(&self) -> Option<&[u8]> {
        self.data.as_deref()
    }
}
