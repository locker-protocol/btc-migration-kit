//! A PSBT as bytes or as text: the binary form (BIP 174), its base64 form (what most software
//! copies and pastes), or hex.

use bitcoin::base64::engine::general_purpose::STANDARD;
use bitcoin::base64::Engine as _;
use bitcoin::hex::FromHex as _;

use crate::{TransportError, MAX_PSBT_BYTES};

/// The first five bytes of every PSBT, version 0 or 2: `psbt` then `0xff`.
pub const PSBT_MAGIC: [u8; 5] = *b"psbt\xff";

/// The most characters a single QR code holds in byte mode at version 40 with error correction L.
pub const SINGLE_QR_MAX_CHARS: usize = 2953;

const BASE64_MAGIC: &str = "cHNidP8";
const HEX_MAGIC: &str = "70736274ff";

/// Checks the magic and the size of a PSBT read from any transport.
pub(crate) fn checked(bytes: Vec<u8>) -> Result<Vec<u8>, TransportError> {
    if bytes.len() > MAX_PSBT_BYTES {
        return Err(TransportError::TooLarge { len: bytes.len(), limit: MAX_PSBT_BYTES });
    }
    if !bytes.starts_with(&PSBT_MAGIC) {
        return Err(TransportError::NotAPsbt);
    }
    Ok(bytes)
}

/// Reads a PSBT from the content of a file or of a paste: binary, base64 or hex, surrounding
/// white space ignored. The size is checked before decoding.
pub fn read_psbt(input: &[u8]) -> Result<Vec<u8>, TransportError> {
    if input.starts_with(&PSBT_MAGIC) {
        return checked(input.to_vec());
    }
    // Base64 is 4/3 and hex twice the size of the bytes: refuse a text that cannot decode within
    // the limit before decoding it.
    if input.len() > MAX_PSBT_BYTES * 2 + 1024 {
        return Err(TransportError::TooLarge { len: input.len(), limit: MAX_PSBT_BYTES });
    }
    let text = core::str::from_utf8(input).map_err(|_| TransportError::UnknownText)?;
    let text: String = text.split_whitespace().collect();
    if text.starts_with(BASE64_MAGIC) {
        let bytes = STANDARD.decode(text.as_bytes()).map_err(|_| TransportError::InvalidBase64)?;
        return checked(bytes);
    }
    if text.len() >= HEX_MAGIC.len() && text[..HEX_MAGIC.len()].eq_ignore_ascii_case(HEX_MAGIC) {
        let bytes = Vec::<u8>::from_hex(&text).map_err(|_| TransportError::InvalidHex)?;
        return checked(bytes);
    }
    Err(TransportError::UnknownText)
}

/// The base64 form of a PSBT.
pub fn to_base64(psbt: &[u8]) -> String {
    STANDARD.encode(psbt)
}

/// The base64 text of a PSBT short enough for a single QR code, or `None`.
pub fn single_qr_text(psbt: &[u8]) -> Option<String> {
    let text = to_base64(psbt);
    (text.len() <= SINGLE_QR_MAX_CHARS).then_some(text)
}
