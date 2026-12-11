//! Moving a PSBT between the kit and a signer: a file or a pasted text (binary, base64 or hex),
//! an animated UR QR code (`ur:psbt`, and the deprecated `ur:crypto-psbt` many signers still use)
//! or an animated BBQr QR code. A single short PSBT can also travel as one QR code of base64 text.
//!
//! The transport only carries bytes: it checks the PSBT magic and the size, never the content.
//! Reading and checking a PSBT is the job of the PSBT crate.
//!
//! Every decoder is bounded before it allocates. A UR frame announces how many fragments the
//! message has, and the fountain decoder sizes its tables by that number: a single frame that
//! announces millions of fragments made a JavaScript decoder allocate 144 MB. Each frame is read
//! here first, and refused above [`UR_MAX_PARTS`]. BBQr numbers its parts on two base-36 digits
//! (at most 1,295) and caps its decompression at 16 MiB; the result is then held to
//! [`MAX_PSBT_BYTES`] like any other.

mod bbqr_qr;
mod error;
mod text;
mod ur_qr;

pub use bbqr_qr::{bbqr_encode, BbqrDecoder, BbqrEncoding};
pub use error::TransportError;
pub use text::{read_psbt, single_qr_text, to_base64, PSBT_MAGIC, SINGLE_QR_MAX_CHARS};
pub use ur_qr::{ur_encode, UrDecoder, UrType, UR_MAX_PARTS};

/// The largest PSBT the kit accepts from any transport: 4 MB. A PSBT of a migration carries, for
/// every input, the full previous transaction (so that a signer can check the amount of a
/// segwit v0 input); a standard transaction weighs at most 400,000 weight units, so this leaves
/// room for about ten of the largest ones, and far more of the usual ones.
pub const MAX_PSBT_BYTES: usize = 4_000_000;

/// Where a decoder stands after a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Progress {
    /// More frames are needed.
    InProgress {
        /// Frames received so far, duplicates included.
        received: usize,
        /// Fragments (UR) or parts (BBQr) the message has.
        expected: usize,
    },
    /// The message is complete.
    Complete,
}
