//! What each signer of the test bench reads, as far as known on 2026-12-08.
//!
//! Every row says where its facts come from. Rows without a verified source keep the safe default
//! (PSBT version 0, the deprecated `crypto-psbt` UR type that older firmware reads), until the
//! bench (lot M2f) measures them on the device.

use crate::PsbtVersion;

/// A signer the kit prepares a PSBT for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signer {
    /// Coldcard Q: a camera, BBQr, a microSD slot.
    ColdcardQ,
    /// Coldcard Mk4 or Mk5: no camera; microSD or NFC.
    ColdcardMk4,
    /// Keystone 3 Pro.
    Keystone3Pro,
    /// Foundation Passport.
    Passport,
    /// Blockstream Jade or Jade Plus.
    Jade,
    /// SeedSigner.
    SeedSigner,
    /// Krux.
    Krux,
    /// Sparrow Wallet (software).
    Sparrow,
    /// Bitcoin Core 32 (software).
    BitcoinCore,
}

/// How a signer best receives a PSBT by camera.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QrPreference {
    /// Animated UR of type `crypto-psbt` (deprecated, read by older firmware).
    UrCryptoPsbt,
    /// Animated BBQr.
    Bbqr,
    /// No camera: a file only.
    FileOnly,
}

/// Where a row's facts come from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignerSource {
    /// Read in the signer's source or release notes.
    Source,
    /// Read on the signer's or a format's public page.
    Page,
    /// Not verified: the safe default until the bench measures it.
    Unverified,
}

impl Signer {
    /// Every signer of the bench.
    pub const ALL: [Signer; 9] = [
        Signer::ColdcardQ,
        Signer::ColdcardMk4,
        Signer::Keystone3Pro,
        Signer::Passport,
        Signer::Jade,
        Signer::SeedSigner,
        Signer::Krux,
        Signer::Sparrow,
        Signer::BitcoinCore,
    ];

    /// The name the command line takes.
    pub fn name(self) -> &'static str {
        match self {
            Self::ColdcardQ => "coldcard-q",
            Self::ColdcardMk4 => "coldcard-mk4",
            Self::Keystone3Pro => "keystone-3-pro",
            Self::Passport => "passport",
            Self::Jade => "jade",
            Self::SeedSigner => "seedsigner",
            Self::Krux => "krux",
            Self::Sparrow => "sparrow",
            Self::BitcoinCore => "bitcoin-core",
        }
    }

    /// The signer of a command line name.
    pub fn from_name(name: &str) -> Option<Signer> {
        Self::ALL.into_iter().find(|s| s.name() == name)
    }

    /// The PSBT version written for this signer: version 0 for every one. Coldcard reads version 2
    /// (release notes) and Bitcoin Core 32 both, but version 0 loses nothing for a migration plan
    /// (no per-input lock time) and is what every other signer reads.
    pub fn psbt_version(self) -> PsbtVersion {
        PsbtVersion::V0
    }

    /// How the PSBT travels by camera to this signer.
    pub fn qr(self) -> QrPreference {
        match self {
            Self::ColdcardQ | Self::Krux => QrPreference::Bbqr,
            Self::ColdcardMk4 | Self::BitcoinCore => QrPreference::FileOnly,
            Self::Keystone3Pro | Self::Passport | Self::Jade | Self::SeedSigner | Self::Sparrow => {
                QrPreference::UrCryptoPsbt
            }
        }
    }

    /// Where the facts of [`Self::qr`] come from.
    pub fn source(self) -> SignerSource {
        match self {
            // bbqr.org lists Coldcard Q and Krux (display and read) and SeedSigner (read only).
            Self::ColdcardQ | Self::Krux => SignerSource::Page,
            // Coldcard's release notes; Bitcoin Core's PSBT RPCs.
            Self::ColdcardMk4 | Self::BitcoinCore => SignerSource::Source,
            Self::Sparrow => SignerSource::Page,
            Self::Keystone3Pro | Self::Passport | Self::Jade | Self::SeedSigner => SignerSource::Unverified,
        }
    }
}
