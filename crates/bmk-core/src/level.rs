//! The four exposure levels of BIP 362 and the action keys of its Appendix A.

use core::fmt;
use core::str::FromStr;

use serde::{Deserialize, Serialize};

/// Exposure level of one unspent output (BIP 362, "Exposure Levels").
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Level {
    /// A public key the output depends on is on the chain (BIP 360 long exposure).
    #[serde(rename = "EXPOSED_AT_REST")]
    ExposedAtRest,
    /// The output commits only to a hash, and the derived condition was checked
    /// against every confirmed transaction and is not met (BIP 360 short exposure).
    #[serde(rename = "EXPOSED_ON_SPEND")]
    ExposedOnSpend,
    /// Reserved for output types that require a post-quantum signature on every
    /// spending path. No output type known to this implementation qualifies.
    #[serde(rename = "NOT_EXPOSED")]
    NotExposed,
    /// The data establish no other level (fail-closed rule).
    #[serde(rename = "UNDETERMINED")]
    Undetermined,
}

impl Level {
    /// The four levels, in the order reports list them.
    pub const ALL: [Level; 4] = [Level::ExposedAtRest, Level::ExposedOnSpend, Level::NotExposed, Level::Undetermined];

    /// The level's name as written in BIP 362.
    pub fn as_str(self) -> &'static str {
        match self {
            Level::ExposedAtRest => "EXPOSED_AT_REST",
            Level::ExposedOnSpend => "EXPOSED_ON_SPEND",
            Level::NotExposed => "NOT_EXPOSED",
            Level::Undetermined => "UNDETERMINED",
        }
    }

    /// The minimum action key of BIP 362 Appendix A for this level.
    pub fn action(self) -> Action {
        match self {
            Level::ExposedAtRest => Action::Migrate,
            Level::ExposedOnSpend => Action::SweepWhenSpending,
            Level::NotExposed => Action::NoAction,
            Level::Undetermined => Action::Migrate,
        }
    }
}

impl fmt::Display for Level {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error returned when a string names no level.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnknownLevel;

impl fmt::Display for UnknownLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("unknown exposure level")
    }
}

impl std::error::Error for UnknownLevel {}

impl FromStr for Level {
    type Err = UnknownLevel;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Level::ALL.into_iter().find(|level| level.as_str() == s).ok_or(UnknownLevel)
    }
}

/// Action key of BIP 362 Appendix A.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Action {
    /// Move the funds to an output that is not exposed at rest.
    #[serde(rename = "MIGRATE")]
    Migrate,
    /// Stop giving out the address; when spending, spend every output with the
    /// same `scriptPubKey` in one transaction.
    #[serde(rename = "SWEEP_WHEN_SPENDING")]
    SweepWhenSpending,
    /// No action (only for `NOT_EXPOSED`).
    #[serde(rename = "NONE")]
    NoAction,
}

impl Action {
    /// The action key as written in BIP 362 Appendix A.
    pub fn as_str(self) -> &'static str {
        match self {
            Action::Migrate => "MIGRATE",
            Action::SweepWhenSpending => "SWEEP_WHEN_SPENDING",
            Action::NoAction => "NONE",
        }
    }
}

impl fmt::Display for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
