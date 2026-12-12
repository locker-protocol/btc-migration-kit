//! The operations of the migration kit on values in memory: the scan ([`scan`]), the plan, the
//! PSBTs, the finalization and the check after the migration ([`migrate`]), and the custodian's
//! check ([`custody`]). The `bmk` command reads its files and calls them; the local API (lot M4c)
//! receives the same texts and calls the same functions, so both give the same results.
//!
//! No I/O: every input is a text or a value, every output a value. A refusal carries the exit
//! code the command gives it (the codes of `bmk`, documented there) and a message that names no
//! path.

#![forbid(unsafe_code)]

pub mod custody;
pub mod migrate;
pub mod scan;

pub const EXIT_INTERNAL: u8 = 1;
pub const EXIT_USAGE: u8 = 2;
pub const EXIT_INPUT: u8 = 3;
pub const EXIT_FACTS: u8 = 4;
pub const EXIT_OUTPUT: u8 = 5;
/// A check before or after the broadcast failed.
pub const EXIT_CHECKS: u8 = 7;

/// A refusal: the exit code of `bmk` and the message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failure {
    pub code: u8,
    pub message: String,
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

pub fn fail(code: u8, message: impl Into<String>) -> Failure {
    Failure { code, message: message.into() }
}

pub fn input_error(e: impl std::fmt::Display) -> Failure {
    fail(EXIT_INPUT, format!("input refused: {e}"))
}

/// A JSON text read as a value; the error names the line and column, never the content.
pub fn json_text(text: &str, what: &str, code: u8) -> Result<serde_json::Value, Failure> {
    serde_json::from_str(text)
        .map_err(|e| fail(code, format!("the {what} is not JSON (line {}, column {})", e.line(), e.column())))
}
