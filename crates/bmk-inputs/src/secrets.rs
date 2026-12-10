//! Detection of secrets given where public data is expected, so that they are
//! refused before any parsing and never repeated.
//!
//! Two kinds are recognized by their form:
//!
//! * private key material: an extended private key (BIP 32 and SLIP-132
//!   versions) or a WIF private key;
//! * a recovery phrase: 12 or more words in a row, each of 3 to 8 ASCII
//!   letters written in lowercase, in capitals or with a capital first letter,
//!   whatever separates them (spaces, commas, numbering). Every word of the
//!   BIP 39 English list has that form, and no descriptor, extended key,
//!   address or signature has twelve of them in a row.
//!
//! Error messages elsewhere in this crate are fixed texts: no parser's own
//! message is shown, since it may quote the input.

use bitcoin::PrivateKey;

/// Version prefixes of BIP 32 and SLIP-132 extended private keys.
const XPRV_PREFIXES: [&str; 10] = ["xprv", "tprv", "yprv", "zprv", "uprv", "vprv", "Yprv", "Zprv", "Uprv", "Vprv"];

/// Fewest words in a row that count as a recovery phrase (BIP 39 phrases have
/// 12 to 24 words).
pub const PHRASE_WORDS: usize = 12;

/// A secret found in an input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Secret {
    /// An extended private key or a WIF private key.
    PrivateKey,
    /// What looks like a recovery phrase.
    RecoveryPhrase,
}

impl Secret {
    /// A fixed description, to complete an error message.
    pub fn refusal(self) -> &'static str {
        match self {
            Secret::PrivateKey => {
                "contains private key material; only public data are accepted, nothing was parsed, and the text is \
                 not repeated here"
            }
            Secret::RecoveryPhrase => {
                "looks like a recovery phrase (12 or more words); only public data are accepted, nothing was parsed, \
                 and the text is not repeated here"
            }
        }
    }
}

fn is_base58(c: char) -> bool {
    c.is_ascii_alphanumeric() && !matches!(c, '0' | 'O' | 'I' | 'l')
}

/// Whether `text` contains an extended private key or a WIF private key.
///
/// The check looks at every run of base58 characters: a run that starts with
/// an extended private key prefix, or that decodes as a WIF private key, is
/// private key material.
pub fn contains_private_key(text: &str) -> bool {
    text.split(|c: char| !is_base58(c)).any(|token| {
        (token.len() >= 100 && XPRV_PREFIXES.iter().any(|p| token.starts_with(p)))
            || ((51..=52).contains(&token.len()) && PrivateKey::from_wif(token).is_ok())
    })
}

/// Whether `token` has the form of a word of a recovery phrase: 3 to 8 ASCII
/// letters, all lowercase, all capitals, or a capital and then lowercase.
pub fn is_phrase_word(token: &str) -> bool {
    let bytes = token.as_bytes();
    if !(3..=8).contains(&bytes.len()) || !bytes.iter().all(u8::is_ascii_alphabetic) {
        return false;
    }
    bytes.iter().all(u8::is_ascii_lowercase)
        || bytes.iter().all(u8::is_ascii_uppercase)
        || bytes[1..].iter().all(u8::is_ascii_lowercase)
}

/// Whether `text` contains what looks like a recovery phrase: [`PHRASE_WORDS`]
/// or more consecutive runs of ASCII letters that each pass
/// [`is_phrase_word`]. A run of letters of another form (too short, too long,
/// mixed case) breaks the sequence; anything that is not a letter separates.
pub fn contains_recovery_phrase(text: &str) -> bool {
    let mut words = 0usize;
    for token in text.split(|c: char| !c.is_ascii_alphabetic()).filter(|t| !t.is_empty()) {
        if is_phrase_word(token) {
            words += 1;
            if words >= PHRASE_WORDS {
                return true;
            }
        } else {
            words = 0;
        }
    }
    false
}

/// The first kind of secret found in `text`, private key material first.
pub fn find_secret(text: &str) -> Option<Secret> {
    if contains_private_key(text) {
        Some(Secret::PrivateKey)
    } else if contains_recovery_phrase(text) {
        Some(Secret::RecoveryPhrase)
    } else {
        None
    }
}

/// Whether a list of separate arguments holds a secret: one argument that
/// does, or [`PHRASE_WORDS`] or more arguments in a row that are each one
/// phrase word (a phrase typed without quotes).
pub fn arguments_hold_secret<S: AsRef<str>>(arguments: &[S]) -> bool {
    let mut words = 0usize;
    for argument in arguments {
        let a = argument.as_ref();
        if find_secret(a).is_some() {
            return true;
        }
        if is_phrase_word(a) {
            words += 1;
            if words >= PHRASE_WORDS {
                return true;
            }
        } else {
            words = 0;
        }
    }
    false
}
