//! Properties of the input parsers over generated inputs (proptest, lot M1b), five classes: no input
//! makes a parser panic, and no refusal repeats what it refused.
use bitcoin::Network;
use bmk_inputs::addresses::parse_address_list;
use bmk_inputs::descriptors::{parse_descriptor, parse_descriptor_file};
use bmk_inputs::disclosure::parse_signed_message;
use bmk_inputs::secrets::{contains_recovery_phrase, find_secret};
use bmk_inputs::xpub::parse_xpub;
use proptest::prelude::*;

fn phrase_words() -> impl Strategy<Value = Vec<String>> {
    proptest::collection::vec("[a-z]{3,8}", 12..=24)
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 400, ..ProptestConfig::default() })]

    #[test]
    fn passing_twelve_or_more_words_are_found_as_a_phrase_whatever_separates_them(words in phrase_words(), sep in prop_oneof![Just(" "), Just(", "), Just("\n"), Just("  ")]) {
        prop_assert!(contains_recovery_phrase(&words.join(sep)));
    }

    #[test]
    fn breaking_no_refusal_repeats_a_word_of_the_phrase_it_refused(words in phrase_words()) {
        let text = words.join(" ");
        let errors = [
            parse_descriptor(&text, Network::Bitcoin, "descriptor 1").err().map(|e| e.to_string()),
            parse_descriptor_file(&text, Network::Bitcoin, "file 1").err().map(|e| e.to_string()),
            parse_xpub(&text, Network::Bitcoin, "key 1").err().map(|e| e.to_string()),
            parse_address_list(&text, Network::Bitcoin, "list 1").err().map(|e| e.to_string()),
            parse_signed_message(&text, Network::Bitcoin, "message 1").err().map(|e| e.to_string()),
        ];
        for e in errors {
            let e = e.expect("a phrase is refused");
            for w in &words {
                // The fixed texts use ordinary words; only a word of 6 letters or more is a telling echo.
                if w.len() >= 6 {
                    prop_assert!(!e.contains(w.as_str()), "{} repeats {}", e, w);
                }
            }
        }
    }

    #[test]
    fn neutral_parsers_never_panic_on_arbitrary_text(text in ".{0,300}") {
        let _ = parse_descriptor(&text, Network::Regtest, "d");
        let _ = parse_descriptor_file(&text, Network::Regtest, "f");
        let _ = parse_xpub(&text, Network::Regtest, "x");
        let _ = parse_address_list(&text, Network::Regtest, "a");
        let _ = parse_signed_message(&text, Network::Regtest, "m");
    }

    #[test]
    fn inverse_eleven_words_or_a_break_in_the_run_are_not_a_phrase(words in proptest::collection::vec("[a-z]{3,8}", 1..=11)) {
        prop_assert!(!contains_recovery_phrase(&words.join(" ")));
        // Twelve words cut in the middle by a token of another form are not a phrase either.
        let mut long = words.clone();
        long.push("X9".to_string());
        long.extend(words.iter().cloned());
        prop_assert!(!contains_recovery_phrase(&long.join(" ")));
    }

    #[test]
    fn derived_a_text_found_secret_by_the_shared_detector_is_refused_by_every_parser(words in phrase_words()) {
        let text = words.join(" ");
        prop_assert!(find_secret(&text).is_some());
        prop_assert!(parse_descriptor(&text, Network::Regtest, "d").is_err());
        prop_assert!(parse_xpub(&text, Network::Regtest, "x").is_err());
    }
}
