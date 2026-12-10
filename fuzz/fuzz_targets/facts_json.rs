#![no_main]
// The facts parser on arbitrary bytes: it must refuse or accept, never panic.
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = bmk_core::facts_json::parse_facts(text);
    }
});
