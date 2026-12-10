#![no_main]
// Every input parser on arbitrary text: refuse or accept, never panic.
use bitcoin::Network;
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = bmk_inputs::descriptors::parse_descriptor(text, Network::Bitcoin, "d");
        let _ = bmk_inputs::descriptors::parse_descriptor_file(text, Network::Bitcoin, "f");
        let _ = bmk_inputs::xpub::parse_xpub(text, Network::Bitcoin, "x");
        let _ = bmk_inputs::addresses::parse_address_list(text, Network::Bitcoin, "a");
        let _ = bmk_inputs::disclosure::parse_signed_message(text, Network::Bitcoin, "m");
        let _ = bmk_inputs::coldcard::parse_coldcard_export(text, Network::Bitcoin, "c");
        let _ = bmk_inputs::coldcard_multisig::parse_coldcard_multisig(text, Network::Bitcoin, "s");
    }
});
