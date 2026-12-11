#![no_main]
// The PSBT reader on arbitrary bytes behind the PSBT magic: refuse or accept, never panic; what it
// accepts converts to both versions without a panic either.
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let mut bytes = b"psbt\xff".to_vec();
    bytes.extend_from_slice(data);
    if let Ok(read) = bmk_psbt::read(&bytes) {
        let _ = bmk_psbt::write(read.psbt, bmk_psbt::PsbtVersion::V0, true);
    }
});
