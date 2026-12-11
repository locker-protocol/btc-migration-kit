#![no_main]
// Every PSBT transport decoder on arbitrary input: refuse or accept, never panic, never allocate by
// an announced count beyond its bound.
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = bmk_transport::read_psbt(data);
    if let Ok(text) = std::str::from_utf8(data) {
        let mut ur = bmk_transport::UrDecoder::new();
        let mut bbqr = bmk_transport::BbqrDecoder::new();
        for frame in text.lines() {
            let _ = ur.receive(frame);
            let _ = bbqr.receive(frame);
        }
        let _ = ur.message();
    }
});
