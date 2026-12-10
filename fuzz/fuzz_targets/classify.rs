#![no_main]
// Script recognition and classification of arbitrary scripts, and evidence extraction from
// arbitrary transactions: never a panic, never NOT_EXPOSED.
use bitcoin::{Network, ScriptBuf, Transaction};
use bmk_core::facts::{ChainTip, History};
use bmk_core::{classify, EvidenceIndex, Level};
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let tip = ChainTip { height: 1, hash: bitcoin::BlockHash::from_raw_hash(bitcoin::hashes::Hash::all_zeros()) };
    let mut index = EvidenceIndex::new(Network::Regtest, tip, History::Complete, false);
    if let Ok(tx) = bitcoin::consensus::deserialize::<Transaction>(data) {
        let prevouts: Vec<Option<&bitcoin::Script>> = tx.input.iter().map(|_| None).collect();
        let _ = index.add_transaction(&tx, &prevouts, None);
    }
    let c = classify(&ScriptBuf::from_bytes(data.to_vec()), &index);
    assert_ne!(c.level, Level::NotExposed);
});
