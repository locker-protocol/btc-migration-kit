//! The compact filter (lot K2): every entry found with its height, malformed files refused, the
//! same entries giving the same bytes, absent commitments rarely reported, and the file's size and
//! keys as documented.

use std::collections::BTreeMap;

use bitcoin::hashes::Hash;
use bitcoin::{BlockHash, Network};
use bmk_core::facts::Lookup;
use bmk_sources::filter::{lookup_key, FilterFile, FuseTable, HEIGHT_BITS};

/// xorshift64*: a deterministic stream for the tests.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn lookup(&mut self) -> Lookup {
        let mut bytes = [0u8; 32];
        for chunk in bytes.chunks_mut(8) {
            chunk.copy_from_slice(&self.next().to_le_bytes());
        }
        let h20: [u8; 20] = bytes[..20].try_into().expect("20");
        match self.next() % 6 {
            0 => Lookup::KeyHash(h20),
            1 => Lookup::WrappedKeyHash(h20),
            2 => Lookup::ScriptHash(h20),
            3 => Lookup::WrappedScriptHash(h20),
            4 => Lookup::ScriptSha256(bytes),
            _ => Lookup::TapNode(bytes),
        }
    }
}

fn hashes(blocks: u32) -> Vec<BlockHash> {
    (0..blocks).map(|i| BlockHash::from_byte_array([(i % 251) as u8; 32])).collect()
}

fn entries(n: usize, seed: u64, last: u32) -> BTreeMap<Lookup, u32> {
    let mut rng = Rng(seed);
    let mut out = BTreeMap::new();
    while out.len() < n {
        let l = rng.lookup();
        out.insert(l, (rng.next() % u64::from(last + 1)) as u32);
    }
    out
}

#[test]
fn passing_every_entry_is_found_with_its_height_before_and_after_the_file() {
    for (n, fp_bits) in [(0usize, 8u8), (1, 8), (2, 16), (37, 8), (10_000, 8), (10_000, 16)] {
        let e = entries(n, 7 + n as u64, 999);
        let file = FilterFile::build(Network::Regtest, &e, hashes(1000), fp_bits).expect("built");
        assert_eq!(file.entries, n as u64);
        let read = FilterFile::from_bytes(&file.to_bytes()).expect("read back");
        assert_eq!(read, file);
        for (l, h) in &e {
            assert_eq!(file.lookup(l), Some(*h), "{n} entries, {fp_bits} bits: {l:?}");
            assert_eq!(read.lookup(l), Some(*h));
        }
        assert_eq!(read.hash_at(999), Some(hashes(1000)[999]));
        assert_eq!(read.hash_at(1000), None);
    }
}

#[test]
fn breaking_malformed_files_and_impossible_builds_are_refused_without_a_panic() {
    let e = entries(50, 3, 9);
    let good = FilterFile::build(Network::Regtest, &e, hashes(10), 8).expect("built").to_bytes();
    // Every truncation, and one trailing byte.
    for len in 0..good.len() {
        assert!(FilterFile::from_bytes(&good[..len]).is_err(), "truncated to {len}");
    }
    let mut longer = good.clone();
    longer.push(0);
    assert!(FilterFile::from_bytes(&longer).unwrap_err().contains("trailing"));
    // The magic, the network, the widths, the geometry.
    let name_len = usize::from(good[8]);
    let widths = 9 + name_len;
    let geometry = widths + 2 + 16;
    let cases: Vec<(usize, u8, &str)> = vec![
        (0, b'X', "magic"),
        (9, b'z', "network"),
        (widths, 12, "width"),
        (widths + 1, 23, "width"),
        (geometry, good[geometry] ^ 1, "geometry"),
        (geometry + 8, good[geometry + 8] ^ 1, "geometry"),
    ];
    for (at, byte, says) in cases {
        let mut bad = good.clone();
        bad[at] = byte;
        let err = FilterFile::from_bytes(&bad).expect_err(says);
        assert!(err.contains(says), "byte {at}: {err}");
    }
    // A height past the last block, no block at all, two entries on one key, a wide value.
    let mut past = entries(5, 4, 9);
    past.insert(Lookup::KeyHash([1; 20]), 10);
    assert!(FilterFile::build(Network::Regtest, &past, hashes(10), 8).unwrap_err().contains("past the filter"));
    assert!(FilterFile::build(Network::Regtest, &BTreeMap::new(), Vec::new(), 8).is_err());
    assert!(FilterFile::build(Network::Regtest, &e, hashes(10), 12).is_err());
    assert!(FuseTable::build(&[5, 6, 5], &[1, 2, 3], 8).unwrap_err().contains("share a key"));
    assert!(FuseTable::build(&[5], &[1 << HEIGHT_BITS], 8).is_err());
}

#[test]
fn neutral_the_same_entries_give_the_same_bytes_and_the_entries_are_not_changed() {
    let e = entries(5_000, 11, 499);
    let before = e.clone();
    let a = FilterFile::build(Network::Signet, &e, hashes(500), 8).expect("a").to_bytes();
    let b = FilterFile::build(Network::Signet, &e, hashes(500), 8).expect("b").to_bytes();
    assert_eq!(a, b);
    assert_eq!(e, before);
}

#[test]
fn inverse_absent_commitments_are_rarely_reported_and_never_as_a_valid_height_more_often() {
    let present = entries(20_000, 21, 99);
    for (fp_bits, max_hits) in [(8u8, 700usize), (16, 10)] {
        let file = FilterFile::build(Network::Regtest, &present, hashes(100), fp_bits).expect("built");
        let mut rng = Rng(99);
        let mut hits = 0;
        let mut tried = 0;
        while tried < 100_000 {
            let l = rng.lookup();
            if present.contains_key(&l) {
                continue;
            }
            tried += 1;
            if file.lookup(&l).is_some() {
                hits += 1;
            }
        }
        // 1/256 of 100,000 is 391 for 8 bits; 1/65,536 is 1.5 for 16 bits.
        assert!(hits <= max_hits, "{fp_bits} bits: {hits} false positives in {tried}");
        if fp_bits == 8 {
            assert!(hits >= 250, "8 bits: {hits} false positives, fewer than the fingerprint allows");
        }
    }
}

#[test]
fn derived_size_keys_and_salt_are_those_of_the_format() {
    let n = 100_000;
    let e = entries(n, 5, 0);
    let file = FilterFile::build(Network::Bitcoin, &e, hashes(1), 8).expect("built");
    let bytes = file.to_bytes();
    let header = 8 + 1 + "bitcoin".len() + 2 + 16 + 12 + 8 + 4 + 4;
    assert_eq!(bytes.len(), header + 32 + file.table.cells.len() * 4);
    let ratio = file.table.cells.len() as f64 / n as f64;
    assert!(ratio < 1.2, "{ratio} cells per entry");
    // Every entry at height 0, so every present lookup gives 0.
    assert!(e.keys().all(|l| file.lookup(l) == Some(0)));
    // The key is SHA256(salt || kind || commitment): the kind and the salt change it.
    let h = [7u8; 20];
    assert_ne!(lookup_key(0, &Lookup::KeyHash(h)), lookup_key(0, &Lookup::ScriptHash(h)));
    assert_ne!(lookup_key(0, &Lookup::KeyHash(h)), lookup_key(1, &Lookup::KeyHash(h)));
    let mut data = vec![0u8; 8];
    data.push(1);
    data.extend_from_slice(&h);
    let digest = bitcoin::hashes::sha256::Hash::hash(&data).to_byte_array();
    assert_eq!(lookup_key(0, &Lookup::KeyHash(h)), u64::from_le_bytes(digest[..8].try_into().expect("8")));
}

#[test]
fn derived_two_commitments_sharing_a_key_make_the_build_take_the_next_salt() {
    let e = entries(100, 8, 9);
    let first = *e.keys().next().expect("an entry");
    let second = *e.keys().nth(1).expect("two entries");
    // Under salts 0 and 1 the first two commitments share a key; under salt 2 every key differs.
    let colliding = |salt: u64, l: &Lookup| {
        if salt < 2 && *l == second {
            lookup_key(salt, &first)
        } else {
            lookup_key(salt, l)
        }
    };
    let file = FilterFile::build_keyed(Network::Regtest, &e, 0, None, hashes(10), 8, colliding).expect("built");
    assert_eq!(file.salt, 2);
    assert!(e.iter().all(|(l, h)| file.lookup(l) == Some(*h)));
    // Without a collision the first salt is kept.
    assert_eq!(FilterFile::build(Network::Regtest, &e, hashes(10), 8).expect("built").salt, 0);
    // A key function that always collides exhausts the salts.
    let always = |_: u64, _: &Lookup| 7u64;
    assert!(FilterFile::build_keyed(Network::Regtest, &e, 0, None, hashes(10), 8, always)
        .unwrap_err()
        .contains("salt"));
}

#[test]
fn breaking_an_update_file_round_trips_with_its_anchor_and_a_malformed_one_is_refused() {
    let e = entries(30, 12, 14);
    let anchor = BlockHash::from_byte_array([0xaa; 32]);
    let update = FilterFile::build_update(Network::Regtest, &e, 10, anchor, hashes(5), 8).expect("update");
    assert_eq!((update.first, update.last, update.anchor), (10, 14, Some(anchor)));
    let bytes = update.to_bytes();
    assert_eq!(FilterFile::from_bytes(&bytes).expect("read"), update);
    assert_eq!(update.hash_at(9), None);
    assert_eq!(update.hash_at(10), Some(hashes(5)[0]));
    assert_eq!(update.hash_at(15), None);
    for len in 0..bytes.len() {
        assert!(FilterFile::from_bytes(&bytes[..len]).is_err(), "truncated to {len}");
    }
    // The first and last heights swapped: the last below the first.
    let name_len = usize::from(bytes[8]);
    let first_at = 9 + name_len + 2 + 16 + 12 + 8;
    let mut swapped = bytes.clone();
    swapped[first_at..first_at + 4].copy_from_slice(&14u32.to_le_bytes());
    swapped[first_at + 4..first_at + 8].copy_from_slice(&10u32.to_le_bytes());
    assert!(FilterFile::from_bytes(&swapped).unwrap_err().contains("below its first"));
    // An update from block 0, a base with an anchor, an entry past the update's last block.
    assert!(FilterFile::build_update(Network::Regtest, &e, 0, anchor, hashes(5), 8).is_err());
    assert!(FilterFile::build_keyed(Network::Regtest, &e, 0, Some(anchor), hashes(15), 8, lookup_key).is_err());
    assert!(FilterFile::build_update(Network::Regtest, &e, 10, anchor, hashes(4), 8).unwrap_err().contains("past"));
}
