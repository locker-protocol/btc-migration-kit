//! A static XOR table: the XOR filter of Graf and Lemire ("Xor Filters: Faster
//! and Smaller Than Bloom and Cuckoo Filters", 2019), whose cells hold a
//! fingerprint of `fp_bits` and, when `value_bits > 0`, a value stored with the
//! key (here the height of the block that first published the commitment).
//!
//! A key that was added is always found, with its value (no false negative).
//! Another key is reported present with probability 2^-fp_bits; its value is
//! then meaningless. The table takes 3 * ceil((1.23 n + 32) / 3) cells.

pub struct XorTable {
    pub seed: u64,
    pub block_len: u32,
    pub fp_bits: u8,
    pub value_bits: u8,
    pub cells: Vec<u64>,
}

fn mask(bits: u8) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    }
}

/// MurmurHash3 64-bit finalizer.
fn mix(mut h: u64) -> u64 {
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    h = h.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    h ^= h >> 33;
    h
}

fn positions(h: u64, block_len: u32) -> [usize; 3] {
    let reduce = |x: u32| ((u64::from(x) * u64::from(block_len)) >> 32) as usize;
    let b = block_len as usize;
    [reduce(h as u32), b + reduce(h.rotate_left(21) as u32), 2 * b + reduce(h.rotate_left(42) as u32)]
}

fn fingerprint(h: u64, bits: u8) -> u64 {
    (h ^ (h >> 32)) & mask(bits)
}

impl XorTable {
    /// Builds the table. `keys` must be distinct; `values[i]` goes with `keys[i]`.
    pub fn build(keys: &[u64], values: &[u32], fp_bits: u8, value_bits: u8) -> XorTable {
        assert_eq!(keys.len(), values.len());
        assert!(fp_bits >= 1 && u32::from(fp_bits) + u32::from(value_bits) <= 64);
        let n = keys.len();
        let capacity = 32 + (1.23 * n as f64).ceil() as usize;
        let block_len = capacity.div_ceil(3) as u32;
        let total = 3 * block_len as usize;
        let mut seed: u64 = 0x6b30_5f78_6f72_0001;
        for _attempt in 0..100 {
            let hashes: Vec<u64> = keys.iter().map(|k| mix(k.wrapping_add(seed))).collect();
            let mut count = vec![0u32; total];
            let mut xor_index = vec![0u64; total];
            for (i, &h) in hashes.iter().enumerate() {
                for p in positions(h, block_len) {
                    count[p] += 1;
                    xor_index[p] ^= i as u64;
                }
            }
            let mut queue: Vec<usize> = (0..total).filter(|&p| count[p] == 1).collect();
            let mut stack: Vec<(usize, usize)> = Vec::with_capacity(n);
            while let Some(p) = queue.pop() {
                if count[p] != 1 {
                    continue;
                }
                let i = xor_index[p] as usize;
                stack.push((i, p));
                for q in positions(hashes[i], block_len) {
                    count[q] -= 1;
                    xor_index[q] ^= i as u64;
                    if count[q] == 1 {
                        queue.push(q);
                    }
                }
            }
            if stack.len() == n {
                let mut cells = vec![0u64; total];
                for &(i, p) in stack.iter().rev() {
                    let h = hashes[i];
                    let [a, b, c] = positions(h, block_len);
                    let target = fingerprint(h, fp_bits) | ((u64::from(values[i]) & mask(value_bits)) << fp_bits);
                    cells[p] = 0;
                    cells[p] = target ^ cells[a] ^ cells[b] ^ cells[c];
                }
                return XorTable { seed, block_len, fp_bits, value_bits, cells };
            }
            seed = mix(seed ^ 0x9e37_79b9_7f4a_7c15);
        }
        panic!("the XOR table could not be built in 100 attempts: are the keys distinct?");
    }

    /// The value stored with `key` if the table holds it (or, with probability
    /// 2^-fp_bits, if it does not).
    pub fn get(&self, key: u64) -> Option<u64> {
        let h = mix(key.wrapping_add(self.seed));
        let [a, b, c] = positions(h, self.block_len);
        let v = self.cells[a] ^ self.cells[b] ^ self.cells[c];
        if v & mask(self.fp_bits) == fingerprint(h, self.fp_bits) {
            Some((v >> self.fp_bits) & mask(self.value_bits))
        } else {
            None
        }
    }

    /// Bytes per cell when serialized.
    pub fn cell_bytes(&self) -> usize {
        (usize::from(self.fp_bits) + usize::from(self.value_bits)).div_ceil(8)
    }

    /// Serialized size of the cells.
    pub fn cells_len(&self) -> usize {
        self.cells.len() * self.cell_bytes()
    }

    pub fn write_cells(&self, out: &mut Vec<u8>) {
        let w = self.cell_bytes();
        out.reserve(self.cells.len() * w);
        for c in &self.cells {
            out.extend_from_slice(&c.to_le_bytes()[..w]);
        }
    }

    pub fn read_cells(bytes: &[u8], count: usize, fp_bits: u8, value_bits: u8) -> Option<Vec<u64>> {
        let w = (usize::from(fp_bits) + usize::from(value_bits)).div_ceil(8);
        if bytes.len() != count * w {
            return None;
        }
        Some(
            bytes
                .chunks_exact(w)
                .map(|ch| {
                    let mut le = [0u8; 8];
                    le[..w].copy_from_slice(ch);
                    u64::from_le_bytes(le)
                })
                .collect(),
        )
    }
}

/// A small deterministic generator for the benchmark (xorshift64*).
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
}
