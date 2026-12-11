# POC-K0: the scan without a node

Prototype, not part of the kit's workspace. It uses `bmk-core`, `bmk-inputs` and `bmk-scan` by
path and changes none of them. Two paths, end to end, on signet:

1. **Light mode.** The kit's `scan` fed by two public Esplora servers (mempool.space and
   blockstream.info). The first answers, the second is asked the same questions and compared.
   The answers become a `chain-facts/1` file (`history: partial`) that the kit's own parser,
   scan and report handle unchanged. The report names the server that answered and the one
   that cross-checked (`facts.source`), and warns that both saw every address.
2. **Filter mode.** A block range read once (raw blocks, each checked against its hash, its
   parent, its Merkle root and its witness commitment), every BIP 362 commitment it publishes
   put into a compact filter, the same addresses checked locally with the kit's own classifier.
   A hit is confirmed by one targeted read: the block whose height the filter stores with the
   commitment. No request names an address, a script or a hash.

## Replay

```
K0_DATA=/some/dir sh pocs/poc-k0/smoke.sh
```

Needs cargo and jq, and network access to the two signet servers. The first run reads 500
signet blocks (about 52 MB; 12 minutes on 2026-12-08 at the client's polite pace); later runs
take the cache and finish in about 30 seconds. `K0_IP=v4` (the script's default) skips IPv6:
on the machine of this run, IPv6 to mempool.space stalled each new connection for 30 seconds.

Commands, one by one: `k0 blocks`, `k0 build-filter`, `k0 pick` (how the addresses were
chosen), `k0 light-scan`, `k0 check`, `k0 bench`; see `src/main.rs`.

## What the run of 2026-12-08 showed

Addresses (`addresses-signet.txt`), chosen by `k0 pick` from the outputs of blocks 333800 to
334299 and checked on mempool.space that day:

| Address kind | Light mode (servers) | Filter mode (local) |
| --- | --- | --- |
| P2WPKH spent from, funded again (10 outputs) | `EXPOSED_AT_REST`: spend count 40, key in the listed spend | `EXPOSED_AT_REST`: key hash present, confirmed in block 334134 (tx `c32f34bb...`) |
| P2WSH spent from (1 output) | `EXPOSED_AT_REST`: spend count 20, script revealed | `EXPOSED_AT_REST`: script SHA256 present, confirmed in block 334144 |
| P2WPKH never spent (1 output) | `UNDETERMINED` (partial history) | `UNDETERMINED`: absent from the filter, which covers 500 blocks only |
| P2WPKH never spent, key published elsewhere (3 outputs) | `UNDETERMINED`: the servers cannot see it | `EXPOSED_AT_REST`: the key is the internal key and the leaf key of an inscription reveal (tx `233effae...`, block 334236) that paid this address 546 sats |
| P2TR (1 output) | `EXPOSED_AT_REST`, structural | `EXPOSED_AT_REST`, structural, no lookup |

The fourth row is the case that separates the modes: a common inscription pattern publishes
the receiving key in the reveal's control block, and an address-indexed server shows the
address as never spent.

Note of 2026-12-11 (lot M2h). The light mode of this POC lists only the transactions that spend
from each address, not those that fund it. The kit's own light modes (`bmk-facts light` over
Electrum, `bmk-facts esplora`) list the whole confirmed history, funding transactions included:
read from mempool.space at block 334782, this address comes out `EXPOSED_AT_REST`
(`derived_published_key`), from the reveal `233effae...` itself, which pays the address and
whose control block holds the internal key `2ba966f0...` (HASH160 of `02 || key` is the
address's program). So the fourth row separates the modes only when the publishing transaction
is not in the address's history; here it is, and an address-indexed server sees it as soon as the
funding transactions are read. The checks of `smoke.sh` describe this POC's reader and stay as
they are.

Light mode: 16 outputs (12 `EXPOSED_AT_REST`, 4 `UNDETERMINED`, none `EXPOSED_ON_SPEND`); both
servers agreed on the tip and on every address (counts and unspent outputs); mempool.space got
22 requests (7.2 MB: a busy address's history pages are large), blockstream.info 13.

Filter mode: 3 block reads (387 KB), each asked by block hash; the self-check finds no request
carrying an address or a commitment.

### The filter

* Content: for each published key, the HASH160 of its six encodings and their P2SH-P2WPKH
  wrapping (12); for each revealed script, HASH160, P2SH-P2WSH wrapping and SHA256 (3); for each
  revealed leaf, the leaf and branch hashes. These are the kit's `Lookup` values, computed from
  the kit's own extraction. Each cell holds an 8-bit fingerprint and the 24-bit height of the
  first publishing block.
* Structure: an XOR filter (Graf and Lemire 2019), 1.23 cells per entry. A binary fuse filter
  (Graf and Lemire 2022) needs about 1.125: some 9 % smaller, not measured here.
* The range: 500 blocks, 105,756 transactions, 43,754 distinct keys, 876 scripts, 55,301 leaf
  reveals, 543,371 entries (5.1 per transaction). File: 2,689,561 bytes (cells, plus the 500
  block hashes a confirming read is checked against). Built in 0.06 s; the same bytes on every
  build (SHA-256 `dd454f53...`).
* Spent outputs' scripts are not in raw blocks. Each block's commitments are computed from that
  block alone (its own outputs, and the type of the others inferred from the shape of the
  spend), exactly as the confirming read computes them, so a member is always found again. On
  the 59,612 transactions whose spent outputs were also known from earlier blocks of the range,
  the inferred and the known scripts gave the same evidence 59,612 times.

Measured (`k0 bench`, 1,000,000 random entries, 10,000,000 random queries; no member ever
missed):

| Cell | Bits per entry | MB per million entries | False positive rate (expected) |
| --- | --- | --- | --- |
| 8-bit fingerprint | 9.84 | 1.23 | 0.394 % (0.391 %) |
| 16-bit fingerprint | 19.68 | 2.46 | 0.0016 % (0.0015 %) |
| 8-bit fingerprint + 24-bit height | 39.36 | 4.92 | 0.394 % (0.391 %) |
| 16-bit fingerprint + 24-bit height | 49.20 | 6.15 | 0.0016 % (0.0015 %) |

The signet filter's own rate, on 10,000,000 random queries: 0.388 %. A false positive whose
stored height falls outside the covered range costs nothing; on mainnet about 94 % of them
would (heights up to 975,019 out of 2^24), so about one lookup in 4,400 would cost a block read.

### Mainnet: an estimate, not a measurement

Inputs, all at block 975,019, from the `btc-exposure-index` documents: about 1.77 billion
distinct published x-coordinates ("three bytes per distinct x-coordinate, about 5.3 GB");
1,703,641,787 commitments that some output on chain carries (its three main tables,
1,279,711,199 + 384,687,335 + 39,243,253 entries, filtered to funded programs). Scripts and
leaf nodes per key come from the signet range, a weak proxy.

* **Every commitment** (answers for any future output too): about 21.9 billion entries;
  27 GB with 8-bit fingerprints, 54 GB with 16, 108 GB with heights. Too large for a user.
* **Commitments of funded outputs only** (what the index's snapshot keeps): 1.70 billion
  entries; **2.1 GB** with 8-bit fingerprints, 4.2 GB with 16, **8.4 GB** with 8-bit
  fingerprints and heights, 10.5 GB with 16 and heights; the block hash list adds 31 MB.
  Valid for outputs up to the filter's last block only: the publisher's deltas must add, block
  by block, new commitments and new outputs paying an already published key.

## What breaks or is missing

* A range filter gives no `EXPOSED_ON_SPEND`: an absence covers its blocks only. A filter from
  block 0 could (the classifier already does it when `first_height` is 0), once it also counts
  the spends that publish nothing (native segwit spends before activation on mainnet).
* The light mode's facts take the first server's unspent outputs, and the highest counts when
  servers disagree; a tip that moves during the questions is retried once, then noted.
* Raw blocks lack prevouts: a spend whose type cannot be inferred from its shape (an unknown
  leaf version, a non-push `scriptSig`) loses its revealed script or leaf; none was met here.
* Two servers gave 500 signet blocks in 12 minutes; mainnet blocks are over ten times larger, so
  a user cannot read the chain this way: the filter must be built by a publisher (from a node
  with `spenttxouts`) and downloaded, with its hash published.
* Confirmation trusts the server for nothing: the block is checked against the filter's hash
  list. The filter itself is trusted: a publisher who drops an entry hides an exposure. It must
  be reproducible from a node, and its hash signed.
* The filter-mode report is per address; the unspent outputs still come from the user's wallet
  or from a server.

## What the lots need

* **M1b**: a `ChainFacts` source over Esplora and Electrum (the light mode here), with the
  cross-check and the remote-server warning in the report schema itself, not only in
  `facts.source` and `warnings`; IPv4 fallback and connect timeouts; pagination limits.
* **K2**: the compact format: binary fuse rather than XOR, funded commitments only, deltas that
  include late fundings, the height (or a smaller pointer) next to each fingerprint, the block
  hash list, a signed manifest; built from exact prevouts (`/rest/spenttxouts`), with the
  confirming read using the same rules.
* **M2h**: the Esplora adapter's tests against signet, and the warning for any public instance.
* Five-class tests, the `pick` rules made reproducible against a fixed height, and a test set
  that keeps its levels when the test chain moves on.

## Files

`Cargo.toml` (own workspace, own `Cargo.lock`), `smoke.sh`, `addresses-signet.txt`, `src/`:
`esplora.rs` (paced client), `chain.rs` (blocks, prevout inference, commitments), `xor.rs`
(the table), `filter.rs` (file format), `light.rs`, `check.rs`, `bench.rs`, `pick.rs`,
`main.rs`.
