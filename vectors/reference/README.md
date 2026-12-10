# Reference vectors of BIP 362

`test_vectors.json` is the file of the same name of the BIP 362 reference implementation,
[duncan0k/pubkey-exposure-classification](https://github.com/duncan0k/pubkey-exposure-classification),
at commit `148e96180470a113fe326ba62279c3f39c648874` (2026-12-06), copied unchanged
(its SHA-256 is in `SHA256SUMS`). It holds 14 script, 20 history, 75 classification and 36 extraction vectors
(145), 60 classification targets inside them, and the 4 action keys of Appendix A.

Licence: the repository's `LICENSE`, copied here, offers the work under the BSD 2-Clause License or,
at your option, CC0 1.0 Universal, and places the test vectors under CC0 1.0. This copy is used under
CC0 1.0; the BSD notice is kept with it. Copyright (c) 2026, duncan0k.

At that commit the reference implementation's `bip-0362.md` says version 0.8.0; its author moved the
repository to 0.8.1 (commit `735bb6f`, 9 December 2026) without changing a rule or a vector, as the
0.8.1 changelog reads "no test vector changes". The kit runs these vectors in `cargo test` and in `bmk vectors`, with
nothing outside this repository.
