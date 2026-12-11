# POC-K5: the new output type, on a regtest that validates it

Prototype, not part of the kit's workspace. It uses `bmk-core` by path and changes no crate of
the kit. It builds, in a container, the public Bitcoin Core branch that implements BIP 360
(P2MR) on regtest; creates P2MR outputs from script trees in a transaction signed here; spends
one through a leaf at depth 2 with a Schnorr signature; checks its own construction, signatures
and verifier against the three BIP 360 vector files of bitcoin/bips; and replays the regtest
chain through the kit's BIP 362 classifier.

Facts below were read on 2026-12-09, and those of the node, the vectors and the regtest path again on
2026-12-11 (lot K10: BIP 360 0.13.0).

## Replay

```
K5_WORK=/some/work/dir sh pocs/poc-k5/node.sh fetch    # clones, at pinned commits
K5_WORK=/some/work/dir sh pocs/poc-k5/node.sh build    # about 5 minutes at -j 4
K5_WORK=/some/work/dir sh pocs/poc-k5/smoke.sh         # about 6 seconds once built
```

Needs cargo, Docker, jq and git. `smoke.sh` builds `k5` (`cargo build --release --locked -j 4`,
after waiting for any other cargo, rustc or vitest job), starts a fresh node, runs every step
below, exits 1 at the first failure and prints `PASS` at the end. Its files go to
`$K5_WORK/run-<time>/`. The node container is removed at the end (`K5_KEEP=1` keeps it).

Pieces: `sh node.sh up|cli ...|status|down|clean`; `sh node.sh pr N` writes the vector files of
bitcoin/bips pull request N to `$K5_WORK/vectors-prN`; `k5 vectors DIR`, `k5 describe`,
`k5 compare-node-tree FILE`, `k5 fund`, `k5 spend VARIANT`, `k5 spend-depth-zero`,
`k5 spend-placeholder`, `k5 verify`, `k5 inspect FILE` (see `src/main.rs`). Every `k5` command
is offline; `smoke.sh` talks to the node with `docker exec ... bitcoin-cli`.

## The node

* **Branch**: `jeanpablojp/bitcoin`, branch `p2mr-regtest`, head
  `31bea03dbcc22ae56936fa4bd76de64649036e58` (2026-12-09, "repin to the bips#2388 merge, run
  depth-zero leaf scripts"; the run of 2026-12-09 used `58fcec08`, 2026-12-03), on top of
  `bitcoin/bitcoin` master `a2aab6df` (2026-07-27, version 31.99.0): the `SCRIPT_VERIFY_P2MR`
  flag; witness version 2, 32-byte validation as BIP 360 0.13.0 writes it (control block
  `1 + 32m`, low bit of the control byte set, a depth-zero leaf runs its script like any other,
  annex rules); the
  Taproot policy limits applied to P2MR spends; `bcrt1z` addresses and the `witness_v2_p2mr`
  type in RPCs; two hidden, regtest-only RPCs (`createp2mraddress`, `signp2mrspend`); unit
  tests on the vector files; a functional test (not run here).
* **Where P2MR is enforced**: `SCRIPT_VERIFY_P2MR` is in the mandatory flags, so the mempool of
  this node checks it on every network; block validation adds it **on regtest only**
  (`GetBlockScriptFlags`). There is no deployment entry.
* **Post-quantum opcodes: none.** `script.h` and `script.cpp` are untouched; a 0xc0 leaf runs as
  BIP 342 tapscript. The leaves of `p2mr_pqc_construction.json` are `<32 bytes> 0x7f`, where
  0x7f is OP_SUCCESS127 in tapscript: a placeholder for an opcode that does not exist. **The leaf
  is therefore signed with Schnorr (BIP 340)**, over the BIP 342 message, `SIGHASH_DEFAULT`,
  all-zero auxiliary randomness, with test key 2 (`SHA256("poc-k5/key/2")`).
* **Build**: container `poc-k5-build` from `debian:bookworm-slim` (arm64), volume
  `poc-k5-build`, CMake `Release`, no wallet, no GUI, no IPC; `bitcoind`, `bitcoin-cli` and
  `test_bitcoin` in 267 s at `-j 4`. This version of Core links no libevent. The two binaries
  (14.9 and 1.2 MB, at `58fcec08`) go into the image `poc-k5-node:31bea03` (113 MB, id `f678c8f74177`); the
  build container and its volume are removed. The local `debian:trixie-slim` tag holds an amd64
  image on this arm64 machine (a first attempt ran under emulation and was stopped):
  `node.sh` now refuses a base image of another architecture instead of pulling over a shared
  tag.
* **The branch's own tests**, run in the build container against the vector files of bitcoin/bips
  (copied over the branch's copies before the build): `p2mr_vector_tests` (construction, PQC
  construction, spending with its invalid spends, address boundaries: 4 of 4) and
  `script_tests/script_p2mr`: no errors.

## The vectors

bitcoin/bips at `c1adae92e056679a24d0849d46a9909e5f3cbf93` (2026-12-09, the merge of pull request 2388),
BIP 360 version 0.13.0, folder
`bip-0360/ref-impl/common/tests/data`. `k5 vectors`:

| File | Content | Result |
| --- | --- | --- |
| `p2mr_construction.json` | 9 vectors: 7 trees (1 to 3 leaves, leaf versions 0xc0 and 0xfa, duplicate leaves), 2 errors (an internal key, no tree) | 51 checks of 51: leaf hashes, root, `scriptPubKey`, `bc1z` address, every control block; and `bmk-core` (`RevealedLeaf`) recomputes the root from every leaf |
| `p2mr_pqc_construction.json` | 7 vectors, same shapes, placeholder leaves | 43 of 43 |
| `p2mr_spending.json` | 3 transactions, 12 inputs (every hash type, an annex, a signed depth-zero leaf, leaf version 0xfa, a depth-128 leaf), 11 invalid spends, the depth-zero spend without a signature among them | 106 of 106: signature message, signature hash, signature, witness, whole signed transaction; this POC's verifier accepts every input and gives each invalid spend its expected error |

A check of the checker: five values altered by hand in copies of the files gave five failures.

The branch pins an older bips commit (`b31410ca`). Its copies differ from bips master in two
places: the missing-tree vector is written `"script_tree": ""` instead of `"scriptTree": null`,
and the PQC "lightning" vector was fixed on 2026-12-02 (`7f62087`: the leaf script lacked its last
byte, 0x7f), so its leaf hash, root, address and control block differ. The spending file is the
same. The build therefore copies the bips master files over the branch's copies.

## The path on regtest

| Step | What happens | Result (last run) |
| --- | --- | --- |
| Trees | tree 1 `[[A, B], C]`: A and B `<key> OP_CHECKSIG` (keys 1, 2), C `144 OP_CSV OP_DROP <key 3> OP_CHECKSIG`; tree 2 `[D, E]`; tree 0, one leaf; tree 3 `[placeholder, <key 8> OP_CHECKSIG]` | `k5` refuses tree 0 for receiving; the node's `createp2mraddress` gives tree 1 the same address `bcrt1zm5rrq...stdx8tk`, `scriptPubKey`, root and three control blocks as `k5`, and gives the one-leaf tree 0 the same address as `k5`; it refuses a tree with no leaf |
| Fund | 101 blocks to key 0 (P2WPKH); `k5 fund` spends the first coinbase output to tree 1 (1 BTC), tree 1 again (0.5 BTC, address reused), tree 0, tree 2, tree 3 and change | mempool accepts, mined; `gettxout`: five confirmed outputs of type `witness_v2_p2mr` |
| Bad spends of tree 1 | signature by key 7; control byte 0xc0; one bit of the path flipped | `k5 verify` says `Signature`, `ControlByte`, `ProgramMismatch`; the mempool refuses each (`Invalid Schnorr signature`, `P2MR control byte low bit must be set`, `Witness program hash mismatch`); `generateblock` with each one fails `TestBlockValidity` with `block-script-verify-flag-failed` and the same reason |
| Spend of tree 1 | through leaf B, depth 2, witness `[signature, script, control block]` | the node's own `signp2mrspend` gives the same signed transaction, byte for byte; mempool accepts, mined; witness 64 + 34 + 65 bytes, 125 vbytes |
| Depth zero | tree 0 spent with `[script, c1]`, no signature; then with `[signature, script, c1]` | without a signature: `k5 verify` says `MissingSignature`, the mempool and a block refuse it (`Operation not valid with the current stack size`); signed by key 6: the node's own `signp2mrspend` gives the same transaction, byte for byte, and it is mined (BIP 360 0.13.0) |
| Placeholder leaf | tree 3 spent through `<32 bytes> OP_SUCCESS127`, no signature | mempool: `OP_SUCCESSx reserved for soft-fork upgrades` (policy); `generateblock` takes it (consensus) |
| The kit | `k5 inspect` replays the 106 blocks through `bmk-core` (`extract`, `EvidenceIndex`, complete history, BIP 360 active), then `classify` | reused tree 1 output: `EXPOSED_AT_REST`, `RevealedLeafPath` (the leaf B spend); tree 2 output: `EXPOSED_ON_SPEND`; the three revealed leaves (depths 2, 0, 1) each give back their output's root |

Runs are deterministic: same transaction ids from one run to the next.

## What the January drafts may change

The joint statement of 2026-12-03 (Delving Bitcoin, topic 3166) announces drafts "by the end of
January 2027": a post-quantum signature scheme, its integration into Script, at least one new
output type. As of 2026-12-09:

* **BIP 360 moved.** Pull request 2388 (Jeremy Rubin, opened 2026-12-04, merged on 2026-12-09 as
  `c1adae92`) made it 0.13.0: a one-leaf tree runs its script. On 2026-12-09 this POC's verifier
  and its node accepted the unsigned depth-zero spend that 0.13.0 refuses
  (`p2mr_spend_depth_zero_missing_signature`); since 2026-12-11 (lot K10) both refuse it, and the
  signed depth-zero spend is mined (step "Depth zero" above). Pull request 2382
  (0.12.2: the control byte rule stated as a failure, an explicit 0x00 hash type and a depth-zero
  annex in the vectors): 111 checks of 111 pass. `k5` refuses one-leaf trees for receiving under
  any version.
* **The output type of the drafts is "like P2MR", not BIP 360.** The design posted on 2026-12-07
  for ten developers (Delving topic 3338) proposes "an output type that commits to the root of a
  Merkle tree of scripts (like P2MR), with two different leaf versions": PQC leaves (SHRINCS, or
  SHRINCS plus P-521) and ECC leaves (P-521), a Tripwire on a P-521 NUMS point that disables the
  ECC leaf version, no secp256k1, no ML-DSA for now. It chose a Merkle-root output because a
  witness program holds at most 40 bytes and there is no secp256k1 key path. On 2026-12-08 the
  thread (61 posts) contested chiefly the absence of secp256k1 and the Tripwire; nothing is
  settled.
* **What likely carries over**: a script tree hashed as in BIP 341, its root as the witness
  program, no internal key, a control block of a control byte and a path. That is what this POC
  checks against the vectors and what `bmk-core` uses to find revealed leaves; leaf versions are
  already a parameter here (0xfa passes).
* **What likely changes**: the leaves. The 0xc0 leaf with a secp256k1 Schnorr `OP_CHECKSIG`, the
  only kind signed here, has no place in the proposed type unless the secp256k1 option returns.
  New leaf versions bring new signature checks (SHRINCS, P-521), possibly a new signature
  message, larger stack elements (the CHECKSIGMUX draft and the "Handling PQ signatures on the
  stack" thread talk of about 6 kB), new standardness and validation weight limits, new key
  formats in leaves (the kit's extraction reads 32-byte pushes as x-only keys), and the Tripwire
  rule. Not known yet: the witness version (2 or another), and whether hashes keep the
  TapLeaf and TapBranch tags. For BIP 362: a type whose every leaf demands a post-quantum
  signature could be the first `NOT_EXPOSED` one.
* **To redo when the drafts appear (noted on 2026-12-09, not implemented)**: the signer and the
  leaves (SHRINCS, stateful, with a stateless fallback on SLH-DSA; P-521), the verifier and its
  vectors (lot K4), the node, and the two traps proven here (a one-leaf tree spent without a
  signature, an `OP_SUCCESSx` leaf), which the kit's construction must refuse if the new rules
  keep them; and in `bmk-core`, the "post-quantum leaf exception" of BIP 362, which becomes live as
  soon as a leaf can demand such a signature.
* **What this POC's node becomes**: the branch is one developer's regtest implementation of BIP
  360 0.13.0, not the drafts' code. When the drafts publish code, `node.sh` builds it the same
  way (repository and commit are variables), and the smoke steps carry over with new leaves.

## What breaks or is missing

* The verifier executes only `<key> OP_CHECKSIG` tapscript leaves; it also knows depth zero,
  unknown leaf versions and OP_SUCCESSx; anything else is `NotExecuted`. Leaf C (CSV) is never
  spent. There is no script interpreter.
* rust-bitcoin 0.32 has no P2MR type: the `1 + 32m` control block and the tree builder are this
  POC's own (`src/p2mr.rs`). Its BIP 342 signature hash works unchanged for P2MR (vectors, node
  signer). No descriptor syntax and no PSBT fields for P2MR here.
* The branch enforces P2MR in blocks on regtest only: a signet run by it would not enforce P2MR
  in blocks. Its RPCs are "experimental, for regtest use".
* The placeholder leaf and the depth-zero leaf show two ways to lose coins today; the kit has no
  rule yet against creating outputs with OP_SUCCESSx leaves.
* One smoke test; the branch's functional test `feature_p2mr.py` was not run.

## What the lots need

* **K3** (P2MR in rust-bitcoin and miniscript, in our copy): the types of `src/p2mr.rs` (tree
  builder without internal key, `1 + 32m` control block, `OP_2 <root>`, bech32m v2), a descriptor
  syntax and PSBT fields to propose; the three vector files as tests, through the runner of
  `src/vectors.rs`.
* **K4** (the drafts' vectors): the same runner, pointed at the drafts' files; the spending checks
  (message, hash, witness, whole transaction, error class of each invalid spend) are the shape.
* **M3a**: the construction behind an interface where the leaf version and the signature check
  are parameters; the policy layer: refuse one-leaf trees, refuse OP_SUCCESSx and placeholder
  leaves, refuse version 2 outputs on mainnet (D3).
* **M3b, M3c**: a real interpreter or the node for execution; SHRINCS and P-521 verification by
  two implementations; the test signer in a crate of its own (keys here are public labels).
* **M3d**: `node.sh` builds any repository and commit in a container; patch the block flags for
  a signet of our own; replay these smoke steps with the drafts' leaves.
* **bmk-core**: new leaf versions and key formats in `extract`; the post-quantum leaf exception
  and `NOT_EXPOSED`; OP_SUCCESSx leaves treated as spendable by anyone.

## Containers, images and disk

* `poc-k5-build` and the volume `poc-k5-build`: removed after the build.
* `poc-k5-node`: started by each smoke run on a fresh chain, removed at its end; no port
  published.
* Image `poc-k5-node:31bea03` (113 MB): **kept** (the image `poc-k5-node:58fcec0` of the first run too, until `sh node.sh clean`), the smoke test needs it and M3d may reuse it;
  `sh node.sh clean` removes it. The `docker build` of that image left about 32 MB of build cache.
* Disk: `target/` 91 MB; `$K5_WORK` about 90 MB (sources 74 MB, binaries 16 MB); the image 113 MB.

## Files

`Cargo.toml` (own workspace), `Cargo.lock`, `node.sh` (fetch, pull request vectors, build,
node), `node/Dockerfile` (runtime image), `smoke.sh`, `README.md`, `src/`: `main.rs` (commands),
`p2mr.rs` (construction), `verify.rs` (verifier), `vectors.rs` (the three vector files),
`regtest.rs` (test keys, trees, funding, spends, replay through `bmk-core`).

