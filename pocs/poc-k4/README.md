# POC-K4: a reproducible and signed release of the command line

Prototype, not part of the kit's workspace. It changes no crate of the kit and no file of an
earlier POC: it builds the kit's command line, `bmk`, from a source bundle of the kit, as a
release would. One path, end to end:

1. **Source bundle** (`release.sh bundle`): the kit's files that git would take (tracked, or
   untracked and not ignored; `pocs/` left out), every dependency vendored by the pinned cargo
   (`cargo vendor --locked`, offline, from the local registry cache, checked against
   `Cargo.lock`), a `.cargo/config.toml` that builds from them offline, and a
   `rust-toolchain.toml` (1.92.0). `bundle.py pack` writes it so that the same tree always gives
   the same bytes: entries sorted, every time set to `SOURCE_DATE_EPOCH`, owner 0 without names,
   modes 0644 or 0755, no extended attribute, gzip without name or time.
2. **macOS build** (`release.sh build-macos`, aarch64-apple-darwin): the bundle extracted in a
   new folder, built with the pinned toolchain in a clean environment: `env -i`; new `HOME`,
   `CARGO_HOME` and `TMPDIR` in the folder; `PATH` = the toolchain, then `/usr/bin:/bin`; the
   SDK, the deployment target (11.0), `/usr/bin/ld` and `/usr/bin/cc` checked against their
   pins before anything is written; every path of the builder remapped (`--remap-path-prefix`
   for the source and cargo home, `-ffile-prefix-map` for the C code of `secp256k1-sys`);
   `--locked --offline`. Its `plain` mode builds the same bundle as a developer would (the
   caller's environment and cargo, no remapping), to measure what breaks.
3. **Linux build** (`release.sh build-linux`, aarch64-unknown-linux-musl, static): the same in a
   new container of `rust:1.92.0-alpine3.23`, pinned by digest, **network off**. The image
   already holds gcc and musl-dev: the build environment is the digest alone.
4. **Release**: `SHA256SUMS` over the two binaries and the bundle, signed by two minisign
   **test keys** (`k4-sign`, built on the `minisign` 0.10.0 crate). Each signature is verified by
   three implementations: the `minisign` crate, `minisign-verify` 0.3.0 (separate code, no
   dependency) and the C `minisign` 0.12 (Alpine package, in a container, network off).

`k4-sign` holds test keys only: they are generated in the work folder at each run, never in the
kit, and the secret key files say `POC-K4 TEST KEY, never a release key`.

## Replay

```
K4_DATA=/some/work/dir sh pocs/poc-k4/smoke.sh
```

Needs cargo with the 1.92.0 toolchain (`rustup toolchain install 1.92.0`), the Command Line
Tools 26.0 (SDK 26.0 and 15.5), Docker on arm64 (image `rust:1.92.0-alpine3.23@sha256:f6c2...`,
pulled once, 1.04 GB; `debian:bookworm-slim`), python3 (standard library), jq. It writes into a
new `run-<time>` folder of `K4_DATA`, builds one thing at a time (it waits while another cargo,
rustc or vitest runs), deletes each build tree once its binary is copied (`K4_KEEP_TREES=1`
keeps them), and ends with `POC-K4 smoke: PASS`. About 8 minutes on this machine, under load:
each macOS build takes 32 to 46 s, each Linux build 47 to 64 s. Every container is started with
`--rm` and is named `poc-k4-*`; `sh pocs/poc-k4/containers.sh purge` removes the two images.

The pieces alone:

```
sh pocs/poc-k4/release.sh bundle OUT_DIR
sh pocs/poc-k4/release.sh build-macos BUNDLE WORK_DIR [plain]
sh pocs/poc-k4/release.sh build-linux BUNDLE WORK_DIR /inner/dir
sh pocs/poc-k4/release.sh sums DIST_DIR
pocs/poc-k4/target/release/k4-sign keygen --dir KEYS --name maintainer-a
pocs/poc-k4/target/release/k4-sign sign --key KEYS/maintainer-a.key --file DIST/SHA256SUMS \
    --out DIST/SHA256SUMS.maintainer-a.minisig --trusted-comment "..."
pocs/poc-k4/target/release/k4-sign verify --pub KEYS/maintainer-a.pub --file DIST/SHA256SUMS \
    --sig DIST/SHA256SUMS.maintainer-a.minisig [--comment "..."]
```

What the smoke test checks, in order: the bundle made twice is identical; a naive `tar -czf` of
the same tree gives another hash once the file times change, while `bundle.py` repacks the
extracted bundle to the bundle's exact bytes before and after; two plain macOS builds from two
folders differ and each holds its folder's path; two recipe builds from two other folders
(other `CARGO_HOME`, `HOME`, `TMPDIR`) are identical and hold no path of the builder; a third
recipe build under a hostile caller environment (`RUSTFLAGS='-C target-cpu=native'`,
`MACOSX_DEPLOYMENT_TARGET=14.0`, `CARGO_PROFILE_RELEASE_OPT_LEVEL=1`, `CFLAGS=-O0`,
`RUSTC_WRAPPER=/usr/bin/false`, `CARGO_TARGET_DIR`, `TZ`, `LC_ALL`) is identical too; the other
installed SDK is refused by the pin, and with the pin overridden it changes the binary; two Linux
builds under `/a` and `/zz/other/place` are identical, static, without builder path; the sums
are signed twice, 2 valid signatures of 2 for each of the three implementations, with the signed
comment read back; an altered `SHA256SUMS` and a signature checked against the other key are
refused by `k4-sign` and by the C `minisign`; `shasum -c` (macOS) and `sha256sum -c` (Debian)
accept the release and refuse a binary altered by one byte; both binaries run the BIP 362
vectors embedded in `bmk` and scan the bundle's example wallet with identical outputs, the Linux
one inside a Debian (glibc) container, where it can only run if it is static.

## Results (run of 2026-12-09)

Run `run-20261209T001324Z`, 8 minutes, `POC-K4 smoke: PASS`. The same three hashes came out of a
first run by hand an hour earlier, from other folders: the recipe holds over time as well as over
places.

| File | Size | SHA-256 |
| --- | --- | --- |
| `btc-migration-kit-0.1.0-dev-src.tar.gz` (1,640 files, 40 vendored crates; 27,904,000 bytes once decompressed) | 6,674,044 | `2eebe98e3edb2db7a2baa87f796eff572d5439bfaeef5a3c63a36333b11a30a7` |
| `bmk-0.1.0-dev-aarch64-apple-darwin` | 3,695,680 | `549e2f52b107746eccc66a0ca3c32cde76ff299e0baf4a2999b397d3d23d2c52` |
| `bmk-0.1.0-dev-aarch64-unknown-linux-musl` (static) | 4,012,920 | `879b62d785720972b9ed255e81ed9d1ab3f75a7130357a69b2726ede328096a7` |

* macOS: three recipe builds from `release-a`, `zz-second/release-b` and `third/release-c` (the
  last under the hostile caller environment) give the same bytes. Ad hoc linker signature,
  identifier `bmk-451a6625182d8c8f`; `minos 11.0 sdk 26.0`. Each build takes 36 to 40 s.
* Linux: two builds in containers, network off, under `/a` and `/zz/other/place`: the same bytes,
  `ELF 64-bit LSB executable, ARM aarch64, statically linked`. 47 and 49 s.
* Plain macOS builds: `fc1b0935...` and `d67426d2...`, 174,153 bytes apart; each binary holds 69
  absolute paths of its own folder.
* Recipe build with SDK 15.5, pin overridden: `e24c7f6c...` (the same in both runs), 51 bytes
  away from the release.
* `SHA256SUMS` signed by two test keys made by the run, `maintainer-a` and `maintainer-b`: 2 valid
  signatures of 2 for `minisign` 0.10.0, `minisign-verify` 0.3.0 and the C `minisign` 0.12; signed
  comment `bmk 0.1.0-dev SHA256SUMS, source 2eebe98e3edb2db7, rustc 1.92.0 ded5c06cf, POC-K4
  test key`, read back the same by all three.
* Both binaries: `bmk vectors` runs the 11 script vectors and 4 Appendix A rows of the BIP 362
  0.8.1 text, 0 failures, same output; `bmk scan` of `examples/` gives byte-identical reports,
  digest `sha256:ab788c4b463f7bc7729c779a46ad8af4855ef8c8918cc9cb9aac86af4a73c13a`.

The pinned environment:

* rustc 1.92.0, commit `ded5c06cf21d2b93bffd5d884aa6e96934ee4234`, LLVM 21.1.3, on both sides.
* macOS: Command Line Tools 26.0.0.0.1.1757719676, SDK 26.0, `ld-1221.4`, Apple clang 17.0.0
  (clang-1700.3.19.1), on macOS 26.6.2, arm64.
* Linux: `rust:1.92.0-alpine3.23@sha256:f6c22e0a256c05d44fca23bf530120b5d4a6249a393734884281ca80782329bc`
  (arm64 manifest `sha256:588f3505718988ff766064fab7dbee88d816ecd1ac6ec22186b1723e77dd1a4f`):
  Alpine 3.23.2, gcc 15.2.0-r2, musl 1.2.5-r21, binutils 2.45.1-r0.

## What breaks reproducibility

| # | What | How it was measured | Effect | In the POC |
| --- | --- | --- | --- | --- |
| 1 | Absolute paths of the builder in the binary | plain builds from two folders | 174,153 bytes differ; 69 paths of the folder in each binary, all panic locations (`.rs` files) of 15 dependencies (miniscript 18, clap_builder 15, bitcoin 11, ...). In a build from the kit's checkout they are paths under `$CARGO_HOME/registry/src`, which hold the user's name: the kit's own debug `bmk` holds 125 of them | **fixed**: `--remap-path-prefix` for the source folder and the cargo home. The C code of `secp256k1-sys` embeds no path (checked); `-ffile-prefix-map` is set anyway. Release builds from three macOS folders and two Linux folders are identical; the only paths left are `/build/btc-migration-kit-0.1.0-dev/vendor/...` and the toolchain's own `/rustc/ded5c06c.../library/...` |
| 2 | The macOS SDK | recipe build with SDK 15.5 instead of 26.0, both installed | 51 bytes: the SDK version in `LC_BUILD_VERSION`, the libSystem version in `LC_LOAD_DYLIB` (1351.0.0 against 1356.0.0), then the UUID and the ad hoc signature hashes | **pinned**: the recipe refuses an SDK other than 26.0, and checks `/usr/bin/ld` and `/usr/bin/cc` against their pins, before writing anything. **Not solved**: a third party needs the same Command Line Tools to rebuild the macOS binary |
| 3 | The deployment target | plain rebuild in the same folder with `MACOSX_DEPLOYMENT_TARGET=14.0` (default 11.0) | another size; 3,438,449 bytes differ | **fixed**: the recipe sets 11.0 itself |
| 4 | The caller's environment | recipe build with `RUSTFLAGS`, `MACOSX_DEPLOYMENT_TARGET`, `CARGO_PROFILE_RELEASE_OPT_LEVEL`, `CFLAGS`, `RUSTC_WRAPPER`, `CARGO_TARGET_DIR`, `TZ` and `LC_ALL` set | same bytes | **fixed**: `env -i`; new `HOME`, `CARGO_HOME`, `TMPDIR`; `PATH` limited to the toolchain, `/usr/bin`, `/bin`, `/usr/sbin` and `/sbin`; a build folder under a parent holding `.cargo/config.toml` is refused, as cargo would read it. Of these variables only the deployment target (row 3) was measured alone in a plain build |
| 5 | The toolchain | not measured | | **pinned**: `rust-toolchain.toml` (1.92.0) in the bundle; the recipe checks rustc's commit before building, on both sides |
| 6 | Network and registry at build time | Linux builds with `--network none` | they build | **fixed**: dependencies vendored into the bundle (`cargo vendor --locked`, checksums checked by cargo against `Cargo.lock`), `offline = true` in the bundle's `.cargo/config.toml`, `--locked --offline` |
| 7 | Metadata of the source archive | `tar -czf` (bsdtar) of the same tree before and after its file times change | two hashes (`fda0b7e1...`, `1e2153ac...`), both unlike the bundle; the archive also records the builder's user and group names | **fixed**: `bundle.py pack`. The bundle made twice is identical, and the extracted bundle repacks to the same bytes before and after the time change, so a verifier can rebuild it from his own copy of the sources and compare |
| 8 | The gzip implementation | not measured | another zlib could compress the same `.tar` to other bytes (here Python 3.12.11, zlib 1.2.12) | **not fixed**: also publish the hash of the decompressed `.tar` (`438447c8217d688b95335cc58ebf466650ce4cc96306b09f7c1b7f999358e1a0` here), or pin the compressor |
| 9 | The builder image | | the build needs nothing but the image (gcc and musl-dev are inside, no package is fetched), by digest; if the registry drops it, it cannot be pulled again. The image of the C `minisign` adds an Alpine package that floats (verification only) | **not fixed**: keep a copy (`docker save`, about 1 GB) or use a bootstrappable builder (Guix, as Bitcoin Core does, or StageX) |
| 10 | macOS code signing | | the linker signs ad hoc (identifier `bmk-451a6625182d8c8f` in every recipe build: deterministic); a Developer ID signature and notarization add bytes nobody can reproduce | **not done**: publish the hash of the ad hoc binary and ship Apple's signature detached |
| 11 | The identity of the source | | the kit has no commit yet: the bundle comes from the working tree, and `SOURCE_DATE_EPOCH` is set by hand (1796688000, 2026-12-08T00:00:00Z) | **not done**: `git archive` of a signed tag, `SOURCE_DATE_EPOCH` from the tag's commit, the commit id written into the bundle (an archive has no `.git`) |

Checked and found harmless here: the folder-specific remap flags did not change cargo's metadata
hash (same symbols and same signature identifier in every recipe build); `bmk` embeds no build
time; the Linux build-id is computed from the content; `serde_core`'s generated file from
`OUT_DIR` adds no path.

## What the lots need (M1d, M5b)

* In the kit: a `rust-toolchain.toml` at the root (the recipe adds it to the bundle today), and
  the recipe itself (`contrib/release/`, say), with a CI job that builds twice in two places on
  two runners and compares.
* The source from a signed tag (row 11), and a choice: ship the vendored dependencies in the source
  archive, as here (6.7 MB), or vendor again and compare.
* The targets not tried: Linux x86_64 (`x86_64-unknown-linux-musl`, on an x86_64 runner or under
  emulation; this machine is arm64), Windows (`x86_64-pc-windows-gnu`, Authenticode detached),
  macOS x86_64 or universal.
* macOS for third parties: a pinned environment (a cross build from Linux with a pinned SDK, or a
  written Command Line Tools version), and the Developer ID signature kept detached (row 10).
* The builder image kept, or a bootstrappable builder (row 9); the hash of the decompressed
  source `.tar` in the sums (row 8).
* Real keys, not test keys: one per maintainer, kept offline; a published key list (in the
  repository and on a second channel); a written rule (2 of N, say); signed rebuild attestations
  from third parties (each rebuilder signs the `SHA256SUMS` he obtained, as in Bitcoin Core's
  `guix.sigs`). `k4-sign` is a test tool: keep its two-implementation check, or use the minisign
  command line.
* `cargo-auditable` (the dependency list inside the binary) and a software bill of materials,
  both checked to stay deterministic.
* For users, in the README: `shasum -a 256 -c SHA256SUMS`, then `minisign -Vm SHA256SUMS -p KEY`
  per maintainer key. The report could later carry the binary's own hash (`binary_sha256` in the
  study's schema).
* Stripping: the binaries keep their symbol tables (3,915 symbols in the macOS one, no debug
  section; the Linux one is "not stripped"); a choice of size, not of reproducibility.

## Files

All in `pocs/poc-k4/`: `Cargo.toml`, `Cargo.lock`, `.gitignore`, `src/main.rs` (`k4-sign`),
`bundle.py`, `release.sh`, `linux/build.sh`, `containers.sh`, `smoke.sh`, this README. Nothing
else in the kit is changed.
