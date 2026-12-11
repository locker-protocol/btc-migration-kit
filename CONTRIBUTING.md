# Contributing

Thank you for your interest. A few rules keep the kit simple to review and safe to run.

## One topic per pull request

A pull request does one thing: a fix, a rule, an input format, a document. Two unrelated changes
are two pull requests. Say in the description what the change does, why, and how you tested it.
For a change of behaviour, open an issue first so that the approach can be agreed before the work.

## Tests

Every change of behaviour comes with tests, in the kit's five classes, named by their class:

* `passing_`: the rule fires where it must;
* `breaking_`: bad or hostile input is refused or classed `UNDETERMINED`, never given a wrong level;
* `neutral_`: what must not change does not;
* `inverse_`: the opposite case, where the rule must not fire;
* `derived_`: a property derived from another source agrees (the BIP 362 vectors, rust-bitcoin, the
  test vectors of the BIPs the input formats follow, a recomputed digest).

A change of a classification rule cites the sentence of BIP 362 it follows, and its tests show
the level on both sides of the rule. A change that moves any vector's result is a change of the
standard's reading: explain it in the description.

Before you open the pull request, run the same checks as the CI:

```
scripts/ci.sh                 # every step (see scripts/ci.sh --list)
scripts/ci.sh fmt clippy test # or only some
```

The `vectors` step needs a checkout of the reference implementation of BIP 362
(`KIT_REFERENCE_DIR`), and the `wasm` step the pinned tools that `wasm/build.mjs` names. The C
compiler is the clang of the official LLVM release, not a system or Homebrew one: clang writes its
version into the module, so another one gives other bytes. `wasm/fetch-llvm.sh` fetches it (macOS on
Apple silicon) and checks its SHA-256.

## Style

* `cargo fmt` with the repository's `rustfmt.toml`, and `cargo clippy` with no warning.
* No network code outside the crate `bmk-sources`; `bmk scan` and the library crates open no
  connection and run no other program, and tests hold them to it.
* No private key, extended private key or recovery phrase anywhere: inputs that carry one are
  refused before parsing, and no message repeats an input.
* Error messages are fixed texts that name the input and at most a position in it.
* A new dependency is justified in the pull request, and `cargo deny check` stays clean.
* Comments say what the code does and why; documents are written in plain English.

## Licence

The kit is distributed under the terms of both the MIT licence and the Apache licence, version
2.0, at your option ([LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE)).

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in
the work by you, as defined in the Apache-2.0 licence, shall be dual licensed as above, without
any additional terms or conditions.

## Security

Never report a vulnerability in a public issue or pull request: see [SECURITY.md](SECURITY.md).
