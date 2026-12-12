# API stability of the library crates

The kit is version 0.1.0-dev. Its library crates are linked by the commands of this repository,
by the proofs of concept in `pocs/`, and by other code that builds on them (an extension module
compiled to WebAssembly, an adapter for other chains). This page covers the first three, `bmk-core`,
`bmk-inputs` and `bmk-scan`; the others (`bmk-sources`, which serves `bmk-facts`, the migration's
`bmk-plan`, `bmk-psbt`, `bmk-transport` and `bmk-finalize`, the custodian's `bmk-custody`, and
`bmk-ops` and `bmk-api`, which serve the command line and the local API) make no promise yet. This page says what a
release may change without breaking them, and why each public type is marked as it is.

## The rule

Cargo reads a version `0.y.z` as compatible with `0.y.z'` and not with `0.(y+1).0`. So:

- a change that compiles for every user of the previous release goes out as `0.y.(z+1)`;
- a change that can break a build goes out as `0.(y+1).0`, and its note says what to change.

`#[non_exhaustive]` makes two kinds of growth compatible:
- a new field in a struct: users cannot build the struct by a literal, nor take it apart by a
  pattern that names every field, so a new field breaks nothing; they use the constructor or
  `Default` the type provides, and read fields by name;
- a new variant in an enum: every `match` outside the crate already has a `_` arm.

The price, for an enum, is that a user's `match` no longer fails to compile when a variant is
added: the new case falls into the `_` arm, silently. That is acceptable for errors, input kinds and
report members. It is not acceptable where the variant decides a level: a new evidence rule, a new
disclosure, a new output type must be handled on purpose by every consumer, or a level could come
out wrong. Those enums stay exhaustive, and adding a variant to them is a breaking release
(`0.(y+1).0`). POC-K0 shows why: when M1b added `Disclosure::Indexed`, its exhaustive `match`
stopped compiling, and its author had to decide how to show the new disclosure, which is the
point.

Plain records that callers build themselves (a tip, a transaction reference, a leaf) stay
exhaustive too: a new field there is a breaking release.

The JSON formats are versioned on their own: `chain-facts/1` (docs/FACTS-FORMAT.md) and
`exposure-report/1` (schema/exposure-report-1.schema.json). A member that an old reader cannot
ignore needs a new format name.

## Every public type

`crates/bmk-cli/tests/api_stability.rs` checks this table against the code: each type listed
`non_exhaustive` carries the attribute, each type listed `exhaustive` or `opaque` does not, an
`opaque` type has no public field, and every public type of the three crates is listed.

| Crate | Type | Kind | Marking | Why |
| --- | --- | --- | --- | --- |
| `bmk-core` | `Level` | enum | exhaustive | the four levels of BIP 362: a fifth is a change of the standard, and every consumer must decide what it means |
| `bmk-core` | `Action` | enum | exhaustive | the action keys of BIP 362 Appendix A, bound to the levels |
| `bmk-core` | `History` | enum | exhaustive | complete or partial: the fail-closed rule depends on it |
| `bmk-core` | `KeyEncoding` | enum | exhaustive | the six SEC encodings of a key, fixed |
| `bmk-core` | `Evidence` | enum | exhaustive | each rule that sets a level; a new rule must be mapped by every consumer (report, PDF, bench) |
| `bmk-core` | `DerivedVia` | enum | exhaustive | each commitment the derived condition reads; same reason |
| `bmk-core` | `Disclosure` | enum | exhaustive | what discloses a commitment; same reason (POC-K0 broke on Indexed, as it should) |
| `bmk-core` | `Lookup` | enum | exhaustive | each commitment looked up; same reason |
| `bmk-core` | `IndexTable` | enum | exhaustive | the tables of btc-exposure-index, part of the facts format |
| `bmk-core` | `ScriptType` | enum | exhaustive | each recognised output type; a new one changes levels |
| `bmk-core` | `ScriptTypeName` | enum | exhaustive | its names in the report |
| `bmk-core` | `ScriptPath` | enum | exhaustive | Taproot or P2MR script paths, set by consensus |
| `bmk-core` | `ChainTip` | struct | exhaustive | a plain record (height, hash) that callers build |
| `bmk-core` | `TxRef` | struct | exhaustive | a plain record (txid, height) |
| `bmk-core` | `SpendCount` | struct | exhaustive | a plain record |
| `bmk-core` | `Utxo` | struct | exhaustive | a plain record |
| `bmk-core` | `Sighting` | struct | exhaustive | a plain record |
| `bmk-core` | `RevealedLeaf` | struct | exhaustive | a leaf as BIP 341 and BIP 360 define it, built by callers |
| `bmk-core` | `Instruction` | struct | exhaustive | a decoded script instruction |
| `bmk-core` | `Decoded` | struct | exhaustive | a decoded script |
| `bmk-core` | `UnknownLevel` | struct | exhaustive | a unit error |
| `bmk-core` | `EvidenceIndex` | struct | opaque | no public field |
| `bmk-core` | `Classification` | struct | non_exhaustive | may carry more than a level and its evidence |
| `bmk-core` | `ParsedFacts` | struct | non_exhaustive | grows with the facts format |
| `bmk-core` | `FactsMeta` | struct | non_exhaustive | grows with the facts format (provenance was added in M1b) |
| `bmk-core` | `FactsCounts` | struct | non_exhaustive | one count per member of the facts format |
| `bmk-core` | `Provenance` | struct | non_exhaustive | grows with the sources |
| `bmk-core` | `FactsError` | struct | non_exhaustive | an error that may say more |
| `bmk-core` | `Extracted` | struct | non_exhaustive | what a transaction reveals; may reveal more kinds |
| `bmk-core` | `ScriptPathReveal` | struct | non_exhaustive | same |
| `bmk-core` | `ExtractError` | enum | non_exhaustive | errors grow |
| `bmk-core` | `LeafError` | enum | non_exhaustive | errors grow |
| `bmk-core` | `VectorRun` | struct | non_exhaustive | counts of the vector runner, one per kind of vector |
| `bmk-core` | `HistoryCondition` | struct | non_exhaustive | a condition of the BIP text, which may gain columns |
| `bmk-inputs` | `InputError` | struct | non_exhaustive | an error that may say more; built with InputError::new |
| `bmk-inputs` | `XpubKind` | enum | non_exhaustive | SLIP-132 and later version bytes grow |
| `bmk-inputs` | `ExtendedKey` | struct | non_exhaustive | what a key text says |
| `bmk-inputs` | `XpubInput` | struct | non_exhaustive | same |
| `bmk-inputs` | `Secret` | enum | non_exhaustive | kinds of secrets refused grow |
| `bmk-inputs` | `DisclosedXpub` | struct | non_exhaustive | a declaration that may carry more |
| `bmk-inputs` | `SignedMessage` | struct | non_exhaustive | BIP 322 messages are planned |
| `bmk-inputs` | `SingleForm` | enum | non_exhaustive | descriptor forms grow (musig, BIP 390) |
| `bmk-inputs` | `SingleDescriptor` | struct | non_exhaustive | same |
| `bmk-inputs` | `ParsedDescriptor` | struct | non_exhaustive | same |
| `bmk-inputs` | `DescriptorFile` | struct | non_exhaustive | file formats grow |
| `bmk-inputs` | `DerivedScript` | struct | non_exhaustive | what a derivation yields |
| `bmk-inputs` | `ColdcardExport` | struct | non_exhaustive | the firmware adds sections |
| `bmk-inputs` | `CosignerSection` | struct | non_exhaustive | same |
| `bmk-inputs` | `ColdcardMultisig` | struct | non_exhaustive | the setup file format grows |
| `bmk-inputs` | `Cosigner` | struct | non_exhaustive | same |
| `bmk-inputs` | `MultisigFormat` | enum | non_exhaustive | Coldcard may add formats; each maps to a descriptor wrapper |
| `bmk-inputs` | `AddressEntry` | struct | exhaustive | a plain record (line, address, script) that callers build |
| `bmk-inputs` | `Deriver` | struct | opaque | no public field |
| `bmk-scan` | `ScanInput` | enum | non_exhaustive | input kinds grow |
| `bmk-scan` | `Declarations` | struct | non_exhaustive | declaration kinds grow; build it with Default and push |
| `bmk-scan` | `ScanOptions` | struct | non_exhaustive | settings grow; build it with ScanOptions::new |
| `bmk-scan` | `FactsInfo` | struct | non_exhaustive | build it with FactsInfo::new |
| `bmk-scan` | `ScanError` | enum | non_exhaustive | errors grow; bmk maps an unknown one to exit code 1 |
| `bmk-scan` | `PdfError` | struct | non_exhaustive | an error that may say more |
| `bmk-scan` | `Report` | struct | non_exhaustive | part of the report, read by consumers; new members are added under the same format name only when old readers can ignore them |
| `bmk-scan` | `ToolInfo` | struct | non_exhaustive | part of the report, read by consumers; new members are added under the same format name only when old readers can ignore them |
| `bmk-scan` | `StandardInfo` | struct | non_exhaustive | part of the report, read by consumers; new members are added under the same format name only when old readers can ignore them |
| `bmk-scan` | `TipReport` | struct | non_exhaustive | part of the report, read by consumers; new members are added under the same format name only when old readers can ignore them |
| `bmk-scan` | `FactsReport` | struct | non_exhaustive | part of the report, read by consumers; new members are added under the same format name only when old readers can ignore them |
| `bmk-scan` | `FactsCountsReport` | struct | non_exhaustive | part of the report, read by consumers; new members are added under the same format name only when old readers can ignore them |
| `bmk-scan` | `ProvenanceReport` | struct | non_exhaustive | part of the report, read by consumers; new members are added under the same format name only when old readers can ignore them |
| `bmk-scan` | `InputReport` | struct | non_exhaustive | part of the report, read by consumers; new members are added under the same format name only when old readers can ignore them |
| `bmk-scan` | `DeclarationReport` | struct | non_exhaustive | part of the report, read by consumers; new members are added under the same format name only when old readers can ignore them |
| `bmk-scan` | `Totals` | struct | non_exhaustive | part of the report, read by consumers; new members are added under the same format name only when old readers can ignore them |
| `bmk-scan` | `LevelTotals` | struct | non_exhaustive | part of the report, read by consumers; new members are added under the same format name only when old readers can ignore them |
| `bmk-scan` | `Summary` | struct | non_exhaustive | part of the report, read by consumers; new members are added under the same format name only when old readers can ignore them |
| `bmk-scan` | `EvidenceReport` | enum | non_exhaustive | part of the report, read by consumers; new members are added under the same format name only when old readers can ignore them |
| `bmk-scan` | `AttributeReport` | enum | non_exhaustive | part of the report, read by consumers; new members are added under the same format name only when old readers can ignore them |
| `bmk-scan` | `SourceReport` | struct | non_exhaustive | part of the report, read by consumers; new members are added under the same format name only when old readers can ignore them |
| `bmk-scan` | `OutputReport` | struct | non_exhaustive | part of the report, read by consumers; new members are added under the same format name only when old readers can ignore them |
