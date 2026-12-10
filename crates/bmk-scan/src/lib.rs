//! The exposure scan: derives the scripts of the inputs, finds their unspent
//! outputs in the chain facts, classifies each output under BIP 362, attaches
//! the attributes that never change a level, and builds the report.
//!
//! Scripts are looked up as they are derived; only those that hold unspent
//! outputs are kept, so memory grows with the outputs found, not with the
//! gap limit. A script that several inputs yield is reported once, under the
//! first input that yields it, with the keys and declared disclosures of all
//! of them.
//!
//! No I/O, no network: inputs and facts arrive parsed.

#![forbid(unsafe_code)]

pub mod canonical;
pub mod pdf;
pub mod report;

use std::collections::{BTreeMap, BTreeSet};

use bitcoin::hex::DisplayHex;
use bitcoin::{Address, Network, ScriptBuf};
use bmk_core::classify::script_commits_to_key;
use bmk_core::facts::{Disclosure, History, Utxo};
use bmk_core::facts_json::{network_name, FactsMeta};
use bmk_core::keys::XCoord;
use bmk_core::{classify, Action, ChainFacts, Evidence, Level};
use bmk_inputs::addresses::AddressEntry;
use bmk_inputs::descriptors::{Deriver, ParsedDescriptor, SingleDescriptor};
use bmk_inputs::disclosure::{xkey_derivable_from, DisclosedXpub, SignedMessage};
use bmk_inputs::xpub::XpubInput;
use bmk_inputs::InputError;

use crate::canonical::report_digest;
use crate::report::*;

/// Name written in reports.
pub const TOOL_NAME: &str = "btc-migration-kit";

/// Largest derivation index reached on a ranged descriptor (BIP 32 unhardened
/// limit), the default of [`ScanOptions::max_derivation_index`].
pub const MAX_DERIVATION_INDEX: u32 = 0x7fff_ffff;

/// Largest gap limit accepted. A larger one would make a scan of an extended
/// public key derive millions of scripts per chain.
pub const MAX_GAP_LIMIT: u32 = 100_000;

/// One scan input, already parsed.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum ScanInput {
    /// One output descriptor.
    Descriptor {
        /// Its parsed form.
        parsed: ParsedDescriptor,
    },
    /// A file of descriptors (lines, `listdescriptors` output or a Coldcard export).
    DescriptorFile {
        /// Its descriptors.
        parsed: Vec<ParsedDescriptor>,
        /// SHA-256 of the file.
        file_sha256: String,
        /// Multisig sections of a Coldcard export that no multisig setup file given with it covers
        /// (cosigner keys alone): the report warns.
        left_out: Vec<String>,
    },
    /// An extended public key and the descriptors it stands for.
    Xpub {
        /// Its parsed form.
        parsed: XpubInput,
    },
    /// An address list.
    Addresses {
        /// Its entries.
        entries: Vec<AddressEntry>,
        /// SHA-256 of the file.
        file_sha256: String,
    },
}

/// Declared off-chain disclosures.
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct Declarations {
    /// Extended public keys given to third parties.
    pub xpubs: Vec<DisclosedXpub>,
    /// Published signed messages.
    pub signed_messages: Vec<SignedMessage>,
}

/// Scan settings.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct ScanOptions {
    /// The network the inputs and facts must belong to.
    pub network: Network,
    /// Unused consecutive scripts after the last used one, per ranged
    /// descriptor: from 1 to [`MAX_GAP_LIMIT`].
    pub gap_limit: u32,
    /// The highest index derived on a ranged descriptor; the scan stops there
    /// with a warning. At most [`MAX_DERIVATION_INDEX`], its default.
    pub max_derivation_index: u32,
}

impl ScanOptions {
    /// Settings for `network` and `gap_limit`, deriving up to the last
    /// unhardened index.
    pub fn new(network: Network, gap_limit: u32) -> Self {
        ScanOptions { network, gap_limit, max_derivation_index: MAX_DERIVATION_INDEX }
    }
}

/// The facts document as the report describes it.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct FactsInfo {
    /// What the document says about itself.
    pub meta: FactsMeta,
    /// SHA-256 of the document bytes, hex.
    pub sha256: String,
}

impl FactsInfo {
    /// The facts document `meta`, whose bytes have the SHA-256 `sha256` (hex).
    pub fn new(meta: FactsMeta, sha256: impl Into<String>) -> Self {
        FactsInfo { meta, sha256: sha256.into() }
    }
}

/// Why a scan cannot run.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ScanError {
    /// The facts describe another network.
    NetworkMismatch {
        /// The facts' network.
        facts: String,
        /// The requested network.
        requested: String,
    },
    /// The gap limit is zero.
    GapLimitZero,
    /// The gap limit is above [`MAX_GAP_LIMIT`].
    GapLimitTooLarge,
    /// An input cannot be derived.
    Input(InputError),
}

impl core::fmt::Display for ScanError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ScanError::NetworkMismatch { facts, requested } => {
                write!(f, "the facts describe {facts}, but the scan is for {requested}")
            }
            ScanError::GapLimitZero => f.write_str("the gap limit must be at least 1"),
            ScanError::GapLimitTooLarge => write!(f, "the gap limit must be at most {MAX_GAP_LIMIT}"),
            ScanError::Input(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for ScanError {}

impl From<InputError> for ScanError {
    fn from(e: InputError) -> Self {
        ScanError::Input(e)
    }
}

/// A script that holds unspent outputs, with what every input that yields it
/// knows about it.
struct Found {
    /// The first input that yields it, and its derivation index there.
    input: usize,
    derivation_index: Option<u32>,
    /// Keys of the script, from every input that yields it.
    keys: BTreeSet<XCoord>,
    /// Declared extended keys from which it derives, from every input.
    disclosed_by_xpub: BTreeSet<usize>,
    utxos: Vec<Utxo>,
}

/// Scripts as they are derived or listed.
struct Collector<'a> {
    facts: &'a dyn ChainFacts,
    found: BTreeMap<ScriptBuf, Found>,
    /// Per input: scripts derived or listed.
    scripts: Vec<u64>,
    /// Per input: distinct scripts that hold unspent outputs.
    with_unspent: Vec<BTreeSet<ScriptBuf>>,
}

impl Collector<'_> {
    fn offer(
        &mut self,
        script_pubkey: ScriptBuf,
        input: usize,
        derivation_index: Option<u32>,
        keys: &[XCoord],
        disclosed_by_xpub: &[usize],
    ) {
        self.scripts[input] += 1;
        if let Some(found) = self.found.get_mut(&script_pubkey) {
            found.keys.extend(keys.iter().copied());
            found.disclosed_by_xpub.extend(disclosed_by_xpub.iter().copied());
            self.with_unspent[input].insert(script_pubkey);
            return;
        }
        let utxos = self.facts.unspent_outputs(&script_pubkey);
        if utxos.is_empty() {
            return;
        }
        self.with_unspent[input].insert(script_pubkey.clone());
        self.found.insert(
            script_pubkey,
            Found {
                input,
                derivation_index,
                keys: keys.iter().copied().collect(),
                disclosed_by_xpub: disclosed_by_xpub.iter().copied().collect(),
                utxos,
            },
        );
    }
}

/// Input labels as the report writes them.
pub fn input_label(input: &ScanInput, ordinal: usize) -> String {
    match input {
        ScanInput::Descriptor { .. } => format!("descriptor {ordinal}"),
        ScanInput::DescriptorFile { .. } => format!("descriptor file {ordinal}"),
        ScanInput::Xpub { .. } => format!("extended public key {ordinal}"),
        ScanInput::Addresses { .. } => format!("address list {ordinal}"),
    }
}

struct Deriving<'a> {
    deriver: Deriver,
    facts: &'a dyn ChainFacts,
    declarations: &'a Declarations,
    gap_limit: u32,
    max_index: u32,
    warnings: BTreeSet<String>,
}

impl Deriving<'_> {
    fn disclosed_by(&self, single: &SingleDescriptor) -> Vec<usize> {
        let xkeys = single.xkeys();
        self.declarations
            .xpubs
            .iter()
            .enumerate()
            .filter(|(_, d)| xkeys.iter().any(|x| xkey_derivable_from(x, &d.key, self.deriver.secp())))
            .map(|(i, _)| i)
            .collect()
    }

    fn derive_single(
        &mut self,
        single: &SingleDescriptor,
        input: usize,
        label: &str,
        out: &mut Collector<'_>,
    ) -> Result<(), ScanError> {
        let disclosed_by_xpub = self.disclosed_by(single);
        if !single.ranged {
            let d = self.deriver.derive(single, 0, label)?;
            out.offer(d.script_pubkey, input, None, &d.keys, &disclosed_by_xpub);
            return Ok(());
        }
        let mut index: u32 = 0;
        let mut last_used: Option<u32> = None;
        loop {
            let end = last_used.map_or(u64::from(self.gap_limit), |u| u64::from(u) + 1 + u64::from(self.gap_limit));
            if u64::from(index) >= end {
                break;
            }
            if index > self.max_index {
                self.warnings.insert(format!(
                    "{label}: derivation stopped at index {}; later scripts were not scanned",
                    self.max_index
                ));
                break;
            }
            let d = self.deriver.derive(single, index, label)?;
            if self.facts.script_used(&d.script_pubkey) {
                last_used = Some(index);
            }
            out.offer(d.script_pubkey, input, d.index, &d.keys, &disclosed_by_xpub);
            index += 1;
        }
        Ok(())
    }

    fn derive_parsed(
        &mut self,
        parsed: &ParsedDescriptor,
        input: usize,
        label: &str,
        out: &mut Collector<'_>,
    ) -> Result<(), ScanError> {
        for (i, single) in parsed.singles.iter().enumerate() {
            let single_label = if parsed.singles.len() > 1 { format!("{label}, path {i}") } else { label.to_string() };
            self.derive_single(single, input, &single_label, out)?;
        }
        Ok(())
    }
}

fn hex32(bytes: &[u8; 32]) -> String {
    bytes.to_lower_hex_string()
}

fn evidence_report(e: &Evidence, utxo_txid: &str, utxo_height: u32) -> EvidenceReport {
    match e {
        Evidence::StructuralPublicKey { valid_keys } => EvidenceReport::StructuralPublicKey {
            valid_keys: *valid_keys as u64,
            txid: utxo_txid.to_string(),
            height: utxo_height,
        },
        Evidence::NoValidPublicKey => EvidenceReport::NoValidPublicKey,
        Evidence::UnrecognizedScript => EvidenceReport::UnrecognizedScript,
        Evidence::OwnSpendCount { count, first_spend } => EvidenceReport::OwnSpendCount {
            count: *count,
            txid: first_spend.map(|r| r.txid.to_string()),
            height: first_spend.map(|r| r.height),
        },
        Evidence::Derived { via, sighting } => {
            let txid = sighting.at.map(|r| r.txid.to_string());
            let height = sighting.at.map(|r| r.height);
            let via = via.as_str().to_string();
            match &sighting.disclosure {
                Disclosure::PublishedKey { x, encoding } => EvidenceReport::DerivedPublishedKey {
                    via,
                    public_key_x: hex32(x),
                    encoding: encoding.as_str().to_string(),
                    txid,
                    height,
                },
                Disclosure::RevealedScript { script_sha256 } => {
                    EvidenceReport::DerivedRevealedScript { via, script_sha256: hex32(script_sha256), txid, height }
                }
                Disclosure::Indexed { table, index_height } => EvidenceReport::DerivedIndexRecord {
                    via,
                    table: table.file_name().to_string(),
                    index_height: *index_height,
                },
                Disclosure::RevealedLeaf { leaf_hash, leaf_version, depth } => EvidenceReport::DerivedRevealedLeaf {
                    via,
                    leaf_hash: hex32(leaf_hash),
                    leaf_version: *leaf_version,
                    depth: *depth,
                    txid,
                    height,
                },
            }
        }
        Evidence::DerivedConditionNotMet { tip_height } => {
            EvidenceReport::DerivedConditionNotMet { tip_height: *tip_height }
        }
        Evidence::PartialHistory { spend_count } => EvidenceReport::PartialHistory { spend_count: *spend_count },
    }
}

const P2MR_NOTE: &str = "witness version 2, 32-byte output while BIP 360 is not active: anyone can spend it; the level describes it as P2MR";

fn add(t: &mut Totals, value: u64) {
    t.outputs += 1;
    t.value_sats = t.value_sats.saturating_add(value);
}

/// Runs a scan.
pub fn scan(
    inputs: &[ScanInput],
    declarations: &Declarations,
    facts: &dyn ChainFacts,
    facts_info: &FactsInfo,
    options: &ScanOptions,
) -> Result<Report, ScanError> {
    if facts.network() != options.network {
        return Err(ScanError::NetworkMismatch {
            facts: network_name(facts.network()).to_string(),
            requested: network_name(options.network).to_string(),
        });
    }
    if options.gap_limit == 0 {
        return Err(ScanError::GapLimitZero);
    }
    if options.gap_limit > MAX_GAP_LIMIT {
        return Err(ScanError::GapLimitTooLarge);
    }
    let mut deriving = Deriving {
        deriver: Deriver::default(),
        facts,
        declarations,
        gap_limit: options.gap_limit,
        max_index: options.max_derivation_index.min(MAX_DERIVATION_INDEX),
        warnings: BTreeSet::new(),
    };
    let mut collector = Collector {
        facts,
        found: BTreeMap::new(),
        scripts: vec![0; inputs.len()],
        with_unspent: vec![BTreeSet::new(); inputs.len()],
    };
    let mut input_reports = Vec::new();
    for (i, input) in inputs.iter().enumerate() {
        let label = input_label(input, i + 1);
        let mut checksums = Vec::new();
        let mut fingerprints = Vec::new();
        let (kind, file_sha256) = match input {
            ScanInput::Descriptor { parsed } => {
                deriving.derive_parsed(parsed, i, &label, &mut collector)?;
                checksums.push(parsed.checksum.clone());
                fingerprints.extend(parsed.fingerprints.iter().cloned());
                ("descriptor", None)
            }
            ScanInput::DescriptorFile { parsed, file_sha256, left_out } => {
                if !left_out.is_empty() {
                    deriving.warnings.insert(format!(
                        "{label}: the multisig section(s) {} of the Coldcard export name one cosigner's key, not a \
                         wallet, and were not scanned; give the wallet's Coldcard multisig setup file or its descriptor",
                        left_out.join(", ")
                    ));
                }
                for (j, p) in parsed.iter().enumerate() {
                    deriving.derive_parsed(p, i, &format!("{label}, descriptor {}", j + 1), &mut collector)?;
                    checksums.push(p.checksum.clone());
                    fingerprints.extend(p.fingerprints.iter().cloned());
                }
                ("descriptor_file", Some(file_sha256.clone()))
            }
            ScanInput::Xpub { parsed } => {
                for (name, p) in &parsed.descriptors {
                    deriving.derive_parsed(p, i, &format!("{label} ({name})"), &mut collector)?;
                    checksums.push(p.checksum.clone());
                    fingerprints.extend(p.fingerprints.iter().cloned());
                }
                fingerprints.push(parsed.key.xpub.fingerprint().to_string());
                ("xpub", None)
            }
            ScanInput::Addresses { entries, file_sha256 } => {
                for e in entries {
                    collector.offer(e.script_pubkey.clone(), i, None, &[], &[]);
                }
                ("address_list", Some(file_sha256.clone()))
            }
        };
        fingerprints.sort();
        fingerprints.dedup();
        input_reports.push(InputReport {
            kind: kind.to_string(),
            label,
            file_sha256,
            descriptor_checksums: checksums,
            key_fingerprints: fingerprints,
            scripts: collector.scripts[i],
            scripts_with_unspent_outputs: collector.with_unspent[i].len() as u64,
        });
    }

    let mut outputs = Vec::new();
    let mut declaration_counts = vec![0u64; declarations.xpubs.len() + declarations.signed_messages.len()];
    for (script_pubkey, found) in collector.found {
        // Each script is classified once; all its unspent outputs share the level.
        let c = classify(&script_pubkey, facts);
        let mut attributes = Vec::new();
        if c.p2mr_pre_activation {
            attributes.push(AttributeReport::P2mrPreActivation { note: P2MR_NOTE.to_string() });
        }
        let mut marking = Vec::new();
        for &d in &found.disclosed_by_xpub {
            marking.push(d);
            attributes.push(AttributeReport::OutOfBandDisclosure {
                chain_derived: false,
                via: "extended_public_key".to_string(),
                reference: declarations.xpubs[d].key.xpub.fingerprint().to_string(),
                advice: Action::Migrate,
            });
        }
        for (m, message) in declarations.signed_messages.iter().enumerate() {
            if found.keys.contains(&message.x) || script_commits_to_key(&script_pubkey, &message.x) {
                marking.push(declarations.xpubs.len() + m);
                attributes.push(AttributeReport::OutOfBandDisclosure {
                    chain_derived: false,
                    via: "signed_message".to_string(),
                    reference: message.address.clone(),
                    advice: Action::Migrate,
                });
            }
        }
        let address = Address::from_script(&script_pubkey, options.network).ok().map(|a| a.to_string());
        for utxo in found.utxos {
            for &d in &marking {
                declaration_counts[d] += 1;
            }
            let txid = utxo.outpoint.txid.to_string();
            outputs.push(OutputReport {
                outpoint: utxo.outpoint.to_string(),
                height: utxo.height,
                value_sats: utxo.value.to_sat(),
                script_pubkey: script_pubkey.to_hex_string(),
                address: address.clone(),
                script_type: (&c.script_type).into(),
                level: c.level,
                action: c.level.action(),
                evidence: c.evidence.iter().map(|e| evidence_report(e, &txid, utxo.height)).collect(),
                attributes: attributes.clone(),
                source: SourceReport { input: found.input as u64, derivation_index: found.derivation_index },
            });
        }
    }
    outputs.sort_by(|a, b| {
        let key = |o: &OutputReport| {
            let (txid, vout) = o.outpoint.split_once(':').unwrap_or((&o.outpoint, "0"));
            (txid.to_string(), vout.parse::<u32>().unwrap_or(0))
        };
        key(a).cmp(&key(b))
    });

    let mut by_level: BTreeMap<String, LevelTotals> = Level::ALL
        .iter()
        .map(|l| (level_key(*l), LevelTotals { outputs: 0, value_sats: 0, action: l.action() }))
        .collect();
    let mut total = Totals::default();
    let mut out_of_band = Totals::default();
    let mut pre_activation = Totals::default();
    for o in &outputs {
        let t = by_level.get_mut(&level_key(o.level)).expect("every level is present");
        t.outputs += 1;
        t.value_sats = t.value_sats.saturating_add(o.value_sats);
        add(&mut total, o.value_sats);
        if o.attributes.iter().any(|a| matches!(a, AttributeReport::OutOfBandDisclosure { .. })) {
            add(&mut out_of_band, o.value_sats);
        }
        if o.attributes.iter().any(|a| matches!(a, AttributeReport::P2mrPreActivation { .. })) {
            add(&mut pre_activation, o.value_sats);
        }
    }

    let meta = &facts_info.meta;
    let mut warnings = deriving.warnings;
    if meta.history == History::Partial {
        warnings.insert(
            "history is partial: a hash-committed output with no positive spend count and no matching published key, \
             script or leaf is UNDETERMINED, as BIP 362 requires; only facts checked against every confirmed \
             transaction can establish EXPOSED_ON_SPEND"
                .to_string(),
        );
    }
    if pre_activation.outputs > 0 {
        warnings.insert(format!(
            "{} output(s) are witness version 2, 32-byte outputs: before BIP 360 activates, anyone can spend them",
            pre_activation.outputs
        ));
    }
    if meta.counts.ignored_keys > 0 {
        warnings.insert(format!(
            "{} published key entr(ies) of the facts are not valid secp256k1 points and were ignored",
            meta.counts.ignored_keys
        ));
    }
    if let Some(p) = meta.provenance.as_ref().filter(|p| p.remote && p.scripts_asked > 0) {
        warnings.insert(format!(
            "the facts come from a server on another machine ({}, {}): it received {} script(s) of this wallet and can \
             link them",
            p.server_kind, p.server, p.scripts_asked
        ));
    }
    let unmatched = (meta.counts.utxos as u64).saturating_sub(total.outputs);
    if unmatched > 0 {
        warnings.insert(format!(
            "{unmatched} unspent output(s) of the facts belong to none of the scanned scripts and are not reported"
        ));
    }

    let mut declarations_report = Vec::new();
    for (i, d) in declarations.xpubs.iter().enumerate() {
        declarations_report.push(DeclarationReport {
            via: "extended_public_key".to_string(),
            reference: d.key.xpub.fingerprint().to_string(),
            outputs: declaration_counts[i],
        });
    }
    for (m, s) in declarations.signed_messages.iter().enumerate() {
        declarations_report.push(DeclarationReport {
            via: "signed_message".to_string(),
            reference: s.address.clone(),
            outputs: declaration_counts[declarations.xpubs.len() + m],
        });
    }

    let mut report = Report {
        format: REPORT_FORMAT.to_string(),
        tool: ToolInfo { name: TOOL_NAME.to_string(), version: env!("CARGO_PKG_VERSION").to_string() },
        standard: StandardInfo {
            bip362: bmk_core::BIP362_VERSION.to_string(),
            bip362_text_commit: bmk_core::BIP362_TEXT_COMMIT.to_string(),
            bip360: bmk_core::BIP360_VERSION.to_string(),
        },
        notice: NOTICE.to_string(),
        network: network_name(options.network).to_string(),
        facts: FactsReport {
            format: meta.format.clone(),
            sha256: facts_info.sha256.clone(),
            tip: TipReport { height: meta.tip.height, hash: meta.tip.hash.to_string() },
            history: match meta.history {
                History::Complete => "complete",
                History::Partial => "partial",
            }
            .to_string(),
            bip360_active: meta.bip360_active,
            source: meta.source.clone(),
            counts: FactsCountsReport {
                utxos: meta.counts.utxos as u64,
                scripts: meta.counts.scripts as u64,
                published_keys: meta.counts.published_keys as u64,
                ignored_published_keys: meta.counts.ignored_keys as u64,
                revealed_scripts: meta.counts.revealed_scripts as u64,
                revealed_leaves: meta.counts.revealed_leaves as u64,
                transactions: meta.counts.transactions as u64,
                indexed_commitments: meta.counts.indexed_commitments as u64,
            },
            provenance: meta.provenance.as_ref().map(|p| ProvenanceReport {
                mode: p.mode.clone(),
                server_kind: p.server_kind.clone(),
                server: p.server.clone(),
                software: p.software.clone(),
                remote: p.remote,
                scripts_asked: p.scripts_asked,
                neighbour_scripts_asked: p.neighbour_scripts_asked,
                merkle_proofs_checked: p.merkle_proofs_checked,
                unconfirmed_ignored: p.unconfirmed_ignored,
            }),
        },
        inputs: input_reports,
        declarations: declarations_report,
        summary: Summary { by_level, total, out_of_band_disclosure: out_of_band, p2mr_pre_activation: pre_activation },
        outputs,
        warnings: warnings.into_iter().collect(),
        digest: String::new(),
    };
    report.digest = report_digest(&report.to_value());
    Ok(report)
}
