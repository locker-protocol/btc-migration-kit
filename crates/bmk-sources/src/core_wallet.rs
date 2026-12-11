//! Light mode from a watch-only wallet of the user's own Bitcoin Core, rescanned from a birthday
//! (lot M2h): the same scan as [`crate::light`] and [`crate::esplora`] ([`crate::script_scan`]), the
//! node answering instead of an index server.
//!
//! Each batch of scripts the scan asks about is imported into a wallet without private keys as
//! `raw()` descriptors with the birthday as their timestamp (`importdescriptors`), which makes the
//! node rescan the chain from that date for them (quickly with `-blockfilterindex=1`). The wallet
//! then holds every transaction since the birthday that pays one of its scripts or spends one of
//! their outputs (`listsinceblock`, `gettransaction`); a script's history is read from those
//! transactions. The scripts of the outputs a transaction spends come from the node's undo data
//! (`getrawtransaction` with verbosity 2 and the block's hash, Bitcoin Core 25 or later), so no
//! transaction index is needed; every listed transaction is checked against its block header by the
//! node's own Merkle proof (`gettxoutproof`).
//!
//! The history is partial: nothing before the birthday is seen, and a key published under a script
//! the wallet does not hold is not seen either. The wallet stays on the node (a script imported
//! once is not imported again, unless with an earlier birthday): it is the user's own node, and the
//! facts name the wallet. A wallet that holds private keys is refused.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;
use std::time::Duration;

use bitcoin::consensus::encode::deserialize;
use bitcoin::hex::FromHex;
use bitcoin::{BlockHash, MerkleBlock, Network, OutPoint, ScriptBuf, Transaction, Txid};
use bmk_core::facts::ChainTip;
use bmk_core::facts_json::network_name;
use bmk_inputs::descriptors::ParsedDescriptor;
use miniscript::descriptor::checksum::Engine;
use serde_json::{json, Value};

use crate::rpc::{valid_wallet_name, Rpc};
use crate::script_scan::{scan, History, ScriptIndex};
use crate::{network_of_chain, Provenance};

/// The wallet's name when none is given.
pub const DEFAULT_WALLET: &str = "bmk-facts-watch";
/// How long one import (and its rescan) may take.
pub const RESCAN_TIMEOUT: Duration = Duration::from_secs(24 * 3600);
/// The window Bitcoin Core rescans before a descriptor's timestamp (`TIMESTAMP_WINDOW`, 2 hours).
pub const TIMESTAMP_WINDOW: u64 = 7200;

/// A birthday: `genesis`, a date `YYYY-MM-DD` (midnight UTC) or a Unix time in seconds.
pub fn parse_birthday(text: &str) -> Result<u64, String> {
    let text = text.trim();
    if text == "genesis" {
        return Ok(0);
    }
    if !text.is_empty() && text.chars().all(|c| c.is_ascii_digit()) {
        return text
            .parse::<u64>()
            .ok()
            .filter(|t| *t <= 4_102_444_800)
            .ok_or_else(|| "the birthday as a Unix time must be at most 4102444800 (2100-01-01)".to_string());
    }
    let parts: Vec<&str> = text.split('-').collect();
    let bad = || "the birthday must be genesis, a date YYYY-MM-DD or a Unix time".to_string();
    if parts.len() != 3 || parts[0].len() != 4 || parts[1].len() != 2 || parts[2].len() != 2 {
        return Err(bad());
    }
    let n = |s: &str| s.parse::<u32>().map_err(|_| bad());
    let (y, m, d) = (n(parts[0])?, n(parts[1])?, n(parts[2])?);
    if !(2009..=2099).contains(&y) || !(1..=12).contains(&m) || d == 0 || d > days_in_month(y, m) {
        return Err("the birthday's date is not a day of 2009 to 2099".to_string());
    }
    Ok(days_from_civil(y, m, d) * 86_400)
}

fn days_in_month(y: u32, m: u32) -> u32 {
    match m {
        4 | 6 | 9 | 11 => 30,
        2 if (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400) => 29,
        2 => 28,
        _ => 31,
    }
}

/// Days from 1970-01-01 to the date (Howard Hinnant's algorithm), for years from 1970.
fn days_from_civil(y: u32, m: u32, d: u32) -> u64 {
    let y = if m <= 2 { y - 1 } else { y } as u64;
    let era = y / 400;
    let yoe = y - era * 400;
    let m = m as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d as u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The date of a Unix time, `YYYY-MM-DD` (UTC).
pub fn date_of(unix: u64) -> String {
    let z = unix / 86_400 + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + u64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

/// `raw(<hex>)#<checksum>`: the descriptor of one script, with its checksum (BIP 380).
pub fn raw_descriptor(script: &ScriptBuf) -> String {
    let body = format!("raw({})", script.to_hex_string());
    let mut e = Engine::new();
    e.input(&body).expect("hex and parentheses are in the descriptor alphabet");
    format!("{body}#{}", e.checksum())
}

/// The script of a `raw(<hex>)` descriptor as `listdescriptors` writes it (checksum allowed).
pub fn script_of_raw(desc: &str) -> Option<ScriptBuf> {
    let body = desc.split('#').next()?;
    let hex = body.strip_prefix("raw(")?.strip_suffix(')')?;
    Vec::<u8>::from_hex(hex).ok().map(ScriptBuf::from_bytes)
}

/// A wallet transaction: the transaction, and the height of its block when that block is in the
/// node's best chain at or below the tip.
#[derive(Clone, Debug)]
pub struct WalletTx {
    pub tx: Transaction,
    pub height: Option<u32>,
}

/// The history of each script in `scripts`, from the wallet's transactions: a transaction is in a
/// script's history when it pays the script or spends an output that pays it (found among the
/// wallet's transactions, which hold every output paying a wallet script).
pub fn histories_from(wallet: &BTreeMap<Txid, WalletTx>, scripts: &[&ScriptBuf]) -> Vec<History> {
    let mut touches: BTreeMap<&ScriptBuf, BTreeSet<Txid>> = BTreeMap::new();
    let asked: BTreeSet<&ScriptBuf> = scripts.iter().copied().collect();
    for (txid, w) in wallet {
        for o in &w.tx.output {
            if let Some(s) = asked.get(&o.script_pubkey) {
                touches.entry(s).or_default().insert(*txid);
            }
        }
        for i in &w.tx.input {
            let OutPoint { txid: parent, vout } = i.previous_output;
            if let Some(o) = wallet.get(&parent).and_then(|p| p.tx.output.get(vout as usize)) {
                if let Some(s) = asked.get(&o.script_pubkey) {
                    touches.entry(s).or_default().insert(*txid);
                }
            }
        }
    }
    scripts
        .iter()
        .map(|s| {
            let mut h = History::default();
            for t in touches.get(s).into_iter().flatten() {
                match wallet[t].height {
                    Some(height) => h.confirmed.push((*t, height)),
                    None => h.unconfirmed += 1,
                }
            }
            h
        })
        .collect()
}

/// Whether the serialized `CMerkleBlock` of `gettxoutproof` proves `txid` under `header`.
pub fn merkle_block_proves(proof: &[u8], txid: &Txid, header: &bitcoin::block::Header) -> bool {
    let Ok(mb) = deserialize::<MerkleBlock>(proof) else { return false };
    if mb.header != *header {
        return false;
    }
    let (mut matches, mut indexes) = (Vec::new(), Vec::new());
    mb.extract_matches(&mut matches, &mut indexes).is_ok() && matches.contains(txid)
}

/// A watch-only wallet of the node, as a [`ScriptIndex`].
pub struct CoreWallet {
    rpc: Rpc,
    wallet: String,
    birthday: u64,
    tip: ChainTip,
    /// The wallet's `raw()` scripts and their timestamps.
    imported: BTreeMap<ScriptBuf, u64>,
    /// The wallet's transactions, read after each import.
    txs: BTreeMap<Txid, WalletTx>,
    hashes: BTreeMap<u32, BlockHash>,
    /// Whether this run loaded the wallet (it is unloaded at the end).
    loaded_here: bool,
    /// Scripts imported by this run.
    pub imported_now: u64,
    /// Imports made (each one a rescan from the birthday).
    pub rescans: u64,
}

impl CoreWallet {
    /// Opens (or creates) the watch-only wallet `wallet` on the node, after checking the network,
    /// the tip, and that a pruned node still holds the blocks from the birthday.
    pub fn open(mut rpc: Rpc, network: Network, wallet: &str, birthday: u64) -> Result<Self, String> {
        if !valid_wallet_name(wallet) {
            return Err("a wallet name may hold only letters, digits, - and _ (1 to 64)".to_string());
        }
        let info = rpc.call("getblockchaininfo", json!([]))?;
        let chain = info.get("chain").and_then(Value::as_str).ok_or("getblockchaininfo: no chain")?;
        if network_of_chain(chain) != Some(network) {
            return Err(format!("the node runs {chain}, not the network asked"));
        }
        if info.get("initialblockdownload").and_then(Value::as_bool) == Some(true) && network != Network::Regtest {
            return Err("the node is still in its initial block download; run again when it is synced".to_string());
        }
        let tip = read_tip(&mut rpc)?;
        // Bitcoin Core does not rescan from a time after its tip; the facts would name a birthday
        // that was not applied.
        let tip_header = rpc.call("getblockheader", json!([tip.hash.to_string()]))?;
        let tip_time = tip_header.get("time").and_then(Value::as_u64).ok_or("getblockheader: no time")?;
        if birthday > tip_time {
            return Err(format!(
                "the birthday {} is after the node's tip (block {}, {}): there is nothing to rescan from it; \
                 give the day the wallet was created",
                date_of(birthday),
                tip.height,
                date_of(tip_time)
            ));
        }
        if info.get("pruned").and_then(Value::as_bool) == Some(true) {
            let first = info.get("pruneheight").and_then(Value::as_u64).ok_or("getblockchaininfo: no pruneheight")?;
            let hash = rpc.call("getblockhash", json!([first]))?;
            let header = rpc.call("getblockheader", json!([hash]))?;
            let time = header.get("time").and_then(Value::as_u64).ok_or("getblockheader: no time")?;
            if time + TIMESTAMP_WINDOW > birthday {
                return Err(format!(
                    "the node is pruned: its first block kept is {first} ({}), after the birthday {}; \
                     the rescan needs the blocks from the birthday",
                    date_of(time),
                    date_of(birthday)
                ));
            }
        }
        let loaded: Vec<String> = rpc
            .call("listwallets", json!([]))?
            .as_array()
            .ok_or("listwallets: not a list")?
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect();
        let mut loaded_here = false;
        if !loaded.iter().any(|w| w == wallet) {
            match rpc.call("loadwallet", json!([wallet, false])) {
                Ok(_) => loaded_here = true,
                Err(e) if e.contains("error -18:") => {
                    // createwallet name disable_private_keys blank passphrase avoid_reuse descriptors load_on_startup
                    rpc.call("createwallet", json!([wallet, true, true, "", false, true, false]))?;
                    loaded_here = true;
                }
                Err(e) => return Err(e),
            }
        }
        let w = rpc.call_wallet(wallet, "getwalletinfo", json!([]))?;
        if w.get("private_keys_enabled").and_then(Value::as_bool) != Some(false)
            || w.get("descriptors").and_then(Value::as_bool) != Some(true)
        {
            if loaded_here {
                let _ = rpc.call("unloadwallet", json!([wallet]));
            }
            return Err(format!(
                "the wallet {wallet} holds private keys or is not a descriptor wallet: bmk-facts uses only a \
                 watch-only descriptor wallet of its own (--wallet NAME)"
            ));
        }
        let mut imported = BTreeMap::new();
        let list = rpc.call_wallet(wallet, "listdescriptors", json!([]))?;
        for d in list.get("descriptors").and_then(Value::as_array).ok_or("listdescriptors: no descriptors")? {
            let desc = d.get("desc").and_then(Value::as_str).unwrap_or_default();
            let ts = d.get("timestamp").and_then(Value::as_u64).unwrap_or(u64::MAX);
            if let Some(s) = script_of_raw(desc) {
                imported.insert(s, ts);
            }
        }
        let mut cw = CoreWallet {
            rpc,
            wallet: wallet.to_string(),
            birthday,
            tip,
            imported,
            txs: BTreeMap::new(),
            hashes: BTreeMap::new(),
            loaded_here,
            imported_now: 0,
            rescans: 0,
        };
        cw.read_wallet()?;
        Ok(cw)
    }

    pub fn tip(&self) -> ChainTip {
        self.tip
    }

    pub fn calls(&self) -> u64 {
        self.rpc.calls
    }

    pub fn remote(&self) -> bool {
        self.rpc.remote
    }

    pub fn addr(&self) -> String {
        self.rpc.addr().to_string()
    }

    /// What the node says it runs (`getnetworkinfo`'s `subversion`).
    pub fn software(&mut self) -> Result<String, String> {
        let v = self.rpc.call("getnetworkinfo", json!([]))?;
        Ok(v.get("subversion").and_then(Value::as_str).unwrap_or("unknown").chars().take(200).collect())
    }

    /// The node's tip now.
    pub fn read_tip(&mut self) -> Result<ChainTip, String> {
        read_tip(&mut self.rpc)
    }

    /// Unloads the wallet if this run loaded it.
    pub fn close(mut self) -> Result<(), String> {
        if self.loaded_here {
            self.rpc.call("unloadwallet", json!([self.wallet]))?;
        }
        Ok(())
    }

    fn hash_at(&mut self, height: u32) -> Result<BlockHash, String> {
        if let Some(h) = self.hashes.get(&height) {
            return Ok(*h);
        }
        let v = self.rpc.call("getblockhash", json!([height]))?;
        let h =
            BlockHash::from_str(v.as_str().ok_or("getblockhash: not text")?).map_err(|_| "getblockhash: bad hash")?;
        self.hashes.insert(height, h);
        Ok(h)
    }

    /// Reads every wallet transaction (`listsinceblock` from the genesis block, then `gettransaction`
    /// for the new ones); a transaction counts as confirmed when its block is the node's block at its
    /// height, at or below the tip read at the start.
    fn read_wallet(&mut self) -> Result<(), String> {
        let params = json!({"target_confirmations": 1, "include_watchonly": true, "include_removed": false, "include_change": true});
        let list = self.rpc.call_wallet(&self.wallet, "listsinceblock", params)?;
        let mut seen: BTreeMap<Txid, Option<(BlockHash, u32)>> = BTreeMap::new();
        for e in list.get("transactions").and_then(Value::as_array).ok_or("listsinceblock: no transactions")? {
            let txid = e.get("txid").and_then(Value::as_str).ok_or("listsinceblock: an entry without txid")?;
            let txid = Txid::from_str(txid).map_err(|_| "listsinceblock: bad txid")?;
            let block = match (e.get("blockhash").and_then(Value::as_str), e.get("blockheight").and_then(Value::as_u64))
            {
                (Some(h), Some(height)) => Some((
                    BlockHash::from_str(h).map_err(|_| "listsinceblock: bad blockhash")?,
                    u32::try_from(height).map_err(|_| "listsinceblock: height out of range")?,
                )),
                _ => None,
            };
            seen.insert(txid, block);
        }
        for (txid, block) in seen {
            let height = match block {
                Some((hash, h)) if h >= 1 && h <= self.tip.height && self.hash_at(h)? == hash => Some(h),
                _ => None,
            };
            if let Some(w) = self.txs.get_mut(&txid) {
                w.height = height;
                continue;
            }
            let v = self.rpc.call_wallet(
                &self.wallet,
                "gettransaction",
                json!({"txid": txid.to_string(), "include_watchonly": true, "verbose": false}),
            )?;
            let hex = v.get("hex").and_then(Value::as_str).ok_or("gettransaction: no hex")?;
            let bytes = Vec::<u8>::from_hex(hex).map_err(|_| "gettransaction: not hex")?;
            let tx: Transaction = deserialize(&bytes).map_err(|_| "gettransaction: not a transaction")?;
            if tx.compute_txid() != txid {
                return Err(format!("gettransaction: the node returned another transaction for {txid}"));
            }
            self.txs.insert(txid, WalletTx { tx, height });
        }
        Ok(())
    }

    /// Imports the scripts the wallet does not hold yet, or holds with a later timestamp than the
    /// birthday, in one `importdescriptors` (one rescan), then reads the wallet again.
    fn import(&mut self, scripts: &[&ScriptBuf]) -> Result<(), String> {
        let todo: Vec<&ScriptBuf> =
            // Bitcoin Core stores a timestamp of 0 as 1.
            scripts.iter().copied().filter(|s| self.imported.get(*s).is_none_or(|ts| *ts > self.birthday.max(1))).collect();
        if todo.is_empty() {
            return Ok(());
        }
        let requests: Vec<Value> = todo
            .iter()
            .map(|s| json!({"desc": raw_descriptor(s), "timestamp": self.birthday, "active": false}))
            .collect();
        let before = self.rpc.timeout;
        self.rpc.timeout = RESCAN_TIMEOUT;
        let r = self.rpc.call_wallet(&self.wallet, "importdescriptors", json!([requests]));
        self.rpc.timeout = before;
        let r = r?;
        let results = r.as_array().ok_or("importdescriptors: not a list")?;
        if results.len() != todo.len() {
            return Err("importdescriptors: an answer is missing".to_string());
        }
        for (s, res) in todo.iter().zip(results) {
            if res.get("success").and_then(Value::as_bool) != Some(true) {
                let msg = res.pointer("/error/message").and_then(Value::as_str).unwrap_or("refused");
                return Err(format!(
                    "importdescriptors refused raw({}): {}",
                    s.to_hex_string(),
                    msg.chars().take(200).collect::<String>()
                ));
            }
            self.imported.insert((*s).clone(), self.birthday);
        }
        self.imported_now += todo.len() as u64;
        self.rescans += 1;
        self.read_wallet()
    }
}

fn read_tip(rpc: &mut Rpc) -> Result<ChainTip, String> {
    let hash = rpc.call("getbestblockhash", json!([]))?;
    let hash = BlockHash::from_str(hash.as_str().ok_or("getbestblockhash: not text")?)
        .map_err(|_| "getbestblockhash: bad hash")?;
    let header = rpc.call("getblockheader", json!([hash.to_string()]))?;
    let height = header.get("height").and_then(Value::as_u64).ok_or("getblockheader: no height")?;
    Ok(ChainTip { height: u32::try_from(height).map_err(|_| "getblockheader: height out of range")?, hash })
}

impl ScriptIndex for CoreWallet {
    fn histories(&mut self, scripts: &[&ScriptBuf], _tip_height: u32) -> Result<Vec<History>, String> {
        self.import(scripts)?;
        Ok(histories_from(&self.txs, scripts))
    }

    fn raw_transactions(&mut self, txids: &[&Txid]) -> Result<Vec<Vec<u8>>, String> {
        txids
            .iter()
            .map(|t| match self.txs.get(*t) {
                Some(w) => Ok(bitcoin::consensus::serialize(&w.tx)),
                None => {
                    let v = self.rpc.call("getrawtransaction", json!([t.to_string(), false]))?;
                    let hex = v.as_str().ok_or("getrawtransaction: not hex")?;
                    Vec::<u8>::from_hex(hex).map_err(|_| "getrawtransaction: not hex".to_string())
                }
            })
            .collect()
    }

    fn header(&mut self, height: u32) -> Result<bitcoin::block::Header, String> {
        let hash = self.hash_at(height)?;
        let v = self.rpc.call("getblockheader", json!([hash.to_string(), false]))?;
        let bytes =
            Vec::<u8>::from_hex(v.as_str().ok_or("getblockheader: not hex")?).map_err(|_| "getblockheader: not hex")?;
        let header: bitcoin::block::Header = deserialize(&bytes).map_err(|_| "getblockheader: not a header")?;
        if header.block_hash() != hash {
            return Err(format!("the header the node gives for block {hash} is another block's"));
        }
        Ok(header)
    }

    fn proves_inclusion(&mut self, txid: &Txid, height: u32, header: &bitcoin::block::Header) -> Result<bool, String> {
        let hash = self.hash_at(height)?;
        let v = self.rpc.call("gettxoutproof", json!([[txid.to_string()], hash.to_string()]))?;
        let bytes =
            Vec::<u8>::from_hex(v.as_str().ok_or("gettxoutproof: not hex")?).map_err(|_| "gettxoutproof: not hex")?;
        Ok(merkle_block_proves(&bytes, txid, header))
    }

    fn prevout_scripts(&mut self, tx: &Transaction, height: u32) -> Result<Option<Vec<Option<ScriptBuf>>>, String> {
        let from_wallet: Vec<Option<Option<ScriptBuf>>> = tx
            .input
            .iter()
            .map(|i| {
                if i.previous_output.is_null() {
                    Some(None)
                } else {
                    let p = i.previous_output;
                    self.txs
                        .get(&p.txid)
                        .and_then(|w| w.tx.output.get(p.vout as usize))
                        .map(|o| Some(o.script_pubkey.clone()))
                }
            })
            .collect();
        if from_wallet.iter().all(Option::is_some) {
            return Ok(Some(from_wallet.into_iter().map(|s| s.expect("checked")).collect()));
        }
        // Inputs from outside the wallet: the node's undo data of the block.
        let txid = tx.compute_txid();
        let hash = self.hash_at(height)?;
        let v = self.rpc.call("getrawtransaction", json!([txid.to_string(), 2, hash.to_string()])).map_err(|e| {
            format!(
                "{e} (the spent outputs come from the node's undo data: Bitcoin Core 25 or later, blocks not pruned)"
            )
        })?;
        let vin = v.get("vin").and_then(Value::as_array).ok_or("getrawtransaction: no vin")?;
        if vin.len() != tx.input.len() {
            return Err(format!("getrawtransaction: {txid} has {} inputs, not {}", vin.len(), tx.input.len()));
        }
        let mut out = Vec::with_capacity(vin.len());
        for (i, e) in tx.input.iter().zip(vin) {
            if i.previous_output.is_null() {
                out.push(None);
                continue;
            }
            let same = e.get("txid").and_then(Value::as_str) == Some(i.previous_output.txid.to_string().as_str())
                && e.get("vout").and_then(Value::as_u64) == Some(u64::from(i.previous_output.vout));
            let hex = e.pointer("/prevout/scriptPubKey/hex").and_then(Value::as_str);
            match (same, hex) {
                (true, Some(h)) => out.push(Some(ScriptBuf::from_bytes(
                    Vec::<u8>::from_hex(h).map_err(|_| "getrawtransaction: a prevout script is not hex")?,
                ))),
                _ => {
                    return Err(format!(
                        "getrawtransaction: {txid}: no spent output for an input (Bitcoin Core 25 or later is needed)"
                    ))
                }
            }
        }
        Ok(Some(out))
    }
}

pub struct WalletOptions {
    pub network: Network,
    pub wallet: String,
    pub birthday: u64,
    pub gap_limit: u32,
    pub neighbours: bool,
}

/// Writes the facts; returns a one-line summary. The wallet is unloaded at the end if this run
/// loaded it, whether the reading succeeds or not.
pub fn facts(parsed: &[ParsedDescriptor], rpc: Rpc, o: &WalletOptions) -> Result<(Value, String), String> {
    let mut cw = CoreWallet::open(rpc, o.network, &o.wallet, o.birthday)?;
    let result = facts_from(&mut cw, parsed, o);
    let closed = cw.close();
    let out = result?;
    closed?;
    Ok(out)
}

fn facts_from(cw: &mut CoreWallet, parsed: &[ParsedDescriptor], o: &WalletOptions) -> Result<(Value, String), String> {
    let tip = cw.tip();
    let software = cw.software()?;
    let found = scan(&mut *cw, parsed, o.gap_limit, o.neighbours, tip.height)?;
    if cw.read_tip()? != tip {
        return Err("the node's tip moved during the scan; run again".to_string());
    }
    let server = cw.addr();
    let provenance = Provenance {
        mode: "light",
        server_kind: "bitcoin-core-wallet",
        server: server.clone(),
        software: Some(software.clone()),
        remote: cw.remote(),
        scripts_asked: (found.wallet_scripts + found.neighbour_scripts) as u64,
        neighbour_scripts_asked: found.neighbour_scripts as u64,
        merkle_proofs_checked: found.merkle_checked,
        unconfirmed_ignored: found.unconfirmed,
    };
    let birthday = if o.birthday == 0 { "the genesis block".to_string() } else { date_of(o.birthday) };
    let source = format!(
        "light mode: Bitcoin Core's watch-only wallet {} at {server} ({software}), each script imported with the \
         birthday {birthday} and rescanned from it, so the history is partial: nothing before {birthday} is seen, \
         nor a key published under a script the wallet does not hold. {} wallet scripts{}; {} imported by this run \
         in {} rescan(s), the others already in the wallet; {} calls; {} unconfirmed history entries ignored. \
         The wallet stays on the node.",
        o.wallet,
        found.wallet_scripts,
        if o.neighbours {
            format!(
                ", and {} neighbour scripts (other encodings and wrappers of their keys and scripts), {} with history",
                found.neighbour_scripts, found.neighbours_with_history
            )
        } else {
            ", no neighbour scripts".to_string()
        },
        cw.imported_now,
        cw.rescans,
        cw.calls(),
        found.unconfirmed
    );
    let summary = format!(
        "wallet {}: tip {} ({}); {} wallet scripts, {} neighbour scripts ({} imported now, {} rescan(s)), {} transactions listed and checked by Merkle proof, {} unspent outputs; {} calls",
        o.wallet,
        tip.height,
        tip.hash,
        found.wallet_scripts,
        found.neighbour_scripts,
        cw.imported_now,
        cw.rescans,
        found.transactions.len(),
        found.utxos.len(),
        cw.calls()
    );
    let facts = json!({
        "format": "chain-facts/1",
        "network": network_name(o.network),
        "tip": {"height": tip.height, "hash": tip.hash.to_string()},
        "history": "partial",
        "bip360_active": false,
        "source": source,
        "provenance": provenance.to_json(),
        "utxos": found.utxos,
        "transactions": found.transactions,
    });
    Ok((facts, summary))
}
