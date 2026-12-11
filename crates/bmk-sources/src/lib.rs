//! Chain facts sources for the exposure scanner (lot M1b).
//!
//! The scanner itself (`bmk scan`) opens no connection: it reads a `chain-facts/1` document. This
//! crate writes such documents from six sources, and is the only crate of the kit that opens a
//! socket (the standard library's, no networking crate) or runs `curl`:
//!
//! * [`light`]: a local Electrum server. Indexed by script, so the history is partial; every listed
//!   transaction is checked against its block header by a Merkle proof; the neighbour scripts (other
//!   encodings and wrappers of the same keys and scripts) are asked too.
//! * [`esplora`]: an Esplora server (electrs in its Esplora flavour, a mempool backend): the same
//!   scan as [`light`] ([`script_scan`]), over HTTP; an `https://` address is read by the system's
//!   `curl`, the kit holding no TLS code.
//! * [`core_wallet`]: a watch-only wallet of the user's Bitcoin Core, rescanned from a birthday: the
//!   same scan again, the node answering from its own wallet.
//! * [`full`]: Bitcoin Core's REST interface. A local index of every block of the best chain
//!   ([`index`]): complete history, every confirmed spend counted, reorganisations dropped.
//! * [`utxoset`]: Bitcoin Core's UTXO set (`scantxoutset` over RPC, with the node's cookie): the
//!   unspent outputs at the tip, without history.
//! * [`tables`]: the tables of a chain-wide index of published keys (the format of
//!   `btc-exposure-index`), checked against their published SHA-256 before any lookup.
//!
//! A source connects only to the address it is given, and only to a loopback address unless the
//! caller allows a remote one; the facts then say which server saw which scripts
//! ([`Provenance`]).

#![forbid(unsafe_code)]

pub mod core_wallet;
pub mod derive;
pub mod electrum;
pub mod esplora;
pub mod filter;
pub mod filter_check;
pub mod full;
pub mod index;
pub mod light;
pub mod manifest;
pub mod merkle;
pub mod rest;
pub mod rpc;
pub mod script_scan;
pub mod tables;
pub mod utxoset;

use std::net::{SocketAddr, ToSocketAddrs};

use bitcoin::Network;
use serde_json::{json, Value};

/// Whether a source may connect to a non-loopback address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reach {
    /// Loopback addresses only (the default: the user's own server on this machine).
    LocalOnly,
    /// Any address: the server sees every script asked, which the facts say.
    AllowRemote,
}

/// Resolves `addr` (`host:port`) and refuses a non-loopback address under [`Reach::LocalOnly`].
pub fn resolve(addr: &str, reach: Reach) -> Result<SocketAddr, String> {
    let sock = addr
        .to_socket_addrs()
        .map_err(|e| format!("address {addr}: {e}"))?
        .next()
        .ok_or_else(|| format!("address {addr}: nothing to connect to"))?;
    if reach == Reach::LocalOnly && !sock.ip().is_loopback() {
        return Err(format!(
            "address {addr} is not on this machine: a remote server would see every script asked; \
             pass --allow-remote to accept that, and the facts will say so"
        ));
    }
    Ok(sock)
}

/// The networks a source accepts, by the name Bitcoin Core gives them.
pub fn network_of_chain(chain: &str) -> Option<Network> {
    match chain {
        "main" => Some(Network::Bitcoin),
        "test" => Some(Network::Testnet),
        "testnet4" => Some(Network::Testnet4),
        "signet" => Some(Network::Signet),
        "regtest" => Some(Network::Regtest),
        _ => None,
    }
}

/// Where the facts come from, as the `provenance` member of a facts document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Provenance {
    /// `light`, `full`, `utxo-set` or `tables`.
    pub mode: &'static str,
    /// The server's kind (`electrum`, `esplora`, `bitcoin-core-wallet`, `bitcoin-core-rest`,
    /// `bitcoin-core-rpc`, `index-tables`).
    pub server_kind: &'static str,
    /// The address asked, or the tables' directory name.
    pub server: String,
    /// What the server says it runs, when it says.
    pub software: Option<String>,
    /// Whether that server is on another machine.
    pub remote: bool,
    /// Scripts the server was asked about (0 when nothing about the wallet left the machine).
    pub scripts_asked: u64,
    /// Of those, neighbour scripts.
    pub neighbour_scripts_asked: u64,
    /// Listed transactions checked against their block header by a Merkle proof.
    pub merkle_proofs_checked: u64,
    /// History entries left out because they were not confirmed at the tip.
    pub unconfirmed_ignored: u64,
}

impl Provenance {
    /// The `provenance` member.
    pub fn to_json(&self) -> Value {
        json!({
            "mode": self.mode,
            "server_kind": self.server_kind,
            "server": self.server,
            "software": self.software,
            "remote": self.remote,
            "scripts_asked": self.scripts_asked,
            "neighbour_scripts_asked": self.neighbour_scripts_asked,
            "merkle_proofs_checked": self.merkle_proofs_checked,
            "unconfirmed_ignored": self.unconfirmed_ignored,
        })
    }
}
