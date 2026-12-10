//! POC-K3: the custodian mode, on POC-K2's path.
//!
//! * `policy`: the policy file (TOML): caps, fee limits, allowed hours, allowed
//!   destinations, approvers, quorum and amount thresholds, the log's key.
//! * `log`: the audit log, each entry chained by hash and signed (BIP 340).
//! * `approval`: what an approver signs, and its check.
//! * `custody`: the methods the local API and the command line share; the log
//!   is the only state.
//! * `server`: the local API (JSON-RPC over HTTP on 127.0.0.1).
//! * `plan`: POC-K2's plan, read and checked again.

#![forbid(unsafe_code)]

pub mod approval;
pub mod custody;
pub mod log;
pub mod plan;
pub mod policy;
pub mod server;
pub mod timefmt;
pub mod util;
