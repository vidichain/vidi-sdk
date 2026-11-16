//! vidi-sdk — Rust client for a VIDI node.
//!
//! Wire format: newline-delimited JSON over TCP (the node RPC protocol).
//! ML-DSA-sized fields (`from`/`sig`) travel base64-encoded on the wire
//! (the `tnet-core` wire layer); readers also accept legacy hex, so pre- and
//! post-encoding peers interoperate during the fleet migration.
//! All types come from `tnet-core`, so builders produce byte-identical
//! transactions to the reference CLI tools — the SDK cannot drift from the
//! protocol.
//!
//! ```no_run
//! use vidi_sdk::{NodeClient, TxBuilder};
//!
//! let client = NodeClient::connect("192.168.1.8:9111")?;
//! let acct = client.acct("vidi18eb9…")?;
//! // sk = 4896-byte ML-DSA-87 secret key, from_pk_hex = its 2592-byte public
//! // key in hex — produce both with `vidi-wallet keygen`.
//! let sk = vec![0u8; 4896];
//! let from_pk_hex = String::new();
//! let mut tx = TxBuilder::send(&sk, &from_pk_hex, "vidi1abc…", 1_000_000_000, acct.next_nonce())?;
//! client.submit(&mut tx)?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::time::Duration;

pub use tnet_core::tx::{canonical_preimage, tx_id, Tx, TxKind};

/// Raised-level error: transport failures become [`Error::Rpc`] with the
/// node's message (or "no response" for silent nodes — v0.1 nodes ignore
/// unknown request keys by design).
#[derive(Debug)]
pub enum Error {
    Rpc(String),
    BadResponse(String),
    BadTx(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Rpc(m) => write!(f, "rpc: {m}"),
            Error::BadResponse(m) => write!(f, "bad response: {m}"),
            Error::BadTx(m) => write!(f, "tx rejected: {m}"),
        }
    }
}
impl std::error::Error for Error {}

/// Newline-JSON RPC client. One connection per call (matching the node's
/// thread-per-connection model); cheap and stateless.
pub struct NodeClient {
    addr: String,
    timeout: Duration,
}

impl NodeClient {
    pub fn new(addr: impl Into<String>) -> Self {
        Self { addr: addr.into(), timeout: Duration::from_secs(8) }
    }

    pub fn connect(addr: impl Into<String>) -> Result<Self, Error> {
        let c = Self::new(addr);
        // probe with a tip call
        c.tip()?;
        Ok(c)
    }

    pub fn with_timeout(mut self, t: Duration) -> Self {
        self.timeout = t;
        self
    }

    fn call(&self, msg: Value) -> Result<Value, Error> {
        let s = TcpStream::connect(&self.addr).map_err(|e| Error::Rpc(format!("connect: {e}")))?;
        s.set_read_timeout(Some(self.timeout)).map_err(|e| Error::Rpc(format!("sockopt: {e}")))?;
        let mut w = &s;
        w.write_all(format!("{msg}\n").as_bytes())
            .map_err(|e| Error::Rpc(format!("write: {e}")))?;
        let mut r = BufReader::new(s);
        let mut line = String::new();
        let n = r
            .read_line(&mut line)
            .map_err(|e| Error::Rpc(format!("read: {e}")))?;
        if n == 0 {
            return Err(Error::Rpc("no response".into()));
        }
        serde_json::from_str(line.trim()).map_err(|e| Error::BadResponse(format!("json: {e}")))
    }

    /// Chain tip: height, prev hash, next-block difficulty bits.
    pub fn tip(&self) -> Result<Tip, Error> {
        let v = self.call(json!({"tip": null}))?;
        let t = v
            .get("tipr")
            .ok_or_else(|| Error::BadResponse("missing tipr".into()))?;
        Ok(Tip {
            height: t["height"].as_u64().unwrap_or(0),
            prev: t["prev"].as_str().unwrap_or("").to_string(),
            bits: t["bits"].as_u64().unwrap_or(0) as u32,
            supply_miner: t["supply_miner"].as_u64().unwrap_or(0),
            supply_stake: t["supply_stake"].as_u64().unwrap_or(0),
        })
    }

    /// Address account: liquid balance, locked amount, on-chain used nonce,
    /// pending mempool count.
    pub fn acct(&self, addr: &str) -> Result<Acct, Error> {
        let v = self.call(json!({"acct": {"a": addr}}))?;
        let a = v
            .get("accr")
            .ok_or_else(|| Error::BadResponse("missing accr — node >= v0.2 required".into()))?;
        Ok(Acct {
            balance: a["balance"].as_u64().unwrap_or(0),
            locked: a["locked"].as_u64().unwrap_or(0),
            nonce: a["nonce"].as_u64().unwrap_or(0),
            pending: a["pending"].as_u64().unwrap_or(0),
        })
    }

    /// Pending mempool transactions.
    pub fn pool(&self) -> Result<Vec<Tx>, Error> {
        let v = self.call(json!({"pool": null}))?;
        let txs = v["poolr"]["txs"].as_array().cloned().unwrap_or_default();
        Ok(txs.into_iter().map(|t| serde_json::from_value(t).unwrap()).collect())
    }

    /// Sign (if needed) and submit a transaction; returns the tx id on acceptance.
    pub fn submit(&self, tx: &mut Tx) -> Result<String, Error> {
        if tx.sig.is_empty() {
            return Err(Error::BadTx("tx is unsigned — use TxBuilder or sign first".into()));
        }
        let v = self.call(json!({"tx": {"t": tx}}))?;
        let ok = v["txr"]["ok"].as_bool().unwrap_or(false);
        let err = v["txr"]["err"].as_str().unwrap_or("unknown").to_string();
        if ok {
            Ok(tx_id(tx))
        } else {
            Err(Error::BadTx(err))
        }
    }
}

#[derive(Clone, Debug)]
pub struct Tip {
    pub height: u64,
    pub prev: String,
    pub bits: u32,
    pub supply_miner: u64,
    pub supply_stake: u64,
}

#[derive(Clone, Debug, Default)]
pub struct Acct {
    pub balance: u64,
    pub locked: u64,
    pub nonce: u64,
    pub pending: u64,
}

impl Acct {
    /// v0.2 nonce convention: on-chain used nonce + pending mempool count.
    pub fn next_nonce(&self) -> u64 {
        self.nonce + self.pending
    }
}

/// Transaction builders. Signing uses the project's one key type
/// (ML-DSA-87); `sk` is the 4896-byte secret key, `from_pk_hex` the 2592-byte
/// public key in hex (`vidi_sdk::keys` helpers produce both).
pub struct TxBuilder;

impl TxBuilder {
    fn finish(sk: &[u8], mut tx: Tx) -> Result<Tx, Error> {
        let sig = tnet_core::keys::sign(sk, canonical_preimage(&tx).as_bytes())
            .map_err(Error::BadTx)?;
        tx.sig = tnet_core::tx::hex(&sig);
        Ok(tx)
    }

    pub fn lock(sk: &[u8], from_pk_hex: &str, amount: u64, nonce: u64) -> Result<Tx, Error> {
        Self::finish(sk, Tx {
            kind: TxKind::Lock,
            from: from_pk_hex.to_string(),
            to: String::new(),
            amount,
            nonce,
            sig: String::new(),
        })
    }

    pub fn unlock(sk: &[u8], from_pk_hex: &str, amount: u64, nonce: u64) -> Result<Tx, Error> {
        Self::finish(sk, Tx {
            kind: TxKind::Unlock,
            from: from_pk_hex.to_string(),
            to: String::new(),
            amount,
            nonce,
            sig: String::new(),
        })
    }

    /// v0.2 plain transfer; `to` must be a well-formed `vidi1…` address
    /// (checked locally before any signing).
    pub fn send(
        sk: &[u8],
        from_pk_hex: &str,
        to: &str,
        amount: u64,
        nonce: u64,
    ) -> Result<Tx, Error> {
        tnet_core::tx::addr_valid(to).map_err(Error::BadTx)?;
        Self::finish(sk, Tx {
            kind: TxKind::Send,
            from: from_pk_hex.to_string(),
            to: to.to_string(),
            amount,
            nonce,
            sig: String::new(),
        })
    }
}

/// Key helpers (thin re-exports so callers need only this crate).
pub mod keys {
    pub use tnet_core::keys::{
        addr_of_pk, addr_of_sk, bytes_save, keypair_from_seed, seed_random, sk_load,
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kp(seed: u8) -> (Vec<u8>, Vec<u8>, String) {
        let seed32: [u8; 32] =
            std::array::from_fn(|i: usize| (i as u8).wrapping_mul(seed).wrapping_add(seed));
        let (sk, pk) = keys::keypair_from_seed(&seed32);
        let addr = keys::addr_of_pk(&pk);
        (sk, pk, addr)
    }

    #[test]
    fn builders_sign_and_verify() {
        let (sk, pk, addr) = kp(1);
        let from = tnet_core::tx::hex(&pk);
        for tx in [
            TxBuilder::lock(&sk, &from, 5, 0).unwrap(),
            TxBuilder::unlock(&sk, &from, 5, 0).unwrap(),
            TxBuilder::send(&sk, &from, &addr, 5, 0).unwrap(),
        ] {
            assert!(tnet_core::tx::verify_tx_sig(&tx).is_ok(), "kind {:?}", tx.kind);
            assert!(!tx.sig.is_empty());
        }
    }

    #[test]
    fn send_rejects_bad_addr_before_signing() {
        let (sk, pk, _addr) = kp(2);
        let from = tnet_core::tx::hex(&pk);
        assert!(TxBuilder::send(&sk, &from, "not_an_addr", 1, 0).is_err());
        assert!(TxBuilder::send(&sk, &from, "vidi1UPPER", 1, 0).is_err());
    }

    #[test]
    fn nonce_convention() {
        let a = Acct { balance: 1, locked: 2, nonce: 7, pending: 3 };
        assert_eq!(a.next_nonce(), 10);
    }

    #[test]
    fn unsigned_tx_refused_at_submit_boundary() {
        // submit() must never leak an unsigned tx to the wire
        let tx = Tx {
            kind: TxKind::Lock,
            from: "aa".into(),
            to: String::new(),
            amount: 1,
            nonce: 0,
            sig: String::new(),
        };
        // construct a client without connecting; submit checks sig before any IO
        let c = NodeClient::new("127.0.0.1:1");
        match c.submit(&mut tx.clone()) {
            Err(Error::BadTx(m)) => assert!(m.contains("unsigned")),
            other => panic!("expected unsigned guard, got {other:?}"),
        }
    }
}
