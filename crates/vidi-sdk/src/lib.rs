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
//! Two faces live in this crate. The v0.2 face (string/hex fields,
//! `canonical_preimage`, `submit`) still speaks to a v0.2 node. The v0.3
//! face (`TxBuilder::*_v03`, bytes-native `TxV03`) builds canonical v0.3
//! transactions — derived addresses, `tx_sign_msg` preimages, `sign_checked`
//! witnesses — and is gated by a golden test that proves byte-identity with
//! tnet-core's own encoding path. The v0.3 face is construct-only: the v0.3
//! node RPC has no transaction-ingress verb yet (pending spec ruling), so
//! there is no v0.3 submit.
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
/// v0.3 face: the node's own bytes-native transaction type and its canonical
/// encoding surfaces, re-exported verbatim so builders cannot drift from the
/// protocol.
pub use tnet_core::v03::{
    addr_bytes_of_pk, addr_str, tx_id_v03, tx_sign_msg, BatchOp, TxV03, TX_KIND_BATCH,
    TX_KIND_LOCK, TX_KIND_SEND, TX_KIND_UNLOCK,
};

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

    // v0.3 TX INGRESS: pending spec ruling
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
///
/// Two faces: the v0.2 methods (`send`/`lock`/`unlock` — string/hex fields,
/// `canonical_preimage` preimages) and the v0.3 methods (`*_v03` — bytes-native
/// [`TxV03`], [`tx_sign_msg`] preimages, `keys::sign_checked` witnesses). The
/// v0.3 face is construct-only until the transaction-ingress ruling lands.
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

/// v0.3 construction face. Builders emit the node's own bytes-native
/// [`TxV03`]:
/// - `from` is derived as `addr_bytes_of_pk(pk)`, so a builder output can
///   never carry a mismatched (from, pk) pair;
/// - the signature message is the canonical [`tx_sign_msg`] preimage
///   (`varint(chain_id) || DOMAIN_TX || body`);
/// - signing goes through `tnet_core::keys::sign_checked` (sign + immediate
///   self-verification, fail-closed on `SelfVerifyFailed`);
/// - `fee` is pinned to 0 while fee surfaces are fail-closed to zero
///   (`FEES_ACTIVE = false`; the block assembler rejects anything else, so
///   no builder takes a fee argument);
/// - `first_pk = Some(pk)` carries the registry first-spend witness and must
///   be the signer's own public key (checked locally, fail-closed).
///
/// Every builder validates the canonical body via `tx_body_bytes` and the
/// address version bytes *before* any signing, mirroring the node's decoder
/// so a malformed tx dies locally instead of on the wire.
impl TxBuilder {
    /// Shared tail: canonical-validate the body, sign its preimage with
    /// self-verification, attach the witness. No network, no side effects.
    fn finish_v03(sk: &[u8], pk: &[u8], mut tx: TxV03) -> Result<TxV03, Error> {
        if pk.len() != tnet_core::keys::PK_LEN {
            return Err(Error::BadTx(format!(
                "pk length {} != PK_LEN {}",
                pk.len(),
                tnet_core::keys::PK_LEN
            )));
        }
        // Canonical body check: these are the exact bytes the node hashes, so
        // shape errors (zero recipient, ops caps, unknown kind) must fail here.
        tnet_core::v03::tx_body_bytes(&tx).map_err(Error::BadTx)?;
        let msg = tx_sign_msg(&tx).map_err(Error::BadTx)?;
        tx.sig =
            tnet_core::keys::sign_checked(sk, pk, &msg).map_err(|e| Error::BadTx(e.to_string()))?;
        Ok(tx)
    }

    /// Witness policy shared by all v0.3 builders: `first_pk`, when present,
    /// must be the signer's own public key (the node derives the from-address
    /// check from exactly this pair).
    fn first_pk_v03(pk: &[u8], first_pk: Option<&[u8]>) -> Result<Option<Vec<u8>>, Error> {
        match first_pk {
            Some(p) if p == pk => Ok(Some(p.to_vec())),
            Some(_) => Err(Error::BadTx(
                "first_pk must be the signer's own public key (registry first-spend)".into(),
            )),
            None => Ok(None),
        }
    }

    /// Address version byte gate (mirrors the node decoder's fail-closed
    /// `ver == 0x01` check on every 33-byte address).
    fn check_addr_ver_v03(a: &[u8; 33], what: &str) -> Result<(), Error> {
        if a[0] != 0x01 {
            return Err(Error::BadTx(format!(
                "{what} address ver byte {:02x} != 0x01 (fail-closed)",
                a[0]
            )));
        }
        Ok(())
    }

    /// v0.3 stake lock of `amount` at `nonce`.
    pub fn lock_v03(
        sk: &[u8],
        pk: &[u8],
        amount: u64,
        nonce: u64,
        first_pk: Option<&[u8]>,
    ) -> Result<TxV03, Error> {
        let witness = Self::first_pk_v03(pk, first_pk)?;
        Self::finish_v03(
            sk,
            pk,
            TxV03 {
                kind: TX_KIND_LOCK,
                from: addr_bytes_of_pk(pk),
                nonce,
                fee: 0,
                to: [0u8; 33],
                amount,
                ops: Vec::new(),
                first_pk: witness,
                sig: Vec::new(),
            },
        )
    }

    /// v0.3 stake unlock of `amount` at `nonce`.
    pub fn unlock_v03(
        sk: &[u8],
        pk: &[u8],
        amount: u64,
        nonce: u64,
        first_pk: Option<&[u8]>,
    ) -> Result<TxV03, Error> {
        let witness = Self::first_pk_v03(pk, first_pk)?;
        Self::finish_v03(
            sk,
            pk,
            TxV03 {
                kind: TX_KIND_UNLOCK,
                from: addr_bytes_of_pk(pk),
                nonce,
                fee: 0,
                to: [0u8; 33],
                amount,
                ops: Vec::new(),
                first_pk: witness,
                sig: Vec::new(),
            },
        )
    }

    /// v0.3 plain transfer of `amount` to the 33-byte address `to`.
    /// `first_pk = Some(pk)` marks a registry first spend (address not yet
    /// registered on-chain); `None` spends from an already-registered address.
    pub fn send_v03(
        sk: &[u8],
        pk: &[u8],
        to: &[u8; 33],
        amount: u64,
        nonce: u64,
        first_pk: Option<&[u8]>,
    ) -> Result<TxV03, Error> {
        Self::check_addr_ver_v03(to, "recipient")?;
        let witness = Self::first_pk_v03(pk, first_pk)?;
        Self::finish_v03(
            sk,
            pk,
            TxV03 {
                kind: TX_KIND_SEND,
                from: addr_bytes_of_pk(pk),
                nonce,
                fee: 0,
                to: *to,
                amount,
                ops: Vec::new(),
                first_pk: witness,
                sig: Vec::new(),
            },
        )
    }

    /// v0.3 batch: 1..=256 send/lock/unlock ops under one signature and one
    /// nonce. Recipient version bytes are checked locally; shape and caps are
    /// canonical-validated in `finish_v03`.
    pub fn batch_v03(
        sk: &[u8],
        pk: &[u8],
        ops: &[BatchOp],
        nonce: u64,
        first_pk: Option<&[u8]>,
    ) -> Result<TxV03, Error> {
        for op in ops {
            if let BatchOp::Send { to, .. } = op {
                Self::check_addr_ver_v03(to, "batch recipient")?;
            }
        }
        let witness = Self::first_pk_v03(pk, first_pk)?;
        Self::finish_v03(
            sk,
            pk,
            TxV03 {
                kind: TX_KIND_BATCH,
                from: addr_bytes_of_pk(pk),
                nonce,
                fee: 0,
                to: [0u8; 33],
                amount: 0,
                ops: ops.to_vec(),
                first_pk: witness,
                sig: Vec::new(),
            },
        )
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

    // ---- v0.3 construction face ----

    use tnet_core::v03::{
        assemble_block, decode_block_v03, encode_block_v03, AssembleParams, BodyV03,
    };

    /// Golden reference side: the same tx assembled directly from tnet-core
    /// primitives (raw struct literal + `tx_sign_msg` + `sign_checked`), no
    /// builder involvement.
    fn golden_reference_v03(sk: &[u8], pk: &[u8], mut tx: TxV03) -> TxV03 {
        let msg = tx_sign_msg(&tx).unwrap();
        tx.sig = tnet_core::keys::sign_checked(sk, pk, &msg).unwrap();
        tx
    }

    /// GOLDEN GATE: TxBuilder v0.3 output vs the same tx built straight on
    /// tnet-core primitives must agree byte for byte — canonical preimage,
    /// witness signature, tx id, and the full block-wire encoding (which
    /// embeds the canonical tx body + witness segments). The builder output
    /// must also pass the node's own acceptance path (witness-pk address
    /// derivation + signature verification, mirroring genesis.rs
    /// `state_transition`).
    #[test]
    fn golden_v03_builder_matches_tnet_core_byte_for_byte() {
        let (sk, pk, _addr) = kp(3);
        let from = addr_bytes_of_pk(&pk);
        let (_, pk_to, _) = kp(4);
        let to = addr_bytes_of_pk(&pk_to);
        // display-face stability: the v0.2 string address and the v0.3 bytes
        // address are the same identity rendered twice.
        assert_eq!(keys::addr_of_pk(&pk), addr_str(&from));

        // SDK path
        let sdk_send = TxBuilder::send_v03(&sk, &pk, &to, 123_456, 7, Some(&pk)).unwrap();
        let sdk_send_reg = TxBuilder::send_v03(&sk, &pk, &to, 1, 8, None).unwrap();
        let sdk_lock = TxBuilder::lock_v03(&sk, &pk, 5_000, 9, None).unwrap();
        let sdk_unlock = TxBuilder::unlock_v03(&sk, &pk, 2_500, 10, Some(&pk)).unwrap();
        let sdk_batch = TxBuilder::batch_v03(
            &sk,
            &pk,
            &[
                BatchOp::Send { to, amount: 11 },
                BatchOp::Lock { amount: 22 },
                BatchOp::Unlock { amount: 33 },
            ],
            11,
            None,
        )
        .unwrap();

        // tnet-core path: same fields, raw construction, raw signing
        let core_send = golden_reference_v03(
            &sk,
            &pk,
            TxV03 {
                kind: TX_KIND_SEND,
                from,
                nonce: 7,
                fee: 0,
                to,
                amount: 123_456,
                ops: Vec::new(),
                first_pk: Some(pk.clone()),
                sig: Vec::new(),
            },
        );
        let core_send_reg = golden_reference_v03(
            &sk,
            &pk,
            TxV03 {
                kind: TX_KIND_SEND,
                from,
                nonce: 8,
                fee: 0,
                to,
                amount: 1,
                ops: Vec::new(),
                first_pk: None,
                sig: Vec::new(),
            },
        );
        let core_lock = golden_reference_v03(
            &sk,
            &pk,
            TxV03 {
                kind: TX_KIND_LOCK,
                from,
                nonce: 9,
                fee: 0,
                to: [0u8; 33],
                amount: 5_000,
                ops: Vec::new(),
                first_pk: None,
                sig: Vec::new(),
            },
        );
        let core_unlock = golden_reference_v03(
            &sk,
            &pk,
            TxV03 {
                kind: TX_KIND_UNLOCK,
                from,
                nonce: 10,
                fee: 0,
                to: [0u8; 33],
                amount: 2_500,
                ops: Vec::new(),
                first_pk: Some(pk.clone()),
                sig: Vec::new(),
            },
        );
        let core_batch = golden_reference_v03(
            &sk,
            &pk,
            TxV03 {
                kind: TX_KIND_BATCH,
                from,
                nonce: 11,
                fee: 0,
                to: [0u8; 33],
                amount: 0,
                ops: vec![
                    BatchOp::Send { to, amount: 11 },
                    BatchOp::Lock { amount: 22 },
                    BatchOp::Unlock { amount: 33 },
                ],
                first_pk: None,
                sig: Vec::new(),
            },
        );

        let pairs = [
            ("send+first_pk", &sdk_send, &core_send),
            ("send registered", &sdk_send_reg, &core_send_reg),
            ("lock", &sdk_lock, &core_lock),
            ("unlock", &sdk_unlock, &core_unlock),
            ("batch", &sdk_batch, &core_batch),
        ];
        for (name, sdk, core) in pairs {
            assert_eq!(sdk, core, "{name}: whole-struct equality");
            assert_eq!(
                tx_sign_msg(sdk).unwrap(),
                tx_sign_msg(core).unwrap(),
                "{name}: canonical preimage bytes"
            );
            assert_eq!(sdk.sig, core.sig, "{name}: witness signature bytes");
            assert_eq!(
                tx_id_v03(sdk).unwrap(),
                tx_id_v03(core).unwrap(),
                "{name}: tx id"
            );
        }

        // Full wire: identical assemblies of the two paths encode to the same
        // block_wire bytes (fee surfaces are still fail-closed to zero).
        let block_wire_for = |t: &TxV03| {
            let b = assemble_block(
                &AssembleParams {
                    height: 1,
                    prev: [9u8; 32],
                    ts: 1_700_000_000,
                    bits: 20,
                    miner: from,
                    state_root: None,
                    base_fee: 0,
                    fee_burned: 0,
                },
                &BodyV03 {
                    txs: vec![t.clone()],
                    seals: Vec::new(),
                    vouches: Vec::new(),
                },
            )
            .unwrap();
            encode_block_v03(&b).unwrap()
        };
        assert_eq!(
            block_wire_for(&sdk_send),
            block_wire_for(&core_send),
            "block wire bytes embed the tx byte-identically"
        );

        // Decode roundtrip: the wire form reads back to the very same tx.
        let wire = block_wire_for(&sdk_send);
        let back = decode_block_v03(&wire).unwrap();
        assert_eq!(back.body.txs.len(), 1);
        assert_eq!(&back.body.txs[0], &sdk_send);

        // Node acceptance path (genesis.rs state_transition mirror):
        // witness pk derives the from address; the signature verifies over
        // the canonical preimage under the witness pk.
        let t = &sdk_send;
        let witness_pk = t.first_pk.as_ref().unwrap();
        assert_eq!(addr_bytes_of_pk(witness_pk), t.from);
        let msg = tx_sign_msg(t).unwrap();
        assert!(tnet_core::keys::verify(witness_pk, &msg, &t.sig));
        // unattached witness (registered-address spend) verifies under from's pk
        let t2 = &core_send_reg;
        assert!(t2.first_pk.is_none());
        let msg2 = tx_sign_msg(t2).unwrap();
        assert!(tnet_core::keys::verify(&pk, &msg2, &t2.sig));
    }

    /// Local fail-closed gates fire before any signing: bad address version
    /// bytes, zero recipient, foreign first_pk, wrong key lengths, empty
    /// batch. Successful outputs carry fee=0 and a full-length witness.
    #[test]
    fn v03_builders_fail_closed_before_signing() {
        let (sk, pk, _addr) = kp(5);
        let (_, pk2, _a2) = kp(6);
        let to = addr_bytes_of_pk(&pk2);

        // zero address recipient (canonical body check rejects)
        assert!(TxBuilder::send_v03(&sk, &pk, &[0u8; 33], 1, 0, None).is_err());
        // wrong version byte on the recipient
        let mut bad_to = to;
        bad_to[0] = 0x02;
        assert!(TxBuilder::send_v03(&sk, &pk, &bad_to, 1, 0, None).is_err());
        // batch op with a wrong version byte
        let bad_op = BatchOp::Send { to: bad_to, amount: 1 };
        assert!(TxBuilder::batch_v03(&sk, &pk, &[bad_op], 0, None).is_err());
        // first_pk that is not the signer's own public key
        assert!(TxBuilder::send_v03(&sk, &pk, &to, 1, 0, Some(&pk2)).is_err());
        // pk shorter than PK_LEN
        assert!(TxBuilder::send_v03(&sk, &pk[..10], &to, 1, 0, None).is_err());
        // sk shorter than SK_LEN (sign_checked maps BadSecretKey to BadTx)
        assert!(TxBuilder::send_v03(&sk[..100], &pk, &to, 1, 0, None).is_err());
        // empty batch outside 1..=MAX_BATCH_OPS (canonical validation)
        assert!(TxBuilder::batch_v03(&sk, &pk, &[], 0, None).is_err());

        // successful outputs: fee pinned to 0, witness is a full ML-DSA-87 sig
        let out = [
            TxBuilder::send_v03(&sk, &pk, &to, 1, 0, None).unwrap(),
            TxBuilder::lock_v03(&sk, &pk, 1, 0, None).unwrap(),
            TxBuilder::unlock_v03(&sk, &pk, 1, 0, Some(&pk)).unwrap(),
            TxBuilder::batch_v03(&sk, &pk, &[BatchOp::Lock { amount: 1 }], 0, None).unwrap(),
        ];
        for t in out {
            assert_eq!(t.fee, 0);
            assert_eq!(t.sig.len(), tnet_core::keys::SIG_LEN);
        }
    }
}
