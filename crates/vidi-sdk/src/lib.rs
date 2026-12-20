//! vidi-sdk — Rust client for a VIDI node (v0.3 wire format, no fallback).
//!
//! Wire format: newline-delimited JSON over TCP (the node RPC protocol).
//! Transactions travel as the canonical `encode_tx_v03` wire hex; addresses
//! and ids are lowercase hex on the RPC surface. All types come from
//! `tnet-core`, so builders produce byte-identical transactions to the
//! reference CLI tools — the SDK cannot drift from the protocol.
//!
//! [`NodeClient`] speaks the v0.3 node verbs only (genesis.rs contract §3):
//! `tip` (height + tip hash), `acct` (33-byte hex address → balance /
//! locked / nonce / registered), `pool` (mempool ids + wire hex), `submit`
//! (encode_tx_v03 hex → `{"ok":true,"tx_id"}` / `{"err"}`), and `template`
//! (miner block template). There is no v0.2 fallback — the v0.2 fleet is
//! paused pending the v0.3 genesis launch, and a silent downgrade is
//! exactly the lie a client library must never tell. Error messages name
//! the field or verb that actually went missing.
//!
//! The construction face is v0.3-native (`TxBuilder::*_v03`, bytes-native
//! [`TxV03`], [`tx_sign_msg`] preimages, `sign_checked` witnesses — gated
//! by a golden test that proves byte-identity with tnet-core's own encoding
//! path). The legacy v0.2 builders were retired —
//! there is no v0.2 face on this crate.
//!
//! ```no_run
//! use vidi_sdk::{addr_bytes_of_pk, hex, keys, NodeClient, TxBuilder};
//!
//! let client = NodeClient::connect("127.0.0.1:9211")?;
//! // (sk, pk): ML-DSA-87 keypair — 4896-byte secret key, 2592-byte public
//! // key. Produce with `vidi-wallet keygen` or `keys::keypair_from_seed`.
//! # let (sk, pk) = keys::keypair_from_seed(&[7u8; 32]);
//! let from_hex66 = hex(&addr_bytes_of_pk(&pk)); // 33-byte address, hex66
//! let acct = client.acct(&from_hex66)?;
//! let tx = TxBuilder::send_v03(
//!     &sk,
//!     &pk,
//!     &addr_bytes_of_pk(&pk),
//!     1_000,
//!     acct.next_nonce(),
//!     Some(&pk),
//! )?;
//! let tx_id = client.submit(&tx)?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

/// Hard byte cap on a single response line. A newline-JSON answer to any
/// verb in this crate is orders of magnitude smaller; a node that streams
/// more than this without a newline is either broken or hostile, and the
/// read stops at the cap with a typed error instead of growing the buffer
/// without bound (the unbounded-buffer gap an earlier audit found).
pub const RESPONSE_LINE_MAX_BYTES: usize = 1024 * 1024;

pub use tnet_core::tx::hex;
// The v0.2 transaction faces (Tx, TxKind, canonical_preimage, tx_id) were
// retired — do not re-export.
/// v0.3 face: the node's own bytes-native transaction type and its canonical
/// encoding surfaces, re-exported verbatim so builders cannot drift from the
/// protocol.
pub use tnet_core::v03::{
    addr_bytes_of_pk, addr_str, decode_tx_v03, encode_tx_v03, tx_id_v03, tx_sign_msg, BatchOp,
    GovOp, HeaderV03, HtlcFields, TxV03, VouchV03, HTLC_MAX_TIMEOUT, HTLC_MIN_TIMEOUT_MARGIN,
    TX_KIND_BATCH, TX_KIND_GOV_CHALLENGE, TX_KIND_GOV_PROPOSE, TX_KIND_GOV_VOTE, TX_KIND_HTLC_CLAIM,
    TX_KIND_HTLC_CREATE, TX_KIND_HTLC_REFUND, TX_KIND_LOCK, TX_KIND_SEND, TX_KIND_UNLOCK,
};

/// Raised-level error: transport failures and node-side `{"err": …}`
/// answers become [`Error::Rpc`] ("no response" for silent nodes);
/// [`Error::BadResponse`] carries what the answer was missing — the field
/// is named, never guessed; [`Error::BadTx`] is a local construction
/// failure or a node-side tx rejection.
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
    /// A stateless client with the default 8-second read timeout. No
    /// connection is dialed here — every verb opens its own short-lived
    /// connection (matching the node's thread-per-connection model), so a
    /// client value is cheap to keep and impossible to stale.
    pub fn new(addr: impl Into<String>) -> Self {
        Self {
            addr: addr.into(),
            timeout: Duration::from_secs(8),
        }
    }

    /// `new` plus an immediate [`NodeClient::tip`] probe: the returned
    /// client has ALREADY spoken to the node, so `Ok` means the address is
    /// a live v0.3 RPC endpoint (readiness and address validation in one
    /// call). The probe errors on an unreachable or non-answering node.
    pub fn connect(addr: impl Into<String>) -> Result<Self, Error> {
        let c = Self::new(addr);
        // probe with a tip call
        c.tip()?;
        Ok(c)
    }

    /// Override the per-call read timeout (builder style). The default is
    /// 8 seconds — raise it for slow links, lower it for snappy fail-closed
    /// probing.
    pub fn with_timeout(mut self, t: Duration) -> Self {
        self.timeout = t;
        self
    }

    fn call(&self, msg: Value) -> Result<Value, Error> {
        let s = TcpStream::connect(&self.addr).map_err(|e| Error::Rpc(format!("connect: {e}")))?;
        s.set_read_timeout(Some(self.timeout))
            .map_err(|e| Error::Rpc(format!("sockopt: {e}")))?;
        let mut w = &s;
        w.write_all(format!("{msg}\n").as_bytes())
            .map_err(|e| Error::Rpc(format!("write: {e}")))?;
        let r = BufReader::new(s);
        let mut line = String::new();
        // read at most cap+1 bytes: hitting the +1 means the line itself
        // exceeds the cap (the +1 distinguishes "full line" from "cap was
        // the EOF"), and the read stops there — bounded, typed, no panic
        let n = r
            .take((RESPONSE_LINE_MAX_BYTES + 1) as u64)
            .read_line(&mut line)
            .map_err(|e| Error::Rpc(format!("read: {e}")))?;
        if n == 0 {
            return Err(Error::Rpc("no response".into()));
        }
        if n > RESPONSE_LINE_MAX_BYTES {
            return Err(Error::BadResponse(format!(
                "response line exceeds the {RESPONSE_LINE_MAX_BYTES}-byte cap"
            )));
        }
        serde_json::from_str(line.trim()).map_err(|e| Error::BadResponse(format!("json: {e}")))
    }

    /// Chain tip: height and tip block hash. v0.3 carries no difficulty
    /// bits here — node-side retargeted bits travel on the [`NodeClient::
    /// template`] answer instead.
    pub fn tip(&self) -> Result<Tip, Error> {
        let v = self.call(json!({"tip": null}))?;
        parse_tip(&v)
    }

    /// Account state by 33-byte address hex (66 hex chars): liquid balance,
    /// locked amount, the on-chain used nonce, and registry membership.
    pub fn acct(&self, addr_hex66: &str) -> Result<Acct, Error> {
        if addr_hex66.len() != 66 {
            return Err(Error::BadTx(format!(
                "acct: address must be 66 hex chars (33 bytes), got {} chars",
                addr_hex66.len()
            )));
        }
        let v = self.call(json!({"acct": {"a": addr_hex66}}))?;
        parse_acct(&v)
    }

    /// Mempool snapshot: entry count, tx ids (hex32, mempool order), and
    /// each pooled tx as standalone wire hex (encode_tx_v03 faces). Use
    /// [`Pool::decoded_txs`] for structured access.
    pub fn pool(&self) -> Result<Pool, Error> {
        let v = self.call(json!({"pool": null}))?;
        parse_pool(&v)
    }

    /// The node's `{"status"}` read-only face — the producer-side fee intake
    /// input: `status.status.base_fee` is the CURRENT base
    /// fee (0 = fees inactive) and `base_fee_next` the schedule's demand for
    /// the next height. Feed it to [`TxBuilder::fee_from_status`].
    pub fn status(&self) -> Result<Value, Error> {
        self.call(json!({"status": null}))
    }

    /// Submit a signed v0.3 transaction and return its tx id (hex32) on
    /// acceptance. `tx` must be a [`TxV03`] — an encode_tx_v03 product;
    /// build with [`TxBuilder`]. A `duplicate` answer means the tx is
    /// already pooled (retried submit or gossip echo): that is success too
    /// — the same classification the wallet and payroll apply — and the
    /// locally computed id is returned.
    pub fn submit(&self, tx: &TxV03) -> Result<String, Error> {
        if tx.sig.is_empty() {
            return Err(Error::BadTx(
                "tx is unsigned — use TxBuilder or sign first".into(),
            ));
        }
        let face = encode_tx_v03(tx).map_err(Error::BadTx)?;
        let v = self.call(json!({"submit": {"tx": hex(&face)}}))?;
        parse_submit(&v, tx)
    }

    /// Miner block template for the next height, request-side defaults: no
    /// seals, placeholder miner identity (fine below the first checkpoint
    /// height). Structured access to height / prev / bits / prev_ts /
    /// state_root / txs / seals_echo / miner.
    pub fn template(&self) -> Result<Template, Error> {
        let v = self.call(json!({"template": {}}))?;
        parse_template(&v)
    }

    /// Miner block template with explicit seals (encode_seal_v03 hex
    /// strings) and miner identity (33-byte address hex). A rejected seal
    /// or a bad miner fails the whole template; the node's error names the
    /// offending entry and travels through [`Error::Rpc`].
    pub fn template_with(
        &self,
        seals_hex: &[String],
        miner_hex66: Option<&str>,
    ) -> Result<Template, Error> {
        let mut req = serde_json::Map::new();
        req.insert("seals".into(), json!(seals_hex));
        if let Some(m) = miner_hex66 {
            req.insert("miner".into(), json!(m));
        }
        let v = self.call(json!({"template": req}))?;
        parse_template(&v)
    }
}

// ---- v0.3 response parsers (pure; unit-tested without a node) ----

/// A node-side top-level `{"err": …}` answer surfaces as [`Error::Rpc`]
/// with the verb named.
fn node_err(v: &Value, verb: &str) -> Option<Error> {
    v["err"]
        .as_str()
        .map(|e| Error::Rpc(format!("{verb}: node error: {e}")))
}

fn str_at(v: &Value, field: &str, verb: &str) -> Result<String, Error> {
    v[field]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| Error::BadResponse(format!("{verb}: missing \"{field}\"")))
}

fn u64_at(v: &Value, field: &str, verb: &str) -> Result<u64, Error> {
    v[field]
        .as_u64()
        .ok_or_else(|| Error::BadResponse(format!("{verb}: missing \"{field}\"")))
}

fn hex_vec_at(v: &Value, field: &str, verb: &str) -> Result<Vec<String>, Error> {
    let arr = v[field]
        .as_array()
        .ok_or_else(|| Error::BadResponse(format!("{verb}: missing \"{field}\" array")))?;
    arr.iter()
        .enumerate()
        .map(|(i, x)| {
            x.as_str()
                .map(str::to_string)
                .ok_or_else(|| Error::BadResponse(format!("{verb}: {field}[{i}] is not a string")))
        })
        .collect()
}

fn parse_tip(v: &Value) -> Result<Tip, Error> {
    if let Some(e) = node_err(v, "tip") {
        return Err(e);
    }
    let t = v
        .get("tip")
        .ok_or_else(|| Error::BadResponse("tip: no \"tip\" object in response".into()))?;
    Ok(Tip {
        height: u64_at(t, "height", "tip")?,
        hash: str_at(t, "hash", "tip")?,
    })
}

fn parse_acct(v: &Value) -> Result<Acct, Error> {
    if let Some(e) = node_err(v, "acct") {
        return Err(e);
    }
    let a = v
        .get("acct")
        .ok_or_else(|| Error::BadResponse("acct: no \"acct\" object in response".into()))?;
    Ok(Acct {
        balance: u64_at(a, "balance", "acct")?,
        locked: u64_at(a, "locked", "acct")?,
        nonce: u64_at(a, "nonce", "acct")?,
        registered: a["registered"]
            .as_bool()
            .ok_or_else(|| Error::BadResponse("acct: missing \"registered\"".into()))?,
    })
}

fn parse_pool(v: &Value) -> Result<Pool, Error> {
    if let Some(e) = node_err(v, "pool") {
        return Err(e);
    }
    let p = v
        .get("pool")
        .ok_or_else(|| Error::BadResponse("pool: no \"pool\" object in response".into()))?;
    Ok(Pool {
        size: u64_at(p, "size", "pool")?,
        ids: hex_vec_at(p, "ids", "pool")?,
        txs: hex_vec_at(p, "txs", "pool")?,
    })
}

fn parse_template(v: &Value) -> Result<Template, Error> {
    if let Some(e) = node_err(v, "template") {
        return Err(e);
    }
    let t = v
        .get("template")
        .ok_or_else(|| Error::BadResponse("template: no \"template\" object in response".into()))?;
    Ok(Template {
        height: u64_at(t, "height", "template")?,
        prev: str_at(t, "prev", "template")?,
        bits: u64_at(t, "bits", "template")? as u32,
        prev_ts: u64_at(t, "prev_ts", "template")?,
        // Some only at checkpoint heights (STATE_ROOT_EVERY); null otherwise.
        state_root: match t["state_root"].as_str() {
            Some(s) => Some(s.to_string()),
            None if t["state_root"].is_null() => None,
            None => {
                return Err(Error::BadResponse(
                    "template: \"state_root\" is neither a hex string nor null".into(),
                ))
            }
        },
        txs: hex_vec_at(t, "txs", "template")?,
        seals_echo: hex_vec_at(t, "seals_echo", "template")?,
        miner: str_at(t, "miner", "template")?,
    })
}

/// Classify a submit answer exactly as the wallet and payroll do:
/// `ok:true` wins, `duplicate…` is success-shaped (the tx is already
/// pooled — never retried; the local id is returned), every other `err`
/// is a hard reject.
fn parse_submit(v: &Value, tx: &TxV03) -> Result<String, Error> {
    if v["ok"].as_bool() == Some(true) {
        // fresh mempool insert — prefer the node's echo, fall back local
        return Ok(match v["tx_id"].as_str() {
            Some(id) => id.to_string(),
            None => local_tx_id(tx)?,
        });
    }
    if let Some(e) = v["err"].as_str() {
        if e.starts_with("duplicate") {
            return local_tx_id(tx);
        }
        return Err(Error::BadTx(e.to_string()));
    }
    Err(Error::BadResponse(
        "submit: response carries neither \"ok\" nor \"err\"".into(),
    ))
}

fn local_tx_id(tx: &TxV03) -> Result<String, Error> {
    tx_id_v03(tx).map(|id| hex(&id)).map_err(Error::BadTx)
}

/// The chain tip (the `{"tip"}` answer): how tall the chain is and which
/// hash every next block must build on.
#[derive(Clone, Debug)]
pub struct Tip {
    /// Chain height (the tip block's own height).
    pub height: u64,
    /// Tip block hash, hex — the `prev` every next block/template pins.
    pub hash: String,
}

/// One address's account state (the `{"acct"}` answer).
#[derive(Clone, Debug, Default)]
pub struct Acct {
    /// Liquid balance (atoms).
    pub balance: u64,
    /// Staked/locked amount (atoms).
    pub locked: u64,
    /// On-chain used nonce — the exact nonce this address's next tx must
    /// carry (v0.3 single-nonce rule; block application enforces equality).
    pub nonce: u64,
    /// Registry membership. `false` means the address's first spend must
    /// carry the `first_pk` witness (see `TxBuilder::send_v03`).
    pub registered: bool,
}

impl Acct {
    /// v0.3 single-nonce convention: a tx is valid only when its nonce
    /// equals the on-chain used nonce exactly, so the nonce to use IS the
    /// reported one. Txs this address already has in flight in the mempool
    /// are the caller's problem to sequence (same rule the wallet applies).
    pub fn next_nonce(&self) -> u64 {
        self.nonce
    }
}

/// Mempool snapshot (the `{"pool"}` answer).
#[derive(Clone, Debug)]
pub struct Pool {
    /// Live entry count.
    pub size: u64,
    /// tx ids (hex32), mempool order.
    pub ids: Vec<String>,
    /// Standalone wire hex per pooled tx (encode_tx_v03 faces).
    pub txs: Vec<String>,
}

impl Pool {
    /// Decode the wire-hex faces into [`TxV03`]. Fail-closed: one
    /// undecodable entry fails the whole call and names the index.
    pub fn decoded_txs(&self) -> Result<Vec<TxV03>, Error> {
        self.txs
            .iter()
            .enumerate()
            .map(|(i, h)| {
                let buf = tnet_core::tx::hex_to_bytes(h)
                    .map_err(|e| Error::BadResponse(format!("pool: txs[{i}] bad hex: {e}")))?;
                decode_tx_v03(&buf)
                    .map_err(|e| Error::BadResponse(format!("pool: txs[{i}] decode: {e}")))
            })
            .collect()
    }
}

/// Miner block template (the `{"template"}` answer) — everything `tip`
/// does not carry: node-side retargeted bits, the prev-ts half of the ts
/// rule, the pinned tx prefix, and at checkpoint heights the post-block
/// state root (seal releases/slashes included).
#[derive(Clone, Debug)]
pub struct Template {
    /// Height the template is for (tip + 1).
    pub height: u64,
    /// Previous block hash, hex.
    pub prev: String,
    /// Node-side retargeted difficulty bits for `height`.
    pub bits: u32,
    /// Previous block timestamp (other half of the ts rule).
    pub prev_ts: u64,
    /// Post-block state root (hex) — Some only at checkpoint heights.
    pub state_root: Option<String>,
    /// Pinned tx prefix as standalone wire hex (encode_tx_v03).
    pub txs: Vec<String>,
    /// Byte-exact wire faces of the seals that participated in the state
    /// root (encode_seal_v03 hex; empty when the request carried none).
    pub seals_echo: Vec<String>,
    /// The identity the checkpoint root was computed for (33-byte address
    /// hex) — assert `block.header.miner == template.miner` when mining.
    pub miner: String,
}

/// Transaction builders. Signing uses the project's one key type
/// (ML-DSA-87); `sk` is the 4896-byte secret key, `from_pk_hex` the 2592-byte
/// public key in hex (`vidi_sdk::keys` helpers produce both).
///
/// The v0.2 methods (`send`/`lock`/`unlock`) were retired — do not re-add
/// them; the v0.3 methods (`*_v03` — bytes-native
/// [`TxV03`], [`tx_sign_msg`] preimages, `keys::sign_checked` witnesses)
/// are the only supported builder face.
pub struct TxBuilder;

// The v0.2 impl block (finish plumbing + lock/unlock/send builders) was
// retired — do not re-add.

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
///   be the signer's own public key (checked locally, fail-closed);
/// - the governance builders (`gov_propose_v03` / `gov_vote_v03` /
///   `gov_challenge_v03`, tx kinds 4–6) carry kind-selective payloads per
///   PROTOCOL §1.5: the propose judgment IS tnet-core's own `gov_param_set`
///   (unknown id / out-of-range bps refuse verbatim — never a
///   re-implementation), the vote byte is strictly 0x00/0x01 by
///   construction, and the challenge validates the four length-prefixed
///   segments at construction. Chain-side admission (governance activation,
///   the 1 tVIDI propose deposit, one open proposal per parameter) stays
///   the node's judgment — see the method docs.
///
/// # Fees
///
/// A v0.3 tx pays `max(0, fee − base_fee × tx_weight)` to the miner and
/// `base_fee × tx_weight` to the burn. `base_fee` adjusts EVERY block by up
/// to ±max(1, base/8) COMPOUNDED (each block moves from the previous block's
/// base, so 2 blocks can move it ~2.125×) around a target block weight — a
/// fee you read at height h can be stale by the time the tx lands at h+2.
/// Use [`TxBuilder::send_v03_with_fee`] with an explicit fee: read
/// `base_fee`/`base_fee_next` off the node's `{"status"}`, then
/// [`TxBuilder::suggest_fee`] for the exact current minimum or
/// [`TxBuilder::suggest_fee_with_margin`] for a worst-case-move fee that
/// overpays into the tip rather than under-signing (under-signing is
/// rejected fail-closed by the node; the excess fee is a tip and is never
/// lost). Do NOT hardcode `fee: 0` — a fee-activated chain rejects it.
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

    /// Local HTLC shape gate shared by the default and explicit-fee twins.
    /// `hash` and `secret` are 32-byte arrays by type; timeout uses the
    /// state machine's exact inclusive-exclusive window.
    fn check_htlc_hash_v03(hash: &[u8; 32]) -> Result<(), Error> {
        if hash == &[0u8; 32] {
            return Err(Error::BadTx("htlc hash must be nonzero".into()));
        }
        Ok(())
    }

    fn check_htlc_timeout_v03(
        hash: &[u8; 32],
        timeout: u64,
        current_height: u64,
    ) -> Result<(), Error> {
        Self::check_htlc_hash_v03(hash)?;
        let lo = current_height
            .checked_add(HTLC_MIN_TIMEOUT_MARGIN)
            .ok_or_else(|| Error::BadTx("htlc timeout window overflow".into()))?;
        let hi = current_height
            .checked_add(HTLC_MAX_TIMEOUT)
            .ok_or_else(|| Error::BadTx("htlc timeout window overflow".into()))?;
        if timeout <= lo || timeout > hi {
            return Err(Error::BadTx(format!(
                "htlc timeout {timeout} outside ({lo}, {hi}]"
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
                htlc: None,
                kind: TX_KIND_LOCK,
                from: addr_bytes_of_pk(pk),
                nonce,
                fee: 0,
                to: [0u8; 33],
                amount,
                ops: Vec::new(),
                gov: None,
                challenge: None,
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
                htlc: None,
                kind: TX_KIND_UNLOCK,
                from: addr_bytes_of_pk(pk),
                nonce,
                fee: 0,
                to: [0u8; 33],
                amount,
                ops: Vec::new(),
                gov: None,
                challenge: None,
                first_pk: witness,
                sig: Vec::new(),
            },
        )
    }

    /// v0.3 plain transfer of `amount` to the 33-byte address `to`.
    /// `first_pk = Some(pk)` marks a registry first spend (address not yet
    /// registered on-chain); `None` spends from an already-registered address.
    ///
    /// # Example
    ///
    /// Build and sign a transfer entirely offline (no node involved), then
    /// inspect and round-trip the exact wire face [`NodeClient::submit`]
    /// would send:
    ///
    /// ```rust
    /// use vidi_sdk::{addr_bytes_of_pk, decode_tx_v03, encode_tx_v03, keys, tx_id_v03, TxBuilder, TX_KIND_SEND};
    ///
    /// let (sk, pk) = keys::keypair_from_seed(&[42u8; 32]);
    /// let to = addr_bytes_of_pk(&pk); // any 33-byte version-0x01 address
    /// let tx = TxBuilder::send_v03(&sk, &pk, &to, 1_000, 7, Some(&pk))
    ///     .expect("a well-formed first-spend send");
    /// assert_eq!(tx.kind, TX_KIND_SEND);
    /// assert_eq!(tx.amount, 1_000);
    /// assert_eq!(tx.nonce, 7);
    /// assert_eq!(tx.first_pk.as_deref(), Some(pk.as_slice()), "first-spend witness carried");
    /// // the canonical wire face round-trips (byte-identical to what the
    /// // reference tools send — submit takes exactly this hex)
    /// let wire = encode_tx_v03(&tx).expect("encode");
    /// let back = decode_tx_v03(&wire).expect("decode");
    /// assert_eq!(tx_id_v03(&tx).unwrap(), tx_id_v03(&back).unwrap());
    /// ```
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
                htlc: None,
                kind: TX_KIND_SEND,
                from: addr_bytes_of_pk(pk),
                nonce,
                fee: 0,
                to: *to,
                amount,
                ops: Vec::new(),
                gov: None,
                challenge: None,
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
                htlc: None,
                kind: TX_KIND_BATCH,
                from: addr_bytes_of_pk(pk),
                nonce,
                fee: 0,
                to: [0u8; 33],
                amount: 0,
                ops: ops.to_vec(),
                gov: None,
                challenge: None,
                first_pk: witness,
                sig: Vec::new(),
            },
        )
    }

    /// v0.3 batch with an EXPLICIT fee — the batch face of
    /// [`TxBuilder::send_v03_with_fee`]. A batch pays its own size: the
    /// weight covers every op, which is exactly the §6.2 anti-bloat pricing.
    /// The fee is preimage input, set before signing.
    pub fn batch_v03_with_fee(
        sk: &[u8],
        pk: &[u8],
        ops: &[BatchOp],
        fee: u64,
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
                htlc: None,
                kind: TX_KIND_BATCH,
                from: addr_bytes_of_pk(pk),
                nonce,
                fee,
                to: [0u8; 33],
                amount: 0,
                ops: ops.to_vec(),
                gov: None,
                challenge: None,
                first_pk: witness,
                sig: Vec::new(),
            },
        )
    }

    /// v0.3 plain transfer with an EXPLICIT fee. The fee is
    /// never guessed here: the caller reads `base_fee` / `base_fee_next` off
    /// the node's `{"status"}` face and decides (see [`TxBuilder::suggest_fee`]).
    /// Under-signing is fail-closed at the node ("fee N below base charge M")
    /// — the tx dies locally-on-the-wire, never half-applies.
    #[allow(clippy::too_many_arguments)]
    pub fn send_v03_with_fee(
        sk: &[u8],
        pk: &[u8],
        to: &[u8; 33],
        amount: u64,
        fee: u64,
        nonce: u64,
        first_pk: Option<&[u8]>,
    ) -> Result<TxV03, Error> {
        Self::check_addr_ver_v03(to, "recipient")?;
        let witness = Self::first_pk_v03(pk, first_pk)?;
        Self::finish_v03(
            sk,
            pk,
            TxV03 {
                htlc: None,
                kind: TX_KIND_SEND,
                from: addr_bytes_of_pk(pk),
                nonce,
                fee,
                to: *to,
                amount,
                ops: Vec::new(),
                gov: None,
                challenge: None,
                first_pk: witness,
                sig: Vec::new(),
            },
        )
    }

    /// v0.3 governance proposal (tx kind 4): propose changing governable
    /// parameter `param_id` to `new_value` bps. The proposal's on-chain id
    /// is this tx's own tx_id — save it; that is what a vote names.
    ///
    /// Local fail-closed gate: the flip is judged by tnet-core's own
    /// [`tnet_core::gov::gov_param_set`] — the EXACT production judgment —
    /// so an unknown parameter id or an out-of-range bps value refuses to
    /// sign with the same text the chain would apply ("unknown gov param
    /// id" / "gov param value out of range"). The governable set is exactly
    /// the three C1 bps parameters (ids 0..=2, each [0, 5000]); nothing
    /// else is reachable by design (red line 1).
    ///
    /// State-dependent admission is the node's business, not re-invented
    /// here: governance must be active (`GOV_ACTIVATION_HEIGHT` — until it
    /// is set, every governance tx is refused verbatim, "gov txs are
    /// fail-closed to zero until governance activates"), the proposer's
    /// BALANCE must cover [`tnet_core::gov::GOV_PROPOSAL_DEPOSIT`] (1
    /// tVIDI, escrowed from balances never locked stake — returned on pass,
    /// burned on fail), and no open proposal for the same parameter may
    /// exist. The fee is pinned to 0 here — harmless while governance is
    /// inactive (the gov door refuses ahead of every other judgment), fatal
    /// on activation day: the admission floor has NO kind exemption and
    /// demands `fee >= base_fee_next × weight` of every kind. Once
    /// governance activates on the fee-era chain, sign paying proposals
    /// with [`TxBuilder::gov_propose_v03_with_fee`].
    pub fn gov_propose_v03(
        sk: &[u8],
        pk: &[u8],
        param_id: u8,
        new_value: u16,
        nonce: u64,
        first_pk: Option<&[u8]>,
    ) -> Result<TxV03, Error> {
        // one implementation of the parameter judgment — the state machine's
        // own function, so this face and the chain cannot drift apart
        tnet_core::gov::gov_param_set(&tnet_core::gov::GovParams::default(), param_id, new_value)
            .map_err(Error::BadTx)?;
        let witness = Self::first_pk_v03(pk, first_pk)?;
        Self::finish_v03(
            sk,
            pk,
            TxV03 {
                htlc: None,
                kind: TX_KIND_GOV_PROPOSE,
                from: addr_bytes_of_pk(pk),
                nonce,
                fee: 0,
                to: [0u8; 33],
                amount: 0,
                ops: Vec::new(),
                gov: Some(GovOp::Propose {
                    param_id,
                    new_value,
                }),
                challenge: None,
                first_pk: witness,
                sig: Vec::new(),
            },
        )
    }

    /// v0.3 governance proposal with an EXPLICIT fee — the fee face
    /// of [`TxBuilder::gov_propose_v03`]. Same local parameter judgment —
    /// the ONE tnet-core implementation, the same verbatim refusals — and
    /// the fee is preimage input, set before signing. This is the face a
    /// fee-era chain demands once governance activates: the admission floor
    /// is kind-agnostic (`fee >= base_fee_next × weight`), so the fee-0
    /// twin dies at the door on activation day. Price with
    /// [`TxBuilder::fee_from_status`] via the two-pass pattern: draft with
    /// fee 0, price the draft (its signature is void afterwards — it was
    /// never going anywhere), rebuild with the priced fee, submit.
    #[allow(clippy::too_many_arguments)]
    pub fn gov_propose_v03_with_fee(
        sk: &[u8],
        pk: &[u8],
        param_id: u8,
        new_value: u16,
        fee: u64,
        nonce: u64,
        first_pk: Option<&[u8]>,
    ) -> Result<TxV03, Error> {
        tnet_core::gov::gov_param_set(&tnet_core::gov::GovParams::default(), param_id, new_value)
            .map_err(Error::BadTx)?;
        let witness = Self::first_pk_v03(pk, first_pk)?;
        Self::finish_v03(
            sk,
            pk,
            TxV03 {
                htlc: None,
                kind: TX_KIND_GOV_PROPOSE,
                from: addr_bytes_of_pk(pk),
                nonce,
                fee,
                to: [0u8; 33],
                amount: 0,
                ops: Vec::new(),
                gov: Some(GovOp::Propose {
                    param_id,
                    new_value,
                }),
                challenge: None,
                first_pk: witness,
                sig: Vec::new(),
            },
        )
    }

    /// v0.3 governance vote (tx kind 5): vote `yes` or `no` on the open
    /// proposal `proposal_id` — the tx_id of the PROPOSE tx that opened it
    /// (hex32 on the RPC surface, 32 raw bytes here).
    ///
    /// The wire `yes` byte is strictly 0x00 or 0x01 by construction (a bool
    /// has no third state); the node's decoder refuses every other byte
    /// without coercion ("gov vote yes byte must be 0x00 or 0x01"), so this
    /// face can never emit a vote byte the encoder did not write. Voting
    /// weight is the voter's CURRENT locked stake at finalization — voting
    /// then unlocking zeroes the weight. Whether the
    /// proposal is open and its window unexpired is the node's judgment.
    /// The fee is pinned to 0 here; once governance activates on the
    /// fee-era chain, sign paying votes with
    /// [`TxBuilder::gov_vote_v03_with_fee`] — the admission floor has no
    /// kind exemption.
    pub fn gov_vote_v03(
        sk: &[u8],
        pk: &[u8],
        proposal_id: &[u8; 32],
        yes: bool,
        nonce: u64,
        first_pk: Option<&[u8]>,
    ) -> Result<TxV03, Error> {
        let witness = Self::first_pk_v03(pk, first_pk)?;
        Self::finish_v03(
            sk,
            pk,
            TxV03 {
                htlc: None,
                kind: TX_KIND_GOV_VOTE,
                from: addr_bytes_of_pk(pk),
                nonce,
                fee: 0,
                to: [0u8; 33],
                amount: 0,
                ops: Vec::new(),
                gov: Some(GovOp::Vote {
                    proposal_id: *proposal_id,
                    yes,
                }),
                challenge: None,
                first_pk: witness,
                sig: Vec::new(),
            },
        )
    }

    /// v0.3 governance vote with an EXPLICIT fee — the fee face of
    /// [`TxBuilder::gov_vote_v03`]. Same wire shape (the `yes` byte stays
    /// strictly 0x00/0x01 by construction); the fee is preimage input, set
    /// before signing. The fee-era admission floor is kind-agnostic
    /// (`fee >= base_fee_next × weight`), so a fee-0 vote dies at the door
    /// the day governance activates. Price with
    /// [`TxBuilder::fee_from_status`] and rebuild (the two-pass pattern in
    /// [`TxBuilder::gov_propose_v03_with_fee`]'s docs).
    #[allow(clippy::too_many_arguments)]
    pub fn gov_vote_v03_with_fee(
        sk: &[u8],
        pk: &[u8],
        proposal_id: &[u8; 32],
        yes: bool,
        fee: u64,
        nonce: u64,
        first_pk: Option<&[u8]>,
    ) -> Result<TxV03, Error> {
        let witness = Self::first_pk_v03(pk, first_pk)?;
        Self::finish_v03(
            sk,
            pk,
            TxV03 {
                htlc: None,
                kind: TX_KIND_GOV_VOTE,
                from: addr_bytes_of_pk(pk),
                nonce,
                fee,
                to: [0u8; 33],
                amount: 0,
                ops: Vec::new(),
                gov: Some(GovOp::Vote {
                    proposal_id: *proposal_id,
                    yes,
                }),
                challenge: None,
                first_pk: witness,
                sig: Vec::new(),
            },
        )
    }

    /// v0.3 vouch-equivocation challenge (tx kind 6): submit two (header,
    /// vouch) pairs proving one signer vouched for two DIFFERENT blocks at
    /// the SAME target height. The evidence is SELF-CONTAINED — the headers
    /// bind the target height and recompute both §2.0 block hashes — so the
    /// challenge carries no expiry and the verdict does not depend on the
    /// canonical chain still holding the blocks. The submitter is the
    /// challenger: on conviction the challenger earns the challenger-share
    /// reward out of the slash.
    ///
    /// The shape gate runs at construction: each segment must encode as a
    /// canonical standalone face (`encode_header_v03` / `encode_vouch_v03`
    /// inside `tx_body_bytes`), so a malformed header or an ill-formed vouch
    /// signature dies locally before any signing — the wire carries four
    /// length-prefixed segments in order (header_a, vouch_a, header_b,
    /// vouch_b), decoded back exactly. The evidence JUDGMENT
    /// (`check_vouch_equivocation`'s seven rules) is the chain's business at
    /// apply time; this builder transports evidence, it does not judge it.
    /// The fee is pinned to 0 here; once governance activates on the
    /// fee-era chain, submit through
    /// [`TxBuilder::gov_challenge_v03_with_fee`] — the admission floor has
    /// no kind exemption (`fee >= base_fee_next × weight`).
    #[allow(clippy::too_many_arguments)]
    pub fn gov_challenge_v03(
        sk: &[u8],
        pk: &[u8],
        header_a: &HeaderV03,
        vouch_a: &VouchV03,
        header_b: &HeaderV03,
        vouch_b: &VouchV03,
        nonce: u64,
        first_pk: Option<&[u8]>,
    ) -> Result<TxV03, Error> {
        let witness = Self::first_pk_v03(pk, first_pk)?;
        Self::finish_v03(
            sk,
            pk,
            TxV03 {
                htlc: None,
                kind: TX_KIND_GOV_CHALLENGE,
                from: addr_bytes_of_pk(pk),
                nonce,
                fee: 0,
                to: [0u8; 33],
                amount: 0,
                ops: Vec::new(),
                gov: Some(GovOp::Challenge {
                    header_a: header_a.clone(),
                    vouch_a: vouch_a.clone(),
                    header_b: header_b.clone(),
                    vouch_b: vouch_b.clone(),
                }),
                challenge: None,
                first_pk: witness,
                sig: Vec::new(),
            },
        )
    }

    /// v0.3 vouch-equivocation challenge with an EXPLICIT fee — the
    /// fee face of [`TxBuilder::gov_challenge_v03`]. Same four-segment
    /// shape gate (every segment must encode as a canonical standalone face
    /// before any signing); the fee is preimage input, set before signing.
    /// The fee-era admission floor is kind-agnostic
    /// (`fee >= base_fee_next × weight`), so a fee-0 challenge dies at the
    /// door the day governance activates. Price with
    /// [`TxBuilder::fee_from_status`] and rebuild (the two-pass pattern in
    /// [`TxBuilder::gov_propose_v03_with_fee`]'s docs).
    #[allow(clippy::too_many_arguments)]
    pub fn gov_challenge_v03_with_fee(
        sk: &[u8],
        pk: &[u8],
        header_a: &HeaderV03,
        vouch_a: &VouchV03,
        header_b: &HeaderV03,
        vouch_b: &VouchV03,
        fee: u64,
        nonce: u64,
        first_pk: Option<&[u8]>,
    ) -> Result<TxV03, Error> {
        let witness = Self::first_pk_v03(pk, first_pk)?;
        Self::finish_v03(
            sk,
            pk,
            TxV03 {
                htlc: None,
                kind: TX_KIND_GOV_CHALLENGE,
                from: addr_bytes_of_pk(pk),
                nonce,
                fee,
                to: [0u8; 33],
                amount: 0,
                ops: Vec::new(),
                gov: Some(GovOp::Challenge {
                    header_a: header_a.clone(),
                    vouch_a: vouch_a.clone(),
                    header_b: header_b.clone(),
                    vouch_b: vouch_b.clone(),
                }),
                challenge: None,
                first_pk: witness,
                sig: Vec::new(),
            },
        )
    }

    /// v0.3 HTLC create (tx kind 7): lock `amount` for the recipient until
    /// `secret` is revealed, or until the absolute timeout height.
    ///
    /// The timeout is checked against `current_height` with the same
    /// inclusive-exclusive window as the state machine: it must exceed
    /// `current_height + 10` and be at most `current_height + 43,200`.
    /// Hash and secret are fixed 32-byte values by construction. Whether
    /// HTLCs are activated is chain state and remains the node's judgment.
    #[allow(clippy::too_many_arguments)]
    pub fn htlc_create(
        sk: &[u8],
        pk: &[u8],
        to: &[u8; 33],
        amount: u64,
        hash: &[u8; 32],
        timeout: u64,
        current_height: u64,
        nonce: u64,
        first_pk: Option<&[u8]>,
    ) -> Result<TxV03, Error> {
        Self::htlc_create_with_fee(
            sk,
            pk,
            to,
            amount,
            hash,
            timeout,
            current_height,
            0,
            nonce,
            first_pk,
        )
    }

    /// v0.3 HTLC create with an EXPLICIT fee — the fee face of
    /// [`TxBuilder::htlc_create`]. The fee is preimage input and is set
    /// before signing; price a draft with [`TxBuilder::fee_from_status`]
    /// and rebuild with the priced fee.
    #[allow(clippy::too_many_arguments)]
    pub fn htlc_create_with_fee(
        sk: &[u8],
        pk: &[u8],
        to: &[u8; 33],
        amount: u64,
        hash: &[u8; 32],
        timeout: u64,
        current_height: u64,
        fee: u64,
        nonce: u64,
        first_pk: Option<&[u8]>,
    ) -> Result<TxV03, Error> {
        Self::check_addr_ver_v03(to, "recipient")?;
        Self::check_htlc_timeout_v03(hash, timeout, current_height)?;
        if amount == 0 {
            return Err(Error::BadTx("htlc create amount must be positive".into()));
        }
        let witness = Self::first_pk_v03(pk, first_pk)?;
        Self::finish_v03(
            sk,
            pk,
            TxV03 {
                htlc: Some(HtlcFields {
                    hash: *hash,
                    secret: [0u8; 32],
                    timeout,
                }),
                kind: TX_KIND_HTLC_CREATE,
                from: addr_bytes_of_pk(pk),
                nonce,
                fee,
                to: *to,
                amount,
                ops: Vec::new(),
                gov: None,
                challenge: None,
                first_pk: witness,
                sig: Vec::new(),
            },
        )
    }

    /// v0.3 HTLC claim (tx kind 8): reveal `secret` for the live HTLC
    /// named by `hash`. The recipient, amount, and timeout live in chain
    /// state; lazy common fields are structurally zero here. The secret
    /// hash relation is judged by the node at apply time.
    pub fn htlc_claim(
        sk: &[u8],
        pk: &[u8],
        hash: &[u8; 32],
        secret: &[u8; 32],
        nonce: u64,
        first_pk: Option<&[u8]>,
    ) -> Result<TxV03, Error> {
        Self::htlc_claim_with_fee(sk, pk, hash, secret, 0, nonce, first_pk)
    }

    /// v0.3 HTLC claim with an EXPLICIT fee — the fee face of
    /// [`TxBuilder::htlc_claim`]. The fee is preimage input and is set
    /// before signing.
    pub fn htlc_claim_with_fee(
        sk: &[u8],
        pk: &[u8],
        hash: &[u8; 32],
        secret: &[u8; 32],
        fee: u64,
        nonce: u64,
        first_pk: Option<&[u8]>,
    ) -> Result<TxV03, Error> {
        Self::check_htlc_hash_v03(hash)?;
        let witness = Self::first_pk_v03(pk, first_pk)?;
        Self::finish_v03(
            sk,
            pk,
            TxV03 {
                htlc: Some(HtlcFields {
                    hash: *hash,
                    secret: *secret,
                    timeout: 0,
                }),
                kind: TX_KIND_HTLC_CLAIM,
                from: addr_bytes_of_pk(pk),
                nonce,
                fee,
                to: [0u8; 33],
                amount: 0,
                ops: Vec::new(),
                gov: None,
                challenge: None,
                first_pk: witness,
                sig: Vec::new(),
            },
        )
    }

    /// v0.3 HTLC refund (tx kind 9): return the live HTLC named by `hash`
    /// to its creator after timeout. The amount and timeout live in chain
    /// state; lazy common fields are structurally zero here.
    pub fn htlc_refund(
        sk: &[u8],
        pk: &[u8],
        hash: &[u8; 32],
        nonce: u64,
        first_pk: Option<&[u8]>,
    ) -> Result<TxV03, Error> {
        Self::htlc_refund_with_fee(sk, pk, hash, 0, nonce, first_pk)
    }

    /// v0.3 HTLC refund with an EXPLICIT fee — the fee face of
    /// [`TxBuilder::htlc_refund`]. The fee is preimage input and is set
    /// before signing.
    pub fn htlc_refund_with_fee(
        sk: &[u8],
        pk: &[u8],
        hash: &[u8; 32],
        fee: u64,
        nonce: u64,
        first_pk: Option<&[u8]>,
    ) -> Result<TxV03, Error> {
        Self::check_htlc_hash_v03(hash)?;
        let witness = Self::first_pk_v03(pk, first_pk)?;
        Self::finish_v03(
            sk,
            pk,
            TxV03 {
                htlc: Some(HtlcFields {
                    hash: *hash,
                    secret: [0u8; 32],
                    timeout: 0,
                }),
                kind: TX_KIND_HTLC_REFUND,
                from: addr_bytes_of_pk(pk),
                nonce,
                fee,
                to: [0u8; 33],
                amount: 0,
                ops: Vec::new(),
                gov: None,
                challenge: None,
                first_pk: witness,
                sig: Vec::new(),
            },
        )
    }

    /// The MINIMAL fee a v0.3 send of this shape pays at `base_fee`:
    /// `base_fee × tx_weight(tx)` — exactly the node's base charge; a fee
    /// below it is rejected, a fee equal to it pays zero tip.
    pub fn suggest_fee(base_fee: u64, tx: &TxV03) -> Result<u64, Error> {
        let w = tnet_core::v03::tx_weight(tx).map_err(Error::BadTx)?;
        base_fee
            .checked_mul(w)
            .ok_or_else(|| Error::BadTx("base_fee × tx_weight overflow".into()))
    }

    /// The fee to sign with when the tx may land `blocks` heights AFTER the
    /// height whose `base_fee` you read. The schedule COMPOUNDS: each block
    /// moves the base by up to ±max(1, base/8) from the PREVIOUS block's
    /// base, so the worst-case walk is `next_base_fee` iterated `blocks`
    /// times over the over-target arm (with the FEE_BASE_CAP clamp), and the
    /// fee is that worst-case base × tx_weight. OVERPAYS when the schedule
    /// moves the other way — the excess is the miner's tip, never lost.
    /// Under-signing is fail-closed at the node; see
    /// [`TxBuilder::suggest_fee`] for the exact current minimum. The ±1/8
    /// bound rationale lives in the TxBuilder docs above.
    pub fn suggest_fee_with_margin(base_fee: u64, tx: &TxV03, blocks: u64) -> Result<u64, Error> {
        // the compound worst-case walk: each block grows by max(1, cur/8)
        // from the PREVIOUS block's base (over-target arm every step), with
        // the cap clamp inside next_base_fee
        let mut worst_base = base_fee;
        for _ in 0..blocks {
            worst_base = tnet_core::v03::next_base_fee(worst_base, u64::MAX);
        }
        let w = tnet_core::v03::tx_weight(tx).map_err(Error::BadTx)?;
        let worst = worst_base
            .checked_mul(w)
            .ok_or_else(|| Error::BadTx("base_fee × tx_weight overflow".into()))?;
        let minimal = Self::suggest_fee(base_fee, tx)?;
        Ok(minimal.max(worst))
    }

    /// The fee a PRODUCER signs with, from the node's `{"status"}` face
    /// (the one uniform formula every app uses; no
    /// app invents its own):
    ///
    /// - `max(base_fee, base_fee_next) == 0` → fees are INACTIVE (the Forks
    ///   table has not activated): the fee is 0, byte-identical to the
    ///   pre-fee era. The apps never gate on their own constants — the
    ///   node's fee faces ARE the activation signal, and wallets/apps
    ///   follow them. (The admission floor charges the NEXT
    ///   height's base, so a brand-new chain reports a zero tip `base_fee`
    ///   while the floor already demands `base_fee_next` — the SDK prices
    ///   at the higher of the two faces and quotes exactly what the floor
    ///   quotes. A missing `base_fee_next` key reads as 0.)
    /// - otherwise → a FIXED-POINT price via the shared
    ///   `tnet_core::v03::min_fee_at` (ONE implementation with
    ///   the node's admission-floor error face — the fee's own varint length
    ///   feeds the weight, so the charge is defined by the FINAL tx; the
    ///   node prices and quotes it identically). `tx` is left with that
    ///   fee; sign it AFTER this call.
    ///
    /// `status` is the parsed `{"status":null}` answer. Two PRESENT zero
    /// fee faces (`base_fee` and `base_fee_next` both 0) mean fees are
    /// INACTIVE (the legacy era — the fee is 0).
    /// A MISSING (or non-integer) `base_fee` key is UNPRICEABLE, not zero:
    /// this returns an error and the caller should report it — an app that
    /// cannot see the fee has no honest way to pay one, and guessing 0 on a
    /// paying chain is a guaranteed acceptance rejection (the fail-open
    /// direction).
    ///
    /// # Example
    ///
    /// Price an unsigned tx off a status face (offline; on a real node this
    /// is the parsed `{"status":null}` answer). The fee is preimage input,
    /// so it must be priced BEFORE the tx is signed — apps that build raw
    /// [`TxV03`] values call this, then sign; SDK-only callers reach the
    /// same number through [`TxBuilder::send_v03_with_fee`] /
    /// [`TxBuilder::suggest_fee_with_margin`]:
    ///
    /// ```rust
    /// use serde_json::json;
    /// use vidi_sdk::{addr_bytes_of_pk, keys, TxBuilder, TxV03, TX_KIND_SEND};
    ///
    /// let (sk, pk) = keys::keypair_from_seed(&[9u8; 32]);
    /// let mut tx = TxV03 {
    ///     htlc: None,
    ///     kind: TX_KIND_SEND,
    ///     from: addr_bytes_of_pk(&pk),
    ///     nonce: 0,
    ///     fee: 0,
    ///     to: addr_bytes_of_pk(&pk),
    ///     amount: 5_000,
    ///     ops: vec![],
    ///     gov: None,
    ///     first_pk: None,
    ///     sig: Vec::new(),
    /// };
    /// let status = json!({"status": {"base_fee": 1_000u64, "base_fee_next": 1_125u64}});
    /// let fee = TxBuilder::fee_from_status(&status, &mut tx, 2).expect("price");
    /// assert!(fee > 0, "an active fee face prices, never zero-short-circuits");
    /// assert_eq!(tx.fee, fee, "the tx is left with the priced fee");
    /// // ... sign here (the fee feeds the preimage)
    /// ```
    pub fn fee_from_status(
        status: &serde_json::Value,
        tx: &mut TxV03,
        blocks: u64,
    ) -> Result<u64, Error> {
        let base_fee = status
            .pointer("/status/base_fee")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| {
                Error::BadTx(
                    "the status face carries no base_fee key — this node cannot \
                     price txs (needs node >= v0.3 with the fee face); refusing \
                     to guess a fee"
                        .into(),
                )
            })?;
        // The admission floor charges at the NEXT height's base (the fee
        // schedule walks from the previous block's base), so on a brand-new
        // chain the tip header's base_fee is still 0 (the inactive face)
        // while the floor already demands base_fee_next. Price at the
        // HIGHER of the two faces so the SDK and the floor quote the same
        // number (the launch-day seam a live-fire drill found).
        // A missing base_fee_next key (older node face) reads as 0. The
        // fee is 0 only when BOTH faces are 0 — byte-identical to the
        // inactive era.
        let base_fee_next = status
            .pointer("/status/base_fee_next")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        let base = base_fee.max(base_fee_next);
        if base == 0 {
            tx.fee = 0;
            return Ok(0);
        }
        // the worst-case base `blocks` heights out (compound ±1/8 walk, cap-clamped)
        let mut worst_base = base;
        for _ in 0..blocks {
            worst_base = tnet_core::v03::next_base_fee(worst_base, u64::MAX);
        }
        // fixed point via the shared helper (the fee's own varint growth
        // absorbed — the node's floor quotes the SAME number)
        let fee = tnet_core::v03::min_fee_at(worst_base, tx).map_err(Error::BadTx)?;
        tx.fee = fee;
        Ok(fee)
    }
}

/// Key helpers (thin re-exports so callers need only this crate).
/// `seed_random` is deliberately NOT re-exported (it was removed
/// from tnet-core: clock/pid/exe "entropy" is not a CSPRNG).
pub mod keys {
    pub use tnet_core::keys::{addr_of_pk, addr_of_sk, bytes_save, keypair_from_seed, sk_load};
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
    fn nonce_convention() {
        // v0.3 single nonce: the reported nonce IS the next tx's nonce
        let a = Acct {
            balance: 1,
            locked: 2,
            nonce: 7,
            registered: true,
        };
        assert_eq!(a.next_nonce(), 7);
    }

    #[test]
    fn unsigned_tx_refused_at_submit_boundary() {
        // submit() must never leak an unsigned tx to the wire
        let (sk, pk, _addr) = kp(7);
        let (_, pk_to, _a2) = kp(8);
        let mut tx =
            TxBuilder::send_v03(&sk, &pk, &addr_bytes_of_pk(&pk_to), 1, 0, Some(&pk)).unwrap();
        tx.sig.clear();
        // construct a client without connecting; submit checks sig before any IO
        let c = NodeClient::new("127.0.0.1:1");
        match c.submit(&tx) {
            Err(Error::BadTx(m)) => assert!(m.contains("unsigned")),
            other => panic!("expected unsigned guard, got {other:?}"),
        }
    }

    // ---- v0.3 response parsers (no node) ----

    #[test]
    fn tip_parse_golden_and_field_named_errors() {
        let t = parse_tip(&json!({"tip": {"height": 15, "hash": "ab12"}})).unwrap();
        assert_eq!(t.height, 15);
        assert_eq!(t.hash, "ab12");
        // node-side error surfaces with the verb named
        let e = parse_tip(&json!({"err": "unknown rpc"})).unwrap_err();
        assert!(
            e.to_string().contains("tip") && e.to_string().contains("unknown rpc"),
            "{e}"
        );
        // a missing field is named, never guessed
        let e = parse_tip(&json!({"tip": {"height": 1}})).unwrap_err();
        assert!(e.to_string().contains("hash"), "{e}");
        // no tip object at all
        assert!(parse_tip(&json!({})).is_err());
    }

    #[test]
    fn acct_parse_golden_and_err_surface() {
        let a = parse_acct(&json!({
            "acct": {"balance": 5, "locked": 1, "nonce": 3, "registered": true}
        }))
        .unwrap();
        assert_eq!(a.balance, 5);
        assert_eq!(a.locked, 1);
        assert_eq!(a.nonce, 3);
        assert!(a.registered);
        // the node answers bad addresses with a top-level err
        let e = parse_acct(&json!({"err": "not 33B"})).unwrap_err();
        assert!(e.to_string().contains("not 33B"), "{e}");
        // the dropped v0.2 "pending" shape is an error, not a silent zero
        let e = parse_acct(&json!({"acct": {"balance": 0, "locked": 0, "nonce": 0}})).unwrap_err();
        assert!(e.to_string().contains("registered"), "{e}");
    }

    #[test]
    fn pool_parse_and_decode_roundtrip() {
        let (sk, pk, _addr) = kp(9);
        let (_, pk2, _a2) = kp(10);
        let to = addr_bytes_of_pk(&pk2);
        let t = TxBuilder::send_v03(&sk, &pk, &to, 5, 0, Some(&pk)).unwrap();
        let id = hex(&tx_id_v03(&t).unwrap());
        let face = hex(&encode_tx_v03(&t).unwrap());
        let p = parse_pool(&json!({"pool": {"size": 1, "ids": [id], "txs": [face]}})).unwrap();
        assert_eq!(p.size, 1);
        let back = p.decoded_txs().unwrap();
        assert_eq!(back.len(), 1);
        assert_eq!(back[0], t);
        // garbage wire hex fails closed and names the index
        let bad = parse_pool(&json!({"pool": {"size": 1, "ids": ["x"], "txs": ["zz"]}})).unwrap();
        let e = bad.decoded_txs().unwrap_err();
        assert!(e.to_string().contains("txs[0]"), "{e}");
    }

    #[test]
    fn template_parse_golden_checkpoint_and_noncheckpoint() {
        let full = json!({"template": {
            "height": 50, "prev": "ff00", "bits": 20, "prev_ts": 1_700_000_000,
            "state_root": "cafe", "txs": ["aa", "bb"], "seals_echo": ["cc"],
            "miner": "0166"
        }});
        let t = parse_template(&full).unwrap();
        assert_eq!(t.height, 50);
        assert_eq!(t.prev, "ff00");
        assert_eq!(t.bits, 20);
        assert_eq!(t.prev_ts, 1_700_000_000);
        assert_eq!(t.state_root.as_deref(), Some("cafe"));
        assert_eq!(t.txs, vec!["aa".to_string(), "bb".to_string()]);
        assert_eq!(t.seals_echo, vec!["cc".to_string()]);
        assert_eq!(t.miner, "0166");
        // non-checkpoint height: state_root is null
        let mut plain = full.clone();
        plain["template"]["height"] = json!(51);
        plain["template"]["state_root"] = json!(null);
        let t = parse_template(&plain).unwrap();
        assert!(t.state_root.is_none());
        // every dropped field is named (state_root=null is legal, so excluded)
        for field in [
            "height",
            "prev",
            "bits",
            "prev_ts",
            "txs",
            "seals_echo",
            "miner",
        ] {
            let mut broken = full.clone();
            broken["template"][field] = serde_json::Value::Null;
            let e = parse_template(&broken).unwrap_err();
            assert!(e.to_string().contains(field), "field {field}: {e}");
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
                htlc: None,
                kind: TX_KIND_SEND,
                from,
                nonce: 7,
                fee: 0,
                to,
                amount: 123_456,
                ops: Vec::new(),
                gov: None,
                first_pk: Some(pk.clone()),
                sig: Vec::new(),
            },
        );
        let core_send_reg = golden_reference_v03(
            &sk,
            &pk,
            TxV03 {
                htlc: None,
                kind: TX_KIND_SEND,
                from,
                nonce: 8,
                fee: 0,
                to,
                amount: 1,
                ops: Vec::new(),
                gov: None,
                first_pk: None,
                sig: Vec::new(),
            },
        );
        let core_lock = golden_reference_v03(
            &sk,
            &pk,
            TxV03 {
                htlc: None,
                kind: TX_KIND_LOCK,
                from,
                nonce: 9,
                fee: 0,
                to: [0u8; 33],
                amount: 5_000,
                ops: Vec::new(),
                gov: None,
                first_pk: None,
                sig: Vec::new(),
            },
        );
        let core_unlock = golden_reference_v03(
            &sk,
            &pk,
            TxV03 {
                htlc: None,
                kind: TX_KIND_UNLOCK,
                from,
                nonce: 10,
                fee: 0,
                to: [0u8; 33],
                amount: 2_500,
                ops: Vec::new(),
                gov: None,
                first_pk: Some(pk.clone()),
                sig: Vec::new(),
            },
        );
        let core_batch = golden_reference_v03(
            &sk,
            &pk,
            TxV03 {
                htlc: None,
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
                gov: None,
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
                    service_vouches: Vec::new(),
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
        let bad_op = BatchOp::Send {
            to: bad_to,
            amount: 1,
        };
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

    // parity guard: the SDK price and the node floor's quoted
    // minimum are ONE implementation — fee_from_status(base, blocks=0) must
    // equal tnet_core::v03::min_fee_at(base, tx) for the same shape. A drift
    // here would make the admission floor's guidance disagree with the
    // producer's pricing (the client fills `minimum`, re-signs, and gets
    // rejected anyway).
    #[test]
    fn fee_from_status_equals_the_floor_minimum() {
        let (sk, pk, _a) = kp(9);
        let (_, pk2, _a2) = kp(10);
        let mut tx =
            TxBuilder::send_v03(&sk, &pk, &addr_bytes_of_pk(&pk2), 5_000, 0, Some(&pk)).unwrap();
        let status = serde_json::json!({"status": {"base_fee": 1000u64, "base_fee_next": 875u64}});
        let priced = TxBuilder::fee_from_status(&status, &mut tx, 0).unwrap();
        assert_eq!(tx.fee, priced, "tx is left with the priced fee");
        let min = tnet_core::v03::min_fee_at(1000, &tx).unwrap();
        assert_eq!(
            priced, min,
            "SDK price must equal the node floor's quoted minimum"
        );
        // the fixed-point property that motivates the iteration: the price
        // at the FINAL weight is a genuine fixed point (fee == base × w(fee))
        let w = tnet_core::v03::tx_weight(&tx).unwrap();
        assert_eq!(priced, 1000u64.saturating_mul(w));
        // the inactive face stays byte-zero (the activation signal is the
        // node's own base_fee, unchanged by the refactor)
        let mut tx2 =
            TxBuilder::send_v03(&sk, &pk, &addr_bytes_of_pk(&pk2), 5_000, 0, Some(&pk)).unwrap();
        let zero = serde_json::json!({"status": {"base_fee": 0u64}});
        assert_eq!(TxBuilder::fee_from_status(&zero, &mut tx2, 0).unwrap(), 0);
        assert_eq!(tx2.fee, 0);
        // a hostile status face (base near u64::MAX) is an
        // ERR, never a silent Ok(u64::MAX) saturation
        let mut tx3 =
            TxBuilder::send_v03(&sk, &pk, &addr_bytes_of_pk(&pk2), 5_000, 0, Some(&pk)).unwrap();
        let hostile = serde_json::json!({"status": {"base_fee": u64::MAX}});
        let e = TxBuilder::fee_from_status(&hostile, &mut tx3, 0)
            .expect_err("an overflowing status face must be refused, not priced");
        assert!(
            e.to_string().contains("min fee overflow"),
            "typed overflow refusal: {e}"
        );
    }

    /// The launch-day seam a live-fire drill found. On a
    /// brand-new chain the tip header's `base_fee` is still 0 (the
    /// inactive face) while the admission floor already charges the NEXT
    /// height's `base_fee_next` — so the SDK prices at max(both faces): a
    /// fresh-chain status prices exactly like the floor quotes, a genuinely
    /// inactive face ({0, 0}) stays byte-0, a hostile next face overflows
    /// instead of silently saturating, and a missing `base_fee_next` key
    /// (older node face) keeps the legacy zero face.
    #[test]
    fn fee_from_status_prices_at_next_height_base() {
        let (sk, pk, _a) = kp(11);
        let (_, pk2, _a2) = kp(12);
        let fresh_tx =
            || TxBuilder::send_v03(&sk, &pk, &addr_bytes_of_pk(&pk2), 5_000, 0, Some(&pk)).unwrap();

        // (1) fresh-chain face {0, 1000}: prices at the NEXT base — the
        //     exact number the admission floor quotes (> 0, no zero face)
        let mut tx = fresh_tx();
        let fresh = serde_json::json!({"status": {"base_fee": 0u64, "base_fee_next": 1000u64}});
        let priced = TxBuilder::fee_from_status(&fresh, &mut tx, 0).unwrap();
        assert!(
            priced > 0,
            "a fresh-chain face must price, never zero-short-circuit"
        );
        assert_eq!(tx.fee, priced, "tx is left with the priced fee");
        let floor = tnet_core::v03::min_fee_at(1000, &tx).unwrap();
        assert_eq!(
            priced, floor,
            "SDK price == the floor's own quote at the next base"
        );

        // (2) genuinely inactive face {0, 0}: byte-0 (continuity with the
        //     pre-fee era, unchanged behavior)
        let mut tx2 = fresh_tx();
        let inactive = serde_json::json!({"status": {"base_fee": 0u64, "base_fee_next": 0u64}});
        assert_eq!(
            TxBuilder::fee_from_status(&inactive, &mut tx2, 0).unwrap(),
            0
        );
        assert_eq!(tx2.fee, 0);

        // (3) hostile next face: overflow is a typed ERR, never saturation
        let mut tx3 = fresh_tx();
        let hostile = serde_json::json!({"status": {"base_fee": 0u64, "base_fee_next": u64::MAX}});
        let e = TxBuilder::fee_from_status(&hostile, &mut tx3, 0)
            .expect_err("an overflowing next face must be refused");
        assert!(
            e.to_string().contains("min fee overflow"),
            "typed overflow refusal: {e}"
        );

        // (4) missing base_fee_next key (older node face): legacy zero face
        let mut tx4 = fresh_tx();
        let legacy = serde_json::json!({"status": {"base_fee": 0u64}});
        assert_eq!(TxBuilder::fee_from_status(&legacy, &mut tx4, 0).unwrap(), 0);
        assert_eq!(tx4.fee, 0);
    }

    // ---- the governance builder face (tx kinds 4/5/6) ----
    //
    // The builders are thin, byte-exact wrappers over tnet-core's own wire
    // types; these pins prove zero drift in both directions: builder output
    // == raw tnet-core construction (struct, preimage, witness, id), the
    // wire face reads back byte-identically, and the golden payload bytes
    // move if any layout byte ever moves.

    use tnet_core::gov::{GOV_PARAM_CHALLENGER_SHARE_BPS, GOV_PARAM_VOUCH_SLASH_BPS};
    use tnet_core::v03::{
        encode_header_v03, encode_vouch_v03, header_hash_v03, sign_vouch, UnitV03,
    };

    /// Deterministic equivocation-style evidence fixture (mirrors the
    /// tnet-core challenge fixtures): two same-height headers with different
    /// prevs (so their §2.0 hashes differ) and one signer's honest vouches
    /// over each.
    fn challenge_evidence() -> (HeaderV03, VouchV03, HeaderV03, VouchV03) {
        let (sk, pk) = keys::keypair_from_seed(&[0xC1u8; 32]);
        let signer = addr_bytes_of_pk(&pk);
        let mk_header = |prev_byte: u8| HeaderV03 {
            height: 77,
            prev: [prev_byte; 32],
            ts: 1_700_000_077,
            bits: 4,
            unit: UnitV03 {
                seed: [prev_byte; 32],
                nonce: 0,
                prompt_sha: [0u8; 32],
                toks: vec![0, 0, 0, 0],
                logits_digest: [0u8; 32],
                pow_digest: [0u8; 32],
            },
            miner: {
                let mut m = [0u8; 33];
                m[0] = 0x01;
                for b in m.iter_mut().skip(1) {
                    *b = 0x71;
                }
                m
            },
            tx_count: 0,
            tx_root: [0u8; 32],
            state_root: None,
            seals_count: 0,
            seals_root: [0u8; 32],
            vouches_count: 0,
            vouches_root: [0u8; 32],
            base_fee: 0,
            fee_burned: 0,
        };
        let ha = mk_header(1);
        let hb = mk_header(2);
        let mut va = VouchV03 {
            signer,
            block_hash: header_hash_v03(&ha).expect("hash a"),
            work_nonce: [0u8; 32],
            work_logits: [0u8; 32],
            sig: Vec::new(),
        };
        sign_vouch(&sk, &pk, &mut va).expect("sign a");
        let mut vb = VouchV03 {
            signer,
            block_hash: header_hash_v03(&hb).expect("hash b"),
            work_nonce: [0u8; 32],
            work_logits: [0u8; 32],
            sig: Vec::new(),
        };
        sign_vouch(&sk, &pk, &mut vb).expect("sign b");
        (ha, va, hb, vb)
    }

    /// Builder output == the same tx built straight on tnet-core primitives,
    /// for all three gov kinds; each wire face reads back to the very same
    /// tx, and both vote directions survive the roundtrip. The gov payload
    /// sits INSIDE the signed preimage and the tx id, so any payload byte
    /// moves the witness and the id (covered here via the byte-equality
    /// against the raw constructions).
    #[test]
    fn gov_builders_match_tnet_core_and_roundtrip() {
        let (sk, pk, _a) = kp(3);
        let (sk4, pk4, _a4) = kp(4);

        let sdk_propose =
            TxBuilder::gov_propose_v03(&sk, &pk, GOV_PARAM_CHALLENGER_SHARE_BPS, 2_500, 3, None)
                .unwrap();
        let sdk_vote = TxBuilder::gov_vote_v03(&sk4, &pk4, &[0xABu8; 32], true, 4, None).unwrap();
        let sdk_vote_no =
            TxBuilder::gov_vote_v03(&sk4, &pk4, &[0xCDu8; 32], false, 5, None).unwrap();
        let (ha, va, hb, vb) = challenge_evidence();
        let sdk_ch = TxBuilder::gov_challenge_v03(&sk, &pk, &ha, &va, &hb, &vb, 9, None).unwrap();

        let core_propose = golden_reference_v03(
            &sk,
            &pk,
            TxV03 {
                htlc: None,
                kind: TX_KIND_GOV_PROPOSE,
                from: addr_bytes_of_pk(&pk),
                nonce: 3,
                fee: 0,
                to: [0u8; 33],
                amount: 0,
                ops: Vec::new(),
                gov: Some(GovOp::Propose {
                    param_id: GOV_PARAM_CHALLENGER_SHARE_BPS,
                    new_value: 2_500,
                }),
                first_pk: None,
                sig: Vec::new(),
            },
        );
        let core_vote = golden_reference_v03(
            &sk4,
            &pk4,
            TxV03 {
                htlc: None,
                kind: TX_KIND_GOV_VOTE,
                from: addr_bytes_of_pk(&pk4),
                nonce: 4,
                fee: 0,
                to: [0u8; 33],
                amount: 0,
                ops: Vec::new(),
                gov: Some(GovOp::Vote {
                    proposal_id: [0xABu8; 32],
                    yes: true,
                }),
                first_pk: None,
                sig: Vec::new(),
            },
        );
        let core_vote_no = golden_reference_v03(
            &sk4,
            &pk4,
            TxV03 {
                htlc: None,
                kind: TX_KIND_GOV_VOTE,
                from: addr_bytes_of_pk(&pk4),
                nonce: 5,
                fee: 0,
                to: [0u8; 33],
                amount: 0,
                ops: Vec::new(),
                gov: Some(GovOp::Vote {
                    proposal_id: [0xCDu8; 32],
                    yes: false,
                }),
                first_pk: None,
                sig: Vec::new(),
            },
        );
        let core_ch = golden_reference_v03(
            &sk,
            &pk,
            TxV03 {
                htlc: None,
                kind: TX_KIND_GOV_CHALLENGE,
                from: addr_bytes_of_pk(&pk),
                nonce: 9,
                fee: 0,
                to: [0u8; 33],
                amount: 0,
                ops: Vec::new(),
                gov: Some(GovOp::Challenge {
                    header_a: ha.clone(),
                    vouch_a: va.clone(),
                    header_b: hb.clone(),
                    vouch_b: vb.clone(),
                }),
                first_pk: None,
                sig: Vec::new(),
            },
        );

        for (name, sdk, core) in [
            ("propose", &sdk_propose, &core_propose),
            ("vote", &sdk_vote, &core_vote),
            ("vote no", &sdk_vote_no, &core_vote_no),
            ("challenge", &sdk_ch, &core_ch),
        ] {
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
            let back = decode_tx_v03(&encode_tx_v03(sdk).unwrap())
                .unwrap_or_else(|e| panic!("{name}: decode roundtrip: {e}"));
            assert_eq!(&back, sdk, "{name}: wire face reads back byte-identically");
        }

        // gov payload weight (§6.2): each governance kind counts as ONE op —
        // the weight is body length + 64, same as a send.
        for t in [&sdk_propose, &sdk_vote, &sdk_ch] {
            let w = tnet_core::v03::tx_weight(t).unwrap();
            assert_eq!(
                w,
                tnet_core::v03::tx_body_bytes(t).unwrap().len() as u64 + 64,
                "kind {}: gov weight = body + 64",
                t.kind
            );
        }
    }

    /// Golden pins for the three governance payload faces (PROTOCOL §1.5).
    /// PROPOSE and VOTE pin the FULL canonical body hex; CHALLENGE pins its
    /// tx id (= sha256 of the body — the ≈9.9 KB body's byte-exactness in
    /// digest form) plus the four-segment length structure, with the segment
    /// faces re-encoded independently from the fixture parts. Any layout
    /// byte that ever moves trips here.
    #[test]
    fn gov_golden_payload_bodies() {
        let (sk, pk, _a) = kp(3);
        let (sk4, pk4, _a4) = kp(4);

        let propose =
            TxBuilder::gov_propose_v03(&sk, &pk, GOV_PARAM_CHALLENGER_SHARE_BPS, 2_500, 3, None)
                .unwrap();
        let vote = TxBuilder::gov_vote_v03(&sk4, &pk4, &[0xABu8; 32], true, 4, None).unwrap();
        let (ha, va, hb, vb) = challenge_evidence();
        let ch = TxBuilder::gov_challenge_v03(&sk, &pk, &ha, &va, &hb, &vb, 9, None).unwrap();

        let body_hex = |t: &TxV03| hex(&tnet_core::v03::tx_body_bytes(t).unwrap());

        assert_eq!(
            body_hex(&propose),
            "040196c9cf7e3177a1f1ecab74c0e86f34ac396e51a2a74b3a7929327e5730ae7776030001c409",
            "gov propose body bytes moved"
        );
        assert_eq!(
            body_hex(&vote),
            "050121f73cff02ba2a79ee7de6c4813d0487161ddd85219d7365456ecff7286055b10400abababababababababababababababababababababababababababababababab01",
            "gov vote body bytes moved"
        );
        assert_eq!(
            hex(&tx_id_v03(&ch).unwrap()),
            "1a87851201a1fd79674880fb0dba652041ef8ef7986da32f26312d76d84816b1",
            "gov challenge body digest moved"
        );

        // challenge four-segment structure: base (kind 1 + from 33 + nonce 1
        // + fee varint(0) 1 = 36) + each segment's varint length + face,
        // re-encoded independently from the fixture parts.
        let seg_len = |face: &[u8]| {
            let mut n = face.len();
            let mut k = 1usize;
            while n >= 0x80 {
                n >>= 7;
                k += 1;
            }
            face.len() + k
        };
        let expect = 36
            + seg_len(&encode_header_v03(&ha).unwrap())
            + seg_len(&encode_vouch_v03(&va).unwrap())
            + seg_len(&encode_header_v03(&hb).unwrap())
            + seg_len(&encode_vouch_v03(&vb).unwrap());
        assert_eq!(
            tnet_core::v03::tx_body_bytes(&ch).unwrap().len(),
            expect,
            "challenge four-segment structure moved"
        );

        // the vote byte is strictly 0x00/0x01 on the wire, pinned byte-exact
        let vote_body = tnet_core::v03::tx_body_bytes(&vote).unwrap();
        assert_eq!(
            vote_body[vote_body.len() - 1],
            0x01,
            "yes=true rides as 0x01"
        );
        let vote_no = TxBuilder::gov_vote_v03(&sk4, &pk4, &[0xABu8; 32], false, 4, None).unwrap();
        let no_body = tnet_core::v03::tx_body_bytes(&vote_no).unwrap();
        assert_eq!(no_body[no_body.len() - 1], 0x00, "yes=false rides as 0x00");
    }

    /// Local fail-closed gates, judged by tnet-core's own functions and the
    /// verbatim production texts; every refusal happens BEFORE any signing.
    #[test]
    fn gov_builders_fail_closed_locally() {
        let (sk, pk, _a) = kp(5);
        // unknown parameter id: the exact state-machine text
        for id in [3u8, 42, 255] {
            let e = TxBuilder::gov_propose_v03(&sk, &pk, id, 1, 0, None).unwrap_err();
            assert!(
                matches!(e, Error::BadTx(ref m) if m == "unknown gov param id"),
                "id {id}: {e:?}"
            );
        }
        // bps bounds are inclusive [0, 5000]; 5001 and above refuse verbatim
        for (v, ok) in [(0u16, true), (5000, true), (5001, false), (u16::MAX, false)] {
            match TxBuilder::gov_propose_v03(&sk, &pk, GOV_PARAM_VOUCH_SLASH_BPS, v, 0, None) {
                Ok(_) => assert!(ok, "value {v} must refuse"),
                Err(Error::BadTx(m)) => {
                    assert!(!ok, "value {v} must build");
                    assert_eq!(
                        m, "gov param value out of range",
                        "verbatim production text"
                    );
                }
                Err(e) => panic!("value {v}: unexpected {e:?}"),
            }
        }
        // the largest legal value rides the payload byte-exactly (u16 LE)
        let t = TxBuilder::gov_propose_v03(&sk, &pk, 2, 5000, 0, None).unwrap();
        let body = tnet_core::v03::tx_body_bytes(&t).unwrap();
        assert_eq!(
            &body[body.len() - 3..],
            &[2u8, 0x88, 0x13],
            "5000 = 0x1388 LE"
        );
        // a vouch signature that is not the canonical face length dies in
        // the four-segment shape gate before any signing
        let (ha, va, hb, vb) = challenge_evidence();
        let mut broken = vb.clone();
        broken.sig.truncate(100);
        let e =
            TxBuilder::gov_challenge_v03(&sk, &pk, &ha, &va, &hb, &broken, 0, None).unwrap_err();
        assert!(
            matches!(
                e,
                Error::BadTx(ref m) if m == "vouch sig length 100 != SIG_LEN 4627"
            ),
            "shape gate: {e:?}"
        );
        // gov outputs carry no recipient / ops / amount and a zero fee —
        // structurally (the builder zeroes them; the node would refuse
        // anything else on a governance kind)
        let (sk2, pk2, _a2) = kp(6);
        for t in [
            TxBuilder::gov_propose_v03(&sk2, &pk2, 0, 1500, 0, None).unwrap(),
            TxBuilder::gov_vote_v03(&sk2, &pk2, &[7u8; 32], true, 0, None).unwrap(),
        ] {
            assert_eq!(t.to, [0u8; 33]);
            assert_eq!(t.amount, 0);
            assert!(t.ops.is_empty());
            assert_eq!(t.fee, 0);
            assert!(t.gov.is_some());
        }
    }

    // ---- the explicit-fee governance face (`*_with_fee`) ----
    //
    // The admission floor (`if FEES_ACTIVE` at the node's door) is
    // kind-agnostic — `fee >= base_fee_next × weight` for EVERY kind —
    // while the fee-0 gov builders cannot express a fee at all. The day
    // `GOV_ACTIVATION_HEIGHT` is set, every fee-0 gov tx dies at that door.
    // These pins prove the `_with_fee` twins carry the fee as signed
    // preimage input, price exactly like the floor quotes, keep the two-pass
    // construction pattern honest, and leave every local judgment — and the
    // fee-0 face itself — byte-identical.

    /// Roundtrip with the fee intact; the fee sits INSIDE the signed
    /// preimage (a 1-atom bump voids the signature); and the fee-0 twin is
    /// byte-identical to the fee-0 builder — the zero-drift pin for the
    /// existing golden surface.
    #[test]
    fn gov_with_fee_roundtrip_and_signature_covers_fee() {
        let (sk, pk, _a) = kp(13);
        let (ha, va, hb, vb) = challenge_evidence();
        let fee = 173_305u64; // the drill's measured launch-day price, arbitrary here

        let mut ch =
            TxBuilder::gov_challenge_v03_with_fee(&sk, &pk, &ha, &va, &hb, &vb, fee, 9, None)
                .unwrap();
        assert_eq!(ch.fee, fee);

        // the twins differ ONLY in the fee: the same call at fee 0 is
        // byte-equal (struct and witness signature) to the fee-0 builder —
        // proof the existing face is untouched by this slice
        let zero_builder =
            TxBuilder::gov_challenge_v03(&sk, &pk, &ha, &va, &hb, &vb, 9, None).unwrap();
        let zero_with_fee =
            TxBuilder::gov_challenge_v03_with_fee(&sk, &pk, &ha, &va, &hb, &vb, 0, 9, None)
                .unwrap();
        assert_eq!(
            zero_builder, zero_with_fee,
            "fee-0 twin == fee-0 builder, byte-for-byte"
        );

        // the fee is preimage input: raising it moves the preimage ...
        let pre_zero = tx_sign_msg(&zero_with_fee).unwrap();
        let pre = tx_sign_msg(&ch).unwrap();
        assert_ne!(pre, pre_zero, "the fee is inside the signed preimage");

        // ... and the signature covers it: valid as signed
        assert!(
            tnet_core::keys::verify(&pk, &pre, &ch.sig),
            "the honest signature verifies"
        );

        // all three kinds roundtrip with the fee intact and a verifying
        // priced signature
        for tx in [
            TxBuilder::gov_propose_v03_with_fee(
                &sk,
                &pk,
                GOV_PARAM_CHALLENGER_SHARE_BPS,
                2_500,
                fee,
                3,
                None,
            )
            .unwrap(),
            TxBuilder::gov_vote_v03_with_fee(&sk, &pk, &[0xABu8; 32], true, fee, 4, None).unwrap(),
        ] {
            assert_eq!(tx.fee, fee, "kind {}: the fee rides as built", tx.kind);
            let back = decode_tx_v03(&encode_tx_v03(&tx).unwrap())
                .unwrap_or_else(|e| panic!("kind {}: decode roundtrip: {e}", tx.kind));
            assert_eq!(back, tx, "kind {}: wire face reads back byte-identically", tx.kind);
            assert_eq!(back.fee, fee, "kind {}: the fee survives the roundtrip", tx.kind);
            assert!(
                tnet_core::keys::verify(&pk, &tx_sign_msg(&tx).unwrap(), &tx.sig),
                "kind {}: the priced signature verifies",
                tx.kind
            );
        }
        let back = decode_tx_v03(&encode_tx_v03(&ch).unwrap())
            .unwrap_or_else(|e| panic!("challenge: decode roundtrip: {e}"));
        assert_eq!(back, ch, "challenge: wire face reads back byte-identically");
        assert_eq!(back.fee, fee, "challenge: the fee survives the roundtrip");

        // the tamper control, last (it mutates `ch`): a 1-atom fee bump
        // voids the signature — the fee is signed
        ch.fee = fee.checked_add(1).unwrap();
        let tampered = tx_sign_msg(&ch).unwrap();
        assert!(
            !tnet_core::keys::verify(&pk, &tampered, &ch.sig),
            "a bumped fee voids the signature — the fee is signed"
        );
    }

    /// The pricing face: `fee_from_status` prices all three gov shapes on a
    /// fresh-chain status (`{base_fee: 0, base_fee_next: 1000}`) — never
    /// zero-short-circuits — and every price equals the floor's own quote
    /// at the next base (the shared `min_fee_at` fixed point).
    #[test]
    fn fee_from_status_prices_all_gov_shapes() {
        let (sk, pk, _a) = kp(14);
        let fresh = serde_json::json!({"status": {"base_fee": 0u64, "base_fee_next": 1000u64}});
        let (ha, va, hb, vb) = challenge_evidence();

        let mut propose =
            TxBuilder::gov_propose_v03(&sk, &pk, GOV_PARAM_CHALLENGER_SHARE_BPS, 2_500, 3, None)
                .unwrap();
        let mut vote = TxBuilder::gov_vote_v03(&sk, &pk, &[0xABu8; 32], true, 4, None).unwrap();
        let mut ch = TxBuilder::gov_challenge_v03(&sk, &pk, &ha, &va, &hb, &vb, 9, None).unwrap();

        for (name, tx) in [
            ("propose", &mut propose),
            ("vote", &mut vote),
            ("challenge", &mut ch),
        ] {
            let priced = TxBuilder::fee_from_status(&fresh, tx, 0).unwrap();
            assert!(
                priced > 0,
                "{name}: a fresh-chain face must price, never zero-short-circuit"
            );
            assert_eq!(tx.fee, priced, "{name}: tx is left with the priced fee");
            let floor = tnet_core::v03::min_fee_at(1000, tx).unwrap();
            assert_eq!(priced, floor, "{name}: SDK price == the floor's own quote");
            println!(
                "{name}: priced {priced} (weight {})",
                tnet_core::v03::tx_weight(tx).unwrap()
            );
        }
    }

    /// The documented two-pass construction pattern: draft with fee 0 →
    /// price the draft off the status face (the draft's signature voids —
    /// expected, it was never going anywhere) → rebuild with the priced
    /// fee → the final tx clears the immediate floor and verifies.
    #[test]
    fn gov_two_pass_construction_pattern() {
        let (sk, pk, _a) = kp(15);
        let fresh = serde_json::json!({"status": {"base_fee": 0u64, "base_fee_next": 1000u64}});

        // pass 1: a fee-0 draft, signed — a signature that is about to be
        // voided by its own repricing
        let mut draft = TxBuilder::gov_propose_v03_with_fee(
            &sk,
            &pk,
            GOV_PARAM_CHALLENGER_SHARE_BPS,
            2_500,
            0,
            3,
            None,
        )
        .unwrap();
        assert!(
            tnet_core::keys::verify(&pk, &tx_sign_msg(&draft).unwrap(), &draft.sig),
            "the draft signs honestly at fee 0"
        );
        let fee = TxBuilder::fee_from_status(&fresh, &mut draft, 2).unwrap();
        assert!(fee > 0, "the fresh-chain face prices the draft");
        assert!(
            !tnet_core::keys::verify(&pk, &tx_sign_msg(&draft).unwrap(), &draft.sig),
            "pricing moved the fee; the draft signature must be dead"
        );

        // pass 2: the same call with the priced fee — the submittable face
        let final_tx = TxBuilder::gov_propose_v03_with_fee(
            &sk,
            &pk,
            GOV_PARAM_CHALLENGER_SHARE_BPS,
            2_500,
            fee,
            3,
            None,
        )
        .unwrap();
        assert_eq!(final_tx.fee, fee, "the final tx carries the priced fee");
        let floor = tnet_core::v03::min_fee_at(1000, &final_tx).unwrap();
        assert!(
            final_tx.fee >= floor,
            "a margin-walked price clears the immediate floor (fee {fee} >= {floor})"
        );
        assert!(
            tnet_core::keys::verify(&pk, &tx_sign_msg(&final_tx).unwrap(), &final_tx.sig),
            "the final tx's signature verifies"
        );
    }

    /// The with_fee path keeps every local judgment: the parameter gate and
    /// the challenge shape gate refuse BEFORE any signing, with the same
    /// verbatim production texts as the fee-0 face (and the chain). A
    /// `BadTx` from the builder — not a signature error — is the
    /// unsigned-by-construction proof.
    #[test]
    fn gov_with_fee_fail_closed_before_signing() {
        let (sk, pk, _a) = kp(16);
        // unknown parameter id — the exact state-machine text
        let e =
            TxBuilder::gov_propose_v03_with_fee(&sk, &pk, 42, 1, 173_305, 0, None).unwrap_err();
        assert!(
            matches!(e, Error::BadTx(ref m) if m == "unknown gov param id"),
            "unknown id via with_fee: {e:?}"
        );
        // bps out of range
        let e = TxBuilder::gov_propose_v03_with_fee(
            &sk,
            &pk,
            GOV_PARAM_VOUCH_SLASH_BPS,
            5001,
            173_305,
            0,
            None,
        )
        .unwrap_err();
        assert!(
            matches!(e, Error::BadTx(ref m) if m == "gov param value out of range"),
            "out-of-range via with_fee: {e:?}"
        );
        // the four-segment shape gate, unchanged in the with_fee path
        let (ha, va, hb, vb) = challenge_evidence();
        let mut broken = vb.clone();
        broken.sig.truncate(100);
        let e = TxBuilder::gov_challenge_v03_with_fee(
            &sk,
            &pk,
            &ha,
            &va,
            &hb,
            &broken,
            173_305,
            0,
            None,
        )
        .unwrap_err();
        assert!(
            matches!(
                e,
                Error::BadTx(ref m) if m == "vouch sig length 100 != SIG_LEN 4627"
            ),
            "shape gate via with_fee: {e:?}"
        );
    }

    // ---- the explicit-fee HTLC face (`*_with_fee`) ----
    //
    // Kinds 7/8/9 use kind-selective payloads from tnet-core. These pins
    // keep the SDK on the exact wire face and prove that every field, fee,
    // and witness survives the node's decoder byte-for-byte.

    fn htlc_hash() -> [u8; 32] {
        [0xA1; 32]
    }

    fn htlc_secret() -> [u8; 32] {
        [0x53; 32]
    }

    #[test]
    fn htlc_builders_match_tnet_core_and_roundtrip() {
        let (sk, pk, _addr) = kp(17);
        let (_, pk_to, _to_addr) = kp(18);
        let to = addr_bytes_of_pk(&pk_to);
        let hash = htlc_hash();
        let secret = htlc_secret();
        let fee = 1_234u64;
        let timeout = 100u64;

        let sdk_create =
            TxBuilder::htlc_create_with_fee(&sk, &pk, &to, 7_000, &hash, timeout, 50, fee, 3, None)
                .unwrap();
        let sdk_claim =
            TxBuilder::htlc_claim_with_fee(&sk, &pk, &hash, &secret, fee, 4, None).unwrap();
        let sdk_refund = TxBuilder::htlc_refund_with_fee(&sk, &pk, &hash, fee, 5, None).unwrap();

        let core_create = golden_reference_v03(
            &sk,
            &pk,
            TxV03 {
                htlc: Some(HtlcFields {
                    hash,
                    secret: [0u8; 32],
                    timeout,
                }),
                kind: TX_KIND_HTLC_CREATE,
                from: addr_bytes_of_pk(&pk),
                nonce: 3,
                fee,
                to,
                amount: 7_000,
                ops: Vec::new(),
                gov: None,
                first_pk: None,
                sig: Vec::new(),
            },
        );
        let core_claim = golden_reference_v03(
            &sk,
            &pk,
            TxV03 {
                htlc: Some(HtlcFields {
                    hash,
                    secret,
                    timeout: 0,
                }),
                kind: TX_KIND_HTLC_CLAIM,
                from: addr_bytes_of_pk(&pk),
                nonce: 4,
                fee,
                to: [0u8; 33],
                amount: 0,
                ops: Vec::new(),
                gov: None,
                first_pk: None,
                sig: Vec::new(),
            },
        );
        let core_refund = golden_reference_v03(
            &sk,
            &pk,
            TxV03 {
                htlc: Some(HtlcFields {
                    hash,
                    secret: [0u8; 32],
                    timeout: 0,
                }),
                kind: TX_KIND_HTLC_REFUND,
                from: addr_bytes_of_pk(&pk),
                nonce: 5,
                fee,
                to: [0u8; 33],
                amount: 0,
                ops: Vec::new(),
                gov: None,
                first_pk: None,
                sig: Vec::new(),
            },
        );

        for (name, sdk, core) in [
            ("create", &sdk_create, &core_create),
            ("claim", &sdk_claim, &core_claim),
            ("refund", &sdk_refund, &core_refund),
        ] {
            assert_eq!(sdk, core, "{name}: whole-struct equality");
            assert_eq!(sdk.sig, core.sig, "{name}: witness signature bytes");
            assert_eq!(
                tx_id_v03(sdk).unwrap(),
                tx_id_v03(core).unwrap(),
                "{name}: tx id"
            );
            let back = decode_tx_v03(&encode_tx_v03(sdk).unwrap())
                .unwrap_or_else(|e| panic!("{name}: decode roundtrip: {e}"));
            assert_eq!(&back, sdk, "{name}: every decoded field is bit-identical");
            assert!(
                tnet_core::keys::verify(&pk, &tx_sign_msg(sdk).unwrap(), &sdk.sig),
                "{name}: the priced signature verifies"
            );
        }

        assert_eq!(sdk_create.kind, TX_KIND_HTLC_CREATE);
        assert_eq!(sdk_claim.kind, TX_KIND_HTLC_CLAIM);
        assert_eq!(sdk_refund.kind, TX_KIND_HTLC_REFUND);

        // The zero-fee default and explicit-fee twins are the same signed
        // wire face, mirroring the established builder pattern.
        let zero_create = TxBuilder::htlc_create(&sk, &pk, &to, 7_000, &hash, timeout, 50, 3, None)
            .unwrap();
        let zero_create_with_fee =
            TxBuilder::htlc_create_with_fee(&sk, &pk, &to, 7_000, &hash, timeout, 50, 0, 3, None)
                .unwrap();
        assert_eq!(zero_create, zero_create_with_fee);
        let zero_claim = TxBuilder::htlc_claim(&sk, &pk, &hash, &secret, 4, None).unwrap();
        let zero_claim_with_fee =
            TxBuilder::htlc_claim_with_fee(&sk, &pk, &hash, &secret, 0, 4, None).unwrap();
        assert_eq!(zero_claim, zero_claim_with_fee);
        let zero_refund = TxBuilder::htlc_refund(&sk, &pk, &hash, 5, None).unwrap();
        let zero_refund_with_fee =
            TxBuilder::htlc_refund_with_fee(&sk, &pk, &hash, 0, 5, None).unwrap();
        assert_eq!(zero_refund, zero_refund_with_fee);
    }

    #[test]
    fn htlc_two_pass_pricing_and_local_fail_closed_gates() {
        let (sk, pk, _addr) = kp(19);
        let (_, pk_to, _to_addr) = kp(20);
        let to = addr_bytes_of_pk(&pk_to);
        let hash = htlc_hash();
        let secret = htlc_secret();
        let fresh = serde_json::json!({"status": {"base_fee": 0u64, "base_fee_next": 1000u64}});

        let mut draft =
            TxBuilder::htlc_create_with_fee(&sk, &pk, &to, 1_000, &hash, 200, 100, 0, 0, None)
                .unwrap();
        let create_fee = TxBuilder::fee_from_status(&fresh, &mut draft, 0).unwrap();
        assert!(create_fee > 0);
        assert_eq!(draft.fee, create_fee);
        let final_create = TxBuilder::htlc_create_with_fee(
            &sk,
            &pk,
            &to,
            1_000,
            &hash,
            200,
            100,
            create_fee,
            0,
            None,
        )
        .unwrap();
        assert_eq!(final_create.fee, create_fee);
        assert_eq!(
            create_fee,
            tnet_core::v03::min_fee_at(1000, &final_create).unwrap()
        );

        let mut claim_draft =
            TxBuilder::htlc_claim_with_fee(&sk, &pk, &hash, &secret, 0, 1, None).unwrap();
        let claim_fee = TxBuilder::fee_from_status(&fresh, &mut claim_draft, 0).unwrap();
        let final_claim =
            TxBuilder::htlc_claim_with_fee(&sk, &pk, &hash, &secret, claim_fee, 1, None).unwrap();
        assert_eq!(claim_fee, tnet_core::v03::min_fee_at(1000, &final_claim).unwrap());

        let mut refund_draft =
            TxBuilder::htlc_refund_with_fee(&sk, &pk, &hash, 0, 2, None).unwrap();
        let refund_fee = TxBuilder::fee_from_status(&fresh, &mut refund_draft, 0).unwrap();
        let final_refund =
            TxBuilder::htlc_refund_with_fee(&sk, &pk, &hash, refund_fee, 2, None).unwrap();
        assert_eq!(refund_fee, tnet_core::v03::min_fee_at(1000, &final_refund).unwrap());

        // The local timeout gate is the state machine's window: strict lower
        // bound and inclusive upper bound, relative to the caller's height.
        let err = TxBuilder::htlc_create(&sk, &pk, &to, 1, &hash, 110, 100, 0, None).unwrap_err();
        assert!(matches!(err, Error::BadTx(ref m) if m.contains("outside (110, 43300]")));
        TxBuilder::htlc_create(&sk, &pk, &to, 1, &hash, 111, 100, 0, None)
            .unwrap_or_else(|e| panic!("timeout 111 is the first legal height: {e:?}"));
        TxBuilder::htlc_create(&sk, &pk, &to, 1, &hash, 43_300, 100, 0, None)
            .unwrap_or_else(|e| panic!("timeout 43300 is the legal ceiling: {e:?}"));
        let err =
            TxBuilder::htlc_create(&sk, &pk, &to, 1, &hash, 43_301, 100, 0, None).unwrap_err();
        assert!(matches!(err, Error::BadTx(ref m) if m.contains("outside (110, 43300]")));

        let zero_hash = [0u8; 32];
        assert!(TxBuilder::htlc_create(&sk, &pk, &to, 1, &zero_hash, 111, 100, 0, None).is_err());
        assert!(TxBuilder::htlc_claim(&sk, &pk, &zero_hash, &secret, 0, None).is_err());
        assert!(TxBuilder::htlc_refund(&sk, &pk, &zero_hash, 0, None).is_err());
        assert!(TxBuilder::htlc_create(&sk, &pk, &to, 0, &hash, 111, 100, 0, None).is_err());

        let bad_to: [u8; 33] = std::array::from_fn(|i| if i == 0 { 0x02 } else { 0x22 });
        assert!(TxBuilder::htlc_create(&sk, &pk, &bad_to, 1, &hash, 111, 100, 0, None).is_err());
    }
}
