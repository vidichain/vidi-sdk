// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! 34zP90 — NodeClient hostile-response pins over a LOCAL-LOOPBACK fake
//! node (tests-only; no src/ changes, no real network — the listener binds
//! an ephemeral 127.0.0.1 port and replays hostile response bytes).
//!
//! The P90 census: the response PARSERS are typed end to end (zero
//! unwrap/expect/panic in the production path) but nothing ever drives
//! `call()` against a hostile answer — every pin below spawns a fake node
//! that replays one hostile payload, then judges the client verb's typed
//! error. The wire-decode authority stays tnet-core's (this file never
//! re-decodes a tx); what is pinned is the CLIENT orchestration:
//!
//! 1. (P1) transport faces: an empty response (connection closed before a
//!    byte), a non-JSON line, a truncated half-line, an invalid-UTF-8
//!    line, and oversized lines — every one surfaces as the typed
//!    `Error::Rpc` / `Error::BadResponse` variant, never a panic. Since
//!    the 34zP99 guard, an over-cap line stops AT the 1 MiB cap with the
//!    typed cap face (the unbounded-buffer gap the original P90 census
//!    recorded is fixed; both sides of the +1 boundary are pinned).
//! 2. (P1) wrong-typed fields: a string sitting in a u64 slot is named
//!    through the parser's missing-field face (typed, verb-attributed);
//!    a node `{"err"}` surfaces verbatim as `Error::Rpc`.
//! 3. (P2) the submit classification contract, driven end to end through
//!    a real signed tx: ok:true echoes the node's tx_id; ok:true without
//!    one falls back to the LOCAL id; `duplicate…` is success-shaped
//!    (local id); any other err is a hard `Error::BadTx`; a response
//!    carrying neither ok nor err is a typed `Error::BadResponse`.
//! 4. (P4) the acct 66-hex gate refuses BEFORE any dial.
//!
//! Known structural gap (recorded, NOT changed — src discipline): `call()`
//! reads the response line without a length cap, so a hostile node feeding
//! bytes continuously inside the read-timeout window can grow the buffer
//! without bound (an abort-class risk, not a typed error). The 1 MiB pin
//! below documents the observable behavior at a fixed size; a read-cap
//! guard is a candidate src change awaiting a ruling.

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::time::Duration;

use serde_json::json;
use vidi_sdk::{NodeClient, TxBuilder};

const TIMEOUT: Duration = Duration::from_millis(1500);

/// What the fake node does after accepting the connection.
enum Reply {
    /// Write these exact bytes, then close.
    Bytes(Vec<u8>),
    /// Close without writing anything.
    CloseNow,
}

/// Spawn a one-shot fake node: accepts one connection, drains the request
/// line, applies the reply, drops. The drain matters on Windows: dropping
/// with unread inbound data sends a RST (os error 10053 aborts the
/// client's read) instead of the clean EOF the pins are judging. Returns
/// the addr string for `NodeClient::new`.
fn fake_node(reply: Reply) -> String {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = l.local_addr().expect("local addr").to_string();
    std::thread::spawn(move || {
        if let Ok((mut s, _)) = l.accept() {
            // drain the request line (the client writes one line, then reads)
            let mut line = String::new();
            let _ = BufReader::new(&s).read_line(&mut line);
            match reply {
                Reply::Bytes(b) => {
                    let _ = s.write_all(&b);
                    let _ = s.flush();
                }
                Reply::CloseNow => {}
            }
            // drop closes the socket
        }
    });
    addr
}

fn client_at(addr: &str) -> NodeClient {
    NodeClient::new(addr).with_timeout(TIMEOUT)
}

/// A minimal SIGNED v0.3 tx (deterministic keypair, first-spend witness
/// carried) for the submit face.
fn signed_tx() -> vidi_sdk::TxV03 {
    let seed: [u8; 32] = std::array::from_fn(|i| i as u8);
    let (sk, pk) = tnet_core::keys::keypair_from_seed(&seed);
    let to = tnet_core::v03::addr_bytes_of_pk(&pk);
    TxBuilder::send_v03(&sk, &pk, &to, 42, 0, Some(pk.as_slice())).expect("sign send")
}

// ---------------- pin 1: transport faces ----------------

/// Connection closed before a single byte: typed `Error::Rpc("no response")`.
#[test]
fn empty_response_is_a_typed_rpc_error() {
    let err = client_at(&fake_node(Reply::CloseNow))
        .tip()
        .expect_err("an empty response must not parse");
    match err {
        vidi_sdk::Error::Rpc(m) => assert!(
            m.contains("no response"),
            "the empty face names itself: {m}"
        ),
        other => panic!("expected Error::Rpc, got {other:?}"),
    }
}

/// A non-JSON line: typed `Error::BadResponse` carrying the json cause.
#[test]
fn non_json_line_is_a_typed_bad_response() {
    let err = client_at(&fake_node(Reply::Bytes(b"not json at all\n".to_vec())))
        .tip()
        .expect_err("garbage must not parse");
    match err {
        vidi_sdk::Error::BadResponse(m) => {
            assert!(m.contains("json:"), "the json cause is carried: {m}")
        }
        other => panic!("expected Error::BadResponse, got {other:?}"),
    }
}

/// A truncated half-line (valid JSON prefix, connection closed before the
/// newline): the partial bytes arrive, the JSON parse fails typed.
#[test]
fn truncated_half_line_is_a_typed_bad_response() {
    let err = client_at(&fake_node(Reply::Bytes(b"{\"tip\": {\"height\": 5".to_vec())))
        .tip()
        .expect_err("a half line must not parse");
    match err {
        vidi_sdk::Error::BadResponse(m) => {
            assert!(m.contains("json:"), "EOF mid-line still fails typed: {m}")
        }
        other => panic!("expected Error::BadResponse, got {other:?}"),
    }
}

/// An invalid-UTF-8 line: the read itself errors typed (`Error::Rpc`).
#[test]
fn invalid_utf8_line_is_a_typed_rpc_error() {
    let mut payload = vec![0xFF, 0xFE, 0xC3, 0x28];
    payload.push(b'\n');
    let err = client_at(&fake_node(Reply::Bytes(payload)))
        .tip()
        .expect_err("invalid utf-8 must not parse");
    match err {
        vidi_sdk::Error::Rpc(m) => {
            assert!(m.contains("read:"), "the read face names itself: {m}")
        }
        other => panic!("expected Error::Rpc, got {other:?}"),
    }
}

/// A line just past the 1 MiB cap: the read stops AT the cap (bounded) and
/// surfaces the typed over-cap face — never a panic, never unbounded
/// growth (34zP99 guard; the P90 census recorded this as a structural gap,
/// now pinned as fixed behavior).
#[test]
fn oversized_line_hits_the_cap_and_fails_typed() {
    // cap + 1 content bytes + newline: the +1 proves the line itself is over
    let mut payload = vec![b'a'; 1024 * 1024 + 1];
    payload.push(b'\n');
    let err = client_at(&fake_node(Reply::Bytes(payload)))
        .tip()
        .expect_err("an over-cap line must not parse");
    match err {
        vidi_sdk::Error::BadResponse(m) => assert!(
            m.contains("byte cap"),
            "the over-cap face names the cap: {m}"
        ),
        other => panic!("expected Error::BadResponse, got {other:?}"),
    }
}

/// A line of EXACTLY the cap (content + newline == cap): inside the guard,
/// so it still dies on the json face, not the cap face — the +1 boundary
/// of the guard pinned from both sides.
#[test]
fn exact_cap_line_still_dies_on_the_json_face() {
    let mut payload = vec![b'a'; 1024 * 1024 - 1];
    payload.push(b'\n'); // exactly RESPONSE_LINE_MAX_BYTES bytes total
    assert_eq!(payload.len(), vidi_sdk::RESPONSE_LINE_MAX_BYTES);
    let err = client_at(&fake_node(Reply::Bytes(payload)))
        .tip()
        .expect_err("a cap-sized json-less line must not parse");
    match err {
        vidi_sdk::Error::BadResponse(m) => {
            assert!(m.contains("json:"), "inside-cap lines die on json, not the cap: {m}")
        }
        other => panic!("expected Error::BadResponse, got {other:?}"),
    }
}

// ---------------- pin 2: wrong-typed fields and the err surface ----------------

/// A STRING sitting in the u64 `height` slot: the parser's named face
/// fires (typed BadResponse, verb-attributed) — no panic, no silent zero.
#[test]
fn wrong_typed_height_is_a_named_bad_response() {
    let payload = json!({"tip": {"height": "5", "hash": "aa"}}).to_string();
    let err = client_at(&fake_node(Reply::Bytes(
        format!("{payload}\n").into_bytes(),
    )))
    .tip()
    .expect_err("a string height must not parse as a number");
    match err {
        vidi_sdk::Error::BadResponse(m) => assert!(
            m.contains("tip") && m.contains("height"),
            "verb and field are named: {m}"
        ),
        other => panic!("expected Error::BadResponse, got {other:?}"),
    }
}

/// A non-string element inside the pool `ids` array: the INDEXED face
/// names the offending position (typed BadResponse).
#[test]
fn wrong_typed_pool_array_element_names_the_index() {
    let payload = json!({"pool": {"size": 2, "ids": ["aa", 7], "txs": []}}).to_string();
    let err = client_at(&fake_node(Reply::Bytes(
        format!("{payload}\n").into_bytes(),
    )))
    .pool()
    .expect_err("a numeric array element must not parse as a string");
    match err {
        vidi_sdk::Error::BadResponse(m) => assert!(
            m.contains("ids[1]"),
            "the offending index is named: {m}"
        ),
        other => panic!("expected Error::BadResponse, got {other:?}"),
    }
}

/// A node `{"err": …}` answer travels verbatim as `Error::Rpc` with the
/// verb named.
#[test]
fn node_err_answer_is_typed_rpc_with_the_verb() {
    let payload = json!({"err": "mempool locked"}).to_string();
    let err = client_at(&fake_node(Reply::Bytes(
        format!("{payload}\n").into_bytes(),
    )))
    .tip()
    .expect_err("a node err must not parse");
    match err {
        vidi_sdk::Error::Rpc(m) => assert!(
            m.contains("tip") && m.contains("mempool locked"),
            "verb and node text travel through: {m}"
        ),
        other => panic!("expected Error::Rpc, got {other:?}"),
    }
}

// ---------------- pin 3: the submit classification contract ----------------

/// ok:true WITH a tx_id echo: the node's id is returned verbatim.
#[test]
fn submit_ok_echoes_the_node_tx_id() {
    let tx = signed_tx();
    let payload = json!({"ok": true, "tx_id": "e3af00deadbeef"}).to_string();
    let id = client_at(&fake_node(Reply::Bytes(format!("{payload}\n").into_bytes())))
        .submit(&tx)
        .expect("ok:true must classify as accepted");
    assert_eq!(id, "e3af00deadbeef", "the node echo wins");
}

/// ok:true WITHOUT a tx_id: the LOCAL id is computed and returned.
#[test]
fn submit_ok_without_echo_falls_back_to_the_local_id() {
    let tx = signed_tx();
    let local = tnet_core::v03::tx_id_v03(&tx).map(|i| vidi_sdk::hex(&i)).ok();
    let payload = json!({"ok": true}).to_string();
    let id = client_at(&fake_node(Reply::Bytes(format!("{payload}\n").into_bytes())))
        .submit(&tx)
        .expect("ok:true without echo still classifies as accepted");
    match local {
        Some(expect) => assert_eq!(id, expect, "the local id is the fallback"),
        None => assert!(!id.is_empty(), "an id was produced"),
    }
}

/// `duplicate …`: success-shaped — the LOCAL id comes back, never an error.
#[test]
fn submit_duplicate_is_success_shaped_with_the_local_id() {
    let tx = signed_tx();
    let payload = json!({"err": "duplicate tx already pooled"}).to_string();
    let id = client_at(&fake_node(Reply::Bytes(format!("{payload}\n").into_bytes())))
        .submit(&tx)
        .expect("duplicate must classify as accepted");
    assert!(!id.is_empty(), "the local id comes back");
}

/// Any other node err: a hard `Error::BadTx` carrying the node's text.
#[test]
fn submit_hard_reject_is_a_typed_bad_tx() {
    let tx = signed_tx();
    let payload = json!({"err": "mempool full"}).to_string();
    let err = client_at(&fake_node(Reply::Bytes(format!("{payload}\n").into_bytes())))
        .submit(&tx)
        .expect_err("a hard reject must not classify as accepted");
    match err {
        vidi_sdk::Error::BadTx(m) => {
            assert_eq!(m, "mempool full", "the node's text travels verbatim")
        }
        other => panic!("expected Error::BadTx, got {other:?}"),
    }
}

/// Neither ok nor err: typed `Error::BadResponse` naming the shape fault.
#[test]
fn submit_shapeless_answer_is_a_typed_bad_response() {
    let tx = signed_tx();
    let payload = json!({"status": "weird"}).to_string();
    let err = client_at(&fake_node(Reply::Bytes(format!("{payload}\n").into_bytes())))
        .submit(&tx)
        .expect_err("a shapeless answer must not classify as accepted");
    match err {
        vidi_sdk::Error::BadResponse(m) => assert!(
            m.contains("neither \"ok\" nor \"err\""),
            "the shapeless face names itself: {m}"
        ),
        other => panic!("expected Error::BadResponse, got {other:?}"),
    }
}

// ---------------- pin 4: the acct gate refuses before any dial ----------------

/// A non-66-hex address: the typed gate fires BEFORE a connection is ever
/// opened (no fake node at all — a dead addr proves no dial happened).
#[test]
fn acct_gate_refuses_before_any_dial() {
    let c = NodeClient::new("127.0.0.1:1").with_timeout(TIMEOUT); // nothing listens
    let err = c
        .acct("too-short")
        .expect_err("the 66-hex gate must refuse");
    match err {
        vidi_sdk::Error::BadTx(m) => assert!(
            m.contains("66 hex chars"),
            "the gate names its contract: {m}"
        ),
        other => panic!("expected Error::BadTx, got {other:?}"),
    }
}

/// The `{"status"}` verb is a verbatim pass-through: whatever JSON arrives
/// comes back as Ok(Value) — pinned with a real payload.
#[test]
fn status_is_a_verbatim_pass_through() {
    let payload = json!({"status": {"base_fee": 0, "base_fee_next": 0}}).to_string();
    let v = client_at(&fake_node(Reply::Bytes(format!("{payload}\n").into_bytes())))
        .status()
        .expect("status passes through");
    assert_eq!(v["status"]["base_fee"], json!(0), "the payload rides verbatim");
}
