// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! Live-fire four-verb + template check against a local vidid-genesis node
//! (v0.3 RPC face). Ignored by default — bring the node up first, e.g.
//! (dispatch S5 private port segment 19860/19861; skip_gpu per GPU policy):
//!
//! ```text
//! TN_TEST_SKIP_GPU=1 vidid-genesis --mode solo --data <fresh dir> \
//!     --rpc 127.0.0.1:19860 --gossip 127.0.0.1:19861 --miner-rpc 127.0.0.1:19862
//! ```
//!
//! then run:
//!
//! ```text
//! cargo test -p vidi-sdk --test live_fire_v03 -- --ignored --nocapture
//! ```
//!
//! Override the target with `VIDI_SDK_LIVE_NODE=<addr>`. The keypair is
//! generated in-process from a fixed test seed (testnet only, no key files,
//! no funds); the tx is a zero-amount self-send with the first-spend
//! witness — this gate proves the RPC face, not transfer semantics.

use std::time::Duration;
use vidi_sdk::{addr_bytes_of_pk, hex, keys, tx_id_v03, NodeClient, TxBuilder};

#[test]
#[ignore]
fn live_fire_four_verbs_v03() {
    let node =
        std::env::var("VIDI_SDK_LIVE_NODE").unwrap_or_else(|_| "127.0.0.1:19860".to_string());
    let client = NodeClient::with_timeout(NodeClient::new(&node), Duration::from_secs(10));

    // --- tip ---
    let tip = client.tip().expect("tip: node unreachable or bad answer");
    println!("tip: height={} hash={}", tip.height, tip.hash);
    assert!(!tip.hash.is_empty(), "tip hash must be present");

    // --- acct (hex66 in, balance/locked/nonce/registered out) ---
    let seed: [u8; 32] = std::array::from_fn(|i| 0x5Au8 ^ (i as u8));
    let (sk, pk) = keys::keypair_from_seed(&seed);
    let from_hex66 = hex(&addr_bytes_of_pk(&pk));
    let acct = client.acct(&from_hex66).expect("acct");
    println!(
        "acct: balance={} locked={} nonce={} registered={}",
        acct.balance, acct.locked, acct.nonce, acct.registered
    );
    assert!(
        !acct.registered,
        "fresh testnet address must be unregistered"
    );

    // --- submit (encode_tx_v03 product, zero-amount self-send) ---
    let tx = TxBuilder::send_v03(
        &sk,
        &pk,
        &addr_bytes_of_pk(&pk),
        0,
        acct.next_nonce(),
        Some(&pk),
    )
    .expect("build self-send");
    let local_id = hex(&tx_id_v03(&tx).unwrap());
    let tx_id = client.submit(&tx).expect("submit");
    println!("submit: ok tx_id={tx_id} (local {local_id})");
    assert_eq!(
        tx_id, local_id,
        "node tx_id must equal the locally computed one"
    );

    // duplicate submit is success-shaped (already pooled), same id back
    let tx_id2 = client.submit(&tx).expect("duplicate submit");
    println!("submit (duplicate): ok tx_id={tx_id2}");
    assert_eq!(
        tx_id2, local_id,
        "duplicate answer must classify as success"
    );

    // --- pool (readback contains the tx id) ---
    let pool = client.pool().expect("pool");
    println!("pool: size={} ids={:?}", pool.size, pool.ids);
    assert!(
        pool.ids.iter().any(|i| i == &local_id),
        "pool readback must contain the submitted tx id"
    );
    let decoded = pool.decoded_txs().expect("pool decode");
    assert!(
        decoded
            .iter()
            .any(|t| hex(&tx_id_v03(t).unwrap()) == local_id),
        "decoded pool must contain the submitted tx"
    );

    // --- template (structured parse; pins onto the observed tip) ---
    let tpl = client.template().expect("template");
    println!(
        "template: height={} prev={} bits={} prev_ts={} state_root={:?} txs={} seals_echo={} miner={}",
        tpl.height,
        tpl.prev,
        tpl.bits,
        tpl.prev_ts,
        tpl.state_root,
        tpl.txs.len(),
        tpl.seals_echo.len(),
        tpl.miner
    );
    assert_eq!(tpl.height, tip.height + 1, "template height = tip + 1");
    assert_eq!(tpl.prev, tip.hash, "template prev = observed tip hash");
}
