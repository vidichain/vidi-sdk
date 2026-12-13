// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! offline-send — build, sign and round-trip a v0.3 transfer entirely
//! without a node (the runnable face of the `TxBuilder::send_v03` doc
//! example).
//!
//! Run: cargo run --example offline_send
//!
//! What it shows, end to end:
//! 1. a deterministic ML-DSA-87 keypair (`keypair_from_seed` — production
//!    keys come from `vidi-wallet keygen`, never from a fixed seed);
//! 2. a first-spend send: `first_pk = Some(pk)` because the address is not
//!    yet registered on-chain;
//! 3. the canonical wire face (`encode_tx_v03` hex) — exactly what
//!    `NodeClient::submit` sends, byte-identical to the reference tools;
//! 4. the round-trip: decode the wire back and check the tx id is stable.

use vidi_sdk::{addr_bytes_of_pk, decode_tx_v03, encode_tx_v03, hex, keys, tx_id_v03, TxBuilder, TX_KIND_SEND};

fn main() {
    let (sk, pk) = keys::keypair_from_seed(&[42u8; 32]);
    let to = addr_bytes_of_pk(&pk); // any 33-byte version-0x01 address

    let tx = TxBuilder::send_v03(&sk, &pk, &to, 1_000, 7, Some(&pk))
        .expect("a well-formed first-spend send");

    println!("kind            : {} (send = {})", tx.kind, TX_KIND_SEND);
    println!("amount / nonce  : {} / {}", tx.amount, tx.nonce);
    println!("from (hex66)    : {}", hex(&tx.from));
    println!("first_pk witness: {} bytes (carried: {})", pk.len(), tx.first_pk.is_some());

    // the canonical wire face — what `submit` puts on the RPC line
    let wire = encode_tx_v03(&tx).expect("encode");
    println!("wire face       : {} hex chars", wire.len());
    println!("tx_id           : {}", hex(&tx_id_v03(&tx).unwrap()));

    // round-trip: decode the wire back and pin the id stability
    let back = decode_tx_v03(&wire).expect("decode");
    assert_eq!(
        tx_id_v03(&tx).unwrap(),
        tx_id_v03(&back).unwrap(),
        "the wire face round-trips to the same tx id"
    );
    println!("round-trip      : tx_id stable ✓");
    println!("next step       : NodeClient::submit(&tx) on a live node (see README)");
}
