// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! SDK TxBuilder ↔ node assembler
//! wire parity.
//!
//! The SDK's wire types ARE tnet-core's originals (path dependency), so
//! type-level drift is impossible by construction. This file pins the BYTE
//! face across the two producers' full paths: every builder kind's signed
//! tx survives the node's decode→encode round trip byte-identically (and
//! decodes back value-equal), rides the node's `assemble_block` into a
//! block whose face re-encodes byte-identically, and identical assemble
//! params reproduce the identical face. This is the regression net behind
//! the receipt's `tx_raw` binding: the SDK's wire bytes stay the node's
//! bytes, checked on every build. All keys are deterministic test seeds —
//! no key files, no randomness.

use tnet_core::keys::keypair_from_seed;
use tnet_core::v03::{
    assemble_block, block_hash_v03, decode_block_v03, decode_tx_v03, encode_block_v03,
    encode_tx_v03, genesis_anchor, AssembleParams, BodyV03, BlockV03, TxV03, VouchV03,
};
use vidi_sdk::{addr_bytes_of_pk, BatchOp, TxBuilder};

/// Deterministic keypair from a fixed test seed (bench-cpu's
/// keypair_from_seed face — no key files, no RNG).
fn kp(tag: u8) -> (Vec<u8>, Vec<u8>) {
    let mut seed = [0u8; 32];
    for (i, b) in seed.iter_mut().enumerate() {
        *b = tag.wrapping_add(i as u8);
    }
    keypair_from_seed(&seed)
}

/// Assemble a block from fixed fields + a body and return it with its face
/// bytes (the node's own miner-template path, exercised as-is).
fn assemble_face(height: u64, prev: [u8; 32], miner: [u8; 33], txs: Vec<TxV03>) -> (BlockV03, Vec<u8>) {
    let params = AssembleParams {
        height,
        prev,
        ts: 1_700_000_000 + height,
        bits: tnet_core::START_BITS as u8,
        miner,
        state_root: None, // heights in this fixture are not checkpoint multiples
        base_fee: 0,      // fee surfaces are fail-closed to zero at genesis
        fee_burned: 0,
    };
    let body = BodyV03 {
        txs,
        seals: vec![],
        vouches: vec![],
        service_vouches: vec![],
    };
    let b = assemble_block(&params, &body).expect("assemble");
    let face = encode_block_v03(&b).expect("encode");
    (b, face)
}

/// All seven v0.3 tx kinds, each built and ML-DSA-87-signed by the SDK
/// builder (deterministic seeds; the propose pair (2, 5000) is inside the
/// vouch_slash_bps range the node's own gov_param_set accepts).
fn all_kinds() -> Vec<(&'static str, TxV03)> {
    let (sk, pk) = kp(1);
    let (_, pk2) = kp(2);
    let to = addr_bytes_of_pk(&pk2);
    let addr = addr_bytes_of_pk(&pk);
    let anchor = genesis_anchor().unwrap();

    // two real assembled headers for the challenge evidence segments
    let (b1, _) = assemble_face(1, anchor, addr, vec![]);
    let h1 = b1.header.clone();
    let (b2, _) = assemble_face(2, block_hash_v03(&b1).unwrap(), addr, vec![]);
    let h2 = b2.header.clone();
    let vouch = |bh: [u8; 32]| VouchV03 {
        signer: addr,
        block_hash: bh,
        work_nonce: [0u8; 32],
        work_logits: [0u8; 32],
        // the builder validates the segment shape locally: an ML-DSA-87
        // signature is SIG_LEN bytes — the fixture carries dummy bytes of
        // the exact canonical length (wire shape, not cryptographic truth)
        sig: vec![7u8; 4627],
    };

    vec![
        (
            "send",
            TxBuilder::send_v03(&sk, &pk, &to, 1_000, 1, Some(&pk)).expect("send"),
        ),
        (
            "lock",
            TxBuilder::lock_v03(&sk, &pk, 5_000, 2, None).expect("lock"),
        ),
        (
            "unlock",
            TxBuilder::unlock_v03(&sk, &pk, 1_000, 3, None).expect("unlock"),
        ),
        (
            "batch",
            TxBuilder::batch_v03(
                &sk,
                &pk,
                &[
                    BatchOp::Send { to, amount: 250 },
                    BatchOp::Lock { amount: 750 },
                    BatchOp::Unlock { amount: 125 },
                ],
                4,
                None,
            )
            .expect("batch"),
        ),
        (
            "gov-propose",
            TxBuilder::gov_propose_v03(&sk, &pk, 2, 5000, 5, None).expect("gov propose"),
        ),
        (
            "gov-vote",
            TxBuilder::gov_vote_v03(&sk, &pk, &[9u8; 32], true, 6, None).expect("gov vote"),
        ),
        (
            "gov-challenge",
            TxBuilder::gov_challenge_v03(&sk, &pk, &h1, &vouch(block_hash_v03(&b1).unwrap()), &h2, &vouch(block_hash_v03(&b2).unwrap()), 7, None)
                .expect("gov challenge"),
        ),
    ]
}

/// Parity face 1: every builder kind's signed tx survives the node codec
/// decode→encode round trip byte-identically and decodes back value-equal.
#[test]
fn every_builder_kind_roundtrips_the_node_codec_byte_for_byte() {
    let kinds = all_kinds();
    assert_eq!(kinds.len(), 7, "the matrix covers all seven tx kinds");
    for (label, tx) in &kinds {
        let bytes = encode_tx_v03(tx).expect("encode");
        let back = decode_tx_v03(&bytes).expect("node decode");
        assert_eq!(
            encode_tx_v03(&back).expect("re-encode"),
            bytes,
            "{label}: decode→encode must be byte-identical"
        );
        assert_eq!(back, *tx, "{label}: value-equal after the node codec roundtrip");
    }
}

/// Parity face 2: SDK-built txs ride the node assembler byte-faithfully —
/// the mixed-kind block face roundtrips, identical params assemble
/// byte-identical faces (determinism), the first tx's exact bytes appear
/// inside the face, and a different body never reproduces the face.
#[test]
fn sdk_txs_assemble_into_a_byte_stable_block() {
    let kinds = all_kinds();
    let txs: Vec<TxV03> = kinds.into_iter().map(|(_, t)| t).collect();
    let (_, pk) = kp(1);
    let addr = addr_bytes_of_pk(&pk);
    let prev = genesis_anchor().unwrap();

    let (_, f1) = assemble_face(1, prev, addr, txs.clone());
    let back = decode_block_v03(&f1).expect("node decode");
    assert_eq!(
        encode_block_v03(&back).expect("re-encode"),
        f1,
        "the assembled face must survive the node codec roundtrip"
    );

    let (_, f2) = assemble_face(1, prev, addr, txs.clone());
    assert_eq!(f2, f1, "same params must assemble byte-identical faces");

    let tx0 = encode_tx_v03(&txs[0]).expect("encode tx0");
    assert!(
        f1.windows(tx0.len()).any(|w| w == tx0),
        "the first SDK tx's exact bytes must appear inside the block face"
    );

    let (_, f3) = assemble_face(1, prev, addr, txs[..txs.len() - 1].to_vec());
    assert_ne!(f3, f1, "a different body must not reproduce the face");

    // the header is the only hash preimage — sanity: the face decodes to a
    // block whose header height matches the requested one
    assert_eq!(back.header.height, 1, "fixture height rides the header");
}
