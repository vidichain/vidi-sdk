// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! acta-verify — sign a machine receipt (acta.v2) and verify it offline:
//! the "agent work ⇄ attested consideration" face of the project, in
//! twenty lines.
//!
//! Run: cargo run --example acta_verify

use vidi_acta::{envelope_v2, from_envelope_any, verify_any, ReceiptAny, ReceiptV2};
use vidi_sdk::keys;

fn main() {
    let (sk, pk) = keys::keypair_from_seed(&[5u8; 32]);
    let actor = keys::addr_of_pk(&pk); // the signer identity = the address

    // 1. sign: an ML-DSA-87 receipt binding (domain, action, actor, object)
    let receipt = vidi_acta::sign_v2(
        &sk,
        ReceiptV2 {
            domain: "model.forward".into(),
            action: "run".into(),
            actor,
            object: "dataset:sha256:abcd".into(),
            status: "succeeded".into(),
            detail: "-".into(),
            refs: Vec::new(),
            parent: None,
            deleg: None,
            repro: None,
            anchor: None,
            ts: 1_700_000_000,
            from: String::new(),
            sig: String::new(),
        },
    )
    .expect("sign");
    let env = envelope_v2(&receipt);
    println!("receipt id      : {}", vidi_acta::receipt_id_v2(&receipt));

    // 2. verify offline: dispatch by version, verify under its own rules
    let any: ReceiptAny = from_envelope_any(&env).expect("decode");
    assert!(verify_any(&any), "an honest receipt verifies");
    println!("offline verify  : ✓ (ML-DSA-87 over the canonical preimage)");

    // 3. tamper fatality: one shape-valid edit kills the signature
    let mut forged = env.clone();
    forged["object"] = serde_json::json!("dataset:sha256:deadbeef");
    let back = from_envelope_any(&forged).expect("the edited envelope still decodes");
    assert!(!verify_any(&back), "a tampered receipt must fail verify");
    println!("tampered verify : ✗ (any field edit is fatal - the sig covers every field)");

    println!("next step       : vidi-acta README for refs/deleg/repro faces");
}
