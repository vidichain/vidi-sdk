// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! x402-buy — walk the HTTP 402 payment loop against a real `x402-demo`
//! server process.
//!
//! Run (build the demo once, then export its path):
//!   cd vidi-x402 && cargo build -p vidi-x402 --bin x402-demo
//!   X402_DEMO_EXE=<...>/x402-demo cargo run --example x402_buy
//!
//! The loop this example walks is the whole client-side protocol:
//!   GET /infer  -> 402 + payment intent
//!   guardrails  -> price admission (the vidi-agent Guard policy engine)
//!   sign        -> `TxBuilder::send_v03` (ML-DSA-87, first-spend witness)
//!   retry       -> X-Payment: x402.vidi.v2.<base64(u32le|intent|tx)>
//!   answer      -> the server verifies, submits to ITS node and waits for
//!                  the receipt before serving — with no node running, the
//!                  demo answers `settlement failed` and the example prints
//!                  that refusal honestly: the client half is complete, the
//!                  settlement half needs the live infrastructure (see the
//!                  vidi-agent e2e for the full node-backed walk).

use std::io::BufRead;
use vidi_sdk::{keys, TxBuilder};
use vidi_x402::{encode_proof, parse_addr33, PAYMENT_HEADER};

fn main() {
    let demo = std::env::var("X402_DEMO_EXE").unwrap_or_else(|_| {
        panic!(
            "X402_DEMO_EXE is not set - build the demo first:\n  \
             cd vidi-x402 && cargo build -p vidi-x402 --bin x402-demo\n  \
             then export X402_DEMO_EXE=<target dir>/debug/x402-demo(.exe)"
        )
    });

    let tmp = std::env::temp_dir().join(format!("x402-buy-example-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).expect("temp dir");
    // the key file must NOT pre-exist: the demo generates its own on first run
    let key = tmp.join("demo.key");

    let mut child = std::process::Command::new(&demo)
        .env("X402_LISTEN", "127.0.0.1:0")
        .env("X402_KEY", key.to_str().expect("key path"))
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("spawn x402-demo");
    let demo_out = child.stdout.take().expect("demo stdout");

    // readiness = the demo's own listening line (bind precedes the print)
    let addr = std::io::BufReader::new(demo_out)
        .lines()
        .map_while(Result::ok)
        .find_map(|l| l.strip_prefix("x402-demo listening on ").map(str::to_string))
        .expect("the demo must print its listening line");
    println!("demo up at {addr}");

    // 1. the probe: a bare GET answers 402 with the payment intent
    let (status, doc) = vidi_agent::http_get(&addr, "/infer?q=hello", None).expect("probe");
    assert_eq!(status, 402, "the bare GET must answer 402");
    let want = doc.get("intent").cloned().expect("402 carries the intent");
    println!("402 intent      : {want}");

    // 2. guardrails: admit the intent against a permissive Guard (the
    // vidi-agent crate is the policy engine; its refusals are observable)
    let guard = vidi_agent::Guard {
        max_price_atoms: 1_000_000_000,
        session_budget_atoms: 1_000_000_000,
        allow_endpoints: vec![addr.clone()],
        allow_payees: vec![],
    };
    let amount = guard.admit(&want, 0).expect("the honest intent must admit");
    println!("admitted amount : {amount} atoms");

    // 3. sign the payment (offline faces only; a REAL buy prices the fee off
    // the node's {"status"} face first - here the fee era is priced at 0 and
    // the walk stops at the settlement door)
    let (sk, pk) = keys::keypair_from_seed(&[7u8; 32]);
    let to = want["to"].as_str().expect("intent names the payee").to_string();
    let to33 = parse_addr33(&to).expect("payee address");
    let tx = TxBuilder::send_v03(
        &sk,
        &pk,
        &to33,
        amount,
        0,         // nonce - a real buy reads acct.next_nonce() first
        Some(&pk), // first-spend witness (address not yet registered)
    )
    .expect("build the payment");
    let hdr = encode_proof(&want, &tx).expect("encode the proof header");
    println!("payment tx      : amount={} (nonce 0, witness carried)", tx.amount);

    // 4. retry with the X-Payment header - the server verifies the proof,
    // then submits to its node. With no node the answer is the honest
    // settlement refusal; the client half of the protocol is complete.
    let (status2, doc2) =
        vidi_agent::http_get(&addr, "/infer?q=hello", Some((PAYMENT_HEADER, &hdr)))
            .expect("the retry must answer");
    let err = doc2.get("error").and_then(|e| e.as_str()).unwrap_or("");
    println!("retry status    : {status2} ({err})");
    assert_ne!(status2, 200, "without a node the settlement must not succeed");
    child.kill().expect("stop the demo");
    let _ = child.wait();
    println!("next step       : run the vidi-agent e2e for the full node-backed walk");
}
