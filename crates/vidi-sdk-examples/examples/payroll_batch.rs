// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! payroll-batch — pay a whole roster as ONE signed batch transaction,
//! entirely offline: the fail-closed pre-flight and the
//! plan table the `vidi-payroll --dry-run` face prints, then the real
//! signed batch and its wire face.
//!
//! Run: cargo run --example payroll_batch
//!
//! What it shows, end to end:
//! 1. a roster parsed fail-closed (`parse_roster` — one bad line rejects the
//!    whole roster, nothing is ever signed on a partial parse);
//! 2. the pre-flight: exact integer total and the funds guard
//!    (`check_funds` — shortfall is typed, never a wrapped sum);
//! 3. the dry-run plan: one transaction, one Send op per payee, one nonce
//!    (`plan_table` — the same face the CLI prints under `--dry-run`);
//! 4. the signed batch: `build_batch` prices the fee off the node's
//!    `{"status"}` face (here the offline legacy shape, fee 0 — a live run
//!    reads `NodeClient::status()` first), signs via `sign_checked` with the
//!    fee as preimage input (sign-last: the signature covers the FINAL fee);
//! 5. the wire round-trip: encode/decode back, tx id stable — byte-for-byte
//!    what `NodeClient::submit` sends.

use vidi_payroll::{build_batch, check_funds, parse_roster, plan_table, total, ATOMS};
use vidi_sdk::{addr_bytes_of_pk, decode_tx_v03, encode_tx_v03, hex, keys, tx_id_v03};

fn main() {
    // 1. a deterministic payer key (production keys come from
    //    `vidi-wallet keygen`, never from a fixed seed) and three payee
    //    addresses derived the same way — the roster text is exactly what a
    //    roster file contains.
    let (sk, pk) = keys::keypair_from_seed(&[11u8; 32]);
    let payees: Vec<String> = [91u8, 92, 93]
        .iter()
        .map(|seed| {
            let s: [u8; 32] = std::array::from_fn(|i| i as u8 ^ seed);
            let (_, p) = keys::keypair_from_seed(&s);
            keys::addr_of_pk(&p)
        })
        .collect();
    let roster_text = format!(
        "# week 47 payout\n{} 2.5 # alice\n{} 1.25 # bob\n{} 0.125 # carol\n",
        payees[0], payees[1], payees[2]
    );

    let roster = parse_roster(&roster_text).expect("a well-formed roster");
    println!("roster          : {} payees parsed fail-closed", roster.len());

    // 2. the pre-flight: exact atoms, exact total, funds guard
    let batch_total = total(&roster).expect("a representable total");
    let balance = 10 * ATOMS; // a live run reads NodeClient::acct(..).balance
    check_funds(balance, batch_total)
        .expect("the payer balance must cover the batch (typed shortfall, never a wrap)");
    println!("total / balance : {} / {} atoms (funds guard ok)", batch_total, balance);

    // 3. the dry-run plan — the exact `--dry-run` face of the CLI
    print!("{}", plan_table(&roster, 1));

    // 4. the signed batch: one tx, one Send op per payee, one nonce. The
    //    status face here is the offline fees-inactive shape (`base_fee: 0`
    //    = the legacy 0); a live run passes `NodeClient::status()` so the
    //    batch prices and pays the fee era it lands in.
    let nonce = 1;
    let tx = build_batch(&sk, &pk, &roster, nonce, Some(&pk), &serde_json::json!({"status": {"base_fee": 0}}))
        .expect("sign the batch (fail-closed validation ran before signing)");
    println!("batch tx        : {} ops, fee {}, nonce {}",
        tx.ops.len(), tx.fee, tx.nonce);
    println!("payer (hex66)   : {}", hex(&addr_bytes_of_pk(&pk)));

    // 5. the wire face — byte-identical to what `submit` puts on the line
    let wire = encode_tx_v03(&tx).expect("encode");
    println!("wire face       : {} hex chars", wire.len());
    println!("tx_id           : {}", hex(&tx_id_v03(&tx).unwrap()));
    let back = decode_tx_v03(&wire).expect("decode");
    assert_eq!(back, tx, "the batch wire face round-trips losslessly");
    println!("round-trip      : batch lossless, tx_id stable ✓");

    println!("next step       : vidi-payroll <key> <node> <roster> --dry-run, then --yes");
}
