// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! Live fire: the three SDK-built governance tx kinds against a REAL
//! vidid-genesis replica (fresh chain, solo mode, GPU skipped), submitted
//! over the real RPC face. Governance is inactive (`GOV_ACTIVATION_HEIGHT`
//! is `None`), so the node's mempool door must refuse EACH kind VERBATIM —
//! "gov txs are fail-closed to zero until governance activates" — ahead of
//! every other judgment (the door sits right after decode, before the fee
//! gate and the pool), from a fresh UNREGISTERED key with no funds. A
//! plain SDK send from the same key is accepted into the pool in contrast:
//! the door is gov-specific, not a dead node.
//!
//! Runs in the DEFAULT test suite (the `#[ignore]` gate is
//! gone) — the drill spawns its own replica on EPHEMERAL ports (`:0`:
//! bind precedes the listening line, so learning the
//! port IS the readiness gate; no fixed-port collisions in a parallel
//! gate). It needs `VIDID_GENESIS_EXE` in the environment and dies loudly
//! without it — the same env contract every live drill uses
//! (the test runner exports it). `TN_TEST_SKIP_GPU=1` keeps the GPU
//! out entirely; node stdout/stderr are captured and printed on failure.
//! The replica is this drill's own process (spawned here, stopped here).

use std::process::{Command, Stdio};
use std::time::Duration;
use tnet_core::v03::{header_hash_v03, sign_vouch, HeaderV03, UnitV03, VouchV03};
use vidi_sdk::{addr_bytes_of_pk, hex, keys, tx_id_v03, Error, NodeClient, TxBuilder};

const GOV_REFUSAL: &str = "gov txs are fail-closed to zero until governance activates";

/// Kills the replica and drains its stdout/stderr into the test output even
/// when the drill body panics; removes the scratch chain dir.
struct Replica(std::process::Child, std::path::PathBuf, std::path::PathBuf);

impl Drop for Replica {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        for log in [&self.1, &self.2] {
            if let Ok(s) = std::fs::read_to_string(log) {
                if !s.trim().is_empty() {
                    println!("----- replica log ({}) -----", log.display());
                    println!("{}", s.trim_end());
                }
            }
        }
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

/// Deterministic equivocation-style evidence (mirrors the tnet-core and SDK
/// lib fixtures): two same-height headers with different prevs and one
/// signer's honest vouches over each — shape-valid, really signed.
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

fn wait_for_tip(addr: &str) -> vidi_sdk::Tip {
    for attempt in 0..50 {
        match NodeClient::with_timeout(NodeClient::new(addr), Duration::from_secs(5)).tip() {
            Ok(t) => return t,
            Err(e) => {
                if attempt == 49 {
                    panic!("replica RPC never came up: {e}");
                }
                std::thread::sleep(Duration::from_millis(200));
            }
        }
    }
    unreachable!()
}

#[test]
fn gov_kinds_rejected_verbatim_on_live_replica() {
    let exe = std::env::var("VIDID_GENESIS_EXE").expect(
        "set VIDID_GENESIS_EXE to a vidid-genesis build (this drill spawns its own replica)",
    );
    let data = std::env::temp_dir().join(format!(
        "vidi-sdk-gov-drill-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis()
    ));
    std::fs::create_dir_all(&data).expect("scratch chain dir");
    let stdout_path = data.join("node-stdout.log");
    let stderr_path = data.join("node-stderr.log");
    let stdout_file = std::fs::File::create(&stdout_path).expect("stdout log file");
    let stderr_file = std::fs::File::create(&stderr_path).expect("stderr log file");

    // ephemeral ports (`:0`): bind precedes the listening line, so learning
    // the rpc address from stdout IS the readiness gate
    let child = Command::new(&exe)
        .args([
            "--mode",
            "solo",
            "--data",
            data.to_str().unwrap(),
            "--rpc",
            "127.0.0.1:0",
            "--gossip",
            "127.0.0.1:0",
            "--miner-rpc",
            "127.0.0.1:0",
        ])
        .env("TN_TEST_SKIP_GPU", "1")
        .stdout(Stdio::from(stdout_file))
        .stderr(Stdio::from(stderr_file))
        .spawn()
        .expect("spawn vidid-genesis replica");
    let _replica = Replica(child, data.clone(), stdout_path.clone());

    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    let mut rpc_addr: Option<String> = None;
    while rpc_addr.is_none() {
        if let Ok(text) = std::fs::read_to_string(&stdout_path) {
            for line in text.lines() {
                if let Some(rest) = line.strip_prefix("node rpc listening on ") {
                    rpc_addr = Some(rest.trim().to_string());
                    break;
                }
            }
        }
        if rpc_addr.is_some() {
            break;
        }
        if std::time::Instant::now() > deadline {
            panic!(
                "replica never printed its listening line within 60s\nstdout:\n{}\nstderr:\n{}",
                std::fs::read_to_string(&stdout_path).unwrap_or_default(),
                std::fs::read_to_string(&stderr_path).unwrap_or_default()
            );
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    let rpc_addr = rpc_addr.expect("listening line found");

    let tip = wait_for_tip(&rpc_addr);
    println!("replica up at {rpc_addr}: height={} hash={}", tip.height, tip.hash);

    let client =
        NodeClient::with_timeout(NodeClient::new(rpc_addr.clone()), Duration::from_secs(10));

    // fresh UNREGISTERED, UNFUNDED key — the gov door must not care
    let seed: [u8; 32] = std::array::from_fn(|i| 0x7Au8 ^ (i as u8));
    let (sk, pk) = keys::keypair_from_seed(&seed);
    let self_addr = addr_bytes_of_pk(&pk);
    let acct = client.acct(&hex(&self_addr)).expect("acct");
    println!(
        "submitter: balance={} locked={} nonce={} registered={}",
        acct.balance, acct.locked, acct.nonce, acct.registered
    );
    assert!(
        !acct.registered,
        "fixture premise: fresh key, never registered"
    );
    assert_eq!(
        acct.balance, 0,
        "fixture premise: no funds — the gov door is first"
    );

    // the three SDK-built, really-signed governance kinds
    let (ha, va, hb, vb) = challenge_evidence();
    let gov_txs = [
        (
            "gov_propose (kind 4)",
            TxBuilder::gov_propose_v03(&sk, &pk, 0, 1500, 0, Some(&pk)).expect("build propose"),
        ),
        (
            "gov_vote (kind 5)",
            TxBuilder::gov_vote_v03(&sk, &pk, &[0xABu8; 32], true, 1, Some(&pk))
                .expect("build vote"),
        ),
        (
            "gov_challenge (kind 6)",
            TxBuilder::gov_challenge_v03(&sk, &pk, &ha, &va, &hb, &vb, 2, Some(&pk))
                .expect("build challenge"),
        ),
    ];

    let mut gov_ids = Vec::new();
    for (name, tx) in &gov_txs {
        let id = hex(&tx_id_v03(tx).unwrap());
        gov_ids.push(id.clone());
        println!("submit {name}: tx_id={id}");
        match client.submit(tx) {
            Err(Error::BadTx(m)) => {
                assert_eq!(m, GOV_REFUSAL, "{name}: verbatim activation-gate refusal");
                println!("  -> refused verbatim: \"{m}\"");
            }
            other => panic!("{name}: expected the verbatim activation-gate refusal, got {other:?}"),
        }
    }

    // contrast: a plain send from the SAME key pools fine — the door is
    // gov-specific (proves the refusals are the gov gate, not a dead node).
    // priced through the SDK's own `fee_from_status` — the exact
    // producer path of launch day: real fresh-chain status face (tip
    // base_fee still 0, base_fee_next already 1000) → SDK pricing (the
    // max-of-both-faces rule, worst-case-walked 2 heights) → the
    // node's admission floor accepts. End to end, no hand-written pricing.
    let status = client.status().expect("status face");
    let mut send = TxBuilder::send_v03(&sk, &pk, &self_addr, 0, 0, Some(&pk)).expect("build send");
    let fee = TxBuilder::fee_from_status(&status, &mut send, 2).expect("price send");
    assert!(
        fee > 0,
        "a fresh-chain status must price, never zero-short-circuit"
    );
    assert_eq!(send.fee, fee, "tx is left with the priced fee");
    println!("contrast send priced via fee_from_status: fee={fee}");
    let send_id = client.submit(&send).expect("contrast send must pool");
    println!("contrast send (zero-amount self-send): pooled tx_id={send_id}");
    assert!(
        !gov_ids.iter().any(|g| g == &send_id),
        "the pooled id must be the send's"
    );

    // pool readback: the send is there, none of the gov faces ever pooled
    let pool = client.pool().expect("pool");
    assert!(
        pool.ids.iter().any(|i| i == &send_id),
        "pool carries the contrast send"
    );
    for g in &gov_ids {
        assert!(
            !pool.ids.iter().any(|i| i == g),
            "a refused gov face must never pool"
        );
    }
    println!(
        "pool: size={} (1 contrast send; all three gov faces absent) — drill PASS",
        pool.size
    );
}
