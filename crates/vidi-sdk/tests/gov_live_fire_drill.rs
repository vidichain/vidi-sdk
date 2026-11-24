// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! 34z-2 live fire: the three SDK-built governance tx kinds against a REAL
//! vidid-genesis replica (fresh chain, solo mode, GPU skipped), submitted
//! over the real RPC face. Governance is inactive (`GOV_ACTIVATION_HEIGHT`
//! is `None`), so the node's mempool door must refuse EACH kind VERBATIM —
//! "gov txs are fail-closed to zero until governance activates" — ahead of
//! every other judgment (the door sits right after decode, before the fee
//! gate and the pool), from a fresh UNREGISTERED key with no funds. A
//! plain SDK send from the same key is accepted into the pool in contrast:
//! the door is gov-specific, not a dead node.
//!
//! Ignored by default (spawns a node process). Run with the repo's standard
//! environment guard:
//!
//! ```text
//! $env:VIDID_GENESIS_EXE = "…\vidid-genesis.exe"
//! cargo test -p vidi-sdk --test gov_live_fire_drill -- --ignored --nocapture
//! ```
//!
//! The replica is this drill's own process (spawned here, stopped here);
//! `TN_TEST_SKIP_GPU=1` keeps the GPU out of it entirely. Node stderr is
//! captured and printed for the evidence log.

use std::process::{Command, Stdio};
use std::time::Duration;
use tnet_core::v03::{header_hash_v03, sign_vouch, HeaderV03, UnitV03, VouchV03};
use vidi_sdk::{addr_bytes_of_pk, hex, keys, tx_id_v03, Error, NodeClient, TxBuilder};

const RPC_PORT: u16 = 19890;
const GOSSIP_PORT: u16 = 19891;
const MINER_RPC_PORT: u16 = 19892;
const GOV_REFUSAL: &str = "gov txs are fail-closed to zero until governance activates";

/// Kills the replica and drains its stderr into the test output even when
/// the drill body panics; removes the scratch chain dir.
struct Replica(std::process::Child, std::path::PathBuf, std::path::PathBuf);

impl Drop for Replica {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        if let Ok(s) = std::fs::read_to_string(&self.2) {
            if !s.trim().is_empty() {
                println!("----- replica stderr -----");
                println!("{}", s.trim_end());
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
        sig: Vec::new(),
    };
    sign_vouch(&sk, &pk, &mut va).expect("sign a");
    let mut vb = VouchV03 {
        signer,
        block_hash: header_hash_v03(&hb).expect("hash b"),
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
#[ignore]
fn gov_kinds_rejected_verbatim_on_live_replica() {
    let exe = std::env::var("VIDID_GENESIS_EXE").expect(
        "set VIDID_GENESIS_EXE to a vidid-genesis.exe build (this drill spawns its own replica)",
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
    let stderr_path = data.join("node-stderr.log");
    let stderr_file = std::fs::File::create(&stderr_path).expect("stderr log file");

    let child = Command::new(&exe)
        .args([
            "--mode",
            "solo",
            "--data",
            data.to_str().unwrap(),
            "--rpc",
            &format!("127.0.0.1:{RPC_PORT}"),
            "--gossip",
            &format!("127.0.0.1:{GOSSIP_PORT}"),
            "--miner-rpc",
            &format!("127.0.0.1:{MINER_RPC_PORT}"),
        ])
        .env("TN_TEST_SKIP_GPU", "1")
        .stdout(Stdio::null())
        .stderr(Stdio::from(stderr_file))
        .spawn()
        .expect("spawn vidid-genesis replica");
    let _replica = Replica(child, data.clone(), stderr_path);

    let tip = wait_for_tip(&format!("127.0.0.1:{RPC_PORT}"));
    println!("replica up: height={} hash={}", tip.height, tip.hash);

    let client = NodeClient::with_timeout(
        NodeClient::new(format!("127.0.0.1:{RPC_PORT}")),
        Duration::from_secs(10),
    );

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
    // Pricing note (fresh-chain edge, reported not fixed): on a brand-new
    // chain the status face's CURRENT base_fee is still 0 (inactive face)
    // while the schedule already demands base_fee_next for the next height,
    // so fee_from_status short-circuits to 0 and the node's admission floor
    // refuses it. The drill prices at the next height's base through
    // tnet-core's min_fee_at — the ONE implementation the floor itself uses.
    let status = client.status().expect("status face");
    let next_base = status
        .pointer("/status/base_fee_next")
        .and_then(serde_json::Value::as_u64)
        .expect("status face carries base_fee_next");
    let mut send = TxBuilder::send_v03(&sk, &pk, &self_addr, 0, 0, Some(&pk)).expect("build send");
    let fee =
        tnet_core::v03::min_fee_at(next_base, &send).unwrap_or_else(|e| panic!("min_fee_at: {e}"));
    send.fee = fee;
    println!("contrast send priced: fee={fee} at next base {next_base}");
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
