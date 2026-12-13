# vidi-sdk — Rust client SDK for VIDI

Use VIDI from your own code. `vidi-sdk` is a small Rust client library for
a node's newline-JSON RPC plus signed transaction builders — wire types
come from `tnet-core` itself, so what the SDK sends is byte-identical to
what the reference tools send. Keys are ML-DSA-87 (FIPS 204), the same
4896-byte keys used by the wallet, miner, and node.

## Usage

```rust
use vidi_sdk::{addr_bytes_of_pk, hex, keys, NodeClient, TxBuilder};

let client = NodeClient::connect("127.0.0.1:9211")?;
let tip = client.tip()?;                        // height / tip hash
let acct = client.acct(&hex(&addr_bytes_of_pk(&pk)))?; // balance, locked, nonce, registered

let tx = TxBuilder::send_v03(&sk, &pk, &to_addr33, 1_000_000_000, acct.next_nonce(), None)?;
let tx_id = client.submit(&tx)?;                // {"ok":true,"tx_id"} / {"err"}
let tpl = client.template()?;                   // block template for miner-class clients
```

## Quickstart — five minutes, offline to a purchase

The four runnable examples live in their own crate,
`crates/vidi-sdk-examples/` (deliberately outside the library workspace —
see its Cargo.toml), so the client library itself builds against the node
sibling alone. Run them in order from that directory:

```sh
# 0. a scratch node to talk to (ordering mode, CPU-only test gate):
#    cargo build -p tnet-node --bin vidid-genesis   (in vidi-node/)
#    TN_TEST_SKIP_GPU=1 vidid-genesis --mode ordering --data <dir> --rpc 127.0.0.1:9211 --gossip 127.0.0.1:9212

# 1. no node at all — build, sign and round-trip a v0.3 transfer offline:
cd crates/vidi-sdk-examples
cargo run --release --example offline_send

# 2. first spend against a live node (also `vidi-wallet keygen` for a real
#    key file; fund the address from a faucet or by mining):
#    the low-level walk is exactly `NodeClient::acct` -> `TxBuilder::send_v03`
#    -> `NodeClient::submit`, as shown in Usage above

# 3. the HTTP 402 purchase loop against a real x402-demo server process:
#    cargo build -p vidi-x402 --bin x402-demo        (in vidi-x402/)
X402_DEMO_EXE=../../../vidi-x402/target/debug/x402-demo cargo run --release --example x402_buy

# 4. sign a machine receipt (acta.v2) and verify it offline:
cargo run --release --example acta_verify

# 5. pay a whole roster as ONE signed batch (fail-closed pre-flight included):
cargo run --release --example payroll_batch
```

Examples that need external binaries read their paths from environment
variables (`X402_DEMO_EXE`) and print the build line loudly when the
variable is missing — nothing fails silently.

## Surface

| item | what it does |
|---|---|
| `NodeClient` | v0.3 RPC verbs: `tip` / `acct` / `pool` / `submit` / `template` / `template_with` / `status` over newline-JSON TCP |
| `TxBuilder` | `lock_v03` / `unlock_v03` / `send_v03` / `batch_v03` plus the governance `gov_propose_v03` / `gov_vote_v03` / `gov_challenge_v03` — every kind also has an explicit-fee `*_with_fee` twin for the fee-era admission floor; fee pricing helpers `suggest_fee` / `suggest_fee_with_margin` / `fee_from_status` — builds and ML-DSA-87-signs canonical v0.3 transactions |
| `keys` | re-exported key helpers (`keypair_from_seed`, `addr_of_pk`, …) |
| `Error` | typed transport / shape / rejection errors; messages name the field that actually went missing |

## Notes

- **v0.3 only.** The client speaks the vidid-genesis (v0.3) wire format —
  hex66 addresses, `encode_tx_v03` tx hex, and the `tip` / `acct` / `pool`
  / `submit` / `template` verbs — and has no v0.2 fallback. The v0.2
  fleet is paused pending the v0.3 genesis launch; when a node answers
  without the expected fields the SDK fails loudly, naming what is
  missing, instead of guessing or downgrading silently.
- Nonce convention (v0.3): a tx is valid only when its nonce equals the
  on-chain used nonce exactly, so `acct.next_nonce()` is the reported
  nonce itself (mempool in-flight txs are the caller's sequencing job).
- `submit` takes `encode_tx_v03` products (the `TxBuilder::*_v03`
  outputs); a `duplicate` answer counts as success — the tx is already
  pooled, never retried.
- Governance transactions (kinds 4–6) are wire-valid from the builders
  but **fail-closed to zero on the chain** until the governance activation
  height is set — the node refuses them verbatim until then. The propose
  deposit (1 tVIDI, escrowed from balance), the one-open-proposal-per-
  parameter rule, and the challenge evidence judgment are the node's
  decisions; the builders refuse locally only what is knowable locally
  (unknown or out-of-range governance parameters, malformed evidence
  shapes).
- The examples live in `crates/vidi-sdk-examples/`, deliberately outside
  the library workspace: they drive the protocol crates (`vidi-acta`,
  `vidi-x402`, `vidi-agent`, `vidi-payroll` — clone those beside the
  repository to run them; they are not published yet), while the library
  itself builds against `vidi-node` alone.
- `cargo test` runs the full default suite. The governance live-fire drill
  spawns its own replica node on ephemeral ports and needs `VIDID_GENESIS_EXE`
  pointed at a vidid-genesis build (`TN_TEST_SKIP_GPU=1` keeps the GPU out;
  the ci builds that binary from the `vidi-node` sibling first).
  `live_fire_v03` is ignored by default: bring a node up first, then
  `cargo test --test live_fire_v03 -- --ignored`.
- Cross-workspace note: the library depends on `tnet-core` from the sibling
  `vidi-node` workspace via a relative path (valid within this monorepo, or
  standalone with the sibling checkout beside this repository).

## License

Apache-2.0 — see [`LICENSE`](LICENSE).

**If you use this code**, Apache-2.0 lets you use, modify and redistribute it
— including in closed-source and commercial products — without publishing your
own changes. In return, keep the attribution visible: ship the
[`LICENSE`](LICENSE) alongside the code, keep the copyright/SPDX notices in the
source files, and mark files you changed. You do
not have to credit VIDI in your product UI or marketing; the obligation
attaches to the distributed code. You may not use the VIDI name or logo as if
your product were official.
