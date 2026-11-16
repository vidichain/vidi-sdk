# vidi-sdk — Rust client SDK for VIDI

Use VIDI from your own code. `vidi-sdk` is a small Rust client library for
a node's newline-JSON RPC plus signed transaction builders — wire types
come from `tnet-core` itself, so what the SDK sends is byte-identical to
what the reference tools send. Keys are ML-DSA-65 (FIPS 204), the same
4032-byte keys used by the wallet, miner, and node.

## Usage

```rust
use vidi_sdk::{keys, NodeClient, TxBuilder, Error};

let client = NodeClient::connect("192.168.1.8:9111")?;
let tip = client.tip()?;                       // height / prev / next bits
let acct = client.acct(&my_addr)?;             // balance, locked, nonce, pending

let mut tx = TxBuilder::send(&sk, &from_pk_hex, &to_addr, 1_000_000_000, acct.next_nonce())?;
let tx_id = client.submit(&mut tx)?;
```

## Surface

| item | what it does |
|---|---|
| `NodeClient` | `tip` / `acct` / `pool` / `submit` over newline-JSON TCP |
| `TxBuilder` | `lock` / `unlock` / `send` — builds and ML-DSA-65-signs canonical transactions |
| `keys` | re-exported key helpers (`keypair_from_seed`, `addr_of_pk`, …) |
| `Error` | typed transport / rejection errors; unsigned transactions are refused client-side before any IO |

## Notes

- `send` and `acct` need a **node ≥ v0.2**; the SDK surfaces the missing
  RPC as a typed error rather than guessing.
- Nonce convention (v0.2): `acct.next_nonce() = on-chain used + pending`.
- Cross-workspace note: depends on `tnet-core` from the sibling `vidi-node`
  workspace via a relative path (valid within this monorepo).

Testnet tokens have no value.

## License

Apache-2.0 — see [`LICENSE`](LICENSE).