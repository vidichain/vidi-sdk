# Security policy

## Reporting a vulnerability

Report suspected vulnerabilities to **dev@vidichain.com** (or open a GitHub
security advisory on this repository). Include the affected crate, a
minimal reproduction, and the commit you tested against. Please do not
open a public issue for an unpatched vulnerability.

## Scope

- The signing path: `TxBuilder` builds and ML-DSA-87-signs canonical v0.3
  transactions — a builder that signs the wrong preimage, drops a field
  from the signature preimage, or re-uses a nonce is a defect that can
  move real value. The wire-parity golden pins every builder kind's bytes
  against the node's own assembler on every build.
- The client's typed-error face: a parser that panics, unwraps or expects
  on a hostile node answer is out of policy — the hostile-response pins
  replay truncated, non-JSON, invalid-UTF-8 and oversized answers and
  require a typed refusal, never a crash.
- The fee-pricing helpers: `fee_from_status` / `suggest_fee` price
  admission at the NEXT height's base; pricing at the wrong height
  strands the sender's transaction above or below the floor.
- Out of scope: the node (`vidi-node`), the miner (`vidi-mine`), denial of
  service of public endpoints, and the example walk-throughs (they run
  against throwaway deterministic keys).

## What this crate will never do

The SDK talks only to the node endpoint its caller configures. It never
phones home; a build that does is a vulnerability by definition. Key
material never leaves the process except as signed transactions the
caller directs.
