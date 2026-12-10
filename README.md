# thesmos

Lean, zero-unsafe (`#![forbid(unsafe_code)]`) Rust reference-monitor, budget-supervision, and cryptographic attestation kernel (Slice 1B `v0.1.0`).

## Workspace Crates
- `crates/thesmos-contracts`: 6 frozen `v1` cross-repo wire schemas (`policy_bundle.v1`, `capability_grant.v1`, `decision_receipt.v1`, `budget_ledger.v1`, `attestation_event.v1`, `trajectory_atif.v1`) plus O62 `thesmos.policy_describe.v1` with canonical sorted-key JSON and domain-separated BLAKE3 digests.
- `crates/thesmos-policy`: Deterministic `< 50 us` flat `PolicyIR` compiler & evaluator over raw-byte POSIX path canonicalization, fail-closed deny-by-default, deny-overrides-allow, monotonic `J1` hook effect fold, 6-rank source-authority lattice, and `policy describe --json`.
- `crates/thesmos-budget`: Two-tier hierarchical `BudgetPool` with fsync-backed hash-chained WAL reservations, `lease_epoch` fencing, crash recovery, and demotion-only Ville predictable betting supermartingale (prevents sleeper-adversary self-promotion).
- `crates/thesmos-attest`: RFC 9162 domain-separated BLAKE3 Merkle ledger, commit-scoped 2-of-2 Ed25519 witness cosigning, and `ATIF-v1.7` deterministic 4-channel replay verifier.
- `crates/thesmos-mediator`: Launcher-inverted `H1` `AF_UNIX SOCK_STREAM` 4-byte LE-framed JSON-RPC mediator, `H2` zero-daemon single-shot executor, and honest OS-capability profile detector.
- `crates/thesmos-cli`: Single static-style `thesmos` binary (`policy check`, `policy describe`, `exec`, `attest verify`, `capabilities`).

## Quickstart
```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release --bin thesmos
./target/release/thesmos capabilities --json
```
