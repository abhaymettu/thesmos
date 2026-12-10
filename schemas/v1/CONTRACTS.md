# Frozen `v1` Cross-Repo Wire Contracts

`thesmos` (Rust kernel) and `split-driver` (orchestration plane) communicate strictly through 6 versioned `v1` wire schemas plus the O62 `thesmos.policy_describe.v1` introspection projection:

1. `policy_bundle.v1` — Signed/hashed policy rule bundle + hook declarations + martingale null-rate parameters.
2. `capability_grant.v1` — Monotonically narrowing signed capability grant (`outward`/`money`/`zone_c` capped at `<= L2_FINAL_GATE`).
3. `decision_receipt.v1` — Tamper-evident policy evaluation receipt bound to bundle digest, action digest, and `items_checked`.
4. `budget_ledger.v1` — Hash-chained WAL budget reservation/settlement & demotion-only trust ledger entries.
5. `attestation_event.v1` — Hash-chained RFC 9162 BLAKE3 Merkle ledger events with 2-of-2 Ed25519 witness cosigning on commit boundaries.
6. `trajectory_atif.v1` — `ATIF-v1.7` quiescent-boundary CoW trajectory log with monotonic sensitivity join and `<= 2048 B` bounded logbook index marker.

All decoders fail closed on any unknown `schema_version` or digest mismatch.
