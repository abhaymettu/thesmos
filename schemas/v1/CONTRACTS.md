# Frozen `v1` Cross-Repo Wire Contracts

`thesmos` (Rust kernel) and `split-driver` (orchestration plane) communicate strictly through 6 versioned `v1` wire schemas plus the O62 `thesmos.policy_describe.v1` introspection projection:

1. `policy_bundle.v1` — Signed/hashed policy rule bundle (`default_effect = forbid` mandatory), optional `trusted_grant_issuers`, hook declarations, and martingale null-rate parameters.
2. `capability_grant.v1` — Monotonically narrowing Ed25519-signed capability grant (`outward`/`money`/`zone_c` capped at `<= L2_FINAL_GATE`, `max_uses` tracked durably, `expires_at_unix` checked against live clock if `now_unix == 0`).
3. `decision_receipt.v1` — Tamper-evident policy evaluation receipt bound to bundle digest, action digest (including attached grant bytes), and `items_checked`.
4. `budget_ledger.v1` — Hash-chained WAL budget reservation/settlement/release, immutable `InitPool` security configuration (`init_config`), persisted `VilleMartingale` state snapshots (`martingale_state`) recorded across `observe_outcome`, `demote_trust`, and `human_promote_trust` operations, and a mandatory 256-bit CSPRNG `wal_id` (64 hex chars) recorded on `seq == 1` to bind Ed25519 metered settlement proofs (`wal_id`, `pool_id`, `lease_id`, `lease_epoch`) against cross-WAL and cross-pool replay.
5. `attestation_event.v1` — Hash-chained RFC 9162 BLAKE3 Merkle ledger events with trust-root-pinned 2-of-2 Ed25519 witness cosigning on `CommitBoundary` / `AtifSeal` events.
6. `trajectory_atif.v1` — Non-vacuous (`steps.len() >= 1`, `outcome_grounded_durable == true`) `ATIF-v1.7` quiescent-boundary CoW trajectory log with monotonic sensitivity join and `<= 2048 B` bounded logbook index marker.

All decoders fail closed on any unknown `schema_version`, missing trust root, vacuous claim, or digest mismatch.
