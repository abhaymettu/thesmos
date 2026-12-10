# thesmos

Lean Rust OS-confinement, reference-monitor, budget-supervision, and cryptographic attestation kernel (Slice 1C `v0.1.0`). Full architectural specification and verified invariants live in [DESIGN.md](DESIGN.md) and [schemas/v1/CONTRACTS.md](schemas/v1/CONTRACTS.md).

## Workspace Crates
- `crates/thesmos-contracts` (`#![forbid(unsafe_code)]`): 6 frozen `v1` cross-repo wire schemas (`policy_bundle.v1`, `capability_grant.v1`, `decision_receipt.v1`, `budget_ledger.v1`, `attestation_event.v1`, `trajectory_atif.v1`), `thesmos.policy_describe.v1`, and HarnessTax telemetry schemas with canonical sorted-key JSON and domain-separated BLAKE3 digests.
- `crates/thesmos-policy` (`#![forbid(unsafe_code)]`): Deterministic `< 50 us` flat `PolicyIR` compiler & evaluator over raw-byte POSIX paths, linear-time glob matching, fail-closed deny-by-default (`default_effect = forbid`), deny-overrides-allow, Ed25519 single-use capability grant verification & durable usage tracking, order-independent monotonic `J1` hook effect fold, 6-rank source-authority lattice, and `policy describe --json`.
- `crates/thesmos-budget` (`#![forbid(unsafe_code)]`): Hierarchical `BudgetPoolManager` with fsync-backed hash-chained WAL reservations across micro-USD, calls, and tokens, `lease_epoch` fencing (`settle`/`release`), tamper-evident crash recovery of pool config and martingale state, demotion-only Ville betting supermartingale, human-signed Ed25519 promotion, and HarnessTax per-call cost decomposition.
- `crates/thesmos-attest` (`#![forbid(unsafe_code)]`): Zero-I/O leaf TCB for RFC 9162 domain-separated BLAKE3 Merkle ledgers, trust-root-pinned 2-of-2 Ed25519 witness cosigning, and non-vacuous `ATIF-v1.7` deterministic replay verification.
- `crates/thesmos-sandbox` (minimal audited FFI boundary, `#![deny(unsafe_op_in_unsafe_fn)]`): Live Linux kernel probing, Landlock LSM (ABI v1–v4 filesystem + TCP rulesets), static seccomp-BPF filtering (`io_uring`, `ptrace`, `unshare`, `clone(CLONE_NEWUSER)`, unauthorized sockets), `openat2` (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV`), `SCM_RIGHTS` + `SO_PEERCRED` capability-FD brokering, mechanical `SubagentEnvelope` constraint inheritance, and ephemeral-timeout vs. persistent-daemon process lifecycles.
- `crates/thesmos-mediator` (`#![forbid(unsafe_code)]`): `H1` `AF_UNIX SOCK_STREAM` 4-byte LE-framed `SessionMediator` with `SO_PEERCRED` peer auth, `H2` canonical-path confined `exec` with budget/hook/attestation integration, and honest live OS-capability detection.
- `crates/thesmos-cli` (`#![forbid(unsafe_code)]`): Single lean `thesmos` binary (`policy check|describe|authority`, `budget init|reserve|settle|release|observe|promote`, `exec`, `mediate`, `attest verify`, `capabilities --json`).

## Quickstart
```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release --bin thesmos
./target/release/thesmos capabilities --json
```
