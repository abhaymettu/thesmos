# thesmos

A lean Rust OS-confinement, reference-monitor, budget-supervision, and cryptographic attestation kernel for autonomous agents on Linux (`v0.1.0`, Slice 1C).

**What it enforces, and when you do not need it.** `thesmos` combines unprivileged Linux kernel confinement (Landlock ABI v1-v4, static seccomp-BPF blocking `io_uring`, `ptrace`, `unshare`, `clone3`, and unauthorized sockets, plus `openat2` / `SCM_RIGHTS` capability-FD brokering), deterministic sub-50 us deny-by-default policy evaluation, crash-safe hash-chained WAL budget caps with Ed25519 metered settlement, and RFC 9162 BLAKE3 Merkle attestation with 2-of-2 witness cosigning. If you supervise a single-user coding agent interactively, `thesmos` is overkill; standard harness hooks plus a container or microVM cover routine mistakes. `thesmos` earns its complexity in unattended or multi-agent runs where a prompt-injected or buggy child process can spawn subshells, chase symlinks across check/open races, double-spend single-use grants, or misreport tool spend across process boundaries.

Full architecture and wire specifications live in [DESIGN.md](DESIGN.md) and [schemas/v1/CONTRACTS.md](schemas/v1/CONTRACTS.md).

## 5-Minute Linux Quickstart

Requires Rust `1.99.1+` (`edition = "2024"`) and Linux `5.13+` (`6.7+` for Landlock TCP ABI v4).

```bash
# 1. Build the stripped release binary and probe live kernel enforcement
cargo build --release --bin thesmos
./target/release/thesmos capabilities --json

# 2. Evaluate a deny-by-default policy bundle deterministically
./target/release/thesmos policy check \
  --bundle bench/sample_bundle.json \
  --action @bench/sample_action.json

# 3. Run a warm AF_UNIX mediator with a private 0700 state root, budget WAL, and attestation ledger
DEMO_DIR=$(mktemp -d)
chmod 0700 "$DEMO_DIR"
STATE_DIR="$DEMO_DIR/state"
WORK_DIR="$DEMO_DIR/work"
mkdir -m 0700 "$STATE_DIR" "$WORK_DIR"
ECHO_BIN=$(readlink -f /usr/bin/echo)

cat > "$DEMO_DIR/bundle.json" <<EOF
{
  "schema_version": "policy_bundle.v1",
  "bundle_id": "quickstart-v1",
  "default_effect": "forbid",
  "rules": [
    {
      "id": "allow-echo",
      "effect": "permit",
      "event": "PreToolUse",
      "principal_pattern": "agent:*",
      "action_pattern": "proc.exec",
      "resource_pattern": "$ECHO_BIN",
      "min_trust_tier": "L0_SHADOW",
      "max_sensitivity": "zone_b",
      "require_grant": false,
      "invariant_ids": ["S1"],
      "runtimes": ["cli"],
      "summary": "Permit canonical echo binary"
    }
  ],
  "hooks": [],
  "p0_null_violation_rate": 0.01,
  "alpha": 0.01
}
EOF

./target/release/thesmos budget init \
  --wal "$STATE_DIR/budget.wal" \
  --pool worker \
  --cap-microusd 1000 --cap-calls 4 --cap-tokens 1000

./target/release/thesmos mediate \
  --bundle "$DEMO_DIR/bundle.json" \
  --socket "$DEMO_DIR/mediator.sock" \
  --state-root "$STATE_DIR" \
  --budget-wal-name budget.wal \
  --ledger-name ledger.atif \
  --max-requests 1 &
MED_PID=$!
while [ ! -S "$DEMO_DIR/mediator.sock" ]; do sleep 0.02; done

./target/release/thesmos mediate call \
  --socket "$DEMO_DIR/mediator.sock" \
  --request "{\"method\":\"execute_command\",\"principal\":\"agent:demo\",\"trust_tier\":\"L1_STAGE_GATED\",\"sensitivity\":\"zone_a\",\"command\":[\"$ECHO_BIN\",\"mediated-ok\"],\"budget_pool_id\":\"worker\",\"est_microusd\":10,\"est_tokens\":10}"
wait "$MED_PID"

# 4. Run a single-shot Landlock + seccomp-BPF confined command against the same pool and ledger
./target/release/thesmos exec \
  --bundle "$DEMO_DIR/bundle.json" \
  --budget-wal "$STATE_DIR/budget.wal" \
  --budget-pool worker \
  --est-microusd 10 --est-tokens 10 \
  --ledger "$STATE_DIR/ledger.atif" \
  --sandbox-ro /usr --sandbox-ro /lib --sandbox-ro /lib64 \
  --sandbox-rw "$WORK_DIR" \
  -- "$ECHO_BIN" "confined-ok"

# 5. Verify the BLAKE3 hash-chained attestation ledger
./target/release/thesmos attest verify --ledger "$STATE_DIR/ledger.atif"
```

## Measured Overhead & Confinement Matrix

Measured on Linux `6.8.0-155-generic` (`x86_64`, Rust `1.99.1`, unprivileged UID, live Landlock ABI v4 + seccomp-BPF + `openat2` + `SCM_RIGHTS` + `SO_PEERCRED`):

| Metric / Verification Gate | Measured Result | Target / Gate |
|---|---|---|
| Stripped release binary (`target/release/thesmos`) | `1,209,144 B` (`1.15 MiB`) | `<= 2.0 MiB` |
| Workspace tests (`cargo test --workspace`) | `89 passed / 0 failed / 0 skipped` | `0` failed, `0` skipped |
| Strict lint (`cargo clippy --workspace --all-targets -- -D warnings`) | `rc 0` | `0` warnings |
| Warm `AF_UNIX` `SessionMediator` IPC (`N = 200`, `20` warmup) | `p50 0.077 ms`, `p95 0.265 ms`, `p99 0.390 ms` | `p99 <= 0.45 ms` |
| 12-vector red-team escape suite (`redteam_escape.rs`) | `0/12` escapes (`12/12` unblocked positive controls) | `0/12` escapes |
| Hostile filesystem, WAL, grant, & sandbox matrix (`round4_hostile.py`) | `all_blocking_pass: true`, `wal_identity_strict_pass: true` | `0` blocking failures |

Summary of verified escape and tamper vectors in the hostile matrix:

| Attack Class | Enforced Behavior | Result |
|---|---|---|
| Outside-workspace file read / write | Blocked `EACCES` by Landlock LSM | Blocked |
| `io_uring_setup`, `ptrace`, `unshare`, `clone3(CLONE_NEWUSER)` | Blocked `EPERM` / `ENOSYS` by static seccomp-BPF | Blocked |
| TCP with networking disabled; UDP under TCP-only profile | Blocked `EPERM` by seccomp-BPF / Landlock ABI v4 | Blocked |
| Live `renameat2(RENAME_EXCHANGE)` of state dir or ancestor | Pinned `StateRoot` stays on original inode; no ledger/grant fork | Blocked |
| Symlinked state ancestor/WAL, `..` traversal, FIFO/dir WAL, non-`0700` root | Fail-closed `rc 2` before mutation or hang | Blocked |
| Pre-existing hardlinked WAL / grant store / attestation ledger (`st_nlink > 1`) | Fail-closed `rc 2`; victim bytes unchanged | Blocked |
| 64-way budget `flock` storm with `.lock` symlink flipping | Exactly `1` reserve allowed (`cap_calls=1`), `63` denied, `0` corruption | Blocked |
| Cross-WAL / cross-pool / stale-epoch / tampered / 32-hex `wal_id` meter proof | Fail-closed on exact 64-hex `wal_id`, `pool_id`, `lease_epoch`, Ed25519 sig | Blocked |
| Zero/negative/overflow reserves & unverified downward settlement | Fail-closed `rc 2`; cap accounting preserved | Blocked |
| Forged `now_unix` (`0`, `50`, `u64::MAX`) on expired capability grant | Denied against mediator wall clock | Blocked |

## Threat Model & Non-Goals

| Boundary | Status | Notes |
|---|---|---|
| Confined agent / subagent without write access to mediator `0700` `StateRoot` | **Enforced** | Landlock + seccomp-BPF + FD-pinned `StateRoot` (`openat2` / `O_NOFOLLOW`), hardlink rejection, single-use grant tracking, and hash-chained WAL. |
| Cross-WAL and cross-pool metered settlement replay | **Enforced** | Every freshly initialized WAL mints a 256-bit CSPRNG `wal_id` (exact 64 hex chars) recorded on `seq == 1` and signed into `MeteredSettlementProof`. |
| Independent budget domains created by byte-copying a live WAL | **Operator error (out of scope)** | Bitwise copying a live WAL clones its `wal_id`; always initialize each domain's state root fresh so each WAL mints an independent 256-bit `wal_id`. |
| Same-UID attacker with direct write access inside the live state root | **Out of scope** | Outside the POSIX local-file integrity boundary. Keep confined peers unable to write to the pinned `0700` state root (via Landlock confinement or separate UIDs). |
| Non-Linux hosts (e.g., macOS) | **Reduced parity** | `thesmos capabilities --json` reports reduced parity honestly rather than claiming kernel enforcement. |
| LLM-in-the-loop mediation, Postgres/vector DBs, in-process Python sandboxes, Raft | **Non-goals** | Permanently excluded; see [WONTFIX.md](WONTFIX.md). |

See [SECURITY.md](SECURITY.md) for the full threat model and vulnerability reporting instructions.

## Workspace Crates

Five workspace crates enforce `#![forbid(unsafe_code)]`; low-level Unix/Linux syscalls are isolated to two narrow `#![deny(unsafe_op_in_unsafe_fn)]` modules:

- `crates/thesmos-contracts` (`#![deny(unsafe_op_in_unsafe_fn)]` in `fs_guard.rs`): 6 frozen `v1` wire schemas (`policy_bundle.v1`, `capability_grant.v1`, `decision_receipt.v1`, `budget_ledger.v1`, `attestation_event.v1`, `trajectory_atif.v1`), canonical sorted-key JSON, domain-separated BLAKE3 digests, and FD-pinned `StateRoot` I/O.
- `crates/thesmos-policy` (`#![forbid(unsafe_code)]`): Flat `PolicyIR` evaluator over raw-byte POSIX paths, linear-time glob matching, fail-closed deny-by-default (`forbid`), Ed25519 single-use capability grants, monotonic `J1` hook folding, and 6-rank source authority.
- `crates/thesmos-budget` (`#![forbid(unsafe_code)]`): Hierarchical `BudgetPoolManager` with fsync-backed hash-chained WAL reservations (micro-USD, calls, tokens), exact 64-hex `wal_id` identity binding, Ed25519 metered settlement proofs, demotion-only Ville supermartingale, human-signed promotion, and HarnessTax telemetry.
- `crates/thesmos-attest` (`#![forbid(unsafe_code)]`): Zero-I/O leaf TCB for RFC 9162 domain-separated BLAKE3 Merkle ledgers, trust-root-pinned 2-of-2 Ed25519 witness cosigning, and non-vacuous `ATIF-v1.7` deterministic replay verification.
- `crates/thesmos-sandbox` (`#![deny(unsafe_op_in_unsafe_fn)]`): Live Linux kernel probes, Landlock LSM (ABI v1-v4 filesystem + TCP), static seccomp-BPF, `openat2` + `SCM_RIGHTS` + `SO_PEERCRED` FD brokering, `SubagentEnvelope` constraint inheritance, and ephemeral/daemon lifecycles.
- `crates/thesmos-mediator` (`#![forbid(unsafe_code)]`): `AF_UNIX SOCK_STREAM` 4-byte LE-framed `SessionMediator` with `SO_PEERCRED` auth, canonical-path confined `exec`, and live OS-capability detection.
- `crates/thesmos-cli` (`#![forbid(unsafe_code)]`): Single `thesmos` binary (`policy`, `budget`, `exec`, `mediate`, `attest`, `capabilities`).

## License

Dual-licensed under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option. See [CONTRIBUTING.md](CONTRIBUTING.md) for local test and clippy gates.
