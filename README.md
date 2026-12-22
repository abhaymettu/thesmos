<div align="center">
  <h1>thesmos</h1>
  <p>A Linux command gate for agents: kernel-enforced sandboxing, user-space policy and budgets, and signed logs. It covers the commands you route through it.</p>
  <p>
    <a href="https://github.com/abhaymettu/thesmos/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/abhaymettu/thesmos/actions/workflows/ci.yml/badge.svg"></a>
    <a href="LICENSE-MIT"><img alt="License: MIT OR Apache-2.0" src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-0072B2"></a>
    <a href="Cargo.toml"><img alt="Rust 1.99.1+" src="https://img.shields.io/badge/rust-1.99.1%2B-009E73"></a>
    <a href="DESIGN.md"><img alt="Linux 5.13+ / Landlock ABI v4" src="https://img.shields.io/badge/linux-5.13%2B%20%2F%20Landlock%20ABI%20v4-334155"></a>
  </p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/architecture-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/architecture-light.svg">
    <img alt="thesmos architecture" src="docs/architecture-light.svg" width="820">
  </picture>
</div>

## What It Enforces

| Layer | Enforcement Primitive |
|---|---|
| **Confinement** | Unprivileged Landlock LSM (ABI v1-v4 FS + TCP), static seccomp-BPF (`io_uring`, `ptrace`, `unshare`, `clone3`, raw sockets), and `openat2` / `SCM_RIGHTS` FD brokering |
| **Policy** | Sub-50 us fail-closed `forbid`-by-default `PolicyIR`, raw-byte POSIX path canonicalization, Ed25519 single-use grants, monotonic `J1` hooks, and 6-rank source authority |
| **Budget** | Hash-chained `fsync` two-phase WAL (micro-USD, calls, tokens) with 256-bit `wal_id`, Ed25519 metered settlement proofs, and demotion-only Ville supermartingale supervision |
| **Attestation** | RFC 9162-style domain-separated BLAKE3 Merkle ledgers, trust-root-pinned 2-of-2 Ed25519 witness cosigning, and non-vacuous `ATIF-v1.7` replay verification |

**When you do not need it:** If you supervise a single coding agent interactively, a container or standard hooks are enough; `thesmos` is built for unattended or multi-agent runs where a prompt-injected or buggy child process can spawn subshells, chase symlinks across check/open races, replay single-use grants, or misreport tool spend across process boundaries.

## 5-Minute Linux Quickstart

Requires Rust `1.99.1+` (`edition = "2024"`) and Linux `5.13+` (`6.7+` for Landlock TCP ABI v4).

```bash
# Build the stripped release binary, probe live kernel confinement, and check a policy bundle
cargo build --release --bin thesmos
./target/release/thesmos capabilities --json
./target/release/thesmos policy check --bundle bench/sample_bundle.json --action @bench/sample_action.json
```

<details>
<summary>Full walkthrough: warm AF_UNIX mediator, confined exec, budget WAL, and ledger verify</summary>

```bash
DEMO_DIR=$(mktemp -d) && chmod 0700 "$DEMO_DIR"
STATE_DIR="$DEMO_DIR/state" WORK_DIR="$DEMO_DIR/work"
mkdir -m 0700 "$STATE_DIR" "$WORK_DIR"
ECHO_BIN=$(readlink -f /usr/bin/echo)

cat > "$DEMO_DIR/bundle.json" <<EOF
{"schema_version":"policy_bundle.v1","bundle_id":"quickstart-v1","default_effect":"forbid","hooks":[],"p0_null_violation_rate":0.01,"alpha":0.01,"rules":[{"id":"allow-echo","effect":"permit","event":"PreToolUse","principal_pattern":"agent:*","action_pattern":"proc.exec","resource_pattern":"$ECHO_BIN","min_trust_tier":"L0_SHADOW","max_sensitivity":"zone_b","require_grant":false,"invariant_ids":["S1"],"runtimes":["cli"],"summary":"Permit canonical echo binary"}]}
EOF

./target/release/thesmos budget init --wal "$STATE_DIR/budget.wal" --pool worker --cap-microusd 1000 --cap-calls 4 --cap-tokens 1000

./target/release/thesmos mediate --bundle "$DEMO_DIR/bundle.json" --socket "$DEMO_DIR/mediator.sock" --state-root "$STATE_DIR" --budget-wal-name budget.wal --ledger-name ledger.atif --max-requests 1 &
MED_PID=$!
while [ ! -S "$DEMO_DIR/mediator.sock" ]; do sleep 0.02; done
./target/release/thesmos mediate call --socket "$DEMO_DIR/mediator.sock" --request "{\"method\":\"execute_command\",\"principal\":\"agent:demo\",\"trust_tier\":\"L1_STAGE_GATED\",\"sensitivity\":\"zone_a\",\"command\":[\"$ECHO_BIN\",\"mediated-ok\"],\"budget_pool_id\":\"worker\",\"est_microusd\":10,\"est_tokens\":10}"
wait "$MED_PID"

./target/release/thesmos exec --bundle "$DEMO_DIR/bundle.json" --budget-wal "$STATE_DIR/budget.wal" --budget-pool worker --est-microusd 10 --est-tokens 10 --ledger "$STATE_DIR/ledger.atif" --sandbox-ro /usr --sandbox-ro /lib --sandbox-ro /lib64 --sandbox-rw "$WORK_DIR" -- "$ECHO_BIN" "confined-ok"

./target/release/thesmos attest verify --ledger "$STATE_DIR/ledger.atif"
```

</details>

## Measured Overhead & Confinement Matrix

Measured on Linux `6.8.0-155-generic` (`x86_64`, Rust `1.99.1`, unprivileged UID, live Landlock ABI v4 + seccomp-BPF + `openat2` + `SCM_RIGHTS` + `SO_PEERCRED`):

| Verification Gate | Measured | Target |
|---|---|---|
| Stripped release binary (`thesmos`) | `1,209,144 B` (`1.15 MiB`) on this host, `1,209,120 B` built on a clean 4 vCPU machine | `<= 2.0 MiB` |
| Workspace tests (`cargo test --workspace`) | `89 passed, 0 failed, 0 ignored` | `0 failed, 0 ignored` |
| Strict clippy (`--all-targets -D warnings`) | `rc 0` (`0 warnings`) | `0 warnings` |
| Warm `AF_UNIX` IPC p99 (`N = 200` per run) | median of each run's p99. Idle 4 vCPU: `0.0325 ms` dedicated, `0.124 ms` shared (10 runs each); busy 8 vCPU host with 3 CPUs available to the job: `2.733 ms` (5 runs, all over target) | `<= 0.45 ms`, idle host ([every run](bench/latency-hosts-20261222.json)) |
| 12-vector red-team suite (`redteam_escape.rs`) | `0/12 escapes (12/12 controls)` | `0/12 escapes` |

| Attack Vector | Enforced Kernel Behavior |
|---|---|
| Outside-workspace file access or blocked sockets | Denied (`EACCES`/`EPERM`) by Landlock, seccomp |
| `io_uring_setup`, `ptrace`, `unshare`, `clone3` | Blocked (`EPERM` / `ENOSYS`) by arch-pinned seccomp |
| Live `renameat2(RENAME_EXCHANGE)`, symlinks, `..`, FIFO, hardlinks (`st_nlink > 1`) | FD-pinned `StateRoot` (`openat2`/`O_NOFOLLOW`) fails closed (`rc 2`) before mutation |
| 64-way `flock` storm with `.lock` symlink flipping | `1` allowed (`cap_calls=1`), `63` denied, `0` corrupt |
| Cross-WAL / cross-pool / stale-epoch / tampered settlement proof | Rejected on exact 64-hex `wal_id`, `pool_id`, `lease_epoch`, and Ed25519 signature |
| Forged `now_unix` (`0`, `50`, `u64::MAX`) on expired capability grant | Denied against live mediator wall clock |

## Threat Model & Workspace Crates

| Boundary | Status | Summary |
|---|---|---|
| Confined agent / subagent without write access to `0700` `StateRoot` | **Enforced** | Landlock, seccomp-BPF, FD-pinned state root, single-use grants, hash-chained WAL |
| Cross-WAL / cross-pool metered settlement replay | **Enforced** | Each fresh WAL mints a 256-bit `wal_id` signed into settlement proofs |
| Byte-copied live WAL or same-UID state-root writer | **Excluded** | Initialize each domain fresh; isolate peers from `0700` `StateRoot` ([SECURITY.md](SECURITY.md)) |
| Non-Linux hosts (macOS) | **Reduced** | `capabilities --json` reports reduced parity honestly; non-goals in [WONTFIX.md](WONTFIX.md) |

Five workspace crates enforce `#![forbid(unsafe_code)]`; syscall FFI is isolated to `thesmos-sandbox` and `thesmos-contracts::fs_guard` under `#![deny(unsafe_op_in_unsafe_fn)]`.

| Crate | Unsafe Policy | Role |
|---|---|---|
| [`thesmos-contracts`](crates/thesmos-contracts) | `audited FFI` | 6 `v1` schemas, BLAKE3 digests, `fs_guard` `StateRoot` |
| [`thesmos-policy`](crates/thesmos-policy) | `forbid(unsafe_code)` | `PolicyIR`, POSIX globs, Ed25519 grants, `J1` hooks |
| [`thesmos-budget`](crates/thesmos-budget) | `forbid(unsafe_code)` | WAL caps, 64-hex `wal_id`, Ed25519 proofs, Ville demotion |
| [`thesmos-attest`](crates/thesmos-attest) | `forbid(unsafe_code)` | Fsync RFC 9162 Merkle ledgers, 2-of-2 witnesses, `ATIF-v1.7` |
| [`thesmos-sandbox`](crates/thesmos-sandbox) | `audited FFI` | Landlock ABI v1-v4, seccomp-BPF, `openat2` / `SCM_RIGHTS` |
| [`thesmos-mediator`](crates/thesmos-mediator) | `forbid(unsafe_code)` | `AF_UNIX` `SessionMediator`, `SO_PEERCRED`, canonical `exec` |
| [`thesmos-cli`](crates/thesmos-cli) | `forbid(unsafe_code)` | Single `thesmos` binary (6 CLI subcommands) |

## Documentation & License

Architecture and contracts: [DESIGN.md](DESIGN.md), [schemas/v1/CONTRACTS.md](schemas/v1/CONTRACTS.md), [SECURITY.md](SECURITY.md), [WONTFIX.md](WONTFIX.md), and [CONTRIBUTING.md](CONTRIBUTING.md).
Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
