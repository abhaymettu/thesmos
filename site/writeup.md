# Thesmos

When an unattended agent runs shell commands on your machine, what stops a prompt-injected or buggy child process from reading outside its workspace, racing a symlink across a check, or blowing past a spend cap? Containers add daemon and startup overhead, and prompt rules or in-process hooks sit inside the same process you are trying to contain.

`thesmos` is a stripped Rust binary (`1,209,144` bytes, `1.15 MiB` on Linux `x86_64`) that moves confinement, policy checks, budget caps, and tamper-evident logging into unprivileged Linux kernel primitives and a narrow `AF_UNIX` mediator.

Across a 12-vector red-team suite on Linux 6.8, all 12 attacks escaped the unblocked baseline and `0/12` escaped `thesmos`. Warm `AF_UNIX` mediation took a 5-run median of `0.053 ms` at p50 and `0.146 ms` at p99 (`N = 200` per run). Full enforcement is Linux-only (`5.13+`, `6.7+` for Landlock TCP), and a same-UID process that already holds write access to the mediator's `0700` state directory sits outside the threat model.

## What the kernel enforces

Each tool call crosses an `AF_UNIX` socket authenticated with `SO_PEERCRED` into a session mediator (or runs through a single-shot CLI with no resident daemon) and passes through four stages:

- **Confinement (`thesmos-sandbox`).** Unprivileged Landlock LSM rules (ABI v1 to v4 for filesystem paths and TCP ports), architecture-pinned static seccomp-BPF blocking `io_uring`, `ptrace`, `unshare`, `clone3`, and raw sockets, plus `openat2` and `SCM_RIGHTS` file-descriptor brokering.
- **Policy (`thesmos-policy`).** Deny-by-default rules (`PolicyIR`) with raw-byte POSIX path canonicalization, linear-time glob matching, Ed25519 single-use capability grants, order-independent monotonic hooks, and six-rank source authority.
- **Budget (`thesmos-budget`).** A hash-chained `fsync` two-phase write-ahead log (WAL) enforcing hard caps on micro-USD, call count, and tokens, with a 256-bit `wal_id` bound into Ed25519 settlement proofs and a demotion-only Ville supermartingale monitor.
- **Attestation (`thesmos-attest`).** An RFC 9162 domain-separated BLAKE3 Merkle ledger with pinned 2-of-2 Ed25519 witness cosigning at commit boundaries and non-vacuous `ATIF-v1.7` replay checks.

Five of the seven workspace crates forbid `unsafe` code (`#![forbid(unsafe_code)]`). Syscall FFI lives only in `thesmos-sandbox` and `thesmos-contracts::fs_guard`, both under `#![deny(unsafe_op_in_unsafe_fn)]`.

## What I measured on Linux 6.8

I built and ran every check on Linux `6.8.0-155-generic` (`x86_64`, 8 cores, Rust `1.99.1`, unprivileged UID). Running `./target/release/thesmos capabilities --json` probes Landlock ABI v4, seccomp-BPF, `openat2`, `SCM_RIGHTS`, and `SO_PEERCRED` live at runtime and reports `full_parity: true` only when all five succeed.

| Check | Measured | Target |
|---|---|---|
| Stripped release binary (`thesmos`) | `1,209,144` bytes (`1.15 MiB`) | `<= 2.0 MiB` |
| Workspace tests (`cargo test --workspace`) | `89/89` passed, `0` failed, `0` ignored | `0` failed |
| Strict clippy (`--all-targets -D warnings`) | `0` warnings | `0` warnings |
| Red-team suite (`redteam_escape.rs`) | `0/12` escapes (`12/12` controls escaped) | `0/12` escapes |
| Warm `AF_UNIX` IPC (5-run median, `N = 200`) | p50 `0.053 ms`, p99 `0.146 ms` (`0.097` to `0.195 ms`) | p99 `<= 0.45 ms` |
| Cold-start `policy check` (5-run median, `N = 200`) | p50 `1.913 ms`, p99 `3.676 ms` (`2.562` to `6.239 ms`), `2.75 MiB` RSS | p99 `<= 5.0 ms` |
| Cold-start `/usr/bin/true` baseline (same 5 runs) | p50 `1.038 ms`, p99 `2.303 ms` (`1.268` to `4.007 ms`), `1.625 MiB` RSS | null baseline |

The release binary is dynamically linked against `libc` and `libgcc_s`. Single policy evaluation inside `policy check` took `6` microseconds on the sample bundle; nearly all cold-start time is process spawn and ELF startup.

Cold-start latency has a real catch under load. Those five runs ran while the 8-core host sat near a load average of `8.08`, and two of the five direct `policy check` runs missed the `5.0 ms` p99 ceiling (`5.553 ms` and `6.239 ms`).

Wrapping the same command in `/bin/sh -c` pushed p99 to a median of `5.823 ms` with a spike to `87.015 ms` (quietest run `3.679 ms`). That tail jitter is why multi-step sessions talk to the warm `AF_UNIX` mediator instead of spawning a fresh binary per tool call.

## Twelve attacks, each paired with an unblocked control

A security suite that reports zero escapes can be vacuously true if the exploit itself never worked. Every vector in [redteam_escape.rs](crates/thesmos-mediator/tests/redteam_escape.rs) runs an unblocked baseline first and asserts that the attack succeeds before verifying that `thesmos` blocks it.

- **Paths and filesystem escapes (V01 to V05).** Relative `$PATH` hijacking, Landlock outside-workspace reads and writes (`EACCES`), `openat2` symlink escapes, and path traversal, NUL, or control bytes.
- **Syscall and network escapes (V06 to V08).** `io_uring_setup`, `ptrace`, and `unshare` blocked by seccomp-BPF (`EPERM`), plus outbound network sockets blocked by both seccomp (`EPERM`) and Landlock ABI v4 (`EACCES`).
- **Budget, grant, and log attacks (V09 to V10).** Budget overshoot, zero-estimate bypass, WAL downgrade or tampering, unsigned or replayed single-use grants, commit boundaries without pinned 2-of-2 witnesses, and empty `ATIF-v1.7` trajectories.
- **Subagent and lifecycle escapes (V11 to V12).** Delegated subagents trying to widen parent rules, and hung grandchild process trees reaped on a monotonic deadline (`308 ms` elapsed in the live run).

Separate regression tests in [devin_regressions.rs](crates/thesmos-cli/tests/devin_regressions.rs) hammer the filesystem boundary directly: 40-way concurrent single-use grant races, 120-way budget reserve storms against `cap_calls = 1`, live `renameat2` parent-directory swaps, `.lock` symlink flips, and hardlinked state files rejected on `st_nlink > 1`.

## Quickstart on Linux

Building the stripped binary, probing kernel support, and checking the sample policy bundle takes three commands on Linux `5.13+` (`6.7+` for Landlock TCP) with Rust `1.99.1+`:

```bash
cargo build --release --bin thesmos
./target/release/thesmos capabilities --json
./target/release/thesmos policy check --bundle bench/sample_bundle.json --action @bench/sample_action.json
```

The [README](README.md) carries the full walkthrough that initializes a budget WAL, runs one mediated command over `AF_UNIX`, executes a Landlock and seccomp confined child process, and verifies the resulting Merkle ledger.

## Limits and non-goals

- **Linux-only full enforcement.** Landlock ABI v4 requires Linux `6.7+` (`5.13+` for filesystem rules only). On macOS, `capabilities --json` reports reduced parity instead of pretending the kernel is enforcing the policy.
- **No eBPF LSM or dynamic syscall mediation.** The live probe explicitly reports `ebpf_lsm_active: false` and `dynamic_syscall_mediation: false`. Syscall filtering is a static seccomp-BPF filter, not a runtime user-notify broker.
- **Same-UID state-root writers are out of scope.** The boundary assumes confined peers have no write access to the mediator's `0700` state directory. Any same-UID process that can write there directly can modify state files.
- **Never copy a live WAL across domains.** Each initialized WAL mints a 256-bit `wal_id` bound into Ed25519 settlement proofs. Byte-copying a live WAL clones its `wal_id` and lets a proof from one copy settle the other.
- **Explicit non-goals ([WONTFIX.md](WONTFIX.md)).** Policy checks, budget accounting, and attestation stay deterministic and local on one host. LLM-in-the-loop mediation, remote vector databases, in-process Python sandboxes, multi-node consensus daemons, and silent upward trust self-promotion are permanently out of scope; statistical monitors can only demote, and promotion takes a human-signed Ed25519 grant.
- **When you do not need it.** If you supervise one coding agent interactively, a container or plain hooks are simpler. `thesmos` is for unattended or multi-agent runs where a child process can spawn subshells, race symlinks, replay grants, or overrun budgets.

Code, contracts, benchmarks, and threat model live in the repository: [README.md](README.md), [DESIGN.md](DESIGN.md), [SECURITY.md](SECURITY.md), and [WONTFIX.md](WONTFIX.md).
