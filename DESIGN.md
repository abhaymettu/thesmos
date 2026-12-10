# `thesmos` Kernel Architecture & Design Specification (Slice 1C)

## 1. Security & Crate Topology

`thesmos` is a lean Rust enforcement, budget-supervision, and cryptographic attestation kernel organized into seven workspace crates:

- **Six pure `#![forbid(unsafe_code)]` crates** (`thesmos-contracts`, `thesmos-policy`, `thesmos-budget`, `thesmos-attest`, `thesmos-mediator`, `thesmos-cli`).
- **One isolated, minimal audited OS-confinement crate** (`thesmos-sandbox`) with `#![deny(unsafe_op_in_unsafe_fn)]` and documented `// SAFETY:` invariants for Linux kernel syscalls (`landlock_create_ruleset`, `landlock_add_rule`, `landlock_restrict_self`, `prctl`, `seccomp`, `openat2`, `sendmsg`/`recvmsg` `SCM_RIGHTS`, `SO_PEERCRED`).

## 2. Core Invariants & Contracts

### 2.1 Policy Engine (`thesmos-policy`)
- **Fail-closed default:** `PolicyBundleV1::validate()` requires `default_effect == RuleEffect::Forbid`; unmatched actions, empty rule sets, invalid paths, and failed conditions always return `DecisionOutcome::Deny`.
- **Raw-byte POSIX paths & linear glob:** `CanonicalPosixPath::parse_raw` enforces `MAX_PATH_BYTES = 4096`, rejects relative paths, NUL/control bytes, `.`/`..` traversal segments, and symlink escape markers (`symlink://`, `file://`, `->`). `glob_match_bytes` runs in worst-case $O(N + M)$ linear time via prefix/suffix + greedy KMP segment scanning.
- **Cryptographic single-use grants (`S3` / `U1` / `U2`):** `verify_grant_for_request` verifies Ed25519 signatures over `CapabilityGrantV1::signing_bytes()` against pinned trusted issuer keys, resolves live wall-clock time whenever `ActionRequest::now_unix == 0` (preventing omitted-timestamp expiry bypass), checks `outward_allowed` / `money_allowed` on outward/net/money/budget actions, binds `self.grant` into `ActionRequest::digest_hex()`, and atomically decrements/persists `max_uses` in `GrantUsageStore` (`--grant-store`).
- **Order-independent `J1` hook folding (`C12` / `U5`):** `fold_effects` checks monotonicity against the input baseline (`Abort > Deny > Escalate > Allow`), joins multiple `ModifyDecision` effects commutatively via `join_monotonic`, updates `receipt.reason` on hook transitions, and runs end-to-end via `thesmos policy check --stage <...> --hook-effects <...>` and `thesmos exec`.
- **6-rank source authority (`C13`):** `SourceAuthorityRank` and `resolve_authority_update` arbitrate updates by authority rank strictly over recency (ties with differing content hashes emit `ConflictProposal`), wired into `thesmos policy authority` and `SessionMediator`.

### 2.2 Budget Supervision & Trust Control (`thesmos-budget`)
- **Zero-overshoot two-phase WAL (`S1` / `C15`–`C17`):** `BudgetPoolManager` enforces hard caps across **all three dimensions** (`cap_microusd`, `cap_calls`, `cap_tokens`) across full pool ancestry during both `reserve()` and `settle()`, enforces `lease_epoch` fencing on `settle()` and `release()`, and persists hash-chained `sync_all()` WAL entries.
- **Tamper-evident WAL crash recovery (`S2` / `C18` / `C19` / `U6`):** `InitPool` persists `BudgetPoolInitConfigV1` (`can_report_cost`, `outward_or_money_or_zone_c`, `p0`, `alpha`, `max_allowed_tier`); `ObserveOutcome` and `DemoteTrust` persist `MartingaleSnapshotV1` (`step`, `base_wealth`, `cp_active_sum`, `cp_residual`, `demotion_count`). Only a syntactically truncated final line (`InvalidJson`) is stripped as a torn tail; any hash mismatch or missing/tampered config fails closed with `WalCorrupted`.
- **Demotion-only Ville supermartingale & human-signed promotion (`C19` / `C20`):** `VilleMartingale` can only demote; `promote_with_human_grant` verifies Ed25519 signature, requires `grant.subject == pool_id`, enforces `max_uses` across crash recovery, and enforces the non-waivable `<= L2_FINAL_GATE` ceiling on outward/money/Zone-C pools.
- **End-to-end wiring (`C15`–`C20` / `C28`):** Exposed via `thesmos budget <init|reserve|settle|release|observe|promote>` and integrated directly into `thesmos exec --budget-wal <file> --budget-pool <id>`.
- **HarnessTax telemetry (`arXiv:2612.05657`):** `HarnessTaxAccumulator` decomposes per-call token cost into prefix instructions, used vs. unused tool schemas, accumulated re-billed outputs, new outputs, and subagent overhead (`HarnessTaxReportV1`).

### 2.3 Cryptographic Attestation & ATIF-v1.7 Replay (`thesmos-attest`)
- **Mandatory trust roots (`S5` / `C22` / `U9`):** `verify_2of2_witnesses` fails closed with `AttestError::TrustRootRequired` whenever any `CommitBoundary` or `AtifSeal` event is verified without `>= 2` pinned trusted witness public keys (`--trusted-witness` / `--trusted-witnesses` / `--trusted-keys`). When a trusted keyset is provided, witness signatures on non-commit events are also checked against it.
- **Non-vacuous `ATIF-v1.7` validation & replay (`S6` / `C23`):** `TrajectoryAtifV1::validate()`, `validate_atif_trajectory()`, and `verify_atif_replay()` reject empty `steps` and `outcome_grounded_durable == false`, enforce `<= 2048 B` `logbook_index_bytes` and monotonic sensitivity distillation, and compare prompt template, writer records, step metadata (`actor`, `sensitivity`, `redacted`), message edits, raw message, policy decision digest, and quiescent CoW roots. Wired directly into `thesmos attest verify --atif <file> [--candidate <file>]`.

### 2.4 Linux 6.8 Kernel Confinement & Mediation (`thesmos-sandbox`, `thesmos-mediator`, `thesmos-cli`)
- **Executable identity (`S4` / `C25`):** `thesmos exec` rejects bare/relative command names fail-closed (zero `$PATH` lookup), canonicalizes the executable path before `PolicyIr` evaluation (closing symlink-target confusion), scrubs the child environment, and executes only the verified canonical path.
- **Live Linux 6.8 kernel confinement:**
  1. **Landlock LSM (ABI v1–v4):** Filesystem path-beneath rules (masking directory-only rights for regular files) plus ABI v4 TCP bind/connect port rulesets (`EACCES` on denied paths/ports).
  2. **Static seccomp-BPF (`PR_SET_NO_NEW_PRIVS` + `SECCOMP_SET_MODE_FILTER`):** Architecture-pinned (`AUDIT_ARCH_X86_64` / `AARCH64`) cBPF blocking `io_uring_{setup,enter,register}`, `ptrace`, `mount`/`umount2`/`mount_setattr`, `unshare`, `clone(CLONE_NEWUSER)`, `bpf`, `kexec_load`, `process_vm_{readv,writev}`, `userfaultfd`, module/pivot/keyctl syscalls, and non-`AF_UNIX` `socket()` calls when `allow_network == false` (`EPERM`).
  3. **`openat2` + `SCM_RIGHTS` + `SO_PEERCRED`:** `CapabilityFdBroker` authenticates peers via `SO_PEERCRED`, checks monotonic grant narrowing, opens files via `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV)`, and passes FDs via `SCM_RIGHTS` with `MSG_CMSG_CLOEXEC`.
  4. **Mechanical subagent constraint inheritance & explicit process lifecycles:** `SubagentEnvelope::delegate` / `inherit_clamped` prevent delegated children from widening or dropping parent constraints; `ProcessLifecycle::Ephemeral` enforces `CLOCK_MONOTONIC` deadlines + `-pgid` `SIGTERM`/`SIGKILL` tree reaping + bounded stdout/stderr; `ProcessLifecycle::PersistentDaemon` preserves declared daemons until explicit `terminate()`.
- **Honest OS capability probing (`C26`):** `thesmos capabilities --json` runs live probes (`landlock_create_ruleset(VERSION)`, `prctl(PR_GET_SECCOMP)`, `openat2`, `socketpair`, `SO_PEERCRED`) and reports `linux-enforced` / `full_parity: true` only when all five live probes succeed (and honest `macos-static` / `reduced_parity: true` on macOS).
- **Wired H1 `AF_UNIX` mediator (`C24`):** `SessionMediator` authenticates `SO_PEERCRED` on every connection, supports `Ping`, `EvaluatePolicy` (with hook effects + grant store), `DescribePolicy`, `GetCapabilities`, `ResolveAuthority`, and `ExecuteCommand`, and is exposed via `thesmos mediate` / `thesmos mediate call`.

## 3. Performance & Build Targets

- Release profile: `opt-level = "z"`, `lto = "fat"`, `codegen-units = 1`, `strip = "symbols"`, `panic = "abort"`, stripped binary `<= 2.0 MiB` (`rust-version = "1.99.1"`).
- Cold-start CLI p99 (`N = 200`, `bench/cold_start_bench.py`, with `/usr/bin/true` null baseline): `<= 5.0 ms` (`policy check` and `policy describe --json`).
- Warm `AF_UNIX` `SessionMediator` mediation p99 (`N = 200`, `warm_ipc_bench`): `<= 0.45 ms`.
- Red-team escape benchmark (`crates/thesmos-mediator/tests/redteam_escape.rs`): `0/12` escapes under `thesmos` vs `12/12` unblocked baseline positive controls on Linux 6.8.
