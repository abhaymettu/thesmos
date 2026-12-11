`thesmos` is a `1.15 MiB` stripped Rust binary (`1,209,144` bytes) that moves agent confinement, policy checks, budget caps, and Merkle attestation into unprivileged Linux kernel primitives and an `AF_UNIX` mediator.

- On Linux 6.8, all 12 attacks in the red-team suite escaped the unblocked baseline and `0/12` escaped `thesmos` (Landlock ABI v4, static seccomp-BPF, `openat2`, single-use Ed25519 grants, hash-chained budget WAL, and 2-of-2 witness ledgers).
- Warm `AF_UNIX` policy mediation took a 5-run median of `0.053 ms` at p50 and `0.146 ms` at p99 (`N = 200` per run); all `89/89` workspace tests passed with `0` clippy warnings.
- Direct cold-start `policy check` had a 5-run median p99 of `3.676 ms`, though two runs under an `8.08` host load missed the `5.0 ms` ceiling (`5.553 ms` and `6.239 ms`).

Full enforcement is Linux-only (`5.13+`, `6.7+` for Landlock TCP). There is no eBPF LSM or dynamic syscall broker, and a same-UID process with direct write access to the `0700` state directory is outside the threat model.
