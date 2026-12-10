# Contributing to `thesmos`

## Local Setup
- Requires Rust `1.99.1+` (`edition = "2024"`).
- Full OS-confinement enforcement tests (Landlock ABI v1-v4, seccomp-BPF, `openat2`, `SCM_RIGHTS`, `SO_PEERCRED`) require Linux `5.13+` (`6.7+` for Landlock TCP ABI v4).

## Required Verification Gates
Run all gates before opening a pull request:

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release --bin thesmos
```

Changes to policy evaluation, WAL accounting, attestation verification, or `StateRoot` / sandbox confinement must include a failing regression test before the fix.

## Security Issues
Please follow [SECURITY.md](SECURITY.md) instead of filing a public issue for security bugs.

## Scope & Licensing
- Review [WONTFIX.md](WONTFIX.md) before proposing new architectural subsystems.
- Contributions are dual-licensed under `MIT OR Apache-2.0` (`LICENSE-MIT`, `LICENSE-APACHE`).
