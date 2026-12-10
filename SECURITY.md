# Security Model

## Trusted Computing Base (TCB)
- Five workspace crates enforce `#![forbid(unsafe_code)]`: `thesmos-policy`, `thesmos-budget`, `thesmos-attest`, `thesmos-mediator`, and `thesmos-cli`.
- Two narrow syscall boundaries enforce `#![deny(unsafe_op_in_unsafe_fn)]` with documented `// SAFETY:` invariants: `thesmos-sandbox` (Landlock, seccomp-BPF, `openat2`, `SCM_RIGHTS`, `SO_PEERCRED`) and `thesmos-contracts::fs_guard` (FD-pinned `StateRoot` I/O, `openat2`/`openat`, `flock`, `fstat`, `getrandom`).
- Cryptographic primitives are restricted to `blake3` (RFC 9162 domain-separated Merkle trees and canonical digests) and `ed25519-dalek` (2-of-2 witness cosigning, signed capability grants, and metered settlement proofs).
- All policy evaluation, schema version checks, path canonicalization, sensitivity joins, budget accounting, and ledger verification fail closed.

## Enforced Security Boundary & Operator Requirements
- **Pinned `StateRoot` and live mediator boundary:** The verified enforcement boundary is the live `SessionMediator` (or single-shot CLI) operating over a private `0700` `StateRoot` with symlink-free, non-group/world-writable ancestors, FD-relative operations (`openat2` / `O_NOFOLLOW`), FD-pinned locking, hardlink rejection (`st_nlink > 1`), and confined peer processes that **do not** have direct write access to the state root.
- **Same-UID state-root writers are out of scope:** A same-UID attacker who already holds direct write access inside the live state root is outside the POSIX local-file boundary (they can already mutate state directly). Run confined agents without write access to the mediator's state root (via Landlock confinement or separate UIDs).
- **Never clone live WALs across security domains:** Each newly initialized WAL mints an independent 256-bit CSPRNG `wal_id` (64 hex characters) recorded on `seq == 1` and bound into Ed25519 `MeteredSettlementProof` signatures. Byte-copying a live WAL copies its `wal_id`, allowing a proof signed for one copy to settle the other. Always initialize each budget domain's state root fresh so each WAL carries a distinct 256-bit `wal_id`.

## Trust & Confinement Tiers
- **Tier-A / H2 (`single-shot` CLI):** Runs deterministically without a resident daemon, producing canonical decision receipts, budget WAL records, and hash-chained attestation events.
- **Tier-B / H1 (`launcher-inverted` 1:1 per-session mediator):** Confines mediated clients behind a dedicated `AF_UNIX SOCK_STREAM` boundary authenticated via `SO_PEERCRED`, combining Landlock + seccomp-BPF confinement, two-phase WAL budget reservations, demotion-only Ville supermartingale supervision, and 2-of-2 witness cosigning at irreversible commit boundaries.
- **Honest OS-Capability Profile:** `thesmos capabilities --json` runs live kernel probes (Landlock ABI, seccomp-BPF, `openat2`, `SCM_RIGHTS`, `SO_PEERCRED`) and explicitly reports reduced parity whenever kernel-enforced dynamic mediation is unavailable on the host OS.

## Reporting a Vulnerability
Do not open a public issue for a security vulnerability. Submit a private report via GitHub Private Vulnerability Reporting at <https://github.com/abhaymettu/thesmos/security/advisories/new> with a minimal reproduction, target commit SHA, and kernel/OS details.
