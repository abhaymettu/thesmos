# Security Model

## Trusted Computing Base (TCB)
- Every crate in the `thesmos` workspace enforces `#![forbid(unsafe_code)]`.
- Cryptographic primitives are restricted to `blake3` (RFC 9162 domain-separated Merkle trees and canonical digests) and `ed25519-dalek` (2-of-2 witness cosigning and signed capability grants).
- All policy evaluation, version checks, path canonicalization, sensitivity joins, and ledger verification fail closed.

## Trust & Confinement Tiers
- **Tier-A / H2 (`single-shot` CLI fallback):** Runs deterministically without a resident daemon, producing signed decision receipts and hash-chained attestation events.
- **Tier-B / H1 (`launcher-inverted` 1:1 per-session mediator):** Confines mediated clients behind a dedicated `AF_UNIX SOCK_STREAM` boundary with explicit budget reservations, demotion-only Ville betting martingale supervision, and 2-of-2 witness cosigning at irreversible commit boundaries.
- **Honest OS-Capability Profile:** `thesmos capabilities --json` probes the running host (macOS Seatbelt vs. Linux Landlock/seccomp/userns) and reports reduced parity explicitly whenever kernel-enforced dynamic mediation is unavailable.
