# WONTFIX — Explicit Non-Goals

`thesmos` is a lean Rust reference-monitor, OS-confinement, and attestation kernel (`<= 5.0 ms` p99 cold-start, `<= 2.0 MiB` stripped binary, zero resident daemons required for H2 mode). The following features are permanently excluded from this repository:

1. **No LLM-in-the-loop mediation:** Policy evaluation, hook folds, budget reservations, and attestation verification are 100% deterministic.
2. **No Postgres / pgvector / remote vector database backend:** Durability relies strictly on local append-only fsync-backed WAL and hash-chained logs.
3. **No in-process Python sandbox or `sys.monitoring` security boundary:** Isolation belongs at the OS/process/cryptographic boundary.
4. **No multi-node Raft / distributed consensus daemon:** Single-host / per-session mediation stays lean and zero-daemon capable.
5. **No silent upward trust self-promotion:** Statistical monitors may only demote trust tiers; upward promotion requires an explicit signed human grant.
6. **No unbatched prompt-rewriting self-modification loops:** Kernel policy and contracts are explicit, versioned, and auditable.
7. **No spoofed OS enforcement claims:** `thesmos capabilities --json` honestly reports exact kernel vs. advisory parity on the host OS.
