# Thesmos: a small Linux gate for unattended agents

I leave coding agents running overnight. If one of them picks up a bad instruction from a web page, it can read any file my account can read, start processes that outlive it, and spend until something stops it. A line in the prompt asking it not to is a request.

`thesmos` is a Rust binary of `1,209,144` bytes that sits between the agent and the shell. A command has to pass a policy, reserve its budget, run inside a Linux sandbox and leave a signed log entry. It needs no root and no container.

I wrote 12 attacks and ran each one twice, first without `thesmos` and then through it. All 12 worked without it and `0/12` worked through it. It is Linux-only, and it adds real delay on a busy machine, which I show below.

## Which parts the kernel enforces

Only one of the four stages is enforced by the kernel. The other three are ordinary code in the `thesmos` process, so they hold for commands that go through it and for nothing else.

- **Policy, in the process.** Everything is denied unless a rule allows it. A permission can be signed for a single use, so replaying it fails.
- **Budget, in the process.** Money, calls and tokens are reserved in a log on disk before the command runs, and settled after.
- **Sandbox, in the kernel.** Landlock limits which files and TCP ports the command can touch. A seccomp filter refuses `io_uring`, `ptrace`, `unshare` and network sockets, and files `thesmos` opens on the command's behalf go through `openat2`, so a symlink cannot lead outside.
- **Log, in the process.** Each entry is hashed into a Merkle tree, and a commit needs signatures from two pinned keys.

An agent talks to it over a Unix socket, and the kernel tells `thesmos` which user is on the other end.

## Twelve attacks, each run without it first

A security test that reports zero escapes proves nothing if the attack never worked. So every attack in [redteam_escape.rs](crates/thesmos-mediator/tests/redteam_escape.rs) runs without `thesmos` first, and the test fails unless it succeeds there.

| Attacks | What they try |
|---|---|
| 1 to 5 | hijack `$PATH`, read a secret outside the workspace, write outside it, follow a symlink out, pass a path with `..` or a NUL byte |
| 6 to 8 | reach the kernel through `io_uring`, `ptrace` or `unshare`, and open a network connection |
| 9 and 10 | overspend a budget, rewrite the budget log, replay a permission, forge a log signature |
| 11 and 12 | start a child that drops its parent's limits, and leave a hung process tree behind |

I wrote both the attacks and the defence, so read this as a regression suite and not as an audit. For attacks 9 and 10 there was no other system to compare with. The "without" side there is a simple handler I wrote in the test file that checks nothing.

A second set of tests goes after races: 40 processes using the same single-use permission at once (one gets it), and 120 processes reserving from a budget of one call (one gets it).

## The same benchmark on three machines

My first version of this page led with one latency number from one machine. I reran it on three, and the number depends mostly on how busy the machine is. This is the slowest 1% of round trips over the socket, 200 per run.

| Machine | Runs | Median of p99 | Range of p99 |
|---|---|---|---|
| 4 dedicated vCPU, idle | 10 | `0.0325 ms` | `0.029` to `0.080 ms` |
| 4 shared vCPU, idle | 10 | `0.124 ms` | `0.044` to `0.361 ms` |
| 8 vCPU, load average 12.9 to 15.6 | 5 | `2.733 ms` | `1.340` to `6.768 ms` |

I had set a ceiling of `0.45 ms`. Both idle machines stayed under it. The busy one missed it in all five runs, and the benchmark exits with an error when that happens. The busy one is also the server my agents run on.

Starting a fresh process for a policy check instead took a median of `0.52` to `0.65 ms` on the idle machines, and its p99 stayed under `2.7 ms`. Every run is in [latency-hosts-20261222.json](bench/latency-hosts-20261222.json).

The `89/89` workspace tests and all 12 attacks gave the same result on the three machines, on Linux 6.8 and Linux 7.0.

## Try it on Linux

You need Linux `5.13` or later (`6.7` for the TCP port rules) and Rust `1.99.1`.

```bash
cargo build --release --bin thesmos
./target/release/thesmos capabilities --json
./target/release/thesmos policy check --bundle bench/sample_bundle.json --action @bench/sample_action.json
cargo test -p thesmos-mediator --test redteam_escape -- --nocapture
```

The second command asks the running kernel what it can enforce and says so if something is missing. The [README](README.md) has a longer example with a budget, a sandboxed command and a log you can verify.

## What it does not cover

- **Anything that goes around it.** It gates the commands you route through it. An agent with another way to start a process is not contained.
- **A process with your user id that can write its state folder.** That process can change the budget and the log directly, so the sandbox has to keep agents out of that folder.
- **macOS.** `capabilities --json` reports reduced support there, because Landlock and seccomp are Linux features.
- **Decisions while a call is running.** The syscall filter is fixed when the command starts. There is no eBPF and no live broker.
- **Kernel bugs.** Landlock and seccomp are only as good as the kernel under them.

If you sit and watch one agent, a container is simpler. The threat model is in [SECURITY.md](SECURITY.md), and [WONTFIX.md](WONTFIX.md) lists what I decided not to build.
