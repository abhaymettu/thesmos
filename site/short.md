`thesmos` is one Rust binary of `1,209,144` bytes. A command has to pass a policy, reserve its budget, run inside a Linux sandbox and leave a signed log entry. It needs no root and no container.

- I wrote 12 attacks and ran each one with and without it. All 12 worked without it and `0/12` worked through it. I wrote both sides, so read that as a regression suite and not as an audit.
- Only the sandbox is enforced by the kernel. Policy, budget and log are ordinary code, and they hold only for commands you route through it.
- The delay depends on the machine. The slowest 1% of round trips took `0.0325 ms` on an idle dedicated box and `2.733 ms` on the busy server my agents run on, which missed my own `0.45 ms` ceiling in all five runs.

It is Linux-only. A process with your user id that can write its state folder can change the budget and the log, so agents have to be kept out of that folder.
