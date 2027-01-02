# lsof-rs socket differential — oracle-substitution mode

The reference C `lsof` **cannot run on Windows**, so lsof-rs can't be diffed
against it the way the porting kit's normal differential diffs a C binary against
its Rust port. This harness is the substitute the retrospective prescribed
(`porting-kit/RETROSPECTIVE-lsof.md` §5): use the **operating system's own socket
table as the oracle** and compare lsof-rs's `-i` output against it as a **set**.

That set-equivalence is the point. The pre-existing smoke test asks *"does the
output contain this one string?"* — which a silently dropped, extra, or
misclassified socket row sails straight past. This asks *"is lsof-rs's socket set
**equal** to the OS oracle's, modulo a ledger of intentional differences?"* — the
only check that catches a missing or wrong row. The survey flagged this as the
single highest-leverage correctness improvement available to the port.

## Design

Two pieces, split so the logic is testable off-Windows:

| File | Runs on | Role |
|---|---|---|
| `oracle_diff.py` | any host | Parse lsof-rs (`-J` **or** `-F`) + the oracle JSON, canonicalize both identically, set-diff, honor the ledger, exit non-zero on unledgered divergence. Pure stdlib. |
| `capture.ps1` | windows | Stand up self-owned fixtures, capture lsof-rs's view **and** `Get-NetTCPConnection`/`Get-NetUDPEndpoint`, invoke the comparator. Built-in cmdlets only — no Sysinternals, no elevation, no third-party Actions. |
| `ledger.json` | — | Intentional-divergence rules: one, for the `BOUND` sockets NSI reports and IP Helper does not (see below). |
| `test_oracle_diff.py` | any host | Unit tests over the comparator, using the **verbatim** mock-backend output of the real binary. |

**Why the capture is fixture-scoped.** lsof-rs and the oracle are sampled a few
milliseconds apart, so a machine-wide comparison would flake on every transient
connection. Instead `capture.ps1` creates sockets it owns — a loopback TCP
listener, an established loopback pair (which exercises the remote-address path),
and a bound UDP socket — then scopes the diff to **this pid and these ports**.
Deterministic, zero-flake, and it still exercises enumeration → classification →
field formatting end to end. The fixtures cover both the **family** and **state**
classes: over IPv4 loopback, `LISTEN` + `ESTABLISHED` + a half-closed pair pinned
in **`CLOSE_WAIT`/`FIN_WAIT2`** + a bound UDP socket; over IPv6 loopback,
`LISTEN` + `ESTABLISHED`. The half-close (client `Shutdown(Send)` with the socket
kept open) is what makes the non-ESTABLISHED states deterministic — both rows
stay owned by the harness pid and hold their state for as long as the sockets
live, where a full close would instead orphan an unattributable pid-0
`TIME_WAIT`. A host without `::1` degrades the IPv6 class with a warning rather
than failing (hosted runners always have it).

**Why JSON is the gate.** lsof-rs's `-J` is the C's schema since 2.0.0: the
state is `tcp_info.state` and the family `type`, and the endpoints are the
socket's `name` (the `-F n` text, which lsof-rs keeps on an Internet row where
the C prints none: DIVERGENCES 134), split as the `-F` parser splits `n`. The
`-F` parser is kept and tested too (it proves the scriptable contract), but the
gate runs on `-J`.

## Canonicalization (both sides, identically)

- Wildcard hosts (`0.0.0.0`, `::`, `[::]`) → `*`.
- IPv6 brackets stripped; zone id (`%12`) dropped; lower-cased.
- TCP states folded onto lsof's names (`Listen`→`LISTEN`, `TimeWait`→`TIME_WAIT`, …).
- A listener's placeholder peer (`0.0.0.0:0`) → *no remote*, matching lsof/lsof-rs.

## The ledger

`ledger.json` is a list of rules; a divergence is suppressed when every key it
pins matches — `proto`/`family`/`state` and `local`/`remote` are **exact**
against the canonical form (`*:53`, `127.0.0.1:445`, compressed IPv6), and `side`
is `missing`|`extra`|`any`. Exact (not substring) so a rule for `*:53` can't
silently swallow `*:5353`.

It carries one entry the fixture gate needs, and it is a real finding the
differential surfaced on its first Windows run: lsof-rs enumerates via
`GetExtendedTcpTable` (connection-oriented, like lsof), so it does **not** report
transient **`BOUND`** sockets that the NSI source behind `Get-NetTCPConnection`
does (a .NET client leaves a dual-stack `BOUND` IPv6 shadow). That is a documented
data-source difference, not a bug — so `{"state":"BOUND","side":"missing"}` is
ledgered. Pointed at live traffic, other API gaps would need rules of their own —
a connected UDP socket's foreign address, which IP Helper does not expose, for
one. None is ledgered today.

## Exit codes

The comparator and `capture.ps1` share three codes so CI triage can tell a real
bug from broken plumbing: **0** = lsof-rs's set matches the oracle; **1** = a
genuine socket-set divergence (a missing/extra/misclassified row); **2** = infra
— an empty or malformed capture, a lsof-rs non-zero exit/hang, or a transient
oracle failure — which is explicitly *not* a lsof-rs verdict. The comparator
refuses to pass on an empty in-scope capture (a `{"processes":[]}` regression
can't slip through green), and `capture.ps1` asserts its own fixtures appear in
the oracle before diffing (a transiently-empty oracle can't masquerade as
lsof-rs "extras").

## Run it

```powershell
# Windows, against a built or released binary (PowerShell 7 / pwsh):
pwsh lsof-rs/differential/capture.ps1 -Bin lsof-rs/target/release/lsof.exe
```

```bash
# Any host — exercise the comparator directly:
python3 lsof-rs/differential/test_oracle_diff.py
```

CI wires `capture.ps1` into the `windows` job of `.github/workflows/lsof-rs-ci.yml`.
It runs on every PR on a real `windows-latest` runner, as a **hard gate**. It
landed non-gating (`continue-on-error: true`) — its flake vectors are
environment- and timing-dependent and can't be proven safe from a local run — and
was promoted after consecutive green runs. That is the retrospective's "fix →
then pin the test that would have caught it", enforced instead of only
practiced.

## Lineage

This applies the pattern from the **porting kit** (now `kj299/c2rust-port` v1.0)
that this very port helped distill: normalize both sides identically, diff, and
ledger the intentional divergences. It is the "oracle-substitution" second mode
that `RETROSPECTIVE-lsof.md` said the kit's differential must support.

---

## Linux — mode 1, the real C oracle (`linux_diff.py`)

On Linux the reference implementation runs on the same host, so the substitute
above is not needed: this is the kit's **mode 1** differential — the C `lsof`
built from **this tree** (the exact source being ported; apt's package is four
minor versions behind and would let the harness manufacture divergences that are
not the port's) and lsof-rs, run against the same fixture process at the same
instant, diffed through `porting-kit/harnesses/differential/diff_run.py` with
[`../DIVERGENCES.md`](../DIVERGENCES.md) as the ledger.

| File | Role |
|---|---|
| `linux_diff.py` | Stand up self-owned fixture processes — files, sockets, hostile command names and file names, mapped libraries, locks, anon inodes, threads, zombies, unreadable processes, paths to spell, and more; its docstring lists every one (`linux_diff.py --help`). Twenty-five need a capability a runner may lack (network, user and mount namespaces, a devpts mountable in one, `CAP_NET_RAW`, root or passwordless sudo, `setpriv` and `nobody` for a root runner, a `/dev/shm` mount, io_uring, `/dev/fuse`, a pty, an `strace` that can trace and delay a call, `nsenter`); without it the fixture's cases are skipped by name, not failed. One of them, FH, is a FUSE file system that does not answer (`fuse_hang.py`, in a private mount namespace per binary run), for `-S`, `-b` and `-O`; another, WRACE, renames a `+d`/`+D` entry while strace holds its `lstat` (`walk_race.py`); MT is a mount table of each run's own (`mt-wrap.sh`, which `linux_diff.py` writes, in a private mount namespace per binary run), every shape of mount the C's `readmnt()` treats apart, and AUTOFS an autofs direct mount whose daemon never answers (`autofs_hold.py`), the run failed if it triggered it; PING is ping sockets in a network namespace of its own with `ping_group_range` opened, which both binaries enter for its cases (`mt-wrap.sh`'s `ping` mode, `nsenter --net`); NETT is stand-in AX.25, IPX and SCTP tables, bound over each binary's own `/proc/PID/net` (the `nettables` mode, DIVERGENCES 189); and the same script's `pidns` and `pidns-outer` modes run a binary as PID 1 of a PID namespace, with a procfs of its own (lsof's own rows, DIVERGENCES 166) or with the host's (164). Substitute their PIDs, paths and port into the matrix, run the kit runner under `LC_ALL=C.UTF-8` (the C's `safestrprt()` is locale-dependent; lsof-rs matches its UTF-8 behavior), tear down. Adds nothing to the comparison itself — that is the kit's. Three-way exit: 0 match/ledgered · 1 unexplained divergence · 2 infra (a missing binary, a fixture that did not come up, the locale not installed). CI runs its `--self-test` first. |
| `linux-matrix.toml` | The cases. Most carry `-a` (lsof ORs list options otherwise) and, where a socket can appear, `-n -P` (both binaries name hosts and ports by default; `-n -P` keeps the cases numeric and off any name server; the `names` modes are the cases about names, over a name server of the harness's own, and a case with `compare_queries` is run again to compare the queries each binary sent); the `su-*` modes are the cases about how lsof starts (a descriptor handed down, no `/dev/null` or one that cannot be written, no descriptor left for it, no `/proc`, lsof alone in a process namespace with its stdin and stderr closed, a real or an effective user who is not root, something else where `/dev/null` should be, a FIFO for the mount table, a root directory lsof may not open, a pipe end or a socket handed down: DIVERGENCES 123, 170-172, 175, 177; `linux_diff.py`'s `SU_MODES`); the cases about OR itself, search items, paths and option errors do not. Most file cases pass `-d ^mem` so they measure their own surface, and a few compare the `mem` rows. A case may set `cwd` (where both binaries start), `env`, and `with_stderr` (compare stderr too); `env` may carry `LSOF_DIFF_NOFILE`, a descriptor limit both binaries run under, `LSOF_DIFF_STACK`, a stack limit in KiB both run under, `LSOF_DIFF_AS`, both run through a symlink named `lsof-as`, `LSOF_DIFF_FUSE`, FH's server mode, `LSOF_DIFF_RACE`, a WRACE scenario, or `LSOF_DIFF_MT`, `table` for MT, `autofs` for AUTOFS, `ping` for PING, `nettables` for NETT, `pidns` or `pidns-outer` for a PID namespace (and the other modes `mt-wrap.sh` lists): one of the last three at most, each making the case's wrapper `exec` (`--self-test` checks it). |
| `fuse_hang.py` | A FUSE file system over raw `/dev/fuse`, stdlib Python only, whose root answers every `stat` never (`hold`), late (`delay`) or at once (`serve`), or stops reading the device after INIT so that a `stat` is never even read (`stall`); `--hang-op readlink` holds a symlink's `readlink` instead, and `--hang-op file` the `stat` of a regular file it serves (`--file NAME=SOURCE`, which can be executed from the mount); `--hang-when PATH` answers everything until PATH exists, so a test can open or exec what it needs first. Fixture FH of `linux_diff.py` and `crates/lsof-cli/tests/bounded_calls.rs` mount it, always in a private mount namespace (`unshare -m --propagation private`) with nothing of theirs on the mount, and take it down after, which aborts the connection and frees whatever still waits on it (lsof-rs's killed helpers hold what their calls opened there until then: DIVERGENCES 123). It ends itself after `--lifetime` (900 s). Usage at its top. |
| `autofs_hold.py` | Fixture AUTOFS's daemon: mounts an autofs direct map on its mount point with a pipe it never reads, in a session of its own, and on SIGTERM says whether anything triggered the automount (a packet in the pipe), which the case's wrapper then fails. It ends on its own after `--lifetime` (120 s from `mt-wrap.sh`), saying `timeout` and answering whatever waits on the mount, so a case that timed out, whose wrapper alone is killed, leaves no mount namespace behind. Root only; usage at its top (DIVERGENCES 110). |
| `mount_stat_audit.py` | Which mount directories each binary `stat`s and reads through `Readlink()`, traced with `strace -ff` over 22 argument lists: the same, as many times (once each, but a directory neither can `stat`, tried again by both for each later row of it), none under `-i` alone or `-Z`, every lsof-rs `stat` of one an `O_PATH` open, and the same prefixes read through `readlink`, as a set (their counts differ both ways; the script's docstring says how) (DIVERGENCES 110). Counted in the processes each starts for those calls (the C's child, lsof-rs's helper). A second part, as root with `unshare`, lists an NFS mount in a namespace's `/proc/mounts` and compares each binary's per-file calls on a sleeper (its links and mapped files) over five argument lists: the same in each's child, none in lsof itself, none at all under `-b`, and none in lsof-rs's helper without the line (DIVERGENCES 124). Skipped, saying so, without an strace that can trace. SIGTERM ends it as its end does, with its sleeper and work directory gone. `--self-test` checks its parser, its counting, and that. |
| `walk_race.py` | Runs one binary with one `+d`/`+D` entry, or the walked directory itself, renamed mid-walk, for fixture WRACE (DIVERGENCES 111): under `strace -f -ttt`, one call on the path is delayed 3 s, at its entry or its exit -- for an entry the first of the kind each side makes for an `lstat` (the C's `newfstatat`, lsof-rs's `openat` `O_PATH\|O_NOFOLLOW`), for the directory the `openat` of its listing (the C's first, lsof-rs's second) -- and the swap is made when strace's own log says the delay has begun (the call's arguments for `delay_enter`, the line ending `(DELAYED)` for `delay_exit`), never on a timer. It must be in place within half the delay of strace's stamp of the call: a run whose swap missed it (strace never stopped the call, the swapper saw the stop late, or the run ended first) prints `linux_diff: WRACE: ...` with its side's name and why, and exits 2, so the case fails loudly. Nine scenarios, usage at its top. Measured 2026-10-10 on 4 CPUs: 60 of 60 runs of the ten race cases matched the C at load averages up to 15, none with a swap missed, and the binary before item 111 diverged on the same seven in each of two rounds. |
| `scale_gate.py` | How lsof-rs's time and peak memory grow with each size another user can choose (descriptors, sockets, mappings, threads, pipes, path and `-p` arguments, `+d` entries), each made as a live fixture and judged by the kit's `scale_check.py` against `THREAT-MODEL.md` §2b. `--measure --oracle PATH` prints the C's growth beside it. Exit 0 within the bounds, 1 past one or not measurable, 2 usage. |
| `resource_gate.py` | Peak RSS and wall time of both binaries, for `-i` and a whole-host scan, under a load of synthetic processes it spawns, with a meter it validates at both ends first. Ceilings are rust/C ratios (`-i`: RSS 2.00x, wall 1.60x; whole-host: 1.30x, 1.40x). CI passes `--warn-wall`: RSS blocks, wall reports. Exit 0 within the ceilings, 1 over one or with no valid measurement, 2 usage. |
| `overflow_gate.py` | Not a comparison: the release build's `overflow-checks`, by two signals, as neither sees every way to lose them. Cargo's per-crate profile report (`--message-format=json`) sees a `[profile.release.package.<crate>]` override, which leaves the panic message in the binary because lsof-cli still supplies it; the message `attempt to add with overflow` in the binary sees `RUSTFLAGS='-C overflow-checks=off'`, which the report does not show. Measured 2026-10-09: each of those, and `CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=false`, fails it. Both CI jobs run it after the release build, and `lsof-rs-release.yml` before signing. Exit 0 every crate and the binary checked, 1 one is not, 2 a build or report it cannot judge. |

Why the fixture matters: both binaries see the **same** process, so PIDs, inodes,
devices and sizes are identical on both sides and the kit's default masking rules
(hex pointers, clock times) are all that is needed. Numbers are never masked here
— they are exactly the cells this gate exists to compare — and whitespace is
compared too: `render_matrix` gives every case `keep_whitespace` (DIVERGENCES 35).

```sh
# from the repo root: build the oracle (binary target only; the man page
# needs groff and the oracle needs no manual), then lsof-rs, then diff
autoreconf -vif && ./configure && make lsof
( cd lsof-rs && cargo build --release --bin lsof )
python3 lsof-rs/differential/linux_diff.py --oracle ./lsof --rust lsof-rs/target/release/lsof
```

First run, 2026-09-02, against C 4.99.6: 13 cases, 9 MATCH, 4
DIVERGE(ledgered), 0 unexplained. Before it was a gate, doing this by hand
found every fidelity bug in phases L0 and L1 — and on its first fixture it found
two more (the `0t0` offset cell for devices and FIFOs; `pipe` in NAME), fixed in
the same PR. It runs on every Linux CI push as a hard gate.

## FreeBSD — the side-by-side (`freebsd-check.sh`)

There is no FreeBSD runner in `.github/workflows`, and Cirrus CI is not
connected to this repository, so FreeBSD has no differential that gates a
change. What it has is a script a person runs on a FreeBSD host, which builds
both binaries from one tree and prints what each says for the same command
lines, as a normal user and as root:

```sh
# as root: the build tools, and the kernel sources the C compiles against
sh lsof-rs/differential/freebsd-check.sh install
sh lsof-rs/differential/freebsd-check.sh sources
# as a normal user: the C (autotools) and lsof-rs, and lsof-rs's tests
SRC=$HOME/lsof sh lsof-rs/differential/freebsd-check.sh build
sh lsof-rs/differential/freebsd-check.sh compare
# as root: the same comparisons, system-wide
sh lsof-rs/differential/freebsd-check.sh compare
```

`sources` is there because the C's FreeBSD dialect includes kernel headers
(`-I/usr/src/sys`), which a release image may not carry: it takes
`usr/src/sys` out of the release's `src.txz`, or clones the release branch.
`build` runs `cargo test -p lsof-backend-freebsd -p lsof-core -p lsof-cli
--no-fail-fast`, so one failing suite does not hide the next. `compare`
takes `LSOF_C` and `LSOF_RS` for binaries built elsewhere and `DIR` for its
work directory, and writes `lsof-rs-freebsd-compare-<user>.txt` where it is
run. Every lsof it runs has `-n -P`, so no name is looked up, but for row
185's, which name the script's own loopback sockets under
`RES_OPTIONS=attempts:0`; nothing leaves the host.

Reading the result. Each comparison prints `=== lsof ARGS`, both exit
statuses and line counts, and then `SAME` or a unified diff of the C's output
(`-`) against lsof-rs's (`+`), standard output and standard error together.
Six forms of comparison, because some output cannot be equal:

| Form | What is compared | Why |
|---|---|---|
| `run` | every byte | the default |
| `runu` | every byte but the C's usage block and lsof-rs's `Try 'lsof -h' for usage.` | an option error: DIVERGENCES 114 |
| `runo` | every row but those of processes named `lsof`, which are counted, and of the `timeout` each run is started under | a listing that holds the lsof making it: its PID, path and output file are its own |
| `runof` | as `runo`, for `-F` output that holds `c`: every process block but those of `lsof` and `timeout` | a listing of every process in `-F` form (row 181's) |
| `runj` | every byte but `"lsof_version"` | JSON: DIVERGENCES 91 |
| `runjs` | as `runj`, and without the `"name"` lsof-rs gives an Internet socket's object (they are counted) | JSON that holds such sockets: the C's object has no `name`, DIVERGENCES 134 |
| `runs` | lsof's own rows, its PID and its output file's name and inode masked | the lsof that lists, compared with itself |

The fixtures are its own: a `sleep`, a `tail -f` (a kqueue), an `nc`
listener, and two programs it compiles with the base system's `cc`, one
holding 24 sockets of every kind the dialect names differently (TCP and UDP,
IPv4, IPv6 and v4-mapped, unbound, bound, listening, connected, accepted,
shut down; raw, routing, UDP-Lite) and one with four threads. (Row 180's
33 sockets were a larger fixture of the measurement that row records, not
this one.) Without a compiler those comparisons are skipped, and the file
says so. Every run of either binary is made under `ulimit -v` (2 GiB) and
`timeout` (60 s; `LSOF_VMEM_KB`, `LSOF_TIMEOUT`): the C's `+M` waits on a
portmapper that is not running, and one run of it grew past 4 GB on a test
host. Each run is made in a subshell of its own, its standard input an
empty file of the work directory (so that neither the script's own shell
nor a detached run's `/dev/null` shows in a listing). The forms of row 181 that list every process (`-U -s TCP:LISTEN` and
its like) are `runof`'s: an exclusion `-c ^lsof` would not do, as the C
then exits 1 (its `-c ^` is a search item: DIVERGENCES'
`search-c-negated-is-a-search-item-in-the-c`).

What is expected not to be `SAME`, on a tree where nothing is wrong:

- the first block, which is no comparison: the C's device cache warnings and
  its personal cache path, shown once (lsof-rs keeps no cache: 148);
- `lsof -n -P /dev/null`: one row more in lsof-rs's, its helper's descriptor
  2 (144);
- `lsof -D ?`, printed for both and not compared (148);
- `lsof -n -P` under `run`: the listing lsof's own rows (the `runo` form of
  the same command line follows it);
- the timing of `+d` over 50,000 files, in whole seconds, printed and not
  compared.

Anything else is a finding: fix it, or give it a DIVERGENCES row. The file
ends `=== summary: N comparisons the same, M with a difference`. The runs
made so far are recorded in DIVERGENCES 140 (2026-11-21: FreeBSD
14.5-RELEASE amd64, UFS). `.cirrus.yml`'s `lsof_rs_task` calls the same
script, for the day Cirrus CI is connected.
