# DIVERGENCES — where lsof-rs knowingly differs from the C `lsof`

The porting kit's intentional-divergence ledger (PLAYBOOK Phase 2; LESSONS
#019 found this port had reached 1.0 without one). Two things live here:

1. **The ledger the differential reads.** `porting-kit/harnesses/differential/
   diff_run.py` harvests lines of the form `- [x] case-name: reason` and reports
   a divergence in that case as `DIVERGE(ledgered)` instead of failing. A case is
   listed here only for a **known, reasoned** difference — never to make a run
   green. Each entry names who closes it: a phase (`DEBT (Lx)`), or a decision
   (`DECISION`) that changes shared output and is the maintainer's to make.
2. **The record.** Every difference found, including the ones that were fixed
   the day they were found, so the gate's history is legible.

Since 2026-09-02 the Linux differential (`differential/linux_diff.py`) runs the C
built from **this tree** (4.99.6) against lsof-rs on the same fixtures, on every
Linux CI run. The Windows side has no such oracle; see `differential/README.md`
for its oracle-substitution mode.

A third kind of entry exists since 2026-09-04: **`C-DEFECT`** — a divergence
where the C is wrong and the port deliberately does not follow it (porting-kit
`CLAUDE.md`: "the C is a specification that may be buggy; do not faithfully
re-implement a vulnerability"). It stays ledgered because the oracle will keep
disagreeing, and it names the C code so anyone can check the triage.

## Ledger (read by `diff_run.py`)

- [x] search-c-negated-is-a-search-item-in-the-c [sha256:40e9ee00f613]: C-DEFECT, not reproduced —
  item 13. The C enters a `-c ^name` value in the same list as the `-c name`
  values it reports on (`lsof_select_process()`), and its end-of-run loop
  (`main.c`, `for (str = Cmdl; …)`) checks `str->f` without checking `str->x`
  — the exclusion test the PID, PGID and UID loops all have. Nothing ever
  marks an exclusion found, so every run with a `-c ^` exits 1. lsof-rs does
  not count a negation as a search item. Same rows; the exit differs.
- [x] search-c-first-match-only-in-the-c [sha256:40e9ee00f613]: C-DEFECT, not reproduced — item 13.
  `is_cmd_excl()` marks the FIRST matching `-c` value and returns, so a process
  that matches two of them (`-c abcde -c abcdefgh`, both prefixes of fixture
  H's command) locates only one, and the run exits 1 with the other reported
  `not located`. lsof-rs marks every value a process matches.
- [x] search-c-given-twice-in-the-c [sha256:40e9ee00f613]: C-DEFECT, not reproduced —
  item 13, the plainest instance of the entry above: a `-c` value given twice.
  `lsof_select_process()` enters both, H marks the first and `is_cmd_excl()`
  returns, so the second is never located: exit 1 after H's row (and under
  `-V`, `command not located: abcde`), where lsof-rs lists the row and exits 0.
  (`-p`, `-g`, `-u` and `-d` values given twice are entered once by the C,
  and a path given twice is two items in both:
  `search-p-g-u-d-given-twice-are-entered-once`,
  `search-path-given-twice-is-two-items`, which match.)
- [x] search-c-regex-given-twice-in-the-c [sha256:49eedab138a7]: C-DEFECT, not reproduced —
  item 13 again, in the loop over the regular expressions (`lib/proc.c:541-548`,
  `CmdRx[i].mc = 1; return (0);`): `-c /^abcde/` twice under `-V`, `no command
  found for regex: ^abcde` and exit 1 in the C, nothing and exit 0 in lsof-rs
  (the case asks for a descriptor H does not have, so that no row stands in
  what is pinned).
- [x] inet-first-match-only-in-the-c [sha256:40e9ee00f613]: C-DEFECT, not reproduced — item 13's
  twin in `is_nw_addr()` (`lib/misc.c`: `n->f = 1; return (1);`): B's TCP
  listener matches both `-iTCP:<port>` and `-iTCP`, the C marks one, and
  exits 1. lsof-rs marks every specification a file matches.
- [x] search-u-overflow-wraps-to-root-in-the-c: C-DEFECT, not reproduced —
  `enter_uid()` accumulates `-u` digits in a `uid_t` without an overflow
  check, so `-u 4294967296` is UID 0 and selects root's processes (measured:
  the same 75 PIDs as `-u 0`). lsof-rs does not read a number that does not
  fit as a UID; it is then looked up as a login name, which no account has,
  and the run stops with `can't get UID`. Not pinned to a fingerprint, unlike
  its neighbours: what the C prints here depends on whether fixture A runs as
  root (then `-u 0` names it), so the accepted diff differs between hosts.
- [x] search-p-overflow-wraps-in-the-c [sha256:8285c127bd0a]: C-DEFECT, not
  reproduced — item 49's twin of the `-u` overflow above. `enter_id()` sums
  a PID's digits in an `int` with no overflow check, so `-p 4294967296` is
  PID 0, which `-V` reports as not located. lsof-rs refuses an ID that does
  not fit in 32 bits, as `illegal process ID`. In this case the exit is 1 in
  both and only the `-V` line differs; where the wrap lands on a live
  process, the C lists it and exits 0 (`-p 4294967297` is PID 1, and
  `-g 4294967296` every PGID-0 process). Between 2^31 and 2^32 the C's `-V`
  prints the ID negative.
- [x] fd-number-over-int-max-wraps-in-the-c: C-DEFECT, not reproduced — item
  51's twin of the `-p` overflow. `enter_fd_lst()` and `ckfd_range()` sum a
  `-d` number's digits in an `int` too, so 4294967299 is fd 3 to the C, and
  a range's ends wrap as well (`2147483648-5` is fds 0 to 5). lsof-rs
  refuses a `-d` number past `INT_MAX`. Where the wrap ends in the C's own
  refusal (`0-2147483648`, low >= high) the two agree. Not pinned: the diff
  holds the PID.
- [x] endpoints-E-ignores-a-c-exclusion [sha256:40e9ee00f613]: C-DEFECT, not reproduced — item
  13 under `-E`. Both list fixture EP's child's rows: the C asks
  `is_cmd_excl()` after `is_proc_excl()` has given the process its marks
  and, under `-E`, ignores its answer (`if (!FeptE) return (1)`), and
  lsof-rs does the same (56). Only the exit differs: the C exits 1 for every
  `-c ^` value, which it enters as a search item and never marks.
- [x] endpoints-E-c-exclusion-keeps-the-other-command [sha256:40e9ee00f613]: C-DEFECT,
  not reproduced — item 13 under `-E`, with a `-c` beside the `-c ^` (row
  165). Both list fixture XK's row alone (`-c ^lsofrsx-gone -c lsofrsx-`:
  XG, which the exclusion names, matches no `-c` in either). Only the exit
  differs: the C's 1 is for the `-c ^` value, as above.
- [x] hostile-comm-utf8-table: C-DEFECT, not reproduced — the C sizes the
  COMMAND column with `safestrlen()` (`lib/misc.c`), which compares each
  `char` with `0x20`; `char` is signed on x86-64, so every byte ≥ 0x80 is
  sized as a 2-column escape while `safestrprtn()` prints 4 (`\xc3`). The
  printer then cuts the command to the undersized width: fixture D's comm
  `h^[[2J\r\x20\\\x7f\t\xc3\xa9\xc2\x9bz` loses `\xc2\x9bz` even under
  `+c 0`, which is documented to print every character. lsof-rs sizes and
  prints the same text. `hostile-comm-utf8-fields-Ffc` on the same comm
  MATCHes — `-F` has no column, so no width to get wrong. Platform-dependent
  in the C (an unsigned-`char` target such as aarch64 sizes correctly). The
  TASKCMD column is sized and printed the same way (`print.c`), so a thread
  name with such a byte is cut there too; no case pins it, since fixture I's
  thread names are ASCII.
- [x] states-udp-names-crash-the-c [sha256:ca9e69cbd288]: C-DEFECT, not
  reproduced — item 32. Every `-s UDP:<state>` is a segfault in the C (exit
  139, measured): `enter_state_spec()` `strcasecmp()`s each slot of `UdpSt[]`,
  and the Linux dialect enters its one UDP name, `ESTABLISHED`, under
  `TCP_ESTABLISHED` (1), so slot 0 is NULL (`build_IPstates()`). lsof-rs
  refuses the value with the message the man page promises for a protocol
  whose state names are unavailable — `no UDP state names available:
  UDP:Idle` — and exits 1. The same empty stdout; the exit differs. An empty
  name is no crash: the C says `NULL UDP state name in: V` for each and reads
  on (`-s UDP:,,` twice, `-s UDP:^,` once, measured 2026-11-01), as lsof-rs
  does; it crashes at the first name that is not empty, after those lines
  (`-s UDP:,Idle` prints the `NULL` line, then exit 139), where lsof-rs
  prints its refusal once and ends the list there.
- [x] path-unix-socket-with-a-space-found-in-lsof-rs: C-DEFECT, not reproduced
  — item 66. The C reads `/proc/net/unix` with `get_fields(…, ":", …)`, which
  ends a field at a space, a TAB or a `:` (`dnode.c`), so a socket bound at
  `odd/sp ace.sock` has the path `odd/sp` to it: its NAME is cut there, its
  socket file is never `stat`ed, and the path typed in full finds nothing.
  lsof-rs keeps the whole path and finds the socket. Not pinned to a
  fingerprint: the accepted diff is the PID, which differs on every run.
- [x] path-unix-socket-cut-at-a-space-in-the-c: C-DEFECT, not reproduced —
  item 66, the other half: a regular file at the cut path (`odd/sp`) finds
  the socket in the C, by name, and in lsof-rs it does not. Not pinned, for
  the same reason.
- [x] path-unix-socket-with-a-colon-found-in-lsof-rs: C-DEFECT, not reproduced
  — item 66 at a `:`: `odd/c:lon.sock` is `odd/c` to the C. Not pinned: the
  diff is the PID.
- [x] path-unix-socket-cut-at-a-colon-finds-another-in-the-c: C-DEFECT, not
  reproduced — item 66, through a socket: `odd/c` is a socket file, so the
  C's cut path for `odd/c:lon.sock` has its identity, and `lsof odd/c` lists
  both sockets. lsof-rs lists `odd/c`'s alone. Not pinned: the diff holds
  the PID and fd numbers.
- [x] tasks-dash-K-terse-a-row-only-a-task-holds-in-lsof-rs: C-DEFECT, not
  reproduced — item 57. Under `-t`, `print_proc()` (`src/print.c`) sets
  `LastPid` before it looks for a selected file, and a process's own entry
  sorts before its tasks. So when only a task's row is selected (here fixture
  I's thread `t2`, whose cwd is its own), the process's entry sets `LastPid`,
  prints nothing, and the task is then skipped as the same PID. The C prints
  nothing and exits 0, though the same run without `-t` lists the task's row;
  lsof-rs prints the PID. Not pinned to a fingerprint: the accepted diff is
  that PID, which differs on every run.
- [x] mapped-name-with-a-tab-kept-whole-in-lsof-rs: C-DEFECT, not reproduced
  — item 103. The C's `get_fields()` ends a maps path at a TAB, so fixture
  T's `tab<TAB>here` is `…/tab (stat: No such file or directory)`: a cut
  name, `stat`ed as another path, under which a name its owner chose passes
  for another file's (`libssl.so<TAB>x` reads `libssl.so`). lsof-rs keeps
  the whole name, as it keeps a socket's path the C cuts the same way (item
  66). Not pinned: the name holds the run's work directory.
- [x] mapping-named-by-no-path-not-stated-in-lsof-rs: C-DEFECT, not
  reproduced — item 102. The kernel names an io_uring ring
  `anon_inode:[io_uring]`, which is no path; the C `stat`s it relative to its
  working directory, and from fixture RN's `plant/` describes the file
  planted there under that name in the ring's place, `(path dev=…, inode=…)`.
  lsof-rs never `stat`s a name that is no path, and prints `(stat: No such
  file or directory)`, as the C does where nothing is planted. Not pinned:
  the diff holds the planted file's device and inode.
- [x] opt-S-wraps-negative-in-the-c [sha256:47d1ba0b3d0f]: C-DEFECT, not
  reproduced — item 121. `main.c` sums `-S`'s digits in an `int`, so
  4294967295 is -1 and the C warns `-S time (-1) changed to 2`; lsof-rs
  stops the sum at `INT_MAX`, a limit no clock reaches, and says nothing.
  Same listing, same exit.
- [x] opt-S-wraps-to-one-in-the-c [sha256:60270dfe6fb6]: C-DEFECT, not
  reproduced — item 121: 4294967297 is 1 to the C, which warns `(1) changed
  to 2` and times out after two seconds; to lsof-rs it is `INT_MAX`
  seconds, and no warning.
- [x] fh-delay-second-stat-unbounded-in-the-c: C-DEFECT, not reproduced —
  item 118. Fixture FH answers every `stat` of its root after 3 s. The C's
  first timeout (the mount point, at 2 s) leaves `SIGALRM` blocked, so the
  argument's `stat` is waited out and succeeds: `-w` mutes the mount's
  warning and nothing is said. lsof-rs bounds that `stat` too and says
  `status error on {FUSE}/.: Connection timed out`. Exit 1 in both. Not
  pinned: the message holds the run's work directory.
- [x] fh-delay-O-crashes-in-the-c: C-DEFECT, not reproduced — item 119.
  Under `-O` the C `stat`s in-process under `alarm(2)`; the alarm cannot end
  the FUSE wait, and when the `stat` returns at 3 s its handler `longjmp`s
  to a `jmp_buf` no `setjmp` filled: `Segmentation fault`, exit 139. lsof-rs
  waits for the answer, as `-O` documents, and lists. Not pinned: the
  listing holds fixture A's pid.
- [x] exempt-after-plus-d-names-a-device-in-the-c: C-DEFECT, not
  reproduced — item 130. The `-e` comes after the `+d`, so the C's table,
  read at the `+d`, `stat`ed /dev/shm, and `isefsys()` gives fixture EM's fds
  there that mount directory's device and `st_rdev`: DEVICE `0,0` (a
  directory's `st_rdev`, which names no device). lsof-rs keeps `UNKNOWN`, as
  for any `-e` row, which the C prints too when the `-e` comes first. Not
  pinned: the diff holds EM's directory. Row 130 has the other way to the
  same cell, with no `+d`: an earlier mount's directory that reaches the
  `-e` path through a link.
- [x] fh-delay-readlink-timeout-in-the-c: C-DEFECT, not reproduced — item
  120. FH's root holds `lnk -> /etc`, whose `readlink` is answered after 3 s.
  The C's timed-out `readlink` returns 1, which `Readlink()` reads as a
  one-byte target from a buffer nothing filled: the argument becomes
  another path, here the mount point, and `-V` says `no file system use
  located: {FUSE}/lnk`. lsof-rs keeps the component as it is, and the
  `stat` of it times out: `status error on {FUSE}/lnk: Connection timed
  out`. Exit 1 in both. Not pinned: the work directory.
- [x] path-proc-self-is-lsof-in-lsof-rs: C-DEFECT, not reproduced — item 89.
  The C reads `/proc/self` in the child it forks for `Readlink()`, so `lsof
  /proc/self/fd/0` is a status error on that child's pipe, exit 1. lsof-rs
  reads links in a helper process since item 94, and the helper names
  lsof's `/proc/PID` for its own: lsof's stdin, `/dev/null`, which is A's fd
  0, listed, exit 0. Not pinned: the row holds A's pid.
- [x] path-dev-stdin-is-lsof-in-lsof-rs: C-DEFECT, not reproduced — item 89,
  through `/dev/stdin`, a link to `/proc/self/fd/0` that `Readlink()` reads
  as typed. Not pinned: A's pid.
- [x] path-proc-doubled-slash-self-is-lsof-in-lsof-rs: C-DEFECT, not
  reproduced — item 89, spelt `/proc//self/fd/0`: the C's status error is
  on its child's pipe; lsof-rs lists A's `/dev/null`, exit 0. The helper's
  first cut matched `/proc/self` only as spelt so, and read this one as its
  own (item 94's review). Not pinned: A's pid.
- [x] inet-port-wraps-to-none-in-the-c: C-DEFECT, not reproduced — item
  121. The C sums `-i :4294967295`'s digits in an `int`: -1, no port, and
  `incomplete Internet address specification`, exit 1. lsof-rs saturates
  the port, which no socket has, and in OR form lists A. Not pinned: A's
  pid.
- [x] inet-port-range-end-wraps-in-the-c: C-DEFECT, not reproduced — item
  121. `-i :1-4294967295`: the end wraps to -1, below the start, and the C
  says `unacceptable port specification`, exit 1; lsof-rs's saturated end
  is above it, the range is accepted, and A is listed. Not pinned: A's pid.
- [x] inet-octet-wraps-in-the-c: C-DEFECT, not reproduced — item 121.
  `-i @4294967297.0.0.1`: `isIPv4addr()`'s `int` wraps the octet to 1 and
  the C selects 1.0.0.1, listing A in OR form; lsof-rs saturates it, so it
  is no IPv4 address but a host name, refused (`host names are not
  resolved`), exit 1. Not pinned: A's pid.
- [x] rx-back-reference-glibc-misses-a-match [sha256:a9e33e673d8f]: C-DEFECT, not reproduced
  (item 38) — `-c '/(e){0,2}\1/'`. POSIX has a back-reference match
  what its group matched last, and the expression match where any binding
  of its groups gives a match: one pass of `(e)` and `\1` again is
  sleep's `ee`. glibc's `regexec()` does not search every binding (its
  `get_subexp()` and `sift_states_backward()` keep some): it finds no
  match there, and the C says `no command found for regex: (e){0,2}\1`,
  exit 1. lsof-rs finds sleep and says nothing, exit 0 (`-d 999` keeps the
  pids out, so the diff is pinned). Measured against glibc
  2.39 over 7,291 random expressions with a back-reference against short
  commands: glibc misses a match in 140 of them (1.9%), each with the group named under a
  repetition (`(a){0,2}\1` and `aa`, `^(a+)+\1$` and `aaa`).
- [x] rx-back-reference-glibc-finds-a-match-that-is-not-there [sha256:f2fe874d814e]: C-DEFECT,
  not reproduced (item 38) — `-c '/^(.*)(.*)\2\1$/'`. No binding of the
  two groups makes `sleep`, `python3` or `abcdefghijklmno` (each would be
  some string, another twice, and the first again: of even length), but
  glibc's `regexec()` matches the expression against every command: the C
  finds all three and says nothing, exit 0; lsof-rs says `no command found
  for regex`, exit 1 (pid-free, pinned). Not rare on several groups:
  measured, 2 of 1,500 random expressions of starred groups named in
  another order than they open (`^(.*)(.*)a(a*)a\3\2\3$` and `baaab`), 5
  of 300 random expressions of two to six groups against real command
  names (`(.+)([[:alpha:]]+)(.*)(.?)(.*)\4\5\3\2\5` and
  `kworker/u8:2-ev`), and with no star at all: `^(.?)(.?)\2\1$` matches
  `a` and `b`. Each checked against Python's exhaustive `re`, which agrees
  with lsof-rs.
- [x] rx-back-reference-glibc-finds-a-match-in-crcomm [sha256:91d0fa52b601]: C-DEFECT, not
  reproduced (item 38) — `-c '/^(.+)(.*)((.*)*)\2\3\1/'` against
  fixture CR's `crcomm\r`: no binding gives a match (Python's `re` agrees),
  glibc finds one. The C says nothing, exit 0; lsof-rs `no command found
  for regex`, exit 1. Pid-free, pinned.
- [x] rx-back-reference-glibc-segfaults [sha256:12ed45ada920]: C-DEFECT, not reproduced (item 38)
  — `-c '/((a*)\2\2)*a/'` against fixture H's `abcdefghijklmno`:
  glibc's `regexec()` dies of SIGSEGV after some 3.5 s, and so does the C
  (exit 139, nothing printed). lsof-rs finds the match (no pass of the
  group, and H's `a`) and says nothing, exit 0. The parity review's random
  runs hit about 30 such expressions (`a\|\(\(a*a\{0,2\}\)\2\{2\}\)*a`
  under `b` among them), each a back-reference inside a repetition; a
  process named `a` gives the same. Pid-free, pinned.
- [x] rx-every-matching-expression-is-located: C-DEFECT, not reproduced —
  item 13, for `-c /regex/` as for `-c name`: `is_cmd_excl()` marks the
  first expression that matches and returns (`CmdRx[i].mc = 1; … return
  (0);`), so with `-c /sle/ -c /sleep/` the second is `no command found for
  regex: sleep` and the run exits 1 although `sleep` matched both. lsof-rs
  marks every expression a command matches. Not pinned: A's pid.
- [x] nss-compat-asking-itself-crashes-the-c [sha256:cc33747ff987]: C-DEFECT, not reproduced
  (row 39) — `-u root` under `passwd: compat` and `passwd_compat: compat`,
  the password file opening with `+`: glibc's `compat` source asks
  `passwd_compat`'s sources for each `+` account, itself among them, until
  the stack is gone, and the C dies (SIGSEGV, exit 139, nothing printed; on
  printing USER too). lsof-rs does not ask glibc where nsswitch.conf has
  that shape, and reads the file as it did before it asked glibc, a `+`
  line as with no NIS: `can't get UID for root`, exit 1.
  Pid-free, pinned.
- [x] names-multi-host-with-two-addresses: C-DEFECT, not reproduced (item
  38) — `-i @r38multi` under `multi on`, where the name has two addresses.
  `enter_nwad()` enters one `struct nwad` for each address of the `hostent`
  with the one copy of the argument (`nc = *n`, `arg.c:1650-1700`), and
  `lsof_destroy()` frees it once for each (`lib/lsof.c:791-796`, `CLEAN(np->arg)`):
  glibc ends the run with `double free or corruption (fasttop)` and SIGABRT
  (exit 134), after the listing was written but, into a pipe, before it was
  flushed, so nothing is listed. lsof-rs lists fixture B's two sockets, which
  the name's second address selects, and exits 0. Not pinned: B's pid and
  ports.
- [x] names-multi-localhost: C-DEFECT, not reproduced (item 38) — the same
  for `-i @localhost` under `multi on`: glibc's IPv4 lookup reads the hosts
  file's `::1 localhost` line as 127.0.0.1 too, so the name has that address
  twice, and the C aborts as above. This is every host whose `/etc/host.conf`
  says `multi on` (Debian's and Ubuntu's do) and whose hosts file names
  `localhost` on both loopback lines. Not pinned: B's pid and ports.
- [x] inet-protocol-port-list-frees-twice-in-the-c: C-DEFECT, not reproduced
  (item 38) — `-i TCP:22,1x`. `enter_network_address()` enters one `struct
  nwad` for each port entry with the one copy of the protocol's name
  (`n.proto`), as it does with the argument for a name of two addresses
  (`names-multi-host-with-two-addresses`), and it is freed once for each:
  after `unacceptable port specification in: -i TCP:22,1x` and the usage,
  glibc ends the C with `free(): double free detected in tcache 2` and
  SIGABRT (exit 134). lsof-rs says the same line and exits 1. The same
  defect ends the C after a listing it has written (`-i TCP:1,2`, `-i
  TCP@127.0.0.1:1,2`, `-i UDP:ntp,ssh`: exit 134 where glibc's allocator
  notices, which depends on what else the run allocated; the listing itself,
  read unbuffered, is lsof-rs's line for line).
- [x] plus-m-file-a-pipe-with-a-writer: DECISION (row 153) — a mount
  supplement on a pipe or FIFO that has a writer (`printf '/proc 0x15\n' |
  lsof -e /proc +m /dev/stdin`): the C's `fopen()`/`fgets()` read it to the
  writer's close and take `/proc`'s device (`assuming dev=0x15`, measured
  2026-11-14); lsof-rs refuses every FIFO and pipe unread, `error reading
  /dev/stdin`, then `assuming dev=0`, because such a read has no bound but
  the writer's (one with no writer holds the C for ever).
- [x] repeat-tz-fifo-with-no-writer-holds-the-c: DECISION (row 152, the
  user's choice of 2026-11-18: "3 SECONDS") — `/etc/localtime` a FIFO with
  no writer and `TZ` unset: the C's `localtime()` opens it with a blocking
  `fopen()` and waits for a writer for ever (measured: killed at the case's
  limit, nothing printed); lsof-rs opens it without blocking, `poll()`s for
  3 seconds in all, takes it as unreadable, as glibc takes a file that ends
  short, and prints its marker in UTC named `UTC` (`UTC+0000`). It can
  differ from the C only where the C would still be waiting.
- [x] plus-m-file-empty-crashes-the-c: C-DEFECT, not reproduced (row 153)
  — a mount supplement that holds no line kills the C at its first lookup,
  exit 139 (measured: an empty file and `/dev/null`, under `-b`, where every
  mount is looked up): `getmntdev()` reads the file only while `MSHash` is
  NULL, allocates the buckets only for a line, and then walks them. lsof-rs
  reads an empty file as one that names no mount (each mount not `stat`ed
  is `assuming dev=… for DIR from F`, and kept), and never opens a device
  (`/dev/null` is `error reading /dev/null`). Not pinned to a fingerprint:
  the diff holds the fixture's PID and directory.
- [x] json-sockets-inet: C-DEFECT, not reproduced (row 134) — an Internet
  row's JSON object has `"name"`, the `-F n` text under `-n -P`
  (`127.0.0.1:P`, or `local->remote`; since 2026-11-14 numeric whatever
  `-n` and `-P` say, and nothing looked up for it, as the C looks nothing
  up under JSON, row 154), where the C prints none: `json_print_file()` prints
  `Lf->nm` (`print.c:1991`), which the inet path leaves NULL, the address
  being composed later by `printname()`. Lsof.8 says JSON follows `-F`, and
  `-F n` prints the address. Every other key matches
  (`json-sockets-inet-fields`). Not pinned: the rows hold B's pid, inodes
  and ports.
- [x] json-sockets-states: C-DEFECT, not reproduced (row 134) — fixture S's
  TCP and UDP rows, as `json-sockets-inet`. Not pinned: S's pid and ports.
- [x] json-tcp-info-Tq-default: C-DEFECT, not reproduced (row 134) — as
  `json-sockets-inet`; the case is there for `-T q` leaving default JSON's
  `tcp_info` whole, which matches. Not pinned: B's pid and ports.
- [x] json-udplite: C-DEFECT, not reproduced (row 134) — UDPL's two
  UDP-Lite rows, as `json-sockets-inet`; their `tcp_info` (queues, never a
  state) matches (`json-udplite-fields`). Not pinned: UDPL's pid and ports.
- [x] json-hostile-name: C-DEFECT, not reproduced (row 135) — fixture A's
  fd 4 holds DEL and U+009B, which the C's `json_puts_escaped()` writes raw
  (`print.c:103-146`) and lsof-rs as `\u007f` and `\u009b`; a decoder reads
  the same string. Not pinned: the line holds A's pid and work directory.
- [x] json-hostile-command-ascii: C-DEFECT, not reproduced (row 135) —
  fixture C's command holds DEL, as `json-hostile-name`. Not pinned: C's pid.
- [x] json-hostile-command-non-ascii: C-DEFECT, not reproduced (row 135) —
  fixture D's command holds DEL and U+009B, as `json-hostile-name`. Not
  pinned: D's pid.
- [x] json-non-utf8: DECISION (row 93) — fixture X's command, socket path and
  mapped file are not UTF-8: the C writes the raw bytes (0xff, 0xfe), so its
  output is not valid UTF-8 and so no JSON; lsof-rs writes U+FFFD and stays
  valid. Not pinned: X's pid and inodes.
- [x] startup-no-proc-plus-d-no-such-directory [sha256:7ac2aec47b08]: DECISION (row 175) — with
  no `/proc` (a tmpfs over it) and a `+d` of what is no directory, the C's
  child, a fork, `stat`s it, and the C says `WARNING: can't
  stat(/nonexistent-lsof-rs): No such file or directory` and ends in its
  usage, before it reads any mount table. lsof-rs's helper is
  `/proc/self/exe`, which is not there; it makes no bounded call without
  one (never in its own process, which could hang where the C would time
  out), and ends where the C ends every run that gets as far as the table,
  `can't fopen(/proc/mounts, "r"): No such file or directory`. Exit 1 in
  both, nothing listed.
- [x] startup-descriptor-limit-leaves-four: OPEN (row 176) — under `ulimit
  -n 7` four descriptor numbers are free, which the C's child's two pipes
  take, and the C goes on: the file no process holds is not found, exit 1,
  nothing said. lsof-rs's helper is started with `/dev/null` as its stderr
  (row 123), a fifth descriptor, and the run ends `can't open pipes: Too
  many open files`, exit 1. With a limit of 6 both say that
  (`startup-descriptor-limit-leaves-three`), with 8 neither does
  (measured). Not pinned: the C reads the
  mount table, which lsof-rs never gets to, and on a host with a mount its
  user cannot `stat` the C's side holds that host's warnings.
- [x] own-rows-descriptor-numbers [sha256:36021e1dc65d]: DECISION (rows 123,
  166) — lsof's own descriptors, listed by itself as PID 1 of a PID
  namespace (`-F fatn`, so no device or inode). The rows are the same in
  both, `/proc`, `/proc/1/fd` and the two pipes to the process that makes
  the bounded calls; their numbers differ where those pipes are. The C
  forks its child while it reads `/proc/mounts`, which is its descriptor 3
  then, so its pipes are 5 and 6 and `/proc/1/fd` is 4; lsof-rs starts its
  helper with nothing else open, so its pipes are 4 and 5 and `/proc/1/fd`
  is 6. `/proc` is 3 in both, and with a path argument, which starts the
  C's child first too, all four numbers are the same
  (`own-rows-name-the-proc-file-system` MATCHes); under `-b` and `-O` no
  helper starts, and both have `/proc` at 3 and `/proc/1/fd` at 4.
- [x] pidns-outer-proc-epoll-crashes-the-c [sha256:b50f8ac36196]: C-DEFECT,
  not reproduced — row 164. Run in a PID namespace whose `/proc` is still
  the host's (`unshare -p -f` with no `--mount-proc`), the C looks for its
  own descriptors under `/proc/<getpid()>`, which names another process
  there, takes fdinfo for unavailable (`OffType` unknown, `dproc.c:638-664`)
  and reads none. `process_id()` then "clears" its fdinfo record with
  `fi.tfd_count = -1` (`dproc.c:1226`), a `size_t`, so `fi.tfd_count > 0`
  holds for the first eventpoll it meets and `snp_eventpoll()` sorts an
  array it never filled, 2^64-1 long (`dproc.c:1296-1300, 1902`): SIGSEGV,
  exit 139, nothing printed, on fixture G's eventpoll here and on any host
  with one. lsof-rs lists nothing for fd 999 and exits 0.
- [x] pidns-outer-proc-c-drops-dash-o [sha256:8c6c28ef51f8]: DECISION (row
  164) — there the C says `WARNING: can't report offset; disregarding -o.`
  and drops `-o` (`dproc.c:657-664`). lsof-rs reads fdinfo whatever
  `getpid()` names and keeps `-o`: nothing on stderr. Same (empty) stdout
  and exit.
- [x] pidns-outer-proc-c-reads-no-fdinfo [sha256:e6870cc5cf96]: DECISION (row
  164) — and with no fdinfo the C has no offset for a FIFO (fixture A's fd
  6): `-F falto` ends at `tFIFO`, where lsof-rs prints `o0t0`, what both
  print on a host run. The same holds for the offsets of every descriptor,
  the file flags (`+f g`), and an eventfd's, a pidfd's and an eventpoll's
  identity in NAME, each of which the C leaves out there.
- [x] startup-descriptor-limit-leaves-four-exempt: OPEN (row 176) — the
  same limit of 7 with `-e /proc`: the C forks for the `Readlink()` of the
  exempted path before it reads the mount table, and lists lsof's working
  directory, exit 0; lsof-rs says `can't open pipes: Too many open files`,
  exit 1. Not pinned: the oracle's row holds a fixture's pid and inode.
- [x] startup-descriptor-limit-leaves-four-plus-d: OPEN (row 176) — the same
  with `+d /`: the C goes on, finds no row of `-a -p A -d cwd` under `/`
  and says nothing, exit 1; lsof-rs says `can't open pipes: Too many open
  files`, exit 1. Not pinned: on a host with a mount its user cannot
  `stat`, the C's side holds that host's warnings.
- [x] startup-mount-table-a-fifo-holds-the-c: DECISION (row 175) — a FIFO
  where `/proc/mounts` should be (a tmpfs over `/proc`): the C's `fopen()`
  waits for a writer for ever and is killed at the case's limit; lsof-rs
  opens the table without waiting, refuses the FIFO, and ends `can't
  fopen(/proc/mounts, "r"): No such device or address`, exit 1, at once.
  Not pinned: the oracle's side is the runner's timeout marker.

## Fixed by reading `-c /regex/` in the locale (2027-01-01)

Rows 38 and 183. The C calls `setlocale(LC_CTYPE, "")` and no more, so its
`regcomp()` and `regexec()` read the expression and the command in the
charset `LC_ALL`, `LC_CTYPE` or `LANG` names; lsof-rs read UTF-8 in every
locale, and `/^caf.$/` listed `café` under `LC_ALL=C`, where the C lists it
for `/^caf..$/`.

**What changed.** Under any locale but a UTF-8 one of the usual kind, each
character of the expression and of a command, its classes and its upper case
are what the C library says (`lsof-ctype`), and the expression is read by
glibc's rules for such a locale (`posix_regex/local.rs`) and run by lsof-rs's
own engine. Of glibc 2.39's 348 UTF-8 locales, 326 have the classes and cases
of `C.UTF-8`; six Turkic ones (`tr_TR`, `az_AZ`, `ku_TR`, …) put `i` in upper
case as `İ`, and sixteen Ethiopic ones have U+1361 as a space: those 22 are
asked too. Under plain UTF-8 the reading is as before, but for an expression
with `\b`, `\B`, `\<` or `\>`, which is now read the same way: beside a byte
that is no character glibc takes the byte's number for the character's, and
so does lsof-rs.

**Measured** against glibc 2.39, `regcomp()` and `regexec()` as lsof calls
them, 3,000 and 4,000 random expressions against 200 commands in each of 28
locales: C, the 8-bit charsets (ISO-8859-1, -2, -5, -6, -7, -8, -9, -13, -15,
KOI8-R, KOI8-U, CP1251, TIS-620, GEORGIAN-PS, ARMSCII-8), the multibyte ones
(EUC-JP, EUC-KR, EUC-TW, BIG5, BIG5-HKSCS, GB18030, GBK, GB2312, SHIFT_JIS),
`C.UTF-8`, `tr_TR.UTF-8` and `am_ET.UTF-8`; the 1,500 expressions of row 38
under C and `tr_TR.UTF-8`; and the C lsof itself, 20 expressions on nine
processes under ten locales: 200 of 200 the same (`-F c`). FreeBSD: row 183.

**Not the same, each measured:**

* **C-DEFECT, not reproduced: `i`, where an upper case is longer or shorter.**
  glibc looks for the first byte of a match at the offset the character had
  before it grew (`re_search_internal()`'s `fastmap`, `re_string_byte_at(…,
  offset)`), so under `tr_TR.UTF-8` `/b/i` does not find `b` in `ib `, and
  under GB18030 `/0/i` finds the `0` inside `É`'s four bytes. With the
  `fastmap` taken away glibc finds all but 11 of 246 such matches. lsof-rs
  finds them. It takes a command with such a character: under Turkish UTF-8
  that is any with an `i`. In the same way the final sigma is not found by
  `/ς/i` under ISO-8859-7 (its upper case's lower case is `σ`), and is here.
* **C-DEFECT, not reproduced: a word operator in a repeated group**
  (`/^(\b[a-k]){2}$/` matches `bi` in glibc), in every locale, UTF-8 before
  this change too.
* **A byte of an expression that only begins a character, beside a word
  operator** (`/\xc5\B/` against `Ÿ`): glibc asks the expression's byte
  whether a word goes on, lsof-rs the command's character.

## Fixed after the two reviews of the start-up work (2026-11-21)

Two independent reviews of the work below (one of parity, about 27,000
paired runs; one of safety) found no memory unsafety and no regression
against the C, and these, each now fixed or recorded as measured:

* **A FIFO at `/dev/null` held lsof-rs** (the parity review's 1; row
  123). The C opens `/dev/null` once, `O_RDWR`, which never waits on a
  FIFO, and lists. lsof-rs's helper had std's `Stdio::null()` as its
  stderr, an open for writing alone, which waits for a reader for ever:
  every run that started the helper hung (`rc=124`). Now the helper's 2 is
  `/dev/null` opened read and write (`safefs::dev_null`), `2u` in lsof's
  own listing of it; a FIFO there lists as the C does, and a directory, a
  dangling link, a link loop or a socket ends every run in silence, exit 1,
  in both (`tests/startup.rs`, `startup-dev-null-*`, mode `su-null`).
* **The C's probe for offsets, and its two warnings** (the parity review's
  2): row 177. lsof-rs made no probe, so with no `/proc`, under a
  descriptor limit of 4, or with a root it may not open, it said neither
  line and listed offsets and flags the C disregards.
* **A FIFO or a device at `/proc/mounts`** (the safety review's LOW-1, and
  the C's own memory growth found measuring it): row 175. The round-1 fix
  had added a blocking open of the table in lsof's own process where the
  helper cannot start, a wait where its parent said `can't fork` at once;
  the table's own read already waited. Every open of the table is now
  `O_NONBLOCK`, a FIFO is refused, and a device with a byte to give is
  refused after one read of one byte. THREAT-MODEL §2 says what is bounded
  where `/proc` is not procfs and what is not.
* **The last fallback ended at the soft limit** (the safety review's
  LOW-3): row 170. A descriptor opened under a higher soft limit kept its
  number when the limit was lowered, and stayed open (15,000 under 1,024,
  measured). The sweep now runs from 3 below 1,048,576 whatever the limit
  is; `getdtablesize()`, its `unsafe` block and the floor of 53 went with
  it.
* **The constructor tripwire counted** (the safety review's MEDIUM-1). It
  accepted two or three `.init_array` entries, so on musl an added
  constructor passed. `tests/startup.rs` now resolves each entry to its
  symbol and holds it to an allow-list per C library, refuses a
  `.preinit_array` and `.ctors`, and holds the shared objects the binary
  asks for to the C library's own and `libgcc_s` (THREAT-MODEL §2 says
  what it does not see). An instrumented build fails it, and its message
  says so and that it is not to be loosened.
* **`startup::Kernel` could be made without `unsafe`** inside `startup` (a
  hardening note): it is in a module of its own now, whose private field
  leaves `Kernel::at_start` the one way to make one.
* **Rows 175, 176 and the start-up section were inexact** (the parity
  review's 3, 5, 7, 8, 9; the safety review's LOW-2 and INFO notes):
  corrected in place. Rows 178 and 179 record what the reviews found next
  to it: a process or address-space limit that leaves the C room for its
  one child and lsof-rs none for its helper and reader thread (OPEN), and
  an allocation that fails, which the C reports and Rust's allocator turns
  into `SIGABRT` (OPEN, pre-existing).

**What the gate gained.** `tests/startup.rs`: 21 tests (from 12): a FIFO
for `/dev/null`, the shapes that end a run in silence, the helper's `2u`,
the probe with no `/proc` (23 argument sets), under a limit of 4, refused
by `strace`, and in a pid namespace with the outer `/proc`; a FIFO and a
device for the mount table, each under a time limit and 256 MiB of address
space; the sweep past a lowered limit (`strace --seccomp-bpf`, `ENOSYS` for
`close_range()` and `ENOENT` for the constructor's own `openat()`); the
tripwire by symbol. Unit tests: `offtype.rs` (3), `args.rs`
`where_no_offset_can_be_told_dash_o_and_plus_f_are_disregarded`,
`mounts.rs` `a_table_that_is_no_file_is_not_waited_on`, `safefs.rs`
`the_helpers_stderr_is_dev_null_read_and_write`, lsof-sigpipe's sweep and
empty-listing cases (3). The differential: five `su-*` modes more
(`su-null`, `su-fifomounts`, `su-noroot`, `su-self-pipe`, `su-self-sock`)
and 33 cases, `startup-dev-null-*`, `startup-no-proc-*` (offset and
flags), `startup-probe-under-a-limit-of-*`, `startup-root-not-opened-*`,
`startup-own-rows-no-handed-pipe`/`-socket`,
`startup-handed-socket-is-no-internet-file`, and three ledgered
(`startup-mount-table-a-fifo-holds-the-c`,
`startup-descriptor-limit-leaves-four-exempt` and `-plus-d`).
`mutants/audit-startup.toml`: 30 mutants more, 78 in all, all killed (26
by lsof-sigpipe's unit tests, 19 by lsof-cli's, 27 by `tests/startup.rs`
and `tests/arguments.rs`, 6 by the backend's): the rules of this round and
those the parity review found without a mutant (the `-d` mixture's range,
`close_range()`'s flags, the name's NUL cut, `fd_named`'s overflow,
`unopenable`'s table); three of round 1's, about the sweep's end,
rewritten for the new rule. Four mutants of earlier files re-anchored
(`freebsd-f2.toml`'s two and `mounts.toml`'s two, each killed again).

## Fixed by starting as the C starts, and four smaller rows of the options audit (2026-11-21)

Rows 170 to 175, found by the read-only audits of 2026-11-21 (about 4,500
command lines on options and usage, about 28,000 on selection, each run
beside the C lsof 4.99.6), reproduced on the tree before the fixes and
measured again after them. The user's rule is the one that decides each:
everything operates like the C version, and safety first, with `unsafe` in
a small audited crate alone.

**What the C does first** (`src/main.c:173-183`), before it reads an
option:

```c
closefrom_shim(ctx, 3);
while (((i = open("/dev/null", O_RDWR, 0)) >= 0) && (i < 2))
    ;
if (i < 0)
    Error(ctx);
if (i > 2)
    (void)close(i);
(void)umask(0);
```

* **170, the descriptors it was handed.** Every descriptor from 3 up is
  closed. `closefrom_shim()` (`lib/misc.c:215-250`) is `closefrom(3)` where
  the C library declares it (`HAS_CLOSEFROM`: FreeBSD, and the autotools
  build on glibc 2.34 and later, whose `closefrom()` is `close_range(3, ~0U,
  0)`: measured with `strace` on the oracle); else `close_range(low, MaxFd -
  1, 0)`, else a walk of `/proc/self/fd` that closes each entry from `low`
  up but the directory's own, else `close()` of every number below `MaxFd`
  (`getdtablesize()`, 53 at least). So a file only lsof itself was handed
  is open in no process when the listing is made: `lsof FILE 9<FILE` prints
  nothing and exits 1, `-t` prints no pid, `-V` says `no file use located`,
  `lsof /dev/fd/9` is a status error on `/proc/PID/fd/9`, and lsof's own
  rows hold nothing from the shell that started it. lsof-rs kept them,
  because closing a descriptor is `unsafe` and the crates that could have
  done it forbid that: it listed itself, and its helper, which the `exec`
  handed them on to (two rows, two pids, exit 0); a reader waiting for the
  end of a pipe lsof had been handed waited on a killed helper for as long
  as a file system did not answer; the numbers they took counted against
  lsof's descriptor limit (`exec 3</dev/null 4</dev/null; ulimit -n 8; lsof
  -a -d cwd -p $$` lists in the C and was `can't open pipes: Too many open
  files`); and for `+m /dev/fd/9` alone it followed the name's links to
  tell that the C would find none (row 153's review).
* **171, `/dev/null`.** It is opened, read and write, until the descriptor
  that comes back is 2 or more: each of 0, 1 and 2 that was closed is
  `/dev/null` afterwards (`0u CHR 1,3 … /dev/null` in lsof's own rows, `RW,LG`
  under `+f g`), a descriptor past 2 is closed again, and where the open
  fails the run ends there: `Error()` (`lib/misc.c:778`) is `exit(1)` with
  nothing said. That is before `-v`, `-h` or a letter that is no option is
  looked at, so with a `/dev` that has no `null`, a `null` its user cannot
  write, or no descriptor left for it (`ulimit -n 3` with stdin closed)
  every run prints nothing and exits 1. lsof-rs had no such step: it
  printed its version (exit 0), listed under `-b` (exit 0), said `can't
  fork: No such file or directory` or `Permission denied` where its helper
  wanted `/dev/null` for stderr, and `can't fopen(/proc/mounts, "r"): Too
  many open files` under the limit; and with a standard descriptor closed
  as well it died of `SIGABRT` (exit 134), since the Rust runtime's own
  start-up puts `/dev/null` on a closed 0, 1 or 2 and aborts where it
  cannot.

**What lsof-rs does now.** Both steps, in the C's order, in the
`.init_array` constructor `lsof-sigpipe` already had (the crate reads the
inherited `SIGPIPE` disposition there, row 36): the one crate of the
workspace's own that allows `unsafe` on Linux, and the one point where
closing a descriptor the program did not open is sound, because nothing
of the program has run yet (below). lsof-core, lsof-cli and
lsof-backend-linux keep `#![forbid(unsafe_code)]`, and no crate was added
(`libc =0.2.190` was that crate's dependency).

* The close (`startup::close_from`): on Linux the raw `close_range(3, ~0U,
  0)` (`libc::syscall(SYS_close_range, …)`, as the C's shim calls it: no
  glibc 2.34 is needed, and the last number is glibc's own); where that
  fails (a kernel before 5.9, a seccomp filter that refuses the call) the
  walk of `/proc/self/fd`, read with `getdents64(2)` into 4,096 bytes on
  the stack and parsed by safe code that reads nothing outside what the
  kernel wrote; where that cannot be opened either, `close()` of every
  number from 3 below **1,048,576** (the kernel's default `fs.nr_open`),
  whatever the descriptor limit is (since the reviews, below: it had ended
  at `getdtablesize()`, 53 at least): a DECISION, the one place the three
  differ. glibc's `closefrom()` aborts there, and only there: where
  `close_range()` alone fails it walks `/proc/self/fd` as lsof-rs does,
  and it aborts where it cannot open that directory (measured on the
  oracle with `close_range()` made to fail and a tmpfs over `/proc`:
  `*** closefrom failed to close a file descriptor ***: terminated`,
  `SIGABRT`, exit 134, where lsof-rs goes on to `can't fopen(/proc/mounts,
  "r")`, exit 1); the shim's loop, which a build without `HAS_CLOSEFROM`
  runs, goes to the soft limit whatever it is (2^30 under some container
  runtimes: a thousand million `close()` calls), and without `/proc` lsof
  lists nothing in any case. On FreeBSD, `closefrom(3)`, the C's own call
  there (from source; not yet run on a FreeBSD host).
* The loop (`startup::open_standard`): `open("/dev/null", O_RDWR)` (with
  `O_LARGEFILE`, which the C's `open()` adds where it is not implied), kept
  on 0, 1 and 2, closed past 2, and `_exit(1)` where it fails: nothing of
  the program has run, so there is no stream to flush and no handler to
  run. The `umask(0)` that follows in the C is not made: lsof-rs creates no
  file.
* Measured after, each the same in both, pids aside: `lsof FILE 9<FILE`
  (and `3<`, and seven at once), `-t`, `-V`, `/dev/fd/9`,
  `/proc/self/fd/9`, `+m /dev/fd/9`; lsof's own rows with stdin, stderr or
  both closed, and their `+f g` flags; `ulimit -n 1`, `2`, `3` and `4` with
  stdin closed, and `3` with stdout or stderr closed; a tmpfs over `/dev`
  under `-v`, `-h`, `-W`, a listing, `-b -w`, `-i` and a path, and under
  `-v` and a listing with stdin, stderr or both closed as well; a
  `/dev/null` of mode 0444 as uid 65534; and, with
  `close_range()` made to fail (`strace -e inject=close_range:error=ENOSYS`),
  the same `openat("/proc/self/fd")`, `getdents64()`, `close(3)`, `close(4)`,
  `close(9)` glibc's fallback makes.

**Why it is sound there, and what else was thought through.**

* *No object owns a descriptor yet.* A `.init_array` function runs before
  `main`, so before the Rust runtime's initialisation and before any code
  of lsof-rs or a crate it links. Closing a descriptor by number is unsound
  where a `File`, a socket or an `OwnedFd` holds it (it would next close,
  or read, whatever was opened at that number since); at that point none
  exists. The one way to reach the calls is a value
  (`startup::Kernel`) whose constructor is an `unsafe fn` with that
  contract, called once, in the constructor.
* *Other constructors.* The binary's `.init_array` holds three entries on
  glibc, identified by their relocations: the C start-up files'
  `frame_dummy`, std's `ARGV_INIT_ARRAY` (it stores `argc` and `argv`, and
  opens nothing) and this one; two on musl, the start-up files'
  `__do_init` and this one (std has no entry there); there is no
  `.preinit_array`. `tests/startup.rs`
  (`the_binary_has_no_constructor_the_safety_argument_does_not_name`)
  resolves each entry to its symbol and holds it to that list (since the
  reviews, below; it had counted entries). A shared object loaded
  before the program (libc, a preloaded library) has run its own
  constructors by then, and what one of them opened and kept from 3 up is
  closed, as the C closes it: its `closefrom()` comes after every
  constructor too.
* *No allocation, no panic, no Rust I/O.* The steps are safe code over a
  trait of seven system calls: no index, no arithmetic that can overflow
  (the release build's overflow checks have nothing to trip on), no
  formatting, a buffer on the stack, and the reading of a directory entry
  bounded by the bytes read. The same steps run in the unit tests over a
  descriptor table of the tests' own.
* *The helpers.* The Linux helper is lsof re-executed, so the constructor
  runs in it too: it is given two pipes and `/dev/null` on 0 to 2 and
  nothing above on purpose (std opens its own descriptors close-on-exec),
  so the close finds nothing and the loop opens and closes one descriptor.
  The C's child keeps nothing either (`closefrom_shim(ctx, 2)`,
  `lib/misc.c:345`). FreeBSD's helper already called `closefrom(3)` itself
  (row 144); the call is kept, and should find nothing now (from source:
  the FreeBSD half has not yet been run). lsof-rs starts no other
  process.
* *Test binaries.* The constructor is in the two test binaries whose link
  takes the crate's object in (measured with `strace`: the unit tests of
  `lsof-cli/src/main.rs` and of `lsof-sigpipe`), and in no other, nor in a
  fuzz target. A plain `cargo test` hands a test binary 0 to 2 alone
  (measured), so nothing is closed there; under a `make` jobserver the
  test binary gets the jobserver's pipe on 3 to 6 as well (measured by the
  review), and closes it, harmlessly. One whose `/dev/null` cannot be
  opened exits 1 with no message. Under miri, which runs constructors and has none of the
  calls, it does nothing, as before.
* *valgrind, sanitizers.* `valgrind lsof -b …` runs as before: valgrind
  keeps its own descriptors out of the client's reach, and the C makes the
  same `close_range()` under it. (A run that needs the helper says `can't
  fork: No child processes` under valgrind, before this change as after:
  `/proc/self/exe` is valgrind's tool there.) A sanitizer's or a profiler's
  runtime that kept a descriptor open from a constructor of its own would
  lose it in the C too (the review measured ASan's log, ld.so's
  `LD_DEBUG_OUTPUT` and `libmemusage.so`: closed in both). The one Linux
  job that builds with a sanitizer, `fuzz`, builds targets that do not
  link the constructor.
* *musl.* The same code: the calls are `syscall(2)` numbers and four libc
  functions musl has; a static-pie musl build was run through the start-up
  cases (the same results).
* *The harnesses.* No wrapper hands either binary a descriptor from 3 up
  on purpose: the kit's runner starts each side with every other
  descriptor closed, and each mode of `mt-wrap.sh` (`table`, `passwd`,
  `noetc`, the `names` ones, `nomounts`, `nfs`, `mqueue`, `wr-*`, and the
  `tz-*` ones with their jobs and lease holder) was run around a stand-in
  that lists what it was started with: 0, 1 and 2 in each.
* *Windows.* No constructor, nothing closed: the crate is an empty shell
  there, as it was.

**The emulation that went.** `lsof_backend_linux::note_inherited_fds` and
`mounts.rs`'s `names_an_inherited_fd`, which listed the descriptors lsof
had been started with and followed a `+m` name's links to see whether it
led to one, with their unit test and three mutants (`plus4-fix.toml`):
`access("/dev/fd/9")` is `ENOENT` now because the descriptor is closed.
`tests/arguments.rs` `a_supplement_through_an_inherited_descriptor_is_none`
is unchanged and passes for that reason; `no_helper_no_run` no longer
computes its limit from what the test binary was handed (`ulimit -n 6`
leaves three numbers free, whatever was).

**The four smaller rows.**

* **172, `+m m` and `access(2)`.** The C asks `is_readable()` first
  (`lib/misc.c:990-999`: `access(path, R_OK)`, the **real** user's and
  group's rights; `dmnt.c:178`), says `WARNING: access m: ERR` where it
  fails, and only then opens the file, saying `can't open(m): ERR` of an
  `fopen()` that fails (`dmnt.c:192`). lsof-rs `stat`ed and opened it as
  its effective user, and called an open refused for `EACCES` or `ENOENT`
  an access warning. Where the two users differ (a setuid installation,
  which THREAT-MODEL §3 says lsof-rs is never given but nothing enforces; a
  wrapper that sets the effective uid alone) that read a file its caller
  could not, and quoted its lines back in `m line N: no path: "…"`, or took
  devices from it; and the other way round it said the wrong words.
  Measured with a file of mode 0600 and `setpriv --ruid 65534`: the C
  `WARNING: access m: Permission denied`, lsof-rs the file's two lines;
  with `--euid 65534`: the C `can't open(m): Permission denied`, lsof-rs
  `WARNING: access`. Now `mounts.rs` asks rustix's `access(path, READ_OK)`
  (a safe call; rustix's `fs` was a dependency) before anything else, and
  every failure after it, of the look at what the file is or of the open,
  is `can't open(m): ERR`. What stays lsof-rs's own is row 153's: a FIFO,
  a pipe or a device is `error reading m`, unread.
* **173, the `-d` mixture's item.** `enter_fd_lst()` formats `^` and the
  name into `char buf[256]` with `snpf(buf, sizeof(buf) - 1, "%s%s", …)`
  (`src/arg.c:707, 720-732`), which keeps 254 bytes: `lsof -d 5,^aaa…` of
  300 `a`s says `exclude in an include -d list: ^` and 253 of them, a line
  of 291 bytes. lsof-rs quoted all 300 (338). Now the item is cut to 254
  bytes, `^` counted, and then escaped (row 122): a character the cut
  divides is the bytes of it that are left, each `\xNN`, where the C
  prints them raw.
* **174, a letter of several bytes.** The loops over the letters of `-F`,
  `-T`, `-x` and `-f`/`+f` read a byte at a time (`for (; *GOv; GOv++)`,
  `src/main.c:413-466, 498-546, 905-936, 963-976`) and say `%c` of each
  they do not know, so `lsof -F é` is two lines, `unknown field: ` and the
  byte 0xc3, then 0xa9, and `-F 日本` six. lsof-rs said one line a
  character, `unknown field: é`. Now a character past ASCII among those
  letters is one error a byte, each shown `\xc3` (row 122: the C prints the
  byte raw), in the value's order among the letters the option knows; a
  byte that is no character was one line already (row 92). An option
  letter itself (`-é`) was a line a byte since 2026-11-02 (row 149), and
  `-c /x/é` since row 38.
* **175, no `/proc`.** The C's child is a fork (`doinchild()`,
  `lib/misc.c:297`), which needs no `/proc`: with a tmpfs over it, `lsof
  PATH`, `lsof +d DIR` and `lsof -e /proc` fork, go on, and end where they
  first read the mount table, `can't fopen(/proc/mounts, "r"): No such
  file or directory`, exit 1 (`dmnt.c:391-397`). lsof-rs's helper is
  `/proc/self/exe` (row 123), which is not there: `can't fork: No such file
  or directory`. Now, where no helper can be started for a reason a fork
  would not have had (any but `EAGAIN`, `ENOMEM`, `EMFILE` and `ENFILE`,
  which are the C's own `can't fork` and `can't open pipes`) and the mount
  table cannot be opened either, the run ends with the table's line
  (`safefs::no_helper`). See "What stays open".

### What stays open

* **175, where the C does not reach the table.** With no `/proc`, the C's
  child still answers, so what it says before the table is read, or
  instead of reading it, is the C's alone: `+d /nonexistent` is `WARNING:
  can't stat(/nonexistent): No such file or directory` and the usage, `+d
  FILE` is `WARNING: not a directory: FILE`, an argument that is a link
  loop is `too many (> 20) symbolic links in readlink() path: P` and exit
  1, `-e FS -W` says `illegal option character: W` before the table's
  line, `+d NODIR -W` its warning and the usage, and `-w +d NODIR` its
  usage alone (all measured; `+d DIR -W` is the same in both, the C
  ending at the table at `+d`). lsof-rs has no helper to ask, and ends at
  the table's line in each. And a `/proc` that is no procfs but holds a
  `mounts` file (a chroot with a copied one): the C reads it, finds no
  process and lists nothing; lsof-rs says `can't fork: No such file or
  directory`. A **DECISION**: lsof-rs makes no bounded call without its
  helper, never in its own process, where a path on a file system that
  does not answer would hold the run for ever and the C's would time out
  (row 94); and it starts the helper from nothing but `/proc/self/exe`
  (THREAT-MODEL §2). Ledgered as `startup-no-proc-plus-d-no-such-directory`.
* **176, a descriptor limit that leaves exactly four free.** Found
  measuring 170: with a path argument, a `+d`/`+D`, an `-e` (and `+m F -e
  /proc`), `ulimit -n 7` (3 to 6 free) is enough for the C, whose child
  needs two pipes, and it lists (or, for `+D DIR`, ends silent, exit 1);
  lsof-rs's helper needs a fifth descriptor, the `/dev/null` its stderr is
  (row 123), and the run ends `can't open pipes: Too many open files`.
  Limit 7 and no other (the review measured 0 to 12 under all eight sets
  of closed standard descriptors): one more (8) and both list, one less
  (6) and both say `can't open pipes`. The C forks for those options'
  `Readlink()` before it reads the mount table (`lib/misc.c:295-299`);
  only a plain listing, which has the table open when it forks, needs the
  same five in the C. Open: closing it means a helper with no stderr at
  all, row 123's decision.
* **170, the last fallback** (above): where neither `close_range(2)` nor
  `/proc/self/fd` can be had, lsof-rs closes every number from 3 below
  1,048,576 whatever the limit, and only descriptors numbered past that
  stay open (none can be without root raising `fs.nr_open`); the C as
  built here (glibc's `closefrom()`) dies of `SIGABRT` instead, which is
  not reproduced, and its shim closes to the soft limit, leaving open what
  was opened under a higher one. A `/proc/self/fd` that opens and lists
  nothing (a `/proc` that is no procfs, a filter that refuses
  `getdents64(2)`) closes nothing in either, and no number is swept; with
  `getdents64(2)` refused, lsof-rs runs on and the C aborts (measured by
  the review). No host measured has such a table, and none a kernel
  without the call (the case is made with `strace`).
* **171, `umask(0)`**: not made; lsof-rs creates no file.
* **172, under miri** the question is not asked (miri has no `access()`);
  the tests that reach it write files, and do not run there.

### What the gate gained

* `crates/lsof-sigpipe`: the steps as safe code over a trait, run over a
  descriptor table of the test's own (`every_descriptor_from_three_up_is_closed`,
  `a_closed_standard_descriptor_is_dev_null`,
  `no_dev_null_ends_the_run_with_status_one`,
  `without_close_range_the_listed_descriptors_are_closed`,
  `without_proc_every_number_below_the_limit_is_closed`, since renamed
  `without_proc_every_number_is_closed_whatever_the_limit`), the directory
  entry parser on hand-made and cut entries (`a_listing_is_read_entry_by_entry`,
  `a_descriptor_name_is_digits_below_int_max`), and the real
  `getdents64()` on the test's own descriptors.
* `crates/lsof-cli/tests/startup.rs`, the real binary, 12 tests: a file
  only lsof was handed; lsof's own rows; handed descriptors under a limit;
  closed standard descriptors and their flags; `ulimit -n 3` and its
  neighbours; a tmpfs over `/dev` and a `/dev/null` of mode 0444 in a mount
  namespace; `close_range()` failing under `strace`, with `/proc` and
  without; no `/proc`; `+m m` as a real and as an effective user who may
  not read it; and the binary's constructors. Eight of the first nine
  failed on the tree before the fixes. The mount-namespace and
  change-of-user cases need root (or a user namespace), the injected ones
  an `strace`; they are skipped, saying why, elsewhere.
* `tests/arguments.rs`: `a_letter_of_several_bytes_is_a_line_a_byte`,
  `the_dash_d_mixture_line_is_cut_as_the_cs`; `args.rs`:
  `a_letter_of_several_bytes_is_an_error_a_byte`,
  `the_dash_d_mixture_quotes_254_bytes_of_its_item`; `mounts.rs`:
  `a_supplement_is_asked_of_access_before_it_is_opened`; `safefs.rs`:
  `no_helper_and_no_table_is_said_of_the_table`.
* The differential: ten `su-*` modes of `mt-wrap.sh` (`linux_diff.py`,
  `SU_MODES`: a descriptor handed down, no `/dev/null`, one that cannot be
  written, no descriptor for it, no `/proc`, lsof alone in a process
  namespace with its stdin and stderr closed, a real or an effective user
  who is not root) and 31 cases, `startup-*`,
  `plus-m-file-the-*-user-may-not-read`, `fd-mixture-item-cut-at-254-bytes`
  and `letters-multibyte-*`: 29 MATCH and two ledgered (rows 175 and 176);
  of the 29 that match, 27 diverged on the tree before the fixes and two
  matched there too (`startup-supplement-through-a-handed-descriptor`,
  which the removed emulation got right, and
  `startup-descriptor-limit-leaves-three`, `can't open pipes` in all
  three), measured on that tree's binary with this harness after the
  reviews. (An earlier count here said 28.)
* `mutants/audit-startup.toml`: 48 mutants, one a rule, bound and branch,
  48 killed (23 by lsof-sigpipe's unit tests, 12 by lsof-cli's, 10 by
  `tests/startup.rs` and `tests/arguments.rs`, 3 by the backend's); five
  mutants of earlier files re-anchored and killed again (`batch-b.toml`'s
  three, `inet-grammar.toml`'s `d-mixture-raw`, `plus4.toml`'s
  `socket-says-access`), three retired with the emulation
  (`plus4-fix.toml`).

## Fixed by the Linux audit: namespace names, a reaped pidfd, the COMMAND cut, ping sockets, socket locks, fdinfo's numbers, the eventpoll mark, an unread link's letter, `-c ^` under `-E` and alone, and lsof's own rows (2026-11-21)

Rows 156-166 and 168 (there is no 167). Four read-only audits compared the C with lsof-rs on Linux,
option by option and object by object (about 400 output pairs, the dialect
source against the backend, 28,000 selection command lines), and found
twelve differences no row here had. Eleven are fixed, like the C, each
re-measured against lsof 4.99.6 on Linux 6.18 under `LC_ALL=C.UTF-8`; the
twelfth (164) is a state in which the C loses its fdinfo and then crashes,
and is recorded, not followed.

**156. A link that is no path is named up to its first colon.** The C's
`getlinksrc()` cuts every `/proc` link text that does not open with `/` at
its first `:` (`dproc.c:587-611`), and `process_proc_node()` names the row
by what is left (`dnode.c:848-855`). `pipe:[N]`, `socket:[N]` and
`anon_inode:<kind>` are instances of the rule; lsof-rs knew those three and
printed every other text whole, so a descriptor on a namespace file
(`/proc/PID/ns/net`: what container runtimes, `ip netns` and `setns()`
callers hold) was `net:[4026531833]` where the C prints `net`, in the
table, `-F n` and JSON's `name`. Now `name_for_target()` applies the cut,
and what follows the colon names a row in the two cases the C has
(`dproc.c:1283-1328`), each a numbered descriptor's: an anonymous inode's
kind, with fdinfo's identity (below), and `pidfd:[N]`, the name the C's
comment gives a pidfd on Linux 6.9, a regular file there (lsof issue 317):
`[pidfd:PID]`, the pid whatever it is (-1 where fdinfo gave none; the C
has no test of it in that branch). The second is from the C's source
alone: this kernel (6.18) names a pidfd `anon_inode:[pidfd]`. With the cut came
the C's own test of what an anonymous inode is, a `stat` that gave no file
type at all of a link whose source is `anon_inode` (`dnode.c:706-709`);
lsof-rs had gone by the link's text alone. They differ only where a `stat`
fails or gives a type, and then the C's name is the source: `anon_inode
(stat: No such file or directory)`, which lsof-rs printed only with an NFS
mount listed.

**157. A pidfd whose process has been reaped is `[pidfd]`.** A supervisor
that keeps a pidfd after `waitpid()` has fdinfo `Pid:\t-1`. The C reads it
with `strtoul(…, 0)`, which makes `ULONG_MAX` of it, skips the line, and
puts no pid in the name (`dproc.c:528-538, 1292-1295`). lsof-rs printed
`[pidfd:-1]`. The same reading now gives every `int` the C keeps from
fdinfo (`eventfd-id:`, `tty-index:`, `Pid:`, `tfd:`): `(int)ul`, the low 32
bits, -1 where that is negative.

**158. COMMAND and TASKCMD are cut between the bytes of a character.**
`safestrprtn()` walks bytes (`lib/misc.c:1486-1499`; `src/print.c:831,
871`): each byte that is not ASCII is an escape of its own, `\xNN`, four
wide, and the walk ends at the first escape that does not fit. lsof-rs took
a character for one escape, eight or twelve wide, and printed none of it
when it did not fit whole: a process named `日本語` had an **empty** COMMAND
cell where the C prints `\xe6\x97`, `naïve-app` was `na` where the C prints
`na\xc3`, and `é` under `+c 1` was blank where the C prints `\xc3` (the
cell is the title's seven columns). `Escaper::command_cut` is the C's walk
now. Which characters are escaped is unchanged, and so is the width of the
column, which the C gets wrong for such a byte (`hostile-comm-utf8-table`,
ledgered): the cases here are ones where the two widths agree. A thread
name that is not UTF-8 is cut from its own bytes since the safety review
(row 93): read as text, its U+FFFD had been cut into bytes the thread
never had.

**159. Ping sockets are read from `/proc/net/icmp`.** A ping socket
(`SOCK_DGRAM`, `IPPROTO_ICMP`: what an unprivileged `ping` holds) is in
that table once bound, connected or sent on, and the C reads it
(`get_icmp()`, `dsock.c:1536-1657`): TYPE `icmp`, no DEVICE, SIZE/OFF
`0t0`, NODE the inode, NAME the table's two addresses, `local->remote`,
with no state (`dsock.c:4095-4141`). lsof-rs read no such table and
printed `sock 0,9 … protocol: PING`, which is right only for one never
used (row 22, which had measured that one alone; the comment in `net.rs`
that cited row 22 for the gap is corrected). `SocketTable::parse_icmp`
reads it as the C does: lines of fewer than eleven fields skipped, the
header's three column names checked, the inode the tenth field in base 0,
the first line for an inode kept; and it is looked up **last**, after
every other table, and **not gated by `-X`** (`dsock.c:4095-4100` has no
`Fxopt` test): under `-X` the rows stay `icmp`. As in the C it is no
Internet file: `-i`, `-i @127.0.0.1`, `-s` and `-T` have nothing of it, and
`-E` names no end. `/proc/net/icmp6` is read by neither: an ICMPv6 ping
socket stays `sock … protocol: PINGv6` in both.

**160. No socket row carries a lock.** `process_proc_node()` hands a socket
to `process_proc_sock()` and returns (`dnode.c:702-705`) before
`check_lock()` (`dnode.c:765-766`). `/proc/locks` lists a `flock()` on a
socket under sockfs's device, which the `sock` row of a socket no table
names carries, so lsof-rs found it: `3uW sock … protocol: TCP` where the C
prints `3u`, `-F l` `lW` for `l `, a JSON `lock`. `lock_of()` now asks the
row's type first. Every kind was checked against the C: a `sock` row, a
socket file held by its path, and the rows the tables name (IPv4, unix,
netlink, pack, raw, icmp), none of which has a lock in either.

**161. fdinfo's numbers are read as `strtoul()` reads them.** A descriptor
on `/proc/PID/mem` (or any file that takes it) seeked above 2^63 has
`pos:\t-10485760`. The C reads `strtoull(fp[1], &ep, 0)`: a sign is
accepted and wraps, and only `ULLONG_MAX` (so `pos: -1`) is no position
(`dproc.c:497-507`); it prints OFFSET `0xffffffffff600000`, `-F o` the
same, JSON `"offset":"18446744073699065856"`. lsof-rs parsed an unsigned
decimal and printed no offset. `c_strtoul()` is the C's reading for every
number of the file: base 0 (a leading `0` octal, as the kernel writes
`flags:`; `0x` hexadecimal), white space before it skipped, the whole
field or nothing, `ULONG_MAX` refused, overflow refused; `flags:` kept as
the C's `unsigned int`, and each line cut into fields at blanks and tabs,
its first field the name whole (`get_fields()`), a line the C refuses
changing nothing. For what the kernel writes, only the negative position
and the pid of 157 differ from before. Neither reads `mnt_id:` or `ino:`.
Nor does either read every line it knows on every file (the parity
review, NIT-4; first written here as "a line the C refuses changing
nothing", which was broader than the C): the C asks `get_fdinfo()` for
`flags:`, `pos:` and `tty-index:` on every descriptor and for one more by
what follows the link's colon, `eventfd-id:` for `[eventf…`, `tfd:` for
`[eventp…`, `Pid:` for `[p…` or Linux 6.9's `pidfd:` (`dproc.c:1229-1253`),
and stops once it has all it asked for, or, on an eventpoll, at the first
line it asked for after the `tfd:` lines (`dproc.c:494-506, 563-573`).
`fdinfo_wants()` is that mask, `parse_fdinfo()` reads by it and stops
there, and the walk reads the link before fdinfo, as the C does. Only a
forged fdinfo shows it: a pseudoterminal master's with `flags:\t00\npos:\t9`
after its `tty-index:` is `0t0` and `u` in both (lsof-rs had read the later
lines), and an `eventfd-id:` in a pidfd's fdinfo is no id.

**162. An eventpoll's list is marked once it holds 32.** The C stores the
first 32 `tfd:` lines and writes `...]` when `tfd_count ==
EPOLL_MAX_TFDS`, the array full, whether or not there was a 33rd
(`dproc.c:556-559, 1895, 1911-1918`). lsof-rs marked the list only past
32: an eventpoll watching exactly 32 descriptors ended `…,64,66]` where
the C prints `…,64,66...]`.

**163. A descriptor whose link will not read has no access letter.** A
file opened at a path of 4096 bytes or more: `readlink` of its fd link is
`ENAMETOOLONG` though fdinfo reads. The C makes no `lstat` of a link it
could not read (`ls = 0`, `dproc.c:1159-1170`) and takes the letter from
that `lstat` alone (`dnode.c:679-686`); the offset and flags are fdinfo's
(`dproc.c:1254-1277`). lsof-rs took the letter from fdinfo's flags: `3u
unknown` where the C prints `3  unknown`, `-F a` `au` for `a `, a JSON
`access`. The rule the `lstat` path already had (row 124), now on the
`readlink` path.

**164. lsof in a PID namespace whose `/proc` is the host's: recorded, not
followed.** Run under `unshare -p -f` with no `--mount-proc` (or in a
container given the host's `/proc`), `getpid()` names another process in
that `/proc`. The C probes its own offset support through
`/proc/<getpid()>/fd/N` and `…/fdinfo/N` (`initialize()`,
`dproc.c:638-664`), finds neither, and takes fdinfo for unavailable:
`WARNING: can't report offset; disregarding -o.` (and under `+f`,
`WARNING: can't report file flags; disregarding +f.`, `src/main.c:1279-1286`),
the header `SIZE`, no offset of any descriptor, no file flags, no `[eventfd:N]`, `[pidfd:N]` or
`[eventpoll:…]`. And it then dies on the first eventpoll it reads:
`process_id()` clears its record with `fi.tfd_count = -1`, a `size_t`
(`dproc.c:97, 1226`), so `fi.tfd_count > 0` holds and `snp_eventpoll()`
sorts an array it never filled, 2^64-1 long (SIGSEGV, exit 139, nothing
printed, on almost any host-wide run there). lsof-rs has no such probe: it
reads each descriptor's fdinfo whatever `getpid()` says, and prints there
what both print on a host. **C-DEFECT for the crash, DECISION for the
rest**: following the C would mean dropping correct cells because of where
lsof was started, on the way to a crash. Three ledgered cases pin both
sides (`pidns-outer-*`).

**165. Under `-E`/`+E` a `-c ^` still fails every `-c`.** `is_cmd_excl()`
tests the exclusions first and returns before its inclusion loops can set
`sp->f`, `CmdRx[i].mc`, `PS_PRI` or `SELCMD` (`lib/proc.c:518-550`);
`process_id()` then keeps the process under `-E` with what
`is_proc_excl()` left it (`dproc.c:899-908`). lsof-rs read "a `-c ^` is
ignored under `-E`" (row 56's review) as no exclusion at all, so another
`-c` that matched the process selected it: `lsof -E -a -d 3 -c ^fixA -c
fix` listed `fixA`, which the C does not (30 of 1,500 random `-E`
combinations in the audit). Now a process a `-c ^` names has no command
mark and locates no `-c` name or regular expression
(`Selection::command_excluded`); it keeps the marks `-p`, `-g` and `-u`
gave it, so `-E -c ^x -a -p P` lists P as before (ledgered
`endpoints-E-ignores-a-c-exclusion`, unchanged), and a row of it a file
item selects is still listed.

**166. lsof's own rows.** The C holds `opendir("/proc")` open for the
whole scan (`dproc.c:301, 437-440`) and `opendir("/proc/PID/fd")` open
across each process's `readlink` loop (`dproc.c:1141-1341`), so its own
listing has `3r DIR … /proc` and `Nr DIR … /proc/PID/fd`, and `lsof
/proc`, which names the file system, finds lsof using it and exits 0.
lsof-rs closed each directory once it had read its entries, so its own
listing had neither row but a descriptor it could no longer read, `3
unknown /proc/PID/fd/3 (readlink: No such file or directory)`, in every
whole-host listing (it widened the TYPE column of any table with lsof in
it), and `lsof /proc` said `no file system use located` and exited 1.
Both handles are held as the C holds them now (`std::fs::ReadDir`, no
`unsafe`): `process::enumerate` hands `/proc` back open and the gather
keeps it until it has read its last file; `for_proc_dir` keeps the fd
directory until its loop ends (a task's too). Measured as PID 1 of a PID
namespace (`unshare -m -n -p -f --mount-proc`) and whole-host: the same
rows in both, with the same sizes and offsets (`/proc/1/fd` is `7`, its
count of descriptors; `-o` `0t66`). **The descriptor numbers differ where
the helper's pipes are** (row 123): the C forks its child while
`/proc/mounts` is its descriptor 3, so its pipes are 5 and 6 and
`/proc/PID/fd` is 4; lsof-rs starts its helper with nothing else open:
pipes 4 and 5, `/proc/PID/fd` 6. `/proc` is 3 in both, and with a path
argument, which starts the C's child before anything else too, all four
numbers are the same; under `-b` and under `-O` no helper starts, and both
have `/proc` at 3 and `/proc/PID/fd` at 4. Ledgered, pinned:
`own-rows-descriptor-numbers`. What else differs in lsof's own listing is
row 123's and unchanged: the helper's fd 2 on `/dev/null`, and the thread
that reads its replies, which lsof-rs lists as a task (`TID TASKCMD
lsof-safe`, its own `/proc/PID/task/TID/fd` at descriptor 6) on every run
with no selection, where the C lists tasks too (`SelAll` includes
`SELTASK`, `src/main.c:1034`), and under `-K`; the C, single-threaded, has
none.

**168. `-c ^`, the exclusion with no name, is entered.** `enter_cmd()`
takes the `^` off and enters what is left, empty or not
(`arg.c:1953-1966`; `lsof_select_process()` has no test of it,
`lib/lsof.c:143-215`), and an empty exclusion names every command
(`strncmp(…, 0)`, `lib/proc.c:518-523`): nothing listed, nothing on
stderr, exit 1. lsof-rs refused it in words of its own, `option -c^
requires a name`, with its usage line (row 83 had it among "lsof-rs's own";
no safety decision stood behind it). It is entered now, conflicts with
`-c ''` in the C's words (`-c^ and -c conflict.`), and under `-V` the run
says the C's line, `lsof: command not located: ` with the name empty,
where the C says it among the `-c` names it did not locate (last entered,
first reported), and exits 1. That line is, for a **named** `-c ^x`, row
13's C-DEFECT, which lsof-rs still does not copy (a listing that
succeeded exits 0); for the empty one it is kept because nothing can be
located by command once every command is excluded, and the C's exit 1 is
then the honest status.

### What stays open

* 164, above, by decision.
* Under `-V`, `-c ^` beside a `-p`, `-g` or `-u` that names a process
  still prints `process ID not located: N` (or the user's or group's line)
  after the command's, where the C counts the id located before it tests
  the exclusion: the difference row 13 already records for every `-c ^`
  (`negation-excludes-absolutely`). Exit 1 in both.
* 159: the C's `WARNING: unsupported format: /proc/net/icmp` for a header
  it does not know is not printed (the table is dropped silently, as
  `/proc/net/packet`'s and `/proc/net/netlink`'s are); no kernel writes
  another header. A line of 4,095 bytes or more, which the C reads in
  pieces, is read whole.
* 166: lsof-rs reads all of `/proc`'s entries before it reads a process,
  where the C reads each process as `readdir()` reaches it, so on a host
  with more processes than one `getdents` returns, the `-o` offset of
  lsof's own `/proc` row is the directory's end in lsof-rs and the end of
  the batch holding lsof's pid in the C. And the C, single-threaded, has
  no task of its own to hold `/proc/PID/task` open for.
* 156: under `-E` the kernel's 6.9 `pidfd:[N]` form was not measured (no
  such kernel here).
* SCTP, AX.25 and IPX (`/proc/net/sctp/*`, `ax25`, `ipx`), which the C
  reads and lsof-rs did not, were a later pass, done 2026-12-26 (189); which characters are
  escaped under another locale (`LC_ALL=C`, `iswprint()`) was one too, done
  2026-12-26 (187).

### What the gate gained

* **Unit**: `files.rs` `a_link_that_is_no_path_is_named_up_to_its_first_colon`,
  `a_pidfd_linux_6_9_names_pidfd_is_named_by_its_pid`,
  `anon_inode_kinds_are_named_the_way_the_c_names_them`,
  `a_reaped_pidfd_keeps_its_bare_kind`,
  `an_eventpoll_list_is_marked_once_it_holds_the_cs_32`,
  `a_negative_position_is_the_cs_unsigned_one`,
  `fdinfo_numbers_are_read_as_strtoul_base_0_reads_them`,
  `an_fd_whose_link_will_not_read_has_no_access_letter`,
  `a_namespace_file_is_named_by_its_kind`,
  `an_anonymous_inode_is_one_by_its_stat_and_its_source`,
  `no_socket_row_carries_a_lock`,
  `the_fd_directory_is_open_while_its_links_are_read`; `net.rs`
  `a_ping_socket_is_named_from_its_table_line`,
  `the_ping_table_is_looked_up_last_and_whatever_dash_x_says`,
  `the_load_reads_the_ping_table_with_and_without_dash_x` (the load, over
  a table of the test's own: a host may let no one open a ping socket);
  `process.rs` `enumeration_hands_back_proc_still_open`; `backend.rs`
  `the_gather_lists_its_own_proc_and_fd_directories`; `escape.rs`
  `a_command_is_cut_between_the_bytes_of_a_character`; `selection.rs`
  `under_endpoints_a_command_exclusion_still_fails_every_c_inclusion`;
  `args.rs` `dash_c_with_an_empty_exclusion_is_entered`; `main.rs`
  `an_empty_command_exclusion_is_reported_where_the_c_reports_it`.
* **Integration**: `crates/lsof-cli/tests/audit_rows.rs` runs the built
  binary as a process of its own, where the `/proc` and `/proc/PID/fd`
  rows are its own to have (inside a test binary other threads hold
  `/proc` open at any moment, so no unit test can tell whose the row is)
  and `lsof /proc` finds it; and beside a ping socket in an unprivileged
  user namespace with a network namespace made for it: `icmp`, with `-X`
  as without. The second is skipped, saying why, where the host has no
  such namespace, no python3 or no ping sockets.
* **Differential**: 50 cases, 45 MATCH and 5 ledgered. Fixture AUD holds
  one of each object at a descriptor of its own (namespace files, a
  reaped and a live pidfd, `/proc/self/mem` above 2^63 and at -1, a
  `flock()` on three sockets and a file, a file past `PATH_MAX`,
  eventpolls of 31, 32 and 33, a thread named `é`); MBJ, MBN and MBE are
  sleepers named `日本語`, `naïve-app` and `é`; XK and XG two named
  `lsofrsx-keep` and `lsofrsx-gone`; PING holds ping sockets in a network
  namespace of its own with `ping_group_range` opened, which both
  binaries enter (`LSOF_DIFF_MT=ping`, `nsenter --net`); `pidns` runs a
  binary as PID 1 of a PID namespace with a procfs of its own, for its
  own rows, and `pidns-outer` in one whose `/proc` is the host's (164).
  Against the binary before this change, 44 of the 50 fail. PING and the
  PID namespace modes need root or passwordless sudo, and are skipped by
  name without it.
* **Fuzz**: `proc_fdinfo` asserts the new naming for each kind of node,
  and the C's bounds on fdinfo's numbers.
* **Coverage**: `type:icmp` is off the Linux waiver, covered by
  `linux/ping-socket-row`.
* **Mutants**: `mutants/audit-linux.toml`, 56 mutants, one or more a rule:
  **56 KILLED** on the final tree, 44 by the backend's unit tests, 5 by
  lsof-core's, 6 by lsof-cli's and 1 by the integration test
  (`icmp-table-read-from-icmp6`); none is left to the differential, the
  last gate. The first run had one survivor
  (`icmp-fields-cut-at-any-white-space`: a form feed after the inode and a
  vertical tab in an address tell the C's cut from `split_whitespace`, and
  the test has them now) and three that the differential alone killed
  (`proc-not-held-by-the-gather`, `icmp-table-not-read`,
  `icmp-table-gated-by-dash-x`); each of the three has a test below the
  differential now (above), and was run against the whole differential once
  more, by itself, to see that it fails for the mutant's own cases and no
  other: three `own-rows-*`, five `ping-sockets-*`, and
  `ping-sockets-are-not-gated-by-X`. Six mutants of other files whose
  anchors this change moved were re-anchored and killed again: `batch-a`
  `netlink-last-line-wins`; `endpoints-rest` `tty-index-past-int`; `row124`
  `failed-row-named-by-its-target` and `nfs-suffix-never`; `small-rows`
  `c-exclusion-kept-under-E` and `command-bytes-cut-midescape`.

## FreeBSD: the first run beside the C, and what it changed (2026-11-21)

Rows 140-148 were written from the C's FreeBSD source with no FreeBSD host
to run it on. On 2026-11-21 both ran side by side for the first time:
**FreeBSD 14.5-RELEASE amd64** (GENERIC kernel, UFS root, devfs, msdosfs,
cd9660; a QEMU guest with an emulated CPU), the C lsof 4.99.6 built from
this tree with autotools as `.cirrus.yml` builds it (`autoreconf -vif &&
./configure && make lsof`: clang 21.1.8, `-g -O2 -DFREEBSDV=14000
-DHASPROCFS -DHAS_LOCKF_ENTRY -DHASEFFNLINK=i_effnlink -DHASPSEUDOFS
-I/usr/src/sys`), lsof-rs built with rustc 1.98.1. The script is
`differential/freebsd-check.sh`; it was run as a normal user and as root.

**The first run** (master d58b041): 13 of 25 comparisons byte-identical in
each of the two runs, and the root listing of the whole host, about 300
lines, identical but for two things. Rows 142 (`+f c/f/g/G/n`), 145 (a
kqueue's DEVICE), 146 (device names) and 147 (`-T f`, as far as a listener
shows it) were the same as written. What differed, and what was done:

1. **An Internet socket's far end** (row 180). The C printed `TCP
   127.0.0.1:39999->*:* (LISTEN)` and `UDP *:514->*:*`; lsof-rs neither
   suffix. Matched.
2. **When the mount table is read and the child forked** (row 182). The C
   reads no mount table and forks no child on a run that names no path;
   lsof-rs read the table and started its helper on every run, listed the
   helper and two pipes of its own, and under `-b -p PID` printed 26 lines
   of `avoiding …` and `can't stat() …` where the C prints none. Matched.
3. **`-K`** (row 141). The C lists every thread; lsof-rs listed none and
   exited 1. Matched.
4. **The device cache** (row 148). The C says `lsof: WARNING: access
   /home/tester/.lsof_freebsd: No such file or directory` and `lsof:
   WARNING: created device cache file: /home/tester/.lsof_freebsd` on its
   first run, and reads that file on the next. lsof-rs keeps none, by
   decision; `-D` is now read as the C reads it.
5. **The helper's descriptor 2** (row 144): kept, and recorded; and
   opened by lsof for reading and writing, as the C opens `/dev/null`, so
   that a FIFO where `/dev/null` should be cannot hold a run.
6. **The tests**: 9 failed on FreeBSD (5 in lsof-cli's parser, 2 in
   lsof-core, 2 golden), each a test that pinned Linux's C. None was a
   defect of the FreeBSD build; each now says what FreeBSD's C does, as
   measured, or is Linux's alone and says so.

Checking each of those against the C on the same host found more, each
measured before and after, each now the C's:

* a socket that is not bound printed `*:0`, where the C prints `*:*`
  (`printinaddr()` writes port 0 as `*`; 180);
* `-i :0`, `-i 4TCP`, `-i 6UDP` and their like selected by Linux's rule (an
  all-zero end is no end; the family is the socket's), where FreeBSD's
  dialect enters every local end and every IPv4 foreign end, and its
  specifications see the family the ends were entered in (180);
* `-i -s TCP:CLOSED` listed every UDP socket, and `-i 4 -s TCP:ESTABLISHED`
  no IPv6 connection (181);
* `-u tester -i TCP:1` printed each of the user's pipes as a blank row typed
  `0000`: a pipe is left unprocessed under `Selinet`, a run that asks about
  Internet files alone, and lsof-rs had taken any `-i` for it (182);
* `-V -K -a -p P -U`, P holding no socket, said `no tasks located` and
  exited 1 where the C prints nothing and exits 0: FreeBSD's `ckscko` skips
  no record (182);
* `lsof -b /` printed two lines fewer than the C, which hands every mount's
  source to `Readlink()` and `stat`, a path or a name like `devfs` (182);
* `-e`, `+e`, `-E`, `+E`, `-X` and `-Z` were accepted, and `+M` and `-M`
  refused: FreeBSD's C has the second pair and none of the first six; `-s
  UDP:x` said `no UDP state names available`, where that C says `unknown -s
  protocol` (183);
* a file with no path whose file system no earlier record named printed no
  NAME, where the C names it `/ (/dev/gpt/rootfs)`: `readvfs()` is asked of
  every vnode of a process before any row is made (182).

**What is measured and matched now** (the second run, the same host and C,
lsof-rs from this tree; `differential/freebsd-check.sh compare` as a normal
user and as root): see row 140 for the counts of the second run and of the
final one, which ran every change of that day, the helper's read-write
`/dev/null` included (`2u`). In short: a plain listing
(one process, a user's, the whole host), `-p`, `-u`, `-c`, `-d`, `-a`,
`-l`, `-R`, `-g`, `-o`, `-s`, `-L`, `+f c/f/g/G/n`, `-F` and its letters,
`-J` and `-j` but for the two rows below, `-T f/q/s`, `-i` in every form
tried (bare, `4`, `6`, a protocol, an address, a port and a range, IPv4,
IPv6 and IPv4-mapped sockets, bound, unbound, listening, connected and
half-closed, TCP, UDP, raw, UDP-Lite, routing and netlink), `-s TCP:` with
and without `-i`, `-U`, `-N` (no NFS file on the host), `-K` (a process
with one thread, one with four, the kernel's as root, `-K i`, `-t`, `-F K`,
JSON's `tid`, `-a`), `-b`, `-O`, `-S`, a path argument, a file system
argument, `+d`, `+D`, `-x`, `-D` in every form, `-V`'s not-located lines,
and each option error tried.

**What still differs, by decision or because the C is wrong** (each in the
second run's files):

* the C's usage block after an error against lsof-rs's usage line, and
  `-v` (rows 114, 150);
* JSON: `lsof_version` (91), and an Internet socket's `name`, which the C
  leaves out and lsof-rs gives as the `-F n` text, `127.0.0.1:39999->*:*`
  (134);
* the C's device cache lines, and its cache file (148);
* the helper's `/dev/null` row on descriptor 2, where the C's child has
  no descriptor 2, on a run that names a path and lists the helper (144);
* `-k` and `-m`, which the C takes (148);
* host and service names: with no `-n` and `-P` the C names them
  (`localhost:41000->*:*`, `127.0.0.1:nfsd`), lsof-rs prints numbers (185).

**What is still not measured**: ZFS (the host is UFS); FreeBSD 15.x and
13.x; i386; NFS, and so `-N` selecting anything and a file system that does
not answer under `-S` and `-b`; nullfs and jails (`jld`); procfs and
`pseudofs` rows; a terminal that goes away mid-run (`DCunsafe`); SCTP
(IPv6 beyond `::1` was measured by the parity review that followed: row
180); `+r` and `-r` (the loop is shared with Linux, where it
is measured); a host name or service lookup (185); `./Configure`'s build of
the C, which by its source (`Configure:1145-1151`) has `HASTASKS` on 14 and
15 as the autotools build has, and was not built here.

## FreeBSD: the two reviews of the first-run fixes (2026-11-21)

A parity review and a safety review of the work above, each in the same
FreeBSD 14.5 guest (about 950 side-by-side runs, and a fuzzing run of
`freebsd_kinfo`, 17 million inputs). What they found, and what was done;
each measured there before and after, every run of either binary under
`ulimit -v 2097152` and `timeout` (the runs' records are the work's own, not kept in the tree):

1. **`-s TCP:<state>` under the OR** (row 181). The C lists every TCP
   socket in an included state of every process it reads, whatever `-i`
   says; lsof-rs did so for the bare `-i` alone. Before: of 36 forms as a
   user, 7 the same; `-s TCP:LISTEN -i :9` listed nothing where the C lists
   the four listeners, `-U -s TCP:LISTEN`, `-s TCP:LISTEN -i UDP`, `-d 0 -s
   TCP:CLOSED`, `-c sshd -s TCP:LISTEN -i :9` and `-s TCP:LISTEN -i :9 -t`
   left the state's sockets out; as root `-p Q -U`, `-p Q -i UDP` and `-d
   0` the same with `sshd`'s. After: every form the same (in `-F`, where
   the table's widths of the harness's own rows aside), as a user and as
   root. Linux unchanged.
2. **`-c /regex/` by FreeBSD libc's grammar** (row 183). Before: of 67
   expressions beside the C (`-c R -a -p P`), 23 the same. After: 67. And
   FreeBSD's libc itself answered 2,165 expressions against 72 commands,
   every answer the same but those beside a character past ASCII that
   row 183 lists.
3. **The helper's read-write `/dev/null` did run on FreeBSD**: three
   places said it had not; the final run measured it (`2u`, row 144), and
   the parity review again (`lsof -n -P /dev/null`). Corrected.
4. **The CHANGELOG said a mount that does not answer costs a run with no
   path nothing**; it costs no `stat` or `readlink` of the mount table, and
   each vnode's path is still `statfs`ed, unbounded, as the C's is (143).
   Corrected.
5. **`-k` and `-m` given back** (rows 148, 149): `-k -W` is the C's `-k not
   followed by path` and `illegal option character: W`, where lsof-rs had
   said `unsupported option: -k` and taken `-W`. Before: of 17 forms, none
   the same; after 14, the three left a path the C takes (148).
6. **Under `-K` with a path, lsof's own process is two entries**, its
   thread and the helper's reader (141); recorded.
7. **`3w` in lsof's own listing under `-r`**: standard output was a
   duplicate of descriptor 1 kept for the run, descriptor 3 from the second
   cycle on (`-a -c lsof -d 0-9 -r 1c3`: before `0u 1w 2w 3w` in cycles 2
   and 3, the C `0u 1w 2w`). It is now a duplicate made for each write and
   closed after it: the same as the C in every cycle.
8. **The C's `+M` blocks with no `rpcbind`** (185): a safety difference,
   recorded.
9. **IPv6 beyond `::1`** was measured by the review: the same (180).
10. **`freebsd-check.sh`** bounds every run (`ulimit -v`, `timeout`), and
    compares the OR forms of row 181, the `-k`/`-m` give-backs and 22
    expressions of row 183.
11. The safety review's **LOW-1**: under `-K` each thread entry held a copy
    of its process's rows, so memory was the threads times the files.
    They share one list now (141). `-n -P -K -p P` on the review's fixture
    (1,001 threads, 206 descriptors; 206,500 lines; three runs each,
    `/usr/bin/time -l`): maximum resident size the C 94.1 MB, lsof-rs
    before 61.4-61.5 MB, after 7.1 MB. **INFO-1**: the C's `can't read
    process table: Cannot allocate memory` under thread churn, where
    lsof-rs retries, has a row (186). **INFO-3**: THREAT-MODEL says that a
    mount's source is resolved relative to lsof's working directory, as the
    C's is.

## FreeBSD: the two reviews of the third run (2026-11-21)

A parity review (582 expressions through `-c`, 516 `-s` forms as a user
and 258 as root, `-k`/`-m`, `-K`, `-r`) and a safety review (a fuzzing run
of the FreeBSD grammar, 1.56 million inputs, and a stress run) of the
section above. What they found, and what was done; measured in the same
FreeBSD 14.5 guest, every run of either binary under `ulimit -v 2097152`
and `timeout`:

1. **`\X` before a character Unicode calls alphabetic and FreeBSD's
   `iswalpha()` does not** (183; parity finding 1): a letter number (`Ⅻ`,
   `Ⅰ`), a circled letter (`ⓐ`, `Ⓐ`), a mark (U+0345, U+0670, U+0903,
   U+1885, U+0E31). The C takes each as the character; lsof-rs said
   `trailing backslash (\)`, exit 1. A letter is now general category L,
   as `[[:alpha:]]` is. Before: `-F pc -c '/\Ⅻ/' -a -u tester -d cwd` (and
   `/b`) lists nothing, exit 1, where the C lists `xⅫ`; after, the same.
2. **`-c /re/i` past ASCII** (183; parity finding 2): lsof-rs folded case
   by Unicode's rules, FreeBSD's C by its own case sets: `/İ/i` finds a
   command with an `i` in the C and none in lsof-rs; `/^xK$/i` with the
   Kelvin sign finds `xK` in lsof-rs and not in the C. Now `REG_ICASE` is
   modelled as `regcomp.c` and `regex2.h` have it (row 183 says how), with
   FreeBSD 14.5's `towlower()`/`towupper()` (dumped there by
   `differential/freebsd-case.c`). Measured: of the golden table, now 2,708
   expressions against 116 commands (543 expressions and 44 commands
   added for `i`, letters past ASCII, classes, ranges, back-references and
   the escapes of finding 1), every answer asked the same with both
   engines, where the code before this gave 756 differing answers; with
   lsof itself, `/İ/i`, `/^xK$/i`, `/^x[K]$/i` (the Kelvin sign), `/^XK$/i`,
   `/^[[:upper:]]Y$/i`, `/CAF[[:upper:]]/i`, `/^ÿ/i`, `/Ÿ/i` against
   processes named so (`-F pc`): before 5 of 8 the same, after 8 (`/İ/i`
   with the harness's own `timeout` process, which it also finds, left
   out). Also
   found and made the C's: a back-reference under `i` compares bytes
   (`/\(a\)\1/bi` does not find `aA`), and a range that ends at U+0080
   leaves it out.
3. **A command that is not UTF-8** (140, 183; parity finding 3, older than
   that work): the FreeBSD backend decoded `ki_comm` lossily, so COMMAND
   was `z\xef\xbf` for a process named `z\xff\xfe`, `-F c` printed
   U+FFFD's bytes, and `/^q.$/` matched `q\xe6\x97`. It keeps the bytes now,
   as the Linux backend does (`RawNames`). Before: of 7 `-F pc` and `-F c`
   forms against processes named `z\xff\xfe` and `q\xe6\x97` (`-c z`,
   `-c q`, `/^q.$/`, `/^q..$/`, `/^z..$/`, U+FFFD, `-F c -c /z/`), 1 the
   same; after, 7. The table
   still differs where the C's `safestrlen()` undersizes the column for a
   byte past ASCII (its signed `char`; ledger `hostile-comm-utf8-table`, a
   C defect not reproduced, as on Linux), and JSON prints U+FFFD (93).
4. **Row 183 did not list everything that is not reproduced** (parity
   findings 4 and 5): nesting of 100 and more, which the C compiles and
   lsof-rs refuses; the C's cost on `/((a{1,255}){1,255}){1,255}/`; the
   locale, which lsof-rs does not follow. Row 183 lists each now, with what
   was measured, and row 38's prose says that nesting 100 deep, not past
   it, is refused (also on Linux). The CHANGELOG's "every answer measured"
   is corrected: 1,908 answers had not been asked.
5. **Nits** (parity 6, 7): `freebsd.rs` said an unmatched `)` was
   `REG_EPAREN`; it is a character, as the code has it. The section above
   named scratch files; its `SIGPIPE` line was unmeasured: a closed pipe
   ends both with 141, measured.
6. **The safety review's LOW-1**: nothing tested or fuzzed the FreeBSD
   grammar's bounds, and its recursion guard could be deleted with every
   test passing (200,000 `(` then overflowed the stack). Now
   `the_freebsd_grammar_is_bounded` holds 99, 100 and 101 levels, 200,000
   groups in both forms, the cost limit, the tree limit and the new bound
   on the lists `i` writes out; a mutant on the guard is killed; the fuzz
   target `posix_regex` takes the grammar from one input byte, so CI's run
   on Linux fuzzes FreeBSD's too. Run here as CI runs it (60 s, then 600 s
   at 4 KB and 300 s at 64 KB): 410,622 inputs, no panic, assertion,
   timeout or memory past 62 MB.
7. **INFO-1**: a selection that drops rows had copied every row of a
   shared list first, and `-K` with a path copied every entry's list. A
   kept list is now made of the rows kept alone, and a list is copied for
   the naming only where a row is renamed; THREAT-MODEL says where an
   entry still gets its own list (rows dropped, a row renamed, JSON).

Mutants: `mutants/freebsd-run3.toml`'s 17 new ones and the 6 it
re-anchored, 23 killed; `mutants/name-by-argument.toml`'s 2 re-anchored
ones, killed. The fourth run of `freebsd-check.sh` (row 140): the crates'
tests 580 passed on FreeBSD, none failed; 138 of 140 comparisons the same
as a user and as root, the two expected.

## Fixed by asking the C library for accounts, like the C (2026-11-20)

Row 39, as the owner decided on 2026-11-20 ("Isolated getpwnam crate"):
`-u name` and USER asked of the C library, as the C asks them, through a
new workspace crate, `crates/lsof-getpw`, kept outside lsof-core, lsof-cli
and lsof-backend-linux, which stay `#![forbid(unsafe_code)]`. No
third-party crate is added: its one dependency is `libc =0.2.190`, which
lsof-sigpipe already takes.

**What the C does** (measured against lsof 4.99.6, glibc 2.39-0ubuntu8.9):

* `-u name`: `enter_uid()` calls `getpwnam(lnm)` (`src/arg.c:2030`), `can't
  get UID for name` where it is NULL (`err = 1`, read on), and then
  `lsof_select_login()` calls `getpwnam(login)` again (`lib/lsof.c:1220`)
  and selects that answer's uid: two lookups of each name (measured: two
  TXT queries under Hesiod). An all-digit value is a uid, never looked up.
* USER, `-F L`, JSON's `login`: `printuid()` (`src/print.c:1706-1815`)
  calls `getpwuid(uid)` (`:1788`) for a uid its cache does not hold, and
  caches the names it finds (cut to `LOGINML`, 32) and nothing else; `no
  pwd entry for UID N` unless `-w`. It is called only as a login is
  printed: never under `-l` (`Futol`), `-t`, or a field list without `L`
  (measured: no query). Nothing bounds the call, `-S` included: `-S`
  bounds the kernel calls (`lib/misc.c`), not the C library's.
* `lib/dvch.c:388,503` call `getpwuid(Myuid)` for the device cache's path,
  which Linux does not build (`HASDCACHE`, `lib/dialects/linux/machine.h:81`).

**What lsof-rs does now.** `lsof-getpw::by_name` and `::by_uid` call
`getpwnam_r(3)` and `getpwuid_r(3)` (reentrant: lsof-rs has threads, and
glibc's `getpwnam()` is `getpwnam_r()` in a loop) into a buffer of 1024
bytes (glibc's `NSS_BUFLEN_PASSWD`, its `sysconf(_SC_GETPW_R_SIZE_MAX)`),
doubled on `ERANGE` to 16 MiB. Nothing the C library writes is read through
a pointer: the uid is read from the `passwd` the crate owns, only where the
result points at it, and the name from the buffer by its offset, to its NUL
there. A name is asked up to its first NUL, as a C string (an argv word
holds none). The Linux backend asks `by_name` twice for a `-u` login, as
the C does, the second answer kept, and a login the second lookup does not
find is the C's `Error()` (`UserLookup::Lost`): `can't get UID for X`, exit
1 at once, no usage, no later option read. The listing's writers ask the
backend for an owner's login (`Backend::login_name`, through `main.rs`'s
`printuid`) where the C's `printuid()` asks `getpwuid()`, as each is
written: the table once a row as it sizes USER and once a row as it prints
it, once the cells before USER are written (and cut to the sized width,
`" %*.*s"`); `-F` once a set, once the fields before `L` are written; `-J`
once a process, `-j` once a line, once the members before `login` are
written; never under `-l`, `-t`, or a field list without `L`, and never for
a process `-F` or JSON does not print (one with no file). The backend keeps
the names it found and nothing else (the C's cache), so a nameless owner is
asked each time the C asks, and `no pwd entry for UID N` is written as each
lookup fails, unbuffered, while the listing waits in stdout's buffer, where
the C writes it. A reader that goes away stops the lookups at the next
write, as it stops the C's (the backend no longer names every process as
it reads it, nor does the CLI name every listed one before writing).

**Where glibc is not asked.** glibc 2.39 misbehaves where a database it
walks for a `passwd` lookup has an empty list of sources, and lsof-rs reads
nsswitch.conf (once a run, by the parser written for 38/39) and does not
ask it where any of these could happen (`users::glibc_may_be_asked`):

* `passwd:` with no source, or opening with an action: glibc 2.39 reads
  past the heap block of the empty list (valgrind, invalid reads in
  `__nss_lookup()`); the C finds nothing where it survives.
* `passwd:` naming `compat`, and `netgroup:` (default `nis`) with no source
  or opening with an action: at a `+@group` or `-@group` line `compat` asks
  `innetgr()`, whose walk reads past the same block (valgrind, measured for
  the C's glibc and the base commit's lsof-rs alike; found by the
  2026-11-20 safety review). The C survived 200 of 200 runs of `-u root`
  and of USER there; lsof-rs reads the file, nobody in a netgroup, and
  prints what the C prints (`nss-compat-netgroup-*`, four cases, whose
  output the base commit matched too: the difference is the invalid read).
* `passwd:` naming `compat`, and `passwd_compat:` (default `nis`) naming
  `compat` too: `compat` asks itself at a `+` line until the stack is gone;
  the C dies (SIGSEGV, exit 139) on `-u root` and on printing USER alike
  (ledgered, `nss-compat-asking-itself-crashes-the-c`). A `passwd_compat:`
  with no source or opening with an action is refused too: measured clean,
  but the same walk over an empty list (the answers are the C's: `+` lines
  as with no NIS).

Every line for each of the three is looked at, not only the last, which
glibc 2.39 keeps: an older glibc (before 2.33) parsed the file otherwise,
and a duplicate line must not lead a C library that keeps another past the
guard. **Kept, deliberately**: a file with a `passwd_compat: compat` line
and then a `passwd_compat: files` one is read by lsof-rs, its `+` lines as
with no NIS (`can't get UID for root` behind a leading `+`), where glibc
2.39 keeps the second line and follows them through `files` (root found;
measured). What a module other than `files` and `compat` asks in turn (an
LDAP module's `hosts` lookup of its server) is not looked into, and not
measured (no such module here; THREAT-MODEL).

There, and under miri (which cannot call C), and where glibc's answer does
not fit in 16 MiB, lsof-rs reads the password file itself, as it did before
(2026-11-11, below). The last is a bound the C does not have: glibc's
`files` source fails every lookup once one line of the file is longer than
the buffer, and the C grows its buffer without end (measured: behind a
20 MB line the C finds root in 42 MB of RSS; lsof-rs, asking to 16 MiB and
then reading the file, finds root in 21 MB, and cannot name the 20 MB
line's own account, which the C can). With a 2 MB line both name all
accounts (lsof-rs before this could not name that line's).

**Measured, each against the C, in a namespace of the run's own** (the
differential's `names-*` modes, and by hand, scratchpad kit): Hesiod after
the file, its TXT records served by the differential's own name server for
65010 `hsjohn` (fixture W's WJ): USER, `-F L`, `-u hsjohn`, an unknown
login, `-t` and `-F p`, each the C's output and the C's queries in order
(`compare_queries`: 1, 3, 1, 2, 0, 0 queries); `hsonce`, which the server
answers at every other query: `-u hsonce -p xx` is `can't get UID for
hsonce` alone, exit 1, in both (3 queries each; the base commit read on to
the `-p` error and the usage hint); `passwd: compat` with `passwd_compat:
files` and a leading `+`: root, where the file's own reader knew no login
after the `+`; the guarded shapes. How often each binary asks, counted as
its opens of `/etc/passwd` under strace (`passwd: files`, an owner 65000 no
entry names), equal in every shape tried: 16 for a nameless owner's 8-row
table, 8 for its 8 `-j` lines, 1 for `-F pL` or `-J`, 0 for `-t`, `-l`, `-F
p`, `-t -F pL`, a zombie, `-a -d 999`; 588, 60, 43 and 8 for the table,
`-F pL`, `-j` and `-J` of 60 such processes piped into `head -c 10`. With
the same processes and `>file 2>&1` the merged file is the C's byte for
byte (table, `-F pL`, `-j`, `-F pLn0`; DIVERGENCES 36). With a source that
never answers (Hesiod, resolv.conf `timeout:1 attempts:1`), each lookup
waits 2.0 s in both binaries: a nameless owner's one-row table 4.0 s in
both (two lookups), two rows 8.0 s, `-F pL` and one `-j` line 2.0 s, `-u`
an unknown login 2.0 s; `-S 1` bounds neither; `-t` 0.02 s. Under valgrind
the guarded shapes give lsof-rs no invalid read, where the base commit made
two in the `netgroup:` ones.

**Left**: the guard reads nsswitch.conf once a run, where glibc reads it
again when it changes (a file rewritten into a guarded shape mid-run is
asked, as the C would be); a duplicate `passwd_compat:` line, above;
FreeBSD asks its libc through the same crate (`nsdispatch(3)`), with the
Linux backend's rules around it (a login cut to 32 bytes and kept as bytes,
an answer past the cap left to the file, the second `-u` lookup), with no
guard and not measured against the C there; Windows is unchanged.

`mutants/row39.toml`: 47 mutants after the review (the buffer's bounds and
growth, the length the C library is told, the name it is given, the call's
reading, the guard over every line of the three databases, where glibc is
asked and how often, the second `-u` lookup's `Error()`, the logins asked
where and as often as the C asks them, FreeBSD's cut and cap), all killed:
by lsof-getpw's and lsof-core's tests, the Linux backend's and lsof-cli's,
the FreeBSD backend's, and four by the differential's account cases alone
(the `names-*` and `passwd*` modes, a gate of their own that runs them in
a minute). One more, the list glibc keeps looked at beside every line,
survived as equivalent (a database no line names has glibc's built-in
list, never empty nor `compat`) and the code it guarded was removed. The
six `pwd-warnings-*` mutants of `batch-a.toml`, three of `small-rows.toml`
and `names-nsswitch-first-line-wins` of `row38.toml`, whose code moved,
were re-anchored and re-run: killed.

## Fixed by matching a back-reference, and expressions past the `regex` crate's bounds, in `-c /regex/` (2026-11-19)

Row 38's three DEBTs (ledger `rx-back-reference`, `rx-past-the-size-limit`,
`rx-past-the-cost-limit`): glibc's `regcomp()` takes a back-reference
(`\(a\)\1`, `(a)\1`), an interval of a large class (`^\w{0,800}`) and an
expression of 64 of the locale's large classes (64 `\w*`), and the C lists
what they match; lsof-rs refused each, `back references are not supported`
or `Regular expression too big`, exit 1. Each is taken now, and matched.

**How.** The `regex` crate still answers every expression it took
(`posix_regex::CommandRegex`, the same translation, the same bounds), and
lsof-rs's own engine (`posix_regex/engine.rs`) the rest: an expression with a
back-reference, one past the crate's cost bound (`COST_LIMIT`, now the bound
on what the crate is asked, not on what is taken) and one whose program the
crate refuses for size (`SIZE_LIMIT`). The translator builds a tree beside
the pattern it writes; its leaves are the pattern's own atoms, read by
`regex-syntax` as the crate reads them (now a direct dependency of
`lsof-core`; it was already the crate's), so a character, a list, a class or
a word operator takes in the engine exactly what it takes in the crate. A
list's classes are built once for the expression, however many lists name
them. Without a back-reference the engine answers by reachability over the
command, an interval of more passes than the command has bytes being that
many; with one it searches every way of binding the groups, keeping only
the groups some back-reference names while one may still be read. Where
POSIX is unclear it reads as glibc does: a group inside a repetition keeps
what it matched in an earlier pass through a later pass that does not
reach it (`^(a|(b))*\2$` matches `bab`, glibc's answer; a strict reading of
POSIX's rule for nested groups would not match it). The search
(2026-11-20, after the reviews) first matches the expression as a regular
one whose back-references match anything, which rules out the starts
nothing can match from; then walks what is left to match depth first,
the fewest passes of a repetition and the first alternative first, from
every start in turns of the same length, doubled each round, so that a
match easy to find from one start is found in few steps however long the
others would take; a state nothing matches from is walked once for every
start, a group is kept as the first place in the command that holds its
text, and a group just set is checked against where it is named next.
Measured, against glibc 2.39's `regcomp()`/`regexec()` under
`LC_ALL=C.UTF-8` with lsof's flags: the 1,500 expressions of
`tests/posix_regex_glibc.txt` give glibc's answers by both engines, and the
500 of `tests/posix_regex_backref.txt` (back-references, basic and
extended, against 68 commands) POSIX's; 7,291 random expressions with a
back-reference, with lists, classes, case, characters past ASCII and word
operators among them, against 159 commands each, give glibc's answer but
where glibc's search is wrong (below) or a word operator meets a byte that
is no character (as before). On this host, `-c` against every process
(kernel threads' names of up to 33 bytes among them) lists what the C
lists for a back-reference and for a name of 27 bytes; the fuzz target holds
the two engines to the same answer for every expression the crate takes
(3,502 inputs of the corpus, then five minutes of fuzzing, no difference).

**What glibc's search gets wrong, and lsof-rs does not follow.** glibc's
`regexec()` does not search every binding: `get_subexp()` and
`sift_states_backward()` keep some. It misses a match that exists where the
group named sits under a repetition (`(a){0,2}\1` and `aa`; `^(a+)+\1$` and
`aaa`): 140 of the 7,291 random expressions, 1.9%. And, more rarely, it
finds one that does not exist: `^(.*)(.*)\2\1$` matches every command, and
`^(.*)(.*)a(a*)a\3\2\3$` matches `baaab` (2 of 1,500 random expressions of
starred groups named in another order; 5 of 300 of two to six groups
against real command names, `(.+)([[:alpha:]]+)(.*)(.?)(.*)\4\5\3\2\5` and
`kworker/u8:2-ev` among them; with no star, `^(.?)(.?)\2\1$` matches `a`;
each checked against Python's exhaustive `re`). And it dies: `regexec()`
gets SIGSEGV for some back-references inside a repetition against short
commands (`((a*)\2\2)*a` against `a` or `abcdefghijklmno`: the C exits
139, after 3.6 s at an 8 MiB stack, 0.07 s at 1 MiB, and runs on past a
minute with no limit; CI's runner killed it at the case's 15 s, so the
differential's case runs both binaries under a 1 MiB stack,
`LSOF_DIFF_STACK`). Following it would mean porting its matcher; lsof-rs answers by the
definition, and these are ledgered C-DEFECTs, each pinned
(`rx-back-reference-glibc-misses-a-match`,
`rx-back-reference-glibc-finds-a-match-that-is-not-there`,
`rx-back-reference-glibc-finds-a-match-in-crcomm`,
`rx-back-reference-glibc-segfaults`). Under `REG_ICASE` a back-reference
compares as glibc does, each character in the case `towupper()` gives it,
the simple mapping, one character for one, as glibc 2.39's tables have it
(`(é)\1` matches `éÉ`, `(σ)\1` matches `σς`, `(.)\1` matches `ᾳᾼ`, `(ß)\1`
does not match `ßẞ`; measured for every character: 1,450 that
`towupper()` changes), and where a side is a byte that is no character,
byte by byte as glibc compares its upper-case copy of the command
(`(\xc3)\1` matches `\xc3é`). glibc fails where `towupper()` changes a
character's length in UTF-8 (`(ȿ)\1` and `ȿȿ` under `i`, and 17 more such
characters, `ɐ`, `ɑ`, `ɒ`, `ɜ`, `ɡ`, `ɥ` among them; also a literal: `ȿȿ`
against itself); lsof-rs matches. No fixture carries such a name, so this
one has no differential case.

**Where the C does not answer, and lsof-rs does.** glibc writes an interval
out as copies of what it repeats, and builds sets for every pair of copies:
`\w*` 32,000 times (96 KB) and `a{0,32767}` 12,000 times end in `Memory
exhausted` after 10 to 12 s at an 8 GB limit, `(a{32767}){32767}` and
`(.{0,32767}){0,32767}\1` too, and `(.*){1,32767}z` compiles for longer than
two minutes. lsof-rs writes nothing out: each of these compiles in under
100 ms and answers a 63-byte command in at most about a second (the worst
found, `((((.?)*)*)*)*` 9,000 times, 128 KiB; `\w*` x 32,000 0.45 s; most
in milliseconds). glibc's back-reference search is exponential: it took
18.5 s for `(.*)(.*)(.*)\3\2\1$` against 63 `a` (lsof-rs 2 ms), 5 s for
seven groups named in order (`(.*)` x 7, `\1`..`\7$`) against
`abcdefghijklmno` (lsof-rs 3 ms), and over a minute for nine named in
reverse against 15 bytes (lsof-rs 2 ms).

**What is left.** lsof-rs's search with a back-reference is bounded
(`SEARCH_BUDGET`, 4,194,304 steps a command, about 0.4 s; `SEARCH_MEMORY`,
32 MiB of what it holds, measured at most 28.5 MB); past either the command
is taken as not matching. Until 2026-11-20 the budget was a million steps,
one for the starts tried from the first, and a search spent it there before
it reached the start where every group matches nothing:
`(.*)(.*)(.*)(.*)\4\3\2\1$` against `kworker/u16:0-ext4-rsv-conversion`, or
seven groups against 15 bytes, said no match where glibc says match in
milliseconds (the reviews' cases). Now every start has its turn, and a match
the search from one start finds in `t` steps is found within about
`4 (n + 2) t` steps however long the others would take (`n` the command's
length). And until the same day's second review a repetition was answered
by every way it can end with every group it sets, a relation of about
`n^(2g+1)` entries for `g` groups read after it, which ran past the budget
on 15-byte names glibc matches in milliseconds: `^((.)|(.*)|(.*))*\4\3$`
against `systemd-journal` (glibc 5 ms), `^(.|(.*)|(.*))*\2\3`,
`^(.|(.*)|(.*)|(.*))*\2\3\4` (glibc 0.11 s) and
`^((.)|(.*)|(.*)|(.+))*\4\3` against 14, 15 and 63 bytes said no match,
and the search held up to 123 MB. Now such a repetition is walked a pass at
a time: a pass that matches nothing is made at once, as the sets of groups
it sets to nothing; a pass that sets at most two groups is listed whole and
one that sets more walked item by item; and a group the passes set whose
text no back-reference after it can read (as far as the expression read as
a regular one tells) is taken as unset, so that the states that differ only
there are one. Each of those cases matches within 5,639 steps (2 to 4 ms,
a harness's start included) and 3.5 MB; end to end, `lsof -n -P -a -p P -c
'/^(.|(.*)|(.*)|(.*))*\2\3\4/' -t` lists P named `systemd-journal` in
0.01 s, the C in 0.15 s, where lsof-rs had listed nothing in 0.5 s and
exited 1. Measured since: of 9,000 random expressions of three to nine
groups each named again in random order, against a 63-byte name, 3 reach a
bound, and none of those has a match when searched with 32 times the budget
(glibc says no match for each); the 3,942 that match are all found within
it. Of 6,000 random pairs of a repetition of an alternation or a run of
groups, each named again, and a name of 14 to 63 bytes (313 of the first
3,000 had reached the budget before), 60 reach a bound, and 2 of them have
a match, found past 4.2 million steps, which glibc finds in 0.09 and 0.53 s:
`((.+)|((.*)*)|(..)|([^/]*)|(\w*))*\6\5\4\3\2` against a 63-byte kernel
thread, and a repetition of eleven alternatives against
`kworker/R-kthrotld`. There lsof-rs says no match where the C matches; of
the other 58, 55 have no match and 3 are not answered with 32 times the
budget (glibc says no match for all but one, on which it runs past 20 s).
On a 63-byte name a pass of four groups each read again can take past the
budget where glibc takes longer still: `^((.+)|([^/]*)|([^/]*)|(.*.*))*\5\2\4\3\2`
has a match lsof-rs finds in 7.0 million steps (0.8 s) and glibc does not
answer within 30 s. Random expressions of one to seven groups and their
back-references against this host's command names (18,000 expression and
name pairs) never come near a bound (the most 97,271 steps), and every
answer is glibc's but where glibc finds a match that is not there (4
expressions, 14 pairs; Python's `re` and an exhaustive model say no).
A command of more than 1,024 bytes (`OWN_COMMAND_MAX`; no
system names a process so) is not searched by the engine and is taken as
not matching; an expression of more than 262,144 nodes (`TREE_LIMIT`; no
argument of 128 KiB holds one) or nested 100 deep is still `Regular
expression too big`. What a run costs is that of a command times the
distinct command names (each answer is kept) times the expressions; under
`-a`, as in the C, only the processes `-p`, `-g` and `-u` let through are
asked (THREAT-MODEL.md has the measured figures).

### What the gate gained

The differential's `rx-back-reference`, `rx-past-the-size-limit` and
`rx-past-the-cost-limit` match the C now, and with them
`rx-back-reference-basic`, `-any-character-twice`, `-ignore-case`,
`-to-a-group-that-matched-nothing`, `-last-pass`, `-to-an-open-group`,
`rx-past-the-size-limit-whole-command` and `-nested-intervals`; each but
`-to-an-open-group` fails on 4b5e99e. The C-DEFECTs are ledgered and
pinned: their cases keep the pids out of the output (`-V -d 999`), so the
diff that is accepted is lsof-rs's answer as well as the C's. 2026-11-20:
`rx-back-reference-seven-groups-at-the-end` matches the C and fails on the
search of 2026-11-19. `mutants/regex-parity.toml` holds a mutant for each
bound and rule the engine added; those that only save steps are killed by
the step counts of `the_search_takes_few_steps`.

## Fixed by ending the options where the C's `GetOpt()` ends them (2026-11-19)

Row 12, a DECISION since 2026-09-25 (ledger
`options-after-a-name-are-still-options-in-lsof-rs`), reversed by the
maintainer on 2026-11-19: lsof-rs parses its command line as the C does.
The C's `GetOpt()` (`src/main.c:1888-2000`) tests each new word before it
reads a letter of it, and returns EOF, which ends `main()`'s option loop,
at a word that opens with neither `-` nor `+`, at a word that is `-` or
`+` alone, and at `--` or `++`; it takes the last two, and leaves the
others as the first name (`GOx1`). `main()` hands every word from there to
`ck_file_arg()` as a name, whatever it opens with. lsof-rs had read options
wherever they stood, so `lsof /nonexist -p 1` said one status error, not
three (it exited 1 all the same: its one path failed, rows 19 and 77), and
`lsof FILE -a -p PID`, FILE open by PID, listed it and exited 0. Now `crates/lsof-cli/src/args.rs` `parse_options` makes the same
test at the start of each word (never inside a word an option gave back
after its digits, where `GetOpt()` makes none: `-r 1-` is still the letter
`-`, row 152), and every word after is a path.

Measured against the C (4.99.6, glibc 2.39), each identical in stderr and
status after the change (the usage block against lsof-rs's usage line, row
114), and in stdout byte for byte where it was 40 lines or fewer; 640
command lines in all, run under `unshare -m -n` with
`RES_OPTIONS=attempts:0`. The 12 whose stdout is a whole-host listing
(`-F FILE`, `-T FILE`, `-c "" FILE`, `-K -- FILE`, `-K - FILE`, `-K +
FILE`, `-K ++ FILE` twice, `+m FILE` twice, `+m FILE -p 1` and `-p 1 FILE
-p 2 -a`) were compared by line count, within 5% (at least 10 lines): the
host's processes change between two runs, so no two such listings are the
same bytes.

* `lsof /nonexist -p 1`: `status error on /nonexist`, `on -p`, `on 1`, exit
  1. `lsof FILE -a -p PID`, `FILE -iTCP:N`, `FILE +D DIR`, `FILE -t`,
  `FILE -h`, `FILE -v`, `FILE +m`, `FILE -c sleep`, `FILE -e /nosuch`,
  `FILE -u 0,^0`, `FILE -o -s`, `FILE -F -t`, `FILE -X -i`, and two or three
  names before the options (`FILE /nonexist -a -p PID`): FILE's rows and a
  status error for each later word, exit 1. Each of 45 option words
  (most of those the Linux C knows, and `-k`, `-A` and `-z`, which it does
  not) after a name, alone and with a value word.
* `--` and `++` end the options and are taken: `-- -p` is the name `-p`;
  `++ -p 1` two names; `-p PID ++` lists PID, exit 0; `++ ++ FILE` and
  `++ -- FILE` name `++` and `--`. After a name `--` is a name like any
  other (`FILE -- -p PID`: three status errors). lsof-rs had said
  `illegal option character: +` for `++`.
* `-` and `+` alone are the first name: `- FILE` and `+ FILE` say
  `status error on -` (`on +`) and list FILE. lsof-rs had refused them,
  `a lone '-' is not a valid option` and `unsupported option: +`.
* An option whose value is optional takes the next word only when it opens
  with neither `-` nor `+`; one that gives a whole next word back has it
  read where a word starts. So `+c x -W` is `+c not followed by width number`
  alone, `x` and `-W` names never looked at (lsof-rs had added the `-W`
  line: row 83); `-o x -t`, `-S x -t`, `-L x -t` and `+L x -t` name `x` and
  `-t` (lsof-rs had read `-t`); and `-L ++`, `-F ++`, `-g ++`, `-i ++`,
  `-s ++`, `-x ++`, `-T ++`, `-o ++`, `-S ++`, `-K ++`, `-f ++` and
  `+m ++` give `++` back, which ends the options. An option whose value is
  required takes the next word unless it is `--`, `++` included (`-p ++` is
  `illegal process ID: ++`, as before). The stop rule changes no value: every option with a value,
  given `f`, `x`, `5x`, `--`, `-a`, `-`, `+`, `++` and `""` before a name,
  matches.
* `+d`/`+D` before a name expand DIR; after one they are names (`FILE +D
  DIR`: `status error on +D`, and DIR's own entry). `+m FILE` takes FILE as
  the supplement; `FILE +m` names `+m`. `-k` is no Linux option either way.
* `--etw`, `--unicode` and `--ascii` are the C's letters everywhere but
  Windows: `--etw FILE` is `illegal option character: -` and `-e not
  followed by a file system path: "tw"`, `--unicode` the same `-` and
  `can't get UID for nicode`, `--ascii` the `-` and `unknown -s protocol:
  "cii"`, each then the usage, exit 1, as is `-L --etw FILE` (given back
  whole, it is read as letters). lsof-rs had taken all three as its own,
  wherever an option word stood, and listed FILE, exit 0. On Windows they
  are lsof-rs's own (row 155), and only where the C would read an option
  word: not after the options end, not in a word an option gave back.

What stays as it was: the C reads `''` after another name as that name
again (row 79, C-DEFECT, its `Readlink()` reads a buffer it never wrote:
`/nonexist ''` says `/nonexist` twice, `/ ''` lists the root file system);
lsof-rs says `status error on : No such file or directory`, before this
change as after, and `-- FILE ''` was already so. `-e --` quotes `""` where
the C quotes `(null)` (row 131). The help, the version report and the
escaping of a byte in `illegal option character` are rows 114, 150 and 122.

A name taken from inside a word an option gave back after its digits, where
a 0xff byte (`GetOpt()`'s EOF, row 92) ends the options, is that word as the
command line gave it, as the C's names start at `argv[GOx1]`: `-o $'1\xfft'
FILE` says `status error on 1\xfft` (and so `-S`, `+L`, `-r`, `+r`, `-to`;
`-o $'1t\xffa'` reads `-t`, then names `1t\xffa`). lsof-rs had named the
word it rebuilt to read on, `-\xfft`, a word not on the command line
(measured on 17ebfa4 and b761c96 alike).

### What the gate gained

* **Differential**: `options-after-a-name-are-names` (the old ledgered case,
  now a MATCH that compares stderr), `terse-after-a-name-is-a-name`,
  `double-dash-after-a-name-is-a-name`, `options-after-two-names-are-names`,
  `inet-after-a-name-is-a-name`, `plus-d-after-a-name-is-a-name`,
  `plus-m-after-a-name-is-a-name`, `help-after-a-name-is-a-name`,
  `lone-dash-is-the-first-name`, `lone-plus-is-the-first-name`,
  `double-plus-ends-the-options`, `double-plus-after-the-options-is-taken`,
  `plus-c-word-given-back-ends-the-options`,
  `offset-word-given-back-ends-the-options` and
  `links-double-plus-given-back-ends-the-options`, each `with_stderr`; all
  15 diverge with b761c96's lsof-rs and match now. Then, with the review's
  fixes: `nonutf8-0xff-after-digits-names-the-word-o`, `-S`, `-plus-L`,
  `-plus-r` and `-terse`, `long-option-etw-is-letters`,
  `long-option-unicode-is-letters`, `long-option-ascii-is-letters` and
  `long-option-given-back-is-letters`, each `with_stderr`; all 9 diverge
  with 17ebfa4's lsof-rs and match now.
* **Unit**: `args.rs` `options_end_where_getopt_ends_them`;
  `a_plus_word_is_a_cluster_of_options` now has `+` alone a name;
  `long_options_are_windows_words_where_an_option_stands` (the Windows
  parse read on any platform through a test switch); and
  `a_path_that_is_not_utf8_is_read_as_bytes` names the given word.
* **Mutants**: `mutants/argorder.toml`.

## Fixed by making `-r` operate like the C (2026-11-18)

Row 152's residue and row 36's closed-pipe rule, as the user asked: "Make
-r operate like C. As a general rule, make sure everything operates like
the C version", and where the C is unsafe, safe code that gives the C's
output. Each rule below was measured against the C (4.99.6, glibc 2.39)
first.

* **The delay and the count are the C's `int`s** (121). `RptTm`
  (`ctx->repeat_time`), `RptMaxCount` and the loop's `pr_count` are `int`,
  summed `i = (i * 10) + d` and wrapping, and the sleep is `sleep(RptTm)`,
  an `unsigned int`. Measured: `-r 4294967297` repeats every second (it is
  1), `-r4294967296` is one cycle and no marker (0), `-r1c4294967297mX` one
  cycle, `c4294967298` two, `c4294967296` no count; strace shows
  `-r2147483648` sleeping 2147483648 seconds, `-r4294967295` 4294967295 and
  `-r6442450945` 2147483649. lsof-rs reads them so (`c_int_digits` in
  `args.rs`, the `-o` count's reading since item 117) and sleeps the same
  `unsigned int`, so a delay that wrapped negative sleeps up to 136 years
  as the C's does: never for ever, and nothing overflows; a negative count
  is met only after the counter wraps round to it, as the C's.
* **`%s` is glibc's `mktime()`.** `strftime()`'s `%s` copies the time,
  calls `mktime()` on the copy and prints what it returns, -1 on failure,
  unchecked (`strftime_l.c`); `mktime()` calls `tzset()` and then
  `__mktime_internal()` with its process-wide guess at the offset,
  `localtime_offset`, which starts at 0. `lsof-core/src/timefmt.rs`
  (`LocalTime::mktime`) is that function line for line: the month and year
  normalisation, `ydhms_diff()`'s leap days in its `int`s, the six probes,
  the spring-forward oscillation, the `tm_isdst` search in strides of
  601200 seconds to 457243209 / 2 + 601200 and its hour's fallback, the leap
  second clamp, `ranged_convert()`'s halving where a year does not fit an
  `int`, and the guess carried from call to call. Measured: in Asia/Almaty
  the hour 2024-02-29 23:00-24:00 comes twice with one `tm_isdst`; a new
  process prints `%s` of 23:30 +06 (t=1709227800) as 1709231400, the +05
  one, and one whose last `%s` was at +06 prints 1709227800; New York's
  fall and spring hours with each `tm_isdst`, a `tm_isdst` no time near has
  (1960, 2050, 1883: an hour off), `tm_year` at `INT_MAX` and `INT_MIN`,
  seconds past 59 and below 0, a month of -25, a crafted zone whose two
  days of another offset the search's 601200-second stride steps over: 22
  sequences, each a new process, all the same (`lsof-core/tests/mktime_glibc.txt`, a unit test),
  and 4,047 `%s` among 118,516 regenerated `strftime()` vectors, all the
  same. The state is one value a process makes once, and a test makes its
  own or calls `LocalTime::reset()`, so no test depends on another's order.
* **`/etc/localtime` is looked at again.** With `TZ` unset glibc's
  `localtime()` (`tzset_internal(1)`), `mktime()` and `tzset()` reach
  `__tzfile_read("/etc/localtime")` each time, which `stat()`s it and reads
  it again where it was not in use or its `st_dev`, `st_ino` or whole-second
  `st_mtime` changed, keyed by the `fstat()` of its last open; a file that
  has gone, or fails, is UTC named `UTC`, and the next call opens it again
  with no `stat()` first. With `TZ` set and unchanged (`old_tz`) nothing is
  looked at, whatever it names. `localtime_r()` reads the zone once a
  process. lsof-rs keeps that state (`LocalTime`): the marker's
  `localtime()` and `%s`'s `tzset()` at each cycle `stat` the file as the C
  does. Measured in a mount namespace with a tmpfs over `/etc`: renamed
  over half a second into `-r1c3m%Z%z`, the second and third markers are
  the new zone's; rewritten in place with its time put back, none is; gone
  at half a second and back at one and a half, `UTC+0000` and then the new
  zone; `TZ=/etc/localtime` and a rename, the old zone three times. strace
  shows the C's `newfstatat` at each call and its `openat` only where the
  key changed, and lsof-rs's calls in the same order (unit test
  `with_tz_unset_etc_localtime_is_looked_at_each_call`).
* **`posixrules`.** A rule string that names daylight time and no rule
  (`EST5EDT` where no file of that name is) makes glibc's
  `__tzset_parse_tz()` call `__tzfile_default()`: `TZDIR/posixrules` read,
  its transitions moved by the offsets asked less the file's
  (`rule_stdoff`, and `rule_dstoff`, which the read itself never sets, so
  it is the last call's), its types made the two asked for and named as
  asked, `tzname` set, the file's key zeroed so it is read again, and
  `old_tz` forgotten, so that each call looks for a file of the string's
  name again (a `stat` once one is in use) and reads `posixrules` again
  (strace: `newfstatat FOO3BAR`, `openat FOO3BAR`, `openat posixrules`,
  each call). lsof-rs does each step. Measured: `TZ=FOO3BAR` with New
  York's `posixrules` gives 2001-09-08 23:46:40 BAR -0200, and 2040-06-22
  13:46:40 **EDT -0400**: past the file's last change its footer decides,
  names and offsets both (`__tzfile_compute()`'s override of the names,
  `zone_names == &leaps[num_leaps]`, can never hold in 2.39's one
  allocation, so it never runs); with Sydney's `posixrules`, in daylight
  time in November, `BAR-0200` where lsof-rs had taken the United States'
  rule, `FOO-0300`.
* **Zone files, as glibc reads them, safely** (`TzData::load`,
  `lsof-backend-linux/src/zonefile.rs`). A file is opened with
  `O_RDONLY|O_CLOEXEC|O_NONBLOCK` (rustix) and `fstat`ed. A regular file is
  read as `__tzfile_read()` reads it: every check, in its unchecked
  `size_t` arithmetic where that decides (counts `decode()`d as a signed
  `int` and cast, the version 1 block skipped by a `long` seek that may step
  back, the footer's length from `st_size`, the allocation's overflow
  checks, `type_idxs[i] >= typecnt`, `isdst > 1`, `idx > charcnt` (equal is
  taken), the footer's newline, its last byte dropped, its text cut at its
  first NUL, an empty one none), and `__tzfile_compute()`'s search from its
  guess at two changes a year. There is no size limit (lsof-rs had refused
  a file past 1 MiB): every read is bounded by `st_size`, a file's data up
  to 64 MiB is copied into memory and a longer one read where it lies
  through the descriptor kept open, a 64 KiB piece at a time, and a name is
  kept to 16 MiB, more than any marker's buffer can hold, so memory is
  bounded whatever the file's size. Measured: a 20 MiB footer `QQQ-3`, a
  NUL and the rest, is `QQQ+0300` in both. A file that is no regular file
  is read as glibc's stdio would read it from a stream: each read after
  `poll(POLLIN)` (a FIFO no writer has opened reads as its end at once),
  for at most **3 seconds in all**, the user's choice: the 44-byte header,
  then, for a version 1 file, the data its counts give, and nothing more.
  That is all glibc can use of a stream: a version 2 file needs a seek a
  pipe refuses and a device's `st_size` of 0 cannot hold. Measured: a FIFO
  a writer sends a version 1 file through is `ABC+0100` in both; a version 2
  one is unnamed UTC, `+0000`, in both; `/dev/zero` (one 44-byte read here,
  one 4096-byte read in the C, the magic refused), `/dev/null` and a
  directory are UTC named `UTC`; a socket's open fails (`ENXIO`); a FIFO
  with no writer holds the C for ever and lsof-rs 3 seconds (ledgered,
  `repeat-tz-fifo-with-no-writer-holds-the-c`). The same reader serves
  `TZ` and `/etc/localtime`. `TzData::load` is fuzzed (`timefmt`).
* **Standard output is glibc's stdio, and `SIGPIPE` the inherited one**
  (36). The C never touches `SIGPIPE` and never checks a write: `Exit()`
  calls `exit()`, the repeat loop casts `fflush()`'s result away before
  `sleep()`, and glibc's stdio makes one `write(2)` attempt per full buffer
  and per flush, drops the buffer where it fails, and goes on. Measured
  over 28 runs (`-p 1`, `-F`, `-J`, `-r1c3`, `-r1`, `+r1c3`, `-V`, `+m`,
  `-h`; stdout on a closed pipe and on `/dev/full`, stderr on both;
  `SIGPIPE` at its default, ignored, blocked), the C and lsof-rs alike: a
  closed pipe with the default kills the run with the signal at that write
  (Python's `returncode` -13, the shell's 141); ignored or blocked, and on
  `/dev/full`, nothing is said and the status is the usual one (0, 1 for a
  search failure); `-r1` into a dead pipe under `trap '' PIPE` runs until
  killed, a cycle a second, never spinning. lsof-rs had exited 141 itself
  at its first failed write, whatever the disposition, and said `lsof:
  write error` and exited 1 on a full disk. Now `lsof-sigpipe`, a crate of
  three audited `unsafe` sites, reads the disposition from an `.init_array`
  constructor before the Rust runtime sets `SIG_IGN` (as uutils does), and
  `main` puts `SIG_DFL` back where it was inherited and the signal is not
  blocked (`SigBlk` of `/proc/thread-self/status`); `lsof-cli/src/stdio.rs`
  is glibc's buffer: `st_blksize` up to `BUFSIZ` (4096 on a pipe),
  line-buffered on a terminal, written to descriptor 1 itself, flushed
  before each `-r` sleep and at exit, never an error; since the review
  (below) a port of glibc's `printf()`, `fputs()`, `putchar()` and `puts()`
  paths, fed the C's own calls. strace of `-r1c3mX` into a dead pipe,
  `SIGPIPE` ignored: the C `write(1, …, 4096)` and `write(1, …, 257)`,
  both `EPIPE`, and its sleep, each cycle; lsof-rs the same. stderr was
  already the C's unchecked `fprintf()`; a reader gone now kills the run
  with the signal there too, rather than exit 141. Off Unix (Windows),
  which has no `SIGPIPE` to inherit, a closed pipe still ends the run with
  141; other failures are dropped there as well.
* **Raw bytes stay escaped** (122, the user's choice: "KEEP ESCAPING").
  `lsof -h` and the new man page, `docs/lsof-rs.1`, say so, with the 3
  seconds above, in its DIFFERENCES FROM THE C LSOF section.
* **No `localtime()` or `mktime()` the C does not make.** The marker the
  parse tried, as the C's `util_strftime()` tries it there, is kept with
  its buffer; lsof-rs had made it a second time before the loop, one more
  `stat` of `/etc/localtime` and one more `mktime()` guess than the C's.

### What stays open

* The sleep is `std::thread::sleep`, `CLOCK_MONOTONIC`, where glibc's
  `sleep()` is `CLOCK_REALTIME` (strace): the same unless the clock is set
  during a sleep.
* A footer whose rule string names daylight time and no rule is now glibc's
  (see the review section below); one undefined read is left: where
  `posixrules` is missing, the first time past the zone's last change reads
  the leap seconds of the zone glibc has just freed, whose first 16 bytes
  its allocator has written over, so the result changes from run to run
  (measured: 2 runs in 8 of a 460-byte zone put a leap second at 0, 6 did
  not); lsof-rs reads the zone's leap seconds as they were (C-DEFECT, not
  reproduced). A file with no type (in its version 1 block or its version
  2 one), and a version 1 abbreviation with no NUL, are glibc reads past
  its allocation: no zone, and the name cut at `charcnt` (a fuzzed Kolkata
  whose second header counts no type is `+2330141` in the C, garbage, and
  UTC in lsof-rs).
* A zone file of more than 64 MiB of data is read where it lies, its path
  opened again for each read and no descriptor kept; one replaced or
  written while it is in use is read as failing (its bytes 0), where glibc
  keeps its copy. A stream's (or a version 1 file's past its `st_size`)
  version 1 data past 64 MiB is refused, to keep memory bounded, where
  glibc reads it whole (measured: a FIFO sending 64 MiB and 50 bytes of
  data is `ABC+0100` in the C, `+0000` in lsof-rs). A file so large that
  glibc's `malloc()` of it fails is no zone in the C and is one in lsof-rs
  (host-dependent, unmeasured).
* A name kept to 16 MiB where glibc keeps every byte: the same output,
  since no marker's buffer is that long (a Linux argument is at most 128
  KiB, so a marker at most 1 MiB).
* `-E`/`+E` and DNS over TCP: glibc's `send_vc()` writes with `writev()`,
  which a reset connection meets with `SIGPIPE`; std's socket writes use
  `MSG_NOSIGNAL`. Unmeasured.
* lsof-rs's helper process for `-S` (`lsof_backend_linux::safefs`): a write
  to a helper that died on its own now meets `SIGPIPE` at its default,
  where it had been an error the run went on from; the C's own child
  (`doinchild()`) is the same.
* FreeBSD: a zone file that is no regular file is not read at all (no
  FreeBSD C here to measure), and its `SIGPIPE` follows the same
  constructor (FreeBSD's rtld runs `.init_array`): measured by the parity
  review of the third FreeBSD run, a closed pipe with `SIGPIPE` at its
  default ends both with 141 (`-r 1`, a plain run, `-F`).

### What the gate gained

36 differential cases. `repeat-delay-and-count-wrap-as-the-cs-int`,
`repeat-delay-wraps-to-zero`, `repeat-count-wraps-to-one` (each a TIMEOUT
on 445d51d, which slept 4294967297 s or counted 4294967297 cycles).
Thirteen in the new `LSOF_DIFF_MT=tz-*` modes (a tmpfs over `/etc` and a
job that changes `/etc/localtime` half a second in): `repeat-tz-*` and
`repeat-marker-percent-s-is-mktimes` (linux-rules.json masks all but the
leading digits after `MKT`), of which swap, gone, `%s`, `posixrules`, the
20 MiB file and the version 1 FIFO fail on 445d51d and the in-place
rewrite, `TZ` set, `/dev/zero`, `/dev/null`, a directory and the version 2
FIFO are controls that matched before and after; the FIFO with no writer
is ledgered. Ten in the `wr-*` modes (stdout on `/dev/full`, or on a
closed pipe with `SIGPIPE` at its default, ignored or blocked, the status
printed): seven fail on 445d51d. Unit tests: `timefmt.rs` (16, the 801
kept vectors and the 22 `mktime()` sequences among them), `zonefile.rs`
(2), `stdio.rs` (6), `lsof-sigpipe` (2), `repeat.rs`, `args.rs`;
`tests/stdout_errors.rs` rewritten to the C's behaviour (8, two new under
`trap '' PIPE`). Mutants: `mutants/r-parity.toml`.

## Fixed after the review of `-r` like the C (2026-11-19)

Two reviews of the `-r` work found output that was still not the C's.
Each is now measured against the C and reproduced, a test failing before.

* **Each stdio call the C makes is one here** (36). glibc drops what is
  left of the call a failed write happened in, and on a terminal writes a
  line where a `putchar('\n')` ends it but not inside a call that fits
  whole; lsof-rs had written a `-F` set, a table row, `+m`'s table at once
  (a transient `EAGAIN` on fd 1, measured with `strace -e
  inject=write:error=EAGAIN:when=1+2`: the C's reader got 16384 bytes of a
  `-F`, lsof-rs's 19708; on a terminal the C wrote 2328 writes, lsof-rs
  one a set). `lsof-cli/src/stdio.rs` is now a port of glibc 2.39's output
  path (`fileops.c`, `genops.c`, `printf_buffer_to_file.c`): `printf()`
  straight into the buffer while it has room, then a one-byte stage, or a
  128-byte one where the buffer has none (a terminal's); `fputs()` and
  `puts()` as `_IO_new_file_xsputn()`; `putchar()` as
  `_IO_putc_unlocked()`. A harness ran 850 random call sequences through
  it and through glibc itself (`setvbuf()` buffers of 1 to 4096 bytes,
  line- and fully-buffered, writes failing as strace injects): the same
  bytes and the same writes in every one. The renderers cut their output
  where `print.c`'s calls cut it (`render::Calls`): the table's `printf("
  %*s")` a cell, the header's grouped `printf()`s, `safestrprt()`'s
  `putc()` a printable byte and `fputs()` an escape, `-F`'s
  `printf("%c%s%c")`, `putchar()`, `printf()` and `putchar()` for `c`,
  `n`, `s`, `o` and `i`, `print_tcptpi()`'s calls, JSON's
  `json_puts_escaped()` a byte or an escape, the marker's `puts()` and
  `-F`'s `putchar()`s, `+m`'s `printf()` a line, `-V`'s `printf()` and
  `safestrprt()`. Measured with strace injecting `EAGAIN` at writes 1, 2,
  3, 1+2, 2+3 and 5..9 of fd 1, on a pipe and on a pseudo-terminal, under
  `-F`, `-F0`, the table, `-T qs`, `-j`, `-F pcfn`, `-r1c3`, `-F -r1c2m…`,
  `-t`, `-V`, `-K`: the same bytes received and the same writes as the C
  in all 140 runs; `-J` differs only by its `lsof_version`. Residue: where
  stdout's buffer is under 128 bytes (an `st_blksize` that small), glibc's
  `fputs()` and `putchar()` write differently from a `printf()` of the
  same bytes, and lsof-rs writes every call as a `printf()` but `puts()`;
  a `^` followed by `@` to `_` in an addition lsof-rs keeps printed is
  taken for one `^X` escape (one call where the C's `putc()`s make two);
  `printname()`'s `fputs(" (")` and the like are a `putc()` a byte. Each
  matters only to a write that fails at that byte.
* **A run that ends at `-h`, `-v` or `-F ?` writes stdout's buffer**:
  `lsof +m +d /tmp -h 2>/dev/null | wc -c` is 551 in the C on the review
  host, and was 0 in lsof-rs, which returned from `main` past its flush.
* **A backend that ends the run flushes stdout first**, as the C's
  `exit()` does: `can't fopen(/proc/mounts, …)` and a `-S` helper that
  cannot start end through `lsof_core::safefs::exit`, which runs the flush
  the binary registers (`set_exit_flush`). Neither has output before it in
  any run measured; the order is the C's.
* **A footer that names daylight time and no rule** (`EST5EDT`,
  `FOO3BAR`), past the zone's last change: glibc 2.39's
  `__tzfile_compute()` calls `__tzset_parse_tz()` on it, which calls
  `__tzfile_default()`, which reads `posixrules` over the zone being
  computed from. Where `posixrules` is there, the time is worked out from
  `tz_rules` as the parse left them, cleared (the day `J0` 0, at second
  0, so that daylight time is most of the year: `BAR -0200` in January),
  the leap seconds are `posixrules`', and the zone is read again at the
  next call; where it is not, the zone is gone for good: the string's
  names with the United States' rule are the time at every later call,
  before the zone's last change too, with no leap second (measured with
  glibc's `localtime()` and `strftime()`, a call a line in one process,
  `-100 0 1000000000 2224000000 972799200 -100`: `AAA +0100 14300`, `BAR
  -0200`, …, `AAA +0100 14300` with `posixrules`; `AAA`, `FOO -0300`,
  `BAR -0200`, `BAR -0200`, `BAR -0200`, `FOO -0300 -100` without it).
  lsof-rs had taken the United States' rule each time and kept the zone.
  This was ledgered as a C-DEFECT, not reproduced; it is reproduced. A
  reviewer's fuzzer of mutated zone files and footers (6000 runs, half of
  them with no `posixrules`, the times in one process) finds no
  difference but the undefined reads of "What stays open" above (one
  file in 6000, a header that counts no type).
* **A version 1 file is read to its end whatever `st_size` says**:
  glibc's `fread()`s never ask it, so `TZ=/proc/self/environ` holding a
  version 1 zone is `ABC+0100` in the C, and was `+0000` in lsof-rs,
  which bounded every regular file by its `st_size` of 0. The read is
  bounded by what the header says follows and by 64 MiB, and holds what
  the file gave.
* **No zone file is kept open**: lsof-rs listed `3r REG
  /usr/share/zoneinfo/America/New_York` of its own where the C, which
  `fclose()`s it, lists none, and its descriptors were one off the C's. Data
  up to 64 MiB is copied and the descriptor closed at the end of the read;
  more is read where it lies, the path opened again for each read and
  checked to be the same file (device, inode, size, and the modification
  and change times to the nanosecond). Measured with a 90 MiB zone: both
  `CCC+0300`, neither lists the file.
* **A zone file under another process's write lease is waited for**: an
  `O_NONBLOCK` open of it fails with `EWOULDBLOCK` (and starts the break),
  where glibc's blocking `fopen()` waits until the holder lets go:
  measured with a holder that lets go a second after its `SIGIO`, the C
  `IST+0530` after it, lsof-rs `+0000` at once. The open is tried again
  every 10 ms, within the 3-second deadline a stream has; past it the file
  is unreadable, where the C waits up to `lease-break-time` (45 s).
* Found on the way: **the COMMAND column is `CmdColW` wide** even where an
  escape that does not fit cuts every cell short of it (`abcdefgh^A` under
  `+c 9`: the C nine columns, lsof-rs eight); and **`%Y`, `%C`, `%G` of a
  year past an `int` wrap** as glibc's `int year = tm_year + 1900` does
  (`-2147483648`, where lsof-rs printed `2147483648`), and `%y` is of
  `tm_year`.

Cases: `plus-m-before-help-is-written`; twelve in the new
`LSOF_DIFF_MT=wr-trace-{pipe,tty}-{none,1,2+2,3+3,4..6}` modes (the run
under strace, writes to fd 1 failing as named, the sizes of the writes,
the status and what the reader got), of which seven fail on a46e03c
(`write-trace-plus-m-on-a-terminal` among them);
`repeat-tz-footer-with-no-rule-reads-posixrules`,
`…-and-no-posixrules` (a control) and
`repeat-tz-file-under-a-lease-is-waited-for` in the `tz-*` modes (new
variants `nofoot`, `nofootnorules`, `lease`). Unit: `stdio.rs` (the
vectors measured with glibc), `golden.rs` (a row's calls, the COMMAND
width), `timefmt.rs` (the footer, the version 1 file, the file not kept,
the year), `zonefile.rs` (the lease's retries, the reads by path),
`safefs.rs` (the exit flush), `main.rs` (the calls before a login),
`stdout_errors.rs` (`+m` before `-h`). Mutants: the review's section of
`mutants/r-parity.toml` (28), and 14 older ones whose anchors moved.

## The C frees a protocol twice (2026-11-19)

C-DEFECT, not reproduced. `-i` with a protocol and a port list
(`-iTCP:9,22`) makes one network-address entry per port, each a copy of the
parsed spec (`enter_nwad()`, `nc = *n`), so every entry holds the same
`proto` string; the C's cleanup at exit frees each entry's `proto`
(`lib/lsof.c`, "Free network address list"), the same pointer once per
entry. A double free is undefined behaviour, and what it does depends on
the C library: glibc 2.39 here passes it silently (the run's output and
status are the C's own), but with `MALLOC_CHECK_=3` it aborts, `free():
double free detected in tcache 2`, status 134; and glibc 2.43 (the Ubuntu
26.04 CI runner) aborts every time, its buffered stdout lost, so the C
printed nothing and died of `SIGABRT`. lsof-rs has no such free and
prints the listing with the C's status as glibc 2.39 runs it. Not a
ledgered case, since the C's result is the C library's choice; the
differential's `inet-port-list` gives its list no protocol (`-i:9,PORT`),
which shares nothing and still tests the list.

## Fixed by `+n`, `+P`, `+r` and `+m`, like the C (2026-11-14)

Rows 152, 153 and 154, the four `+` options lsof-rs had refused (`unsupported
option: +n`), as the maintainer asked: "just like the C", never at the cost
of safety. Each rule below was measured against the C (4.99.6, glibc 2.39)
before it was written; where this round's brief said otherwise, the
measurement is what is written here, and the brief's error is named.

* **`-r [t[c<N>][m<fmt>]]` and `+r`** (152). The C reads the delay's digits,
  then past any spaces `c` and a count's digits, then `m` and the rest of the
  word as a `strftime(3)` format; anything else after the delay's digits,
  *the count's `c` included*, is read again as option letters under the same
  prefix (`GOx2 = GObk[1] + n`, `main.c:801-805`), unless `m<fmt>` follows
  the count (`-r 1c2mX` gives nothing back). It is read on *inside the
  word*, where `GetOpt()` makes no word-start test: a next word `1-` is the
  letter `-`, `illegal option character: -`, not the `--` that ends the
  options, and `1-unicode` is `-` then `-u nicode`, not `--unicode`
  (measured; the same for `-o`, `-S` and `-L`'s digits; lsof-rs had made the
  word `--` and listed the words after it as names, or repeated until
  killed, since 854e2c7's `take_digits()`; fixed 2026-11-14 by the review,
  cases `repeat-next-word-dash-*`, `offset-next-word-dash-*`,
  `links-next-word-dash-*`). So `-r 1c2` is a count of
  two **and** `-c 2` (measured: it lists the commands that begin `2`, here
  none, and prints two markers), `+r 1c2` a count and `+c 2`, `-r "1  c1 mX"`
  two `illegal option character:  ` lines (the spaces the count's search
  had skipped), and `-r c2`, whose next word holds no delay, the default
  delay and a file `c2` (its status error, exit 1). A later `-r` keeps a
  count and a marker it does not give; `+r` stays set. The loop
  (`main.c:1338-1610`): a cycle; under `-j` and a delay an empty line; then,
  with a delay, `+r`'s test (a cycle that printed no process ends the run,
  before its marker and its sleep), the marker, the sleep; then the count,
  so the last counted cycle sleeps too (`-r 1c3` takes three seconds). The
  status: a search failure's, else `+r`'s (`ev`, cleared by any repeating
  cycle that listed something), else a dropped argument's: so **`+r` exits 0
  where any cycle listed, 1 where the first listed nothing** (the brief said
  "exits with status 1"), and **`+r0` lists once and exits 1** (`ev` is never
  cleared without a delay). `-V`'s report comes once, after the loop, of the
  items no cycle located (each item's `f` is set by any cycle and never
  cleared; measured with `+r 1 -p P -V`, P exiting after two cycles: no
  report). A plain `-r` ends only on a signal and so reports nothing (54).
  The marker: `=======` or the format, `m` plus the format and the field
  terminator under `-F` (and a newline after `-F0`'s NUL), nothing under
  `-J`, the formatted text under `-t`; it follows every cycle, the last
  counted one too, before its sleep; the C tries the format where it reads
  it, into a buffer of `(len + 1) * 8 + 1` bytes of which `strftime()` is
  given `(len + 1) * 8`, and refuses one whose text is longer than `(len +
  1) * 8 - 1` characters or is empty, `illegal <fmt>: "F"` (`%c` is 24
  characters, so `-r m%c` is refused and `-r m%cX` taken), and `%n` beside
  `-F`, `-J` or `-j` (`%n illegal in -r m<fmt> when -F has been specified:
  "F"`, after `-F and -t are mutually exclusive`; a format already refused is
  looked at too, so `-F -r1m%n%c%c%c` says both, measured), each followed by
  the usage. The check sees `%n` alone: `%-n`, `%_n`, `%5n`, `%En`, `%On`,
  `%0n`, `%^n` and `%#n` pass it and print a new line in both (measured).
  `lsof-core/src/timefmt.rs` is glibc 2.39's `strftime()` in the C locale (every conversion, the `_ - 0 ^ #` flags, widths, `E` and `O`, a
  partial write where the result does not fit, as glibc leaves it) and its
  `localtime()`: `TZ` read as `tzset()` reads it (unset, `/etc/localtime`;
  empty, `Universal`; a leading `:` dropped; a file under `TZDIR` or the
  system's directory unless it starts with `/`; else a POSIX rule string,
  each of `__tzset_parse_tz()`'s partial readings kept: a refused month
  `M13` falls after the year, and `M14` to `M25` in a common year are read
  from the leap year's row of `__mon_yday`, `M14` being January, as glibc's
  read past the row gives (measured; lsof-rs had taken every month past 12
  as `M13`, fixed by the review; past that, glibc reads past the table, a
  C-DEFECT not reproduced: lsof-rs takes the change as after the year), a
  zone name of any length kept whole (measured: a 300-byte name and `%Z` and
  34 characters do not fit, `illegal <fmt>`; lsof-rs had cut it at 256), and a compiled zone
  file as `__tzfile_read()` reads it, version 1 to 4, its footer, leap
  seconds. Measured: 118,516 calls of glibc's `strftime()`/`localtime()`
  (formats at random and every conversion with every flag, every zone of
  `/usr/share/zoneinfo`, 72 rule strings, 35 crafted zone files, buffer
  sizes around each result), 60 more around February 29 under `Jn` and
  `n` rules, and 47 for the review (months 14-25, the long name), every one
  the same; 801 of them are kept with the code
  (`lsof-core/tests/timefmt_glibc.txt`) and run as a unit test. A count's digits saturated,
  as the delay's did (121; both wrap as the C's `int` since 2026-11-18). `+r`/`-r` may be given on every platform; the
  zone is read only on Unix (`TZ`'s rule string alone on Windows, else
  UTC). On FreeBSD the marker follows glibc 2.39's `strftime()` and
  `tzset()` rules, `TZDIR` included, where the FreeBSD C uses FreeBSD
  libc's (which expands `%+` and `%v`, where glibc copies them):
  unmeasured, no FreeBSD C here (row 140). The cases
  `repeat-marker-follows-tz`, `-tz-file` and `-tzdir` pin the zone to `TZ`
  and `TZDIR` (`+0330+0330`, `JST+0900`, measured).
* **`+m [m]`** (153). `+m` with no value, or one that opens an option, is the
  print: the C's `readmnt()` prints `DIR 0xDEV` (`DIR 0x0` for no device)
  for each mount *as it records it*, and `main.c` reads the table where it
  has not, after the path arguments, and exits 0 before anything is
  gathered; a table read before `+m` was given printed nothing, and nothing
  is printed (`+d DIR +m`: no output, exit 0; `+m +d DIR` prints during the
  `+d`); `+m -- /nonexist` says the status error, prints, and exits 1 (all
  arguments gone). `+m WORD` takes any word as the file (`+m /tmp` lists the
  whole host); `--` is no value. A mount whose directory is not `stat`ed —
  `-b`, `-e`, or a `stat` that failed — consults the file
  (`getmntdev()`, `dmnt.c:148-345`), read once, at the first such mount: a
  line is a path, a space, `0x` and hex digits to its end (a NUL cuts it, a
  `\r` is an illegal device, the device wraps past 64 bits), else `F line N:
  no path|no device|illegal device: "L"`; a directory given two devices is
  `F line N path duplicate of M: "L"`, said even under `-w`, but only for a
  directory as long as the first one looked up (the C compares the length
  of the directory being looked up, `dmnt.c:270`); a repeat of another
  length is a second entry, and the later is found. Any bad line discards
  the file, every line read first. A file that cannot be read is `WARNING:
  access F: ERR`, one `fopen()` refuses past that `can't open(F): ERR` (a
  socket, measured), a directory `error reading F`, each muted by `-w`. A
  name that leads to a descriptor lsof inherited (`/dev/fd/9`,
  `/proc/self/fd/9`, `<(cmd)`) is `WARNING: access F: No such file or
  directory`, as the C finds it, having closed every descriptor from 3 up as
  it starts (`closefrom_shim()`, measured; ~~lsof-rs cannot close them, a
  close being `unsafe`, and reads such a name as gone; fixed by the
  review~~ since 2026-11-21 lsof-rs closes them too, row 170, and the name
  is gone for the same reason; and it asks `access(2)`, the real user's
  rights, before it reads the file, row 172). Then the
  mount is **kept**, with its device or none, and the C says `assuming
  dev=%#lx for DIR from F` whether or not the file had it, `-w` or not, with
  the device in its `stat` buffer: the file's, or, where the file has none,
  what the last `stat` (of a mount or its source) or file hit left there,
  zero at first (measured; it is the C's uninitialised stack, zero on every
  run measured), and zero after a `stat` its child made and failed (it
  zeroes the buffer and sends it whatever happened) but not under `-b`,
  `-O` or a timeout. A file on an `-e`/`+e` mount whose device came from the
  file (a mount not `stat`ed, the C's `ds` of `SB_DEV` alone) shows that
  device, in DEVICE, `-F D` and JSON's `device_number`, as the C's
  `isefsys()` shows it (measured: `/dev 0x4242` gives `66,66`; lsof-rs had
  printed `UNKNOWN`, fixed by the review, cases
  `plus-m-file-exempt-row-device*`); one the table `stat`ed stays UNKNOWN
  (row 130). Measured over 23 files and option sets. `-m` stays the
  Linux C's `-m not supported` (148, 149); elsewhere `+m not supported`,
  the FreeBSD C's words by its source (`HASMOPT` without `HASMNTSUP`;
  unmeasured, no FreeBSD C here).
* **Host and service names in NAME** (154). The C names a socket's ends at
  print time (`printinaddr()`), as it writes each row into stdout's 4096-byte
  buffer, so a reader that goes away stops the lookups at the next flush;
  lsof-rs names each row as it writes it, through a buffer of that size
  (measured, 300 sockets and `| head -1`: the C 84 queries, lsof-rs 85;
  `-F pfn` 223 and 222; it had named every row before the first byte,
  301, fixed by the review; resource case `names-reader-gone`), and a `-r`
  run whose /etc/passwd cannot be stated ends before any row is named (0
  queries in both), local before remote, host before port, each
  host once a run through `gethostnm()`'s cache, under `-n`'s and `-P`'s
  last word (`+n`/`+P` turn them back on; measured `-n -P +n +P`). A wildcard
  is `*`, a port 0 `*`, an IPv4-mapped end (either one) makes both ends IPv4
  (`dsock.c:3904-3911`), and a port is named only for TCP and UDP (UDP-Lite's
  are numbers). The host is `gethostbyaddr()`'s: nsswitch.conf's `hosts`
  sources (`files dns` where it gives none), `files` the first line of
  `/etc/hosts` with the address (`::1` read as 127.0.0.1, as for `-i`; an
  address with no name is an empty host, printed `:4006`), `dns` a PTR query.
  Before its walk glibc's `gethostbyaddr()` reads `/etc/host.conf` (or the
  file `RESOLV_HOST_CONF` names, outside secure-execution mode), whose
  `trim` domains, and `RESOLV_ADD_TRIM_DOMAINS` after them and
  `RESOLV_OVERRIDE_TRIM_DOMAINS` in their place, cut the name found, from
  any source (`.a ;.b`, `.a,.b`, `.a :.b` two domains, `.a;.b` one, four
  at most, `#` ends the list, any case, only from a longer name, `trim bb`
  leaving `two.`: 17 forms measured), and the resolver's configuration
  (`NEED__RES`): where `/etc/resolv.conf` is there and glibc cannot load it
  (a directory, a socket, `/dev/zero`) no host is named, by the hosts file
  either, and nothing asked, whatever `hosts:` says; missing, unreadable for
  want of permission, empty or the null device, glibc's defaults; read to
  its end whatever its size (measured; lsof-rs had read the first 1 MiB and
  taken anything else as no file, asking 127.0.0.1; fixed by the review).
  A hosts file glibc's reader would wait on or read for ever ends the
  lookup there, no name and no query (`/dev/zero` under a memory limit:
  the C numeric, nothing asked, measured), and the null device is a file
  with no line, `NOTFOUND`, wherever a file is read. `SUCCESS=merge`, for
  these databases, which have no merge function: the answer is kept aside as
  `UNAVAIL`, the next source asked gives it back where it does not succeed
  and fails it where it does (measured: `hosts: files [SUCCESS=merge] dns`
  names an address from the hosts file that DNS says NXDOMAIN of, and none
  that DNS names, after a query for each; lsof-rs had ended the walk with
  no answer). The service: `getservbyport()` over `/etc/services` (the first line of the
  port and protocol, the protocol compared exactly), with `lkup_svcnam()`'s
  memory of failures, which is by port alone (measured: a TCP socket on a
  port the file names for UDP alone, listed first, leaves a later UDP socket
  on it a number), and after ten calls `fill_porttab()`'s one scan of the
  whole file, which compares protocols in any case and keeps the first
  entry of each port (measured: `7012/TCP` named then, not before). A NAME
  that would not fit the C's buffer (4,096 bytes) is none at all (a hosts
  name of 4,200 bytes: an empty NAME and an empty `n`). The PTR query is
  `lsof-core/src/dns.rs`'s, glibc 2.39's resolver in every rule measured in
  a network namespace whose only servers were the measurement's: the first
  three valid `nameserver` lines (127.0.0.1 with none; a line a blank opens
  is none; `inet_aton()`'s forms), `options` and then `RES_OPTIONS`
  (`timeout:N` at most 30, below 1 a second; `attempts:N` at most 5, 0 none
  asked; `rotate` a random first server, then the next; `use-vc`; `edns0`, a
  51-byte query); each server waited for `timeout << n` (divided by the
  count but for the first: 2, 1 and 2 s at `timeout:2`, measured 10.04 s for
  two rounds), a refusal, `SERVFAIL`, `NOTIMP`, an empty unauthoritative
  `NOERROR` or a datagram under 12 bytes moving on at once, another id or
  question waited past, `QR` and the opcode not looked at; `TC` asks the same
  server over TCP and every later one that way, with no second round
  (measured: a TCP server on the second only, asked after the first's `TC`),
  a TCP reply compared by its id alone, messages with another id read past
  for as long as the exchange lasts, and a connection reset while a
  message's length is read met by connecting to the same server again,
  once an exchange (measured: one reset, two connections and the name;
  always reset, two to each server; lsof-rs had moved to the next server,
  fixed by the review). A datagram socket stays open across its server's
  timeout, so a late reply is read at the next attempt, and every server's
  is closed by a refusal or a reply that moves on (measured: one server 1.5
  s late at `timeout:1 attempts:2` names the host; late then a refusal, a
  number). An `edns0` query answered `FORMERR` is no name after that one
  query (measured: glibc 2.39 does not ask again without EDNS).
  The answer: another rcode or no record, no name (glibc's `NOTFOUND`, as for a
  server that refuses or never answers); one question,
  uncompressed; a record of another class passed over; a CNAME followed
  whatever its owner, its target unchecked and what follows it in its data
  unread; the first PTR at the name looked for, but for case, its target
  unpacked (255 bytes at most in wire form) and written as glibc writes it
  (`\.`, `\DDD`, `.` for the root) within 256 characters — measured, a name
  of 257 is none — and **no host-name check**, of the target or of the name
  a CNAME moves to: measured, a space, an ESC, a `/`, a leading `-` all
  print, escaped twice, `sp\\032ace`, and a CNAME to `bad name.example` or
  `-dash.example` is followed to its PTR. Records with no PTR at the name are `TRYAGAIN`, an
  answer glibc cannot read `UNAVAIL` (measured: under `dns [NOTFOUND=return] files` both
  go on to the hosts file, under `[TRYAGAIN=return]` and `[UNAVAIL=return]`
  each ends the walk; the UNAVAIL one measured again with a CNAME whose
  pointer runs past the message, unreadable whatever the query's id, case
  `names-socket-dns-unavail-returns`: the fixture's first one, pointing at
  the header, could be read for about 11% of ids). JSON prints the numeric name and looks nothing up, as
  the C's JSON prints none and looks nothing up (measured); `-t` and `-F`
  without `n` look nothing up. The one-line switch back to numbers is
  `LINUX_NAMES_BY_DEFAULT` (`crates/lsof-cli/src/args.rs`). FreeBSD names
  nothing, as before (unverified against its C); Windows names hosts by
  reverse DNS and ports from a built-in table, as before. Under `-n -P` an
  IPv6 socket's NAME is the C's numeric form too: an IPv4-mapped end makes
  both ends IPv4, and an IPv4-compatible address is glibc's `inet_ntop()`
  form (`::1.2.3.4`), where lsof-rs had printed `[::ffff:a.b.c.d]` and
  `[::102:304]` (unmeasured here, no IPv6; from the C's source, glibc's
  `inet_ntop()` and a unit test). The services scan keeps one name a port
  and protocol as it reads, as `fill_porttab()` does (measured with 2
  million entries: 10.2 MB of RSS, as the C; it had held every entry, 238
  MB).

### What stays open

* 152: ~~`TZ` naming daylight time and no rule (`EST5EDT`, no file of that
  name) takes `M3.2.0,M11.1.0`, where glibc reads the zone directory's
  `posixrules`; a zone file past 1 MiB, or no regular file, is no zone; the
  zone is read once a run, where glibc's `localtime()`, `TZ` unset, looks at
  `/etc/localtime` again at each marker; the count saturates where the C's
  wraps (121); with `SIGPIPE` ignored and its reader gone, the C keeps
  writing into the closed pipe until its count or `+r` ends the loop, then
  exits with its usual status, and a plain `-r` never ends (measured: `-r1`
  runs until killed, `+r1c3mX` exits 0), where lsof-rs exited 141 at its
  first failed write; `%s` is the time itself, where glibc's is `mktime()`
  of the broken-down time (measured: Asia/Almaty 2024-02-29 23:30 +06,
  t=1709227800, prints 1709231400)~~ **resolved 2026-11-18, like the C**:
  see "Fixed by making `-r` operate like the C" above. (The record had said
  the C exits 1 under `SIGPIPE` ignored: that run was `-r 1c2`, which is
  also `-c 2`, a search failure.) On FreeBSD the marker is glibc's (above),
  unmeasured.
* 153: a supplement that is a FIFO, a pipe or a device is `error reading F`
  and is never read, where the C's `fopen()` waits on a FIFO with no writer
  for ever (measured), reads one or a pipe that has a writer through to its
  close and uses it (`printf … | lsof +m /dev/stdin`, measured: ledger
  `plus-m-file-a-pipe-with-a-writer`), reads a device (`/dev/zero` for
  ever, printing `no path: ""`) and dies on an empty one (`/dev/null`: exit
  139, measured). A FIFO or device named as the file is not opened; one put
  in a regular file's place after the look may be opened, without
  blocking, and is refused unread. A regular file is opened without
  blocking, read to 16 MiB and a byte, and refused as `error reading F` if
  longer. An empty file the C dies on too, at its first lookup, and lsof-rs
  reads it as one that names no mount (ledger
  `plus-m-file-empty-crashes-the-c`). The lines and directories `+m` prints
  are escaped where the C prints them raw, so a directory holding a byte the
  escaper changes (a control byte, `\`, one that is no UTF-8) prints in a
  form `+m m` cannot read back; so are the file's messages, as
  `safestrprt()` would: `F` in `WARNING: access F`, `can't open(F)`,
  `error reading F`, `F line N: …` and `assuming dev=… from F`, `DIR` in
  `assuming dev=… for DIR`, and the quoted line in `no path`, `no device`,
  `illegal device` and `path duplicate` (a TAB, an ESC, a CR, a name with an
  ESC or 0xff), where the C prints each raw (row 122's class). ~~lsof-rs keeps
  the descriptors it inherits from 3 up, where the C closes them, so lsof
  lists them in its own rows; only a supplement named through one is read
  as the C finds it (above).~~ (Resolved 2026-11-21, row 170: lsof-rs
  closes them as it starts.) `+m -X -i -- NAME`: the C reads the table
  for NAME, printing its lines, before `initialize()` refuses `-X` with
  `-i`; lsof-rs refuses the pair in its parse, before any table is read
  (measured; the refusal's place, which `-X -i -- /nonexistent` shows
  without `+m` too: the C's status error, lsof-rs's `-X` line, exit 1 in
  both, as before this round).
* 154: an NSS source other than `files` and `dns` for `hosts` (`mdns`,
  `resolve`, `myhostname`, `sss`) is taken as not installed, as 38 takes
  one; nscd is not asked; `/etc/resolv.conf` is read once a run, where glibc
  reads it again when it changes; one with a line past 1 MiB or past 256
  MiB in all, which glibc reads whole, is taken as one glibc cannot load (no
  host named, nothing asked), never parsed in part; a resolv.conf, hosts
  file or host.conf that would hold glibc's reader (a FIFO, `/dev/urandom`;
  host.conf `/dev/zero` too) names no host and asks nothing at once, where
  the C waits or reads for ever (measured: each a `timeout`); glibc's own
  warnings about host.conf (`cannot specify more than 4 trim domains`,
  `bad command`, `list delimiter not followed by domain`) are not printed;
  an IPv6 server's `%scope` naming an interface is read from
  `/sys/class/net`; a TCP exchange after `TC` has as long again as the same
  server's datagram attempt, where glibc's has no limit, so a query's
  longest is `attempts` rounds of every server's wait and one more wait
  (490 s at `timeout:30 attempts:5` with three servers; the C's has no
  bound at all); where DNS comes before the hosts file, glibc's
  `gethostbyaddr()` asks DNS again with its buffer doubled each time the
  file's scan meets a line its buffer cannot hold (a line of 975 bytes or
  more for the first 1,024, 1,999 for 2,048, with one name; less with
  aliases: measured), once a run, where lsof-rs asks once (fewer queries,
  the same NAME; the differential compares such runs' queries with each
  repeat taken as one); a `hosts:` or `services:` line with no source names
  nothing, where the C dies in glibc in some runs and names nothing in others
  (measured: one of two differential runs crashed, none of eight in a
  namespace of its own; the same as for `-u` and `-i`, row 38); `-i @name`
  under `files [SUCCESS=merge] dns` is still row 38's `getaddrinfo()` path:
  the C asks DNS and keeps the hosts file's address where DNS fails
  (measured), lsof-rs says `unknown host name`; a hosts
  file's name that is not UTF-8 prints U+FFFD (93), where the C prints its
  bytes as `\xNN`. The cache of host names grows by an entry for each
  address named over a `-r` run, as the C's does; it is not capped, which
  would ask again for a name the C asks for once. **Unmeasured**: IPv6
  sockets and name servers (this host's kernel has no IPv6): their names
  and the IPv4-mapped rule are written from the C's source and glibc's, and
  unit-tested.

### What the gate gained

42 cases (`names-socket-*` in the `names` modes over fixture NS and an
answering name server of the harness's own, `repeat-*`, `plus-m-*`): 41
fail on 854e2c7; the 42nd, `plus-m-file-empty-crashes-the-c`, is a
ledgered C crash (exit 139) that no binary can match, unpinned because its
diff holds the fixture's PID and directory. `RES_OPTIONS=attempts:0` is in
every other case's environment and the resource gate's (through `sudo`
too, which drops it: the wrappers pass it on), so that no run of either
binary asks a name server the harness does not own; a resource case with a
name server that never answers (`names-silent-resolver`). Mutants:
`mutants/plus4.toml`.

The review of 2026-11-14 (58 findings) added 27 cases: `names-socket-*`
for the walk and the files glibc reads first (`-dns-unavail-returns`,
`-files-merge`, `-host-conf-trim`, `-trim-from-the-environment`,
`-resolv-conf-a-directory` and its `-P`, `-hosts-file-is-dev-zero`,
`-nsswitch-is-dev-null`, `-hosts-file-is-dev-null`), `repeat-*` (the
next-word re-read, `TZ`/`TZDIR`, the long zone name, `-r0`/`+r0` and
/etc/passwd, `-Q +r`, `+r ''`), `offset-`/`links-next-word-dash-*`,
`plus-m-*` (the exempt rows' device, the duplicate seen, the piped file,
`+m ''`); fixture NS's 127.53.0.7 (named differently by DNS and the hosts
file), a name server on an address of each run's own, and
`compare_queries`, which reruns a case and compares the queries each
binary sent, in order (it found glibc's ERANGE retries, above); a resource
case `names-reader-gone` (queries asked with `| head -1`, and with no
password file); the namespaced CLI test `crates/lsof-cli/tests/names.rs`,
which gates naming on the CI runner, where the `names` modes and the
resource cases skip (no root). Mutants: `mutants/plus4-fix.toml`.

## Fixed by `-c /regex/` and `-i`'s host and service names, like the C, and `-u name` by nsswitch.conf (2026-11-11)

Items 38, 39 and what 92 left of them, as the owner decided on 2026-11-11
("Add regex crate. For `-i` match what the original version did"; "just like
the C", never at the cost of safety), each measured against the C first.

* **`-c /regex/[bix]`** (38). The C hands the text between the slashes to
  `regcomp()` — extended unless `b` follows, which this row's brief had the
  other way round; `REG_ICASE` for `i`, `REG_NOSUB` always — and asks
  `regexec()` of each command (`lib/lsof.c:890-1063`, `lib/proc.c:543`).
  Safe Rust has no `regcomp()`, so `lsof-core/src/posix_regex.rs` reads the
  expression by glibc's own grammar (its `peek_token()`, `parse_reg_exp()`,
  `parse_dup_op()`, `parse_bracket_exp()`, under `RE_SYNTAX_POSIX_BASIC` and
  `RE_SYNTAX_POSIX_EXTENDED`), refuses what it refuses in `regerror()`'s
  words, and writes what it accepts for the `regex` crate (`=1.12.3`, no
  default features: `std` and four Unicode tables; `regex::bytes`, Unicode
  on), which runs it over the command's bytes. Measured against glibc 2.39's
  `regcomp()`/`regexec()` under `LC_ALL=C.UTF-8`, called as lsof calls them:
  **every one of 336,840 expressions of up to four tokens** from a
  twenty-token alphabet, in both syntaxes, agrees on being taken, on the
  error if not, and on which of 36 commands match; so do some 1.1 million
  made at random from longer alphabets (non-ASCII characters, bytes that are
  no character, classes, GNU operators), each against 62 commands, but for
  what is listed under "Left" below. 1,500 of them, with glibc's answers, are
  `lsof-core/tests/posix_regex_glibc.txt`, which the tests hold lsof-rs to.
  What that found, each now as glibc has it:
  * **`.` and a list take characters, not bytes** (`^.{13}$` is fixture D's
    fifteen bytes), a newline among them, and never a byte that is no
    character (`^bad.byte$` does not match `bad\xffbyte`); such a byte in the
    expression matches itself, anywhere when glibc searches by bytes (its
    `optimize_utf8()`: no `i`, no word operator, no list but one of ASCII
    characters) and only where a character could start when it searches by
    characters (`\xa9` with `i` does not match inside `é`).
  * **Classes are the locale's**: `[[:upper:]]` takes `É`, `[[:alpha:]]`
    a non-ASCII digit, `[[:punct:]]` a no-break space. Written in Unicode
    properties by the rules glibc's tables are made by; over every code
    point the twelve classes differ only where Unicode 16 (the crate's)
    changed a character glibc 2.39's Unicode 15.1 has otherwise.
  * **`REG_ICASE` folds past ASCII** (`/É/i` finds `é`), turns `[[:upper:]]`
    and `[[:lower:]]` into `[[:alpha:]]`, reads a list in upper case (so
    `[Z-a]` is `[Z-A]`: `Invalid range end`), and — a defect of glibc's,
    reproduced, since it is the C's answer — makes an escaped small letter
    match nothing (`/\z/i` matches neither `z` nor `Z`: the letter is kept as
    typed and compared with a command put in upper case).
  * **A range's ends are single bytes** under `C.UTF-8`: `[a-é]` is `Invalid
    collation character`, as `[[.é.]]` and `[[=é=]]` are, while a byte that
    is no character has its value for a place (`[a-\xa9]` is U+0061 to
    U+00A9).
  * **Basic and extended differ as glibc has them, not as POSIX words
    them**: `\+`, `\?` and `\|` are operators in a basic expression; `a|b`,
    `()` and `(|a)` are taken in an extended one, a `)` that closes nothing
    is itself there, `*a` is `Invalid preceding regular expression` there and
    a literal `*` in a basic one; `^` after an anchor is a character in a
    basic expression (`^^a` matches `^a`); `a{,2}` is `a{0,2}`; `{0}` and a
    repetition of nothing are nothing; an interval's count ends at 32767
    (`Regular expression too big` past it); `\w`, `\W`, `\s`, `\S`, `\b`,
    `\B`, `\<`, `\>`, `` \` `` and `\'` are GNU's operators in both.
  * **The option's own errors**, in the C's words and order, the parse
    reading on after each: `regexp doesn't end with '/': /abc`, `invalid
    regexp modifier: q` (each time), `b regexp modifier already used: …`
    (once), `b and x regexp modifiers conflict: …` (once), and `regexp error:
    /a[/: Invalid regular expression` with `regerror()`'s text for each of
    its codes (`REG_ERPAREN` as `REG_EPAREN`, as `regcomp()` reports it). 70
    command lines compared word for word; the three that differ are the
    modifier the C prints raw (122).
  * **`-V`**: `no command found for regex: EXPR`, after the names', in the
    order given; a command an expression matches is selected as one a name
    names (one kind, `SELCMD`), and `-c ^name` excludes it all the same.
  It is bounded where glibc is not (`Regular expression too big` past each
  bound; the review of this row moved two of them, see "The review's fixes"
  below): what an expression asks of the engine is counted as it is read and
  held to 65,536 units (a character is one, each of the locale's large
  classes 1,024: `posix_regex::COST_LIMIT`), the compiled program to 8 MiB
  (`a{32767}`, `.{20000}`, `[[:graph:]]{1,255}` and `[[:alpha:]]{300}` fit;
  `(a{1000}){1000}` does not, where glibc expands it until memory runs
  out), groups, alternations and repetitions to 100 deep. The engine
  matches in time linear in the command and the program. Measured over the
  worst expressions found for each bound: one is compiled in at most 0.1 s
  and 40 MB, refused past the cost limit in 10 ms and past the size limit
  in 70 ms, and matched against a 15-byte command in at most 18 ms (once a
  command name: the answer is kept).

* **`-i @name`** (38). The C looks the name up with `gethostbyname2()`, as
  an IPv6 name and, with no version given, as an IPv4 one too
  (`arg.c:1403-1437`, `:1586-1600`), and enters an address for each the
  lookup gives. lsof-rs enters the same addresses for the same port entries,
  counted through the C's hundred-address limit and listed through the
  sockets selected, over hosts files bound over `/etc/hosts`:
  * glibc's `files` service, by its rules (`lsof-core/src/netnames.rs`,
    13,800 lookups over generated files agreeing with `gethostbyname2()`):
    the first line that names it, or every line under `multi on`
    (`/etc/host.conf`, or the file `RESOLV_HOST_CONF` names, then
    `RESOLV_MULTI`); names in any case; an IPv4 lookup reads `::1` as
    127.0.0.1 (so `-i @ip6-localhost` lists 127.0.0.1's sockets) and a
    v4-mapped address as its IPv4 one;
  * where `/etc/nsswitch.conf` has glibc read that file first: `files` the
    first source of its `hosts:` line, or no such line, or no file, where
    this glibc's built-in sources are `files dns` (see "The review's fixes");
  * a name that is a number is answered with no lookup, as
    `__nss_hostname_digits_dots()` answers it: `@127.1`, `@2130706433`,
    `@0177.1` (octal) are 127.0.0.1; `6@127.1` is unknown; `@0x7f.1` is a
    name (4,354 such names agree);
  * a name the file does not hold goes to the system's resolver through
    `std` (`getaddrinfo()`), which reaches DNS and every other NSS source;
    its addresses of the version asked for are the answer (measured with a
    name server of the run's own: A and AAAA records, one family or both).
  * **The C's own quirks are reproduced**, since they decide what is listed:
    from the second port entry on, a name is an IPv4 one (`@dual:1,2,3`
    enters `::1` for port 1 only); and a name with no IPv4 address is then
    its IPv6 address's first four bytes (`-i @sixz:1,18080` with `::5 sixz`
    lists every IPv4 socket on port 18080, measured).
  * `unknown host name (NAME) in: -i SPEC`, exit 1, for a name nothing
    knows; a name that resolves to 0.0.0.0 and nothing else is `incomplete
    Internet address specification`.
  A resolver that does not answer holds lsof-rs no longer than the C: one
  `getaddrinfo()` for a name against the C's two lookups (2.0 s against 4.0
  s under `timeout:1 attempts:2`, measured with a name server that never
  answers; none at all for a name the hosts file holds, where the C still
  asks DNS for the other family).

* **`-i :name`** (38). `getservbyname()`, for the spec's protocol or, with
  none, for TCP and for UDP (`arg.c:1494-1537`): read from `/etc/services`
  by the `files` rules (name or alias, compared exactly; a port in any base C
  writes one in, kept to 16 bits; `#` comments), where nsswitch.conf's
  `services:` line has glibc reach `files` (`services: db` with no such
  module installed: no service is known, measured). `unknown service NAME [for
  PROTO] in: -i SPEC`; `TCP=N and UDP=M NAME ports conflict;` and its second
  line; a name ends a range (`:1-http`) and cannot open one (`:http-90` is
  the name `http-90`). 119 command lines over a services and a hosts file
  compared with the C: every one the same but for the names the C prints raw
  (122) and the C's abort below.

* **`-u name` follows `/etc/nsswitch.conf`'s `passwd:`** (39) as far as the
  file goes: where glibc's walk through the line's sources does not reach
  `files` or `compat` (`passwd: sss` on a host with no such service: `can't
  get UID for root`), it reads no password file, the C knows no login and
  prints every USER as its number, and so does lsof-rs now, which had read
  `/etc/passwd` regardless. The line is read and walked by glibc's rules,
  its `[STATUS=action]` items included, and `compat` reads the file by its
  own (see "The review's fixes").

* **What 92 left** is the C's: `-i TCP:\xff` is `unknown service \xff for
  tcp in: -i TCP:\xff`, `-i @\xff` `unknown host name (\xff) in: -i @\xff`
  (the name looked up as the bytes typed), and `-c $'/bad\xffbyte/'` an
  expression like any other.

**C-DEFECT, not reproduced** (38): `enter_nwad()` gives every address of a
`hostent` the one copy of the argument, and `lsof_destroy()` frees it for
each (`arg.c:1650-1700`, `lib/lsof.c:791-796`): `-i @name` for a name with
two addresses in one family ends the C in `double free or corruption` and
SIGABRT, its listing lost when stdout is a pipe. That is `-i @localhost` on
every host with `multi on` and `localhost` on both loopback lines (Debian's
and Ubuntu's defaults), and any DNS name with two A records. lsof-rs lists
the sockets and exits as for any other spec (`names-multi-*`, ledgered).

### The review's fixes (2026-11-11)

Two reviews of the above (fidelity and safety) measured 5,486 command lines
against the C and broke three of the bounds; what they found, and what was
then measured again:

* **A run of `$` in a basic expression overflowed the stack** (100,000 of
  them: SIGABRT), and was read in quadratic time before that: the reader
  had taken glibc's `peek_token()` whole, which for a `$` reads the next
  token with itself. It looks at the next two items now and calls nothing.
  **C-DEFECT, not reproduced**: the C dies there too, from 70,000 (SIGSEGV
  in `regcomp()`); lsof-rs reads a run of any length in one pass, and one
  past the cost limit is `Regular expression too big`.
* **The size limit did not bound the engine's memory or time.** It bounds
  the compiled program; the engine first builds every class as a set of
  ranges, folded for case under `i`, so `-c` with 60,000 `\W` and `i` took
  20 s and 2.5 GB before it was refused. An expression's cost is now
  counted as it is read (`COST_LIMIT`, 65,536: one for a character, anchor,
  repetition or list element, two for a `.` or a non-matching list, 1,024
  for `[:alpha:]`, `[:alnum:]`, `[:upper:]`, `[:lower:]`, `[:punct:]`,
  `[:graph:]`, `[:print:]`, `\w` and `\W`, 64 for `[:space:]`, `[:blank:]`,
  `[:cntrl:]`, `\s` and `\S`), and one past it is refused before the engine
  sees it, after any refusal of glibc's own: that expression in 8 ms and 5
  MB. So an expression holds at most 63 of the large classes, and 65,536
  characters. With that the size limit could be raised to 8 MiB, which
  takes what the first limit of 4 MiB refused and glibc compiles
  (`.{20000}`, `[[:graph:]]{1,255}`, `[[:alpha:]]{300}`). It is not higher
  because it is also what bounds a match: the engine looks at every state
  of the program for every byte of a command at worst, 18 ms for the worst
  program found under 8 MiB and a 15-byte command (`(.*){1,16000}z`, which
  the C refuses, `Memory exhausted`, or dies on), and a match's answer is
  now kept for each command name, so a run pays it once a name and not
  once a process and option (1.1 s over this host's 79 processes for
  `(.*.*){8000}z`, 11 s before). **Refused, where glibc compiles them**:
  `.{32767}`, `\w{0,800}`, `.{0,20000}`, `(.{200}){150}`, an expression of
  64 large classes, one of more than 65,536 characters, and nesting 100
  deep (99 is taken; glibc takes 100 and more, measured). Ledgered: `rx-past-the-size-limit`, `rx-past-the-cost-limit`.
* **A hosts, services or password file's line had no bound**, nor had the
  file: `/dev/zero` in its place was read into memory until the allocation
  failed (SIGABRT). A line is read to 1 MiB and a longer one passed over,
  a file to 256 MiB, nsswitch.conf and host.conf to 1 MiB, and at most
  1,048,576 accounts are kept from a password file. And what is no regular
  file is not opened at all: a FIFO there holds `open(2)` until something
  writes to it, which holds the C for good (measured: `/etc/hosts`,
  `/etc/services`, `/etc/passwd`, `/etc/nsswitch.conf` or `/etc/host.conf`
  as a FIFO, and the C never returns). lsof-rs reads such a hosts, services,
  password or host.conf file as no file, such an nsswitch.conf as one glibc
  cannot read (below), and does not hand a name to `getaddrinfo()` while one
  of the files glibc reads for it is such a file. Measured with each of the
  five as `/dev/zero`, a FIFO, a directory and `/dev/urandom`, under
  `ulimit -v 3000000`: every lsof-rs run ends within 0.1 s with the answer
  for a file that names nothing; the C takes 0.8 to 4 s over `/dev/zero`
  (it reads until memory runs out), and does not return from a FIFO,
  `/dev/urandom` or a `/dev/zero` host.conf.
* **nsswitch.conf is read as glibc 2.39 reads it** (`nss/nss_database.c`,
  `nss_action_parse.c`; `netnames::nsswitch_database`, each rule measured
  through `getent` and the C over 69 shapes of the file). With no file, an
  empty one, or no line for a database, glibc has built-in sources:
  **`files dns` for hosts on this glibc** (Debian's and Ubuntu's; the first
  version had taken upstream's `dns [!UNAVAIL=return] files`, under which a
  name `/etc/hosts` holds was `unknown host name` on a host with no
  nsswitch.conf, a minimal container), `files` for services and for passwd.
  A line is read to its newline or a NUL, and **a last line no newline ends
  is not read at all**; the database's name ends at a blank or a colon and
  is matched as written; the last line for a database wins; **there is no
  comment after the sources** (`passwd: sss # files` has three sources, and
  the password file is read); a source may be followed by `[STATUS=action
  …]`, with `!STATUS` for every other status, in any case; and **a line
  glibc cannot parse makes it refuse the whole file**, for every database:
  under `services: files [` the C knows no login, no host name and no
  service name (a number is still an address), and so does lsof-rs. A
  nsswitch.conf that is a directory is refused the same way. The null device
  is the empty file glibc reads it as (its built-in sources; measured
  2026-11-14, where lsof-rs had refused it as it refuses `/dev/zero`: every
  login, host and port then lost its name).
* **A lookup walks the sources as glibc walks them** (`netnames::nss_walk`,
  after `__nss_lookup()`, `__nss_next2()` and `getXXbyYY_r()`): a source
  that returns ends it where its status's action is `return`, a later
  source's answer replaces an earlier one's, `[SUCCESS=merge]` keeps the
  answer aside for the next source asked to give back where it fails
  (amended 2026-11-14: "fails the lookup" held only where no later source is
  asked; see "Fixed by `+n`, `+P`, `+r` and `+m`"), and a source whose module is not
  there is stepped over only where its `UNAVAIL` action is `continue`. So
  under `passwd: sss [UNAVAIL=return] files`, with no `sss` installed, the
  C knows no login, and under `sss [NOTFOUND=return] files` it reads the
  file; lsof-rs had it the other way round. The same walk answers a
  service name, and a host name's first step: `hosts: files
  [SUCCESS=continue] dns` asks DNS for a name the file holds, `files
  [SUCCESS=merge]` alone knows none. (`-i @name` under `files
  [SUCCESS=merge] dns` is still `unknown host name` in lsof-rs, where the C
  asks DNS and keeps the file's address when DNS fails: measured
  2026-11-14, recorded under 154's open items.)
* **`passwd: compat` reads the password file by `nss_compat`'s rules**
  where the file holds a `+` or `-` line (`users::compat_line`; 31 files
  measured through `getent` with no NIS): `-name` before the account's own
  line excludes the name, and the uid keeps it; `+name` leaves the name to
  NIS, which is not there; after a `+` alone no name is found; after any
  `+` line (`+`, `+name`, `+@netgroup`) no uid is. Such a line counts only
  where its parser takes it (`-bob`, `-bob::::`; not `-bob:x`, `-bob:::`,
  or a uid past 32 bits).
* **`RESOLV_HOST_CONF` is read**, as glibc's `_res_hconf_init()` reads it,
  but in secure-execution mode, where glibc's loader takes it out of the
  environment (measured with a set-user-ID copy of the C: ignored there,
  `RESOLV_MULTI` honoured); lsof-rs reads `AT_SECURE` from
  `/proc/self/auxv`, and a vector it cannot read is taken as secure. And
  host.conf is read 255 bytes of a line at a time, as glibc's `fgets()`
  reads it (a comment of 255 bytes with `multi on` after it on its line
  turns `multi` on; measured).
* **`(a)|\1` is `Invalid back reference`**, as glibc has it: an alternative
  can refer only to a group closed before the alternation or earlier in
  itself, and what follows the alternation to the groups of every
  alternative (`(a)|(b)\2` and `(a|(b))\2` are back-references). 40
  expressions in each syntax measured through `regcomp()`.
* **The differential compares the words of a refusal**, not only that there
  was one: every `rx-*`, `names-*` and `nss-*` case has `with_stderr =
  true` (124 cases, and the new `inet-` one), the C's nine lines of usage and
  lsof-rs's one made the same line by five rules (`linux_diff.py`,
  `USAGE_RULES`; the usage text itself is 114). Checked by breaking four
  messages in a copy of the binary: 16 cases fail. 27 cases were added for
  the fixes above (`names-VARIANT` modes, each a shape of nsswitch.conf,
  the password file or host.conf); the first version of lsof-rs fails 17 of
  them. And the names modes' name server is the harness's own now
  (127.238.38.53, every query refused; since 2026-11-14 an address of each
  run's own, 127.238.X.Y, bound without SO_REUSEPORT), so that no query
  reaches a resolver the host runs on port 53.
* **C-DEFECTs found by the reviews, not reproduced**: the C frees a
  protocol's name once for each port entry of a list (`-i TCP:1,2`, `-i
  TCP@127.0.0.1:1,2`, `-i UDP:ntp,ssh`: `free(): double free detected in
  tcache 2`, SIGABRT, wherever glibc's allocator notices, which it does
  every time after a refusal: `-i TCP:22,1x`, ledgered as
  `inet-protocol-port-list-frees-twice-in-the-c`); read unbuffered, what the
  C lists before it dies is lsof-rs's listing line for line. And with a
  `passwd:`, `hosts:` or `services:` line that lists no source (or opens
  with an action) the C dies in glibc on `-u name`, `-i @name` or `-i
  :name` (SIGSEGV, as `getent` does); lsof-rs knows no such name, and says
  so. [2026-11-20, row 39: for `passwd:` the death is the heap's luck, not
  the rule. glibc 2.39-0ubuntu8.9 reads past the end of the heap block that
  holds the empty list (valgrind: `__nss_lookup()`, `nss/nsswitch.c:73,82`),
  and the C here finds nothing in 200 of 200 runs of `-u root`, and died
  printing USER in some runs of other commands. lsof-rs, which asks glibc
  for accounts now, does not ask it there.]

`mutants/row38.toml` gained 93 mutants for these (169 in all; 9 of the
first 85 were replaced with the code they changed).

**Left, each measured**:

* **A back-reference** (`\(a\)\1`, `(a)\1`), which glibc takes in both
  syntaxes: the engine has none, and the expression is refused, `regexp
  error: …: back references are not supported` (an invalid one is glibc's
  `Invalid back reference`, one into another alternative too). Ledgered:
  `rx-back-reference`. Resolved 2026-11-19: lsof-rs's own engine matches it
  (see "Fixed by matching a back-reference, and expressions past the
  `regex` crate's bounds", above).
* **A word operator** (`\b`, `\B`, `\<`, `\>`) takes Unicode's word
  characters, which are glibc's (`iswalnum()` or `_`) and a combining mark,
  a connector other than `_` and the zero-width joiners; and beside a byte
  that is no character glibc takes the nearest character before it for the
  byte's kind, where the engine takes the byte for no word character.
* **`^` and `$` are the command's ends.** glibc, with no `REG_NEWLINE`, also
  lets `^` hold after a newline the expression itself matched and `$` before
  one it goes on to match (`.^a` matches a newline and `a`; `$.` a newline):
  only in a command that holds a newline.
* **Case**: the engine folds by Unicode's simple case folding, glibc
  compares `towupper()`: six characters differ (`ı`, `ϴ`, `ẞ`, the ohm,
  kelvin and ångström signs), and `ÿ` in a range that ends at `\xff`; and
  the case pairs Unicode added after glibc 2.39's tables, which the
  `regex` crate's (Unicode 16) have and glibc's do not (`ƛ` under `i`
  takes U+A7DC, measured; glibc's does not). A back-reference under `i`
  compares by glibc's `towupper()` itself since 2026-11-20 (above).
* **Encodings glibc reads as characters and Rust does not**: a surrogate's
  three bytes and a code past U+10FFFF, to `.` alone.
* **Bounds** glibc lacks: a program past 8 MiB (`[[:alpha:]]{1000}`,
  `.{32767}`, `\w{0,800}`), an expression past the cost limit (64 of the
  locale's large classes, or more than 65,536 characters) and nesting 100
  deep (99 is taken; glibc takes 100 and more) are `Regular expression too
  big`. Resolved 2026-11-19 but for the
  nesting: past the first two lsof-rs's own engine answers (above). There is no bound on how many `-c
  /regex/` a command line holds, as the C has none: each is compiled within
  its own.
* **Locales.** All of the above is the C under a UTF-8 locale, `C.UTF-8`'s
  collation; under `LC_ALL=C` the C takes every byte for a character, as
  lsof-rs's expressions did not until 2027-01-01 ("Fixed by reading `-c
  /regex/` in the locale", above).
* **A host name the hosts file holds in one family** is not asked of DNS
  for the other (`getaddrinfo()` stops at the file, and `std` cannot ask for
  one family): the C adds a DNS `AAAA` for a name the file gives only an
  IPv4 address (measured). **Where `files` is not the first `hosts:`
  source**, the system's resolver answers alone, in its own way with the
  file (no `::1`-as-127.0.0.1, every line; so `-i 6@localhost` is `unknown
  host name` under `hosts: dns files` when DNS answers an A record for it).
  **nscd**, which the C asks first when it runs, is not asked for hosts
  read from the file, services or logins.
* **glibc's built-in sources are taken to be this distribution's**: `files
  dns` for hosts where nsswitch.conf gives none. glibc as its authors ship
  it has `dns [!UNAVAIL=return] files`, and lsof-rs cannot ask the C
  library which it was built with.
* **A service only another NSS source knows** (`services: db`, `sss`) is
  unknown: there is no `getservbyname()` in safe Rust, and no other route.
  The same for **a login** (39): `/etc/passwd` or nothing. **A source
  lsof-rs cannot ask is taken as one that is not installed** (`UNAVAIL`,
  and stepped over or not as the line says), which is exact where it is not
  (measured with `sss`, and with `dns` and `hesiod`, which have no `passwd`
  function or no configuration) and a guess where it is installed and
  would have answered: under `passwd: sss [NOTFOUND=return] files` with a
  working SSSD, glibc stops at `sss` for an account it does not know, and
  lsof-rs reads the file.
* **`compat` with NIS**: `+name`, `+@netgroup` and `+` are read as glibc
  reads them with no NIS to ask (the lines above); where there is one,
  the accounts it would have given are unknown here. A line named exactly
  `-`, `+@` or `-@` is an account of that name to `nss_compat` (uid 0 where
  it gives none), and no account here.
* **A hosts, services or password file line past 1 MiB is passed over, and
  a file is read to 256 MiB**, where glibc reads a line and a file of any
  length (into memory it grows until there is none left). **What is no
  regular file is not read**: the C reads a device and waits on a FIFO.
* **glibc's own warnings about a host.conf it cannot parse**
  (`/etc/host.conf: line 2: bad command …`, on stderr) are not printed.
* **glibc 2.39 misreads a hosts or services line that blanks open and no
  newline ends** (its `__nss_readline()` moves the line without its
  terminator: ` 127.0.0.1 host` at a file's end names `hostt`). The line is
  read as written here.
* **FreeBSD and Windows** resolve a host name through `std` alone and a
  service from their services file by the same rules, not measured against
  the C (Windows has no C lsof).

`mutants/row38.toml` holds one mutant for each rule above, 169 of them since the review, with its kill table; its first run found that the engine counts nesting its own way, which is why the nesting limit is 100 and the engine's is set above it.

## Fixed by the rest of `-E`: UNIX socket peers, pseudoterminals, eventfds, message queues, and option values that are not UTF-8 (2026-11-06)

Items 56 and 92, as the owner decided on 2026-11-06 ("Turn on rustix net
feature. Also add in the most logical rows to the PR"; "just like the C",
never at the cost of safety), each measured against the C first:

* **A UNIX socket's peer** (56). The C asks the kernel once a run (each
  `-r` cycle), only under `-E`/`+E`, for every AF_UNIX socket's peer and
  pending connections: one `SOCK_DIAG_BY_FAMILY` request (40 bytes,
  `UDIAG_SHOW_PEER | UDIAG_SHOW_ICONS`, measured with strace), then
  `NLMSG_DONE`. lsof-rs makes the same request through rustix's `net`
  feature (no new crate: it turns on linux-raw-sys's netlink constants;
  `Cargo.lock` is unchanged and `cargo deny` clean) and reads the replies
  as bytes in `diag.rs`, safe Rust, every length checked, a 32 KiB buffer,
  at most 64 MiB and 5 s for the whole dump (THREAT-MODEL §2). As the C
  asks, it asks at the first socket that brings the C's
  `process_proc_sock()` past the tables it reads before `/proc/net/unix`
  (IPv4 raw, netlink, packet): a run that meets no other socket asks
  nothing (measured: `-E` in a PID namespace whose only processes hold no
  socket, or a bound netlink, a packet or a raw socket alone, makes no
  `NETLINK_SOCK_DIAG` socket in either). Beyond the C, and changing nothing
  it prints, only the kernel's answer is read: the socket is connected to
  port 0, a datagram from another sender is dropped, and a record not
  carrying the request's own sequence number (never 0; the C's is 0) is
  skipped. As `fill_uxpino()`,
  a peer is filled both ways and the first one named is kept, so a
  datagram socket nothing connected to names its first client's; as
  `fill_uxicino()`, a listener keeps its first pending connection; as
  `check_unix()`, only a socket the run's own `/proc/net/unix` lists is
  given or named, so a pending connection's peer, the embryo (inode 0), is
  none; and as `process_uxsinfo()`'s `if (p->inode)`, a pending connection
  of inode 0, a client that connected and closed before the listener
  accepted it, is not printed, and the walk ends there: the C lists the
  embryo in `/proc/net/unix` with inode 0, so it is the listener's first
  pending connection, and a live one after it is never reached (measured:
  `/tmp/l1 type=STREAM (LISTEN)` in both, where lsof-rs had printed
  `->INO=0`). Measured on a fixture of every shape: `type=STREAM ->INO=2650
  495,python3,5u 493,python3,5u (CONNECTED)` (the peer's holders last met
  first, the row's own process among them), a listener at a path
  `->INO=2652 495,python3,7u 493,python3,7u (LISTEN)` (its first pending
  connection; the pending client itself names nothing), a peer in flight,
  held by no process, `->INO=18921` alone, and a socketpair, an abstract
  socket and a datagram pair; `-F n` carries it, JSON's `name` is the
  base, and under `+E` the peer's rows are listed, each naming its peer (a
  listener added so names its pending connection only for want of a peer,
  `process_uxsinfo(…, 1)`'s `else if`). Whole host, `-E`'s 29 `->INO=` rows
  match the C's but for the two lsof processes' own pids.
* **What fails is the C's** (56). Measured with strace's fault injection on
  both: a request that cannot be sent is `lsof: netlink peer request error:
  Operation not permitted` and the files are listed without peers, exit 0;
  a `recv()` that fails (`ENOBUFS`) says nothing and lists them the same;
  an `NLMSG_ERROR` reply is `netlink UNIX socket msg peer info error`
  (unit-tested; no gate can make the kernel refuse). A netlink socket that
  cannot be made (`EAFNOSUPPORT`, a sandbox without `AF_NETLINK`) is the
  C's `Error()` (`dsock.c:991-995`), and lsof-rs's too: `lsof: netlink
  socket error: Address family not supported by protocol`, exit 1, nothing
  listed, and nothing more said, under `-E`, `+E`, `-t`, `-F`, `-J` and
  `-K` alike, and under `-r` after the cycles already printed (measured
  with `-e inject=socket:error=EAFNOSUPPORT`, `when=2+` for `-r`;
  stdout and stderr byte-identical). It ends the gather where the C exits,
  at the first socket that asks, so no later warning is said; `-t -E` no
  longer takes the fast path that read no socket, as the C reads them.
* **A pseudoterminal** (56). The C enters a master (`/dev/ptmx`, 5,2) by the
  `tty-index:` of its fdinfo and a slave (majors 136-143) by its minor, in
  one table, in the order met; a master names `->/dev/pts/N` and the first
  slave row, then the other slave rows; a slave names each master row.
  Measured: `/dev/ptmx ->/dev/pts/1 7713,ep-child-,55u 7713,ep-child-,56u`
  and `/dev/pts/1 7711,python3,54u`. lsof-rs reads the master's
  `tty-index` again from its fdinfo under `-E` alone.
* **An eventfd and a POSIX message queue** (56), as a pipe: every other row
  on it, in the order met, by `eventfd-id` (`[eventfd:7] 7711,python3,58u
  7713,ep-child-,57u 7713,ep-child-,58u`) and by inode on the `mqueue` file
  system the mount table recorded (`/lsofrs-mq 684,python3,4r
  686,python3,3u 686,python3,4r`), any row there, a cwd too (measured: two
  processes with their cwd in `/dev/mqueue` name each other, `14553,sh,cwd
  `, the access a blank); no queue is an end where no `mqueue` is mounted,
  or under `-b`.
* **Option values that are not UTF-8** (92). Measured, each with `\xff` (and
  `\xc3`, `\xfe`) attached and as the next word: `-p` is `illegal process
  ID: \xff`, `-g` `illegal process group ID: \xc3`, `-s` `unknown -s
  protocol: "\xff"` or `unknown TCP state name: \xff`, `-i` `unknown
  protocol name (\xff) in: -i 4\xff`, `-T` `unsupported TCP/TPI info
  selection: \xff`, `-F` `unknown field: \xc3`, `-x` `unknown cross-over
  option: \xff` (and `-x must accompany +d or +D`), `-K` `-K not followed
  by i (but by \xff)`, `-Z` `-Z limited to SELinux`, each then the usage,
  exit 1; `+c 1\xff` is `+c 1`. lsof-rs now reads such a word with each
  byte that is no character standing as a character of its own
  (U+10FF00 + the byte, as option letters already were), so each option
  finds it none of its grammar and says the C's words; a message shows the
  stand-in as the byte, escaped (`\xff`, where the C writes some raw, 122).
  Where a command line holds one of those characters as text the bytes are
  not stood in for, and such a value is still refused. Amended 2026-11-07
  by the reviews, each measured: `-d`'s FD range (`non-digit in -d FD
  range: 1-\xff`, the item without its `^`; `illegal FD range for -d:
  -\xff`), `-f`/`+f` and a cluster ending in it (`unknown file struct
  option: \xff`, each letter), the `+` forms of `-p -g -s -i -T -F -x -K`
  (`+p \xff` is `illegal process ID: \xff`), `+Z` (`-Z limited to
  SELinux`), and `-m`/`-D` with their value attached (`-m not supported`,
  `unsupported option: -D`) say the C's words too, and the parse reads on
  after each as the C does (`-d 1-\xff -s foo` is both lines); an
  attached value that opens with `-` or `+` is given back by every option
  whose value is optional and the rest of the word read as letters
  (`GOx1 = GObk[0]`), which held for UTF-8 too: `-g-a` is a bare `-g`,
  `illegal option character: -` and `-a`, and `-g-\xff` the `-` line and
  the byte's, where lsof-rs had said `illegal process group ID: -a`. A
  grid of every option letter under both prefixes with seven values, 1,400
  command lines, matches the C in stdout, exit and stderr (the byte
  escaped, the usage normalised) but for ~~`+m`, `+n`, `+P` and `+r`, which
  lsof-rs refuses,~~ (options since 2026-11-14, rows 152-154) and `-i TCP:\xff`, a service name (38).
* **An fd of 10000 or more** (2026-11-07, the review). The C's
  `fd_to_string()` (`lib/proc.c:1322-1331`) prints it `*` and its last three
  digits, `*%03d`, in the FD column and in each end's `PID,cmd,FD` (`pipe`,
  `PSXMQ`, eventfd, pty, UNIX and Internet holders alike), and the number
  whole under `-F f` and in JSON; so does lsof-rs now (measured: fd 10000
  is `*000u` in the column and `17049,python3,*000u` in its peer's NAME,
  `f10000` under `-F`). Not on Windows, which has no C and whose handle
  values pass 10000 as a matter of course.
* **A row `+E` adds keeps its command's bytes** (2026-11-07, the review):
  `cx?y\xff,z^[[1mlongn` under `-F c` and `x?y\xff,z` in COMMAND, as the
  C prints them, where lsof-rs had shown U+FFFD for the process `+E` added
  (93; pipes too since they were named).
* **Gates**: fixture EP's fds 40-65 (UNIX sockets of every shape, two
  listeners whose first pending client closed, a socketpair with a second
  child whose command is not UTF-8, a pty, an eventfd, a message queue) and
  fds 10000, 10001 and 12345, with 27 `endpoints-*` and `fd-10000-*`
  cases, and 28 `nonutf8-value-*` and `attached-dash-*` cases; the resource gate's `whole-host-E` (1.11x wall,
  0.94x RSS at 400 processes); the fuzz target `netlink_diag`; and
  `mutants/endpoints-rest.toml`.

## Fixed by the smaller Linux rows: endpoints, login names, a zombie leader's tasks, paths as bytes, a socket file by its path (2026-11-02)

Items 56, 70, 72, 92 and 126, as the owner decided on 2026-11-02 ("then do
the smaller Linux rows"; "just like the C", never at the cost of safety),
each measured against the C first:

* **126 — an `O_PATH` descriptor on a socket file** is the row the C cannot
  name (`process_proc_sock()`'s last branch, `dsock.c:4145-4166`): `sock`,
  the socket file's device and inode, `0t0`, `can't identify protocol` (`(-X
  specified)` under `-X`), in the table, `-F` and JSON, where lsof-rs had
  typed it `SOCK` with a size and its path. No path finds it by its own
  identity (101, unchanged). The C first looks its `st_ino` up in its
  protocol tables, so a socket file whose inode number equals a listed
  socket's would print that socket: a coincidence of numbers on two file
  systems, not reproduced.
* **92 — a path argument that is not UTF-8** is a path: arguments are read
  as `OsString`s (`args_os()`), and a bare argument, every word after `--`,
  and `+d`/`+D`'s and `-e`/`+e`'s values, attached or the next word, are
  kept as bytes end to end, named escaped (`\xff`) in every message. So are
  `-c`'s and `-u`'s values (the review's fixes, below): a command is compared
  by its bytes and a login looked up by them. And an option word's byte that
  is no character is a letter, as `GetOpt` reads a byte at a time: `illegal
  option character: \xfe` and reading on, and 0xff, `(char)-1`, EOF, ends
  the options there. Every other option still reads text: one that would
  read a word or the rest of a word that is not UTF-8 refuses it, at once and
  alone (`lsof: an argument is not valid UTF-8, which lsof-rs cannot take:
  \xff`, exit 1), forgetting what it had said of it; one that drops its next
  word unread (`-D`, `-m`, `-Z` without SELinux) does not read it. The C
  says its own words for those (`illegal process ID: \xff`, `unknown -s
  protocol`, …), exit 1 in both: **left**, recorded in 92. The fuzz target
  `parse_args` now feeds the parser raw bytes.
* **70 — a login name** is read from `/etc/passwd` by glibc's `files` rules
  (`nss_files`' `LINE_PARSER`), what `getpwuid()` returns where
  `nsswitch.conf` says `passwd: files`, measured line by line against the
  C over a password file bound over `/etc/passwd`: blanks before a line are
  skipped, then an empty line or one opening with `#` is a comment; the name
  runs to the first `:` and one opening with `+` or `-` (NIS `compat`) names
  no one; uid and gid are each read by `strtoul()` (blanks and a sign first,
  `-0` is 0) and must end at `:` or the line's end and not pass `UINT32_MAX`,
  the gid required; the line ends at its `\n` or a NUL; the first line for a
  uid wins. The name is kept to 32 bytes (`LOGINML`). A name found is kept
  for the run, one not found is looked up again; under `-r` each cycle
  `stat`s `/etc/passwd` and drops the names kept when its mtime or ctime
  changed, and a `stat` that fails ends the run, `can't stat(/etc/passwd):
  …`, exit 1, where a login is then printed (not under `-l`, `-t`, or `-F`
  without `L`; `-F` first writes the process's fields before `L`, as the
  C): all measured. Kept: control bytes in a name are escaped (the C prints
  them raw: a C-DEFECT, an account's name could drive the terminal), and
  so, since the review, is a byte that is no character, the cut's last
  among them (`\xc3`), where a lossy decode had shown U+FFFD. NSS sources
  beyond the file stay item 39.
* **72 — a zombie leader's live tasks** are entered under `-K` even when the
  AND leaves the leader out, with no file read, so that they locate `-p`,
  `-g` and `-u` as the C's `is_proc_excl()` does for each task it reads with
  the leader's owner (`dproc.c:349-406`): `lsof -V -K -a -p Z -c nomatch`
  no longer says `process ID not located`. They fail the AND as the leader
  does and are never listed.
* **56 — `-E` and `+E`** on Linux, where the core now names the ends
  (`Selection::endpoints_in_core`, from the rows every process gave): a
  pipe's or a named FIFO's other rows (keyed by inode, in the order the C
  meets them, the row itself left out) and an established TCP or UDP
  socket's peer's rows (the socket whose addresses are its own the other way
  round, same protocol; its rows last met first), each `PID,cmd,FDmode`, the
  command cut to the `+c` width in bytes (`+c 0` prints none of it, `%.*s`
  with `CmdLim` 0) and an unknown access a blank, appended to NAME (`Lf->nma`:
  the table before a socket's state, `-F n`, never JSON); under `+E` each end
  not printed is listed too, whatever selected or dropped it, with its own
  ends; `-t` under `+E` prints their PIDs. And the C reads every process
  under either (`process_id()`: `if (!FeptE) return (1)`): the gather is not
  scoped to the selected processes, `-K -a` reads a process without tasks,
  and a process the AND or a `^` leaves out locates search items through
  its rows (`-i`, `-K` through any task, a path), not process-level items it
  fails. Since the review, as the C, a process a `-p ^`, `-u ^` or `-g ^`
  excludes is listed for the rows a file-level item selects (`is_file_sel()`
  on the row's own kinds), a `-c ^` is ignored (it still fails every `-c`,
  which this had missed: row 165, 2026-11-21), and a run that ORs `-i` or
  `-U` with process selecters alone reads every process for its sockets
  alone (no per-process `Ckscko` under `-E`). Whole host, `-E` takes what the C takes (0.08 s against 0.05 s
  here). **Left** then, and resolved 2026-11-06 (above): a UNIX socket's
  peer (`->INO=N PID,cmd,FDmode`, from `NETLINK_SOCK_DIAG`, and a
  listener's first pending connection), a pseudoterminal's ends, a POSIX
  message queue's and an eventfd's.

### What the gate gained

Fixture EP ({EP} and {EPC} at the ends of a pipe, a named FIFO, a loopback
TCP connection, a connected UDP pair and a UNIX socketpair), 12 `endpoints-*`
cases (one ledgered); fixture W's WL, WC, WP, WN and WG beside the password
file `LSOF_DIFF_MT=passwd` binds, 4 `user-login-*` cases; fixture X's
`{XMAP}`, `{XNOPE}` and `{XDIR}` as bytes (`os.fsdecode`), 4
`nonutf8-path-*` cases; `zombie-leader-task-locates-p-though-it-fails-the-and`;
`sock-file-held-by-path-row-in-the-c` MATCHes and two more (`-X`, `-J`).
`mutants/small-rows.toml`: one mutant per rule.

### The review's fixes (2026-11-02)

Two reviews of the batch (fidelity, and safety and pinning) found what
follows; each fixed as the C does it, measured first, unless marked.

* **`-E`/`+E` and exclusions (56).** lsof-rs had dropped a process a `^`
  excluded before selection; the C reads it and lists it as above: `-E -p
  ^A FILE` lists A's rows of FILE, `-E -u ^root -i UDP` root's UDP rows,
  `-E -u ^root -a -p A -d 3` nothing (the row lacks the PID kind), `-E -c
  ^python3` every python3; an excluded process's rows locate no task (`-E
  -K -u ^root -i` says `no tasks located`). With no item at all an excluded
  process is not listed (`-E -p ^A`). `-c ^`'s exit 1 stays the C-DEFECT of
  item 13 (ledgered `endpoints-E-ignores-a-c-exclusion`). And `-E -p P -i`
  now reads P's sockets alone, as every process's, where lsof-rs had read
  P whole (`dproc.c:909`, `if (Cckreg && !FeptE)`).
* **Non-UTF-8 option values and letters (92).** `-c` and `-u` read bytes:
  `-c $'\xff'` lists a process named `\xff…` (its comm kept as bytes,
  `RawNames`), and `-c $'aaaaaaaa\xc3'` one named `aaaaaaaaé…`; `-u
  $'ab\xffcd'` looks the login up by its bytes. A byte that is no character
  where a letter stands is `illegal option character: \xNN`, each, and the
  parse reads on (the byte escaped, row 122; a character of several bytes is
  as many lines, row 149). 0xff ends the options silently: `-p 1 -\xff`
  lists PID 1 and exits 0; `-\xff -a` reports `-a` as a file; `-\xffa` is
  itself the first name. The regular-expression form `-c /re/` stays
  refused (no engine).
* **Byte cuts (56, 70).** `-E`'s command is cut to `+c` bytes and printed
  as `safestrprt()` prints it, a partial character's bytes `\xc3`
  (`pipe 446,aaaaaaaa\xc3,3r`, measured), where a lossy decode had made a
  U+FFFD neither the C nor COMMAND shows; the text is stored printed
  (`NameAddition`, checked again for anything a terminal acts on before it
  is printed). A login is kept as its 32 bytes and printed `\xNN` where a
  byte is no character; COMMAND, `-F c`, USER and `-F L` print a command or
  login that is not UTF-8 from its bytes (row 93 for them). JSON keeps the
  lossy text (row 93).
* **An addition past 65,535 bytes (56; safety).** `-E` on a pipe 4,000
  processes share makes a NAME addition of 131,000 bytes; the `u16` length
  had dropped it, and the next addition took the whole NAME for its base, so
  JSON's `name` held every holder but the last. The base's length is
  recorded instead (bounded by `PATH_MAX`), so the addition may be any
  length; `additions_past_65535_bytes_keep_the_base`.
* **A lone surrogate on Windows (92; safety).** Where names are matched,
  a path argument that is not text had been matched by its lossy spelling,
  naming a file whose name holds U+FFFD. Now it names nothing
  (`selection::matched_name`), Restart Manager is not asked about it, and
  an attached value is put back together losslessly (`wtf8_to_wide`).
* **Pins.** A unit test that failed whenever any host had a zombie leader
  with a live thread now leaves its `unlisted` entries aside; unit tests and
  mutants for each rule the safety review found unpinned (the pairing's
  state, protocol and first-unpaired rules, `+E`'s placement, an excluded
  process's marks, `\r` before a uid, the `-r` ctime, `looks_up_logins`,
  `rollback`, a dropped word); the O_PATH socket row's access and `(lstat:
  …)` come from an `lstat` that fails only in a race under NFS, recorded as
  equivalent. New cases: `endpoints-E-excluded-*`,
  `endpoints-E-ignores-a-c-exclusion` (ledgered), `endpoints-E-p-or-i-*`,
  `endpoints-E-with-i-pairs-by-protocol-once` (fixture EP gained a UDP
  socket on its TCP connection's tuple, three UDP sockets on one tuple and
  two pipes at 30-33), `endpoints-plus-E-places-forced-rows-*`,
  `repeat-ends-where-passwd-cannot-be-stated*` (a new `LSOF_DIFF_MT=noetc`
  mode), `user-login-cut-*` and `user-login-not-utf8-*` (fixture W's WU and
  WX), and `nonutf8-option-*` and `nonutf8-dash-c-*`.

## Fixed by making the per-file calls through the bounded layer when an NFS mount is listed (2026-11-02)

Item 124, as the owner decided on 2026-11-02 ("row 124 like the C"),
measured against the C first, in a mount namespace whose `/proc/mounts`
link a file holding the host's table and `srv:/export DIR nfs4 rw 0 0` is
bound over (row 124 says how). What the C does there, and lsof-rs now:

* **The table is `/proc/mounts`**, the name the C opens, where lsof-rs read
  `/proc/self/mounts`: the same table but where the link itself is covered.
  Its reading stays lazy, capped at 64 MiB and line-whole (110, 129).
* **Every per-file call goes through the bounded layer** once the table
  lists an NFS mount (`HasNFS` 1: listed; 2: recorded): `cwd`, `rtd` and
  `txt`'s `stat`, each fd's `lstat` and then `stat`, each mapping's `stat`
  (of `/proc/PID/map_files/RANGE` for another mount namespace), and a bound
  AF_UNIX path's `stat` when a path is named — in the helper, under `-S`,
  `-O` and `-b`, and warned of unless `-w`. Without one nothing changes:
  each is made in lsof, as the C makes it, `-b` or not. strace of `-p P`
  (`mount_stat_audit.py`'s second part): the C's child and lsof-rs's helper
  make the same per-file calls, each once, and neither binary any in itself.
* **`statEx()`** after a failed one: the parent directories of the link's
  source, upward while the error is `EACCES` or `EPERM`, never `/`; one that
  answers gives the row its device and nothing else, and otherwise its error
  is the row's — `ENOENT` where there was no parent to try. So under `-b`:
  `cwd unknown /tmp/d (stat: Resource temporarily unavailable)` after
  `avoiding stat(/proc/P/cwd)` and `avoiding stat(/tmp)`, `rtd unknown / (stat:
  No such file or directory)`, `txt unknown /usr/bin/python3.11 (stat: …)`
  after `avoiding stat(/usr/bin)`. A relative source with a `/` in it is not
  looked up (the C would, in its working directory, as 102 refuses for a
  mapping); under `-b` it is said to be avoided, as the C says it.
* **The rows** (`files.rs`, `row`): one the C could not `stat` is `unknown`,
  with no device (or the parent's, from `statEx()`), size, inode or link
  count; it keeps fdinfo's flags and offset, and loses its access letter
  when the `lstat` failed (the C reads it from the link's mode); it is named
  by the link's source as `getlinksrc()` cuts it (`pipe`, `socket`,
  `anon_inode`), and NAME adds `(lstat: …)` then `(stat: …)`, unless `-w`.
  A socket is a socket's row only when a `stat` said so. A mapping keeps
  its type, device and inode from its maps line and loses SIZE/OFF, with
  `(stat: …)`. Under `-U` (the C's `Ckscko`) every fd's two calls are made
  and only a socket's row kept, so `-b -U` lists nothing and is not located.
* **`N_NFS`** (`HasNFS` 2): a file of the C's `N_REGLR` types on a recorded
  NFS mount's device whose path that mount's directory starts (a plain
  prefix, newest mount first) is named ` (SOURCE)`, part of its name in the
  table, `-F n` and JSON (`dnode.c:735-744,858-861`), and is what `-N`
  selects, where lsof-rs had selected every file on the device. A path
  argument that locates it names it as typed, without the source, as the C.
* **The walk is the C's** where a `-b` walk says something: under two or
  more process selecters and no `-a` (`-K -p P`) every process is walked, as
  `is_proc_excl()` walks it; under `-K -a` a process with no other task is
  not read; and a process's tasks are read before it.

* **The fix round** (the safety and fidelity reviews, 2026-11-02):
  * a process a `-p ^`, `-u ^`, `-c ^` or `-g ^` exclusion names is not read
    at all, nor its tasks, as `is_proc_excl()` drops it, except under
    `-E`/`+E` (56). Measured with NFS listed: `-b -u ^root` 236 lines of
    warnings in both, where lsof-rs had printed 1873; `-S 2 -p ^P` with P on
    a mount that answers in 4 s takes the C 0.2 s, and lsof-rs had taken 2.3.
  * `-i`/`-U` ORed with process selecters alone (no `-a`, `-d`, path, `+L`,
    `-N` or `-E`): a process they do not select has its fds read for sockets
    and nothing else, decided per process as the C's `Ckscko` (`dproc.c:
    263-286, 909-916`; `-K` selects a task). `-b -U -p P`: 381 lines, the
    C's 387 (the six are lsof's own fds, `/proc` and `/proc/PID/fd`, which
    lsof-rs holds as the C does since 2026-11-21, row 166), where lsof-rs
    had printed 577.
  * At most 16 killed helpers wait on a hung server; then each call fails
    at once with `EAGAIN` and one warning (118).
  * `/proc/mounts` that cannot be opened ends the run as the C's does.
  * Another run's helper is told by procfs's links before any `stat` of its
    executable (THREAT-MODEL).
  * Pinned: `selection.rs` `sockets_only_is_decided_per_process_as_the_c_does`,
    `an_excluded_process_is_not_read_but_for_endpoints`; `mounts.rs`
    `a_table_that_cannot_be_opened_is_the_cs_error`; `files.rs`
    `a_socket_path_is_stated_through_the_layer_under_nfs`; `maps.rs`
    `under_nfs_a_mapping_is_asked_of_the_layer_and_not_made_here`; `safefs.rs`
    `past_the_cap_of_waiting_helpers_a_call_fails_at_once_and_says_so_once`,
    `a_process_that_only_looks_like_a_helper_is_never_stated`; core
    `a_note_from_the_calls_is_said_once_unless_dash_w`; bounded_calls.rs
    `many_files_on_a_mount_that_never_answers_cost_at_most_the_cap`,
    `a_look_alike_helper_on_a_mount_that_never_answers_stalls_no_run`;
    differential `nfs-listed-dash-b-excluded-*`,
    `nfs-listed-dash-b-*-or-*-sockets-only-elsewhere`,
    `mount-table-unopenable-*`; `mutants/row124.toml` (fix round, with the
    mount_stat_audit gate).

What stays open: row 124's two (the C's `get_unix()` `stat`s every bound
socket path, and its timeout works once, 118). 151, a file-system
argument naming an NFS mount, is resolved 2026-11-07, like the C. Under `-E`/`+E` the C reads every process
and keeps the run's `Ckscko`, which a `-b` run's warnings show (56).

* **Unit**: `files.rs` `stat_ex_walks_up_as_the_c_does`,
  `a_link_source_is_cut_at_its_first_colon_unless_a_path`,
  `a_file_on_a_recorded_nfs_mount_is_named_with_its_source`,
  `under_nfs_and_b_each_row_is_what_the_c_makes_of_it`,
  `under_nfs_a_row_is_made_through_the_layer_and_named_by_its_mount`,
  `under_nfs_a_socket_only_run_stats_every_fd_and_keeps_sockets`; `maps.rs`
  `under_nfs_a_mapping_is_stated_through_the_layer`; `backend.rs`
  `under_nfs_the_gather_goes_through_the_layer`,
  `dash_k_and_a_reads_no_process_without_tasks`; `mounts.rs`
  `resolve_table_lets_nfs_alone_replace_the_root` (the source as listed);
  `selection.rs` `nfs_files_are_found_by_their_mount`,
  `a_walk_that_warns_walks_what_the_c_walks`.
* **Differential**: fixture NFS and the mount-table wrapper's `nfs` mode;
  21 cases (`nfs-listed-*`: the table, `-F`, JSON, each under `-b`, `-b -w`,
  `-S 2`, `-O`, `-N`, `-U`, `-K -a`, `-e`, a path argument, `+d`, `-t`),
  all MATCH.
* **Audit**: `mount_stat_audit.py`'s per-file part, five argument lists.
* **Mutants**: `mutants/row124.toml`.

## Fixed by Batch A: the help's stream, empty values, `-o`'s wrap, newlines in commands, USER's bytes, nameless owners, message queues, netlink, and the kernel's socket names (2026-10-30)

Items 114, 116, 117, 58, 71, 36, 128, 109 and 22, each measured against the
C first; the rows below hold what was measured. Item 22 was the owner's
decision of 2026-10-30: a dependency, `rustix` (=1.1.5, `fs` only then;
`net` beside it since 2026-11-06, item 56), for the one `getxattr(2)` std
lacks, so the Linux backend keeps
`#![forbid(unsafe_code)]` (THREAT-MODEL §2, `deny.toml`). With it the
namespace fallback of item 16, which read another namespace's tables, is
gone: the C reads no such table, and names every socket its own tables miss
from the attribute.

* **Unit**: `args.rs` `an_empty_word_is_an_empty_optional_value`,
  `dash_o_takes_only_digits_and_gives_the_rest_back` (the wrap);
  `golden.rs` `a_long_offset_prints_in_hex_past_the_digit_limit`,
  `user_is_padded_by_bytes`; `main.rs`
  `a_nameless_owner_is_warned_about_per_lookup`; `process.rs`
  `the_kernels_status_escaping_is_undone_nothing_else_is_touched`; `files.rs`
  `a_regular_file_on_the_mqueue_device_is_a_posix_queue`,
  `a_socket_no_table_lists_is_found_by_no_path`; `net.rs`
  `a_bound_netlink_socket_is_named_by_its_protocol`,
  `the_kernel_names_a_socket_by_its_struct_proto`.
* **Integration**: `tests/arguments.rs` `the_help_goes_to_stderr`;
  `tests/bounded_calls.rs` now leaves the nameless-owner lines out of its
  whole-host stderr, which depend on the host.
* **Fuzz**: `proc_status`'s contract is now that no newline survives.
* **Differential**: fixtures NLK, NSX, NLC and MQ, fixture W's WJ and WA, and
  the mount-table wrapper's `passwd` and `mqueue` modes; 49 cases, 740 in
  all, 0 unexplained, 0 stale (the `udplite-socket-unbound` entry is gone).
* **Mutants**: `mutants/batch-a.toml`, 27, all killed (23 by the unit gate,
  4 by the differential alone). `inet-grammar.toml` lost two, which mutated
  the name table item 22 removed, and it and `mapped-rows.toml` re-anchored
  one each, each killed again.

**The review's fixes (2026-10-30).** Two adversarial reviews, one of
fidelity and one of safety, found these, each measured on the C first:

* **Errors found while parsing beat `-h`, `-v` and `-F ?`** (rows 114, 73,
  29): an unknown `-u` login and `-Z` without SELinux are found where the C
  finds them, in option order, so `-h -u nosuch` and `-h -Z` exit 1 with the
  error; row 114 had wrongly said `-h -Z` matched. `--help` and `--version`
  are refused as the C refuses them (`illegal option character: -`, exit 1),
  a breaking change.
* **A failing stderr no longer stops a listing** (row 36): every warning and
  the help go through one writer, `lsof_core::safefs::write_stderr`, which
  ignores a failed write as the C's unchecked `fprintf(stderr)` does and
  exits 141 for a reader that has gone. `eprint!` had panicked, exit 101,
  before the first row of a listing with a nameless owner.
* **The merged stream** (row 36): the warnings come before the listing; on a
  merged stream past 4 KiB the C's come where glibc flushes stdout. Recorded,
  not emulated.
* **`sock_proto_name` asks no file system but sockfs** (row 22): the pinned
  descriptor's identity is its `/proc/self/fd/K` link, not an `fstat`, which
  FUSE answers.
* **Supply chain** (THREAT-MODEL §2): `rustix`'s build script and anything
  linked can run code at build and start-up; the mitigations are named.
* **Tests and mutants**: `args.rs` `host_errors_found_while_parsing_beat_help_and_version`,
  `users_are_resolved_item_by_item`,
  `double_dash_words_are_refused_as_the_c_refuses_them`,
  `read_on_errors_come_before_what_the_parse_prints_after_them`; `net.rs`
  `the_attribute_buffer_holds_any_struct_proto_name`,
  `only_the_socket_the_link_named_is_asked`,
  `a_swapped_in_fuse_file_is_never_asked`; `tests/stdout_errors.rs`
  `the_help_on_a_failing_stderr`, `a_listing_on_a_failing_stderr`; 21
  differential cases (761 in all, 0 unexplained, 0 stale); `batch-a.toml`
  re-anchors two mutants and adds 11, 38 of 38 killed (34 by the unit gate,
  4 by the differential alone), and `inet-grammar.toml`, `mounts.toml` and
  `safefs.toml` re-anchor five on code this moved, each killed again.

## Fixed by naming a located row by its search item, as the C binds it, and printing a numeric owner as the C does (2026-10-18)

Rows 139, 17, 125 and 84, and 68. The maintainer decided on 2026-10-18 that
lsof-rs names a row a path argument locates, and prints a numeric owner, as
the C does; rows 17 and 68 had been a DECISION and a C-DEFECT the other way,
and 125 and 84 are the same mechanism as 17. Every behaviour below was
measured against the C 4.99.6 first, byte for byte, in the table, `-F n`,
`-F0`, `-J` and `-j`.

* **A row a file item locates is named by it** (139, 17).
  `is_file_named()` copies the item's `s->name` over the row's NAME
  (`dfile.c:301-319`): a path argument's `Readlink()`, less the slashes that
  end it (`arg.c:160-180`); a `+d`/`+D` directory's spelling less them; an
  entry as the walk spelt it. Measured from a directory holding `fx/reg.txt`
  (held open from `fx` as `reg.txt`, with hard links `hard.txt` and `h2.txt`)
  and `lnk -> fx`: `fx/reg.txt`, `./fx/reg.txt`, `fx//reg.txt`,
  `fx/./reg.txt` and an absolute `W//fx/reg.txt` print as typed,
  `fx/reg.txt/` and `lnk/reg.txt` print `fx/reg.txt`, `fx/hard.txt` prints
  `fx/hard.txt`; `fx`, `fx/`, `fx//`, `lnk` and `lnk/` name the cwd `fx`,
  `./fx` and `fx/../fx` as typed; `+d fx//` names the directory `fx` and its
  entries `fx//reg.txt`, `+D ./fx` and `+D lnk` theirs `./fx/...` and
  `fx/...`; `//dev/null` and `/dev/../dev/null` name both `/dev/null` rows as
  typed, with no ` (DEVNAME)` (only a file-system item has a `devnm`,
  `arg.c:337-368`, and such an item renames nothing); `/usr/bin//python3.11`
  names the `txt` row; a `mem` and a `DEL` row found through another link
  are named by it. Without `-a` (`-p P FILE`, `-U FILE`) the row is named all
  the same: the C asks of every row it builds. The addition stays (the C's
  `Lf->nma`, `OpenFile::name_addition`): a mapped file whose path a tmpfs
  covers, found through a hard link `alias`, is `alias (path dev=0,41,
  inode=2)`, or `alias (stat: No such file or directory)` with nothing at
  the path, and `alias` under `-w` or in JSON. A ` (deleted)` is the link's
  text, the C's `Namech`, and goes: `keep.txt` for a file deleted under its
  other name. Nothing renames a file-system argument's rows (`s->type` 0:
  `/`, a mount point, `+f -- SOURCE`), a socket (its NAME is entered before
  it is asked, `dsock.c:3691`; `slnk`, a link to a bound socket, leaves the
  bound path), or an `-e`/`+e` row (never asked). A name that is not UTF-8
  is U+FFFD (93). `Selection::apply` names the rows it keeps through
  `PathItem::row_name`, the new `PathItem::spelled` holding the C's
  `s->name` where it is not `aname` (a `+d`/`+D` entry's name is held once),
  and `OpenFile::set_base_name`, which keeps the addition.
* **A row locates one item, the one the C's chain meets first** (17, 125,
  84). `is_file_named()` looks the row up by device and inode among the file
  items, then by device among the file-system ones, marks the first it meets
  and returns. Its chains are `hashSfile()`'s: `ck_file_arg()` prepends each
  item to `Sfile` (`arg.c:249`), and `hashSfile()` puts the first it meets
  for a bucket at the head and each later one just after it
  (`dfile.c:163-174`). So of the items with one key a row takes the last
  entered when it is its bucket's head, else the first entered. Measured:
  `fx/reg.txt fx/hard.txt` names the row `fx/hard.txt` and says `no file use
  located: fx/reg.txt`, exit 1; three names bind the last; adding a fourth
  argument last, `col/c9`, whose inode falls in the same bucket of
  `SFHASHDEVINO(254, 0, ino, 4094)`, binds the first (`fx/reg.txt`), and
  adding it first changes nothing; `+d fx` binds the last of `hard.txt`,
  `h2.txt` and `reg.txt` in listing order and reports the other two; `+d fx
  +D fx` and `+D fx +d fx` locate the later option's items and report every
  one of the earlier's that the later shares; `t t` (a directory twice) and
  `T T` (a mount point twice) report one. A file and its file system, either order: the
  file (125). `PathIndex` reproduces the buckets (`SFHASHDEVINO` with masks
  4093 and 1023, and `hashbyname()` with a signed `char`, for a socket found
  by its bound path as typed, `dsock.c:3747`), checked against the C's own
  macros compiled here, and keeps of each key only the first and last item.
  An AF_UNIX socket is asked by its socket file's identity first and by its
  path only when that found nothing (`dsock.c:3716-3758`), where lsof-rs
  had marked both.
* **One item per mount** (84). An argument naming several mounts is an item
  per mount, two of one device included (a bind mount, one source mounted
  twice), last listed first as `readmnt()` prepends (`dmnt.c:595,658`), a
  match with the directory and device of an earlier one skipped
  (`arg.c:196-206`); lsof-rs had sorted the devices and kept one of each.
  Measured in a private mount namespace: `lsof /dev/vda` with `/` bound on
  another directory, and `+f -- lsoftest` over two tmpfs of that source, one
  bound again, each report `no file system use located` once, exit 1; `+f --
  lsoftest T` twice.
* **A numeric owner** (68). USER is `printuid()`'s `snpf(user,
  sizeof(user), "%*lu", USERPRTL, uid)` into `char user[USERPRTL + 1]`
  (`print.c:1723,1817`, `lib/common.h:456`): right-aligned in eight, and
  cut to its first eight characters. `-F u` and JSON's `uid` are `(int)
  Lp->uid` (`print.c:2085,2222`). Measured on processes `setpriv` gave the
  uids 3000000000, 4294967294, 2147483648, 2147483647, 123456789, 12345678,
  1234567 and 65534 (`nobody`): USER `30000000`, `42949672`, `21474836`,
  `21474836`, `12345678`, `12345678`, ` 1234567`, `nobody` (`   65534` under
  `-l`), the column eight wide; `u-1294967296`, `u-2`, `u-2147483648`,
  `u2147483647`; JSON the same numbers, `login` only for `nobody`; `-u
  3000000000` selects the first and `-u 3000000001` says `user ID not
  located: 3000000001`; all byte for byte on stdout, `-l` and `-w` too. A uid of 4294967295 cannot be a process's (`setresuid()` reads
  it as "unchanged"): unit tests pin its `-1`. Windows has no uid, only a
  SID, and prints its account name or SID in USER and no `u` or `uid`: no
  change there.

### What stays open

* **`lsof: no pwd entry for UID N`** on stderr (36): the C writes it once per
  row in each pass of the table (twice per row measured here), once with `-F
  L` or JSON, never under `-l` or `-w`; lsof-rs writes none.
* **An NFS file** a path names keeps the ` (fsname)` the C composes only
  when nothing renamed the row (`dnode.c:851-856`), and the C's file-system
  match of an NFS file also compares the mount's path (`dfile.c:258-270`):
  read from the source, not measured, no NFS here (124).
* **Windows** matches path arguments by name; a row is named as the backend
  reports it and every item it matches is marked, as before.
* ~~**Options after a name** are options in lsof-rs (12): `fx/reg.txt +D fx`
  is a `+D` here and a second path in the C.~~ Resolved 2026-11-19: a second
  path in both (row 12).

### What the gate gained

* **Unit tests**: `lsof-core` `selection.rs` `the_buckets_are_the_cs`,
  `a_row_locates_the_one_item_the_cs_chain_meets_first`,
  `a_located_row_is_named_by_its_item` and
  `a_socket_whose_file_no_item_names_is_located_by_its_path`, and
  `a_file_system_argument_names_every_mount_it_matches` and
  `a_path_is_located_by_a_file_the_c_examines_printed_or_not` changed to the
  C's answer; `model.rs` `a_new_base_keeps_the_addition`; `golden.rs`
  `a_numeric_user_keeps_eight_characters` and
  `json_and_fields_uid_is_the_cs_int` (was `json_uid_is_unsigned`).
* **Differential**: `path-bare-hardlink`,
  `path-relative-argument-names-the-row` (and `-json-row`) and
  `path-file-and-its-file-system-one-item-per-row` (renamed from `-in-the-c`)
  now MATCH, their ledger entries gone; new on fixture A
  `path-a-file-and-its-hard-link-bind-the-last-given` and
  `path-a-hard-link-and-its-file-bind-the-last-given`, on R
  `path-argument-dot-and-doubled-slash-name-the-row`,
  `path-argument-through-a-link-names-the-row-by-its-target`,
  `path-argument-trailing-slash-is-not-in-the-name`,
  and `path-plus-d-doubled-slash-names-the-directory-without-it` (a row
  named while another option selects it is the unit test's: a case without
  `-a` would list R's `nu/\xff`, row 93), on DN
  `path-file-system-and-its-file-one-item-per-row`, on Y
  `path-unix-socket-by-its-file-before-its-path` (and `-reversed`), on P,
  whose listener's bound path has another socket file bound over it,
  `path-unix-socket-by-its-path-when-no-item-has-its-file` (the bound file's
  identity is no item's, so the path as typed is asked next,
  `dsock.c:3731-3755`), and on W, whose third process WB has effective uid
  3000000000, five `owner-uid-past-2-31-*`.
* **Mutants**: `mutants/name-by-argument.toml`, 17 mutants, all killed (15
  by the unit gate first, two by the differential alone; `id-mask-full`
  survived until `the_buckets_are_the_cs` asked an inode whose bucket the
  odd mask decides; `naming-where-names-are-matched`, the Windows gate,
  only by a unit test that gives a name-matched item an identity), and `mutants/numeric-owner.toml`, 5, all killed by the
  unit gate. Re-anchored on the new lookup and run again:
  path-identity's `a-device-node-row-locates-nothing` (killed by both
  gates) and mapped-rows' `exempt-rows-located` (its known equivalent).

## Fixed by adopting the C's JSON schema (2026-10-17)

Item 91, with 61, 68 and 90; lsof-rs 2.0.0, a breaking change the maintainer
decided on 2026-10-09. The C has had `-J`/`-j` since its PR #353; lsof-rs
had printed a schema of its own. Measured against the C 4.99.6 key by key
(`print.c:1896-2175`, `main.c:51-99, 1091-1179`) on a fixture holding one fd
of each kind, over 85 option variants, and rebuilt from the C's `-F` output
byte for byte:

* **The document**: `{"lsof_version":V,"processes":[…]}` and a newline on
  one line (`-J`); one object per file, the process's keys then the file's,
  no envelope (`-j`). `lsof_version` is lsof-rs's own (the differential masks
  it, `differential/linux-rules.json`). A process with no file is no object;
  an empty run is the envelope (`-j`: nothing).
* **The keys**, each one `-F` letter, printed when selected and known, never
  `null`: `pid`, `tid`, `task_cmd`, `pgid`, `ppid`, `command` (whole, `+c`
  or not), `uid` (unsigned, 68; signed as the C's since 2026-10-18), `login`; `fd`, `access`, `lock`, `type`,
  `device`, `device_number`, `raw_device`, `size` and `offset` (decimal
  strings, whatever `-o`), `inode`, `nlink`, `protocol`, `flags`, `name`,
  `tcp_info`. `name` is the C's `Lf->nm`, without the addition the table
  prints (`(readlink: …)`, `(stat: …)`, NOFD's `(opendir: …)`, `(-e FS)`,
  `(path …)`, `-E`'s endpoints): `OpenFile::name_addition` records where it
  starts, set only through `add_name_addition`. `tcp_info` is on TCP, UDP,
  UDP-Lite and unix rows: the state (UDP's only when ESTABLISHED, UDP-Lite's
  and unix's never, 138), the queues, `read_window`.
* **`-F` selects the keys**, in either order with `-J`: a letter but `p` and
  `m`, a `0`, or a bare `-F`; otherwise the default set, with the flags
  forced on (by name, in hex after a last `-f G`, so `-J -fg` is `-J`) and
  every TCP/TPI member (so `-J -T` is `-J`, and Linux reads the queues).
* **Refusals** (90), in the C's order and words, all reported: `-o and -s`,
  `-F and -t` (also for `-J`/`-j`), `-x`, `-J and -j`, `-J/-j and -t`;
  `+J`/`+j are not supported`, said where met, the parse reading on.
* **`-j -r`** prints a blank line after each cycle (137).

### What stays open

* **An Internet row's `name`** (134) and **DEL, C1 and U+2028/2029
  escaped** (135): C-DEFECT, not reproduced, ledgered.
* **`security_context`** on an SELinux host (29); **non-UTF-8 bytes** as
  U+FFFD (93); a `SOCK` row where the C has `sock` (22, 126).
* **IPv6** rows are the IPv4 rows' by the source; unmeasured, no IPv6 here.
* **`-V`** writes to stdout after the document, as the C does (136).

### What the gate gained

* **Unit tests**: `lsof-core` `model.rs` `name_addition_tests` (an empty and
  a normal base, a second addition, a length too long or inside a
  character); `golden.rs` `json_envelope_is_the_cs`,
  `json_skips_a_process_with_no_files`, `json_process_keys_in_the_cs_order`,
  `json_uid_is_unsigned` (since `json_and_fields_uid_is_the_cs_int`, 68),
  `json_file_keys_in_the_cs_order`,
  `json_offset_is_decimal`, `json_field_selection`, `json_escapes_like_the_c`,
  `json_unix_row_has_empty_tcp_info`, `json_udp_state_only_when_established`
  (UDP-Lite too), `json_raw_packet_netlink_have_no_tcp_info`,
  `json_name_is_the_base` and the property test
  `json_keys_follow_the_dash_f_letters`; `lsof-cli` `args.rs`
  `json_refusals_are_the_cs_in_its_order`,
  `dash_f_selects_json_fields_in_either_order`,
  `json_tcp_info_members_follow_the_cs_defaults`,
  `json_file_flags_follow_the_cs_defaults`, and the joined errors in
  `no_option_error_holds_a_control_character`.
* **Fuzz**: `render_json`, from arbitrary command, login, task command, name
  and addition length: one line per file, no raw control, every string
  decoded back exactly by a decoder in the target.
* **Differential**: 72 `json-*` cases on fixtures A, B, C, D, E, F, G, I, K,
  N, O, Q, RAW, S, U, UDPL, V, X, EM and AUTOFS; every lsof-rs `-J`/`-j`
  output is also parsed as JSON (`linux_diff.py`). All MATCH but the eight
  ledgered above (134, 135, 93).
* **Mutants**: `mutants/json-schema.toml`, 15 mutants, run as root: all
  killed, 4 by the unit tests alone. Re-anchored and run again: one each in
  path-identity, inet-grammar and mounts, nine in mapped-rows (all killed
  but its known equivalent, exempt-rows-located).

## Fixed by reading `-i` as the C reads it, escaping every argument a message quotes, and reading raw and UDP-Lite sockets (2026-10-17)

Item 112, a security row (terminal injection), with 108, and the `-i` and
`+c` halves of 121. `lsof -i $'@[1::\e[2J'` wrote `unterminated [ in: -i
@[1::` and a raw ESC byte to stderr, where the C writes `unacceptable
Internet address in: -i @[1::^[[2J`. Measured against the C 4.99.6, under
`C.UTF-8` and inside `unshare -n` so no lookup could answer, over 217
malformed specs and 51 hostile values of the other options:

* **The grammar** is `enter_network_address()`'s (`arg.c:1189-1611`), in its
  order. A leading `4`/`6` is the spec's version, and without one a bare
  `-i4`/`-i6` given before lends it its own. The protocol is the whole word
  up to `@` or `:` (`tcpx` is `unknown protocol name (tcpx)`, `TCP :80`
  `(TCP )`), `tcp`, `udp` or `udplite` in any case; `icmp` and `raw` are the
  Windows port's ETW families, and refused on Linux as the C refuses them.
  After `@`: the C's own `isIPv4addr()` (decimal, leading zeros allowed:
  `@127.000.000.001` is 127.0.0.1, `@0127.0.0.1` is 127.0.0.1), or `[` and
  the text up to the LAST `]` as an IPv6 address, never all zero, a
  v4-mapped one being that IPv4 address; an address of the excluded version
  is `IPv4 addresses are prohibited` or `IPv6 addresses are prohibited`;
  `@` alone or before `:` is `unacceptable Internet address`. Anything else
  is a host name, refused (38). The ports are `:` and at least one
  character, else `unacceptable port specification`; entries split by `,`,
  each digits or a range, judged from left to right: an empty one is
  `invalid service name`, a non-digit after the first digit, a second `-`, or
  an end below the start (`:1-`, `:5-1`) `unacceptable port specification`,
  and a trailing `,` ends the list. A port is the C's `int`: `:99999` and
  `:1-65536` are accepted, a port past 65535 matching nothing, and the digits
  saturate where the C's wrap (121). A spec with no protocol, no address (or
  `0.0.0.0`) and no port is `incomplete Internet address specification`: `-i
  ''` is that, not the bare form. The 101st entry across every `-i`, each
  port entry one and a spec without ports one, is `network address limit
  (100) exceeded`, naming the spec that crossed it.
* **The words** are the C's, each followed by the spec as `safestrprt()`
  prints it. Escaper::text gives the C's bytes in all 195 messages measured
  (a lone `0xff`, which the C prints `\xff`, cannot reach lsof-rs, which
  refuses an argument that is not UTF-8). Of 67 specs run through both
  binaries, the first line of stderr and the exit status are the same for
  59; the others are seven row-38 refusals and `-i $'a\e[2J'`, whose
  protocol the C prints raw (122). So are they for 19 of 22 more argument
  lists (the 100-entry limit, inherited versions, `+c`): the others are a
  service name (38) and two `+c` widths past `INT_MAX` (121).
* **Every other message that quotes an argument** goes through one
  constructor (`args.rs` `shown`/`quoting`), which escapes it. Raw in
  lsof-rs and escaped in the C: the `-c` length message, which is
  `safestrprt(…, 2)` (a space `\x20`, é raw; `Escaper::text_spaced`), and
  the `-c /RE/` refusal. Raw in both, a C-DEFECT not reproduced (122): the
  `%c` option letters, `-K`, the `-c` conflict, every `-s` message, the `-d`
  mixture. lsof-rs's own `-r WORD` refusal too. `+c` is the C's: no value, an
  empty one or one opening with anything but a digit is `+c not followed by
  width number`, which quotes nothing; `+c 1x` is `atoi()`'s 1.
* **An all-zero end is no end**: the C compares a socket's local and remote
  ends only where address or port is non-zero (`dsock.c`: `if (tp->faddr ||
  tp->fport) fa = …`), so a listener's `0.0.0.0:0` far end is no port 0.
  lsof-rs's matcher compared it, which `-i :0-` showed: every listener on
  the host (measured; `inet-accepted-zero-dash`).
* **Raw sockets** (108): typed `raw` (`raw6`) from `/proc/net/raw` (`raw6`),
  DEVICE blank, the inode in NODE, NAME the table's own `local->remote
  st=NN`, no Internet file, so no `-i` selects one and `-F` gives `i`, not
  `P`; `protocol: RAW` in another namespace.
* **UDP-Lite** (`/proc/net/udplite` and `udplite6`, gated by `-X` as `udp`
  is): an `IPv4` row with NODE `UDPLITE`, a UDP row's NAME and separator
  space, never a state printed (a connected one shows no `(ESTABLISHED)`),
  its number kept for `-s TCP:`, its queues under `-T q`; `-i udplite`
  selects it and `-i udp` does not; `protocol: UDP-Lite` in another
  namespace (`Protocol::UdpLite`). lsof-rs had shown `SOCK socket:[N]` and
  refused `-i udplite` as `unknown protocol name (lite)`.

### What stays open

* **Names that need a resolver** (38): host and service names, and the
  numeric shorthand glibc reads with no DNS (`@127.1`), are refused.
* ~~**Every error the C prints** (83): the C prints each `-i` error, and each
  bad letter of `-x`/`-f`/`-F`/`-T`, before the usage; lsof-rs the first.~~
  Resolved 2026-11-01: each is printed, and the parse reads on (row 83).
* **`-u`'s long name** (133, C-DEFECT): the C cuts the escaped echo at the
  item's byte length; lsof-rs prints it whole.
* **IPv6**: `raw6` and the v6 protocols' kernel names are the C's and the
  kernel's by their source, unmeasured on a host with no IPv6.
* **The JSON of a raw or UDP-Lite row** is lsof-rs's own schema (91).

### What the gate gained

* **Unit tests**: `lsof-cli` `args.rs`
  `dash_i_errors_are_the_cs_words_and_escape_the_argument` (every message,
  measured, `-i ''` among them), `dash_i_accepts_what_the_c_accepts`,
  `dash_i_has_the_cs_100_address_limit`, `icmp_and_raw_are_not_protocols_on_linux`
  (and `inet_etw_families_icmp_raw`, Windows only now),
  `names_the_c_would_resolve_are_refused`,
  `plus_c_takes_atois_width_and_quotes_nothing`,
  `the_c_length_message_is_safestrprt_flags_2`, and the property test
  `no_option_error_holds_a_control_character`: every letter, known or not,
  under `-` and `+`, its value attached, as the next word and after `-b`,
  with 23 hostile values, then the conflicts, over `parse_with` and a sink
  that records what the parse says (`-b`'s `avoiding readlink(P)`, `-e`'s
  `Readlink()` messages) and a table that holds `/` alone, so `-e` of
  anything else is the not-mounted error; no error, split at `\nlsof: `, and
  no line said holds a control character, U+2028 and U+2029 included.
  `lsof-core` `escape.rs` `text_spaced_is_safestrprt_flags_2`;
  `selection.rs` `an_all_zero_end_is_no_end_to_a_port_spec`.
  `lsof-backend-linux` `net.rs` `a_udplite_socket_is_udps_sibling_and_shows_no_state`,
  `a_raw_socket_is_named_from_its_table_line` (the measured table lines),
  `the_v6_tables_name_their_kernel_protocols`; `backend.rs`
  `socket_only_selection_collects_only_sockets` counts a `raw` row a socket.
* **Integration**: `tests/arguments.rs`
  `an_inet_error_escapes_the_argument_it_quotes`,
  `an_inet_name_error_escapes_the_name_too`, `plus_c_quotes_nothing`,
  `the_c_length_message_escapes_the_name`: the whole of stderr, and no ESC.
* **Fuzz**: `parse_args` asserts that no error holds a control character;
  `proc_net` drives the UDP-Lite tables.
* **Differential**: fixtures RAW (a raw ICMP and a raw `IPPROTO_RAW` socket,
  CAP_NET_RAW), UDPL (a bound and a connected UDP-Lite socket, port
  `{UDPLPORT}`) and NSRAW (a raw ICMP and a UDP-Lite socket in a user and
  network namespace of their own), each a process of its own; 50 cases:
  `raw-socket-*`, `udplite-socket-*`, `userns-raw-and-udplite-*`,
  `inet-refused-*`, `inet-accepted-*`, `inet-v4-octet-leading-zero-is-decimal`
  and `inet-aton-short-form` (ledgered, 38), with `udplite-socket-unbound`
  (22) and `inet-port-*wraps*`/`inet-octet-wraps-in-the-c` (121), four
  ledgered and a control, added by the item's review. 40 DIVERGE on the tree
  before the item; after it every one MATCHes but the five ledgered ones.
* **Mutants**: `mutants/inet-grammar.toml`, 37 mutants, one per rule
  above, run as root: all killed, 28 by the unit tests and 4 by the
  differential alone (UDP-Lite's separator and queues, a raw row taken for
  an Internet file, `/proc/net/udplite` unread or read under `-X`).

## Fixed by reading the mount table when the C reads it, as it reads it (2026-10-17)

Item 110, a security row (availability), with 86, 87, 88, 113 and 115. Item
94 had bounded every `stat` and `readlink` of a mount; what stayed was when
the table is read and what is asked of it. The C's `readmnt()`
(`lib/dialects/linux/dmnt.c`), measured in private mount namespaces holding
each shape of mount (`differential/linux_diff.py` fixture MT):

* **When.** Once per run, and only when an `-e`/`+e` was given or the run is
  not `-i` alone (`Selinet`: no path or `+d`/`+D`, and every selector `-i`,
  bare or with an address; `dproc.c:670`, `main.c:1137,1236`). So `-i`, `-i
  :22`, `-i -s TCP:LISTEN`, `-t -i`, `-a -i`, `-i -p ^1` read none and start
  no child; `-i -p 1`, `-i -K`, `-i -d ^3`, `-s TCP:LISTEN` alone, `-t` and
  `-f -- /` read it (the `alarm(15)` count of each, 0 or 116). It is read
  where it is first needed, under the options in force there: at the first
  `+d`/`+D`, while the options are still being read (`arg.c:915`), so `+d D
  -w` warns, `+d D -e GONE` `stat`s GONE and then refuses the `-e`, and `+d D
  -S 0` prints the table's lines before the `-S` warning; else for the `-e`
  check, once every option is read and before `-h` or `-v` is acted on; else
  at the first path argument `Readlink()` spells, under `-f` too; else just
  before the listing.
* **What, mount by mount.** A line of fewer than three fields, an `autofs`,
  `pipefs` or `sockfs` mount, and an automounter's (a source whose first `:`
  is followed by `(pid`) are skipped before anything is asked: the table's
  automount points are never `stat`ed, so never mounted. The directory is spelt by
  `Readlink()` (86), unless `+e` named it; one it gives up on is dropped with
  its message and `Output information may be incomplete.`. A directory
  already recorded is a duplicate: the first row stays, with its source and
  type, and the top mount's device. An `-e`/`+e` mount is never `stat`ed and
  is recorded with no device; the rest are `stat`ed once, and one that cannot
  be is dropped, with `WARNING: can't stat() TYPE file system DIR` and the
  second line (87), and not recorded, so a later row of the same directory is
  tried again. A source that is a path is spelt by `Readlink()` (one it gives
  up on says so, with no second line) unless `+e`, and `stat`ed for a block
  device unless `-e`/`+e`. Every warning is escaped, `-w` and `-t` mute it, and
  under `-b` each mount says `avoiding readlink`, `avoiding stat` and the
  warning, in that order. NFS mounts are `N_NFS` (`nfs`, `nfs3`, `nfs4`, in
  any case), `mqueue` gives `MqueueDev`, and `HasNFS` is recorded.
* **`-e` and `+e`** (88). The value must start with `/`; `-e`'s is
  `Readlink()`ed where the option stands (`-b -e /dev/shm` says `avoiding
  readlink(/dev/shm)` there), `+e`'s kept as typed; then trailing slashes go,
  and a path entered twice keeps its first sign. Either error is muted by a
  `-w` or `-t` before the option. A file on the mount says `(-e PATH)` or
  `(+e PATH)`. The check runs only against a table that holds something,
  reports every unmounted path, the last given first, and comes after the
  other errors found once every option is read (`-o and -s`, `-x must
  accompany +d or +D`, each conflicting TCP state), which are now all printed
  too (83, 115). A `-c^X and -cX` conflict is not one of them: the C finds
  it at the option (`lib/lsof.c:155-165`; `main.c:1042`'s later check never
  fires), and lsof-rs, finding it there too, ~~still stops at it~~ reads on
  after it, as the C does, since 2026-11-01 (83).

lsof-rs had read the table on every run but `-f` (`-i` included, so a mount
that did not answer cost `lsof -i :22` its limit and a descriptor limit with
no room for the helper's pipes ended it), `stat`ed every row, duplicates
twice, `-e` mounts and `autofs` mounts too, read no directory's links,
dropped a mount it could not `stat` in silence, refused `+e` and a link
given to `-e`, read no table under `-f` and so refused `-f -e /dev/shm`
(113), and checked `-e` against the directories as the kernel spells them,
after `-h` and `-v` had been acted on, stopping at the first bad one.

Now it is the C's: `Backend::mount_table` (the Linux `mounts::resolve_table`,
pure over `SafeFs`, so a test drives it with a table of answers),
`Selection::needs_mount_table`, the parser reading the table at the first
`+d`/`+D` or for the `-e` check, and the CLI at the first path argument or
before the listing. `-Z` asks the table's text alone whether a type is
listed (`Backend::has_mount_type`), and `-N` the mounts typed NFS.
`/proc/self/mounts` is read up to 64 MiB (129). The duplicate test is a
lookup, so a table as long as that costs time linear in its rows (50,000
mounts listed twice: 0.5 s, where a scan per row took 35 s). Measured on the same host: a plain `-p` run's mount
directory `stat`s, under strace, are the C's, each once (a directory neither
can `stat` is tried again, by both, for a later row of it), and `-i` alone
and `-Z` make none (`differential/mount_stat_audit.py`).

### What stays open

* **PSXMQ** (128): the table records `mqueue_device`; typing a queue's
  descriptor is a later step.
* **A file on an `-e`/`+e` mount the table had `stat`ed** (130, C-DEFECT):
  one given after the first `+d`/`+D`, or one an earlier row's directory
  reaches through a link. The C shows the mount directory's `st_rdev`,
  `0,0`, where lsof-rs keeps `UNKNOWN`.
* **NFS**: `-N`'s path test, and every per-file `stat` going through the
  bounded layer once `HasNFS` is set, are source only (124; no NFS here).
* ~~**What a refused option takes with it** (82, 83): the walk, which still
  runs after the options, and an error found inside the option loop, which
  still ends the parse at once: a `-c^X and -cX` conflict among them, which
  the C finds at the option too.~~ Resolved 2026-11-01 (rows 82, 83): the
  walk runs at its option, and the parse reads on after every error the C
  reads on after (`-c^x -cx -x` prints both lines, measured). Only
  lsof-rs's own refusals still end it: ~~`+n`, `+P`, `+r`, `+m`, `-r c`/`m`,~~
  (options since 2026-11-14, rows 152-154) and a lone `-` or `+`.
* **The C's own defects**: `(null)` for an `-e` with no word (131), a line
  past 4,095 bytes read in pieces (132), and its raw `-e` messages (122).

### What the gate gained

* **Unit tests**: `lsof-backend-linux` `mounts.rs`, over a table of answers
  (`Host`) and a recording sink: `resolve_table_skips_automounters_and_three_types_before_asking`,
  `resolve_table_never_stats_an_exempt_mount`,
  `resolve_table_keeps_the_first_row_of_a_directory_with_its_one_stat`,
  `resolve_table_lets_nfs_alone_replace_the_root`,
  `resolve_table_spells_a_directory_and_a_source_by_readlink`,
  `resolve_table_types_mounts_as_the_c_does`,
  `resolve_table_escapes_what_a_warning_quotes`,
  `resolve_table_under_b_says_four_lines_a_mount`,
  `every_mount_point_is_stated_through_the_bounded_layer`,
  `a_source_is_read_and_stated_through_the_bounded_layer`,
  `a_table_past_the_cap_is_cut_after_a_whole_line`,
  `the_table_and_its_types_are_read_up_to_the_cap`,
  `a_long_table_keeps_each_first_row_in_linear_time`; `lsof-cli` `args.rs`
  `needs_mount_table_is_the_cs_selinet` (the measured `-i` forms, negated
  and value-less ones included), `dash_e_reads_its_links_and_plus_e_does_not`,
  `a_relative_exempt_path_is_refused_and_muted_by_w_before_it`,
  `every_unmounted_exempt_path_is_an_error_after_the_others`,
  `the_table_is_read_at_the_first_plus_d_under_the_options_there`, and
  `dash_c_refuses_what_could_never_match` (the `-c` conflict at the option,
  83); `lsof-core` `selection.rs`, an `-e` mount's file-system item, and
  `an_exempt_row_is_named_by_no_path_compared_by_name`.
* **Integration tests**: `tests/arguments.rs`
  `a_mount_table_of_its_own_says_what_the_c_says` (root, a namespace of its
  own: the order of lines in runs that end in the usage, which the
  differential compares by status alone) and
  `dash_f_dash_e_of_a_mount_is_accepted`; `tests/bounded_calls.rs`
  `inet_alone_and_an_exempt_mount_ask_nothing_of_it` (a FUSE mount that never
  answers: `-i` alone, `-Z` and `-e` of it ask it nothing, at once, and `-i`
  alone starts no helper), and the hold cases now expect the C's warning. Tests that
  compare a whole stderr on a run that reads the table tolerate exactly the
  warning pair, for a host where the test user cannot `stat` a mount.
* **Fixtures MT and AUTOFS** (`mt-wrap.sh`, `autofs_hold.py`, LSOF_DIFF_MT)
  and 26 cases (`mt-*`, `autofs-*`), all MATCH; the binary before this change
  DIVERGEs on 16 (the mutes, `-i` alone and the runs that end in the usage
  matched it, and the AUTOFS pair did since 94's `stat` mounts no automount
  point: they guard that). The host cases `exempt-under-dash-f-is-still-a-mount`,
  `exempt-plus-e-names-its-sign`, `exempt-a-repeat-keeps-its-first-sign`,
  `exempt-mount-source-is-a-plain-file` and
  `exempt-mount-source-under-plus-f-names-nothing` (four DIVERGEd before),
  and the ledgered `exempt-after-plus-d-names-a-device-in-the-c` (130);
  the seven cases ledgered as this row's next step now MATCH
  (`fh-hold-e-mount-is-never-stated` and `fh-delay-S2-warns` renamed from
  `...-in-the-c`). AUTOFS's daemon ends on its own after 120 s and makes its
  mount catatonic, so a case that times out, whose wrapper alone is killed,
  leaves no daemon or namespace behind (it had lived for good: the item's
  review); `linux_diff.py --self-test` runs it with a 1 s lifetime as root.
* **`differential/mount_stat_audit.py`**: the mount directories each binary
  `stat`s, traced, over 22 argument lists (`-Z` added by the review). 22 of
  22 hold, as root and as `nobody`, and in a namespace holding twice a
  directory neither can `stat`; on the binary before this change 0 of 22.
  Its `--self-test` checks the count rules and that SIGTERM leaves no
  sleeper or work directory behind.
* **`mutants/mounts.toml`**: 40 mutants, one per rule above (the skips,
  the `:(pid` test, the `-e` no-`stat` and the `+e` no-`Readlink()`, the
  duplicate and the root's NFS rule, the types, the warnings and their
  second lines, each clause of `Selinet`, where the table is read, `-e`'s
  `Readlink()`, its muting and the order of its errors, `-N`), run as root
  2026-10-17 with `--first-kill`: 40 of 40 killed, 39 by the unit gate and
  `dash-n-on-every-mount` by the differential (this kernel has no NFS, so
  `-N`'s cases are what notice every mount typed NFS); the review's four are
  the cap at both reads, `-Z`'s table and the linear duplicate test. The
  re-anchored mutants were run again under their own files' gates:
  `safefs.toml`'s `plus-d-examined-under-no-options`,
  `mount-source-stat-unbounded`, `mount-table-under-the-final-options` and
  `e-checked-against-an-empty-table`, killed by the unit gate;
  `mapped-rows.toml`'s seven `exempt-*`, six killed by the unit gate and
  `exempt-rows-located` an equivalent survivor (the file's header says why).


## Fixed by describing a walk entry by its one `lstat` (2026-10-10)

Item 111, a security row (integrity of the listing). The C describes a
`+d`/`+D` entry by ONE `lstatsafely()` (`arg.c:1014`), and that one `struct
stat` decides four things: the `-x f` test against `ddev` (`arg.c:1029-1037`),
whether the entry is a link (`arg.c:1038`), whether `+D` stacks it
(`arg.c:1067`), and what it is, since `ck_file_arg()` is handed it and makes
no `stat` of its own (`arg.c:1077`, `263-264`). A link gets one call more, a
`statsafely()` that follows it, under `-x l` only (`arg.c:1047`), whose result
replaces the `lstat` for the identity and the descent; the item keeps the
link's name. The directory itself is the one `statsafely(dn)` its option
made (`arg.c:876`): its `st_dev` is `ddev` for the whole walk (`arg.c:905`),
its device and inode its own item, entered before `OpenDir()` (`arg.c:915,
930`), and the C asks nothing more of it.

lsof-rs had `lstat`ed each entry and then `stat`ed the path again, following
links, for its identity; a link under `-x l` twice more, once for the
descent and once for the identity; and the directory twice more at walk time.
Measured with `strace -f` on `+D d` (`L` an `lstat`, `F` a `stat` that
follows; an `O_PATH` open and a `stat` of the descriptor count as one):

| path | the C | lsof-rs before | now |
|---|---|---|---|
| `d`, the directory | `F` | `FFL` | `F` |
| a file or a directory in it | `L` | `LF` | `L` |
| a link, under `-x l` | `LF` | `LFF` | `LF` |

So a rename between two calls gave the entry the second one's file. Measured
with a regular file renamed into a link to a file on a tmpfs while the first
call was held (strace delay injection), and no `-x` at all: the C enters the
file the `lstat` saw and reports it unlocated; lsof-rs listed the processes
holding the tmpfs file, on another file system, and counted the entry
located. A directory renamed into a link to another directory just after its
`lstat` made lsof-rs report that other directory under the entry's name.

The fix is the C's walk, with no call added or rerouted: every call stays the
bounded layer's, under the `-b`, `-O`, `-S` and `-w` of the option (94).

* **An entry is its one `lstat`**: the `O_PATH|O_NOFOLLOW` open and the
  descriptor's `stat`, which a rename after the open cannot change. Its
  device is judged against `ddev` before the link rule, so a link on the
  walked file system to a file elsewhere is entered under `-x l` alone, as
  that file, and a link on another file system is passed over unfollowed. The
  type is that call's, never the listing's `d_type` (the listing returns
  names only since 94).
* **A link under `-x l` is followed once**, and that `stat` is the entry: its
  identity, and whether `+D` descends. `can't stat(P) symbolc link: E`, the
  C's spelling, unless the link dangles.
* **The directory is `DirArg::stat`**, the option's one `stat`, kept by the
  parser: its identity and `ddev`. The walk makes no call on it but its
  listing, so a directory gone since its option is still the item, reported
  unlocated, and its listing's `ENOENT` says nothing, as in the C; lsof-rs had
  returned without entering it.
* **A failed `lstat`** is `can't lstat(P): E` unless `ENOENT`, from that one
  call, and the entry is no item; a timed-out one says `Connection timed out`
  and the walk goes on (94, 118). Where names are matched (Windows) nothing
  is identified, so no entry is `stat`ed for it, a failed `lstat` still
  leaves the name an item, and `-x f` has no device to judge.

The walk makes half the helper round trips it did. `+D /usr/lib` (17,742
entries, `-a -p 1`, median of 7, 2026-10-10): 1.39 s by default where it took
2.48 s, 0.13 s under `-O` (0.15 s), and 0.86 s in the C, which makes each
`lstat` in its child too. The figures of 2026-10-09 (1.84 s, 0.15 s and 0.65
s) were taken another day; these were measured in turn, in one loop.

### What stays open

Both shared with the C, and in THREAT-MODEL: a stacked directory is listed by
its name, so one swapped for a link after its `lstat` is listed through the
link (the C's `opendir()` follows it too; its entries are still each
`lstat`ed and held to `ddev`, and the directory keeps the identity its
`lstat` saw); and the directory's identity is taken when its option is
parsed and its listing made later. For the first `+d`/`+D` both read the mount
table in between (the C in `ck_file_arg()`, `arg.c:184,915`: 117 calls between
`statsafely(dn)` and `OpenDir(dn)` here, measured with strace; lsof-rs 67);
for a later one the C lists the directory straight after its `stat`, ~~where
lsof-rs lists it after the table and every walk before it (82)~~ and since
2026-11-01 lsof-rs does too, walking each where its option stands (row 82).
Opening a stacked directory `O_NOFOLLOW` and comparing identities would go
beyond the C, and is not done. Where the walk prints its warnings, ~~after the
options rather than among them~~ among the options as the C prints them, is
item 82, resolved 2026-11-01.

### What the gate gained

* **Unit tests**: `crates/lsof-cli/src/main.rs` `walk`, over a tree held in
  memory whose `lstat` and `stat` of one path answer differently, as a rename
  makes them: `an_entry_is_identified_by_its_one_lstat`,
  `a_link_by_its_lstat_is_skipped_without_x_l`,
  `descent_is_decided_by_the_lstat_mode`,
  `under_x_l_a_link_is_followed_exactly_once`,
  `x_f_is_judged_on_the_lstat_device`,
  `ddev_is_the_top_directory_device_throughout`,
  `an_lstat_error_warns_once_unless_enoent`,
  `a_follow_error_warns_symbolc_unless_enoent`,
  `the_top_directory_is_not_stated_at_walk_time`,
  `dash_w_before_the_option_mutes_every_walk_warning` and
  `where_names_are_matched_the_walk_is_by_name`; the call log of
  `a_walk_makes_every_call_through_the_layer_and_goes_on_past_a_timeout` is
  now the C's; `args.rs` `a_plus_d_keeps_the_stat_that_examined_it`.
* **`tests/arguments.rs` `a_walk_entry_is_stated_once`**: the table above,
  counted under `strace -f` (an `O_PATH` open followed, in the same process,
  by a `stat` of its descriptor is one call), in the helper and under `-O`,
  with and without `-x l`, and no `stat` of any walked path by name. Run on
  the binary before this change it fails with `FFL`, `LF`. Skipped, saying
  so, without an strace that can trace; CI's Linux jobs now install one.
* **Fixture WRACE** (`differential/walk_race.py`) and 12 cases: an entry
  renamed while strace holds its `lstat` (the C's `newfstatat`, lsof-rs's
  `openat`, 3 s), or the directory while it holds the `openat` of its
  listing, the swap made when strace's log says the delay has begun and
  checked against strace's own stamp of the call, so that a swap the host
  made late fails the case rather than racing nothing:
  `walk-race-reg-to-link-after-lstat`, `-before-lstat`, `-under-x-l`,
  `walk-race-reg-to-hardlink-after-lstat`, `walk-race-reg-gone-after-lstat`,
  `walk-race-dir-to-file`, `walk-race-file-to-dir`,
  `walk-race-dir-to-link-descends`, `walk-race-top-to-link`,
  `walk-race-top-gone`; and, with no race, a link on the walked file system to
  WRACE's file on /dev/shm, entered under `-x l` alone and passed over
  without it. All MATCH. The binary before this change DIVERGEs on seven
  (`reg-to-link-after-lstat`, `-under-x-l`, `reg-to-hardlink-after-lstat`,
  `reg-gone-after-lstat`, `dir-to-link-descends`, `top-to-link`,
  `top-gone`); `dir-to-file`, `file-to-dir`, `reg-to-link-before-lstat` and
  the two `-x l` cases pin the `lstat`'s type and the `-x f` test before
  the follow, which 94 had already taken from the `lstat` rather than
  `d_type`. Measured on 4 CPUs (2026-10-10), the swap checked against strace's
  stamp: 60 of 60 runs of the ten race cases (six rounds) matched the C at
  load averages up to 15, none with a swap missed, and the binary before this
  change DIVERGEd on the same seven in each of two rounds, at loads of 3 and
  15; the first six cases had matched 108 of 108 runs before the four were
  added.
* **Fixture R's `walk/d`**, which a user who is not root cannot read or
  follow in part, and three cases: as that user, `ny/x`, which cannot be
  `lstat`ed, and the links `-x l` cannot follow are no items
  (`walk-unprivileged-what-it-cannot-lstat-is-no-item`,
  `walk-unprivileged-x-l-a-link-it-cannot-follow-is-no-item`; stdout and the
  status, since the C, as that user, also warns of each mount under the work
  directory it cannot `stat`, 87); and as root the one warning, `can't
  stat(d/loop) symbolc link: Too many levels of symbolic links`, stderr
  compared (`walk-x-l-says-what-it-cannot-follow`). Both binaries print
  `can't opendir(d/nr): Permission denied` and `can't lstat(d/ny/x):
  Permission denied` as `nobody` (measured 2026-10-10).
* **`tests/arguments.rs` `a_walk_entry_past_path_max_is_file_name_too_long`**:
  an entry of 4,100 bytes is `can't lstat(P): File name too long`, by
  default and under `-O`, where the C says `No child processes` (127).
* **`mutants/dir-walk.toml`**: eight mutants, one per rule, all killed (the
  full run, as root): an entry identified by a second `stat`, a followed
  link that keeps its `lstat`, a link followed twice, `-x f` judged after
  the follow, the `symbolc` warning dropped, an entry whose `lstat` failed
  entered, the directory `stat`ed again at walk time, and `ddev` from a
  walk-time `lstat`.
  Each fails two unit tests or more, and six fail the differential too, run
  again after this item's review added cases: WRACE's entry races, its
  `walk-race-top-to-link`, the `-x l` link off the file system, the root walk
  that compares the `symbolc` warning, and the walk as `nobody` over an entry
  it cannot `lstat` (the kill table, case by case, heads the file). Two fall
  to the unit gate alone: a link followed twice, and `ddev` from a walk-time
  `lstat` of the directory, each of which answers what the one call did unless
  the name changes between the two in a way no case arranges, so only a count
  of the calls sees them. The walk mutants of `mutants/safefs.toml`
  (`walk-entry-lstat-unbounded`, `walk-stops-at-a-failed-lstat`,
  `walk-lstat-warning-dropped`, `plus-d-walk-forgets-its-options`) and
  `path-identity.toml` still apply unchanged, and the four, run again in full
  against this walk after the review's cases were added, are still killed,
  three by the differential as well.

## Fixed by finding a file by its `st_dev` and inode (2026-10-09)

Item 101. The C identifies a path argument by two numbers of its `stat(2)`,
`st_dev` and `st_ino` (`arg.c:285-298`), and finds a row whose `Lf->dev` and
`Lf->inode` are those two (`dfile.c:226-237`): what `-F D` and `-F i` print.
It looks at nothing else. A device node is the node, on the file system that
holds it: `/dev/zero` is devtmpfs's `0,6` and inode 4, not the `1,5` it names
(its `st_rdev` branch, `dfile.c:281-295`, needs the same device and inode as
well, so it never widens a match). The same two numbers identify a `+d`/`+D`
entry (`arg.c:1014,1077`) and the socket file at an AF_UNIX socket's bound
path (`dsock.c:3200-3218,3726-3730`). A row the C cannot `stat` keeps the
maps line's device and inode, typed `REG` (`dproc.c:1567-1569,1616-1618`),
and is found by them.

lsof-rs compared the DEVICE and NODE cells as text, and the DEVICE cell is
`st_rdev` for a device node. Measured against the C, as root and as `nobody`,
in private mount namespaces:

| what | the C | lsof-rs before |
|---|---|---|
| `lsof /dev/zero`, run as non-root, beside a process in another mount namespace that maps it | `mem REG 0,6 4 /dev/zero (stat: Operation not permitted)`, exit 0; `-t` its pid | `no file use located`, exit 1; `-t` nothing — **missed** |
| as root, a node's mapping whose path is covered, or deleted and linked elsewhere | `mem REG 0,41 2 …/zero (stat: No such file or directory)`, `DEL REG 0,41 3 …/dz2` | nothing, exit 1 — **missed** |
| `+d /dev` beside the first | that row | not — **missed** |
| `/dev/pts/N` beside a process holding pty N of its own devpts instance | the host's row (`D0x1b i3`) | that and the other instance's (`D0x29 i3`); the other alone where the C says `no file use located` — **invented** |
| a container's `/dev` (a tmpfs, null and zero `mknod`ed, inodes 3 and 4), root | `no file use located` for both | its rows — **invented** |
| `/dev/loop0` (0,6, inode 97, names 7,0) beside `f` (7,0, inode 97) on the file system it backs | each finds itself | either finds both — **invented** |
| an `O_PATH`-held `c 0,41` (inode 3 on 0,42) beside `y` (0,41, inode 3) | each finds itself | either finds both — **invented** |
| `-x l +d /proc/PID/fd`, whose entry leads to a socket no table lists (a TCP socket bound and never listening; a listener in another network namespace) | nothing for that fd, exit 1; `-t` nothing | `f3 tSOCK D0x9 i<N>` (`tsock` for the other namespace's); `-t` its pid — **invented** (found in review) |
| an `O_PATH` descriptor on the socket file a unix listener is bound at, under that file's path | the listener alone | the listener and the descriptor (`SOCK …/s.sock`) — **invented** (found in review) |
| the same descriptor under the file system holding the socket file | not listed | listed — **invented** (found in review) |

Every other shape where the two disagreed is one where a node's `st_rdev` and
inode equal another file's `st_dev` and inode, or where the C could not `stat`
a node's mapping. The last three are sockets: the C hands every `S_IFSOCK` to
`process_proc_sock()` and returns (`dnode.c:700-705`), and that compares only
an AF_UNIX socket's bound path (`dsock.c:3726-3750`), never the socket's own
device and inode, nor its file system. The pty is the one that always
happens: devpts numbers pty N inode N+3 in every instance, and the device
136,N in all of them.

The fix is the C's rule. Rows already carried its numbers: `OpenFile::
fs_device` is what `-F D` prints, equal to the C's `D` on every row measured
(fd, cwd, rtd and txt rows, `stat`ed mappings, maps-line and `DEL` rows), and
`node` the inode. The attempt of 2026-09-05 that compared `st_dev` failed
because rows had no `st_dev` then ("Fixed by matching a path by what the file
is", corrected there).

* **`lsof_core::FileId`** `{dev, ino}`, a `Copy` pair of numbers, is the
  identity everywhere: `Selection::path_ids`, `PathItem::id`, `BoundPath::id`.
* **`OpenFile::file_id()`** is a row's: `fs_device` and the inode in `node`.
  `None` for an `-e` row, which the C never `stat`s nor compares (`isefsys()`),
  for a socket's row, and for a row with no device or no numeric inode (a file
  that could not be read). A socket is `OpenFile::is_socket()`: a row a table
  describes, or one typed `FileType::Socket`, which the Linux backend gives
  the rows no table describes. Those keep a device and an inode for `-F D` and
  `-F i`: the `sock` row of another network namespace, of `-X` and of a
  mapped socket (sockfs's), item 22's `SOCK socket:[N]`, and an `O_PATH`
  descriptor on a socket file (the file's own, on the file system holding
  it). A path can lead to either: a `+d`/`+D` walk under `-x l` follows
  `/proc/PID/fd/N` to sockfs, and a socket file is a plain path. The first
  draft of this change exempted the table's sockets alone, on the claim that
  no path could `stat` to the others; review measured the three rows above.
* **`OpenFile::searched_fs_device()`** is the same gate for a file-system
  argument: `fs_device`, `None` for an `-e` row and a socket. Selection and
  locating ask it, and `file_id()` is built on it.
* **`Backend::identify_stat`** returns a `FileId`: the `stat`'s `st_dev` and
  `st_ino` on Linux, from the one bounded `stat` a path argument is given
  (item 94), whose own error is the status error. A `+d`/`+D` entry is the
  pair of its one `lstat`, or of the one `stat` that follows it if it is a
  link under `-x l`, and the directory the pair of its option's `stat`: the
  second `stat` the walk then still made for it went with item 111, the step
  after this one (2026-10-10). A socket file's is
  `md.dev()` and `md.ino()`, as it was in all but type.
* **What did not change**: a file-system argument still matches a row's
  `fs_device` with the mount's device (`dfile.c:242-276`), a socket's aside,
  and `-e` rows still match nothing.

A path argument that names a file by another spelling than the process opened
it by (a bind, a covered path, a hard link) now finds it as the C does, and
NAME was still the opened path, not the argument: item 17's decision, which the
cases below avoid by naming files as they were opened or by leaving out `n`.
Since 2026-10-18 it is the argument's, as the C's (17, 139).

### What stays open

One row locates one search item in the C (125, OPEN): `is_file_named()`
returns at the first item that names a row, file items before file-system
ones, so `lsof -V T T/f`, where `T/f` is the only file open on the mount `T`,
lists the row and says `no file system use located: T`, exit 1. lsof-rs marks
both and exits 0. Item 17's bookkeeping, between a file and its file system;
the maintainer's call, ledgered on fixture DN. **Resolved 2026-10-18**, with
17 and 84: one item per row, as the C's.

An `O_PATH` descriptor on a socket file is its own row in the C (126, OPEN,
found in review): `sock`, `0t0` and `can't identify protocol`, as
`process_proc_sock()` makes a socket no table names, where lsof-rs types it by
its `stat`, `SOCK` with a size of 0 and its path for NAME. Which rows are
found does not depend on it; it is ledgered on fixture SF.

### What the gate gained

* **Unit tests**: `lsof-core/src/selection.rs`
  `a_device_node_argument_is_its_own_inode_not_the_device_it_names` (the REG
  maps row and the CHR fd row found, a twin node on another file system
  neither selected nor locating),
  `a_file_is_not_a_device_named_after_its_file_system`,
  `an_exempt_row_and_a_socket_from_the_tables_have_no_identity`,
  `a_socket_no_table_names_is_found_by_no_path_and_no_file_system` (a `sock`
  and a `SOCK` row neither selected nor locating, by identity or by file
  system, beside a regular file that is), and the earlier path tests on
  numeric identities; `lsof-backend-linux`
  `identify_stat_is_st_dev_and_inode_for_a_device_node`,
  `identify_stat_of_dev_null_is_where_the_node_lives` (`backend.rs`),
  `a_mapping_the_c_could_not_stat_is_found_by_its_maps_line` and a mapped
  socket's lack of one (`maps.rs`), the bound socket's identity,
  `a_socket_file_held_by_path_is_found_by_no_path` and
  `a_socket_only_its_namespace_names_is_found_by_no_path` (`files.rs`), and a
  walk's identities (`main.rs`).
* **Fixtures** in the differential: **MZ** maps `/dev/zero` in a user and
  mount namespace made by the user its cases run as (`nobody` on a root
  runner), so the row 101 found exists on every runner; **PTH** and **PTG**
  hold pty N of this host and of a devpts instance of PTG's own (user
  namespaces); **DN** holds a file and an `O_PATH` node naming its tmpfs with
  the same inode (root or passwordless sudo, mounts in the run's namespace, as
  fixture P); **SF**, on every runner, holds a TCP socket bound and never
  listening (fd 3), a unix listener bound at `s.sock` (fd 4) and an `O_PATH`
  descriptor on that socket file (fd 5). No fixture binds a loop device:
  fixture V already opens `/dev/loop0`, a device the whole host shares.
* **21 cases**: `path-device-mapped-in-another-mount-namespace*` on fixture M
  (as root both `stat` the mapping; on CI's unprivileged runner they are row
  101), `path-device-mapping-found-by-*` on MZ (`-V`, `-t`, `-F`, `+d /dev`),
  `path-pty-of-another-devpts-*` on PT, `path-file-is-not-a-node-*`,
  `path-node-is-not-a-file-*` and `path-node-fields-are-its-own-file-system`
  on DN, `sock-no-table-names-is-no-plus-d-entry` (and `-terse`) and
  `sock-file-held-by-path-is-*` (its path, its file system, a `+d` entry) on
  SF, and `netns-socket-is-no-plus-d-entry` on J, all MATCH; and
  `path-file-and-its-file-system-one-item-per-row-in-the-c` (125's, since
  renamed and MATCHing), and
  `sock-file-held-by-path-row-in-the-c`, 126's. Run as root with the binary
  before this change, the 10 on MZ, PT and DN and the 6 on SF and J DIVERGE
  and the 3 on M MATCH (measured; the binary of the first draft of this
  change, which exempted the table's sockets alone, fails the 6 too). The
  whole matrix, in a private mount namespace as root: 503 cases, 469 MATCH,
  34 ledgered, none unexplained.
* **`mutants/path-identity.toml`: ten mutants, one per rule, all killed**
  (the full run, as root). Nine fall to the differential as well as to unit
  tests. Measured against the matrix before the socket cases: a row keyed on
  `st_rdev`, the old rule, fails the 10 cases on MZ, PT and DN; an argument
  identified by the device it names 14, among them
  `mappings-path-argument-finds-a-mapped-device`, the three on M and two `+d
  -x f` cases; the inode alone 12, among them item 60's unix sockets found
  through a symlink; a maps-line row without its device 7; a device node's
  row that locates nothing 8; a socket file identified by `st_rdev` item
  60's three. Against the whole matrix: a socket's row given an identity and
  a file system fails the 6 socket cases; a descriptor that `stat`s as a
  socket typed as a file, the 5 on SF; another namespace's `sock` row typed
  as a file, J's one (and a unit test on every runner). The tenth, an `-e`
  row given an identity, falls to a unit test alone, and must:
  `path_matches` and `PathIndex::mark` return before they ask an `-e` row
  for an identity or a file system, since no rule of theirs may meet one, so
  `searched_fs_device()`'s own check is a second guard and changes no
  output.

## Fixed by bounding the calls that can block, and taking -b, -S and -O (2026-10-09)

Item 94, and the half of item 110 that is about time. A `stat` of a path on a
file system that does not answer — a FUSE daemon that is stuck, a hard NFS
mount whose server is gone — sleeps in the kernel for as long as that lasts.
lsof-rs `statx()`ed every mount point on every run but `-f`, in-process and
unbounded, so one such mount stopped `lsof -p`, `lsof -i :22` and every other
run for good, and left it in state D after a `SIGTERM`. The C makes those calls
in a child under `alarm(TmLimit)`, and documents `-b` (make none), `-S [t]`
(the limit) and `-O` (no child, no limit, *risky*). lsof-rs refused `-b` and
`-S` and took `-O` as a no-op.

Measured with a FUSE server of the gate's own, `differential/fuse_hang.py`,
which reads every `stat` of its root and answers it never (hold), late
(delay) or at once (serve), always in a private mount namespace:

* **The C's timeout works once per run** (118). Its handler `longjmp`s out with
  `SIGALRM` still blocked, so after the first expiry nothing is bounded: on a
  mount that never answers the C hangs exactly as lsof-rs did, under `-p`,
  `-S 2 -p`, a path argument and `+D`. Where the answer comes late, the first
  slow `stat` gives up when it returns, and every later one is waited out.
* **`-O` crashes** when a call outlives the limit and then returns (119), and
  **a timed-out `readlink` is a one-byte link** to the C (120).
* **A thread cannot bound it.** A thread lsof gives up on, blocked on a request
  the daemon has read, keeps the process from being reaped and its stdout
  from reaching EOF after `main` returns and after `process::exit`, until the
  connection is aborted: `$(lsof …)` would still hang. A child process killed
  and left unwaited does not: lsof exits at once, and the child waits in the
  kernel on its own.
* **`std::fs::metadata` mounts an automount point**: its `statx` has no
  `AT_NO_AUTOMOUNT`, where `stat(2)` implies it. Opening the path `O_PATH` and
  asking the descriptor does not, and describes the same file.

What changed:

* **The bounded layer** (`lsof-core/src/safefs.rs`): every `stat`, `lstat`,
  `readlink` and directory listing lsof-rs makes on a path it was given goes
  through one interface. The default makes it in a helper process
  (`lsof-backend-linux/src/safefs.rs`): this binary, re-executed from
  `/proc/self/exe` (through the loader, when lsof was run by naming it) with
  an argument `main` serves before anything else, with pipes for stdin and
  stdout, `/dev/null` for stderr, no environment and lsof's working
  directory, one per run, started at the first call. Each call gets `-S`
  seconds (15, at least 2); one that runs out has its helper killed and
  dropped unwaited, fails with `ETIMEDOUT` (`Connection timed out`), and the
  next call starts another. The protocol is binary, length-prefixed, checked
  before anything is allocated (a listing frame by frame, so a slow
  directory is not cut short and a stalled one is), and the helper greets
  with a magic and a version. A `stat` is `O_PATH` (`O_NOFOLLOW` for
  `lstat`) and the descriptor's metadata, where the flag values are checked
  for the architecture, and std's elsewhere. A killed helper keeps that
  descriptor while it waits, and lsof-rs never `stat`s it (123).
* **`-b`/`+b`** make no call: `lsof: avoiding stat(P): -b was specified.` (for
  `lstat` too, as the C) and `avoiding readlink(P)`, unless `-w`, and the call
  fails with `Resource temporarily unavailable`; `Readlink()` keeps the path as
  it is. `-b` beats `-O`.
* **`-O`/`+O`** make the calls in lsof with no limit; the last one wins.
* **`-S [t]`/`+S [t]`** read as `-o` reads its digits; below 2 is 2, with the
  C's warning, printed while the options are read and muted by nothing. The
  digits stop at `INT_MAX` where the C's wrap (121).
* **Where it applies**: a path argument (one `stat`, whose own error is the
  status error — lsof-rs had `stat`ed a failed argument a second time to word
  it), the `Readlink()` of a path argument, a `+d`/`+D` directory and a mount
  source (each component's `readlink`, as `doinchild(doreadlink)`), the
  `+d`/`+D` directory's `stat` and its walk's listings and `stat`s, and every
  mount point's and source's `stat` in the mount table. A `+d`/`+D` is examined
  under the `-b`, `-O`, `-S` and `-w` given before it, and the mount table
  under those of the first `+d`/`+D`, as the C reads it there. Per-process
  `stat`s (`/proc/PID/fd/N`, maps, cwd) stay in lsof, as the C makes them
  when no NFS mount is listed (124). One `Readlink()` reads no more after a
  component times out, so it costs at most one limit (120).
* **`/proc/self` is still lsof** (89): the helper names lsof's `/proc/PID`
  for its own, however the path spells its way there.
* **`can't open pipes`, `can't fork`**: a helper that cannot be started ends
  the run as the C's failed `pipe()` or `fork()` does: `lsof: can't open pipes:
  <error>` when the descriptor limit stops its pipes (`EMFILE`, `ENFILE`),
  otherwise `lsof: can't fork: <error>`; exit 1.

Errors per caller are the C's: a path argument, `status error on P:
Connection timed out` (not muted by `-w`); a `+d`/`+D` directory, `WARNING:
can't stat(DIR): …` and the usage; a walk entry, `WARNING: can't lstat(P): …`
and the walk goes on; a mount point is dropped (the C's warning for it is 87,
the next step's). The helper is visible where lsof lists itself, much as the
C's child is (123).

What a hang costs: each call that times out costs `-S`, one after another
(118). A run that reads the mount table pays it once per mount that does not
answer, a path argument on such a mount once more, a `+d`/`+D` once per entry
there; and each leaves a killed helper waiting in D, with a thread of lsof's
reading its pipe, until the file system answers or goes away. lsof exits,
its output ends and it is reaped; the C hangs.

### What the gate gained

* **Unit tests** for every `-S`, `-b` and `-O` spelling measured
  (`args.rs`), the layer's modes and messages (`lsof-core/src/safefs.rs`,
  `readlink.rs`, Readlink's stop at a timeout), the helper's protocol round
  trip with names that are not UTF-8, a helper that never answers or never
  greets (`ETIMEDOUT` within the limit, killed, replaced), replies that are
  not replies (refused, the sender killed, replaced), a listing bounded
  frame by frame and past its caps, the helper's fds, directory and
  environment, the descriptors a scan skips, the loader's command line, and
  `/proc/self` however it is spelt (`lsof-backend-linux/src/safefs.rs`), the
  mount table and its sources through the layer (`mounts.rs`), and a walk's
  every call and its warning (`main.rs`).
* **`crates/lsof-cli/tests/arguments.rs`**: `/proc/self` in eleven spellings,
  lsof run through the loader, the helper's command name and directory, and
  `strace` showing a `stat` is an `O_PATH` open, never a `statx` of the path.
* **Fixture FH** in the differential (`fuse_hang.py`, root or passwordless
  sudo, a mount namespace per run): the cases the C finishes — `-b` beside a
  hung mount, `-i` alone, a late answer under `-S 2` with `-w`, one in time, a
  path argument and a `+D` that time out, a walk that meets the mount, `-O`
  waiting — MATCH; 118, 119 and 120 are ledgered on it. 57 cases in all,
  `opt-S-*`, `opt-b-*`, `opt-O-*` and their `opt-plus-*` spellings, 15
  `fh-*`, three for 89, and `-i` under a descriptor limit (110). A case may
  set `LSOF_DIFF_NOFILE` for that.
* **`crates/lsof-cli/tests/bounded_calls.rs`** (root only): on a mount that
  never answers, `lsof -S 2 -a -d cwd -p P` ends within the limit, is reaped,
  and its stdout reaches EOF while the server still holds the request, its
  killed helper waiting in D until the abort frees it; two whole-host runs in
  a row, a `+D` over the mount's parent and a path argument on it each end
  within their limits, though every killed helper holds a descriptor there;
  a link whose `readlink` never answers costs a path argument and a `+D` one
  limit per call; an answer in time adds nothing; `-O` lists when a late
  answer comes and is still waiting after 4 s on none. The C hangs on all of
  these, so no differential case can hold them.
* **`mutants/safefs.toml`**.

## Fixed by building every mapping's row as the C does (2026-10-04)

Items 95, 48 and 40, measured against the C, and what measuring them found
beside them: the lock letter on rows other than an fd's and on device nodes
(96), the letter when one file holds several kinds of lock (97), `-e`'s prefix
and its trailing slash (98), what counts as a maps line's path (99), and the
device number of a `DEL` row (100). A review of the change found three more,
older, next to it: which of two `-e` paths names a row (104), an `-e` that is
no path (105), and an unidentified socket's device (106). Two things the C
does there lsof-rs does not reproduce (102, 103, and a minor 107), and one
more stayed open (101, since resolved).

**A mapping is a row, whatever a `stat` of it says** (item 95). The C's
`process_proc_map()` makes a row of every distinct mapping that has a path and
a device or inode other than 0, and `stat`s it to describe it. When the `stat`
fails, or names another file than the maps line's device and inode, the row
keeps that device and inode, is typed `REG`, has no size or link count, and
says why in NAME: `(stat: No such file or directory)`, `(path dev=0,42,
inode=2)` (the file the path leads to now), `(path inode=N)`. `-w`, and so
`-t`, mutes the reason; a deleted mapping, whose path is expected to fail,
never has one. lsof-rs dropped every such row.

Most of them belong to a process in **another mount namespace**: a container,
a Flatpak or snap application. Its maps paths are its own, and here they name
another file or none. The C notices (`compare_mntns()`: the inode of
`/proc/self/ns/mnt` against the process's) and `stat`s each mapping through
`/proc/<pid>/map_files/<start>-<end>` instead, which reaches the file the
process mapped. Following those links takes `CAP_SYS_ADMIN`, so as root every
mapping is described, and as anyone else every one, the libraries included, is
a row saying `(stat: Operation not permitted)`. Through `map_files` a deleted
file is described too: as root, the C prints a container's unlinked library
`mem`, with its size and a link count of 0, not `DEL`. lsof-rs matches all of
it; see "Decided: `mem`, as the C prints it" below about the last.

**A file the path names again is `mem`.** The C `stat`s a deleted mapping's
path as well. If it names the same inode again (the file was relinked), the
row is `mem`, with its size and link count; only a `stat` that fails or names
another file leaves it `DEL`. lsof-rs never looked.

**A mapped device is typed from its `stat`** (item 48). `/dev/zero`, a GPU's
`/dev/dri/renderD128` or a block device is `CHR` or `BLK`: DEVICE the device it
names, `-F r` its raw number, `-F D` the devtmpfs it lives on, and SIZE/OFF
blank, since `process_proc_node()` keeps a size for neither a device nor a
FIFO and a mapping has no offset to show instead. lsof-rs printed `REG`, the
devtmpfs's number and a size of 0, and a path argument naming the device did
not find the row. What only a `map_files` link reaches is typed the same way:
an anonymous inode (an io_uring ring) by its raw format, `0000`, and a socket
(a packet ring) as the socket's own row, with SIZE/OFF blank.

**`-e` exempts mappings** (item 40). The C does not `stat` a mapping on an
exempted file system: TYPE `UNKNmem` (`UNKNdel` for a deleted one), DEVICE and
NODE from the maps line, `(-e FS)` in NAME, no lock. It never takes the row to
`process_proc_node()`, so no path argument, file-system argument or `-N`
selects it or is located by it: `lsof -e MNT MNT/f`, where `f` is mapped and
held nowhere else, prints nothing and exits 1. lsof-rs printed the row `REG`
and found it.

**A lock on every row the C describes** (item 96). The C's `check_lock()`
runs for every row `process_proc_node()` makes, the cwd, the executable, a
mapping and a `DEL` row as much as an fd, and looks the lock up by the file's
own device (`st_dev`) and inode: `cwd-R`, `txt-R`, `mem-W`, `DEL-W`, measured.
lsof-rs attached locks to numbered fds only, on the stated ground that the
others are not open file descriptions. It also looked them up by the DEVICE
cell, which for a device node is the device it names, so a flock on
`/dev/null`, held on a devtmpfs inode, showed nowhere; the C shows `W` on every
`/dev/null` fd of the process, its stdio included.

**The letter when one file holds several locks** (item 97). A process can
hold several byte-range locks on one file, as SQLite does, and one letter is
shown. The C chains each lock onto the head of its hash bucket unless the file
already has one of that kind (`get_locks()`), and `check_lock()` takes the
first it meets: the latest kind new to the file. The kernel lists each CPU's
locks newest first, so `w` at 0, `r` at 10 and `w` at 20, taken on one CPU,
read back `w r w`, and the C shows `r`. lsof-rs kept the last line's, `w`.

**`-e` matches a plain prefix, without a trailing slash** (item 98).
`isefsys()` compares the `-e` path with the start of a file's path, byte for
byte, so `-e /dev/shm` exempts `/dev/shmx/f`. lsof-rs had required a
path-component boundary, which nothing had measured. `enter_efsys()` drops the
trailing slashes, so `-e /dev/shm/` prints `(-e /dev/shm)`, and an `-e` that
names no mount is reported without them; lsof-rs kept the slash in both.

**What a maps line's path is** (item 99). The C's `get_fields()` takes the
path as the rest of the line after its padding, trims nothing, and keeps a
path that does not start with `/`. So an io_uring ring
(`anon_inode:[io_uring]`) and a packet socket's ring (`socket:[N]`) are rows,
with `(stat: No such file or directory)`, and a file whose name ends in a
space or a CR keeps it. lsof-rs required a leading `/` and trimmed blanks and
a CR from the end, which `stat`ed another name.

**A `DEL` row's device number** (item 100). The C builds the device of a row
only the maps line describes with `makedev()`, and `-F D` prints that: device
`0,301` is `0x10002d`. lsof-rs printed `0x12d`, 256 times the major plus the
minor, which agrees for every minor under 256; a host with more anonymous
devices than that, as a container host has, showed the difference.

**Not reproduced** (items 102 and 103). The C `stat`s a mapping's name that
is no path, `anon_inode:[io_uring]`, relative to its own working directory.
So a file planted under that name in the directory lsof runs in, often
everyone's (`/tmp`), is described in the mapping's place, `(path dev=254,0,
inode=…)` (measured), and a link planted there into a hung file system stops
the run. lsof-rs never `stat`s such a name, and says what the C says when
nothing is planted. And `get_fields()` ends a maps path at a TAB, as it ends a
socket's path (item 66): `libssl.so<TAB>x` reads as `libssl.so`, the name of
another file, which a name its owner chose then passes for. lsof-rs keeps the
whole name. Each is ledgered, unpinned, since its diff holds the run's paths
and inodes.

**Found by the review** (items 104 to 106, and a bug of this change's own).
The C puts each `-e` path at the head of its list, skipping a repeat, so when
two cover a file NAME gives the one named last: `lsof -e / -e /dev` says
`(-e /dev)` of `/dev/zero`, where lsof-rs gave the first. An `-e` value that
does not start with `/` is the missing value's error, `-e not followed by a
file system path: "dev/"`; lsof-rs took `-e ""` as a prefix of every path and
exempted them all. A socket no table names has its file system's device in
`Lf->dev`, so `-F` prints it as `D0x9`, as for a file; lsof-rs gave the `d`
string, `d0,9`. And this change's own mapped socket, a packet ring in another
network namespace that no table here knows, was named from its namespace,
`protocol: PACKET`, as its fd is; the C names a mapping from `getxattr()` of
`socket:[N]`, which is no path, so it prints `can't identify protocol`.

On Windows nothing changes: it has no maps file, no `/proc/locks` and no `-e`.

### What stays open

Item 101, resolved since (2026-10-09; see "Fixed by finding a file by its
`st_dev` and inode"). lsof-rs identified a file by its DEVICE cell and inode,
where the C uses `st_dev` and the inode for every file, device nodes
included. This said the two agreed but for a row whose device lsof-rs could
not `stat`: as non-root, a process in another mount namespace that maps
`/dev/zero` has a `REG 0,6` row from the maps line, which the C's `lsof
/dev/zero` finds by the devtmpfs's device and the inode, and lsof-rs, looking
for the device `/dev/zero` names (`1,5`), did not. That understated it:
measuring the fix found rows lsof-rs listed and the C does not, wherever a
node's `st_rdev` and inode equal another file's `st_dev` and inode. The
identity is carried by every path argument, `+d`/`+D` entry and bound socket,
in the core and both backends, so it was recorded here rather than changed
with the rows.

### Decided: `mem`, as the C prints it (2026-10-09)

A deleted mapping in another mount namespace is `mem`, not `DEL`, when the C
runs as root, because `map_files` describes it, and `DEL` when it does not.
`lsof | grep DEL`, the usual way to find what still runs a library an upgrade
replaced, then misses a container's when root runs it, though `+L1` finds it
(NLINK 0). lsof-rs matches the C, and on 2026-10-09 the maintainer decided it
keeps doing so; keeping `DEL` instead would have been a C-DEFECT row. Measured
that day, both binaries byte-identical: as root a container's unlinked mapping
is `mem` with NLINK 0 and `-d DEL` selects nothing; as `nobody` it is `DEL`; in
lsof's own namespace it is `DEL` either way.

### What the gate gained

**31 cases, 425 in all, 0 unexplained.** Fixture E maps `/dev/zero`, a
relinked file, names with a trailing space and a CR, two locked files (one
then unlinked) and an io_uring ring where the kernel allows one. F flocks
`/dev/null`, its cwd and its executable, and holds `w r w` on one file,
pinned to one CPU so the order is fixed. M, in its own mount namespace, maps
its tmpfs file, a file it unlinks, `/dev/zero` and an io_uring ring. MS holds
`/dev/shmx/f` and maps `/dev/shmx/m`. L maps a packet ring, in a mount
namespace of its own. Four fixtures are new: EM maps and
holds files on `/dev/shm`, for `-e`; P maps three files whose paths the
harness then mounts over, as root (P needs root or passwordless sudo, which CI
has); RN maps an io_uring ring, run beside a planted file of its name (RN
needs a kernel that allows io_uring); and T maps a name with a TAB, on its own
and with no path argument, whose name the C would print in the row's (item
17). M's cases give one answer as root and another as anyone else, both the
C's: this host runs as root, CI does not. Against master's binary every new
case diverges but the one control, and so do the three existing cases whose
fixtures grew.

**30 mutants, one per rule, all killed.** Eighteen fall to the differential
alone, among them every lock rule, the `stat` through `map_files`, the reason
and its muting, a device's type and size, and the mapped socket's name, which
only a run as root reaches. Eleven fall to both it and a unit test: the
parser's three rules (a leading `/`, trimming, the TAB), `stat`ing a name
that is no path, the `(path …)` wording, the lock chain, the raw type, which
the differential sees only as root, and four of `-e`'s rules. The two
C-DEFECTs fall to their ledgered cases going stale. One, `makedev()`'s old
encoding, falls to unit tests alone: no fixture reaches a minor past 255.

The harness undoes what it does to the host however a run ends: P's mounts
are recorded as each is made, a run killed by SIGTERM unmounts them and
removes EM's directory in `/dev/shm` before it exits 2 (tested), a mount a
stopped fixture still pins is detached lazily, and F's flocks on files every
process shares are shared and never wait (LESSONS #081).

Unit tests pin what the differential cannot reach: `makedev()` against the
measured `0x10002d`, the parser's TAB, blank, CR and relative-path rules, the
`(path …)` wording, the lock chain, `-e`'s prefix, the raw type, and that a
name that is no path is never `stat`ed. A Miri
test of a live process's mappings, ignored since the shim's `st_dev` of 0
made lsof-rs drop every mapping, runs again.

Measured here and gated nowhere: the packet ring's socket row in another mount
namespace, which takes root and `CAP_NET_RAW`, and the `0000` type of an
io_uring ring, which only root sees (M's ring shows it on this host, not on
CI).

## Fixed by reporting what was not located as the C reports it (2026-10-04)

Items 52, 53 and 54, measured against the C, and the half of item 82 the same
change reaches.

**The order** (item 52). The C reports a path search item from a list
`ck_file_arg()` builds by prepending each one (`sfp->next = Sfile`), so `-V`
names them last given first. It expands `+d`/`+D` as it parses its options
(`enter_dir()`), before it looks at any bare path: the directory goes in
first, then each entry as the walk meets it, in `readdir` order, a `+D`
walking its subdirectories as a stack (`stkdir()`). The report is all of that
backwards: the bare paths last given first, then each expansion's entries in
reverse with the directory after them, the latest option first. lsof-rs had
reported them as given. It now enters `+d`/`+D` before the bare paths, as the
C does, and reports the list backwards; its walk was already the C's. The
other kinds of item were already in the C's order: `-c` and `-i` last given
first, the rest as given.

**`-Q` does not mute `-V`** (item 53). `-Q` changes only what a search failure
does to the exit status (`LSOF_SEARCH_FAILURE` is `FsearchErr ? 1 : 0`), and
every `not located` line still prints. lsof-rs had printed none under `-Q`.
The run still exits 0.

**No report under `-r`** (item 54). The C reports once, after its repeat
loop. A plain `-r` loop ends only on a signal, and the C handles none but
`SIGALRM`, so it dies first: under `-r` there is no report at all. lsof-rs
printed one before every cycle's marker. The C's loop can also end by itself,
under `+r` at the first cycle that lists nothing, or after a repeat count
(`-r 1c3`); lsof-rs ~~refuses both, so its loop too ends only on a
signal~~ has both since 2026-11-14 (row 152), and reports once after them,
of the items no cycle located.

**The walk's warnings come first** (item 82, in part). Expanding `+d`/`+D`
before the bare paths also puts the walk's warnings ahead of a bare path's
status error, and they now come when the status errors drop every bare path
and end the run, where lsof-rs had printed none. A run that ends during
parsing (an option error, `-h`, `-v`, `-F ?`) ~~still prints none, so row 82
stays open for that~~ prints them too since 2026-11-01, the walk made where
its option stands (row 82, resolved).

On Windows, where the C has no say, the same three rules apply.

### What the gate gained

**Seven cases, 394 in all, 0 unexplained.** Fixture R gained `vord/`, three
files nothing holds open. The cases cover bare paths, `+d`, `+D`, `+d` given
before bare paths (a file named twice is reported twice), two `+d`s, and `-V
-Q` for files and for a pid. No case can send a signal, so an integration
test pins `-r`, and `-Q` with it (`minus_v_reports_under_minus_q_and_never_under_minus_r`);
another pins the stderr order (`the_walk_warns_before_a_bare_paths_status_error`).
Both were measured against the C byte for byte, with the signal sent from a
process that does not ignore `SIGINT`: a job started with `&` in a
non-interactive shell inherits it ignored, and neither binary then stops.

**Four mutants, one per rule, all killed.** Reporting in the given order: six
cases and a unit test. Expanding after the bare paths: one case and the
stderr test. `-Q` muting the report: two cases and the integration test.
Reporting every cycle: the integration test alone.

## Fixed by spelling paths as the C's `Readlink()` does (2026-10-04)

Items 62, 63 and 65, and five more found while measuring them (74 to 78),
all measured against the C. Two slips of the C's are recorded and not
reproduced (79, 80), and item 20 turned out to be item 12.

**A path is spelt, not resolved** (items 65, 63). The C reads a path
argument, a `+d`/`+D` directory and a mount's absolute source through its own
`Readlink()` (`lib/misc.c`). It reads each prefix of the path as a symbolic
link and replaces a link by its target, an absolute target replacing what
came before. Nothing else changes, and the path is read again until it stops
changing, 20 times at most (glibc's `MAXSYMLINKS`). lsof-rs had used
`canonicalize()`, and the two differ wherever a path is not already in
canonical form:
- A mount point names its file system only spelt as the mount table spells
  it. `lsof shm` from `/dev`, `./shm`, `shm/.`, `lsof .` from inside,
  `/dev/shm/.`, `//dev/shm`, `/dev//shm`, and a link whose relative target
  climbs out through `..`: the C searches for the directory alone, and under
  `+f` says `not a file system`. lsof-rs had listed every open file on the
  file system. A block device named relatively (`lsof vda` from `/dev`) is
  the device node, not the root file system.
- A `/proc/PID/fd/N` link is the text it holds. `pipe:[N]` is appended to
  `/proc/PID/fd`, so the C reports `status error on
  /proc/PID/fd/pipe:[N]`, and the same for an eventfd's `anon_inode:[…]`, a
  socket's `socket:[N]` and a deleted file's `… (deleted)`. lsof-rs had
  followed the link: both ends of the pipe, the deleted file, and for an
  eventfd every `anon_inode` on the host. A link whose text is a path (a
  file, `/proc/PID/cwd`) finds the same file in both.
- A `+d`/`+D` entry is named from its directory's `Readlink()`: `+D rel`
  reports `rel/y` where lsof-rs reported `$PWD/rel/y`, `+d rel-link`
  reports `rel/y` where lsof-rs reported `rel-link/y`, and `+d deep/a/b/up`
  reports `deep/a/b/../../../rel/y`. Only `-V`'s lines show it.
- A name is bytes. A `+d` entry named 0xff is found by its name, and `-V`
  names its unopened neighbour `nu/\xfe`; lsof-rs had made both names
  U+FFFD, found neither, and reported two identical lines. The mount table is
  read as bytes, and a mount's absolute source is spelt by `Readlink()`
  (`/dev/mapper/../dm-0` for a relative link), as is the argument that names
  it.

The port is compared with the C's own `Readlink()`, compiled from
`lib/misc.c` into a harness: 543,840 random spellings in 1,320 random trees
of links, no difference. 395,520 of them compared the kind of each refusal
too, and 148,320 ran after the review's change to the port.

**A dropped argument is no search item** (item 62). The C reports an
argument it cannot use once, on stderr, and drops it: `Readlink()` gave up on
it, `stat()` failed, or `+f` found no file system in it. The run then exits 1
(`ErrStat`) unless `-Q` is given. lsof-rs had made a search item of it as
well, so `-V` reported it a second time, as not located. The same function
holds three more rules:
- The status error names the path the C `stat`ed, the `Readlink()` result:
  for a link to `/nonexistent/f` it is `status error on /nonexistent/f`,
  where lsof-rs named the link. `Readlink()` has messages of its own (`too
  many (> 20) symbolic links in readlink() path: loop1`, `readlink() path
  too long: …`), which `-w` mutes and `-Q` does not.
- Under `+f`, an argument that names no file system is dropped like a status
  error, with `not a file system: x` unless `-Q`, and the rest is listed
  (item 76). lsof-rs had ended the run at the first one, `-Q` or not.
  `Readlink()` drops an argument before `+f` asks about it.
- When every bare path is dropped, the run ends before anything is listed,
  whatever `+d`/`+D` supplied (item 77). lsof-rs had listed the `+d` files.

**`+d` and `+D` are what the C made of them while it parsed** (items 74, 75,
78). The C's `enter_dir()` runs at the option:
- A directory it cannot use ends the run: one that is empty or starts with
  `+` or `-`, that `Readlink()` refuses, that cannot be `stat`ed, or that is
  not a directory. It prints its message, then the usage, and exits 1 with
  nothing listed, under `-Q` too and before `-h` is acted on. A `-w` or `-t`
  given before the option mutes the message; one given after it does not.
  lsof-rs had warned and listed the rest.
- The walk obeys the `-x` given so far: `+d DIR -x` follows no link in DIR,
  and `+d /dev -x f` does not reach `/dev/shm`.
- Under `-x l` a link to a directory is followed, and `+D` descends into it,
  since the C stacks the directory by the `stat` that followed the link:
  `xl/lnk/x` is found. lsof-rs never descended through a link. A loop ends
  at the kernel's `ELOOP`. lsof-rs keeps a walk budget, which the C lacks,
  of 200,000 entries or 16 MiB of their names, and now says when it stops a
  walk (row 81): two links to `.` make 2^40 paths.

The walk's warnings are the C's: `can't opendir`, `can't lstat`, and `can't
stat(…) symbolc link`, misspelling kept.

**Two of `Readlink()`'s slips are not reproduced** (79, 80). For an empty
argument the C reads a buffer it never wrote, so `lsof rel/x ''` searches for
`rel/x` twice. After a re-reading gives up as too long it does not reset its
link count, so the next argument's chain of 20 links is refused.

**Item 20 was item 12.** "`lsof ANY_PATH +d DIR` prints DIR alone" is the C
ending its options at the first name. `+d` and `DIR` are two more path
arguments to it: `+d` a status error, `DIR` a plain directory. With `+d`
first, the C expands DIR. Two cases had been built on the old reading. One
said an unusable `+d` lets the run continue, the other that a `+d` keeps
alive a run whose bare paths all fail. Their outcomes matched the C's
because a run that lists nothing cannot tell the two readings apart. Both
now say what the C does.

On Windows, where the C has no say, three of these rules apply too: a `+d`
or `+D` directory that cannot be `stat`ed or is not a directory ends the
run; a `-x` given after it does not reach it; and `-Q +f -- x` exits 0. The
spelling does not change there: paths are still canonicalised, to match the
long names the backend reports.

### What the gate gained

**A case can start in a directory.** The kit's `diff_run.py` takes a per-case
`cwd`, with a self-test that a case starts there and that a missing one is an
infra error, not a verdict. `linux_diff.py` substitutes into it, and drops by
name a case whose `cwd` names a fixture or a mount that did not come up. Until
now no case could name a relative path, which is where most of these lived.
The first CI run failed on the runner itself. CI passes `--oracle ../lsof`, a
relative path, and `subprocess` resolved it from the case's `cwd`, so the
first case with one found no binary. Every local run had hidden it: as root
the harness wraps both binaries in scripts named by absolute paths, and the
non-root run had been given absolute ones. The runner now resolves a relative
binary path from where it runs, and a self-test fails without that. The same
run's Windows smoke suite failed two cases, rightly: `+D %TEMP%` selected
nothing, and a held file named by its 8.3 path was not located. Windows
matches names, so its path arguments and `+D` trees must be in the long form
its backend reports, and the first version had kept that form for `-V`'s
names only. They are canonicalised again before selection, on a backend that
matches names alone, and a unit test pins which lists are.

**Fifty-four cases, 387 in all, 0 unexplained.** Fixture R holds the
spellings and the files they name. The cases cover:
- the mount point spelt seven ways;
- `/proc/R/fd/N` for a file, a pipe, an eventfd, a deleted file and a socket;
- `+d`/`+D` through each kind of link, and with non-UTF-8 entries;
- the dropped arguments, and each refused `+d`;
- `-x` before and after the option;
- `+f`'s drops, and a source that is a name;
- the descent through a link.

Six of them compare stderr as well (see the review below). Each `+d`/`+D`
case leaves one entry unlocated, so the order of `-V`'s lines is not in
question. Two older cases are rewritten (see item 20 above). The suite passes
as root, and as a user who is not root but has passwordless sudo, with CI's
relative binary paths. Against master's binary, 46 of the 54 diverge. The
other eight are seven controls (a file, the mount table's spelling, a cwd
link, `-Q`, a `-x` before the option twice, a path with no link in it) and
the rewritten case whose outcome never changed. Cases that need `/dev/shm`
to be a mount point are skipped, by name, where it is not.

**Unit and integration tests.** The `Readlink()` port has 15 unit tests.
They drive the algorithm through a table of links, so Miri runs them too.
The escaper's byte form, the mount table's bytes and sources, `+d`'s
snapshot of the switches before it, the walk's budget, and where names are
spelt as the backend reports them have tests of their own. Seven
integration tests run the binary for what only stderr shows:
- the status error naming the `Readlink()` result;
- `Readlink()`'s messages, and what mutes them;
- each refused `+d`, with the usage;
- `+f`'s message;
- the walk's warning;
- `lsof ''`;
- a walk stopping at its budget.

**Mutants: 34, all killed but one, whose code is gone.** One was aimed at
each rule:
- the port: an absolute target appended, one reading, 21 links allowed,
  either slash rule of the first component, a doubled slash, both length
  limits off by one, the prefix read as the component;
- the CLI: `canonicalize()` back, trailing slashes kept, a dropped argument
  made a search item or exiting 0, `+f` ending the run, a `+d` keeping a run
  alive, `-Q` muting `Readlink()`, the typed path named, `-V` lossy;
- the walk: lossy names, no descent through a link, the final `-x` or `-w`
  used for either;
- `+d` at parse time: failures ignored, `-w` ignored, a file accepted, an
  option-like value accepted, the typed spelling kept;
- the mount table: sources canonicalised, a name read as a path, directories
  lossy;
- the escaper: bytes made U+FFFD.

Two survived the first run: a doubled slash after an assembly ending in one,
now killed by a unit test, and a mount source read as a path, killed by the
`tmpfs` case added for it. The one left cut a link's target at 4096 bytes,
as the C reads it; Linux never returns one that long, so the cut was dead,
and it is gone.

**One-off measurements, not gates.** The port was compared with the C's own
`Readlink()`, as above. The fuzz targets for the mount parser, which now
takes bytes, and for the argument parser, which now checks a `+d` as it
parses, each ran two minutes without a finding. And `+D /usr` (84,554
entries) takes 0.49 s and 63 MB, where master took 0.45 s and 63 MB and the
C 0.94 s and 25 MB.

**The review.** An independent sweep ran about 3,700 spellings against the C
and master, and read the change. It used a private mount namespace with
mounts of its own, ran as root and as `nobody`, and added 2,400 random
spellings. Everything matched except the differences recorded above and
these:
- **Windows selected by the short name (F1).** The step that turned path
  arguments into the long names the Windows backend reports had moved into
  `-V`'s names only, so `+D %TEMP%` selected nothing. The smoke suite failed
  on it in the same CI run, and it is fixed (above).
- **A mount source could slow every run (F2).** `Readlink()` on a source a
  user chose (a FUSE name of 3,894 bytes ending in 20 links) cost 2 s per
  mount on every run; master's `canonicalize()` cost 0.1 s. Now only a run
  that names a path spells the sources, and a reading skips the part of a path
  the last reading found to hold no link. With three such mounts, a run with a
  path takes 0.34 s (master 0.33 s, the C 11.8 s), and any other run 0.01 s
  (master 0.39 s). The skip changes no answer: 148,320 more random spellings
  matched the C's `Readlink()`.
- **A tree of links to itself took a gigabyte (F5).** Under `-x l`, `+D` now
  follows links, so names grow, and 200,000 entries reached 1.1 GB in 5 s. The
  walk also stops at 16 MiB of names now, and says when it stops (row 81): the
  same tree takes 0.13 s and 26 MB.
- **Tests assumed the temporary directory's path had no link in it (F6),**
  which on macOS it has. Four new tests and two older ones now use the
  canonical directory.
- **`+d` with no value (P8)** printed lsof-rs's own words. It prints the C's
  now, muted by an earlier `-w`.
- **Only tests of lsof-rs's own strings checked stderr (F7).** The kit's
  runner now takes `with_stderr` per case. Six cases compare the status error
  and `not a file system` with the C's, under `-w`, which keeps the C's
  warnings about the host out of them (row 87).
- Recorded and not fixed: the walk's warnings are printed after parsing, so
  a run that ends during parsing loses them (row 82), and the parser reports
  only its first error (83). Seven differences were on master too: the mount
  table (84 to 87), `-e` (88), `/proc/self` (89, a C-DEFECT) and `-F` with
  `-t` (90).

Twelve more mutants were aimed at the review's fixes:
- the skip over plain prefixes, kept after an absolute or a relative link,
  or switched off;
- sources never spelt;
- the walk's byte limit ignored, its warning dropped or printed under `-w`;
- `+d`'s old message;
- names never, or always, spelt as the backend reports them;
- the typed path named in a status error.

Eleven are killed, the last one by three of the new stderr cases as well as
its integration test. One survives by design: spelling the sources on every
run changes no answer, only the time, which the measurement above covers.

## Fixed by reading list options as the C reads them, and refusing `-a` with nothing to AND (2026-10-03)

Items 49, 50, 51 and 69, all measured against the C.

**An empty item is ID 0** (items 49 and 69). The C's `enter_id()` (`-p`,
`-g`) and `enter_uid()` (`-u`) read a list item by item, split at commas
alone, and an item's number is the sum of its digits, so an empty item is 0:
`-p ,` asks for PID 0, `-p ,1` for 0 and 1, and `-u ,` for UID 0, root. A `^`
alone excludes ID 0, and a trailing comma ends the list without an empty
item. lsof-rs dropped every empty item, so `lsof -p ,` listed the whole host
and exited 0, where the C finds no PID 0 and exits 1; and it refused `-p ^`
and `-u ^`. Two more of the readers' rules came with them:
- Only a comma separates. A space makes the whole argument illegal
  (`illegal process ID: 1 2`); lsof-rs had split `-p` and `-g` at spaces too.
- A `-u` item may be 32 bytes at most after its `^` (`LOGINML`), whatever
  it holds: 33 digits are refused, where lsof-rs read them as a UID.
- A UID both selected and excluded, `-u ,^` among them, ends the run while
  the C parses `-u`, so before it acts on `-h` or `-v`. lsof-rs found the
  conflict only when it resolved users, after printing the help; it now
  finds a numeric one while it parses. A login name waited for the
  backend until 2026-10-30 (row 73, resolved: the parse now asks it).

One difference stays: the C sums the digits of `-p` and `-g` in an `int`
with no overflow check, so `-p 4294967296` is PID 0 and `-p 4294967297` PID
1. lsof-rs refuses an ID that does not fit in 32 bits, as illegal: a
C-DEFECT, not reproduced, ledgered as `search-p-overflow-wraps-in-the-c`.
Between 2^31 and 2^32 the C's `-V` reports the ID negative
(`-1294967296`), and lsof-rs as it was given.

**`-d` is one list, of one kind** (item 51). Each `-d` adds to the C's one
list (`enter_fd()` extends `Fdl`), so `-d 3 -d 4` selects both and
`-d ^cwd -d ^rtd` excludes both; lsof-rs kept only the last `-d`. The list
holds inclusions or exclusions, never both: an item of the other kind, in
the same `-d` or a later one, ends the run (`exclude in an include -d list:
^4`, exit 1), in silence under `-w` or `-t`. lsof-rs took a list of both
kinds. The rest of `enter_fd_lst()`'s grammar came with it:
- an empty item, `,` or a `^` alone, enters nothing, so `-a -d ,` has
  nothing to AND, and `-d ""` is an error;
- a range needs digits on both sides of its last `-`, and a low end below
  its high one: `3-3` is refused, where lsof-rs took it as fd 3;
- a number is at most `INT_MAX`. The C's `int` wraps a larger one, so
  `-d 4294967299` is fd 3 to it: a C-DEFECT, not reproduced, ledgered as
  `fd-number-over-int-max-wraps-in-the-c`. lsof-rs refuses it;
- the names are the C's table. `fd` is every numbered descriptor, `unk` one
  of unknown kind, and the names of other dialects' kinds (`ltx`, `ctty`,
  `jd.`, …) are accepted and select nothing here. lsof-rs refused all but
  six, `fd`, the most useful, among them.

**`-a` needs something to AND** (item 50). `main.c` computes its selection
flags and refuses `-a` when none is set: `no select options to AND via -a`,
the usage, exit 1, nothing listed. Exclusions set none, nor do `-s`, `-E` or
a bare `-g`, so `-a -p ^N`, `-a -K i` and `-a -s TCP:LISTEN` are refused;
an exclusion-only `-d`, `-K`, and `+L` with any count, `+L0` too, set one.
lsof-rs listed the whole host. It now asks `Selection::specified()`, which
already mirrored the C's flags. `-h` and `-v` still come first.

**An argument a message quotes is escaped where the C escapes it**, with
`safestrprt()`: `-p $'1\e[2J'` reports `illegal process ID: 1^[[2J`, and so
do a `-d` range and a long `-u` name. The `-d` mixture message quotes the
item raw, as the C's `fprintf()` does. [2026-10-17, item 112: reversed. The
item is escaped too, where the C prints it raw, a C-DEFECT not reproduced
(122): no argument a message quotes reaches the terminal raw.]

These rules hold on Windows too, where the C has no say. A space in a `-p`
or `-g` list is refused there now, and a script that relied on it must use
commas; a mixed `-d` list and a bare `-a` are refused as well. An empty item
is ID 0 there too: `-p ,` is the System Idle Process, `-g ,` its children,
and `-u ,` a user named `0`, as Windows reads every `-u` value by name.

### What the gate gained

Forty differential cases, 335 in all, 0 unexplained; two are the ledgered
overflows. Fixture A carries the `-p`, `-g` and `-d` cases, and fixture W,
whose two processes' owners are known, the `-u` ones. The suite passes run
as root and as a user who is not root but has passwordless sudo. Against
master's binary, 29 of the 40 diverge, and the two overflows diverge there
too. Of the other nine, six are controls, and three end in a refusal on
master for another reason: the same empty stdout and exit 1.

Unit tests pin every rule above, spelling by spelling, and two integration
tests run the binary for what only stderr shows: the argument escaped, and
the refusal `-t` mutes ending the run all the same.

Mutants: 26, all killed. The first run had 21; after the review's fixes,
24 ran against the final code, 19 of the first and 5 new (the other two
targeted code the fixes removed). Each item's rules have their own: the
`-d` list kept to its last option, a mixture allowed or made loud under
`-t`, an empty item entered, `-d ""` allowed, `3-3` allowed, a number past
`INT_MAX` taken, `fd` or another dialect's name refused, a leading `-`
taken; an empty `-p` item skipped or made illegal, a space splitting, a
lone `^` refused; an empty `-u` item dropped, the length unchecked, counted
with its `^`, or off by one; a UID conflict found only after `-h`; the `-a`
check gone; and each quoted argument left raw, or a muted message printed.
The two `,^` cases that master matches by accident are not hollow: they
kill the mutants that skip an empty item.

**The review.** An independent sweep ran 648 spellings against the C and
master, and 2,900 more drawn at random over the four lists, and read the
change. Everything matched but these, each now fixed or recorded:
- `-u ,^ -h` printed the help and exited 0, where the C refuses the
  conflict first. Fixed for numeric UIDs; a login name is row 73.
- A `-d` number past `INT_MAX`: the first version saturated it, so
  `-d 0-18446744073709551616` was every fd where the C refuses the range.
  Now refused, and the C's wrap ledgered.
- The overflow entry's text claimed only the `-V` line differs; a wrap that
  lands on a live PID lists it in the C. Corrected.
- The first version looked each `-d` item up in the list before adding it:
  102,852 items took 6.6 s, master 0.04 s, the C 10.2 s. Repeats are kept
  now, which no output can show, and the same list takes 0.05 s.
- It escaped every error message whole, so a message built with `{:?}`
  (`-e`) was escaped twice. Arguments are escaped where they are quoted.

Not gated by the differential: the stderr messages, which unit and
integration tests pin, and Windows, where no oracle runs. The same parser
serves both platforms, and its unit tests run on each.

## Fixed by taking the owner from the effective uid, and finding a file by what it is (2026-10-03)

Items 55 and 60, both measured against the C.

**A process's owner is its effective uid** (item 55). The C takes it from
`stat("/proc/<pid>/").st_uid` (`dproc.c`), and the kernel owns that directory
by the task's effective uid, whatever its dumpable state: `task_dump_owner()`
exempts a world-readable directory from the rule that hands a non-dumpable
task's files to root. Measured on three processes:
- real uid 0, effective 65534: the C shows `nobody`;
- real 65534, effective 0: `root`;
- a root process with one thread switched to 65534 alone: `root`, and its
  task too, since the C passes the process's owner to every task.

Each view agrees: the USER column, `-l`, `-F u`, `-F L`, and `-u` by name, by
number and negated. lsof-rs had read the real uid, the first field of `Uid:`,
so the first two read the other way round, and `-u nobody` selected the wrong
one. It now reads the second field: the same number as the C's `stat`, without
the extra call.

**A path argument finds a file by what it is** (item 60). With identities, the
C matches a path argument by device and inode, or, for a mount point, by file
system (`dfile.c`, `is_file_named()`), and never by name. lsof-rs compared
every row's NAME with the arguments too. So a file with the same path in
another mount namespace, such as a tmpfs mounted over a directory in a
process's own namespace, was printed, and then the argument was reported not
located, since that bookkeeping was by identity. lsof-rs said both things at
once.

That name comparison had been meant for AF_UNIX sockets, and it never worked
for them: a socket's NAME ends in its `type=STREAM` tail. The C's rule for a
socket (`dsock.c`): it `stat`s each absolute bound path in `/proc/net/unix`
in its own mount namespace. When that is a socket file, a path argument finds
the socket by that file's device and inode, so a symlink, a hard link or a
relative spelling finds it. Otherwise it compares the bound path with the
argument exactly as typed, a `+d`/`+D` entry included. Measured: a listener
and its accepted connection (the client end has no path), through a symlink,
by a relative path, and with the socket file replaced by a regular file,
found by the path alone. A symlink to that replacement finds nothing. lsof-rs
found the socket in none of these.

A unix socket row now carries its bound path, and that socket file's identity,
in `SocketInfo::bound`. It is filled only when the run names a path, since
nothing else reads it, and boxed, so other runs pay one pointer per socket
row. The review below changed five details of the first version:
- **A bound path that is not UTF-8 is `stat`ed by its own bytes, and never
  compared by name.** lsof-rs shows such a path with U+FFFD, which names no
  file, so the lines of `/proc/net/unix` that hold one keep their path's bytes
  as well (`SocketTable::raw_path`). An argument is always UTF-8, so the shown
  form could only ever equal another file's name. The first version `stat`ed
  and compared the shown form: it lost the socket, the pitfall `maps` had for
  mapped files, and listed an impostor bound at the U+FFFD spelling.
- **A file-system argument finds a socket bound at exactly the path typed.**
  The C puts every argument's typed name in the table it compares bound paths
  with, a mount point's included. The first version printed that socket and
  then reported the argument not located.
- **Each socket's path is `stat`ed once a run**, however many rows hold it
  (`SocketTable::bound_id`), as the C `stat`s each line of `/proc/net/unix`
  once. The first version `stat`ed it per row: 150 times for a socket held
  through 150 fds, where both now make one call. The answers, and the bytes
  of paths that are not UTF-8, are kept in maps beside the socket table, not
  in each entry, so a run that names no path pays nothing for them: a socket
  entry is 280 bytes, 8 more than master's, where keeping them in each would
  have made it 344.
- **Under `-e`, a bound path is walked, never looked up inside an exempt
  file system.** A bound path is text the binding process chose, and `//`,
  `/./` or a symlink got past the first version's prefix test. On a FUSE
  mount that answered each lookup after 2 s, `-e` that mount still cost 6 s
  for three such sockets. lsof-rs now resolves the path a component at a
  time, as the kernel does, and stops before a name inside an exempt mount
  (`metadata_outside()`): 0.1 s, and no lookup reaches the mount. A socket
  reached only that way is found by its path as typed. The C `stat`s every
  bound path, `-e` or not, with a timeout only when NFS is mounted
  (`statsafely()`), and lsof-rs then refused `-b` and `-S`: a DECISION, on a
  corner no case reaches. (Both are taken since item 94, 2026-10-09; a bound
  path's `stat` is still made in lsof, unbounded, and `-b` does not avoid it.) A `-e` elsewhere changes nothing, and a case pins
  that. A draft that skipped every bound path under any `-e` missed a socket
  named through a symlink, as `/run/x.sock` names one bound at
  `/var/run/x.sock`, whenever an unrelated `-e` was given, such as
  `-e /run/user/1000/gvfs`. Without `-e`, a run that names a path pays one
  `stat` per bound socket, as the C does on every run: 8 s for four sockets
  on that mount, in both.
- **Path arguments are found through an index** (`PathIndex`), keyed by
  identity, file system and bound path, instead of comparing every printed
  socket row with every argument. `-U +D` over 40,401 entries, beside 3,000
  bound sockets, took the first version 1.2 s. It now takes 0.3 s, master
  0.25 s and the C 0.9 to 2.0 s. Where a backend matches names (Windows), a
  file's name is compared only once the path filter has selected the file,
  as master compared only printed rows: marking every file examined against
  every `+D` entry would cost files times entries. Where paths have
  identities, an argument that could not be `stat`ed is found by no name.

One C-DEFECT is not reproduced (item 66). The C reads `/proc/net/unix` with a
tokenizer that ends a field at a space, a TAB or a `:`, so it cuts a bound
path at the first of them. Its NAME shows `…/sp` for `…/sp ace.sock`, and the
socket cannot be found by its real path. A file at the cut path finds it
instead: a regular file by name, and a socket file by identity, so `lsof …/c`
lists the socket bound at `…/c:lon.sock` as well as the one at `…/c`. lsof-rs
keeps the whole path, as it always shows it, and finds the socket by it.

**Located as examined.** The C marks a path argument while it builds a file
that matches it (`is_file_named()` sets `Sfile[].f`), for any process it
examines, before `-a` decides what prints. lsof-rs had asked only the rows it
printed. So `lsof -a -p P -d 0 FILE`, with P holding FILE on fd 3, exited 1
where the C exits 0, and the same held for a socket named by its path. Path
items are now marked in `Selection::locate()`, with the other search items,
over the files examined. The review found this; it was on master too, for
every kind of file (row 64).

**The argument as typed.** The C reports an argument as it was typed
(`no file use located: ./x`, or `alias` for a symlink), in `+f`'s
`not a file system:` too, and lsof-rs printed the resolved absolute path. On a
backend that identifies files, lsof-rs now keeps the typed spelling for those
messages and for the socket comparison. It identifies the file by the typed
spelling too, since `stat` follows symlinks itself. The resolved spelling,
built lossily, had turned a symlink to a name that is not UTF-8 into a path
that named nothing. A trailing slash on a file, `FILE/`, is dropped before the
`stat`, as the C drops it (`arg.c`), and kept in the typed spelling: `FILE/`
had failed with `Not a directory`. The resolved form now only recognises a
mount point. The C's own `Readlink()` resolves differently there (it leaves a
relative path relative), which is row 65. Windows matches names and still
resolves everything first. Two messages, `not a file system:` and
`status error on`, printed the argument raw; they are escaped now, as
`safestrprt()` prints them.

### What the gate gained

Thirty-two differential cases, 295 in all, 0 unexplained, on four new
fixtures and two additions to X:
- **Y** holds socket paths: a listener with an accepted connection, a symlink
  to it, a socket whose file was replaced by a regular one, and a symlink to
  that replacement, which must find nothing. In `odd/` are paths the C cuts,
  at a space and at a `:`, each beside a file at its cut path: a regular
  file, and a socket.
- **M** is a process whose cwd and an open file sit on a tmpfs mounted over a
  plain directory in a mount namespace of its own. It is made through an
  unprivileged user namespace, as fixture L is, and is skipped by name where
  those are not allowed.
- **MS** binds a socket at `/dev/shm`, a path free in its own mount namespace,
  under a tmpfs over `/dev`, and a mount point here. A symlink to `/dev/shm`
  is a second spelling of that mount point. Made as M is, and skipped where
  `/dev/shm` is not a mount point.
- **W** is two processes, with real and effective uids differing each way.
  Only root can make them, so on a runner that is not root the harness starts
  them through `sudo -n` and waits until their `Uid:` lines read as intended.
  Without either, their cases are skipped by name.
- **X** gains a symlink to its socket whose path is not UTF-8, and a second
  socket bound where that path's shown spelling points: `sock` and U+FFFD.

The suite passes run as root, and as a user who is not root but has
passwordless sudo, which is how CI runs it. Against master's binary, 29 of
the 32 cases diverge. The other three: the control, and the two where
lsof-rs finds a socket by a path the C cuts, which master found by no path at
all.

Unit tests pin:
- the effective field of `Uid:`;
- the matching rules, with the socket named through a symlink, so identity
  alone has to find it;
- that a path is located by any file examined, printed or not: by identity,
  file system or bound path; by name where there are no identities, for a
  file the path filter selects; and, where there are, an argument that
  could not be `stat`ed by no name;
- `socket_file_id()`: a socket file, a regular file, a relative path that
  reaches the socket, bytes that are not UTF-8, and five spellings of one
  socket, under a `-e` elsewhere and under one that covers it;
- `metadata_outside()`: twelve spellings, each checked against the kernel's
  own lookup, and four that would enter an exempt mount;
- one `stat` per socket, by removing its file between two rows;
- the bytes kept for a path that is not UTF-8, and none after a stray byte
  before it;
- trailing slashes dropped, and the typed spelling in the unlocated message;
- the `+f` and status-error messages, typed and escaped, by running the
  binary.

Mutants: 60 in eight runs, each against the code as it then stood, earlier
ones rewritten where the code had moved; all are killed. Five passed a
version of the tests:
- **A relative bound path being `stat`ed.** The unit test's relative path
  existed nowhere, so its assertion held vacuously. It now reaches the very
  socket from the test's cwd.
- **Identity dropped from the socket rule.** Only the symlink case killed it
  until the unit test named the socket through a link.
- **The argument identified by its resolved spelling.** X's second socket is
  bound at the very path that spelling resolves to, and the same process
  holds both, so the case's `-t` printed the same PID either way. It now
  prints the fd as well.
- **A mount point's resolved spelling where the typed one belongs.** For
  `/dev/shm` the two are the same string. The symlink to it tells them apart.
- **An argument that could not be `stat`ed found by name.** The path filter
  already refused a file of that name, so the test could not see the guard
  go. A hard link to another argument, whose name starts with it, can.

**The review.** Two sweeps against the C and master, 330 spellings of path
arguments and 238 of owners, and a reading of the change, which found ten
problems, six of them caused by it. A second agent reproduced each of those
six from scratch, and each of the four sweep findings blamed on the change:
all ten real. Each is fixed above, or recorded: the cut paths as item 66, a
C-DEFECT, and the relative spelling of a mount point as row 65.

Not gated by the differential: the `-e` walk stopping at an exempt mount (a
`-e` elsewhere is a case), the single `stat` per socket and the two stderr
messages, which unit tests reach, and the index's speed, which rests on the
measurement above. W's cases need root or passwordless sudo, and M's and
MS's unprivileged user namespaces; CI has both.

### What it found next to it

- **Item 62:** `-V` still reports a path argument that could not be `stat`ed,
  after its status error. The C reports only the error.
- **Item 63:** `+d`/`+D` spell a relative or symlinked directory differently
  from the C's `Readlink()`, in `-V` only.
- **Items 65 to 72**, all on master too. Paths: three spellings the C
  resolves differently (65; a fourth, `FILE/`, is fixed here), and two
  C-DEFECTs in its socket matching (66, 67).
  Owners: numeric owners printed lossily (68), `-u` list parsing (69), login
  names (70), USER padding (71), and a zombie leader under `-K -a` (72).
  The sweeps ran each one at least twice. Items 65, 66, 68 and 69 were also
  reproduced by hand. Items 70 and 71 need a crafted password file, and 72 a
  zombie leader with a live thread, so they rest on the sweep's runs and its
  scripts.

## Fixed by making `-K` a search item, and a process a task only when it has one (2026-10-03)

Items 33 and 9, both measured against the C.

**`-K` under `-a`** (item 33). The C enters a process's own entry as a task
only when the process has a task of its own: `dproc.c` passes `tid = pid` to
`process_id()` when `Fand && ht && pidts`, `ht` meaning another task, not a
zombie, passed the process tests, and 0 otherwise. Under `-a`, `is_proc_excl()`
then requires the task kind with the PID, UID and group kinds, so a process
that is not a task fails it. And it fails before `is_cmd_excl()` runs, so its
command is never compared. So `lsof -K -a -p P` lists a multi-threaded P with
its tasks, and a single-threaded P not at all, exiting 1. `lsof -V -K -a -c
sle -p P`, P a `sleep`, reports both `command not located: sle` and `no tasks
located`. lsof-rs had dropped the task kind from the `-a` requirement, which
matched the C only on a multi-threaded process, the one its first measurement
used.

**`-K` is a search item.** `-K` sets `Ftask`, and `link_lfile()` raises it to 2
when it links a file whose kinds include the task kind. A run that never does
exits 1, and `-V` prints `lsof: no tasks located` after the PID lines. Linking
is not printing: `-K -a -d 999 -p P` on a multi-threaded P prints nothing and
exits 0, because P's rows were linked before the AND dropped them. lsof-rs had
no such item. `-K i`, and a `-K i` after `-K`, turn it off with the selection.

**`-t` under `-K`.** A task is selected, and located, only through a row of its
own, and `-t`'s fast path built no task entries. So `lsof -K -t -p P` printed P
alone, where the C prints every process with a task, and `-K -t -a -p P,Q`
printed both PIDs where the C prints only the one with tasks. An explicit
`-K` now takes the full path.

**Under `-a` with `-i` or `-U`, only what the C builds locates `-K`.** The
review sweep found this after the first commit. `dproc.c` sets `Ckscko` when
`Fand || !(Selflags & ~SELNW)`, and then builds none of a process's cwd, root,
executable, mapped files or non-socket fds. It still builds the NOFD row, and
an fd whose link would not read, because it decides those before it asks
whether the fd is a socket. So `lsof -V -K -a -p P -U` on a multi-threaded P
that holds no socket says `no tasks located` and exits 1. The same run on a P
with sockets exits 0 even when none of them prints (`-iTCP:1`). lsof-rs had
built every row, so it located the task and exited 0. `socket_rows_only()` now
covers `-a` with any network selecter, which also spares those runs the
mapped-file walk. A socket-only walk keeps the NOFD row and an unreadable fd's
row. Run as a user who cannot read P, the NOFD row locates the task in both.
The same rule decides `-N` under `-a -i`. With no NFS mount here, that half is
read from the code, not measured.

lsof-rs models the rule rather than the C's temporary TID. `entry_kinds()`
gives the process's own entry the task kind under `-K -a` when the run has a
task entry for its PID. A task passes the process tests exactly when its
process would with the task kind added, since it has the process's PID, UID,
group and command, so that is the C's `ht`. `pidts` holds for every live
process. The task kind is now required under `-a` like any other.

Two changes ride on the same rule:
- **Under `-a`, the Linux backend reads only in-scope processes' tasks.** A
  task can pass `-a` only if its process does, and lsof-rs had read the fd
  table of every task on the host to drop all but one process's.
- **A Windows thread row is a task.** Windows lists a thread as a row of its
  process, where Linux lists a task as an entry of its own, so the row carries
  the task kind, and a process with thread rows counts as having tasks. A
  bare `lsof -K` on Windows had printed nothing, since no row had the one kind
  given. `-K -p P` and `-K -a -p P` print what they printed before. Only the
  thread's own row counts, the one whose FD is `task`: an open handle to a
  thread object is typed `THRD` too, and the first version of this counted it.

  The review's Windows pass, run as a simulation of the backend since no
  Windows host is here, found two regressions in the first version, both
  fixed:
  - A bare file argument is answered by Restart Manager, which returned
    before the thread phase. So `-K FILE` exited 1, no task ever being
    located, and `-K -a -p P FILE` dropped the holder's row, its process
    having no task. That branch now attaches the in-scope threads too.
  - `-t -K` had lost its fast path, so it ran the module, socket and
    system-wide handle scans to print PIDs. With no file selecter only the
    thread rows matter, so it now takes the thread snapshot and nothing else.

  Under `-a` with `-i` or `-U`, the Windows backend already builds only
  sockets, but it adds the thread rows. Those give the process's sockets the
  task kind, and do not locate `-K` themselves, as on Linux.

  Two Windows rules are decisions, and differ from Linux:
  - **Every process has tasks.** Toolhelp lists every thread, the first one
    included, and Windows has no main thread in the Linux sense, the one that
    is the process. So `-K -a -p P` lists a single-threaded P, where the C on
    Linux lists nothing and exits 1.
  - **Threads follow the process selecters under the OR.** `-K -p P` lists P's
    threads, not every thread on the host as the C lists every task, for the
    reason below ("Windows is deliberately narrower"). So `-V -K -p 999`
    reports `no tasks located` on Windows, which the C does not; the run
    exits 1 for the PID either way.

**Item 9 needed no code.** A directory opened by glibc's `opendir()`
(`O_RDONLY | O_NONBLOCK | O_DIRECTORY | O_CLOEXEC`, flags `02304000`) is `r`
in the C, as in lsof-rs. Across this host, every directory fd the C shows as
`u` is an `O_PATH` fd, flags `012200000`; this session's own harness holds one.
Both binaries agree on all 207 directory rows they share. That is item 44's
case: an `O_PATH` fd's access mode reads as read-only, the item's "fdinfo flags
say read-only", while its link grants neither read nor write, which the C prints
as `u`. Item 44 matched it.

### What the gate gained

Eighteen differential cases, 263 in all, 0 unexplained, one of them ledgered
(item 57's C-DEFECT). Fixture A is a single-threaded `sleep` and fixture I a
process with two threads, one of which now has a cwd of its own; fixtures S
(sockets) and U (unreadable) each gained an idle second thread, which no case
without `-K` can see. The cases:
- under `-a`: the single-threaded process listed nothing; the `-V` line;
  `-c` not compared; mixed PIDs with only the threaded one listed;
- located printed or not, and not located without a task;
- `-t`, in two shapes;
- the last of `-K` and `-K i` deciding, both ways;
- `-a` with `-U` and with `-i` on a task with no socket, in three shapes; a
  task's sockets listed, and a socket that does not print still locating;
- run as a user who cannot read U, the NOFD row locating the task;
- a row only a task holds, listed, and under `-t` the C-DEFECT.

Fixture Q holds an `opendir()` fd, so item 9's `r` is in every access case.

Unit tests pin what no case can show: the Windows thread row and the thread
handle, since no Windows run can see either here; `socket_rows_only()`'s `-a`
clause, one assertion per shape; the socket-only walk keeping the NOFD row and
an unreadable fd's; where the `-V` line goes; and, in the backend, that `-K -a
-p P` reads no other process's tasks. That last one spawns its test binary
again as a second multi-threaded process, because nothing in the output can
show the extra reads: they are dropped at selection.

Nineteen mutants, all killed. Two were not at first. `task_scope` reading every
task under `-a` changes no output, and its first "kill" was a flake:
`a_closed_pipe_exits_141_and_says_nothing`, which drops the pipe's read end
after spawning lsof and so races it on a loaded host, failed once while four
builds ran. It counted as surviving until the backend test existed. The fix
for that test is `std::io::pipe`, stable from 1.87, above this MSRV. And the
thread-handle rule in `pids_with_tasks()` survived until the Windows test
asked under `-a`, where the set is read.

Before the cases were written: 33 spellings of `-K` measured against the C on
a single-threaded and a multi-threaded process. After the first commit, a
review workflow ran three sweeps against the C, this branch and master, as
root and as `nobody`: selectors, files and output formats, and process shapes
(a zombie leader, per-thread cwd, root and fd table, 40 threads, hostile
thread names, a thread with other credentials). About 2,500 spellings in all.
With a review of the C's semantics and one of the Windows side, it found the
gaps fixed above: the network-selecter rule, the thread handle, and the two
Windows regressions.
Every other `-K` spelling matched the C byte for byte, exit status included.

Two Windows smoke cases, 75 in all: `-K` with a held file, with and without
`-a`, and `-t -K`. They run only on the Windows CI runner; the first fails on
the first version of this change.

Not gated: Windows has no oracle, so its side is unit tests, the smoke cases
and a simulation of the backend. The Windows backend's new code was checked
by clippy for that target here, never run. `-N` under `-a -i` follows the C's
code, with no NFS here to measure it. `-E` and `+E` on Linux are item 56.

### What it found next to it

Item 49: an empty item in a `-p` list (`-p ,`, `-p ,1`, `-p 1,,1`) is PID 0
to the C, which then reports `process ID not located: 0` and exits 1. A
trailing comma is ignored. lsof-rs drops empty items.

The review sweeps found twelve more, each reproduced by hand before it was
written down. All are on master too, except item 57 and the `-K` form of
item 56:
- items 50 and 51 are option parsing: a lone `-a` is a usage error in the C,
  and repeated `-d` options add up;
- items 52, 53 and 54 are `-V`: unlocated files come last first, `-Q` does not
  mute it, and under `-r` the C reports once, at the end;
- item 55: a process's owner is its `/proc` directory's, the effective uid;
- item 56: Linux `-E`/`+E`, which lsof-rs accepts and ignores;
- items 57 and 59 are C-DEFECTs: `-t` hiding a task's PID (the one new with
  this change, since `-K -t` no longer takes the fast path), and `-F M`
  printed raw;
- item 58: a newline in a command name is `?`;
- item 60: a path argument matching a file in another mount namespace by
  name;
- item 61: no `tid` in the JSON output.

## Fixed by reading the access letter as the kernel sets it, and naming the file flags (2026-09-28)

Items 44 and 46, both measured against the C.

**An `O_PATH` fd is `u`** (item 44). The C takes the access letter from the
fd link's own mode (`dnode.c`: `l->st_mode & (S_IRUSR | S_IWUSR)`), and the
kernel sets that mode from the open file's `f_mode`: read for `O_RDONLY`,
write for `O_WRONLY`, both for `O_RDWR`, and neither for an `O_PATH` fd or
for access mode 3. The C prints neither the way it prints both, as `u`, its
catch-all. lsof-rs read the letter off `fdinfo`'s access mode, which is 0 for
`O_PATH` as for `O_RDONLY`, so it printed `r`, and it printed nothing at all
for access mode 3. It now derives the letter from the same flags the way the
kernel does, with no second system call per fd. Measured on an `O_PATH` file,
an `O_PATH` directory, an `O_PATH` `/dev/null` and an fd opened with access
mode 3; every other fd on the host already agreed, since for them the link's
mode mirrors the open mode.

**`+f g` and `+f G` show the file flags** (item 46). The C's `-f` and `+f`
take the file-structure letters as their value, and Linux compiles in only
`g` and `G`, the flags (`HASNOFSADDR`, `HASNOFSCOUNT`, `HASNOFSNADDR`). `+`
shows them and `-` hides them (`Fsv & FSV_FG`), and the last of `g` and `G`
chooses names or hex (`FsvFlagX`). `-F` shows them in hex when it selects `G`,
as its default set does, so order matters: `-F +f g` names them in the `G`
field, `+f g -F` prints them in hex, and `-F -f G` drops the field. The
letters may be the next word, and with them `-f` leaves the path arguments
alone. lsof-rs refused every value of `-f` and `+f` (`unsupported kernel file
structure selection: g`).

The FILE-FLAG column comes after TYPE, right-aligned and never narrower than
its title. The names are `Pff_tab[]`'s (`dstore.c`), taken in its order, each
clearing its bits; a bit no entry names follows in hex. In hex the C appends
`;0x0`, the process's own open-file flags, which Linux does not have. A file
with no flags prints nothing by name, not even a `G` field, and `0x0;0x0` in
hex. The order decides two names: `O_SYNC` contains `O_DSYNC`'s bit and comes
first, so the C prints an `O_DSYNC` fd as `SYN` and never prints `DSYN` or
`RSYN`. `LG` is 0100000 whatever the build, since glibc defines `O_LARGEFILE`
as 0 for a 64-bit program and `dstore.c` then falls back to that number.
lsof-rs keeps the table, its order and the fallback. Across this host's 1306
rows, both binaries print the same FILE-FLAG cell on every row, by name and
in hex. The only rows that differ are item 22's `AF_VSOCK` names and the
processes each run starts itself.

Windows records no flags. There `g` and `G` are refused (`unknown file struct
option: g`), as a C dialect without them refuses them, rather than answered
with a column that is always blank. This is the rule `-T w` already follows on
Linux. A bare `-f` or `+f` is the path switch on both.

### What the gate gained

Fixture **Q** holds an fd for each flag the fixture can set (append,
non-blocking, `O_DSYNC`, `O_SYNC`, no-atime, no-follow, a directory), an
`O_PATH` file, directory and `/dev/null`, an fd with access mode 3, a pipe
made with no flags at all, and an `O_TMPFILE` file where the file system
allows one. Ten cases were added, 245 in all, 0 unexplained. Two are on the
access letter, in the table and the `a` field. Eight are on the flags: by
name; in hex; as the next word; the last letter deciding; `-F` then `+f g`;
`+f g` then `-F`; `-F` then `-f G`; and an unknown letter, which is fatal. A
golden pins the column against the C's own bytes, both headers and the `G`
field by name, and Windows shares it. A unit test pins every flags value the
fixture produced, by name and in hex. The parser tests pin each ordering
above, and on Windows the refusal, which the smoke suite also runs.

Twelve mutants were run, and each was killed. Eleven were killed by the
differential and by a unit test:
- `O_PATH` read as `r`;
- access mode 3 unknown;
- the names printed in hex;
- the table read backwards;
- no `;0x0`;
- `-f g` showing the flags;
- `G` ignored;
- `-F` not choosing hex;
- `-F` not showing the flags;
- no column;
- the letters refused on Linux.

The twelfth, flags of 0 shown by name, at first fell to a unit test alone. An
empty cell is blank either way, and only the `G` field shows the difference,
as a field with nothing in it. The fixture then gained its flagless pipe, and
the differential kills it too.

### What is not measured

aarch64, where the kernel numbers three of the named flags differently
(`O_DIRECT`, `O_DIRECTORY` and `O_NOFOLLOW`), and `LG`'s fixed 0100000 is then
`O_NOFOLLOW`'s bit, which `NFLK`, earlier in the table, takes. `fflags.rs`
takes those numbers from the kernel's `arch/arm64` header; no oracle has
compared them.

## Fixed by making `-X` a toggle and printing `-F r` (2026-09-26)

Items 45 and 47, both measured against the C.

**`-X` toggles** (item 45). `main.c` flips it, `Fxopt = Fxopt ? 0 : 1`, under
either prefix, and `initialize()` checks it against `-i` once every option has
been read, on the value the last `-X` left. So `-X -X` is off again, and
`lsof -X -i -X` lists the Internet files where lsof-rs refused the pair.
lsof-rs set the flag however many times it was given. Measured on a process
holding a TCP listener and a UDP socket: nine spellings, five of which
differed.

**`-F r` is the raw device number** (item 47). The C records `st_rdev` for a
character or block special and for nothing else (`dnode.c`, `N_CHR` and
`N_BLK`), and prints it in hex after `D`: `r0x103` for `/dev/null`, `r0x8800`
for `/dev/pts/0`, `r0x700` for `/dev/loop0`. A bare `-F` leaves it out, "for
compatibility" (`select_default_fields()`), and `-F -Fr` is the default set
with it. lsof-rs accepted the letter and printed nothing. Rows under `-e`
carry none, measured with `-e /` and `-e /dev`, although `dproc.c` would take
one from the mount table there. A socket's is set only for a moment, to match
a path argument, and restored before anything is printed.

The number rides on the row as `OpenFile::rdev`, an `Option<NonZeroU32>`, so
the row stays at 192 bytes: the niche fits in the padding, and every Linux
`st_rdev` fits in 32 bits, a 12-bit major and a 20-bit minor. The one number it
cannot carry is 0, device 0,0, which no driver answers, so only an `O_PATH` fd
could hold it. On Windows, which has no such number, `-F r` prints nothing, as
before.

Once a letter prints that the default set leaves out, "no list" can no longer
mean "every letter". The renderer now reads no list as the C's default set,
and the parser spells the set out when a letter outside it is added to it.

### What the gate gained

Fixture **V** holds device nodes of four majors (`/dev/null`, `/dev/urandom`
and a pty pair), and a block device where one can be opened, which takes root:
this host's run has one, and an unprivileged CI runner does not. Seven cases
were added, 235 in all: three on `-X` (twice is off; toggled off around `-i`;
`+X`), and four on `r` (device rows only; not in the default set; `-F -Fr`;
the table). A golden pins the field and its default-set rule, which Windows
shares; a parser test pins `-F -Fr`; and a backend test pins `/dev/null`'s
0x103.

Six mutants, each killed by the differential and by a unit test: `-X` set
rather than toggled; no rdev recorded; `r` in the default set; no list meaning
every letter; `-F -Fr` dropping `r`; `r` in decimal. A seventh was not run,
because it is equivalent: recording `st_rdev` on every row changes nothing,
since it is 0 for every file that is not a device, and 0 is the value
`NonZeroU32` leaves out.

### What it found next to it

Item 48: a mapped device file, such as a GPU driver maps, is a `mem` row. The
C types it `CHR`, from its `stat`, with the device's number in DEVICE and in
`r`. lsof-rs types every live mapping `REG`. Found by reading `maps.rs`. No
device on this host can be mapped, so it is not measured.

## Fixed by reading every option the way getopt offers it (2026-09-26)

Items 41, 42 and 43, and the rest of the family 43 belonged to. All of it was
measured against the C, spelling by spelling, on a process holding a deleted
file, files with one and two links, a socket pair and a pipe.

**`-L` hides the NLINK column and `+L` shows it** (item 41). `main.c` has one
case for both: `Fnlink = (GOp == '+') ? 1 : 0`, so the prefix decides and `-L`
is the default. lsof-rs read `-L` as "show" and refused a bare `+L`. Only `+L`
takes a count: `-L 1` and `-L1` are `no number may follow -L`, exit 1. The
count may be attached or the next word, and only its leading digits are the
count: `+L1a` is `+L1 -a`, `+L foo` is `+L` and a file, and `-La` is `-L -a`.
One rule is easy to miss. A count-less `-L` or `+L` sets the count to 0 but
leaves the selection flag an earlier `+L n` raised, so `lsof +L1 -L -a -p P`
selects nothing at all, and exits 0 because P was found. It does not select
everything.

**`+L n` selects only a count `stat` recorded** (item 42). `dnode.c` sets
`SELNLINK` inside `if (ss & SB_NLINK)`, and a socket never reaches that line:
`process_proc_node()` hands an `S_IFSOCK` inode to `process_proc_sock()` and
returns before recording the count. The reason this item gave, that a socket's
inode reports 1, was wrong. `+L2` does not select one either. lsof-rs let
every row without a count through, which is every socket and every file it
could not read. It also carried a count on one socket row, the fallback for a
socket no table names (this host's AF_VSOCK one), because that row is built
from `stat`. It carries none now, so NLINK and `-F k` are blank there as they
are in the C.

**An option's value may be the next word, for every option that takes one**
(item 43). The C's `GetOpt` offers every option whose rule letter carries `:`
the rest of its word or, failing that, the next word, and each option gives
back a word that opens an option. lsof-rs honoured that for `-i`, `-s`, `-g`,
`-K`, `-Z`, `-T` and `-o`, the first two only since items 21 and 6. It did not
for five more. `+L` took the next word whatever it was, and the other four
never took it:

| spelling | the C | lsof-rs before |
|---|---|---|
| `-F pn` | fields `p` and `n` | a file called `pn` |
| `+L -a` | `+L`, then `-a` | `invalid +L count: -a` |
| `-r 2` | repeat every 2 s | a file called `2`, exit 1 |
| `-x f` | the file-system half | a file called `f` |
| `-f /dev/null` | `unknown file struct option: /`, exit 1 | a file, listed |

All of them now go through one helper that implements the rule (`value_word`),
and the options that read only leading digits (`-o`, `-r`, `+L`) go through
another (`take_digits`). The C reads `-r`'s `c<count>` and `m<format>`
suffixes, which lsof-rs refuses rather than half-reads. The C reads `-f g` as
its file-flags option, which lsof-rs does not implement (item 46) and so
refuses in either spelling.

**`-F` is the C's option in three more ways.** A letter outside the C's field
table (`store.c`, `FieldSel[]`) is fatal, `unknown field: x`; lsof-rs had
printed `-Fpx` as `-Fp`, and `-F /tmp` could only have been a file. `-F ?`
lists the letters on stderr, byte for byte as the C does, and exits 0. And
repeated `-F` options add up, because the C only ever sets its `st` flags:
`-Fn -Fp` is both fields, `-F -Fn` is the default set, and a `0` anywhere keeps
NUL terminators. lsof-rs kept the last `-F` alone. `-F00` is two terminators
and no letter, so `p` alone, where lsof-rs read an empty list as the default
set. `T`'s side effect (the TCP state and queues) still belongs to the `-F`
that names it, so `-FT -Tq -Fn` stays queues only.

**A `+` word is a cluster, as a `-` word is.** `GetOpt` treats the prefix as a
flag it hands each letter, and most of `main.c`'s cases never look at it: `+wa`
is `+w -a`. lsof-rs read one letter per `+` word and silently dropped the rest,
so `lsof +wa -p P -d 3` ORed where the C ANDs, 28 rows against one. Every
letter the C reads the same under either prefix now means the same under `+`.
One whose `+` meaning lsof-rs does not implement is refused rather than read as
its `-` meaning: ~~`+n` and `+P` (look names up), `+r` (repeat until nothing is
open),~~ (options since 2026-11-14, rows 152-154) `+e`, `+J`/`+j` (errors in the C too). An unknown letter's message names
the prefix it came with.

**`-t` reads the files a file selecter needs.** Both backends skip the file
walk under `-t` when only the process table can matter, and both spelt that out
by hand: no `-i`, no `-d`, no path, no `-s`. `+L`, `-U` and `-N` were missing,
so `lsof -t +L1` and `lsof -t -U` printed no PID at all, where the C prints
every process holding such a file (three and six on this host). The condition
is now `Selection::terse_skips_files()`, built from `SelKinds::FILE`, the same
mask that decides a process with no rows is no result, so the two cannot drift
apart again. It was found here because `+L`'s selection was under test.

Windows shares all of it. Its smoke case `link-count-dash-L` asserted the old
reading of `-L`, and now asserts the C's.

Not ported: on Linux the C also selects, under `+L`, an fd whose `stat` or
`lstat` failed with `ESTALE`, and appends ` (STALE)` to its name (`dproc.c`).
That takes a stale NFS handle, which no fixture here can make.

### What the gate gained

Fixture **N** holds the files and sockets above, and 21 cases were added, 228
in all: nine on link counts, one on `+` clusters, one on `-t -U`, and ten on
values as the next word (`-F`, `-f`, `-x`), accumulation, `T`'s side effect,
unknown letters and `-F ?`. Unit tests pin every spelling in the tables above,
and `-r`'s, which no differential case can run, since repeat mode never exits.
A golden pins `-F ?` to the C's bytes. A backend test builds the socket
fallback row from a bound AF_UNIX socket's path, which `stat`s as a socket
without a namespace or a vsock module.

On Windows, `link-count-dash-L` now asserts that `+L` shows the column and
`-L` hides it. `link-filter-plus-L` asserts that `+L 2` finds the harness's
one-link file, that every row it selects has a count, and that `-t +L 2`
prints the harness's PID. Three smoke cases also run their spelling with the
value as the next word.

The kit's coverage gate now requires that spelling for every value-taking
option (porting-kit LESSONS #071). Its first run against this port's coverage
declaration flagged `-F`, `-f`, `-r` and `-x`, the options fixed here, plus
`-i` and `-s`. Those two had real differential cases for the spelling that no
one had declared. They are declared now.

Twenty-eight mutants, all killed, twenty of them by the differential. The sweep
changed two cases. As first written, `opt-x-letters-as-the-next-word` could not
fail: under `+d {ADIR}` the C and the broken port both exit 1, for different
reasons. For the C, nobody holds `xdir`; for the port, no file is called `f`.
It now uses `{ASUB}`, where every item is located and the C exits 0.
`fields-T-effect-belongs-to-its-own-dash-F` was added when only a unit test
caught its mutant.

Eight are caught by unit tests alone, because nothing the differential compares
can show them:
* letters after a next-word count read under `-` rather than `+`. Only a
  letter with two meanings shows it (`+L 1w`), and no case gives one;
* `+n`, `+P`, `+r` and `+e` read as their `-` meanings. The C's `+n` and `+P`
  resolve names, ~~which lsof-rs never does,~~ (lsof-rs too since 2026-11-14,
  row 154; its `names-socket-plus-n-plus-p-after-dash` case now shows them)
  and `+r` repeats until a cycle lists nothing;
* both `-r` mutants: repeat mode never exits;
* `+E` read as `-E`: no Linux case uses either;
* `+w`'s warnings, which go to stderr, and the differential does not compare
  stderr;
* the socket row's link count: no fixture holds a socket that no table names;
* a letter dropped from `-F ?`: stderr again, pinned by a golden of the C's
  bytes.

### What it found next to it

Four more differences, recorded as items 44–47 rather than folded in:
* the access letter of an `O_PATH` fd;
* `-X` toggling rather than setting;
* `-f[gG]`, the file-flags option;
* `-F r`, which lsof-rs accepts and never prints.

## Fixed by laying the table out as `print.c` does (2026-09-26)

Item 35, found by reading, and what comparing whitespace found once it could.
Every table lsof-rs printed was laid out differently from the C's. The
differential could not see it, because the kit runner collapses runs of blanks
before it compares.

`print.c` prints every column right-aligned (`" %*s"`) except COMMAND and
TASKCMD, which `safestrprtn()` pads on the right, and NAME, which is not padded
at all. lsof-rs right-aligned only the numbers. USER, FD, TYPE, DEVICE and NODE
were left-aligned; the item had listed four of the five. The rest, all
measured with `cat -A` against a process holding a listener, a locked file and
a dozen pipe fds:

```
COMMAND PID USER  FD   TYPE             DEVICE SIZE/OFF    NODE NAME
python3 496 root cwd    DIR              254,0     4096  475157 /home/user/lsof
python3 496 root   0u  unix 0x00000000b83b321e      0t0     281 type=STREAM (CONNECTED)
python3 496 root   4wW  REG              254,0        0 1884552 /tmp/…/locked.txt
python3 496 root  18r  FIFO               0,15      0t0    3757 pipe
```

* **FD is two cells.** The descriptor is right-aligned in the width of the
  longest one, followed by the access character and the lock character, both
  always printed (a space when there is none). A lock with no access mode
  shows `-` in the access place. The column is sized as `FdColW = max(2,
  len(fd) + 2)`, and the title is printed in `FdColW - 2`. So when every
  descriptor is one digit, as in any `-d 3` case, the `FD` title overruns its
  field and the rest of the header sits one column right of the rows.
* **NLINK** formats its cell as `" %ld"`, leading space included, before
  measuring it. A five-digit count therefore makes the column six wide.
  Measured on a directory with 12345 links.
* **A numeric USER is eight wide.** Under `-l`, and for a UID with no
  account, `printuid()` returns `"%*lu"` padded to `USERPRTL` (8). So the
  column is `    USER` over `       0`. That is item 36's visible half: the C
  also writes no `-F L` field for a number, where lsof-rs wrote `L0`.
  `Process::user` now holds a login name only, and the renderers print the
  number where there is none. JSON keeps it as the user, as before (since
  2.0.0, 2026-10-17, JSON prints the C's `uid` and `login` instead: row 91). The
  `no pwd entry for UID N` line the C writes to stderr is not reproduced.
* **The `-T` separator** goes only on a row the C keeps a TCP/TPI record for
  (`Lf->lts.type >= 0`): TCP, UDP and AF_UNIX. lsof-rs ended every
  packet-socket NAME with a space. This was the one case that still diverged
  once the renderer was fixed and whitespace was compared.

All of it is the shared renderer, so the Windows table changes the same way:
USER, FD, TYPE, DEVICE and NODE right-aligned, and the access letter in its
own fixed place. The smoke suite reads the COMMAND cell and matches content,
not columns, so none of its assertions depend on the old spacing.

### What the gate gained

**Every case now compares its whitespace.** The kit runner takes a per-case
`keep_whitespace` (porting-kit LESSONS #070), and `linux_diff.py` sets it on
every case, so all 207 compare byte for byte. The harness's self-test checks
that default and now runs in CI. Taking the default away fails no case, since
every case would still match once its blanks were collapsed.

Two new cases cover the one shape nothing else reached, USER as a number:
`layout-numeric-user-is-eight-wide` and `fields-no-login-field-for-a-number`.

Five goldens pin the measured layouts: the table above, the FD title overrun,
the numeric USER, the five-digit NLINK, and the `-T` separator.

Sixteen mutants, all killed, twelve of them by the differential. Four only by
the goldens, because no fixture reaches them:
* the `-` for a lock without an access mode;
* an access letter on a named FD;
* NLINK's leading space;
* the JSON user for a number.

The `-T` separator is killed locally by `packet-socket-row`. CI skips that
fixture (no CAP_NET_RAW), so there the golden holds it.

### What it found next to it

The same byte-for-byte look found three differences in what the rows say,
recorded as items 41–43 rather than folded in:
* `-L` adds the NLINK column in lsof-rs and removes it in the C.
* `+L` alone is refused, and `+L1` keeps rows whose link count was never
  read.
* A `-F` field list given as its own word is read as a file name.

## Fixed by reporting what could not be read (2026-09-25)

Items 37 and "Inaccessible files are omitted", which sat under "Deliberate,
and staying". Measured with a process that made itself unreadable
(`prctl(PR_SET_DUMPABLE, 0)`), from a user who cannot read it:

```
python3 478 root  cwd   unknown   /proc/478/cwd (readlink: Permission denied)
python3 478 root  rtd   unknown   /proc/478/root (readlink: Permission denied)
python3 478 root  txt   unknown   /proc/478/exe (readlink: Permission denied)
python3 478 root NOFD      0000   /proc/478/fd (opendir: Permission denied)
```

The C does not drop what it cannot read (`dproc.c`, `process_id()`). Each of
cwd, rtd and txt is a row of TYPE `unknown` naming the `/proc` path it tried and
why that failed. An fd directory that will not open is one `NOFD` row, and the
fds under it are not listed; an fd whose link will not read is a row under its
number. lsof-rs printed one bare `unk unknown` line for all of it — and that is
what a non-root user sees of **every other user's process**. Whole-host, as
`nobody`, the two binaries now print the same 425 lines; as root on this
host, the same 1131, apart from items 9 and 22.

The details, each measured:

* **The reason is libc's own text.** The obstacle the "deliberate" entry gave —
  "matching it means reproducing libc's errno strings" — was never tested.
  Rust's `io::Error` already prints `strerror`'s text, plus ` (os error N)`;
  the CLI already had the function that strips it (`errno_text`, now in
  `lsof-core` for both sides).
* **`NOFD`'s TYPE is `0000`.** The row never gets a type, and the C's fallback
  prints the raw number, `%04o`. Under `-F` the row has no `t` field at all.
  `-d NOFD` selects it: the C compares any `-d` name with the FD cell, so `-d
  DEL` works the same way, and lsof-rs now accepts both.
* **A kernel thread's executable has no reason.** `(errno != ENOENT) || uid`:
  a root-owned process whose `exe` is simply not there prints `/proc/2/exe`
  alone. Not reachable on either test host, so pinned by unit test.
* **A link that reads but will not `stat`** keeps its name and gains
  `(stat: <reason>)` — a dead FUSE mount, say. lsof-rs showed the name alone.
  The C also `lstat`s an fd's link and can add `(lstat: …)`; that call fails
  only in a race, and costs a syscall per fd on every run, so lsof-rs does not
  make it.
* **Under `-w` none of these rows is made**, and a process left with nothing is
  not listed — but it was found: `lsof -w -p P` prints nothing and exits 0, and
  `-V` says nothing. The C's `-t` sets `-w`, so `lsof -t -p P` prints no pid;
  `-t +w` does, `+w -t` does not. lsof-rs printed the pid from a fast path that
  never looked at the files. It still does not walk them: it asks whether any
  link reads, which a readable process answers on its first `readlink`.
  `Selection::omit_unreadable` carries this, apart from `suppress_warnings`,
  because `-t` must not silence the Windows privilege hint.
* **Task rows name their own directory**: `/proc/85/task/86/cwd (readlink: …)`.

Windows is unchanged. A process with no rows is marked `unlisted` only by the
Linux backend; the Windows backend keeps its bare line for a process whose
handles it could not read.

### What the gate gained

Fixture U is a process with `PR_SET_DUMPABLE` 0, which the kernel makes
unreadable even to its own user without CAP_SYS_PTRACE — measured, `dr-x------
root` on its fd directory while it runs as `nobody`. Its ten cases set
`LSOF_DIFF_UNPRIVILEGED`. An unprivileged CI runner runs them as itself; a
root harness runs them as `nobody`, through a wrapper per binary, since the kit
runner takes one path per side for every case. Before trusting them, the
harness checks from that same user that U really cannot be read. If it can,
the cases are SKIPPED, because they would otherwise MATCH on a readable
process and prove nothing (porting-kit LESSONS #068). Eighteen mutants, all
killed: fourteen by the differential, four by unit tests alone. Those four
are the kernel-thread rule, `(stat: …)`, fd rows under an fd directory that
opens, and rows under a socket-only run, which selection drops anyway.

### What it corrected in the coverage ledger

The `UNKN*` TYPE codes had been waived on Linux as "the C emits these on an
unreadable link, with the errno". That is not what they are. An unreadable
link is TYPE `unknown`. `UNKNcwd`, `UNKNrtd`, `UNKNtxt` and `UNKNfd` are what
`-e` prints for a row it exempts from `stat` (`isefsys()`), which lsof-rs has
done since 2026-09-20. They are covered now, by the `-e` case that was
already comparing them. Measuring them found **item 40**: `-e` does not yet
exempt mapped files, which the C prints as `UNKNmem`. Plain `UNKN` is
unreachable on this dialect.

## Fixed by making `-s` the C's state filter (2026-09-25)

Item 32. lsof-rs had three faults here. It took any text as a state, so a
typo listed nothing and exited 0. It kept only the last `-s`. And it applied
`-s TCP:` to TCP sockets alone while **dropping every other socket**, the unix
ones included. Measured against the C, on a process holding one socket of each
kind:

| `-s` | the C lists |
|---|---|
| `TCP:LISTEN` | the listener, the unix socket, the file |
| `TCP:CLOSE` | the **unconnected UDP** socket, the unix socket, the file |
| `TCP:ESTABLISHED` | both TCP ends, the **connected UDP** socket, the unix socket, the file |
| `TCP:^CLOSE` | everything but the unconnected UDP socket |

On Linux the C runs one path for every socket in the TCP and UDP tables
(`process_proc_sock()`), and that path checks the TCP lists against the
kernel's state number. The kernel numbers UDP with TCP's states: 7, `CLOSE`,
for an unconnected socket and 1, `ESTABLISHED`, for a connected one. So a UDP
socket is included or dropped by the state it never prints. **This item's own
entry was wrong about that**: it said a TCP filter "leaves UDP … alone". It
had been read off the source and not measured, and measuring corrected it
before any code was written.

Now:

* **Every TCP and UDP socket that carries a state is tested; nothing else
  is.** The Linux backend keeps UDP's number, and `SocketInfo::shown_state`
  still prints only `ESTABLISHED` for UDP, as the C's one-entry UDP table
  does. A state beyond the C's table (`NEW_SYN_RECV`) is neither required nor
  excluded, as `i < TcpNstates` says.
* **The names are the platform's.** On Linux they are the C's
  (`build_IPstates()`): `CLOSE` and `SYN_RECV` where lsof-rs had used Windows'
  `CLOSED` and `SYN_RCVD`, which changes the NAME of a socket in either state
  too. `CLOSED`, state 0, is accepted and never located. Windows keeps
  `MIB_TCP_STATE`'s names.
* **Every one of the C's errors**, in its words: `unknown -s protocol:
  "<value>"`, `no TCP state names in:`, `NULL TCP state name in:`, `unknown TCP
  state name:`, `duplicate TCP inclusion:`, and `can't include and exclude TCP
  state:`. A duplicate counts across two `-s` options, since the C's tables are
  global.
* **Each included state is a search item.** `TCP state not located: <STATE>`,
  in the C's table order rather than the order given, and exit 1. A state is
  located by any socket in it that the C reads, before `-d`, `-i` or `-a` has
  decided the row. Which processes it reads matters. With two process
  selecters and no `-a` it reads every process (`is_proc_excl` skips only when
  `Selflags == SELPID` and its like), so `lsof -p A -c x -sTCP:LISTEN` is
  located by a listener anywhere. lsof-rs widens its walk to match only when
  `-s` names a state, because nothing else can tell. `-t`'s fast path, which
  reads no sockets, is not taken under `-s`.
* **`-s UDP:` with names is refused**, with the man page's message for a
  protocol whose state names are unavailable: `no UDP state names available:
  UDP:Idle`. (An empty name is the C's `NULL UDP state name in:`, read on
  after, in both: row 83.) The C **segfaults** on every such value, ledgered as
  `states-udp-names-crash-the-c`. `-s UDP:` alone is the C's own `no UDP state
  names in:`.

Windows shares the filter, the validation and the search items. The one
visible change there: `-s TCP:` no longer drops UDP and AF_UNIX sockets, as
Windows gives UDP no state. That is also what the C does on macOS, the other
platform without UDP states (`darwin/dsock.c` filters `SOCKINFO_TCP` alone).
The Windows `-t` fast path steps aside under `-s`, as the Linux one does.

### What the gate gained

Fixture S holds one socket of each kind above, and twenty-five cases compare
it. They cover the four filters, inclusion with exclusion, accumulation, case,
a value given as its own word, the report order, the walk rule, `-t`, `-F`,
and every fatal error; the fatal cases carry `-V` so that a run which accepted
the value could not match. Sixteen mutants, all killed: fourteen by the
differential, two by unit tests alone. Those two are a state beyond the table,
and the exact `UDP:` message, which exits 1 either way.

## Fixed by making every search item one (2026-09-25)

Closes item 21, re-examines item 13, and records what the audit item 21 asked
for turned up beyond it as items 32–39.

Item 21 said `-c`, `-u` and `-g` were not search items. That was the smallest
part of it. Measured against the C, option by option:

| run | the C | lsof-rs before |
|---|---|---|
| `-c ytho`, `-c PYTHON` | nothing, exit 1 — `-c` is a case-sensitive **prefix** (`strncmp`) | lists `python3`: it matched case-insensitively and by substring |
| `-c abcdefghijklmnop` | fatal — longer than the 15 bytes `comm` holds | a name that could never match, exit 0 |
| `-c /pyt/` | a regular expression | a literal that matched nothing, exit 0 |
| `-u 0` | root's processes | **nothing** — compared with the name `root` |
| `-u ROOT`, `-u nosuchuser` | fatal: `can't get UID for …` | `root`'s processes, and silence |
| `-g <pgid>` | the process group, plus a PGID column | processes whose **parent** was that number |
| `-g ^N`, bare `-g`, `-p ^N` | exclusion, the column, exclusion | errors |
| `-i :80 -i :443` | both ports | **port 443 only** — each `-i` overwrote the last |
| `-i :80` | the spec `:80` | a bare `-i` and a file called `:80` |
| `-i:1-2`, `-i:http` | ports 1–2, port 80 | every Internet file |
| `-V` with a listing | the table, then the `not located` lines | the lines, then the table |

The rules that decide "located" are the C's, and they are not one rule. `-p`,
`-g` and `-u` are marked by any matching process that survives the `^`
exclusions, whatever else the run asked (`is_proc_excl()` marks each list
before deciding an AND). `-c` is marked only by a process that got past those
tests — under `-a`, one that also matched every `-p`/`-g`/`-u` given. Each
`-i` specification, and the bare `-i` and `-N` items, are marked by a file of
such a process **as it is kept**, not as it is printed: `lsof -a -p P -i -d 3`
lists nothing and exits 0 when P has a socket on another fd, because `Fnet` is
set in `link_lfile()` and `-a` is applied at print time. A socket that `-s`
vetoes marks nothing. Under `-a` a bare `-i` and a specification are two
requirements, `SELNET` and `SELNA`, so lsof-rs grew the second kind. `-V`
reports in the C's order — commands (last given first: the list is
prepended), files, Internet addresses (also last first, a repeated text once),
`no Internet files`, NFS, PIDs, process groups, users — and a file-system
argument has its own wording, `no file system use located`.

### Item 13, and two defects of the same family

Three places in the C's bookkeeping read as accidents, and all three are
ledgered rather than copied: a `-c ^x` value is itself a search item nothing
can mark, so **every** run using one exits 1; `is_cmd_excl()` marks only the
first matching `-c` value, so `-c py -c python` exits 1 though python3 matches
both — and `-c x -c x` can never succeed; `is_nw_addr()` does the same for
`-i`. lsof-rs marks every value a process matches. And `-u 4294967296` is UID 0
to the C, whose digit loop wraps a `uid_t`; lsof-rs refuses it.

### What the gate gained

The fixture list grew by three and a session: **O** (two files at offsets the
`-o` rule tells apart), **X** (a name, a unix socket and a mapped file that are
not UTF-8), **Z** (a zombie main thread with a live thread, and a zombie
child), and **H** now runs in a process group of its own, the only way a `-g`
case can name exactly one process. 61 cases were added (109 → 170): 163 MATCH,
6 are ledgered. Every "fatal" case carries `-V`, because a fatal error and an
unlocated item both print nothing and exit 1 — only `-V` tells them apart.

Mutation, against the differential: **45 mutants, 45 killed**, each by the
cases written for it. One survived the first run — "`-c` ignores the `-a`
rule" — and `search-c-under-a-is-located-only-past-the-other-kinds` was
written to kill it. The first pass of that run was itself wrong: its driver
restored each mutated file with an older mtime, cargo kept the mutant, and
later mutants ran on top of earlier ones (porting-kit LESSONS #066). Re-run
from a forced rebuild, the results above are the clean ones.

## Fixed by measuring the SIZE/OFF column's three modes (2026-09-25)

Closes item 6. One column, three modes, chosen in `print.c`:

| mode | header | a row with a size | a row with only an offset |
|---|---|---|---|
| default | `SIZE/OFF` | the size | the offset |
| `-o` | `OFFSET` | **its offset, or blank** | the offset |
| `-s` (bare) | `SIZE` | the size | **blank** |

`cwd`, `rtd`, `txt` and `mem` have a size and no offset — there is no fdinfo
behind them — so under `-o` they are blank; lsof-rs fell back to the size
under the old header. The rest was not in the ledger at all:

- **an offset prints in hex past `OffDecDig` digits** — 8 unless `-o <digits>`
  says otherwise, and `-o 0` means no limit. 123456789 is `0x75bcd15` by
  default, in the table and in `-F`'s `o` field; lsof-rs always printed `0t…`.
- **`-o <digits>` is only a limit**: it keeps `SIZE/OFF`. Its value is digits
  and nothing else; the rest is option letters again (`-o 3t` is `-o3 -t`), and
  a word that is not digits is not its value (`-o /file`). lsof-rs rejected
  `-o5` and read `-o 5` as a file called `5`.
- **a bare `-s` is the SIZE column** — with a value it is the state filter —
  and **`-o` with `-s` is fatal**, in either order, `-Fo` included (selecting
  the `o` field sets the same flag). lsof-rs read the word after `-s` as a
  state whatever it was, so `lsof -s -o` silently filtered every socket out by
  a state named `-o`.

Shared renderer: Windows prints the `OFFSET` column too, which the smoke suite's
`-o` cases (`0t128`) still pass.

## Fixed by not listing zombies (2026-09-25)

Closes item 31. The C reads each process's state and skips one in state `Z`
before selection (`read_id_stat()` returns 1; `dproc.c`: `prv != 1`), so
`lsof -p <zombie>` prints nothing and exits 1 — the pid is a search item not
located. lsof-rs gathered the zombie, fileless, and the renderer drew its
bare `unk unknown` row. It now reads `State:` and drops the entry.

Not every zombie is gone, though: the C still walks a zombie's **tasks**, so a
process whose main thread has exited while another thread runs on is listed
through that live task under `-K` (and in a bare run, where tasks are listed
by default). Its mapped files then exist only in the task's own `maps` —
`/proc/<pid>/maps` is empty once the leader's `mm` is gone — and lsof-rs read
every task's mapped files from the process's file, so the live task had no
`mem` rows. It reads the task's own now, as the C does. Zombie *tasks* are
skipped too; no fixture can make one on purpose, so that line is held by
reading the C, not by a case.

The renderer's blank row stays: it is still what a process whose files cannot
be read looks like (item 37 records how `-w` and `-t` differ).

## Fixed by reading bytes: one byte had blinded a whole table (2026-09-25)

Found while measuring item 31, and the most serious thing in this change. The
Linux backend read every kernel table with `read_to_string`, which fails on the
first byte that is not UTF-8, and treated the failure as "this table is empty".
Those bytes are an unprivileged user's to write:

| written by any user | lsof-rs | the C |
|---|---|---|
| `prctl(PR_SET_NAME, "\xff\xfe…")` | the process is in no listing; `-p` says it does not exist | listed as `\xff\xfe` |
| a unix socket bound to `…/sock\xff` | `lsof -U` lists **nothing, for any process** | every socket |
| a mapped file named with such a byte | every `mem` row of that process gone | all listed |
| `lsof /tmp/$'\xff'` | **panic**, exit 101 | a lookup |

Every table is now read as bytes and decoded lossily (`text::read_lossy`), a
mapped file is `stat`ed by its raw name (the decoded one names no file), and a
non-UTF-8 argument is refused in one line. The fuzz targets had not found any
of it because they decoded their input *before* the parser, so the read — the
part that failed — was never fuzzed; `proc_maps` now drives the byte parser
directly. Porting-kit LESSONS #067, which also fixes the kit's fuzz template
and skeleton, both of which taught the same shape.

**DECISION — what an undecodable byte looks like.** lsof-rs's model holds a
command or a name as a `String`, so a byte that is not UTF-8 becomes U+FFFD;
the C prints it as `\xff`. The process, the socket and the mapping are listed,
which is the part that matters; the display differs. In the COMMAND column,
which escapes every non-ASCII byte, U+FFFD takes 12 columns, so a name that
starts with such a byte shows an empty cell at the default 9-column width and
in full under `+c 0` or `-F c`. Holding raw bytes would need a byte-string
model through every renderer, and is not worth it for a display. The fixture-X
cases compare what does not depend on the display. The same holds for a
thread's name, in TASKCMD and in `-F M` (which the C prints raw, item 59).

## Fixed by implementing `-H`, which was never a headers toggle (2026-09-19)

`-H` was not ledgered here. It was **waived**, in
`coverage/feature-inventory-lsof-rs.toml`, as

```toml
id = "opt:H"
reason = "legacy \"headers\" toggle on certain dialects"
```

with **no `platforms` key**, so it excused both backends. In lsof 4.99.6 `-H`
is *human-readable sizes*, it works, and lsof-rs answered
`lsof: unsupported option: -H` on every platform. The gate that exists to
catch a missing feature had been green over this one since before Linux
existed, because the waiver's reason was wrong rather than expired — nothing
about the port changing could ever have falsified it.

### What the C actually does

`human_readable_size()` in `print.c`, measured on sparse files of exactly these
lengths rather than read off the source:

| bytes | C prints | why it is not the obvious answer |
|---:|---|---|
| `1023` | `1023B` | under 1024 is a raw count with a `B`, not `1.0K` |
| `2125328` | `2.0M` | the divide **truncates before it scales** — `2075/1024`, not `2.0263` |
| `25847420` | `24.6M` | same rule; plain `sz/unit` in floating point says `24.7M` |
| `174336` | `170.2K` | exactly `170.25`, and `%.1lf` rounds half-to-**even** |
| `1048575` | `1024.0K` | the **suffix is chosen before rounding**, so just under a boundary it prints 1024 of the smaller unit rather than `1.0M` |
| `u64::MAX` | `16.0E` | the C's last loop step overflows and is never read; Rust must not panic there |

Three of those six are rules a tidy-up would "fix". They are pinned by name in
`golden.rs`, and all three survive as mutations only if the test is weak — the
pure-floating-point mutation **did** survive the first draft, which is why
`25847420`, `161533414` and `415288979` are in the table: they are the values
that separate the two orders of operation, and the oracle was asked for each.

### Scope, which is narrower than it looks

`-H` scales the **SIZE cell and nothing else**. The C humanises inside the
`sz_def` branch of `print.c` alone, so:

* an **offset stays `0t<dec>`** — including the offset a row falls back to when
  it has no size, and including `-o -H`;
* **`-F` is untouched** (`lsof -H -Fs` is byte-identical to `lsof -Fs`);
* **JSON is untouched** — the C's `-J` output with and without `-H` diffs
  clean, so lsof-rs's `-J`/`-j` stay in raw bytes too. A machine-readable
  format that silently switches to `1.5M` is a worse bug than the missing
  option was.

Three differential cases cover exactly these three claims against the C, on
fixture A's new sparse fds 7/8/9. The Windows smoke suite gains the same pair,
because this is a `lsof-core` change and lands on both backends.

### What else the pass corrected

Four waivers that asserted something untrue, found by reading each one against
the oracle rather than against the port:

* **`opt:m` and `opt:M`** were `DEBT (L2)`. This C answers `-m not supported`
  and `illegal option character: M` on Linux — the port owes nothing the
  reference implementation does not do. Rescoped as absent from the dialect.
* **`opt:f` / `+f`** were waived as needing `/proc/mounts`. They have worked
  since the mount table landed; the waiver outlived its reason.
* **`type:EVENTFD`, `SHM`, `UNNM`, `UNSP`** were `DEBT (L2)`. They exist in
  `lib/print.c`'s shared table and `include/lsof.h`'s enum, but **nothing under
  `lib/dialects/linux/` ever sets them** — an eventfd is `a_inode` here and
  `/dev/shm` is a plain `REG`. Unreachable, not owed.
* **`type:DEL`** was in the same group and is simply done: measured identical
  to the C on a deleted mapping, and now covered by the differential. Worth
  noting it is an **FD** code on Linux, not a TYPE — the C puts `DEL` where
  `mem` would go — though the inventory files it under types.

`type:UNKNdel` and `type:UNKNmem` moved to the `UNKN*` entry below, where they
belong: they are the error-reporting gap, not the mappings one, and grouping
them with `mem` rows hid that for months.

> **Corrected 2026-09-25:** they are neither. Every `UNKN*` code is what `-e`
> prints for a row it exempts from `stat`; an unreadable link is TYPE
> `unknown`. See "Fixed by reporting what could not be read" above, and item
> 40 for the two that are still owed.

## The Windows unsafe layer, under a sanitizer at last (2026-09-12)

Not a divergence — the last of the four playbook exit criteria this port had
never executed. The miri job covers `lsof-core` and `lsof-cli`, the two crates
that forbid unsafe entirely; the Windows backend's ~150 `unsafe` blocks, each
an FFI call handing Win32 a buffer this code sized itself, had never been under
any sanitizer.

`asan-windows` runs the backend's tests and one real run of the binary under
`-Zsanitizer=address` on `x86_64-pc-windows-msvc`. The test that matters is
`enumerates_real_kernel_object_types`: it creates an event, a mutex, a section
and a token, then walks the live handle table through the same unsafe
enumeration the binary uses — so the buffers those calls fill are the buffers
ASan is watching.

### The canary, and why the job has one

A sanitizer job that reports nothing is indistinguishable from a job that never
instrumented anything. A mistyped `RUSTFLAGS`, a missing `--target` (which would
leave the sanitizer on the build scripts and off the code), an ASan runtime DLL
that failed to load — every one of those ends in a green job that checked
nothing. This project already knows that failure mode from the inside: it is
exactly how the kit's sanitizer gate came to be declared-but-never-run
(LESSONS #019).

So the job's **first** step builds `tests/asan_canary.rs` — a test that reads
one byte past a four-byte heap allocation, behind a feature nothing else sets —
and requires the run to abort with an `AddressSanitizer` diagnostic. If the
canary survives, the step fails with `CANARY SURVIVED` and the job stops before
it can say anything reassuring about the real code.

### Observe-first, then promoted (2026-09-13)

It landed non-blocking on the kit's promotion rule (LESSONS #13): consecutive
green runs read from the **step log** rather than the job status. This one
could not be validated locally the way the miri job was — there is no Windows
here, and every detail of it (the nightly's ASan support on the MSVC target,
the `vswhere` path to `clang_rt.asan_dynamic-x86_64.dll`, GitHub's pwsh
appending `exit $LASTEXITCODE` to a step whose command is *supposed* to fail)
was written blind. Observe-first was doing real work here rather than ceremony.

Reading the log rather than the status is not pedantry on this job: its status
is green in BOTH the working case and the silently-not-instrumenting case. That
is the whole reason the canary step exists, and it means a promotion could
never have been taken from the status alone.

Three runs, on PR #77's heads `a29e4ff`, `0965875` and `e506b1a`, each showing:

    ASan runtime dir: …\VC\Tools\MSVC\14.51.36231\bin\Hostx64\x64
    ==NNNN==ERROR: AddressSanitizer: heap-buffer-overflow … asan_canary.rs:33
    canary caught: ASan is live.
    test result: ok. 10 passed

`CANARY SURVIVED` appeared in none of them except as the echoed script source.
`continue-on-error` is gone; the job blocks like every other.

### The gate that was missing, and is now there (2026-09-13)

The promotion first landed with `progress.json` still reading `differential`
for `lsof-backend-windows`, because the kit's order is **ported → differential
→ fuzzed → sanitized → unsafe_audited** and the `fuzzed` gate had never run for
that crate: no fuzz target imported it, and unlike `lsof-backend-linux` it
exposed no `fuzz_api` to import.

That gap was the one LESSONS #21 was written about — its rule is the six-gate
loop **per backend crate**, "one fuzz target per text-parsing module" — and the
Windows backend does parse text the OS hands it. `check_ledgers.py` counts fuzz
targets, found nine, and reported the ledger `present` the whole time: counting
artifacts is not covering the crates they are artifacts of.

It is closed now. `crate::names` holds the crate's whole text-parsing surface —
`device_to_dos`, `drive_of`, `normalize_final`, `pipe_display`,
`win_type_to_filetype`, `short_type_code`, `wide_to_string` — in portable safe
Rust, **deliberately not `cfg(windows)`**, because the `cargo fuzz` job runs on
Linux and none of those functions needs Windows to run. The `windows_names`
target drives all seven; 10M runs clean, and 2.35M more in the full-suite pass
at CI's own 45-second budget.

Moving them also means their unit tests run on **every** platform instead of
only the Windows job: `cargo test` on Linux went from 0 tests in this crate to
8.

With that gate real, the row is `unsafe_audited`, and every step of it is a
green CI gate rather than a claim:

| gate | evidence |
|---|---|
| differential | the Windows socket differential vs `Get-NetTCPConnection`, plus the 65-case smoke suite |
| fuzzed | `windows_names`, in the `fuzz smoke (every target)` job |
| sanitized | `asan-windows`, now a hard gate, canary-verified |
| unsafe_audited | `audit_unsafe.py crates/lsof-backend-windows/src` — 139 blocks, 139 documented |

### The harness needed the same scepticism as the code

The fuzzer refuted the target's own assertions twice inside the first minute,
before it ever said anything about the crate:

* it sliced `text[..len/2]`, which panics mid-code-point on a `&str` from
  `from_utf8_lossy`. A target that panics on its own input reports a false
  positive forever.
* its `device_to_dos` invariant compared the result against the tail of the
  **first** map entry, and the fuzzer produced a string the **second** entry
  matched instead. That is the sixth over-strong invariant on this project
  (LESSONS #26) — and the first one a machine caught before a human did.

## Fixed by asking the socket's own namespace (2026-09-12)

Closes item 16, whose stated cause was wrong, and turns up two more things.

`/proc/net/*` shows the **calling** process's network namespace, so a socket
inside a container is an inode no local table explains. The C prints

    python3 5753 root 3u  sock  0,9  0t0  34280  protocol: TCP

— a lowercase `sock`, the OFFSET rather than a size, and a NAME that gives the
protocol and no address. lsof-rs printed `SOCK  0,9  0  34280  socket:[34280]`,
differing in all three cells.

### Where the C gets that protocol, and why it matters

Item 16 said "the C reads the target's own `/proc/<pid>/net/*`" and framed the
fix as a cost-model change: tables read once per namespace instead of once per
run. That is not what the C does. `dsock.c` falls back to a single

    getxattr(path, "system.sockprotoname", …)

on the fd — which is why it can name the protocol without knowing the address,
and why it costs one syscall per unidentified socket rather than anything
per-namespace. Reading the source after measuring the output is what caught
it: an implementation that read the namespace's table would have had the
address and printed it.

lsof-rs now reads the owning process's own `/proc/<pid>/net/*`, cached by the
namespace itself (`readlink /proc/<pid>/ns/net`) rather than by pid, so a
hundred processes in one container read its tables once, and a pid cache keeps
a process with many unresolved sockets to one `readlink`. It takes the
**protocol name only** from that table and deliberately drops the address it
learns on the way, because matching the C is the contract — a mutant that
prints the address is one of the five that turn these cases red.

### The cost, measured rather than feared

| | before | after |
|---|---|---|
| `lsof -i`, whole host | 5.9 ms | 6.9 ms |
| `lsof`, whole host | 19.2 ms | 20.0 ms |

Nothing is read on a host where every socket resolves locally; the cost above
is one namespace's seven table files on a host that has two. Peak RSS is
unchanged at ~10.1 MB, and the port stays faster than the C (20.0 against
22.1 ms).

### Two more things

**`-i` is a search item.** `main.c` holds `Fnet` at 1 until some saved row
carries `SELNET`, and `if (Fnet && Fnet < 2)` at the end is a search failure —
so `lsof -a -i -p 1` exits **1**, with `-V` saying `no Internet files located`,
even though pid 1 exists and was located. lsof-rs exited 0. `-U` has no
equivalent rule, which is what makes this about the inet selector and not about
sockets generally. Ten shapes were measured, including `-iTCP:65533`, `-i6` and
`-iUDP` against a host that has a v4 TCP listener and nothing else.

**A family with no table at all stays unresolved** — item 22. This host holds an
AF_VSOCK socket, which the C names from the xattr and no `/proc/net` file
lists. It is in the **caller's own namespace**, so it is not what item 16 was
about, and the namespace fallback cannot reach it. Closing it needs `getxattr`,
which has no `std` API: that means `unsafe` FFI or a dependency in a crate
documented as needing neither. Recorded for a decision rather than taken.

### What the gate gained

Fixture **J** — a listener inside its own network namespace, the first fixture
whose sockets are invisible to the caller's `/proc/net`. It needs
`CAP_SYS_ADMIN` for `unshare --net`, so the harness **skips** its three cases
where that is unavailable rather than failing: a missing capability is neither
a divergence nor a broken harness. Five mutants, every case killed by at least
one, two of them by exactly one:

| mutant | cases it kills |
|---|---|
| no namespace fallback (the old behaviour) | the table and `-F` cases |
| TYPE stays `SOCK` | the table and `-F` cases |
| a size instead of the offset | the table case — and only that |
| drop the `-i` search-item rule | the `-i` case — and only that |
| print the address the table reveals | the table and `-F` cases |

## Fixed by making the search-item contract the C's (2026-09-12)

Closes item 19, and the sweep around it found three more things — two fixed
here, two recorded as items 20 and 21.

A path argument is `stat()`ed once, up front. The failure is reported with its
errno and the argument is **dropped**; whether that is fatal depends on how many
survived. `ck_file_arg` returns non-zero only on `!ss` — no search item was
created at all — and `main.c` answers that with `Error()`, which exits *before*
the listing runs. So:

| command | C |
|---|---|
| `lsof /nope` | message, nothing listed, exit 1 |
| `lsof /a/real/file /nope` | message, the real file's rows, exit 1 |
| `lsof -p 123 /nope` | message, **nothing listed**, exit 1 |
| `lsof -Q /nope` | silent, nothing listed, exit **0** |

The third line is what item 19 named: the `-p` never gets its turn, because
argument processing gave up first. lsof-rs had printed its rows. The second line
is what the entry got wrong — it said the failure is fatal full stop, and
lsof-rs already matched there.

### `-Q` mutes the status, not just the message

The bigger gap, and the one scripts actually feel. `-Q` clears `ErrStat` and
never sets `LSOF_SEARCH_FAILURE`, so `lsof -Q /nope`, `lsof -Q /an/unopened/file`
and `lsof -Q -p 999999` all exit **0**. lsof-rs had suppressed the message alone
and still exited 1, which is the half that `if lsof -Q …; then` branches on.

### `-V` narrates on stdout, in the C's words

Every "not located" line in `main.c` is a `printf`, not an `fprintf(stderr, …)`:
`lsof: no file use located: <path>`, `lsof: process ID not located: <pid>`.
lsof-rs wrote its own wording to stderr, so a consumer redirecting stdout got
the table and none of the explanation. And `+d`/`+D` reach the C through
`enter_dir()` rather than `ck_file_arg()`, so an unstattable directory there is
a `WARNING: can't stat(…)` on stderr and the run continues — the opposite of a
bare path. lsof-rs had said nothing at all, which made a typo'd `+d` path look
like an empty directory.

### What the gate gained

Fifteen differential cases, and the first `-V` or `-Q` in any of them: the suite
had 69 cases and exercised neither option. Seven mutants; every case is killed by
at least one:

| mutant | cases it kills |
|---|---|
| never fatal (the old behaviour) | the `-p` case, and `-V` on a bad path |
| fatal whenever ANY path fails | the two "one good path survives" cases |
| only the FIRST failure recorded | `all-paths-unstattable` — and only that one |
| `-V` messages back to stderr | the two `-V` reporting cases |
| `-Q` stops muting the status | all four `-Q` cases |
| an unlocated path stops counting | five, including `unlocated-path-exits-1` |
| drop the `+d`/`+D` guard | `plus-d-supplies-a-surviving-item` — and only that |

Two cases had to be rewritten before a mutant could kill them, which is
LESSONS #026 again. `all-paths-unstattable` was first written as
`lsof {NOPE} {NOPE}x`: with no other selector, "every path is bad" prints
nothing whether or not the run aborts, so it could not fail. Adding `-p {A}`
gave it something to lose. And `plus-d-supplies-a-surviving-item` first named
`{ADIR}`, where the C dropped four entry rows — then ledgered as a defect, item
20, and found on 2026-10-04 to be item 12: the C reads `+d` and DIR after a
file name as two more file names — so it was measuring that rather than the
abort rule. [2026-10-04: its successor is `search-plus-d-is-no-surviving-bare-path`.]

## Fixed by listing tasks the way the C decides to (2026-09-07)

Closes item 18. A Linux task is not a decoration on a process row: `CLONE_FS`
and `CLONE_FILES` are optional, so a thread can hold its own cwd, root and fd
table, and lsof models it as a **process entry of its own** that repeats the
whole file set. On fixture I — a `python3` with two `prctl(PR_SET_NAME)`
threads — `-K` is 22 rows against 8, and 49 against 17 with `mem` rows included.

### The ledger entry was wrong about the rule

Item 18 said the C "lists threads by default". It does not. The C lists them
when **nothing at all** is selected (`main.c` leaves `Selflags == SelAll`); give
it any selector — `-p`, `-u`, `-c`, `-i`, `-d`, or a path — and tasks disappear,
`TID`/`TASKCMD` columns included. The whole-host count the entry was written
from (1052 rows vs 261) is consistent with both readings, so it never tested
the claim. Ten forms were measured this time, and the header's `TID` column is
the tell:

| form | C lists tasks |
|---|---|
| `lsof` (nothing selected) | yes |
| `-d ^mem`, `-u root`, `-p N`, `-c name`, `-i`, a path argument | **no** |
| `-K`, `-K -p N` | yes |
| `-K i` | no |

So the model is three-valued, not a flag: *when unselected* (the default),
*always* (`-K`), *never* (`-K i`). `-K` also joins the OR — `lsof -K -p N`
prints N's rows **and** every other process's tasks, because the two selectors
are ORed — but it is dropped from the `-a` requirement, since `lsof -K -a -p N`
still shows N's own entry alongside its tasks.

### Two argument-parsing bugs the sweep found

`-K` had been read as "take the next word only if it is exactly `i`". The C
(`main.c` case `'K'`) takes the next word **whatever it is**, and pushes it back
only when it opens an option (`*GOv == '-' || *GOv == '+'`):

* **`lsof -K /var/log` listed the whole host** instead of exiting 1. The C
  rejects the path as `-K`'s argument; lsof-rs left it as a *name* to look up,
  and the bare `-K` then selected every task on the box.
* **`-K I` was rejected.** The C compares with `strcasecmp`.

Both were invisible to the first draft of the gate. `-K x` — the obvious case to
write — passed for the wrong reason: `x` is a name that matches nothing, so
lsof-rs also exited 1 with no output. It took a mutant that accepted any
argument to show the case was measuring nothing, and a path argument to make the
divergence visible at all.

### Windows is deliberately narrower

The Windows backend lists tasks on an explicit `-K` only, not on the C's
"nothing selected" default. A Linux task holds files, so the default listing
would otherwise miss them; a Windows `THRD` row holds none — it is a thread
inventory. Turning it on by default would put one contentless row per thread,
hundreds on an idle box, into every bare `lsof.exe`, and pay for a system-wide
`CreateToolhelp32Snapshot` to do it. Two smoke cases pin the choice so it stays
a decision: a bare run must emit no task row, and `-K i` must parse as one
option.

Those cases failed on their first Windows run, and the reason is the same
lesson a third time. **`THRD` alone does not mean `-K`**: a thread HANDLE is an
ordinary entry in a process's handle table, and the all-handle scan types it
`THRD` too (`handles.rs` maps the native `"Thread"` object type). A PowerShell
process holds several, so `THRD` is in a bare run's output whether or not `-K`
did anything — which means the *pre-existing* `tasks-dash-K` case, asserting
only that `THRD` appears, had been passing with the feature deleted. The marker
that means `-K` is the FD cell `task` (`FdType::Task`, produced only by
`threads.rs`) next to TYPE `THRD`; a handle carries a number there instead. All
three cases key on that now, and a golden test renders the two rows side by
side so the discriminator is checked on every push from a platform that cannot
run the smoke suite.

### What the gate gained

Thirteen differential cases on fixture I, the first fixture in the suite with
a second thread — which is exactly why deleting the whole feature left the
other 56 cases green. Ten mutants were run; every case is killed by at least one:

| mutant | cases it kills |
|---|---|
| never list tasks | `-K`, `-K` with mem, `-K` fields, the three width cases |
| always list tasks | the three suppression cases |
| `TASKCMD` echoes `COMMAND` | `-K`, `-K` with mem, `-K` fields |
| tasks omit `mem` rows | `-K` with mem — and nothing else, so it is not redundant |
| `-K` accepts any argument | the two argument cases |
| `-K` consumes only a literal `i` | the case-insensitivity and path cases |
| case-sensitive compare | the case-insensitivity case |
| `TASKCMD` reuses the `COMMAND` width | all five task-row cases |
| `TASKCMD` ignores `+c` | four of them (not `+c 0`, which caps nothing) |
| `TASKCMD` width seeded from 0 | `+c` below the header — and only that one |

The renderer's two columns need no mutant of their own: the runner collapses
runs of spaces, so a process row reads `python3 PID root cwd …` and a task row
`python3 PID TID taskname- root cwd …`. The extra fields are the diff.

### A third bug, in the column the columns needed

The sweep that found the two parsing bugs was run again against a fixture whose
threads name themselves with control characters, because a thread's `comm` is
attacker-controlled exactly as a process's is. The escaping held — no raw ESC
reaches the terminal — but **TASKCMD was cut against the COMMAND column**: a
`python3` with a 22-character escaped thread name printed six characters of it
under `+c 0`, where the C prints all 22.

`print.c` keeps `TaskCmdColW` separate from `CmdColW`, seeds it from
`strlen("TASKCMD")`, grows it over `Lp->tcmd` with each name capped by
`TaskCmdLim` (which `+c` sets alongside `CmdLim`), and cuts at that width. The
port now does the same. The first draft of the fixture could not see any of
this: both its threads were named `worker1`/`worker2`, and 7 is also what
`COMMAND` sizes to, so the wrong width and the right one printed the same
seven characters. The names are lopsided now — `taskname-long-1` (15 bytes, the
kernel's `comm` ceiling) and `t2`.

Two golden tests carry the portable half: the width rule, and that a
`prctl(PR_SET_NAME)` of `\x1b[2J` reaches TASKCMD as `^[[2J` rather than
clearing the reader's terminal. Both die under a mutant that drops the escaper
and under one that reuses the COMMAND width.

### One thing this did not fix

The sweep turned up an unrelated divergence, now item 19: an unstattable path
argument is fatal in the C (nothing printed, exit 1) and is not here. `-a` hides
it, which is why every existing path case matches. It is recorded rather than
folded in — it belongs to `ck_file_arg`, not to tasks, and needs its own sweep.

## Fixed by reading the mount table (2026-09-07)

Closes item 15, the last **DEBT** entry that had a clear owner. Naming a mount
point now selects every open file on that filesystem, as Lsof.8 says it should:
`lsof /proc` listed 9 rows from the C and 0 from lsof-rs.

The rule is one line of the C (`isfn.c`, `is_file_named`): a search argument
flagged as a file system matches when `s->dev == Lf->dev`. What made it debt was
the *left* side — the port had nowhere to keep a row's filesystem device,
because the DEVICE cell is `st_rdev` for a device node. `OpenFile::fs_device`
landed with the `-F` work, so the comparison finally has both halves.

### What the sweep added to the one-line rule

* **A block-device mount SOURCE names its filesystem too.** `lsof /dev/vda` is
  the root filesystem, not the device node. `+f` widens that to *any* source,
  which is how a filesystem whose source is not a block device (`devtmpfs`,
  `overlay`, `tmpfs`) can be named.
* **`-f` and `+f` force the question.** `-f --` makes every argument a plain
  file — `lsof -f -- /` looks for files *named* `/` — and `+f` makes every
  argument a file system, complaining and exiting 1 for one that names no
  mount. Neither option existed here.
* **One argument can name several mounts.** `+f -- tmpfs` names all of them, and
  the C makes a separate search item of each: a run that finds files on one and
  nothing on the others prints rows *and* exits 1.
* **`+d`/`+D` are not affected.** They are directory expansions and reach the C
  through a different path, so `+d /` is one level of `/`, not the root
  filesystem.

### The trap that had made this debt, hit again

The first attempt over-reported `lsof /` and was backed out. So did this one, on
the first run — for a different reason, and one worth recording: a file-system
argument resolves **no identity**, and `path_matches` chose between "match by
identity" and "match by name" on whether the identity set was empty. With only a
file-system argument that set is empty, so selection fell through to the
name-prefix fallback, where `/` is a prefix of every absolute path. `lsof / -a
-p PID` returned 13 rows against the C's 10, the extra three being `/dev/null`
on a different filesystem.

The fix is to stop inferring: [`Backend::identifies_paths`] states the
capability, so a backend that resolves identities never falls back to names,
whatever any particular argument produced. The name fallback exists for Windows
alone, and the C has no name-prefix matching for a bare path argument at all.

### A panic, found in seconds

`/proc/self/mounts` escapes space, tab, newline and backslash as `\OOO`, so the
parser decodes them — and computed the byte in a `u8`. Three octal digits reach
511, so `\777` overflowed and panicked. The C masks (`cur_ch = temp_ch & 0xff`,
`dmnt.c`) and now so does this. A mount source is attacker-influenced on any
host where users may mount, which is what the new `proc_mounts` fuzz target is
for; it found this on its first run and is clean at 1.9M afterwards.

### What the gate gained, and one thing it did not

Eight differential cases, on `/dev` and `/` — separate filesystems on every
Linux host, so nothing has to be mounted for the test — plus `-f`, `+f`, a
non-block source, an argument that names no mount, and an empty filesystem.
Seven mutants were run against them; six were caught by the case meant for them.

The seventh, **taking only the first of several matching mounts**, is *not*
caught by the differential: it needs two filesystems mounted from the same
source, which a CI runner cannot create. It is caught by a unit test over
`filesystems_named`, and end-to-end by a local probe that mounts two tmpfs
filesystems. Recorded rather than papered over: the CI gate on that one rule is
the unit test, not the oracle.

## Fixed by measuring `-T` and the COMMAND column (2026-09-05)

Closes items 1, 2 and 3 of the decision table — the last of the "recorded for
decision" renderer differences, all three found on the day the Linux
differential landed and all three shared with Windows.

The sweep found **more than the three**: `-T` turned out to be a selection
model, not a set of additive flags, and `+c` turned out to have three separate
rules rather than one number.

### `-T` selects; it does not add (items 1 and 2)

The C keeps one bitset, `Ftcptpi`, and `-T<letters>` **zeroes it** before ORing
the letters in. Measured, on a fixture holding TCP, UDP and four AF_UNIX rows:

| | the C | lsof-rs before |
|---|---|---|
| no `-T` | `(LISTEN)` | same |
| `-T` | *nothing at all* | `(LISTEN) (QR=0) (QS=0)` |
| `+T` | `(LISTEN)` | **rejected as an unknown option** |
| `-T s` | `(LISTEN)` | same |
| `-T q` | `(QR=0 QS=0)` | `(LISTEN) (QR=0) (QS=0)` |
| `-T qs` / `-T sq` | `(LISTEN QR=0 QS=0)` | `(LISTEN) (QR=0) (QS=0)` |
| `-T w` | error, exit 1 | accepted, rendered nothing |

Three things fall out of that table beyond the two ledgered items:

* **A bare `-T` disables the annotation** (`main.c`:
  `Ftcptpi = (GOp == '-') ? 0 : TCPTPI_STATE`). It is how lsof is told to stop
  annotating socket rows, and `+T` is the way back — an option lsof-rs did not
  accept at all.
* **`-T` takes a value** (`T:` in the C's option string), so `lsof -T q` with a
  space works and `lsof -T /path` consumes the path and rejects `/` as a
  sub-option. lsof-rs read the following word as a filename and exited 1.
* **`w` is not a letter the Linux C accepts.** `HASTCPTPIW` is undefined there,
  so `-T w` is a hard error rather than a request that quietly returns nothing.
  It stays valid on Windows, which reads the window from EStats — the C
  compiles its letter list per dialect and so does lsof-rs now.
* **The letter order never reaches the output**: `print_tcptpi()` has its own
  fixed order (state, read queue, send queue).
* **`f` is the socket's options** (`SO=ACCEPTCON,…`), not "follow" as lsof-rs's
  parser had it. Its Linux dialect fills `lts.opt` only for AF_UNIX rows, whose
  printer ignores everything but the state, so `-T f` there selects something
  that never prints — and leaves the separator space below on every row.

One C artifact is **reproduced deliberately**: the separator space is written
*before* `print_tcptpi()` runs, on the strength of `Ftcptpi` being non-zero and
the row being a resolved socket. When nothing then prints, the space is left, so
`lsof -T f` ends every socket row in whitespace. The differential's normalizer
strips trailing whitespace, so a golden test is what holds it.

### The COMMAND column has three rules, not one (item 3)

Measured with a 15-character command (the Linux comm ceiling):

* **The default width is 9** — the C's `CMDL`. lsof-rs printed the whole name.
* **`+c` caps a row's *contribution* to the column width; the cut happens at the
  resulting width.** `CmdColW` starts at `strlen("COMMAND")` and the print pass
  is `safestrprtn(cp, CmdColW, …)`, so **`+c 5` still prints seven characters**.
  lsof-rs cut at the `+c` number, so it printed five. Nothing had noticed
  because no case used a `+c` below the header width.
* **`+c` above `MAXSYSCMDL` is an error** — "what system provides", 15 on Linux.
  lsof-rs accepted any number. Platform-specific, like the `-T w` letter:
  Windows has no such ceiling on an image name and keeps accepting.

### What the gate gained

Fixture **H** exists because of a mutation test: deleting the new default cap
left all 46 cases green. Every other fixture's command is `sleep`, `python3` or
a hostile string — under the cap, or ledgered for another reason — so nothing
could see it. H is a sleeper with a plain 15-character name. Seven mutants were
then run against the 48-case suite and each was caught by the case meant for it.

## Fixed by measuring the five small options (2026-09-20)

P4 of `docs/linux-l2-plan.md`: `-Z`, `-N`, `-x`, `-X`, `-e`. The plan sized
them S/S/M/M/M and called them "the small options". **Every one was larger than
that, and two were live defects rather than missing features.** Each was
measured against the oracle before a line was written.

### `-X` does not do what it is documented to do

`machine.h:502` defines its usage text as "skip TCP&UDP* files". It skips
nothing:

```
6u IPv4 14197 0t0 TCP 127.0.0.1:58679 (LISTEN)              without
6u sock  0,9  0t0 14197 can't identify protocol (-X specified)   with
```

It suppresses the **lookup**. `dsock.c:4155` is an if/else — under `-X` the C
enters that fixed string *instead of* reading `system.sockprotoname` — so the
port skips the namespace fallback rather than performing it and discarding the
answer. Which tables it gates was measured, not read: `tcp`, `tcp6`, `udp`,
`udp6` and `raw6` yes; `/proc/net/{raw,packet,unix}` no. The v4/v6 raw split is
the C's own (`:3530` has no guard where `:3761` does) and is reproduced.

`lsof -X -i` is fatal in both, same line and status.

### `-x` is the switch for a `+d` rule this port had backwards

`arg.c` lstats each directory entry and applies two tests: skip an entry whose
`st_dev` is not the directory's unless `-x`/`-x f` (`:1029`), and **skip a
symbolic link outright** unless `-x`/`-x l` (`:1038`). lsof-rs did neither —
`identify_path` (since replaced by `identify_stat`, item 101) used `metadata()`, which follows. On a directory holding one
link pointing out of it, at a file open under its real name:

```
C:   (nothing)
rs:  python3 6241 root 3r REG 254,0 4 1908956 .../outside/target.txt
```

`+d` had been over-selecting since the path work landed. The filesystem half
needed a new `Backend::path_fs_device` hook, because the device cell
`identify_path` returned is `st_rdev` for a device node (until item 101 made
the identity `st_dev` and the inode, 2026-10-09) — `/dev/null` is `1,3`,
not the devtmpfs it sits on.

### `-e` is a row shape, not argument validation

Pinned through `-F`, because the table hides half of it:

| | without | with `-e /` |
|---|---|---|
| `a` access | `r` | **blank** |
| `t` TYPE | `REG` | `UNKNfd` |
| DEVICE | `D 0xfe00` | `d UNKNOWN` |
| `s` size, `i` inode, `k` links | present | **absent** |
| `o` offset, `n` name | present | present, name + ` (-e /)` |

`-e` means **do not stat**. Membership is therefore a path-prefix test costing
a readlink and no stat, which is the whole point of an option whose reason is a
hung NFS server. Two bugs the oracle caught and reading would not: `cwd`/`rtd`/
`txt` have no fdinfo position and must print an empty cell, not `0t0`; and an
fd whose target is `socket:[N]` is on no file system, so `-e /` must not
swallow it.

### `-N` and `-Z`: what this host cannot prove

`-N` is a search item (`main.c:1768`, `Fnfs < 2`), and all four shapes match —
including `lsof -N -p P`, which lists P's files *and* exits 1. Finding it
exposed that `SelKinds::FILE`, the mask deciding a process with no surviving
rows is not a result, did not contain `NFS`: selection was correct and 78
processes still printed a bare `unk unknown` line.

**There is no NFS mount here or on a GitHub runner**, so the positive path has
no oracle. It is not unexercised, though: pointing the same filter at `ext4`
makes 276 rows appear, so the device matching, row selection and emptiness rule
all run. What is unverified is narrow — that the strings `nfs`/`nfs4` match a
real NFS mount.

`-Z`'s gate matches, and the check is not the obvious one:
`is_selinux_enabled()` asks whether **selinuxfs is mounted**, not whether
`/sys/fs/selinux` exists. Here the directory exists, empty, unmounted — so a
presence check answers "enabled" where the C answers "disabled". The CONTEXT
column is **not** implemented and that is a decision, not an omission: it lives
among the process columns with a width grown to the longest value
(`print.c:902`), no available host can show its position, and a guessed layout
fails silently on exactly the hosts that use it. lsof-rs exits 1 with
`-Z (SELinux context) is not implemented` instead.

### A waiver that described a different option

`opt:X`'s coverage reason read *"epoll bridge, needs anon_inode+fdinfo
correlation"*. That is not `-X`. Like `opt:H` before it, the entry was wrong
from birth and no code change could ever have falsified it.

### What the gate gained, and the two cases that could not fail

Eleven differential cases, 95 → **107**. Three mutants were run against them,
and **two survived on the first attempt because the cases were wrong**:

* the `+d` symlink case used a link pointing at a file *inside* the same
  directory. The target is then already in the expansion under its own name,
  so following the link changes no selection. Rebuilt against a directory whose
  only entry is a link pointing **out** of it, it kills the mutant.
* the `-N` case looked unable to fail too — and that diagnosis was **wrong**.
  The mutation had silently not applied: `cargo fmt` had reformatted the
  constant, and `str.replace` returns the input unchanged when its pattern is
  absent. Applied for real it produces 78 rows against the C's 0 and **two**
  cases fail. Recorded as LESSONS #059, because a mutation that does not happen
  is indistinguishable from a gate that does not catch.

## Fixed by reading /proc/net/packet (2026-09-20)

P3 of `docs/linux-l2-plan.md`. An `AF_PACKET` socket — what `tcpdump` opens —
was the second of the two rows that measurably differed from the C on a
thirteen-descriptor fixture. It is the one that needed no decision: the table
exists, and reading it is one more parser alongside the seven `net.rs` already
had.

```
C:   9u pack  11426  0t0  ALL  type=SOCK_RAW
rs:  9u SOCK  0,9    0    11426  socket:[11426]        <- before
rs:  9u pack  11426  0t0  ALL  type=SOCK_RAW           <- after
```

lsof spends the three cells differently here than for any other family
(`dsock.c:3622`): DEVICE holds the **inode**, NODE holds the **ethernet
protocol**, and NAME is only the socket type, because a packet socket has no
address to print.

### The protocol table was transcribed, then measured

`ethernet_proto_to_str()` is 93 `#if defined(ETH_P_…)` arms. Rather than trust
a transcription, a fixture opened **one packet socket per protocol** — all 93,
plus seven values the table does not carry — and every NODE cell the C printed
for the resulting 100 rows was compared against the port's:

```
checked 100 protocols against the C, 0 disagreements
```

Three things that reading alone would have got wrong, and the case that pins
each:

| | the C | why |
|---|---|---|
| `ETH_P_LOOPBACK` → `LOOPBAC` | **7 bytes, not 8** | `Lf->iproto` is `char[IPROTOL]`, `IPROTOL == 8`, written with `"%.*s", IPROTOL - 1`. The C's own comment above that function promises "should not exceed 7 characters" and its table breaks it exactly once. |
| `0x1234` → `4660` | decimal, from a hex column | an unnamed protocol falls back to its number, and `/proc/net/packet` writes the column as `%04x` |
| `ETH_P_PPP_MP` → `PPP MP` | a **space inside the cell** | one of the C's names contains one |

The socket type has its own rule: `type=SOCK_RAW` for the seven the kernel
defines, and `type=unknown` — not `type=SOCK_unknown` — for anything else,
because the C picks the prefix on the same flag that picks the word.

### The header line is checked, not skipped

This table is read by fixed column index, and the C guards that with the
labels (`get_pack()`). A kernel that reordered the columns would otherwise be
read as if it had not — `Proto` in the `Type` slot is still a number, so it
parses, and the row comes out wrong rather than absent. The whole table is
dropped on a mismatch, as the C does; the C also prints
`WARNING: unsupported format` on stderr, which this port has no channel for
from inside a backend table read.

One asymmetry is deliberate and matches the C: an unreadable **`Type`** keeps
the row (the C reads it with `atoi()`, which cannot fail, yielding 0 and
`type=unknown`), while an unreadable **`Proto`** drops it (`strtoul` with a
full-consume guard).

### Item 24 — the kernel's name, not ours

Adding the packet parser made a second, older row reachable: a packet socket
in a *foreign* network namespace, which neither binary can resolve from
`/proc/net` and both name by falling back. Measured on five families at once:

```
3u sock … protocol: PACKET        4u sock … protocol: UNIX-STREAM
5u sock … protocol: TCP           6u sock … protocol: UDP
7u sock … protocol: NETLINK       <- still item 22
```

The fallback added for item 16 answered with `info.protocol`, which is `TCP`
and `UDP` for the two families the netns fixture held — and `unix` and
`packet` for the two it did not. The C reads `system.sockprotoname`, which is
the kernel's name for the socket's `struct proto`, so a stream AF_UNIX socket
is `UNIX-STREAM` while a dgram *and a seqpacket* one are both `UNIX`. That is
now a separate field on the table entry rather than a reuse of the protocol,
and each parser sets its own.

### What the gate gained

Two fixtures, because the capability split them:

**K(packet)** holds four packet sockets in this namespace — one per branch of
the NODE cell — and covers the `pack` row itself. `AF_PACKET` needs
`CAP_NET_RAW`, which a GitHub runner does not have, so its three cases are
**skipped there**, by name, on stderr. They are not gated in CI, and saying so
is the point of the message.

**L(userns sockets)** holds a packet socket and two AF_UNIX sockets inside
`unshare --user --map-root-user --net`, which grants `CAP_NET_RAW` *inside* the
new user namespace and so needs no privilege on the host. Its two cases are the
only ones in the harness that reach the xattr-name path at all.

**They skipped on the runner at first**, which this section originally claimed
they would not. Measured on head `195d7eb`:

```
SKIP (no unprivileged user namespaces for `unshare --user --net`):
  userns-sockets-show-the-kernels-protocol-name,
  userns-sockets-kernel-protocol-name-fields
87 cases, 0 unexplained divergence(s)
```

Ubuntu 24.04 ships `kernel.apparmor_restrict_unprivileged_userns=1`, which
blocks `unshare --user` for an unconfined binary. The differential job now
clears it on the ephemeral runner VM and probes the exact command before
running. **Measured again on head `d8e2160`, it works:**

```
kernel.apparmor_restrict_unprivileged_userns = 1
kernel.apparmor_restrict_unprivileged_userns = 0
probe OK: unprivileged user+net namespaces work, fixture L will run
[MATCH             ] userns-sockets-show-the-kernels-protocol-name
[MATCH             ] userns-sockets-kernel-protocol-name-fields
89 cases, 0 unexplained divergence(s)
```

89, up from 87: exactly the two cases fixture L contributes. **Item 24 is
gated in CI**, which matters because both of its mutants pass all 160 unit
tests. Fixtures J and K stay skipped — `unshare --net` wants real
`CAP_SYS_ADMIN` and `AF_PACKET` wants real `CAP_NET_RAW`, and a user namespace
grants neither — so the runner reaches 89 of the 95 cases this host runs, with
the other six named on stderr every time.

What decides is the harness's own `SKIP`/`MATCH` line, printed by name, and
not the step that tries to enable the capability: a step reporting success and
a gate actually running are different claims, which is the whole reason the
87 above was caught at all.

**DECISION, 2026-09-20.** Clearing that sysctl is CI relaxing a kernel security
setting, which is not a porting call, so it went to the repository's owner:
*keep it*. Recorded here and in the workflow because two other sessions are
working this tree, and a step that lowers an AppArmor restriction is exactly
the kind of thing a later reader removes on sight — silently un-gating item 24
in the process.

Every new assertion was mutated. Six against the unit tests (no truncation,
DEVICE/NODE swapped, hex instead of decimal, `type=SOCK_unknown`, no header
check, a strict `Type` parse) and each was caught by the test written for it.
Three against the differential:

| mutant | cases it kills |
|---|---|
| no 7-byte truncation | `packet-socket-row`, `packet-socket-fields` |
| packet's kernel name lowercased | the two `userns-sockets-*` cases |
| AF_UNIX loses its `-STREAM` | the two `userns-sockets-*` cases |

The second and third are worth naming: **no unit test kills them.** Reverting
the namespace fallback to `info.protocol` passes all 159 of them, because that
path needs a live foreign namespace to execute. Fixture L is the only thing in
the repository that can fail for it.

### Cost

One more `read_to_string` and one more parse per namespace, against the binary
built from the commit before this change, 25 interleaved runs of each, minimum
taken because this host's median moved by more than the effect being measured
(the same binary spanned 38–57 ms across repeats):

| | before | after | the C |
|---|---:|---:|---:|
| whole host, **no** packet sockets | 37.0 ms | 36.8 ms | 62.8 ms |
| whole host, **100** packet sockets | 35.7 ms | 35.1 ms | 45.4 ms |
| `-i` | 15.0 ms | 15.1 ms | — |

Peak RSS is **identical** in every row (7.5 MB loaded, 8.6 MB idle; meter
validated against a known 200 MB allocation at 207.7 MB). The protocol table
is a `match` over `&'static str`, so it is in the binary and allocates
nothing; a row costs the same three `String`s an AF_UNIX row costs.

### And one hole in the fuzz target, found by mutating it

`proc_net` gained `parse_packet`, and a panic planted in the row loop proved
the arm was **unreachable**: the header check wants ~60 specific bytes before a
single row is read, and a corpus grown from empty does not guess them.

```
with the header prepended     panic found in seconds
without it                    81,567 runs / 46 s, never reached
```

The target now parses the input twice — bare, which exercises the header check,
and with the real header prepended, which exercises everything behind it. A
fuzz target that cannot reach the parser it names is LESSONS #019 in a new
costume, and the only way to see it is to plant a fault and watch.

## Fixed by implementing the whole `-F` field set (2026-09-05)

Retires ledger entries `files-fields-F` and item 11, and closes items 5 and 11
of the decision table. `-F` is lsof's scripting format: everything that consumes
lsof programmatically parses this, so a missing field or a reordered stream is a
broken script, not a cosmetic difference. Bare `-F` now matches the C
byte-for-byte on every fixture, and the differential grew four cases
(`files-fields-F0`, `files-fields-Fcn`, `sockets-fields-F`,
`sockets-unix-fields-F`) to hold it there.

Found by sweeping every field letter, and several combinations, against the
oracle rather than by reading `print.c` — six of these eight would have survived
a careful read.

- **The `f` marker was unconditional.** Lsof.8 says only `p` is "always
  selected"; the C emits `f` when it is asked for. `-Fcn` yielded `p c f n` here
  and `p c n` there, so a consumer keying on `f` to start a file record saw one
  extra record per file. (Item 11.)
- **Six fields were missing outright**: `g` (pgid), `u` (uid), `G` (file flags,
  `0x<flags>;0x<per-open>`), `l` (lock), `D` (device number in hex) and the
  *empty* `a`/`l` values the C prints so every file record has the same shape.
  `D` is the **filesystem** device — for `/dev/null` the C prints the devtmpfs
  the node lives on, not the `1,3` its DEVICE column shows — which is why the
  model needed `fs_device` separately from the DEVICE cell.
- **The field order was wrong.** The C walks a fixed sequence
  (`f a l t G d D s o i k P n`, then the `T` tokens) and the `T` tokens come
  *after* the name, because `print.c` calls `print_tcptpi()` once `printname()`
  has run. lsof-rs emitted `TST=` before `n`.
- **`-F0` replaced the NUL instead of appending the NL.** The C writes the
  field's `\0` and then the set's `\n`, so a set ends `…\0\n`. Replacing it
  breaks the one thing `-F0` exists for: a consumer splitting the stream on NUL
  got the last field of one set glued to the first field of the next. The golden
  test asserted the wrong rule, which is LESSONS #017 again — a golden test pins
  what its author believed.
- **`i` and `P` are one cell under two names**, and the C picks between them with
  one discriminant (`Lf->inp_ty`): a row's NODE either *is* an inode or *is* a
  protocol. Only an internet socket takes the protocol branch — an **AF_UNIX**
  socket reports its inode, like a regular file. lsof-rs emitted `Punix` and no
  `i` for every unix socket.
- **An AF_UNIX socket's state was baked into its NAME.** The C keeps it in
  `Lf->lts` and prints it from `print_tcptpi()`, exactly as it does a TCP row's,
  so `-Fn` carries `/path type=STREAM` and the state arrives separately as
  `TST=LISTEN`. lsof-rs put `(LISTEN)` in the name, so `-F` reported it twice
  and in the wrong field.
- **`UNCONNECTED` was missing.** Every AF_UNIX row has a state; lsof-rs mapped
  only `CONNECTING`/`CONNECTED`/`DISCONNECTING` and showed nothing for the
  common `SS_UNCONNECTED`, which is what a datagram or an unconnected stream
  socket sits in. Visible in the **table** too, not just `-F`.
- **UDP carried neither queues nor state.** `/proc/net/udp` has the same
  `tx_queue:rx_queue` column as `/proc/net/tcp` and lsof reports it; a
  *connected* UDP socket also has a state, though Linux registers exactly one
  name for UDP — `ESTABLISHED` — and prints nothing for any other value
  (`build_IPstates()`).

Two selection side effects came with it, from the C's field table (`store.c`):
selecting a field also switches on the collection it needs, which is why bare
`-F` prints `TQR=`/`TQS=` with no `-T` at all. The others (`k`→nlink,
`g`/`R`→pgid/ppid, `o`→offset) are no-ops here because those values are always
gathered.

Deliberately reproduced rather than corrected: the C decides an AF_UNIX socket
is `LISTEN` with `Lf->lts.opt == __SO_ACCEPTCON` — **equality**, not a bit test —
so a socket carrying any other flag alongside `SO_ACCEPTCON` is reported by its
`St` instead. Copied as-is; a diff of the two binaries stays clean, and the unit
test says why.

## Fixed by naming anonymous inodes (2026-09-05)

Item 8 below is closed. An epoll, eventfd, pidfd or inotify fd has no
filesystem identity at all — the kernel gives it a link target of
`anon_inode:<kind>` — and lsof-rs typed those `unknown` and printed the raw
target. The C types them `a_inode`, drops the prefix, and prints the kind.

Three kinds carry an identity in `fdinfo` that the C substitutes in
(`lib/dialects/linux/dproc.c:1283-1301`), and each had to be measured rather
than guessed:

- **`[eventpoll:4,6]`** — the `tfd:` lines, which are the fds the epoll is
  watching. `fdinfo` lists them most-recent-first and the C sorts them
  ascending, so a fixture with a single registration would not have tested the
  sort. Capped at 32 with a trailing `...`, the C's `EPOLL_MAX_TFDS`.
- **`[eventfd:6]`** — `eventfd-id`. Not the counter (`eventfd-count`, 7 in the
  fixture) and not the fd number (8): three plausible readings, one right, and
  only running the C separates them.
- **`[pidfd:4242]`** — the `Pid:` line, the process the pidfd refers to.

Everything else keeps its bare kind: `inotify` prints as `inotify`, with no
brackets, because that is what the kernel wrote after the colon.

`parse_fdinfo` now returns a struct rather than a pair, since an fd's fdinfo
carries these three identities as well as the access mode and offset. Verified
against the C by a new fixture holding one of each kind at once
(`anon-inode-kinds`), and the `proc_fdinfo` fuzz target gained the invariants
that keep the NAME cell bounded and ordered: the tfd list is capped at 32 and
sorted, the `anon_inode:` prefix is always dropped, and a name that differs
from the bare kind is an enrichment of it rather than something new.

## Fixed by matching a path by what the file is (2026-09-05)

Item 14 below is closed, and item 15 is re-scoped with a much sharper reason.

lsof matches a path argument by the file's **identity** — its `(device,
inode)` — not by its name, and `+d` (one directory level) is not `+D` (the
tree). lsof-rs had one lowercased string-prefix match doing all three jobs, so
it was wrong in both directions at once. Measured against the C on one fixture:

| query | the C | lsof-rs before |
|---|---|---|
| `shallow.txt` | its fd | same |
| its **hard link** | its fd | nothing — **missed** |
| `top` (a directory) | the `cwd` row only | that plus every file under it — **invented** |
| `mid` (nobody holds it) | nothing | a file inside it — **invented** |
| `+d top` (one level) | `top` + its entries | only `top` — **missed** |
| `+D top` (recursive) | the whole tree | only `top` — **missed** |

Inventing rows is the worse half: it answers a question the user did not ask.
All six now match the C, exit codes included.

How it works: the `Backend` trait gains `identify_path`, which returns the
`(DEVICE, NODE)` of a path **rendered exactly as that backend renders a row**,
so selection is a plain equality test and the formatting stays with the code
that produces it. The CLI resolves the arguments once at startup, expanding
`+d` one level and `+D` through the tree, into `Selection::path_ids`. A backend
that cannot identify paths returns `None` and selection falls back to comparing
names — which is what the Windows backend still does, so its behaviour is
unchanged except that `+d` there now stops at one level too.

Two things this cost, both worth recording:

- ~~**The identity has to be the DEVICE cell, not `st_dev`.**~~ A row shows
  `st_rdev` for a device node and `st_dev` for everything else, so an
  `identify_path` that returned `st_dev` made `lsof /dev/null` compare `0,6`
  against the row's `1,3` — the row was found and then reported as an
  unlocated search item, exiting 1. Both then rendered through one function.
  **Corrected 2026-10-09 (item 101):** the attempt failed because it changed
  one side. Rows had no `st_dev` of their own then; once they did
  (`OpenFile::fs_device`, which `-F D` prints), comparing `st_dev` and the
  inode on both sides is the C's rule, and the DEVICE cell was wrong both
  ways: it missed a mapping the C could not `stat` (`REG 0,6`) and found a
  node on another file system with the same device number and inode.
- **Every expanded entry is a search item.** `+d dir` exits 0 when every entry
  is open and 1 when one is not — verified by adding a single unopened file to
  a directory and watching the exit status flip. The reporting is identity-based
  too, so a file queried through a hard link counts as found under its other
  name.

Item 15, the mount-point rule, is **not** implemented, and the attempt is why
the reason is now precise: naming a mount point selects everything on that
filesystem, which is a match on the **filesystem** device — but the DEVICE cell
is `st_rdev` for device nodes, so it cannot be used for that, and the model has
nowhere else to carry the filesystem. Matching on the cell listed a process's
`cwd` and `rtd` for `lsof /` that the C does not list. It was backed out rather
than shipped half-working; closing it needs `OpenFile` to carry the filesystem
device separately from the one it displays.

## Fixed by reading /proc/locks (2026-09-05)

Item 7 below — the lock character on the FD cell — is closed on Linux. `lsof`
prints `3uW` for an fd holding a whole-file write lock, and that column is the
whole answer to "who has this file locked"; lsof-rs printed `3u`.

`/proc/locks` is one table for the whole system with a pid column, so it is read
once per gather and indexed by `(pid, device, inode)`. The kernel reports only
shared-vs-exclusive and the byte range, which is exactly the four characters
Linux can produce — `W`/`w` for a write lock on the whole file or part of it,
`R`/`r` for a read lock. (The C also knows `u`/`U` and the Xenix `x`/`X`, which
no Linux kernel can report; `LockKind` deliberately does not define them rather
than defining values nothing ever produces.)

Two details that would each have produced a *wrong* lock character, which is
worse than none — it claims a process holds a lock it does not:

- A line beginning `N: -> ` is a process **blocked waiting** for that lock, not
  one holding it. Counting it would put a `W` on the waiter's fd.
- An `OFDLCK` line reports pid `-1`: an open-file-description lock belongs to
  the description, not to a process, so there is no row to attach it to.

The device in `/proc/locks` is hex (`fe:00`) where every row in the backend
renders decimal (`254,0`), so the key is converted on the way in. Verified
against the C by a new fixture holding one of each of the four characters at
once (`locks-fd-suffix`), and fuzzed by `proc_locks`, which asserts the parser
invents nothing and that every key it emits is in the shape a built row can be
looked up by. [2026-10-04: the key is numbers now, the file's own device and
inode, and a lock shows on every row the C describes, not only an fd's; see
"Fixed by building every mapping's row as the C does".]

## Fixed by reading /proc/<pid>/maps (2026-09-05)

`files-mem-rows` is no longer ledgered debt: the Linux backend emits `mem` rows,
so it MATCHes. A mapping keeps a file open exactly as an fd does, and lsof lists
both. What the C does, established by running it rather than reading it:

- One row per **distinct file**, identified by the `(device, inode)` pair from
  the maps line and not by the path — a shared object is normally mapped four or
  five times, one segment per protection, and collapses to one row.
- In **maps order** (ascending address), between the `txt` row and the numbered
  fds. The differential compares stdout byte for byte, so the order is part of
  the contract.
- The executable's own mapping is the `txt` row and is not repeated as `mem`.
- SIZE is the **file's** size from `stat`, not the mapping's length.
- A mapping whose file has been **deleted** is not a `mem` row at all: it is an
  `FdType::Deleted` (`DEL`) row carrying the device and inode from the maps
  line, with SIZE blank — there is nothing left to stat. This is the row
  `lsof | grep DEL` looks for after a package upgrade, to find the processes
  still running against the replaced shared objects. It cost a wrong first
  conclusion: `lsof -d mem` showed nothing for a deleted mapping, which looked
  like "the C skips it", until running without the filter showed the row under
  a different FD.

`mem` rows also made two things testable that were not: `files-table-with-mem`
compares the whole default table with mem rows in place, and `mappings-mem-and-del`
runs against a new fixture holding one live mapped library and one deleted while
still mapped. Both library copies have a space in the name, because a maps path
is the rest of the line and must never be split on whitespace — the `proc_maps`
fuzz target asserts that, along with "no row is invented", "every path is
absolute", "the kernel's ` (deleted)` marker never reaches a name" and "one row
per (device, inode)". 1.9M runs clean.

What the C prints and lsof-rs still does not: a mapping it cannot `stat`, and
one whose `stat` disagrees with the maps line, get a row with a
`(stat: ...)` or `(path inode=...)` name addition. lsof-rs omits such a row (row
95). This used to call that the same deliberate choice lsof-rs made for an
unreadable `/proc` link; that link has been reported since 2026-09-25.
[2026-10-04: resolved, with what else that section found; a deleted mapping
the C can `stat` after all is `mem`, and "every path is absolute" is no
longer the fuzz target's rule. See "Fixed by building every mapping's row as
the C does".]

## Fixed by rebuilding the selection engine (2026-09-05)

Item 4 below — lsof's OR-by-default list semantics — is closed. It was the
largest behavioural gap left, and it changes Windows output too.

The C's rule is a set membership test, not a chain of filters, and it lives in
seven lines (`lib/proc.c:is_file_sel`). Every file carries the set of selecters
it matched: it starts with the set its *process* matched (`lib/proc.c:178`,
`Lf->sf = Lp->sf`) and ORs in the file-level kinds it matches itself. Without
`-a` a file is listed when that set is non-empty; with `-a` the set must contain
every specified kind. `lsof-core`'s `selection::SelKinds` now models exactly
that, where before it ORed the process selecters and applied every file-level
selecter unconditionally.

Measured against the C, not inferred. The consequence nobody predicts, and the
one that proves the model: without `-a`, `lsof -d ^mem -p PID` lists the whole
host **including that PID's `mem` rows** — they inherit the PID kind even though
the fd selecter excluded them. Both binaries now agree at 11 rows, 4 of them
`mem`; adding `-a` gives 7 rows and none. Three further facts the source alone
did not settle, each measured:

- **`-d ^mem` is an inclusion.** The exclusion form sets the fd selecter's bit
  on every file it does *not* name (`lib/proc.c:223`), so on its own it selects
  the whole system minus `mem` rows rather than filtering something else.
- **`-s` is not a list option.** The C has no `SEL*` bit for socket state, so
  `-s` can only veto a row, never select one; its exclusion form is `SELEXCLF`,
  a veto that outranks even the OR.
- **A process failing its only process selecter is dropped outright**, but one
  failing *one of several* is not — it is still walked so its files can match
  file selecters (the `Selflags == SELPID` equality tests at
  `lib/proc.c:684-720`). The same asymmetry governs when a backend may skip a
  process, which is why `Selection::selects_process` had to change with it.

The gate changed shape too. `files-or-semantics-no-a` is gone: it ran a
whole-host command, and a whole-host command **cannot be gated**, because each
binary lists *itself* under a pid that differs every run — two consecutive runs
of the C do not even match each other. It is replaced by
`or-semantics-path-or-inet` and `or-semantics-path-and-inet`, which OR (and AND)
two selecters that each name exactly one fixture, so the result is two rows and
nothing on the host can drift into it. Both MATCH, stdout and exit code.

## Fixed by the renderer escaping (2026-09-04)

Item 10 below — found by the `proc_status` fuzz target, decided as the
security fix the kit's prime directive asks for — is closed. COMMAND, USER and
NAME now go through `lsof-core`'s `render::escape`, a port of the C's
`safestrprt()`/`safestrprtn()`/`safepup()`, in the table and in `-F`; the JSON
renderers, which already escaped the C0 range, now also escape DEL, the C1
controls and U+2028/U+2029. The Linux backend un-escapes the kernel's `\n` and
`\\` in `/proc/<pid>/status` so the model carries the raw comm the C reads from
`stat`, and both binaries escape the same bytes. Verified against the oracle
by four new fixtures-worth of cases (a file and two comms named with an ANSI
clear-screen, CR, space, backslash, DEL, TAB, `^A`, é and the 8-bit CSI
U+009B): `files-fd-4-hostile-name`, `files-fields-Ffn-hostile-name`,
`hostile-comm-table`, `hostile-comm-fields-Ffc`, `hostile-comm-utf8-fields-Ffc`
all MATCH byte for byte; `hostile-comm-utf8-table` is the C-DEFECT above.

Two things the oracle taught on the way, neither visible from the source:

- **COMMAND and NAME are printed by different functions.** `safestrprtn()`
  (COMMAND) has no wide-character path, so the column is always pure ASCII
  (é is `\xc3\xa9`) and a space is `\x20`; `safestrprt()` (NAME, `-F`) passes
  printable UTF-8 through in a UTF-8 locale and escapes only what
  `iswprint()` rejects. lsof-rs mirrors both (since 2026-12-26 in the
  environment's locale, 187; until then as if it were UTF-8), and the
  differential pins `LC_ALL=C.UTF-8` for both binaries.
- **`+c 0` means no cap** (`CmdLim && len > CmdLim`); lsof-rs read it as a
  cap of zero and printed an empty COMMAND column. Fixed.

Two decisions where lsof-rs is deliberately *not* the C, both safer:

- **The backslash is escaped on Unix and is text on Windows.** The C doubles
  it so `\` `n` cannot pose as a newline; on Windows every NAME is `C:\…` and
  every domain user `DOMAIN\user`, so that rule would make the common case
  unreadable to close an ambiguity `-J`/`-j` already close. `Escaper::for_host`
  is the one platform-dependent line in the renderer.
- **USER is escaped too.** The C prints it raw (`printf`). Its source is
  root-controlled (`/etc/passwd`, the SAM), so this changes no real output;
  it removes the last cell the renderer trusted.

The `render_escape` fuzz target guards the property (no control character in
any output; COMMAND pure ASCII and whitespace-free; `+c` never splits an
escape) under both styles. Its first draft repeated the `proc_status` lesson:
it checked "no partial escape" by looking for a trailing `^` or `\`, and the
fuzzer disproved that in seconds with `\n\x1e`, whose escape `\n^^` ends in
`^` legitimately (0x1e + 0x40). The invariant was rewritten as "the cut is the
escaped form of the longest input prefix that fits", which is what the C's
`break` means. 1.9M runs clean after that.

## Fixed by the gate, before it was a gate (2026-09-02)

Found on the first fixture, fixed in the same PR that landed the harness —
both backend-local to `lsof-backend-linux`:

- **SIZE/OFF for character devices and FIFOs.** The C prints the offset
  (`0t0`); lsof-rs printed the size (`0`). `st_size` of a device node or pipe
  describes nothing, so the backend now withholds it and the shared renderer
  falls through to the offset — read from `/proc/<pid>/fdinfo`'s `pos:` line,
  which the backend was already opening for `flags:`. This also makes `-o` and
  the `-F o` field real on Linux.
- **`pipe` in NAME.** The C prints `pipe`; lsof-rs printed the raw link target
  `pipe:[12047]`. The inode is already the NODE cell.

## Fixed by the fuzz targets, before they were a gate (2026-09-03)

The Linux backend's four text parsers gained cargo-fuzz targets (`proc_net`,
`proc_status`, `proc_fdinfo`, `passwd`). Run for sixty seconds each before the
CI job that runs them was written:

- **`proc_net`: a panic in the IPv6 address decoder** — within seconds.
  `parse_addr` checked the host half was 32 *bytes* and then sliced it at
  8-byte offsets; a host made of multi-byte characters passes the check and is
  sliced mid-character. Hex digits are ASCII, so anything else is now rejected
  before indexing. The kernel would never write such a line, which is exactly
  why no test had — the contract is *no panic on any input*, not on
  well-formed input. Regression tests pin the misaligned case and the
  lossy-UTF-8 shape the fuzzer produced; the reproducer replays clean.
- **`proc_status`: a wrong invariant in the target itself** — also within
  seconds. The first draft asserted the command carried no `\r`; the fuzzer
  produced `Name:PPid:\rd:Uid:` and the parser returned it verbatim, which is
  correct: the `\r` is mid-line, and the kernel escapes only `\n` and
  `\\` in `/proc/<pid>/status`. Not a parser bug. (Corrected 2026-10-17: this
  had said `lines()` splits only on `\n`; it also drops a `\r` before one, so
  a comm ending in `\r` lost it, where the C prints `ctail\r` and `-c`
  matches it. `parse_status` now splits on `\n` alone, pinned by
  `process.rs` `the_kernels_status_escaping_is_undone_nothing_else_is_touched`.) What it *is* is item 10 in
  the table below — a renderer decision this port has not made.
- `proc_fdinfo` and `passwd`: clean at 1.4 and 1.5 million cases.

## Recorded for decision — shared output, found by the Linux oracle

Each row is a difference the Linux oracle found, numbered as found; its status
says what became of it. The first rows changed what the **Windows** binary prints
too, and a later row that does says so; many are Linux-only. Matching the C is
the default answer, and a row that keeps a difference says why: a DECISION, or a
C-DEFECT not reproduced.

| # | The C | lsof-rs | Where |
|---|---|---|---|
| 1 | `(QR=0 QS=0)` | ~~`(QR=0) (QS=0)`~~ **resolved 2026-09-05** | `-T` suffix is one space-separated group; see "Fixed by measuring `-T` and the COMMAND column" above |
| 2 | `-Tq` replaces the state | ~~keeps `(ESTABLISHED)`, appends~~ **resolved 2026-09-05** | `-T`'s letters select rather than add; a bare `-T` disables, `+T` restores |
| 3 | `COMMAND` truncated to 9 | ~~not truncated~~ **resolved 2026-09-05** | default column width, plus the `+c` cut rule and the `MAXSYSCMDL` ceiling |
| 4 | list options ORed unless `-a` | ~~file-level selectors always ANDed~~ **resolved 2026-09-05** | selection engine; see "Fixed by rebuilding the selection engine" above |
| 5 | `-F` emits `g u G l D`, empty `a`/`l` | ~~omits them; `d` for `D`~~ **resolved 2026-09-05** | `-F` renderer + model; see "Fixed by implementing the whole `-F` field set" above |
| 6 | `-o` → header `OFFSET`, blank when unknown | ~~header unchanged, falls back to size~~ **resolved 2026-09-25** | renderer, both platforms; see "Fixed by measuring the SIZE/OFF column's three modes" above. The `files-offset-o` ledger entry is gone — the case MATCHes, and a stale entry would now fail the gate. |
| 7 | `8uW` — `W` marks a write lock on the fd | ~~`8u`~~ **resolved on Linux 2026-09-05** | lock column, from `/proc/locks`. Windows still shows none: `FsRtlGetNextFileLock` is kernel-mode and nothing in user mode enumerates another process's locks (`docs/known-limitations.md`). |
| 8 | `TYPE a_inode`, NAME `[eventpoll:7,9,…]` | ~~`unknown`, `anon_inode:[eventpoll]`~~ **resolved 2026-09-05** | Linux: named anon_inode kinds; see "Fixed by naming anonymous inodes" above |
| 9 | ~~a directory fd from `opendir` shows access `u`~~ an `O_PATH` directory fd shows `u`; an `opendir` one shows `r` | `r` for both until item 44, which matched the `O_PATH` one | **resolved 2026-10-03, by measurement** — see "Fixed by making `-K` a search item, and a process a task only when it has one" above. The `u` was an `O_PATH` fd, whose access mode reads as read-only. |
| 10 | non-printable bytes in a name are escaped (`safestrprt()`) | ~~printed raw~~ **resolved 2026-09-04** | renderer, both platforms. Found by the `proc_status` fuzz target: a `\r` in `Name:` survives the parser verbatim, as it must (the kernel escapes only `\n` and `\\` there), and reached the COMMAND column raw — a process named with an ANSI escape sequence drove the terminal of whoever ran lsof-rs. Closed as the C does it; see "Fixed by the renderer escaping" above. |
| 11 | `-F` emits the `f` marker only when selected (`-Fcn` → `p`, `c`, `n` lines) | ~~`f` on every file, whatever the selection~~ **resolved 2026-09-05** | `-F` renderer. Lsof.8: only `p` is "always selected". Found while writing the hostile-name `-F` cases, which select `f` explicitly (`-Ffc`, `-Ffn`) so they compare the escaping and not this. Windows `-F` output loses an `f` line per file when the selection omits it — which is the point. |
| 12 | option parsing **stops at the first non-option argument**, so `lsof FILE -iTCP:N` reads `-iTCP:N` as a second *filename*, does not find it, and exits 1; `-` or `+` alone is the first name, and `--` or `++` ends the options | ~~permutes: `-iTCP:N` is an option wherever it appears; `-` and `+` alone refused, `++` an illegal letter~~ **resolved 2026-11-19, like the C** | `lsof-cli`'s argument parser. Found by the `or-semantics-*` cases, whose first draft put the path first and diverged for this reason rather than the one they test. ~~**DECISION** — matching the C would make command lines that work today stop working, so it is recorded rather than changed alongside the selection fix.~~ Since 2026-09-25 a case held it (`options-after-a-name-are-still-options-in-lsof-rs`, ledgered and pinned). Item 34 recorded this same behaviour again as open, and is folded in here. **Resolved 2026-11-19** by the maintainer's decision to parse as the C does: see "Fixed by ending the options where the C's `GetOpt()` ends them" above (the measurements, the 15 differential cases that diverged on b761c96 and match now, `args.rs` `options_end_where_getopt_ends_them`, `mutants/argorder.toml`). A command line that put an option after a name now names that word as a file, as the C does. |
| 13 | `lsof -c ^name` **exits 1** even on a successful listing (1522 rows here), while `lsof -u ^name` exits 0 | both exit 0 | exit status. The C enters a `-c ^` value in the list it reports on and never marks it (`main.c` checks `str->f`, never `str->x`), which reads as an accident, not a design. **C-DEFECT, not reproduced — confirmed and widened 2026-09-25**: the same bookkeeping marks only the **first** matching `-c` value (`is_cmd_excl()` returns on it), and `is_nw_addr()` does the same for `-i`, so `-c py -c python` and `-iTCP:80 -iTCP` exit 1 for a process that matches both. Three ledgered cases pin the three. The reason this row used to give for `-c ^sleep -p <that sleep>` exiting 1 in both was wrong about the C: it counts that pid as located (it marks `-p` before it tests `-c ^`) and exits 1 only because of the `^` value — `-V` names the command, not the pid. See "Fixed by making every search item one" above. **Amended 2026-11-21 (row 168):** the exclusion with no name, `-c ^`, which lsof-rs had refused, is entered now, and is the one `-c ^` it reports as the C does (`command not located: `, exit 1): it excludes every command, so nothing can be located by command. A named one stays as above. **Amended 2026-11-21 (a value given twice):** the plainest instance of the first-match rule, measured after a review took it for an unrecorded difference: `lsof -c python -c python -a -p PID` lists the process and exits 1 in the C (`lsof_select_process()` enters both values, `lib/lsof.c:143-215`; `is_cmd_excl()` marks the first and returns, `lib/proc.c:531-538`), saying under `-V` `command not located: python`, once for each entry past the first; two regular expressions that both match do the same (`-c /py/ -c /py/`: `no command found for regex: py`, `lib/proc.c:541-548`), and a name beside a regular expression that matches the same process leaves the expression unlocated, the names' loop coming first. lsof-rs marks every value the process matches and exits 0, by this row's decision; following the C here would be reversing the row, for `-c ^x` and the `-i` twin with it. Nothing else differs for a search item given twice: `-p`, `-g` and `-u` values and `-d` entries given twice are entered once by the C (`lib/lsof.c:1077-1081, 1150-1158`; `arg.c:817`), an `-i` specification given twice is reported once (`lib/lsof.c:523-538`), and a path given twice is two search items in both, the second `no file use located`, exit 1 in both. Ledgered, pinned: `search-c-given-twice-in-the-c`, `search-c-regex-given-twice-in-the-c`; matching: `search-p-g-u-d-given-twice-are-entered-once`, `search-path-given-twice-is-two-items`. |
| 14 | a **path argument matches by `(device, inode)`**, and `+d` is one directory level where `+D` is the tree | ~~one lowercased string-prefix match for all three~~ **resolved 2026-09-05** | see "Fixed by matching a path by what the file is" above |
| 15 | naming a **mount point** selects every file on the filesystem mounted there (Lsof.8: "it matches a mounted\-on directory name reported by `mount(8)`") | ~~matches only the mount point itself, so it **under-reports**~~ **resolved 2026-09-07** | Waited for `OpenFile::fs_device`, since the DEVICE cell is `st_rdev` for a device node and matching on it over-reported. Also brought `-f`/`+f` and the block-device mount source; see "Fixed by reading the mount table" above. |
| 16 | a socket in **another network namespace** shows `sock` / `protocol: TCP`, with the OFFSET rather than a size | ~~`SOCK` / `socket:[14902]`, and a size~~ **resolved 2026-09-12** | see "Fixed by asking the socket's own namespace" above. This entry's stated cause was **wrong**: it said the C reads the target's own `/proc/<pid>/net/*`, and framed the fix as a cost-model change. The C reads the `system.sockprotoname` extended attribute instead (`dsock.c`), which is why it prints a protocol and no address. Reading the namespace's own table reaches the same answer in safe, dependency-free Rust; measured cost is **+1.0 ms** on `lsof -i` and **+0.8 ms** whole-host on a two-namespace host, and nothing at all where every socket resolves locally. **Superseded 2026-10-30** (item 22): lsof-rs now reads the xattr as the C does, for this row and every socket no table of its own namespace lists, and reads no other namespace's tables. |
| 17 | the NAME cell shows **the name you asked about**: `lsof /a/hard.txt` prints `hard.txt` for an fd the process opened as `f.txt` | ~~prints the name the process actually opened~~ **resolved 2026-10-18: the name asked about** | see "Fixed by naming a located row by its search item, as the C binds it, and printing a numeric owner as the C does" above. Was a **DECISION** (printing what the process opened, and not the C's binding, which makes the exit status depend on which name a row is bound to); reversed by the maintainer on 2026-10-18, with row 139, whose mechanism it is. Two names for one inode are two items of which a row locates one, the last given unless a colliding item heads the C's bucket, and `-V` reports the other, exit 1, as the C does (measured). Pinned by `path-bare-hardlink` and `path-a-file-and-its-hard-link-*`. |
| 18 | on Linux each **task is a process entry of its own** — it repeats the whole file set and the table grows `TID`/`TASKCMD` columns — and the C lists them **whenever nothing else is selected**; `-K` forces it on, `-K i` off | ~~lists processes only; `-K` opts in, and the two columns do not exist~~ **resolved 2026-09-07** | see "Fixed by listing tasks the way the C decides to" above. This entry's own wording was **wrong**: it said the C lists threads "by default", full stop. It does not — give it any selector at all (`-p`, `-u`, `-c`, `-i`, `-d`, a path) and tasks disappear, columns included. The whole-host row count that made the claim (1052 vs 261) was consistent with either reading, which is why writing the ledger from one measurement is not enough. |
| 19 | a path argument that cannot be `stat()`ed is reported and **dropped**, and if NO argument survived the run exits before listing anything; `-Q` mutes both the message and the status | ~~reported exit 1 but still printed what the other selectors matched, and `-Q` muted only the message~~ **resolved 2026-09-12** | see "Fixed by making the search-item contract the C's" above. This entry was also imprecise: it said the failure is fatal full stop. It is fatal only when EVERY path argument fails — `lsof /a/real/file /nope` prints the first file's rows and exits 1, and lsof-rs already matched there. |
| 20 | a bare path argument alongside `+d`/`+D` makes the C **silently lose the expansion's entries**, keeping only the directory itself | ~~both are listed~~ **resolved 2026-11-19, like the C**: after a path `+d` and `DIR` are names, and DIR is listed alone | `lsof +d DIR` prints `DIR` and its open entries; `lsof ANY_PATH +d DIR` prints `DIR` alone. Measured 2026-09-12 on a directory with one open entry (1 row vs 0) and again on fixture A (4 entry rows lost), with an existing, readable bare path — so it is not about the stat failure that found it. A correct result is dropped because of an unrelated argument. ~~**C-DEFECT**, not reproduced~~ **re-diagnosed 2026-10-04: item 12, not a defect.** The C ends its options at the first name, so in `lsof ANY_PATH +d DIR` the words `+d` and `DIR` are two more path arguments: `+d` a status error, `DIR` a plain directory, whose entries are no search items. With `+d` first the C expands DIR. See "Fixed by spelling paths as the C's `Readlink()` does" above. Since 2026-11-19 lsof-rs reads them so too (row 12). |
| 21 | `-c`, `-u` and `-g` are **search items**: a value that matches nothing exits 1, and `-V` says `command not located:` / `no user use located:` etc. | ~~they select, but never counted as unlocated, so the run exits 0~~ **resolved 2026-09-25** | every one of the C's ten `not located` messages audited; `-c`, `-u`, `-g`, `-p ^`, each `-i` specification and the order of the lines fixed, `-s` and `-K` recorded as items 32 and 33. See "Fixed by making every search item one" above. |
| 22 | a socket family with **no `/proc/net` table at all** is still named: `protocol: AF_VSOCK` (and, measured 2026-10-04, a ping socket never bound, connected or sent on, `protocol: PING`, and an unbound netlink socket `protocol: NETLINK`, each TYPE `sock` with SIZE/OFF `0t0`; a ping socket that has been used is in `/proc/net/icmp` and is an `icmp` row, row 159) | ~~`SOCK` / `socket:[3467]`, SIZE/OFF `0`~~ **resolved 2026-10-30** | the C's `system.sockprotoname` xattr names any socket, table or no table; item 16's namespace fallback could only name families that have one. **Wider than one family, measured 2026-09-25:** a TCP socket that is bound but neither listening nor connected is in no `/proc/net` table either, so the C names it `sock … protocol: TCP`. **Measured 2026-10-17:** an unbound UDP or UDP-Lite socket is in no table either (`protocol: UDP` / `protocol: UDP-Lite`, `-F t` `tsock`), own namespace and foreign. **Resolved 2026-10-30 (Batch A), on the maintainer's decision that day to take a dependency rather than `unsafe` FFI:** the Linux backend makes `getxattr(2)` through `rustix` (=1.1.5, `fs`; since 2026-11-06 also `net`, for item 56's `NETLINK_SOCK_DIAG`) and keeps `#![forbid(unsafe_code)]`. Measured with strace: the C calls `getxattr("/proc/PID/fd/N", "system.sockprotoname", buf, 4086)` from its own process, for every socket fd whose inode no table of its own namespace lists, unless `-X` (`dsock.c:4145-4166`); it reads no other namespace's tables, so every socket of another network namespace is named this way too, and `can't identify protocol` is what a failed call prints. lsof-rs now does the same and no longer reads the owner's `/proc/PID/net` (item 16's fallback, which gave the same names for the families it could, is gone with its `kernel_proto` table). One difference, deliberate and invisible in output: the link is first opened `O_PATH` and the attribute read through `/proc/self/fd/K` only if that pinned descriptor's own link reads `socket:[inode]`, the socket the link named; the kernel spells that link from the dentry and asks no file system, so a descriptor its owner swapped meanwhile for a file on a FUSE file system that does not answer is never asked (THREAT-MODEL); the C asks the link itself. **Corrected 2026-10-30 (Batch A's review):** the check had been an `fstat` of the pinned descriptor, which FUSE answers: measured with `fuse_hang.py --mode hold`, a pinned descriptor on its root held that `fstat` (`GETATTR … HELD`); the `readlink` returns at once and the server is asked nothing (`net.rs` `a_swapped_in_fuse_file_is_never_asked`, root only; mutant `xattr-identity-by-fstat`). Residual: the `O_PATH` open follows the link, and a file system that revalidates a dentry on open (NFS's `d_weak_revalidate`) may be asked there; the unbounded `stat` of every fd link both binaries make before this asks every file system anyway. Measured on this host in both, own namespace and a foreign user+network one: `protocol: NETLINK`, `UDP`, `UDP-Lite`, `TCP` (bound and unbound), `AF_VSOCK`, `PING`, `UNIX-STREAM`, `PACKET`, and `-X`'s string; fixtures NLK and NSX, and UDPL's `udplite-socket-unbound`, whose ledger entry is gone. **Corrected 2026-11-21 (row 159):** this row measured a ping socket never used, the only state in which no table lists one; a bound or connected one the C reads from `/proc/net/icmp`, which lsof-rs did not read and printed `protocol: PING` for too. Read now, as the C reads it. |
| 23 | an **AF_PACKET** socket is a `pack` row: the inode in DEVICE, the ethernet protocol in NODE, `type=SOCK_RAW` as the whole NAME | ~~`SOCK` / `socket:[11426]`, with a size~~ **resolved 2026-09-20** | see "Fixed by reading /proc/net/packet" above |
| 24 | a socket named through the **`system.sockprotoname` xattr** reports the KERNEL's name for it, which is not the family: `UNIX-STREAM`, `UNIX`, `PACKET` | ~~`unix`, `unix`, `packet`~~ **resolved 2026-09-20** | a latent defect in item 16's fix, which answered with the port's own `info.protocol`. That is right for TCP and UDP, where the two strings coincide, and wrong for the two families where they do not — and the netns fixture held only a TCP listener, so nothing measured it. Found while adding the packet fixture, because the same code path names a packet socket in a foreign namespace. |
| 25 | `-X` does **not** skip TCP and UDP files — it degrades them to `sock … can't identify protocol (-X specified)` | ~~option unsupported~~ **resolved 2026-09-20** | see "Fixed by measuring the five small options" above |
| 26 | a `+d`/`+D` expansion **skips a symbolic link** unless `-x`/`-x l`, and skips an entry on another file system unless `-x`/`-x f` | ~~followed every link, and never checked the device~~ **resolved 2026-09-20** | a live over-report, not a missing feature: `+d DIR` selected a file that only a link inside DIR pointed at. `identify_path` (since replaced by `identify_stat`, item 101) used `metadata()`, which follows. |
| 27 | `-e <fs>` means **do not `stat`**: the row keeps name, flags and offset and loses access, TYPE, DEVICE, size, inode and link count, gaining ` (-e <fs>)` | ~~option unsupported~~ **resolved 2026-09-20** | most of what `-e` prints as `UNKN*`, closed by a deterministic trigger. The mapped-file half is item 40. An unreadable link was never `UNKN*`: it is TYPE `unknown`, reported with its errno since 2026-09-25 |
| 28 | `-N` is a **search item** like `-i`: it ORs with other selecters, and the run exits 1 unless an NFS file was located | ~~option unsupported~~ **resolved 2026-09-20** (negative path) | the positive path has no oracle here — see above |
| 29 | `-Z` is gated on `is_selinux_enabled()`, a **mounted-selinuxfs** test, and prints `-Z limited to SELinux` with exit 1 where it is not | ~~option unsupported~~ **gate resolved 2026-09-20; the CONTEXT column is DEBT, deliberately** | `print.c:902` puts CONTEXT among the process columns with a grown width, and no host here has SELinux enabled, so its position cannot be observed. lsof-rs refuses loudly rather than guessing a layout. The C refuses `-Z` where it reads it, takes the next word as its value (`--` aside), and reads on; lsof-rs had refused it once every option was read, so what an option after it said came first (measured 2026-10-09, item 94's review: `-Z -S 0` added `WARNING: -S time (0) changed to 2` before the refusal). **Since 2026-10-30 (Batch A's review, row 114)** the parse refuses it where it stands, takes the word as the C does and prints the refusal before any later line the parse prints: `-Z -S 0`, `-Z -b +d /tmp`, `-Z +d /nonexist`, `-Zx -S 0`, `-S 0 -Z`, `-Z -i` and `-i -Z` match the C's stderr line for line (measured); `+d /nonexist -Z` still stops at the `+d` (row 83). Exit 1 in all; stderr only. Since 2026-10-17 (item 110) the gate reads the mount table's types alone, as text, and examines no mount (`Backend::has_mount_type`, a scan of the third field through the same capped read), so `-i -Z`, which reads no table in the C, reads none here either (pinned since the item's review by `mount_stat_audit.py`'s `-Z` list, by `bounded_calls.rs` `inet_alone_and_an_exempt_mount_ask_nothing_of_it`, where `-Z` asks a mount that never answers nothing, and by the mutant `z-reads-the-stated-table`); `+d D -Z` prints the table's lines (read at the `+d`, as the C reads them there) before the refusal, and `-Z +d D` too, where the C prints its `-Z limited to SELinux` first. **Amended 2026-10-17 (item 91):** on a host with SELinux enabled the C's default JSON adds `security_context` to every process object (`print.c:2062-2071`, `main.c:75-81`), which lsof-rs, reading no context, cannot; not measurable here (`lsof -J -Z` gives `-Z limited to SELinux`). |
| 30 | whole-host **peak RSS** was ~2.9x the C and grew with the host (9.8 MB against 29.0 MB at 1075 processes) | ~~2.9x and growing~~ **resolved 2026-09-24: 0.84x, 0.85x, 0.87x of the C at 76, 575 and 1075 processes** | **The cause recorded here in P5 was wrong.** It said the C streams each row and forgets it, and that closing the gap meant a streaming redesign of the `Backend` seam. It never read the C, which does not stream: `main.c` gathers every process into `Lproc[]` (`gather_proc_info()`, line 1343), `qsort`s it (1365) and only then prints and frees (1515–1522) — LESSONS #038's "only the oracle knows", ignored by the entry that closed P5. Both programs hold every row. A heap profile (massif, 1079 processes) put the real cost in three places, and none needed a redesign: the renderer held the table **three times** — the rows, a `Vec<Vec<String>>` of every cell (7 MB of `String` headers alone), and the whole output as one `String` — fixed by sizing the columns in one pass and writing each line in a second (22.95 → 8.57 MB); each process's `Vec<OpenFile>` kept its growth slack for the whole run (13.8 MB of capacity for 5.9 MB of rows) — trimmed after the walk (29.5 → 25.3 MB); and every row carried a 136-byte `SocketInfo` inline, used by about one row in eighteen — boxed, `OpenFile` 320 → 192 bytes (25.3 → 23.0 MB). Output byte-identical. The resource gate's whole-host ceiling drops from 3.50x to 1.30x. |
| 31 | a selected process with **no readable files** (a zombie) is **not listed**: `lsof -p <zombie>` prints nothing and exits 1, and `-V` says `lsof: process ID not located: <pid>` | ~~prints a bare `unk unknown` row and exits 0~~ **resolved 2026-09-25** | the C skips a process in state `Z` but still walks its tasks; lsof-rs now does both, and reads a task's mapped files from the task. See "Fixed by not listing zombies" above. |
| 32 | `-s TCP:<state>` is a **search item** (`TCP state not located: X`); an unknown state or protocol is fatal (`unknown TCP state name: X`, `unknown -s protocol: "x"`); and on Linux the TCP list tests every TCP **and UDP** socket by the kernel's number, UDP's being `CLOSE` or `ESTABLISHED`, and nothing else | ~~none of the three: any text accepted, the last `-s` kept, and `-sTCP:…` drops every non-TCP socket~~ **resolved 2026-09-25** | see "Fixed by making `-s` the C's state filter" above. This row had said a TCP filter "leaves UDP and unix sockets alone": **wrong about UDP**, which it filters, and corrected by measuring before the fix. The C's own defect is not copied: every `-s UDP:<state>` segfaults it (ledgered, `states-udp-names-crash-the-c`), and lsof-rs refuses the value. |
| 33 | `-K` is a search item (`no tasks located`), and `-K -a -p <a single-threaded process>` lists **nothing** — the main process is entered as a task only when it has one of its own (`dproc.c`: `Fand && ht && pidts`) | ~~lists the process's own rows and exits 0~~ **resolved 2026-10-03** | see "Fixed by making `-K` a search item, and a process a task only when it has one" above. `-t` under `-K` was wrong with it, and is fixed with it. |
| 34 | ~~option parsing stops at the first file name~~ | — | **a duplicate of item 12**, recorded 2026-09-25 by an audit that had not read the table it was adding to. Folded into 12, which now has the case this row said was missing. |
| 35 | every column is **right-aligned** but COMMAND and TASKCMD (`print.c`: `" %*s"`), FD is the descriptor right-aligned plus its access and lock characters, and NAME follows one space unpadded | ~~USER, FD, TYPE, DEVICE and NODE left-aligned~~ **resolved 2026-09-26** | see "Fixed by laying the table out as `print.c` does" above. The item named four of the five columns. Every case now compares whitespace, and that found one more difference, a space after every packet-socket NAME. |
| 36 | a UID with no password entry, or any UID under `-l`: no `-F L` field, the number eight wide in USER, and `lsof: no pwd entry for UID N` on stderr | ~~prints `L<uid>`, and a bare number~~ **resolved 2026-09-26**; ~~the stderr line~~ **resolved 2026-10-30** | the table and `-F` matched since 2026-09-26 (measured with UID 65000 and with `-l`). The stderr line, measured 2026-10-30 with UID 65000 and fixture W's WB (3000000000): the C's `printuid()` writes it each time it is asked about an owner it has no entry for — it caches the names it finds and nothing else — and it is asked twice per table row (sizing USER, `print.c:937`, then printing it, `:941`, every sizing call before any printing one), once per `-F` process set when `L` is selected (`:2224`), once per `-J` process and once per `-j` line (`:2088`); never under `-l` (`Futol`), `-w` or `-t` (`Fwarn`, which `+w` clears again), and `-t` prints no USER. lsof-rs writes the same lines in the same order. ~~All of them before the listing, where the C's interleave with a stdout it buffers: the same bytes and the same count on each stream; on a merged stream (`lsof >file 2>&1`) the two differed once stdout passed its stdio buffer (Batch A's review, 2026-10-30: `lsof -u 65016,0 >file 2>&1` put 8 at lines 1-8 and 8 at 384-391, mid-line, where lsof-rs put all at lines 1-16); not emulated, by decision.~~ **Resolved 2026-11-20, like the C** (row 39's review): each line is written where the C's `printuid()` writes it, as the writer asks the login (`main.rs`'s `printuid`), unbuffered, while the listing waits in glibc's stdout buffer (`lsof-cli/src/stdio.rs`, since 2026-11-18), so a merged stream is the C's: measured with 60 processes of uid 65000, `-u 65000 >file 2>&1` is the C's file byte for byte for the table (960 lines of warning, 67,862 bytes), `-F pL`, `-j` and `-F pLn0`; the base commit's differed for the table, `-j` and `-F pLn0`. A stderr write that fails no longer ends the listing (exit 101 before the first row, found by the review): it is ignored, as the C's unchecked `fprintf(stderr)`; a stderr whose reader has gone had exited 141, and since 2026-11-18 kills the run with `SIGPIPE` where the signal was inherited at its default, as it kills the C, and is ignored where it was ignored or blocked (`lsof_core::safefs::write_stderr`, `lsof-sigpipe`; `tests/stdout_errors.rs`). **Stdout, 2026-11-18**: lsof-rs had exited 141 at its first failed write whatever the disposition, and on a full disk said `lsof: write error` and exited 1; it now writes as the C writes, the C's status and silence in each case (see "Fixed by making `-r` operate like the C"). Linux only: Windows has no uid. |
| 37 | under `-w`, and so under `-t` (which sets it), the rows for files that cannot be read are never made, so a process whose every file is unreadable is not listed — yet still located: `lsof -t -p 1` prints nothing on this host, and exits 0 | ~~the blank row, and `-t` prints the pid~~ **resolved 2026-09-25** | see "Fixed by reporting what could not be read" above. The fast path still skips the file walk; it asks whether one link reads. |
| 38 | `-c /regex/[bix]` is a POSIX regular expression (`regcomp()`, extended unless `b`), and `-i` takes host names (`@localhost`, `gethostbyname2()`) and service names (`:http`, `getservbyname()`) | ~~refused, with an error~~ the same: the expression read by glibc's grammar and run by the `regex` crate, a host name from the hosts file by glibc's `files` rules and then from the system's resolver, a service name from the services file | **resolved 2026-11-11, like the C** but for what is left — see "Fixed by `-c /regex/` and `-i`'s host and service names" above; the owner's decision ("Add regex crate. For `-i` match what the original version did"). Measured: 336,840 expressions exhaustively and 1.1 million at random against glibc's `regcomp()`/`regexec()`, 13,800 hosts and services lookups and 4,354 numeric names against `gethostbyname2()`/`getservbyname()`, 189 command lines against the C. **C-DEFECT, not reproduced**: the C frees an `-i` argument once for each address a host name gave it and aborts (`double free`), on `-i @localhost` wherever `multi on` gives it two. **Reviewed 2026-11-11** ("The review's fixes" there): the reader no longer recurses on a run of `$` (the C dies on 70,000, SIGSEGV); an expression's cost is bounded before the engine sees it (60,000 `\W` under `i` took 20 s and 2.5 GB) and its program at 8 MiB, which takes `.{20000}`, `[[:graph:]]{1,255}` and `[[:alpha:]]{300}`; a hosts or services file is read in bounded lines and only if it is a regular file; nsswitch.conf is read and walked by glibc's rules, with `files dns` where it gives hosts no line, and `services:` followed; `RESOLV_HOST_CONF` is read; `(a)|\1` is glibc's `Invalid back reference`; the C's second double free (`-i TCP:22,1x`) is ledgered. **Resolved 2026-11-19, like the C** — see "Fixed by matching a back-reference, and expressions past the `regex` crate's bounds" above: a back-reference is matched (lsof-rs's own engine, by every binding of the groups, with glibc's reading of a group nested in a repetition; where glibc's search misses a match, finds one that is not there or dies of SIGSEGV, C-DEFECTs, not reproduced, pinned; reviewed 2026-11-20: every start searched in turns, so the reviews' cases are answered as glibc answers them, and `towupper()`'s simple mapping under `i`), and an expression past the crate's bounds (a program past 8 MiB, 64 large classes, 65,536 characters) is answered by that engine. **Resolved 2027-01-01, like the C:** the expression and the command are read in the locale's charset ("Fixed by reading `-c /regex/` in the locale" above, with what is left there). **Left**: `^`/`$` beside a newline and six characters' case, under plain UTF-8, are the crate's; an expression 100 deep, or of more than 262,144 nodes, is too big; a search with a back-reference past 4,194,304 steps or 32 MiB a command is taken as no match (measured: none of the reviews' cases; 3 of 9,000 random expressions of three to nine groups named in random order against 63 bytes, each with no match; 60 of 6,000 repetitions and runs of groups each named again against names of 14 to 63 bytes, 2 of them with a match glibc finds in 0.09 and 0.53 s), and so is a command past 1,024 bytes in the own engine; a name the hosts file holds in one family is not asked of DNS for the other; a service, like a login (39), comes from its file or not at all; a line past 1 MiB of those files is passed over; nscd is not asked. History: recorded 2026-09-25 as a refusal that replaced a silent wrong answer (`-c /re/` was a literal that matched nothing, `-i:http` every Internet file); amended 2026-10-17 (item 112), when `-i` was read in the C's grammar and each name refused in words of lsof-rs's own (`host names are not resolved`, `service names are not resolved`), which are gone. |
| 39 | `-u <name>` resolves through NSS (`getpwnam(3)`), and USER through `getpwuid(3)` | ~~reads `/etc/passwd` only, and only where `/etc/nsswitch.conf` has glibc read it, so an LDAP/SSSD account cannot be named — its UID can~~ the same: glibc's `getpwnam_r()` and `getpwuid_r()`, through the workspace's own crate `lsof-getpw` | **resolved 2026-11-20, like the C** — see "Fixed by asking the C library for accounts, like the C" above. The owner chose an isolated crate holding the one audited `unsafe` boundary (three blocks), outside the three `forbid(unsafe_code)` crates, with no third-party crate added (`libc =0.2.190`, already in the lock). Every source nsswitch.conf names answers now, as for the C: measured with Hesiod (`libnss_hesiod`, served by the differential's own name server), whose account 65010 `hsjohn` lsof-rs printed as `65010` with `no pwd entry` and could not name with `-u`, and the queries each binary sends are the C's (`-u` asks twice, `arg.c:2030` and `lsof.c:1220`); with `passwd: compat` and `passwd_compat: files`, whose `+` lines the file's own reader could not follow; nscd, where it runs, is asked by glibc as for the C (not measured: none runs here). **Kept from the reader, deliberately**: glibc is not asked where nsswitch.conf's `passwd:` lists no source or opens with an action (glibc reads past a heap block there, valgrind; the C survives as the heap allows and finds nothing, and died printing USER in some runs) nor, under `compat`, where `netgroup:` or `passwd_compat:` lists no source or opens with an action (the same read, through `innetgr()` for a `+@group` line) or `passwd_compat:` names `compat` too (glibc recurses until the stack is gone: the C dies, SIGSEGV, ledgered `nss-compat-asking-itself-crashes-the-c`), on any line for the three; there, under miri, and where glibc's answer does not fit in 16 MiB, lsof-rs reads the password file itself as it did before, with the answer recorded under 2026-11-11 here before. **Since the review (2026-11-20)**: an owner's login is asked as often as the C asks it, where it asks it, a reader that goes away stopping it (counted under strace, equal; a source that never answers costs 4.0 s a nameless table row in both); a `-u` login whose second `getpwnam()` fails ends the run at once, as the C's `Error()` (`nss-hesiod-login-lost-at-the-second-lookup-ends-the-run`); `netgroup:` and `passwd_compat:` with no source are guarded under `compat` too (an invalid read the review found), on every line, not the last alone. **Left**: nsswitch.conf is read once a run for the guard, where glibc reads it again when it changes; a duplicate `passwd_compat:` line naming `compat` and then `files` is read as with no NIS where glibc follows the second; FreeBSD asks its libc the same way, not measured against the C there. |
| 40 | `-e <fs>` exempts **mapped files** too: each `mem` row under it is `UNKNmem` (a deleted one `UNKNdel`), built from the maps line alone, never `stat`ed | ~~stats the mapped file and prints `REG`~~ **resolved 2026-10-04** | see "Fixed by building every mapping's row as the C does" above. Found 2026-09-25, measured with `-e /`, by the coverage ledger's `UNKN*` waiver, which had given another reason for it; the cwd/rtd/txt/fd half of `-e` had matched since 2026-09-20. |
| 41 | `-L` **disables** the NLINK column (the default) and takes no number (`no number may follow -L`); `+L` enables it, and `+L <n>` enables it and selects files with fewer than `n` links | ~~`-L` **shows** the column, and a bare `+L` is refused~~ **resolved 2026-09-26** | see "Fixed by reading every option the way getopt offers it" above. Windows changed with it: its smoke case now asserts the C's reading. |
| 42 | `+L1` selects only files whose link count `stat` recorded and found below 1 (`dnode.c`: `SB_NLINK && nlink < Nlink`). ~~A socket's inode reports 1~~ A socket never has a count: `process_proc_node()` hands it to `process_proc_sock()` first | ~~a row whose count lsof-rs never read passes the filter~~ **resolved 2026-09-26** | see "Fixed by reading every option the way getopt offers it" above. The reason this row first gave was wrong, and `+L2` shows it: no socket is selected there either. |
| 43 | `-F` takes its field list as the **next word** too: `lsof -F pL -p P` prints `p` and `L` | ~~reads `pL` as a file name~~ **resolved 2026-09-26** | see "Fixed by reading every option the way getopt offers it" above: `-L`, `-f`, `-r` and `-x` had the same gap, `-F` refused no letter, and a `+` word was never a cluster. |
| 44 | an `O_PATH` fd's access letter is `u`: `dnode.c` takes it from the fd link's own mode (`l->st_mode & (S_IRUSR \| S_IWUSR)`), which is 0 for `O_PATH`, and reads neither-bit as read/write | ~~`r`, from fdinfo's flags (`O_RDONLY` is 0 too)~~ **resolved 2026-09-28** | found 2026-09-26 comparing `+L` tables across the host: this session's harness holds an `O_PATH \| O_DIRECTORY` fd. See "Fixed by reading the access letter as the kernel sets it, and naming the file flags" above: access mode 3 is `u` too, where lsof-rs printed no letter. |
| 45 | `-X` **toggles** (`Fxopt = Fxopt ? 0 : 1`), so `-X -X` is off: `lsof -X -X -i` lists the Internet files | ~~sets it: `-X -X -i` is refused~~ **resolved 2026-09-26** | see "Fixed by making `-X` a toggle and printing `-F r`" above. |
| 46 | `-f[gG]` and `+f[gG]` are the file-flags option: `+fg` adds a FILE-FLAG column (`W,LG,CX`), `+fG` the same in hex (`0x88001;0x0`), and `-fg` clears it, so `-F -fg` drops the `G` field while `-fg -F` keeps it (the default set sets it again). `-f` with a value does not force path arguments | ~~refuses any value of `-f` or `+f`, attached or the next word: `unsupported kernel file structure selection: g`~~ **resolved 2026-09-28** | see "Fixed by reading the access letter as the kernel sets it, and naming the file flags" above. Windows records no flags and refuses `g` and `G`, as a C dialect without them does. |
| 47 | `-F r` prints the raw device number of a device node as `0x<hex>` (`r0x103` for `/dev/null`); the default set leaves it out, "for compatibility" | ~~accepts the letter and prints nothing~~ **resolved 2026-09-26** | see "Fixed by making `-X` a toggle and printing `-F r`" above. Windows has no such number and prints none. |
| 48 | a mapped **device** file (a `mem` row, as a GPU driver maps one) is typed from its `stat`: `CHR`, with the device's number in DEVICE and `r` | ~~types every live mapping `REG`, with the filesystem's device~~ **resolved 2026-10-04** | see "Fixed by building every mapping's row as the C does" above. Found 2026-09-26 by reading `maps.rs` while adding `r`; measured on `/dev/zero` (`CHR`) and `/dev/loop0` (`BLK`), which this host can map after all. |
| 49 | an empty item in a `-p` list is PID 0: `-p ,`, `-p ,1` and `-p 1,,1` report `process ID not located: 0` and exit 1, while a trailing comma (`-p 1,`) is ignored | ~~drops every empty item, so `-p ,` lists the whole host~~ **resolved 2026-10-03** | see "Fixed by reading list options as the C reads them, and refusing `-a` with nothing to AND" above. The same reader takes `-g`, and only a comma separates: lsof-rs had split at spaces too. |
| 50 | `-a` with **nothing to AND** is a usage error: a bare `-a`, `-a -K i`, `-a -p ^N` (only exclusions) print `no select options to AND via -a` and the usage, and exit 1 (`main.c`: `if (Selflags == 0) { if (Fand) …`) | ~~lists the whole host and exits 0~~ **resolved 2026-10-03** | see "Fixed by reading list options as the C reads them, and refusing `-a` with nothing to AND" above. |
| 51 | repeated `-d` options **add up** (`enter_fd()` extends `Fdl`): `-d 3 -d 4` selects both, `-d ^cwd -d ^rtd` excludes both. An include and an exclude in one run are refused, within a list or across two: `exclude in an include -d list: ^4`, `include in an exclude -d list: mem`, exit 1 | ~~keeps only the last `-d`, and accepts a mixed list~~ **resolved 2026-10-03** | see "Fixed by reading list options as the C reads them, and refusing `-a` with nothing to AND" above. Wider than this row said: an empty item enters nothing, a range needs low < high, and the names are the C's table, `fd` included, which lsof-rs had refused. |
| 52 | `-V` reports unlocated **file arguments last given first** (`arg.c` prepends each to `Sfile`), and a `+d`/`+D` expansion in reverse, the directory itself last | ~~in the order given~~ **resolved 2026-10-04** | see "Fixed by reporting what was not located as the C reports it" above. Found 2026-10-03 by the item 33 review sweep. |
| 53 | `-V` **under `-Q`** still prints every `not located` line: `-Q` clears `FsearchErr`, which changes only the exit status (`lsof -V -Q -p 3999999` prints the line and exits 0) | ~~prints nothing (`verbose && !quiet`)~~ **resolved 2026-10-04** | see "Fixed by reporting what was not located as the C reports it" above. Item 19's "`-Q` mutes the message" is the `stat` error on stderr, not these. |
| 54 | under `-r` the `not located` report comes **once, after the repeat loop** — so never under `-r`, which ends only on a signal | ~~after every cycle: `lsof -V -r 1 -p 3999999` prints the line before each `=======`~~ **resolved 2026-10-04** | see "Fixed by reporting what was not located as the C reports it" above. **Amended 2026-11-14 (152):** a loop that ends by itself, after `-r`'s count or at `+r`'s idle cycle, reports once after it, of the items no cycle located (cases `repeat-verbose-after-the-loop`, `repeat-plus-r-verbose-nothing`). |
| 55 | a process's **owner** (USER, `-u`, `-F u`) is the owner of `/proc/<pid>` (`dproc.c`: `uid = sb.st_uid` after `stat()`), which the kernel sets to the **effective** uid, dumpable or not | ~~the **real** uid, the first field of `Uid:` in `status`~~ **resolved 2026-10-03** | see "Fixed by taking the owner from the effective uid, and finding a file by what it is" above. This row's "of a dumpable process" was too narrow: `task_dump_owner()` gives a world-readable directory the effective uid either way. |
| 56 | on Linux `-E`/`+E` **name endpoints** (a pipe's `PID,cmd,FDmode`, a unix socket's, a TCP connection to the same host's), and under `-a` they keep reading the processes `-a` excluded (`process_id()`: `if (!FeptE) return (1);`), so those processes' files still locate search items: `-i`, a file name, and `-K` through any task on the host. `lsof -V -E -K -a -p P`, P single-threaded, prints nothing and exits 0 | ~~accepted and ignored on Linux: no endpoint names, and an excluded process locates nothing~~ names a pipe's, a named FIFO's, a UNIX socket's, a pseudoterminal's, an eventfd's, a POSIX message queue's and a local TCP or UDP connection's ends as the C does, lists them under `+E`, and reads every process | **resolved 2026-11-06, like the C** (pipes, FIFOs, TCP and UDP since 2026-11-02) — see "Fixed by the smaller Linux rows" above: pipes, named FIFOs, TCP and UDP, `+E`, `-t`, `+c`, `-F`/JSON, and the reading of every process (`lsof -V -E -K -a -p P` prints nothing and exits 0 in both), each measured. **Resolved for the rest 2026-11-06** (the owner's decision that day: "Turn on rustix net feature") — see "Fixed by the rest of `-E`" above, each measured: a UNIX socket's row gets `->INO=PEER` and the peer's holders, last met first, every one, the process itself included, before its state, from `NETLINK_SOCK_DIAG` (`get_uxpeeri()`), a peer no process holds `->INO=N` alone, and a listener its first pending connection (`UNIX_DIAG_ICONS`) the same way; a pty master `->/dev/pts/N` and the slave's rows, a slave the master's; an eventfd (by `eventfd-id`) and any row on the `mqueue` file system the mount table recorded (a cwd too) every other row on them, in the order met. A netlink socket that cannot be made is the C's `Error()` in both (`netlink socket error: …`, exit 1, nothing listed; measured with an injected `EAFNOSUPPORT`), asked where the C asks, at the first socket past its raw, netlink and packet tables. **Amended 2026-11-07 by the reviews, like the C**: a pending connection of inode 0 (a client that closed before `accept()`) is not printed (`if (p->inode)`); a row `+E` adds keeps its command's bytes; an fd of 10000 or more is `*%03d` in the column and the holder text (`fd_to_string()`); and, beyond the C, changing no output, only the kernel's answer is read (connected to port 0, the sender checked, a nonzero sequence number checked) within 5 s for the whole dump. The ledger entry `endpoints-E-unix-socket-peer-in-the-c` is gone: the case MATCHes. Found 2026-10-03 by the item 33 review sweep. **Amended 2026-11-02 by the review, like the C**: a process a `-p ^`, `-u ^` or `-g ^` excludes is listed for the rows a file-level item selects, the AND applied to the row's own kinds; a `-c ^` is ignored (its exit 1 stays item 13's C-DEFECT; **corrected 2026-11-21, row 165**: ignored as an exclusion of the process, which is still read, but it still fails every `-c` inclusion, as `is_cmd_excl()` returns at it); the run's `Ckscko` holds for every process (`dproc.c:909`); `-E`'s command is cut by bytes, a partial character `\xc3`; and an addition of any length leaves JSON's `name` the base. |
| 57 | under `-t` a process whose own entry has **no selected row** hides its tasks' PID: `print_proc()` sets `LastPid` before it looks for one, so `-K -t -a -p P DIR`, with DIR the cwd of one of P's threads alone, prints nothing and exits 0 | prints P, the PID whose row the same run without `-t` lists | **C-DEFECT, not reproduced — found 2026-10-03** by the item 33 review sweep, after `-K -t` stopped taking the fast path (which matched the C here only by never reading a task). Ledgered as `tasks-dash-K-terse-a-row-only-a-task-holds-in-lsof-rs`. The same happens run as a user who can read a thread but not its process. |
| 58 | a **newline in a command name** (COMMAND, TASKCMD, `-F c`, `-F M`) is `?`: the C reads the name from `stat` and replaces each `\n` (`read_id_stat()`) | ~~reads `Name:` from `status`, un-escapes the kernel's `\n`, and the renderer prints `\n`~~ **resolved 2026-10-30** | found 2026-10-03 by the item 33 review sweep. The C replaces the newline and nothing else (a backslash, TAB, CR and the rest are left to the printer's escaping, as before); measured with a command `a\nb\n\\c\td` and a thread `th\nre\\ad`: `a?b?\\c\t`, `-F c` `ca?b?\\c\td`, `-F M` `Mth?re\ad` (raw: item 59), JSON `"a?b?\\c\td"`, and `-c a?` selects it. lsof-rs now makes each decoded newline a `?` where it reads `Name:` (`parse_status`), so every view and `-c` see it; the `proc_status` fuzz target's contract is now that no newline survives. Fixture NLC. |
| 59 | `-F M`, the task command, is printed **raw** (`print.c`: `printf("%c%s%c", LSOF_FID_TCMD, Lp->tcmd, Terminator)`), while `c` and the TASKCMD column are escaped | escaped as `c` is | **C-DEFECT, not reproduced — found 2026-10-03** by the item 33 review sweep. Any process can name a thread, so the C's `-F M` lets it write an escape sequence to the terminal of whoever runs lsof. No case pins it: fixture I's thread names are plain. |
| 60 | a path argument matches a file by **identity alone** (device and inode), and an AF_UNIX socket by the path it is bound to: that socket file's identity, else the path as typed | ~~falls back to the NAME text for every row, so a file with the same path in another mount namespace (a task's private tmpfs over DIR) is printed, and then reported `no file use located`, exit 1~~ **resolved 2026-10-03** | see "Fixed by taking the owner from the effective uid, and finding a file by what it is" above. Wider than this row said: the fallback was meant for sockets and never found one, since a socket's NAME carries its `type=` tail, so `lsof /run/x.sock` found nothing. |
| 61 | `-J`/`-j` under `-K` give a task's object `"tid"` and `"task_cmd"` (`print.c`) | ~~neither: a task's object repeats its process's~~ **resolved 2026-10-17** | see "Fixed by adopting the C's JSON schema" above; case `json-tasks`. |
| 62 | a path argument that cannot be `stat`ed is reported once, by its status error, and dropped: `-V` says nothing more of it | ~~`-V` also prints `no file use located: <arg>` for it, after the status error; the exit status is 1 in both~~ **resolved 2026-10-04** | found 2026-10-03 while measuring item 60, and on master too; see "Fixed by spelling paths as the C's `Readlink()` does" above. Wider than this row said: an argument `Readlink()` gives up on, or that `+f` finds no file system in, is dropped the same way, and the status error names the path `Readlink()` made. |
| 63 | a `+d`/`+D` directory is spelt as `Readlink()` leaves it, so a relative one stays relative (`no file use located: rel/x`) and a symlinked one is resolved | ~~`+D` resolves the directory to an absolute path (`$PWD/rel/x`); `+d` keeps it as typed, symlinks included~~ **resolved 2026-10-04** | see "Fixed by spelling paths as the C's `Readlink()` does" above. Found 2026-10-03 while measuring item 60. Measured with `rel-link` a symlink to `rel`: the C reports `rel/x` for both `+d rel-link` and `+D rel-link`; lsof-rs reports `rel-link/x` and `$PWD/rel/x`. Only the `-V` spelling of entries; which files are found does not change. Item 60 kept bare arguments as typed, and left these. |
| 64 | a path argument is **located as a matching file is examined** (`is_file_named()` sets `Sfile[].f`), before `-a` decides what prints: `lsof -a -p P -d 0 FILE`, P holding FILE on fd 3, lists nothing and exits 0 | ~~asked only the rows it printed, so that run said `no file use located` and exited 1, for a socket named by its path as for a file~~ **resolved 2026-10-03** | found by the item 60 review sweep, on master too; see "Fixed by taking the owner from the effective uid, and finding a file by what it is" above. |
| 65 | a path argument is resolved by the C's own `Readlink()`, which only replaces symlink components | ~~lsof-rs resolves with `canonicalize()` to recognise a mount point, and stats the typed spelling~~ **resolved 2026-10-04**, all three below | see "Fixed by spelling paths as the C's `Readlink()` does" above. Found 2026-10-03 by the item 60 review sweep, all on master too:<br>• `mnt`, `./mnt` or `mnt/.` naming a mount point from its parent: `Readlink()` leaves it relative, so the C reads a plain directory; lsof-rs reads a file system and lists everything on it.<br>• `/proc/PID/fd/N`: the C resolves the magic link as text, `pipe:[N]`, and fails to `stat` it; lsof-rs follows it and finds the pipe, the deleted file, even every `anon_inode` fd.<br>• a `+d`/`+D` entry whose name is not UTF-8: the walk converts names lossily, so it identifies nothing.<br>A fourth, `FILE/`, a trailing slash on a file, is fixed: lsof-rs drops it before the `stat`, as the C does (`arg.c`), where it had failed with `Not a directory`. |
| 66 | a socket's bound path ends at its first space, TAB or `:`, where `get_fields()` ends a field: its NAME is `…/sp` for `…/sp ace.sock`, the full path finds nothing, and a file at the cut path finds the socket | keeps and shows the whole path, and finds the socket by it | **C-DEFECT, not reproduced — found 2026-10-03** by the item 60 review sweep. Ledgered as `path-unix-socket-with-a-space-found-in-lsof-rs`, `path-unix-socket-cut-at-a-space-in-the-c`, `path-unix-socket-with-a-colon-found-in-lsof-rs` and `path-unix-socket-cut-at-a-colon-finds-another-in-the-c`; the NAME difference was on master too. Real names have a `:`, such as an ssh control socket's (`%r@%h:%p`), and the C prints those cut; but ssh binds a temporary name and then links it into place, so the bound path names nothing and neither binary finds one by its path. |
| 67 | an argument typed exactly `socket` finds every unbound AF_UNIX socket: with no bound path, the C compares the fd link's text, cut at `:`, with the argument (`dsock.c`) | finds none | **C-DEFECT, not reproduced — found 2026-10-03** by the item 60 review sweep. Any stat-able file called `socket` in the cwd will do. |
| 68 | a numeric owner is printed lossily: the USER column keeps 8 digits (`printuid()`, `snpf("%*lu")` into `char user[USERPRTL+1]`, `print.c:1723, 1817`, `USERPRTL` 8 in `lib/common.h:456`), and `-F u` and the JSON `uid` print it as a signed `int` (`(int)Lp->uid`, `print.c:2085, 2222`), so 3000000000 is `30000000` and `u-1294967296` | every digit, unsigned | ~~**C-DEFECT, not reproduced — closed 2026-10-17**~~ **reopened and resolved 2026-10-18: printed as the C prints it** | see "Fixed by naming a located row by its search item, as the C binds it, and printing a numeric owner as the C does" above. Found 2026-10-03 by the item 55 review sweep; closed as a C-DEFECT by item 91, lsof-rs printing every digit, unsigned; the maintainer decided on 2026-10-18 to print it as the C does, the JSON `uid`'s sign included. Measured with `setpriv` uids from 1234567 to 4294967294: USER, `-F u`, `-F L`, `-J` and `-j` byte for byte, with and without `-l`. Windows has no uid. Pinned by `golden.rs` `a_numeric_user_keeps_eight_characters` and `json_and_fields_uid_is_the_cs_int`, and the `owner-uid-past-2-31-*` cases on fixture W's WB. |
| 69 | a `-u` list item may be **empty** (UID 0: `-u ,` and `-u ,65534` select root) or a bare `^` (excludes UID 0), and an item of 33 characters or more is refused (`LOGINML`) | ~~drops empty items, refuses `-u ^`, and resolves an item of any length~~ **resolved 2026-10-03** | see "Fixed by reading list options as the C reads them, and refusing `-a` with nothing to AND" above. |
| 70 | a **login name** is what glibc returns, cut to 32 bytes (`LOGINML`), printed raw in USER and `-F L`, and re-read when `/etc/passwd` changes between `-r` cycles | ~~lsof-rs parses `/etc/passwd` itself, by its own rules (no blank-stripping, comments, `+`/`-` entries or field checks), keeps the whole name, escapes it, and reads the file once~~ reads it by glibc's `files` rules, keeps 32 bytes, re-reads it under `-r` as the C; **escapes** a control byte the C prints raw | **resolved 2026-11-02, like the C** but for the escaping — see "Fixed by the smaller Linux rows" above; measured line by line over a password file bound over `/etc/passwd`, and the `-r` re-read and its `can't stat(/etc/passwd)`. **C-DEFECT, not reproduced**: the C prints a login raw in USER and `-F L`, so an account named with an escape sequence drives the terminal; lsof-rs escapes it, as NAME (item 59's family). A byte that is no character, the 32-byte cut's partial character among them, is printed `\xNN` in USER and `-F L` since the review (2026-11-02), where a lossy decode had shown U+FFFD and widened the column; JSON keeps the lossy text (93). NSS sources beyond the file stay item 39. Found 2026-10-03 by the item 55 review sweep. |
| 71 | USER is padded by **bytes**, so `jöhn` fills a 5-wide column | ~~pads by characters after sizing by bytes, so a multibyte name is shifted one column per extra byte~~ **resolved 2026-10-30** | found 2026-10-03 by the item 55 review sweep. Measured 2026-10-30 with `jöhn` (65010) and `ab` (65011) in a password file bound over `/etc/passwd`: the C's `" %*s"` pads to the width in bytes, so `jöhn` and `   ab` under ` USER`. The table now pads every right-aligned column by bytes, which differs from padding by characters only where a cell holds multibyte text, and USER is the one right-aligned column that can; COMMAND and TASKCMD, left-aligned and escaped by `safestrprtn()`'s rules, are unchanged. Fixture W's WJ and WA, under the mount-table wrapper's `passwd` mode. |
| 72 | under `-K -a`, a **zombie leader's** tasks are still read, with the leader's owner, so they locate `-u` and `-p` though they fail the AND | ~~reads tasks only for processes that pass the AND, and has no entry for a zombie, so `user ID not located` (exit 1) where the C exits 0~~ enters a zombie leader's live tasks for the search items alone | **resolved 2026-11-02, like the C** — see "Fixed by the smaller Linux rows" above: `lsof -V -K -a -p Z -c nomatch` and `-u`/`-g` the same, measured on a leader that `pthread_exit()`ed with a live thread (`zombie-leader-task-locates-p-though-it-fails-the-and`). Found 2026-10-03 by the item 55 review sweep. |
| 73 | a `-u` error the C finds while it parses — a login name `getpwnam()` cannot resolve, or a login name and a UID both selected and excluded — ends the run before `-h`, `-v` or `-F ?` is acted on: nothing on stdout, exit 1 | ~~resolves login names after acting on those, so `lsof -u nosuchuser -h` prints the help and exits 0. A numeric UID's conflict is found while parsing, as in the C (`-u ,^ -h` exits 1)~~ **resolved 2026-10-30** (Batch A's review, row 114) | found 2026-10-03 by the item 49/69 review. The parse now asks the backend (`HostChecks::lookup_user`) as it reads each `-u` item, as `enter_uid()` calls `getpwnam()`: an unknown login is `can't get UID for X` and the parse reads on; a UID entered on both sides ends it at that item, as `lsof_select_uid()`'s `Error()` does. Measured, all identical in stdout, exit status and stderr's lines: `-u nosuch,^0,0` (both lines), `-u 0,^0,nosuch` and `-u root,^0 -u nosuch` (the conflict alone), `-u root,^0 -h` (exit 1, no help), `-u nosuch -x` and `-x -u nosuch` (both lines, the login first). The backend is built for it only when `-u` or `-Z` is given; the C's `getpwnam()` is made there too. |
| 74 | a `+d`/`+D` the C cannot use ends the run while it parses (`enter_dir()` fails, then `usage()`): one that is empty or starts with `+` or `-`, that `Readlink()` refuses, that cannot be `stat`ed, or that is not a directory. Its message, unless a `-w` or `-t` came before it, then the usage; exit 1, nothing listed, under `-Q` too and before `-h` | ~~warned (`can't stat(dangle)`), listed the rest, and `-V` reported the directory~~ **resolved 2026-10-04** | found 2026-10-04 while measuring item 63, on master too; see "Fixed by spelling paths as the C's `Readlink()` does" above. A case had been written to the old reading, and matched because its run listed nothing. |
| 75 | a `+d`/`+D` is expanded at the option, so its walk obeys the `-x` given so far, and its warnings the `-w` given so far: `+d DIR -x` follows no link in DIR | ~~applied the run's final `-x` to every expansion~~ **resolved 2026-10-04** | found 2026-10-04 while measuring item 63, on master too; see above. |
| 76 | under `+f`, an argument that names no file system is reported (unless `-Q`) and dropped, and the rest is listed; the run exits 1, or 0 under `-Q` | ~~ended the run at the first such argument, listing nothing, `-Q` or not~~ **resolved 2026-10-04** | found 2026-10-04 while measuring item 65, on master too; see above. |
| 77 | when every bare path argument is dropped, the run ends before anything is listed (`ck_file_arg()` fails, then `Error()`), whatever `+d`/`+D` supplied | ~~listed the `+d`/`+D` files~~ **resolved 2026-10-04** | found 2026-10-04 while measuring item 62, on master too; see above. The case that said otherwise had put the bare path first, where the C's options end (item 12). |
| 78 | under `-x l`, `+D` descends into a directory reached through a symbolic link, stacking it by the `stat` that followed the link; a loop ends at the kernel's `ELOOP` | ~~never descended through a link~~ **resolved 2026-10-04** | found 2026-10-04 while measuring item 63, on master too; see above. lsof-rs keeps a walk budget of 200,000 entries or 16 MiB of their names (row 81), which the C lacks: two links to `.` make 2^40 paths. |
| 79 | `lsof ''`: `Readlink("")` never enters its loop, and compares and copies a buffer it never wrote — in practice the previous argument's spelling, so `lsof rel/x ''` searches for `rel/x` twice | `stat`s the empty path: `status error on : No such file or directory`, and drops it | **C-DEFECT, not reproduced — found 2026-10-04** by comparing `Readlink()` with its port. An integration test pins lsof-rs's answer; no differential case, as the C's is undefined. |
| 80 | `Readlink()`'s link count (`Readlink_sx`) is not reset when a re-reading gives up as too long, so the next argument starts with links counted: after such an argument, a chain of exactly 20 links is refused (`too many (> 20) symbolic links`) | counts each argument's links on its own | **C-DEFECT, not reproduced — found 2026-10-04** reading `lib/misc.c`, then measured. |
| 81 | a `+d`/`+D` tree is walked whole, whatever its size: two links to `.` under `-x l` make 2^40 paths, and the C does not finish | stops after 200,000 entries or 16 MiB of their names, and says so: `WARNING: stopped walking DIR after N entries`, unless a `-w` came before the option | **DECISION — 2026-10-04**, from the item 62 review. The entry limit is older, and was silent. Once `+D` followed links under `-x l` (78), 200,000 entries of a tree of links to itself, each name longer than the last, reached 1.1 GB in 5 s; the byte limit stops it at 26 MB in 0.13 s. A tree past either limit is searched in part, and the warning says so. |
| 82 | a `+d`/`+D` walk's warnings (`can't opendir`, `can't lstat`, `can't stat(…) symbolc link`) are printed as the C parses its options: before a bare path's status error, and before an option error, `-h`, `-v` or `-F ?` ends the run | ~~walks after parsing, so a run that ends during parsing prints none~~ **resolved 2026-11-01** | **Resolved 2026-11-01** (Batch B): where the run identifies files (every platform but Windows), the parse walks a `+d`/`+D` where it stands, once its `stat` and the mount table have been read, as `enter_dir()` walks it (`arg.c:930-1080`), and keeps what each entry's one call said (`DirArg::walked`); the run enters the entries from that, under their identity, and walks only what the parse did not (Windows, and `parse()` itself under `HostChecks::DEFERRED`, which walks nothing so that a fuzz input's `+D /` costs nothing). The walk is one function, `args::walk_dir`, with its 200 000-entry and 16 MiB budget (row 81) and every call through the bounded layer under the `-b`, `-O`, `-S` and `-w` that stood at the option. Measured identical in stderr and exit status, D holding a link to itself under `-x l`: `-x l +d D -S 0` (the walk, then the `-S` warning) and `-S 0 -x l +d D` (the reverse), `-x l +d D +d /nonexist`, `-x l +d D -u nosuchuser`, `-x l +d D -e /nosuch`, `-x l +d D -W`, `-x l +D D -p abc -x`, `-x l +d D -w` (the walk said: the `-w` comes after), `-w -x l +d D` and `-x l -t +d D` (nothing), `-x l +D D /nonexist` (the walk, then the status error), `-x l +D D -h` and `-v` (the walk, then the report), `-b -x l +d D`. Pinned by `args.rs` `a_plus_d_is_walked_where_it_stands` and the `mt-walk-*` differential cases (fixture MT's `{MTWL}`). **OPEN — found 2026-10-04** by the item 62 review; narrowed the same day by item 52's fix, which walks before the bare paths, so the warnings now precede their status errors and survive their dropping every bare path. stderr only. The walk needs the backend to identify what it finds, and the run builds that after parsing. Measured on the C 2026-10-10, with a link loop in D: `-x l +d D -S 0` prints D's `can't stat(D/loop) symbolc link: Too many levels of symbolic links` before `-S time (0) changed to 2`, where lsof-rs prints it after; `-x l +d D +d /nonexist` and `-x l +d D -u nosuchuser` print it before their error (`can't stat(/nonexist)`, `can't get UID for nosuchuser`), where lsof-rs prints none, its run ending at the parse. Item 111 left the walk where it was. Since 2026-10-17 (item 110) the mount table is read at the first `+d`/`+D`, so its lines come where the C's do; the walk still waits. And an `-e` the C refuses once every option is read ends lsof-rs's run before the walk: measured, `-x l +d D -e /nosuch` (D holding a link to itself) prints D's `can't stat(D/self) symbolc link` and then `"-e /nosuch" is not a mounted file system.` in the C, the `-e` line alone in lsof-rs; exit 1 in both, stderr only. |
| 83 | every option error the C finds is printed before the usage: `lsof -x +d nonexist` adds `-x must accompany +d or +D`, `lsof +d dangle -p abc` prints both | ~~prints the first error and stops~~ **resolved 2026-11-01** | **Resolved 2026-11-01** (Batch B). Every error the C's option loop finds it prints and reads on after (`err = 1`; `main.c:288-1031`), and so does lsof-rs now: `+d`/`+D` the C refuses (no `+d` then for `-x` to accompany: `-x +d /nonexist` says both), `+c` (its value given back as the C gives it back, `GOx1 = GObk[0]`: `+cW` is also `illegal option character: W`, `+cx` also `-x must accompany +d or +D`), `-L` with a count (its letters after the digits read again: `-L 3x` adds the `-x` line), `-x`, `-f`, `-F` and `-T` naming each letter they do not know (`-x qz` is two lines, the known letters still set: `-x qf` adds the `-x` line, `-x q` does not; `-F q -t` adds `-F and -t are mutually exclusive`, `-F oq -s` `-o and -s`), `-K`, `-i`, each `-d` item (`-d ^2,1,foo` is two lines), `-p` and `-g` (the items before an illegal one entered; an ID on both sides refused where it is entered, `-p 1,abc -p ^1` adding `PID 1 has been included and excluded.`), each `-u` item (`-u LONG,nosuch` both), `-c` (its conflict, its length, `-c /RE/`), each `-s` state name (`-s tcp:FOO,BAR,,^` is four lines; a list ending in a comma is no error, `-s tcp:LISTEN,` lists, as the C does, where lsof-rs had said `NULL TCP state name`) and `-e`, which takes its value word whatever it opens with (`-e -W` is `-e`'s error alone). A missing value is the C's own words: `no process ID specified`, `no file descriptor specified`, `no UIDs specified`, `missing -c option value`, where lsof-rs had said `option -p requires a value`; and `--` is no value to `+d`, `-d`, `-p`, `-u`, `-c` or `-e` (`GetOpt`), left to end the options. So a later `-h` is read too, and its help printed after the errors (`+d dangle -h`, `-x qz -h`, exit 1). Two errors are the C's `Error()`, which ends the run at once with no usage and no help whatever `-h` asked for: `invalid fd type given in -d option` (`arg.c:805-808`) and `UID N has been included and excluded.` (`arg.c:2057-2066`); `ParseError::is_fatal`, and `lsof` prints the lines alone (`-d foo -W -h`, `-h -u 0,^0 -W`; measured). What the parse holds of these lines is bounded: a letter-naming error is three characters and no text, and past 1 MiB what is held is printed through the parse's sink, where the C has printed it already, in order, checked as each line is stored (`read_on_errors_spill_through_the_sink_in_order`, `read_on_errors_spill_inside_one_word`; a spill that leaves nothing held still ends the run, `a_spill_that_empties_the_store_still_ends_the_run`). Checked at a word's end only, as first written, one word of `-s tcp:,,,…` held a line quoting the whole word for each comma: 1.57 GB at 40000 commas, past a 4 GB cap at 130000 (Batch B's safety review); now 4.2-4.6 MB against the C's 2.4-2.6 MB, the resource gate's `state-empty-names` and `fd-list-items` cases. `-p`/`-g` look up what they have entered in hash sets beside the lists, the order unchanged: 308 450 PIDs in 16 words take 0.08 s, where a linear search took 31 s (the C's own, linear, 22 s). `-s UDP:` runs the same term loop as `TCP:`: an empty name is the C's `NULL UDP state name in: V`, read on after (`-s UDP:,,` twice), and the first name that is not empty keeps lsof-rs's refusal, where the C segfaults (`states-udp-names-crash-the-c`); the differential's `udp-empty-state-*` cases compare stderr whole. Measured identical in stderr's error lines and exit status, each: the cases in `args.rs` `every_error_the_c_reads_past_is_read_past` and `the_cs_error_exits_are_fatal`, and the differential's `invalid-fd-type-*`, `uid-included-and-excluded-*` (stderr compared) and the stdout-and-status cases beside them. Left as lsof-rs's own, each recorded where it is: its refusals of what it does not implement still end the parse (~~`+n`, `+P`, `+r`, `+m`, `-r c`/`m`,~~ options since 2026-11-14, rows 152-154; ~~a lone `-` or `+`~~ the first name since 2026-11-19, row 12), and these read on in lsof-rs's words: `-c /RE/` (no regex engine), ~~`-c^` alone~~ (entered as the C enters it since 2026-11-21, row 168), a `-d` number past `INT_MAX` (row 121's kind), `-i` host and service names (row 38); `-e --` quoting `""` where the C quotes `(null)` is row 131's C-DEFECT. ~~`+c x -W` prints the `-W` line too, where the C, given `x` back, ends its options at it: row 12's permutation.~~ Resolved 2026-11-19 with row 12: `x` ends the options, and `+c`'s line is the only one. **OPEN — found 2026-10-04** by the item 62 review. stderr only: exit 1 and nothing listed in both. **Narrowed 2026-10-30** (Batch A's review, row 114): an unknown `-u` login, `-Z` without SELinux, `+J`/`+j` and a `-` in an option word are now errors the parse reads on after, printed where the C prints them, so `-u nosuch -x` prints both lines and `+J -S 0` the warning after the `+J` line, as the C does; an error found inside the loop otherwise still ends the parse. It was so before this change too (`-p abc -x z`). Since item 94 the parse-time lines after the first error are lost too (measured 2026-10-09): `-p abc -S0` and `+d /nonexist -S0` lose `WARNING: -S time (0) changed to 2`, and `-p abc -b +d D` loses `avoiding readlink(D)`, `avoiding stat(D)` and `can't stat(D): Resource temporarily unavailable`. **Narrowed 2026-10-17** (item 110): what the C finds once every option is read is now all printed, in its order, before the usage hint (`main.c:1060-1160`: each TCP state both included and excluded, `-o and -s`, `-x must accompany +d or +D`, then every unmounted `-e`), those found before the `-e` check ahead of the mount table's lines, which that check reads (`-e /nosuch -x f` prints the `-x` line, the table's warnings, then the `-e` line, as the C does). An error found inside the loop still ends the parse at once, so its run prints neither what the C finds later nor, under an earlier `-e`, the table the C then reads for it: `-e MOUNT -e LOOP` (LOOP a link loop) prints the loop's message alone, where the C prints it, the table's lines, and the usage (measured). `-c^X and -cX conflict.` is one of these, though `main.c:1042-1056` checks for it once every option is read: the C's `lsof_select_process()` refuses the second name as it is entered (`lib/lsof.c:155-165`), so that later check never finds one. Measured: `-c^x -cx -x q` prints the conflict, then `unknown cross-over option: q`; `-x q -c^x -cx` the reverse; `-c^x -c^x -cx` one conflict; `-c^a -c^b -ca -cb` `a`'s, then `b`'s. lsof-rs reports it at the option too, and stops there: `-c^x -cx -x` prints the conflict alone, where the C adds `-x must accompany +d or +D` (pinned by `args.rs` `dash_c_refuses_what_could_never_match`: the first line is the C's either way round). **Narrowed 2026-11-01** (row 149): a letter that is no option, `-D` and `-m` are errors the parse reads on after too, so `-o -s -W` and `-W -x` print both lines, as the C does. |
| 84 | a bind mount of a block device (the same device on another directory) is a second search item: `lsof /dev/vda` and `+f -- /dev/vda` locate one and report the other, `no file system use located: /dev/vda`, exit 1 | ~~one item per device: exit 0~~ **resolved 2026-10-18: an item per mount** | see "Fixed by naming a located row by its search item, as the C binds it, and printing a numeric owner as the C does" above. Found 2026-10-04 by the item 62 review. Item 17's bookkeeping, which the maintainer decided on 2026-10-18 to reproduce: an item per mount matched, last listed first, and a row locates one of a device's. Measured in a private mount namespace with `/` bound elsewhere (`lsof /dev/vda`) and with tmpfs of one source (`+f -- lsoftest`). Pinned by `selection.rs` `a_file_system_argument_names_every_mount_it_matches` and `a_row_locates_the_one_item_the_cs_chain_meets_first`; no differential case (the mounts would change every case that names `/`). |
| 85 | the mount reader keeps the first row for each mounted-on directory but `/` (`dmnt.c`), so after an overmount the covering mount's source names nothing: `+f -- SOURCE` is `not a file system` | ~~keeps every row: the covering source names the file system~~ **resolved 2026-10-17** (item 110) | **Resolved 2026-10-17 by item 110**, which wrote `mounts::resolve_table` as `readmnt()` reads (`dmnt.c:400-660`): a directory already recorded is a duplicate, neither `stat`ed nor read, the first row kept with its source and type, `/` alone replaced by an NFS row; a row whose `stat` failed was never recorded, so a later row of its directory is tried. The row was not closed then. **Re-measured 2026-11-01** (Batch B), in a private mount namespace with tmpfs `lsofA85` mounted over by tmpfs `lsofB85` and a process holding a file on the top one: `+f -- lsofB85` is `not a file system`, exit 1, in both; `+f -- lsofA85`, the directory, and `+f --` the directory each list the holder's file, exit 0, in both; `-V +f -- lsofA85 lsofB85` the same row and the same line, exit 1. Pinned by `mounts.rs` (the `src_dup_bottom`/`src_dup_top` test) and the differential's `mt-dup-top-source-is-not-a-file-system` and `mt-dup-bottom-source-names-the-dir`. **OPEN — found 2026-10-04** by the item 62 review, on master too. |
| 86 | each mount directory is spelt by `Readlink()` as well (`dmnt.c`), so a mount reached through a link that now stands in its path is named by the link's spelling | ~~compares the kernel's spelling~~ **resolved 2026-10-17** | found 2026-10-04 by the item 62 review; see "Fixed by reading the mount table when the C reads it, as it reads it" above. Measured with a mount hidden under its parent's over-mount, whose link there names another mount: the C spells it as that one, a duplicate, and drops it; so does lsof-rs (`mt-hidden-mount-source-is-not-a-file-system`). A directory `Readlink()` gives up on is dropped with its message and `Output information may be incomplete.` (87). |
| 87 | for each mount directory it cannot `stat`, the C warns (`WARNING: can't stat() TYPE file system DIR`, then `Output information may be incomplete.`), and a source `Readlink()` gives up on prints its message, under `-f` too; `-w` mutes both | ~~says nothing~~ **resolved 2026-10-17** | found 2026-10-04 by the item 62 review; see "Fixed by reading the mount table when the C reads it, as it reads it" above. Both, and a directory `Readlink()` gives up on (its message and the second line), each escaped, in the table's order, where the table is read; `-w` and `-t` mute them, the ones before the read (`+d D -w` warns). |
| 88 | `-e` takes its path through `Readlink()` where the option stands, and neither its mount nor that mount's source is `stat`ed (both are still read through `Readlink()`); `+e` takes its path as typed, and reads neither. `-e LINK-TO-A-MOUNT` is accepted; `+e` of it is refused; a file on a `+e` mount says `(+e PATH)` | ~~compares the `-e` path as typed, refusing a link; refuses `+e`~~ **resolved 2026-10-17** | found 2026-10-04 by the item 62 review; see "Fixed by reading the mount table when the C reads it, as it reads it" above. **Corrected 2026-10-17**: this row had said `-e` skips the source's `Readlink()`; measured, only `+e` does (`-e` of a mount whose source is a link loop prints the loop's message, `+e` of it nothing). A path argument naming an `-e` mount is a file-system item that finds nothing, and so is its source under `+f` (the C records the mount with device 0); `lsof -e MNT SOURCE` reads the source as a plain file, its mount not `stat`ed to make it a block device. |
| 89 | `/proc/self/...` is read by a child the C forks to read links (`doinchild()`), so `self` is that child: `lsof /proc/self/fd/0 </dev/null` is a status error on the child's pipe | `self` is lsof: the same run lists every user of `/dev/null` | **C-DEFECT, not reproduced — found 2026-10-04** by the item 62 review. Since item 94 lsof-rs reads links in a helper process too, and the helper names lsof's `/proc/PID` for its own wherever a path leads through `/proc/self` or `/proc/thread-self`, however it is spelt — `/proc//self`, `//proc/./self`, `/proc/self/../self`, `self/fd/0` from `/proc`, a link to either (`/dev/fd/N`, `/dev//fd/N`, `/dev/stdin`, `/proc/net`) — and reads those two links as lsof's: a path that starts in `/proc` or `/dev` (the working directory's start, for a relative one), or holds `self`, `thread-self` or `..`, is read there as `Readlink()` reads it, a link replaced only where its target goes through one of the two (`lsof-backend-linux/src/safefs.rs`, `as_lsof_names_it`). The pids are procfs's (`/proc/self`, and `/proc/self/stat`'s ppid), so a pid namespace that shares the host's `/proc` names lsof too. The first cut matched only the literal `/proc/self` and `/proc/thread-self` and reproduced the defect for every other spelling (found by item 94's review; `tests/arguments.rs`, `a_path_through_proc_self_is_lsof_however_it_is_spelt`, pins eleven). A link made by a user elsewhere into `/proc/self` is followed by the helper's kernel, as the C's child follows it. The helper reaches lsof's entry with lsof's own credentials and capabilities (the same file, executed); measured working from a binary its user may execute but not read and from one with file capabilities, the second not dumpable. Ledgered as `path-proc-self-is-lsof-in-lsof-rs` and `path-dev-stdin-is-lsof-in-lsof-rs`. |
| 90 | `-F`, `-J` or `-j` with `-t` is refused: `-F and -t are mutually exclusive`, and for `-J`/`-j` also `-J/-j and -t are mutually exclusive`, exit 1 | ~~accepted, exit 0~~ **resolved 2026-10-17** for `-F`, `-J` and `-j` | see "Fixed by adopting the C's JSON schema" above; cases `json-option-error-*`. |
| 91 | `-J`/`-j` print the C's schema: `lsof_version` at the top; a process's `pid`, `pgid`, `ppid`, `command`, `uid` and `login`; a file's `fd`, `access`, `type`, `device`, `offset`, `inode`, `flags`, `name` and `tcp_info` | ~~its own: no `lsof_version` or `pgid`, `user` for `uid` and `login`, `node` for `inode`, `protocol` and `state` on a socket, and no `offset`, `flags` or `tcp_info` (measured with `-J -a -p P -d 0` on a unix socket)~~ **resolved 2026-10-17: the C's schema, in lsof-rs 2.0.0** | see "Fixed by adopting the C's JSON schema" above. Decided 2026-10-09 by the maintainer, as a breaking change; recorded 2026-10-04 by the drift audit. What lsof-rs still prints differently is rows 134 and 135 (C-DEFECT), 93 and 29; 68 is the C's since 2026-10-18. |
| 92 | a path argument that is not UTF-8 is a path like any other: `lsof $'bad\xffname'` lists the file | ~~refused: `an argument is not valid UTF-8, which lsof-rs cannot take`, exit 1~~ a path, as bytes; an option that reads text refuses a value that is not UTF-8, at once | **resolved 2026-11-02 for paths, like the C** — see "Fixed by the smaller Linux rows" above: a bare argument, after `--`, `+d`/`+D` and `-e`/`+e` (`nonutf8-path-*`). **Amended 2026-11-02 by the review, like the C**: `-c` and `-u` read their values as bytes (`-c $'\xff'` lists a process so named, exit 0; `-u $'ab\xffcd'` looks that login up); a byte that is no character in a letter's place is `illegal option character: \xNN` and the parse reads on; 0xff, `GetOpt`'s EOF, is said, counted as no error, and ends the options, the next word (or its own, when letters follow) the first name (`-p 1 -\xff` lists PID 1, exit 0). **Resolved 2026-11-06 for the rest, like the C** — see "Fixed by the rest of `-E`" above: `-p`, `-g`, `-s`, `-i`, `-T`, `-F`, `-x`, `-K` and `-Z` read such a value as the C does and say its own words (`illegal process ID: \xff`, `illegal process group ID: \xc3`, `unknown -s protocol: "\xff"`, `unknown TCP state name: \xff`, `unknown protocol name (\xff) in: -i 4\xff`, `unsupported TCP/TPI info selection: \xff`, `unknown field: \xc3`, `unknown cross-over option: \xff` and then `-x must accompany +d or +D`, `-K not followed by i (but by \xff)`, `-Z limited to SELinux`), exit 1, each measured; `+c` reads its leading digits (`+c 1\xff` is `+c 1`, exit 0); `-S`'s value was already the C's (a path when it is no number). **Amended 2026-11-07 by the reviews, like the C** — see "Fixed by the rest of `-E`" above: `-d`'s FD range (`non-digit in -d FD range: 1-\xff`, `illegal FD range for -d: -\xff`), `-f`/`+f` and a cluster ending in `f` (`unknown file struct option: \xff`), the `+` forms of `-p -g -s -i -T -F -x -K` (their `-` forms' words), `+Z` (`-Z limited to SELinux`) and `-m`/`-D` with the value attached (`-m not supported`, `unsupported option: -D`), each measured, the parse reading on after each (`nonutf8-value-d-*`, `-f`, `-plus-*`, `-m-attached`, `-D-attached`); the gate is `args.rs` `reads_value_as_text`, pinned by `the_options_that_read_a_value_not_utf8_as_text` (on Linux no other option reads a value as text: `-c`, `-u`, `+d`/`+D` and `-e`/`+e` read bytes, `-o`, `-r`, `-S` and `-L` digits; on Windows `-c` reads text and still refuses one, `an_option_outside_the_text_options_still_refuses_a_value_not_utf8`); and an attached value opening with `-` or `+` is given back to be read as letters by every option whose value is optional (`-g-\xff` is `illegal option character: -` and the byte's line; `-g-a` the `-` line and `-a`, for UTF-8 too; `attached-dash-*`). A grid of every letter under both prefixes with seven values (1,400 command lines) matches the C but for `+m`, `+n`, `+P`, `+r` (refused, as with any value) and, until 2026-11-11, `-i TCP:\xff` (38). **Amended 2026-11-11, like the C** (38): a host or service name in `-i` is looked up as the bytes typed, and one nothing knows is the C's `unknown service \xff for tcp in: -i TCP:\xff` and `unknown host name (\xff) in: -i @\xff`, each measured; `-c $'/bad\xffbyte/'` is a regular expression like any other, its byte matching that byte (`rx-expression-not-utf8-matches-its-byte`). **Left**: the byte is escaped where the C writes it raw (122, C-DEFECT); the usage after the error is lsof-rs's `Try 'lsof -h' for usage.`, as after every option error; and a command line that holds one of U+10FF00..U+10FFFF as text beside a byte that is not UTF-8 still has such a value refused (`an argument is not valid UTF-8`), as stand-ins for the bytes could not be told from it. Recorded 2026-10-04 by the drift audit. |
| 93 | a byte that is not UTF-8 prints as `\xff` | the same since 2026-12-26, but in JSON: U+FFFD | **RESOLVED for NAME and `-F M`, DECISION for JSON** — see "Fixed by reading bytes: one byte had blinded a whole table" above. Given a row 2026-10-04 by the drift audit; it had lived only in that section's prose. **Amended 2026-10-17 (item 91):** in JSON the C writes the raw byte too (`json_puts_escaped()` passes it, commit 40e4c7d), so its document is not valid UTF-8 and so no JSON; lsof-rs's U+FFFD keeps it valid (case `json-non-utf8`). **Amended 2026-11-02 (the smaller rows' review), like the C for these**: a command or login that is not UTF-8 is kept as its bytes (`RawNames`), so COMMAND, `-F c`, `-E`'s ends, USER and `-F L` print each byte that is no character as `\xNN`, and `-c` compares the bytes; NAME, TASKCMD and JSON still print U+FFFD. **Amended 2026-11-14 (154):** so does a socket's host name from `/etc/hosts` that is not UTF-8, where the C prints its bytes, each one escaped (`\xNN`). **Amended 2026-11-21 (the safety review of the Linux audit, LOW-1), like the C for this**: a thread name that is not UTF-8 is kept as its bytes too (`RawNames::task_command`), so TASKCMD is cut and escaped byte by byte as the C prints it: a thread `ab\xc3` is `ab\xc3` and `\xff\xfe` is `\xff\xfe`, where the per-byte cut of row 158 had split the U+FFFD it was read as (`ab\xef`, `\xef\xbf`, bytes the thread never had). Measured with `prctl`-named threads (12 names, under the default width and `+c` 0 to 15): every cell is the C's; the table is identical but where the C's column is narrower than the escaped names (`+c 0` here, and the default width beside a thread named `é`): its `safestrlen()` undersizes them, as for COMMAND (ledgered `hostile-comm-utf8-table`). Differential `taskcmd-of-a-name-not-utf8-cut` (fixture AUD's threads); unit `taskcmd_is_the_thread_names_bytes`, `a_thread_name_that_is_not_utf8_is_cut_and_escaped_as_its_bytes`, `a_thread_name_that_is_not_utf8_is_kept_as_bytes`. `-F M` and JSON's `task_cmd` still print U+FFFD: the C writes the raw bytes in both (row 59; JSON above), which lsof-rs copies in neither. **Amended 2026-12-26 (with 187), like the C for NAME**: a file name, a mapped path, a bound socket path, a mount's name in an addition and the path of a message are kept as their bytes (`lsof_core::carried`: a byte that is part of no character is carried in the text and taken out where it is written), so each prints `\xNN` as the C prints it, or raw in a locale whose charset prints that byte. A directory entry that is shown as U+FFFD in one lsof-rs release is `\xff` in the next: a script that read U+FFFD there read a name no file has. `-F M` prints a thread name's own bytes escaped (the C writes them raw, row 59). JSON alone keeps U+FFFD, because a document that is not UTF-8 is not JSON. Differential `nonutf8-names-in-fields`, `nonutf8-names-in-fields-locale-c`, `nonutf8-path-argument-named-locale-c`; unit `carried::tests`; `lsof-cli/tests/locale.rs`. |
| 94 | `-b` and `-S [t]` are accepted: avoid the kernel functions that might block, and time out `stat`/`readlink` | ~~refused: `unsupported option: -b`~~ **resolved 2026-10-09**: `-b`, `+b`, `-S [t]`, `+S [t]`, and `-O`/`+O` in place of the no-op it was, each as the C reads it | see "Fixed by bounding the calls that can block, and taking -b, -S and -O" above. The maintainer decided (2026-10-09) to implement the C's documented timeout, every call bounded (Lsof.8, "BLOCKS AND TIMEOUTS"), not its measured one (118-120). |
| 95 | a mapping it cannot `stat`, or whose `stat` disagrees with the maps line, is a `mem` row with a `(stat: ...)` or `(path inode=...)` name addition | ~~omits the row (`maps.rs`)~~ **resolved 2026-10-04** | see "Fixed by building every mapping's row as the C does" above. Recorded 2026-10-04 by the drift audit, from the L2 maps work's own note; measuring it found the larger half, a process in another mount namespace, whose mappings the C `stat`s through `/proc/<pid>/map_files/`. |
| 96 | a lock is shown on **every row the C describes**, found by the file's own device and inode: `cwd-R`, `txt-R`, `mem-W`, `DEL-W`, and `W` on every `/dev/null` fd for a flock on its devtmpfs inode | ~~on numbered fds only, looked up by the DEVICE cell (for a device node, the device it names)~~ **resolved 2026-10-04** | see "Fixed by building every mapping's row as the C does" above. Found 2026-10-04 measuring item 95. |
| 97 | with several of a process's locks on one file, the letter is the **latest kind new to the file** (`get_locks()` chains a new kind onto its bucket's head): `w r w` shows `r` | ~~the last line of `/proc/locks`: `w`~~ **resolved 2026-10-04** | see "Fixed by building every mapping's row as the C does" above. Found 2026-10-04 keying the lock table by number. SQLite holds such locks. |
| 98 | `-e` matches a **plain prefix** (`-e /dev/shm` exempts `/dev/shmx/f`), and its trailing slashes are dropped: `(-e /dev/shm)` | ~~a path-component boundary; the slash kept~~ **resolved 2026-10-04** | see "Fixed by building every mapping's row as the C does" above. The boundary was an assumption from 2026-09-20 that nothing had measured. |
| 99 | a maps line's path is the rest of the line, **untrimmed**, and **need not start with `/`**: an io_uring or packet-socket ring is a row | ~~only a path starting with `/`; blanks and a CR trimmed from the end~~ **resolved 2026-10-04** | see "Fixed by building every mapping's row as the C does" above. |
| 100 | a row the maps line alone describes has the device `makedev()` builds: `-F D` is `0x10002d` for device `0,301` | ~~256 times the major plus the minor: `0x12d`~~ **resolved 2026-10-04** | see "Fixed by building every mapping's row as the C does" above. Only past minor 255, which a container host reaches. |
| 101 | a path argument, a `+d`/`+D` entry and an AF_UNIX socket's bound path find a file by its **`st_dev` and inode** (`arg.c:285-298`, `dfile.c:226-237`), what `-F D` and `-F i` print, whatever its type: a device node is the node, on the file system holding it. A socket is found by its bound path alone, never by its own device and inode nor its file system (`dnode.c:700-705`) | ~~by its DEVICE cell (for a device node, the device it names) and inode~~, which **missed** rows and **invented** them. Missed: a mapping of a device node the C cannot `stat` is `REG` with its maps line's device (as non-root, `/dev/zero` mapped in another mount namespace, `REG 0,6 4`; as root, a node's mapping whose path is covered, or deleted and linked elsewhere), and `+d /dev` missed it too. Invented: a node whose `st_rdev` and inode equal another file's `st_dev` and inode — a container's `/dev/null`, the same pty index in another devpts instance (always: devpts numbers a pty N+3), a block device beside a file on the file system it backs, an `O_PATH`-held `c 0,X` beside a file on `0,X`; and, found in review, a socket no table names under `-x l +d /proc/PID/fd`, and an `O_PATH` descriptor on a socket file under the file's path and its file system | **resolved 2026-10-09** — see "Fixed by finding a file by its `st_dev` and inode" above. Found 2026-10-04 measuring item 95; the invented half found measuring this, as root and as `nobody`, in private mount namespaces. |
| 102 | a mapping's name that is **no path** (`anon_inode:[io_uring]`) is `stat`ed relative to lsof's working directory: a file planted there under that name is described in the mapping's place, `(path dev=254,0, inode=…)`, and a link there into a hung file system stops the run | never `stat`ed: `(stat: No such file or directory)`, what the C prints where nothing is planted | **C-DEFECT, not reproduced — found 2026-10-04** measuring item 99. Ledgered as `mapping-named-by-no-path-not-stated-in-lsof-rs`. |
| 103 | a maps path **ends at a TAB** (`get_fields()`): `libssl.so<TAB>x` is `libssl.so (stat: …)`, or the real `libssl.so`'s `(path …)` | keeps the whole name | **C-DEFECT, not reproduced — found 2026-10-04** measuring item 99; the maps twin of item 66. Ledgered as `mapped-name-with-a-tab-kept-whole-in-lsof-rs`. |
| 104 | when two `-e` paths cover a file, NAME gives the one **named last** (the C puts each at the head of its list), and a repeat keeps its first place: `-e / -e /dev` says `(-e /dev)` of `/dev/zero` | ~~the one named first~~ **resolved 2026-10-04** | see "Fixed by building every mapping's row as the C does" above. Found by the change's review; on fd rows since 2026-09-20, and on mapped files with this change. |
| 105 | an `-e` value that does not start with `/` is the missing value's error: `-e not followed by a file system path: "dev/"`, exit 1 | ~~`"-e dev" is not a mounted file system.`; and `-e ""` exempted every file, `(-e )`~~ **resolved 2026-10-04** | see "Fixed by building every mapping's row as the C does" above. Found by the change's review. The usage the C prints after it is row 83's. |
| 106 | a socket no table names has its file system's device, which `-F` prints as `D0x9` | ~~the `d` string, `d0,9`~~ **resolved 2026-10-04** | see "Fixed by building every mapping's row as the C does" above. Found by the change's review, on an fd of fixture L's. |
| 107 | a maps line longer than its 4096-byte buffer is read in pieces (`fgets()`), so a path that long is cut and `stat`ed as another | keeps the whole path | **C-DEFECT, not reproduced — found 2026-10-04** by the change's review. Not gated: no fixture maps a path that long. |
| 108 | a **raw** socket is typed `raw` and named from `/proc/net/raw`: its local address and protocol, the remote, and the state, `00000000:0001->00000000:0000 st=07`; `-F` is `traw` | ~~`IPv4`, named like an inet socket, `ICMP *:0`; `-F` is `tIPv4 PICMP`~~ **resolved 2026-10-17** | found 2026-10-04 by the retrospective's audit, measured on an `AF_INET`/`IPPROTO_ICMP` raw socket; `docs/linux-l2-plan.md` had called raw resolved. See "Fixed by reading `-i` as the C reads it" above. Measured 2026-10-10 on raw `IPPROTO_ICMP` and `IPPROTO_RAW` sockets: TYPE `raw`, DEVICE blank, SIZE/OFF `0t0`, the inode in NODE, NAME the table's `local_address->rem_address st=st`, `-F` `traw o0t0 i<inode>` with no `D` and no `P`; never selected by `-i`, `-i4`, `-i @addr` or `-i :port`; `-X` leaves it (`dsock.c:3530` has no `Fxopt` guard); in another network namespace `sock … protocol: RAW`, where lsof-rs had said `protocol: ICMP`. lsof-rs had listed it under `-i` and `-i icmp`, which the C refuses (`unknown protocol name (icmp)`), and so does lsof-rs now on Linux; `icmp` and `raw` stay the Windows port's ETW families. `raw6` is typed `raw6` (`dsock.c:3772`) and gated by `-X`, as the code already did; not measured, this host having no IPv6. The kernel's names for the IPv6 protocols, which a foreign namespace's socket is named by, were the IPv4 ones (`TCP` for a TCPv6 socket): now `TCPv6`, `UDPv6`, `UDPLITEv6` and `RAWv6`, the kernel's `struct proto` names, not measured for the same reason. Pinned by the differential's fixtures RAW and NSRAW (`raw-socket-*`, `userns-raw-and-udplite-*`) and `net.rs` `a_raw_socket_is_named_from_its_table_line`. |
| 109 | a **bound netlink** socket is typed `netlink` and named by its protocol from `/proc/net/netlink`: `netlink … ROUTE` | ~~`SOCK 0,9 0 … socket:[N]`: lsof-rs reads no netlink table~~ **resolved 2026-10-30** | found 2026-10-04 by the retrospective's audit. The C's `get_netlink()` (`dsock.c:1808-1895`): a line of fewer than ten fields is skipped; the header must say `Eth` and `Inode` in columns 2 and 10 or the table is dropped (with a warning unless `-w`, which lsof-rs, reading tables in the backend, does not print); the first line for an inode wins; the protocol is `atoi()` of `Eth`. A row is TYPE `netlink`, no DEVICE (no `-F D`), SIZE/OFF `0t0`, NODE the inode, NAME `netlink_proto_to_str()`'s name (`ROUTE`, `INET_DIAG` for 4, `KOBJECT_UEVENT`, `GENERIC`, … `SMC`, every `NETLINK_*` the oracle's headers define) or `unknown protocol: N`; `-X` does not gate the table; `-i` and `-U` select none. Measured with bound `ROUTE`, `GENERIC` and `KOBJECT_UEVENT` sockets: every view matches. An unbound netlink socket, and any in another network namespace, is in no table of the C's and is item 22's. Fixture NLK. |
| 110 | the mount table's directories are `stat`ed **only when a run needs it**: not under `-i` alone (`Selinet`), unless an `-e`/`+e` was given; each directory once, after its `Readlink()` (a later row of one it could not `stat` is tried again), skipping `autofs`, `pipefs`, `sockfs` and automounter sources and never an `-e`/`+e` mount, each request to a long-lived child under a 15 s `alarm()` in the parent | ~~every mount directory is `stat`ed (`O_PATH`, which mounts no automount point) on every run but `-f`, `-i` included, each call in the helper and bounded by `-S` (15 s)~~ **resolved 2026-10-17** | **security (availability)** — found 2026-10-04 by the retrospective's audit; the timeout half resolved 2026-10-09 by item 94, the rest 2026-10-17: see "Fixed by reading the mount table when the C reads it, as it reads it" above. **Corrected 2026-10-17**: measured on this host, a `-p` run of the C makes 116 `alarm(15)` calls in the parent (234 `alarm` calls in all), and its readlinks and stats (86 and 30) run in one long-lived child it forked; this row had said 137 calls from a forked child. `differential/mount_stat_audit.py` now counts each binary's `stat`s of the mount directories over 22 argument lists: the same, none under `-i` alone or `-Z`. Each is once, but a directory the C cannot `stat`, which it tries again for each later row of it, and lsof-rs with it: the audit had also asked that each be `stat`ed at most once, and so failed a table holding such a directory twice, where the counts were the C's (the item's review). Its `readlink`s of the directories' prefixes are compared as a set, not counted, and differ both ways: lsof-rs reads a prefix again only past where a reading found a link (`lsof_core::readlink`), where the C reads every prefix each time (each prefix of a private table's base: 98 readings by the C, 40 by lsof-rs; a link loop's parent, 22 and 2); and before a call on a path that may lead through `/proc/self` (one holding `..`) its helper reads the path's prefixes itself, to name `/proc/self` as lsof's (89): a source `rel/x -> ../blkdev` costs the C 2, 1 and 1 readings of `rel`, `rel/..` and `rel/../blkdev`, lsof-rs 4, 3 and 2 (measured with strace). Neither changes what is printed, and each lsof-rs call is bounded by `-S`. |
| 111 | a `+d`/`+D` entry is `lstat`ed **once**, and that `stat` describes it | ~~`lstat`ed, then `stat`ed again **following links** to identify it: a rename between the two gives the entry another file's identity, on another device too, past `-x f`~~ | **resolved 2026-10-10** — see "Fixed by describing a walk entry by its one `lstat`" above. Found 2026-10-04 by the retrospective's audit; a security row (integrity of the listing), for root walking a directory others can write (THREAT-MODEL). The `strace` profile is now the C's — `F` for the directory, `L` for an entry, `LF` for a link under `-x l`, where lsof-rs made `FFL`, `LF` and `LFF` — pinned by `a_walk_entry_is_stated_once`, in the helper and under `-O`; fixture WRACE's ten race cases (an entry renamed while strace holds its `lstat`, or the directory while it holds the listing) match the C, seven of them DIVERGEing on the binary before. `+D /usr/lib` (17,742 entries, side by side, 2026-10-10): 1.39 s by default where it took 2.48 s, 0.13 s under `-O`, 0.86 s in the C. |
| 112 | an `-i` error message **escapes** the argument it quotes (`safestrprt()`): `-i $'@[1::\e[2J'` writes no ESC byte | ~~prints the argument **raw**: one ESC byte on stderr~~ **resolved 2026-10-17** | **security (terminal injection)** — found 2026-10-04 by the retrospective's audit, measured; see "Fixed by reading `-i` as the C reads it" above. `-i` is parsed in `enter_network_address()`'s order and words, and every message lsof-rs prints that quotes an argument escapes it, through one constructor; the parts the C prints raw are escaped too (122). Measured: the first stderr line of the C and lsof-rs is byte-identical for 59 of 67 malformed specs, the escaped ones included; the other eight are row 38's and row 122's. |
| 113 | `-e` is accepted **under `-f`**: the C reads the mount table for `-e` whatever `-f` says | ~~refused: under `-f` lsof-rs reads no mount table, so `-f -e /dev/shm -- /nonexistent` says `"-e /dev/shm" is not a mounted file system.`~~ **resolved 2026-10-17** | found 2026-10-04 by the retrospective's audit, measured; see "Fixed by reading the mount table when the C reads it, as it reads it" above. `-f` only stops a path argument from naming a file system: the table is read under it too, for `-e` and at the first path argument, as the C reads it (`arg.c:184`). Pinned by `exempt-under-dash-f-is-still-a-mount` and `tests/arguments.rs`, `dash_f_dash_e_of_a_mount_is_accepted`. |
| 114 | `-h` writes the usage to **stderr**, and exits 0 | ~~writes its help to **stdout**, exit 0~~ **resolved 2026-10-30** | found 2026-10-04 by the first run of the kit's argv-mode differential fuzzer. Measured: `-h`, `-?`, `-h -p 1`, `-p 1 -h`, `-hp1`, `-V -h` and `-h /nonexistent` all write the usage to stderr and nothing to stdout, exit 0; an error the C finds once every option is read still beats it (`-hx`, item 115). lsof-rs now writes its help to stderr on every platform; the text stays lsof-rs's own (it lists lsof-rs's options, not the C's usage), so the differential compares stdout and the exit status, and `tests/arguments.rs` the stream. The Windows smoke tests (`Test-Lsof.ps1`, `Invoke-LsofRsSmokeTest.ps1`), `tests/windows_live.rs` and `docs/windows-validation.md` read it from stderr. `-F ?` already went to stderr, as the C's does. **Corrected 2026-10-30 (Batch A's review):** this row had said `-h -Z` matched; measured, it did not. The C looks each `-u` login up and refuses `-Z` where SELinux is not enabled *while it parses*, reads on (`err = 1`), and `usage()` then prints the error and exits 1 before `-h`, `-v` or `-F ?` is acted on, and before `-X -i` and `-a` are checked: `-h -u nosuch`, `-u nosuch -h`, `-h -u ^nosuch`, `-h -g 1 -u nosuch`, `-h -w -u nosuch`, `-h -t -u nosuch`, `-h -Z`, `-Z -h`, `-v -u nosuch`, `-v -Z`, `-F ? -u nosuch`, `-F ? -Z` all exit 1 with nothing on stdout, where lsof-rs had printed the help or version and exited 0. A refused `-Z` takes the next word whatever it is (`--` aside: `GetOpt`'s `"Z:"`), so `-Z -u nosuch` and `-Z -x` say `-Z limited to SELinux` alone; `-u nosuch -Z` says both, in that order. lsof-rs now parses over the host (`args::parse_with_host`, `HostChecks`), as the C does, which resolves row 73 too; an error the parse reads on after is printed before any line the parse prints itself later (`-Zx -S 0`: the refusal, then the `-S` warning, measured). **Also 2026-10-30:** `--help` and `--version` had been lsof-rs long options (help on stderr, version on stdout, exit 0). The C has none: `-` in a word is `illegal option character: -`, and the word is read on, so `--help` is that, then `-h`, then `-e lp` (`-e not followed by a file system path: "lp"`), exit 1, and `--version` the same with `-v` and `"rsion"`. lsof-rs now refuses both exactly so (a breaking change, CHANGELOG); `lsof -h` and `lsof -v` are the spellings. Differential: the `help-…-is-the-error`, `version-…`, `field-help-…`, `z-without-selinux-…`, `double-dash-…` and `plus-j-ends-the-run-before-dash-a` cases; unit: `args.rs` `host_errors_found_while_parsing_beat_help_and_version`, `users_are_resolved_item_by_item`, `double_dash_words_are_refused_as_the_c_refuses_them`, `read_on_errors_come_before_what_the_parse_prints_after_them`. |
| 115 | an option error the C finds after reading every option ends the run **before `-h` is acted on**: `lsof -hx` is `-x must accompany +d or +D`, exit 1 | ~~acts on `-h` first: the help, exit 0~~ **resolved 2026-10-17** | found 2026-10-04 by the argv fuzzer, measured with `-hx` and `+hx`. Item 73's shape, with another error. Since item 110 the errors the C finds once every option is read are found before `-h`, `-v` and `-F ?` are acted on, the `-e` check last, which reads the table for it: `-hx` and `-e /nosuch -h` exit 1 with their errors, `-h -e /dev/shm` reads the table and prints the help (measured). **Corrected 2026-11-01** (row 150): the C prints its help *after* such an error, exit 1, rather than not at all; lsof-rs now prints its own help there too, in place of the usage hint. |
| 116 | an option that takes an optional value takes the **next word** as that value when it does not start with `-`, **an empty one too**: `+T ''` is `+T` with no letters, so a unix socket loses its `(CONNECTED)` | ~~reads `''` as an operand (an empty path), and keeps the state~~ **resolved 2026-10-30** | found 2026-10-04 by the argv fuzzer. Every optional-value option measured with `''` on 2026-10-30: `+T ''` and `-T ''` select nothing; `-o ''`, `-S ''` (15), `-L ''`, `+L ''` and `-r ''` (15) are the option alone with the word consumed, where lsof-rs had made it a path (`status error on : No such file or directory`, exit 1); `-F ''`, `-g ''`, `-x ''`, `-f ''` and `+f ''` already matched, and `-i ''`, `-K ''`, `-s ''`, `+c ''`, `-e ''` and `+e ''` are errors whose first line already matched (the C then prints its usage, lsof-rs its usage hint, as after every option error). ~~`+m` and `+r` are refused by lsof-rs whatever follows.~~ Amended 2026-11-14: `+m` and `+r` are taken as in the C (rows 152-153): `+r ''` is `+r` with the default delay, the word consumed, and `+m ''` names the empty path as the supplement (`-b +m ''` warns `access : No such file or directory`, as the C does); cases `repeat-plus-r-empty-value`, `plus-m-file-empty-name`. A word with no digits that is not empty is still given back (`-o /file` is `-o` and a file), as the C resumes at it. |
| 117 | `-o` with a digit count past about 10^8 (2147483646 measured; 100000000 is not) prints a zero offset as `0` | ~~`0t0`, as for any count~~ **resolved 2026-10-30** | found 2026-10-04 by the argv fuzzer. The mechanism, measured 2026-10-30 against offsets 0, 12 and 99: `main.c` sums the digits in an `int` (`i = i * 10 + d`), which wraps, and `print.c` hexes an offset when `OffDecDig && len > OffDecDig + 2`, an `int` sum that wraps too. So 2147483645 is a limit like any (`0t0 0t12 0t99`); 2147483646 and 2147483647 wrap the `+ 2` negative and every offset is hex (`0 0xc 0x63`: `%#llx` writes zero as a bare `0`); 2147483648 to 4294967295 wrap the count negative, the same; 4294967296 wraps to 0, no limit; 4294967297 to 1 (`0t0 0xc 0x63`); 6442450943 to 2147483647. The `o` field the same. lsof-rs now keeps the count as the C's `int`, summed with explicit wrapping, and compares as the C does; unlike `-S` and `-r`, whose wrap would set a time and stays a C-DEFECT not reproduced (item 121), this one only spells a number. |
| 118 | its per-call timeout works **once per run**: `handleint()` `longjmp`s out of the `SIGALRM` handler, and glibc's `setjmp` is `_setjmp`, which saves no signal mask, so `SIGALRM` stays blocked from the first timeout on; `childx()`'s `wait()` and every later call are then unbounded. On a file system that does not answer the C hangs (`-p`, `-w -p`, `-S 2 -p`, a path argument, `+D`: no output after 150 s), a later slow `stat` is waited out in full, and `WARNING -- child process N may be hung.` is never printed | every call is bounded by `-S` on its own, in a helper process that is killed and replaced when one times out; nothing waits on a hung child, so nothing warns of one. Each call that times out costs the limit, one after another: a mount that does not answer costs every run that reads the table `-S` (15 s by default), N such mounts N times that, and a path argument on one a second limit after the table's; one `Readlink()` costs at most one limit (120) | **C-DEFECT, not reproduced — 2026-10-09** (item 94; `lib/misc.c:137,279,821-822`, `/usr/include/setjmp.h:47-49`). Measured with `differential/fuse_hang.py`: in hold mode the C parent shows `SigBlk 0x2000` and waits in `do_wait`; in delay mode (3 s) `-w -S 2 FUSE/.` waits out the argument's `stat` and succeeds. Ledgered as `fh-delay-second-stat-unbounded-in-the-c`; the hold cases the C cannot finish are `crates/lsof-cli/tests/bounded_calls.rs`, lsof-rs alone. **What a timeout leaves** (2026-11-02, row 124's review): a helper killed in state D cannot be reaped, and until the file system answers it keeps one pipe descriptor and one reader thread of lsof's. With an NFS mount listed every per-file call is bounded (124), so each file that meets a hung server costs one limit and one such helper. lsof-rs lets at most 16 (`MAX_WAITING`) wait: past that it starts none, and each further call fails at once with `EAGAIN` (`Resource temporarily unavailable`, a row's `(stat: …)`), with one warning (`lsof: WARNING: 16 killed helpers still wait on file systems that do not answer; no call is made while they do.`, unless `-w`); once one is reaped, calls are made again. Measured, a process with 40 descriptors on a mount that never answers, NFS listed, `ulimit -n 30`, `-S 2 -p P`: before, `can't open pipes: Too many open files`, exit 1, nothing listed, after 46 s, 23 helpers in D; now 32.1 s (the table's mount `stat` and 15 descriptors' limits), every descriptor listed, exit 0, 16 helpers in D (`bounded_calls.rs` `many_files_on_a_mount_that_never_answers_cost_at_most_the_cap`). The C hangs at the first. |
| 119 | `-O` makes the call in lsof under `alarm(TmLimit)`, which cannot end a FUSE or NFS wait; when the call returns after it, `handleint()` `longjmp`s to a `jmp_buf` no `setjmp` filled: `Segmentation fault`, exit 139 | `-O` makes the call in lsof with no limit, as documented, and lists when it returns. While it waits, lsof holds the `O_PATH` descriptor the `stat` opened (decision 3), where the C's `stat(2)` holds none: another lsof that `stat`s lsof's fds meanwhile waits too | **C-DEFECT, not reproduced — 2026-10-09** (`lib/misc.c:410,432-440`). Measured: delay 3 s, `-O -S 2 -p P`, exit 139; `-O -p P` (15 > 3) lists. Ledgered as `fh-delay-O-crashes-in-the-c`, unpinned (the listing holds fixture A's pid); lsof-rs's side is pinned by `crates/lsof-cli/tests/bounded_calls.rs`, `an_answer_in_time_is_taken_and_dash_o_has_no_limit` (`-O -S 2` on a 3 s answer lists, exit 0). |
| 120 | a timed-out `readlink` makes `doinchild()` return 1, not -1, and `Readlink()` reads that as a **one-byte link target from a buffer nothing filled**: the argument becomes another path (undefined behaviour) | a component whose `readlink` fails or times out is kept as it is, as the C keeps one whose `readlink` fails; and after a timeout no more of the path is read (**DECISION**, item 94's review): every later prefix is reached through the one that did not answer, so each would cost the limit again and leave another helper waiting — measured on a mount whose `LOOKUP` never answers, `-S 2 FUSE/x/x/x/x/x` took 12 s and left 8 helpers in D, and a mount source of ten such components made every `lsof PATH` 22 s. The C documents a limit per call and hangs at its second (118); lsof-rs bounds one `Readlink()` by one | **C-DEFECT, not reproduced — 2026-10-09** (`lib/misc.c:1072-1086`). Measured: FH's root holds `lnk -> /etc`, its `readlink` answered after 3 s; `-V -S 2 FUSE/lnk` says `no file system use located: FUSE/lnk`, the mount point. Ledgered as `fh-delay-readlink-timeout-in-the-c`, unpinned (the work directory); lsof-rs's side is pinned by `crates/lsof-cli/tests/bounded_calls.rs`, `a_link_that_never_reads_costs_the_limit_per_call`, and the stop by `lsof-core/src/readlink.rs`, `each_component_is_read_through_the_bounded_layer`. |
| 121 | **user-supplied numbers wrap** in a C `int` or `long` (`main.c`, `arg.c`): `-S 4294967295` is -1 and `-S 4294967297` is 1, each raised to 2 with a warning, and `-S 99999999999` is 1215752191; ~~`-o4294967297` is a hex limit of 1~~ (reproduced since 2026-10-30, item 117); `+L18446744073709551617` is `+L1`; `-r 4294967297` repeats every second; `-i TCP:4295011267` is port 43971, `-i :4294967295` is no port (`incomplete Internet address specification`), `-i :4294967295-1` the same, `-i :1-4294967295` an end below its start (`unacceptable port specification`) and `-i @4294967297.0.0.1` is 1.0.0.1 (measured 2026-10-17); `+c 4294967296` is accepted | **`-S` and `+L` saturate** (at `INT_MAX` for `-S`: no warning, no deadline that could overflow; at the largest count for `+L`; `-o` saturated too until item 117 found what its wrap prints, harmless to follow, and it now wraps as the C's does; ~~`-r` saturated, its delay and its count `c<N>`~~ **`-r`'s wrap reproduced 2026-11-18** (152): measured, `-r 4294967297` a delay of 1, `-r4294967296` one cycle and no marker, `-r 1c4294967297` one cycle, `c4294967298` two, `c4294967296` no count, `-r2147483648` a sleep of 2147483648 s, and lsof-rs's are the same, its sleep the C's `unsigned int`, so never for ever), and **the `-i` port and `+c` saturate** too (since 2026-10-17, item 112: a port past 65535 is accepted and matches nothing, as the C's unwrapped `int` does, so `:4294967376` matches nothing where the C's is port 80, `:4294967295` and `:1-4294967295` are accepted and match nothing where the C refuses them, `:4294967295-1` is refused as an end below its start, and an IPv4 octet saturates too, so `@4294967297.0.0.1` is a host name, and since 2026-11-11 (38) one glibc answers as a number that is no address: `unknown host name (4294967297.0.0.1)`; `+c` reads its leading digits as `atoi()` does, `+c 1x` being `+c 1`, and a width past 15 is `+c N > what system provides (15)`, N the saturated value, where the C's `atoi()` wraps `4294967296` to 0, no limit, and accepts it). `-p`, `-g`, `-u` and `-d` are the ledger's `*-overflow-*` entries, all refused | **C-DEFECT, not reproduced — 2026-10-09**, one row for the family. Measured: the `-S` values here, and for the others the overflow audit of 2026-10-09 (each command against a fixture with fds at offset 0x123 and 2^63-1). Ledgered for `-S` as `opt-S-wraps-negative-in-the-c` and `opt-S-wraps-to-one-in-the-c`, for `-i` as `inet-port-wraps-to-none-in-the-c`, `inet-port-range-end-wraps-in-the-c` and `inet-octet-wraps-in-the-c`; the others have no case. |
| 122 | `avoiding stat(P): -b was specified.` prints `P` **raw**, where the same run escapes it in `avoiding readlink(P)` and in the status error: a path named `e<ESC>[2Jx` puts an ESC byte on the terminal | escapes it (`^[`) | **C-DEFECT, not reproduced — 2026-10-09**, kept by the user's choice of 2026-11-18 ("KEEP ESCAPING"), and said in `lsof -h` and `docs/lsof-rs.1` (DIFFERENCES FROM THE C LSOF) (`lib/misc.c:1011,1519`: `fprintf("%s")`, not `safestrprt()`). Measured with `od -c` on `-b -f -- 'e\033[2Jx'`. No differential case can isolate it while the C names every mount under `-b` (the ledgered `opt-b-*` cases); `crates/lsof-cli/tests/arguments.rs` pins it. Item 112's class, which joins it here. The two `-e` messages are of the class (item 110, measured 2026-10-17 with `-e 'no<ESC>[2Jsuch'` and `-e '/no<ESC>[2Jsuch'`): `enter_efsys()` prints a value that is no path with `"%s"` (`arg.c:586-588`) and `main.c:1154` an unmounted one with `%s`, both raw; lsof-rs escapes both (`"no^[[2Jsuch"`). **Widened 2026-10-17** (item 112): the C prints raw, each measured with an `\e[2J` value and `od -c`, `-i`'s protocol, host name and service name in `unknown protocol name (P)`, `unknown host name (H)`, `unknown service S [for P]` and `TCP=n and UDP=m S ports conflict` (`arg.c:1300-1302, 1430-1432, 1502-1504, 1519-1533`; the spec after `-i ` it escapes); the `%c` option letters (`illegal option character`, `unknown cross-over option`, `unknown file struct option`, `unknown field`, `unsupported TCP/TPI info selection`); `-K not followed by i (but by V)`; `-c^X and -cX conflict.`; every `-s` message; and the `-d` mixture's item (`exclude in an include -d list: ^2<ESC>[2J`), which an item-51 note had kept raw on purpose. lsof-rs escapes each as `safestrprt()` would. `invalid regexp modifier: X` (38) is of the class, the modifier a `%c` in the C: escaped here by the one rule for a quoted argument, so a backslash is `\\` and a tab `\t` where the C prints the byte (`-c '/a/\'`). |
| 123 | the child that reads links and `stat`s is a **fork**: in lsof's own listing it has the parent's command name and working directory, fds 0r and 1w on two pipes and nothing else, and the parent holds the other ends (fds 5w and 6r here) | the helper is the binary **re-executed** (`/proc/self/exe`; through the loader when lsof was run by naming it): the same command name (it takes its parent's) and working directory (it inherits lsof's), fds 0r and 1w on two pipes, but it has `/dev/null` on fd 2, opened for reading and writing (`2u CHR 1,3 … /dev/null`; until the reviews of 2026-11-21 it was `2w`, std's `Stdio::null()`, an open for writing alone, which waits for ever where `/dev/null` is a FIFO: every run that started the helper hung there while the C, which opens `/dev/null` once, read and write, listed), ~~and it holds any fd lsof was given without close-on-exec, which std cannot close~~ (since 2026-11-21 it holds none: lsof closes every descriptor from 3 up it was started with before anything else, as the C does, and so does the helper as it starts, row 170); lsof holds the other ends at its own numbers. It runs on every run that makes a bounded call (one that reads the mount table, every one but `-f`, or names a path or a `+d`/`+D`), unless `-b` or `-O` is in force. While it waits on a call it holds what the call opened: the `O_PATH` descriptor of a `stat` (decision 3: the one std `stat` that mounts no automount point) or a directory being listed; killed there, it keeps it until the file system answers, and **anything that `stat`s `/proc/HELPER/fd/N` meanwhile waits too** — the C's lsof listing the host, another tool, and an lsof-rs that is not the same file. lsof-rs itself neither `stat`s nor lists a helper's close-on-exec descriptors, which are exactly those (its pipes and `/dev/null` are not close-on-exec, and since row 170 it has no other it did not open): this run's helpers by pid, another run's when it runs this same file (`/proc/PID/exe`) with the helper's argument and lsof's command name. And lsof has a second thread per helper started, which reads its replies (one stays, blocked in a pipe `read`, for each helper killed): they are listed as tasks (TASKCMD `lsof-safe`, its own fd directory `/proc/PID/task/TID/fd` at descriptor 6 of its rows) on every run with no selection, where the C lists tasks too (`SelAll` includes `SELTASK`, `src/main.c:1034`), and under `-K`, so a plain `lsof` gains the TID and TASKCMD columns and `lsof -K -a -c lsof` lists lsof, where the C, single-threaded, lists nothing (amended 2026-11-21, the parity review's DOC-1: this had said `-K` alone) | **DECISION — 2026-10-09** (item 94). `/dev/null` because std has no closed stdio; the exec because a thread blocked on FUSE cannot be abandoned (measured); pipes, so that the helper's fds 0 and 1 are FIFOs as the C's child's are, and std gives a pipe read no timeout, hence the thread (a socket would have needed none, and shown as `unix`). The working directory had been `/`, with a relative path sent through `/proc/<lsof>/cwd`; the review found that named another process's directory in a pid namespace sharing the host's `/proc`, so the helper now works where lsof does, as the C's child. The descriptor a waiting helper holds was found the same way: `lsof -S 2` beside a mount that never answered dropped the mount and then hung on its own killed helper's fd 3 (and so did the C's `lsof -b -w -p HELPER`); `crates/lsof-cli/tests/bounded_calls.rs`, `a_killed_helper_holds_nothing_a_scan_waits_on`, pins that two whole-host runs in a row, a `+D` and a path argument each end within their limits. Measured with `lsof -n -P -a -c lsof -d 0-9,cwd` and `-K -a -c lsof -d cwd` for both binaries. Since 2026-10-17 (item 110) the helper starts only on a run that reads the mount table or names a path or a `+d`/`+D`, never under `-i` alone, which reads no table in the C either: `opt-i-alone-under-a-descriptor-limit` lists in both. **Amended 2026-11-21 (row 166):** lsof's own listing now has the C's `/proc` and `/proc/PID/fd` rows (it had a row it could not read instead). The helper's pipes are lsof's descriptors 4 and 5 and `/proc/PID/fd` 6, where the C's are 5 and 6 and `/proc/PID/fd` 4 (its child is forked while `/proc/mounts` is open as 3); with a path argument, which starts both first, the numbers are the same; under `-b` and `-O`, where no helper starts, both have `/proc` at 3 and `/proc/PID/fd` at 4 (measured as PID 1 of a PID namespace). Ledgered, pinned: `own-rows-descriptor-numbers`. |
| 124 | when the mount table lists an NFS mount (`HasNFS`), the C makes every per-file `stat` as well — cwd, rtd, txt, each fd's `lstat` and `stat`, mapped files, unix-socket paths — through `statsafely()`, and after a failure `statEx()` `stat`s the parent directories; a row it could not `stat` is `unknown`, named by the link's source, with `(lstat: …)` and `(stat: …)` in NAME; with an NFS mount recorded (`HasNFS` 2) a file on it is `N_NFS`, its NAME followed by ` (SOURCE)` | ~~per-process `stat`s are made in lsof, unbounded, NFS or not, as the C makes them without NFS~~ **resolved 2026-11-02** | **resolved 2026-11-02, like the C** (the owner's decision of 2026-11-02: "row 124 like the C", its `-b` row shapes and `statEx()`'s errno included): see "Fixed by making the per-file calls through the bounded layer when an NFS mount is listed" above. Measured as recorded here since 2026-11-01 (a table with `srv:/export DIR nfs4 rw 0 0` bound over the `/proc/mounts` link through an `O_PATH|O_NOFOLLOW` descriptor, in a mount namespace of its own); the differential now does the same (`LSOF_DIFF_MT=nfs`, fixture NFS, 26 cases, all MATCH; 5 under `nomounts`), and `mount_stat_audit.py` compares each binary's per-file calls in its child (the same, none in lsof itself). lsof-rs reads `/proc/mounts` now, the name the C opens, and, as the C, ends the run where it cannot open it (`can't fopen(/proc/mounts, "r"): …`, exit 1; measured with a procfs mounted `subset=pid`, which has none, and the differential's `LSOF_DIFF_MT=nomounts`). **Fix round (2026-11-02, the reviews)**: a process an exclusion names is not read (`is_proc_excl()`: `lsof -b -u ^root` 236 lines of warnings, as the C, where lsof-rs had printed 1873); a network selecter ORed with process selecters reads an unselected process's fds alone for sockets, decided per process as the C's `Ckscko` (`lsof -b -U -p P` 381 lines against the C's 387, the rest lsof's own fds, where lsof-rs had printed 577); at most 16 killed helpers wait on a hung server (118); another run's helper is told without a `stat` in lsof of a user's executable (THREAT-MODEL). The `No such file or directory` of an `rtd` row, and of a `cwd` one directly under `/`, is `statEx()`'s initial errno where it has no parent to try; reproduced, as decided. What stays open: the C's `get_unix()` `stat`s every bound AF_UNIX path `/proc/net/unix` lists, where lsof-rs `stat`s a socket's path only when a path argument may find it (through the helper under NFS); and the C's timeout working once per run (118). A file-system argument naming an NFS mount (151) is resolved 2026-11-07, like the C. |
| 125 | a row locates **one** search item: `is_file_named()` tries the file arguments, then the file-system ones, marks the first that names the row and returns (`dfile.c`), so a file-system argument whose only open file another argument also names is `no file system use located`, exit 1 | ~~marks every item a row matches: exit 0~~ **resolved 2026-10-18: one item per row** | see "Fixed by naming a located row by its search item, as the C binds it, and printing a numeric owner as the C does" above. Found 2026-10-09 measuring item 101: `lsof -V -a -p H T T/f`, `T` a tmpfs whose only open file is H's `T/f`, in either order, and with `-d 99`, which prints no row. The mechanism of items 17 and 84, reproduced with them on the maintainer's decision of 2026-10-18. Pinned by `path-file-and-its-file-system-one-item-per-row` and `path-file-system-and-its-file-one-item-per-row` on fixture DN. |
| 126 | an `O_PATH` descriptor on a socket file (its link a path, its `stat` `S_IFSOCK`) is a socket no table names: `process_proc_sock()` finds no table entry and no `system.sockprotoname`, so `sock`, SIZE/OFF `0t0`, NAME `can't identify protocol` (`(-X specified)` under `-X`; `dsock.c:4145-4166`) | ~~typed by its `stat`: `SOCK`, SIZE `0`, its path for NAME~~ the C's row | **resolved 2026-11-02, like the C** — see "Fixed by the smaller Linux rows" above (`sock-file-held-by-path-row-in-the-c`, `-X`, `-J`, all MATCH). Found 2026-10-10 reviewing item 101. The C first looks the file's `st_ino` up in its protocol tables (`dsock.c:3454` and after), so a socket file whose inode number equals a listed socket's would print that socket: a coincidence of numbers on two file systems, not reproduced. |
| 127 | a `+d`/`+D` entry whose path is **4097 bytes or longer** is `can't lstat(P): No child processes`: `doinchild()` sends its child the path, the child's `r_arg` holds `MAXPATHLEN + 1` bytes and it exits on a longer one, and the parent reports its failed read of the reply as `ECHILD`, the error of an `lstat` no one made (`lib/misc.c:256-430`); under `-O`, which makes the call in lsof, `File name too long` | `can't lstat(P): File name too long`, the kernel's `ENAMETOOLONG`, by default and under `-O`; the entry is no item in either | **C-DEFECT, not reproduced — found 2026-10-10** by item 111's review, measured: an entry of 4097 and of 4100 bytes says `No child processes` in the C and `File name too long` in lsof-rs, one of 4096 bytes `File name too long` in both (the C's child takes it, and the kernel refuses it), and the listing and exit status are the same. The walk alone shows it: a path argument that long is `readlink() path too long` in both, before any `stat`, and a link that long cannot be `lstat`ed to be followed. Pinned by `crates/lsof-cli/tests/arguments.rs`, `a_walk_entry_past_path_max_is_file_name_too_long`; no differential case (the work directory). |
| 128 | a regular file on the `mqueue` file system the table records (`MqueueDev`, `fstype` exactly `mqueue`) is typed **`PSXMQ`**, a POSIX message queue (`dnode.c:815-819`), on every run that reads the table; under `-b`, which records no mount, it is `REG` | ~~`REG`~~ **resolved 2026-10-30** | found 2026-10-09 measuring item 110. Measured 2026-10-30 with two queues `mq_open`ed (read/write and read-only) and `mqueue` mounted: only TYPE differs, `PSXMQ` in the table, `-F t` and JSON; size (the queue's text, 80), device, inode, link count, `-s`, `-o`, `+L` as for a regular file; a path or file-system argument finds it; `REG` before the mount, under `-b` and on a run that reads no table; `UNKNfd` under `-e` of the mount; `-E`/`+E` print no peer for a queue no other process holds (an endpoint row, which lsof-rs does not make on Linux, is unmeasured). The CLI hands the table's `mqueue_device` to the backend (`Selection::mqueue_device`), which types a regular file on that device `PSXMQ`. Fixture MQ, beside an `mqueue` mount of the run's own (the mount-table wrapper's `mqueue` mode). |
| 129 | the C reads all of `/proc/mounts`, a `malloc` per mount | reads at most 64 MiB of `/proc/mounts` (`/proc/self/mounts` until 2026-11-02, row 124), cut after the last whole line; the mounts past it are not in the table: a path argument naming one is a plain file, an `-e` of one is refused, and nothing is said of one that cannot be `stat`ed | **DECISION — 2026-10-17** (item 110): no unbounded allocation from what the kernel writes, where a local user who may mount chooses the names (`fusermount`; `fs.mount-max` is 100,000). 64 MiB is two hundred times this host's table of 26 mounts and a table of 100,000 mounts of 600 bytes; no table seen on a real host is near it. Pinned by `lsof-backend-linux` `mounts.rs`: `a_table_past_the_cap_is_cut_after_a_whole_line`, the cut, and `the_table_and_its_types_are_read_up_to_the_cap`, both reads of the table (the mounts, and `-Z`'s types) through it; before the item's review the reads called it each with the path and the cap, and either could have read the whole file with no test noticing. `mutants/mounts.toml`: `mounts-read-unbounded`, `load-reads-unbounded`, `types-reads-unbounded`. |
| 130 | an `-e` or `+e` path that the table recorded from a row it `stat`ed names a mount the table had `stat`ed, and `isefsys()` gives a file on it that entry's device and its `st_rdev`, which a directory has as 0: DEVICE `0,0`, `-F` `D0x1c` and `r0x0` (`dproc.c:758-768`, the table preferring `rdev`, `print.c:1040`). Two ways lead there: the `-e`/`+e` comes after the first `+d`/`+D`, where the table was read without it; or an earlier row's directory reaches the path through a link, so that row is `Readlink()`ed to it and `stat`ed, and the path's own row is its duplicate | `UNKNOWN` (`-F d`), as for any `-e`/`+e` file: the row was never `stat`ed | **C-DEFECT, not reproduced — 2026-10-17** (item 110, the brief's m6), measured with a process whose cwd is /dev/shm: `+d D -e /dev/shm -p P` gives the C's `UNKNcwd 0,0`, `-e /dev/shm +d D -p P` `UNKNcwd UNKNOWN` in both; with `+e`, on a tmpfs M in a private namespace, `+d D +e M` gives the C's `-F` `D0x2a`, lsof-rs's `dUNKNOWN`. **Widened 2026-10-17** (the item's review; the row had named the `+d` way alone): in a private namespace, a mount on `hq/m` hidden by one on `hq` that holds `m -> B/plain3`, listed before the mount on `B/plain3`, is read as `B/plain3` and `stat`ed; then `-e B/plain3` and `+e B/plain3`, with no `+d`, give a process with its cwd and fd 3 there `UNKNcwd 0,0` and `UNKNfd 0,0`, `-F` `D0x2c`, in the C, and `UNKNOWN` (`dUNKNOWN`) in lsof-rs, whose table records the same `stat`ed entry (measured). The DEVICE cell names no device (a directory's `st_rdev`), and which it shows depends on where the `-e` stood and on the order of the mounts. Ledgered as `exempt-after-plus-d-names-a-device-in-the-c`, unpinned (the work directory); the link shape has no case, since fixture MT may name no process on its mounts. |
| 131 | `-e` with no word after it, the last on the command line, prints `-e not followed by a file system path: "(null)"`: `enter_efsys()` hands `printf` a null pointer for `%s` (`arg.c:586-588`; undefined behaviour, glibc prints `(null)`) | `-e not followed by a file system path: ""` | **C-DEFECT, not reproduced — 2026-10-17** (item 110), measured with `lsof -a -p 1 -d cwd -e`. stderr only: exit 1, nothing listed, in both. The same null pointer, and the same line, for `-e --` and `+e --`, where `GetOpt()` hands no value for `--` (`GOv = NULL`; measured 2026-11-19: `-e -- FILE`, `+e -- FILE`, `-e -- -t`, `+e -- -t FILE`, each `"(null)"` from the C and `""` from lsof-rs, exit 1 in both). |
| 132 | a `/proc/mounts` line longer than 4,095 bytes is read in pieces: `fgets()` into `char buf[MAXPATHLEN]` (`dmnt.c:378,402`), each piece taken as a line, the first lacking its type and the rest naming no directory from `/`, so the mount is not in the table; a piece could as well give a mount a cut source | reads each line whole, and records the mount | **C-DEFECT, not reproduced — 2026-10-17** (item 110), measured in a private mount namespace: a tmpfs whose directory, 1,701 bytes with 1,600 spaces, makes a 6,532-byte line (`\040` each) is no file system to the C, `+f -- srclong` saying `not a file system: srclong` and the directory a plain file (`no file use located`), where lsof-rs finds the file system (`no file system use located`). No differential case (the work directory). |
| 133 | the `-u login name > 32 characters:` message prints the item with `safestrprtn(item, len)`, cut at the item's byte length after escaping, so an item an escape lengthens loses its tail: `-u` of 30 `a`s and `<ESC>[2J` prints `aaa…a^[[2`, and of `^` and the same, `^aaa…a^[[` (the cut is the name's length, without its `^`) (`arg.c:2000-2002`) | prints the whole item escaped: `aaa…a^[[2J`, a non-ASCII byte as `\xNN` as `safestrprtn()` prints it (`é` is `\xc3\xa9` under C.UTF-8, measured; the rest of the item cut by the C) | **C-DEFECT, not reproduced — 2026-10-17** (item 112), measured with `od -c`. stderr only: exit 1 and nothing listed in both. The echo is there to name the item, and a cut one names another. Pinned by `args.rs` `no_option_error_holds_a_control_character` (escaped) and `an_empty_id_list_item_is_id_zero`'s long-name message. |
| 134 | an Internet TCP, UDP or UDP-Lite row's JSON object has no `name`: `json_print_file()` prints `Lf->nm` (`print.c:1991`), NULL for those rows, whose address `printname()` composes later | `"name"`, the `-F n` text (`127.0.0.1:P->127.0.0.1:Q`), no state | **C-DEFECT, not reproduced — 2026-10-17** (item 91). Lsof.8 says JSON's field selection follows `-F`, and `-F n` prints the address; without it a `-i -J` run loses every address, and the Windows oracle gate reads them from `-J`. Every other key of those rows matches (`json-sockets-inet-fields`, `json-udplite-fields`). Ledgered: `json-sockets-inet`, `json-sockets-states`, `json-tcp-info-Tq-default`, `json-udplite`. Byte identity, if the maintainer prefers it, is one predicate in `render/json.rs`. |
| 135 | JSON strings pass DEL, the C1 controls (U+009B is the 8-bit CSI) and U+2028/U+2029 raw (`json_puts_escaped()`, `print.c:103-146`), escaping only `"`, `\`, `\b`, `\f`, `\n`, `\r`, `\t` and the other C0 controls | the same, and those too, as `\u007f`, `\u009b`, `\u2028` (lowercase hex) | **C-DEFECT, not reproduced — 2026-10-17** (item 91). A document is read on terminals too, and U+2028/2029 end a line to JavaScript and to line-oriented readers of `-j`; a decoder reads the same string. The terminal-safety stance is rows 59 and 122's. Ledgered: `json-hostile-name`, `json-hostile-command-ascii`, `json-hostile-command-non-ascii`; pinned by `golden.rs` `json_escapes_like_the_c`. |
| 136 | `-V`'s not-located lines go to stdout after the JSON document (`-J -V -p 999999` prints the envelope, then `lsof: process ID not located: 999999`), though Lsof.8:927 says stdout is always valid JSON | the same | **followed — 2026-10-17** (item 91), measured; case `json-search-V`. Whether upstream fixes its page or its code is open. |
| 137 | `-j -r` prints a blank line after each cycle, and an empty cycle is that line alone (`main.c:1527-1531`); `-J -r` one document per cycle | ~~no separator after `-j`~~ **resolved 2026-10-17** | see "Fixed by adopting the C's JSON schema" above; `Format::repeat_marker`, measured with `od -c` (`-j -r1 -p 999999` is `\n\n\n` in 2.5 s from both). |
| 138 | a unix row's `tcp_info` is always `{}`: the writer looks the socket type (1/2/5) up in the TCP/UDP state tables and reads `lts.state.i`, which the unix path never sets (`dsock.c:3674`, `lib/proc.c:126`), where `-F` prints `TST=CONNECTED` | `{}`, the same | **C-DEFECT, latent, no divergence — 2026-10-17** (item 91). Measured `{}` on every unix row of 16 interleaved sockets; reading an uninitialised field could print a state some day. lsof-rs never prints one there. THREAT-MODEL §6a. |
| 139 | a row a file argument locates is named by that argument: `is_file_named()` copies the search item's name, `Readlink()`'s spelling of it, over the row's (`snpf(Namech, Namechl, "%s", s->name)`, plus ` (DEVNAME)` for a device, `dfile.c:297-318`), so a relative, `./`, `//` or `..` spelling prints as typed, a link in it resolved, in the table, `-F n` and JSON's `name` alike | ~~prints the path the process opened it by, absolute~~ **resolved 2026-10-18: named by the argument** | see "Fixed by naming a located row by its search item, as the C binds it, and printing a numeric owner as the C does" above. Found 2026-10-17 by item 91's fidelity review, pre-existing; the maintainer decided on 2026-10-18 that it, and row 17 with it, be done as the C does. The ` (DEVNAME)` the row once named is never added on Linux: only a file-system item has a `devnm`, and such an item renames nothing (`//dev/null` prints `//dev/null`, measured). Pinned by `path-relative-argument-names-the-row` (and `-json-row`), `path-argument-*` and `path-plus-d-doubled-slash-names-the-directory-without-it` on fixture R. |
| 140 | **FreeBSD: measured on one host.** The backend and rows 141-148 were written from the C's FreeBSD dialect (`lib/dialects/freebsd/`) and FreeBSD's headers. On 2026-11-21 both ran side by side for the first time, on FreeBSD 14.5-RELEASE amd64 (UFS, devfs; a QEMU guest, emulated CPU), the C built with autotools from this tree (clang 21.1.8 `-O2`), as a normal user and as root | the backend, `crates/lsof-backend-freebsd` | **MEASURED on 14.5 amd64 — 2026-11-21; OPEN for the rest (F1).** "FreeBSD: the first run beside the C" above says what the first run showed and what was done. Measured and matched: 141, 142, 145, 146, 147, 180, 181, 182, 183, and of 144 the points where the helper starts. Measured and kept different, by decision: the helper's descriptor 2 (144), the device cache and `-k`/`-m` with a path (148), the C's `+M` that blocks (185), its process table read once (186). Measured and open: host and service names (185). Still from source alone: 143 and 144's timeouts (no file system here fails to answer). **Not measured** (at the first run; IPv6 beyond `::1` since measured, 180): ZFS, FreeBSD 15.x and 13.x, i386, NFS (so `-N` selecting a file, and `-S`/`-b` against a server that is down), nullfs, jails, procfs, SCTP, the C built by `./Configure`. `differential/freebsd-check.sh` is the side-by-side; `.cirrus.yml`'s `lsof_rs_task` would run it on 14.3 and 15.0 if Cirrus CI were connected to this repository, which it is not. **The second run** (2026-11-21, the script's own `build` step from a copy of the tree, then `compare`): the three crates' tests 558 passed, none failed, one ignored; of 88 comparisons scored, 86 the same as a normal user and 86 as root. The two that differ, in both: `lsof -n -P /dev/null`, one row more, the helper's descriptor 2 (144); and the whole host byte for byte, where the six rows of the lsof that lists are its own (the same command line with the lsof processes' rows aside is the same: 85 lines as a user, 259 as root). A first root run had a third, `-i -T fqs`: an `sshd` session of the person watching it, caught between two states by the two binaries 40 ms apart; run again with no other session open it was the same. `-D ?` is printed for both and not scored (148). **The final run** (2026-11-21, the final tree, the helper's `/dev/null` opened by lsof for reading and writing included: the whole repository copied into a new directory, the C built there by autotools, lsof-rs from nothing; every run of either binary under `ulimit -v 2097152` and `timeout`): the three crates' tests 561 passed, none failed, one ignored (`tests/freebsd.rs`'s six among them); of 88 comparisons scored, 86 the same as a normal user and 86 as root (no other session open), the same two as in the second run, the helper's descriptor 2 now `2u` (144). **The third run** (2026-11-21, after the two reviews of that work: "FreeBSD: the two reviews of the first-run fixes"; the integrated tree with the Linux fixes of that day, copied whole into a new directory, the C built there by autotools; the script now bounding every run and comparing the OR forms of 181, the `-k`/`-m` give-backs and 22 `-c /re/` expressions of 183): the three crates' tests 572 run, one failed, a test's own expectation (it did not escape the backslash of `/a\w/` as the message does), fixed and run again (lsof-cli's 121 passed); of 120 comparisons scored, 118 the same as a normal user and 118 as root (no other session open), the two the expected ones (the helper's `2u`, and the whole host with lsof's own rows). **The fourth run** (2026-11-21, after the two reviews of the third: "FreeBSD: the two reviews of the third run"; the tree synced file by file into the third run's copy and rebuilt there; the script now also comparing 15 more `-c /re/` expressions of 183, `i` and the escapes among them, and a process named `z\377\376`, by its bytes, in `-F`): the three crates' tests 581 run, 580 passed, none failed, one ignored; of 140 comparisons scored, 138 the same as a normal user and 138 as root (no other session open), the two the expected ones again. A first run of it had the `z\377\376` fixture beside every other comparison, and 9 differed: the C's undersized COMMAND column (ledger `hostile-comm-utf8-table`) in every table that listed it, and the U+FFFD of its path's NAME (93); the fixture lives for its own runs now, in `-F`. A command that is not UTF-8 is kept as its bytes there now, as on Linux (93). **Not measured:** ZFS, FreeBSD 15.x and 13.x, i386, NFS (so `-N` selecting a file, and `-S`/`-b` against a server that is down), nullfs, jails, procfs, SCTP, the C built by `./Configure`. |
| 141 | `-K` lists every thread (`HASTASKS`), in both builds: the autotools one defines it where `kinfo_proc` has `ki_numthreads` (`configure.ac:373`, `autotools/autotools.h.in:97-99`), and `./Configure` adds `-DHASTASKS` on the same test (`Configure:1145-1151`), whatever `machine.h:457` leaves commented out. Under `Ftask` (`-K`, not `-K i`) the dialect reads `kern.proc.all`, a `kinfo_proc` a thread (`dproc.c:390`), and makes each an entry whose TID is `ki_tid` (`:443`, `:476`), a single-threaded process's one thread included, reading the process's files again for each; `main()` orders them by PID, then TID (`comppid()`). No entry has a task command (`Lp->tcmd` is never set): the table is `COMMAND PID TID USER …` with no TASKCMD (`print.c:847-860`), `-F` gives `K` after `p` and no `M`, JSON `"tid"` and no `"task_cmd"`. `-K -p P` without `-a` ORs: every task of every process, and P. As root the kernel's process (PID 0) has a row set a thread. A run without `-K` lists no task, a bare one included (`Ftask`, never `Selflags`). `-t` prints each PID once | ~~accepted, and no task listed: exit 1~~ the same: an entry a thread from `kern.proc.all` (`ki_tid` at 600 on amd64, 520 on i386, measured from 14.5's headers), in PID and TID order, the process's rows read once and given to each of its threads, which share them (`lsof_core::Files`: one list a process, copied only for an entry the selection takes rows from; each entry had had a copy of its own, so that a run's memory was the threads times the files, the safety review's LOW-1); TID with no TASKCMD (the table shows each column by itself, as `print.c` does: a Linux task has both). Under `-K` with a path argument lsof's own process has a second thread, the helper's reader (`lsof-safefs`, `safefs.rs`), so it is two entries where the C's lsof is one (`-K -a -c lsof /`; Linux's row 123 says the same) | **resolved 2026-11-21, measured** on FreeBSD 14.5 amd64 as a user and as root: a process with one thread (`sleep 6883 100101 tester …`), one with four (`threads 1647 100152`, `102740`, `102741`, `102742`), the kernel's (`kernel 0 100000 root cwd …`, 43 threads), `-K -a -p`, `-K -p` (ORed), `-K i`, `+K`, `-K x` (`-K not followed by i (but by x)`), `-t`, `-F pKMcftn`, `-J`, `-j`, `-R -g`, `-V -K -a -p 99999` (`process ID not located: 99999`, `no tasks located`, exit 1), and the whole host's `-K` as root (`-K -p P`, 360 lines in the last run): each byte-identical, the lsof processes' own rows aside. The C selects by no TID. **The shared rows measured 2026-11-21** on FreeBSD 14.5 with the safety review's fixture (1,001 threads, 206 descriptors; `-n -P -K -p P`, 206,331 lines, `/usr/bin/time -l`): see "FreeBSD: the two reviews of the first-run fixes" for the maximum resident sizes before and after, and the C's. Not measured: 15.x, i386 (`kinfo_proc` is the same size there; the offset is 14.5's), the `./Configure` build (from its source). Unit tests on Linux (`rows.rs`, `golden.rs`), a live test and `tests/freebsd.rs` on FreeBSD; `mutants/freebsd-run1.toml`. |
| 142 | `+f c`, `+f f`, `+f g`/`G`, `+f n` (`HASFSTRUCT`, none of `HASNOFS*`, `machine.h:177-182`; `main.c:412-458`): FCT (`FCTTL`, `common.h:488`) is `kf_ref_count`, for every numbered descriptor; FILE-ADDR is `xf_file` and NODE-ID `xf_data` (a vnode's or FIFO's `xf_vnode`, `dnode.c:338-343`) where `kern.file` lists the descriptor; FILE-FLAG is `xf_flag`, else `kf_flags_to_fflags(kf_flags)` (`dproc.c:137-189`), named by FreeBSD's `Pff_tab[]` (`dstore.c`: `R`, `W`, `NB`, `AP`, `ASYN`, `FSYN`, `LCK`, `NTTY`); the columns after TYPE in that order, right-aligned (`print.c:782-801`, `:982-1030`); `-F`'s `F`, `C`, `G`, `N` in that order (`:2280-2298`), listed by `-F ?` and in the default set; JSON the flags alone | ~~none of the four; `g` and `G` refused~~ the same columns, letters, fields and names; a `cwd`, `txt` or other special has none (the C's search of `kern.file` for a negative descriptor finds none); on i386 an address is cut to 32 bits, as the C's `KA_T` is. `kern.file` is read only where a row needs it, where the C reads it every run (`dproc.c:407`), so `reading xfile list failed` is said only then | **measured 2026-11-21, matched** (FreeBSD 14.5 amd64): `+fcfgn`, `+fG`, `-F pfnCFGN`, `-J`, `-j` and `-F ?` byte-identical, and a fixture of open flags: `R`; `W,AP`; `R,W,NB`; `R,W,FSYN`; `R,LCK`; `R,W,NB,ASYN` (a socket); `R,W,0x10000` (`O_DIRECT`, which the table does not name); the hex form `0x4001;0x0`. Those bytes are `tests/golden.rs`'s `the_file_flags_column_is_freebsds_cs`, which runs on FreeBSD. Followed from source 2026-11-20 (`process_kinfo_file()`, `print_fflags()`); the numbers are 14.3's and 15.0's `sys/fcntl.h` and `sys/user.h`, by preprocessing the C's own headers for amd64 and i386, which agree. `xf_count` is not what the C prints. Not measured: i386, 15.x. |
| 143 | `readvfs()` `statfs(2)`s each vnode's path in lsof itself, not through `doinchild()`, and `-b` does not avoid it (`dmnt.c:195-248`): a path on a file system that does not answer stops the C. It is asked of every vnode, FIFO and special of a process before any of its rows is made (`dproc.c:238-244`), and keeps a list for the run: an entry is found by `fsid`, else by the two names `statfs` gives | the same, through `sys::statfs_path`, once per file system, the first pass and the list included (`rows::VfsList`, `precache_vfs`; a file with no path had had no NAME where an earlier record had not named its file system) | **the rows it makes measured 2026-11-21** (FreeBSD 14.5 amd64: every vnode row of the host identical, a file with no path named `/ (/dev/gpt/rootfs)`); **a file system that does not answer: followed from source, unmeasured — 2026-11-20**, unbounded as the C's is, by decision: the rule is the C's own, and a bound would change what a slow file system's rows say (the C waits and names the file system; a bound would print the path alone). THREAT-MODEL §3 lists it as a liveness hazard. |
| 144 | `readmnt()` `stat`s each mount point with `statsafely()`; one it cannot `stat` is kept, with `assuming "dev=…" from mount table` (`(dev_t)mb->f_fsid.val[0]`, an `int32_t` with its sign). Every mount's source goes through `Readlink()` and `statsafely()` too, a path or a name like `devfs` (`dmnt.c:167-177`). `statsafely()`, `lstatsafely()` and `Readlink()` make each call in a child forked once, at the first of them, and kept: its descriptors 0 and 1 the two pipes and every other closed, 2 included (`dup2()`, `closefrom_shim(ctx, 2)`, `lib/misc.c:326-345`), under `alarm(TmLimit)`, killed and forked again after a timeout, `errno = ETIMEDOUT` (`lib/misc.c:256-470`, `:286`), which FreeBSD's `strerror()` gives as `Operation timed out` (`sys/errno.h`: 60) | ~~through the in-process `SafeFs`: `-S` did not bound it on FreeBSD~~ the same rule (`mounts.rs`), each call through a helper process started by the first of them (row 182 says which runs make one), built as Linux's is (rows 94, 110, 123): this binary, by the path the kernel gives for it and nothing else (no search of `PATH`), run again with an argument no user types, an empty environment, its stdin and stdout pipes (it refuses to serve otherwise: `--lsof-rs-freebsd-bounded-calls-helper is lsof-rs's own, started by lsof; not an option`, exit 2), `/dev/null` on fd 2 where the C's child has none, and every other descriptor closed (`closefrom(3)`); kept between calls. That `/dev/null` is opened by lsof, for reading and writing, and handed over: the open the C makes of it as it starts (`open("/dev/null", O_RDWR)`, `main.c:178`). It had been `Stdio::null()`, an open for writing alone, which waits for a reader where the name is a FIFO (a `/dev` that is not devfs): measured on FreeBSD 14.5 with a FIFO and `sh` under `timeout 5`, an open for writing alone and one for reading alone each waited the limit out and the open for both returned at once, as on Linux. One that cannot be opened is no helper, and the run ends `can't fork` with the open's error, where the C, which opens `/dev/null` on every run, ends at once in silence, exit 1. It greets with the build it is (the version and the executable's device, inode, size and time, taken as lsof starts), and one that greets otherwise is killed and the run ends `can't fork: No child processes`. Each wait for an answer is given `-S` seconds (15, at least 2), a listing's in frames sent at least every 100 ms, so a large directory that keeps coming is read whole however long it takes, and a wait past the limit, even for a frame already waiting, is `Operation timed out` (`Connection timed out` on Linux), the helper killed and the next call starting another; one that cannot be started ends the run, `can't fork` or `can't open pipes`, as the C's `fork()` or `pipe()` does. At most 16 killed helpers may wait unreaped on a file system that does not answer; past that a call fails at once, `Resource temporarily unavailable`, and one warning says so (Linux's). Path arguments, `+d`/`+D` and a mount's source go through it too, as through the C's `doinchild()`; `-O` makes them in lsof and `-b` none, as before | **measured 2026-11-21 where a healthy host can show it** (FreeBSD 14.5 amd64): `lsof /` lists two lsof processes, as the C lists itself and its child; `+d`, `-S 2 +D`, `-O -p` and `-b /` (22 lines of `avoiding …`, `can't stat() …`, `assuming "dev=6a9acc5c"`, a source that is no path included: lsof-rs had printed two fewer) byte-identical; a walk of 50,000 files 25 to 27 s against the C's 16 to 17 on the quiet guest (an emulated CPU; with the host under load the two took between 46 and 136 s, either the faster). **The helper's descriptor 2 is a measured difference, kept**: `lsof /dev/null` lists one line more than the C, the helper's `lsof PID USER 2u VCHR 0,20 0t0 20 /dev/null` (measured in the final run, row 140; `2w` before lsof opened it for reading and writing), and a listing that holds the helper (`-c lsof /`) shows its three descriptors where the C's child has two. To have none, the helper would have to close descriptor 2 after it starts (Rust's start-up opens `/dev/null` on a standard descriptor it finds closed); the next `open()` it makes, a directory it lists for `+D`, would then be descriptor 2, which is where Rust's panic and abort messages are written. Today that is a directory open for reading, so a write to it fails and harms nothing; but nothing would enforce that every later change keeps it so, and the C's child is safe only because it opens nothing. A descriptor 2 that is always `/dev/null` cannot be written into a file. **Timeouts: followed from source, unmeasured — 2026-11-20; protections of the Linux helper added 2026-11-20.** No `fork()` of a threaded process: std's `Command`. Every call is bounded, where the C's timeout works once (118). The only `unsafe` is `closefrom(2)`, in the crate's audited `sys.rs`. Tested on Linux, the helper driven by scripts and by this test binary: the protocol, its bounds, a helper that never answers (two calls each given 1 second return in 2.02 to 2.04 s, measured with a scripted helper), one that is gone, one of another build, a frame that came too late, the cap; a listing of 400,000 names under `-S 2` read in 0.23 s, 1,000,000 in 0.52 s (it had taken 17 s for 400,000, every chunk re-read from the start, and the limit had not been kept), one sent 1.5 s a frame over 9 s read whole, one that stops after 400,000 names `Operation timed out` in 2.19 s. An assumed device had been `f_fsid.val[0]` without its sign (2026-11-21, from source: no mount here fails its `stat` but under `-b`). **lsof's own ends of the helper's pipes** (2026-12-25, measured on FreeBSD 14.5 amd64: `-p PID /dev/null` of its own PID): the C's are 4 and 5 (`lib/misc.c:296`), and so were lsof-rs's until lsof opened the helper's `/dev/null` itself, which took 3 and left them at 5 and 6; it is moved to 10 or above first (`above_the_pipes`), as Linux's is (123). |
| 145 | a KQUEUE row's DEVICE is `xfile->xf_data`, from `kern.file`, `0x00000000` where that lists no such descriptor (`dproc.c:200`, `dnode.c:170`) | ~~`kf_kqueue_addr`, from the record~~ the same | **measured 2026-11-21, matched** (FreeBSD 14.5 amd64): `tail -f`'s `5u KQUEUE 0xfffff801db946200 0t0 count=0, state=0x2`, the table and `-F pfdtD`, byte-identical. Followed from source 2026-11-20. |
| 146 | device names come from `readdev()`'s table of `/dev` (`lib/rdev.c`): every directory, each entry `lstat`ed, one whose inode is 0 or name starts with `.` passed by, character specials alone (no `HASBLKDEV`), sorted by device, inode and name (`compdev()`) and one kept per device and inode, the first by `strcmp()` (`rmdupdev()`); `lkupdev()` and `find_ch_ino()` search it. `printdevname()` is asked only of a row with no NAME (`print.c:1448`): a vnode with a path is named by it and ` (fsname)` (`dnode.c:638-646`), a device included; one with none by `/dev` where it is on `/dev`'s file system with that inode, else `(like character special NAME)` where `/dev` names its device, then its file system's ` dir (fsname)` (`print.c:1494-1590`, `HASNCACHE` undefined). A directory it cannot open and an entry it cannot `lstat` are warned of (`WARNDEVACCESS`); no character device ends the run | ~~a walk of `/dev` keeping the first name in sorted order, which named a device with a path by its `/dev` name~~ the same table, searches and naming, warnings and end | **measured 2026-11-21, matched** (FreeBSD 14.5 amd64): every device row of the host as root, a path argument that is a device (`lsof /dev/null`: 38 rows as root, the helper's own aside, row 144), terminals (`/dev/ttyu0`, `/dev/ttyv0`…), `/dev/bpf`, `/dev/klog`, a revoked terminal (`VBAD … (revoked)`). Not measured: a pseudo-terminal that goes away mid-run (`DCunsafe`'s second read of `/dev`), a `/dev` the user cannot read. Followed from source 2026-11-20. The table is read as the C's is (`HASDCACHE`, `machine.h:139`): as the run starts, every run that lists (`main.c:1303-1304`), with its warnings and its end, and kept for the run, `-r`'s cycles too; once a terminal row has been made (`DCunsafe`, `dnode.c:750`) a lookup by name that misses reads `/dev` again, and a name found is `lstat`ed and `/dev` read again if it is no longer the device (`rereaddev()`, `vfy_dev()`, `lib/rdev.c:399-487`), the table then safe until the next terminal row. lsof-rs names a row as it reads it, where the C names it as it prints, so a lookup sees the table made unsafe by the terminal rows read before it, where the C's sees any of the cycle's. The device cache file (`-D`) is neither read nor written (148). The NAME `printname()` makes up for a row with none — a `/dev` name, a terminal's, `dir (fsname)` — is printed by the table and `-F n` and is no JSON `name`, as the C's JSON prints `Lf->nm` alone (`print.c:1990`; measured 2026-11-21 with an open file that was unlinked: `/ (/dev/gpt/rootfs)` in the table and `-F n`, no `name` in either JSON); a path argument's name replaces it. A directory whose read fails part way is read no further, as the C's `readdir()` loop ends. The walk is bounded where the C's is not: 4,096 directories and 65,536 character devices, in the walk's order; past either the rest are not read, and lsof-rs says so (`lsof: WARNING: more than N directories in /dev; the rest are not read`, `… character devices …; the rest are not kept`, unless `-w`), which the C never needs to. |
| 147 | `-T f` prints socket options, socket state and TCP flags (`HASSOOPT`, `HASSOSTATE`, `HASTCPOPT`, `ptti.c`): `SO=` with the queue lengths of a listening socket or the buffer sizes of another, every one printed (0 where not set), `LINGER=` its value; `SS=` where `so_state` is not 0, the buffer states (`HASSBSTATE`) among the names; `TF=` with `MSS=` for a TCP socket whose `xtcpcb` was found; `UNKNOWN=%#x` of what is left. The table prints a FreeBSD socket's facts for that TCP socket, or for any under `-T q` (every one has its queues, `HAS_KF_SOCK_SENDQ`); `-F` and JSON for that TCP socket alone (`print.c:1611-1622`, `:1996`, `:2385`) | ~~none~~ the same names, order, numbers and rows; the names are those the C compiles, found by preprocessing its headers against 14.3's and 15.0's (`SS_ISCONFIRMING` is 14's; 15's C prints it `UNKNOWN=0x400`, and no 14 kernel sets it). A UDP or unix row under `-T s` or `-T f` alone now has no group and no separator (it had a trailing space) A routing socket and one of a family the dialect does not decode have their queues and buffer states too, as the C sets them for every socket before it looks at the family (`dsock.c:404-407`), so `-T q` shows them | **measured 2026-11-21, matched** (FreeBSD 14.5 amd64, as a user and as root): `-T fqs`, `-F fnPtT` and JSON's `tcp_info` on 33 sockets of a fixture and the host's own: TCP unbound, bound, listening, connected, accepted and half-closed (`CLOSED`, `LISTEN`, `ESTABLISHED`, `FIN_WAIT_2`, `CLOSE_WAIT`), IPv4 and IPv6, UDP, raw (`HOPOPTS no PCB`, `can't read in6pcb at …`), UDP-Lite (`136?`), routing, netlink, unix: e.g. `(LISTEN QR=0 QS=0 SO=ACCEPTCONN,PQLEN=0,QLEN=0,QLIM=5,RCVBUF=0,REUSEADDR,SNDBUF=0 TF=MSS=536,REQ_SCALE,REQ_TSTMP,SACK_PERMIT)`. Not measured: `LINGER=`, `SS=` names and `UNKNOWN=` (no socket here had them), 15.x. Followed from source 2026-11-20. |
| 148 | FreeBSD's C has `-k k` and `-m m`, the kernel symbol file and memory file `kvm_open()` is given (`HASKOPT`, `HASMOPT`), and a **device cache** (`HASDCACHE`, `lib/dvch.c`): it reads `/dev`'s table from a file, `~/.lsof_<hostname>` unless `-D` or `LSOFDEVCACHE` names another, and writes it when it is missing or stale. Measured on FreeBSD 14.5: the first run says `lsof: WARNING: access /home/tester/.lsof_freebsd: No such file or directory` and `lsof: WARNING: created device cache file: /home/tester/.lsof_freebsd` (mode 0600); a run after a reboot `lsof: WARNING: device cache mismatch: /dev/ppi0` and `lsof: WARNING: /root/.lsof_freebsd was updated.`; `-w` mutes them. `-D D` controls it (`ctrl_dcache()`, `arg.c:483-565`), its value the rest of the word or the next word whatever it is: `?` reports the paths on stderr and lists nothing, exit 0 (`Device cache file read-only paths:`, `    Named via -D: none`, …, `    Personal path: /home/tester/.lsof_freebsd`, then the same for `write paths`; after the help and the field letters, before the version; not after an error without `-h`); `i` ignores the cache; `b[path]` builds it (silently); `r[path]` reads and never writes (`WARNING: access /tmp/x: No such file or directory` for a missing one, `WARNING: /etc/passwd doesn't have 0600 modes.` for one it will not trust, and `/dev` is read instead); `u[path]` reads and updates (the default); blanks and tabs before the path are skipped; capitals are the same; refused: no value (`no device cache option control string`, `-D --` too), `?` with more (`nothing should follow -D?`), `i` with more or any other letter (`unknown -D option: ix`, the value escaped), and to a setuid-root lsof `b`, `u` and `r` with a path (`-D option restricted to root`). `-m X` and `-k X` are taken (`-m /dev/mem -p P` lists; `-k X -p P` ended in a segmentation fault, exit 139, in four runs of six in the build measured, as a user and as root, with the kernel's file or one that does not exist, and listed in the other two) | **no device cache: no cache file is read, and none is written.** `/dev` is read on every run (146), as under the C's `-D i`. On FreeBSD `-D` is read as `ctrl_dcache()` reads it, with its refusals in its words, and then changes nothing: `i`, `b`, `r` and `u`, with or without a path, list as if they were not given and say nothing; `-D ?` reports, in the C's own words for an empty list, `Device cache file read-only paths:`, `    none`, `Device cache file write paths:`, `    none`, where the C's `usage()` reports, and exits 0. The setuid-root refusal is not made: lsof-rs is not installed setuid, and nothing is read or written for it to guard. `-k` and `-m` are `unsupported option` where the C takes their path, and read past it; given no path (no word, or one that opens with `-` or `+`) each is the C's `-k not followed by path` (row 149). Elsewhere `-D` is the Linux C's `unsupported option: -D`; on Linux `-k` is `illegal option character: k` and `-m` `-m not supported`, the Linux C's words (and `+m` the mount supplement since 2026-11-14, row 153; on FreeBSD `+m not supported`, its value word taken, the FreeBSD C's words, measured) | **DECISION (the device cache: the default, which the owner may change) — 2026-11-21, measured.** A cache file would be written into the home directory as a side effect of listing, and its contents trusted on the next run: the C guards that with a mode check and a CRC, and still reads names from a file any process of the user can replace. Reading `/dev` costs a few hundred `lstat`s. So lsof-rs never says the C's four cache warnings, and leaves no `~/.lsof_<hostname>`: both show in `freebsd-check.sh`'s first lines. `-D`'s parse measured against the C in every form above (`freebsd-check.sh`; unit tests `a_device_cache_value_is_read_as_ctrl_dcache_reads_it`, `freebsds_dash_d_is_parsed_and_changes_nothing`, and `tests/freebsd.rs`, which checks that `b` and `u` write no file). **DECISION, staying (`-k`, `-m`) — 2026-10-31.** lsof-rs reads nothing through `kvm(3)`: on FreeBSD 14 and later the dialect needs it for none of the rows it prints. Measured 2026-11-21: the C takes both options, so a command line with `-m /dev/mem` lists there and is refused here. |
| 149 | a letter that is no option is `illegal option character: X`, without the prefix (`-W` and `+W` alike; a colon is `colon is an illegal option character.`), and `GetOpt` reads on, through the rest of the word and the words after (`err = 2`, `main.c:1924-1932`): every error then found is printed, in option order with the others the parse reads on after and before those found once every option is read, and `usage()` ends the run, exit 1, before `-X -i`, `-a` or a path is looked at. `-D` and `-m`, which the Linux C knows and refuses (`unsupported option: -D`, `-m not supported`), take the rest of the word or else the next word as their value and read on too | ~~`unsupported option: -W`, and the parse stopped there; `-D` and `-m` the same~~ **resolved 2026-11-01** | found 2026-10-30 by the Batch A fixer. Measured, each identical in stdout, exit status and stderr's error lines: `-W`, `+W`, `-Wz` (two lines), `-W -W`, `-W -Y`, `-W:` (the `W` line, then the colon's), `-a-W`, `-+`, `+,`, `-1`, `-S -1`, `+aq`, `+J -q`, `-o -s -W` and `-W -o -s` (the `W` line, then `-o and -s are mutually exclusive`), `-W -x`, `-W +J`, `-W -u nosuch` and `-u nosuch -W` (option order), `-W -Z`, `-W -e /nosuch`, `-W +d /nosuch` and `-W -S 0` (the `W` line before the parse's own lines), `-W -X -i`, `-W -a`, `-W /nonexistent` and `-W -- x` (the `W` line alone), `-D`, `-aD`, `-Da`, `-D -W -Y` and `-Dfoo -W` (`-D`'s value taken), `-m -W -Y`, `-mfoo -W`, `-W -m`; `-D -- -W`, `-m -- -W` and `-W -D -- -Y` (`--` is no value to `-D` or `-m`, as to `-Z`: the options end there and what follows is a name, never looked at); and every printable ASCII letter under both prefixes against the C, the backslash's escaping aside (below). Still lsof-rs's own: an option letter is escaped (row 122), so `-\` is `illegal option character: \\` where the C prints the backslash raw, and is a character, where the C prints each byte of one raw on a line of its own (`-é` is two lines in both since 2026-11-02, `illegal option character: \xc3` and `\xa9`, the bytes escaped where the C prints them raw); `-Wp` is `option -p requires a value` where the C says `no process ID specified` (its missing value, not this row); on FreeBSD `-D` says `unsupported option` (row 148) and reads on the same way, and `-k` and `-m` take a value only where the C does: followed by no word, or by one that opens with `-` or `+`, each is the C's `-k not followed by path` (`-m not followed by path`; `-k` whatever its prefix), and that word is read again as options (`main.c:600-610`, `:676-686`), where lsof-rs had said `unsupported option` and taken the word (the parity review, finding 5); measured on FreeBSD 14.5 since 2026-11-21: `-k -W` (that line and `illegal option character: W`), `-k -p` (and `no process ID specified`), `-m +W`, `-k -- x`, `-k-W`; a path is still `unsupported option` (148; `-kfoo -W` is the C's segmentation fault, 148). ~~`+n`, `+P`, `+r` and `+m`, options the C has and lsof-rs does not, still end the parse with `unsupported option: +X`, the rest of the word never read as letters: `+m` is the C's mount supplement, which on Linux lists and exits 0 (`+m`, `+mfoo`, `+m m`, and `+m -h` the help, measured 2026-11-01), and lsof-rs, which writes none, refuses `+m`, `+mfoo` and `+m -h` alike, exit 1~~ (since 2026-11-14 they are options, rows 152-154: `+m` takes the rest of its word, or a next word that opens no option, as its file, so `-W +m` and `+mfoo -W` end in the usage, exit 1, before any table is read, as the C's do); ~~`++`, the C's `--`, is `illegal option character: +` (not measured as a case here).~~ Since 2026-11-19 `++` ends the options and is taken, as in the C (row 12; `double-plus-ends-the-options`). Differential: the `illegal-option-character-…`, `o-and-s-then-illegal-option-character`, `dash-d-upper-…` and `dash-m-…` cases; integration: `tests/arguments.rs` `an_illegal_option_character_reads_on`, `dash_m_is_not_supported_in_the_cs_words`; unit: `args.rs` `an_illegal_option_character_is_read_past`, `read_on_errors_are_kept_compactly` (the lines are kept a byte a letter and formatted as printed, where one `String` each had cost about 130 times the arguments: 237 MB for 1.8 MB of `-W…`, 30 MB now for 5.9 MB, the C 11 MB); resource gate: `differential/resource_gate.py`'s `illegal-letters` case; mutants: `mutants/vopt.toml`. |
| 150 | `-v` writes its version report to **stderr**, exit 0, stdout empty; `usage()` acts on `-h`, `-F ?` and `-v` together, in that order whatever order they were given in (`-v -h` is the help, then the version); given with an error, the error comes first, then the help if `-h` was given (else the usage line and a pointer to `-h`), the field letters if `-F ?` was, the version if `-v` was and either of the others was, and the run exits 1; with neither, the version is not printed (`usage.c:284-960`) | ~~the version line on **stdout**, exit 0; only the first of `-h`, `-F ?` and `-v` acted on; after an error, the usage hint alone~~ **resolved 2026-11-01** | found 2026-10-30 by the Batch A fixer (row 114's `-h` change, for `-v`). Measured: `-v`, `-v -p 1`, `-p 1 -v`, `+v`, `-v -v`, `-V -v`, `-v -S 0` (the warning, then the version) all on stderr, exit 0; `-v -h`, `-h -v`, `-vh` (the help, then the version), `-v -F ?`, `-F ? -v` (the letters, then the version), `-h -v -F ?` (all three, in that order), exit 0; `-v -x` and `-W -v` (the error and the usage, no version), `-W -h`, `-x -h`, `-hx` and `--help` (the errors, then the help), `-W -F ?` and `-x -F ?` (the errors, the usage, the letters), `-W -h -v` and `-W -F ? -v` (the version last), exit 1. The **version text stays lsof-rs's own**, one line, `lsof-rs <version> (memory-safe lsof)`, where the C prints a report of its build (revision, URLs, compiler, flags, system, features); the help is lsof-rs's own too (row 114), and stands for the C's usage line and help after an error, as the usage hint stands for its usage line and its `Use the ``-h'' option` pointer. Row 115 had said an error found once every option is read ends the run *before* `-h` is acted on; measured, the C prints the help after the error (exit 1), as lsof-rs now does. The differential compares stdout and the exit status (both texts differ); the stream, the order and the lines are pinned by `tests/arguments.rs` `the_version_goes_to_stderr` and `the_help_goes_to_stderr`, and `args.rs` `help_field_help_and_version_are_reported_together`. Every in-repo reader moved to stderr: `smoketest/Invoke-LsofRsSmokeTest.ps1` (`version`), `smoketest/Test-Lsof.ps1`, `tests/windows_live.rs`, `docs/windows-validation.md` T1, the bug report template; `linux_diff.py`'s preflight checks only `-v`'s exit status. Differential: the `version-…` cases. |
| 151 | a file-system argument that names an NFS mount matches an `N_NFS` file only when that file's own NFS mount directory starts the argument's name, and a file that is not `N_NFS` only through a file system that is not NFS (`is_file_named()`, `dfile.c:242-276`, a hack it names for Linux NFS giving two mounts one device) | ~~a file-system argument matches every file on its device, NFS or not~~ **resolved 2026-11-07** | **resolved 2026-11-07, like the C** (the owner's decision of 2026-11-07: "do row 151 like the C"). Recorded 2026-11-02 in row 124's work. On Linux each file-system item keeps its mount's type and directory (`FsItemMount`, the C's `s->mp->ty` and `s->name`, which is `mp->dir` whether the argument named the directory or, under `+f`, the source), and a file on its device is named by it only where `FsItemMount::names` says so: an `N_NFS` file (the newest recorded NFS mount of its device whose directory starts its path, `Selection::row_nfs_mount`, row 124's rule) where that mount's directory is a plain byte prefix of the item's, `!strncmp(nfs_mount->dir, s->name, nfs_mount->dirl)`, NFS item or not; any other file (a FIFO, device node, socket or anonymous inode among them, which the C never types `N_NFS`) where the item's mount is not NFS. A row locates the first item of its device's chain that names it (`PathIndex::bound`, the bucket's head and then the rest in the order entered), so `-V` and the exit status follow. FreeBSD and Windows keep the device alone (`isfn.c` has no hack): their items carry no mount. Cost: no call is added, and a file on no named file system pays nothing: only a file on the device of a file-system argument looks up its own NFS mount (`row_nfs_mount`, a scan of the recorded NFS mounts, as the C's `readmnt()` loop is for every `N_REGLR` file), and it is asked of that device's items alone (`Selection::path_fs_items`, keyed by device), the first of which names it unless it is `N_NFS`; the bucket head's device is checked in O(1). Each item holds one copy of its mount's directory. **Measured** (2026-11-07, root, each run in a mount namespace of its own with a faked table bound over the `/proc/mounts` link, row 124's technique; the files on the root file system's device): with `srv:/export` at `D/nfs`, `lsof -a -p P D/nfs` and `D/nfs/` list P's cwd and the files in `D/nfs`, `D/nfsx` and `D/nfs2` (the `strncmp()` prefix), each ` (srv:/export)`, and not P's rtd, txt, mappings or `D/plain/d`, where lsof-rs had listed all of them; `lsof -a -p P /` lists those and not the NFS ones (lsof-rs: both); `-V -a -p P / D/nfs` exits 0 with both located (lsof-rs had exited 1); `-N -a -p P /` lists nothing and exits 0; `-F`, `-J`, `-t`, `-b`, `-d 3-15`, `+d D/nfs D/nfs`, `+f -- srv:/export` and `D/nfs/f.txt D/nfs` the same rows. With NFS mounts at `D/nfs`, `D/nfs/sub`, `D/nfs2` and `D/nfs2/zz` listed in that order: `D/nfs` lists `D/nfs`'s and `D/nfsx`'s files and not `D/nfs/sub/e` (` (srv:/sub)`) or `D/nfs2/c` (` (srv:/two)`); `D/nfs/sub` lists `D/nfs`'s, `D/nfsx`'s and its own; `D/nfs2` `D/nfs`'s, `D/nfsx`'s and its own; `/` none of them; `D/nfs2/zz`, which nothing is on, exits 1, and under `-V` says `no file system use located: D/nfs2/zz`. lsof-rs matches every one byte for byte, stdout, stderr and exit (the JSON's `lsof_version` aside). A directory on the mount that is not its mount point is a plain file argument and unchanged. The differential: `LSOF_DIFF_MT=nfs` and a new `nfs3` mode (the three more mounts), fixture NFS's fds 12-15 on `nfs/sub`, `nfsx`, `nfs2` and a plain directory, cases `fs-nfs-*` (16) and `fs-nfs3-*` (10), all MATCH, 23 of them DIVERGE on the binary before; unit test `file_system_items_name_nfs_files_by_their_mount`; `mutants/row151.toml`. **Review fixes (2026-11-07):** the bucket head is met first only where it is an item of the row's own device, as the C's chain skips another device's (`8:1` and `0:17` share a bucket; unit test `a_file_system_item_of_another_device_in_the_bucket_is_not_bound`), checked in O(1); the row's NFS mount is looked up only for a file on a named file system's device, never when no file-system argument is given; `nfs_mount_of` skips an NFS mount with an empty directory, as the C's `mp->dirl` test does (only a faked table could list one, and neither binary's parser yields one); and `/proc/mounts` lines are split as the C's `get_fields()` splits them (leading blanks skipped, a run of spaces or tabs one separator, a NUL the end of the line). Measured against the C with a faked table, 16 line shapes by 3 commands: tabs, runs of spaces, leading spaces or a tab, mixed blanks, and a NUL after the type or in the directory, 20 of 48 had diverged (lsof-rs had dropped or misread the line) and all 48 match now; the differential's `LSOF_DIFF_MT=nfsws` mode and cases `fs-nfsws-*` (3), unit test `fields_split_as_the_cs_get_fields`. |
| 152 | `-r [t[c<N>][m<fmt>]]` repeats: a delay, a count after which the run ends, a `strftime(3)` marker; `+r` ends the run at the first cycle that lists nothing and exits 1 if none listed; unless a marker follows, what follows the delay's digits is read again as options, inside its word (`-r 1c2` is also `-c 2`; `-r 1c2mX` is not; `-r 1-` is the letter `-`) | ~~`-r` took a delay alone: a value with a count or a marker was `-r V: a repeat count (c) and marker format (m) are not supported`, and `+r` `unsupported option: +r`~~ **resolved 2026-11-14** | **resolved 2026-11-14, like the C** (the maintainer's ask: "just like the C"). See "Fixed by `+n`, `+P`, `+r` and `+m`, like the C" above: the grammar, the loop's order, the markers under each format, `-V` after the loop, the status, `TZ` and the zone files. Code: `crates/lsof-cli/src/args.rs` (`Repeat`, `repeat_value`), `crates/lsof-cli/src/repeat.rs` (the loop, its clock and sleep handed in), `crates/lsof-core/src/timefmt.rs` (`strftime()`, `localtime()`). Differential: `repeat-*` (16 cases, 26 since the review, and the two `repeat-ends-where-passwd-…` before them), `offset-`/`links-next-word-dash-*`; unit: `repeat.rs`, `args.rs` `repeat_reads_a_delay_a_count_and_a_marker_as_the_c_does`, `a_marker_format_is_tried_where_it_is_read`, `a_next_word_read_on_after_its_digits_is_letters_not_a_word`, `timefmt.rs`; fuzz: `timefmt`, `repeat_arg`; mutants: `mutants/plus4.toml`, `mutants/plus4-fix.toml`. Residue: ~~the count saturates where the C's wraps; `TZ` naming daylight time with no rule takes the US rule where glibc reads `posixrules`; a zone file past 1 MiB is no zone; the zone read once a run; `%s` not `mktime()`'s; with SIGPIPE ignored lsof-rs exits 141 where the C writes on~~ **each resolved 2026-11-18, like the C** (the user's ask: "Make -r operate like C"): see "Fixed by making `-r` operate like the C" above, and its "What stays open": a zone file that is no regular file waited on 3 seconds at most where the C waits for ever (ledger `repeat-tz-fifo-with-no-writer-holds-the-c`), the sleep's clock, glibc's undefined footers; FreeBSD's marker glibc's, unmeasured. Code since: `crates/lsof-core/src/timefmt.rs` (`LocalTime`, `TzData`), `crates/lsof-backend-linux/src/zonefile.rs`, `crates/lsof-cli/src/stdio.rs`, `crates/lsof-sigpipe`. Differential: `repeat-delay-*`, `repeat-count-wraps-*`, `repeat-tz-*`, `repeat-marker-percent-s-is-mktimes`, `write-error-*`; mutants: `mutants/r-parity.toml`. |
| 153 | `+m` prints each mount as the table records it, `DIR 0xDEV`, and exits 0; `+m m` reads `m` for the device of each mount it does not `stat()` (`-b`, `-e`, a failed `stat`), says `assuming dev=… for DIR from m` and keeps the mount (`getmntdev()`, `dmnt.c:148-345`) | ~~`unsupported option: +m`~~ **resolved 2026-11-14** | **resolved 2026-11-14, like the C** (the maintainer's ask). See "Fixed by `+n`, `+P`, `+r` and `+m`, like the C" above: when the print comes and what it holds, the file's grammar and its messages, the stale device the C says. Code: `crates/lsof-cli/src/args.rs` (`+m [m]`), `crates/lsof-backend-linux/src/mounts.rs` (`parse_supplement`, `Supplement`, `resolve_table`). Differential: `plus-m-*` (14 cases, 20 since the review, fixture files `SUPPART`, `SUPBAD`, `SUPDUP`, `SUPEMPTY`, `SUPEX`, a socket, a pipe); unit: `mounts.rs` `a_supplement_is_read_as_getmntdev_reads_it`, `a_mount_not_stated_takes_the_supplements_device`, `a_supplement_that_is_no_regular_file_is_not_read`, `plus_m_prints_each_mount_it_records`, `args.rs` `plus_m_reads_its_file_as_the_c_does`; fuzz: `mount_supplement`; mutants: `mutants/plus4.toml`. Linux only, as in the C; FreeBSD says `+m not supported` (row 148). Residue: a FIFO, a pipe or a device is `error reading F` and never read (the C waits on a FIFO with no writer, reads one or a pipe that has a writer, ledger `plus-m-file-a-pipe-with-a-writer`, reads `/dev/zero` for ever, dies on `/dev/null`), a regular file past 16 MiB is read to that bound and refused the same way; an empty file, which the C dies on (exit 139), names no mount (ledger `plus-m-file-empty-crashes-the-c`); what `+m` prints, and the file's messages, are escaped where the C prints them raw; ~~lsof-rs keeps the descriptors it inherits (a supplement named through one is gone, as in the C)~~ (since 2026-11-21 lsof-rs closes them as the C does, row 170, and asks `access(2)` before it reads `m`, row 172); `+m -X -i -- NAME` prints no table before the refusal. |
| 154 | on Linux a socket's NAME names its hosts (`gethostbyaddr()`: `/etc/hosts`, then a DNS PTR query, as nsswitch.conf says) and its TCP and UDP ports (`/etc/services`) unless `-n` or `-P` says not, `+n` and `+P` turning them back on | ~~hosts and ports as numbers on Linux, `-n` and `-P` accepted and doing nothing; `+n` and `+P` `unsupported option`~~ **resolved 2026-11-14** | **resolved 2026-11-14, like the C** (the maintainer's ask), the default included: **a run that lists an Internet socket on Linux may now send DNS queries**, as the C's does (CHANGELOG, known-limitations). See "Fixed by `+n`, `+P`, `+r` and `+m`, like the C" above: the cache, the services' state machine, the resolver's rules, the answer's reading. Code: `crates/lsof-core/src/sockname.rs` (`printinaddr()`, `lkup_port()`), `crates/lsof-core/src/dns.rs` (glibc's resolver: `resolv.conf`, the query loop, the answer), `crates/lsof-core/src/netnames.rs` (`/etc/hosts` and `/etc/services` by address and port), `crates/lsof-backend-linux/src/dns.rs` (the sockets), `crates/lsof-backend-linux/src/netnames.rs` (`LinuxNames`); the switch, `LINUX_NAMES_BY_DEFAULT` in `crates/lsof-cli/src/args.rs`. JSON keeps the numeric name and asks nothing (the C prints none and asks nothing; ledger `json-sockets-inet`). Differential: `names-socket-*` (12 cases, 21 since the review, fixture NS, the harness's own name server, query sequences compared); resource gate: `names-silent-resolver`, `names-reader-gone`; CLI: `tests/names.rs` (in a user namespace of its own, on the CI runner too); unit: `dns.rs` (18), `sockname.rs` (6), `netnames.rs`, the backend's `netnames.rs` and `dns.rs`; fuzz: `dns_reply`; mutants: `mutants/plus4.toml`, `mutants/plus4-fix.toml`. Names are looked up as each row is written. Residue: see "What stays open" above (NSS sources but `files` and `dns`, nscd, `resolv.conf` read once and within 1 MiB a line and 256 MiB in all, a FIFO or endless device in its place, or the hosts file's or host.conf's, naming nothing at once where the C waits, glibc's host.conf warnings, glibc's ERANGE retries, a TCP exchange bounded, IPv6 unmeasured, non-UTF-8 host names, row 93). The `names` cases and the resource cases need root and skip on the CI runner, where `tests/names.rs` gates naming. |
| 155 | no `--etw`, `--unicode` or `--ascii`: each is the letters `GetOpt()` reads, `-` an illegal option character, then `-e tw`, `-u nicode` or `-s cii` (`--etw FILE`: `illegal option character: -`, `-e not followed by a file system path: "tw"`, the usage, exit 1) | everywhere but Windows the same letters (measured on Linux: the same lines, exit 1); on Windows, where there is no C to match, lsof-rs's own options (`--etw` the ETW capture, `--unicode` the UTF-8 console, `--ascii` its opposite, the last of the two deciding), read only where the C would read an option word: not after the options end (a path, `--`, `++`), not inside a word an option gave back after its digits, and not a whole word an option was offered and gave back (`-L --etw`), each of which is read as the C reads it. The console is switched once the parse has ended and the run goes on, not for `-h`, `-v` or an error | **DECISION, 2026-11-19.** Before, lsof-rs took all three as its own on every platform, wherever an option word stood (`--etw FILE` listed FILE, exit 0, where the C exits 1), and on Windows switched the console for a `--unicode` anywhere on the command line, a path or an option's value included. `crates/lsof-cli/src/args.rs` `parse_options` (`offered_word`, `VALUE_LETTERS`, the Linux C's `:` letters, measured: `-D -x`, `-m -x`, `-Z -x` take `-x`), `main.rs` (`selection.unicode_output`); `args.rs` `long_options_are_windows_words_where_an_option_stands`; differential `long-option-*` cases. |
| 156 | a `/proc` link that is no path is cut at its first `:` and the row named by what is left (`getlinksrc()`, `dproc.c:587-611`; `dnode.c:848-855`): a namespace file (`/proc/PID/ns/net`, link `net:[4026531833]`) is NAME `net`, in the table, `-F n` and JSON; `pidfd:[N]`, Linux 6.9's regular-file pidfd, is `[pidfd:PID]` (`dproc.c:1320-1328`); an anonymous inode is one by a `stat` with no file type of a link whose source is `anon_inode` | ~~`net:[4026531833]`, `mnt:[…]`: every text but a pipe's and an anonymous inode's whole; an anonymous inode by its link's text alone~~ **resolved 2026-11-21** | **resolved 2026-11-21, like the C**; see "Fixed by the Linux audit" above. Code: `crates/lsof-backend-linux/src/files.rs` (`name_for_target`, `LinkNode`, `row`). The `pidfd:[N]` form is from the C's source alone (this kernel says `anon_inode:[pidfd]`): unit test only. Differential `namespace-files-*`; unit `a_link_that_is_no_path_is_named_up_to_its_first_colon`, `a_pidfd_linux_6_9_names_pidfd_is_named_by_its_pid`, `a_namespace_file_is_named_by_its_kind`, `an_anonymous_inode_is_one_by_its_stat_and_its_source`. Found 2026-11-21 by the output and Linux-dialect audits. |
| 157 | a pidfd whose process has been reaped (fdinfo `Pid:\t-1`) is `[pidfd]`: `strtoul()` makes `ULONG_MAX` of -1 and the line is skipped (`dproc.c:528-538, 1292-1295`) | ~~`[pidfd:-1]`~~ **resolved 2026-11-21** | **resolved 2026-11-21, like the C**; see "Fixed by the Linux audit" above. `files.rs` `c_strtoul`, `c_int`, `parse_fdinfo`: every `int` the C keeps from fdinfo is `(int)ul`, -1 where negative. Differential `pidfd-of-a-reaped-process-*`; unit `a_reaped_pidfd_keeps_its_bare_kind`. |
| 158 | COMMAND and TASKCMD are cut by `safestrprtn()`, which walks **bytes**: each byte ≥ 0x80 is its own `\xNN`, and the walk ends at the first escape that does not fit (`lib/misc.c:1486-1499`; `src/print.c:831, 871`): `日本語` in nine columns is `\xe6\x97`, `naïve-app` is `na\xc3`, `é` under `+c 1` is `\xc3` | ~~a character was one escape, eight or twelve wide, printed whole or not at all: an empty COMMAND cell for `日本語`, `na` for `naïve-app`~~ **resolved 2026-11-21** | **resolved 2026-11-21, like the C**; see "Fixed by the Linux audit" above. `crates/lsof-core/src/render/escape.rs` (`Escaper::command_cut`). Which characters are escaped, and the column's width (the C's mis-sizing, ledgered `hostile-comm-utf8-table`), are unchanged. Differential `command-cut-inside-a-character*`, `taskcmd-cut-inside-a-character`; unit `a_command_is_cut_between_the_bytes_of_a_character`. |
| 159 | a ping socket (`SOCK_DGRAM`, `IPPROTO_ICMP`) once bound, connected or sent on is read from `/proc/net/icmp` (`get_icmp()`, `dsock.c:1536-1657`): TYPE `icmp`, no DEVICE, NODE the inode, NAME `local->remote` as the table spells them (`0100007F:1092->00000000:0000`), looked up after every other table, not gated by `-X`, no Internet file for `-i`; `/proc/net/icmp6` is not read | ~~`sock 0,9 … protocol: PING` (`can't identify protocol (-X specified)` under `-X`)~~ **resolved 2026-11-21** | **resolved 2026-11-21, like the C**; see "Fixed by the Linux audit" above. `crates/lsof-backend-linux/src/net.rs` (`parse_icmp`, `load_icmp`). One never used is in no table and stays `sock … protocol: PING` in both (row 22). Residue: no `unsupported format` warning for a header the C does not know. Differential `ping-sockets-*` (7 cases, fixture PING in a network namespace of its own, root); unit `a_ping_socket_is_named_from_its_table_line`, `the_ping_table_is_looked_up_last_and_whatever_dash_x_says`. |
| 160 | no socket row has a lock character: `process_proc_node()` returns into `process_proc_sock()` before `check_lock()` (`dnode.c:702-705, 765-766`); `s = socket(); flock(s, LOCK_EX)` is `3u sock … protocol: TCP` | ~~`3uW`, `-F l` `lW`, JSON `"lock":"W"` on the `sock` row of a socket no table names, which carries sockfs's device~~ **resolved 2026-11-21** | **resolved 2026-11-21, like the C**; see "Fixed by the Linux audit" above. `files.rs` `lock_of`. The rows the tables name had none before. Differential `socket-flock-*`; unit `no_socket_row_carries_a_lock`. |
| 161 | fdinfo's `pos:` is read by `strtoull(…, 0)`: a sign is taken and wraps, and only `ULLONG_MAX` is no position (`dproc.c:497-507`): `/proc/PID/mem` at -0xa00000 is OFFSET `0xffffffffff600000`, JSON `"offset":"18446744073699065856"` | ~~no offset for a negative `pos:` (an unsigned decimal parse)~~ **resolved 2026-11-21** | **resolved 2026-11-21, like the C**; see "Fixed by the Linux audit" above. `files.rs` `c_strtoul`: every number of fdinfo in base 0 as the C reads it (`flags:` as its `unsigned int`), a line cut at blanks and tabs with its first field the name whole. **Amended 2026-11-21 (the parity review, NIT-4), like the C**: only the lines the C asks for are read, by its `fdinfo_mask` (`dproc.c:1229-1253`): `flags:`, `pos:` and `tty-index:` always, `eventfd-id:` only for a link whose rest opens `[eventf`, `tfd:` only for `[eventp`, `Pid:` only for `[p` or Linux 6.9's `pidfd:`; and the read stops as the C's does (`dproc.c:494-506, 563-573`): after the line that completes what was asked for, and on an eventpoll at the first such line that is not a `tfd:` past the `tfd:`s, or at a `tfd:` with all found and the 32 kept. So a wanted line the C refuses changes nothing, and one that comes again replaces the earlier, until that stop: a `pos:` after a pseudoterminal master's `tty-index:` is not read (measured on a forged fdinfo, bind-mounted: `0t0` and `u` in both, where lsof-rs had read `0t9` and `r`), nor a second `tty-index:` after the first has completed the set. The kernel writes no file where this shows. The link is read before fdinfo now, as the C reads it (`fdinfo_wants`). Differential `offset-above-2-63-*` (5 cases); unit `a_negative_position_is_the_cs_unsigned_one`, `fdinfo_numbers_are_read_as_strtoul_base_0_reads_them`, `fdinfo_is_asked_for_what_the_link_names`, `fdinfo_lines_the_link_does_not_ask_for_are_not_read`, `fdinfo_is_read_until_every_line_asked_for_is_found`, `an_eventpolls_fdinfo_ends_at_the_first_line_after_its_tfds`, `the_walk_reads_fdinfo_for_what_the_link_names`. Residue, not new: lsof-rs takes the access letter from fdinfo's `flags:`, the C from the link's `lstat` mode; the two differ only on a forged fdinfo. |
| 162 | an eventpoll's NAME ends `...]` once the C's array of 32 is full, at exactly 32 watched descriptors too (`dproc.c:1895, 1911-1918`) | ~~`...` only past 32~~ **resolved 2026-11-21** | **resolved 2026-11-21, like the C**; see "Fixed by the Linux audit" above. `files.rs` `name_for_target`. Differential `eventpoll-list-*`; unit `an_eventpoll_list_is_marked_once_it_holds_the_cs_32`. |
| 163 | a descriptor whose link cannot be read (`readlink: File name too long`, a path of 4096 bytes or more) has no access letter: no `lstat` is made of it (`dproc.c:1159-1170`; `dnode.c:679-686`); its offset and flags are fdinfo's | ~~`3u`, `-F a` `au`, JSON `"access":"u"`, from fdinfo's flags~~ **resolved 2026-11-21** | **resolved 2026-11-21, like the C**; see "Fixed by the Linux audit" above. `files.rs` `unreadable`. Differential `unreadable-link-*` (4 cases); unit `an_fd_whose_link_will_not_read_has_no_access_letter`. |
| 164 | run in a PID namespace whose `/proc` is the host's (`unshare -p -f` with no `--mount-proc`; a container given the host's `/proc`), the C cannot find itself under `/proc/<getpid()>`, takes fdinfo for unavailable (`-o` dropped with `WARNING: can't report offset; disregarding -o.`, `+f` with `WARNING: can't report file flags; disregarding +f.` (`src/main.c:1279-1286`), header `SIZE`, no offsets, no file flags, no `[eventfd:N]`, `[pidfd:N]`, `[eventpoll:…]`; `dproc.c:638-664`), and dies on the first eventpoll it reads (`size_t tfd_count = -1`, `dproc.c:97, 1226, 1296-1300`): SIGSEGV, exit 139 | reads each descriptor's fdinfo whatever `getpid()` names, and prints there what both print on a host | **C-DEFECT (the crash) and DECISION (the rest), not reproduced — 2026-11-21**; see "Fixed by the Linux audit" above. No code of lsof-rs's changed for it. Ledgered, pinned: `pidns-outer-proc-epoll-crashes-the-c`, `pidns-outer-proc-c-drops-dash-o`, `pidns-outer-proc-c-reads-no-fdinfo` (the wrapper's `pidns-outer` mode; root). |
| 165 | under `-E`/`+E` a process a `-c ^name` excludes is still read, but fails every `-c` inclusion and locates none: `is_cmd_excl()` returns at the exclusion (`lib/proc.c:518-550`; `dproc.c:899-908`): `-E -a -d 3 -c ^fixA -c fix` lists `fixB` alone | ~~the `-c ^` was no exclusion at all under `-E`, so `fixA` was listed too, and its `-c` located~~ **resolved 2026-11-21** | **resolved 2026-11-21, like the C**; see "Fixed by the Linux audit" above. `crates/lsof-core/src/selection.rs` (`command_excluded`, `proc_kinds`, `locate`). The process keeps what `-p`, `-g`, `-u` gave it (ledger `endpoints-E-ignores-a-c-exclusion`, unchanged). The C's exit 1 for the `-c ^` itself stays row 13's (ledger `endpoints-E-c-exclusion-keeps-the-other-command`). Differential `endpoints-E-c-exclusion-*`, `endpoints-plus-E-c-exclusion-*` (5 cases, fixtures XK and XG); unit `under_endpoints_a_command_exclusion_still_fails_every_c_inclusion`. |
| 166 | lsof's own listing has `3r DIR … /proc`, held open for the whole scan (`opendir(PROCFS)`, `dproc.c:301`), and `Nr DIR … /proc/PID/fd`, held open across the `readlink` loop (`dproc.c:1141-1341`); `lsof /proc` finds lsof using the file system and exits 0 | ~~a bogus `3 unknown /proc/PID/fd/3 (readlink: No such file or directory)` row in every whole-host listing, neither directory row, and `lsof /proc` `no file system use located`, exit 1~~ **resolved 2026-11-21** | **resolved 2026-11-21, like the C**; see "Fixed by the Linux audit" above. `crates/lsof-backend-linux/src/process.rs` (`Enumerated::proc_dir`), `backend.rs`, `files.rs` (`for_proc_dir`), safe `std::fs::ReadDir` handles. **The descriptor numbers differ where the helper's pipes are** (row 123): C 3 `/proc`, 4 `/proc/PID/fd`, pipes 5 and 6; lsof-rs 3 `/proc`, pipes 4 and 5, 6 `/proc/PID/fd`; with a path argument both 3, 4, 5, 6 alike; under `-b` and under `-O` no helper starts, and both have `/proc` at 3 and `/proc/PID/fd` at 4. Ledgered, pinned: `own-rows-descriptor-numbers`. And, row 123's: on every run with no selection, as under `-K`, lsof-rs lists the thread that reads the helper's replies as a task (`TID TASKCMD lsof-safe`; the C, single-threaded, has none), whose own fd directory, `/proc/PID/task/TID/fd`, is its descriptor 6. Differential `own-rows-*` (4 cases, the wrapper's `pidns` mode; root); unit `the_fd_directory_is_open_while_its_links_are_read`, `enumeration_hands_back_proc_still_open`, `the_gather_lists_its_own_proc_and_fd_directories`. |
| 168 | `-c ^` (an exclusion with no name) is entered (`arg.c:1953-1966`; `lib/lsof.c:143-215`) and names every command (`strncmp(…, 0)`, `lib/proc.c:518-523`): nothing listed, nothing on stderr, exit 1; `-V` says `command not located: ` with the name empty; it conflicts with `-c ''` (`-c^ and -c conflict.`) | ~~`option -c^ requires a name` and the usage line, exit 1, nothing under `-V`~~ **resolved 2026-11-21** | **resolved 2026-11-21, like the C**, the `-V` line and the exit 1 included (for a *named* `-c ^x` they stay row 13's C-DEFECT, not copied); see "Fixed by the Linux audit" above. `crates/lsof-cli/src/args.rs` (`enter_command`), `main.rs` (`unlocated`), `selection.rs` (`empty_command_excludes`). Residue: beside a `-p`/`-g`/`-u` naming a process, `-V` also says that id not located, as for every `-c ^` (row 13). Differential `c-empty-exclusion-*` (6 cases); unit `dash_c_with_an_empty_exclusion_is_entered`, `an_empty_command_exclusion_is_reported_where_the_c_reports_it`. |
| 170 | every descriptor from 3 up that lsof was started with is closed before anything else (`closefrom_shim(ctx, 3)`, `main.c:176`, `lib/misc.c:215-250`: `closefrom(3)`, which glibc makes `close_range(3, ~0U, 0)`, else `close_range()`, a walk of `/proc/self/fd`, every number below `MaxFd`): `lsof FILE 9<FILE` lists nothing and exits 1, and lsof's own rows hold nothing it was handed | ~~kept them, a close being `unsafe`: lsof and its helper listed for the file, exit 0; a `+m` name through one read as gone by following its links~~ **resolved 2026-11-21**: closed, in `lsof-sigpipe`'s `.init_array` constructor, before the Rust runtime starts | **resolved 2026-11-21, like the C** (the start-up audit; found by the options audit, §3). See "Fixed by starting as the C starts, and four smaller rows of the options audit" above. Measured the same in both: `9<FILE`, `-t`, `-V`, `/dev/fd/9`, lsof's own rows as far as 0 to 2 and the handed numbers go (its working descriptors are the Linux output audit's "own rows" item), a limit of 8 with 3 and 4 handed down, a pipe end and a socket handed down, and the fallback under an injected `ENOSYS`. Still lsof-rs's own, a **DECISION**: where neither `close_range(2)` nor `/proc/self/fd` can be had, lsof-rs closes every number from 3 below 1,048,576 one by one, whatever the descriptor limit is (since the reviews: it had ended at the soft limit as the C's shim does, which left open a descriptor numbered above a lowered limit, measured with 15,000 under 1,024), where the C as built with glibc's `closefrom()` aborts (only where it cannot open `/proc/self/fd`; measured: `SIGABRT`, exit 134) and the shim runs to the soft limit. A `/proc/self/fd` that opens and lists nothing closes nothing in both; with `getdents64(2)` refused as well lsof-rs runs on and the C aborts. Code: `crates/lsof-sigpipe/src/lib.rs` (`startup`), the one crate with `unsafe` on Linux; `note_inherited_fds` and `names_an_inherited_fd` removed. Tests: `lsof-sigpipe`'s unit tests over a descriptor table of their own, `lsof-cli/tests/startup.rs`; differential: `startup-handed-descriptor-*`, `startup-own-rows-*`, `startup-supplement-through-a-handed-descriptor` (modes `su-fd9`, `su-self`); mutants: `mutants/audit-startup.toml`. THREAT-MODEL §2 says why the close is sound where it is made. |
| 171 | `/dev/null` is opened, read and write, until the descriptor is at least 2 (`main.c:178-183`): each of 0, 1 and 2 that was closed is `/dev/null` (`0u CHR`, `RW,LG`), and a run that cannot open it ends there, `Error()`, exit 1 with nothing said, before any option is read: with a `/dev` that has no `null`, one its user cannot write, or no descriptor left (`ulimit -n 3`, stdin closed), `-v` prints nothing | ~~no such step: `-v` printed its version (exit 0), `-b` listed (exit 0), a run that needed its helper said `can't fork: No such file or directory`, and with a standard descriptor closed too the Rust runtime's own start-up aborted (`SIGABRT`, exit 134)~~ **resolved 2026-11-21**: the C's loop, in the same constructor, after the close, `_exit(1)` where it fails | **resolved 2026-11-21, like the C** (found by the options audit, §1, and the selection audit, §4). See "Fixed by starting as the C starts, and four smaller rows of the options audit" above. Measured the same in both: a tmpfs over `/dev` under `-v`, `-h`, `-W`, a listing, `-b -w`, `-i`, a path, and `-v` and a listing with stdin, stderr or both closed too; a `/dev/null` of mode 0444 as uid 65534; `ulimit -n 1` to `4` with stdin closed and `3` with stdout or stderr closed (stderr closed and a limit of 3 exits 0 in both: 2 ends the loop); lsof's own rows with 0, 2 or both closed. Not made: the `umask(0)` that follows in the C (lsof-rs creates no file). Tests: `lsof-cli/tests/startup.rs` (`no_dev_null_ends_every_run_in_silence`, `a_dev_null_that_cannot_be_written_ends_the_run_too`, `no_descriptor_for_dev_null_ends_the_run_in_silence`, `a_closed_standard_descriptor_is_dev_null_read_and_write`); differential: `startup-no-dev-null-*`, `startup-dev-null-not-writable*`, `startup-no-descriptor-for-dev-null*`, `startup-own-rows-closed-descriptors*` (modes `su-nodev*`, `su-ronull`, `su-nofile3`, `su-self`). |
| 172 | `+m m` asks `access(m, R_OK)` first (`is_readable()`, `lib/misc.c:990-999`, `dmnt.c:178`), the **real** user's rights: `WARNING: access m: ERR`, and the file is not opened; an `fopen()` that fails past it is `can't open(m): ERR` (`dmnt.c:192`) | ~~`stat`ed and opened it as the effective user, and called an open refused for `EACCES` or `ENOENT` an access warning: with a real user who may not read `m` and an effective one who may, it read the file and quoted its lines~~ **resolved 2026-11-21**: rustix's `access(path, READ_OK)` first, and every failure after it `can't open(m): ERR` | **resolved 2026-11-21, like the C** (found by the options audit, §2). See "Fixed by starting as the C starts, and four smaller rows of the options audit" above. Measured with a file of mode 0600 under `setpriv --ruid 65534` and `--euid 65534`: the two lines are the C's in each. Residue, row 153's: a FIFO, a pipe or a device is `error reading m`, unread; under miri the question is not asked. Code: `crates/lsof-backend-linux/src/mounts.rs` (`readable_by_the_real_user`, `supplement_bytes_as`); tests: `a_supplement_is_asked_of_access_before_it_is_opened`, `lsof-cli/tests/startup.rs` `a_supplement_is_read_only_where_the_real_user_may_read_it` (root); differential: `plus-m-file-the-real-user-may-not-read`, `plus-m-file-the-effective-user-may-not-read` (modes `su-ruid`, `su-euid`). |
| 173 | the `-d` mixture message quotes 254 bytes of `^` and the item: `char buf[256]`, `snpf(buf, sizeof(buf) - 1, "%s%s", …)` (`arg.c:707, 720-732`); `-d 5,^` and 300 `a`s prints `^` and 253 of them, a line of 291 bytes | ~~the whole item (338 bytes)~~ **resolved 2026-11-21**: cut to 254 bytes, then escaped (122) | **resolved 2026-11-21, like the C** (found by the options audit, §5). Still lsof-rs's own, row 122's: the bytes are escaped where the C prints them raw, so a character the cut divides is its bytes that are left, `\xNN`. Code: `args.rs` (`FD_MIXTURE_ITEM`); tests: `the_dash_d_mixture_quotes_254_bytes_of_its_item`, `tests/arguments.rs` `the_dash_d_mixture_line_is_cut_as_the_cs`; differential: `fd-mixture-item-cut-at-254-bytes`. |
| 174 | the letters of `-F`, `-T`, `-x` and `-f`/`+f` are read a byte at a time (`for (; *GOv; GOv++)`, `main.c:413-466, 498-546, 905-936, 963-976`), each unknown one its own line with `%c`: `-F é` is `unknown field: ` and the byte 0xc3, then the same with 0xa9 | ~~one line a character, `unknown field: é`~~ **resolved 2026-11-21**: one line a byte, each shown `\xc3` (122) | **resolved 2026-11-21, like the C** (found by the options audit, §6). Still lsof-rs's own, row 122's: the byte is escaped where the C prints it raw. Measured: `-Fé`, `-Té`, `-xé`, `+fé` two lines, `-F 日本` six, `-xfé` the two and `-x must accompany +d or +D`, in both. Code: `args.rs` (`Early::letters`); tests: `a_letter_of_several_bytes_is_an_error_a_byte`, `tests/arguments.rs` `a_letter_of_several_bytes_is_a_line_a_byte`; differential: `letters-multibyte-*` (the runner reads a byte that is no character as `\xc3` too, so the lines compare equal). |
| 175 | the child that makes the bounded calls is a fork, which needs no `/proc`: with none (a tmpfs over it), a run that names a path, a `+d`/`+D` or an `-e` goes on to the mount table and ends there, `can't fopen(/proc/mounts, "r"): No such file or directory`, exit 1 (`dmnt.c:391-397`) | ~~`can't fork: No such file or directory`: the helper is `/proc/self/exe`~~ **since 2026-11-21** the table's line, where no helper can start for a reason a fork would not have had and the table cannot be opened either. Where the C's child answers and the C says something else first, lsof-rs still says the table's line: `+d` of what is no directory (the C: its warning and the usage), a link loop argument, `-e FS -W` (the C: `illegal option character: W`, then the table's line), `+d NODIR -W`, `-w +d NODIR` (the C: its usage alone; `+d DIR -W` is the same in both); and a `/proc` that is no procfs but holds a `mounts` file is `can't fork` where the C lists nothing. (The C's `-o` and `+f` warnings with no `/proc`, which this list lacked, are row 177's, and said now.) **A FIFO or a device where the table should be** (a `/proc` that is no procfs; since 2026-11-21): the C's `fopen()` waits on the FIFO for ever, and its `getmntent()` reads `/dev/zero` as one line with no end into a buffer that grows until memory runs out (measured: 4.47 GB in five seconds, and the kernel killed another process for it); lsof-rs opens the table without waiting, every time it opens it, and says `can't fopen(/proc/mounts, "r"): No such device or address`, exit 1, at once, for a FIFO, and for a device with a byte to give after one read of one byte; `/dev/null`, a masked table, is the empty table in both, a directory too, and a regular file is read to 64 MiB (129) | **resolved for the measured cases 2026-11-21; the rest a DECISION** (found by the options audit, §7, and the selection audit, §4). lsof-rs makes no bounded call without its helper, never in its own process (row 94: a path that does not answer would hold the run where the C's times out), and starts the helper from `/proc/self/exe` alone (THREAT-MODEL §2). See "Fixed by starting as the C starts, and four smaller rows of the options audit" above. Code: `crates/lsof-backend-linux/src/safefs.rs` (`no_helper`, `a_fork_fails_too`), `mounts.rs` (`unopenable`); tests: `no_helper_and_no_table_is_said_of_the_table`, `lsof-cli/tests/startup.rs` `without_proc_the_run_ends_at_the_mount_table`; differential: `startup-no-proc-*` (mode `su-noproc`), `startup-no-proc-plus-d-no-such-directory` ledgered. The FIFO and the device: a **DECISION** (safety: the C hangs, or runs out of memory), found by the safety review, whose `/proc/mounts` FIFO the round-1 fix had made a wait in lsof's own process where its parent said `can't fork` at once. `ENXIO` is the kernel's own answer for a socket there, so that the two are one line; the C has no words of its own for either. Code: `text.rs` (`open_unwaiting`), `mounts.rs` (`open_table`, behind `unopenable`, `load` and `has_type`); tests: `a_table_that_is_no_file_is_not_waited_on`, `tests/startup.rs` `a_fifo_for_the_mount_table_holds_no_run` and `a_device_for_the_mount_table_is_no_table_unless_it_is_empty` (under a time limit and 256 MiB of address space); differential: `startup-mount-table-a-fifo-holds-the-c`, ledgered (mode `su-fifomounts`). What stays unbounded where `/proc` is no procfs: THREAT-MODEL §2. |
| 176 | the child's two pipes are four descriptors: with a path argument, a `+d`/`+D` or an `-e` (and `+m F -e /proc`) and `ulimit -n 7` (four numbers free once the handed ones are closed) the C forks for its `Readlink()` before it reads the mount table (`lib/misc.c:295-299`), and lists (`+D DIR`: silent, exit 1) | the helper is started with `/dev/null` as its stderr (row 123), a fifth descriptor: `can't open pipes: Too many open files`, exit 1. Limit 7 and no other (0 to 12 measured under all eight sets of closed standard descriptors): with one more (8) both list, with one less (6) both say `can't open pipes`. Only a plain listing, which has the mount table open as it forks, needs five in the C too | **OPEN, found 2026-11-21** measuring row 170 (`exec 3>&- … 9>&-; ulimit -n 7; lsof -n -P -a -d cwd -p $$ -F n /`: the C `n/`, exit 0); the `+d`, `+D` and `-e` cases by the parity review. With stderr closed only the exit status differs, where the C finds a row. Closing it means a helper with no stderr at all, row 123's decision (std has no closed stdio). Ledgered as `startup-descriptor-limit-leaves-four`, `-four-exempt` and `-four-plus-d`; `startup-descriptor-limit-leaves-three` (a limit of 6) matches. The counts are lsof-rs's descriptors at start-up: a change in what lsof holds while it scans (the Linux output audit's "own rows" item) can move them. |
| 177 | once its file arguments are entered, and before it reads the mount table for a run without them, the C probes whether it can tell a file's offset (`initialize()`, `lib/dialects/linux/dproc.c:630-664`, called at `main.c:1278`): it opens `/`, seeks it to 1 and asks `/proc/<its pid>/fdinfo/N` for `pos:`. Where that does not say 1 it says `WARNING: can't report offset; disregarding -o.` where `-o` (or `-F` with `o`) asked for offsets and neither `-w` nor `-t` is given, and shows sizes (`Foffset = 0; Fsize = 1`); back in `main()` (`main.c:1279-1286`), once the table is read, `WARNING: can't report file flags; disregarding +f.` where a `+f` gave a selection still set (`FsvByf`; `-F G` alone says nothing), and `Fsv = 0`. So with no `/proc`, `-o` says the first line and then the table's; `-i +f g` says the second; a path argument, a `+d` or an `-e` reaches the table first and says neither; and under `ulimit -n 4` with 3 up closed, `/proc` there, the probe has no descriptor for `fdinfo` and both lines are said | ~~no probe and neither line: `-o` and `+f` went on as asked~~ **resolved 2026-11-21**: the same probe, at the same point (`offtype::known`, asked through `Backend::reports_offsets`), the same two lines in the same places, `-o` off and sizes on, every `+f` selection off (the table, `-F`'s `o` and `G`, JSON's `offset` and `flags`) | **resolved 2026-11-21, like the C**, but for one **DECISION** (found by the parity review, its 2). The file asked is `/proc/self/fdinfo/N`, not `/proc/<getpid()>/fdinfo/N`: in a pid namespace whose `/proc` is the outer one (`unshare -p -f` without `--mount-proc`) the C's own pid names another process there, or none, its probe fails (both warnings and a SIZE column, measured), and it then reads no `fdinfo` at all and crashes on the first eventpoll (the Linux output audit's row 164, a C-DEFECT); `/proc/self` is this process however it is numbered, so lsof-rs's probe succeeds there and it keeps reading `fdinfo`. The C's `OFFSET_LSTAT` branch (an `lstat` of `/proc/PID/fd/N` whose size is the offset) is never taken on a kernel since 2.6.22 and is not made. The read is `O_NONBLOCK` and at most 4 KiB. Measured the same as the C: 35 runs with no `/proc` (`-o`, `+f g`/`G`, both, `-w`, `-t`, `-o 10`, `-o -o 10`, `-F o`, `-F G`, `-F pfoG`, `+f g -f g -F G`, `-s`, `-p 1`, `-b`, `-i -U`, a path, `-e`, `+d`, `+m`, all identical but `-i -o -X`'s usage text, row 150); limits 3 to 9 with 3 up closed (the probe fails at 4 alone, in both; at 3 the loader fails in both); a root directory lsof may not open (a chroot to a tmpfs of mode 0711 as uid 65534: the table, `-F`, `-J`, `-w`); and `open("/")` refused by `strace` (the table, `-F pfosG`, `-J`). Code: `crates/lsof-backend-linux/src/offtype.rs`, `lsof-core`'s `Backend::reports_offsets`, `lsof-cli` `Columns::disregard_offset`/`disregard_flags` and `main.rs`; tests: `offtype.rs`'s three, `args.rs` `where_no_offset_can_be_told_dash_o_and_plus_f_are_disregarded`, `tests/startup.rs` `with_no_proc_dash_o_and_plus_f_are_disregarded_in_the_cs_words`, `the_offset_probe_fails_under_a_limit_of_four_and_nowhere_else`, `where_the_probe_fails_no_row_has_an_offset_or_flags`, `the_probe_succeeds_in_a_pid_namespace_with_the_outer_proc`; differential: `startup-no-proc-*` (offset and flags), `startup-probe-under-a-limit-of-*`, `startup-root-not-opened-*` (mode `su-noroot`). The limit cases count lsof-rs's descriptors at start-up, and can move with what it holds while it scans. |
| 178 | the C's one child is one more task: as an unprivileged user under `ulimit -u 2` (room for one more), `lsof -n -P -a -p 1 -d cwd -F n` lists (`p1`, `n/…`, exit 0); and under `ulimit -v 6000` it lists | `lsof: can't fork: Resource temporarily unavailable`, exit 1, in both: the helper is a process and the thread that reads its replies a task of lsof's own (row 123), two where the C needs one; and the helper is a second, larger image. At `ulimit -u 1` both say that line in the same words, at 3 both list; at `-v 8000` and above both list, and at `-v 4000` lsof-rs's loader cannot map the C library (exit 127) where the C lists | **OPEN, found 2026-11-21** by the parity review, its 4 (measured again on the release build of this tree: `unshare -m -n -p -f --mount-proc`, the binary copied to a tmpfs, `setpriv --reuid 61234 --regid 61234 --clear-groups`). Row 176's sibling. No panic: a thread that cannot be made is said in the C's words for its own failed fork. Closing it means a helper that needs no reader thread, or no helper, row 123's decision. |
| 179 | an allocation that fails is said and ends the run, exit 1: `+m m` of 15 MiB of valid lines (one distinct path a line) under `ulimit -v 8000` to `30000` says `lsof: no space for mount supplement path: N "LINE"` (N the line it reached: 46,324 at 8,000 KiB, 281,460 at 30,000), exit 1; at 60,000 and more it reads on (more than 60 s; its reading is quadratic) | Rust's allocator aborts the process on a failed allocation: under `ulimit -v 30000` and `60000` that run (with `-b`, so that the supplement is asked) ends `memory allocation of 21495824 bytes failed` and `SIGABRT`, exit 134, at once. At 12,000 and 20,000 the read of the file itself fails, which std reports as an error (`try_reserve`), and the run goes on without it, exit 0, `error reading` muted by `-w`; at 80,000 it reads the file and lists | **OPEN, found 2026-11-21** by the safety review (an INFO, pre-existing: the tree before the start-up work aborts the same way, measured). No row covered a failed allocation. It is no memory unsafety (the abort is std's `handle_alloc_error`), and every reader of a file lsof-rs reads in its own process is capped (rows 129, 153: the supplement at 16 MiB), so it takes an address-space limit near the cap's own size to reach it; but the C says something and exits 1, and lsof-rs dies of a signal. Closing it means fallible allocation (`try_reserve`) on the supplement's and the table's paths and the C's words for each; not done here. |
| 180 | FreeBSD: the ends of an Internet socket it has a PCB for (`process_socket()`, `dsock.c:452-557`), as the C built by the system's compiler runs. The local end is always entered. The foreign end of an **IPv4** socket is always entered too: the source tests it (`:532-536`, not `INADDR_ANY` or a port), but the branch not taken leaves `fp` uninitialised where `ent_inaddr()` is then handed it, and clang 21.1.8 at `-O2` keeps the taken branch alone (the binary has no test: `llvm-objdump` of `process_socket`). An **IPv6** socket's is entered unless it is `::` port 0 (`:486-490`, which the binary does test). Where an IPv6 socket's end is IPv4-mapped, each end entered is read as IPv4 (`:539-551`); the kernel gives an unconnected socket bound to a mapped address the peer `::ffff:0.0.0.0`, which is not `::`. `printinaddr()` writes an unspecified host as `*` and port 0 as `*`. So: `TCP 127.0.0.1:39999->*:* (LISTEN)`, `UDP *:514->*:*`, an unbound socket `TCP *:*->*:* (CLOSED)`; IPv6 `TCP [::1]:41002 (LISTEN)`, `UDP *:514`, unbound `UDP *:*`; mapped `IPv6 … UDP 127.0.0.1:41005->*:*`. `-i`'s specifications are asked of each end entered (`is_nw_addr()`): `-i :0` selects an IPv4 listener, an unbound socket and no IPv6 listener; the family a specification names is the one the ends were entered in, so `-i 4TCP` selects an IPv6 socket whose ends are mapped and `-i 6TCP` does not, while the bare `-i 4`/`-i 6` go by the socket's own version; a socket with no PCB (raw, UDP-Lite) has no end and no specification selects it | ~~no `->*:*`; an unbound socket `*:0`; `-i` by Linux's rule, an all-zero end no end and the family the socket's~~ the same: the ends as the binary enters them (`rows::entered_ends`), NAME `printinaddr()`'s text of them, `-F n` the same, and `-i` asked of the ends entered and their family (`SocketInfo::entered_ends`, `InetSpec::matches`). JSON's `name` is that text too, where the C's JSON has none (row 134) | **resolved 2026-11-21, measured** on FreeBSD 14.5 amd64, as a user and as root, with a fixture holding 33 sockets: every row byte-identical in the table, `-T fqs` and `-F fnPtT`, and of 43 selection forms 35 selecting the same descriptors and 8 refused in the same words (`-i`, `4`, `6`, `TCP`, `UDP`, `:0`, `:0-5`, `:0-65535`, `:1-65535`, `@127.0.0.1`, `@[::1]`, `@[::ffff:127.0.0.1]`, `4TCP`, `6TCP`, `4UDP`, `6UDP`, `4:P`, `6:P`, `4@127.0.0.1`, `TCP@127.0.0.1:P`, …). The rule is the compiled C's, and rests on undefined behaviour in its source: a C built by another compiler, or without optimisation, may test the IPv4 foreign end and print `127.0.0.1:39999 (LISTEN)`. The binary measured is the one FreeBSD's own toolchain builds. Linux's rows keep their rule; the Linux C's `is_nw_addr()` is the same code, so a specification's family there is likely the mapped one too, which no host here with IPv6 could measure. **IPv6 beyond `::1` measured 2026-11-21** by the parity review (`fec0::…`, `fe80::1%lo0`, `fe80::…%vtnet0`, and the host's 10.0.2.15): the same in 10 of 11 forms (`-i`, `-F n`, `-T fqs`, `-i @[fe80::1]`, `@[fec0::5054:ff:fe12:3456]`, `6@[fe80::1]:47301`, `@[fe80::5054:ff:fe12:3456]`, `@10.0.2.15`, `-i 4`, `:47302`), and the eleventh, `@[fe80::1%lo0]`, refused by both. |
| 181 | FreeBSD: `-s TCP:` with `-i`, and without it. With a state to include, `ckstate()` gives `SELNET` to every TCP socket with a PCB in one of those states, whatever `-i` says or whether it was given (`dsock.c:288-292`, called at `:470` and `:513` for every TCP socket), and `is_file_sel()` keeps any file whose `sf` is not empty unless `-a` (`lib/proc.c:566-585`). So under the OR such a socket is listed in every process the C reads, beside what the other selectors list: `-s TCP:LISTEN -i UDP` lists the UDP sockets and every listener, `-U -s TCP:LISTEN` the UNIX sockets and every listener, `-d 0 -s TCP:CLOSED` every fd 0 and every closed TCP socket, `-s TCP:LISTEN -i :9` every listener (and exits 1, `:9` not found), `-s TCP:LISTEN -i :9 -t` their PIDs. A process `is_proc_excl()` drops before its files are read (`-p Q` alone, `-u U` alone, `-c thr` alone) lists none; two process selectors drop nothing, so `-p Q -u U -s TCP:LISTEN` lists every listener. Under `-a` the bit is one the AND need not have asked for. And `process_socket()` gives the bare `-i`'s `SELNET` only `if (!TcpStIn && !UdpStIn)` (`:441-447`): `-i -s TCP:CLOSED` lists the closed TCP sockets and no UDP, raw or UDP-Lite socket, `-i 4 -s TCP:ESTABLISHED` the IPv6 connections as well; an exclusion alone (`-i -s TCP:^LISTEN`) leaves `-i` as it is | ~~`-s` only vetoed: the UDP sockets were listed, and the version kept~~ ~~the same, for FreeBSD's rows, with the bare `-i` alone (a specification or no `-i` left the state selecting nothing: the parity review's finding 1)~~ the same, for FreeBSD's rows (`Selection::state_selects`, given in `apply_rows` to a process `selects_process` reads; `bare_inet_selects`); Linux's keep theirs: the Linux C's `ckstate` sets no `SELNET` (`lib/dialects/linux/dsock.c:3860-3884`), and a UDP socket there carries a TCP state of its own | **resolved 2026-11-21, measured** on FreeBSD 14.5 amd64: `-i -s TCP:CLOSED`, `-i 4 -s TCP:ESTABLISHED`, `-i -s TCP:^LISTEN`, `-i tcp -s TCP:LISTEN`, `-i UDP -s TCP:LISTEN` and `-s TCP:LISTEN` alone, under `-a`; and after the parity review (which found the OR forms listing nothing of the state) every form of its table, as a user and as root: see "FreeBSD: the two reviews of the first-run fixes". `differential/freebsd-check.sh` has the OR forms (`-U -s TCP:LISTEN`, `-s TCP:LISTEN -i UDP`, `-d 0 -s TCP:CLOSED`, `-s TCP:LISTEN -i :9 -t`, `-p P -u U -s TCP:LISTEN`). Unit: `a_freebsd_state_inclusion_is_what_the_bare_i_selects`; mutants `freebsd-run1.toml`, `freebsd-run3.toml`. **The bare `-i` is located by the same rule** (2026-12-25, measured on FreeBSD 14.5 amd64, both forms below, before and after): the C sets `Fnet = 2` from the same `SELNET` (`lib/proc.c:896`), where lsof-rs had still asked the version alone, so `-a -p P -i 4 -s TCP:ESTABLISHED` listed P's IPv6 connection and exited 1, and `-V -i -s TCP:LISTEN` with only a UDP socket did not say `no Internet files located`. The Linux C has the same `TcpStIn` lines in its dialect; whether its bare `-i4` also lists IPv6 sockets in an included state was not measured (no IPv6 on the Linux host). |
| 182 | FreeBSD: what a run reads. `readmnt()` is called by `ck_file_arg()` alone (`arg.c:184`: a path argument, a `+d`/`+D` directory); the dialect has no `-e`, no `+m` and no name cache, and reads no table as it starts, as Linux's `initialize()` does. The child is forked by the first `Readlink()`, `statsafely()` or `lstatsafely()` that is not `-b`'s or `-O`'s, and those are `readmnt()`'s, `ck_file_arg()`'s and `enter_dir()`'s. So `lsof`, `-p`, `-u`, `-i`, `-U`, `-N`, `-K` and `-b` alone read no mount table, fork nothing and say nothing of any mount: `lsof -n -P` lists one lsof process and no pipe, `-b -p P` prints no warning, `lsof /` lists two lsof processes. `-N` goes by the file system each vnode is on (`Ntype = N_NFS` from `readvfs()`'s `statfs`, `dnode.c:364`, `:524`), not by a mount table. `ckscko`, set where only sockets can be listed, skips no record in this dialect (`dproc.c:255-286`): each is still made a row and linked where its process was selected, so `-K` and `-N` are located by it (`-V -K -a -p P -U`, P with no socket: nothing printed, exit 0). A pipe is left unprocessed under `Selinet` alone (`dproc.c:202`) | ~~the Linux C's rule: the table read, and the helper started, on every run but `-i` alone; `-N` by the table's devices; only sockets built under `ckscko`; a pipe unprocessed under any `-i`~~ the same: no table before the listing on FreeBSD (`table_before_listing`), the helper started by the first bounded call as before; the backend tells which devices its rows typed NFS (`Backend::take_nfs_devices`) and `-N` selects by them, a gather at a time; every record a row; `Opts::of` | **resolved 2026-11-21, measured** on FreeBSD 14.5 amd64, as a user and as root: `-b -p P`, `-b -N`, `-b -U`, `-b -i`, `-b` (the whole host, 259 lines as root), `-N` and `-b /` byte-identical, the lsof rows aside; `lsof -n -P` lists the lsof that makes it with the C's six rows (`txt`, `cwd`, `rtd`, 0, 1, 2); `lsof -n -P /` two lsof processes, three rows each on `/`. Not measured: `-N` selecting a file (no NFS here). By design, not the C's: an NFS file reached through nullfs with no device of its own is typed NFS by the C and has no device here to be selected by; and a file the C types before its file system is listed is not NFS to it, where lsof-rs selects by the device once any row of the gather typed it. `tests/freebsd.rs` checks the helper's absence and presence on FreeBSD. |
| 183 | FreeBSD's C has other option letters than Linux's (its `GetOpt` string, `main.c:205-262`; usage `[-?abhHKlnNoOPRtUvV] [+|-c c] [+|-d s] [+|-D D] [+|-f[cfgGn]] [-F [f]] [-g [s]] [-i [i]] [-k k] [+|-L [l]] [-m m] [+|-M] [-o [o]] [-p s] [+|-r [t]] [-s [p:s]] [-S [t]] [-T [t]] [-u s] [+|-w] [-x [fl]] [--] [names]`): no `-e`/`+e` (`HASEOPT`), no `-E`/`+E` (`HASEPTOPTS`), no `-X` (`HASXOPT`), no `-Z` (`HASSELINUX`), each `illegal option character: X`, the letters after it read on and its word a name; `+M` and `-M` (no `HASNORPC_H`), the portmapper switch, taking no value; and `-s` knows `TCP:` alone (`USE_LIB_PRINT_TCPTPI`, `arg.c:1750-1756`): `-s UDP:Idle` is `unknown -s protocol: "UDP:Idle"`. Its TCP states are `tcpstates[]`'s: `CLOSED`, `SYN_RCVD`, `FIN_WAIT_1`, `FIN_WAIT_2`, and no `CLOSE`, `SYN_RECV` or `FIN_WAIT1`; two in conflict are reported in that table's order (`LISTEN` before `ESTABLISHED`) | ~~`-e`, `-E`, `-X` accepted and `-Z` `limited to SELinux`; `+M`/`-M` `illegal option character: M`; `-s UDP:x` `no UDP state names available`~~ the same on FreeBSD (`freebsd_options()`): the first six illegal, `+M` and `-M` read and without effect (no portmapper is asked: 185), `-s UDP:` an unknown protocol; the state names were FreeBSD's already | **resolved 2026-11-21, measured** on FreeBSD 14.5 amd64: each line above, and 74 option forms beside the C, by exit status, the number of lines listed and what is said (`-R`, `-g`, `-L`, `+L1`, `-o`, `-s`, `-H`, `-l`, `-T`, `-T w` refused, `+c 19`, `+c 20` refused, `-c /re/`, `-u`, `-d ctty`, `-d jd.`, `-d jld` refused, `-r 1c1`, `-x`, `-V`, `-Q`, `-t`, `-a`, `-F ?`, `-W`, …): 71 the same, the usage block aside (114), and three not, `-v` (150) and `-k` and `-m` (148). The parser's tests read FreeBSD's set on any host (`freebsds_option_letters_are_its_cs`); the help says which options are FreeBSD's. `-k`, `-m`: row 148. **`-c /re/` was the same there for the one expression tried, not as a rule** (the parity review, finding 2): FreeBSD's C compiles it with FreeBSD libc's `regcomp()`, Henry Spencer's grammar built without `LIBREGEX` (`lib/libc/regex/regcomp.c`, `-DPOSIX_MISTAKE`), and lsof-rs read glibc's there, so `/a**/` and `/a|/` listed where the C says `regexp error: /a**/: repetition-operator operand invalid` and `empty (sub)expression`, `/t\|s/b` and `/t\+/b` matched where they are the characters `|` and `+` to it, `/a\w/` was taken where it is `trailing backslash (\)`, and every refusal was in glibc's words (`Invalid regular expression` for `brackets ([ ]) not balanced`, …). **Resolved 2026-11-21, measured:** on FreeBSD lsof-rs reads `-c /re/` by that grammar (`posix_regex::Dialect::FreeBsd`, `posix_regex/freebsd.rs`), each rule `regcomp.c`'s: no GNU operator, a backslash before a letter, `'` or `` ` `` `REG_EESCAPE`, `\<` and `\>` and `[[:<:]]`/`[[:>:]]` the word's ends, an empty expression or alternative (and one of `{0}` alone) `REG_EMPTY`, a repetition of a repetition or of `^` `REG_BADRPT`, `{` a repetition only before a digit or `,`, a count at most 255, an unmatched `)` a character, a `-` that ends no range inside a list `REG_ERANGE`, `cname.h`'s collating names, `wctype()`'s classes (FreeBSD's five more among them) as FreeBSD's UTF-8 tables define them (`alpha` the letters alone, `blank` the tab and the space, `cntrl` the format characters but U+FEFF, `punct` the punctuation and ASCII's symbols; a dump of `iswctype()` over every code point on 14.5), a byte that is no character `illegal byte sequence`, the first refusal the one reported, and `regerror()`'s table for the words (`Regular expression too big`, lsof-rs's own bounds, is its `out of memory`). **Since the parity review of the third run (2026-11-21, measured):** a backslash is refused before a letter alone, `iswalpha()`'s, general category L (`\Ⅻ`, `\ⓐ`, `\Ⓐ`, a combining mark are taken, as the C takes them; `\ª`, `\ǅ`, `\〆`, `\中` refused); `REG_ICASE` is FreeBSD's own (`ordinary()`, `bothcases()`, `CHadd()`, `CHIN()`): nothing is folded while matching, a letter with another case (`othercase()`) is the list of itself, and a list takes, below `NC` (128 under a UTF-8 locale), each character added and the `towlower()` and `towupper()` of each that are ASCII, and past it a character whose own `towlower()` or `towupper()` it takes (`CHIN1()`), by FreeBSD 14.5's tables (`posix_regex/freebsd_case.rs`, 2,880 characters, dumped in the VM by `differential/freebsd-case.c`), so `/İ/i` finds `i` and not `I`, `/^xK$/i` with the Kelvin sign does not find `xK`, `[[:upper:]]` under `i` takes `ÿ` and not `ß`, `ǅ` is itself alone; a back-reference compares the bytes its group matched, in their case (`memcmp()`: `/\(a\)\1/bi` does not find `aA`); a range that ends at U+0080 leaves it out (`CHaddrange()`); and a command that is not UTF-8 is matched (and printed, row 140) by its bytes, an invalid byte a character no expression takes (`BADCHAR`). Measured against FreeBSD 14.5's libc itself (`differential/freebsd-regex.c`, `regcomp()` and `regexec()` as lsof calls them, under `C.UTF-8`): glibc's 1,500 expressions of row 38, 665 of FreeBSD's grammar and 543 for `i` (every ASCII letter, 32 letters past ASCII, every class, ranges and back-references) and the escapes, each against 116 commands (`tests/posix_regex_freebsd.txt`, `every_expression_is_read_as_freebsds_libc_reads_it`): of the 204,392 answers every one asked the same, with both engines, and 2,000 not asked, every one beside a word operator and a character past ASCII; before these changes 756 differed (378 for each engine). A list under `i` is also held to a transliteration of `CHIN()` over every character below U+3000 and every one the tables change (`a_list_under_icase_takes_what_chin_takes`). **Not reproduced**, each measured: (1) a word operator (`\<`, `\>`, `[[:<:]]`, `[[:>:]]`) beside a character past ASCII, which FreeBSD's matcher decides by the character's low byte (`ISWORD((uch)c)`, `engine.c`); (2) nesting: the C compiles 100 nested groups and more (`(`, `\(` in a basic expression, `(a|`; 100, 200 and 1,000 measured), and lsof-rs refuses an expression 100 deep, `regexp error: …: out of memory` (99 is taken; Linux's bound, row 38); (3) the C's cost, a safety difference kept: `/((a{1,255}){1,255}){1,255}/` takes it 6.3 s and 1.2 GB resident for one process (`/usr/bin/time -l`), and a run over one user's processes did not end in 30 s (exit 124), where lsof-rs answers in 0.3 s and 20 MB; and lsof-rs refuses, `out of memory`, an expression whose lists under `i` take more than its bound to write out (`CASE_WORK_LIMIT`, 16,777,216: 20,000 `[[:upper:]]`, or 8,000 different lists; 10,000 and 4,000 are taken, in at most 0.7 s), which the C compiles; (4) ~~the locale: UTF-8 whatever `LC_CTYPE` says~~ **resolved 2027-01-01 for every charset of one byte a character**, "C" among them (measured: 8 locales, 1,200 expressions against 60 commands each, and the 1,500 of row 38 under `C`; `tests/posix_regex_locales.txt`); the others with longer characters (eucJP, eucKR, GB18030, Big5, SJIS), whose `wchar_t` is no Unicode number, are still read as UTF-8; (5) a word operator followed at once by another or by `$` (`/\>$/`, `/\<\</`, `/.\>{2}/`): FreeBSD's `step()` passes one in a place and finds nothing, lsof-rs passes both (found measuring (4); under C.UTF-8 too: 33 of 1,200 random expressions, 6 to 11 in the other locales, all of this kind or (1)). And with lsof itself, both binaries, every expression of the review's tables and 45 more (`-c R -a -p P`), and the third run's review's: the same stdout, stderr and exit status (see "FreeBSD: the two reviews of the third run"). Linux's reading is glibc's as before (row 38). |
| 185 | FreeBSD: with no `-n` the C names a socket's hosts (`gethostbyaddr()`, by `nsswitch.conf`: `/etc/hosts`, then DNS) and with no `-P` its ports (`getservbyport()`, `getservent()` after ten), and `+M` asks the portmapper. Measured on FreeBSD 14.5: `TCP localhost:41000->*:* (LISTEN)`, `TCP 127.0.0.1:nfsd->*:* (LISTEN)` under `-n` | ~~numbers always, as if `-n -P` were given~~ the same names; `+M` and `-M` are read and change nothing | **resolved 2027-01-02, like the C**, but for `+M` (below). FreeBSD's C library is asked, through the reentrant calls the C's are made of (`gethostbyaddr_r()`, `getservbyport_r()`, `getservent_r()`, and for `-i :name` `getservbyname_r()`): its rules are not glibc's (`compat`, `db`, `nis` and `cache` sources, its own resolver), and it is the one place that has them all. Code: `crates/lsof-backend-freebsd/src/sys.rs` (the calls), `netnames.rs` (how each is read, and libc's `getserv()` buffer, whose size is kept from one lookup to the next: in a scan an entry that does not fit is passed over, so which are found depends on the lookups before); the caches are `lsof-core`'s `SocketNames`, as on Linux (154). **Measured on 14.5 beside the C** (by hand, root and a user, in a host with no network and a name server of its own): 78 command lines, every one the same but JSON's known `name` (134): `-n`, `-P`, neither, `-F`, `-T`, `-r`, `-i` by service and by host; services files with an alias, a duplicate, a 1,500- and a 3,000-byte line, bytes past ASCII, an ESC, `TCP` in capitals, ports out of range, `+`, empty and none, under eight `services:` lines; hosts files with the same under six `hosts:` lines; PTR replies that fail, are empty, hold no name, a space, a dot or 180 characters, a server that is silent and one that is not there (1 s each in both); `nscd`. **Kept for safety: `+M`.** Where no `rpcbind` runs, the C's `+M` blocks on a run that lists an Internet socket, past any bound (`-n -P -o +M` and `-i -U +M -F pfn -r 1c1` each still waiting at a 30 s `timeout`, exit 124), and lsof-rs, which asks no portmapper, returns at once. **Not measured:** NIS, 15.x, i386, and `-i @name` by DNS (`getaddrinfo()`, row 38). Before this, an IPv4 socket with no peer (`->*:*`) was not taken for a name to look up (`renamed_socket()`), found by the measurement. Comparison: `freebsd-check.sh`'s row-185 runs; mutants: `mutants/freebsd-names.toml`. `docs/known-limitations.md`. |
| 186 | FreeBSD: the process table is read with one size asked once (`dproc.c:392-404`: `kinfo_getallproc()`'s like, `sysctl()` for the size, then for the table, no slack): where threads come and go between the two under `-K` (`kern.proc.all`, a record a thread), the table no longer fits and the run ends `lsof: can't read process table: Cannot allocate memory`, exit 1. Measured by the safety review on FreeBSD 14.5 with four processes making and ending threads without pause: 3 of 12 runs of `-K -c thr` (1 of 3 with one such process) | the size asked again with a quarter and 4 KiB more, up to eight tries (`sys.rs`'s `read_with`, older than this row): 0 of the same 12 runs failed, each exit 0 with nothing said; a thread that ends mid-run changes nothing, as each PID's files are read once | **DECISION (kept, safer), measured 2026-11-21** by the safety review (INFO-1). Every try is bounded and the table is read whole or the run says so; the C's failure is a race lost, not a rule a script can depend on. |
| 187 | what is escaped is the locale's to say: `setlocale(LC_CTYPE, "")` at the start (`src/main.c:190`), then `mblen()`, `mbtowc()` and `iswprint()` in NAME, USER, `-F` and messages (`safestrprt()`), `isprint()` alone in COMMAND and TASKCMD (`safestrprtn()`) | until 2026-12-26 every locale was UTF-8, and only the C1 controls and U+2028/2029 were escaped past ASCII: under `LC_ALL=C` `é` was raw where the C prints `\xc3\xa9`; under a UTF-8 locale a code point glibc has no character for (U+0378; 826,800 of them) was raw where the C prints `\xcd\xb8`; under ISO-8859-1 the byte 0xe9 was never itself. Now the C library is asked the same questions, through a workspace crate of its own, `lsof-ctype` | **RESOLVED 2026-12-26 (Linux, FreeBSD).** `lsof-ctype` makes one locale object from `LC_ALL`, `LC_CTYPE` or `LANG` (`newlocale()`; where that names none, the "C" locale, as after the C's failed `setlocale()`), puts it in force for the asking thread alone around each question (`uselocale()`), and answers with `mbrtowc()` and `iswprint()`, else `isprint_l()` (FreeBSD's `isprint()` reads the global locale's limit even under `uselocale()`, and had passed 0xe9 raw under UTF-8); `lsof-core` stays `#![forbid(unsafe_code)]` and is handed the answers (`set_ctype`). Measured against the C 4.99.6 on glibc 2.39 under C, POSIX, a locale that is not there, C.UTF-8, en_US.UTF-8, ISO-8859-1, CP1252, KOI8-R, EUC-JP, GB18030 and Big5, on files and a command with hostile names, in the table, `-F`, `-V` and messages: the same but for the COMMAND column's width past ASCII (`hostile-comm-utf8-table`) and JSON (93). Measured on FreeBSD 14.5 under twelve locales (C, POSIX, one that is not there, C.UTF-8, en_US.UTF-8, ISO8859-1, KOI8-R, CP1251, eucJP, GB18030, Big5, SJIS): 71 of 72 runs the same (U+2028 is raw there in both, as FreeBSD's `iswprint()` passes it). The other is a **C-DEFECT, not reproduced**: FreeBSD's `mblen()` keeps its state between calls, so once a command holding a broken GB18030 character has been printed, a later file's `\xe9_` prints as `\xe9_`, and as `\xe9\x5f` where a plain command holds the same file; lsof-rs, which starts afresh for each character, always prints the second. **Kept, safer:** a character the locale prints is escaped all the same if one of its bytes is an ASCII control; no charset measured has one. `-c /regex/` follows it too since 2027-01-01 (38, 183); JSON does not depend on it. Windows asks no C library and keeps the rule above. Differential `files-fd-4-hostile-name-locale-c`, `files-fields-Ffn-hostile-name-locale-unknown`, and row 93's; `lsof-cli/tests/locale.rs`; mutants `mutants/locale.toml`. |
| 188 | every message, `-V` line and the `-F ?` heading opens with the name lsof was started by: what follows the last `/` of `argv[0]` (`Pn`, `src/main.c:157-161`), printed with `"%s"` | until 2026-12-26 `lsof: ` whatever the name, so a run through a symlink or a copy named `lsof-c` still said `lsof: …`, and `Try 'lsof -h' for usage.` | **RESOLVED 2026-12-26 (Linux, FreeBSD).** `lsof_core::program` holds the name, registered once in `main()` after the locale; each message asks for it. Measured beside the C 4.99.6 on some forty command lines (parse errors, warnings, `-b`, `-V`, `-F ?`) under nine names: a plain one, another, a path with spaces, one ending in `/` and an empty one (the name is empty: `: +J is not supported`), one starting with `-`, one holding a message's own words, and one past ASCII: the same but for what other rows record; and on FreeBSD 14.5, ten command lines under five names, as a user and as root: the same (but for the C's own device cache messages, once). **Kept, safer:** a name with a control byte or a byte that is not a character is escaped (`^[`, `\xe9`), where the C prints it raw, as an argument is (122). **Kept:** `-v` and `-h` name lsof-rs (150); a refusal of the helper's own argument says `lsof: `. With no `argv[0]` at all it is `lsof`; Linux from 5.18 on gives an empty one instead. **Windows** always says `lsof: `: no C lsof runs there, and a typed name may or may not end in `.exe`. Differential `program-name-*` (`LSOF_DIFF_AS`); `lsof-cli/tests/program_name.rs`; mutants `mutants/program-name.toml`. |
| 189 | AX.25, IPX and SCTP sockets are read from `/proc/net/ax25`, `/proc/net/ipx`, `/proc/net/sctp/assocs` and `eps` (`get_ax25()`, `get_ipx()`, `get_sctp()`, `dsock.c:694-853, 1662-1803, 2134-2489`; the rows, `:3449-3528, 4039-4090`): TYPE `ax25`, DEVICE its interface, NAME `src->dest (Sq=N Rq=N State=N, NAME)`; `ipx`, its own device, `local->remote (Tx=X Rx=X State=XX)`; `sock`, DEVICE the inode, NODE `SCTP`, `ASSOC: addr,id laddrs[lport]<->raddrs[rport]`, `ENDPT: addr laddrs[lport]` or `ASSOC+ENDPT: …`, the lines of one socket gathered. AX.25 and IPX before every other table, SCTP after TCP and UDP, none gated by `-X`, none an Internet file for `-i` | until 2026-12-26 `sock … protocol: X`, or `can't identify protocol (-X specified)` | **RESOLVED 2026-12-26 (Linux).** `crates/lsof-backend-linux/src/sockproc.rs`. No kernel here has any of the three, so both binaries were run over stand-in tables, a directory bound over their own `/proc/PID/net`: 33 sockets, among them merged associations, numbers in every base, refused fields, lines past the C's 4,095-byte buffer and names past its 4,096, under 22 sets of options: the same. **Never measured on a kernel with these protocols.** **Kept, safer:** an interface name with a control byte, or a byte that is no character, is escaped in the table and `-F d`, where the C prints it raw. **C defect, not reproduced:** an SCTP line with no address where its addresses start ends the C's whole run, `can't allocate 4 SCTP LADDRS bytes` (or `RADDRS`), exit 1, an empty list taken for a failed `malloc()`; lsof-rs prints the row without them. **Residue:** no `unsupported format` warning for a header the C does not know, as for 159's table; no kernel writes one. Differential `socket-tables-*` (fixture NETT, `LSOF_DIFF_MT` `nettables`); `lsof-cli/tests/socket_tables.rs`; mutants `mutants/socket-tables.toml`. |

Items 4–9 were found by the Linux differential in one afternoon, on fixtures of
a dozen open files. None was visible to the Windows smoke suite or the golden
tests, because a golden test pins what its author believed the C emits.

## Deliberate, and staying

- ~~**No hostname or service resolution on Linux.** lsof-rs on Linux behaves as
  if `-n -P` were always given; both flags are accepted and change nothing there.
  Resolution costs DNS traffic from a diagnostic tool, which is a poor default
  for where this runs. The differential passes `-n -P` to the C for parity. (On
  Windows lsof-rs resolves both by default, and `-n` and `-P` turn that off, as
  the C's do. On both, an `-i` address or port must be numeric: item 38.)~~
  Not staying: fixed 2026-11-14, see "Fixed by `+n`, `+P`, `+r` and `+m`,
  like the C" and row 154. On Linux hosts and ports are named by default, as
  in the C, and `-n`/`-P`/`+n`/`+P` work as the C's do; the differential
  passes `-n -P` where a case is not about names, to keep it off any name
  server. An `-i` name is looked up since item 38.
- ~~**Inaccessible files are omitted, not reported with an errno.**~~ Not
  deliberate, and not staying: fixed 2026-09-25 — see "Fixed by reporting
  what could not be read". The obstacle this entry gave was never real.

## The C-flaw scan — triaged (2026-09-07)

`porting-kit/harnesses/c-flaw-scan/scan_c_flaws.py ../src ../lib`. The kit's
rule is that every finding is triaged into this file as "closed by the port" or
"not applicable"; that had not been done, and the retrospective found the
absence had gone unnoticed through three releases (LESSONS #019). It is done
now, and it changed the scanner as well as this file.

### Reachability first: 224 findings, 94 of them live

The scan covers every dialect lsof ships. This port has a **Linux** backend and
a native **Windows** one, so a finding in `lib/dialects/sun/` is code that will
never be ported. And several files in the portable `lib/` compile to *nothing*
on Linux — verified rather than assumed, by object size and symbol count:
`lsof-rnam.o`, `lsof-rnch.o`, `lsof-rnmh.o`, `lsof-dvch.o`, `lsof-rmnt.o` are
3.5 KB with **2 defined symbols** each against `lsof-misc.o`'s 113 KB and 32,
because `HASNCACHE` and the device cache are off in this configuration.

| | count | verdict |
|---|---|---|
| other dialects (`sun`, `aix`, `hpux`, `darwin`, …) | 98 | **not applicable** — no such backend, and none planned |
| `lib/` files that compile to empty on Linux | 30 | **not applicable** in the configuration this port mirrors |
| dialect test programs | 2 | **not applicable** — not shipped |
| **live** (`src/`, live `lib/`, `lib/dialects/linux/`) | **94** | triaged below |

### The 94 live findings

| category | live | triage |
|---|---|---|
| `toctou` | 47 | **20** are matches on `stat(2)` inside a *trailing comment or field declaration* — scanner noise, now fixed (below). The other 27 are real `stat`/`lstat`/`access` calls, and they are **inherent to what lsof is**: it stats `/proc` paths that can change under it. None is a stat-then-open-for-write, so a race yields a stale row, not a privilege bug. **Closed by the port** in the only sense available: lsof-rs treats a path that vanishes mid-scan as ordinary and reports nothing for it. |
| `int-overflow-mul` | 39 | **Zero** of these 39 hits have runtime size math [2026-10-04: a statement about what this scanner reports. The primary line's scanner, which also sees a size computed before the `malloc`, finds `lib/dialects/linux/dproc.c:1490`, `len = sma * sizeof(struct saved_map)`: runtime, but `sma` counts a process's distinct mappings, which the kernel caps at `vm.max_map_count`, and the product cannot overflow a 64-bit `size_t`. Not re-triaged with that scanner; see the porting kit's retrospective]. 25 are the regex matching the `*` in a `(MALLOC_P *)` cast on a two-argument `realloc`; the remaining 14 are `calloc(COMPILE-TIME-CONSTANT, sizeof(T))`, which cannot overflow. **Closed by the port** regardless: `Vec`/`String` growth is checked, and `lsof-core` and `lsof-backend-linux` are `#![forbid(unsafe_code)]`. |
| `unbounded-copy` | 4 | All four read individually. `dmnt.c:307` and `dproc.c:1815` are allocate-then-copy with the allocation sized from the same string. `dsock.c:1091` copies a 6-byte literal. `dproc.c:1919` writes the `]`/`...]` postfix at `p + 11 + wl` — bounded because `snp_eventpoll()` **reserves** 11 for the prefix, the postfix length and the NUL before calling. Careful code, not luck. **Closed by the port**: no fixed buffers, and the same `[eventpoll:…]` name is built with `format!`. |
| `format-string` | 4 | 2 are macros that expand to literals (`ACCESSERRFMT`). 2 are real non-literal formats — `InodeFmt_d`, `SzOffFmt_dv` — built at startup by `snpf` from compile-time constants (`INODEPSPEC`), so no input reaches the format. **Closed by the port**: no `printf`; `format!` takes a literal by construction. |
| `command-exec` | 0 live | The single hit is in another dialect. lsof-rs spawns one process [2026-10-09: since item 94]: its own helper, `/proc/self/exe` with a fixed argument, no shell and an empty environment. |

**No exploitable finding in the code this port mirrors.** That is the outcome,
and it is worth stating as a measurement rather than a reassurance: the value of
the exercise turned out to be in the two scanner defects it exposed.

### What the triage found wrong with the scanner

Both fixed in `porting-kit/harnesses/c-flaw-scan/scan_c_flaws.py`, with
self-test cases:

* **Trailing comments were matched.** Comment-*only* lines were skipped, but
  `unsigned char mnt_stat; /* mount point stat(2) status */` matched the
  `toctou` rule. On this tree that was 20 of 47 live toctou hits — noise that
  buries the real call sites. Comments are now blanked before matching, which
  took the tree-wide toctou count from **97 to 65**.
* **No rule for the defect the differential found by hand.** `safestrlen()`
  compares `*sp` — a `char`, signed on x86-64 — with `0x20`, so every byte
  ≥ 0x80 takes the wrong branch (the `hostile-comm-utf8-table` C-DEFECT above).
  A scanner that misses the bug the porter found by hand has a hole in it. The
  new **`signed-char-compare`** rule collects the identifiers declared `char`
  in a file and flags comparisons of them, or of a deref of them, against a
  numeric literal with no `(unsigned char)` cast.

  It finds **3** hits on this tree, all in scope:
  * `lib/misc.c:1369` — **the known defect**, caught. This is the rule earning
    its place.
  * `src/print.c:174` — `json_print_char(…, char val)` does `val < 0x20`, the
    same shape. Not reachable with a high byte: the callers pass lsof's own
    access and lock characters, which are ASCII. Measured to be sure — the C's
    `-J` output prints a `café.txt` name raw, so the name field does not go
    through this function. **Latent, not exploitable.**
  * `lib/misc.c:1311` — a **false positive**. `safepup(unsigned int c, …)`
    declares `c` as `unsigned int`, but another function in the same file
    declares `char c`, and the identifier set is file-scoped. Function scoping
    needs a real parser; the scanner's own doc says every hit is a question, and
    this is the price of that. Recorded so the next reader does not re-derive it.

