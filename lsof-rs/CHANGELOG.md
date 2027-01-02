# Changelog

All notable changes to **lsof-rs** (the Rust `lsof` reimplementation under
[`lsof-rs/`](.), with native Windows, Linux and FreeBSD backends). The changelog tracks
the new Rust workspace; the C `lsof` tree in the parent directory is its oracle,
and changes only where PR #81 removed what does not build here. Entries below are left as written at the time, so older ones
describe the project while it was still Windows-only.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versions follow [SemVer](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed — FreeBSD names a socket's hosts and ports (2027-01-02)

- On FreeBSD, sockets are listed by host and service name, as the C lists
  them: `localhost:ssh`, where it was `127.0.0.1:22`. The names are the
  system's C library's, so `nsswitch.conf` is followed in full. **Listing
  sockets there can now send DNS queries**, and waits on a name server that
  does not answer, as the C does; `-n -P` gives the numbers and sends none
  (DIVERGENCES 185). `-i :name` asks the C library too.
- `+M` still asks no portmapper on FreeBSD: the C's waits without end where
  none runs.

## [3.1.0] — 2027-01-02

A faster listing, and `-c /regex/` read in your locale, as the C reads it. No
option is added or removed, and the keys of `-F` and JSON output are those of
3.0.0.

**Before you upgrade, on Linux and FreeBSD:**
- **`-c /regex/` follows the locale.** Under `LC_ALL=C`, or with no locale set
  (often so in `cron` jobs and services), a letter past ASCII counts as its
  separate bytes: `lsof -c '/^caf.$/'` no longer finds `café` there. Set a
  UTF-8 locale, such as `LC_ALL=C.UTF-8`, to match by letters. Expressions and
  commands in plain ASCII are not affected, nor is Windows.

**New:** on Linux, listing a whole system with 400 extra processes takes 1.1
to 1.2 times as long as the C lsof, where 3.0.0 took about 1.6. The program is
larger for it: about 0.5 MB on Linux, and 0.7 MB (40%) on Windows, where the
speed was not measured.

### Changed — a large listing is faster (2027-01-02)

- Listing a whole host with 400 extra processes takes 1.1 to 1.2 times as long
  as the C's, where it took 1.6. The table no longer builds the COMMAND and
  NAME of each row twice to print them once, and it hands a row's text to the
  output buffer together. No output changes, nor what is lost when a write
  fails.
- The release build is optimized for speed rather than size. The Linux binary
  is about 0.5 MB larger (2.5 MB).

### Changed — `-c /regex/` follows the locale (2027-01-01)

- `-c /regex/` is now read in the charset `LC_ALL`, `LC_CTYPE` or `LANG`
  names, as the C does. Under `LC_ALL=C`, or with no locale set, every byte is
  a character and no letter past ASCII is one: `lsof -c '/^caf.$/'` no longer
  lists `café` there, and `/^caf..$/` does. Before, it was UTF-8 everywhere.
  Under a UTF-8 locale only a word operator (`\b`, `\B`, `\<`, `\>`) beside a
  byte that is no character changes. Windows does not change.
- On FreeBSD this covers the charsets of one byte a character; the East Asian
  ones are still read as UTF-8.

### Added — a gate on how cost grows (2026-12-31)

- CI now measures how lsof-rs's time and memory grow with eight sizes another
  user can choose, and fails when one grows faster than `THREAT-MODEL.md` §2b
  declares. `lsof -K` is quadratic in the threads of one process, as in the C;
  it is declared there and not changed. No output changes.

## [3.0.0] — 2026-12-27

lsof-rs reads its command line, and prints, much closer to the C lsof 4.99.6.
Some of that breaks scripts written for 2.0.0, hence the major version.

**Before you upgrade, on every platform:**
- **Options go before file names.** The first name ends the options, as in the
  C: `lsof FILE -t` now looks for a file called `-t`. Write `lsof -t FILE`.
- **`lsof -v` prints to stderr**, not stdout. Use `lsof -v 2>&1` to read it.
- **Error messages are the C's words**, and every option error is reported, not
  only the first. The exit status of a refused command line is still 1.

**On Linux:**
- **Sockets are listed by host and service name by default**, as in the C, so
  listing them can send DNS queries. Use `-n -P` for numbers and no queries.
- **`--etw`, `--unicode` and `--ascii` are refused**; they are Windows options.
- **Names follow the locale.** Under `LC_ALL=C`, or with no locale set, `é` is
  printed `\xc3\xa9`. JSON does not change with the locale.
- **A closed pipe or a full disk is handled as the C handles it**: lsof is
  killed by `SIGPIPE`, or carries on and exits with its usual status.

**New:** `-c /regex/`, host and service names in `-i`, `+n`, `+P`, `+r` and
`+m` everywhere they apply; on Linux, `-E`/`+E` endpoints and AX.25, IPX and
SCTP sockets. The FreeBSD backend has now been run beside the C on FreeBSD
14.5. The keys of `-F` and JSON output are those of 2.0.0.

### Added — AX.25, IPX and SCTP sockets on Linux (2026-12-26)
- **`/proc/net/ax25`, `/proc/net/ipx` and `/proc/net/sctp/*` are read**, and
  their sockets printed as the C prints them: `ax25` and `ipx` rows with
  their addresses, queues and state, and `sock … SCTP` rows naming the
  association or endpoint. They had been `sock … protocol: X` (DIVERGENCES
  189). Measured beside the C over stand-in tables, not on a kernel that has
  these protocols. An SCTP line with no address, which ends the C's whole
  run, costs only its addresses here.

### Changed — messages open with the name lsof was started by (2026-12-26)
- **`lsof: ` is now the last part of `argv[0]`** (Linux, FreeBSD), as in the
  C: run through a symlink named `lsof-c`, every error, warning, `-V` line,
  the `-F ?` heading and the usage hint say `lsof-c` (DIVERGENCES 188). A
  name with control bytes, or bytes that are no character, is escaped where
  the C prints it raw. Windows keeps `lsof: `.

### Changed — what is escaped follows the locale, as in the C (2026-12-26)
Measured beside the C under eleven locales (DIVERGENCES 187, 93):
- **`LC_ALL`, `LC_CTYPE` and `LANG` are read** (Linux, FreeBSD). Under
  `LC_ALL=C`, or with none of them set, `é` in a name is `\xc3\xa9`, as the
  C prints it; lsof-rs had printed it raw everywhere. Under a UTF-8 locale a
  code point the C library knows no character for is escaped; under a
  charset such as ISO-8859-1 its own bytes are written as they are, in
  COMMAND too. JSON does not depend on the locale, and `-c /regex/` still
  reads UTF-8.
- **A NAME that is not UTF-8 prints its bytes**, `\xff`, where it had
  printed U+FFFD, a name no file has; so do messages and `-F M`. JSON keeps
  U+FFFD, as it must be UTF-8.
- New workspace crate `lsof-ctype`, the one place that asks the C library
  (six audited `unsafe` blocks; no third-party crate added). `lsof-core`,
  `lsof-cli` and the Linux backend stay `#![forbid(unsafe_code)]`.

### Fixed — FreeBSD, from a review of the first-run work (2026-12-25)
Both measured beside the C on FreeBSD 14.5 amd64, before and after the fix:
- **A bare `-i` with `-s TCP:<state>` is located by the rows it lists**
  (181): `-a -p P -i 4 -s TCP:ESTABLISHED` listed P's IPv6 connection and
  exited 1, where the C exits 0; and `-V` did not say `no Internet files
  located` where only a socket of no included state was there.
- **lsof keeps its ends of the helper's pipes at the C's numbers**, 4 and 5,
  on a run that names a path (144): the helper's `/dev/null` had taken 3 and
  moved them to 5 and 6.

Two unit tests of the Linux backend made their files in a directory of the
shared temp directory whose name another local user could predict; they use
a private one, `TestDir`.

### Fixed — FreeBSD, after the two reviews of the third run (2026-11-21)
A parity review and a safety review of the fixes below, in the same
FreeBSD 14.5 guest; what they found, measured there before and after
(DIVERGENCES "FreeBSD: the two reviews of the third run"):
- **`-c /regex/i` is FreeBSD's `REG_ICASE`** (183): no case is folded while
  matching; a letter with another case is the list of itself and its
  `towlower()`/`towupper()`, by FreeBSD's own tables (2,880 characters,
  `posix_regex/freebsd_case.rs`), and a list past ASCII takes a character
  whose `towlower()` or `towupper()` it holds, as `CHIN()` does. `/İ/i` now
  finds `i` (not `I`), `/^xK$/i` with the Kelvin sign no longer finds `xK`,
  `[[:upper:]]` under `i` takes `ÿ` and not `ß`, and a back-reference is
  compared byte for byte (`/\(a\)\1/bi` does not find `aA`). lsof-rs had
  folded by Unicode's rules. A range that ends at U+0080 leaves it out, as
  `CHaddrange()` does.
- **A backslash before a letter alone is refused** (183): `\Ⅻ`, `\ⓐ` and
  a combining mark, which Unicode calls alphabetic and FreeBSD's
  `iswalpha()` does not, are the characters, where lsof-rs had said
  `trailing backslash (\)`.
- **A command that is not UTF-8 keeps its bytes** (140, 183): COMMAND,
  `-F c` and `-c` read `ki_comm` itself (`z\xff\xfe`, and `/^q.$/` does
  not match `q\xe6\x97`), as on Linux; it had been decoded lossily.
- Measured against FreeBSD 14.5's libc: 2,708 expressions (543 new, for `i`
  and the escapes) against 116 commands, 204,392 answers, every one asked
  the same; the 2,000 not asked are each beside a word operator and a
  character past ASCII (183 lists what is not reproduced: that, nesting 100
  deep, the C's cost, the locale).
- **Bounds** (the safety review's LOW-1): the FreeBSD grammar's recursion
  guard, its nesting, cost and tree limits are tested, the guard by a
  mutant; the fuzz target `posix_regex` reads one input byte for the
  grammar, so FreeBSD's is fuzzed on Linux; the lists `i` writes out are
  bounded (`CASE_WORK_LIMIT`).
- **`-K`**: a thread's kept rows are copied alone, and a list is copied for
  the naming only where a row is renamed (the safety review's INFO-1).

### Changed — FreeBSD, after its first run beside the C (2026-11-21)
lsof-rs ran on FreeBSD for the first time, beside the C lsof built from this
tree: FreeBSD 14.5-RELEASE amd64 (UFS; an emulated guest), as a user and as
root (`differential/freebsd-check.sh`, DIVERGENCES "FreeBSD: the first
run"). What follows is what that changed; each is now the C's, measured.
- **An Internet socket's far end** (DIVERGENCES 180): an IPv4 socket always
  shows one, `*:*` where there is none (`TCP 127.0.0.1:39999->*:* (LISTEN)`,
  `UDP *:514->*:*`), an IPv6 socket only a real one (`TCP [::1]:41002
  (LISTEN)`), and a port of 0 is `*` (an unbound socket was `*:0`). `-i`
  matches by the ends entered: `-i :0` selects an IPv4 listener, and `-i
  4TCP` an IPv6 socket whose addresses are IPv4-mapped.
- **No mount table and no helper process on a run that names no path**
  (182): `lsof`, `-p`, `-u`, `-i`, `-U`, `-N` and `-K` read no mount, so
  lsof no longer lists a helper and two pipes of its own, `-b -p PID` prints
  no `avoiding …` line, and a mount that does not answer costs such a run
  no `stat` or `readlink` of the mount table (each vnode's path is still
  `statfs`ed in lsof itself, unbounded, as the C's is: row 143). `-N` goes by the file system each file is on. A path argument, or
  `+d`/`+D`, reads the table and starts the helper, as the C forks its
  child.
- **`-K` lists every thread** (141): one entry a thread, its TID in a TID
  column (no TASKCMD: FreeBSD's C names no task), `K` in `-F`, `tid` in
  JSON; `-K` beside another selector ORs, as root the kernel's threads are
  listed too. lsof-rs listed none and exited 1.
- **`-D` is read as the C's device cache control** (148): `?`, `i`, `b`, `r`
  and `u`, with the C's messages for what it refuses. lsof-rs still keeps no
  cache file, by decision: `-D ?` reports no path, and the others change
  nothing. It had been `unsupported option: -D`.
- **FreeBSD's option letters are its C's** (183): `-e`, `+e`, `-E`, `+E`,
  `-X` and `-Z` are `illegal option character`, `+M` and `-M` are read, and
  `-s UDP:x` is `unknown -s protocol`.
- **`-s TCP:` with `-i`** (181): with a state to include, the bare `-i`
  lists the TCP sockets in it and no UDP socket.
- **Smaller**: a process's pipes are no longer blank rows under `-i` beside
  another selector (`-u U -i TCP:1`); `-K` and `-N` are located by a process
  with no socket under `-a -U` or `-a -i`; `lsof -b /` says `avoiding
  readlink(devfs)` for a mount source that is no path; a file with no path
  is named by its file system when a later descriptor of the process names
  it; a mount whose `stat` fails is assumed the device `f_fsid.val[0]` with
  its sign.
- **The helper's `/dev/null` cannot hold a run** (144): lsof opens it for
  reading and writing, as the C opens `/dev/null` when it starts, and hands
  it to the helper as descriptor 2. The open had been for writing alone,
  which waits for ever where `/dev/null` is a FIFO (the opens, and the
  helper's `2u`, measured on FreeBSD, DIVERGENCES 140).
- Not changed, and recorded: the helper keeps a descriptor 2, `/dev/null`,
  where the C's child has none (144); nothing is named without `-n -P`
  (185).

### Fixed — FreeBSD, after the two reviews of that work (2026-11-21)
A parity review and a safety review of the changes above, each in the same
FreeBSD 14.5 guest; what they found, now the C's (measured there,
DIVERGENCES "FreeBSD: the two reviews of the first-run fixes"):
- **`-s TCP:<state>` selects under the OR whatever `-i` says** (181): a
  TCP socket in an included state is listed beside what the other selectors
  list, in every process the C reads (`-s TCP:LISTEN -i UDP` lists the UDP
  sockets and every listener; `-U -s TCP:LISTEN`, `-d 0 -s TCP:CLOSED`, `-s
  TCP:LISTEN -i :9 -t` the same). lsof-rs had done so for the bare `-i`
  alone. Linux is unchanged: its C gives a socket that mark only for `-i`.
- **`-c /regex/` is read by FreeBSD libc's `regcomp()`** (183): Henry
  Spencer's grammar, with no GNU operator (`\|`, `\+` and `\?` are the
  characters, `\w`, `\s`, `\b` and the like `trailing backslash (\)`), an
  empty expression or alternative refused (`empty (sub)expression`), `a**`
  refused, a count at most 255, an unmatched `)` a character, FreeBSD's
  classes (`[[:number:]]`, `[[:rune:]]`, …) and `[[:<:]]`/`[[:>:]]`, and its
  `regerror()` words throughout. lsof-rs had read glibc's grammar there.
  Measured against FreeBSD 14.5's libc: 2,165 expressions against 72
  commands (`tests/posix_regex_freebsd.txt`), every answer asked the same;
  1,908 of the 90,648, beside a character past ASCII (a word operator, a
  class under `i`), were not asked (corrected: this said every answer was
  measured; the next entry makes `i` FreeBSD's). Linux is unchanged.
- **`-k` and `-m`** (149): followed by no word, or by one that opens with
  `-` or `+`, each is the C's `-k not followed by path` (`-m …`), and that
  word is read as options (`-k -p` then says `no process ID specified`).
- **`-K` holds a process's files once** (141): every thread entry shares
  its process's rows, where each had a copy; a run's memory was the threads
  times the files (the safety review's LOW-1).
- **No `3w` in lsof's own listing under `-r`**: standard output is written
  through a duplicate of descriptor 1 made for each write, where one kept
  for the run showed from the second cycle on.

### Changed — FreeBSD, written from the C's source (2026-11-20; measured 2026-11-21, see above)
- **`+f c`, `+f f`, `+f g`/`G` and `+f n`** (DIVERGENCES 142): FCT,
  FILE-ADDR, FILE-FLAG and NODE-ID columns, and `-F`'s `C`, `F`, `G` and `N`
  fields (in a bare `-F`'s set, and listed by `-F ?`), from each
  descriptor's record and `kern.file`, the flags by FreeBSD's names (`R`,
  `W`, `NB`, `AP`, `ASYN`, `FSYN`, `LCK`, `NTTY`). `g` and `G` were refused.
- **`-T f`** (147): `SO=`, `SS=` and `TF=` (with `MSS=`) on a socket's TCP/TPI
  facts, as the C's `print_tcptpi()` spells them. A UDP or unix row under
  `-T s` or `-T f` alone no longer ends with a space.
- **The bounded calls go through a helper process** (144): a mount point's
  `stat`, a path argument's, `+d`/`+D`'s and a link's `readlink` are each
  given `-S` seconds, as the C's `doinchild()` gives them; on FreeBSD they
  had been made in lsof with no limit. One that times out says `Operation
  timed out`, FreeBSD's words for `ETIMEDOUT`, as `-h` now says there. The
  helper is protected as Linux's is: the running executable and no other
  (no `PATH` search; a greeting from another build ends the run `can't
  fork`), an empty environment, pipes or nothing, other descriptors closed,
  exact frames, a listing streamed so that `-S` bounds each wait and not the
  whole (a large directory is read in time linear in its size), and at most
  16 killed helpers waiting before calls fail at once with a warning.
- **A KQUEUE row's DEVICE is `kern.file`'s `xf_data`** (145), `0x00000000`
  where it lists no such descriptor.
- **Device names are `readdev()`'s** (146): character devices alone, one per
  device and inode, the first by name; a device row with a path is named by
  its path and ` (fsname)` like any file, and `/dev`'s name is printed only
  for a row with none, or as `(like character special NAME)`; a row with no
  path is named by its file system, `dir (fsname)`. Such a made-up NAME, and
  a terminal's, is printed by the table and `-F n` but is no JSON `name`, as
  in the C. `/dev` is read as the run starts, every run that lists, with its
  warnings (and `no character devices found`, exit 1), and read again after a
  terminal row where a lookup misses, as the C reads it; the walk warns where
  its bounds cut it.
- **Under `-T q` a routing socket, and one of a family the C does not decode,
  shows its queues** (147), as the C sets them for every socket.

### Changed — output and exit status a script may notice
- **lsof closes every descriptor from 3 up it was started with, as the C
  does first** (DIVERGENCES 170): `lsof FILE 9<FILE` lists nothing and
  exits 1, where lsof-rs had listed itself and its helper for the file
  and exited 0 (two pids under `-t`); a whole-host listing run from a
  parent that leaves descriptors open no longer has them in lsof's rows;
  `lsof /dev/fd/9` is a status error; a reader of a pipe lsof was handed
  no longer waits on lsof's helper; and the numbers they took no longer
  count against lsof's descriptor limit. Done in `lsof-sigpipe`'s
  constructor, before the Rust runtime starts: `close_range(3, ~0U, 0)`,
  else the descriptors `/proc/self/fd` lists, else every number from 3
  below 1,048,576, whatever the descriptor limit is (one opened under a
  higher soft limit keeps its number). On FreeBSD, `closefrom(3)` (from
  source; not yet run there).
- **With no usable `/dev/null`, every run exits 1 and prints nothing, as
  the C's does** (171): the C opens it before it reads an option, to put
  it on a closed stdin, stdout or stderr, and ends in silence where it
  cannot (no `/dev/null`, one its user cannot write, no descriptor left
  for it). lsof-rs had printed its version, listed, or said `can't fork`,
  and with a standard descriptor closed as well it died of `SIGABRT`
  (exit 134) inside the Rust runtime's start-up.
- **`+m FILE` is asked of `access(2)` before it is read** (172), the real
  user's rights, as the C's `is_readable()` asks: where lsof's effective
  user is another (a wrapper that sets it; lsof-rs is never set-user-ID),
  a supplement the caller may not read is `WARNING: access FILE:
  Permission denied`, where lsof-rs had read it as the effective user;
  and one the caller may read and the effective user may not is `can't
  open(FILE): Permission denied`, which lsof-rs had called an access
  warning. The check is advisory, the C's own, in the C's order (check,
  then open): a name changed between the two is opened all the same, in
  both.
- **With no `/proc`, or where lsof cannot tell a file's offset, `-o` and
  `+f` are disregarded with the C's warnings** (177): `lsof: WARNING:
  can't report offset; disregarding -o.` and the SIZE column, and `lsof:
  WARNING: can't report file flags; disregarding +f.` with no FILE-FLAG
  column, `-F` `o` or `G`, or JSON `offset` or `flags`, at the points the
  C's start-up probe says them; muted by `-w` and `-t`. lsof-rs made no
  probe. It asks `/proc/self/fdinfo`, so it succeeds in a pid namespace
  that shares the outer `/proc`, where the C's fails.
- **A FIFO at `/dev/null` no longer holds every run that starts the
  helper** (123): the helper's stderr is `/dev/null` opened read and write
  (`2u`), as lsof's own start-up opens it; it was opened for writing alone,
  which waits on a FIFO for ever. The C lists there; so does lsof-rs.
- **A FIFO or a device where `/proc/mounts` should be ends the run at
  once** (175): `can't fopen(/proc/mounts, "r"): No such device or
  address`, exit 1, where the C waits for ever on the FIFO and reads a
  device such as `/dev/zero` until memory runs out; `/dev/null` there is
  the empty table, as in the C.
- **Messages** (stderr; exit status unchanged): the `-d` mixture message
  quotes 254 bytes of its item, as the C's buffer keeps (173); a character
  of several bytes among the letters of `-F`, `-T`, `-x` or `+f` is a line
  a byte, `unknown field: \xc3` and `unknown field: \xa9` for `é`, as the
  C says one of each byte (174; lsof-rs said one line a character); and
  with no `/proc`, a run that names a path, a `+d`/`+D` or an `-e` ends
  `can't fopen(/proc/mounts, "r"): No such file or directory`, the C's
  words, where lsof-rs said `can't fork` (175).
- **Linux, eleven differences an audit against the C found** (DIVERGENCES
  156-166 and 168; each now prints what lsof 4.99.6 prints):
  - a descriptor on a **namespace file** (`/proc/PID/ns/net`, what
    container runtimes and `ip netns` hold) is NAME `net`, `mnt`, `pid`…,
    where lsof-rs printed the link whole, `net:[4026531833]` (156); a link
    that is no path is cut at its first colon, as the C's `getlinksrc()`
    cuts it, and Linux 6.9's `pidfd:[N]` is `[pidfd:PID]`;
  - a **pidfd whose process has been reaped** is `[pidfd]`, not
    `[pidfd:-1]` (157);
  - **COMMAND and TASKCMD cut inside a character** print the bytes that
    fit, as the C does: a process named `日本語` is `\xe6\x97` in the
    default nine columns, where lsof-rs left the cell **empty**;
    `naïve-app` is `na\xc3` (158). Which characters are escaped is
    unchanged;
  - a **ping socket** that has been bound, connected or sent on (what an
    unprivileged `ping` holds) is TYPE `icmp`, with no DEVICE and the
    addresses of `/proc/net/icmp` for a NAME
    (`0100007F:1092->00000000:0000`), under `-X` too, where lsof-rs printed
    `sock … protocol: PING` (159). No `-i` selects it, as in the C;
  - **no socket row has a lock character**: a `flock()` on a socket no
    table names printed `3uW`, `-F l` `lW` and a JSON `lock` (160);
  - an **offset above 2^63** (`/proc/PID/mem` at the top of the address
    space, fdinfo `pos: -10485760`) is printed, unsigned
    (`0xffffffffff600000`, JSON `"offset":"18446744073699065856"`), where
    lsof-rs printed none (161);
  - an **eventpoll watching exactly 32 descriptors** ends its list `...`,
    as one watching more does (162);
  - a descriptor whose link cannot be read (`readlink: File name too
    long`) has **no access letter**; lsof-rs printed `3u`, `-F a` `au` and
    a JSON `access` (163);
  - under **`-E`/`+E`, a command a `-c ^name` excludes** is no longer
    selected by another `-c` that matches it: `lsof -E -c ^fixA -c fix`
    listed `fixA` (165);
  - **lsof's own rows**: lsof-rs listed itself with a row it could not
    read, `3 unknown /proc/PID/fd/3 (readlink: No such file or
    directory)`, in every whole-host listing; it now holds `/proc` and its
    own `/proc/PID/fd` open as the C does, and lists them (`3r DIR …
    /proc`), so **`lsof /proc` exits 0**, finding lsof itself, where it
    exited 1 (166). The descriptor numbers of those rows can differ from
    the C's where the pipes to lsof-rs's helper are (123);
  - **`-c ^`**, an exclusion with no name, is accepted, as the C accepts
    it: it excludes every command, so nothing is listed and the run exits
    1, with `command not located: ` under `-V`. lsof-rs refused it:
    `option -c^ requires a name` (168);
  - and, from the two reviews of that work: a **thread name that is not
    UTF-8** is cut and escaped in TASKCMD from its own bytes, as COMMAND
    is (`ab\xc3`, `\xff\xfe`), where the per-byte cut had split the U+FFFD
    it was read as into `ab\xef` and `\xef\xbf` (93); and **fdinfo** is
    read for the lines the C asks for, by the descriptor's link, and only
    until it has them, as the C's `get_fdinfo()` reads it (161: no
    kernel's file shows the difference, a forged one does).

  Recorded and not followed (164): run in a PID namespace whose `/proc`
  is the host's (`unshare -p -f` with no `--mount-proc`), the C takes
  fdinfo for unavailable (no offsets, no file flags, `-o` dropped) and
  crashes on the first eventpoll it reads; lsof-rs reads fdinfo there as
  anywhere.
- **`-u name` and USER ask the C library, as the C does** (DIVERGENCES
  39): `getpwnam_r(3)` and `getpwuid_r(3)`, so an account only LDAP, SSSD,
  systemd-homed, NIS or Hesiod serves has its name in USER, `-F L` and
  JSON's `login`, and `-u` takes it, where lsof-rs printed the uid and `no
  pwd entry for UID N` and said `can't get UID for name`. Measured against
  the C with Hesiod, output and queries alike (`-u` asks each name twice,
  as the C does); `passwd: compat` with `passwd_compat: files` now follows
  its `+` lines. A login is asked where the C's `printuid()` asks it, as
  each row, `-F` set or JSON object is written: twice a table row (sizing,
  then printing) for an owner no source names, once a run for one found,
  once a `-F` set or `-J` process, once a `-j` line; `-t`, `-F` without `L`
  and `-l` ask nothing; a reader that goes away (`| head`) stops the
  lookups where it stops the C's. Measured against the C with strace, the
  counts equal in every shape tried. `no pwd entry for UID N` is written as
  each lookup fails, where the C writes it, so `lsof >file 2>&1` is now the
  C's to the byte (it had put every warning before the listing;
  DIVERGENCES 36). A `-u` login the second lookup does not find
  (`lsof_select_login()`'s) ends the run at once, `can't get UID for X`,
  exit 1, no usage, as in the C. Where nsswitch.conf has a shape in which
  glibc could read past a heap block (`passwd:` with no source; under
  `compat`, `netgroup:` or `passwd_compat:` with no source) or recurse until
  its stack is gone (`compat` in both `passwd:` and `passwd_compat:`, where
  the C dies, SIGSEGV), on any line for those databases, not only the one
  glibc keeps, or where the answer would not fit in 16 MiB, lsof-rs reads
  `/etc/passwd` itself as before. A source that blocks blocks lsof-rs as
  long as it blocks the C (`-S` bounds neither).
- **`-F` writes no set for a process with no file**, as the C prints none
  (no output changed: the listing never handed one over), and asks no
  login for it.
- **A new workspace crate, `lsof-getpw`** (no third-party crate): the one
  place lsof-rs calls the C library for an account, three audited `unsafe`
  blocks, its one dependency `libc =0.2.190` (already in the lock for
  lsof-sigpipe). lsof-core, lsof-cli and lsof-backend-linux stay
  `#![forbid(unsafe_code)]`. FreeBSD asks its libc through it too, with
  the Linux backend's rules (a login kept to 32 bytes, as bytes; an answer
  past the cap left to the file; the second `-u` lookup), not measured
  against the C there.
- **`-c /regex/` takes a back-reference, and expressions past the `regex`
  crate's bounds** (DIVERGENCES 38): `-c '/sl(e)\1p/'` and `-c
  '/sl\(e\)\1p/b'` list sleep, as the C does, where lsof-rs had said
  `back references are not supported` and exited 1; `-c '/^\w{0,800}/'`
  and an expression of 64 large classes (`\w*` 64 times) select what they
  match, where lsof-rs had said `Regular expression too big`. lsof-rs's own
  engine answers what the crate cannot or will not (`lsof-core`,
  `posix_regex/engine.rs`); its leaves are read by `regex-syntax`, now a
  direct dependency of `lsof-core` (it was already the crate's). A
  back-reference matches where some binding of its groups gives a match:
  glibc's search misses some (`(e){0,2}\1` against sleep) and finds some
  that are not there (`^(.*)(.*)\2\1$` against every command), and lsof-rs
  does neither (C-DEFECTs, with glibc's SIGSEGV on `((a*)\2\2)*a`); a
  group nested in a repetition keeps an earlier pass's match, as glibc
  reads it. Under `i` a back-reference compares each character in the case
  `towupper()` gives it, the simple mapping of glibc 2.39's tables (`(.)\1`
  matches `ᾳᾼ`), and a byte that is no character as glibc compares it.
  Still `too big`: nesting 100 deep, and more than 262,144 nodes (no
  argument holds that many). A search with a back-reference tries every
  start in turns and finds an easy match first (`(.*)(.*)(.*)(.*)\4\3\2\1$`
  against a 33-byte kernel thread, seven groups against 15 bytes: a
  millisecond, where glibc takes up to 5 s). A repetition whose passes set
  groups read after it is searched a pass at a time, and a group nothing
  after can read is taken as unset: `^((.)|(.*)|(.*))*\4\3$` against
  `systemd-journal` matches in 4 ms (glibc: 6 ms), where the search
  had listed every way the repetition ends with every group it sets, run
  out of its budget and said no match (a review's case, and five like it).
  A search is bounded at 4,194,304 steps and 32 MiB a command and
  expression (about 0.4 s, measured; it had held up to 123 MB), past
  which the command is taken as not matching (3 of 9,000 random
  expressions of three to nine groups named again in random order,
  against 63 bytes, none with a match; 60 of 6,000 repetitions and runs of
  groups against names of 14 to 63 bytes, 2 with a match glibc finds).
  Under `-a`, `-c` is
  asked only of the processes `-p`, `-g` and `-u` let through, as the C
  asks it. On every platform.
- **The options end where the C's end them** (DIVERGENCES 12, a DECISION
  until the maintainer reversed it): at the first name, at `-` or `+`
  alone (the first name) and at `--` or `++` (taken); every word after is a
  name, whatever it opens with. `lsof /nonexist -p 1` now says a status
  error for each of the three words, as the C does, where lsof-rs had read
  `-p 1` and said one (exit 1 either way); `lsof FILE -a -p PID`, FILE open
  by PID, now names `-a`, `-p` and PID too and exits 1, where it had listed
  FILE and exited 0; `lsof FILE -t` lists FILE's table and names `-t`. A
  whole next word an option gives back is read where a word starts, so
  `-o x -t` names `x` and `-t`, and `+c x -W` says `+c`'s error alone. `-`, `+` and `++` had been refused. A script that puts
  options after its names must move them in front. Every platform, and so
  `--etw`, `--unicode` and `--ascii` after a path are paths too. A name
  taken from inside a word an option gave back after its digits, where a
  0xff byte ends the options, is that word as given: `-o $'1\xfft' FILE`
  names `1\xfft`, where lsof-rs had named `-\xfft`.
- **`--etw`, `--unicode` and `--ascii` are Windows options only**
  (DIVERGENCES 155). Elsewhere each is the letters the C reads in it, as
  the C reads them: `lsof --etw FILE` says `illegal option character: -`
  and `-e not followed by a file system path: "tw"`, then the usage, and
  exits 1, where lsof-rs had listed FILE and exited 0 (Linux had accepted
  `--etw` and ignored it). On Windows they are read only where the C would
  read an option word: not after a path, `--` or `++`, and not as a word
  an option was offered and gave back (`-L --etw`); and `--unicode`
  switches the console to UTF-8 only once the parse has read it as the
  option and the run goes on, where any `--unicode` on the command line,
  a path or an option's value included, had switched it before the parse.
- **Standard output is written in the C's stdio calls** (DIVERGENCES 36):
  a port of glibc 2.39's `printf()`, `fputs()`, `putchar()` and `puts()`
  output paths, fed the calls `print.c` makes for the same text, so that a
  write that fails for a moment (`EAGAIN` on a non-blocking stdout) drops
  the bytes the C's drops, and a terminal gets a write a line where the C
  writes one (`-F` wrote a whole set at once). `lsof +m +d DIR -h` writes
  `+m`'s lines, where lsof-rs had printed none. The COMMAND column is as
  wide as the C sizes it where an escape cut every cell short of it.
- **`-r m<fmt>`'s zone, as glibc reads it, in four more cases** (DIVERGENCES
  152): a zone file whose footer names daylight time and no rule
  (`EST5EDT`) reads `posixrules` past its last change, as glibc does; a
  version 1 file is read to its end whatever its `st_size` says
  (`/proc/self/environ`); a file another process holds a write lease on is
  waited for, up to 3 seconds; and no zone file is kept open, where
  lsof-rs had listed its own. `%Y` past the year 2^31 - 1 wraps as the C's
  `int`.
- **A closed pipe and a full disk are what they are for the C** (DIVERGENCES
  36, 152). With `SIGPIPE` at its default, as a shell leaves it, a reader
  that has gone kills lsof with the signal at the write that meets it, as
  it kills the C (the shell's status is 141, as before; a parent that
  `wait()`s now sees `WIFSIGNALED`, Python's `returncode` -13, where lsof-rs
  had exited 141 itself). With `SIGPIPE` ignored (`trap '' PIPE`, `nohup`)
  or blocked, and on a full disk, a failed write is dropped and nothing is
  said: the run goes on and exits with its usual status, as the C's does
  (`lsof > /dev/full` exits 0 where lsof-rs printed `lsof: write error` and
  exited 1; `-r` under `trap '' PIPE` into a dead pipe goes on, a cycle each
  delay, until its count, `+r` or a signal ends it). Standard output is
  buffered as glibc buffers it, 4096 bytes on a pipe, flushed before each
  `-r` sleep and at exit. The same for stderr's reader gone. A new crate,
  `lsof-sigpipe`, reads the inherited disposition before the Rust runtime
  replaces it (three audited `unsafe` sites; `libc` its one dependency,
  already in the lock file). Windows, which has no `SIGPIPE`, still exits
  141 for a closed pipe.
- **`-r`'s delay and count wrap as the C's `int`s do** (DIVERGENCES 121,
  152): `-r 4294967297` repeats every second, `-r 4294967296` is one cycle
  and no marker, `-r 1c4294967298mX` two cycles, where lsof-rs had slept
  4294967297 seconds or counted that many cycles.
- **`-r m<fmt>`'s marker is glibc's in every case measured** (DIVERGENCES
  152): `%s` is `mktime()`'s, which in an hour a zone repeats with one
  `tm_isdst` is the later time in a new process (Asia/Almaty 2024-02-29
  23:30 +06 prints 1709231400); with `TZ` unset `/etc/localtime` is looked
  at again at each marker and read again where it changed (a new zone, or
  UTC where it has gone); a `TZ` that names daylight time and no rule
  reads `posixrules`; a zone file of any size is read (it had been refused
  past 1 MiB), and one that is a FIFO or a device is read as glibc reads
  it, for at most 3 seconds, where the C waits for ever.

- **On Linux a socket's NAME names its hosts and ports by default, as the
  C's does** (DIVERGENCES 154): `TCP localhost:nfs (LISTEN)` where lsof-rs
  printed `TCP 127.0.0.1:2049 (LISTEN)`, in the table and in `-F n`. **A run
  that lists an Internet socket may now ask DNS** for each of its hosts'
  addresses that `/etc/hosts` does not name, as the C asks: once an address
  a run (across `-r`'s cycles too), in print order, as its row is written
  (so `lsof -i | head` asks about the rows the C would, measured), under
  `/etc/resolv.conf`'s and `RES_OPTIONS`' `timeout` and `attempts`, so a
  name server that does not answer costs each such address what it costs
  the C (by the rule measured, at glibc's defaults 10 s an address for one
  name server that does not answer and 20 s for two; measured, 10.04 s for
  three at `timeout:2`). `-n` keeps
  hosts numeric and asks nothing, `-P` keeps ports numeric, and `+n`/`+P`
  turn names back on, the last of each winning; `-n -P` is the old output
  but for an IPv6 socket with an IPv4-mapped end, both of whose ends are now
  written as IPv4, as the C writes them (`10.0.0.1:443->192.0.2.7:51000`
  where lsof-rs printed `[::ffff:10.0.0.1]:443->[::ffff:192.0.2.7]:51000`),
  and an IPv4-compatible address, now glibc's `inet_ntop()` form
  (`[::1.2.3.4]` where it was `[::102:304]`). Nothing is asked for a row
  that prints no NAME: `-t`, `-F` without `n`, and JSON, whose numeric
  `name` (which the C does not print for an Internet socket) changes the
  same way (unmeasured: this project's test host has no IPv6). The one-line switch back to numbers by default is
  `LINUX_NAMES_BY_DEFAULT` in `crates/lsof-cli/src/args.rs`. Windows
  already named them; FreeBSD does not.
- **`-r`'s value is read whole, as the C reads it** (DIVERGENCES 152): `-r
  1c3` is a count of three cycles *and*, as in the C, `-c 3` (what follows
  the delay's digits is read again as options, inside its word, unless the
  count is followed by `m<fmt>`: `-r 1- x` is `illegal option character:
  -`, not `--` and a file, and the same for `-o`, `-S` and `-L`'s digits,
  which lsof-rs had read as `--` since before this release); `-r 2mX`
  prints `X` after each cycle. Where lsof-rs had refused `c` and `m`, the run
  now ends after its count, each cycle followed by its sleep, and prints
  what `-V` found missing once, after the last; `-r` with no count still
  runs until it is killed and reports nothing.
- **What the review of `+n`, `+P`, `+r` and `+m` found, fixed like the C**
  (DIVERGENCES 152-154, each measured): glibc's `gethostbyaddr()` reads
  `/etc/resolv.conf` before its walk, so one it cannot load (a directory, a
  socket, `/dev/zero`) names no host at all, from the hosts file either,
  and asks nothing; one past 1 MiB is read whole; the null device is the
  empty file glibc reads (as nsswitch.conf too: its built-in sources, where
  lsof-rs had named nothing); a hosts file glibc would wait on or read for
  ever ends the lookup with no query; host.conf's `trim` domains (and
  `RESOLV_ADD_TRIM_DOMAINS`, `RESOLV_OVERRIDE_TRIM_DOMAINS`) cut every name;
  `[SUCCESS=merge]` keeps the answer for the next source to give back where
  it fails; a TCP connection reset while a reply's length is read is
  connected again once. A file on an `-e`/`+e` mount the supplement gave a
  device shows that device, not `UNKNOWN`; a supplement named through a
  descriptor lsof inherited (`/dev/fd/9`) is gone, as the C, which closes
  them, finds it. `-r`'s marker keeps a zone name of any length, and a TZ
  rule's refused month 14 to 25 is read from the leap year's row, as
  glibc reads it.
- **`-i` with a name no longer exits 1 as a refusal**: a name that
  resolves selects (Added, below), and a lookup may now ask a name server (once
  a name, under `/etc/resolv.conf`'s timeouts; never for an address or a
  number, nor for a name `/etc/hosts` holds where `/etc/nsswitch.conf` puts
  `files` first for hosts or has no line for them: under `hosts: dns files`
  the system's resolver is asked for every name).
- **`-u name` and the USER column follow `/etc/nsswitch.conf`'s `passwd:`**
  (Linux; DIVERGENCES 39): where glibc's walk through its sources does not
  reach `files` or `compat` (`passwd: sss`, `sss [UNAVAIL=return] files`
  with no `sss` installed, a line it cannot parse), glibc reads no password
  file, so the C knows no login, and neither does lsof-rs now (`-u root` is
  `can't get UID for root`, USER is the number). A service name follows
  `services:` in the same way.
  It had read `/etc/passwd` regardless. With `files` listed, or no line,
  nothing changes.
- **A file-system argument names an NFS mount's files as the C does**
  (Linux; DIVERGENCES 151). Where the table lists an NFS mount, a file on
  it (the C's `N_NFS`: on the newest NFS mount of its device whose
  directory starts its path) is named by a file-system argument only where
  that mount's directory starts the argument's mount directory, a plain
  `strncmp()` prefix, and any other file only by a file system that is not
  NFS. So, the two on one device, `lsof /` no longer lists the NFS mount's
  files, `lsof /mnt/nfs` no longer lists the root file system's, an NFS
  mount at `/mnt/nfs/sub` is named by `lsof /mnt/nfs/sub` and not by `lsof
  /mnt/nfs` while `/mnt/nfs`'s files are named by both, and an argument
  that names nothing this way exits 1 (with `-V`, `no file system use
  located: ARG`). lsof-rs had listed every file on the device. No call is
  added, and a file on no named file system pays nothing: only a file on
  the device of a file-system argument looks up its own NFS mount, in the
  mounts already read, and is asked of that device's items alone, the
  first of which names it unless it is an NFS file.
- **A `/proc/mounts` line's fields are split as the C splits them**
  (Linux): leading spaces and tabs are skipped, a run of spaces or tabs is
  one separator, and a NUL ends the line, as in the C's `get_fields()`. The
  kernel writes single spaces, so only a faked or bind-mounted table
  differs, but there a line with tabs, extra spaces or leading whitespace
  is a mount to the C and had been dropped or misread here.
- **`-E` and `+E` name endpoints on Linux** (DIVERGENCES 56), as the C:
  a pipe's or a named FIFO's other descriptors and a local TCP or UDP
  connection's other end are appended to NAME as `PID,cmd,FDmode` (the
  command cut to the `+c` width; the table puts them before a socket's
  state, `-F n` carries them, JSON does not), and `+E` lists those ends too,
  with their own. Under either, every process is read, so one the `-a`
  leaves out still locates `-i`, `-K` or a path through its rows (`lsof -V
  -E -K -a -p P` no longer says `no tasks located`). A UNIX socket names
  its peer, `->INO=N` and the rows on it, last met first, from the kernel's
  `NETLINK_SOCK_DIAG` dump (read once a run, and each `-r` cycle, only
  under `-E`/`+E`), and a listener its first pending connection; a pty
  master names `->/dev/pts/N` and the slave's rows, a slave the master's;
  an eventfd and a POSIX message queue (once the `mqueue` file system is
  mounted) name every other row on them. A pending connection whose client
  closed (inode 0) is not printed, as the C prints none. Where no netlink
  socket can be made, lsof-rs says `netlink socket error: …` and exits 1
  having listed nothing, as the C does, asking where the C asks: at the
  first socket not in its raw, netlink or packet tables. Only the kernel's
  answer is read (the socket connected to it, the sender and a sequence
  number checked), within 5 s for the whole dump. A row `+E` adds prints
  its command's own bytes, and an fd of 10000 or more is `*%03d` in the FD
  column and in an end's `PID,cmd,FD` (`*000u`), as the C's
  `fd_to_string()` prints it; `-F f` and JSON print the number whole.
  As the C, a process a `-p ^`, `-u ^` or `-g ^` excludes is then listed for
  the rows a file item (a name, `-i`, `-U`, `-d`) selects when the AND holds
  for the row, a `-c ^` is ignored, and `-E -p P -i` reads P's sockets
  alone. An end's command is cut by bytes, a partial character printed
  `\xc3`; a row's endpoint text of any length is left out of JSON's `name`.
- **Login names are read by glibc's `files` rules** (Linux; 70): blanks
  before a line, comments, NIS `+`/`-` entries, the uid and gid fields
  `strtoul()` reads, and the first line for a uid, as `getpwuid()` reads
  `/etc/passwd`; a name is kept to 32 bytes; under `-r` the names are read
  again once the file's mtime or ctime changes, and a `stat` of it that
  fails ends the run (`lsof: can't stat(/etc/passwd): …`, exit 1; `-F`
  first writes the process's fields before `L`). Control bytes in a name
  stay escaped (the C prints them raw), and so does a byte that is no
  character, the cut's partial character among them (`\xc3`).
- **A path argument that is not UTF-8 is a path** (92): `lsof $'bad\xffname'`
  lists the file, and so do `+d`, `+D`, `-e` and `+e` with such a value,
  where lsof-rs had refused the whole command line. `-c` and `-u` read
  their values as bytes too (a command, a login), and COMMAND, `-F c`, USER
  and `-F L` print one that is not UTF-8 as its bytes (`\xff`). A byte that
  is no character where an option letter stands is `illegal option
  character: \xNN` and the parse reads on, one line a byte (`-é` is two);
  0xff ends the options, as the C's `GetOpt` takes it for EOF (`-p 1 -\xff`
  lists PID 1). `-p`, `-g`, `-s`, `-i`, `-T`, `-F`, `-x`, `-K` and `-Z`
  say the C's own words about such a value (`illegal process ID: \xff`,
  `unknown -s protocol: "\xff"`, `unknown field: \xc3`, …), the byte
  escaped, then the usage, exit 1, where they had refused it with `an
  argument is not valid UTF-8`; so do `-d`'s FD range (`non-digit in -d
  FD range: 1-\xff`), `-f`/`+f`, the `+` forms of those options, `+Z`, and
  `-m`/`-D` with the value attached, reading on after each as the C does;
  `+c` reads its leading digits. An attached value that opens with `-` or
  `+` is given back to be read as letters by every option whose value is
  optional, as the C's `GetOpt` gives it back: `-g-a` is `-g`, `illegal
  option character: -` and `-a`. On Windows a path argument
  that is not text names no file, never its lossy spelling's.
- **An `O_PATH` descriptor on a socket file is `sock`, `0t0`, `can't
  identify protocol`** (Linux; 126), the row the C cannot name, where it
  had been `SOCK` with its path.
- **A zombie leader's live tasks locate `-p`, `-g` and `-u` under `-K -a`**
  (Linux; 72), though the AND drops them: no `process ID not located`.
- **With an NFS mount listed, every per-file call is bounded** (Linux;
  DIVERGENCES 124), as the C makes it through `statsafely()`: a process's
  `cwd`, `rtd` and `txt`, each fd's `lstat` and `stat`, each mapped file,
  and a bound socket's path go through the helper, under `-S` (15 s), `-O`
  and `-b`, so a hung NFS server no longer stops lsof itself, except under
  `-O`, which makes every call in lsof with no limit. Under `-b`
  each is avoided and said to be (`lsof: avoiding stat(/proc/P/fd/3): -b was
  specified.`, unless `-w`), and the rows are the C's: `unknown`, no device,
  size, inode or access letter, named by the link's source (`pipe`,
  `socket`), with `(lstat: Resource temporarily unavailable) (stat: …)` in
  NAME, the errno of the C's walk to the parent directory (`rtd … / (stat: No
  such file or directory)`); a mapping keeps its type and device. A file on
  a recorded NFS mount is named ` (SOURCE)` (`/mnt/f (srv:/export)`, in the
  table, `-F n` and JSON), and `-N` selects the files on its device whose
  path the mount's directory starts (a plain prefix, as the C's
  `strncmp()`: `/mnt` names `/mntx/f` too), no longer every file on its
  device. With no NFS mount listed nothing changes. The mount table is read
  from `/proc/mounts`, the C's name for it. At most 16 helpers killed on a
  hung server may wait at once (each holds a pipe and a thread of lsof's);
  past that each further call fails at once, `(stat: Resource temporarily
  unavailable)`, with one warning (`lsof: WARNING: 16 killed helpers still
  wait on file systems that do not answer; …`), so a dead server under a
  thousand open files costs 16 limits and ends the run listed, where it had
  run out of descriptors and exited 1 with nothing listed.
- **A `/proc/mounts` that cannot be opened ends the run** (Linux; 124), as
  the C's `readmnt()` ends it: `lsof: can't fopen(/proc/mounts, "r"): No
  such file or directory` and exit 1, where the table is first read (not
  under `-i` alone, which reads none), where lsof-rs had read an empty table
  in silence and listed. Only a procfs mounted `subset=pid` lacks it.
- **A process an exclusion names is not read at all** (Linux; 124): `-p ^`,
  `-u ^`, `-c ^` and `-g ^` drop it before any of its files is looked at,
  as the C's `is_proc_excl()` does (not under `-E`/`+E`, row 56), and a
  network selecter ORed with process selecters reads, of a process they do
  not select, its fds alone for sockets (the C's per-process `Ckscko`). The
  listing is the same; with an NFS mount listed a `-b` run warns of what
  the C walks (`lsof -b -u ^root`: 236 lines, as the C, where lsof-rs had
  printed 1873), and an excluded process on a hung mount costs nothing.
- **`-v` writes its version line to stderr**, and exits 0, as the C writes
  its version report (DIVERGENCES 150): `lsof -v 2>/dev/null` prints
  nothing, and a script that read the version from stdout reads it from
  stderr now (`lsof -v 2>&1`). The line is lsof-rs's own, as before
  (`lsof-rs <version> (memory-safe lsof)`). Every platform; the Windows
  smoke tests read it there.
- **`-h`, `-F ?` and `-v` are acted on together** (150), in the C's order
  whatever order they are given in: the help, the field letters, the
  version, so `lsof -v -h` prints the help and then the version, where
  lsof-rs had printed the first it acted on alone. Given with an option
  error, the help (in place of the usage hint) or the field letters are
  printed after the error, the version after them, and the run exits 1:
  `lsof -hx` is `-x must accompany +d or +D` and then the help. `-v` with an
  error alone prints the error and the usage hint, as before.
- **A letter that is no option is `illegal option character: X`** (149), the
  C's words, without the prefix (`lsof -W` and `lsof +W` both), where
  lsof-rs had said `unsupported option: -W`; a colon is `colon is an illegal
  option character.` And the parse reads on, as the C's does: the rest of
  the word and the words after are read, every error found is printed in the
  C's order, and the run exits 1 (`lsof -Wz` prints two lines, `lsof -o -s
  -W` the `W` line and then `-o and -s are mutually exclusive`). `-D` and
  `-m`, which lsof-rs does not implement, read on the same way, each taking
  its value word as the C's does, and `-m` says `-m not supported`, the C's
  words on Linux. (`+n`, `+P`, `+r` and `+m`, which had still ended the
  parse with `unsupported option`, are options now: Added, below.) A `--`
  after `-D` or `-m` ends the options,
  as the C's does, rather than being taken as their value. The lines are
  kept a byte a letter until printed, so a long argument list of unknown
  letters costs about its own size.
- **Every option error is printed, and the parse reads on after it** (83),
  as the C's does, where lsof-rs had stopped at the first error found while
  reading the options: `lsof -x +d /nonexist` prints the `stat` warning and
  then `-x must accompany +d or +D`, `lsof -x qz` names both letters, `lsof
  -p abc -S 0` keeps its `-S` warning, and a later `-h` is read, so `lsof +d
  /nonexist -h` prints the help after the error, exit 1. An option the C
  gives its value back to reads it again (`lsof +cx` is `-x` as well, `lsof
  -L 3x` too). A missing value is the C's own words (`no process ID
  specified`, `no file descriptor specified`, `no UIDs specified`, `missing
  -c option value`, in place of `option -p requires a value`), and `--` is
  never taken as a value. `-s tcp:LISTEN,`, a list ending in a comma, is no
  longer refused. Two errors end the run at once, with no usage hint and no
  help, as the C's `Error()` ends it: `invalid fd type given in -d option`
  and `UID N has been included and excluded.` What is held of these lines
  is bounded: past 1 MiB they are printed as the parse goes, in order,
  checked as each line is stored, so one word of `-s tcp:,,,…` (a line
  quoting the word for each comma) stays a few megabytes. `-s UDP:,` is the
  C's `NULL UDP state name in: UDP:,`, read on after; a UDP state name is
  still refused (the C crashes on one). A long `-p`/`-g` list is entered in
  linear time.
- **A `+d`/`+D` walk's warnings come where the C prints them** (82), among
  the parse's own lines, because the directory is walked where its option
  stands: `lsof -x l +d D -S 0` prints D's `can't stat(D/loop) symbolc link`
  before the `-S` warning, and a run that then ends in an option error
  prints them too, where lsof-rs had walked once the parse was over and
  printed nothing of a run that ended there. Linux and FreeBSD; on Windows,
  which matches names, the walk still comes after the parse.

### Security

- **`unsafe` stays in the small audited crates, and one of them has a new
  job** (DIVERGENCES 170, 171): closing the descriptors lsof was started
  with needs calls no safe interface offers, and is sound only before any
  code of the program has run, so it is in `lsof-sigpipe`'s `.init_array`
  constructor and nowhere else: thirteen more `unsafe` blocks there, each
  with a `SAFETY:` comment (eleven single system calls, seven for Linux and
  four for FreeBSD; the one that makes the value they sit behind, whose
  `unsafe fn` constructor has that point in time for its contract; and one
  in a unit test), with the steps themselves safe code that the unit tests
  run over a descriptor table of their own. lsof-core, lsof-cli and
  lsof-backend-linux keep `#![forbid(unsafe_code)]`; no crate was added. A
  test reads the built binary's `.init_array` and fails on a constructor
  the argument does not name. THREAT-MODEL §2.
- **A mount supplement its caller may not read is not read** (172), and
  **nothing lsof was handed reaches its helper** (170): the helper had
  kept every descriptor the shell left open, for as long as a file system
  that did not answer held it.

- **DNS replies are read by a parser of lsof-rs's own** (DIVERGENCES 154,
  THREAT-MODEL): a reverse lookup's reply is bytes from the network, chosen
  by whoever answers. It is read in safe Rust, in bounded time and memory
  (65,535 bytes at most; every compression pointer counted against the
  message's length, as glibc's `ns_name_unpack()` counts them; a name of at
  most 255 bytes in wire form and 256 characters in text, glibc's limits),
  taken only from the name server asked (a connected socket) with the
  query's random 16-bit id and, over UDP, its question (over TCP the id
  alone, as glibc's `send_vc()` compares it), and printed escaped, glibc's
  `\DDD` and lsof's `safestrprt()` both, so a name holding an ESC cannot
  reach the terminal raw. Every datagram wait ends at glibc's deadline for
  that server; a TCP fallback, which glibc waits on without a limit, has as
  long again as that server's datagram attempt (one address: at most 490 s
  at `timeout:30 attempts:5` with three servers, where the C's has no
  bound). Names are asked as each row is written, so a reader that goes
  away asks nothing more. `/etc/resolv.conf`, the hosts file and host.conf
  are opened only as regular files, without blocking (a FIFO in their place
  holds the C for ever, measured); a resolv.conf glibc cannot load names
  no host and asks nothing, as in the C. The services scan keeps one name a
  port (2 million entries: 10.2 MB, as the C; it had held all, 238 MB).
  Fuzzed (`dns_reply`). No new crate.
- A mount supplement file (`+m m`) is read only if it is a regular file,
  at most 16 MiB of it, opened without blocking; a FIFO, a pipe or a device
  is never read (measured: the C's `fopen()` waits on a FIFO with no writer
  for ever and reads one that has a writer until it closes, and an empty
  file or `/dev/null` kills the C, exit 139, where lsof-rs reads no mount
  from it); a FIFO or device named as the file is not opened, and one put
  in its place after the look is opened without blocking and refused
  unread. Its name, its bad lines and the directories it names are escaped
  where the C prints them raw (`mount_supplement` fuzz target). A `TZ` zone
  file for `-r m<fmt>` may be of any size, and one that is no regular file is
  read for at most 3 seconds (see `-r m<fmt>`'s marker, above).
- `rustix` moves from =1.1.5 to =1.1.6 for RUSTSEC-2026-0486: the xattr
  functions marked unwritten bytes as initialized when given a zero-length
  buffer. lsof-rs's one `getxattr` call passes a fixed 32-byte buffer and
  did not reach that path. No new crate; the build script is unchanged.

### Added
- **The Linux differential runs a case under a stack limit of its own**
  (`LSOF_DIFF_STACK`, KiB, both binaries; `differential/linux_diff.py`):
  `rx-back-reference-glibc-segfaults` (`((a*)\2\2)*a`), whose C dies when
  glibc's recursion has used the stack up, after 3.6 s at 8 MiB and past
  the case's 15 s on CI's runner (killed, so the ledgered fingerprint
  missed), runs under 1 MiB, where it dies in 0.07 s. And the zone cases'
  wrapper ends its binary with itself (`setpriv --pdeathsig KILL`): the C
  that `repeat-tz-fifo-with-no-writer-holds-the-c` leaves waiting on a
  FIFO had been left running after each run.
- **`docs/lsof-rs.1`**, a man page, whose DIFFERENCES FROM THE C LSOF
  section lists what lsof-rs does differently on purpose: arguments
  escaped in every message, the 3-second wait for a zone file that is no
  regular file, `-v`, `-Z`, Windows' closed pipe. `lsof -h` says the first
  two beside `-r` and at its end.
- **`+n`, `+P`, `+r` and `+m`, which lsof-rs refused**, work as the C's
  (DIVERGENCES 152-154):
  * `+n`/`+P` name hosts and ports again after `-n`/`-P`. On Linux a host
    is named as glibc's `gethostbyaddr()` names it: the sources
    `/etc/nsswitch.conf` gives `hosts` (`files dns` where it gives none),
    `files` being the first line of `/etc/hosts` with the address (an
    address with no name there is an empty host, `:22`, as the C prints
    it), and `dns` a PTR query of lsof-rs's own, glibc's in every rule
    measured (its servers, their order and waits, `rotate`, `use-vc`,
    `edns0`, a truncated reply asked again over TCP, which reply it takes
    and which it waits past, CNAMEs, and the `\DDD` escapes of the name);
    a port by `getservbyport()` over `/etc/services`, with the C's own
    caches, which give up looking a port up singly after ten and read the
    whole file once, and remember a port none was found for under either
    protocol (measured: a TCP socket on a port the file names for UDP alone
    makes a later UDP socket on it print the number). UDP-Lite's ports, as
    in the C, are numbers. A DNS reply whose records hold no PTR is glibc's
    `TRYAGAIN` and one it cannot read its `UNAVAIL`, so `hosts: dns
    [NOTFOUND=return] files` goes on to the hosts file past either, as
    glibc's walk does (measured).
  * `+r [t[c<N>][m<fmt>]]` repeats until a cycle lists nothing, and exits 1
    where none listed anything (`+r0` lists once and exits 1, as the C
    does); `-r` and `+r` take `c<N>`, a count, and `m<fmt>`, a marker
    printed in place of `=======`: a `strftime(3)` format formatted in the
    local time zone at each cycle, read as glibc reads `TZ`, `TZDIR` and
    `/etc/localtime` (a zone file, or a POSIX rule string;
    on Windows only a `TZ` rule string, else UTC),
    every conversion and flag of glibc 2.39 in the C locale (measured over
    118,516 calls of its `strftime()`), into the C's buffer of eight bytes a
    format byte: a format whose marker does not fit, or is empty, is the C's
    `illegal <fmt>`, and `%n` beside `-F`, `-J` or `-j` its `%n illegal in
    -r m<fmt> when -F has been specified`.
  * `+m` prints the mount table as the C's supplement, `DIR 0xDEV` a mount,
    and exits 0; `+m m` reads such a file, and a mount whose directory is
    not `stat`ed (`-b`, `-e`, or a `stat` that failed) takes its device from
    it and is kept, with the C's `assuming dev=… for DIR from m` (Linux).
    `-m` stays the Linux C's `-m not supported`.
- **`-c /regex/[bix]` selects by a POSIX regular expression**, as the C
  (DIVERGENCES 38): the text between the slashes is an extended expression,
  or a basic one with `b` after it (`x` says extended), and `i` ignores
  case. It is read by glibc's own grammar (`\+`, `\?` and `\|` in a basic
  expression, the GNU operators `\w \s \b \< \>`, `[[:class:]]`, intervals
  to 32767, `.` and lists by characters, classes and case by the locale's,
  for which lsof-rs takes UTF-8 everywhere) and matched against the
  command's bytes; an expression `regcomp()` refuses is refused in
  `regerror()`'s words (`regexp error: /a[/: Invalid regular expression`),
  and with `-V` one that matched nothing is `no command found for regex:
  EXPR`. lsof-rs had refused every regular expression. Not taken: an
  expression nested 100 deep (`Regular expression too big`); a
  back-reference and an expression past the `regex` crate's bounds are
  taken too (the entry above). On every platform.
- **`-i` takes host names and service names**, as the C (DIVERGENCES 38):
  `-i @localhost`, `-i tcp@db.example:5432`, `-i :http`, `-i :1-http`. On
  Linux a host name is looked up as glibc's `gethostbyname2()` looks it up
  in `/etc/hosts` (the first line that names it, every line under `multi
  on`, `::1` read as 127.0.0.1 for IPv4) where `/etc/nsswitch.conf` puts
  `files` first for hosts, or says nothing of them; a name that is a number
  is answered as one (`@127.1`), and any other goes to the system's
  resolver (`getaddrinfo()`: DNS and whatever else `/etc/nsswitch.conf`
  lists); every address is an entry, IPv6 first, as the C enters them. A
  service name is read from `/etc/services`, where nsswitch.conf's
  `services:` has glibc read it, for the spec's protocol, or for TCP and
  UDP, which must agree. A name nothing knows is `unknown host name (NAME) in:
  -i SPEC` or `unknown service NAME in: -i SPEC`, exit 1. lsof-rs had
  refused every name (`host names are not resolved`). On FreeBSD and
  Windows a host goes to the system's resolver and a service to the
  platform's services file. Where the C aborts on a host name with two
  addresses (a double free on exit: `-i @localhost` under `multi on`),
  lsof-rs lists the sockets.
- **A second third-party crate, `regex`** (`=1.12.3`, no default features:
  `std`, `unicode-case`, `unicode-bool`, `unicode-gencat`, `unicode-perl`;
  with it `regex-automata` and `regex-syntax`; all MIT OR Apache-2.0, none
  with a build script), in `lsof-core` and so in every platform's binary,
  for `-c /regex/` (the owner's decision of 2026-11-11). The three portable
  crates keep `#![forbid(unsafe_code)]`. The Linux release binary grows from
  636 KB to 1.66 MB (the engine some 610 KB, the Unicode tables 400 KB).
  Fuzz targets `posix_regex` (the expression's reader, the compile and the
  match) and `netnames` (the hosts, services, host.conf and nsswitch.conf
  readers).
- Differential: 61 `-c /regex/` cases over the fixtures' commands, and 63
  for `-i`'s names and `-u`'s in a mount namespace whose `/etc` holds a
  hosts file, a services file, an nsswitch.conf and a name server of the
  harness's own that refuses every query (`LSOF_DIFF_MT=names`,
  `namesmulti`, `namesnopw` and ten `names-VARIANT` modes), so that no case
  reads a host's own files or asks a resolver the host runs. Each compares
  stderr too: a refusal's words are the C's, its usage made one line on both
  sides (`USAGE_RULES`).
- **The readers of `/etc/hosts`, `/etc/services`, `/etc/passwd`,
  `/etc/nsswitch.conf` and `/etc/host.conf` are bounded** (the review of
  rows 38 and 39): a line to 1 MiB (a longer one is passed over), a file to
  256 MiB, the two configuration files to 1 MiB, the accounts kept to
  1,048,576; and a file that is no regular file is not opened, so a FIFO or
  `/dev/zero` in its place neither holds the run (it holds the C) nor
  exhausts memory (`/dev/zero` as `/etc/passwd` had aborted every run, row
  70's reader included).
- **`/etc/nsswitch.conf` is read and followed as glibc 2.39 does** for
  `passwd:`, `hosts:` and `services:` (DIVERGENCES 38, 39): no file or no
  line is glibc's built-in sources (`files dns` for hosts); a last line
  with no newline is not read; `[STATUS=action]` items decide whether
  `files` is reached (`passwd: sss [UNAVAIL=return] files` knows no login
  where `sss` is not installed); a line glibc cannot parse refuses the file,
  and with it every login, host and service name; `passwd: compat` reads
  `-name` and `+name` lines by `nss_compat`'s rules. `RESOLV_HOST_CONF` names
  host.conf, as for glibc, but in secure-execution mode.
- **The Linux backend asks the kernel's `NETLINK_SOCK_DIAG`** for a UNIX
  socket's peer under `-E`/`+E` (56), through `rustix`'s `net` feature
  beside `fs` (still =1.1.5; `net` turns on linux-raw-sys's netlink
  constants, no new crate; the maintainer's decision of 2026-11-06). The
  backend keeps `#![forbid(unsafe_code)]`: the request is built and each
  reply read as bytes, every length checked, the receive buffer 32 KiB, the
  dump read for at most 64 MiB and 5 s in all, only the kernel's answer read
  (connected to port 0, the sender and a sequence number checked), and only
  the sockets the run's own `/proc/net/unix` lists are kept. A fuzz target,
  `netlink_diag`, drives the reply reader; CI's fuzz runs pass
  `-timeout=10`.
- Differential fixture EP's fds 40-65 and 10000-12345: UNIX sockets of every
  shape (listeners whose first pending client closed among them), a pty, an
  eventfd, a POSIX message queue, a second child whose command is not UTF-8,
  and descriptors of 10000 and up, with `-E`/`+E` cases for each; and a case
  for each option value that is not UTF-8. The resource gate measures
  the whole host under `-E` (`whole-host-E`).

## [2.0.0] — 2026-11-01

### Added
- **A FreeBSD backend, `lsof-backend-freebsd` (phase F0).** It reads the
  `sysctl(3)` records the C's FreeBSD dialect reads: `kern.proc.proc`,
  `kern.proc.filedesc`, `kern.lockf`, `kern.file` and the TCP, UDP and
  AF_UNIX pcblists, with `statfs(2)` and `getfsstat(2)` for file systems.
  Its rows follow the dialect's rules: vnode types (`VREG`, `VDIR`,
  `VCHR`, …) with the file system in NAME, `cwd`/`rtd`/`jld`/`txt`/`ctty`,
  sockets with TCP state, pipes, PTYs, kqueues, eventfds, SHM and process
  descriptors, locks, nullfs, procfs types and device names from `/dev`.
  FreeBSD 14 and 15, on x86_64 and i686. **Not yet run on a FreeBSD host**
  (DIVERGENCES 140–148, `docs/freebsd-backend-scope.md`).
- `lsof-core`: `FdType::Ctty` and `FdType::Jail`; FreeBSD's TCP state table,
  with its `FIN_WAIT_1` and `FIN_WAIT_2` spellings.

### Changed — BREAKING
- **`--help` and `--version` are refused**, as the C refuses them
  (DIVERGENCES 114): they had been lsof-rs long options (help on stderr,
  version on stdout, exit 0). To the C a `-` inside an option word is
  `illegal option character: -`, and the word's other letters are read on,
  so `lsof --help` prints that, then `-e not followed by a file system path:
  "lp"` (its `-h` and `-e lp`), and exits 1; `--version` the same with
  `"rsion"`. Use `lsof -h` and `lsof -v`. Every platform; `--etw`,
  `--unicode` and `--ascii`, lsof-rs's own, are unchanged.

### Changed — output and exit status a script may notice
- **A row a path argument finds is named by that argument**, as the C names
  it (DIVERGENCES 139, 17; both were the name the process opened). NAME,
  `-F n` and JSON's `name` show the argument's `Readlink()` spelling, less
  its trailing slashes: `lsof lnk/f.txt` prints `dir/f.txt`, `lsof ./f.txt`
  prints `./f.txt`, and `lsof /a/hard.txt` prints `/a/hard.txt` for a file
  the process opened as `/a/f.txt`; a `+d`/`+D` entry prints as the walk
  spelt it. A
  ` (deleted)` the link carried goes, as in the C; an addition such as
  `(path dev=…)` stays. A file-system argument, a socket and an `-e` row
  keep their names. Windows, which matches by name, is unchanged.
- **A row locates one search item**, the one the C binds it to (17, 125,
  84): two names for one file, a file and its file system, or two mounts of
  one device are two items of which a row locates one, and the other is
  reported (`-V`) and makes the run exit 1, where lsof-rs had located both
  and exited 0. An argument naming several mounts is an item per mount.
- **A numeric owner is printed as the C prints it** (68, reopened): USER
  keeps eight characters (uid 3000000000 is `30000000`), and `-F u` and
  JSON's `uid` are a signed `int` (`-1294967296`). Linux only: Windows has no
  uid.
- **`-h` and `-?` write the help to stderr**, and exit 0, as the C writes its
  usage (DIVERGENCES 114): `lsof -h 2>/dev/null` prints nothing. Every
  platform; the Windows smoke tests read it there.
- **An unknown `-u` login and `-Z` without SELinux beat `-h`, `-v` and
  `-F ?`** (114, 73): the C finds both while it reads its options, so
  `lsof -h -u nosuch`, `lsof -v -Z` and `lsof -F ? -u nosuch` print the
  error and exit 1, where lsof-rs had printed the help or version and exited
  0. The errors come in option order, with the others the C reads on after
  (`+J`), and end the run before `-X -i` and `-a` are checked. A refused
  `-Z` takes the next word as its value, as the C's does (`-Z -h` is the
  refusal alone). `-u root,^0 -u nosuch` stops at the conflict.
- **An empty word after an option is that option's empty value** (116), as
  the C's option scanner offers it: `+T ''` selects no TCP information (a
  unix socket loses its `(CONNECTED)`), and `-o ''`, `-S ''`, `-L ''`, `+L
  ''` and `-r ''` are the option alone, the `''` consumed rather than taken
  as a path (`status error on :`, exit 1).
- **`-o` with a digit count past 2147483645 prints every offset in hex**,
  zero as `0`, as the C's `int` arithmetic does (117): the count is summed
  in a wrapping `int` (`-o 4294967296` is no limit, `-o 4294967297` one
  digit) and compared with the offset's length plus two, which wraps too.
- **A newline in a command or thread name is `?`** (58), as the C reads it
  from `stat`: COMMAND, TASKCMD, `-F c`, `-F M`, JSON, and what `-c` matches.
- **USER is padded by bytes** (71): a login `jöhn` fills a five-wide column.
- **`lsof: no pwd entry for UID N`** on stderr for an owner no password entry
  names (36), as often as the C's `printuid()` looks it up: twice per table
  row, once per `-F` process set with `L` and per `-J` process, once per
  `-j` line; never under `-l`, `-w` or `-t`. Linux only. lsof-rs writes
  them before the listing; the C writes the printing pass's where its stdout
  buffer flushes, so on a merged stream (`2>&1`) past 4 KiB of listing the
  lines sit elsewhere, while each stream alone is byte-identical (not
  emulated; DIVERGENCES 36).
- **A failing stderr no longer stops a run**: a warning or the help that
  cannot be written is dropped, as the C's unchecked `fprintf(stderr)` does,
  and the listing goes on (`lsof 2>/dev/full` had panicked, exit 101,
  before its first row on a host with a nameless owner); a stderr whose
  reader has gone exits 141, the shell's status for the C's SIGPIPE.
- **A POSIX message queue is typed `PSXMQ`** (128): a regular file on the
  `mqueue` file system the mount table recorded. `REG` on a run that reads
  no table (`-i` alone) and under `-b`.
- **A bound netlink socket is typed `netlink`** and named by its protocol
  from `/proc/net/netlink` (`ROUTE`, `GENERIC`, `unknown protocol: 17`), with
  no DEVICE (109); `-X` does not gate it.
- **A socket no `/proc/net` table lists is named by the kernel**, from its
  `system.sockprotoname` extended attribute, as the C names it (22): `sock
  0,9 0t0 N protocol: UDP` for an unbound UDP, UDP-Lite, netlink or TCP
  socket, a ping socket (`PING`), AF_VSOCK, and every socket in another
  network namespace; `can't identify protocol` when the attribute cannot be
  read. lsof-rs had printed `SOCK 0,9 0 N socket:[N]` for the first kinds,
  and named the last by reading the other namespace's tables, which it no
  longer does.

### Added
- The Windows smoke harness checks `-b` (`avoid-blocking-dash-b`), which
  takes `opt:b` off the Windows coverage waivers.
- **A dependency, for one system call**: the Linux backend makes
  `getxattr(2)` through `rustix` (=1.1.5, no default features, `fs` only;
  with `bitflags` and `linux-raw-sys`, MIT OR Apache-2.0), which std has no
  API for (DIVERGENCES 22, the maintainer's decision of 2026-10-30). The
  backend keeps `#![forbid(unsafe_code)]`. Before reading the attribute it
  opens the fd's link `O_PATH` and checks that the pinned descriptor's own
  `/proc/self/fd/K` link reads `socket:[N]`, the socket the link named, which
  the kernel answers without asking any file system, so a descriptor replaced
  meanwhile by a file on a FUSE file system that does not answer is never
  asked (THREAT-MODEL; a FUSE test pins it).
- Differential fixtures NLK (netlink and unlisted sockets), NSX (the same in
  another network namespace, with a ping socket), NLC (a newline in a
  command), MQ (POSIX message queues), and W's WJ and WA (owners a password
  file of the run's own names, one with a multibyte login); the mount-table
  wrapper's `passwd` and `mqueue` modes; and cases for each item above.

### Fixed
- **Windows: an unelevated full `lsof` on a host with many sockets and slow
  PTR spent most of its time in serial reverse DNS.** Each socket endpoint
  made its own lookup, waiting up to 2 s, one after another and with nothing
  remembered: measured on a Windows 11 host, 83 s of a plain `lsof` with 145
  endpoints, and 66 s of `lsof -N -V`, which can print no socket at all. Now
  each distinct address is looked up once, on a pool that dispatches at most
  8 lookups at a time and waits at most 2 s on each, and every row is named
  from those answers; and a run that can show no socket NAME (`-t`, a path
  argument, `-N` alone or under `-a`), or that gave `-n`, looks nothing up. A
  lookup abandoned at 2 s may keep its OS query running in the background
  until the resolver gives up, so more than 8 queries can be outstanding;
  the phase's threads stay bounded by the distinct addresses plus the 8
  workers. The output is unchanged, except that every row of one
  address now shows the same answer: before, a lookup that timed out could be
  answered on a later row from the OS resolver's cache. `LSOF_RS_TRACE`
  prints the phase's start and end with its distinct-address count.
  `mutants/host-names.toml`.

### Changed — BREAKING (2.0.0)
- **`-J` and `-j` print the C's JSON schema** (DIVERGENCES 91, 61, 90; 68
  closed). The C has had `-J`/`-j` since its PR #353; lsof-rs printed a
  schema of its own, so every consumer of lsof-rs's JSON must move:

  | 1.x key | 2.0.0 |
  |---|---|
  | — | `lsof_version` at the top of `-J` (lsof-rs's own version) |
  | `user` | `uid` (a number, unsigned) and `login` (absent under `-l` or with no account) |
  | — | `pgid`, and under `-K` a task's `tid` and `task_cmd` |
  | `node` | `inode`, or `protocol` on a socket's row (its NODE) |
  | `links` | `nlink` |
  | `size` (number) | `size` (decimal string) |
  | `protocol`, `local`, `remote`, `state` | `protocol` (from NODE); the addresses in `name`, the `-F n` text; `tcp_info.state` |
  | `tcp_queue_recv`, `tcp_queue_send`, `tcp_window` | `tcp_info.recv_queue`, `send_queue`, `read_window` |
  | — | `offset` (decimal string), `flags`, `lock`, `device_number`, `raw_device` (`-F r`) |

  Keys come in the C's order, each printed only when known; `name` never
  holds what the table adds after it (`(readlink: …)`, `(stat: …)`, `(-e
  FS)`, NOFD's whole name). An Internet row keeps a `name` and DEL, C1 and
  U+2028/2029 stay escaped, where the C does neither (C-DEFECT, 134, 135).
- **`-F` selects JSON's keys**, before or after `-J`/`-j` (a later `-F` no
  longer replaces JSON). With no selection: the C's default set, flags
  always shown, every `tcp_info` member, so Linux reads socket queues.
- **Refused, in the C's words and order**: `-t` with `-F`, `-J` or `-j`
  (`-F and -t are mutually exclusive`, `-J/-j and -t are mutually
  exclusive`), `-J` with `-j`, and `+J`/`+j` (`+J is not supported`, the
  parse reading on).
- **`-j -r`** prints a blank line after each cycle, as the C does (137).
- JSON is written a process at a time, not built whole.

### Security
- **No argument a message quotes reaches the terminal raw** (DIVERGENCES 112,
  122). `lsof -i $'@[1::\e[2J'` wrote `unterminated [ in: -i @[1::` and a raw
  ESC byte to stderr; so did every `-i` refusal, and `+c`, `-r` and `-c`'s.
  `-i` is now read as the C's `enter_network_address()` reads it, in its
  order and words, the spec quoted as its `safestrprt()` quotes it:
  `unacceptable Internet address in: -i @[1::^[[2J`, byte for byte (59 of 67
  malformed specs give the C's first line; the rest are names lsof-rs does
  not resolve, 38, and a protocol the C prints raw). Every message that
  quotes an argument goes through one constructor that escapes it, the parts
  the C prints raw too: `-i`'s protocol, host and service names, an option
  letter, `-K`, `-s`, the `-c` conflict and the `-d` mixture. The `-c`
  length message is the C's `safestrprt(…, 2)`, a space `\x20`. A property
  test runs every option letter under both prefixes, its value attached and
  as the next word, with hostile values, and the `parse_args` fuzz target
  checks every error it reaches: none holds a control character.
- **`-i` alone reads no mount table and starts no helper, and no run `stat`s
  an autofs or an `-e` mount** (DIVERGENCES 110). lsof-rs read the table on
  every run but `-f`, so a mount that did not answer cost `lsof -i :22` its
  `-S` limit, and a descriptor limit with no room for the helper's pipes
  ended it (`can't open pipes`), where the C lists at once. Now the table is
  read, as the C reads it, only when a run needs it (not under `-i` alone,
  unless `-e` or `+e` is given), once, where the C first needs it; its
  `autofs`, `pipefs`, `sockfs` and automounter entries are skipped before
  anything is asked (so the table's automount points are never `stat`ed);
  an `-e`/`+e` mount is never `stat`ed, nor its source; and each
  directory is `stat`ed once, not each row of it (a later row of one that
  could not be is tried again, as the C tries it). `-Z` reads the table's
  types alone, as text. Measured with strace over 22 argument lists, the
  mount directories each binary `stat`s are the same, as many times
  (`differential/mount_stat_audit.py`), and against a FUSE mount that never
  answers `-i`, `-Z` and `-e` of it ask it nothing. `/proc/self/mounts` is
  read up to 64 MiB, by every read of it (129).
- **A file system that does not answer costs lsof-rs a time limit per call
  instead of the run** (DIVERGENCES 94, and the timeout half of 110). Every
  run but `-f` `stat`ed every mount point in-process with no limit, so a hung
  NFS server or a stuck FUSE daemon stopped `lsof -p`, `lsof -i :22` and the
  rest for good, left in state D; and std's `statx` mounted every automount
  point it listed. Each `stat`, `lstat`, `readlink` and directory listing
  lsof-rs makes on a path it was given — an argument, its links, a `+d`/`+D`
  tree, a mount point or source — now runs in a helper process, this binary
  re-executed from `/proc/self/exe` (through the loader, if lsof was run by
  naming it) with pipes, no environment and lsof's working directory, which
  gets `-S` seconds (15) per call: one that runs out is killed and replaced,
  and the call fails with `Connection timed out`. Each such call costs its
  limit, one after another: a hung mount costs every run that reads the table
  15 s, and a path argument on it 15 s more; one `Readlink()` stops reading at
  its first timeout, so it costs one. Measured against a FUSE server that
  holds every request (`differential/fuse_hang.py`): `lsof -S 2 -p P` and a
  whole-host `lsof -S 2` end in 2.0 s with their listing, twice in a row,
  where they had hung. A thread could not have done it: a process whose thread
  waits on such a request is not reaped and its stdout stays open. The `stat`
  is `O_PATH` and the descriptor's metadata, which mounts no automount point;
  a helper killed while it waits keeps that descriptor until the file system
  answers, and lsof-rs never `stat`s a helper's descriptors (anything else
  that does waits there too: 123). The C's own timeout fires once per run and
  then hangs (118); its `-O` crashes when a call returns late (119); a
  timed-out `readlink` is a one-byte link to it (120): none reproduced.
- **A `+d`/`+D` entry is what its one `lstat` says, as in the C**
  (DIVERGENCES 111). The walk `lstat`ed each entry and then `stat`ed the path
  again, following links, to identify it, so a local user who could rename in
  the walked directory could swap a link in between: the entry took another
  file's identity, on another file system too, past `-x f`, and the processes
  holding that file were listed under the walked tree. Now its identity comes
  from that one call, as its type, the `-x f` test and the link rule already
  did (94); a link `-x l` follows gets exactly one `stat` more, whose result
  stands for the entry, its identity included; and the directory is the
  `stat` the option made, its identity and file system, not made again. So an
  entry renamed away or replaced just after its `lstat` is the file that call
  saw, reported unlocated as the C reports it, where lsof-rs had dropped it or
  listed the new file's holders; a directory replaced by a link before its
  listing keeps the identity its option saw; and a directory gone since its
  option is reported unlocated, where lsof-rs had dropped it. The walk makes
  half the helper round trips: `+D /usr/lib` (17,742 entries) takes 1.39 s
  where it took 2.48 s (the C 0.86 s, `-O` 0.13 s).

### Added
- **UDP-Lite sockets** (`/proc/net/udplite` and `udplite6`), as the C reads
  them: an `IPv4`/`IPv6` row with NODE `UDPLITE`, never a state printed, its
  number kept for `-s TCP:` and its queues for `-T q`; `-i udplite` selects
  them, `-i udp` does not, and `-X` leaves them unread, as it does `udp`; in
  another network namespace, `protocol: UDP-Lite`. A bound one was `SOCK
  socket:[N]`, and `-i udplite` was refused. An unbound one is in no table,
  so it stays `SOCK socket:[N]` where the C prints `sock … protocol:
  UDP-Lite` from `system.sockprotoname` (DIVERGENCES 22, as an unbound UDP
  socket).
- **Differential fixtures RAW, UDPL and NSRAW**: raw ICMP and `IPPROTO_RAW`
  sockets (CAP_NET_RAW), a bound and a connected UDP-Lite socket
  (`{UDPLPORT}`), and a raw ICMP and a UDP-Lite socket in a user and network
  namespace of their own; 50 new cases with the `-i` grammar's, and
  `mutants/inet-grammar.toml`.
- **`+e <fs>`**, as the C reads it (DIVERGENCES 88): exempt the file system
  from `stat`s like `-e`, its path taken as typed, and the mount's directory
  and source not read through `Readlink()`; a file there says `(+e PATH)`. It
  was refused (`unsupported option: +e`).
- **Differential fixtures MT and AUTOFS** (`mt-wrap.sh`, `autofs_hold.py`;
  root): a mount table of each run's own, holding every shape the C's
  `readmnt()` treats apart, and an autofs direct mount whose daemon never
  answers, which the wrapper fails a run for triggering; 26 cases. The
  daemon ends on its own after 120 s, answering whatever waits on its mount,
  so a case that times out (which kills its wrapper alone) leaves no mount
  namespace behind. And **`differential/mount_stat_audit.py`**, which traces
  the mount directories each binary `stat`s, and is let go of by SIGTERM as
  by its end, and `mutants/mounts.toml`.
- **`-b`/`+b`, `-S [t]`/`+S [t]`, and `-O`/`+O` as the C reads them**
  (DIVERGENCES 94). `-b` makes none of those calls, says `avoiding stat(P)` /
  `avoiding readlink(P)` unless `-w`, and fails them with `Resource
  temporarily unavailable`: a path argument is a status error, a `+d`/`+D`
  after it ends the run, the mount table is empty. `-O` makes them in lsof
  with no limit (it was a no-op), `+O` undoes it, and `-b` beats it. `-S`
  takes leading digits as `-o` does; below 2 is 2, with the C's warning,
  which nothing mutes. A `+d`/`+D` keeps the options given before it, as the
  C examines it there. `-S`'s digits stop at `INT_MAX` where the C's wrap
  (121); the C prints `avoiding stat(P)` raw, lsof-rs escapes it (122).
  `/proc/self` read through the helper is still lsof (89), however a path
  spells its way there. A helper that cannot be started ends the run: `can't
  open pipes` or `can't fork`, as the C says.
- **Differential fixtures MZ, PTH/PTG, DN and SF** and 21 cases for how a
  path argument identifies a file (DIVERGENCES 101): `/dev/zero` mapped in a
  user and mount namespace made by the user the cases run as; a host pty and
  the same index in a devpts instance of its own; a file and an `O_PATH` node
  naming its tmpfs with the same inode (root, mounts as fixture P's); and, on
  every runner, a TCP socket bound and never listening and an `O_PATH`
  descriptor on a bound unix socket's file (SF), with fixture J's socket of
  another network namespace. And `mutants/path-identity.toml`, ten mutants,
  all killed.
- **Differential fixture WRACE** (`differential/walk_race.py`) and 12 cases
  for how a `+d`/`+D` walk takes an entry and its directory (DIVERGENCES 111):
  an entry renamed while strace holds its `lstat`, before the call runs or
  after, or the directory while strace holds its listing, from a fresh
  directory for each binary (a case sets `LSOF_DIFF_RACE`; a swap that misses
  the delay, by strace's own stamp, fails the case), and a link off the walked
  file system under `-x l`. Skipped by name without an strace that can trace
  and delay a call; CI's Linux jobs now install strace. Three cases more walk
  fixture R's `walk/d`, which a user who is not root cannot read or follow in
  part. The test `a_walk_entry_is_stated_once` counts each walked path's calls
  under strace, in the helper and under `-O`; and `mutants/dir-walk.toml`,
  eight mutants, all killed.
- **Differential fixture FH** — `fuse_hang.py` mounted in a private mount
  namespace per run, root or passwordless sudo — and 57 cases for `-b`, `-S`,
  `-O` and the helper (a case may set `LSOF_DIFF_NOFILE`, a descriptor
  limit); `crates/lsof-cli/tests/bounded_calls.rs` for what the C cannot
  finish; `mutants/safefs.toml`.

### Changed
- **`lsof-core`**: `Protocol::UdpLite` (`UDPLITE`); `InetSpec::ports` is
  `Vec<(u32, u32)>`, the C's `int` and not a port; `Escaper::text_spaced`,
  the C's `safestrprt(…, 2)`; `FileType::Socket` carries `raw` and `raw6`
  too; `InetFilter::needs_etw` is true for `ICMP` and `RAW` alone.
- **`lsof-core`'s `Backend` trait**: `mounts(sources, fs)` is
  `mount_table(&MountRequest, &SafeFs) -> MountTable`, the table as the C's
  `readmnt()` leaves it (`MountEntry` with `device: Option<u64>`, `None` for
  an `-e`/`+e` mount, the resolved source, and `MountKind`; `has_nfs` and
  `mqueue_device`, recorded for rows 124 and 128 and read by nothing yet),
  and `has_mount_type(&str)` answers `-Z` from the table's text alone.
  `Selection::exempt_fs` holds `ExemptFs { path, plus }` (bytes, and the
  sign); `Selection::needs_mount_table()` and `inet_only()` are the C's
  `Selinet`. `args::parse_with` takes a reader for the table, which the
  parser reads at the first `+d`/`+D` or for the `-e` check, and
  `Action::Run` carries it; `args::parse` reads none, and
  `args::read_mount_table` is the one read, the parser's and `lsof`'s, under
  the options as they stand. The backend is made where it is first needed,
  so `-h`, `-v` and a usage error make none.
- **The helper starts only on a run that reads the mount table or names a
  path** (DIVERGENCES 123): never under `-i` alone.
- **`mutants/mapped-rows.toml` runs its differential in a mount namespace of
  its own** (`unshare -m`, so as root), as `path-identity.toml` and
  `safefs.toml` do: fixture DN mounts two tmpfs in the run's namespace, as P
  does, and run bare their mounts were the host's while it lasted.
- **lsof-rs runs a second process**, its helper, on every run that reads the
  mount table or names a path, unless `-b` or `-O` is given: it appears in lsof's own listing as `lsof`,
  in lsof's working directory with fds 0 and 1 on pipes like the C's forked
  child, and fd 2 on `/dev/null` unlike it (123). One killed on a timeout
  waits in state D until the file system answers or goes away, holding the
  descriptor its call opened; lsof-rs lists it without `stat`ing that. *[Under
  `-i` alone it had cost what the C does not pay, a descriptor limit with no
  room for its pipes ending `lsof -i`; no longer, since 110: see Security,
  above.]*
- **`lsof_core::DirArg` has `stat`**: the one `FileStat` the option made of
  its directory, which is the directory's identity and the walk's file system
  (`ddev`), so the walk asks nothing more of it but its listing (DIVERGENCES
  111).
- **`lsof_core::Selection` has `helpers`** and **`FsCalls` has
  `helper_pids`**: the processes the bounded layer started, which the Linux
  backend lists without `stat`ing what they opened for a call.
- **`lsof-core`'s `Backend` trait**: `identify_path` and `path_fs_device` are
  gone; `identify_stat` gives a file's identity from a `FileStat` the caller
  `stat`ed through the bounded layer (`lsof_core::safefs`), and `mounts` takes
  that layer. A path argument is `stat`ed once, and its status error is that
  call's error; it had been `stat`ed a second time to word it.
- **`lsof_core::FileId`** (`{dev, ino}`, `Copy`, `Hash`) is a file's
  identity: `Backend::identify_stat` returns one where it returned the DEVICE
  and NODE cells as text, and `Selection::path_ids`, `PathItem::id` and
  `BoundPath::id` hold them. `OpenFile::file_id()` is a row's: its
  `fs_device` and inode, `None` for an `-e` row, for a socket's row, and for
  one with no device or no numeric inode. A backend whose files have another
  pair of numbers can fill it (DIVERGENCES 101).
- **`FileType::Socket(code)`** types a socket no table describes (`sock`, or
  `SOCK` where lsof-rs still types it by its `stat`), which was
  `FileType::Other`; the TYPE codes are unchanged. **`OpenFile::is_socket()`**
  says a row is a socket, a table's or not, and
  **`OpenFile::searched_fs_device()`** is the `fs_device` a file-system
  argument compares, `None` for an `-e` row and a socket (DIVERGENCES 101).

### Changed
- **A retrospective of 2026-09-02 → 2026-10-04 put every file against the
  project's purpose, and recorded what it measured.** Ten new rows in
  DIVERGENCES (108–117). Three are security differences from the C: every
  run but `-f` `stat`s every mount point in-process with no timeout, `-i`
  included, so a hung NFS server stops it and automount points get mounted
  (110; *[its timeout and automount half was fixed later in this release: see
  Security, above]*); a `+d`/`+D` entry is `stat`ed twice, and a link swapped in between
  gives it another file's identity (111); an `-i` error message prints its
  argument raw (112). The threat model gained the inputs it had not listed:
  the mount points it `stat`s, the Windows process and module names, and
  reverse DNS. And gates that passed while checking less than they claimed
  were closed (porting-kit LESSONS #082): CI's fuzz smoke fails when it finds
  no targets, and a PR that edits only `DIVERGENCES.md` or `THREAT-MODEL.md`
  runs the gates that read them.
- **The first kill table that can be run again**, `mutants/mapped-rows.toml`:
  PR #121's 30 mutants as data, all killed when run on master. CI checks on
  every PR that each still fits the code (porting-kit LESSONS #083).
- **rustdoc runs with `-D warnings`** on Linux and Windows (PR #120): a doc
  link to a renamed or removed item fails the build.

### Fixed
- **A command ending in a carriage return keeps it.** `/proc/<pid>/status`
  was read with `str::lines()`, which also drops a `\r` before the line's
  `\n`, so a process named `tail\r` was listed as `tail` and `-c
  $'tail\r'` selected nothing; the C prints `tail\r` (`-F c` `ctail\r`) and
  selects it. The file is now split on `\n` alone (fixture CR).
- **A raw socket is the C's `raw` row** (DIVERGENCES 108): TYPE `raw`
  (`raw6`), DEVICE blank, the inode in NODE, NAME `/proc/net/raw`'s own
  `00000000:0001->00000000:0000 st=07`, `-F` `traw … i<inode>`, and `protocol:
  RAW` in another namespace. It was `IPv4 … ICMP *:0`, and bare `-i` and `-i
  icmp` listed it, where the C lists it under neither: on Linux `-i icmp` and
  `-i raw` are `unknown protocol name`, as in the C (on Windows they stay the
  ETW families). A socket held in another namespace over IPv6 is named by the
  kernel's IPv6 protocol (`TCPv6`, `UDPv6`), which was the IPv4 one.
- **`-i` takes what the C takes and refuses what it refuses** (DIVERGENCES
  112, 121, 38). Accepted now: `udplite`, a port past 65535 (`:99999`, which
  matches nothing), `:0-`, `:80,`, IPv4 octets with leading zeros
  (`@127.000.000.001`, decimal), and a v4-mapped IPv6 address, which is that
  IPv4 address. Refused now, each in the C's words: `@`, `:`, `TCP:`, `-i
  ''`, `@0.0.0.0` with nothing else, `@[]` and `@[::]`, an address of the
  version the spec (or a bare `-i4`/`-i6` before it) excludes, an empty port
  entry, a protocol that is not the whole word (`tcpx`), and a 101st address
  entry. A listener's `0.0.0.0:0` far end is no port 0 any more (`-i :0-`
  had listed every listener). `+c 1x` is `+c 1`, as the C's `atoi()` reads
  it, and a `+c` with no number says `+c not followed by width number`.
- **The mount table is read as the C reads it** (DIVERGENCES 86, 87, 110,
  113). A mount directory that cannot be `stat`ed, or whose links
  `Readlink()` gives up on, is warned of in the C's words (`WARNING: can't
  stat() TYPE file system DIR`, `Output information may be incomplete.`), and
  a source that loops says so, all escaped and muted by `-w` or `-t`; lsof-rs
  dropped them in silence. Each directory is spelt by `Readlink()`, a
  directory listed twice is its first row's, with the top mount's device,
  and a mount hidden behind a link is the mount it names. The table is read
  where the C reads it: at the first `+d`/`+D`, under the options given
  before it (`+d D -w` warns), or for the `-e` check, or at the first path
  argument, `-f` included, so `lsof -f -e /dev/shm` no longer says `"-e
  /dev/shm" is not a mounted file system.`
- **`-e` reads its path's links, and its errors are the C's** (DIVERGENCES
  88, 83, 115). `-e LINK-TO-A-MOUNT` is accepted; every unmounted `-e` is
  reported, the last given first, escaped, after the other errors the C finds
  once every option is read (each conflicting TCP state, `-o and -s`, `-x must
  accompany +d or +D`), which are now all printed; and those come before `-h`
  and `-v`, so `lsof -hx` and `lsof -e /nosuch -h` exit 1. An error the C
  finds while it reads the options still ends lsof-rs's parse at once (83): a
  `-c^X and -cX` conflict among them, which the C finds at the option
  (`lib/lsof.c:155-165`; the check in `main.c` after the loop never fires),
  so `lsof -c^x -cx -x` says the conflict alone, where the C adds `-x must
  accompany +d or +D`. `-e not followed by
  a file system path` is muted by a `-w` or `-t` before it, as in the C; it
  was printed whatever came before.
- **`-N` takes `nfs3` and any case** (`NFS4`), as the C's `strcasecmp` does;
  it matched `nfs` and `nfs4` only.
- **A path argument finds a file by its `st_dev` and inode, a device node's
  too** (DIVERGENCES 101), as the C compares them (`dfile.c`): what `-F D` and
  `-F i` print. lsof-rs compared the DEVICE cell, which is the device a node
  names, and so missed and invented rows. Missed: run as non-root, `lsof
  /dev/zero` said `no file use located` beside a container mapping it, whose
  row is the maps line's `REG 0,6 4`; as root, a node's mapping whose path is
  covered or deleted; `+d /dev` the same. Invented: a node whose device
  number and inode equal another file's device and inode — `/dev/pts/N`
  listed the pty of that index in every other devpts instance (devpts numbers
  pty N inode N+3 in each), and a container's own `/dev/null`, and a block
  device was found by a file on the file system it backs. A `+d`/`+D` entry
  and a unix socket's bound path are identified the same way. And a socket is
  found by its bound path alone, as the C hands every socket to
  `process_proc_sock()`: lsof-rs had found one no table names by its own
  device and inode (`-x l +d /proc/PID/fd` listed a TCP socket bound and not
  listening, or another network namespace's), and an `O_PATH` descriptor on
  a socket file under the file's path and its file system. One row still
  locates every argument that names it, where the C's locates one: a file and
  its file system named together exit 0 where the C exits 1 (125, open).
- **Every mapped file is listed, as the C lists it** (DIVERGENCES 95).
  lsof-rs dropped a mapping it could not `stat`, or whose `stat` named another
  file, where the C keeps the row with the maps line's device and inode and
  says why in NAME: `(stat: …)` or `(path …)`, muted by `-w`. Most were a
  container's. For a process in another mount namespace the C `stat`s each
  mapping through `/proc/PID/map_files/`: as root that describes it, and as
  anyone else every mapping reads `(stat: Operation not permitted)`. lsof-rs
  `stat`ed the paths, found the host's files or none, and dropped what did not
  match. A deleted file that its path names again is `mem`, as in the C.
- **A mapped device is `CHR` or `BLK`** (DIVERGENCES 48), with the device it
  names and no size, and a path argument naming the device finds it. lsof-rs
  printed `REG`, the devtmpfs's number and a size of 0.
- **`-e` exempts mapped files** (DIVERGENCES 40): `UNKNmem` and `UNKNdel` rows
  from the maps line, which no path argument finds. And `-e` matches a plain
  prefix, its trailing slash dropped, as the C's does (DIVERGENCES 98):
  `-e /dev/shm` exempts `/dev/shmx/f`.
- **Lock letters wherever the C shows them** (DIVERGENCES 96, 97): on `cwd`,
  `txt`, `mem` and `DEL` rows, and on device nodes, looked up by the file's
  own device rather than the device a node names. With several of a process's
  locks on one file, the letter is the latest kind new to the file, as the C
  chains them; lsof-rs took the last line of `/proc/locks`.
- **Maps lines read as the C reads them** (DIVERGENCES 99): io_uring and
  packet-socket rings are rows, and a name ending in a space or a CR keeps
  it. A `DEL` row's `-F D` is `makedev()`'s past minor 255 (DIVERGENCES 100).
- **`-e` as the C takes it** (DIVERGENCES 104, 105): when two `-e` paths cover
  a file, NAME gives the one named last, as the C's list keeps them; and a
  value that does not start with `/` is an error, where lsof-rs took `-e ""`
  as a prefix of every path and exempted them all.
- **A socket no table names gives its device as `-F D`** (DIVERGENCES 106),
  `D0x9` where lsof-rs printed `d0,9`.

### Security
- **An integer overflow panics instead of wrapping, and a hostile process can
  cause neither.** The release profile sets `overflow-checks` (the
  maintainer's decision, 2026-10-09), and CI and the release workflow fail a
  build where any workspace crate, or the binary, lacks them
  (`differential/overflow_gate.py`). First, arithmetic on values from other
  processes and the kernel was made checked. On Windows the `cwd` walk added
  field offsets to the `ProcessParameters` pointer the target writes into its
  own PEB: one
  above `0xFFFF_FFFF_FFFF_FFC7` wrapped, and lsof-rs read the `cwd` from an
  address in `0x0..0x37` (with a stand-in reader on Linux, a string planted
  there named the row; whether Windows lets a process map those bytes was not
  measured); with the flag alone it would have panicked that process's worker
  instead. The walk is now the portable `peb_walk.rs`, checked, unit-tested
  and fuzzed on Linux (`windows_peb`); an address that does not fit is no
  `cwd` row. Query-buffer growth and the TDH bounds check in front of
  `slice::from_raw_parts`, which could wrap only with a 32-bit `usize`, are
  checked (`sizes.rs`), and a query buffer larger than the call's `u32` length
  can describe is the query failing, where it was told a truncated length and
  grew toward 256 GiB; the ETW callback's counters saturate, since a panic
  cannot unwind out of it. `clippy::arithmetic_side_effects` is denied in
  `peb.rs`, `peb_walk.rs`, `sizes.rs`, `handles.rs` and `etw.rs`. The Linux
  unix-socket raw-path pass checks its one subtraction and is now fuzzed
  (`proc_net`). Cost on Linux: +0.49% binary size, +0.5% instructions; the
  differential is unchanged (408 MATCH, 17 ledgered).
- **A mapped file's name cannot pass for another file's, or stall the run.**
  Two of the C's habits are not reproduced (DIVERGENCES 102, 103). The C
  `stat`s a mapping's name that is no path, such as `anon_inode:[io_uring]`,
  relative to its working directory, so a file planted under that name in
  `/tmp` is described in the ring's place, and a link planted there into a
  hung file system stops the run; lsof-rs never `stat`s such a name. The C
  also ends a name at a TAB, so `libssl.so`, a TAB and more reads as the real
  `libssl.so`; lsof-rs keeps the whole name, as it already did for a socket's
  path (DIVERGENCES 66).

### Changed
- **`-V` names path search items in the C's order**: last given first, and a
  `+d`/`+D` expansion backwards, its directory after its entries, the latest
  option first (DIVERGENCES 52). lsof-rs had reported them as given. `+d` and
  `+D` are now expanded before the bare paths, as the C expands them while it
  parses, so the walk's warnings come before a bare path's status error, and
  come even when every bare path is dropped. **This changes Windows too.**
- **`-V` still reports under `-Q`** (DIVERGENCES 53): `-Q` changes only the
  exit status, as the C's does; lsof-rs had muted the report. **This changes
  Windows too.**
- **`-V` reports nothing under `-r`** (DIVERGENCES 54): the C reports once,
  after its repeat loop, which a plain `-r` ends only by a signal. lsof-rs
  had printed the report before every cycle's marker. **This changes Windows
  too.**

### Security
- **A process could hide from lsof-rs — and blind it for everyone — with one
  byte.** The Linux backend read every kernel table with `read_to_string` and
  dropped a table whole when one byte in it was not UTF-8, and those bytes are
  an unprivileged user's to write. Measured against the C: a process that named
  itself `\xff…` with `prctl` was **missing from every listing** (`lsof -p`
  said it did not exist); one unix socket bound to a path holding `\xff`,
  anywhere on the host, made **`lsof -U` list nothing for any process**; and a
  mapped file with such a name took every `mem` row of its process with it. All
  tables are now read as bytes and decoded lossily (`text::read_lossy`), and a
  mapped file is `stat`ed by its raw name; an undecodable byte displays as
  U+FFFD where the C prints `\xff`. The fuzz targets had not seen it because
  they decoded their input before parsing it. LESSONS #067.
- **A non-UTF-8 argument no longer panics.** `std::env::args()` panics on one,
  so `lsof /tmp/$'\xff'` exited 101; it is now refused in one line, exit 1.

### Changed
- **A path names a file system only as the mount table spells it**, as in the
  C, which spells a path argument with its own `Readlink()`: only symbolic
  links are replaced (DIVERGENCES 65). `lsof shm` from `/dev`, `lsof .` from
  inside a mount point, `/dev/shm/.` and `//dev/shm` name the directory
  alone, where lsof-rs had listed every open file on the file system; use
  `lsof /dev/shm` for that. A `/proc/PID/fd/N` link is read as the text it
  holds, so a pipe, a socket, an eventfd or a deleted file behind it is a
  status error, as in the C, where lsof-rs had followed the link.
- **A `+d`/`+D` directory the C cannot use ends the run** (DIVERGENCES 74):
  one that is empty or starts with `+` or `-`, that cannot be `stat`ed, or
  that is not a directory. The message is printed, then the usage, and the run
  exits 1 with nothing listed, under `-Q` too and before `-h`. lsof-rs had
  warned and listed the rest. **This changes Windows too.**
- **A `+d`/`+D` obeys the `-x` given before it**, as the C expands it where
  it stands (DIVERGENCES 75): `+d DIR -x` follows no link in DIR. Under
  `-x l`, `+D` now descends into a directory reached through a link
  (DIVERGENCES 78). **This changes Windows too.**
- **When every bare path argument is dropped, the run ends** (DIVERGENCES
  77), whatever `+d`/`+D` supplied, as in the C.
- **A `+d`/`+D` walk warns as the C does**: `can't opendir(…)`, `can't
  lstat(…)` and `can't stat(…) symbolc link` (the C's spelling), unless a `-w`
  came before the option. lsof-rs had said nothing.
- **A `+d`/`+D` walk that stops at lsof-rs's limit says so** (DIVERGENCES
  81): `WARNING: stopped walking DIR after N entries`, unless `-w` came
  first. The limit, which the C does not have, is 200,000 entries or, new,
  16 MiB of their names: a tree of links to itself under `-x l` had reached a
  gigabyte. **This changes Windows too.**
- **`-a` with nothing to AND is refused**, as the C refuses it (DIVERGENCES
  50): `lsof: no select options to AND via -a`, exit 1. A bare `-a`, or one
  with only exclusions (`-a -p ^1`), `-K i` or `-s`, had listed the whole
  host. **This changes Windows too.**
- **A `-d` list is all inclusions or all exclusions**, as in the C
  (DIVERGENCES 51): `-d 3,^4`, or `-d 3 -d ^4`, is refused (`exclude in an
  include -d list: ^4`), where lsof-rs had taken both kinds. **This changes
  Windows too.**
- **Only a comma separates `-p` and `-g` items**, as in the C: `-p "1 2"` is
  `illegal process ID: 1 2`, where lsof-rs had read two PIDs. **This changes
  Windows too:** use `-p 1,2`.
- **`-X` toggles, as in the C** (DIVERGENCES 45): `-X -X` is off again, and
  `-i` is refused only when the last `-X` left it on. lsof-rs set it however
  many times it was given, so `lsof -X -X -i` was refused.
- **`-L` hides the NLINK column and `+L` shows it**, as in the C (DIVERGENCES
  41). lsof-rs had read `-L` as "show" and refused a bare `+L`. Only `+L`
  takes a count: `-L 1` is refused (`no number may follow -L`), `+L n` shows
  the column and also selects files with fewer than n links, the count may be
  the next word (`+L 1`), and the letters after it are options again (`+L1a`
  is `+L1 -a`). **This changes Windows too:** a script that used `-L` for the
  column must now use `+L`.
- **`+L n` selects only a file whose link count was read** (DIVERGENCES 42).
  A row with no count, such as every socket or a file that could not be read,
  had passed the filter, so `+L1` listed a process's sockets beside its
  deleted files. The one Linux socket row that still carried a count from
  `stat` no longer does.
- **An option's value may be the next word for every option that takes one**
  (DIVERGENCES 43): `-F pn`, `+L 1`, `-r 2`, `-x f`, and `-f` (whose value is
  a file-structure letter: `lsof -f /dev/null` is refused, as the C refuses
  it, and `g`/`G` are taken since `+f g`, below). A
  word that opens an option is still not a value. `lsof -r 2` had looked for a
  file called `2`, and `lsof -F pn` for one called `pn`.
- **`-F` is the C's**: a letter outside its field table is fatal (`unknown
  field: x`; lsof-rs had printed `-Fpx` as `-Fp`), `-F ?` lists the letters on
  stderr, and repeated `-F` options add up (`-Fn -Fp` is both fields, and a
  `0` anywhere keeps NUL terminators). lsof-rs kept the last `-F` alone.
- **A `+` word is a cluster, as a `-` word is.** lsof-rs read one letter per
  `+` word and silently dropped the rest, so `lsof +wa -p P -d 3` ORed where
  the C ANDs. A letter the C reads the same under either prefix now means the
  same under `+`, and one whose `+` meaning lsof-rs does not implement (`+n`,
  `+P`, `+r`, `+e`) is refused rather than read as its `-` meaning.
- **The table is laid out as the C lays it out**, byte for byte (DIVERGENCES
  35). Every column is right-aligned but COMMAND and TASKCMD; lsof-rs had
  left-aligned USER, FD, TYPE, DEVICE and NODE. FD is the descriptor
  right-aligned, followed by its access and lock characters in two fixed
  places (`  4wW`, ` 18r `, `cwd  `). A numeric USER (under `-l`, or a UID
  with no account) is eight wide, NLINK counts its leading space, and a
  packet-socket NAME no longer ends in a space. This is the shared renderer,
  so the Windows table changes the same way. Every differential case now
  compares whitespace too.
- **`-F L` is omitted for a user with no name**, as the C omits it: under
  `-l`, and for a UID with no account (DIVERGENCES 36). lsof-rs wrote `L0`.
- **`-c` is the C's match on Linux**: a case-sensitive prefix. lsof-rs matched
  case-insensitively and by substring, so `-c ytho` and `-c PYTHON` listed
  `python3` where the C lists nothing. Windows keeps its forgiving match. A name
  longer than the kernel's 15-byte `comm` is refused, as is `-c x -c ^x`, and a
  regular expression (`-c /re/`, which the C supports and lsof-rs does not)
  is refused rather than read as a literal command.
- **`-g` is the process group on Linux** — selection, `^` exclusion, and the
  PGID column (bare `-g` gives the column alone). It had meant *parent* PID on
  every platform; Windows, which has no process groups, keeps that extension.
- **`-u` resolves to a UID on Linux**, numbers and login names alike, so `-u 0`
  works (it had matched nothing) and `-u ROOT` no longer matches `root`. An
  unknown name is fatal, as it is to the C; a number too large for a UID is not
  wrapped around to root, which the C does.
- **`-i` host and service names are refused, not guessed at**: `-i:http` had
  listed every Internet file and `-i@localhost` nothing. Port lists and ranges
  (`:22,80,1000-2000`) now work; a numeric host is matched exactly.
- **`-s TCP:<states>` is checked, and every state it includes is a search
  item** (DIVERGENCES 32). An unknown or duplicated state, an empty list, and
  a state both included and excluded are fatal, in the C's words; a state that
  nothing was in exits 1, and `-V` says `TCP state not located: <STATE>`.
  Several `-s` options make one filter (the last one had won). The names are
  the platform's own. On Linux those are the C's: `CLOSE` and `SYN_RECV`,
  where lsof-rs had printed Windows' `CLOSED` and `SYN_RCVD` for a socket in
  either state. `-s UDP:<state>` is refused. The C segfaults on it.
- **`-s TCP:` filters sockets that have a TCP state, and only those.** On Linux
  that includes UDP, by the TCP number the kernel gives it: `-sTCP:CLOSE`
  lists the unconnected UDP sockets, and `-sTCP:LISTEN` drops them, as the C
  does. A unix socket, a raw socket or a file is never touched. lsof-rs had
  dropped every non-TCP socket under any `-s TCP:`. On **Windows**, where UDP
  has no state, `-s TCP:` no longer drops UDP and AF_UNIX sockets; use
  `-iTCP -sTCP:LISTEN` for TCP alone, as Lsof.8 advises.
- **`-w`, and `-t` (which sets it), leave out the files that cannot be read**
  (DIVERGENCES 37). A process with nothing else to show is then not listed,
  though a `-p` naming it is still found. So `lsof -t` prints the pids of
  processes that have a readable file, as the C does, not every pid on the
  host. `+w` after `-t` restores the rows.

### Added
- **`THREAT-MODEL.md`**: the port's threat model — trust boundaries and the
  fuzz target behind each, privilege, what it defends against and what it does
  not — checked in CI by the porting kit's threat-model gate. Corrected on
  2026-10-04 where it had stopped matching the code: it had claimed a lint the
  workspace never set, and that lsof-rs never writes to the host, which an
  elevated `-T q`/`-T w` and `--etw` do on Windows.
- **`+f g` and `+f G`: the FILE-FLAG column** (DIVERGENCES 46). Each open
  file's flags, as `fdinfo` reports them, named as the C names them
  (`W,AP,LG,CX`) or in hex (`0x88401;0x0`), in a column after TYPE; `-f g`
  hides it again, and the last of `g` and `G` decides. A bare `-F` prints the
  `G` field in hex as before, and a `+f g` after it names the flags there too.
  lsof-rs refused both spellings. The letters may be the next word (`+f g`),
  and a bare `-f`/`+f` is still the path-argument switch. Windows records no
  flags and refuses `g` and `G`, as a C dialect without them does.
- **`-i` and `-U` now collect only sockets** (P5 of `docs/linux-l2-plan.md`).
  When the selection can print nothing but sockets — `-i`/`-U` with no process
  selecter, no `-d`, no path argument, no `+L`, no `-N`, no `-K` and no
  `+E`/`-E` (and, since the `-K` change below, under `-a` with `-i` or `-U`
  whatever else is given) — the Linux
  backend stops building the rows that selection was going to drop: the
  `cwd`/`rtd`/`txt` specials, every non-socket fd, and above all the
  `/proc/<pid>/maps` walk. `strace -c` at 577 processes: **this port opened 578
  maps files under `lsof -i` and the C opened none**, 27,604 `read` calls
  against 2,949.

  Measured at 1075 processes, against the C: `-i` wall **1.87x -> 1.18x**
  (202.6 -> 127.7 ms) and `-i` peak RSS **4.32x -> 1.41x** (14.21 -> 4.65 MB).
  Output is unchanged by construction and by test: every one of the 109
  differential cases still MATCHes, and an A/B of the two binaries over fifteen
  argument combinations — including `-i -p`, `-i -d mem`, `+E -i`, `-i +L`,
  `-i -N`, `-K -i` — is byte-identical on every case whose own noise floor
  allows a verdict.
- **A resource gate** (`differential/resource_gate.py`), wired into the
  differential CI job. P5 asked for one as optional; it turned out to be the
  only control that can fail on the change above, since the rows the fast path
  skips are rows selection drops anyway and the differential therefore cannot
  see it. It **spawns its own 400-process load** (the difference is ~0.1 MB on
  an idle host and 9.6 MB at 1000 processes — a gate measuring the ambient
  machine would pass either binary), **validates its meter at both ends**
  before believing any number, and blocks on the RSS ceiling while reporting
  the wall one. Run against the pre-P5 binary it exits 1 naming `-i` at 2.36x
  on a 2.00x ceiling; the wall half read 1.58x, 1.47x and 1.43x on a 1.60x
  ceiling across runs and never once caught it, which is why only RSS blocks.
  LESSONS #061, #062.

### Fixed
- **`lsof -h` keeps its layout, and says what each platform does.** Every
  line had printed flush left: the text ended each line with `\n\`, and a
  Rust string continuation also eats the next line's leading spaces. The text
  was wrong in places too: a bare `-T` shows no TCP information (`+T` shows the
  state), as the C's does, where it said "bare -T = qs"; `-n`, `-P`, `-E`,
  `+E` and the ETW notes apply to Windows alone; `-l` shows the UID on Linux;
  `--ascii` and `--unicode` change no output. It now lists `-H`, `-N`, `-X`,
  `-x`, `-e`, `-Z`, `-K i` and `-d unk`, which it had left out, and `-v` no
  longer calls lsof-rs Windows-only. A test pins the layout.
- **An argument the C drops is no search item** (DIVERGENCES 62). It is
  reported once on stderr (`status error on …`, a `readlink()` message, or
  `not a file system` under `+f`), the run exits 1 unless `-Q`, and `-V` no
  longer reports it again as not located. The status error names the path the
  C `stat`s, a link's target where a link was given.
- **`+f` drops an argument that names no file system and lists the rest**
  (DIVERGENCES 76), where lsof-rs had ended the run at the first one; under
  `-Q` it exits 0. **This changes Windows too.**
- **`+d`/`+D` entries are named as the C names them** (DIVERGENCES 63): from
  the directory's own spelling, so `+D rel` reports `rel/y`, not
  `$PWD/rel/y`, and `+d rel-link` reports `rel/y`.
- **`+d`/`+D` with nothing after them** say `+d not followed by a directory
  path`, the C's words, muted by an earlier `-w`.
- **A run that names no path reads no mount source.** Only a path argument is
  compared with one, and spelling a source a user chose could be made slow.
- **A `+d`/`+D` entry whose name is not UTF-8 is found** (DIVERGENCES 65),
  and `-V` names one it did not find byte for byte (`nu/\xfe`). Names had been
  made lossy, which found nothing. The mount table is read as bytes too.
- **Repeated `-d` options add up**, as in the C (DIVERGENCES 51): `-d 3 -d 4`
  selects both fds, where lsof-rs kept only the last `-d`. The C's names are
  accepted, `fd` (every numbered fd) among them, a range needs its low end
  below its high one, and a number past `INT_MAX` is refused (the C's `int`
  wraps it).
- **An empty item in a `-p`, `-g` or `-u` list is ID 0** (DIVERGENCES 49,
  69): `lsof -p ,` looks for PID 0 and exits 1, where lsof-rs listed the
  whole host, `-u ,` selects root, and a `^` alone excludes ID 0. A `-u` item
  over 32 bytes is refused, as no login name is that long, and a UID both
  selected and excluded is refused before `-h` or `-v` is acted on.
- **An argument an error message quotes is escaped** where the C escapes it
  with `safestrprt()`: an illegal `-p` or `-g` list, a `-d` range, a long
  `-u` name. A control character there no longer reaches the terminal.
- **A process's owner is its effective uid** (DIVERGENCES 55), as the C takes
  it from the owner of `/proc/<pid>/`. A process running with real uid 0 and
  effective uid 65534 showed `root` and escaped `-u nobody`; the USER column,
  `-l`, `-F u`, `-F L` and `-u` now see `nobody`. A task keeps its process's
  owner, as in the C.
- **A path argument finds a file by what it is, and an AF_UNIX socket by the
  path it is bound to** (DIVERGENCES 60). With the same path in another mount
  namespace naming another file, lsof-rs printed that file and then reported
  the argument not located. And it never found a unix socket by its path, the
  case its name comparison was meant for: now `lsof /run/x.sock` finds the
  socket bound there, through a symlink or a relative spelling too, as the C
  does.
- **An unlocated path argument is reported as it was typed** (`no file use
  located: ./x`), as the C reports it, not as the resolved absolute path; so
  is `+f`'s `not a file system:`. That message and `status error on` now
  escape the argument, as the C's `safestrprt()` does, where they printed it
  raw.
- **A path argument counts as located when a file it names is examined**,
  printed or not (DIVERGENCES 64). As in the C, `lsof -a -p P -d 0 FILE`, with
  P holding FILE on fd 3, lists nothing and exits 0; lsof-rs said
  `no file use located` and exited 1.
- **`FILE/`, a trailing slash on a file, finds FILE**, as in the C, which drops
  the slash before the `stat`. lsof-rs failed with `Not a directory`.
- **A unix socket's bound path that is not UTF-8 is `stat`ed by its own
  bytes**, so a symlink or another name for that socket file finds it, and its
  shown form, with U+FFFD, never finds another socket by name. Each bound path
  is `stat`ed once a run, and only when a path is named. Under `-e` it is
  resolved a component at a time and never looked up inside an exempt file
  system, which the C does not promise.
  The C cuts a bound path at a space, a TAB or a `:` (DIVERGENCES 66, a
  C-DEFECT); lsof-rs keeps it whole and finds the socket by it.
- **`-K -a` lists a process only as a task, and `-K` is a search item**
  (DIVERGENCES 33). As in the C, a process counts as a task under `-a` only
  when it has a task of its own, so `lsof -K -a -p P` lists nothing for a
  single-threaded P, and leaves a `-c` for it unlocated. When no row of a task
  is kept, printed or not, the run exits 1 and `-V` prints `no tasks located`.
  lsof-rs had listed the process and exited 0. `-K i`, or a `-K i` after `-K`,
  asks for nothing to be located.
- **Under `-a` with `-i` or `-U`, Linux builds only a process's socket rows**,
  plus the rows that say what could not be read, as the C does. A task with no
  socket therefore does not locate `-K`: `lsof -K -a -p P -U` exits 1 for a
  multi-threaded P without one, where lsof-rs had exited 0. Those runs also
  skip the mapped-file walk.
- **`lsof -K -t` prints every process with a task**, as the C does. The `-t`
  fast path built no task entries, so `-K -t -p P` printed P alone.
- **A bare `lsof -K` on Windows lists threads.** A thread row (FD `task`) now
  carries the task kind, as a Linux task entry does; it had printed nothing.
  An open handle to a thread object is not a thread row. `-K -p P` and
  `-K -a -p P` print what they did. `-K` with a file argument still lists the
  holder's row and the threads, and `-t -K` reads only the thread snapshot.
- **`-K -a` reads only the selected processes' tasks** on Linux, where it had
  read the fd table of every task on the host to keep one process's.
- **An `O_PATH` fd, and one opened with access mode 3, is `u`** in FD and in
  the `a` field (DIVERGENCES 44). The C reads the letter off the fd link's
  own mode, which grants neither read nor write to either, and prints that as
  `u`. lsof-rs read `fdinfo`'s access mode instead, so an `O_PATH` fd was `r`,
  since `O_RDONLY` is 0 too, and access mode 3 printed no letter at all.
- **`-F r` prints the raw device number** of a character or block device, in
  hex after `D` (`r0x103` for `/dev/null`), as the C does (DIVERGENCES 47).
  lsof-rs accepted the letter and printed nothing. A bare `-F` still leaves it
  out, as the C's does; `-F -Fr` adds it. Windows has no such number.
- **`lsof -t +L1` and `lsof -t -U` print the PIDs**, where they printed none.
  `-t` skips the file walk when only the process table can matter, and both
  backends checked for that by hand, missing `+L`, `-U` and `-N`, whose
  files it then never read. The condition now comes from the same list of
  file selecters that decides a process with no rows is no result.
- **A file that cannot be read is a row saying why, not a blank line.** For a
  process it cannot read, the C prints `cwd`, `rtd` and `txt` rows of TYPE
  `unknown` naming the `/proc` path and the reason, `/proc/1/cwd (readlink:
  Permission denied)`, and a `NOFD` row for an fd table it cannot open.
  lsof-rs printed one bare `unk unknown` line — for every other user's
  process, on every run without root. Whole-host as an unprivileged user the
  two now print the same lines. A link that reads but will not `stat` gains
  `(stat: <reason>)`. `-d NOFD` and `-d DEL` select those rows. The reason is
  the C library's own text. The "deliberate" entry that had kept this out
  said matching it meant reproducing libc's messages, which Rust's
  `io::Error` already prints. LESSONS #068.
- **`-o` is an OFFSET column** (DIVERGENCES 6): header `OFFSET`, and a row with
  no offset (`cwd`, `rtd`, `txt`, `mem`) is blank instead of showing its size.
  Offsets past `-o <digits>` decimal digits — 8 by default — print in hex, in
  the table and in `-F`'s `o` field; `-o <digits>` alone sets that limit and
  keeps `SIZE/OFF`. A bare `-s` is now the SIZE column (it had read the next
  word as a state filter, so `lsof -s -p 1` looked for a file called `1`), and
  `-o` with `-s` is refused, as the C refuses it.
- **Zombies are not listed** (DIVERGENCES 31). `lsof -p <zombie>` printed a
  bare `unk unknown` row and exited 0; the C prints nothing and exits 1, and
  now so does lsof-rs. A process whose main thread has exited while another
  runs on is listed through that live task under `-K`, with its mapped files,
  which are now read from the task's own `maps`.
- **`-c`, `-u`, `-g` and each `-i` specification are search items**
  (DIVERGENCES 21): a value nothing matched makes the run exit 1, and `-V`
  names it in the C's words and order — **after** the listing, where lsof-rs
  had printed its lines before it. Every `-i` specification is now kept and
  ORed; lsof-rs had kept only the last, so `-i :80 -i :443` lost port 80. `-i
  :80` takes the next word as the specification, and `-p ^N` excludes. Two
  defects of the C in this bookkeeping are ledgered and not copied: a `-c ^x`
  value makes every run exit 1, and only the first of two matching `-c` (or
  `-i`) values is counted (DIVERGENCES 13).
- **A process in a container keeps its PGID** — `NSpgid:` is a list, one entry
  per nested pid namespace, and parsing it as one number made it `None`.
- **Whole-host peak memory is now below the C's** (DIVERGENCES item 30).
  At 1075 processes lsof-rs peaked at 29.0 MB against the C's 9.8 MB, and the
  gap grew with the host. It is now **8.5 MB — 0.87x the C — and 0.84x/0.85x
  at 76 and 575 processes**: proportional, where it was growing. Wall time is
  unchanged. Three fixes, each measured on its own with a heap profiler before
  it was written:
  - **The table is written as it is formatted.** The renderer used to build
    every cell of every row into a `Vec<Vec<String>>`, then the whole output
    into one `String`, then print it — the table held three times over at the
    end of the run. Columns are now sized in one pass and each line written in
    a second, which is how the C does it. 22.95 -> 8.57 MB on its own.
  - **Each process's rows are trimmed after the walk.** A `Vec`'s growth slack
    was kept for the whole run: 13.8 MB of capacity held 5.9 MB of rows.
  - **The socket fields are boxed.** Every row carried a 136-byte `SocketInfo`
    inline, and about one row in eighteen is a socket; `OpenFile` is 192 bytes
    instead of 320.

  Output is byte-identical: all 109 differential cases, and an A/B of the old
  and new binaries over 17,000 rows in every table option and output format.
  The cause the P5 entry gave for this gap — that the C streams rows and this
  port does not — was wrong, and would have sized the fix as a redesign: the C
  gathers every process into `Lproc[]`, sorts it and then prints. The resource
  gate's whole-host ceiling drops from 3.50x to 1.30x; a reverted renderer
  reads 1.92x and fails it.
- **`lsof | head` no longer ends in a panic.** Any closed pipe on stdout —
  `head`, `grep -m1`, quitting `less` — printed
  `failed printing to stdout: Broken pipe (os error 32)` and exited 101,
  because the table went out in one `print!` and `print!` panics on a failed
  write. The C dies of SIGPIPE silently and the shell reports 141; lsof-rs now
  exits 141 and says nothing. Any other write failure (`lsof > file` on a full
  disk) is one line on stderr and exit 1. The kit's skeleton CLI had the same
  defect and is fixed alongside (LESSONS #063).

- **Every "peak RSS" number this project has published was the measuring
  harness's own memory.** The meter was validated against a known 200 MB
  allocation and passed; it reads **8.68 MB for `/bin/true`**, because a fork
  child's RSS is its parent's until it execs and `ru_maxrss` is a high-water
  mark. `posix_spawn` reads 11.3 MB for the same thing. So "RSS 5.4 MB both,
  identical and flat" in `docs/linux-l2-plan.md` §5 measured the Python
  interpreter twice. Re-measured with a 16 KB C meter validated at both ends
  (1.29 MB for `/bin/true`, 207.5 MB for the 200 MB fixture): whole-host RSS is
  **3.41 MB for the C against 4.64 MB for lsof-rs**, a gap that grows to 9.8 vs
  29.1 MB at 1075 processes. §5 carries the correction; the remaining
  whole-host cost is **DIVERGENCES item 30**, open and now ceilinged rather
  than silently drifting — closed later in this release; see "Whole-host peak
  memory" above. LESSONS #061.

- **`-X`, `-x`, `-e`, `-N` and `-Z`** (P4 of `docs/linux-l2-plan.md`;
  DIVERGENCES items 25–29). The plan called these "the small options" and every
  one was larger than that — two were live defects rather than missing
  features.
  - **Windows blast radius, measured on the runner, not assumed.** None of the
    five has a backend behind it there. The smoke suite now pins what does
    hold on every platform — the argument contracts (`-x` without `+d`, `-e`
    without a path, `-X -i`) and the `-Z` gate's `limited to SELinux` line,
    which the empty Windows mount table makes deterministic — plus `-N -V` as
    a failed search item. Found because the suite's `unknown-option-errors`
    case had used `-Z` as its "unknown letter" and went red on the first
    Windows run after P4 gave `-Z` a gate: a rejection test pinned to a letter
    expires the day the letter is implemented. Re-pointed at `-y`.
  - **`-X` does not skip TCP and UDP files.** It degrades them to
    `sock … can't identify protocol (-X specified)`, suppressing the *lookup*
    and not the row. It gates `tcp`/`tcp6`/`udp`/`udp6`/`raw6` and, measured,
    **not** `/proc/net/{raw,packet,unix}` — an asymmetry that is the C's own
    and is reproduced. `-X -i` is fatal, as in the C.
  - **`-x` is the switch for a `+d`/`+D` rule this port had backwards.** The C
    skips a symbolic link in a directory expansion unless `-x`/`-x l`, and
    skips an entry on another file system unless `-x`/`-x f`. lsof-rs followed
    every link, so `+d DIR` selected files that only a link inside DIR pointed
    at. **`+d` had been over-selecting since the path work landed.**
  - **`-e <fs>` means do not `stat`.** The exempted row keeps its name, flags
    and offset and loses its access letter, TYPE, DEVICE, size, inode and link
    count, gaining ` (-e <fs>)` — which lands part of the `UNKN*` debt.
  - **`-N` is a search item**, like `-i`: it ORs with other selecters and the
    run exits 1 unless an NFS file was located. Its positive path has no oracle
    on any host available here, and `DIVERGENCES.md` says so rather than
    implying coverage.
  - **`-Z`'s gate** matches — `is_selinux_enabled()` is a *mounted*-selinuxfs
    test, not a `/sys/fs/selinux` presence test. The CONTEXT column is
    deliberately **not** implemented: its position among the process columns
    cannot be observed on any host here, and a guessed layout fails silently.
    lsof-rs refuses loudly instead.

  Differential 95 → **107** cases. `opt:X`'s coverage waiver was also wrong
  from birth — its reason described an "epoll bridge", which is not `-X`.
- **AF_PACKET sockets are now `pack` rows** (P3 of `docs/linux-l2-plan.md`;
  DIVERGENCES item 23). `/proc/net/packet` joins the seven tables `net.rs`
  already reads, and the row takes the shape `dsock.c:3622` gives it: the
  **inode** in DEVICE, the **ethernet protocol** in NODE, and `type=SOCK_RAW`
  as the whole NAME, because a packet socket has no address to print. `-F`
  reports the protocol as `P`, never `i`, which is the C's `Lf->inp_ty`
  discriminant.

  The 93-entry protocol table was transcribed from `ethernet_proto_to_str()`
  and then **measured**: a fixture opened one packet socket per protocol, plus
  seven the table does not carry, and all 100 NODE cells matched the C. Three
  behaviours only that sweep would have caught — `ETH_P_LOOPBACK` is truncated
  to **`LOOPBAC`** (`Lf->iproto` is `char[8]`, and the C's own table breaks the
  7-character promise in its comment exactly once), an unnamed protocol prints
  its number in **decimal** from a hex column, and `ETH_P_PPP_MP` puts a
  **space inside the cell**.
- **The kernel's protocol name for a socket resolved through its own namespace**
  (DIVERGENCES item 24) — a latent defect in the item 16 fix, reachable as soon
  as a packet socket could be held in a foreign namespace. The C reads
  `system.sockprotoname`, which names the socket's `struct proto`: `UNIX-STREAM`
  for a stream AF_UNIX socket, `UNIX` for dgram **and seqpacket**, and `PACKET`.
  The fallback had been answering with this port's own `info.protocol`, which
  agrees for TCP and UDP — the only families the netns fixture held — and not
  for these. Now a field of its own, set per family.
- **The Linux backend now runs under miri in CI**, in its **own job**
  (observe-first; it does not block, and `progress.json` stays at `fuzzed`
  until it has consecutive log-verified greens — LESSONS #13). Its own job
  rather than a step, because the first attempt was a `continue-on-error` step
  inside the promoted miri job and the job's 25-minute timeout killed it —
  turning a hard gate from success to **cancelled** on the trial arm's first
  run. `continue-on-error` exempts a step's failure; `timeout-minutes` is a
  job property and crosses that boundary (LESSONS #055). **Three consecutive
  log-verified greens** — `48 passed / 2 ignored` in 2557 s, then `55 / 2` in
  1216 s and `55 / 2` in 1464 s. The last two run the identical suite 20 %
  apart and the first runs *fewer* tests in twice the time, so runner variance
  dominates rather than the suite; locally the same command is ~295 s, the gap
  being ~5700 `/proc` warnings miri prints with a backtrace apiece. The
  60-minute budget is measurement plus ~1.4× headroom over the slowest.
  On those greens **`lsof-backend-linux` moves from `fuzzed` to
  `unsafe_audited`** in `progress.json`, making every crate in the workspace
  sanitizer-covered; the arm keeps `continue-on-error`, because what the greens
  earned is the ledger row and not blocking authority. The job comment that explained its
  absence said the crate "reads live `/proc`, which miri cannot interpose".
  That was false and nothing had tested it: with `-Zmiri-disable-isolation`,
  48 of its 50 tests pass on the pinned nightly. The two that do not are miri
  shim artefacts — `st_rdev` reported as 0, and emulated fds that do not appear
  in the host's `/proc` — and each is now `#[cfg_attr(miri, ignore)]` **at the
  test**, with the measurement that justifies it, and still runs under plain
  `cargo test`.

  The gate was mutated before being trusted: a leaked allocation gives
  `error: memory leaked` and exit 1, and an out-of-bounds read with
  `forbid(unsafe_code)` lifted gives an explicit UB diagnostic and exit 1. The
  leak case is not covered by any other gate here, which corrects this port's
  own earlier claim that miri would add almost nothing to a `forbid`-ed crate.

- **The kit gained a merge resolver for `LESSONS.md` number collisions**
  (`porting-kit/harnesses/lessons/resolve_collision.py`; LESSONS #057). This
  branch met master five times, and each time both sides had appended entries
  under the same numbers. The procedure LESSONS #048 recorded was run by hand
  each time; the fourth run repointed three of four citations to the wrong
  entry with every checker green, because a wrong citation still resolves. The
  resolver rebuilds the merge from git — the side that landed first keeps its
  numbers, the other block is renumbered, and citations are repointed by *line
  provenance*, the one input a reader cannot supply — and refuses what only a
  human can decide. Replayed on this branch's real conflict it first
  **refused**, and was right to: a nine-line paragraph of LESSONS #021 had been
  cut out of its entry by an ordinary edit in this branch's P3 commit and
  carried at the tail of the newest entry through four merges, and a follow-up
  appended to #021 cited the continue-on-error lesson by a number two
  renumberings stale. Both are repaired here. With the paragraph restored, the
  resolver's output was byte-identical to the hand resolution on all four
  files it touched; its self-test survived none of ten verdict mutants. In a
  cherry-pick it also follows entries the fork numbered differently into
  master by title, so a picked commit's citations mean what they meant when
  written (LESSONS #057, follow-up).

- **`check_ledgers.py` gained a fifth ledger, `san-crates`:** every unit
  `progress.json` tracks must be named by a CI step that runs a sanitizer.
  Counting sanitizer jobs answered "is a sanitizer wired up"; the rule is per
  unit, and `lsof-backend-linux` went months uncovered while the old check
  stayed green. Run against this repository without the new miri step, it fails
  and names that crate. Closes the sanitizer half of the LESSONS #21
  follow-up; the fuzz half is still open.


### Added
- **`-H`, human-readable sizes** — the option lsof-rs answered
  `unsupported option` for on **both** platforms, because it was waived in the
  coverage inventory as a "legacy headers toggle on certain dialects". It is
  not: in lsof 4.99.6 it scales the SIZE cell, and the waiver had no
  `platforms` key, so the gate that exists to catch a missing feature excused
  it everywhere.

  The C's `human_readable_size()` (`print.c`) is reproduced exactly, not
  approximated, and three of its rules are counter-intuitive enough to pin by
  name: the divide **truncates before it scales** (`2125328` is `2.0M`), the
  **suffix is chosen before rounding** so a size one byte under a boundary
  prints `1024.0K` rather than `1.0M`, and ties round **half-to-even**
  (`174336` is exactly `170.25` KiB and prints `170.2K`).

  Scope is narrow and deliberate: the SIZE cell only. An offset stays
  `0t<dec>` even under `-o -H`, and `-F` and JSON stay in raw bytes — the C
  leaves both alone, and a machine-readable format that silently emitted
  `1.5M` would be a worse bug than the missing option.

### Changed
- **Four coverage waivers now say something true.** `opt:m`/`opt:M` claimed
  debt this port does not owe (`lsof -m` answers `-m not supported` and `-M`
  is `illegal option character` on this C); `opt:f`/`+f` were still waived as
  needing `/proc/mounts` though they work; `type:EVENTFD`/`SHM`/`UNNM`/`UNSP`
  are unreachable on the Linux dialect rather than deferred; and `type:DEL` is
  done, now covered by the differential. `type:UNKNdel`/`UNKNmem` moved to the
  `UNKN*` entry, where their real cause is.
- `lsof-backend-linux`'s crate docs said **"Phase L1"** and listed five
  shipping features as deferred. They now describe L2 as delivered and name
  what is genuinely left: packet sockets (closeable), netlink (blocked on
  DIVERGENCES 22), the `UNKN*` rows, and `-e`/`-x`/`-X`/`-Z`/`-N`/`-S`/`-b`.
  *[Packet sockets, the `UNKN*` rows, `-e`/`-x`/`-X`/`-N` and `-S`/`-b`
  shipped later in this release, and `-Z` refuses as the C does where SELinux
  is off (its CONTEXT column is DEBT, DIVERGENCES 29); netlink is DIVERGENCES 22 for an unbound socket and 109 for a
  bound one. Kept as written.]*

### Security
- **`lsof-cli` now carries `#![forbid(unsafe_code)]`** — on *both* of its crate
  roots. It never contained an `unsafe` block, but it was the one portable crate
  without the attribute, so nothing stopped one being added. `lsof-core`,
  `lsof-cli` and `lsof-backend-linux` are now uniform; only
  `lsof-backend-windows` has FFI, and its blocks are `// SAFETY`-documented and
  audited in CI.

  A bin and a lib in one package are **two crates** and the attribute does not
  cross between them, so `main.rs` needs its own copy rather than inheriting
  `lib.rs`'s. Proven rather than assumed: with an `unsafe` block added to
  `main.rs` the build is rejected (`error: usage of an unsafe block`), and with
  the same block left in place but `main.rs`'s attribute removed — `lib.rs`'s
  still present — it **compiles clean**. The same mutation against the library
  crate is rejected too.

### Fixed
- **A socket in another network namespace is named** (`DIVERGENCES.md` #16):
  `sock  0,9  0t0  <inode>  protocol: TCP` rather than
  `SOCK  0,9  0  <inode>  socket:[<inode>]` — three cells, all of them wrong
  before. lsof-rs reads the owning process's own `/proc/<pid>/net/*`, cached by
  namespace (and a pid cache so one process costs one `readlink`), and takes the
  **protocol name only**: the C shows no address here, and matching it is the
  contract.

  The ledger entry's stated cause was wrong — it said the C reads
  `/proc/<pid>/net/*` and framed the fix as a cost-model change. The C reads the
  `system.sockprotoname` extended attribute instead. Measured cost of the real
  fix: **+1.0 ms** on `lsof -i` and **+0.8 ms** whole-host on a two-namespace
  host, nothing where every socket resolves locally, RSS unchanged.

- **`-i` is a search item.** `main.c` holds `Fnet` at 1 until some listed row is
  an Internet file, and ends with a search failure if it never rises — so
  `lsof -a -i -p 1` exits **1** (`-V`: `no Internet files located`) even though
  pid 1 exists. lsof-rs exited 0. `-U` has no equivalent rule.

- **`-Q` mutes the exit status, not just the message** (`DIVERGENCES.md` #19's
  sweep). The C clears `ErrStat` and never sets `LSOF_SEARCH_FAILURE` under
  `-Q`, so `lsof -Q /nope`, `lsof -Q /an/unopened/file` and
  `lsof -Q -p 999999` all exit **0**. lsof-rs suppressed the message alone and
  still exited 1 — the half that `if lsof -Q …; then` actually branches on.

- **An unstattable path argument aborts the run when no argument survives**
  (`DIVERGENCES.md` #19). `ck_file_arg` reports the errno, drops the argument,
  and returns non-zero only when nothing was left; `main.c` answers that with
  `Error()`, before any listing. So `lsof -p 123 /nope` prints **nothing** — the
  `-p` never gets its turn. `lsof /a/real/file /nope` still prints the real
  file's rows and exits 1, which lsof-rs already matched; the ledger entry had
  said the failure was fatal full stop, and it is not.

  lsof-rs now also prints the message the C prints —
  `lsof: status error on <path>: <errno>` — having previously failed silently,
  and warns on an unstattable `+d`/`+D` directory
  (`lsof: WARNING: can't stat(<dir>): <errno>`) instead of letting a typo'd path
  look like an empty directory.

- **`-V` "not located" lines go to stdout, in the C's words.** Every one of them
  in `main.c` is a `printf`: `lsof: no file use located: <path>`,
  `lsof: process ID not located: <pid>`. lsof-rs wrote its own wording to
  stderr, so a consumer redirecting stdout got the table and none of the
  explanation.

### Verification
- **The skipped-fixture path no longer cries wolf, and now has a test.** The
  first CI run's differential log read
  `linux_diff: INFRA: fixture J(netns) exited early (rc=1)` before its SKIP
  line — and `INFRA` is this harness's word for "exit 2, something is broken",
  so a perfectly green run looked like a breakage. An optional fixture now
  raises `FixtureUnavailable` instead.

  Exercising that path locally, with a deliberately broken `unshare`, found a
  real bug in the handler I had just written: `except (…) as e` **shadowed
  fixture E**, and Python unbinds the exception name at the end of the block,
  so the next line died with `UnboundLocalError` — on the failure path only,
  which is the path CI actually takes. The self-test now covers it (13 checks).

- **miri caught an over-strong invariant in this PR's own test — the fifth of
  that shape here.** `errno_text_drops_the_rust_suffix` asserted its result
  never *contains* `os error`. Under miri that is false through no fault of the
  code: miri's `strerror` shim already ends the message with `(os error 2)`,
  `Display` appends a second, and stripping exactly one — which is the rule,
  the same "one, never greedily" the `/proc/maps` ` (deleted)` marker follows —
  leaves one behind. The test now pins the transformation with constructed
  strings (portable, and including the doubled case) and asks the live error
  only whether the suffix `Display` added is gone. Verified failing, then
  passing, under miri locally.

- **The Windows unsafe layer is under AddressSanitizer** — the last of the
  playbook's four exit criteria this port had never executed. miri covers the
  `forbid(unsafe_code)` crates; the ~150 `unsafe` blocks in the Windows backend,
  every one an FFI call with a hand-sized buffer, had never been under a
  sanitizer at all.

  The job **carries its own proof**. A sanitizer that finds nothing looks
  exactly like one that never instrumented anything — a mistyped `RUSTFLAGS`, a
  missing `--target`, an ASan runtime DLL that did not load, and the job goes
  green having checked nothing. That is how the kit's sanitizer gate came to be
  "declared but never run" here in the first place (LESSONS #019). So the first
  step runs `tests/asan_canary.rs`, which reads one byte past a heap
  allocation, and **requires** an `AddressSanitizer` diagnostic; if the canary
  survives, the job fails before reporting anything about the real code.

  It landed **observe-first** and is now a **hard gate**, promoted on the kit's
  rule (LESSONS #13) after three green runs read from the step log — PR #77's
  heads `a29e4ff`, `0965875` and `e506b1a`, each showing
  `AddressSanitizer: heap-buffer-overflow` on the canary, then
  `canary caught: ASan is live.`, then the real suite `10 passed`.
  `CANARY SURVIVED` appeared in none of them.

  Reading the log rather than the job status matters on this job specifically:
  its status is green in both the working case and the
  silently-not-instrumenting case, which is why the canary exists and why the
  promotion could not have been taken from the status alone. Unlike the miri
  job, this one could not be validated locally first — there is no Windows
  here — so those runs are the only evidence there has ever been that it works.

- **The Windows backend has a fuzz target at last, and its progress row is
  `unsafe_audited`.** The promotion above first landed with the row stuck at
  `differential`, because the gate order is ported → differential → **fuzzed**
  → sanitized → unsafe_audited and `fuzzed` had never run for that crate: no
  target imported it, and unlike `lsof-backend-linux` it exposed no `fuzz_api`.
  That was the gap LESSONS #21 exists to prevent — its rule is the six-gate
  loop *per backend crate* — and `check_ledgers.py` counted nine targets and
  reported the ledger `present` the whole time. Counting artifacts is not
  covering the crates they are artifacts of.

  `crate::names` now holds the crate's whole text-parsing surface —
  `device_to_dos`, `drive_of`, `normalize_final`, `pipe_display`,
  `win_type_to_filetype`, `short_type_code`, `wide_to_string` — in portable
  safe Rust, **deliberately not `cfg(windows)`**, because `cargo fuzz` runs on
  Linux and none of it needs Windows. The new `windows_names` target drives all
  seven: 10M runs clean, plus 2.35M in the full-suite pass at CI's own budget.
  Their unit tests now run on every platform rather than only the Windows job —
  `cargo test` on Linux went from 0 tests in this crate to 8.

  Every step of the row is a green CI gate: the Windows socket differential and
  the 65-case smoke suite; `windows_names` in the fuzz job; `asan-windows`,
  canary-verified; and `audit_unsafe.py` over the crate — 139 unsafe blocks,
  139 documented.

  The fuzzer refuted the **target's own** assertions twice in its first minute,
  before saying anything about the crate: a `text[..len/2]` slice that panics
  mid-code-point, and a `device_to_dos` invariant written against the first map
  entry when the second one matched. Sixth over-strong invariant on this
  project (LESSONS #26), and the first a machine caught before a human did.

- **Fixture J: a listener in its own network namespace**, the first fixture
  whose sockets the caller's `/proc/net` cannot see. `unshare --net` needs
  `CAP_SYS_ADMIN`, so the harness **skips** its three cases where that is
  unavailable rather than failing — a missing capability is neither a divergence
  nor a broken harness. Five mutants, every case killed by at least one, two of
  them by exactly one (including a mutant that prints the address the namespace
  table reveals, which the C does not show).

- **Fifteen differential cases for the search-item contract — and the first
  `-V` or `-Q` in any case at all.** The suite had 69 cases and exercised
  neither option. Seven mutants; every new case is killed by at least one, two
  of them by exactly one.

  Two cases had to be rewritten before any mutant could kill them.
  `all-paths-unstattable` began as `lsof {NOPE} {NOPE}x` — with no other
  selector, "every path is bad" prints nothing whether or not the run aborts, so
  it could not fail; `-p {A}` gave it something to lose. And
  `plus-d-supplies-a-surviving-item` began by naming `{ADIR}`, where the C
  dropped four entry rows — then ledgered as a defect, item 20, and found on
  2026-10-04 to be item 12: the C reads `+d` and DIR after a file name as two
  more file names — so it was measuring that rather than the abort rule.

- **The `proc_maps` fuzz target was accusing a correct parser.** It asserted no
  parsed path ever ends with ` (deleted)`, and fired on a ` (deleted) (deleted)`
  input — but that shape is real, not adversarial: a file genuinely named
  `lib (deleted)`, unlinked while mapped, reads back from the kernel as
  `…/lib (deleted) (deleted)`, measured on a live process. The C strips exactly
  one marker (`dproc.c`: a single NUL store, not a loop), the parser strips
  exactly one, and both binaries print `…/lib (deleted)` for the `DEL` row. The
  assertion now checks the pairing that is actually true — the marker survives
  only when the parser reports having stripped one — and a unit test pins the
  three cases (doubled, single, and a live file merely ending that way) against
  mutants that strip greedily or not at all. The target's own header comment had
  named this hazard in so many words; the assertion below it contradicted it.

- **A multi-threaded differential fixture, and the nine `-K` cases it makes
  possible.** No fixture in the suite had a second thread, so removing thread
  listing entirely left the other 56 cases green — the same shape as the
  COMMAND-width cap before fixture H. Fixture I is a `python3` with two
  `prctl(PR_SET_NAME)` threads, so `TASKCMD` shows something that differs from
  `COMMAND` and a column echoing the command still fails.

  Ten mutants were run against the new cases and every case is killed by at
  least one, including two that kill exactly one case each — "tasks omit `mem`
  rows" and "seed the TASKCMD width from 0" — so neither case is redundant with
  its neighbours. Two of the mutants killed cases that had been passing
  accidentally, which is how the `-K` argument bugs below were found at all.

  The fixture's own first draft was the same kind of hollow: both its threads
  were named `worker1`/`worker2`, seven characters, which is also what the
  `COMMAND` column sizes to — so a TASKCMD cut against the wrong column printed
  the right answer. The names are lopsided now (`taskname-long-1` and `t2`).

  And so was the Windows smoke case, which had asserted only that `THRD` appears
  under `-K`. A thread HANDLE is an ordinary handle-table entry and the
  all-handle scan types it `THRD` as well, so that case passed with `-K` deleted
  — a real Windows runner is what exposed it. The three `-K` cases now key on
  the FD cell `task`, which only the task path produces, and a golden test
  renders a task row beside a thread handle so the discriminator is checked on
  every push from a platform that cannot run the smoke suite.

- **The C-flaw scan is triaged** — the kit gate that had stood as "127 findings,
  UNTRIAGED" through three releases. Outcome: **no exploitable finding in the
  code this port mirrors.** 128 of 224 findings are in code lsof-rs can never
  execute (other dialects, or `lib/` files that compile to *empty* on Linux —
  checked by object size and symbol count, not by reading `#ifdef`s). Of the 94
  live, `int-overflow-mul` has **zero** with runtime size math, the four
  `unbounded-copy` hits are allocate-then-copy or an explicit reservation, and
  the two real non-literal formats are built at startup from compile-time
  constants. Full table in `DIVERGENCES.md`.

- **The scanner's own self-test is now a CI gate.** Four of the gates in the
  Linux job are porting-kit harnesses, but nothing ran the flaw scanner's
  `--self-test`, so its rules — including the negatives — were unverified; and
  `porting-kit/harnesses/**` was not in the workflow's path filter at all, so
  editing a harness ran nothing. Both fixed. This is the same "declared but
  never run" shape the ledger exists to catch.

- **Two scanner defects, fixed in the kit.** `scan_c_flaws.py` matched inside
  *trailing* comments, so `/* … stat(2) … */` counted as a TOCTOU finding — 20
  of 47 live hits here, and 97 → 65 tree-wide once comments are blanked. And it
  had no rule for the defect the differential found by hand, so a new
  **`signed-char-compare`** rule (CWE-195) flags a `char` compared with a
  numeric literal without an `(unsigned char)` cast. It catches lsof's
  `safestrlen()` — the C-DEFECT already ledgered — plus one latent instance of
  the same shape in the C's JSON writer that is not reachable with a high byte.
  Both rules are pinned by self-test cases, negatives included.


### Added
- **Threads are listed the way the C decides to** (`DIVERGENCES.md` #18), with
  the `TID` and `TASKCMD` columns and the `-F` `K`/`M` fields that go with them.
  A Linux task is a **process entry of its own** — `CLONE_FS`/`CLONE_FILES` are
  optional, so a thread can hold its own cwd, root and fd table — and lsof
  repeats the whole file set for each. On a two-thread fixture that is 22 rows
  against 8, or 49 against 17 with `mem` rows included.

  **Breaking for a bare `lsof` on Linux**, deliberately: the C lists tasks
  whenever *nothing at all* is selected, and lsof-rs now does too. Any selector
  (`-p`, `-u`, `-c`, `-i`, `-d`, a path) suppresses them again, columns
  included; `-K` forces them on, `-K i` off. Windows is narrower on purpose —
  `-K` stays opt-in there, since a `THRD` row holds no file and a bare run
  would otherwise gain one contentless row per thread.

- **`-f` and `+f`**: force a path argument to be read as a plain file (`-f`) or
  as a file system (`+f`). `+f` also accepts a mount source that is not a block
  device, and complains and exits 1 for an argument that names no mount.

### Fixed
- **TASKCMD is sized and cut by its own column, not COMMAND's.** `print.c` keeps
  `TaskCmdColW` separate from `CmdColW` — seeded from `strlen("TASKCMD")`, grown
  over the task names, each capped by `+c` — so a `python3` with a 22-character
  escaped thread name prints all 22 under `+c 0`. lsof-rs reused the COMMAND
  width and printed six. Found by naming a thread with control characters, which
  a thread can do to itself through `prctl(PR_SET_NAME)`: the escaping held (no
  raw `ESC` reaches the terminal), the column width did not.

- **`-K` takes the next word whatever it is, and compares it case-insensitively.**
  It had been read as "take the next word only if it is exactly `i`". The C
  (`main.c` case `'K'`) pushes the token back only when it opens an option, so
  `lsof -K /var/log` is a usage error — lsof-rs had left the path as a *name* to
  look up and the bare `-K` then listed every task on the host. `-K I` was
  rejected outright; the C uses `strcasecmp`. Neither was visible to the obvious
  test: `-K x` passed for the wrong reason, since `x` matches nothing and the
  accidental exit 1 looked correct.

- **Naming a mount point selects every open file on that filesystem**
  (`DIVERGENCES.md` #15) — `lsof /proc` listed 9 rows from the C and 0 here.
  The rule is one line of the C (`s->dev == Lf->dev`); what made it debt was
  that lsof-rs had nowhere to keep a row's *filesystem* device, since the
  DEVICE cell is `st_rdev` for a device node. `OpenFile::fs_device` landed with
  the `-F` work, so the comparison now has both halves.

  A **block-device mount source** names its filesystem too, so `lsof /dev/vda`
  means the root filesystem rather than the device node. One argument can name
  several mounts (`+f -- tmpfs` names all of them) and each is its own search
  item, so a run that finds files on one and nothing on the others prints rows
  *and* exits 1. `+d`/`+D` are unaffected: they are directory expansions, so
  `+d /` is still one level of `/`.

- **A path argument no longer falls back to name-prefix matching on Linux.**
  Selection chose between identity and name matching on whether any identity had
  been resolved — and a file-system argument resolves none, so `lsof /` matched
  every absolute path and reported files on other filesystems. The backend now
  states whether it identifies paths (`Backend::identifies_paths`) instead of
  having it inferred. The name fallback remains for Windows, which is the only
  platform that needs it.

- **A `\777` in `/proc/self/mounts` no longer panics.** The kernel escapes
  space, tab, newline and backslash as `\OOO`; three octal digits reach 511 and
  the decoder computed the byte in a `u8`. It now masks to a byte exactly as the
  C does. Found by the new `proc_mounts` fuzz target on its first run — a mount
  source is attacker-influenced on any host where users may mount.

- **`-T` selects rather than adds, and its annotation is one group**
  (`DIVERGENCES.md` items 1 and 2). The C keeps one bitset and `-T<letters>`
  **zeroes it** before ORing the letters in, so `-T q` is the queues *instead
  of* the state. The annotation is a single parenthesised, space-separated
  group in `print_tcptpi()`'s own order — `(LISTEN QR=0 QS=0)`, not
  `(LISTEN) (QR=0) (QS=0)` — and the order of the letters never reaches it.

  **Breaking for anyone parsing the table's NAME column**, deliberately, on
  both platforms. Four more `-T` rules came out of the same sweep:

  * a bare **`-T` annotates nothing** — it is how lsof is told to stop, not
    "`-T` with defaults" — and **`+T`** restores the state-only default. `+T`
    was rejected outright before.
  * **`-T` takes a value**, so `lsof -T q` with a space works. It used to read
    `q` as a filename and exit 1.
  * **`-T w` is a hard error on Linux**: the C compiles its letter list per
    dialect and `HASTCPTPIW` is undefined there. It stays valid on Windows,
    which reads the window from EStats.
  * **`f` is the socket's options** (`SO=…`), not "follow" as the parser had it.

  `-J` / `-j` are unchanged: JSON stays the full structured dump.

- **The COMMAND column defaults to 9 characters** (`DIVERGENCES.md` item 3),
  the C's `CMDL`; lsof-rs printed the whole name. `+c` turned out to carry two
  more rules, both measured:

  * `+c` caps each row's **contribution to the column width**, and the cut then
    happens at that width — which is never narrower than the `COMMAND` header.
    So **`+c 5` still prints seven characters**; lsof-rs cut at five. No test
    had used a `+c` below the header width.
  * `+c` wider than the longest command name the system can report is an
    **error** (`MAXSYSCMDL`, 15 on Linux). Windows has no such ceiling and
    keeps accepting.

  `+c 0` remains "no cap", as in the C.

### Changed
- `render::table::render` now takes a `TableOpts` struct instead of six
  positional `bool`/`Option` arguments. Adding the `-T` selection would have
  made it eight positional parameters, where transposing two compiles and
  silently renders the wrong table.
- `Selection::tcp_info` and `Selection::command_width` gained types that can
  say "unspecified" without overloading `None`: a bare `-T` and no `-T` are
  different answers, as are `+c 0` and no `+c`.

- **`-F` now emits the C's whole field set, in the C's order** (`DIVERGENCES.md`
  items 5 and 11). `-F` is lsof's scripting format — everything that consumes
  lsof programmatically parses this — so a missing field or a reordered stream
  is a broken script, not a cosmetic difference. Bare `-F` now matches the C
  byte-for-byte on every fixture. Found by sweeping every field letter against
  the oracle rather than by reading `print.c`; six of the eight would have
  survived a careful read.

  **Breaking for `-F` consumers, deliberately.** Three of the changes are
  visible on Windows too: the `f` fd marker is emitted only when it is selected
  (`-Fcn` yields `p c n`, not `p c f n` — Lsof.8: only `p` is "always
  selected"); `a` and `l` are emitted **empty** rather than omitted, so every
  file record has the same shape; and a socket's state has moved out of the `n`
  (name) field into its own `TST=` token, where the C keeps it.

  The rest: six fields were missing outright — `g` (pgid), `u` (uid), `G` (file
  flags), `l` (lock), `D` (device number in hex) and the empty `a`/`l` values;
  the field order was wrong (the `T` tokens belong **after** the name, because
  `print.c` calls `print_tcptpi()` once `printname()` has run); `-F0` replaced
  the last field's NUL with the set-closing NL instead of appending it, which
  breaks the one thing `-F0` exists for; `i` and `P` are one cell under two
  names and an **AF_UNIX** socket takes the inode branch, not the protocol one;
  and UDP carried neither its queues nor its state.

  Two backend bugs came out with it, both visible in the plain table: an
  AF_UNIX socket in the common `SS_UNCONNECTED` state showed no state at all,
  and a socket's state was being reported **twice** in the NAME cell on
  Windows — once from the name the backend built, once from the renderer's
  suffix.

  `D` is the **filesystem** device, not the DEVICE cell: for `/dev/null` the C
  prints the devtmpfs the node lives on, not the `1,3` the column shows. The
  model carries both. Selecting a field also switches on the collection it
  needs, as the C's field table does (`store.c`), which is why bare `-F` prints
  `TQR=`/`TQS=` with no `-T`.

- **A path argument now matches the file it names, not a name prefix**
  (`DIVERGENCES.md` #14). lsof matches by the file's `(device, inode)`, and
  `+d` (one directory level) is not `+D` (the tree); lsof-rs had a single
  lowercased string-prefix match doing all three jobs, so it was wrong in both
  directions. Measured against the C: querying a file through a **hard link**
  found nothing where the C finds the fd; naming a **directory** dragged in
  every file beneath it, and naming a directory nobody had open still produced
  rows; `+d` and `+D` both returned only the directory itself. All six cases
  now match the C, exit codes included. Inventing rows was the worse half — it
  answers a question the user did not ask.

  The `Backend` trait gains `identify_path`, returning a path's `(DEVICE,
  NODE)` **rendered exactly as that backend renders a row**, so selection is an
  equality test and the formatting stays with the code that produces it. A
  backend that returns `None` falls back to comparing names, which is what
  Windows still does — unchanged there, except that `+d` now stops at one level
  rather than silently behaving like `+D`.

  Two details cost a round each. The identity has to be the **DEVICE cell**,
  not `st_dev`: a row shows `st_rdev` for a device node, so an `identify_path`
  returning `st_dev` made `lsof /dev/null` find the row and then report it as an
  unlocated search item, exiting 1. And **every expanded entry is a search
  item** — `+d dir` exits 0 when all its entries are open and 1 when one is not,
  which a single unopened file flips. *[The first detail was wrong, corrected
  2026-10-09 (DIVERGENCES 101): it failed because rows had no `st_dev` then;
  the identity is now `st_dev` and the inode (`FileId`). Kept as written.]*

### Added
- **Linux phase L2, three of its four parts** — each verified against the C
  built from this tree, each with its own differential fixture.
  - **`mem` and `DEL` rows from `/proc/<pid>/maps`.** A mapping keeps a file
    open exactly as an fd does, and a dozen rows per process were simply
    missing. One row per *distinct file*, identified by the `(device, inode)`
    pair and not the path, in maps order, between `txt` and the numbered fds;
    SIZE is the file's size, not the mapping's length. A mapping whose file was
    **deleted** is not a `mem` row at all but a new `FdType::Deleted` (`DEL`)
    row — the one `lsof | grep DEL` looks for after a package upgrade — with
    device and inode from the maps line and SIZE blank. That cost a wrong first
    conclusion: `lsof -d mem` showed nothing for a deleted mapping, which read
    as "the C skips it" until the unfiltered run showed it under a different FD.
    Retires the `files-mem-rows` ledger entry.
  - **The lock character on the FD cell** (`3uW`), from `/proc/locks`, closing
    `DIVERGENCES.md` #7 on Linux. Two details would each have produced a *wrong*
    lock character, which is worse than none: a line beginning `N: -> ` is a
    process **blocked waiting**, not holding, and an `OFDLCK` line reports pid
    `-1` because the lock belongs to the open file description. Windows still
    shows none — nothing in user mode enumerates another process's locks.
  - **Named anonymous-inode kinds**, closing #8. `a_inode` as the TYPE, and the
    kind as the NAME with an identity substituted for the three kinds that have
    one: `[eventpoll:4,6]` (the watched fds, sorted — `fdinfo` lists them
    most-recent-first), `[eventfd:6]` (`eventfd-id`, *not* the count and not the
    fd number), `[pidfd:N]`. `inotify` and the rest print their bare kind.
- Two fuzz targets for the new parsers, `proc_maps` and `proc_locks`, per the
  kit's one-per-text-parser rule. `proc_locks` earned its place on its first
  run: the inode was validated as a number but stored as the *text* read, and
  Rust's integer parser accepts a leading `+`, so an inode written `+7` was
  keyed `"+7"` and could never match a row whose node is `"7"` — a lock
  silently missed where the C, which keys on the number, finds it.
- Three new differential fixtures (mapped files, locks, anonymous inodes) and
  six cases; 26 cases over seven fixtures, 0 unexplained divergences.

### Known, measured, not yet changed
*All fixed later in this release: see "A path argument now matches the file it
names", "Naming a mount point…" and "A socket in another network namespace is
named". Kept as written.*
- `DIVERGENCES.md` **#14/#15**: lsof matches a **path argument by device and
  inode**, not by name — which is also why naming a mount point selects
  everything on that filesystem. lsof-rs matches by lowercased string prefix, so
  it **misses** a file queried through a hard link and **over-reports** anything
  whose name merely starts with the query (`lsof /proc` picks up an AF_UNIX
  socket bound at `/proc/self/fd/17/sock`). Over-reporting is the worse half.
  Fixing it means carrying the query path's device and inode into the core, so
  it changes Windows too — its own change, not a backend phase.
- `DIVERGENCES.md` **#16**: a socket in another network namespace. The C reads
  the target's own `/proc/<pid>/net/*` and gets as far as `sock` /
  `protocol: TCP`; lsof-rs reads `/proc/net/*` once, which is this namespace's
  view, and leaves `SOCK` / `socket:[N]`.

### Changed
- **Selection now follows lsof's OR rule** (`DIVERGENCES.md` #4, the largest
  behavioural gap left, and it changes Windows output too). lsof ORs its list
  options unless `-a` ANDs them; lsof-rs ORed the *process* selectors but
  applied every *file-level* one (`-i`, `-d`, `-U`, `+L`, paths)
  unconditionally, so `lsof -d ^mem -p PID` listed one process where the C
  lists the whole host. **If you relied on the old behaviour, add `-a`** — which
  is what the same command has always required of the C.

  `lsof-core` now models the C's actual rule, which is a set membership test
  rather than a chain of filters (`lib/proc.c:is_file_sel`, seven lines). Each
  list option is a *kind* (`SelKinds`, the C's `SEL*` bits); every file carries
  the set of kinds it matched, starting from the set its **process** matched
  and adding the file-level kinds it matches itself. Without `-a` a non-empty
  set lists the file; with `-a` the set must contain every specified kind. Four
  things fell out of measuring that against the C rather than reading it: a
  `-d ^mem` **exclusion is an inclusion** of everything it does not name, so on
  its own it selects the whole system; `-s` is **not** a list option (the C has
  no bit for socket state, so it can only veto); a process failing its *only*
  process selector is dropped, while one failing *one of several* is still
  walked so its files can match; and, the case that proves the model,
  `-d ^mem -p PID` without `-a` still shows that PID's `mem` rows, because they
  inherit the PID match even though the fd selector excluded them.
- **`-u ^name` and `-c ^name` are negations, and now behave like it.** They
  were parsed as literal names, so `lsof -u ^root` matched an account called
  "^root" and printed nothing where the C prints every non-root row — a wrong
  answer, not a missing feature. Lsof.8 is explicit that a negation "is neither
  ANDed nor ORed with other selections; it is applied before all other
  selections and absolutely excludes the listing of the files of the process",
  and the C bears that out: `-c ^sleep -p <a sleep's pid>` prints nothing with
  or without `-a`, though `-p` names that very process. A negation is therefore
  not a `SelKinds` kind at all — it cannot select, only veto, and it outranks
  everything that can. An excluded process also stops counting as a located
  `-p` search item, so lsof-rs exits 1 there. The C exits 1 too, but because
  it never marks a `-c ^` value as found (DIVERGENCES 13), and its `-V` names
  the command where lsof-rs names the pid. Two differential cases pin it.
- `Selection::selects_process`, the predicate backends use to skip work, had to
  change with it: under the OR rule a file selector can select a file of a
  process matching no process selector, so a backend may only skip when no file
  selector was given, or under `-a`. Skipping wrongly would have silently
  under-reported instead of failing.
- The Windows smoke suite gains `-a` on the seven cases that combined a file
  selector with a process selector and meant the intersection. One of them
  (`-d cwd -p PID` asserting no `REG` rows) would have failed outright; the
  other six would have kept passing for the wrong reason, which is worse.

### Security
- **Control characters in COMMAND, NAME and USER are escaped before they reach
  the terminal, on both platforms** (DIVERGENCES.md #10, found by the
  `proc_status` fuzz target). A process names itself and anyone can name a
  file, so both cells are text a local user chooses; lsof-rs printed them
  raw, and a process called `h\x1b[2J` cleared the screen of whoever ran it.
  `lsof-core` now has `render::escape`, a port of the C's `safestrprt()` /
  `safestrprtn()` / `safepup()`: `\b \f \n \r \t` by name, `^X` for the other
  C0 controls, `\x7f` for DEL, the space as `\x20` in COMMAND only (the column
  still splits on whitespace), and — following the C's two printers exactly —
  COMMAND always pure ASCII (`\xc3\xa9` for é) while NAME and `-F` values keep
  printable Unicode and hex-escape only what `iswprint()` rejects (the C1
  controls, U+2028/U+2029). `-J`/`-j`, which already escaped the C0 range,
  now escape DEL, the C1 block and U+2028/U+2029 too. Nothing is allocated
  when nothing needs escaping. Two deliberate differences from the C, both
  safer: the backslash is escaped on Unix but stays the path separator on
  Windows (`C:\Windows`, not `C:\\Windows`), and USER is escaped although the
  C prints it raw. Checked against the C oracle byte for byte by six new
  differential cases on three hostile fixtures, pinned by golden tests, and
  fuzzed by the new `render_escape` target (both styles; no control character
  in any output, COMMAND ASCII and whitespace-free, `+c` never splits an
  escape).
- The Linux backend un-escapes the kernel's `\n` and `\\` in
  `/proc/<pid>/status` so the model carries the raw comm the C reads from
  `stat`; left encoded, one backslash in a name would have printed as four.
  The comm's own whitespace is now kept (a trailing space is legal and the C
  shows it as `\x20`).

### Fixed
- **`+c 0` is no cap.** Lsof.8: "If w is zero (0), all command characters are
  printed"; lsof-rs read it as a width of zero and printed an empty COMMAND
  column.

### Added
- **The differential proves the OR rule with a deterministic pair**,
  `or-semantics-path-or-inet` and `or-semantics-path-and-inet` (20 cases now,
  from 19). Each ORs two selectors that name exactly one fixture apiece — a
  path only fixture A holds, and fixture B's TCP listener, whose ephemeral port
  the harness now publishes — so the union is two rows and nothing on the host
  can drift into it. They replace `files-or-semantics-no-a`, which ran a
  whole-host command and therefore **could never be gated**: each binary lists
  *itself* under a pid that differs every run, so two consecutive runs of the C
  do not match each other. Neither new case uses a process selector, on
  purpose: a process selector makes its process "primarily selected" and every
  one of its files then inherits that match, `mem` rows included, so such a
  case would measure the L2 mem-row debt instead of the rule.
- `DIVERGENCES.md` #13: the C exits **1** from a successful `lsof -c ^name`
  listing but **0** from `lsof -u ^name`, an asymmetry between two options its
  own manual describes identically. Recorded as a C-DEFECT and not reproduced.
- `DIVERGENCES.md` #12, found while writing those cases: **lsof stops option
  parsing at the first non-option argument**, so `lsof FILE -iTCP:N` reads
  `-iTCP:N` as a second *filename* and exits 1; lsof-rs permutes. Recorded
  rather than changed, since matching the C would break command lines that work
  today.
- **The differential's hostile-name fixtures** — fixture A gains a file on fd
  4 whose name holds an ANSI colour sequence, CR, TAB, a space, a backslash,
  DEL, é and U+009B; fixtures C and D are sleepers whose *comm* is hostile
  (ASCII-only, then with é and U+009B), exec'd through a symlink so the kernel
  itself sets the name. 19 cases now (from 13), run under a pinned
  `LC_ALL=C.UTF-8` because the C's escaping is locale-dependent; a runner
  without that locale is an infra exit, not a verdict. One case is ledgered as
  the first **`C-DEFECT`**: the C's `safestrlen()` compares a signed `char`
  with `0x20`, sizes every byte ≥ 0x80 as 2 columns where it prints 4, and
  then truncates its own COMMAND to the undersized width — `+c 0` loses the
  end of a non-ASCII command. lsof-rs does not reproduce it. Also recorded:
  the C emits the `-F` `f` marker only when selected (#11, a decision).
- **Fuzz targets for every Linux-backend text parser** — `proc_net`
  (`/proc/net/{tcp,tcp6,udp,udp6,raw,raw6,unix}` tables and the address, state,
  queue and field decoders under them), `proc_status` (`/proc/<pid>/status`,
  whose `Name:` an unprivileged local process sets outright), `proc_fdinfo`
  (`flags:`/`pos:` and the magic-link NAME mapping) and `passwd`
  (`/etc/passwd`, the libc-free `getpwuid`). Each parser was split into a
  `read → parse(&str)` pair so the exact code path the backend runs on
  kernel-supplied text can be driven with arbitrary bytes; the pure halves are
  exposed to the fuzz crate through a `fuzzing` cargo feature the CLI never
  enables. Both CI fuzz jobs now loop over `cargo fuzz list`, so a target added
  to `fuzz/Cargo.toml` is gated on every PR and soaked nightly without editing
  a workflow — a target that exists but is not run is the LESSONS #019 failure
  again. Before this, the backend's seven parsers had no fuzz target
  (LESSONS #021); the argv parser was the only one.
- **Linux backend phase L3 — the C-vs-Rust differential as a CI gate**
  (`differential/linux_diff.py`, `linux-matrix.toml`, `DIVERGENCES.md`). Mode 1
  of the porting kit's differential, the one Windows structurally cannot have:
  the C `lsof` built from **this tree** (4.99.6 — not apt's older package,
  which would let the harness manufacture divergences that are not the port's)
  and lsof-rs, run against the same self-owned fixture process at the same
  instant and diffed through the kit's `diff_run.py`. Two fixtures: a sleeper
  holding a regular file, a directory and a FIFO; a process holding a TCP
  listener, a UDP socket and an AF_UNIX listener. 13 cases, every one carrying
  `-a` (see Fixed/Known below for why); a hard gate on every Linux CI run from
  its first — it is not CI-only, so it was run end to end before the job was
  written: 9 MATCH, 4 DIVERGE(ledgered), 0 unexplained. Three-way exit so a
  broken harness cannot read as a port bug. The wrapper adds nothing to the
  comparison; normalization and the ledger are the kit's.
- **`DIVERGENCES.md`**, the kit's intentional-divergence ledger, which the
  retrospective found this port had reached 1.0 without. It carries the four
  ledgered cases with the phase or decision that closes each, the record of
  what the gate found, and the C-flaw scan's 127 findings marked — honestly —
  as untriaged. *[Triaged later in this release: DIVERGENCES, "The C-flaw scan
  — triaged". Kept as written.]*
- **Linux backend** (`lsof-backend-linux`), phases **L0** and **L1**.
  Dependency-free and `#![forbid(unsafe_code)]` — `/proc` is a filesystem, so
  no FFI is involved.
  - **L0** — processes and owners from `/proc/<pid>/status`, open files from
    `/proc/<pid>/fd` plus the `cwd`/`root`/`exe` links, and
    types/DEVICE/SIZE/NODE/NLINK from `stat`. Covers `-p`, `-c`, `-u`, `-t`,
    `-d`, `-a`, `-R`, bare paths and `+D`/`+d`.
  - **L1 — sockets.** `/proc/net/{tcp,tcp6,udp,udp6,raw,raw6,unix}` is read
    once per gather and indexed by inode; an fd whose link target is
    `socket:[N]` resolves by that key into a real TYPE (`IPv4`/`IPv6`/`unix`),
    protocol, addresses and TCP state. **`-i` and `-U` work**, as does `-T q`
    (the queue depths sit in the same line, so they cost nothing — but they
    stay gated on the flag, because the table renderer emits its `(QR=…)`
    suffix whenever the field is present). An inode that is not found — a
    socket in another network namespace, or a family not read — degrades to
    the L0 `SOCK` row rather than to a wrong answer.

  Verified by diffing against the real C `lsof` 4.95.0 on the same host, the
  differential Windows structurally cannot have: `-i`, `-iTCP:443`,
  `-i@127.0.0.1`, `-i4` and `-iUDP` all return identical row counts, and `-U`
  matches cell for cell.
- `FileType::Block` (`BLK`) in `lsof-core`. Unix-only; the Windows backend
  never emits it.
- **Platform-scoped coverage waivers.** `[[waive]]` entries take
  `platforms = [...]`, and `coverage_gate.py` takes `--platform NAME`; CI runs
  the gate once for `windows` and once for `linux`. A waiver that does not name
  the platform under test stops applying, so whatever it excused becomes
  required again. Waivers without `platforms` apply everywhere, so
  single-platform ports are unaffected.
- Matrix cases declaring what the Linux backend's tests cover, and a
  `type:LINK` assertion in `mode_maps_to_lsof_type_codes` — the code mapped
  `S_IFLNK` to `LINK` but no test had ever asserted it.

### Fixed
- **A panic in the IPv6 address decoder on non-ASCII input** — found by the
  `proc_net` fuzz target within seconds of its first run. `parse_addr` checked
  the host half was 32 *bytes* and then sliced it at 8-byte offsets; a host made
  of multi-byte characters passes the check and is sliced mid-character, which
  panics. Hex digits are ASCII, so the decoder now rejects anything else before
  indexing. The kernel would never write such a line, which is exactly why no
  test had — and why a parser over kernel text still needs a fuzzer: the
  contract is *no panic on any input*, not *no panic on well-formed input*.
  Regression tests pin the misaligned case and the lossy-UTF-8 shape the fuzzer
  produced.
- **SIZE/OFF for character devices and FIFOs, and `-o` on Linux.** The C
  prints the offset (`0t0`) where a size means nothing; the Linux backend
  printed the size (`0`). It now withholds `st_size` for `CHR`/`BLK`/`FIFO`
  and reads the offset from `/proc/<pid>/fdinfo`'s `pos:` line — the same
  file it already opened for `flags:` — so the shared renderer falls through
  to `0t<pos>` with no platform branch in `lsof-core`, and `-o` and the `-F o`
  field become real on Linux. Found by the differential's first fixture.
- **`pipe` in NAME.** The C prints `pipe` for a pipe fd; the Linux backend
  printed the raw link target `pipe:[12047]`. The inode is already NODE. Same
  fixture, same run.
- **`-U` never filtered anything.** `Selection::unix_only` was declared and
  never read: on Windows the ETW path happened to yield only AF_UNIX rows when
  `-U` was set, so the missing predicate was invisible. Against a backend that
  returns every open file, `-U` listed the whole system. It is now a file-level
  predicate in `lsof-core`, where it belongs, and a process with no AF_UNIX
  socket is no longer a `-U` result row. This also corrects Windows.
- **The coverage gate was excusing features the port now intends to ship.**
  Most waiver reasons were platform-specific ("Unix-only", "no Windows
  equivalent") and expired silently when the Linux backend merged: nothing in
  the file changed, so the gate stayed green while waiving `-Z` (SELinux), `-X`
  (epoll bridge), the mount-table options, and every Unix socket family — on a
  port that now targets Linux. Two were not merely expired but wrong that day:
  `type:BLK` and `type:FIFO` were waived as having no Windows analogue while
  the Linux backend was already emitting both; they are now **covered**, not
  waived. The Linux-side features whose waiver expired are recorded as
  `DEBT (L2)` naming the phase that closes them, rather than re-waived — a
  waiver claims "we will never do this", which is untrue of `-Z`.

### Known, recorded rather than changed
*All fixed later in this release (DIVERGENCES 1–10); the case left without
`-a` was replaced by the `or-semantics-*` cases. Kept as written.*
- ~~**Control characters in a process name reach the COMMAND column raw**
  (`DIVERGENCES.md` #10).~~ Found by the `proc_status` fuzz target — not as a
  parser bug but as a wrong invariant in the target's first draft: a bare `\r`
  in `Name:` survives `lines()` and `trim()`, and the kernel escapes only `\n`
  and `\\` in `/proc/<pid>/status`, so the parser is right to return it
  verbatim. Recorded here as a decision on 2026-09-03 and **closed on
  2026-09-04** as the C does it — see *Security* above.
- **Six more divergences from the C, found by the L3 differential the day it
  landed** and recorded in `DIVERGENCES.md` for decision — each changes shared
  output, so none was fixed in a backend phase. The largest: **lsof ORs its
  list options unless `-a`** (Lsof.8: "list options that are specifically
  stated are ORed"), and lsof-rs does so for the process selectors but applies
  file-level selectors (`-i`, `-d`, `-U`, paths) unconditionally — so
  `lsof -d ^mem -p PID` lists the whole host in the C and one process here.
  Also: the `-F` default field set (`g u G l D` and empty `a`/`l`, which
  lsof-rs omits; `d` where the C emits `D`), `-o`'s `OFFSET` header and blank
  cells, the `W` write-lock marker on FD, `a_inode` typing, and a directory fd
  the C shows as `u` where fdinfo says read-only — that last one an open
  question about the C, not yet a verdict. Every matrix case carries `-a` so
  the gate measures what it names; one case deliberately does not, so the
  OR divergence stays visible in every run.
- Three renderer divergences from the C, found by the L1 differential and
  written up in [`docs/known-limitations.md`](docs/known-limitations.md). Each
  alters output the Windows golden fixtures and 59-case smoke suite assert, so
  matching the C is a compatibility decision rather than a fix to slip into a
  backend phase: the `-T` suffix shape (`(QR=0) (QS=0)` vs the C's
  `(QR=0 QS=0)`), `-Tq` appending to the state rather than replacing it, and
  `COMMAND` not being truncated to the C's default width of 9. All three have
  applied to the **Windows** output since v0.2.0 and were invisible there for
  want of a reference implementation on the same host.

### Changed
- **miri is a hard gate.** Landed observe-first in the retrospective PR after
  the playbook's sanitizer gate was found never to have been wired for this
  port; promoted in its own PR on the kit's rule — consecutive log-verified
  green runs (two, 54 tests each, zero UB findings), with the promotion PR
  itself the third. Scope is the `forbid(unsafe_code)` crates: `lsof-core` and
  `lsof-cli`. The Windows backend needs Windows and the Linux backend reads
  live `/proc`, so those two rows stay open in `progress.json` *[both were
  ticked later in this release: the Windows backend's by ASan, the Linux
  backend's by a miri job that is observe-first, which reports and cannot fail
  a build. Kept as written.]* The nightly is
  **pinned** (`nightly-2026-08-31`, the build that produced the green runs): a
  hard gate must fail only for the code's reasons, so a newer miri is a
  deliberate bump rather than a surprise red on someone else's PR.
- **Docs no longer describe the project as Windows-only**, which stopped being
  true when the Linux backend landed. The README now leads with both backends
  and their status, and the privilege section covers Linux's uid-based split
  alongside Windows' `SeDebugPrivilege` model.
- **Renamed `winlsof` → `lsof-rs`.** The old name dated from when this was
  Windows-only and stopped being true when the Linux backend landed; the rename
  waited for L1, so it happened once rather than piecemeal. The workspace
  directory, the three workflow files, the coverage inventory and every prose
  mention moved. Three things deliberately did **not**:
  - **Published tags.** Releases v0.1.0 – v1.0.1 are tagged `winlsof-v*` and
    stay so; the CHANGELOG's comparison links still point at them, because
    rewriting them would name tags that never existed. The release workflow
    triggers on **both** prefixes, so the old series still builds.
  - **`WINLSOF_TRACE`.** Still honored as an alias for the new
    `LSOF_RS_TRACE`. It is documented in shipped releases, and a silent rename
    would turn tracing off exactly when someone reaches for it.
  - **Crate names and the binary.** Already platform-neutral (`lsof-core`,
    `lsof-cli`, `lsof-backend-{windows,linux}`), and the binary was always
    `lsof`.
- Corrected a stale README claim that cited **v0.2.0** as the latest field
  validation; it is v1.0.1 (51 unelevated / 57 elevated, 0 FAIL).

## [1.0.1] — 2026-08-30

**Found by the 1.0 field checkpoint.** The per-release two-pass validation on
real hardware failed for v1.0.0, and root-causing it surfaced a defect that had
been present since Phase 4.

Validated in turn: 1.0.1 passes both modes on Windows 11 — 51 PASS / 0 FAIL /
8 SKIP unelevated, 57 PASS / 0 FAIL / 2 SKIP elevated — with `lsof +D %TEMP%`
elevated going from **214 s to 8.7 s**.

### Fixed
- **Elevated runs no longer stall for minutes.** The per-process extras phase
  (`cwd`, `txt`/`mem` modules, mapped files) waited on each process **in turn**
  with a 2-second timeout apiece, so its worst case was `2 s × process count` —
  unbounded in aggregate. Unelevated this is invisible, because `OpenProcess`
  on a foreign process fails instantly; *elevated*, `SeDebugPrivilege` makes
  every read genuinely succeed and some of them slow. A measured `lsof +D
  %TEMP%` on a normal Windows 11 desktop took **214 seconds** — against a
  `%TEMP%` holding only 431 entries, so the cost was entirely this loop and not
  the directory.

  The phase now runs every process concurrently (as it always did per-process,
  just serially awaited) under a **single 5-second budget** for the whole phase
  — sized against the 2-second per-process bound it replaces, since concurrent
  workers no longer queue behind each other. Wedged workers are still abandoned
  exactly as before, and a pathological box degrades to "some extras missing"
  (reported under `WINLSOF_TRACE`) rather than stalling. Hosted CI never caught
  this because runners have a small, idle process set; only the real-hardware
  checkpoint could.

## [1.0.0] — 2026-08-30

**Stable.** 1.0 is a **stability commitment, not a feature milestone**: the CLI
option surface (every switch in `lsof -h`) and the machine formats (`-F` field
codes, `-J`/`-j` JSON shapes) are now stable, and a breaking change to either
requires a major bump. Releases are no longer marked prerelease.

Nothing in the tool changed from v0.4.0 beyond the `-T` link-local fix below —
this release is the *declaration* that the surface is settled. Every option in
the C's 47-switch inventory is dispositioned (37 implemented, 18 Unix-only and
explicitly rejected), the coverage gate reports `UNCOVERED: 0`, and the
research roadmap has no open items. The two capabilities lsof-rs will never
have on Windows — a socket's FD value and the byte-range lock column — are
documented closed gates requiring a kernel driver, not outstanding work.

### Added
- **[`docs/linux-backend-scope.md`](docs/linux-backend-scope.md)** — a scoping
  study (proposal, not a commitment) for a second backend behind the existing
  `Backend` seam: measured against the C's own Linux dialect in this repo
  (10,205 lines, half of it sockets), it estimates ~2,200 Rust lines plus one
  small core addition (a lock-state field). The strategic point: on Linux the C
  `lsof` *runs*, so a real C-vs-Rust differential replaces the
  oracle-substitution workaround Windows forces — and two closed Windows gates
  (socket-FD correlation, byte-range locks) become ordinary features.
  Recommended sequencing is after 1.0.

### Changed
- **Releases drop `--prerelease`**, and the release notes no longer describe
  the binary as one. The unsigned-by-design rationale is stated inline instead.
- **1.0 exit criterion 4 (fuzzing) is measured, not timed.** It previously
  required "14 consecutive green nightly runs" — a calendar bar that used
  elapsed days as a proxy for fuzzing effort. It now requires demonstrated
  saturation: cumulative effort, an accumulating corpus whose growth has
  flattened, plateaued coverage, and zero findings. Met on the evidence of 9
  deep-fuzz runs (~4.5 h, 200M+ executions, corpus 338 KB → 6.03 MB with +6%
  on the final night, coverage steady at `cov: 1125 / ft: 6790`, zero
  findings). The nightly job continues — as regression detection, which was
  always its real purpose, rather than as a release gate.
- **Code signing reframed as optional — not a 1.0 blocker.** lsof-rs ships
  unsigned `lsof.exe` + a published SHA-256 as a deliberate, privacy-conscious
  default: any publicly-trusted signing certificate requires identity
  validation that puts the maintainer's legal name and city/state/country
  permanently on every binary (a CA/Browser Forum requirement), and signing
  buys only reduced download friction — never integrity, which the SHA-256
  already provides. `docs/road-to-1.0.md` criterion 3 is now optional and 1.0
  no longer waits on it; the release workflow stays wired to sign automatically
  if the `AZSIGN_*` secrets are ever added.

### Fixed
- **`-T` now annotates link-local (`fe80::`) IPv6 connections.** IPv6 socket
  rows were built with `SocketAddr::new`, which forces the scope id to 0, so a
  link-local connection never matched its `GetPerTcp6ConnectionEStats` row key
  and its `-T` window/queue was silently dropped. Sockets now carry the scope
  id IP Helper already reports (`dw*ScopeId`). Global and loopback IPv6 use
  scope 0, so their behavior — and the numeric NAME, which never showed the
  scope — is unchanged.

## [0.4.0] — 2026-08-23

**The runway release.** Every open engineering item from the v0.3.0
retrospective and the post-release survey is closed: the machine formats carry
the last table-only data (`-T` stats), the `-i` grammar reaches the last
socket families (ETW-sourced ICMP/RAW — the research roadmap now has zero
open items), the elevation blind spot is dispositioned with the untestable
residue documented as a per-release checkpoint, the nightly deep-fuzz soak
that gates 1.0 is running with an accumulating corpus, and
[`docs/road-to-1.0.md`](docs/road-to-1.0.md) turns "prerelease" into a
six-item exit checklist. What remains for 1.0 is runway, not construction:
signed releases, the 14-night soak, and release-candidate field validation.

### Added
- **`-iICMP` / `-iRAW` family filters** — the last open research-roadmap item
  (§5 P3). The `-i` spec now accepts `icmp` and `raw` protocol names like
  `tcp`/`udp` (case-insensitive; the `[46]` prefix narrows the family, so
  `-i6ICMP` is v6-only, and `ICMP` covers both the v4 `ICMP` and v6 `ICMPV6`
  codes). These families exist only in the ETW AFD capture — they have no IP
  Helper table — so either filter **implies the (Administrator-only) capture**
  the way `-U` does, instead of silently matching nothing. With this, roadmap
  §5 is complete and the roadmap has no open items.
- **`-T` queue/window stats in the machine formats.** The `-Tq`/`-Tw`
  extended TCP info (EStats) was previously table-only; it now also emits
  structured `-F` `T` fields using lsof's own prefixes — `TQR=` (read queue),
  `TQS=` (send queue), `TWR=` (advertised receive window), after the existing
  `TST=` — and JSON keys `tcp_window` / `tcp_queue_recv` / `tcp_queue_send`
  on socket objects. Pinned by portable golden tests across all three
  renderers and two new elevated live smoke cases (`-F` and `-J`).
- **Nightly deep fuzz with an accumulating corpus**
  (`.github/workflows/lsof-rs-fuzz-nightly.yml`): a scheduled 30-minute
  `cargo-fuzz` run over the argument parser — 40× the PR gate's budget —
  restoring the previous night's corpus from the Actions cache and saving the
  grown one, so coverage compounds across nights. Crash reproducers upload as
  artifacts on a finding.
- **The privilege-hint decision is unit-tested on both elevation branches on
  every push.** Hosted CI runners are always elevated, so the two
  unelevated-only smoke cases (hint present; `-w` suppresses it) permanently
  SKIP in CI. The hint condition is now the extracted pure
  `wants_privilege_hint()` predicate, tested through the real argv parser on
  all platforms; the untestable-in-CI residue (the `TokenElevation` query
  itself) is a documented per-release manual checkpoint.
- **[`docs/road-to-1.0.md`](docs/road-to-1.0.md)**: what 1.0 means (a
  stability commitment on the option surface and `-F`/`-J` schemas), the
  six-item exit-criteria checklist (signed releases, a 14-night green fuzz
  soak, RC field validation in both privilege modes, gates green), and the
  elevation blind-spot decision record — why a low-privilege CI step on
  always-admin, UAC-disabled runners would test the runner rather than the
  product.

### Changed
- **`-T` annotations no longer pollute machine-format names.** The
  `(Win=N) (QR=N) (QS=N)` decoration used to be appended to the row's NAME
  string at capture time, so `-T` combined with `-F`/`-J` leaked it into the
  `n` field / JSON `"name"`. The stats now travel as structured data; the
  table renders the identical suffix at display time (table output is
  byte-for-byte unchanged — the live smoke assertions still pass), and the
  machine formats keep a clean name plus the structured tokens above.

### Fixed
- **Docs truth pass.** `feature-parity-plan.md` still marked all twelve
  Phase 5A switches 🟡-planned though they shipped in v0.2.0 (now recorded as
  the option inventory + mapping decisions); `windows-validation.md` still
  instructed using Sysinternals `handle64.exe` as the file-handle oracle,
  contradicting the v0.3.0 supply-chain decision that removed downloaded
  oracles from the test path (now native fixtures/`Get-Process` only, and
  version-agnostic); the research-roadmap intro and README pointers now
  reflect that every roadmap item is shipped or a documented closed gate.

## [0.3.0] — 2026-07-25

**The depth-and-verification release.** 0.2.0 completed the option *surface*;
0.3.0 closes the depth gaps a full-port gap analysis found behind it — above
all, handle types the scan silently dropped — and hard-gates the whole feature
surface in CI so a dropped or untested feature now fails the build.

### Added
- **All Windows kernel object types in the handle listing.** The all-handle
  scan previously classified only `File` handles and silently skipped every
  other object type. It now types and names them all: registry keys (`KEY`,
  `\REGISTRY\...`), events (`EVT`), mutants (`MUT`), sections (`SECT`),
  process/thread/token handles (`PROC`/`THRD`/`TOKN`), and a long tail via
  short codes (`SEM`, `JOB`, `IOCP`, `ALPC`, `TMR`, ...). Named objects show
  their object-namespace path; a per-boot type-index cache keeps the unscoped
  scan at one type query per object type, not per handle. Pinned end-to-end by
  a test that creates real Event/Mutant/Section/process/token/char-device
  handles and requires each TYPE code back from an actual enumeration.
- **`(deleted)` NAME decoration** for open-but-unlinked regular files (the
  Windows delete-pending state) — the classic lsof signal for a file held open
  after removal; pairs with `+L 1`.
- **Socket oracle-substitution differential** (`lsof-rs/differential/`):
  lsof-rs's `-i` socket *set* is diffed against the OS's own table
  (`Get-NetTCPConnection`/`Get-NetUDPEndpoint`) over self-owned fixtures on
  every CI run — landed observe-first, now a hard gate, with a ledger for the
  one documented data-source divergence (transient BOUND sockets).
- **Feature-coverage gate in CI.** A curated inventory of the C's enumerated
  surface (45 option letters, 111 TYPE codes, extracted from lsof's own
  source) plus lsof-rs's Windows-native types is diffed against what the test
  suite actually exercises; anything neither covered nor explicitly waived
  (with a reason) fails the build. 163 features: 45 covered, 118 waived, 0
  silent.
- **The 55-case live smoke harness now runs in CI as a hard gate** (previously
  manual-only). Its first hosted run immediately found a real product bug (see
  Fixed) and a fixture bug — fixtures are now correct on pwsh 7/hosted
  runners (kernel-level file-position ground truth; elevation-dependent cases
  self-skip).
- **CI safety gates:** toolchain-free unsafe-audit (a `// SAFETY:` on every
  backend `unsafe` block — 139/139, hard fail), `cargo-deny` supply-chain
  checks, `[workspace.lints]` (incl. `undocumented_unsafe_blocks` and
  `missing_safety_doc` as errors), and a `cargo-fuzz` smoke run over the
  argument parser on every PR.

### Changed
- **`-F i` no longer leaks the socket protocol as an inode.** lsof leaves the
  `i` field empty for sockets (the protocol is reported via `P`); lsof-rs now
  matches.
- **The `-r` repeat-cycle marker is format-aware**, matching lsof: `=======`
  for the table, the `m` marker field for `-F` (NUL-then-NL under `-F0` so
  record splitting still works), and nothing for JSON, whose objects
  self-delimit. Previously a bare `=======` corrupted `-F`/`-J` streams under
  `-r`.
- **Path selectors are canonicalized before matching.** Bare paths and
  `+d`/`+D` directories are resolved to the same long-form spelling the
  backend reports, so 8.3 short names (`C:\Users\RUNNER~1\...`), relative
  paths, and symlinked directories now match instead of silently selecting
  nothing. Unresolvable paths are kept as typed, preserving the exit-1
  unmatched-item contract.

### Fixed
- Three FFI soundness bugs in the Windows backend found by the unsafe audit:
  an out-of-bounds read over an empty `MIB_*TABLE_OWNER_PID` table (reachable
  on every `lsof -i` when a TCP6/UDP table is empty), an off-by-one over the
  ETW property array, and an `NtQuery*` buffer-length-vs-allocation mismatch.
- `-u` (user filter) had no test at any layer; it now has parser and
  selection-engine tests (bare account and `DOMAIN\user`, case-insensitive,
  cross-domain rejection).

### Security
- **smoketest: removed the runtime download of Sysinternals `handle64.exe`.**
  The live harness fetched and executed `handle64.exe` from
  `download.sysinternals.com` as a handle-enumeration oracle — a supply-chain
  risk if the download host were compromised. Replaced with native oracles
  only (`Get-Process` + the harness's own fixture ground truth);
  `Get-NetTCPConnection` continues to cross-check sockets. Nothing is
  downloaded at test time.

## [0.2.0] — 2026-07-02

**Full lsof option-parity** ("Phase 5"): every in-scope lsof switch is now
implemented — [`docs/feature-parity-plan.md`](docs/feature-parity-plan.md)
holds the complete option inventory. Validated end-to-end on real Windows 11
hardware in both privilege modes with the expanded 55-case smoke suite
(elevated: 53 pass / 0 fail / 2 skip; unelevated: 51 / 0 / 4 — the union
covers all 55 cases).

### Added

- **Phase 5B — `-T [fqsw]` extended TCP info** (complete: IPv4 + IPv6):
  annotates **ESTABLISHED** TCP socket rows with the current receive window
  (`(Win=N)`) and app queue depths (`(QR=N)` / `(QS=N)`), read from
  per-connection extended TCP statistics (`GetPerTcpConnectionEStats` /
  `GetPerTcp6ConnectionEStats`, dispatched over a `RowKey { V4, V6 }` so the
  enable → read → disable flow is written once). EStats collection is
  enabled just-in-time per connection (needs Administrator) and disabled
  again — bounded and reversed; non-ESTABLISHED rows are skipped (EStats
  reports `ERROR_NOT_SUPPORTED` for them). `s` (state) is already shown;
  `f` (follow) is a no-op for a snapshot. Verified on Windows 11 over live
  v4 and v6 loopback pairs. Known corner: link-local (`fe80::`) rows carry
  scope id 0 internally and are left unannotated.
- **Phase 5B — `-U` UNIX-domain sockets**: AF_UNIX endpoints (Windows 10
  1803+) have no IP Helper table, so `-U` implies the (Administrator-only)
  ETW AFD capture and restricts socket output to AF_UNIX rows. A bare `-U`
  stays least-privilege — no handle-table enumeration; `-U -i` lists
  TCP/UDP (IP Helper) plus AF_UNIX (ETW).
- **Phase 5B — `-E` / `+E` pipe endpoint info**: pipe NAMEs gain
  ` (server=PID,cmd client=PID,cmd)` via the documented
  `GetNamedPipeServerProcessId` / `GetNamedPipeClientProcessId` APIs
  (anonymous pipes included), queried on the already-duplicated handle
  inside the hang-bounded per-handle worker, so the no-freeze invariant
  holds. `+E` additionally displays the peer processes' own pipe rows even
  when they match no selector (new `Process::endpoint_peer` flag, honored
  by the selection engine and composing with `-d`/`-s`/path filters).
  Works unelevated on your own processes. AF_UNIX peer PIDs have no public
  API; the ETW endpoint pointer on `--etw` rows remains the correlation
  key there.
- **Phase 5A — lsof option-parity port** (12 canonical switches the MVP
  didn't ship). All additive; the v0.1.0 CLI surface is unchanged.
  - **`-s [proto:state]`** — socket protocol/state filter
    (`TCP:LISTEN`, `TCP:^TIME_WAIT`, `TCP:LISTEN,ESTABLISHED`).
  - **`-K`** — list each in-scope process's threads as `task` rows
    (TID in NODE), via `CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD)`;
    needs no elevation.
  - **`-L`** — NLINK (hard-link count) column, from
    `BY_HANDLE_FILE_INFORMATION.nNumberOfLinks`. **`+L <n>`** keeps only
    files with link count `< n` (`+L 1` = unlinked-but-still-open).
    Also surfaced as the `-F k` field code and a `"links"` JSON key.
  - **`-l`** — numeric USER column (the raw SID string via
    `ConvertSidToStringSidW`) instead of the resolved `DOMAIN\user`.
  - **`-g <ppid>[,…]`** — Windows-extension semantics: select processes
    whose parent PID is in the list (Windows has no PGID).
  - **`-Q`** — quiet; suppress "no matching open files" on empty results.
  - **`-w` / `+w`** — suppress / enable non-fatal stderr warnings
    (the least-privilege hint).
  - **`-O`** — accepted as a documented no-op (Unix "avoid fork" hint).
  - **`+c <n>`** — cap the COMMAND column width.
  - **`-?`** — alias for `-h`.
  - **`--`** — end-of-options sentinel (so `lsof -- -name` is a path).
  - **`--unicode` / `--ascii`** — opt-in UTF-8 vs default ASCII output
    (`SetConsoleOutputCP(65001)`), so the banner/glyphs don't garble on
    PowerShell 5.1 / cmd.exe (Windows-1252 console).
  - `OpenFile` gained a `links: Option<u32>` field; `FdType::Task` and a
    `task`/`THRD` rendering path were added to `lsof-core`.
- **`--etw` opt-in flag** (Windows, iterations 1–3): runs a short
  `Microsoft-Windows-Winsock-AFD` ETW realtime capture (needs Administrator
  or *Performance Log Users* membership) and emits the **non-TCP/UDP**
  sockets it observes (raw, ICMP, ICMPv6, AF_UNIX) as additional `-i`
  rows — extending `-i` coverage beyond what IP Helper's tables enumerate.
  Stderr still carries the per-event-ID histogram and per-event TDH
  schemas (for diagnosability). See
  [`docs/research-roadmap.md`](docs/research-roadmap.md) §5.
- **`Protocol::Other(&'static str)`** added to `lsof-core::model` so the
  socket NODE column can render "ICMP", "ICMPV6", "RAW", "AF_UNIX", … for
  ETW-discovered rows. Existing `Protocol::Tcp`/`Protocol::Udp` matches
  unchanged.
- **Smoke suite: 37 → 55 cases** — one case per new switch, plus an
  established IPv6 loopback pair fixture (for `-T` v6 EStats), a connected
  named-pipe client fixture (so `-E` resolves both endpoint PIDs), and a
  `-U` case asserting the ETW capture fires. The harness also recognizes
  `target\` file-lock build failures (OneDrive sync handles) and suggests
  `-SkipBuild` when a current binary already exists.

### Fixed

- `-F` field output no longer emits a bare `n` field code for rows with an
  empty NAME (the `-K` thread `task` rows); regression-guarded by a golden
  test.
- Console output now defaults to pure ASCII so the banner doesn't garble
  on PowerShell 5.1 / cmd.exe (Windows-1252 console); `--unicode` opts
  into CP 65001 UTF-8.

## [0.1.0] — 2026-06-21

First public **prerelease** — a memory-safe, Windows-native `lsof` written in
Rust, validated end-to-end on real Windows 11 hardware in both privilege modes
(36/0/1 elevated and unelevated; output cross-checked against Sysinternals
`handle64.exe`).

### Added

- **Cargo workspace** (`lsof-rs/`) split along lsof's `core + dialect` boundary:
  `lsof-core` (platform-agnostic data model, selection/filter engine, renderers,
  `#![forbid(unsafe_code)]`), `lsof-backend-windows` (Win32/NT implementation),
  `lsof-cli` (the `lsof` binary).
- **Process enumeration**: `CreateToolhelp32Snapshot` + Process32NextW for PID /
  COMMAND / PPID; owner USER via process-token `LookupAccountSidW`.
- **Open-file-handle enumeration** (`-p`, `-d`, `-t`): system-wide handle table
  via `NtQuerySystemInformation(SystemExtendedHandleInformation)`, classified
  by NT object-type index (learned once from a NUL-device probe) so no
  per-handle `NtQueryObject(type)` is ever issued on the main thread.
  Per-handle work — duplicate, optional type check, `GetFileType`, name
  resolution — runs on a worker thread under a deadline so any synchronous
  pipe/device handle is abandoned instead of freezing enumeration. Names via
  `GetFinalPathNameByHandleW` (disk files, hang-free) or
  `NtQueryObject(ObjectNameInformation)` (pipes/devices) on the worker;
  drive-letter mapping via `QueryDosDeviceW`; size/file-index via
  `GetFileInformationByHandle`; access mode derived from the granted-access
  mask.
- **TCP/UDP socket enumeration** (`-i`): IPv4 and IPv6, with owning PID, via
  `GetExtendedTcpTable` / `GetExtendedUdpTable`. Reverse DNS (`GetNameInfoW`)
  is bounded on a worker thread (2 s) with numeric fallback, and only run for
  sockets that survive the PID filter — system-wide PTR lookups are never paid
  for a scoped query.
- **Current directory** (`cwd`, including 32-bit **WOW64** targets): PEB walk
  via `NtQueryInformationProcess` + `ReadProcessMemory`, with
  `ProcessWow64Information` for the 32-bit PEB on WOW64 processes.
- **Loaded modules** (`txt` for the image, `mem` for libraries): Toolhelp
  module snapshot with transient-failure retry.
- **Memory-mapped data files** (`mem` beyond modules): `VirtualQueryEx` walk
  + `GetMappedFileNameW`, de-duplicated per file.
- **File offset** (`-o`): `NtQueryInformationFile(FilePositionInformation)`
  on the duplicated handle — the duplicate shares the owner's file object, so
  the position is live.
- **Restart Manager** (`<path>` / `+D` / `+d`): `RmStartSession` /
  `RmRegisterResources` / `RmGetList` for "who has this file/dir open"
  lookups without enumerating handles system-wide.
- **Selection engine**: `-p`, `-c`, `-u`, `-d` (`cwd`/`rtd`/`txt`/`mem` /
  numbers / ranges / `^excl`), `-i [46][tcp|udp][@host][:port]`, `-a` AND
  mode, `+D`/`+d` directory trees.
- **Output renderers**: default **table** with `COMMAND PID [PPID] USER FD
  TYPE DEVICE SIZE/OFF NODE NAME`; **`-F[fields]`** field codes (with `-F0`
  NUL-separated); aggregated **JSON** (`-J`) and **JSON Lines** (`-j`);
  terse `-t` (PIDs only); `-R` (PPID column); `-o` (SIZE/OFF prefers
  offset); `-r [delay]` repeat with `=======` separator; `-V` verbose
  (unmatched search items).
- **Least-privilege model**: `requestedExecutionLevel=asInvoker` manifest,
  so no UAC auto-prompt; runs as the current user by default. When a switch
  requires data the current token can't reach, the CLI prints a single hint
  ("re-run as Administrator for a system-wide view") and continues with the
  reduced result set. Even when elevated, `SeDebugPrivilege` is enabled
  just-in-time around the single call that needs it via an RAII
  `PrivilegeGuard` — never globally; `-i` and path lookups never touch
  privileges.
- **Hang-free, fast exit by construction**: every foreign-process / foreign-
  handle / reverse-DNS call is bounded on a worker with a deadline; after
  output flushes, the CLI `TerminateProcess()`-es self via `exit_now` so an
  abandoned kernel-stuck name-query worker can't hold teardown hostage.
- **Performance fast-paths**: terse (`-t`) returns the process list
  immediately and skips system-wide handle/socket/module enumeration that
  the renderer would discard; path/dir queries (`+D`) skip socket reverse
  DNS (sockets have no filesystem path so they can never match the filter).
- **Opt-in tracing** (`WINLSOF_TRACE` env var): per-phase stderr markers
  for field-diagnosing slow or stuck runs.
- **CI** (`.github/workflows/lsof-rs-ci.yml`): `cargo fmt --check`, `cargo
  clippy -D warnings`, and tests on Linux; build + tests + release-profile
  artifact build on `windows-latest`. The Windows job runs `cargo test
  --all`, which includes `cfg(windows)` runtime integration tests that
  execute the real `lsof.exe`.
- **Live smoke-test harness** (`lsof-rs/smoketest/`): 37-case PowerShell
  harness that stands up deterministic fixtures (held file at a known
  offset, named pipe, mapped data file, TCP v4/v6 listeners +
  ESTABLISHED pair, UDP v4/v6, child cmd.exe with a known cwd in 64-bit
  and 32-bit WOW64), exercises every option / format / branch with a hard
  per-invocation timeout, auto-fetches Sysinternals `handle64.exe` for a
  differential oracle cross-check, and writes `results.csv` /
  `summary.txt` / per-case logs. Run against any prebuilt binary via
  `-Binary <path>`. A standalone `Test-Lsof.ps1` provides a quick
  ~10-case sanity check with no repo/build dependency.
- **Release pipeline** (`.github/workflows/lsof-rs-release.yml`): tag a
  `lsof-rs-v*` (or trigger manually) and the workflow builds a native
  MSVC `lsof.exe` on `windows-latest`, computes its SHA-256, and
  publishes both as a GitHub Release prerelease asset, with usage notes
  and an Antivirus/Defender note built in.

### Known limitations

See [`docs/known-limitations.md`](docs/known-limitations.md). In brief:

- Socket rows show `unk` for FD (no public way to recover the handle
  value from IP Helper data).
- No byte-range lock column (no user-mode API enumerates locks).
- `-i` covers TCP and UDP only (no public table for raw/ICMP/AF_UNIX).
- Released `lsof.exe` is unsigned, so SmartScreen / Defender may warn
  or block on first launch — see the README "Antivirus / Defender note"
  and the [code-signing tracking doc](docs/code-signing.md).

### Documentation

- [`README.md`](README.md): architecture, mapping, build/run, **Download**
  section with SHA-256 verification, Antivirus/Defender note.
- [`docs/known-limitations.md`](docs/known-limitations.md): user-facing
  list of what v0.1.0 deliberately doesn't show, and why.
- [`docs/research-roadmap.md`](docs/research-roadmap.md): the engineering
  spike record (offset and mapped-data `mem` ✅ shipped; locks and
  socket-FD/AF_UNIX/raw spikes closed-and-documented; ETW-based
  socket→FD added as the next open item).
- [`docs/windows-validation.md`](docs/windows-validation.md): T1–T20
  manual validation plan against Windows oracles.
- [`smoketest/README.md`](smoketest/README.md): how to run the harness
  (normal / elevated / against a downloaded binary / with coverage).

### Acknowledgements

A derivative reimplementation of `lsof` (V. A. Abell / Purdue Research
Foundation; see `../COPYING`). No source is shared with the C tree;
behavior and CLI surface are compatible where the concepts map onto
Windows.

[Unreleased]: https://github.com/kj299/lsof/compare/lsof-rs-v3.1.0...HEAD
[3.1.0]: https://github.com/kj299/lsof/compare/lsof-rs-v3.0.0...lsof-rs-v3.1.0
[3.0.0]: https://github.com/kj299/lsof/compare/lsof-rs-v2.0.0...lsof-rs-v3.0.0
[2.0.0]: https://github.com/kj299/lsof/compare/winlsof-v1.0.1...lsof-rs-v2.0.0
[1.0.1]: https://github.com/kj299/lsof/compare/winlsof-v1.0.0...winlsof-v1.0.1
[1.0.0]: https://github.com/kj299/lsof/compare/winlsof-v0.4.0...winlsof-v1.0.0
[0.4.0]: https://github.com/kj299/lsof/compare/winlsof-v0.3.0...winlsof-v0.4.0
[0.3.0]: https://github.com/kj299/lsof/compare/winlsof-v0.2.0...winlsof-v0.3.0
[0.2.0]: https://github.com/kj299/lsof/compare/winlsof-v0.1.0...winlsof-v0.2.0
[0.1.0]: https://github.com/kj299/lsof/releases/tag/winlsof-v0.1.0
