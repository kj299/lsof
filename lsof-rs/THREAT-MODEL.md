# Threat model — lsof-rs

Scopes what "secure" means for this port, and tells the port loop which modules
touch untrusted input (fuzz those first) and which cross a privilege boundary
(audit those hardest). Written against the tree as of 2026-09-20, and checked
against the code again on 2026-10-04, when a drift audit corrected the claims
below that had stopped being true. Every claim was checked against the code
rather than inferred from the C's design.

`lsof` reports which files processes have open. It is an **observer**: it has no
network listener, and the one process it starts is, on Linux and FreeBSD, its
own bounded helper (the same binary, re-executed; §2, DIVERGENCES 94, 144). On Linux it writes
nothing but that helper's command name. On Windows two opt-in paths change
transient state: an elevated `-T q` or `-T w`
turns EStats collection on for each selected TCP connection — other processes'
included — reads it, and turns it off again; and `--etw` (which `-U`, `-iICMP`
and `-iRAW` imply) starts and stops a named ETW session for about two seconds.
Its risk is therefore asymmetric — almost all of it is in *reading hostile data*
and in *what it discloses*, not in what it changes.

## 1. Assets — what are we protecting?

**The integrity of the reporting process itself.** Every byte lsof-rs parses is
supplied by something it does not control: another user's process name, a
filename someone chose, a `/proc/net` table the kernel formats from packets that
arrived from the network. A crash is a denial of the tool; memory corruption in a
tool people run as root is worse. This is the primary asset and the reason the
fuzz gate exists.

**The confidentiality boundary the kernel already draws.** lsof-rs must not widen
it. What an unprivileged user can see through lsof-rs should be exactly what that
user could see by reading `/proc` themselves — no more. The port takes no
privilege on Linux at all (§3), so this holds by construction there rather than
by care.

**The accuracy of the report.** Not confidentiality, but a real asset: this tool
is used during incident response. A row that is silently wrong, or an entry
silently dropped, can send an investigation the wrong way. Several of the
C-defects in §6 are exactly this failure — output that is quietly incomplete
rather than visibly broken. Accuracy is therefore in scope for the differential
gate, not just correctness-as-taste.

**The host it runs on.** Only indirectly: lsof-rs changes nothing on the host
but the two transient Windows states above and, on Linux, a helper killed on a
timeout, which stays in state D holding the descriptor its call opened until the
file system answers (§2, DIVERGENCES 123), so this reduces to not being a vector — not executing attacker data, not passing it
to a shell (the one subprocess is lsof-rs's own bounded helper on Linux and
FreeBSD: the same binary, a fixed argument, no shell and no environment; §2,
DIVERGENCES 94, 144), and not corrupting its own memory.

## 2. Trust boundaries — where does untrusted data cross in?

Every row is an input this process does not control. The "fuzz target" column is
the answer to "what proves we survive hostile bytes here", and an empty cell in
it is a gap, not a formatting choice.

| Entry point | Source | Trust | Ported module | Fuzz target |
|---|---|---|---|---|
| CLI args, the selection grammar | invoking user or a calling script | untrusted | `lsof-cli`, `lsof-core` | `parse_args` |
| `/proc/PID/status`, `/proc/PID/task/TID/status` (the command is the `Name:` line) | **any local user's process** | **hostile** | `lsof-backend-linux::process` | `proc_status` |
| `/proc/PID/fd/N` symlink targets | filesystem, any local user | **hostile** | `lsof-backend-linux::files` | `render_escape`, `render_json` |
| `/proc/PID/{cwd,root,exe}` symlink targets | filesystem, any local user | **hostile** | `lsof-backend-linux::files` | `render_escape`, `render_json` |
| `/proc/PID/ns/{net,mnt}` (compared by inode, never parsed), `/proc/self/status` | kernel | untrusted | `lsof-backend-linux::net`, `::maps`, `::process` | not applicable |
| `/proc/PID/fdinfo/N` | kernel, per-fd | untrusted | `lsof-backend-linux::files` | `proc_fdinfo` |
| `/proc/PID/maps` | kernel + mapped filenames | **hostile** | `lsof-backend-linux::maps` | `proc_maps` |
| `/proc/net/{tcp,tcp6,udp,udp6,raw,raw6,packet,unix,icmp,ax25,ipx,sctp/assocs,sctp/eps}`, and the same under `/proc/PID/net/` for another network namespace | kernel, shaped by **remote** traffic | **hostile** | `lsof-backend-linux::net`, `::sockproc` | `proc_net` |
| `/proc/self/mounts` | kernel + mount namespace | untrusted | `lsof-backend-linux::mounts` | `proc_mounts` |
| each mount directory, and its source, read through `Readlink()` and `stat`ed on a run that reads the table (an NFS or FUSE mount among them; never an autofs one, nor an `-e`/`+e` one) | whoever serves that file system: a remote server, a FUSE daemon a local user runs | **hostile** to availability | `lsof-backend-linux::mounts` | `proc_mounts` drives the table's rules under `-b`; the calls are a liveness hazard, not a parser: see below |
| a bound AF_UNIX socket's path, `stat`ed when a path argument is given | filesystem, any local user | **hostile** to availability | `lsof-backend-linux::net` | not applicable; see below |
| `/proc/locks` | kernel | untrusted | `lsof-backend-linux::locks` | `proc_locks` |
| FreeBSD `kern.proc.filedesc.PID`: packed `kinfo_file` records, each with its own length, and `kf_path`, a name any local user's process chose | kernel, and **any local user's process** for the path | **hostile** | `lsof-backend-freebsd::kinfo`, `::rows` | `freebsd_kinfo` |
| FreeBSD `kern.proc.proc` (`ki_comm` is the process's own name), `kern.lockf`, `kern.file`, `net.inet.*.pcblist`, `net.local.*.pcblist`, `getfsstat(2)` and `statfs(2)` records | kernel; the command and a socket's bound path from **any local user** | **hostile** | `lsof-backend-freebsd::kinfo`, `::rows` | `freebsd_kinfo` |
| FreeBSD: each vnode's path `statfs(2)`ed to name its file system, in-process | whoever serves that file system | **hostile** to availability | `lsof-backend-freebsd::backend` | not applicable: a liveness hazard, as the C's `readvfs()` has it, kept by decision (DIVERGENCES 143) |
| FreeBSD: the bounded calls' helper (this binary, run again with an argument no user types, greeting with its build; started only by a run that names a path or `+d`/`+D`, DIVERGENCES 182): its frames over a pipe, and how long each takes | this binary; **whoever serves the file system** a call is about, for the time | frames untrusted, every length bounded before it is allocated for, each taken at its exact size; **hostile** to availability, bounded by `-S` per wait | `lsof-backend-freebsd::safefs` | not applicable: a fixed binary framing, unit-tested against every cut and every bound, and driven on Linux by scripted helpers |
| FreeBSD: `/dev`, walked for device names (`readdev()`), as the run starts and again after a terminal row | devfs, and whatever is mounted under `/dev` | untrusted; bounded at 4,096 directories and 65,536 devices | `lsof-backend-freebsd::devnames` | not applicable: names and numbers from `lstat`, no parsing |
| `/etc/nsswitch.conf`, read by lsof-rs to decide whether glibc may be asked for an account, and `/etc/passwd`, read by lsof-rs where glibc is not (DIVERGENCES 39): **on every Linux run that prints a login or takes `-u name`** (a plain listing does; `-l`, `-t` and `-F` without `L` read neither) | operator, but arbitrary bytes | semi-trusted | `lsof-backend-linux::users`, `lsof-core::netnames` (the nsswitch.conf reader and the bounded line reader) | `passwd` (`parse_passwd`, through `parse_line`, which `-u NAME` shares), `netnames` |
| Linux and FreeBSD: what the C library answers for an account, `getpwnam_r(3)` and `getpwuid_r(3)`: the sources nsswitch.conf names, loaded into the process as shared objects (`libnss_files`, `libnss_compat`, `libnss_sss`, `libnss_ldap`, `libnss_systemd`, `libnss_hesiod`...), and the servers they ask (an LDAP or SSSD daemon, Hesiod's name server), nscd before them | the operator for the modules; **a remote server** for what they answer | the modules trusted as the C trusts them; the answer untrusted, **hostile** to availability | `lsof-getpw` (the one `unsafe` boundary: a buffer, a `passwd`, the call), `lsof-backend-linux::users` (the guard, the cache) | not applicable: the C library parses the reply; lsof-rs reads a uid and a name's bytes from its own buffer |
| `-c /regex/[bix]`: the expression, and each command it is matched against (the `Name:` line above) | the invoking user for the expression; **any local user's process** for the command | untrusted; the command **hostile** | `lsof-core::posix_regex` (the reader), the `regex` crate (the compiler and the engine), lsof-rs's own engine (`posix_regex/engine.rs`: a back-reference, and past the crate's bounds) | `posix_regex` (the expression arbitrary bytes of any length, the command arbitrary bytes held to the 64 a process name has, 1,024 for an 8-byte expression; an exhaustive search as the back-reference oracle on 8-byte commands, and a search past its budget on up to 16 bytes asked again with four times it; `-timeout=10`) |
| `/etc/hosts`, `/etc/services`, `/etc/host.conf` (or the file `RESOLV_HOST_CONF` names), `/etc/nsswitch.conf` (and Windows' `drivers\etc\services`), read for an `-i @name` or `-i :name`; `/proc/self/auxv`, read where `RESOLV_HOST_CONF` is set | operator, but arbitrary bytes | semi-trusted | `lsof-core::netnames`, `lsof-backend-linux::netnames` | `netnames` |
| the system's resolver's answer to an `-i @name` the hosts file does not hold (`getaddrinfo()` through `std`): addresses only | **a remote name server**, and whoever is on the path to it | **hostile** to availability; the addresses untrusted | `lsof-core::netnames::system_addresses` | not applicable: no bytes of the answer are parsed here (libc parses the reply, `std` hands over addresses); see below |
| Linux: the replies to the PTR queries a socket's NAME makes, by default (`-n` turns them off; DIVERGENCES 154), over UDP and, after a truncated reply or under `use-vc`, TCP | **a remote name server**, and whoever can send to this host's ephemeral port | **hostile**: parsed here, and printed | `lsof-core::dns` (the reply's readers, the query loop), `lsof-backend-linux::dns` (the sockets) | `dns_reply` (every reader and the whole loop over a transport made of the input; `-timeout=10`) |
| FreeBSD: what the C library answers for a socket's names, by default (`-n -P` turns them off; DIVERGENCES 185), and for `-i :name`: `gethostbyaddr_r(3)`, `getservbyport_r(3)`, `getservent_r(3)`, `getservbyname_r(3)`, from the sources nsswitch.conf names | the operator for the files and modules; **a remote name server** for a PTR reply | the modules trusted as the C trusts them; the answer untrusted and printed, **hostile** to availability | `lsof-backend-freebsd::sys` (the calls: a buffer, a struct), `::netnames` (the reading) | not applicable: the C library parses the reply; lsof-rs reads a name's bytes from its own buffer |
| Linux: `/etc/resolv.conf` and `RES_OPTIONS` (not in secure-execution mode), `/etc/host.conf` (or `RESOLV_HOST_CONF`'s) and `RESOLV_ADD_TRIM_DOMAINS`/`RESOLV_OVERRIDE_TRIM_DOMAINS`, and `/etc/hosts`, `/etc/services` and `/etc/nsswitch.conf` read for a socket's NAME | operator; the variable the invoking user | semi-trusted | `lsof-core::dns::ResolvConf`, `lsof-core::netnames` | `dns_reply`, `netnames` |
| `-r mFMT`: the format, `TZ`, `TZDIR` (not in secure-execution mode), and the zone file they name or `/etc/localtime` | the invoking user; the operator for the zone files | untrusted | `lsof-core::timefmt` | `timefmt` |
| `+m m`: the mount supplement file | the invoking user | untrusted | `lsof-backend-linux::mounts::parse_supplement` | `mount_supplement` |
| the bounded helper's frames, both ways over its pipes (the names and link targets inside are any local user's), and `/proc/PID/cmdline` of a process named as lsof is, read to recognise another run's helper | lsof-rs's own helper; the kernel | untrusted | `lsof-backend-linux::safefs` | none — see below |
| path arguments, `+d`/`+D` trees, and the symbolic links along them | **any local user** (link targets) | **hostile** | `lsof-core::readlink`, `lsof-cli` (the walk) | none — see below |
| Windows handle table, object names | **any local process** | **hostile** | `lsof-backend-windows::handles` (enumeration), `::names` (parsing) | `windows_names` (covers `names`; the enumeration runs under ASan, not a fuzzer) |
| Another process's PEB, via `ReadProcessMemory` | **the target process** | **hostile** | `lsof-backend-windows::peb` (the Win32 calls), `::peb_walk` (the walk) | `windows_peb` (covers `peb_walk`) |
| ETW AFD event payloads (`--etw`, `-U`, `-iICMP`, `-iRAW`; Administrator) | **any process's socket activity** | **hostile** | `lsof-backend-windows::etw` | none — see below |
| Toolhelp process names (`szExeFile`), module paths (`szExePath`), mapped-file names (`GetMappedFileNameW`) | **any local process** | **hostile** | `lsof-backend-windows::process`, `::modules`, `::mapped` | `windows_names` (covers `wide_to_string`) |
| account names (`LookupAccountSidW`), Restart Manager results | the OS, a domain controller | untrusted | `lsof-backend-windows::process`, `::restart` | none |
| IP Helper tables, TCP EStats | kernel, shaped by **remote** traffic | **hostile** | `lsof-backend-windows::sockets`, `::tcpinfo` | none: fixed-layout OS structures, bounds-checked |
| reverse DNS names (`GetNameInfoW`), on by default; `-n` turns it off | **whoever answers for the peer's PTR record** | **hostile** | `lsof-backend-windows::resolve`, `::hostnames` | none; see below |
| `LSOF_RS_TRACE`, `WINLSOF_TRACE` | operator | trusted-ish | tracing setup | not applicable |

Three things about this table are worth saying out loud, because they are the
difference between it being a security document and being a diagram.

**"Hostile" is not rhetorical.** Any local user can start a process whose `comm`
and `cmdline` are bytes of their choosing, and open a file whose *name* is bytes
of their choosing. On Linux a filename is a NUL-terminated byte string with no
encoding guarantee — it is not UTF-8, and assuming it is has been a real bug in
this family of tools. `/proc/net/tcp` is one step further out: its contents are
shaped by whoever sent packets to this host. These are not "semi-trusted config
files"; they are adversary-controlled inputs reached without authentication.

**The PEB walk follows pointers the target wrote.** `peb.rs` reads another
process's memory at documented `RTL_USER_PROCESS_PARAMETERS` offsets via
`ReadProcessMemory`, for both 64-bit and WOW64 targets. The *target* process can
write its own PEB, so the length and pointers read there are attacker-chosen.
The walk is the portable `peb_walk.rs`: every address is computed with
`checked_add` after `usize::try_from`, and one that does not fit is no `cwd`
row, as a failed read is. Until 2026-10-09 this row had no fuzz target, and the
walk added its offsets with a plain `+`: a `ProcessParameters` above
`0xFFFF_FFFF_FFFF_FFC7` wrapped, so lsof read the `DosPath` from an address in
`0x0..0x37` (with overflow checks on, it panicked that pid's worker instead).
With a stand-in reader on Linux, a string planted there named the row; whether
a Windows process can map those first bytes was not measured. Now the
`windows_peb` fuzz target runs the walk on Linux over arbitrary memory images
and checks that every read is at the unwrapped address, unit tests pin the
wrapped pointer, and `clippy::arithmetic_side_effects` is denied in `peb.rs`
and `peb_walk.rs`.

**Four later rows have no fuzz target.** `lsof-core::readlink` spells a
path as the C's `Readlink()` does, following links whose targets any local user
chooses. It is bounded (20 links, 4096 bytes), and when it landed it was compared
with the C's own function over 543,840 random spellings, but that was a one-off
run: no cargo-fuzz target drives `resolve_with`, although it is pure and could
be. `etw.rs` parses AFD event payloads (`parse_afd_create`, `parse_afd_address`,
`parse_sockaddr`) that any process's socket activity shapes; the parsing checks
its bounds, but it is Windows-only code and no fuzzer reaches it.
`users::parse_passwd` and the `-u NAME` lookup, where glibc is not asked
(DIVERGENCES 39: miri, the nsswitch.conf shapes in which glibc could read
past a heap block or recurse, an answer past 16 MiB), read each line by one parser, `parse_line`, glibc's
`files` rules as the C's `getpwuid()` gets them (DIVERGENCES 70): bytes,
any line length, checked arithmetic for the uid and gid. A name, from
there or from glibc, is kept as its first 32 bytes and printed escaped, a
byte that is no character as `\xNN` (the C prints it raw).
The `passwd` target drives the parser.

**The command line is bytes** (DIVERGENCES 92): `args_os()`, so no argument
can panic the parse. A path (a bare argument, after `--`, `+d`/`+D`, `-e`/`+e`)
is kept as its bytes end to end and quoted escaped, and so are `-c`'s and
`-u`'s values; a byte that is no character where an option letter stands is
an illegal letter (0xff, the C's EOF, ends the options), stood in for while
the letters are read by a private-use character, which a word that holds
one as text does not get (its letters then stop at the byte, as before);
every other option reads text and refuses what is not UTF-8. A command or
login that is not UTF-8 is kept as bytes beside its lossy text and printed
escaped. Where names are matched (Windows) a path argument that is not text
names nothing, never what its lossy spelling names. The `parse_args` target
feeds it raw bytes.

**Under `-E`/`+E` every process is read** (DIVERGENCES 56), as the C reads
it: the gather is not scoped to the processes selected, so a run naming one
PID reads the whole host's descriptors, as a whole-host run does, and its
names of other processes' ends (`PID,cmd,FDmode`) are escaped as NAME is
when they are made, and stored in that printed form; before it prints them
the renderer checks them again and escapes the whole NAME if they hold
anything a terminal would act on. Their length is unbounded (it grows with
the processes sharing a pipe, as the C's does), and the base before them is
recorded by its length, so JSON's `name` never takes them in. The bounded helper's
frame decoders (`read_frame`, `decode_stat`, `decode_error`, `decode_names`)
check every length before they allocate and are unit-tested with malformed,
short, oversized and foreign frames (DIVERGENCES 94), but no fuzzer drives
them.

**A mapped file is `stat`ed by a name its owner chose.** Each distinct
mapping in `/proc/PID/maps` is described by a `stat`: of its path, or, for a
process in another mount namespace (the inodes of `/proc/self/ns/mnt` and
`/proc/PID/ns/mnt` differ), of its link under `/proc/PID/map_files/`, which the
kernel follows into that namespace for `CAP_SYS_ADMIN` alone; to anyone else
the row says `(stat: Operation not permitted)`, as the C's does. Two of the C's
habits here lsof-rs does not keep (DIVERGENCES 102, 103). The C `stat`s a
mapping's name that is no path, such as `anon_inode:[io_uring]`, relative to
its own working directory, so a file planted under that name in the directory
lsof runs in, often a shared one like `/tmp`, is described in the mapping's
place, and a link planted there into a hung file system stops the run;
lsof-rs never `stat`s such a name. And the C ends a mapping's name at a TAB,
so a library its owner named `libssl.so`, a TAB and more passes for the real
`libssl.so`; lsof-rs keeps the whole name. A `stat` of a real path can still
block on a hung file system, as an fd's can: when the mount table lists no
NFS mount a process's own files are `stat`ed in lsof with no limit, as the C
`stat`s them then, and `-b` guards in both only the paths a user names and
the mount table, not these. When it lists one (DIVERGENCES 124, resolved
2026-11-02), every such call (the `cwd`, `rtd` and `txt`, each fd's `lstat`
and `stat`, each mapping, and the parent directories the C's `statEx()`
tries after one fails) goes through the bounded helper, under `-S`, `-O` and
`-b`, as the C makes them through `statsafely()`: none is made in lsof
itself, except under `-O`, which makes every call in lsof with no limit (the
C's segfaults there, 119), and a hung NFS server costs `-S` seconds per call
that meets it. Each such call leaves a killed helper waiting in state D,
holding a pipe descriptor and a reader thread of lsof's, until the server
answers; at most 16 (`MAX_WAITING`) may wait at once. Past that no helper is
started and each further call fails at once with `EAGAIN` (`Resource
temporarily unavailable`, the row's `(stat: …)`), with one warning, so a
dead server under many open files costs 16 limits and a bounded number of
descriptors, threads and processes; before the cap, 40 such files under
`ulimit -n 30` ended the run `can't open pipes`, exit 1, nothing listed
(118). A table that cannot be opened ends the run as the C's does (`can't
fopen(/proc/mounts, "r")`, exit 1): read as empty, it had listed no NFS
mount and turned this routing off in silence. And a process an exclusion
names is not read at all, as the C's `is_proc_excl()` skips it (not under
`-E`/`+E`, 56), so its files on a hung mount cost nothing. A
relative name the C would look up in its working directory there is not
looked up (as 102). `-e` exempts by a plain prefix of
the path, as the C does, so `-e /mnt` exempts `/mnt2` as well.

**What is and is not bounded where `/proc` is not procfs** (since
2026-11-21, DIVERGENCES 175, 177). Replacing `/proc` takes root (a tmpfs
over it in a mount namespace, a chroot with a `/proc` of files), so this is
no attack by another user; it is what an operator's sandbox may hand lsof.
The C waits for ever on a FIFO at `/proc/mounts` (its `fopen()`), and reads
a device there as one line with no end, into a buffer glibc's `getmntent()`
grows until memory runs out (measured: 4.47 GB in five seconds, and the
kernel killed another process for it). lsof-rs opens the mount table in
its own process `O_NONBLOCK` (`text::open_unwaiting`) every time it opens
it: for its mounts, for `-Z`'s question of a type, and for the question
asked of it where no helper can start (`mounts::unopenable`). A FIFO there
is refused, `can't fopen(/proc/mounts, "r"): No such device or address`
(`ENXIO`, the kernel's own answer for a socket there, so that both are one
line); a device is read for one byte and refused unless it is empty
(`/dev/null`, a masked table, is the empty table the C reads it as); a
directory reads as empty, as in the C; a regular file, however long, is
read to 64 MiB (129). Each is measured to end within milliseconds, under
an address-space limit of 256 MiB (`tests/startup.rs`). The offset probe
(177: the C's start-up check that a file's offset can be told, which opens
`/`, seeks it to 1 and asks its own `fdinfo` for the position) reads
`/proc/self/fdinfo/N` the same way, at most 4 KiB, and a failure of any
step only turns `-o` and `+f` off, with the C's warnings.
lsof-rs reads no `mountinfo`. **What is not bounded there**, and is not
promised: every other read of `/proc` in lsof's own process is an ordinary
open and read, as it is in the C: `/proc/self/cmdline` (the helper's
start, `safefs::words`), `/proc/thread-self/status` (`lsof-sigpipe`'s
`blocked()`), and each process's `/proc/PID/...` files (`std::fs::read`
and their parsers), which on procfs cannot be FIFOs or endless but on a
`/proc` of someone's making can, and would hold the run or grow it as they
hold or grow the C's.

**A mount directory is `stat`ed only when the run needs the table, through a
bounded helper** (DIVERGENCES 110, resolved 2026-10-17; its timeout half
2026-10-09 by 94). lsof-rs reads the mount table as the C does: only when a
run needs it — not under `-i` alone, unless `-e` or `+e` is given — once,
where the C first needs it; it skips `autofs`, `pipefs`, `sockfs` and
automounter entries before asking anything of them, never `stat`s an
`-e`/`+e` mount or its source, and `stat`s each other directory once, after
its `Readlink()` (a later row of one it could not `stat` is tried again, as
the C tries it: a directory listed twice that cannot be `stat`ed is asked
twice, by both, measured). Every call is made in a helper process that gets
`-S` seconds (15) for it, where the C's child is under an `alarm()` that works
once per run (118): a hung NFS or CIFS server, or a FUSE daemon that never
answers (measured with `differential/fuse_hang.py`), costs a run that reads
the table that limit per call that meets it — the mount, a path argument on
it, each walk entry there; one `Readlink()` costs at most one — and lsof
exits, is reaped, and closes its output, with the C's warning that it could
not `stat` the mount; the helper it killed waits in the kernel instead, with
one of lsof's threads reading its pipe until lsof exits. `lsof -i :22` and
`lsof -e MOUNT` ask such a mount nothing, and `-i` alone starts no helper
(measured). `-b` makes no such call. The `stat` opens the path `O_PATH`,
which, like `stat(2)`, mounts no automount point, where std's `statx` did, so
a path argument naming one does not mount it either (fixture AUTOFS). The
table is read whole up to 64 MiB of `/proc/mounts` (the C's name for it, a
link to `self/mounts`), which a user who may mount can lengthen; past it,
mounts are left out (129). What stays open:
the C's mount warnings and `Readlink()` messages quote names a mounter chose,
which lsof-rs escapes (`^[`), as the C does but in its raw `avoiding stat(P)`
and `-e` messages (122). A bound AF_UNIX socket's path, like a process's
files, is `stat`ed in lsof with no limit unless the table lists an NFS mount,
and then in the helper (124), and only when a path argument may find the
socket by it; the C's `get_unix()` `stat`s every path `/proc/net/unix` lists.

**The bounded calls run in a second process** (DIVERGENCES 94, 123). lsof
re-executes its own image, `/proc/self/exe` — never the binary's path, which
anyone who can write its directory could replace between lsof's start and
the helper's; run through the dynamic loader, the loader is that image and is
given the program's path, as lsof was — with one fixed argument, an empty
environment, lsof's working directory (as the C's forked child has it, so a
relative path names the same file), `/dev/null` as stderr and two pipes as
stdin and stdout. Its `/dev/null` is opened for reading and writing, as
lsof's own start-up opens it, since an open for writing alone (std's
`Stdio::null()`) waits for ever where `/dev/null` is a FIFO, and had held
every run that started the helper there (DIVERGENCES 123; the C, which
opens it once read and write, lists).
The helper serves only on pipes; every frame is length-checked on both sides
before anything is allocated, and lsof takes no reply from a process that did
not greet it with the protocol's magic and version. A user who runs the
hidden argument by hand gets nothing they could not do anyway: the helper
`stat`s and reads links as its caller, and lsof-rs is never setuid on Linux
(§3). The helper names lsof's `/proc/PID` for `/proc/self`, however a path
spells its way there, by the pids procfs gives (DIVERGENCES 89). One killed
on a timeout can stay in state D until the file system answers or its
connection is aborted, holding its pipes and `/dev/null`. It holds nothing
lsof was started with: lsof closes every descriptor from 3 up before
anything else, as the C does, and the helper, the same binary, closes from
3 again as it starts (DIVERGENCES 170, below); until 2026-11-21 a helper
kept what lsof had been handed without close-on-exec, and a reader waiting
for EOF on such a pipe waited as long as the helper did. The C's child, a
fork, holds its two pipes alone. The helper also holds what its call opened, which the C's child does not:
the `O_PATH` descriptor of a `stat` (std's one `stat` that mounts no
automount point) or a directory it was listing, on the file system that did
not answer. **Whatever `stat`s `/proc/HELPER/fd/N` meanwhile waits there
too**: measured, before lsof-rs learned to skip them, its own whole-host run
hung on its killed helper's fd 3, and the C's `lsof -p HELPER` does. lsof-rs
neither `stat`s nor lists a helper's close-on-exec descriptors — exactly the
ones it opened; its pipes, `/dev/null` and what it inherited are not — for
this run's helpers by pid and another run's when it runs the same file
(`/proc/PID/exe`) with the helper's argument; a program that only names
itself so is not skipped. **Telling another run's helper never blocks**
(found by row 124's review, fixed 2026-11-02): that test had `stat`ed
`/proc/PID/exe` in lsof's own process, unbounded, for any process with
lsof's command name and the helper's argument, which anyone may start from
a file on a FUSE mount of their own whose daemon then stops answering; every
run that saw the process, root's included and NFS listed or not, waited in
the kernel (measured: a minute, until the fixture's lifetime aborted it).
Now `/proc/PID/exe` and `/proc/PID/ns/mnt` are read as links first, procfs's
answers that reach no file system, and only a process whose executable
reads as lsof's own path in lsof's mount namespace is `stat`ed, a file lsof
itself was loaded from (`HelperFds::among_by`; bounded_calls.rs
`a_look_alike_helper_on_a_mount_that_never_answers_stalls_no_run`). Another tool, the C's lsof, or an lsof-rs that is
not the same file, waits on it until the file system answers; so does any of
them on an lsof `-O` waiting in its own `stat`, which holds the same
descriptor (119).

**A `+d`/`+D` entry was `stat`ed twice** (DIVERGENCES 111, resolved
2026-10-10). The walk `lstat`ed each entry, then `stat`ed the same path again,
following links, to identify it. A local user who could rename in the walked
directory could swap a link in between, so the entry took another file's
identity, even on another device past `-x f`, and the processes holding that
file were listed under the walked tree (measured: a file renamed into a link to
a file on a tmpfs, during the first call). It mattered most for root walking a
directory others can write, such as `/tmp`. Now an entry is what its one
`lstat` says, as the C's (`arg.c:1014,1077`): its identity, the `-x f` test,
whether it is a link and whether `+D` descends into it all come from that call,
an `O_PATH|O_NOFOLLOW` open and a `stat` of the descriptor, which a rename
after it cannot change, and never from the listing's `d_type`. A link `-x l`
follows gets one `stat` more, whose result stands for the entry. The directory
itself is the option's one `stat`. `differential/walk_race.py` renames entries
while strace holds that call, before it runs and after, and the directory while
strace holds its listing, and lsof-rs does what the C does in each.

Two exposures remain, both the C's as well, since both walk by name:

- **A directory is listed by its name, after its `lstat`.** One that is
  swapped for a link between the two is listed through the link, wherever the
  renamer points it, by the C's `opendir()` as by lsof-rs's listing (measured:
  `walk-race-dir-to-link-descends`). Each entry found there is still `lstat`ed
  and held to the top directory's file system unless `-x f`, and the
  directory's own item keeps the identity its `lstat` saw. Opening it
  `O_NOFOLLOW` and comparing identities would close this beyond the C; it is
  not done.
- **The top directory's identity is taken when the option is parsed, and its
  listing made later.** For the first `+d`/`+D` both read the mount table in
  between, at the option: the C's `ck_file_arg()` reads and `stat`s it before
  `OpenDir()` (`arg.c:184,915`; 117 calls between the two here, 30 `stat`s and
  86 `readlink`s, measured with strace), lsof-rs right after the option's
  `stat` too (110). Since 2026-11-01 lsof-rs lists the directory there as
  well, walking it where its option stands, as the C does (DIVERGENCES 82),
  on every platform but Windows, where the walk waits for the run; for a
  later one both have the table already and open the directory straight
  after its `stat`. A directory
  renamed in that window is listed as whatever is then at the name, under the
  identity the `stat` saw (measured: `walk-race-top-to-link`, the same in
  both).

**A path argument named files on other file systems** (DIVERGENCES 101,
resolved 2026-10-09). lsof-rs identified a file by its DEVICE cell and inode,
and a device node's DEVICE cell is the device it names, which nodes on other
file systems name too. So `lsof -t /dev/pts/N`, which an operator may hand to
`kill`, also gave every process holding pty N of another devpts instance:
devpts numbers pty N inode N+3 in every instance, and any local user who can
make a user namespace can mount one and open pty N there (measured as
`nobody`). A container's own `/dev/null` was the host's too. And a mapping of
a node the C could not `stat` was missed, so `lsof /dev/zero` run as non-root
said nothing of a container's. The identity is now the C's, `st_dev` and the
inode, a node's on the file system that holds it, so another instance's pty
is another file.

**An `-i` error message printed its argument raw** (DIVERGENCES 112,
resolved 2026-10-17). `lsof -i "$untrusted"` could write terminal control
sequences to stderr: `-i $'@[1::\e[2J'` wrote one ESC byte. The C escapes the
argument after `-i ` with `safestrprt()`, and lsof-rs's parser now reads the
spec as the C's `enter_network_address()` does and quotes it the same way:
`unacceptable Internet address in: -i @[1::^[[2J`, byte for byte (measured on
217 malformed specs). Several other messages quoted an argument raw too, the
`+c`, `-r` and `-c` refusals among them; and the C itself prints raw the
`-i` protocol, host and service it names in parentheses, an option letter
(`%c`), `-K`'s value, the `-c` conflict, every `-s` message and the `-d`
mixture's item (a C-DEFECT, 122). Every message lsof-rs prints that quotes an
argument now goes through one constructor that escapes it, and a property
test runs every option letter, under both prefixes, its value attached and as
the next word, with hostile values, asserting that no error and no line the
parse prints holds a control character (U+2028 and U+2029 included); the
`parse_args` fuzz target asserts the same of every error it reaches.

**Reverse DNS on Windows tells a resolver which peers the host talks to.** It
is the default there, as in the C, and as on Linux (below).
The names that come back are chosen by whoever answers for the peer's address,
and they are escaped like any name; each lookup is waited on for at most 2 s,
each distinct address is looked up once per run, and at most 8 lookups are
dispatched at a time (`lsof-backend-windows::hostnames`). A lookup abandoned at
2 s may keep its OS query running until the resolver gives up.

**Memory under input someone else sizes** (found 2026-10-04, from the code, not
yet measured at scale). lsof-rs reads `/proc/net/*`, `/proc/PID/maps` and each
`fdinfo` whole, where the C reads them a line at a time; it keeps two strings
per socket (until 2026-10-30 it also kept, for each foreign network namespace,
that namespace's whole socket table, to read one protocol name from it; it now
asks the kernel for the name instead, below); its maps reader removes repeats with a linear scan per mapping, as the C
does, but over lines it has already copied; and listing a process's tasks
copies the process's rows for each task before discarding them. A host with a
million sockets, a process with 65,530 mappings of long names, an epoll fd
watching a million fds, or a JVM with a thousand threads makes these costs
visible; the resource gate's 400 synthetic processes cannot. DIVERGENCES 30
and 81 hold what was measured.

**The parse's error lines are bounded whatever the argument list repeats**
(DIVERGENCES 83). The argument list is the invoker's own, but a script may
build it from data (`-p $(pgrep …)`), and the C prints each error where it
meets it, holding nothing. lsof-rs holds the lines it reads on after until
1 MiB, then prints them in order, checked as each is stored: checked at a
word's end only, one 128 KiB word of `-s tcp:,,,…` (a line quoting the whole
word for each comma) had held some 17 GB. `-p`/`-g` look up what they have
entered in constant time (308 450 PIDs: 0.08 s, where a linear search took
31 s). The resource gate's `state-empty-names` and `fd-list-items` cases pin
the memory bound.

**A socket no table lists is named by one system call, made on a descriptor
lsof-rs pinned first** (DIVERGENCES 22). The C names such a socket — an
unbound UDP, UDP-Lite, TCP or netlink socket, AF_VSOCK, a ping socket, any
socket of another network namespace — with `getxattr("/proc/PID/fd/N",
"system.sockprotoname")`, through the link of a descriptor its owner may
replace at any moment: a file swapped in on a FUSE file system whose daemon
does not answer would have the C wait on that daemon (FUSE forwards `system.*`
attributes). lsof-rs opens the link `O_PATH` (which makes no file system
call on a local or FUSE file, and follows only the kernel's own magic link),
then reads the pinned descriptor's own link, `/proc/self/fd/K`: the kernel
spells it from the dentry (`d_path`) without asking any file system, and only
a sockfs inode spells `socket:[N]`. Only when it is `socket:[inode]`, the
inode the link named, is the attribute read, through that same
`/proc/self/fd/K`, so the call reaches sockfs, whose handler copies a
kernel-chosen name of at most 32 bytes into a 32-byte stack buffer; anything
longer is `ERANGE`, and the row says `can't identify protocol`. The name is
printed through the same escaping as every NAME. The descriptor is closed
before the row is built. Until Batch A's review the identity check was an
`fstat` of the pinned descriptor, and FUSE answers that: a swapped-in file on
a mount whose server never answers held it (measured with
`differential/fuse_hang.py`); the readlink does not, and a FUSE test pins it
(`net.rs`, `a_swapped_in_fuse_file_is_never_asked`). What is not narrowed:
the `O_PATH` open follows the link, and a file system that revalidates a
dentry on open (NFS, `d_weak_revalidate`) may be asked there; and the `stat`
of each fd's link that both binaries make before any of this is unbounded,
as it always was (above).

**Under `-E`/`+E`, the kernel's `NETLINK_SOCK_DIAG` dump of AF_UNIX
sockets is read** (DIVERGENCES 56), to name a UNIX socket's peer as the C's
`get_uxpeeri()` does. The socket is lsof-rs's own (`AF_NETLINK`,
`SOCK_DGRAM`, close-on-exec) and sends one 40-byte request it built
itself. An unconnected netlink socket is bound (autobound) to a port when
it first sends, and any process with `CAP_NET_ADMIN` in the run's network
namespace can unicast to that port (measured: root reached another
process's `NETLINK_SOCK_DIAG` port, `nobody` could not), so the C's
socket, which checks neither the sender nor its own sequence number (0),
can be fed a forged dump, cut short with a forged `NLMSG_DONE`, or held
with a trickle of datagrams. lsof-rs, changing nothing it prints, reads
only the kernel's answer: the socket is `connect()`ed to the kernel (port
0), so the kernel delivers it nothing from another port; a datagram whose
sender is not port 0 is dropped all the same; and a record that does not
carry the request's own sequence number, random and never 0, is skipped.
Every length in what is left is treated as hostile all the same, since a parser that trusts a length is
one kernel bug or one changed layout from reading out of bounds. `diag.rs`
reads them as bytes in safe Rust: each `nlmsghdr` and each attribute's
length is checked against what is left of the buffer before it is used, a
length that claims more ends the reading of that buffer (as `NLMSG_OK()`
and `RTA_OK()` end the C's), and a peer or pending connection is a whole
`u32` or nothing (the C reads four bytes whatever the attribute's length).
Memory is bounded twice: the receive buffer is 32 KiB, reused; and only a
socket the run's own `/proc/net/unix` lists is given an end, and only one it
lists is named (the C's `check_unix()`), so a dump of any size keeps at most
one entry of some 40 bytes per socket of a table already in memory. The
C's buffer is `SOCKET_BUFFER_SIZE`, `min(getpagesize(), 8192)`
(`dsock.c:47`): 4 KiB with 4 KiB pages, 8 KiB with larger ones. The bytes
read are capped at 64 MiB and the whole dump at 5 s, every `recv()`
together (`SO_RCVTIMEO` set to what is left before each), past which the
dump is read no further, as when the C's `recv()` fails; the C would wait on
the kernel indefinitely. Nothing is asked unless `-E`/`+E` is given, and then
only at the first socket past the C's raw, netlink and packet tables, as the
C asks (the resource gate's `whole-host-E` case measures the cost). A
netlink socket that cannot be made (a seccomp filter, a sandbox without
`AF_NETLINK`) is the C's `Error()` in both: said in the C's words, exit 1,
nothing listed. The reply reader is fuzzed (`netlink_diag`), with
`-timeout=10` in CI, so that a length that stopped the reader moving on
would be a reported hang rather than a stalled job; each record and
attribute is left by at least its header's length, whatever it claims.

**`-E`/`+E` output grows with the square of an object's holders, as the
C's does.** Each row on a pipe, socket, pty, eventfd or queue names every
other holder, so N processes sharing one object print N rows of N
holders: 2,000 forked processes on one pipe (a `make -j` jobserver's
shape) printed 276 MB, the C in 281 MB of memory and 16.1 s, lsof-rs in
296 MB and 3.5 s (measured). Each holder's text is bounded; the number of
holders is the host's.
The same run reads each pseudoterminal master's `tty-index` from its fdinfo
again, by the same bounded text reader as every fdinfo.

**One third-party crate reaches the Linux binary, for those calls.**
`getxattr(2)` has no std API; the maintainer chose (2026-10-30) a dependency
over FFI of the crate's own, so `lsof-backend-linux` keeps
`#![forbid(unsafe_code)]` and the port's `unsafe` stays in the native
backends that cannot avoid it: Windows, and since 2026-10-31 FreeBSD (below). The crate is `rustix`, pinned exactly (`=1.1.6`, a release more than
two weeks old when it was taken; moved from 1.1.5 on 2026-11-11 for
RUSTSEC-2026-0486, an unsound zero-length-buffer path in the xattr
functions that lsof-rs's one call, with a fixed 32-byte buffer, did not reach), with no default features and only `fs`
and, since 2026-11-06 (the maintainer's decision, for `-E`), `net`, which
turns on `linux-raw-sys`'s `net`, `netlink`, `if_ether` and `xdp` modules
(constants and struct layouts) and adds no crate.
On x86_64, aarch64, arm, riscv64 and x86 Linux it issues the system call
itself (its `linux_raw` backend, inline assembly in `rustix`, not here) and
compiles in `bitflags` and `linux-raw-sys` alone; `libc` and `errno` are in
the lock file for its other targets and under miri, and are not built on
those. All five are MIT OR Apache-2.0 (rustix and linux-raw-sys also Apache
with the LLVM exception), allowed by `deny.toml`, from crates.io only, and
the lock pins each by checksum (`libc` held at 0.2.190, more than two weeks
old). What lsof-rs *asks* of the crate is `getxattr` on a path it
formatted itself, and under `-E` `socket`, `connect`,
`setsockopt(SO_RCVTIMEO)`, `sendto` and `recvfrom` on its own netlink
socket, but that bounds nothing a
compromised release could do.
`rustix` ships a build script (`build.rs`, 281 lines, identical in 1.1.5 and 1.1.6) that cargo
compiles and runs at build time, on every developer's and CI's machine, with
their privileges; it runs `$RUSTC` (or `$RUSTC_WRAPPER`) to probe the
compiler. It and `libc` (since 2026-11-18, through `lsof-sigpipe`, below) are the
crates with a build script in the Linux build (`bitflags` and
`linux-raw-sys` have none). And any code linked into lsof-rs can
run before `main` (static constructors, `.init_array`) or wherever its call
graph reaches, inside lsof-rs, often as root, `forbid(unsafe_code)` in this
repository notwithstanding. The mitigations are the ones that apply to any
dependency: the version is exact (`=1.1.6`), so no release is taken without
an edit here; `Cargo.lock` (and `fuzz/Cargo.lock`) pin each crate by
checksum, so a crates.io artifact that changed under the same version fails
the build; `cargo deny check` gates licences, sources (crates.io only),
bans and advisories in CI; and a bump is a change of its own, reviewed
(including its `build.rs`), taken at least two weeks after publication. The
Windows binary links no new crate. Since 2026-11-18 `rustix` also has its
`std` feature (its file descriptors are std's, so a descriptor std opened
can be polled and a rustix one read as a `File`; no crate added) and
`event`, for the `poll(2)` that waits on a zone file that is no regular
file.

**`lsof-ctype` asks the C library which characters the locale prints**
(DIVERGENCES 187, 2026-12-26), and what they are to `-c /regex/` (38,
2027-01-01). Thirteen `unsafe` blocks: `newlocale()`, `uselocale()` twice (put
in force, put back), `mbrtowc()` twice, `iswprint()`, `isprint_l()`, and for
the expression `isalpha_l()` and the eleven like it, `toupper_l()` and
`tolower_l()`, `btowc()`, `wctype()` with `iswctype()`, `towupper()`, and
`wcrtomb()`, the one that writes, into 16 bytes (`MB_LEN_MAX`) of the
caller's own. No crate added to the lock file but itself. What it trusts, and
what it does not:

- *The locale's files.* `newlocale()` maps the locale the environment names
  (`LOCPATH`, `LC_ALL`) and, for a charset that is not UTF-8, glibc loads a
  conversion module (`GCONV_PATH`): code chosen by the environment of the
  user who runs lsof, exactly as the C's `setlocale()` does, and like
  `LD_PRELOAD` no boundary. glibc ignores both variables in a set-uid
  program; `sudo` drops them.
- *Its answers.* A length is checked against the bytes given before it is
  used, in the crate and again in `lsof-core`'s walk; a wrong "printable"
  can never let an ASCII control byte through, as those are not asked about
  and a character that holds one is escaped.
- *An expression under another locale.* lsof-rs's own engine alone reads it,
  under the bounds it has for a back-reference (§2): its time is polynomial in
  a command, and the C library is asked about each character of the
  expression and of a command, a fixed number of questions each.
- *What reaches the terminal.* In a charset of one byte a character, bytes
  0x80 to 0xff the locale calls printable are written raw, as the C writes
  them. In CP1252 and KOI8-R 0x9b is such a byte, and is the 8-bit CSI to a
  terminal that is not in fact using that charset: the locale's word is
  taken for what the terminal is, as by every program. Under UTF-8 and "C"
  no such byte is ever raw.

**`lsof-sigpipe` is the one crate of the workspace's own with `unsafe` on
every Unix target: what must happen before the Rust runtime starts**
(DIVERGENCES 36, 170, 171). Two things, in one constructor in
`.init_array`, which glibc, musl and FreeBSD's rtld run before `main` and
so before the runtime's initialisation.

*`SIGPIPE`.* The Rust runtime sets `SIGPIPE` to `SIG_IGN` before `main` and
keeps nothing of what it replaced; to die at a closed pipe as the C does,
lsof-rs must know what it inherited. The constructor makes one query-only
`sigaction(SIGPIPE, NULL, &old)` into a zeroed local and stores one atomic;
`restore_default()` is one `signal(SIGPIPE, SIG_DFL)`, which installs no
handler, so no code of lsof-rs's runs on the signal.

*The descriptors lsof starts with* (since 2026-11-21). The C's `main()`
begins by closing every descriptor from 3 up (`closefrom_shim(ctx, 3)`) and
opening `/dev/null` until it holds 0, 1 and 2, and ends, exit 1 with
nothing said, where it cannot (`main.c:173-183`). lsof-rs had done neither:
it listed, and handed to its helper, whatever the shell that ran it had
left open (a file only lsof held was "found", exit 0; a reader of a pipe
lsof had been handed waited on a killed helper), and where `/dev/null`
could not be opened it ran on, or died of `SIGABRT` in the runtime's own
start-up. The constructor now takes both steps, in the C's order:
`close_range(3, ~0U, 0)` by `syscall(2)` (FreeBSD: `closefrom(3)`), else
each descriptor `/proc/self/fd` lists (`getdents64(2)` into 4,096 bytes on
the stack, parsed by safe code that reads nothing outside what the kernel
wrote and ends whatever it holds), else every number from 3 below
1,048,576, whatever the descriptor limit is (a descriptor opened under a
higher soft limit keeps its number when the limit is lowered, and the C's
shim, which stops at the limit, leaves it open); a `/proc/self/fd` that
opens and lists nothing closes nothing, as the C's walk does; then
`open("/dev/null", O_RDWR)`
until the descriptor is at least 2, `close()` of one past 2, and
`_exit(1)` where the open fails.

Closing a descriptor by number is the one thing here that could be
unsound: a `File`, a socket or an `OwnedFd` whose descriptor is closed
under it next closes, or reads, whatever was opened at that number since
(Rust's I/O safety). It is sound at this point and at no later one,
because **nothing of the program has run yet, so no such object exists**:

- The calls are reached through one value, `startup::Kernel`, whose
  constructor is an `unsafe fn` with that contract; it is made once, in
  the `.init_array` function, and dropped there. The steps themselves are
  safe code over a trait of six system calls (`startup::start_up`), and
  the unit tests run the same code over a descriptor table of their own.
  The value's one field is private to a module of its own
  (`startup::token`), so no code, the rest of `startup` included, can make
  one but through that `unsafe fn`.
- The other constructors in the program open nothing: on glibc the C
  start-up files' `frame_dummy` and std's, which stores `argc` and `argv`;
  on musl the start-up files' `__do_init` alone (std has none there).
  There is no `.preinit_array` and no `.ctors`.
  `lsof-cli/tests/startup.rs`
  (`the_binary_has_no_constructor_the_safety_argument_does_not_name`) reads
  the binary cargo built for the test, which has a symbol table: it
  resolves each `.init_array` slot to the function it points at (through
  its `R_*_RELATIVE` relocation where the binary is position-independent)
  and that function to its name, and fails on any entry that is not one of
  these, on a count other than three (glibc) or two (musl), on a
  `.preinit_array` or `.ctors`, and on a shared object the binary asks for
  (`DT_NEEDED`) that is not the C library's own or `libgcc_s` (a shared
  object's constructors run before the program's and are not in its
  file). A stripped binary is held to the count alone, and the test says
  so. An instrumented build (`-C instrument-coverage`, a sanitizer) adds
  its runtime's own entry and fails the test, whose message says that this
  is the case and that the test is not to be loosened for it. **What it
  does not see**: FreeBSD (the test is Linux's); the two test binaries
  that also run the constructor (below); a shared object loaded later
  (`dlopen()`, an NSS module), whose constructors run after the close and
  so cannot have a descriptor closed under them; and whether an allowed
  entry still does what it did (it reads names, not code).
- A shared object loaded before the program (libc; a library someone
  preloads) has run its constructors by then. What one of them opened and
  kept from 3 up is closed, exactly as the C closes it, whose
  `closefrom()` comes after every constructor too: such a library works,
  or fails, under lsof-rs as under the C. NSS modules (DIVERGENCES 39) are
  loaded later, when an account is asked, and are not affected.
- No allocation, no panic, no formatting and no Rust I/O happen there: no
  index, no arithmetic that can overflow (the release profile's overflow
  checks have nothing to trip on), a buffer on the stack, and an `extern
  "C"` function that cannot unwind. `_exit()` runs no handler and flushes
  no stream, and there is none of the program's yet.
- It runs in every process of the binary. The helper the bounded calls
  run in is lsof re-executed (Linux: `/proc/self/exe`; FreeBSD: the
  executable's path): it is given two pipes and `/dev/null` on 0 to 2 and
  nothing above on purpose (std opens its own descriptors close-on-exec),
  so there the close finds nothing and the loop opens and closes one
  descriptor. lsof-rs starts no other process. FreeBSD's helper also
  calls `closefrom(3)` itself (below). The FreeBSD half of the constructor
  (`closefrom(3)`, `open`, `close`, `_exit`) is followed from source and
  lint alone: it has not yet been run on a FreeBSD host.
- It also runs in two test binaries, the ones whose link takes the
  crate's object in (the unit tests of `lsof-cli/src/main.rs`, which
  refers to the crate, and the crate's own; measured with `strace` over
  every test binary of the workspace), and in no fuzz target. A plain
  `cargo test` hands a test binary 0 to 2 alone, so nothing is closed
  there; under a `make` jobserver (or with a descriptor handed to cargo)
  the test binary gets those as well, the jobserver's pipe on 3 to 6
  (measured), and closes them, which no test needs them for. One run
  where `/dev/null` cannot be opened exits 1 with no message, as lsof
  does. Under miri, which runs constructors and has none of these calls,
  the constructor does nothing, as before.
- valgrind keeps its own descriptors out of its client's reach, and the C
  makes the same `close_range()` under it; `valgrind lsof -b …` was run.
  The one Linux job that builds with a sanitizer, `fuzz` (cargo-fuzz's
  ASan), builds targets that do not link this crate. A runtime that kept a
  descriptor open from a constructor of its own would lose it, as under
  the C (measured: an ASan `log_path` descriptor, ld.so's
  `LD_DEBUG_OUTPUT` and `libmemusage.so`'s file are closed in both).
- Windows has no constructor and closes nothing: the crate is an empty
  shell there.

Each `unsafe` site carries a `SAFETY:` comment and is in the `unsafe-audit`
gate (15 blocks: the three for `SIGPIPE`, the one that makes
`startup::Kernel` in the constructor, six system calls on Linux and four
on FreeBSD, one in a unit test that reads its own descriptors through the
real `getdents64()`; `getdtablesize()` went with the sweep's end at the
limit); lsof-core, lsof-cli and lsof-backend-linux keep
`#![forbid(unsafe_code)]`. Its one dependency is `libc` (`=0.2.190`,
already in the lock file for rustix's other targets, MIT OR Apache-2.0, no
default features, a build script that probes the compiler), built on
Linux and FreeBSD only; `cargo deny` audits it with the workspace.

**`lsof-getpw` is the second crate of the workspace's own with `unsafe`
on Linux and FreeBSD, three sites, for accounts** (DIVERGENCES 39, the
owner's decision of 2026-11-20). The C asks `getpwnam()` for each `-u`
login and `getpwuid()` for each owner it prints by name; std has no route
to either. `by_name` and `by_uid` call `getpwnam_r(3)` and `getpwuid_r(3)`
(MT-safe; lsof-rs has threads) with a `struct passwd` zeroed by the crate
(the first site: all-zero is a valid value of a struct of pointers and
integers), a result pointer of its own, and a byte vector of its own
with its true length (a `passwd` holds strings and no array of pointers,
so the C library writes bytes alone into it and needs no alignment of it):
1 KiB first, doubled on `ERANGE` to 16 MiB, one buffer
held at a time, freed before the call returns to the caller. Nothing the
call wrote is read through a pointer: the uid is a field of the crate's
own `passwd`, read only where the result points at that `passwd`; the name
is located by its address's offset into the buffer and read as a slice to
its NUL there, so a source that points outside the buffer, or writes no
NUL, gives no name, never a read of memory the crate does not own. The
name asked is a `CString` the crate made, cut at a NUL. Each site carries a
`SAFETY:` comment and is in the `unsafe-audit` gate; what is not the call
(the buffer's growth, the reading of the call's results) is safe code with
unit tests that miri runs, and under miri the crate asks nothing. lsof-core,
lsof-cli and lsof-backend-linux keep `#![forbid(unsafe_code)]`. Its one
dependency is `libc =0.2.190`, lsof-sigpipe's; no crate is added.

*What it lets into the process.* Calling glibc for an account loads the
NSS modules nsswitch.conf names into lsof-rs, as `dlopen()`ed code with
lsof-rs's privileges (often root's), as it loads them into the C: an
operator who can write nsswitch.conf or install a `libnss_*.so` already
holds what lsof-rs would give them (§5). It also makes the call's
correctness glibc's, and glibc 2.39 misbehaves where a database it walks
for the lookup has an empty list of sources. lsof-rs reads nsswitch.conf
(`users::glibc_may_be_asked`) and does not call glibc, reading
`/etc/passwd` itself, where any of these could happen, all measured:

- a `passwd:` line with no source or opening with an action: glibc's
  `__nss_lookup()` reads past the heap block of the empty list (valgrind,
  `nss/nsswitch.c:73,82`);
- under `compat`, a `netgroup:` line (glibc's default `nis`) with no source
  or opening with an action: at a `+@group` or `-@group` line `compat`
  asks `innetgr()`, whose walk reads past the same block (valgrind, two
  invalid reads through `_nss_compat_getpwnam_r` and `innetgr`; found by
  the 2026-11-20 safety review, which the first guard had missed);
- under `compat`, a `passwd_compat:` line naming `compat` (recursion until
  the stack is gone: the C's SIGSEGV, 139), or with no source (measured
  clean, refused all the same: the same walk over no list).

Every line for each of the three databases is looked at, not only the last,
which glibc 2.39 keeps: a C library whose parser keeps another (glibc before
2.33 had a different one) cannot be led past the guard by a duplicate
line. The cost is an answer: a file with a `passwd_compat: compat` line and
then a `passwd_compat: files` one is read by lsof-rs, its `+` lines as with
no NIS, where glibc 2.39 follows them through `files` (DIVERGENCES 39).
Under valgrind lsof-rs makes no invalid read in any of these shapes; the
base commit made two in the `netgroup:` ones. **Not measured**: what a
module other than `files` and `compat` asks in turn. An LDAP or SSSD
module that resolves its server's name calls glibc's `hosts` lookup, and a
`hosts:` line with no source would have that walk read past its block too;
lsof-rs does not look at `hosts:` for this, as it cannot know which modules
ask which database (no LDAP or SSSD module is installed here; Hesiod's,
which is, asks its name server through the resolver, not `hosts`). The guard reads
nsswitch.conf once a run, glibc whenever it changed: a file rewritten into
one of those shapes while lsof-rs runs is asked, as the C would be; writing
it takes root. FreeBSD's libc has no guard (its `nsdispatch()` was not
measured).

*What it can cost.* A source that blocks (an LDAP or SSSD server that does
not answer, Hesiod's name server) blocks lsof-rs where and as long as it
blocks the C: a login is asked only where the listing prints one, as the
writer reaches it, as often as the C's `printuid()` asks it (a found name
once a run, dropped under `-r` when `/etc/passwd` changes, as the C drops
its cache; a nameless owner each time, twice a table row, once a `-F` set
or `-J` process, once a `-j` line; none under `-l`, `-t`, `-F` without
`L`), and a reader that goes away stops the lookups where it stops the C's
(counts measured with strace against the C, equal in every shape tried,
`| head` included); `-u` asks each name twice, as the C does. Nothing
bounds the call, as nothing bounds the C's (`-S` bounds the kernel calls
only): measured 2026-11-20, after the last change, with a Hesiod server
that never answers (`timeout:1 attempts:1`, a namespace of the run's own),
the C and lsof-rs: a nameless owner's one-row table 4.03 s and 4.05 s, two
rows 8.04 s each, under `-S 1` 4.03 s and 4.04 s, `-F pL` 2.02 s and
2.03 s, `-j` 2.04 s each, `-u` an unknown login 2.01 s each, `-t` 0.03 s
and 0.02 s. Memory: one buffer of at
most 16 MiB at a time, where the C's `getpwnam()` grows its buffer without
bound for any source's answer (measured: a 20 MB password-file line before
root, the C's RSS 42 MB, lsof-rs's 21 MB, root found by both; past the cap
lsof-rs reads the file itself, a line to 1 MiB).

**A second third-party crate, `regex`, reaches every platform's binary, for
`-c /regex/`.** The C compiles the expression with `regcomp(3)`; safe Rust
has none, and the owner chose (2026-11-11) the `regex` crate over refusing
every expression (DIVERGENCES 38). It is a dependency of `lsof-core`, which
keeps `#![forbid(unsafe_code)]`, pinned exactly (`=1.12.3`, a release more
than two weeks old when it was taken) with no default features: `std`, and
four Unicode tables (`unicode-case`, `unicode-bool`, `unicode-gencat`,
`unicode-perl`), which are what glibc's reading under a UTF-8 locale needs.
With it come `regex-automata` (0.4.18) and `regex-syntax` (0.8.11), its
author's; `aho-corasick` and `memchr`, which only its `perf-*` features
build, are in the lock file and in no binary. All are MIT OR Apache-2.0 (the
last two Unlicense OR MIT), from crates.io, pinned by checksum in both lock
files, gated by `cargo deny`; none has a build script. `regex-syntax` forbids
`unsafe`; `regex` and `regex-automata` do not (`regex-automata` holds some
fifty `unsafe` blocks, most in the engines the `perf-*` features would
build), and, as for `rustix` above, code linked in runs with lsof-rs's
privileges whatever this repository forbids. The Linux release binary grows
from 636 KB to 1.66 MB (1.85 MB with lsof-rs's own engine, 2026-11-19, from
1.80 MB). What bounds the engine:

* **Nothing typed reaches it as syntax.** `posix_regex::translate` parses
  the expression by glibc's grammar and writes every literal as a code point
  (`\x{61}`), a byte that is no character as `(?-u:\xNN)`, and only the
  operators, classes and anchors it chose; the fuzz target asserts that
  neither engine refuses what the translator wrote (the crate's refusal of
  a program past the size limit sends it to lsof-rs's own; a debug
  assertion in `CommandRegex::new`, which the fuzz build keeps), and that
  the two answer alike for every expression the crate takes.
* **The reader is one pass, and its depth is bounded.** It recurses only
  into a group, counted against the nesting limit. (Its first version had
  glibc's own look-ahead for a `$` in a basic expression, which calls
  itself once for each `$` of a run: 100,000 of them overflowed the stack,
  as 70,000 end the C with SIGSEGV. It looks at the next two items now.)
* **FreeBSD's grammar (`posix_regex/freebsd.rs`) has the same bounds.**
  Its reader recurses into a group and an alternation, and `fb_re()`
  refuses past the nesting limit before it recurses (200,000 `(` are
  refused in milliseconds; without that check they overflow the stack: the
  safety review of the third run, and a mutant on it since); the cost,
  size and tree limits are the shared ones. Under `i` it writes each list
  out as FreeBSD's `CHIN()` takes it, reading its 2,880-character case
  table once a distinct list; that work and the text written are held to
  `CASE_WORK_LIMIT` (16,777,216) an expression, past which it is `out of
  memory` (the worst inside it, 4,000 lists of different characters or
  1,000 with a class, takes 0.7 s on this host). Its unit tests cover 99,
  100 and 101 levels, 200,000 groups in both forms, the cost, the tree and
  the case work; the fuzz target reads one input byte for the grammar.
* **The crate's time is linear.** It has no back-references and no
  look-around, and its engines (here the PikeVM alone, the `perf-*`
  features being off) match in time proportional to the command's length
  times the program's size: there is no expression that backtracks. A
  command is at most 15 bytes on Linux (63 for a kernel thread).
* **What the crate is asked is bounded before it is asked.** The compiled
  program is held to 8 MiB (`size_limit`), but that alone bounds neither
  the memory nor the time of compiling: the crate first builds each class
  of the locale's as thousands of ranges, folded for case under `i`, and
  60,000 `\W` took 20 s and 2.5 GB before the program was found too big.
  So the reader counts what an expression asks as it reads it
  (`COST_LIMIT`, 65,536 units: a character one, a large class 1,024, so 63
  of them at most), and the crate is not asked for one past that; nesting
  is held to 100 groups, alternations or repetitions (the reader's own
  count; the crate's limit is set above the deepest that lets it write, 332
  of its levels, and its compiler recurses once a level), and an interval's
  count to 32767, glibc's. Measured (release build, this host): the
  costliest the crate takes compiles in 120 ms and 46 MB peak (65,000 `é`
  under `i`); one past the size limit is found so in at most 61 ms and
  16 MB (`^\w{0,800}`, `.{32767}`, `(.{200}){150}`, `[[:alpha:]]{1000}`),
  and is then lsof-rs's own engine's.
* **lsof-rs's own engine takes what the crate cannot or will not** (since
  2026-11-19, DIVERGENCES 38): a back-reference, and what is past the two
  bounds above. It is `lsof-core`'s, safe Rust, and reads each character,
  list and class with `regex-syntax`, the crate's own parser (a direct
  dependency now, at the crate's version; nothing new is built). Its work is
  bounded in the expression and in the command, never by what an interval
  counts: the tree it matches has a node per atom and operator, at most
  262,144 (`TREE_LIMIT`; an argument of 128 KiB holds fewer), and it
  recurses once a level of the tree, whose depth the nesting limit holds to
  about 200; a class
  of the locale's is built once for an expression, however many lists name
  it. Without a back-reference it answers by reachability, a square of bits
  over the command for each node it is working on, held only along the
  tree's depth: polynomial in the command (its cube at worst, for an
  interval), linear in the tree, and no interval written out (glibc writes
  each out, and runs out of memory on `\w*` 32,000 times, on `a{0,32767}`
  12,000 times and on `(a{32767}){32767}`, after 10 to 15 s at an 8 GB
  limit). With a back-reference matching is NP-complete, glibc's own search
  is exponential, and lsof-rs's is held to `SEARCH_BUDGET`, 4,194,304 steps
  a command, each thing it keeps paid for before it is kept, and to
  `SEARCH_MEMORY`, 32 MiB of what it holds (its tables counted by the room
  they have, every 1,024 steps, and the two largest before each grows, so
  that the room a table grows to is counted before it is taken): past
  either the command is taken as not matching (DIVERGENCES 38). Counted
  by steps alone it had held up to 123 MB (a review's measurement; about
  30 bytes a step). Every start is
  searched in turns of the same length, doubled each round, so a match the
  search from one start finds in `t` steps is found within about
  `4 (n + 2) t` steps (`n` the command's length) however long the others
  would take; and before any search the expression is matched as a regular
  one whose back-references match anything, which rules out the starts
  nothing can match from, and a command no start can match costs no search
  at all. A command longer than 1,024 bytes (`OWN_COMMAND_MAX`; no system
  names a process so) is not searched. Measured, against 63 bytes (release
  build, this host, peak RSS of the process): `\w*` 32,000 times compiles
  in 26 ms and matches in 0.45 s at 17 MB; `((((.?)*)*)*)*` 9,000 times
  (128 KiB, the worst found) matches in 1.0 s at 14 MB; 9,000 distinct
  `[[:alpha:]X]` 30 ms and 23 ms, 10 MB; 60,000 `\W` under `i` 54 ms and
  0.10 s, 23 MB; `a{0,32767}` 12,000 times 46 ms and 0.15 s, 23 MB;
  `((((.?){32767}){32767}){32767}){32767}r` 45 ms and 4 ms. Without a
  back-reference the cost grows with the cube of the command: against
  1,024 bytes each `(.{0,1000})` costs about 10 ms (300 of them 3.2 s,
  1,200 12.5 s, measured), so 128 KiB of them would take about two minutes
  for one command; only a Windows image's name, of up to about 777 bytes,
  comes near that length (a minute), Linux's are at most 63 and FreeBSD's
  19. With back-references, every case the reviews found is answered in at
  most 5 ms (`(.*)(.*)(.*)\3\2\1$` against 63 `a` 2 ms, glibc 18.5 s;
  seven `(.*)` and `\1`..`\7$` against 15 bytes 3 ms, glibc 5 s; nine
  named in reverse 2 ms, glibc over a minute; a repetition of an
  alternation of groups each read after it, `^((.)|(.*)|(.*))*\4\3$`
  against `systemd-journal`, 4 ms, glibc 6 ms, and
  `^((.)|(.*)|(.*)|(.+))*\4\3` against 63 bytes 2 ms, glibc 0.45 s, where
  the search before a pass was walked at a time ran past the budget and
  said no match); at a bound about 0.4 s, and at most 32 MiB above what
  the process held before (the most measured: 28.5 MB, VmHWM less the
  harness's 3.4 MB, over 400 random expressions against a 63-byte name
  and the 60 pairs below that reach a bound), no match. How often a bound
  is reached: never on the reviews' cases (the most 5,639 steps for the
  last review's; under 50,000 for the earlier ones), nor on 18,000 random
  pairs of an expression of one to seven groups and a command name of this
  host (the most 97,271 steps); on 3 of 9,000 random
  expressions of three to nine groups each named again in random order,
  against a 63-byte name, none of which has a match when searched with 32
  times the budget (glibc says no match for each), and the 3,942 that
  match were all found within it; and on 60 of 6,000 random pairs of a
  repetition of an alternation or a run of groups, each named again, and
  a name of 14 to 63 bytes (1 in 100), 2 of which have a match, found past
  4.2 million steps, that glibc finds in 0.09 and 0.53 s: there lsof-rs
  says no match where the C matches. Of the other 58, 55 have no match
  when searched to their end and 3 are not answered with 32 times the
  budget either; glibc says no match for all but one, on which it runs
  past 20 s.
* **A match is asked once a command name, and only where the C asks it.**
  Each expression keeps its answer for a command name (1,024 names of at
  most 256 bytes), so a run pays for a name once, not once a process (by
  the crate, the worst program under 8 MiB costs 18 ms a 15-byte name and
  70 ms a 63-byte one: 1.1 s for `(.*.*){8000}z` over 79 processes); and
  under `-a` a process that `-p`, `-g` or `-u` excludes is not asked about
  `-c` at all, as the C's `is_proc_excl() || is_cmd_excl()` does not ask
  it. So a run costs at most the cost of a command (above) times the
  distinct command names it asks about times the `-c /regex/` words. The
  expression is the invoking user's, and so is how many `-c /regex/` words a
  command line holds: there is no bound on their number, as the C has none,
  each within its own bounds. The number of distinct names is other users'
  to choose (each process names itself), so the product is theirs to
  raise too, never past those bounds. Measured on this host with 400
  sleepers of distinct 15-byte names added (490 distinct names in all),
  whole-host runs (`-t -c /EXPR/`), lsof-rs against the C (on a host busy
  with other work, so roughly): `sl(e)\1p` 0.02 s and 0.02 s; four `(.*)`
  named in reverse at the end 0.14 s and 1.1 s; seven named in order
  0.28 s, and the C past 20 minutes (about 5 s a name); nine named in
  reverse 0.33 s, and the C past 20 minutes; `((.?)*)*` 16,000 times
  (128 KiB, no back-reference, lsof-rs's matrices) 43 s, and the C past 20
  minutes; a nine-group expression with no match (the slowest kind for
  lsof-rs) 0.96 s, and the C 0.05 s, which is the one measured where the C
  is the faster.
  Under `-a -p` of one 15-byte process, seven `(.*)` named in order: lsof-rs
  0.01 s, the C 4.6 s (lsof-rs of 2026-11-19: 12.6 s, and no match).

**`-i @name` can make lsof-rs wait on a name server, as it makes the C.**
A host name is looked up where the option is read, before anything is
listed. From `/etc/hosts` and for a name that is a number, nothing leaves
the host. Any other name goes to the system's resolver (`getaddrinfo()`
through `std`, so libc's code and its own parsing of the reply, in process),
which follows `/etc/nsswitch.conf` to DNS under `/etc/resolv.conf`'s
timeouts: a name server that does not answer holds the run for those
timeouts, once a name (measured: 2.0 s under `timeout:1 attempts:2`, where
the C, which asks once for each IP version, took 4.0 s), and there is no
bound of lsof-rs's own, as the C has none; the bounded helper (`-S`) is for
the file system, and is not asked. A run with no `-i @name`, or with an
address, asks nothing for its selection; the names of the sockets it
prints are a separate lookup, below (DIVERGENCES 154).
What comes back is a list of addresses, kept to 128 a name; a wrong answer
selects the wrong sockets of the invoker's own listing, nothing more. A
service name is read from `/etc/services` alone, where nsswitch.conf has
glibc read it.

**A socket's host name, on Linux, is a PTR query of lsof-rs's own, and its
reply is attacker-controlled bytes** (DIVERGENCES 154). The C asks glibc's
`gethostbyaddr()` for each address a printed socket row holds, once a run,
and so, by default, does lsof-rs: from `/etc/hosts`, and from DNS where
`/etc/nsswitch.conf` puts it, by a query it makes itself over `std::net`,
because `std` has no reverse lookup and these crates may not call
`getnameinfo()`. What that adds:

* *What the query tells a name server.* Which addresses this host has
  sockets with, as the C's queries tell it, and no more of them than the C's:
  each row is named as it is written, so a reader that goes away (`| head`)
  ends the lookups at the next 4 KiB write, as the C dies of SIGPIPE at its
  next flush (measured, 300 sockets: 85 queries, the C 84; 301 before the
  review), and a `-r` run that cannot `stat` /etc/passwd ends before any
  lookup (0 in both). `-n` sends none, and so do `-t`, `-F` without `n` and
  JSON, which print no host name. Every differential case and resource-gate
  run sets `RES_OPTIONS=attempts:0`, under which neither binary asks a
  server at all (passed through `sudo` too), or runs in a namespace whose
  only server is the harness's own; the integration tests in
  `crates/lsof-cli/tests` that can list a socket pass `-n -P`, are narrowed
  to rows that are no Internet socket, set `attempts:0`, or run in a network
  namespace of their own (`names.rs`).
* *Who can answer.* Each datagram socket is connected to its server, so the
  kernel drops a datagram from any other address or port; a reply must carry
  the query's id, 16 bits from `std`'s randomly keyed hasher (glibc uses its
  own), and its question, or it is waited past as glibc waits past it; the
  source port is the kernel's ephemeral one. An attacker off the path must
  guess both, as against glibc.
* *What a reply can make the parser do.* It is read in safe Rust from a
  buffer of at most 65,535 bytes. A name is unpacked as glibc's
  `ns_name_unpack()` unpacks it: every label and compression pointer counted
  against the message's length, so a pointer loop ends after at most that
  many bytes; at most 255 bytes in wire form, 256 characters as text (glibc's
  limits, measured), or it is no name. No recursion, no loop longer than the
  reply. Fuzzed: `dns_reply`, 986,632 runs in 91 s on the final reader (the transport
  with its reset and its deadline-only TCP loop; 1,930,475 in 181 s and
  1,033,156 in 91 s on earlier readers) with no failure.
* *What a reply can make lsof-rs print.* A name with an ESC, a newline or a
  byte past ASCII is written as glibc writes it, `\027`, and that again
  through `safestrprt()`'s rules (`\\027`), as the C prints it (measured): no
  byte of a reply reaches the terminal raw. JSON prints no looked-up name.
* *How long a server can hold a run.* glibc's own schedule for its
  datagrams: each of the first three servers in turn for `attempts` rounds,
  waited for `timeout << n` seconds (divided by the servers' count but for
  the first, one second at least), a stranger's datagram extending nothing.
  A TCP exchange after a truncated reply, which glibc waits on without a
  limit, has as long again as the same server's datagram attempt, however
  many messages come (a reset of the first is connected again once, within
  that time, as glibc does). Worst case: 490 s an address (`timeout:30
  attempts:5`, three servers: 450 s of datagrams and 40 s of TCP), each
  distinct address once a run; the C's has no bound, its TCP path blocking
  in `connect()` and `read()`. Measured against the C with a server that
  never answers (`timeout:1 attempts:1`, five addresses): 5.15 s against the C's 5.03 s (1.02x), and 3.62 MB of RSS against
  2.80 MB (1.29x) (the
  resource gate's `names-silent-resolver`, one sample; it varies from run
  to run).
* *On FreeBSD* the C library asks and parses, as for the C: what a server can
  do to its resolver it can do to the C's. lsof-rs gives it a buffer and its
  true length, reads a name only where it lies in that buffer, and prints it
  through the same escaping; a silent server holds a run for
  `resolv.conf(5)`'s timeouts, each address once. Measured (DIVERGENCES 185).
* *What a run keeps.* Each distinct address's name, cut at 4,097 bytes (past
  what the C's NAME buffer prints: a longer one prints as no name at all);
  each port's service name; once the C's ten single lookups are spent, the
  services file read once, a line at a time, keeping at most one name a port
  and protocol, as the C's `fill_porttab()` keeps them (2 x 65,536 names of
  at most 4,097 bytes, whatever the file's size; measured with 2 million
  entries `a N/b`: 10.2 MB of RSS, the C 10.2 MB, 238 MB before the review).

**The files a name is read from are read in bounded memory and time, and
only if they are files.** `/etc/hosts`, `/etc/services` and `/etc/passwd`
are read a line at a time, a line to 1 MiB (a longer one is passed over, as
one that names nothing; glibc reads a line of any length into memory it
grows) and a file to 256 MiB; `/etc/nsswitch.conf` and `/etc/host.conf` to
1 MiB; `/etc/resolv.conf` a line at a time to its end, a line to 1 MiB and
the file to 256 MiB (glibc reads any size), past either taken as a file
glibc cannot load, never parsed in part; the addresses kept for a name to
128, the accounts kept from a password file to 1,048,576, the resolver's
answers kept to 64 names. Each is opened only if it is a regular file,
looked at before it is opened and again after, and opened without blocking:
a FIFO in its place would hold `open(2)` for good, which holds the C
(measured), and one put there between the look and the open is opened
without waiting and refused; a device has no end. The null device is read as
the empty file glibc reads (no `open(2)`). Such a services or password file
is read as none; such a hosts file ends a host lookup with no name and no
query (glibc never gets past it: it waits, or its buffer grows until the
lookup fails); such a host.conf or resolv.conf names no host and asks
nothing, as glibc cannot read on past it (a resolv.conf that is a
directory or a socket is the same: glibc's load fails, measured); such an
nsswitch.conf, like a directory there, as one glibc cannot read, under
which no login, host or service name is known. And a name is not handed to `getaddrinfo()`, which reads those
files itself with no such care, while one of them (or `/etc/resolv.conf`,
`/etc/gai.conf`) is a FIFO or a device: the name then has no address.
Measured, each of the five as `/dev/zero`, a FIFO, a directory and
`/dev/urandom`, under `ulimit -v 3000000`: every run ends within 0.1 s.
The first version read a line with no bound, and `/dev/zero` as
`/etc/hosts`, `/etc/services` or `/etc/passwd` ended a run in an allocation
failure (SIGABRT); for `/etc/passwd` that was every run that prints a
login, and older than these rows. The readers take arbitrary bytes (fuzzed,
`netnames`).

**`-r mFMT` and `+m m` read files the invoker names, in bounded memory**
(DIVERGENCES 152, 153). The zone file `TZ` names, or `/etc/localtime`, is
opened `O_RDONLY|O_CLOEXEC|O_NONBLOCK` and `fstat`ed (since 2026-11-18;
`lsof-backend-linux/src/zonefile.rs`). A regular file of any size is parsed
as glibc's `__tzfile_read()` parses it, a version 2 file's reads bounded by
`st_size` and a version 1 file's by what its header says follows (read to
its end where `st_size` says less, as glibc's `fread()`s read it, at most
64 MiB of data), every count checked against the bytes the file holds
before anything is kept; its data is copied into memory up to 64 MiB and
the descriptor closed when the read is done, and past that read where it
lies, a 64 KiB piece at a time, the path opened again for each piece and
checked to be the same file (device, inode, size, modification and change
times), no descriptor kept between them; a name is kept to 16 MiB (more
than any marker can show), so memory does not grow with the file.
Measured, `-r1c1m%Z%z`: a 20 MiB footer, the C 23,240 KiB of RSS and
lsof-rs 10,344; 10,485,760 transitions (90 MiB), the C 94,908 KiB of peak
RSS and lsof-rs 3,748 (`VmHWM`, 2026-11-19, after the change; 3,728
before it), the same output (`CCC+0300`) and run time (1.1 s with its
one-second sleep). An open that a write lease another process holds
refuses (`EWOULDBLOCK`) is tried again every 10 ms within the same 3
seconds a stream has, never in a loop that does not sleep. Anything else is read only after `poll(POLLIN)` says it is
ready, for 3 seconds in all, the 44-byte header and then at most a version
1 file's data, as glibc can use from a stream: a FIFO with no writer holds
lsof-rs 3 seconds where the C waits for ever (measured: `TZ=FIFO`, the C
killed at 8 s, lsof-rs done in 4.03 s with its one-second sleep), and
`/dev/zero` costs one 44-byte read. Opening a device has whatever side
effects its driver gives an open, as glibc's open does; `O_NONBLOCK`
removes only the wait (a terminal's for its carrier). With `TZ` unset
`/etc/localtime` is `stat`ed at each marker and read again where it
changed, as glibc does. Fuzzed (`timefmt`, 1,890,400 runs in 1,201 s, the
file read as a regular file and as a stream); in secure-execution mode only
the system's zone files, as glibc.
The marker's buffer is the C's, eight bytes a byte of the
format and nine more, so at most 1 MiB for the longest argument Linux
passes. The mount supplement is read only if it is a regular file, at most
16 MiB, in the C's 8,191-byte lines, and a line it quotes in a complaint is
escaped where the C prints it raw (fuzzed, `mount_supplement`, 1,521,540
runs in 181 s); a FIFO, a pipe or a device named as the file is never
opened, and every other file is opened without blocking, so neither a FIFO
named as the file nor one put in a regular file's place after it was looked
at can hold the run (one swapped in is opened, without waiting, and refused
unread; no FIFO or device is ever read). Measured, the C's `fopen()` waits
on a FIFO with no writer (the first version of this reader did too, before
the inventory's cross-check found it), reads one that has a writer to its
close, reads `/dev/zero` until it is killed, and dies (exit 139) on an
empty file or `/dev/null`; lsof-rs says `error reading` the FIFO, pipe or
device and reads no mount from the empty file. A name that leads to a
descriptor lsof was started with (`/dev/fd/9`) is gone, as in the C: both
have closed it (DIVERGENCES 170). And the file is asked of `access(2)`
first, the **real** user's and group's rights, as the C's `is_readable()`
asks (DIVERGENCES 172; rustix's safe call). The check is **advisory**, as
the C's is, and in the C's order, check then open: a name that changes
between the two (a symlink flipped) is opened as the effective user all
the same, in both (the review of 2026-11-21 did it, with the open delayed
under `strace`, and each quoted the other file's first line), and lsof-rs
makes one more lookup in that window than the C. It is no barrier because
none is needed: lsof-rs is never set-user-ID (§3), so the real and
effective users differ only where a wrapper made them differ, and that
wrapper's user may read the file anyway. Until 2026-11-21 the file was
opened as the effective user with no check at all. On FreeBSD the zone file is opened the same way, with FreeBSD's
`O_NONBLOCK`, and anything but a regular file is not read.

**The FreeBSD backend's FFI for its records is six libc calls, and it reads
bytes, never structs.** `std` has no `sysctl`, so `lsof-backend-freebsd` declares
`sysctl`, `sysctlbyname`, `getfsstat`, `statfs`, `geteuid` and (for the
helper below) `closefrom` itself, in `src/sys.rs`, the only module where
`#![deny(unsafe_code)]` is lifted: seven `unsafe` blocks, each a call, none
added or changed by the 2026-11-21 work. Each
wrapper owns a byte vector of the size it tells the kernel, and returns it
truncated to what the kernel wrote; no pointer outlives a call, and no
returned byte is cast to a Rust type. Since 2027-01-02 five more blocks there
call `netdb.h`'s `gethostbyaddr_r()`, `getservbyport_r()`,
`getservbyname_r()`, `getservent_r()` and `setservent()`/`endservent()`
(DIVERGENCES 185). Those fill a struct of pointers; the pointers are compared
with the buffer's own address and never followed, and a string that is not in
the buffer is no name. Everything after that is safe code in
`kinfo.rs`. Every read is bounds-checked and answers `None` past the end. A
`kinfo_file`'s stated length is trusted only between the fixed part's size
and the whole record's, and within what is left of the buffer; any other
length ends the list. A `kinfo_proc` whose `ki_structsize` is not the size this
build was measured for is refused whole, so a kernel with another layout gets
an error rather than a wrong pid or uid in every row. No dependency was added:
the `libc` crate was declined because its FreeBSD structs are selected per ABI
version by `cfg`, a choice a cast would inherit silently. The parsers and the
row rules are fuzzed (`freebsd_kinfo`) and run under miri on Linux. The FFI
itself has run under no sanitizer. It has run on one FreeBSD host (14.5
amd64, 2026-11-21: the crate's tests against the live system, and every
listing of the side-by-side run, as a user and as root; DIVERGENCES 140);
i386's layout is from the headers alone.

**FreeBSD's `-K` holds a process's rows once, however many threads it
has** (DIVERGENCES 141). Every thread is an entry, as the C makes it, and
each entry had been given its own copy of its process's rows, so a run's
memory was the threads times the files: a process any local user runs can
have `kern.threads.max_threads_per_proc` threads (1,500) and
`kern.maxfilesperproc` descriptors. The entries now share one list
(`lsof_core::Files`), so a full listing holds O(files) rows a process and
O(threads) entries. An entry gets a list of its own where the selection
drops rows from it (made of the rows kept alone), where a path argument
renames one of its rows, and under JSON, whose socket names are written
into every entry's rows; there the memory is the threads times the rows
kept, as it was before; what it prints is still the threads times the files, as the C's
does. Measured on FreeBSD 14.5 by the safety review's fixture (1,001
threads, 206 descriptors) before and after: DIVERGENCES 141. A table read
while threads come and go is retried (`sys.rs`'s `read_with`: the size
asked again, a quarter and 4 KiB of slack, eight tries), where the C asks
once and ends `can't read process table: Cannot allocate memory` (186).

**FreeBSD's bounded calls run in a helper process, protected as Linux's
is** (DIVERGENCES 144; its protocol and its timeouts are tested on Linux,
and it has run on FreeBSD 14.5 amd64, 2026-11-21, where no file system
failed to answer). The C forks
a child for `statsafely()`, `lstatsafely()` and `Readlink()` and gives each
call `alarm(TmLimit)`; a threaded Rust process cannot fork safely, so
`lsof-backend-freebsd::safefs` runs this binary again through std's
`Command` and keeps it, with the Linux helper's protections:

- **Which program.** The executable lsof is running, by the path the kernel
  gives for it (`current_exe()`), with no fallback: where there is none, no
  helper starts and the run ends `can't fork`, never a search of `PATH`.
  FreeBSD has no `/proc/self/exe` to name the running image itself, so the
  helper must prove it is this build: its greeting carries lsof-rs's version
  and the identity of its executable (device, inode, size and modification
  time), which lsof took of its own as it started; any other greeting, a
  binary put at the path since then included, is killed and ends the run
  `can't fork: No child processes`. Not a hash of the code: someone who can
  rewrite lsof's binary in place, keeping its inode, size and time, owns the
  next run anyway.
- **When.** Only where the C's child exists (DIVERGENCES 182): the first
  bounded call starts it, and on FreeBSD those are a path argument's, a
  `+d`/`+D` walk's and the mount table's, which is read for a path
  argument or a `+d`/`+D` directory alone (`ck_file_arg()`). A run that names none (`lsof`, `-p`, `-u`, `-i`, `-U`,
  `-N`, `-K`, `-b`) starts no process at all, and reads no mount table;
  it had started one on every run but `-i`'s (measured on FreeBSD:
  `lsof -n -P` lists one lsof process, `lsof -n -P /` two).
- **What it is given.** One fixed argument, an empty environment, lsof's
  working directory (so a mount's source that is no absolute path, `devfs`
  or `srv:/x`, is `readlink`ed and `stat`ed relative to it, as the C's
  child resolves it, `dmnt.c:167-177`: whoever controls the directory lsof
  is run in can put a symlink by that name there, and what it says is
  escaped, `SafeFs::shown`, and each call bounded by `-S`; measured on
  FreeBSD by the safety review with an escape sequence in the target), `/dev/null` as stderr and two pipes as stdin and
  stdout. lsof opens that `/dev/null` itself, for reading and writing, and
  hands it over: the open the C makes as it starts (`main.c:178`). std's
  `Stdio::null()` opens it for writing alone, and such an open waits for
  ever where the name is a FIFO (a `/dev` that is not devfs, or one
  someone could write to); the open for both ends finds both there and
  does not wait (the three opens measured on FreeBSD 14.5 and on Linux,
  and the helper built with it on FreeBSD 14.5, DIVERGENCES 140). The
  C's child has no descriptor 2 at all, and the difference shows
  (`lsof /dev/null` lists the helper's descriptor 2); it is kept. Rust writes a panic's or an abort's message to descriptor 2;
  with none, the next file the helper opened would be descriptor 2 and
  could be written into. Today the helper opens only directories, for
  reading, so nothing could be; `/dev/null` there makes that true of
  whatever it opens later, where the C's child is safe because it opens
  nothing. It serves only on pipes (a FIFO by `fstat`; otherwise `lsof:
  --lsof-rs-freebsd-bounded-calls-helper is lsof-rs's own, started by lsof;
  not an option`, exit 2), and then closes every descriptor past stderr it
  was given (`closefrom(3)`, as the C's child does with `closefrom_shim(ctx,
  2)`: the one `unsafe` call this adds, in the crate's audited `sys.rs`).
  Since 2026-11-21 there is none left by then: `lsof-sigpipe`'s
  constructor has closed them in lsof and again in the helper, before
  either's runtime started (above).
- **The frames.** Every frame is a kind byte, a length and a payload of at
  most 64 KiB, the length checked before anything is allocated, on both
  sides; a request's path is at most `MAXPATHLEN`, a link's target too; a
  stat record, an `errno` and a listing's end are taken only at their exact
  size, an `errno` of 0 is no answer (an error with none is sent as
  `EINVAL`), a listing stops at `READ_DIR_MAX_NAMES` names or
  `READ_DIR_MAX_BYTES` bytes, and a frame waiting before a request is sent
  replaces the helper. Each frame is read once, as it comes, so a listing
  costs what its bytes do: 400,000 names in 0.23 s and 1,000,000 in 0.52 s
  (measured on Linux with a scripted helper; the first version re-read the
  whole answer at each chunk and took 17 s for 400,000).
- **The time.** A reader thread (started by `thread::Builder`: one that
  cannot be started ends the run `can't fork`) owns the helper's stdout and
  passes on at most four frames, each with when it began to wait for it and
  when it had it. A wait for the system longer than `-S` is a timeout, even
  for a frame already waiting; a listing is sent in frames at least every
  100 ms, so a large directory that keeps coming is read whole however long
  it takes, and one that stops is a timeout within the limit (measured:
  two calls to a helper that never answers, each given 1 second, 2.02 to
  2.04 s; a listing that stops after 400,000 names under `-S 2`, 2.19 s).
  The helper is then killed, and the next call starts another.
- **The killed.** One the file system still holds is not waited for, only
  listed (`FsCalls::helper_pids`) until it is reaped, so a scan does not
  `stat` what it holds open; at most 16 (`MAX_WAITING`) may wait at once,
  after which a call fails at once with `EAGAIN` and one warning says so,
  as on Linux.

What `/dev` holds is walked in-process, as the C walks it, as the run starts
and again where the C reads it again (DIVERGENCES 146), bounded at 4,096
directories and 65,536 character devices, with a warning where either cuts
it.

**The environment surface is a handful of variables, and the resolver's own.** The
C `lsof` reads considerably more, including the personal device-cache path;
lsof-rs reads the two trace switches above; on Linux `RES_OPTIONS`, read by
its own PTR client after `/etc/resolv.conf` as glibc reads it, and ignored
in secure-execution mode, where glibc's loader removes it;
`RESOLV_ADD_TRIM_DOMAINS` and `RESOLV_OVERRIDE_TRIM_DOMAINS`, the domains cut
from a socket's host name (which glibc's loader leaves, and so does
lsof-rs); `TZ` and `TZDIR` for `-r mFMT`'s zone (`TZDIR` ignored, and
`TZ` read as a file only under the system's directory, in secure-execution
mode, as glibc's `tzset()`); and, for an `-i @name` and a socket's name,
`RESOLV_MULTI` (`on` or `off`: whether every hosts-file line that names a
host gives an address, as glibc reads it; it can add or drop addresses of the
invoker's own selection, nothing else) and `RESOLV_HOST_CONF`, which names
the file read in place of `/etc/host.conf` (it is read by the bounded
reader, as a regular file, for `multi` and `trim` and nothing else). glibc's loader takes `RESOLV_HOST_CONF` out of the
environment of a set-user-ID or set-group-ID program and leaves
`RESOLV_MULTI` (measured with a set-user-ID copy of the C), and lsof-rs
does the same of its own accord: it reads `AT_SECURE` from
`/proc/self/auxv` and ignores the variable where that is set, or cannot be
read. Where a name goes to the system's
resolver for an `-i @name`, libc reads what it reads (`LOCALDOMAIN`,
`HOSTALIASES`, and `RES_OPTIONS` for that lookup), as under the C. On Windows `SystemRoot` names the services
file's directory. The device cache is not ported (it is a
Unix kernel-memory-access feature this port does not need — see §5), so the class
of issues around a user-writable cache file consulted by a privileged binary does
not exist here. That holds on FreeBSD too, where the C does compile it and
keeps `/dev`'s table in the home directory, in `.lsof_` and the host's name
(`~/.lsof_freebsd` on the host measured: it creates the file
on a first run, mode 0600, and trusts it on the next after a mode check and a
CRC). lsof-rs reads `/dev` on every run and neither reads nor writes a cache
file; `-D` is parsed as the C parses it and then changes nothing, so a path
given to `-D b` or `-D u` is never created or truncated, one given to `-D r`
never opened, and `LSOFDEVCACHE` and `LSOFPERSDCPATH` are not read
(DIVERGENCES 148, a decision).

## 2b. Resource bounds

Every size another local user, or the caller's own argument list, can choose, and
how lsof-rs's cost may grow with it (1 = linear). `differential/scale_gate.py`
makes each size as a live fixture and runs the kit's `scale_check.py` on it;
its `AXES` table holds these exponents, so the two change together. It runs in
the differential job. The measurements are of 2026-12-31, both binaries on one
machine, times above start-up.

| Size axis | Command | Time n^ | Memory n^ | Measured, C / lsof-rs |
|---|---|---|---|---|
| descriptors one process holds | `-p PID` | 1 | 1 | n^1.07 / n^1.02 |
| UDP sockets one process holds | `-a -i -p PID` | 1 | 1 | n^1.51 / n^1.17 |
| files one process has mapped | `-p PID` | 1 | 1 | n^1.01 / n^1.08 |
| threads of one process | `-a -K -p PID` | **2** | 1 | n^1.89 / n^1.84 |
| pipes one process holds, with their ends looked for | `+E -p PID` | 1 | 1 | n^1.14 / n^1.02 |
| path arguments | `NAME...` | 1 | 1 | n^1.00 / n^0.99 |
| ids given to `-p` | `-p N,N,...` | 1 | 1 | n^1.78 / n^1.04 |
| entries of a directory | `+d DIR` | 1 | 1 | n^0.98 / n^0.98 |

**`-K` is quadratic, in the C and here, and this is declared, not fixed.** A
thread's `/proc/PID/task/TID/maps` and `fd` list the whole process, and each is
read once per thread, so any local user who starts 2,000 threads makes an
`lsof -K` that selects them take three seconds, and 20,000 some five minutes by
the same growth. Without `-K` threads cost nothing. The threads of a process
share one address space, so reading `maps` once per process would remove much of
it; that is open work.

Memory never passed twice the start-up peak except under `+d` with 64,000
entries and, barely, `-p` with 320,000 ids (2027-01-02: 36 MiB against 17), so for the other rows the gate bounds the amount, not a rate. Not
scaled: the number of processes on the host (`resource_gate.py` compares both
at 400), mounts, and anything on Windows or FreeBSD.

## 3. Privilege transitions

**Linux: there are none.** This is the single largest security difference from
the C, and it is structural rather than careful.

The C `lsof` ships **setgid** (to the group owning the kernel memory files) and
sometimes setuid-root, opens what it needs, then relinquishes the power —
`src/main.c` carries `Setgid` and the "relinquish the setgid power" path, and
`00DCACHE` documents the model, including that `lsof` never drops setuid-root
because it keeps needing it. That design exists because the C reads kernel
memory. lsof-rs's Linux backend reads **only `/proc`**, so it needs no such
privilege: it is installed as an ordinary unprivileged binary, never calls
`setuid`/`setgid`/`seteuid`, and enumerates exactly what the invoking user is
already permitted to read. Verified by grep across the crates: no `setuid`
and no `setgid` anywhere in non-test code, and one `Command::new`, the bounded
helper's (§2, DIVERGENCES 94): the same binary as the same user, with nothing
gained.

The backend is additionally `#![forbid(unsafe_code)]`, as are `lsof-core` and
`lsof-cli`, so the Linux path cannot reach libc's privilege calls even by
accident. When lsof-rs shows fewer rows than the C, that is usually this
difference and not a defect.

**Windows: just-in-time, scoped, and never for the common case.**
`lsof-backend-windows::privilege` implements the kit's `PrivilegeGuard` RAII
pattern: a named privilege (`SeDebugPrivilege`) is enabled for *only* the
lifetime of the guard and removed on drop. It is enabled around the specific call
that needs it, only when the switches in use require system-wide data — never
globally, and never at all for queries like `-i` that work in the plain user
context. `is_elevated()` reads `TokenElevation`. Its answer picks the
user-facing hint, and it gates the guard: `handles::enumerate` enables
`SeDebugPrivilege` only when the token is already elevated and the query is not
`-i` or `-U` alone, and EStats collection (§ above) needs the same. Nothing
elevates the process itself.

The audit hotspots on Windows are therefore: the guard's drop path (a privilege
left enabled is the failure), `handles.rs` where the guard is taken, and `peb.rs`
where elevation buys the ability to read another process's memory. That crate
holds all of the port's `unsafe` — 137 blocks by `audit_unsafe.py`, every one
documented; the other three crates forbid it — which is why the unsafe-audit and
sanitizer gates are pointed at it.

## 4. Attacker capabilities we defend against

- **Supplies arbitrary bytes at any boundary in §2** — a process name of raw
  high bytes, a filename that is not valid UTF-8, a `/proc/net` line with
  unexpected field counts. Defence: no panic and no UB on any input. Enforced by
  the fuzz gate over every target listed above, plus `forbid(unsafe_code)` on
  the three portable crates.
- **Supplies bytes chosen to break the renderer rather than the parser.** Column
  widths are computed from attacker-controlled strings. Getting this wrong
  corrupts the *table*, not the process, which makes it quiet — and it is exactly
  the live C defect in §6. Defence: `render_escape` fuzz target, and the
  differential's byte-level comparison, which since this refresh distinguishes
  `\xff` from `\xfe` instead of collapsing both to U+FFFD.
- **Supplies pathological sizes** — implausible lengths or pointers in a PEB,
  huge fd counts, a very long path, a tree of links to itself. Defence: bounded,
  checked reads in `peb_walk.rs`; a `+d`/`+D` walk stops after 200,000 entries
  or 16 MiB of their names, and says so (DIVERGENCES 81); `Readlink()`'s own
  limits, 20 links and 4096 bytes. Arithmetic on values from other processes
  and the kernel is checked: the PEB walk, the query-buffer growth in
  `handles.rs` and the TDH bounds check in `etw.rs` (both through `sizes.rs`),
  and the ETW callback's counters saturate, since a panic cannot unwind out of
  that callback. A query buffer larger than the call's `u32` length can
  describe is the query failing: told a truncated length, the call never
  succeeded, and each round allocated twice the last. The release profile
  sets `overflow-checks`, so an overflow the audit missed panics rather than
  wraps; CI and the release workflow fail a build where any workspace crate,
  or the binary, lacks them (`differential/overflow_gate.py`). A panic is
  still a denial of service: exit 101 in the main thread, the loss of a pid's
  `cwd`, module and mapped rows in a Windows per-pid worker.
  `clippy::arithmetic_side_effects` is denied in `peb.rs`, `peb_walk.rs`,
  `sizes.rs`, `handles.rs` and `etw.rs` only, not workspace-wide (the Windows
  clippy job is the only one that lints `peb.rs`, `handles.rs` and `etw.rs`,
  which nothing on Linux compiles), and it does not see variable shifts, `abs`, `pow` or `sum`,
  so review still has to. (This line once claimed the lint was denied
  workspace-wide; it never was.)
- **Names its process to make `-c /regex/` expensive, or answers a DNS
  query slowly.** A command name is matched by the `regex` crate, with no
  backtracking, in time linear in its fifteen bytes and the program's size,
  which the invoker's expression and an 8 MiB limit set; or, for what the
  crate cannot or will not run, by lsof-rs's own engine, in time cubic at
  most in the name and linear in the expression, or held to 4,194,304 steps
  and 32 MiB with a back-reference (above); once for each name. Many processes of
  distinct names multiply what a run costs by their number, never past
  each name's bound. A name server is asked only for a host name the invoker typed and
  the hosts file does not hold (or any name, where nsswitch.conf does not
  put `files` first for hosts), once, under the system's own timeouts.
  Defence: the `posix_regex` fuzz target under `-timeout=10`, glibc's
  grammar or FreeBSD's as one input byte says (expressions
  to 64 KB in the local runs; its commands held to 64 bytes, the longest a
  process has, and to 1,024 for an expression of 8 bytes, which lsof-rs's
  own engine alone answers; an exhaustive search holds the back-reference
  search to its answer on commands of 8 bytes, a search past its budget
  included, and one past its budget on a command of up to 16 bytes is
  asked again with four times the budget, which must not find a match),
  the cost, size and nesting limits, the search budget and memory, and no
  lookup that the C does not make.
- **Races the enumeration.** `/proc/PID` is inherently racy: a process can exit
  between `readdir` and the read of its entries, and a PID can be recycled.
  Defence: treat every per-process read as fallible and skip, never abort the
  listing and never report a partial row as complete. This is a correctness
  requirement that is also a denial-of-service defence.
- **Is the process being inspected.** On Windows the target controls its own PEB
  contents; on Linux it controls its `comm`, `cmdline` and the names of files it
  opens. The inspecting process must not trust any of it beyond "bytes to render
  safely".

## 5. Explicit non-goals

Stated so reviewers do not assume coverage that is not there.

- **We do not defend against an operator who already holds our privileges.**
  Someone who can run lsof-rs as root can read `/proc` as root directly; lsof-rs
  is not a confinement mechanism.
- **lsof-rs is not a security boundary between the invoking user and the
  kernel.** It shows what the caller is already permitted to see. It deliberately
  adds no access of its own on Linux (§3), so there is no "lsof-rs told me
  something I was not allowed to know" threat to defend against there.
- **No side-channel resistance.** Timing, memory-usage and ordering differences
  between runs are not treated as leaks. The tool's whole purpose is disclosure
  to an authorised caller.
- **Kernel memory access is out of scope, permanently.** The C reads kernel
  memory on several platforms and carries the setgid model and the device cache
  to support it. This port reads `/proc` and documented Windows APIs instead,
  and on FreeBSD `sysctl(3)`: `-k` and `-m`, which the FreeBSD C takes, are
  `unsupported option` there (DIVERGENCES 148).
  That is a deliberate capability reduction, not an unfinished feature.
- **We do not defend the accuracy of data the platform will not give us.**
  Where an API cannot supply a field, lsof-rs reports it as unknown rather than
  fabricating it. `docs/known-limitations.md` enumerates these; the Windows
  socket-to-handle join is the main one.
- **The NSS modules glibc loads for an account are trusted as the C trusts
  them** (DIVERGENCES 39): lsof-rs asks `getpwnam_r()` and `getpwuid_r()`,
  and glibc `dlopen()`s the sources nsswitch.conf names into the process.
  Whoever can change those has root already. A source that blocks blocks
  lsof-rs as long as it blocks the C, asked as often (§2). Which other
  databases such a module asks in turn (`hosts`, for an LDAP server's
  name) is not looked into by the guard, and not measured.
- **The Windows backend's `unsafe` FFI is in scope for review but not for
  formal proof.** It is audited (`audit_unsafe.py`, every block documented) and
  sanitized (ASan on Windows, miri on the portable crates), not verified.

## 6. C-defect inventory

Two sources feed this: divergences the differential surfaced, and the Phase-0
flaw scan. Both are now present; the scan was the gap this section used to name
against itself.

### 6a. Confirmed defects, already triaged

The kit's rule is that the C is a specification which may itself be buggy, and
that a defect found in it is triaged rather than faithfully re-implemented.
[`DIVERGENCES.md`](DIVERGENCES.md) records each one as **`C-DEFECT`**, naming the
C code so the triage can be checked. The ones that bear on this model:

- **`hostile-comm-utf8-table`** — the C mis-sizes a table column when a process
  `comm` contains bytes ≥ 0x80. The scan below independently re-finds this at its
  root, `lib/misc.c:1369`. This is the §4 "breaks the renderer, not the parser"
  capability, live, in the tool's most attacker-reachable string. Not reproduced.
- **`lsof -c ^name` exits 1 on a successful listing** while `lsof -u ^name`
  exits 0, for two options the man page describes identically. lsof-rs copies
  the half that is defensible and not the asymmetry.
- ~~**A bare path argument alongside `+d`/`+D` makes the C silently lose the
  expansion's entries.**~~ **Withdrawn 2026-10-04: not a defect.** The C ends
  its options at the first name, so in `lsof FILE +d DIR` the words `+d` and
  `DIR` are two more path arguments, and `DIR` is searched for as a plain
  directory. With `+d` first, the C expands DIR (DIVERGENCES 12, 20).
- **`lsof ''` makes the C read memory it never wrote.** `Readlink()` never
  enters its loop for an empty path, then compares and copies a stack buffer it
  never initialised. In practice it searches for the previous argument's
  spelling again (DIVERGENCES 79). Undefined behaviour on an input any caller can
  pass. Not reproduced: lsof-rs `stat`s the empty path and reports the error.
- **`Readlink()` keeps a link count across arguments** after one gives up as
  too long, so the next argument's chain of 20 links is refused (DIVERGENCES 80).
  Not reproduced.
- **`-F M` prints a thread's name raw** while `c` and the TASKCMD column are
  escaped (DIVERGENCES 59). Any process can name a thread, so the C lets it write
  an escape sequence to the terminal of whoever runs lsof — the §4 renderer
  capability again. Not reproduced: lsof-rs escapes it as it escapes `c`.
- **The C prints part of some argument errors raw**: `-i`'s protocol, host
  and service names, an unknown option letter (`%c`), `-K`'s value, the `-c`
  conflict, every `-s` message, the `-d` mixture's item, both `-e` messages
  and `avoiding stat(P)` (DIVERGENCES 122). A caller that passes an untrusted
  value to lsof lets it write to the terminal of whoever reads stderr. Not
  reproduced: lsof-rs escapes each as `safestrprt()` escapes the rest (112).
- **`-s UDP:` with any state name segfaults the C** (ledgered as
  `states-udp-names-crash-the-c`, item 32). Not reproduced: lsof-rs refuses the
  value.
- **The bounded calls are bounded once per run** (DIVERGENCES 118):
  `handleint()` `longjmp`s out with `SIGALRM` left blocked, so after the first
  timeout a `stat` on a file system that does not answer hangs the C; under
  `-O` a call that outlives the limit and returns crashes it (119); a timed-out
  `readlink` is read as a one-byte link from a buffer nothing filled (120); and
  `avoiding stat(P)` prints a path raw (122). None reproduced: every call is
  bounded on its own, and the path is escaped.
- **`-u 4294967296` selects root's processes**: `enter_uid()` sums digits into a
  `uid_t` with no overflow check (`search-u-overflow-wraps-to-root-in-the-c`).
  `-p` and `-g` wrap the same way. Not reproduced: lsof-rs refuses a number that
  does not fit.
- **Quietly wrong rows**, the accuracy asset of §1: a task's PID hidden under
  `-t` (57), a socket path cut at its first space (66), an argument `socket`
  finding every unbound AF_UNIX socket (67), and `/proc/self` read as the
  child the C forks (89). None reproduced.
- **JSON** (item 91, lsof-rs 2.0.0): the C's writer passes DEL, the C1
  controls (U+009B, the 8-bit CSI) and U+2028/2029 raw into `-J`/`-j`
  (DIVERGENCES 135), and a non-UTF-8 byte, so its document is no JSON (93);
  its unix `tcp_info` reads `lts.state.i`, which the unix path never
  initialises (`dsock.c:3674`, `lib/proc.c:126`), latent, `{}` in every
  measurement (138); a uid of 2^31 or more prints negative (68). None
  reproduced: lsof-rs escapes them, prints U+FFFD in JSON, never a unix state, and
  the uid unsigned.

### 6b. The Phase-0 flaw scan

Report: [`coverage/c-flaw-scan.json`](coverage/c-flaw-scan.json), from
`python3 porting-kit/harnesses/c-flaw-scan/scan_c_flaws.py src lib/*.c
lib/dialects/linux --json`, run from the repository root.

The harness says of itself that it is "deliberately noisy: every hit is a
*question* for the porter". So the raw count is not a finding; the triage is.

The first run produced **113** hits. Triaging them found a fifth of the output was
text that never executes, so the scanner was fixed before the numbers were written
down (§6d) — the report above is the post-fix run, **98** hits.

**Re-run 2026-12-31** with the scanner brought from the kit's primary line
(porting-kit LESSONS #092), which reads more shapes: the committed report is that
run, **119** hits in 51 files, 75 of them in code Linux compiles. The triage below
is of the 98; every hit that run added, and none it dropped, was read:

- it no longer reports 46 of the 47 `int-overflow-mul` hits: `calloc`, which
  checks its own product, and `realloc` of one size. Those were all false here;
- `int-overflow-mul`, products written `sizeof` first, or computed a line
  before: **0 confirmed.** Each counts entries lsof already holds in memory, or
  arguments it was given, so on a 64-bit build the product cannot wrap;
- `strncpy-noterm`: **0 confirmed.** Each writes the terminator itself, on the
  next line or, in `mkstrcat()`, after the last part;
- `uninitialized-read`, 3 in `src/arg.c`: **false**, all of function parameters;
- `snprintf-truncation`: **0 confirmed.** Each prints one integer;
- `unbounded-copy`, one more: `src/arg.c:2180`, a `memcpy` of an IPv6 address
  whose length is checked two lines above. **False.**

**28 of the 98 are in code this platform does not compile.** Verified in the headers
rather than assumed:

- `lib/dvch.c` — the whole body is inside `#if defined(HASDCACHE)`, and
  `lib/dialects/linux/machine.h` carries `/* #define HASDCACHE 1 !!!DON'T
  ENABLE!!! */` with a caution paragraph. Dead on Linux. (This is also why the
  device cache is a §5 non-goal: the port does not implement a feature the
  reference build does not compile.)
- `lib/rnam.c`, `lib/rnch.c`, `lib/rnmh.c` — each guarded by
  `HASNCACHE && USE_LIB_RN{AM,CH,MH}`, all four commented out for Linux. Dead.
- `lib/rmnt.c`, `lib/rnmt.c` — guarded by `USE_LIB_READMNT` and by `HASNCACHE &&
  USE_LIB_RNMT`, both commented out for Linux (`machine.h`). Dead. (This page
  counted them live until 2026-10-04.)
- `lib/dialects/linux/tests/ux.c` — a test program, not linked into `lsof`.

That leaves **70 in the binary the differential actually compares against**:

| Category | Live | Triage |
|---|---|---|
| `int-overflow-mul` | 41 | **0 confirmed.** 14 are `calloc(n, sizeof(T))` with compile-time constants, and C11 requires `calloc` to detect the product overflowing. The rest are `realloc(ptr, len)` — one size argument, no multiplication at the call, so not the pattern this category describes. Whether the arithmetic *upstream* can overflow is a real question the scanner did not ask and this pass did not answer; the `dsock.c` address-assembly sites (`plen + len + 2`, from `/proc/net` data) are where I would start. |
| `toctou` | 18 | **0 confirmed.** All 18 are now real calls — the 15 that were comments and string literals are gone with the scanner fix. About half are `stat`/`lstat` on `/proc` paths; the rest are on `/dev`, `/etc/passwd`, mapped-file and socket paths, and the path-argument wrappers, and `misc.c:994` is `access()`. A race there needs a PID recycled between the stat and the open; §4 already names it, and the consequence for a read-only reporter is a wrong or missing row, not a compromise. |
| `unbounded-copy` | 4 | **0 confirmed.** The two in `dproc.c` are bounded three lines above the call, where the scanner cannot see: `:1815` copies into a buffer `malloc`'d to `strlen(p)+1` on the preceding line; `:1919` appends a postfix into space `snp_eventpoll` reserved up front (`len -= (tfd_count == EPOLL_MAX_TFDS) ? 4 : 1`, plus the NUL). `dsock.c:1091` copies a string literal. `dmnt.c:307` copies into a field sized from the source length. |
| `format-string` | 4 | **0 confirmed.** `ACCESSERRFMT` is a string-literal macro (`lib/common.h:273`). `SzOffFmt_dv` and `InodeFmt_d` are non-literal but program-constructed — built by `sv_fmt_str()` in `src/main.c` from compile-time `SZOFFTYPE` options, never from input. The `src/usage.c` hit is the scanner joining lines across an `#if`. |
| `signed-char-compare` | 3 | **1 confirmed, 1 latent, 1 false.** Detail below — this is the category that earns the scan. |

### 6c. The one category that paid for the whole scan

Three hits, three different answers, which is the argument against reporting a
count:

- **`lib/misc.c:1311`, `if (c < 0x20)` — false positive.** `safepup` declares
  `unsigned int c`. The comparison is unsigned; there is no sign bug.
- **`lib/misc.c:1369`, `if ((*sp < 0x20) || ((unsigned char)*sp == 0xff) || …)`
  — CONFIRMED, and it is the root of `hostile-comm-utf8-table`.** `safestrlen`
  takes `char *sp`, and `char` is signed on x86-64 Linux, so `*sp < 0x20` is
  **true for every byte 0x80–0xFF**. Those take the `len += 2` branch when
  `safepup` will actually render them as `\xNN`, four characters — so the width
  is under-counted by two per high byte, and the column is sized too small. The
  tell is in the same expression: the author cast for `(unsigned char)*sp ==
  0xff` and not for the `< 0x20` test beside it. Attacker-reachable through any
  `comm` or filename. Already ledgered; the scan re-found it from the source
  rather than from output, which is the stronger form of the same evidence.
- **`src/print.c:174`, `else if (val < 0x20)` — latent, and benign here.**
  `json_print_char` takes `char val`, so on x86-64 every byte 0x80–0xFF is
  "< 0x20" and takes the `printf("\\u%04x", (unsigned int)(unsigned char)val)`
  branch — which escapes it correctly. The accident produces the *safe* output.
  On a platform where `char` is unsigned (AArch64 Linux, where lsof also builds)
  the branch flips to `putchar(val)` and a raw high byte lands in the JSON
  document, which is not valid UTF-8. Not reproduced by lsof-rs and not
  reproducible by it: `render/json.rs` (the C's schema since 2.0.0) escapes
  `"`, `\` and the C0 controls as the C's `json_puts_escaped()` does (`\b`,
  `\f`, `\n`, `\r`, `\t`, else `\u` and four lowercase hex digits), and DEL,
  the C1 controls and U+2028/2029 the same way, which the C writes raw
  (DIVERGENCES 135), over UTF-8 `char`s (a byte that is not UTF-8 is U+FFFD
  already, 93); `render/json.rs` prints the name without its addition
  (`OpenFile::base_name`), checked, never panicking on a recorded length; and `render/escape.rs` prints a byte it cannot
  print as `\xNN`; neither has a signed-byte branch to get wrong.

### 6d. What the scan says about the scanner

The first run's noise was not spread evenly — it was concentrated in two
mechanical classes, which made it fixable rather than something to live with:

- **10 `toctou` hits were the word `stat` inside a string literal**
  (`"%s: WARNING: can't stat() "`), and **5 were inside a comment opened on a
  code line and closed on a later one** (`int *ss /* stat(2) status result…`).
  The scanner already blanked *trailing* comments — a previous pass had fixed
  that after it accounted for 20 of 47 hits — but an unterminated `/*` needs
  `*/` on the same line to match, so continuation lines were scanned as code,
  and string literals were never considered at all.

This is the same "a comment is not code" defect `control-coverage` had in this
kit until it was fixed to search `executable_text` instead of raw bytes.
`LESSONS #002` is why it matters rather than being cosmetic: a noisy Phase-0
scanner gets ignored, and skimming is how the one real hit in this run would
have been missed.

So the scanner was fixed in the same change: `_uncommented` now carries block
state across lines and blanks string and character literal *contents*, leaving
the quotes so the format-string rule — which runs separately over the raw source
and must see whether an argument starts with a quote — still works. Both
directions of that rule are pinned, along with the two new cases and the real
call that must still be caught.

**And the fix found a blind spot, not just noise.** The old heuristic skipped any
line starting with `*`, meaning to skip comment continuations. A pointer
dereference assignment starts that way too, so `*bp = (char *)realloc(*bp, sz)`
in `src/print.c:2414` and `*cbf = (char *)realloc(*cbf, len)` in
`dproc.c:195` — both real, both executable — had never been scanned. Removing the
heuristic brought them back. A filter tuned for quiet was also suppressing
signal, which is the argument for fixing noise at the parser rather than by
narrowing what gets looked at.

Net on this tree: **113 → 98** hits, 17 of them text that never executes, minus 2
recovered false negatives. Pinned by eight self-test checks so neither the noise
nor the blind spot can come back.

**Scope note.** This is a heuristic grep, and the harness says so — it does not
replace a real SAST pass (clang analyzer, CodeQL, cppcheck). Nothing here should
be read as "the C has one defect". It should be read as: the eight classes this
scanner knows about, over the Linux-built sources, produced one confirmed defect,
one platform-latent one, and a list of questions that are now written down.
