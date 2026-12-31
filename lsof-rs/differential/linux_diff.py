#!/usr/bin/env python3
"""lsof-rs Linux differential — mode 1 of the porting kit: the real C oracle.

On Linux the reference implementation runs on the same host as the port, so
this is the differential the Windows side structurally cannot have: build the C
`lsof` from THIS tree (the exact source being ported), run it and lsof-rs
against one fixture process at the same instant, and diff through the kit's
`diff_run.py`. Every fidelity finding in phases L0 and L1 came from doing this
by hand; this makes it a gate.

Why a wrapper at all: the kit's runner has no per-case fixture hook (a case has
argv, stdin or stdin_b64, env, timeout, cwd, keep_whitespace, with_stderr and
silent, which a case that prints nothing on either side must say),
and lsof's interesting behavior is about *which process* it is pointed at. So
this script stands up self-owned fixture processes, substitutes their PIDs,
paths and port into the matrix, and hands the rendered matrix to the kit runner
unchanged. Nothing here re-implements comparison, normalization, or the
ledger — those are the kit's, on purpose.

  fixture A  a sleeper with a known cwd and fds 3 (regular file, write),
             4 (a file whose NAME holds one of every hostile character class,
             read), 5 (directory, read) and 6 (FIFO, read/write); stdio on
             /dev/null
  fixture B  a listening TCP socket, a bound UDP socket, and four AF_UNIX
             sockets covering every state lsof names — listening, the two
             halves of a connected pair, and one never connected; stdio on
             /dev/null
  fixture C  a sleeper whose COMMAND is hostile ASCII: an ANSI clear-screen,
             CR, space, backslash, DEL, TAB, ^A
  fixture D  the same plus é (printable) and U+009B (the 8-bit CSI) — the
             non-ASCII classes, which the C sizes differently from how it
             prints them (see the matrix)
  fixture E  a process holding one live mapped library and one that has been
             deleted while still mapped — the `mem` and `DEL` rows that come
             from /proc/<pid>/maps rather than from an fd — and mappings of
             every other kind it can make unprivileged: /dev/zero, a file
             relinked after unlinking, names with a trailing space and a CR,
             two locked files (one unlinked), an io_uring ring
  fixture F  a process holding one of each lock character Linux can report:
             whole-file and partial, read and write (`R r W w`); locks on
             /dev/null, its cwd and its executable; three ranges on one file
  fixture H  a sleeper whose command name is 15 characters, so the COMMAND
             column's default nine-character cap is visible at all -- in a
             session (so a process group) of its own, the one `-g` can name
  fixture I  a process with two extra threads, each with its own comm, so
             `-K`'s task entries and the TID/TASKCMD columns have something
             to show
  fixture G  a process holding one of each anonymous-inode kind lsof names —
             eventpoll, eventfd, pidfd, inotify — which have no filesystem
             identity and are typed `a_inode`
  fixture O  two files open at offsets the `-o` digit rule tells apart
             (123456789 and 12)
  fixture X  a process whose name, unix socket path and mapped file are not
             UTF-8 -- each had hidden something from lsof-rs
  fixture EP two processes, {EP} and {EPC}, at the two ends of a pipe, a
             named FIFO, a loopback TCP connection and a connected UDP pair,
             {EP}'s socketpair, and at fds 40-60 UNIX sockets of every shape,
             a pty, an eventfd and a POSIX message queue: what `-E`/`+E`
             name (DIVERGENCES 56)
  fixture Z  a main thread that has exited while another runs on, and a
             child never reaped: the two kinds of zombie ({Z}, {ZC})
  fixture U  a process that made itself unreadable (`PR_SET_DUMPABLE` 0):
             the rows the C prints for what it cannot read, and `-w`/`-t`,
             which print none. Its cases carry LSOF_DIFF_UNPRIVILEGED and
             run as a user who cannot read it -- the runner itself when it is
             not root, `nobody` through `setpriv` when it is.
  fixture S  a TCP listener, an established TCP pair, an unconnected and a
             connected UDP socket, a unix socket and a file: every shape the
             `-s TCP:` filter treats differently
  fixture R  paths to spell: relative and absolute links, a link through
             `..` to /dev/shm, names that are not UTF-8, a loop, a dangling
             link; and a holder of a file on /dev/shm, a pipe, an eventfd and
             an unlinked file, named by `/proc/R/fd/N`. Its cases may set a
             `cwd`, since how the C spells `rel` or `.` is the question.
             Beside them, a tree a walk cannot read or follow in part, for
             a user who is not root (`walk/d`)
  fixture N  files of every link count `+L` tells apart (0, 1, 2), with a
             socket pair and a pipe beside them
  fixture V  device nodes of four majors (/dev/null, /dev/urandom, a pty
             pair, and a block device where one can be opened), for `-F r`
  fixture Q  an fd for each open flag the C names, for `+f g` / `+f G`, and
             the access modes that grant neither read nor write
  fixture Y  AF_UNIX sockets a path argument finds by the path they are
             bound to (through a link, a relative spelling, a replaced file)
  fixture T  a mapped file with a TAB in its name, which the C cuts there
  fixture SF sockets no table describes, which no path finds by their own
             device and inode: a TCP socket bound and never listening, and
             an `O_PATH` descriptor on the file of a unix socket bound at
             {SFSOCK}, on the file system mounted at {SFFS}
  fixture AUD what the 2026-11-21 audit found printed apart (DIVERGENCES
             156-163), each at a descriptor of its own: namespace files (20,
             21), a pidfd whose process has been reaped and one whose has
             not (22, 23), `/proc/self/mem` at a position above 2^63 and at
             -1 (24, 25), a `flock()` on a TCP socket no table lists, on a
             bound UDP socket, on a unix socket and on a file (26-29), a file
             whose path is too long for its link to be read (30), eventpolls
             watching 31, 32 and 33 descriptors (40-42), and a thread named
             `é`
  fixtures MBJ, MBN, MBE sleepers whose commands are `日本語`, `naïve-app`
             and `é`: a COMMAND cell cut inside a character (DIVERGENCES 158)
  fixtures XK, XG sleepers named `lsofrsx-keep` and `lsofrsx-gone`: under
             `-E`, a `-c ^` that names one and a `-c` that names both
             (DIVERGENCES 165)

  These need a capability the runner may lack. Without it, the fixture is
  unavailable and its cases are skipped by name, not failed:
  fixture J  a TCP listener in its own network namespace (CAP_SYS_ADMIN)
  fixture K  AF_PACKET sockets in this namespace (CAP_NET_RAW)
  fixture RAW a raw ICMP and a raw IPPROTO_RAW socket in this namespace,
             typed `raw` and never selected by `-i` (CAP_NET_RAW)
  fixture UDPL a UDP-Lite socket bound to 127.0.0.1:{UDPLPORT} and one
             connected to it (a kernel with UDP-Lite)
  fixture NSRAW a raw ICMP and a bound UDP-Lite socket in a foreign user and
             network namespace, named by the kernel's protocol names
             (unprivileged user namespaces, and UDP-Lite)
  fixture L  a packet socket, with a mapped ring, and two AF_UNIX sockets in
             a foreign user, network and mount namespace (unprivileged user
             namespaces)
  fixture M  a cwd and an open file on a tmpfs mounted in a mount namespace
             of its own, and files mapped there (unprivileged user namespaces)
  fixture MS a unix socket bound at a path that is a mount point here,
             `/dev/shm`, and files under `/dev/shmx` (a /dev/shm mount and
             user namespaces)
  fixture EM files on /dev/shm mapped, mapped and unlinked, and held open,
             for `-e /dev/shm` (a /dev/shm mount)
  fixture P  three mapped files whose paths are then mounted over here,
             and a unix socket whose bound path another socket file is
             then bound over (root, or passwordless sudo)
  fixture RN an io_uring ring, a mapping named by no path, and a file
             planted under that name (a kernel that allows io_uring)
  fixture U  (above) runs its cases as a user who cannot read it
  fixture W  three processes: two whose real and effective uids differ, one
             each way, and one whose effective uid is past 2^31 (root, or
             passwordless sudo)
  fixture FH a FUSE file system that does not answer `stat` of its root,
             or in one case a link's `readlink` (`fuse_hang.py`: hold, or delay), mounted at {FUSE} in a mount
             namespace of its own for each binary run, for `-S`, `-b` and
             `-O`: root (or passwordless sudo), `unshare`, /dev/fuse, and a
             kernel that does not end a held request itself. Its cases set
             LSOF_DIFF_FUSE to the server's mode, and only the states where
             the C itself terminates are cases: the C hangs where a request
             is held and it `stat`s it (DIVERGENCES 118), which
             `crates/lsof-cli/tests/bounded_calls.rs` pins for lsof-rs alone
  fixture MZ /dev/zero mapped in a user and mount namespace of its own, made
             by the user its cases run as (U's): a row the C finds by the
             maps line's device and inode (user namespaces; a root runner
             needs setpriv and nobody)
  fixture PTH a pty from this host's /dev/ptmx, at {PTS}
  fixture PTG the same pty index in a devpts instance of its own (user
             namespaces, and devpts mountable in one)
  fixture DN a regular file, and a device node naming its file system with
             the same inode, on two tmpfs mounted here (root, or
             passwordless sudo)
  fixture MT a mount table of its own (`mt-wrap.sh`, table mode), mounted
             under the work directory in a mount namespace of its own for
             each binary run:
             a plain tmpfs {MTPLAIN} and a link to it {LINK_TO_MTPLAIN}, a
             directory mounted over twice (`src_dup_bottom`, then
             `src_dup_top`), a mount hidden under its over-mounted parent
             whose link names the plain one (`src_hidden`), an over-mounted
             mount no one can `stat` ({MTGONE}), a mount behind a link loop, one
             ({MTLOOPSRC}) whose source is a link loop ({MTL1}), an automounter's
             `server:(pid1234)` ({MTPIDSRC}), one named with ESC and LF, a
             directory {MTD} for `+d`, and one {MTWL} holding a link to itself
             and a file, whose `-x l` walk warns (DIVERGENCES 82): what the
             C's `readmnt()` skips, reads,
             `stat`s and warns of (DIVERGENCES 87, 110). Its cases set
             LSOF_DIFF_MT to `table`; root (or passwordless sudo) and
             `unshare`. Nothing keeps a cwd, descriptor or mapping on it: its
             cases name host-side processes ({A}, {PORT})
  fixture AUTOFS an autofs direct mount {MTAUTO} whose daemon never answers
             (`autofs_hold.py`), in the same way (LSOF_DIFF_MT `autofs`): the
             C never `stat`s an autofs mount, and nothing may trigger it; the
             wrapper fails a run that did. Root and an autofs kernel
  fixture NFS files in a directory {NFSDIR} that the LSOF_DIFF_MT `nfs`
             mode lists as an NFS mount, `srv:/export`, in a table bound over
             the `/proc/mounts` link in each run's mount namespace: its cwd,
             a file, a pipe, a unix listener bound there, a TCP listener,
             /dev/null, an eventfd, the directory and an unlinked file, on
             fds 3-11. With the line listed the C makes every per-file
             `stat` through `statsafely()` (DIVERGENCES 124). On fds 12-15,
             files in {NFSDIR}/sub, {NFSDIR}x, {NFSDIR}2 and a plain
             directory beside them, for the `nfs3` mode, which lists NFS
             mounts at {NFSDIR}/sub, {NFSDIR}2 and {NFSDIR}2/zz as well, all
             on one device (DIVERGENCES 151). Root and `unshare`, as MT
  fixture PING ping sockets (`SOCK_DGRAM`, `IPPROTO_ICMP`) in a network
             namespace of its own, where `ping_group_range` is opened for
             them: one bound to 127.0.0.1 with id 4242 (fd 20), one bound
             and connected (21), one never used (22), an ICMPv6 one bound to
             ::1 where there is IPv6 (23, else another never used), and a
             TCP listener (24). Its cases set LSOF_DIFF_MT to `ping`, and
             both binaries then run in that namespace (`nsenter --net`), so
             that its `/proc/net/icmp` is the one they read (DIVERGENCES
             159). Root (or passwordless sudo), `unshare` and `nsenter`
  fixture NETT the sockets of stand-in `/proc/net/ax25`, `ipx`,
             `sctp/assocs` and `sctp/eps` (fds 20-32), which few kernels
             have. Its cases set LSOF_DIFF_MT to `nettables`, and both
             binaries then read that directory as their `/proc/net`
             (DIVERGENCES 189). Root and `unshare`, as MT
  the PID namespace modes, which need no fixture of their own: with
             LSOF_DIFF_MT `pidns` a binary runs as PID 1 of a PID and
             network namespace of its own with a procfs of its own
             (`unshare -n -p -f --mount-proc`), where its own rows can be
             compared (DIVERGENCES 166); with `pidns-outer` in a PID
             namespace whose `/proc` is still the host's (`unshare -p -f`),
             where the C cannot find itself (DIVERGENCES 164). Root and
             `unshare`, as MT
  fixture WRACE a holder of a directory and a file in it, beside the
             directory {WRACEDIR} a `+d`/`+D` walks, and of a file on
             /dev/shm: for a walk whose entry is renamed while strace holds
             its `lstat`, or whose directory is while strace holds its
             listing (`walk_race.py`; DIVERGENCES 111). Its cases set
             LSOF_DIFF_RACE to the scenario, and each binary's run starts
             from a fresh {WRACEDIR} (strace that can trace and inject a
             delay, and a /dev/shm on another file system)

A case may also set LSOF_DIFF_NOFILE: both binaries then run under that
descriptor limit (`ulimit -n`), for what a run does when it cannot open
another descriptor; or LSOF_DIFF_STACK: both run under that stack limit in
KiB (`ulimit -s`), for a C defect whose cost is the depth of its recursion,
so that it ends the same way on every host whatever stack the host gives.
Or LSOF_DIFF_AS: both run through a symlink named `lsof-as`, the name every
message then opens with (DIVERGENCES 188).

The cases about how lsof starts (DIVERGENCES 170-172, 175) set LSOF_DIFF_MT
to an `su-*` mode of `mt-wrap.sh` (`SU_MODES`): a descriptor handed down,
no /dev/null or one that cannot be written, no descriptor left for it, no
/proc, the binary alone in a process namespace with its stdin and stderr
closed, a real or an effective user who is not root. Root and `unshare`,
as MT; `setpriv` for the modes that change user.

C and D exist because COMMAND and NAME are the two cells a local user chooses
outright (a process names itself; anyone can name a file), and the C escapes
every byte isprint() rejects before printing them. lsof-rs printed them raw
until the `proc_status` fuzz target pointed at it (DIVERGENCES.md #10). The
comm comes from exec'ing a symlink to `sleep` whose basename is the hostile
string — the kernel takes comm from the exec'd file's name, so no prctl and no
helper binary are needed, and the string is passed as bytes so no locale is
consulted on the way in.

Every fixture is stable for the run's duration and holds nothing that changes
size, so the two binaries see identical state. Because PIDs, inodes and devices are
then identical on both sides, the kit's default masking rules are all that is
needed; `--mask-numbers` is deliberately NOT used — it would hide exactly the
cells this gate exists to compare. Whitespace is compared too, on every case
(`keep_whitespace`, set by `render_matrix`): until 2026-09-26 it was collapsed,
and the table's whole layout went unchecked (DIVERGENCES 35).

Both binaries run with LC_ALL=C.UTF-8. The C calls setlocale(LC_CTYPE, "") and
its safestrprt() passes a printable multibyte character through only in a
UTF-8 locale (in POSIX every byte >= 0x80 is printed as a hex escape); lsof-rs
asks the same C library the same questions (DIVERGENCES 187). The runner's
default locale is not part of the contract, so it is pinned here, and its
absence is infra; a case about another locale sets its own `LC_ALL` (`env`).

Most cases pass `-a`. lsof ORs its list options unless `-a` ANDs them
(Lsof.8: "list options that are specifically stated are ORed"), so a case
that means to look at one fixture says `-a`. The cases that leave it out are
the ones about OR itself, search items, path arguments and option errors,
which lsof-rs now treats as the C does (DIVERGENCES 4).

Exit contract (LESSONS #6 — a broken harness must never read as a port bug):
  0  every case MATCH or DIVERGE(ledgered)
  1  an unledgered divergence (the kit runner's verdict, passed through)
  2  infra: a binary missing or not runnable, a fixture that failed to come
     up, the kit runner not found — anything that is not the port's fault

Usage:
  linux_diff.py --oracle PATH --rust PATH [--matrix linux-matrix.toml]
                [--ledger ../DIVERGENCES.md] [--keep-fixtures] [--json]
  linux_diff.py --self-test
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import pwd
import re
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
KIT_RUNNER = os.path.join(REPO, "porting-kit", "harnesses", "differential", "diff_run.py")
KIT_NORMALIZE = os.path.join(REPO, "porting-kit", "harnesses", "differential", "normalize.py")
# The kit's default masking rules plus one: JSON's `lsof_version`, which is
# each binary's own (the C's 4.99.6, lsof-rs's own; DIVERGENCES 91). A
# rules file REPLACES the defaults, so it carries them too, and the self-test
# checks it still equals them plus that rule.
RULES = os.path.join(HERE, "linux-rules.json")

# The rules that make the usage a refusal ends in one line on both sides:
# the C prints nine lines of it (its version, three links, three lines of
# options and a pointer to `-h`), lsof-rs one (DIVERGENCES 114). The first
# line of the C's and lsof-rs's line become `<USAGE>`, the C's other eight
# nothing, each matched whole, so that a case with `with_stderr = true`
# compares the message before the usage and that there is a usage.
# The `%s` markers of `repeat-marker-percent-s-is-mktimes` are the time a
# run printed them, `MKT` and its digits: all but the leading ones are
# masked, so the two binaries' runs a second apart compare, and the 2^30
# seconds `mktime()` takes in a new process does not (DIVERGENCES 152).
MKTIME_RULE = {
    "name": "repeat-mktime-digits",
    "regex": "MKT(-?\\d*?)\\d{7}(?!\\d)",
    "replacement": "MKT\\1<7>",
}

USAGE_RULES = [
    {"name": "usage-c-version", "regex": "^lsof(?:-as)? \\d+\\.\\d+\\.\\d+$", "replacement": "<USAGE>"},
    {"name": "usage-c-links",
     "regex": "^ latest (revision|FAQ|\\(non-formatted\\) man page): https://github\\.com/lsof-org/lsof\\S*$",
     "replacement": ""},
    {"name": "usage-c-options",
     "regex": "^ (usage: \\[-\\?abhHKlnNoOPRtUvVX\\]|\\[-F \\[f\\]\\] \\[-g \\[s\\]\\]|\\[\\+\\|-r \\[t\\]\\] \\[-s \\[p:s\\]\\]) .*\\[.*\\]$",
     "replacement": ""},
    {"name": "usage-c-help", "regex": "^Use the ``-h'' option to get more help information\\.$", "replacement": ""},
    {"name": "usage-rs", "regex": "^Try 'lsof(?:-as)? -h' for usage\\.$", "replacement": "<USAGE>"},
]

EXIT_INFRA = 2


def infra(msg: str) -> "NoReturn":  # type: ignore[name-defined]
    print(f"linux_diff: INFRA: {msg}", file=sys.stderr)
    sys.exit(EXIT_INFRA)


# ------------------------------------------------------------------ fixtures


class FixtureUnavailable(Exception):
    """An OPTIONAL fixture could not start, and that is not a harness failure.

    Distinct from `infra()` on purpose: `INFRA` is this harness's word for
    "exit 2, something is broken", and printing it for a fixture the runner
    simply lacks the capability for made a perfectly green log read as though
    the harness had fallen over.
    """


class Fixture:
    """One self-owned process whose open files are the thing under test."""

    def __init__(
        self,
        name: str,
        argv: list,
        cwd: str,
        expect_fds: int,
        expect_comm: bytes | None = None,
        optional: bool = False,
        new_session: bool = False,
        unavailable: str | None = None,
    ):
        # When true, a failure to start raises FixtureUnavailable instead of
        # ending the run: the cases naming this fixture are skipped by name.
        self.optional = optional
        # Set when it is known before starting that this runner cannot: an
        # optional fixture then reports why instead of being run to fail.
        self.unavailable = unavailable
        self.name = name
        self.argv = argv
        self.cwd = cwd
        self.expect_fds = expect_fds
        # A fixture that `exec`s its final image is two processes in turn under
        # one pid; fds 0-2 exist from the first instant, so an fd count alone
        # can declare a bash-that-has-not-exec'd-yet ready. When set, the comm
        # must match too.
        self.expect_comm = expect_comm
        # A session of its own makes the fixture its own process GROUP, the
        # only way a `-g` case can name exactly one process: every other
        # fixture shares this harness's group -- and so does each lsof the
        # runner starts, under a pid that differs between the two runs.
        self.new_session = new_session
        self.proc: subprocess.Popen | None = None
        # An optional fixture that could not start (its cases are skipped).
        self.skipped = False

    @property
    def pid(self) -> int:
        assert self.proc is not None
        return self.proc.pid

    def start(self) -> None:
        if self.unavailable:
            self._failed(self.unavailable)
        self.proc = subprocess.Popen(
            self.argv,
            cwd=self.cwd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=self.new_session,
        )
        # Wait until the kernel shows the fds we expect rather than sleeping and
        # hoping: a fixture that is not yet set up would make BOTH binaries
        # report a partial table, which still MATCHes — a false green.
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                self._failed(f"exited early (rc={self.proc.returncode})")
            if fd_count(self.pid) >= self.expect_fds and (
                self.expect_comm is None or comm(self.pid) == self.expect_comm
            ):
                return
            time.sleep(0.02)
        self._failed(
            f"did not reach {self.expect_fds} fds"
            + (f" as {self.expect_comm!r}" if self.expect_comm else "")
            + " within 3s"
        )

    def _failed(self, why: str) -> "NoReturn":  # type: ignore[name-defined]
        if self.optional:
            # Its cases are skipped; that it is not running is no news.
            self.skipped = True
            raise FixtureUnavailable(f"{self.name}: {why}")
        infra(f"fixture {self.name} {why}")

    def stop(self) -> None:
        if self.proc and self.proc.poll() is None:
            try:
                self.proc.send_signal(signal.SIGTERM)
                self.proc.wait(timeout=2)
            except Exception:
                self.proc.kill()


def fd_count(pid: int) -> int:
    try:
        return len(os.listdir(f"/proc/{pid}/fd"))
    except OSError:
        return 0


def comm(pid: int) -> bytes:
    """The raw comm: /proc/<pid>/comm is unescaped bytes plus one newline."""
    try:
        with open(f"/proc/{pid}/comm", "rb") as f:
            return f.read().removesuffix(b"\n")
    except OSError:
        return b""


# One of every character class the C's safepup() treats differently, in a
# comm (<= 15 bytes, TASK_COMM_LEN - 1) and in a file name. What the C prints
# for each is pinned byte for byte in lsof-core's golden tests
# (`hostile_names_are_escaped_the_way_the_c_prints_them`); this run checks the
# two binaries against each other on the live thing.
HOSTILE_ASCII_COMM = "h\x1b[2J\r \\\x7f\t\x01z"  # ESC-sequence CR space \ DEL TAB ^A
HOSTILE_UTF8_COMM = "h\x1b[2J\r \\\x7f\téz"  # + é (printable) + U+009B (C1 CSI)
# A comm ENDING in CR: `str::lines()` dropped a CR before the line's '\n',
# so lsof-rs read `/proc/<pid>/status`'s `Name:\tcrcomm\r\n` as `crcomm`;
# the C prints `ccrcomm\r` and `-c` selects it (fixture CR).
TRAILING_CR_COMM = "crcomm\r"
HOSTILE_FILE = "n\x1b[31m\r\t \\\x7fé.txt"
LOCALE = "C.UTF-8"


def renamed_sleeper(link: bytes) -> list:
    """The command of a fixture that sleeps under the name `link`.

    The kernel names a process after the file it exec'd, so a symlink of the
    wanted name gives the comm. The program behind it is this harness's own
    Python, not `sleep`: Ubuntu 26.04's `sleep` is a uutils multi-call binary
    that works out which tool it is from the path it was run by, and exits 1
    under any other name, even with argv[0] kept as `sleep`. Python opens no
    file it keeps, so the fixture still holds only 0, 1 and 2."""
    return [link, b"-c", b"import time; time.sleep(3600)"]


def hostile_sleeper(name: str, work: str, comm: str) -> Fixture:
    """A sleeper whose comm is `comm`: exec'd through a symlink of that name.

    Bytes, not str, on the way to the kernel: the string must arrive as UTF-8
    whatever Python decided the filesystem encoding is (a POSIX locale would
    otherwise reject the é). `bash -c CMD ARG0` makes ARG0 `$0`, so the
    quoting-hostile name never appears inside the shell text."""
    cdir = os.path.join(work, name)
    os.makedirs(cdir)
    link = os.path.join(cdir.encode(), comm.encode("utf-8"))
    os.symlink(sys.executable, link)
    return Fixture(
        f"{name}(comm)",
        renamed_sleeper(link),
        cwd=cdir,
        expect_fds=3,
        expect_comm=comm.encode("utf-8"),
    )


# A fixture program's way to map a file without holding an fd to it: `mmap(2)`
# through ctypes, since Python's own `mmap` module keeps a dup of the fd open,
# which would add an fd row to every case. `mp(path)` maps one page of `path`
# privately and closes the fd unless `keep`; it returns the fd. `mk(path)`
# writes a page to map. The mapping lasts as long as the process.
MMAP_PRELUDE = (
    "import ctypes,fcntl,os,sys,time\n"
    "libc=ctypes.CDLL(None,use_errno=True)\n"
    "libc.mmap.restype=ctypes.c_void_p\n"
    "libc.mmap.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int,"
    "ctypes.c_int,ctypes.c_int,ctypes.c_long]\n"
    "libc.syscall.restype=ctypes.c_long\n"
    "def mp(path,keep=False,mode=os.O_RDONLY):\n"
    "    fd=os.open(path,mode)\n"
    "    if libc.mmap(None,4096,1,2,fd,0) in (None,2**64-1):\n"
    "        raise OSError(ctypes.get_errno(),path)\n"
    "    if not keep: os.close(fd)\n"
    "    return fd\n"
    "def mk(path):\n"
    "    with open(path,'wb') as f: f.write(b'x'*4096)\n"
)


def mapping_holder(work: str) -> Fixture:
    """A process holding every kind of mapping the C builds a row for without
    a privilege (DIVERGENCES 95, 48):

    * one live mapped library and one deleted while still mapped -- the `DEL`
      row, lsof's canonical "who is still running against the old shared
      object after an upgrade" answer. Both carry a space in the name, because
      a maps path is the rest of the line and must not be split on whitespace;
    * `/dev/zero`, mapped: a device, typed `CHR` from its `stat` with the
      device it names and no size;
    * `relink`: mapped, linked elsewhere, unlinked and relinked, so the maps
      line says deleted and the path names the same inode again -- a `mem`
      row in the C, with its size and a link count of 2;
    * names the C's field splitter keeps whole: a trailing space and a CR are
      part of the name (a TAB, where it cuts one, is fixture X's);
    * two files mapped and locked through a kept fd, one of them then
      unlinked: the lock is shown on the `mem` and `DEL` rows too;
    * an io_uring ring, where the kernel allows one: a mapping whose name,
      `anon_inode:[io_uring]`, is no path at all -- `(stat: …)` again."""
    mdir = os.path.join(work, "maps")
    os.makedirs(mdir)
    live = os.path.join(mdir, "live lib.so")
    gone = os.path.join(mdir, "gone lib.so")
    shutil.copy("/usr/lib/x86_64-linux-gnu/libm.so.6", live)
    shutil.copy("/usr/lib/x86_64-linux-gnu/libc.so.6", gone)
    py = MMAP_PRELUDE + (
        "d=sys.argv[1]\n"
        "a=ctypes.CDLL(%r)\n"
        "b=ctypes.CDLL(%r)\n"
        "os.unlink(%r)\n"
        "mp('/dev/zero')\n"
        "r=os.path.join(d,'relink'); mk(r); mp(r)\n"
        "os.link(r,r+'.keep'); os.unlink(r); os.link(r+'.keep',r)\n"
        "for n in ('space ','cr\\r'):\n"
        "    mk(os.path.join(d,n)); mp(os.path.join(d,n))\n"
        "for n in ('locked','locked-gone'):\n"
        "    mk(os.path.join(d,n))\n"
        "    fcntl.lockf(mp(os.path.join(d,n),True,os.O_RDWR),fcntl.LOCK_EX)\n"
        "os.unlink(os.path.join(d,'locked-gone'))\n"
        "ring=libc.syscall(425,4,(ctypes.c_char*120)())\n"
        "if ring>=0: libc.mmap(None,4096,3,1,ring,0)\n"
        "open(os.path.join(d,'ready'),'w').close()\n"
        "time.sleep(3600)\n" % (live, gone, gone)
    )
    return Fixture(
        "E(mappings)", [sys.executable, "-c", py, mdir], cwd=mdir, expect_fds=3
    )


def lock_holder(work: str) -> Fixture:
    """A process holding one of each lock character lsof can print on Linux.

    /proc/locks reports only shared-vs-exclusive and the byte range, which is
    exactly the four characters `R`, `r`, `W`, `w` -- whole-file read, partial
    read, whole-file write, partial write. The partial locks are what separate
    the lower-case characters from the upper-case ones, so both are held.

    And the locks the C shows where lsof-rs showed none: on a device node
    (`/dev/null`, flocked -- its stdio fds are that inode too, so they show
    it), on the cwd and on the executable (`cwd-R`, `txt-R`), all found by
    the file's own device and inode; and on one file three byte ranges, `w`,
    `r`, `w` in that order, which the C shows as `r` -- the latest kind new to
    the file, where the last line of /proc/locks says `w`. The flocks on
    files every process shares are shared ones, and never wait."""
    ldir = os.path.join(work, "locks")
    os.makedirs(ldir)
    py = (
        "import fcntl,os,time\n"
        "def f(n):\n"
        "    h=open(os.path.join(%r,n),'w+'); h.write('x'*100); h.flush(); return h\n"
        "wf=f('write-full'); wp=f('write-part'); rf=f('read-full'); rp=f('read-part')\n"
        "fcntl.lockf(wf, fcntl.LOCK_EX)\n"
        "fcntl.lockf(wp, fcntl.LOCK_EX, 5, 10)\n"
        "fcntl.lockf(rf, fcntl.LOCK_SH)\n"
        "fcntl.lockf(rp, fcntl.LOCK_SH, 5, 10)\n"
        # Shared and non-blocking: /dev/null and the interpreter are every
        # process's, and an exclusive or waiting lock on them could stall
        # another run, or anything else that locks them (LESSONS #081).
        "SH=fcntl.LOCK_SH|fcntl.LOCK_NB\n"
        "n=os.open('/dev/null',os.O_RDONLY); fcntl.flock(n, SH)\n"
        "c=os.open('.',os.O_RDONLY); fcntl.flock(c, SH)\n"
        "x=os.open(os.readlink('/proc/self/exe'),os.O_RDONLY); fcntl.flock(x, SH)\n"
        "mx=f('mixed')\n"
        # /proc/locks is one list per CPU, each newest first: on one CPU the
        # three come back w(20) r(10) w(0), the order that tells the rules
        # apart.
        "os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})\n"
        "fcntl.lockf(mx, fcntl.LOCK_EX, 2, 0)\n"
        "fcntl.lockf(mx, fcntl.LOCK_SH, 2, 10)\n"
        "fcntl.lockf(mx, fcntl.LOCK_EX, 2, 20)\n"
        "open(os.path.join(%r,'ready'),'w').close()\n"
        "time.sleep(3600)\n" % (ldir, ldir)
    )
    # 0,1,2 + the four lock files, /dev/null, the cwd, the executable, mixed.
    return Fixture("F(locks)", [sys.executable, "-c", py], cwd=ldir, expect_fds=11)


def anon_inode_holder(work: str) -> Fixture:
    """A process holding one of each anonymous-inode kind lsof names.

    The kernel gives these fds a link target of `anon_inode:<kind>` and no
    filesystem identity at all. lsof types them `a_inode` and prints the kind,
    substituting an identity from fdinfo for the three kinds that carry one:
    an eventpoll's watched fds, an eventfd's id, a pidfd's target pid. An
    `inotify` fd is here as the control: it has no identity and prints bare.

    Two epoll registrations, not one, because the C sorts the fd list and
    fdinfo lists it most-recent-first — with a single entry the sort would be
    untested."""
    adir = os.path.join(work, "anon")
    os.makedirs(adir)
    py = (
        "import ctypes,os,select,socket,time\n"
        "ep=select.epoll()\n"
        "a,_b=socket.socketpair(); c,_d=socket.socketpair()\n"
        "ep.register(a); ep.register(c)\n"
        "ev=os.eventfd(7)\n"
        "pf=os.pidfd_open(os.getpid())\n"
        "ino=ctypes.CDLL('libc.so.6').inotify_init()\n"
        "open(os.path.join(%r,'ready'),'w').close()\n"
        "time.sleep(3600)\n" % adir
    )
    return Fixture("G(anon inodes)", [sys.executable, "-c", py], cwd=adir, expect_fds=3)


# Fixtures MBJ, MBN and MBE's commands: each holds a character of several
# bytes where the C's `safestrprtn()`, which walks bytes, cuts the COMMAND
# cell (DIVERGENCES 158): `日本語` in the default nine columns is `\xe6\x97`,
# `naïve-app` is `na\xc3`, and `é` under `+c 1` (a cell of seven, the
# title's width) is `\xc3`. Chosen so that the C's own sizing of the column,
# which counts such a byte as two columns and prints four (the ledgered
# `hostile-comm-utf8-table`), comes to the same width as lsof-rs's.
MULTIBYTE_COMMS = {"MBJ": "日本語", "MBN": "naïve-app", "MBE": "é"}

# Fixtures XK and XG's commands: two names with one prefix, which no other
# process on a host has, for a `-c ^lsofrsx-gone -c lsofrsx-` under `-E`
# (DIVERGENCES 165): the exclusion names one, the inclusion both.
EXCLUSION_COMMS = {"XK": "lsofrsx-keep", "XG": "lsofrsx-gone"}


def audit_holder(work: str) -> Fixture:
    """Fixture AUD: one of each object the 2026-11-21 audit found the two
    binaries printing apart, each `dup2`ed to a descriptor of its own.

      20, 21  `/proc/self/ns/net` and `ns/mnt`: links `net:[N]`, `mnt:[N]`,
              which the C cuts at the colon (DIVERGENCES 156)
      22      a pidfd of a child that has been reaped (fdinfo `Pid: -1`):
              `[pidfd]`; 23 one of this process: `[pidfd:PID]` (157)
      24      `/proc/self/mem` at -0xa00000, which fdinfo writes as a
              negative `pos:` and the C prints as `0xffffffffff600000`;
              25 the same file at -1, the C's "no position" (161)
      26      a TCP socket no table lists, under a `flock()`; 27 a bound UDP
              socket and 28 a unix socket, each under one; 29 a regular file
              under one, the control: no socket row has a lock character
              (160)
      30      a file opened at a path of more than 4095 bytes, whose link
              cannot be read (`ENAMETOOLONG`) though its fdinfo can: no
              access letter (163)
      40-42   eventpolls watching 31, 32 and 33 descriptors (100 up, dups of
              one pipe's read end at 98): the C marks the list `...` once it
              holds 32 (162)
      thread  one named `é`, for a TASKCMD cell cut inside a character (158),
              and two whose names are not UTF-8, `ab\\xc3` and `\\xff\\xfe`,
              which TASKCMD prints as their bytes (93)

    The deep directory is made under the fixture's own, and removed with it
    (`shutil.rmtree` walks by descriptor, so the length of the path is no
    obstacle)."""
    adir = os.path.join(work, "aud")
    os.makedirs(adir)
    py = (
        "import ctypes,fcntl,os,select,socket,threading,time\n"
        "d=%r\n"
        "libc=ctypes.CDLL(None,use_errno=True)\n"
        "def at(fd,n):\n"
        "    os.dup2(fd,n); os.close(fd); return n\n"
        "at(os.open('/proc/self/ns/net',os.O_RDONLY),20)\n"
        "at(os.open('/proc/self/ns/mnt',os.O_RDONLY),21)\n"
        "c=os.fork()\n"
        "if c==0: os._exit(0)\n"
        "p=os.pidfd_open(c); os.waitpid(c,0); at(p,22)\n"
        "at(os.pidfd_open(os.getpid()),23)\n"
        "libc.lseek.restype=ctypes.c_longlong\n"
        "libc.lseek.argtypes=[ctypes.c_int,ctypes.c_longlong,ctypes.c_int]\n"
        "for n,pos in ((24,-0xa00000),(25,-1)):\n"
        "    at(os.open('/proc/self/mem',os.O_RDONLY),n)\n"
        "    assert libc.lseek(n,pos,0)==pos\n"
        "fcntl.flock(at(socket.socket().detach(),26),fcntl.LOCK_EX)\n"
        "u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); u.bind(('127.0.0.1',0))\n"
        "fcntl.flock(at(u.detach(),27),fcntl.LOCK_EX)\n"
        "fcntl.flock(at(socket.socket(socket.AF_UNIX).detach(),28),fcntl.LOCK_SH)\n"
        "fcntl.flock(at(os.open(os.path.join(d,'locked'),os.O_RDWR|os.O_CREAT,0o600),29),fcntl.LOCK_EX)\n"
        "os.chdir(d)\n"
        "for i in range(22):\n"
        "    os.mkdir('d'*200); os.chdir('d'*200)\n"
        "at(os.open('f',os.O_RDWR|os.O_CREAT,0o600),30)\n"
        "os.chdir(d)\n"
        "r,w=os.pipe(); at(r,98); at(w,99)\n"
        "for i in range(33): os.dup2(98,100+i)\n"
        "for n,k in ((40,31),(41,32),(42,33)):\n"
        "    e=select.epoll()\n"
        "    for i in range(k): e.register(100+i,select.EPOLLIN)\n"
        "    os.dup2(e.fileno(),n); e.close()\n"
        "def t(name,up):\n"
        "    libc.prctl(15,name,0,0,0); up.set(); time.sleep(3600)\n"
        "for name in (b'\\xc3\\xa9',b'ab\\xc3',b'\\xff\\xfe'):\n"
        "    up=threading.Event()\n"
        "    threading.Thread(target=t,args=(name,up),daemon=True).start(); up.wait()\n"
        "open(os.path.join(d,'ready'),'w').close()\n"
        "time.sleep(3600)\n" % adir
    )
    # The count alone is reached before the eventpolls and the thread are
    # there; `ready` is the gate.
    return Fixture("AUD(audit objects)", [sys.executable, "-c", py], cwd=adir, expect_fds=3)


def ping_unavailable() -> str | None:
    """Why fixture PING cannot run here, or None."""
    if root_prefix() is None:
        return "not root, and no passwordless sudo"
    for tool in ("unshare", "nsenter"):
        if shutil.which(tool) is None:
            return f"no {tool}"
    return None


def ping_holder(work: str) -> Fixture:
    """Fixture PING: ping sockets in a network namespace of its own.

    A ping socket (`socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP)`, what an
    unprivileged `ping` holds) is listed in `/proc/net/icmp` once the kernel
    has hashed it: bound, connected or sent on. The C reads that table and
    makes the row `icmp`, no DEVICE, the inode in NODE and the table's two
    addresses for a NAME (`get_icmp()`, `dsock.c:1536-1657, 4095-4141`);
    lsof-rs read no such table and printed `sock … protocol: PING`, which is
    right only for one never used (DIVERGENCES 159). The sockets need
    `net.ipv4.ping_group_range` to allow the caller, which is a sysctl of
    the network namespace, shut by default in a new one and on this host;
    so the fixture makes a namespace of its own, opens the range there and
    brings `lo` up, and its cases run both binaries in that namespace
    (LSOF_DIFF_MT `ping`: `nsenter --net`), where `/proc/net` is the
    fixture's.

      20  bound to 127.0.0.1, id 4242: `0100007F:1092->00000000:0000`
      21  bound to id 4243 and connected to 127.0.0.1:
          `0100007F:1093->0100007F:0000`
      22  never used: in no table, `sock … protocol: PING`
      23  an ICMPv6 ping socket bound to ::1, id 4244, where the namespace
          has IPv6: in `/proc/net/icmp6`, which the C does not read, so
          `sock … protocol: PINGv6`; without IPv6, another never used
      24  a TCP listener on 127.0.0.1, the namespace's own tables' row

    Its pid is the Python's, written to `pid`: under `sudo` the process
    this harness started is `sudo`'s."""
    pdir = os.path.join(work, "ping")
    os.makedirs(pdir)
    py = (
        "import fcntl,os,socket,struct,time\n"
        "d=%r\n"
        "s=socket.socket()\n"
        "f=struct.unpack('16sH',fcntl.ioctl(s,0x8913,struct.pack('16sH',b'lo',0).ljust(40,b'\\0'))[:18])[1]\n"
        "fcntl.ioctl(s,0x8914,struct.pack('16sH',b'lo',f|1).ljust(40,b'\\0')); s.close()\n"
        "open('/proc/sys/net/ipv4/ping_group_range','w').write('0 2147483647')\n"
        "def at(s,n):\n"
        "    fd=s.detach(); os.dup2(fd,n); os.close(fd)\n"
        "def ping(): return socket.socket(socket.AF_INET,socket.SOCK_DGRAM,socket.IPPROTO_ICMP)\n"
        "b=ping(); b.bind(('127.0.0.1',4242)); at(b,20)\n"
        "c=ping(); c.bind(('127.0.0.1',4243)); c.connect(('127.0.0.1',0)); at(c,21)\n"
        "at(ping(),22)\n"
        "try:\n"
        "    v=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM,socket.IPPROTO_ICMPV6); v.bind(('::1',4244))\n"
        "except OSError:\n"
        "    v=ping()\n"
        "at(v,23)\n"
        "t=socket.socket(); t.bind(('127.0.0.1',0)); t.listen(1); at(t,24)\n"
        "open(os.path.join(d,'pid'),'w').write(str(os.getpid()))\n"
        "open(os.path.join(d,'ready'),'w').close()\n"
        "time.sleep(3600)\n" % pdir
    )
    return Fixture(
        "PING(ping sockets)",
        [*(root_prefix() or []), "unshare", "-n", sys.executable, "-c", py],
        cwd=pdir,
        expect_fds=3,
        optional=True,
        unavailable=ping_unavailable(),
    )


def ping_ready(fx: Fixture) -> int:
    """Fixture PING's own pid, once it has made its sockets; or why it is
    unavailable (no ping sockets even in a namespace of its own)."""
    ready, pidfile = os.path.join(fx.cwd, "ready"), os.path.join(fx.cwd, "pid")
    deadline = time.monotonic() + 5.0
    while not os.path.exists(ready):
        if fx.proc is not None and fx.proc.poll() is not None:
            fx.skipped = True
            raise FixtureUnavailable(f"{fx.name}: no ping sockets here (rc={fx.proc.returncode})")
        if time.monotonic() > deadline:
            raise FixtureUnavailable(f"{fx.name}: not ready within 5s")
        time.sleep(0.02)
    with open(pidfile) as f:
        return int(f.read())


def nettables_holder(work: str) -> Fixture:
    """Fixture NETT: the sockets of the stand-in AX.25, IPX and SCTP tables.

    Few kernels have `/proc/net/ax25`, `/proc/net/ipx` or
    `/proc/net/sctp/*`, which the C reads (`dsock.c:694-853, 1662-1803,
    2134-2489`; DIVERGENCES 189). So the tables are written here, as the
    kernel's `seq_file` code writes them, naming the inodes of sockets this
    fixture holds, and both binaries run with that directory over their own
    `/proc/PID/net` (LSOF_DIFF_MT `nettables`): no other table is there.

      20-22  AX.25: connected, listening (no destination), and a state
             that has no name
      23-25  IPX: connected, not connected, and neither address known
      26-28  SCTP associations: one, two of one socket, and one whose
             socket is in the endpoint table too
      29     an SCTP endpoint
      30     in no table: `protocol: TCP`
      31     a UNIX socket, in the AX.25 table and in `/proc/net/unix`
      32     a TCP listener, in the SCTP endpoints and in `/proc/net/tcp`"""
    ndir = os.path.join(work, "nettables")
    os.makedirs(os.path.join(ndir, "net", "sctp"))
    py = (
        "import os,socket,time\n"
        "k=[socket.socket() for _ in range(11)]+[socket.socket(socket.AF_UNIX),socket.socket()]\n"
        "k[12].bind(('127.0.0.1',0)); k[12].listen(1)\n"
        "fds=[s.detach() for s in k]\n"
        "for i,f in enumerate(fds): os.dup2(f,20+i+100)\n"
        "for i in range(13): os.dup2(120+i,20+i)\n"
        "for f in fds+list(range(120,133)):\n"
        "    if not 20<=f<33: os.close(f)\n"
        "n=[os.fstat(20+i).st_ino for i in range(13)]\n"
        "def put(name,text):\n"
        "    with open(os.path.join(%r,'net',name),'w') as f: f.write(text)\n"
        "def ax(i,dest,st): return '00000000deadbeef ax0 N0CALL-1 %%s %%d 1 2 3 0 10 0 3 0 0 0 0 0 10 1 2 256 12 5 %%d\\n'%%(dest,st,i)\n"
        "put('ax25',ax(n[0],'N1CALL-2,DIGI-1*',3)+ax(n[1],'*',0)+ax(n[2],'N1CALL-2',9)+ax(n[11],'N1CALL-3',4)\n"
        "  +ax(0,'*',0).replace('12 5 0','* * *'))\n"
        "def ipx(i,l,r,st): return '%%s  %%s  %%08X  %%08X  %%02X   000  %%d\\n'%%(l,r,0,31,st,i)\n"
        "put('ipx','Local_Address  Remote_Address              Tx_Queue  Rx_Queue  State  Uid  Inode\\n'\n"
        "  +ipx(n[3],'00000001:4003','00000002:000000000001:0451',1)+ipx(n[4],'00000001:4004','Not_Connected',7)\n"
        "  +ipx(n[5],'Not_Connected','Not_Connected',7))\n"
        "def assoc(i,a,id,rp,l,r): return '%%s ffff8800b8a5a000 2   1   3  0    %%4d        0        0       0 %%d 5001  %%d  %%s <-> %%s \\t    7500    10    10   10    0    0        0        1        0   212992   212992\\n'%%(a,id,i,rp,l,r)\n"
        "put('sctp/assocs',' ASSOC     SOCK   STY SST ST HBKT ASSOC-ID TX_QUEUE RX_QUEUE UID INODE LPORT RPORT LADDRS <-> RADDRS HBINT INS OUTS MAXRT T1X T2X RTXC wmema wmemq sndbuf rcvbuf\\n'\n"
        "  +assoc(n[6],'ffff8800b8a5b000',3,41234,'127.0.0.1 10.0.0.5','*127.0.0.1 10.0.0.6')\n"
        "  +assoc(n[7],'ffff8800b8a5b100',4,41235,'10.0.0.5','*10.0.0.7')+assoc(n[7],'ffff8800b8a5b200',5,41236,'10.0.0.5','*10.0.0.8')\n"
        "  +assoc(n[8],'ffff8800b8a5b300',6,41237,'::1','*::1'))\n"
        "def ep(i,a,l): return '%%s ffff8800b8a5a000 2   10  9    5001      0 %%d %%s\\n'%%(a,i,l)\n"
        "put('sctp/eps',' ENDPT     SOCK   STY SST HBKT LPORT   UID INODE LADDRS\\n'\n"
        "  +ep(n[8],'ffff8800b8a5c000','::1')+ep(n[9],'ffff8800b8a5c100','127.0.0.1 10.0.0.5')+ep(n[12],'ffff8800b8a5c200','::'))\n"
        "for t in ('unix','tcp'):\n"
        "    with open('/proc/net/'+t,errors='replace') as f: text=f.read().splitlines(True)\n"
        "    put(t,''.join(text[:1]+[l for l in text[1:] if str(n[11] if t=='unix' else n[12]) in l.split()]))\n"
        "open(os.path.join(%r,'ready'),'w').close()\n"
        "time.sleep(3600)\n" % (ndir, ndir)
    )
    return Fixture(
        "NETT(AX.25, IPX and SCTP tables)",
        [sys.executable, "-c", py],
        cwd=ndir,
        expect_fds=16,
    )


LONG_COMM = "abcdefghijklmno"  # 15 chars, the Linux comm ceiling


def long_command_holder(work: str) -> Fixture:
    """A sleeper whose command name is longer than the COMMAND column's cap.

    Every other fixture's command is `sleep`, `python3` or a hostile string, so
    none of them can show what a plain command does at the default width -- the
    first three are under the nine-character cap and the hostile ones are
    ledgered for a different reason. Removing the cap left the whole suite green
    until this fixture existed, which is the LESSONS #8 shape: a gate that
    cannot fail is not a gate."""
    cdir = os.path.join(work, "longcmd")
    os.makedirs(cdir)
    binary = os.path.join(cdir, LONG_COMM)
    os.symlink(sys.executable, binary)
    return Fixture(
        "H(long command)",
        renamed_sleeper(binary.encode()),
        cwd=cdir,
        expect_fds=3,  # 0,1,2
        expect_comm=LONG_COMM.encode(),
        # Its own process group, so `-g {H}` selects H and nothing else, and
        # a comm no other process on the host has, so `-c` can name it too.
        new_session=True,
    )


def thread_holder(work: str) -> Fixture:
    """A process with two extra threads, each with its own `comm`.

    `-K` lists every task as its own entry repeating the WHOLE file set, mapped
    files included, so a three-thread process prints three times the rows. No
    other fixture has a second thread, which is why removing the feature left
    the whole suite green until this existed -- the same shape as fixture H.

    The threads are named through prctl(PR_SET_NAME) so TASKCMD has something
    to show that differs from COMMAND; without that the column could be wrong
    and still look right.

    The names are deliberately LOPSIDED and the long one is longer than both
    the command and the `TASKCMD` header: `print.c` gives TASKCMD its own column
    width (`TaskCmdColW`, seeded from `strlen(TASKCMDTTL)` and grown over
    `Lp->tcmd`), and a port that reused the COMMAND width instead would cut a
    thread name against `python3`. With two 7-character names -- the first
    draft -- that bug is invisible, because 7 is also what `COMMAND` sizes to.
    `taskname-long-1` is 15 bytes, the kernel's `comm` ceiling.

    `t2` has a cwd of its own (`unshare(CLONE_FS)`, then `chdir` into
    `t2cwd`, which is `{IT2DIR}`), so a path argument can name a file only a
    task holds. The C reads each task's cwd from the task's own directory, as
    lsof-rs does. Under `-t` the C then lists nothing for the process
    (`print.c` marks the PID printed before it finds a selected file, and the
    process's own entry sorts first): DIVERGENCES 57."""
    tdir = os.path.join(work, "threads")
    os.makedirs(os.path.join(tdir, "t2cwd"))
    py = (
        "import ctypes,os,threading,time\n"
        "libc=ctypes.CDLL('libc.so.6')\n"
        "h=open(os.path.join(%r,'held.txt'),'w')\n"
        "def w(n,up):\n"
        "    if n=='t2':\n"
        "        assert libc.unshare(0x200)==0\n"
        "        os.chdir(os.path.join(%r,'t2cwd'))\n"
        "    libc.prctl(15, n.encode(), 0,0,0)\n"
        "    up.set()\n"
        "    time.sleep(3600)\n"
        "ups=[]\n"
        "for n in ('taskname-long-1','t2'):\n"
        "    ups.append(threading.Event())\n"
        "    threading.Thread(target=w, args=(n,ups[-1]), daemon=True).start()\n"
        "for up in ups: up.wait()\n"
        "open(os.path.join(%r,'ready'),'w').close()\n"
        "time.sleep(3600)\n" % (tdir, tdir, tdir)
    )
    # 4 fds: stdio on /dev/null plus held.txt. The fd count alone would go
    # true before the threads exist (held.txt opens first), so the real gate is
    # the `ready` marker in run(), written only after both are named.
    return Fixture(
        "I(threads)", [sys.executable, "-c", py], cwd=tdir, expect_fds=4
    )


def offset_holder(work: str) -> Fixture:
    """Two regular files open at offsets that the `-o` rules tell apart.

    Every other fixture opens its files at offset 0, which prints `0t0` under
    every rule there is. The C prints an offset in hex once its decimal form
    has more than `OffDecDig` digits -- 8 unless `-o <digits>` says otherwise
    (`print.c`) -- so fd 3 sits at 123456789 (nine digits: `0x75bcd15` by
    default) and fd 4 at 12 (decimal by default, hex under `-o 1`). Seeking
    past the end is legal and allocates nothing."""
    odir = os.path.join(work, "offsets")
    os.makedirs(odir)
    py = (
        "import os,time\n"
        "b=open(os.path.join(%r,'big'),'wb'); b.seek(123456789)\n"
        "s=open(os.path.join(%r,'small'),'wb'); s.write(b'x'*20); s.flush(); s.seek(12)\n"
        "open(os.path.join(%r,'ready'),'w').close()\n"
        "time.sleep(3600)\n" % (odir, odir, odir)
    )
    return Fixture("O(offsets)", [sys.executable, "-c", py], cwd=odir, expect_fds=5)


# `\xff` and `\xfe` are never UTF-8 on their own.
NON_UTF8_COMM = b"x\xff\xfename"


def non_utf8_holder(work: str) -> Fixture:
    """A process whose name, socket path and mapped file are not UTF-8.

    Each of these hid something from lsof-rs, which read the kernel's tables
    as UTF-8 and dropped a table whole when one byte was not: the process
    itself (`/proc/<pid>/status`), every unix socket on the host
    (`/proc/net/unix`), and every `mem` row of this process (`maps`). The C
    lists all of them. All three need no privilege, which is why they matter.
    Both print the byte `\\xff` (lsof-rs since 2026-12-26; it was U+FFFD).

    `sock-link` is an ASCII symlink to the socket file: the C finds the socket
    through it by the socket file's identity, which a `stat` of the decoded
    path, U+FFFD and all, could never give. `sock\\ufffd` is a second socket
    whose path really holds U+FFFD, which is what the first one's decoded
    path says too: only the bytes tell them apart (DIVERGENCES 60)."""
    xdir = os.path.join(work, "nonutf8")
    os.makedirs(xdir)
    os.symlink(os.path.join(xdir.encode(), b"sock\xff"), os.path.join(xdir.encode(), b"sock-link"))
    py = (
        "import ctypes,mmap,os,socket,time\n"
        "d=%r.encode()\n"
        "s=socket.socket(socket.AF_UNIX); s.bind(os.path.join(d,b'sock\\xff')); s.listen(1)\n"
        "t=socket.socket(socket.AF_UNIX); t.bind(os.path.join(d,'sock\\ufffd'.encode())); t.listen(1)\n"
        "f=open(os.path.join(d,b'map\\xfe'),'wb+'); f.write(b'x'*4096); f.flush()\n"
        "m=mmap.mmap(f.fileno(),4096)\n"
        "ctypes.CDLL(None).prctl(15, %r, 0, 0, 0)\n"
        "open(os.path.join(d,b'ready'),'w').close()\n"
        "time.sleep(3600)\n" % (xdir, NON_UTF8_COMM)
    )
    return Fixture(
        "X(non-UTF-8)",
        [sys.executable, "-c", py],
        cwd=xdir,
        expect_fds=6,  # 0,1,2 + the two sockets and the mapped file
        expect_comm=NON_UTF8_COMM,
    )


def endpoint_holder(work: str) -> Fixture:
    """{EP} and its child {EPC}, at the ends of what `-E`/`+E` name on Linux
    (DIVERGENCES 56): {EP} writes a pipe {EPC} reads, writes a named FIFO
    {EPC} reads, holds the server end of a loopback TCP connection {EPC}
    made (and the listener), and one of a connected UDP pair whose other
    end {EPC} holds; and one end of a UNIX socketpair whose other end {EPC}
    holds. At fds 40-60 are the rest of the ends `-E` names: UNIX sockets of
    every shape (an abstract listener, a connection to it and its accepted
    end, a listener at a path with two connections pending, a socketpair
    across the two processes, a datagram socket another connected to, and
    one whose peer is in flight, held by no process), a pseudoterminal {EP}
    is the master of and {EPC} holds the slave of twice, an eventfd both
    hold, and a POSIX message queue both hold, where the kernel has
    pseudoterminals and message queues. {EP} also holds a UDP
    socket on its TCP connection's tuple reversed, three UDP sockets on one
    tuple, and two pipes at fds 30-33, for the pairing's rules and `+E`'s
    placement of a row. {EPC} names itself
    `ep-child-long-name`, which an end shows cut to the `+c` width. {EP}
    writes {EPC}'s pid, then `ready`, once every end is in place; {EPC}
    dies with it (`PR_SET_PDEATHSIG`)."""
    edir = os.path.join(work, "endpoints")
    os.makedirs(edir)
    os.mkfifo(os.path.join(edir, "ff"))
    py = (
        "import ctypes,os,socket,time\n"
        "d=%r\n"
        "libc=ctypes.CDLL(None)\n"
        "r,w=os.pipe()\n"
        "srv=socket.socket(); srv.bind(('127.0.0.1',0)); srv.listen(1)\n"
        "u1=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); u1.bind(('127.0.0.1',0))\n"
        "u2=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); u2.bind(('127.0.0.1',0))\n"
        "u1.connect(u2.getsockname()); u2.connect(u1.getsockname())\n"
        "a,b=socket.socketpair()\n"
        # The rest of the ends, at fds 40-60 (DIVERGENCES 56): UNIX sockets
        # (an abstract listener, a connection to it and its accepted end; a
        # listener at a path with two connections pending; a socketpair
        # across the two processes; a datagram socket two others connected
        # to; one whose peer is in flight, held by no process), a
        # pseudoterminal, an eventfd, and a POSIX message queue where the
        # kernel has them.
        "def at(fd,n):\n"
        "    os.dup2(fd,n); os.close(fd)\n"
        "def sock(s,n): at(s.detach(),n)\n"
        "U=socket.AF_UNIX\n"
        "ab=socket.socket(U); ab.bind(('\\0lsof-rs-ep-%%d'%%os.getpid()).encode()); ab.listen(4)\n"
        "cl=socket.socket(U); cl.connect(ab.getsockname()); ac,_=ab.accept()\n"
        "sock(ab,40); sock(cl,41); sock(ac,42)\n"
        "pl=socket.socket(U); pl.bind(os.path.join(d,'l.sock')); pl.listen(4)\n"
        "p1=socket.socket(U); p1.connect(os.path.join(d,'l.sock'))\n"
        "p2=socket.socket(U); p2.connect(os.path.join(d,'l.sock'))\n"
        "sock(pl,43); sock(p1,44); sock(p2,45)\n"
        "s1,s2=socket.socketpair(); sock(s1,46); sock(s2,47)\n"
        "dg=socket.socket(U,socket.SOCK_DGRAM); dg.bind(os.path.join(d,'d.sock'))\n"
        "dc=socket.socket(U,socket.SOCK_DGRAM); dc.connect(os.path.join(d,'d.sock'))\n"
        "sock(dg,48); sock(dc,49)\n"
        "fl,gone=socket.socketpair(); c1,c2=socket.socketpair()\n"
        "socket.send_fds(c1,[b'x'],[gone.fileno()]); gone.close()\n"
        "sock(fl,51); sock(c1,52); sock(c2,53)\n"
        "try:\n"
        "    m,sl=os.openpty(); at(m,54); at(sl,55)\n"
        "except OSError: pass\n"
        "ev=os.eventfd(0); at(ev,57); os.dup2(57,58)\n"
        "try:\n"
        "    import ctypes.util\n"
        "    rt=ctypes.CDLL(ctypes.util.find_library('rt') or None)\n"
        "    rt.mq_open.restype=ctypes.c_int\n"
        "    rt.mq_open.argtypes=[ctypes.c_char_p,ctypes.c_int,ctypes.c_uint,ctypes.c_void_p]\n"
        "    qn=('/lsof-rs-ep-%%d'%%os.getpid()).encode()\n"
        "    q1=rt.mq_open(qn,os.O_CREAT|os.O_RDWR,0o600,None); q2=rt.mq_open(qn,os.O_RDONLY,0,None); rt.mq_unlink(qn)\n"
        "    if q1>=0 and q2>=0: at(q1,59); at(q2,60)\n"
        "except (OSError, AttributeError): pass\n"
        # Listeners whose first pending connection's client closed, which the
        # kernel names inode 0: one with a live connection pending after it
        # (61, the client 62), one with none (63) (DIVERGENCES 56).
        "def lis(n,closed):\n"
        "    p=os.path.join(d,n); L=socket.socket(U); L.bind(p); L.listen(4)\n"
        "    for _ in range(closed):\n"
        "        z=socket.socket(U); z.connect(p); z.close()\n"
        "    return L\n"
        "sock(lis('c.sock',1),61); lv=socket.socket(U); lv.connect(os.path.join(d,'c.sock')); sock(lv,62)\n"
        "sock(lis('c1.sock',1),63)\n"
        # A socketpair whose other end a second child holds, whose command
        # is not UTF-8 (64; DIVERGENCES 93), and descriptors of 10000 and up,
        # which the C prints `*%%03d` (a socketpair end and a pipe end;
        # `fd_to_string()`), where the limit can be raised.
        "g1,g2=socket.socketpair(); sock(g1,64); sock(g2,65)\n"
        "try:\n"
        "    import resource\n"
        "    h=resource.getrlimit(resource.RLIMIT_NOFILE)[1]\n"
        "    if h==resource.RLIM_INFINITY or h>=12400: resource.setrlimit(resource.RLIMIT_NOFILE,(12400,h))\n"
        "    os.dup2(46,10000)\n"
        "    hr,hw=os.pipe(); os.dup2(hr,10001); os.dup2(hw,12345); os.close(hr); os.close(hw)\n"
        "except (OSError, ValueError, ImportError): pass\n"
        "me=os.getpid()\n"
        "pid2=os.fork()\n"
        "if pid2==0:\n"
        "    libc.prctl(15,b'ep\\xff\\x1braw',0,0,0)\n"
        "    libc.prctl(1,9,0,0,0)\n"
        "    if os.getppid()!=me: os._exit(0)\n"
        "    for n in range(3,12346):\n"
        "        if n!=65:\n"
        "            try: os.close(n)\n"
        "            except OSError: pass\n"
        "    open(os.path.join(d,'child2'),'w').close()\n"
        "    time.sleep(3600); os._exit(0)\n"
        "os.close(65)\n"
        "while not os.path.exists(os.path.join(d,'child2')): time.sleep(0.01)\n"
        "pid=os.fork()\n"
        "if pid==0:\n"
        "    libc.prctl(15,b'ep-child-long-name',0,0,0)\n"
        "    libc.prctl(1,9,0,0,0)\n"
        "    if os.getppid()!=me: os._exit(0)\n"
        "    os.close(w); a.close(); u1.close()\n"
        "    for n in (42,45,46,48,60):\n"
        "        os.close(n)\n"
        "    for n in (61,62,63,64,10000,10001,12345):\n"
        "        try: os.close(n)\n"
        "        except OSError: pass\n"
        "    try:\n"
        "        os.close(54); os.dup2(55,56)\n"
        "    except OSError: pass\n"
        "    f=os.open(os.path.join(d,'ff'),os.O_RDONLY|os.O_NONBLOCK)\n"
        "    c=socket.create_connection(srv.getsockname()); srv.close()\n"
        "    open(os.path.join(d,'child'),'w').close()\n"
        "    time.sleep(3600); os._exit(0)\n"
        "os.close(r); b.close(); u2.close()\n"
        "for n in (47,49,55):\n"
        "    try: os.close(n)\n"
        "    except OSError: pass\n"
        "conn,_=srv.accept()\n"
        # A UDP socket on the TCP connection's tuple reversed, which is no
        # peer of it (another protocol), and three UDP sockets on one tuple,
        # of which the third finds its peer taken (DIVERGENCES 56).
        "x=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); x.bind(conn.getpeername()); x.connect(conn.getsockname())\n"
        "q1=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); q1.bind(('127.0.0.1',0))\n"
        "q2=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); q2.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); q2.bind(('127.0.0.1',0))\n"
        "q3=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); q3.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); q3.bind(q2.getsockname())\n"
        "q1.connect(q2.getsockname()); q2.connect(q1.getsockname()); q3.connect(q1.getsockname())\n"
        # Two pipes at 30-33, whose ends `+E` puts among the rows by number.
        "for fd,(a0,a1) in ((30,os.pipe()),(32,os.pipe())):\n"
        "    os.dup2(a0,fd); os.dup2(a1,fd+1); os.close(a0); os.close(a1)\n"
        "while not os.path.exists(os.path.join(d,'child')): time.sleep(0.01)\n"
        "f=os.open(os.path.join(d,'ff'),os.O_WRONLY|os.O_NONBLOCK)\n"
        "open(os.path.join(d,'epc.pid'),'w').write(str(pid))\n"
        "open(os.path.join(d,'ready'),'w').close()\n"
        "time.sleep(3600)\n" % (edir,)
    )
    return Fixture("EP(endpoints)", [sys.executable, "-c", py], cwd=edir, expect_fds=3)


def tab_name_holder(work: str) -> Fixture:
    """A process that maps one file, whose name holds a TAB: `tab<TAB>here`.
    The C's `get_fields()` ends a maps path at a TAB, so it reads this one as
    `tab`, which is no file here -- `(stat: No such file or directory)` --
    and would be another file's name if one were there: a name its owner
    chose passes for another. lsof-rs keeps the whole name (DIVERGENCES 103,
    a C-DEFECT not reproduced). A fixture of its own, so that its case shows
    that row alone, and without a path argument, whose name the C would
    print instead (item 17)."""
    tdir = os.path.join(work, "tabname")
    os.makedirs(tdir)
    py = MMAP_PRELUDE + (
        "d=sys.argv[1]\n"
        "mk(os.path.join(d,'tab\\there')); mp(os.path.join(d,'tab\\there'))\n"
        "open(os.path.join(d,'ready'),'w').close()\n"
        "time.sleep(3600)\n"
    )
    return Fixture("T(a name with a TAB)", [sys.executable, "-c", py, tdir], cwd=tdir, expect_fds=3)


def relative_name_holder(work: str) -> Fixture:
    """An io_uring ring, mapped: a mapping the kernel names
    `anon_inode:[io_uring]`, which is no path at all. The C `stat`s that name
    relative to its own working directory, so run in `plant/`, which holds a
    file of that name, it describes the file in the ring's place: `(path
    dev=…, inode=…)` where it otherwise says `(stat: No such file or
    directory)`. A link planted there into a hung file system would stop it.
    lsof-rs does not look (DIVERGENCES 102, a C-DEFECT not reproduced).
    Unavailable where the kernel refuses io_uring: the ring fd is what it
    waits for, and without one the program exits first."""
    rdir = os.path.join(work, "relname")
    os.makedirs(os.path.join(rdir, "plant"))
    with open(os.path.join(rdir, "plant", "anon_inode:[io_uring]"), "w") as f:
        f.write("planted\n")
    py = MMAP_PRELUDE + (
        "d=sys.argv[1]\n"
        "ring=libc.syscall(425,4,(ctypes.c_char*120)())\n"
        "if ring<0: sys.exit(3)\n"
        "libc.mmap(None,4096,3,1,ring,0)\n"
        "open(os.path.join(d,'ready'),'w').close()\n"
        "time.sleep(3600)\n"
    )
    return Fixture(
        "RN(a mapping named by no path)",
        [sys.executable, "-c", py, rdir],
        cwd=rdir,
        expect_fds=4,  # 0,1,2 + the ring
        optional=True,
    )


def zombie_holder(work: str) -> Fixture:
    """Two zombies: a main thread that has exited while another thread runs
    on, and a child that has exited and is never reaped.

    The C lists neither (`read_id_stat()` returns 1 for state `Z` and the
    process entry is skipped), so `-p` on either is a search item not
    located. But it still walks a zombie's TASKS, so the live thread is
    listed under `-K` -- with its mapped files, which only the task's own
    `maps` still has once the main thread is gone.

    `pthread_exit()` on the main thread through ctypes: ctypes releases the
    GIL around a foreign call, so the thread leaves without holding it. The
    harness waits for the kernel to show both zombies (see `zombies_ready`)."""
    zdir = os.path.join(work, "zombies")
    os.makedirs(zdir)
    py = (
        "import ctypes,os,threading,time\n"
        "libc=ctypes.CDLL(None)\n"
        "up=threading.Event()\n"
        "def live():\n"
        "    libc.prctl(15, b'zombie-live', 0,0,0)\n"
        "    up.set()\n"
        "    time.sleep(3600)\n"
        "threading.Thread(target=live).start()\n"
        "up.wait()\n"
        "pid=os.fork()\n"
        "if pid == 0:\n"
        "    os._exit(0)\n"
        "open(os.path.join(%r,'zchild'),'w').write(str(pid))\n"
        "libc.pthread_exit(None)\n" % zdir
    )
    # No fd count to wait for: the main thread's fd table goes with it.
    return Fixture("Z(zombies)", [sys.executable, "-c", py], cwd=zdir, expect_fds=0)


def unreadable_holder(work: str) -> Fixture:
    """A process no one without CAP_SYS_PTRACE can read.

    `PR_SET_DUMPABLE` 0 makes the kernel hand `/proc/<pid>/{cwd,root,exe,fd}`
    to root and refuse the ptrace-read check behind every one of them -- to
    the process's own user too, measured. So the C, run as that user, prints
    what the fixture's cases compare: `cwd`/`rtd`/`txt` rows ending
    `(readlink: Permission denied)` and a `NOFD` row ending `(opendir:
    Permission denied)` -- and under `-w` or `-t`, nothing. lsof-rs printed
    one bare `unk unknown` line and, under `-t`, the pid.

    A ready marker, not an fd count, says when it is set up: the fd count is
    exactly what an unprivileged harness cannot read.

    Until this fixture existed the gate could read every process it compared,
    so no case had ever held a file the tool could not read -- the path most
    of a non-root user's output takes (porting-kit LESSONS #068).

    It runs a second thread, idle, so a `-K -a` case has a task whose only
    rows say what could not be read: under `-U` the C still builds and links
    the `NOFD` row, and that locates `-K` (DIVERGENCES 33). No case without
    `-K` sees the thread."""
    udir = os.path.join(work, "unreadable")
    os.makedirs(udir)
    py = (
        "import ctypes,os,threading,time\n"
        "held=open(os.path.join(%r,'held'),'w')\n"
        "assert ctypes.CDLL(None).prctl(4, 0, 0, 0, 0) == 0\n"
        "threading.Thread(target=time.sleep,args=(3600,),daemon=True).start()\n"
        "open(os.path.join(%r,'ready'),'w').close()\n"
        "time.sleep(3600)\n" % (udir, udir)
    )
    return Fixture(
        "U(unreadable)", [sys.executable, "-c", py], cwd=udir, expect_fds=0, optional=True
    )


def state_holder(work: str) -> Fixture:
    """One socket in each shape `-s TCP:` treats differently, and a file.

    On Linux the C tests every socket in the TCP and UDP tables against the
    TCP state lists, by the kernel's number -- and the kernel numbers UDP with
    TCP's states: 7 (`CLOSE`) for an unconnected socket, 1 (`ESTABLISHED`)
    for a connected one. So `-sTCP:CLOSE` lists the unconnected UDP socket
    and `-sTCP:LISTEN` drops both UDP sockets, while the unix socket and the
    file are never touched. A TCP socket that is bound but neither listening
    nor connected is deliberately absent: `/proc/net/tcp` does not list it,
    so neither binary tests it (both name it from `system.sockprotoname`,
    DIVERGENCES 22; fixtures SF and NLK hold one).

    It runs a second thread, idle, so `-K -a` with `-i` or `-U` has a task
    that holds sockets: the C then builds a task's socket rows and nothing
    else (`Ckscko`), and those locate `-K` (DIVERGENCES 33). No case without
    `-K` sees the thread."""
    sdir = os.path.join(work, "states")
    os.makedirs(sdir)
    py = (
        "import os,socket,threading,time\n"
        "l=socket.socket(); l.bind(('127.0.0.1',0)); l.listen(1)\n"
        "c=socket.create_connection(l.getsockname()); a,_=l.accept()\n"
        "uu=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); uu.bind(('127.0.0.1',0))\n"
        "uc=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); uc.connect(uu.getsockname())\n"
        "x=socket.socket(socket.AF_UNIX); x.bind(os.path.join(%r,'s.sock')); x.listen(1)\n"
        "f=open(os.path.join(%r,'held'),'w')\n"
        "threading.Thread(target=time.sleep,args=(3600,),daemon=True).start()\n"
        "open(os.path.join(%r,'ready'),'w').close()\n"
        "time.sleep(3600)\n" % (sdir, sdir, sdir)
    )
    # 0,1,2 + listener, the TCP pair, two UDP, the unix socket and the file.
    return Fixture("S(states)", [sys.executable, "-c", py], cwd=sdir, expect_fds=10)


def unlinked_holder(work: str) -> Fixture:
    """Files of every link count `+L` tells apart, and the rows that have none.

    `+L n` selects a file whose link count `stat` recorded and found below n
    (`dnode.c`), so the fixture holds one of each count that decides it: a
    deleted file (0 -- the case `+L1` exists for), a file with one name, and
    one with two. The socket pair and the pipe are the rows around them: the C
    hands a socket to `process_proc_sock()`, which records no count, so `+L`
    never selects one however high n is, while a pipe's inode counts 1 and is
    selected by `+L2`. lsof-rs had let every row with no count through."""
    ndir = os.path.join(work, "unlinked")
    os.makedirs(ndir)
    py = (
        "import os,socket,time\n"
        "d=os.path.join(%r,'deleted'); g=open(d,'w'); g.write('x'); g.flush(); os.unlink(d)\n"
        "one=open(os.path.join(%r,'one'),'w')\n"
        "two=open(os.path.join(%r,'two'),'w')\n"
        "os.link(os.path.join(%r,'two'),os.path.join(%r,'two.second'))\n"
        "a,b=socket.socketpair()\n"
        "r,w=os.pipe()\n"
        "open(os.path.join(%r,'ready'),'w').close()\n"
        "time.sleep(3600)\n" % (ndir, ndir, ndir, ndir, ndir, ndir)
    )
    # 0,1,2 + the three files, the socket pair and the pipe's two ends.
    return Fixture("N(unlinked)", [sys.executable, "-c", py], cwd=ndir, expect_fds=10)


def device_holder(work: str) -> Fixture:
    """Device nodes of four majors, so `-F r` has something to print.

    The C records a raw device number for a character or block special and
    prints it as `r0x<hex>` (DIVERGENCES 47): `/dev/null` is 1,3, `/dev/urandom`
    1,9, and a pty pair adds `/dev/ptmx` (5,2) and a `/dev/pts` slave (136,n),
    which is where a major outgrows one hex digit. Every fixture's stdio is
    `/dev/null` already. A block device is added when one can be opened, which
    takes root: this host's differential has one and an unprivileged CI runner
    does not, and both binaries always read the same process either way."""
    vdir = os.path.join(work, "devices")
    os.makedirs(vdir)
    py = (
        "import os,time\n"
        "u=open('/dev/urandom','rb')\n"
        "m,s=os.openpty()\n"
        "try:\n"
        "    b=open('/dev/loop0','rb')\n"
        "except OSError:\n"
        "    b=None\n"
        "open(os.path.join(%r,'ready'),'w').close()\n"
        "time.sleep(3600)\n" % (vdir,)
    )
    # 0,1,2 + urandom and the pty pair; loop0 only where it opens.
    return Fixture("V(devices)", [sys.executable, "-c", py], cwd=vdir, expect_fds=6)


def flags_holder(work: str) -> Fixture:
    """An fd for each open flag the C names, and the two access modes that grant
    neither read nor write.

    `+f g` names an fd's flags from `Pff_tab[]` and `+f G` prints them in hex
    (DIVERGENCES 46), so the fixture holds append, non-blocking, `O_DSYNC`
    (which the C calls `SYN`, since `O_SYNC` contains its bit and comes first),
    `O_SYNC`, no-atime, no-follow, a directory and an `O_TMPFILE`, and a pipe
    made with no flags at all, which the C shows by name as nothing. The access
    letter is the fd link's own mode to the C (DIVERGENCES 44), which grants
    neither read nor write to an `O_PATH` fd or to access mode 3; the C prints
    both as `u`. A directory opened by glibc's `opendir()` (read-only,
    non-blocking) is `r` to both: DIVERGENCES 9 had recorded it as `u` in the
    C, which was an `O_PATH` directory fd. `O_TMPFILE` needs a file system that
    has it, and is left out where the work directory does not."""
    qdir = os.path.join(work, "flags")
    os.makedirs(qdir)
    py = (
        "import os,time\n"
        "d=%r\n"
        "f=os.path.join(d,'f'); open(f,'w').close()\n"
        "keep=[os.open(f,os.O_WRONLY|os.O_APPEND),\n"
        "      os.open(f,os.O_RDWR|os.O_NONBLOCK),\n"
        "      os.open(f,os.O_WRONLY|os.O_DSYNC),\n"
        "      os.open(f,os.O_WRONLY|os.O_SYNC),\n"
        "      os.open(f,os.O_RDONLY|os.O_NOATIME),\n"
        "      os.open(f,os.O_RDONLY|os.O_NOFOLLOW),\n"
        "      os.open(f,os.O_PATH),\n"
        "      os.open(d,os.O_PATH|os.O_DIRECTORY),\n"
        "      os.open(d,os.O_RDONLY|os.O_DIRECTORY),\n"
        "      os.open(f,3),\n"
        "      os.open('/dev/null',os.O_PATH)]\n"
        "import ctypes\n"
        "libc=ctypes.CDLL(None)\n"
        "libc.opendir.restype=ctypes.c_void_p\n"
        "libc.opendir.argtypes=[ctypes.c_char_p]\n"
        "libc.dirfd.argtypes=[ctypes.c_void_p]\n"
        "keep.append(libc.dirfd(libc.opendir(d.encode())))\n"
        "keep+=list(os.pipe2(0))\n"
        "try:\n"
        "    keep.append(os.open(d,os.O_TMPFILE|os.O_RDWR))\n"
        "except OSError:\n"
        "    pass\n"
        "open(os.path.join(d,'ready'),'w').close()\n"
        "time.sleep(3600)\n" % (qdir,)
    )
    # 0,1,2 + the eleven above, the opendir() fd and the pipe's two ends; the
    # O_TMPFILE fd only where it opens.
    return Fixture("Q(flags)", [sys.executable, "-c", py], cwd=qdir, expect_fds=17)


def unprivileged_prefix() -> list | None:
    """The argv prefix that runs a command as a user who cannot read fixture U.

    Not root: none -- this user cannot read its own non-dumpable process.
    Root (CAP_SYS_PTRACE reads anything): drop to `nobody` with `setpriv`,
    which clears the capabilities with the uid. `None` when root has no way
    down, and U's cases are skipped."""
    if os.getuid() != 0:
        return []
    setpriv = shutil.which("setpriv")
    try:
        nobody = pwd.getpwnam("nobody")
    except KeyError:
        return None
    if not setpriv:
        return None
    return [
        setpriv,
        f"--reuid={nobody.pw_uid}",
        f"--regid={nobody.pw_gid}",
        "--clear-groups",
        "--",
    ]


# The resolver's variables a wrapped case may set, each passed through
# `sudo` by `env` where it is set (`${V+V="$V"}`, an empty value too):
# `sudo` drops them from the environment.
SUDO_KEEPS = " ".join(
    f'${{{v}+{v}="${v}"}}'
    for v in ("RES_OPTIONS", "RESOLV_HOST_CONF", "RESOLV_MULTI", "RESOLV_ADD_TRIM_DOMAINS",
              "RESOLV_OVERRIDE_TRIM_DOMAINS", "TZ", "TZDIR")
)


def unprivileged_wrapper(
    work: str,
    name: str,
    binary: str,
    prefix: list | None,
    fuse: str | None = None,
    race: list | None = None,
    mt: str | None = None,
) -> str:
    """A script that runs `binary` through `prefix` when the case's
    environment sets LSOF_DIFF_UNPRIVILEGED, under fixture FH's FUSE mount
    when it sets LSOF_DIFF_FUSE (`fuse`, the script [`fuse_wrap`] wrote),
    under fixture WRACE's `walk_race.py` (`race`, its argv up to the
    scenario, this side's included) when it sets LSOF_DIFF_RACE, beside
    fixture MT's or AUTOFS's mounts (`mt`, the script [`mt_wrap`] wrote)
    when it sets LSOF_DIFF_MT, and directly otherwise. The kit runner takes one path per side for every case
    and only its environment varies per case, so this is how one case runs as
    another user, or beside a file system the rest never see. It `exec`s
    either way: the process lsof runs as is the binary itself, or for FH the
    namespace's shell, which waits for it and takes the server down, or for
    WRACE the script, which exits as lsof did."""
    path = os.path.join(work, name)
    lines = ["#!/bin/sh\n"]
    # A case that sets LSOF_DIFF_NOFILE runs under that descriptor limit,
    # whatever else it sets: both binaries, the same limit.
    lines.append('if [ -n "$LSOF_DIFF_NOFILE" ]; then ulimit -n "$LSOF_DIFF_NOFILE" || exit 2; fi\n')
    # And a case that sets LSOF_DIFF_STACK under that stack limit (KiB).
    lines.append('if [ -n "$LSOF_DIFF_STACK" ]; then ulimit -s "$LSOF_DIFF_STACK" || exit 2; fi\n')
    # And one that sets LSOF_DIFF_AS through a link of another name, which is
    # the name its messages open with (DIVERGENCES 188).
    as_dir = path + ".as"
    os.mkdir(as_dir)
    link = os.path.join(as_dir, "lsof-as")
    os.symlink(os.path.abspath(binary), link)
    lines.append(f'if [ -n "$LSOF_DIFF_AS" ]; then exec {shlex.quote(link)} "$@"; fi\n')
    if race is not None:
        argv = " ".join(shlex.quote(a) for a in race)
        lines.append(
            'if [ -n "$LSOF_DIFF_RACE" ]; then exec '
            f'{argv} "$LSOF_DIFF_RACE" {shlex.quote(binary)} "$@"; fi\n'
        )
    if fuse is not None:
        # The mode travels as an argument and LC_ALL by `env`: `sudo` would
        # drop both from the environment, and drops `RES_OPTIONS` (the
        # `attempts:0` that keeps every query on this host, DIVERGENCES 154)
        # and the resolver's other variables even under `-E`: each is passed
        # on by `env` as it is set, an empty one too ([`SUDO_KEEPS`]).
        root = " ".join(shlex.quote(a) for a in (root_prefix() or []))
        lines.append(
            'if [ -n "$LSOF_DIFF_FUSE" ]; then exec '
            f'{root} env LC_ALL="$LC_ALL" {SUDO_KEEPS} unshare -m --propagation private '
            f'sh {shlex.quote(fuse)} "$LSOF_DIFF_FUSE" {shlex.quote(binary)} "$@"; fi\n'
        )
    if mt is not None:
        root = " ".join(shlex.quote(a) for a in (root_prefix() or []))
        lines.append(
            'if [ -n "$LSOF_DIFF_MT" ]; then exec '
            f'{root} env LC_ALL="$LC_ALL" {SUDO_KEEPS} unshare -m --propagation private '
            f'sh {shlex.quote(mt)} "$LSOF_DIFF_MT" {shlex.quote(binary)} "$@"; fi\n'
        )
    if prefix is not None:
        argv = " ".join(shlex.quote(a) for a in [*prefix, binary])
        lines.append(f'if [ -n "$LSOF_DIFF_UNPRIVILEGED" ]; then exec {argv} "$@"; fi\n')
    lines.append(f'exec {shlex.quote(binary)} "$@"\n')
    with open(path, "w") as f:
        f.write("".join(lines))
    os.chmod(path, 0o755)
    return path


FUSE_HANG = os.path.join(HERE, "fuse_hang.py")


def fuse_wrap(work: str, mountpoint: str) -> str:
    """The script fixture FH's cases run in, already in a mount namespace of
    their own (`unshare -m --propagation private`): mount `fuse_hang.py` at
    `mountpoint` in the mode its first argument gives, run the rest, then
    take the server down — which aborts the connection and so frees anything
    still waiting on it, a helper lsof-rs killed included — and exit as the
    binary did. A server that does not come up is not a result: the line it
    prints carries this shell's pid, so the two sides differ and the case
    fails loudly instead of MATCHing on two fixture failures. Nothing here
    keeps a directory, file or mapping on the mount, and the server ends
    itself after `--lifetime` should anything outlive the case."""
    path = os.path.join(work, "fuse-wrap.sh")
    with open(path, "w") as f:
        f.write(
            "#!/bin/sh\n"
            "mode=$1; shift\n"
            f"ready={shlex.quote(os.path.dirname(mountpoint))}/ready.$$\n"
            f"{shlex.quote(sys.executable)} -I {shlex.quote(FUSE_HANG)} "
            f"{shlex.quote(mountpoint)} $mode --ready \"$ready\" --lifetime 120 "
            "--log /dev/null </dev/null >/dev/null 2>&1 &\n"
            "srv=$!\n"
            "i=0\n"
            'while [ ! -e "$ready" ]; do\n'
            "    i=$((i+1))\n"
            '    if [ $i -gt 200 ]; then kill $srv; echo "linux_diff: no FUSE server ($$)"; exit 2; fi\n'
            "    sleep 0.05\n"
            "done\n"
            'rm -f "$ready"\n'
            '"$@"\n'
            "rc=$?\n"
            "kill $srv\n"
            "wait $srv\n"
            "exit $rc\n"
        )
    os.chmod(path, 0o755)
    return path


def fuse_unavailable() -> str | None:
    """Why fixture FH cannot run here, or None."""
    if root_prefix() is None:
        return "not root, and no passwordless sudo"
    if not os.path.exists("/dev/fuse"):
        return "no /dev/fuse"
    if shutil.which("unshare") is None:
        return "no unshare"
    # A kernel that ends a held request by itself (6.14+, when either is set)
    # would end a hang for the wrong reason.
    for knob in ("default_request_timeout", "max_request_timeout"):
        try:
            with open(f"/proc/sys/fs/fuse/{knob}") as f:
                if f.read().strip() not in ("", "0"):
                    return f"fs.fuse.{knob} is set: the kernel would end a held request"
        except OSError:
            pass
    return None


def fuse_probe(work: str) -> Fixture:
    """Fixture FH's probe: in a mount namespace of its own, mount
    `fuse_hang.py` at {FUSE} in serve mode, `stat` it, take it down, and only
    then say `ready` — so a host where FUSE cannot be mounted skips the FH
    cases by name rather than failing them. It sleeps on afterwards, holding
    nothing on the mount, which is gone with its namespace's server."""
    fdir = os.path.join(work, "fh")
    os.makedirs(os.path.join(fdir, "fuse"))
    script = (
        "set -u\n"
        f"cd /\n"
        f"{shlex.quote(sys.executable)} -I {shlex.quote(FUSE_HANG)} "
        f"{shlex.quote(os.path.join(fdir, 'fuse'))} --mode serve "
        f"--ready {shlex.quote(os.path.join(fdir, 'probe-ready'))} --lifetime 30 "
        "--log /dev/null </dev/null >/dev/null 2>&1 &\n"
        "s=$!\n"
        "i=0\n"
        f"while [ ! -e {shlex.quote(os.path.join(fdir, 'probe-ready'))} ]; do\n"
        "    i=$((i+1)); [ $i -gt 100 ] && { kill $s; exit 3; }; sleep 0.05\n"
        "done\n"
        f"{shlex.quote(sys.executable)} -c 'import os,sys; os.stat(sys.argv[1])' "
        f"{shlex.quote(os.path.join(fdir, 'fuse'))} || {{ kill $s; exit 4; }}\n"
        "kill $s; wait $s\n"
        f"touch {shlex.quote(os.path.join(fdir, 'ready'))}\n"
        "exec sleep 3600\n"
    )
    why = fuse_unavailable()
    return Fixture(
        "FH(fuse)",
        [*(root_prefix() or []), "unshare", "-m", "--propagation", "private", "sh", "-c", script],
        cwd=fdir,
        expect_fds=3,
        optional=True,
        unavailable=why,
    )


def fuse_ready(fx: Fixture) -> None:
    """Wait for FH's probe, or say why it is unavailable."""
    ready = os.path.join(fx.cwd, "ready")
    deadline = time.monotonic() + 10.0
    while not os.path.exists(ready):
        if fx.proc is not None and fx.proc.poll() is not None:
            raise FixtureUnavailable(f"{fx.name}: no FUSE mount here (probe rc={fx.proc.returncode})")
        if time.monotonic() > deadline:
            raise FixtureUnavailable(f"{fx.name}: the FUSE probe did not finish within 10s")
        time.sleep(0.02)


def needs_fuse(case: dict) -> bool:
    """Whether a case runs under fixture FH: it says so in its environment,
    whether or not an argument names {FUSE} (`-i` alone does not)."""
    return "LSOF_DIFF_FUSE" in case.get("env", {})


AUTOFS_HOLD = os.path.join(HERE, "autofs_hold.py")

# The cases that run beside a mount of their own, each in a mount namespace
# of its own, by the environment that says so: fixture FH's FUSE mount,
# WRACE's swapper, MT's table. Each makes the wrapper `exec`, so a case sets
# one at most.
EXEC_ENVS = ("LSOF_DIFF_FUSE", "LSOF_DIFF_RACE", "LSOF_DIFF_MT")


# What `mt-wrap.sh`'s `nfs` mode binds a table with: `mount(TABLE,
# "/proc/self/fd/N", NULL, MS_BIND)` of an `O_PATH|O_NOFOLLOW` descriptor on
# the `/proc/mounts` link, so that the link itself is covered and
# `/proc/self/mounts` is not (a bind over `/proc/PID/mounts` is not seen by
# that process's own `/proc/self`, measured).
NFS_BIND = (
    "import ctypes,os,sys\n"
    "libc=ctypes.CDLL(None,use_errno=True)\n"
    "fd=os.open('/proc/mounts',os.O_PATH|os.O_NOFOLLOW)\n"
    "r=libc.mount(sys.argv[1].encode(),('/proc/self/fd/%d'%fd).encode(),None,4096,None)\n"
    "sys.exit(0 if r==0 else 1)\n"
)

# `mt-wrap.sh`'s `nfsws` mode's NFS line, a `printf` format of fixture NFS's
# directory: `nfs`'s mount, led by a space and a tab, its fields parted by
# tabs and runs of spaces. The kernel writes single spaces, but the C's
# `get_fields()` skips leading blanks and takes a run of them for one
# separator, so to it this is the mount; lsof-rs had split on single
# spaces and dropped it (DIVERGENCES 151's review, `parse_mounts`).
NFS_WS_LINE = " \tsrv:/export\t%s\t\t nfs4  rw,relatime 0 0\\n"


# What the `names` modes put in /etc (DIVERGENCES 38): a hosts file, a
# services file, and the files that say how glibc reads them, so that `-i
# @name` and `-i :name` are resolved from files of the run's own and no case
# asks a name server anything that answers. Fixture B's sockets are on
# 127.0.0.1, which `localhost`, `r38one` (and its alias), `r38six` (the
# IPv6 loopback is 127.0.0.1 to an IPv4 lookup) and `r38multi`'s second line
# name; `r38other` and `r38multi`'s first line name addresses it has no
# socket on; `r38sixz` and `r38six3` have an IPv6 address alone, and
# `r38zero` the address that is none.
NAMES_HOSTS = (
    "127.0.0.1 localhost\n"
    "::1 localhost ip6-localhost\n"
    "127.0.0.1\tr38one R38-Alias # fixture B's address\n"
    "127.0.0.2 r38other\n"
    "::1 r38six\n"
    "::5 r38sixz\n"
    "fe80::1 r38six3\n"
    "0.0.0.0 r38zero\n"
    "127.0.0.9 r38multi\n"
    "127.0.0.1 r38multi\n"
    # Fixture NS's 127.53.0.9, named past what the C's NAME buffer holds
    # (`MAXPATHLEN + 1`): its NAME is none at all (DIVERGENCES 154).
    "127.53.0.9 " + "h" * 4200 + "\n"
    # Fixture NS's 127.53.0.5 and .6, whose DNS answers are glibc's
    # TRYAGAIN and UNAVAIL ([`NAMES_PTR`]).
    "127.53.0.5 files-five\n"
    "127.53.0.6 files-six\n"
    # Fixture NS's 127.53.0.7, which DNS names too (`dns-name.example`):
    # which source the walk asks first shows in NAME.
    "127.53.0.7 files-seven\n"
)
# No name server answers a name: the one named is this harness's own
# ([`NamesResolver`]), bound to a loopback address nothing else has a
# reason to hold, and it refuses every query at once. So no query of a run
# reaches a resolver the host itself runs on port 53 (dnsmasq, unbound, a
# stub on 127.0.0.53), let alone one it would forward. The address is this
# run's own (127.238.X.Y from its pid), bound without SO_REUSEPORT, so that
# no other run of this harness, of this version or another, can share its
# port and answer its queries.
NAMES_RESOLVER = f"127.238.{os.getpid() // 254 % 254 + 1}.{os.getpid() % 254 + 1}"
# What every binary this harness runs has in its environment beside the
# fixtures' (see the kit runner's call): the locale, and no name server.
NO_DNS = {"LC_ALL": LOCALE, "RES_OPTIONS": "attempts:0"}
NAMES_RESOLV = f"nameserver {NAMES_RESOLVER}\noptions timeout:1 attempts:1\n"
NAMES_NSSWITCH = "passwd: files\nhosts: files dns\nservices: files\n"

# A names variant's file that is no text: a directory, `/dev/zero` (the
# wrapper then lowers the address-space limit, so that the C's reading of
# it ends in ENOMEM within a second), the null device.
NAMES_DIR = "\0dir"
NAMES_ZERO = "\0zero"
NAMES_NULL = "\0null"

# The `names-VARIANT` modes: the `names` files, with these in place of
# theirs (`None`: no such file). Each is a shape of nsswitch.conf, of the
# password file or of host.conf whose reading by glibc was measured
# (DIVERGENCES 38 and 39). `{PASSWD}` is the host's password file.
NAMES_VARIANTS = {
    # No nsswitch.conf: glibc's built-in sources, `files dns` for hosts.
    "nonss": {"nsswitch.conf": None},
    # No line for hosts or services: the same.
    "nolines": {"nsswitch.conf": "passwd: files\n"},
    # A source that is not there, and what the line says to do then.
    "pwunavail": {"nsswitch.conf": "passwd: sss [UNAVAIL=return] files\nhosts: files\nservices: files\n"},
    "pwnotfound": {"nsswitch.conf": "passwd: sss [NOTFOUND=return]files # x\nhosts: files\nservices: files\n"},
    # A line glibc cannot parse, for any database: it refuses the file.
    "broken": {"nsswitch.conf": "passwd: files\nhosts: files\nservices: files [\n"},
    # A last line that no newline ends is not read.
    "nonewline": {"nsswitch.conf": "hosts: files\nservices: files\npasswd: sss"},
    "svcdb": {"nsswitch.conf": "passwd: files\nhosts: files\nservices: db\n"},
    "svcdbfiles": {"nsswitch.conf": "passwd: files\nhosts: files\nservices: db files\n"},
    # `compat`, and a line that excludes root before root's own.
    "compat": {
        "nsswitch.conf": "passwd: compat\nhosts: files\nservices: files\n",
        "passwd": "-root::::::\n{PASSWD}",
    },
    # `multi on`, for a run whose RESOLV_HOST_CONF names /etc/host.conf.off.
    "hostconf": {"host.conf": "multi on\n", "host.conf.off": "multi off\n"},
    # The `hosts` walk a socket's NAME is looked up by (DIVERGENCES 154):
    # the hosts file alone; DNS first; and DNS's NOTFOUND ending it.
    "hostsfiles": {"nsswitch.conf": "passwd: files\nhosts: files\nservices: files\n"},
    "dnsfirst": {"nsswitch.conf": "passwd: files\nhosts: dns files\nservices: files\n"},
    "dnsreturn": {"nsswitch.conf": "passwd: files\nhosts: dns [NOTFOUND=return] files\nservices: files\n"},
    # DNS's UNAVAIL (an answer glibc cannot read) ending the walk, where
    # its TRYAGAIN (no PTR) goes on to the hosts file.
    "dnsunavail": {"nsswitch.conf": "passwd: files\nhosts: dns [UNAVAIL=return] files\nservices: files\n"},
    # `SUCCESS=merge` after `files` (no database here can merge): the hosts
    # file's name stands where DNS then does not answer, and none where it
    # does.
    "filesmerge": {"nsswitch.conf": "passwd: files\nhosts: files [SUCCESS=merge] dns\nservices: files\n"},
    # host.conf's `trim`, cutting names from the hosts file and from DNS.
    "trim": {"host.conf": "multi off\ntrim .example\n"},
    # What glibc must load before any host lookup, in a shape it cannot:
    # resolv.conf a directory (no host named at all, nothing asked); the
    # hosts file `/dev/zero` (glibc's buffer grows until the lookup fails,
    # under the wrapper's memory limit: no name, nothing asked).
    "resolvdir": {"resolv.conf": NAMES_DIR},
    "hostszero": {"hosts": NAMES_ZERO},
    # nsswitch.conf the null device: an empty file, glibc's built-in
    # sources; the hosts file the null device, a file with no line, whose
    # NOTFOUND `[NOTFOUND=return]` ends the walk at.
    "nssnull": {"nsswitch.conf": NAMES_NULL},
    "hostsnull": {"hosts": NAMES_NULL, "nsswitch.conf": "passwd: files\nhosts: files [NOTFOUND=return] dns\nservices: files\n"},
    # The `passwd` sources glibc is asked through (DIVERGENCES 39): Hesiod
    # after the file, whose TXT queries the names modes' server answers for
    # an account the file lacks ([`NAMES_TXT`]); `compat` with its `+`
    # lines read through `passwd_compat: files`, which the file's own
    # reader could not follow; and shapes glibc is not asked in: a
    # `passwd:` line with no source (where it reads past a heap block),
    # `compat` with a `netgroup:` line with no source or opening with an
    # action and a `+@group` or `-@group` line (innetgr()'s walk reads past
    # the same block), and `compat` asking itself (where it recurses until
    # the stack is gone).
    "hesiod": {
        "nsswitch.conf": "passwd: files hesiod\nhosts: files\nservices: files\n",
        "hesiod.conf": "lhs=.ns\nrhs=.lsof-rs.test\n",
    },
    "pwcompatfiles": {
        "nsswitch.conf": "passwd: compat\npasswd_compat: files\nhosts: files\nservices: files\n",
        "passwd": "+\n{PASSWD}",
    },
    "pwcompatloop": {
        "nsswitch.conf": "passwd: compat\npasswd_compat: compat\nhosts: files\nservices: files\n",
        "passwd": "+\n{PASSWD}",
    },
    "pwempty": {"nsswitch.conf": "passwd:\nhosts: files\nservices: files\n"},
    "pwnetgroup": {
        "nsswitch.conf": "passwd: compat\nnetgroup:\nhosts: files\nservices: files\n",
        "passwd": "+@grp\n{PASSWD}",
    },
    "pwnetgroupminus": {
        "nsswitch.conf": "passwd: compat\nnetgroup: [NOTFOUND=return] files\nhosts: files\nservices: files\n",
        "passwd": "-@grp\n{PASSWD}",
    },
}
NAMES_FILES = ("passwd", "hosts", "services", "nsswitch.conf", "resolv.conf", "host.conf", "host.conf.off", "hesiod.conf")

# What the names modes' name server answers to a TXT query (class IN) of
# these names: the Hesiod entries of `names-hesiod`'s account, by name and
# by uid (`NAME.passwd.LHS.RHS`, `UID.uid.LHS.RHS`), one fixture W's WJ
# runs as (65010) and the password file lacks. Any other TXT query is
# REFUSED.
NAMES_TXT = {
    "hsjohn.passwd.ns.lsof-rs.test": b"hsjohn:*:65010:65010:Hesiod:/:/bin/false",
    "65010.uid.ns.lsof-rs.test": b"hsjohn:*:65010:65010:Hesiod:/:/bin/false",
    "hsonce.passwd.ns.lsof-rs.test": b"hsonce:*:65011:65011:Hesiod:/:/bin/false",
}
# Of those, the names answered at every other TXT query of class IN alone
# (the first, the third...), REFUSED at the rest: an account a source has at
# one lookup and has not at the next, as an LDAP server that goes away does.
# A run of `-u hsonce` asks it twice (arg.c:2030, lsof.c:1220), so each run
# of either binary finds it once and then not.
NAMES_TXT_EVERY_OTHER = {"hsonce.passwd.ns.lsof-rs.test"}


# What the names modes' name server says of fixture NS's remote addresses
# (DIVERGENCES 154): a PTR record; NXDOMAIN; nothing at all, so that a
# lookup waits its `timeout:1`; a PTR record whose name holds an ESC, which
# glibc writes `\027` and both print escaped again; an A record and no PTR,
# glibc's TRYAGAIN; a CNAME whose pointer runs past the message, which
# glibc cannot read whatever the query's id, its UNAVAIL (the hosts file
# names both, so the `dnsreturn` and `dnsunavail` walks show they are no
# NOTFOUND); a PTR record for an address the hosts file names too; anything
# else, REFUSED.
NAMES_PTR = {
    "1.0.53.127.in-addr.arpa": b"\x07ns-name\x07example\x00",
    "2.0.53.127.in-addr.arpa": "NXDOMAIN",
    "3.0.53.127.in-addr.arpa": None,
    "4.0.53.127.in-addr.arpa": b"\x08esc\x1b[31m\x07example\x00",
    "5.0.53.127.in-addr.arpa": ("A", b"\x01\x02\x03\x04"),
    "6.0.53.127.in-addr.arpa": ("CNAME", b"\xc0\xff"),
    "7.0.53.127.in-addr.arpa": b"\x08dns-name\x07example\x00",
}


class NamesResolver:
    """The name server of the `names` modes: a UDP socket on
    [`NAMES_RESOLVER`], port 53, that answers every query REFUSED, so that a
    lookup of a name the hosts file lacks fails at once and alike for both
    binaries, whatever else on the host answers DNS, but for fixture NS's
    PTR names ([`NAMES_PTR`]). The address is this run's alone, bound
    without SO_REUSEPORT: a socket of anything else that holds the port on
    every address makes the bind fail, and then the modes cannot be
    isolated: INFRA. Every query's name is kept, in order ([`queries`]), so
    that a case can compare what each binary asked."""

    def __init__(self):
        import threading

        self.sock = None
        self.thread = None
        self.lock = threading.Lock()
        self.asked = []
        # TXT queries of class IN so far, by name.
        self.txt_in = {}

    def queries(self) -> list:
        """The names asked so far, in order (lower-cased)."""
        with self.lock:
            return list(self.asked)

    def start(self):
        import threading

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((NAMES_RESOLVER, 53))
        except OSError as e:
            sock.close()
            infra(f"the names modes' name server cannot bind {NAMES_RESOLVER}:53: {e}")
        self.sock = sock
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    @staticmethod
    def refusal(query: bytes) -> bytes | None:
        """The answer to `query`: its header and question back, as a
        response (QR), recursion as asked, RCODE 5 (REFUSED), no records."""
        if len(query) < 12:
            return None
        flags = 0x8000 | (query[2] & 0x79) << 8 | 0x0005
        return query[:2] + flags.to_bytes(2, "big") + query[4:6] + b"\0" * 6 + query[12:]

    @staticmethod
    def qname(query: bytes) -> str:
        """The name `query` asks, lower-cased, as text."""
        labels, at = [], 12
        while at < len(query) and query[at]:
            labels.append(query[at + 1:at + 1 + query[at]])
            at += 1 + query[at]
        return b".".join(labels).decode("latin-1").lower()

    @staticmethod
    def qtype(query: bytes) -> bytes:
        """The type and class `query` asks, as its four bytes."""
        at = 12
        while at < len(query) and query[at]:
            at += 1 + query[at]
        return query[at + 1:at + 5]

    @staticmethod
    def answer(query: bytes, asked_before: int = 0) -> bytes | None:
        """What the server sends for `query`: [`NAMES_PTR`]'s answer for a
        PTR query of one of its names, and [`NAMES_TXT`]'s for a TXT query
        of one of its, as a response with recursion available, and the
        refusal for anything else. `asked_before`: how many TXT queries of
        class IN of the same name came before this one, which decides the
        answer of a name in [`NAMES_TXT_EVERY_OTHER`]."""
        labels, at = [], 12
        while at < len(query) and query[at]:
            n = query[at]
            labels.append(query[at + 1:at + 1 + n])
            at += 1 + n
        end = at + 5
        name = b".".join(labels).decode("latin-1").lower()
        if (len(query) >= end and query[end - 4:end] == b"\0\x10\0\x01" and name in NAMES_TXT
                and not (name in NAMES_TXT_EVERY_OTHER and asked_before % 2)):
            text = NAMES_TXT[name]
            rdata = bytes([len(text)]) + text
            head = query[:2] + bytes([0x81 | (query[2] & 0x01), 0x80])
            record = b"\xc0\x0c\0\x10\0\x01\0\0\0\x3c" + len(rdata).to_bytes(2, "big") + rdata
            return head + query[4:6] + b"\0\x01\0\0\0\0" + query[12:end] + record
        if len(query) < end or query[end - 4:end] != b"\0\x0c\0\x01" or name not in NAMES_PTR:
            return NamesResolver.refusal(query)
        what = NAMES_PTR[name]
        if what is None:
            return None
        head = query[:2] + bytes([0x81 | (query[2] & 0x01), 0x80])
        if what == "NXDOMAIN":
            return head[:3] + b"\x83" + query[4:6] + b"\0" * 6 + query[12:end]
        rtype = 12
        if isinstance(what, tuple):
            rtype = {"A": 1, "CNAME": 5}[what[0]]
            what = what[1]
        record = b"\xc0\x0c\0" + bytes([rtype]) + b"\0\x01\0\0\0\x3c" + len(what).to_bytes(2, "big") + what
        return head + query[4:6] + b"\0\x01\0\0\0\0" + query[12:end] + record

    def serve(self):
        while True:
            try:
                query, peer = self.sock.recvfrom(4096)
            except OSError:
                return
            name = self.qname(query)
            txt_in = self.qtype(query) == b"\0\x10\0\x01"
            with self.lock:
                before = self.txt_in.get(name, 0)
                if txt_in:
                    self.txt_in[name] = before + 1
                self.asked.append(name)
            answer = self.answer(query, before)
            if answer is not None:
                try:
                    self.sock.sendto(answer, peer)
                except OSError:
                    pass

    def stop(self):
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None


def names_dir(work: str) -> str:
    return os.path.join(work, "names")


def write_names_services(work: str, port: str, uport: str, nsport: str = "0", nsuport: str = "0") -> None:
    """The services file of the `names` modes, once fixture B's ports are
    known: its TCP listener's port under a name with an alias and a
    comment, its UDP socket's under another, a name both protocols give on
    different ports (`r38both`: a conflict with no protocol named), one both
    give on the listener's, one with a `-` in it, and one written in
    hexadecimal, as glibc reads a port."""
    with open(os.path.join(names_dir(work), "services"), "w") as f:
        f.write(
            "# lsof-rs differential: fixture B's ports\n"
            f"r38tcp\t{port}/tcp\tr38alias r38also # the listener\n"
            f"r38udp {uport}/udp\n"
            f"r38both {port}/tcp\n"
            f"r38both {uport}/udp\n"
            f"r38same {port}/tcp\n"
            f"r38same {port}/udp\n"
            f"r38-dash {port}/tcp\n"
            "r38hex 0x50/tcp\n"
            # Fixture NS (DIVERGENCES 154): its listener's port named for
            # TCP, its UDP socket's named for TCP alone, which a UDP socket
            # is not given.
            f"nslisten {nsport}/tcp\n"
            f"nstcponly {nsuport}/tcp\n"
        )


# The `wr-closed*` modes' runner: the command with its stdout on a pipe
# whose reader is closed before it starts, `SIGPIPE` as the mode says (``
# its default, `-ign` ignored, `-blk` blocked, as a parent leaves them), and
# its status on stdout, a signal as minus its number.
WR_CLOSED = (
    "import os, signal, subprocess, sys\n"
    "how = sys.argv[1]\n"
    "def pre():\n"
    "    signal.signal(signal.SIGPIPE, signal.SIG_IGN if how == '-ign' else signal.SIG_DFL)\n"
    "    if how == '-blk':\n"
    "        signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGPIPE})\n"
    "r, w = os.pipe()\n"
    "os.close(r)\n"
    "p = subprocess.run(sys.argv[2:], stdout=w, preexec_fn=pre)\n"
    "print('status', p.returncode)\n"
)
# The `wr-trace-*` modes' runner (DIVERGENCES 36): the command under
# strace, its stdout on a pipe (`pipe`) or a pseudo-terminal (`tty`), each
# write to it that `when` names failing with EAGAIN as a non-blocking
# stdout's can (`none`: none fails). It prints the size of each write to
# fd 1 (`-1` for one that failed), the status, and what the reader got:
# which bytes a failed write takes with it, and where a line-buffered
# terminal's writes end, follow the C's stdio calls, not only its bytes.
WR_TRACE = (
    "import os, pty, shutil, subprocess, sys, tempfile\n"
    "kind, when = sys.argv[1], sys.argv[2]\n"
    "if not shutil.which('strace'):\n"
    "    print('linux_diff: no strace'); sys.exit(2)\n"
    "fd, log = tempfile.mkstemp(); os.close(fd)\n"
    "cmd = ['strace', '-qq', '-e', 'trace=write', '--trace-fds=1', '-e', 'signal=none', '-o', log]\n"
    "if when != 'none':\n"
    "    cmd += ['-e', 'inject=write:error=EAGAIN:when=' + when]\n"
    "cmd += sys.argv[3:]\n"
    "got = b''\n"
    "if kind == 'tty':\n"
    "    m, s = pty.openpty()\n"
    "    p = subprocess.Popen(cmd, stdout=s)\n"
    "    os.close(s)\n"
    "    while True:\n"
    "        try:\n"
    "            d = os.read(m, 65536)\n"
    "        except OSError:\n"
    "            break\n"
    "        if not d:\n"
    "            break\n"
    "        got += d\n"
    "    rc = p.wait()\n"
    "    got = got.replace(b'\\r\\n', b'\\n')\n"
    "else:\n"
    "    p = subprocess.run(cmd, stdout=subprocess.PIPE)\n"
    "    rc, got = p.returncode, p.stdout\n"
    "sizes = []\n"
    "for line in open(log, errors='replace'):\n"
    "    if line.startswith('write(1,'):\n"
    "        r = line.rsplit('= ', 1)[-1].split()[0]\n"
    "        sizes.append(r)\n"
    "os.unlink(log)\n"
    "print('writes', ' '.join(sizes))\n"
    "print('status', rc)\n"
    "sys.stdout.flush()\n"
    "os.write(1, got)\n"
)
WR_TRACE_MODES = tuple(
    f"wr-trace-{kind}-{when}" for kind in ("pipe", "tty") for when in ("none", "1", "2+2", "3+3", "4..6")
)
WR_MODES = ("wr-full", "wr-closed", "wr-closed-ign", "wr-closed-blk") + WR_TRACE_MODES

# The `su-*` modes: how lsof starts (DIVERGENCES 170-172, 175). The C closes
# every descriptor from 3 up, opens /dev/null until it has one past 1 and
# ends in silence, exit 1, where it cannot, before it reads an option
# (`main.c:173-183`); with no /proc it ends at the mount table; and it asks
# `access()`, the real user, before it reads a `+m` file. See `mt_wrap`.
SU_MODES = (
    "su-fd9", "su-nodev", "su-nodev-closed0", "su-nodev-closed2", "su-ronull", "su-nofile3",
    "su-noproc", "su-self", "su-ruid", "su-euid",
    "su-null", "su-fifomounts", "su-noroot", "su-self-pipe", "su-self-sock",
)
# `su-null`: what is put where /dev/null should be, named by the case's
# first argument.
SU_NULL_SOCKET = 'import socket; socket.socket(socket.AF_UNIX).bind("/dev/null")'
# `su-self-sock`: the binary in this process's place, a UDP socket on 9.
SU_SELF_SOCK = (
    "import os,socket,sys; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); "
    "os.dup2(s.fileno(),9,inheritable=True); os.execv(sys.argv[1],sys.argv[1:])"
)
# `su-noroot`: in a process namespace of its own, a shell that is pid 1,
# uid 65534, its root the tmpfs at $1 (mode 0711: it may not open it) and
# its stdin /etc/hostname, runs the binary on itself and then prints what
# the binary said, so that the two are compared together.
SU_NOROOT_INNER = 'cd /tmp; exec < /etc/hostname; /b/lsof "$@" -p $$ 2> /tmp/err; rc=$?; cat /tmp/err; exit $rc'
SU_NOROOT = (
    'R=$1; shift; mount -t proc proc "$R/proc" || exit 2\n'
    'exec chroot "$R" setpriv --reuid 65534 --regid 65534 --clear-groups '
    f"/bin/sh -c {shlex.quote(SU_NOROOT_INNER)} sh \"$@\"\n"
)
# The supplement the `su-ruid` and `su-euid` modes write, mode 0600 and
# root's, on a tmpfs of the run's own ({MTSUP}): a device no host gives /proc.
SU_SUPPLEMENT = "/proc 0x7ffe1234\\n"


# The `tz-*` modes' variants (DIVERGENCES 152).
TZ_VARIANTS = (
    "swap", "inplace", "gone", "fold", "posix", "big", "zero", "null", "dir", "fifo", "v1fifo", "v2fifo",
    "nofoot", "nofootnorules", "lease",
)

# The `tz-lease` mode's holder: a write lease on the file, let go a second
# after the `SIGIO` that says another process opens it, as a holder that
# writes its last changes first would (DIVERGENCES 152).
LEASE_HOLD = (
    "import fcntl, os, signal, sys, time\n"
    "fd = os.open(sys.argv[1], os.O_RDWR)\n"
    "def gone(*_):\n"
    "    time.sleep(1)\n"
    "    fcntl.fcntl(fd, 1024, fcntl.F_UNLCK)\n"
    "    os._exit(0)\n"
    "signal.signal(signal.SIGIO, gone)\n"
    "fcntl.fcntl(fd, 1024, fcntl.F_WRLCK)\n"
    "open(sys.argv[2], 'w').close()\n"
    "time.sleep(60)\n"
)


def write_tz_zones(work: str) -> str:
    """The zone files the `tz-*` modes put under /etc: copies of the
    system's Asia/Tokyo, Asia/Kolkata and Australia/Sydney (for
    `posixrules`, whose daylight time is the United States' winter), a
    version 1 file of one type, `ABC` an hour east, and `fold`: a version 1
    file whose one change, at 1700000000, takes the clock back 2^30 seconds,
    so that every time from then to 2057 is a wall-clock time an earlier
    one also had, with the same `tm_isdst`, and `mktime()` of it, `%s`,
    the earlier time in a new process (glibc 2.39: `__mktime_internal()`'s
    first guess is the time read as UTC)."""
    import struct
    d = os.path.join(work, "tz")
    os.makedirs(d, exist_ok=True)
    for name, zone in (("tokyo", "Asia/Tokyo"), ("kolkata", "Asia/Kolkata"), ("sydney", "Australia/Sydney")):
        with open(os.path.join("/usr/share/zoneinfo", zone), "rb") as src, open(os.path.join(d, name), "wb") as dst:
            dst.write(src.read())

    def v1(times, idxs, types, chars):
        head = b"TZif\0" + bytes(15) + struct.pack(">6l", 0, 0, 0, len(times), len(types), len(chars))
        body = b"".join(struct.pack(">l", t) for t in times) + bytes(idxs)
        body += b"".join(struct.pack(">lBB", off, dst, idx) for off, dst, idx in types)
        return head + body + chars

    with open(os.path.join(d, "v1"), "wb") as f:
        f.write(v1([], [], [(3600, 0, 0)], b"ABC\0"))
    with open(os.path.join(d, "fold"), "wb") as f:
        f.write(v1([1700000000], [1], [(0, 0, 0), (-(1 << 30), 0, 4)], b"AAA\0BBB\0"))
    # `big`: a version 2 file of one type whose footer is `QQQ-3`, a NUL and
    # 20 MiB more, which glibc reads whole and lsof-rs had refused (1 MiB).
    # One change, at 0, so that the footer decides from then on.
    with open(os.path.join(d, "big"), "wb") as f:
        one = v1([0], [0], [(0, 0, 0)], b"UTC\0").replace(b"TZif\0", b"TZif2", 1)
        wide = one[:44] + struct.pack(">q", 0) + one[48:]
        f.write(one + wide + b"\nQQQ-3\0" + b"A" * (20 << 20) + b"\n")
    # `nofoot`: one change, at 0, to `BBB` two hours east, and a footer that
    # names daylight time and no rule, `FOO3BAR`: past the change glibc
    # reads `posixrules` in place of the zone (`__tzfile_default()`) and
    # works the time out from the rules the string left cleared.
    with open(os.path.join(d, "nofoot"), "wb") as f:
        one = v1([], [], [(0, 0, 0)], b"UTC\0").replace(b"TZif\0", b"TZif2", 1)
        head = b"TZif2" + bytes(15) + struct.pack(">6l", 0, 0, 0, 1, 2, 8)
        body = struct.pack(">q", 0) + bytes([1]) + struct.pack(">lBBlBB", 3600, 0, 0, 7200, 0, 4) + b"AAA\0BBB\0"
        f.write(one + head + body + b"\nFOO3BAR\n")
    with open("/usr/share/zoneinfo/America/New_York", "rb") as src, open(os.path.join(d, "newyork"), "wb") as dst:
        dst.write(src.read())
    for name in os.listdir(d):
        os.chmod(os.path.join(d, name), 0o644)
    os.chmod(d, 0o755)
    return d


def mt_wrap(work: str, base: str, nfs_dir: str | None = None) -> str:
    """The script fixture MT's and AUTOFS's cases run in, already in a mount
    namespace of their own: mount a tmpfs at `base` and, in `table` mode,
    the mounts fixture MT lists on it, or in `autofs` mode an autofs direct
    mount at `base/auto` whose daemon (`autofs_hold.py`, in a session of its
    own) never answers; run the rest; and exit as the binary did, or 3 with
    a line on stderr when the automount was triggered, which no binary may
    do. A table that does not come up is not a result: the line it prints
    carries this shell's pid, so the two sides differ. Everything is the
    namespace's, gone with it; nothing here keeps a directory, file or
    mapping on a mount. The daemon, in a session of its own, outlives a
    case that timed out (whose wrapper alone is killed) by 120 s at most,
    as fixture FH's server does: then it answers whatever waits on the
    mount and goes, and the namespace with it.

    Two more modes use the same namespace for a file system or a file of
    the run's own: `mqueue` mounts the POSIX message queue file system at
    `base/mq` (DIVERGENCES 128: fixture MQ's queues are then `PSXMQ`), and
    `passwd` binds a password file over `/etc/passwd`, the host's with
    fixture W's WJ and WA added ([`PASSWD_EXTRA`]; DIVERGENCES 71). And
    `nfs` lists an NFS mount on a host that has none (DIVERGENCES 124): a
    file holding this namespace's table and one more line, `srv:/export
    NFS_DIR nfs4 rw,relatime 0 0` (`nfs_dir`, fixture NFS's directory, a
    plain directory, so the C records the mount), is bound over the
    `/proc/mounts` link itself, through an `O_PATH|O_NOFOLLOW` descriptor,
    so that both binaries, which read `/proc/mounts`, read it, and no other
    process's `/proc/self/mounts` changes. `nfs3` lists three more after it
    (DIVERGENCES 151): `srv:/sub` at `NFS_DIR/sub`, `srv:/two` at
    `NFS_DIR2` and `srv:/zz` at `NFS_DIR2/zz`, all on the one device, so
    that two NFS mounts share it, one's directory starts another's, and
    one has no file open on it. `nfsws` lists the one NFS mount of `nfs`
    on a line the kernel never writes ([`NFS_WS_LINE`]): led by a space and
    a tab, its fields parted by tabs and runs of spaces, which the C's
    `get_fields()` reads as one separator each. And `nomounts` mounts a procfs
    of the namespace's own over `/proc` with `subset=pid`, which has no
    `/proc/mounts` at all: both binaries end where they first read the
    table, `can't fopen(/proc/mounts, "r")`. And `noetc` mounts an empty
    tmpfs over `/etc`, so that `/etc/passwd` cannot be `stat`ed: a `-r` run
    that prints a login ends at its first cycle, `can't stat(/etc/passwd)`
    (DIVERGENCES 70), the one way such a run ends by itself. And `names`
    mounts a tmpfs over `/etc` and puts there the files glibc resolves a
    host or service name from ([`NAMES_HOSTS`], the services file
    [`write_names_services`] writes, an nsswitch.conf of `files` then `dns`,
    a resolv.conf whose name server does not answer, and `multi off` in
    host.conf), with the host's password file, so that `-i @name` and `-i
    :name` are resolved alike by both binaries and from no host's own
    files (DIVERGENCES 38); `namesmulti` is the same with `multi on`,
    under which glibc gives every address a name has; and `namesnopw` the
    same with an nsswitch.conf of `passwd: sss` alone, under which glibc
    reads no password file, so that no account has a name (DIVERGENCES
    39). And the `su-*` modes ([`SU_MODES`]) start the binary as a case
    about its start-up needs: with a descriptor handed down, with no
    /dev/null or one it cannot write, with no descriptor left for it, with
    no /proc, alone in a process namespace with its stdin and stderr
    closed, or as a real or effective user who is not root (DIVERGENCES
    170-172, 175); or, since the reviews of that work, with something else
    where /dev/null should be, a FIFO for the mount table, a root directory
    it may not open, or a pipe or a socket handed down (DIVERGENCES 123,
    170, 175, 177).

    And `nettables` binds fixture NETT's directory of AX.25, IPX and SCTP
    tables over the script's own `/proc/PID/net` and puts the binary in the
    script's place (DIVERGENCES 189).

    Three modes use no mount at all, only the root the script runs as.
    `ping` runs the binary in fixture PING's network namespace (`nsenter
    --net`, the fixture's pid read from its `pid` file), so that the
    `/proc/net/icmp` both binaries read is the one that lists its ping
    sockets (DIVERGENCES 159). `pidns` runs it as PID 1 of a PID and network
    namespace of its own, with a procfs of its own over `/proc` (`unshare
    -n -p -f --mount-proc`): the only processes there are the lsof and what
    it starts, at the same pids on both sides, so lsof's own rows can be
    compared (DIVERGENCES 166). `pidns-outer` runs it in a PID namespace
    whose `/proc` is still the host's (`unshare -p -f`): `getpid()` is 1
    there and names another process in that `/proc`, which is where the C
    loses its fdinfo (DIVERGENCES 164). The last two are run as the
    script's child and its status passed on, a signal as 128 plus its
    number, so that a C that dies of one is the same status under `sudo`
    and without it."""
    path = os.path.join(work, "mt-wrap.sh")
    b = shlex.quote(base)
    passwd = os.path.join(work, "passwd-mt")
    with open("/etc/passwd", "rb") as src, open(passwd, "wb") as dst:
        dst.write(src.read() + PASSWD_EXTRA.encode("utf-8", "surrogateescape"))
    os.chmod(passwd, 0o644)
    names = names_dir(work)
    os.makedirs(names, exist_ok=True)
    with open("/etc/passwd", "rb") as src, open(os.path.join(names, "passwd"), "wb") as dst:
        dst.write(src.read())
    for name, text in (
        ("hosts", NAMES_HOSTS),
        ("resolv.conf", NAMES_RESOLV),
        ("nsswitch.conf", NAMES_NSSWITCH),
        ("host.conf", "multi off\n"),
        ("host.conf.multi", "multi on\n"),
    ):
        with open(os.path.join(names, name), "w") as f:
            f.write(text)
    with open("/etc/passwd", encoding="utf-8", errors="surrogateescape") as src:
        host_passwd = src.read()
    for variant, files in NAMES_VARIANTS.items():
        for name, text in files.items():
            target = os.path.join(names, f"{name}.{variant}")
            if text is None:
                target += ".absent"
                text = ""
            elif text in (NAMES_DIR, NAMES_ZERO, NAMES_NULL):
                target += "." + text[1:]
                text = ""
            with open(target, "w", encoding="utf-8", errors="surrogateescape") as f:
                f.write(text.replace("{PASSWD}", host_passwd))
    # Until fixture B's ports are known, no service.
    if not os.path.exists(os.path.join(names, "services")):
        with open(os.path.join(names, "services"), "w") as f:
            f.write("")
    os.chmod(names, 0o755)
    for name in os.listdir(names):
        os.chmod(os.path.join(names, name), 0o644)
    zones = write_tz_zones(work)
    with open(path, "w") as f:
        f.write(
            "#!/bin/sh\n"
            "mode=$1; shift\n"
            f"B={b}\n"
            "cd /\n"
            'if [ "$mode" = passwd ]; then\n'
            f"    mount --bind {shlex.quote(passwd)} /etc/passwd || "
            '{ echo "linux_diff: no MT passwd ($$)"; exit 2; }\n'
            '    "$@"\n'
            "    exit $?\n"
            "fi\n"
            # The `ping` and PID namespace modes, which mount nothing.
            'if [ "$mode" = ping ]; then\n'
            f"    P=$(cat {shlex.quote(os.path.join(work, 'ping', 'pid'))} 2>/dev/null)\n"
            '    [ -n "$P" ] || { echo "linux_diff: no MT ping ($$)"; exit 2; }\n'
            '    exec nsenter --net="/proc/$P/ns/net" "$@"\n'
            "fi\n"
            # Over this process's own `net`, and the binary in its place: what
            # `/proc/net` is to it.
            'if [ "$mode" = nettables ]; then\n'
            f"    mount --bind {shlex.quote(os.path.join(work, 'nettables', 'net'))} \"/proc/$$/net\" || "
            '{ echo "linux_diff: no MT nettables ($$)"; exit 2; }\n'
            '    exec "$@"\n'
            "fi\n"
            'if [ "$mode" = pidns ]; then\n'
            '    unshare -n -p -f --mount-proc "$@"\n'
            "    exit $?\n"
            "fi\n"
            'if [ "$mode" = pidns-outer ]; then\n'
            '    unshare -p -f "$@"\n'
            "    exit $?\n"
            "fi\n"
            'if [ "$mode" = noetc ]; then\n'
            '    mount -t tmpfs lsof-rs-etc /etc || '
            '{ echo "linux_diff: no MT noetc ($$)"; exit 2; }\n'
            '    "$@"\n'
            "    exit $?\n"
            "fi\n"
            'if [ "$mode" = names ] || [ "$mode" = namesmulti ] || [ "$mode" = namesnopw ]'
            ' || [ "${mode#names-}" != "$mode" ]; then\n'
            f"    N={shlex.quote(names)}\n"
            '    mount -t tmpfs lsof-rs-names /etc || '
            '{ echo "linux_diff: no MT names ($$)"; exit 2; }\n'
            "    for f in passwd hosts services nsswitch.conf resolv.conf; do\n"
            '        cat "$N/$f" > "/etc/$f" || { echo "linux_diff: no MT names file ($$)"; exit 2; }\n'
            "    done\n"
            '    if [ "$mode" = namesmulti ]; then cat "$N/host.conf.multi" > /etc/host.conf; '
            'else cat "$N/host.conf" > /etc/host.conf; fi || exit 2\n'
            '    if [ "$mode" = namesnopw ]; then echo "passwd: sss" > /etc/nsswitch.conf || exit 2; fi\n'
            # A variant's files in place of those, and the ones it has none of gone.
            '    v=${mode#names-}\n'
            '    if [ "$v" != "$mode" ]; then\n'
            '        known=0\n'
            f"        for f in {' '.join(NAMES_FILES)}; do\n"
            '            if [ -e "$N/$f.$v" ]; then known=1; cat "$N/$f.$v" > "/etc/$f" || exit 2; fi\n'
            '            if [ -e "$N/$f.$v.absent" ]; then known=1; rm -f "/etc/$f" || exit 2; fi\n'
            '            if [ -e "$N/$f.$v.dir" ]; then known=1; rm -f "/etc/$f" && mkdir "/etc/$f" || exit 2; fi\n'
            '            if [ -e "$N/$f.$v.null" ]; then known=1; rm -f "/etc/$f" && ln -s /dev/null "/etc/$f" || exit 2; fi\n'
            '            if [ -e "$N/$f.$v.zero" ]; then known=1; rm -f "/etc/$f" && ln -s /dev/zero "/etc/$f" || exit 2; ulimit -v 400000 || exit 2; fi\n'
            "        done\n"
            '        [ $known = 1 ] || { echo "linux_diff: no MT names variant $v ($$)"; exit 2; }\n'
            "    fi\n"
            '    "$@"\n'
            "    exit $?\n"
            "fi\n"
            'if [ "$mode" = nomounts ]; then\n'
            '    mount -t proc -o subset=pid lsof-rs-proc /proc || '
            '{ echo "linux_diff: no MT nomounts ($$)"; exit 2; }\n'
            '    "$@"\n'
            "    exit $?\n"
            "fi\n"
            'if [ "$mode" = nfs ] || [ "$mode" = nfs3 ] || [ "$mode" = nfsws ]; then\n'
            f"    T={shlex.quote(os.path.join(work, 'nfs-mounts'))}.$$\n"
            '    cat /proc/self/mounts > "$T" || exit 2\n'
            '    if [ "$mode" = nfsws ]; then\n'
            f"        printf {shlex.quote(NFS_WS_LINE)} {shlex.quote(nfs_dir or '/nonexistent')} >> \"$T\"\n"
            "    else\n"
            f"        echo {shlex.quote('srv:/export ' + (nfs_dir or '/nonexistent') + ' nfs4 rw,relatime 0 0')} >> \"$T\"\n"
            "    fi\n"
            '    if [ "$mode" = nfs3 ]; then\n'
            f"        echo {shlex.quote('srv:/sub ' + (nfs_dir or '/nonexistent') + '/sub nfs4 rw,relatime 0 0')} >> \"$T\"\n"
            f"        echo {shlex.quote('srv:/two ' + (nfs_dir or '/nonexistent') + '2 nfs4 rw,relatime 0 0')} >> \"$T\"\n"
            f"        echo {shlex.quote('srv:/zz ' + (nfs_dir or '/nonexistent') + '2/zz nfs4 rw,relatime 0 0')} >> \"$T\"\n"
            '    fi\n'
            f"    {shlex.quote(sys.executable)} -I -c {shlex.quote(NFS_BIND)} \"$T\" || "
            '{ rm -f "$T"; echo "linux_diff: no MT nfs ($$)"; exit 2; }\n'
            '    rm -f "$T"\n'
            '    "$@"\n'
            "    exit $?\n"
            "fi\n"
            # The `wr-*` modes (DIVERGENCES 36): stdout on /dev/full, or on
            # a pipe whose reader has gone, `SIGPIPE` at its default, ignored
            # or blocked; the binary's status (a signal as minus its number)
            # is printed in place of its output.
            'if [ "$mode" = wr-full ]; then\n'
            '    "$@" > /dev/full\n'
            "    exit $?\n"
            "fi\n"
            'if [ "${mode#wr-closed}" != "$mode" ]; then\n'
            f"    exec {shlex.quote(sys.executable)} -I -c {shlex.quote(WR_CLOSED)} \"${{mode#wr-closed}}\" \"$@\"\n"
            "fi\n"
            'if [ "${mode#wr-trace-}" != "$mode" ]; then\n'
            '    t=${mode#wr-trace-}\n'
            f"    exec {shlex.quote(sys.executable)} -I -c {shlex.quote(WR_TRACE)} \"${{t%%-*}}\" \"${{t#*-}}\" \"$@\"\n"
            "fi\n"
            # The `su-*` modes ([`SU_MODES`]). `su-fd9`: descriptor 9 open
            # on the file the case names first, which is taken off its
            # arguments. `su-nodev`: no /dev/null (a tmpfs over /dev);
            # `-closed0` and `-closed2`, with stdin or stderr closed too.
            # `su-ronull`: a /dev/null of mode 0444, the binary run as uid
            # 65534. `su-nofile3`: stdin closed and a descriptor limit of
            # three, so that /dev/null is opened once and not again.
            # `su-noproc`: no /proc (a tmpfs over it). `su-self`: the binary
            # alone in a process namespace, pid 1, with stdin and stderr
            # closed and descriptor 9 handed down, so that `-p 1` is its own
            # rows. `su-ruid` and `su-euid`: the real, or the effective,
            # user 65534, and a supplement only root may read at $B/su.sup.
            # `su-null`: a tmpfs over /dev with, as /dev/null, what the
            # case's first argument names: a FIFO, a directory, a link to
            # nothing, a link to itself, a socket. `su-fifomounts`: a tmpfs
            # over /proc holding a FIFO named `mounts`. `su-noroot`: the
            # binary run by a shell that is pid 1 and uid 65534 in a root
            # directory it may not open, on that shell ([`SU_NOROOT`]).
            # `su-self-pipe` and `su-self-sock`: as `su-self`, with a FIFO's
            # read end or a UDP socket on 9 and no descriptor closed.
            'if [ "${mode#su-}" != "$mode" ]; then\n'
            '    su=${mode#su-}; bin=$1; shift\n'
            '    nosu() { echo "linux_diff: no MT su $su ($$)"; exit 2; }\n'
            '    case "$su" in\n'
            # Each ends in `exec`: a shell left waiting would hold what it
            # handed down (dash opens a redirection in itself first), and
            # be listed for it by both binaries, under a pid of its own.
            '    fd9) f=$1; shift; exec "$bin" "$@" 9<"$f" ;;\n'
            '    nodev) mount -t tmpfs lsof-rs-su /dev || nosu; exec "$bin" "$@" ;;\n'
            '    nodev-closed0) mount -t tmpfs lsof-rs-su /dev || nosu; exec "$bin" "$@" <&- ;;\n'
            '    nodev-closed2) mount -t tmpfs lsof-rs-su /dev || nosu; exec "$bin" "$@" 2>&- ;;\n'
            '    ronull) mount -t tmpfs lsof-rs-su /dev || nosu\n'
            '        : > /dev/null && chmod 0444 /dev/null && chmod 0755 /dev || nosu\n'
            '        command -v setpriv >/dev/null 2>&1 || nosu\n'
            '        exec setpriv --reuid 65534 --regid 65534 --clear-groups "$bin" "$@" ;;\n'
            '    nofile3) exec <&-; ulimit -n 3 || exit 2; exec "$bin" "$@" ;;\n'
            '    noproc) mount -t tmpfs lsof-rs-su /proc || nosu; exec "$bin" "$@" ;;\n'
            "    self) exec unshare -p -f --mount-proc sh -c 'exec \"$0\" \"$@\" 9</dev/null <&- 2>&-' \"$bin\" \"$@\" ;;\n"
            '    null) shape=$1; shift; mount -t tmpfs lsof-rs-su /dev || nosu\n'
            '        if [ "$shape" = fifo ]; then mkfifo -m 666 /dev/null || nosu\n'
            '        elif [ "$shape" = dir ]; then mkdir /dev/null || nosu\n'
            '        elif [ "$shape" = dangling ]; then ln -s /dev/nowhere /dev/null || nosu\n'
            '        elif [ "$shape" = loop ]; then ln -s /dev/null /dev/null || nosu\n'
            f"        elif [ \"$shape\" = sock ]; then {shlex.quote(sys.executable)} -I -c {shlex.quote(SU_NULL_SOCKET)} || nosu\n"
            '        else nosu; fi\n'
            '        exec "$bin" "$@" ;;\n'
            # Nothing but the binary runs once the FIFO is there: a tool
            # that links libselinux reads /proc/mounts as it starts.
            # And under an address-space limit: where the table is no file
            # the C's reader has no bound of its own.
            '    fifomounts) mount -t tmpfs lsof-rs-su /proc || nosu; mkfifo /proc/mounts || nosu; ulimit -v 2097152; exec "$bin" "$@" ;;\n'
            '    noroot) mount -t tmpfs -o mode=0711 lsof-rs-su "$B" || nosu\n'
            '        mkdir "$B/usr" "$B/etc" "$B/proc" "$B/dev" "$B/b" "$B/tmp" || nosu\n'
            '        for l in bin sbin lib lib32 lib64 libx32; do\n'
            '            if [ -L "/$l" ]; then ln -s "$(readlink "/$l")" "$B/$l" || nosu\n'
            '            elif [ -d "/$l" ]; then mkdir "$B/$l" && mount --rbind "/$l" "$B/$l" || nosu; fi\n'
            '        done\n'
            '        mount --rbind /usr "$B/usr" && mount --bind /etc "$B/etc" && mount --rbind /dev "$B/dev" || nosu\n'
            '        cp "$bin" "$B/b/lsof" && chmod 755 "$B/b" "$B/b/lsof" && chmod 1777 "$B/tmp" || nosu\n'
            f"        printf %s {shlex.quote(SU_NOROOT)} > \"$B/b/run\" || nosu\n"
            '        command -v setpriv >/dev/null 2>&1 && command -v chroot >/dev/null 2>&1 || nosu\n'
            '        exec unshare -p -f sh "$B/b/run" "$B" "$@" ;;\n'
            '    self-pipe) [ -p "$B/su.p9" ] || mkfifo "$B/su.p9" || nosu\n'
            "        exec unshare -p -f --mount-proc sh -c 'f=$0; bin=$1; shift; exec 8<>\"$f\" || exit 2; exec \"$bin\" \"$@\" 9<\"$f\" 8>&-' \"$B/su.p9\" \"$bin\" \"$@\" ;;\n"
            f"    self-sock) py={shlex.quote(SU_SELF_SOCK)}; exec unshare -p -f --mount-proc {shlex.quote(sys.executable)} -I -c \"$py\" \"$bin\" \"$@\" ;;\n"
            '    ruid|euid) mount -t tmpfs lsof-rs-su "$B" || nosu\n'
            f"        printf {shlex.quote(SU_SUPPLEMENT)} > \"$B/su.sup\" && chmod 0600 \"$B/su.sup\" || nosu\n"
            '        command -v setpriv >/dev/null 2>&1 || nosu\n'
            '        exec setpriv "--$su" 65534 "$bin" "$@" ;;\n'
            '    *) nosu ;;\n'
            '    esac\n'
            "fi\n"
            # The `tz-*` modes (DIVERGENCES 152): a tmpfs over /etc holding
            # the host's password file and the zone files a case reads; a
            # job changes them while the run repeats, half a second in,
            # between its first marker and its second.
            'if [ "${mode#tz-}" != "$mode" ]; then\n'
            f"    Z={shlex.quote(zones)}\n"
            '    mount -t tmpfs lsof-rs-tz /etc || { echo "linux_diff: no MT tz ($$)"; exit 2; }\n'
            f"    cat {shlex.quote(passwd)} > /etc/passwd || exit 2\n"
            '    job=\n'
            '    case "${mode#tz-}" in\n'
            '    swap) cat "$Z/tokyo" > /etc/localtime || exit 2\n'
            '          (sleep 0.5; cat "$Z/kolkata" > /etc/localtime.new && mv -f /etc/localtime.new /etc/localtime) & job=$! ;;\n'
            '    inplace) cat "$Z/tokyo" > /etc/localtime && touch -d @1000000000 /etc/localtime || exit 2\n'
            '          (sleep 0.5; cat "$Z/kolkata" > /etc/localtime; touch -d @1000000000 /etc/localtime) & job=$! ;;\n'
            '    gone) cat "$Z/tokyo" > /etc/localtime || exit 2\n'
            '          (sleep 0.5; rm -f /etc/localtime; sleep 1; cat "$Z/kolkata" > /etc/localtime) & job=$! ;;\n'
            '    fold) cat "$Z/fold" > /etc/foldzone || exit 2 ;;\n'
            '    posix) cat "$Z/sydney" > /etc/posixrules || exit 2 ;;\n'
            '    big) cat "$Z/big" > /etc/bigzone || exit 2 ;;\n'
            '    zero) ln -s /dev/zero /etc/localtime || exit 2 ;;\n'
            '    null) ln -s /dev/null /etc/localtime || exit 2 ;;\n'
            '    dir) mkdir /etc/localtime || exit 2 ;;\n'
            '    fifo) mkfifo /etc/localtime || exit 2 ;;\n'
            '    v1fifo) mkfifo /etc/tzfifo || exit 2; cat "$Z/v1" > /etc/tzfifo & job=$! ;;\n'
            '    v2fifo) mkfifo /etc/tzfifo || exit 2; cat "$Z/kolkata" > /etc/tzfifo & job=$! ;;\n'
            '    nofoot) cat "$Z/nofoot" > /etc/nofoot && cat "$Z/newyork" > /etc/posixrules || exit 2 ;;\n'
            '    nofootnorules) cat "$Z/nofoot" > /etc/nofoot || exit 2 ;;\n'
            '    lease) cat "$Z/kolkata" > /etc/leased || exit 2\n'
            f"          {shlex.quote(sys.executable)} -I -c {shlex.quote(LEASE_HOLD)} /etc/leased /etc/leased.ready & job=$!\n"
            '          i=0; while [ ! -e /etc/leased.ready ]; do i=$((i+1)); [ $i -gt 200 ] && { echo "linux_diff: no lease ($$)"; exit 2; }; sleep 0.05; done ;;\n'
            '    *) echo "linux_diff: no MT tz variant ($$)"; exit 2 ;;\n'
            '    esac\n'
            # A run the case's limit ends (`tz-fifo`: the C's open of a FIFO
            # with no writer waits for ever) is ended with this shell, which
            # is what the runner kills: it had been left running, orphaned.
            '    if command -v setpriv >/dev/null 2>&1; then setpriv --pdeathsig KILL -- "$@"; else "$@"; fi\n'
            "    rc=$?\n"
            '    [ -n "$job" ] && { kill "$job" 2>/dev/null; wait "$job" 2>/dev/null; }\n'
            "    exit $rc\n"
            "fi\n"
            'mount -t tmpfs lsof-rs-mt "$B" || { echo "linux_diff: no MT table ($$)"; exit 2; }\n'
            'if [ "$mode" = mqueue ]; then\n'
            '    mkdir "$B/mq"\n'
            '    mount -t mqueue lsof-rs-mq "$B/mq" || { echo "linux_diff: no mqueue ($$)"; exit 2; }\n'
            'elif [ "$mode" = autofs ]; then\n'
            '    mkdir "$B/auto"\n'
            f"    setsid {shlex.quote(sys.executable)} -I {shlex.quote(AUTOFS_HOLD)} "
            '"$B/auto" "$B/auto.ready" "$B/auto.state" --lifetime 120 </dev/null >/dev/null 2>&1 &\n'
            "    i=0\n"
            '    while [ ! -s "$B/auto.ready" ]; do\n'
            "        i=$((i+1))\n"
            '        if [ $i -gt 200 ]; then echo "linux_diff: no autofs mount ($$)"; exit 2; fi\n'
            "        sleep 0.05\n"
            "    done\n"
            "else\n"
            '    cd "$B" || exit 2\n'
            "    mkdir plain dup hp hp/m gone gone/m x x/m loopsrc pidsrc d g wl\n"
            "    ln -s l2 l1; ln -s l1 l2\n"
            "    ln -s self wl/self; : > wl/f\n"
            "    mount -t tmpfs src_plain plain\n"
            "    mount -t tmpfs src_dup_bottom dup\n"
            "    mount -t tmpfs src_dup_top dup\n"
            "    mount -t tmpfs src_hidden hp/m\n"
            "    mount -t tmpfs src_hp_top hp\n"
            '    ln -s "$B/plain" hp/m\n'
            "    mount -t tmpfs src_gone gone/m\n"
            "    mount -t tmpfs src_gone_top gone\n"
            "    mount -t tmpfs src_xm x/m\n"
            "    mount -t tmpfs src_xtop x\n"
            "    ln -s m2 x/m; ln -s m x/m2\n"
            '    mount -t tmpfs "$B/l1" loopsrc\n'
            "    mount -t tmpfs 'server:(pid1234)' pidsrc\n"
            "    esc=$(printf 'g/\\033[2J x\\ny')\n"
            '    mkdir "$esc"\n'
            '    mount -t tmpfs src_esc "$esc"\n'
            "    mount -t tmpfs src_gtop g\n"
            '    ln -s "$B/plain" link-to-plain\n'
            "    cd /\n"
            "fi\n"
            '"$@"\n'
            "rc=$?\n"
            'if [ "$mode" = autofs ]; then\n'
            '    kill "$(cat "$B/auto.ready")"\n'
            "    i=0\n"
            '    while [ ! -e "$B/auto.state" ] && [ $i -lt 100 ]; do i=$((i+1)); sleep 0.05; done\n'
            '    if [ "$(cat "$B/auto.state" 2>/dev/null)" != quiet ]; then\n'
            '        echo "linux_diff: the autofs mount was triggered ($$)" >&2; rc=3\n'
            "    fi\n"
            '    umount -l "$B/auto"\n'
            "fi\n"
            'umount -l "$B"\n'
            "exit $rc\n"
        )
    os.chmod(path, 0o755)
    return path


def mt_unavailable() -> str | None:
    """Why fixture MT cannot run here, or None."""
    if root_prefix() is None:
        return "not root, and no passwordless sudo"
    if shutil.which("unshare") is None:
        return "no unshare"
    return None


def mt_probe(work: str, wrap: str, mode: str) -> Fixture:
    """Fixture MT's (or AUTOFS's) probe: in a mount namespace of its own, run
    `mt-wrap.sh` in `mode` around `true`, and only once it has mounted and
    taken everything down say `ready` — so a host that cannot mount the
    table skips its cases by name rather than failing them. It sleeps on
    afterwards, holding nothing on any mount."""
    pdir = os.path.join(work, f"mtprobe-{mode}")
    os.makedirs(pdir)
    script = (
        f"sh {shlex.quote(wrap)} {mode} true || exit 3\n"
        f"touch {shlex.quote(os.path.join(pdir, 'ready'))}\n"
        "exec sleep 3600\n"
    )
    why = mt_unavailable()
    if why is None and mode == "autofs":
        with open("/proc/filesystems") as f:
            if not any(line.split()[-1:] == ["autofs"] for line in f):
                why = "no autofs in this kernel"
    return Fixture(
        "MT(mount table)" if mode == "table" else "AUTOFS(autofs)",
        [*(root_prefix() or []), "unshare", "-m", "--propagation", "private", "sh", "-c", script],
        cwd=pdir,
        expect_fds=3,
        optional=True,
        unavailable=why,
    )


def mt_ready(fx: Fixture) -> None:
    """Wait for an MT or AUTOFS probe, or say why it is unavailable."""
    ready = os.path.join(fx.cwd, "ready")
    deadline = time.monotonic() + 10.0
    while not os.path.exists(ready):
        if fx.proc is not None and fx.proc.poll() is not None:
            raise FixtureUnavailable(f"{fx.name}: its mounts could not be made (rc={fx.proc.returncode})")
        if time.monotonic() > deadline:
            raise FixtureUnavailable(f"{fx.name}: the probe did not finish within 10s")
        time.sleep(0.02)


def needs_mt(case: dict, mode: str) -> bool:
    """Whether a case runs beside fixture MT's table (`table`) or AUTOFS's
    mount (`autofs`): it says so in its environment, whether or not an
    argument names one of their paths."""
    return case.get("env", {}).get("LSOF_DIFF_MT") == mode


def stat_state(pid: int) -> str:
    """The one-letter state in `/proc/<pid>/stat` (after the LAST `)`)."""
    try:
        with open(f"/proc/{pid}/stat", "rb") as f:
            return f.read().rsplit(b")", 1)[1].split()[0].decode()
    except (OSError, IndexError):
        return ""


def zombies_ready(z: Fixture) -> int:
    """Wait until fixture Z's main thread and its child are both zombies, and
    return the child's pid. Reading them before that would compare two
    binaries against a process that is still changing shape (LESSONS #6)."""
    zchild = os.path.join(z.cwd, "zchild")
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        if z.proc is not None and z.proc.poll() is not None:
            infra(f"fixture {z.name} exited early (rc={z.proc.returncode})")
        try:
            with open(zchild) as f:
                child = int(f.read().strip() or "0")
        except (OSError, ValueError):
            child = 0
        if child and stat_state(z.pid) == "Z" and stat_state(child) == "Z":
            return child
        time.sleep(0.02)
    infra(f"fixture {z.name} did not become a zombie leader with a zombie child within 5s")


def netns_listener(work: str) -> Fixture:
    """A TCP listener inside its OWN network namespace.

    The only fixture whose sockets are invisible to `/proc/net/*` as this
    process sees them, which is the whole point: an inode the main table misses
    is the one case where lsof has to go looking in the owning process's
    namespace. The C answers it from the `system.sockprotoname` xattr and shows
    `sock … protocol: TCP` -- protocol, no address -- and so does this port
    since 2026-10-30 (DIVERGENCES 22); it had read the namespace's own table
    to reach the same answer.

    `unshare --net` needs CAP_SYS_ADMIN. Where that is not available the
    fixture reports itself unsupported rather than failing: a runner without it
    must skip these cases, not manufacture a divergence.
    """
    ndir = os.path.join(work, "netns")
    os.makedirs(ndir)
    py = (
        "import os,socket,time\n"
        "s=socket.socket(socket.AF_INET,socket.SOCK_STREAM)\n"
        "s.bind(('127.0.0.1',0)); s.listen(1)\n"
        "open(os.path.join(%r,'ready'),'w').close()\n"
        "time.sleep(3600)\n" % ndir
    )
    return Fixture(
        "J(netns)",
        ["unshare", "--net", sys.executable, "-c", py],
        cwd=ndir,
        expect_fds=4,
        optional=True,
    )


def names_socket_holder(work: str) -> Fixture:
    """Fixture NS: the sockets whose hosts and ports the `names` modes name
    (DIVERGENCES 154). A TCP listener and a UDP socket on 127.0.0.1, their
    ports published (the services file names the first for TCP, the second
    for TCP alone), and a UDP socket connected to each address the names
    modes' name server answers its own way ([`NAMES_PTR`]): 127.53.0.1 (a
    PTR record), .2 (NXDOMAIN), .3 (no reply), .4 (a name with an ESC), .5
    and .6 (an answer with no PTR, and one glibc cannot read: the hosts file
    names both), .9 (which the hosts file names past the C's NAME buffer),
    .7 (which DNS and the hosts file name differently), and to 127.0.0.2,
    which it names `r38other`. All on `lo`."""
    ndir = os.path.join(work, "names-sockets")
    os.makedirs(ndir)
    py = (
        "import os,socket,time\n"
        "t=socket.socket(); t.bind(('127.0.0.1',0)); t.listen(1)\n"
        "u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); u.bind(('127.0.0.1',0))\n"
        "c=[]\n"
        "for a in ('127.53.0.1','127.53.0.2','127.53.0.3','127.53.0.4','127.53.0.5','127.53.0.6','127.53.0.7','127.0.0.2','127.53.0.9'):\n"
        "    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.connect((a,9)); c.append(s)\n"
        "open(os.path.join(%r,'ports.tmp'),'w').write('%%d %%d' %% (t.getsockname()[1],u.getsockname()[1]))\n"
        "os.rename(os.path.join(%r,'ports.tmp'),os.path.join(%r,'ports'))\n"
        "time.sleep(3600)\n" % (ndir, ndir, ndir)
    )
    return Fixture("NS(names)", [sys.executable, "-c", py], cwd=ndir, expect_fds=14)


# A mount supplement file each, for the `+m m` cases (DIVERGENCES 153): its
# lines, in the C's format; another with one of each line the C complains
# of; another that gives one directory two devices; an empty one, which the
# C dies on (ledgered).
SUPPLEMENTS = {
    "sup-part": "/proc 0x15\n/dev 0x6\n",
    "sup-bad": "proc 0x15\n/dev 15\n/x 0x15 \n/y 0xG\n/ok 0x1\n",
    "sup-dup": "/proc 0x15\n/proc 0x16\n/dev 0x6\n",
    "sup-empty": "",
    # A device no host has, for an `-e` mount's rows (the C's `isefsys()`).
    "sup-exempt": "/dev 0x4242\n",
}


def write_supplements(work: str) -> dict:
    """The [`SUPPLEMENTS`] files under `work`, by name."""
    out = {}
    for name, text in SUPPLEMENTS.items():
        path = os.path.join(work, name)
        with open(path, "w") as f:
            f.write(text)
        out[name] = path
    return out


def packet_holder(work: str) -> Fixture:
    """AF_PACKET sockets in THIS network namespace -- the `pack` row.

    Four, chosen for the three branches of the NODE cell the C fills from
    `ethernet_proto_to_str()`: a named protocol (ETH_P_ALL -> `ALL`), the one
    name in the C's own table longer than the 7 bytes `Lf->iproto` holds
    (ETH_P_LOOPBACK -> `LOOPBAC`), and a protocol it does not name at all
    (0x1234 -> the decimal `4660`). SOCK_DGRAM is in there because the NAME
    cell is `type=SOCK_DGRAM` where the others are `type=SOCK_RAW`.

    `AF_PACKET` needs CAP_NET_RAW, which a GitHub runner does not have, so this
    reports itself unsupported rather than failing -- and its cases are then
    SKIPPED, which is not the same as passing. Fixture L covers the part of
    this that survives without the capability.
    """
    pdir = os.path.join(work, "packet")
    os.makedirs(pdir)
    py = (
        "import os,socket,time\n"
        "S=[socket.socket(socket.AF_PACKET,t,socket.htons(p)) for t,p in (\n"
        "  (socket.SOCK_RAW,0x0003),(socket.SOCK_DGRAM,0x0800),\n"
        "  (socket.SOCK_RAW,0x9000),(socket.SOCK_RAW,0x1234))]\n"
        "open(os.path.join(%r,'ready'),'w').close()\n"
        "time.sleep(3600)\n" % pdir
    )
    return Fixture(
        "K(packet)",
        [sys.executable, "-c", py],
        cwd=pdir,
        expect_fds=7,  # 0,1,2 + four packet sockets
        optional=True,
    )


def userns_socket_holder(work: str) -> Fixture:
    """A packet socket and two AF_UNIX sockets inside a foreign namespace.

    `unshare --user --map-root-user` grants CAP_NET_RAW *inside* the new user
    namespace, so this needs no privilege on the host -- which is the point:
    unlike fixture K it runs on an ordinary CI runner. `--net` then puts the
    sockets somewhere `/proc/net/*` cannot see them, so both binaries must fall
    back, both to the `system.sockprotoname` xattr (this port, until
    2026-10-30, to the owning process's own tables; DIVERGENCES 22).

    That fallback is the only path on which the KERNEL's name for a socket is
    visible, and for these three it is not the name either program uses
    elsewhere -- `PACKET`, `UNIX-STREAM` and `UNIX`, measured against the C.
    Nothing else in this harness reaches that code. Such a row's device is
    the socket file system's, which `-F` prints as `D`, as for a file.

    The packet socket also maps a ring, as libpcap does, and `--mount` puts
    the process in a mount namespace of its own: as root, the C `stat`s that
    mapping through `map_files`, finds a socket no table here knows, and
    names it from `getxattr()` of `socket:[N]`, which is no path -- `can't
    identify protocol`, where the fd's own row is `protocol: PACKET`.
    """
    udir = os.path.join(work, "userns")
    os.makedirs(udir)
    py = MMAP_PRELUDE + (
        "import socket,struct\n"
        "p=socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(3))\n"
        "st=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)\n"
        "dg=socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM)\n"
        "p.setsockopt(263,5,struct.pack('IIII',4096,1,2048,2))\n"
        "if libc.mmap(None,4096,3,1,p.fileno(),0) in (None,2**64-1): sys.exit(3)\n"
        "open(os.path.join(%r,'ready'),'w').close()\n"
        "time.sleep(3600)\n" % udir
    )
    return Fixture(
        "L(userns sockets)",
        [
            "unshare", "--user", "--map-root-user", "--net", "--mount",
            sys.executable, "-c", py,
        ],
        cwd=udir,
        expect_fds=6,  # 0,1,2 + packet, unix stream, unix dgram
        optional=True,
    )


def raw_holder(work: str) -> Fixture:
    """Raw sockets in THIS network namespace -- the `raw` row (DIVERGENCES 108).

    One `IPPROTO_ICMP` and one `IPPROTO_RAW`, the two a host most often holds
    (ping, a routing daemon). The C types each `raw`, leaves DEVICE blank, puts
    the inode in NODE and names it from `/proc/net/raw`'s own text
    (`00000000:0001->00000000:0000 st=07`), and no `-i` selects it, while
    `-i icmp` and `-i raw` are `unknown protocol name`. A process of its own,
    since fixture K's cases list every fd K holds.

    `SOCK_RAW` needs CAP_NET_RAW, as K's packet sockets do; without it the
    fixture is unavailable and its cases are skipped by name.
    """
    rdir = os.path.join(work, "raw")
    os.makedirs(rdir)
    py = (
        "import os,socket,time\n"
        "i=socket.socket(socket.AF_INET,socket.SOCK_RAW,socket.IPPROTO_ICMP)\n"
        "r=socket.socket(socket.AF_INET,socket.SOCK_RAW,socket.IPPROTO_RAW)\n"
        "open(os.path.join(%r,'ready'),'w').close()\n"
        "time.sleep(3600)\n" % rdir
    )
    return Fixture(
        "RAW(raw sockets)",
        [sys.executable, "-c", py],
        cwd=rdir,
        expect_fds=5,  # 0,1,2 + raw ICMP, raw IPPROTO_RAW
        optional=True,
    )


def udplite_holder(work: str) -> Fixture:
    """UDP-Lite sockets, bound and connected -- `UDPLITE` rows.

    The C reads `/proc/net/udplite` as it reads `udp` (`get_tcpudp(…, 2, …)`):
    an `IPv4` row with NODE `UDPLITE`, never a state printed (a connected one
    has no `(ESTABLISHED)`), its number kept for `-s TCP:`, queues for `-T q`,
    and `-i udplite` selects it where `-i udp` does not. fd 3 is bound to
    127.0.0.1 and publishes its port ({UDPLPORT}); fd 4 is connected to it;
    fd 5 is never bound, so it is in no table and both name it from
    `system.sockprotoname`, `sock … protocol: UDP-Lite` (DIVERGENCES 22).

    Needs no privilege, but a kernel with UDP-Lite (`IPPROTO_UDPLITE`, 136):
    without one `socket()` fails and the cases are skipped by name.
    """
    udir = os.path.join(work, "udplite")
    os.makedirs(udir)
    py = (
        "import os,socket,time\n"
        "a=socket.socket(socket.AF_INET,socket.SOCK_DGRAM,136); a.bind(('127.0.0.1',0))\n"
        "b=socket.socket(socket.AF_INET,socket.SOCK_DGRAM,136); b.bind(('127.0.0.1',0))\n"
        "b.connect(a.getsockname())\n"
        "c=socket.socket(socket.AF_INET,socket.SOCK_DGRAM,136)\n"
        "open(os.path.join(%r,'port'),'w').write(str(a.getsockname()[1]))\n"
        "open(os.path.join(%r,'ready'),'w').close()\n"
        "time.sleep(3600)\n" % (udir, udir)
    )
    return Fixture(
        "UDPL(udplite)",
        [sys.executable, "-c", py],
        cwd=udir,
        expect_fds=6,  # 0,1,2 + bound, connected, unbound
        optional=True,
    )


def userns_raw_holder(work: str) -> Fixture:
    """A raw ICMP and a UDP-Lite socket inside a foreign network namespace.

    Fixture L's shape (`unshare --user --map-root-user --net`, so CAP_NET_RAW
    inside the namespace and no privilege on the host) for the two protocols
    this item reads: `/proc/net/*` here misses both, and the C names each from
    `system.sockprotoname`, the kernel's `struct proto` name -- `RAW` for the
    raw ICMP socket (lsof-rs had said `ICMP`) and `UDP-Lite` (measured). The
    UDP-Lite socket is bound (to 0.0.0.0: the namespace's loopback is down),
    since an unbound one is in no table (in either namespace; fixture UDPL
    holds one, and since DIVERGENCES 22 was closed both binaries name it
    from the xattr too).
    """
    ndir = os.path.join(work, "nsraw")
    os.makedirs(ndir)
    py = (
        "import os,socket,time\n"
        "i=socket.socket(socket.AF_INET,socket.SOCK_RAW,socket.IPPROTO_ICMP)\n"
        "u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM,136); u.bind(('0.0.0.0',0))\n"
        "open(os.path.join(%r,'ready'),'w').close()\n"
        "time.sleep(3600)\n" % ndir
    )
    return Fixture(
        "NSRAW(userns raw and udplite)",
        ["unshare", "--user", "--map-root-user", "--net", sys.executable, "-c", py],
        cwd=ndir,
        expect_fds=5,  # 0,1,2 + raw ICMP, UDP-Lite
        optional=True,
    )


def unlisted_socket_holder(work: str) -> Fixture:
    """Netlink sockets, and sockets no `/proc/net` table lists yet.

    fd 3 is a netlink `NETLINK_ROUTE` socket bound, 4 one never bound, 5 a
    `NETLINK_GENERIC` and 6 a `NETLINK_KOBJECT_UEVENT` one bound: the bound
    ones are in `/proc/net/netlink`, which the C reads and types `netlink`,
    named by protocol, `ROUTE` (DIVERGENCES 109); the unbound one is in no
    table. So are fd 7, a UDP socket never bound, and fd 8, a TCP one never
    bound: the C names each from `system.sockprotoname`, `sock … protocol:
    NETLINK` / `UDP` / `TCP`, which lsof-rs now reads too (DIVERGENCES 22).
    Needs no privilege; optional only because a sandbox may refuse
    AF_NETLINK."""
    ndir = os.path.join(work, "unlisted")
    os.makedirs(ndir)
    py = (
        "import os,socket,time\n"
        "NL=socket.AF_NETLINK\n"
        "r=socket.socket(NL,socket.SOCK_RAW,0); r.bind((0,0))\n"
        "u=socket.socket(NL,socket.SOCK_RAW,0)\n"
        "g=socket.socket(NL,socket.SOCK_RAW,16); g.bind((0,0))\n"
        "k=socket.socket(NL,socket.SOCK_DGRAM,15); k.bind((0,0))\n"
        "d=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n"
        "t=socket.socket(socket.AF_INET,socket.SOCK_STREAM)\n"
        "open(os.path.join(%r,'ready'),'w').close()\n"
        "time.sleep(3600)\n" % ndir
    )
    return Fixture(
        "NLK(netlink and unlisted sockets)",
        [sys.executable, "-c", py],
        cwd=ndir,
        expect_fds=9,  # 0,1,2 + four netlink, UDP, TCP
        optional=True,
    )


def userns_unlisted_holder(work: str) -> Fixture:
    """Sockets in a foreign user and network namespace no table of this one
    lists: fd 3 a ping socket (an ICMP datagram socket, which the namespace's
    own `ping_group_range` allows its root), 4 a netlink socket bound, 5 one
    never bound, 6 a UDP socket never bound. The C reads only its own
    namespace's `/proc/net`, so it names every one from
    `system.sockprotoname`: `protocol: PING`, `NETLINK` (bound or not:
    another namespace's `/proc/net/netlink` is not the C's), `UDP`
    (DIVERGENCES 22, measured)."""
    ndir = os.path.join(work, "nsunlisted")
    os.makedirs(ndir)
    py = (
        "import os,socket,time\n"
        "open('/proc/sys/net/ipv4/ping_group_range','w').write('0 0')\n"
        "p=socket.socket(socket.AF_INET,socket.SOCK_DGRAM,socket.IPPROTO_ICMP)\n"
        "b=socket.socket(socket.AF_NETLINK,socket.SOCK_RAW,0); b.bind((0,0))\n"
        "n=socket.socket(socket.AF_NETLINK,socket.SOCK_RAW,0)\n"
        "d=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n"
        "open(os.path.join(%r,'ready'),'w').close()\n"
        "time.sleep(3600)\n" % ndir
    )
    return Fixture(
        "NSX(userns unlisted sockets)",
        ["unshare", "--user", "--map-root-user", "--net", sys.executable, "-c", py],
        cwd=ndir,
        expect_fds=7,  # 0,1,2 + ping, two netlink, UDP
        optional=True,
    )


# Fixture NLC's command and its thread's: a newline in each, and a
# backslash, which the C keeps (DIVERGENCES 58).
NEWLINE_COMM = b"nl\nc\\x"
NEWLINE_TASK = b"t\nn"


def newline_comm_holder(work: str) -> Fixture:
    """A process whose command holds a newline, with a thread whose name does
    too. The C reads both from `stat` and replaces each newline with `?`
    (`read_id_stat()`), so COMMAND, TASKCMD, `-F c`, `-F M`, JSON and `-c`
    see `nl?c\\x` and `t?n`; lsof-rs read `status`, undid the kernel's
    `\\n` and printed `\\n` (DIVERGENCES 58). fd 3 is a file, so a case can
    list one row."""
    cdir = os.path.join(work, "nlcomm")
    os.makedirs(cdir)
    py = (
        "import ctypes,os,threading,time\n"
        "libc=ctypes.CDLL(None)\n"
        "h=open(os.path.join(%r,'held.txt'),'w')\n"
        "up=threading.Event()\n"
        "def w():\n"
        "    libc.prctl(15, %r, 0, 0, 0)\n"
        "    up.set()\n"
        "    time.sleep(3600)\n"
        "threading.Thread(target=w, daemon=True).start()\n"
        "up.wait()\n"
        "libc.prctl(15, %r, 0, 0, 0)\n"
        "open(os.path.join(%r,'ready'),'w').close()\n"
        "time.sleep(3600)\n" % (cdir, NEWLINE_TASK, NEWLINE_COMM, cdir)
    )
    return Fixture("NLC(newline comm)", [sys.executable, "-c", py], cwd=cdir, expect_fds=4)


def mqueue_holder(work: str) -> Fixture:
    """Two POSIX message queues, `mq_open`ed read/write on fd 3 and read-only
    on fd 4, then unlinked, so nothing is left behind. Each is a regular file
    on the `mqueue` file system of this IPC namespace, which the C types
    `PSXMQ` once its mount table records that file system (`dnode.c:815`,
    DIVERGENCES 128): its cases run beside an `mqueue` mount of their own
    (`LSOF_DIFF_MT=mqueue`), and `REG` under `-b`. Unavailable where the
    kernel has no POSIX message queues."""
    qdir = os.path.join(work, "mqueue")
    os.makedirs(qdir)
    py = (
        "import ctypes,ctypes.util,os,sys,time\n"
        "lib=None\n"
        "for n in (None, ctypes.util.find_library('rt')):\n"
        "    try:\n"
        "        c=ctypes.CDLL(n, use_errno=True); c.mq_open; lib=c; break\n"
        "    except (OSError, AttributeError): pass\n"
        "if lib is None: sys.exit(3)\n"
        "lib.mq_open.restype=ctypes.c_int\n"
        "lib.mq_open.argtypes=[ctypes.c_char_p,ctypes.c_int,ctypes.c_uint,ctypes.c_void_p]\n"
        "names=[('/lsof-rs-diff-%%d-%%d' %% (os.getpid(), i)).encode() for i in (1, 2)]\n"
        "a=lib.mq_open(names[0], os.O_CREAT|os.O_RDWR, 0o600, None)\n"
        "b=lib.mq_open(names[1], os.O_CREAT|os.O_RDONLY, 0o600, None)\n"
        "for n in names: lib.mq_unlink(n)\n"
        "if (a, b) != (3, 4): sys.exit(4)\n"
        "open(os.path.join(%r,'ready'),'w').close()\n"
        "time.sleep(3600)\n" % qdir
    )
    return Fixture(
        "MQ(POSIX message queues)",
        [sys.executable, "-c", py],
        cwd=qdir,
        expect_fds=5,  # 0,1,2 + two queues
        optional=True,
    )


def nfs_holder(work: str) -> Fixture:
    """A process whose files lie on the NFS mount `LSOF_DIFF_MT=nfs` lists
    (DIVERGENCES 124): its working directory `nfs` is the directory the
    faked table names `srv:/export`, and it holds f.txt there on fd 3, a
    pipe on 4 and 5, a unix listener bound there on 6, a TCP listener on 7,
    `/dev/null` on 8, an eventfd on 9, the directory on 10, and an unlinked
    file there on 11. With the line listed the C makes every per-file
    `stat` through `statsafely()`, so `-b` empties each row of what a
    `stat` gives; with it recorded, a file there is the C's `N_NFS`, named
    `(srv:/export)` and what `-N` selects.

    And, for a file-system argument naming one of the mounts (DIVERGENCES
    151), fds 12-15: `nfs/sub/e`, on the mount `nfs3` lists at `nfs/sub`;
    `nfsx/b` and `nfs2/c`, which the mount at `nfs` names too, `strncmp()`
    taking `nfs` for a prefix of `nfsx` and `nfs2`, and `nfs3` listing a
    mount at `nfs2`; and `plain/d`, on no NFS mount, on the same device.
    `nfs2/zz` is a directory `nfs3` lists a mount on and nothing holds."""
    ndir = os.path.join(work, "nfs")
    os.makedirs(ndir)
    for sub in ("nfs/sub", "nfsx", "nfs2/zz", "plain"):
        os.makedirs(os.path.join(work, sub), exist_ok=True)
    for name in ("nfs/sub/e", "nfsx/b", "nfs2/c", "plain/d"):
        with open(os.path.join(work, name), "w") as f:
            f.write("x\n")
    py = (
        "import os,socket,time\n"
        "os.chdir(%r)\n"
        "open('f.txt','w').write('hello\\n')\n"
        "f=open('f.txt')\n"
        "r,w=os.pipe()\n"
        "u=socket.socket(socket.AF_UNIX); u.bind(os.path.join(%r,'u.sock')); u.listen(1)\n"
        "t=socket.socket(); t.bind(('127.0.0.1',0)); t.listen(1)\n"
        "n=os.open('/dev/null',os.O_RDWR)\n"
        "e=os.eventfd(0)\n"
        "d=os.open('.',os.O_RDONLY)\n"
        "g=open('gone.txt','w'); os.unlink('gone.txt')\n"
        "if g.fileno()!=11: raise SystemExit(4)\n"
        "more=[open(os.path.join(%r,p)) for p in ('nfs/sub/e','nfsx/b','nfs2/c','plain/d')]\n"
        "if [m.fileno() for m in more]!=[12,13,14,15]: raise SystemExit(5)\n"
        "open('ready','w').close()\n"
        "time.sleep(3600)\n" % (ndir, ndir, work)
    )
    return Fixture("NFS(files on a listed NFS mount)", [sys.executable, "-c", py], cwd=ndir, expect_fds=16)


def socket_path_holder(work: str) -> Fixture:
    """AF_UNIX sockets a path argument finds by the path they are bound to.

    The C `stat`s the path of every bound unix socket in `/proc/net/unix`, and
    a path argument naming the socket file at that path finds the socket by
    its device and inode (`dsock.c`) -- so a symlink to it, or a relative
    spelling, finds it too. When what is at that path is no longer a socket
    (a file put in its place after the bind), it compares the path as typed.
    lsof-rs compared each row's NAME, which ends in a `type=` tail, and never
    found a socket at all (DIVERGENCES 60).

    `u.sock` is a listener with one accepted connection, whose row carries the
    path as well; the client end of the pair has none. `gone.sock` was bound,
    then unlinked and replaced by a regular file. `link.sock` is a symlink to
    `u.sock`, `link-gone` one to `gone.sock`, both made here before their
    targets exist: what `link-gone` reaches is a regular file, which
    identifies no socket, and its own path is not the one the socket was
    bound to, so it finds nothing.

    `odd/sp ace.sock` is bound at a path with a space, which the C cuts at
    the space when it reads `/proc/net/unix` (`get_fields()`): it shows the
    socket as `odd/sp`, cannot find it by its real path, and finds it through
    a regular file `odd/sp`. `odd/c:lon.sock` is the same at a `:`, the
    realistic spelling (an ssh ControlPath), and `odd/c` is a socket of its
    own there: the C finds both sockets through it, the second by the cut
    path's identity. A C-DEFECT, ledgered; it sits in its own directory so
    the `+d` case above stays about the rest."""
    ydir = os.path.join(work, "sockpaths")
    os.makedirs(os.path.join(ydir, "odd"))
    with open(os.path.join(ydir, "odd", "sp"), "w") as f:
        f.write("the C's cut of 'sp ace.sock'\n")
    os.symlink(os.path.join(ydir, "u.sock"), os.path.join(ydir, "link.sock"))
    os.symlink(os.path.join(ydir, "gone.sock"), os.path.join(ydir, "link-gone"))
    py = (
        "import os,socket,time\n"
        "d=%r\n"
        "u=socket.socket(socket.AF_UNIX); u.bind(os.path.join(d,'u.sock')); u.listen(1)\n"
        "c=socket.socket(socket.AF_UNIX); c.connect(os.path.join(d,'u.sock'))\n"
        "a,_=u.accept()\n"
        "g=socket.socket(socket.AF_UNIX); g.bind(os.path.join(d,'gone.sock')); g.listen(1)\n"
        "o=socket.socket(socket.AF_UNIX); o.bind(os.path.join(d,'odd','sp ace.sock')); o.listen(1)\n"
        "k=socket.socket(socket.AF_UNIX); k.bind(os.path.join(d,'odd','c:lon.sock')); k.listen(1)\n"
        "q=socket.socket(socket.AF_UNIX); q.bind(os.path.join(d,'odd','c')); q.listen(1)\n"
        "os.unlink(os.path.join(d,'gone.sock'))\n"
        "open(os.path.join(d,'gone.sock'),'w').write('not a socket\\n')\n"
        "open(os.path.join(d,'ready'),'w').close()\n"
        "time.sleep(3600)\n" % ydir
    )
    # 0,1,2 + listener, client, accepted, the socket whose file is gone, and
    # the three under odd/.
    return Fixture("Y(socket paths)", [sys.executable, "-c", py], cwd=ydir, expect_fds=10)


def mount_ns_holder(work: str) -> Fixture:
    """A process whose cwd and one open file are on a tmpfs mounted, in a
    mount namespace of its own, over a directory that exists here too.

    So `mnt` and `mnt/f` name other files here: a plain directory and a plain
    file, each with its own device and inode. The C matches a path argument
    by device and inode only, and finds neither in this process. lsof-rs
    compared names as well, printed this process's rows for both, and then
    reported both not located (DIVERGENCES 60).

    `unshare --user --map-root-user` lets an unprivileged runner make the
    namespace and mount the tmpfs, as fixture L does; `exec` keeps one pid
    from `unshare` to the python that holds the file.

    It maps files too (DIVERGENCES 95): the inner `f`, a `g` it then
    unlinks, `/dev/zero`, and an io_uring ring where the kernel allows one.
    The C `stat`s a mapping of a process in another mount namespace through
    `/proc/<pid>/map_files/`: as root that reaches each file, deleted or not,
    and as anyone else it fails -- following those links takes
    `CAP_SYS_ADMIN` -- and every mapping, its libraries' included, is a row
    saying `(stat: Operation not permitted)`. lsof-rs `stat`ed the paths
    here, found other files or none, and dropped those rows."""
    mdir = os.path.join(work, "mntns")
    mnt = os.path.join(mdir, "mnt")
    os.makedirs(mnt)
    with open(os.path.join(mnt, "f"), "w") as f:
        f.write("outer\n")
    py = MMAP_PRELUDE + (
        "f=open('f')\n"
        "mp('f')\n"
        "mk('g'); mp('g'); os.unlink('g')\n"
        "mp('/dev/zero')\n"
        "ring=libc.syscall(425,4,(ctypes.c_char*120)())\n"
        "if ring>=0: libc.mmap(None,4096,3,1,ring,0)\n"
        "open(%r,'w').close()\n"
        "time.sleep(3600)\n" % os.path.join(mdir, "ready")
    )
    sh = 'mount -t tmpfs lsofdiff "$1" && cd "$1" && echo inner > f && exec "$2" -c "$3"'
    return Fixture(
        "M(mount namespace)",
        [
            "unshare", "--user", "--map-root-user", "--mount", "--propagation",
            "private", "sh", "-c", sh, "sh", mnt, sys.executable, py,
        ],
        cwd=mdir,
        # 0,1,2 + the inner `f`, under python's own comm: until both, the pid
        # is still `unshare` or `sh`, and a namespace that could not be made
        # exits here, which reads as unavailable rather than broken.
        expect_fds=4,
        expect_comm=os.path.basename(sys.executable).encode()[:15],
        optional=True,
    )


def userns_device_mapping_holder(work: str) -> Fixture:
    """`/dev/zero` mapped by a process in a user and mount namespace of its
    own, made by the user the cases run as (DIVERGENCES 101).

    Fixture M maps `/dev/zero` too, but M is the runner's, and a root runner
    can follow `/proc/M/map_files/` and so `stat`s the mapping: `mem CHR 1,5`
    in both binaries. Anyone else cannot (that takes `CAP_SYS_ADMIN`), and
    the C's row is the maps line's: `mem REG 0,6 4 /dev/zero (stat:
    Operation not permitted)`. `lsof /dev/zero` finds it, since the C
    compares the argument's `st_dev` and inode, devtmpfs's `0,6` and 4, with
    the row's (`dfile.c`). lsof-rs compared the DEVICE cell, `1,5` for the
    node, with the row's `0,6`, and said `no file use located`. MZ is that
    row on every runner: started through the same prefix as fixture U's
    cases (`nobody` on a root runner, the runner itself otherwise), and its
    cases run that way too.

    Its directory is everyone's, since it writes `ready` there as that user;
    the work directory above it is not, and it is reached as its working
    directory, which is set before the prefix drops the uid."""
    zdir = os.path.join(work, "userns-zero")
    os.makedirs(zdir)
    os.chmod(zdir, 0o777)
    prefix = unprivileged_prefix()
    py = MMAP_PRELUDE + (
        "mp('/dev/zero')\n"
        "open('ready','w').close()\n"
        "time.sleep(3600)\n"
    )
    return Fixture(
        "MZ(userns /dev/zero)",
        [
            *(prefix or []), "unshare", "--user", "--map-root-user", "--mount",
            "--propagation", "private", sys.executable, "-c", py,
        ],
        cwd=zdir,
        # 0,1,2 under python's own comm: until then the pid is still
        # `setpriv` or `unshare`, and a namespace that could not be made
        # exits there, which reads as unavailable rather than broken.
        expect_fds=3,
        expect_comm=os.path.basename(sys.executable).encode()[:15],
        optional=True,
        unavailable=None if prefix is not None else "root, and no setpriv/nobody to drop to",
    )


def pty_holder(work: str) -> Fixture:
    """A pty from this host's `/dev/ptmx`: the master and `/dev/pts/N`, whose
    path it writes to `pts` (DIVERGENCES 101, with fixture PTG)."""
    hdir = os.path.join(work, "pty")
    os.makedirs(hdir)
    py = (
        "import os,time\n"
        "m,s=os.openpty()\n"
        "open('pts.tmp','w').write(os.ttyname(s)); os.rename('pts.tmp','pts')\n"
        "open('ready','w').close()\n"
        "time.sleep(3600)\n"
    )
    return Fixture(
        "PTH(pty)", [sys.executable, "-c", py], cwd=hdir, expect_fds=5, optional=True
    )


def devpts_instance_holder(work: str) -> Fixture:
    """The same pty index in a devpts instance of its own (DIVERGENCES 101).

    In a user and mount namespace of its own it mounts a new devpts on
    `/dev/pts` and opens ptys through its `ptmx` until one has fixture PTH's
    index N, keeping that one's `/dev/pts/N`. devpts numbers a pty's inode
    N+3 in every instance, and the device it names is 136,N in all of them,
    so its row shows what PTH's does, `CHR 136,N ... N+3`, on another file
    system. The C finds a file by `st_dev` and inode, so `lsof /dev/pts/N`
    here lists PTH's row and not this one; lsof-rs compared the DEVICE cell
    and inode, and listed both. Unavailable without unprivileged user
    namespaces, or where devpts cannot be mounted in one."""
    gdir = os.path.join(work, "devpts")
    os.makedirs(gdir)
    py = (
        "import ctypes,fcntl,os,struct,sys,time\n"
        "give_up=time.monotonic()+5\n"
        "while not os.path.exists(sys.argv[1]):\n"
        "    if time.monotonic()>give_up: sys.exit(3)\n"
        "    time.sleep(0.01)\n"
        "want=int(open(sys.argv[1]).read().rsplit('/',1)[1])\n"
        "libc=ctypes.CDLL(None,use_errno=True)\n"
        "libc.mount.argtypes=[ctypes.c_char_p]*3+[ctypes.c_ulong,ctypes.c_char_p]\n"
        "if libc.mount(b'devpts',b'/dev/pts',b'devpts',0,b'newinstance,ptmxmode=0666,mode=0620'):\n"
        "    sys.exit(4)\n"
        "keep=[]\n"
        "while True:\n"
        "    m=os.open('/dev/pts/ptmx',os.O_RDWR|os.O_NOCTTY)\n"
        "    keep.append(m)\n"
        "    fcntl.ioctl(m,0x40045431,struct.pack('i',0))\n"  # TIOCSPTLCK: unlock
        "    n=struct.unpack('I',fcntl.ioctl(m,0x80045430,b'\\0'*4))[0]\n"  # TIOCGPTN
        "    if n>=want: break\n"
        "if n!=want: sys.exit(5)\n"
        "keep.append(os.open('/dev/pts/%d'%n,os.O_RDWR|os.O_NOCTTY))\n"
        "open('ready','w').close()\n"
        "time.sleep(3600)\n"
    )
    return Fixture(
        "PTG(devpts instance)",
        [
            "unshare", "--user", "--map-root-user", "--mount", "--propagation",
            "private", sys.executable, "-c", py, os.path.join(work, "pty", "pts"),
        ],
        cwd=gdir,
        # 0,1,2 + a master and a slave at least: past the mount, which is
        # what fails where devpts cannot be mounted (an exit, so unavailable).
        expect_fds=5,
        expect_comm=os.path.basename(sys.executable).encode()[:15],
        optional=True,
    )


def socket_file_holder(work: str) -> Fixture:
    """Sockets no table describes, which no path finds by their own device and
    inode (DIVERGENCES 101).

    The C hands every socket to `process_proc_sock()` (`dnode.c:700-705`),
    which never asks `is_file_named()` about the socket's own device and
    inode, nor its file system: the one comparison it makes is of an AF_UNIX
    socket's bound path (`dsock.c:3726-3750`). Two rows here keep a device
    and an inode all the same, which `-F D` and `-F i` print:

    fd 3 is a TCP socket bound and never listening, so in no `/proc/net`
    table (`sock … protocol: TCP` in both since item 22 was closed; lsof-rs
    had printed `SOCK socket:[N]`), on sockfs. `+d /proc/SF/fd` under `-x l` follows the link of
    its entry to it.

    fd 5 is an `O_PATH` descriptor on `s.sock`, where fd 4 listens: its link
    is that path and its `stat` the socket file's (`sock … can't identify
    protocol` in the C, `SOCK …/s.sock` in lsof-rs: item 126). `lsof s.sock`
    finds fd 4 by its bound path and not fd 5, and the file system holding
    it, `{SFFS}`, does not find fd 5 either.

    lsof-rs found both by their own device and inode, and fd 5 by its file
    system. Unprivileged, so on every runner."""
    sdir = os.path.join(work, "sockfiles")
    os.makedirs(sdir)
    py = (
        "import os,socket,time\n"
        "t=socket.socket(); t.bind(('127.0.0.1',0))\n"
        "u=socket.socket(socket.AF_UNIX); u.bind('s.sock'); u.listen(1)\n"
        "o=os.open('s.sock',os.O_PATH)\n"
        "if (t.fileno(),u.fileno(),o)!=(3,4,5): raise SystemExit(3)\n"
        "time.sleep(3600)\n"
    )
    return Fixture("SF(socket files)", [sys.executable, "-c", py], cwd=sdir, expect_fds=6)


def mount_point_of(path: str) -> str:
    """The mount point of the file system holding `path`: the longest
    directory in `/proc/self/mounts` that is `path` or above it, which the C
    and lsof-rs both take as a file-system argument."""
    path = os.path.realpath(path)
    best = "/"
    with open("/proc/self/mounts") as f:
        for line in f:
            parts = line.split(" ")
            if len(parts) < 2:
                continue
            # The table escapes a space, a tab, a newline and a backslash.
            mnt = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), parts[1])
            if (path == mnt or path.startswith(mnt.rstrip("/") + "/")) and len(mnt) > len(best):
                best = mnt
    return best


# A mount point every Linux runner has: glibc keeps POSIX shared memory there.
# Fixture MS binds a socket at exactly this path.
SHM = "/dev/shm"


def is_mount_point(dir_: str) -> bool:
    """Whether something is mounted on `dir_`, as `/proc/self/mounts` says."""
    try:
        with open("/proc/self/mounts") as f:
            return any(line.split(" ")[1:2] == [dir_] for line in f)
    except OSError:
        return False


def mount_point_socket_holder(work: str) -> Fixture:
    """A unix socket bound at a path that is a mount point here: `/dev/shm`.

    The path is free to bind only in a mount namespace of the fixture's own,
    with a tmpfs over `/dev`. Here `/dev/shm` is a file-system argument, and
    the C finds the socket by it all the same: the bound path is not a socket
    file here, so it is compared with every argument as typed, a mount
    point's included (`hashSfile()`, `is_file_named()`). lsof-rs printed the
    socket and then reported the file system not located (DIVERGENCES 60).

    Made through an unprivileged user namespace, as fixture M is. Unavailable
    where `/dev/shm` is not a mount point, since its cases would then name a
    plain directory.

    It holds `/dev/shmx/f` open on fd 4, and maps `/dev/shmx/m`: names that
    start with `/dev/shm` without being under it, which the C's `-e
    /dev/shm` exempts all the same -- its `isefsys()` compares a plain
    prefix. lsof-rs had required a path-component boundary."""
    mdir = os.path.join(work, "mntsock")
    os.makedirs(mdir)
    # A second spelling of the mount point. The C compares bound paths with
    # the argument as typed, so through this link it does not find the socket.
    os.symlink(SHM, os.path.join(mdir, "shm-link"))
    py = MMAP_PRELUDE + (
        "import socket\n"
        "s=socket.socket(socket.AF_UNIX); s.bind(%r); s.listen(1)\n"
        "os.makedirs(%r)\n"
        "x=open(%r,'w')\n"
        "mk(%r); mp(%r)\n"
        "open(%r,'w').close()\n"
        "time.sleep(3600)\n"
        % (SHM, SHM + "x", SHM + "x/f", SHM + "x/m", SHM + "x/m", os.path.join(mdir, "ready"))
    )
    sh = 'mount -t tmpfs lsofdiff /dev && exec "$1" -c "$2"'
    return Fixture(
        "MS(socket at a mount point)",
        [
            "unshare", "--user", "--map-root-user", "--mount", "--propagation",
            "private", "sh", "-c", sh, "sh", sys.executable, py,
        ],
        cwd=mdir,
        # 0,1,2 + the listener and /dev/shmx/f, under python's own comm.
        expect_fds=5,
        expect_comm=os.path.basename(sys.executable).encode()[:15],
        optional=True,
        unavailable=None if is_mount_point(SHM) else f"{SHM} is not a mount point here",
    )


# Directories a run made outside its work directory, removed with it.
OUTSIDE_WORK: list[str] = []


def exempt_mapping_holder(work: str) -> Fixture:
    """Files on `/dev/shm`, for `-e /dev/shm` (DIVERGENCES 40): one mapped,
    one mapped and then unlinked, one held open. The C makes the mappings
    `UNKNmem` and `UNKNdel` rows from the maps line alone, with `(-e
    /dev/shm)` in NAME, and never asks whether a path argument names one:
    `lsof -e /dev/shm /dev/shm/…/live` prints nothing and exits 1. lsof-rs
    `stat`ed the mappings, printed them `REG`, and found them by path.

    In this mount namespace, because a path argument must name the same file
    here; under a directory of its own in `/dev/shm`, since that is the one
    mount point every runner has and may write to. Unavailable where
    `/dev/shm` is not a mount point."""
    edir = os.path.join(work, "exempt")
    os.makedirs(edir)
    shm = edir
    unavailable = None if is_mount_point(SHM) else f"{SHM} is not a mount point here"
    if unavailable is None:
        shm = tempfile.mkdtemp(prefix="lsof-rs-diff-", dir=SHM)
        OUTSIDE_WORK.append(shm)
    py = MMAP_PRELUDE + (
        "d,s=sys.argv[1],sys.argv[2]\n"
        "mk(os.path.join(s,'live')); mp(os.path.join(s,'live'))\n"
        "mk(os.path.join(s,'gone')); mp(os.path.join(s,'gone'))\n"
        "os.unlink(os.path.join(s,'gone'))\n"
        "mk(os.path.join(s,'held')); h=open(os.path.join(s,'held'))\n"
        "open(os.path.join(d,'ready'),'w').close()\n"
        "time.sleep(3600)\n"
    )
    return Fixture(
        "EM(exempt mappings)",
        [sys.executable, "-c", py, edir, shm],
        cwd=edir,
        # 0,1,2 + `held`.
        expect_fds=4,
        optional=True,
        unavailable=unavailable,
    )


def path_note_holder(work: str) -> Fixture:
    """Three mapped files whose paths the harness then covers, as root, so
    that each names another file here or none (DIVERGENCES 95): a tmpfs over
    `ovl`, another over `shadow` holding a file of the same name, and another
    file of the same file system bound over `t/b`. The C keeps each row with
    the maps line's device and inode and says why in NAME -- `(stat: No such
    file or directory)`, `(path dev=0,42, inode=2)`, `(path inode=N)` -- and
    `-w` mutes that. lsof-rs dropped them.

    The mounts are made in this mount namespace, since that is where both
    binaries look; that takes root or passwordless sudo, and without it the
    fixture is unavailable. `t` is a tmpfs mounted before the files are
    mapped ([`prepare_paths`]; the fixture waits for `go`): a file bound from
    the root file system would give the bind mount `/`'s source, and a
    source that names two file systems is DIVERGENCES 84, which would change
    the cases that name `/` by its source (LESSONS #081).

    It also listens on a unix socket bound at `sock`, and [`cover_paths`]
    binds another socket file, `ovl/osock` on the tmpfs over `ovl`, over that
    path. So `sock` is a mount point, a file-system argument, and its `stat`
    is a socket whose identity no item has: the C, finding no item by the
    bound file's device and inode, compares the bound path with every
    argument as typed (`dsock.c:3731-3755`) and locates the file system by
    it. Measured: `lsof -V -a -p P sock` rc 0 in both, and lsof-rs with no
    fall-back to the path once the identity is known reported it not
    located. Nothing on that tmpfs is mapped, so no other row of P locates
    it."""
    pdir = os.path.join(work, "pathnotes")
    for sub in ("ovl", "shadow", "t"):
        os.makedirs(os.path.join(pdir, sub))
    py = MMAP_PRELUDE + (
        "import socket\n"
        "d=sys.argv[1]\n"
        "k=socket.socket(socket.AF_UNIX); k.bind(os.path.join(d,'sock')); k.listen(1)\n"
        "give_up=time.monotonic()+60\n"
        "while not os.path.exists(os.path.join(d,'go')):\n"
        "    if time.monotonic()>give_up: sys.exit(3)\n"
        "    time.sleep(0.01)\n"
        "for n in ('ovl/hidden','shadow/s','t/b'):\n"
        "    mk(os.path.join(d,n)); mp(os.path.join(d,n))\n"
        "open(os.path.join(d,'ready'),'w').close()\n"
        "time.sleep(3600)\n"
    )
    return Fixture(
        "P(path notes)",
        [sys.executable, "-c", py, pdir],
        cwd=pdir,
        # 0,1,2 + the listener.
        expect_fds=4,
        optional=True,
        unavailable=None if root_prefix() is not None else "not root, and no passwordless sudo",
    )


def _mount(args: list[str], mounted: list[str]) -> None:
    """Run `mount ARGS` as root, and record its target (the last argument)
    in `mounted` the moment it exists, so an interrupted run still undoes it."""
    subprocess.run([*(root_prefix() or []), "mount", *args], check=True, capture_output=True)
    mounted.append(args[-1])


def prepare_paths(p: Fixture, mounted: list[str]) -> None:
    """Mount fixture P's `t`, a tmpfs this user owns, and let it map its
    files (`go`). What is mounted goes into `mounted` as it is made, for
    [`uncover`], which the run's `finally` calls whatever happens."""
    own = f"uid={os.getuid()},gid={os.getgid()}"
    try:
        _mount(["-t", "tmpfs", "-o", own, "lsofdiff", os.path.join(p.cwd, "t")], mounted)
        with open(os.path.join(p.cwd, "t", "other"), "wb") as f:
            f.write(b"o" * 4096)
        open(os.path.join(p.cwd, "go"), "w").close()
    except (subprocess.CalledProcessError, OSError) as why:
        raise FixtureUnavailable(f"{p.name}: could not mount its tmpfs: {_why(why)}")


def cover_paths(p: Fixture, mounted: list[str]) -> None:
    """Mount over fixture P's mapped paths once it holds them, as root: a
    tmpfs over `ovl` (so `ovl/hidden` is no file), one over `shadow` with a
    new `s` in it, `t/other` bound over `t/b`, and a socket file made at
    `ovl/osock` bound over the listener's `sock`. The tmpfs are this user's
    (`uid=`), so it writes the new `s` and `osock` itself. What is mounted goes into
    `mounted` as it is made; a mount that fails makes the fixture
    unavailable, and the run's `finally` undoes the rest."""
    own = f"uid={os.getuid()},gid={os.getgid()}"
    try:
        _mount(["-t", "tmpfs", "-o", own, "lsofdiff", os.path.join(p.cwd, "ovl")], mounted)
        _mount(["-t", "tmpfs", "-o", own, "lsofdiff", os.path.join(p.cwd, "shadow")], mounted)
        with open(os.path.join(p.cwd, "shadow", "s"), "wb") as f:
            f.write(b"i" * 4096)
        _mount(
            ["--bind", os.path.join(p.cwd, "t", "other"), os.path.join(p.cwd, "t", "b")],
            mounted,
        )
        # Binding makes the socket file; closing leaves it, with no listener.
        osock = os.path.join(p.cwd, "ovl", "osock")
        with socket.socket(socket.AF_UNIX) as k:
            k.bind(osock)
        _mount(["--bind", osock, os.path.join(p.cwd, "sock")], mounted)
    except (subprocess.CalledProcessError, OSError) as why:
        raise FixtureUnavailable(f"{p.name}: could not mount over its paths: {_why(why)}")


def devnode_holder(work: str) -> Fixture:
    """A regular file and a device node that names the file system it is on,
    with the same inode (DIVERGENCES 101).

    `t` and `u` are tmpfs the harness mounts ([`prepare_devnode`]): `t/y` is
    the file, inode 3 on `t`, and `u/node` is `c MAJ,MIN` of `t`'s own device,
    inode 3 on `u`, which the holder keeps `O_PATH` (opening a node with no
    driver otherwise fails). So the node's row shows `CHR` with the DEVICE
    cell `t`'s device and the NODE 3: what the file's row shows. The C finds
    a file by `st_dev` and inode, so `lsof t/y` lists the file and `lsof
    u/node` the node; lsof-rs compared the DEVICE cell and inode and listed
    both for each. A block device beside the file system it backs is the same
    shape, measured with a loop device, which no fixture opens: it would bind
    a device every process on the host shares.

    The mounts are made in this mount namespace, as fixture P's, so root or
    passwordless sudo, and `mknod` takes root as well. Unavailable when
    tmpfs does not number the two `3` (a kernel whose tmpfs inodes are
    global), since the cases would then show nothing."""
    ddir = os.path.join(work, "devnode")
    for sub in ("t", "u"):
        os.makedirs(os.path.join(ddir, sub))
    py = (
        "import os,sys,time\n"
        "d=sys.argv[1]\n"
        "give_up=time.monotonic()+60\n"
        "while not os.path.exists(os.path.join(d,'go')):\n"
        "    if time.monotonic()>give_up: sys.exit(3)\n"
        "    time.sleep(0.01)\n"
        "y=open(os.path.join(d,'t','y'))\n"
        "n=os.open(os.path.join(d,'u','node'),os.O_PATH)\n"
        "open(os.path.join(d,'ready'),'w').close()\n"
        "time.sleep(3600)\n"
    )
    return Fixture(
        "DN(device node)",
        [sys.executable, "-c", py, ddir],
        cwd=ddir,
        expect_fds=3,
        optional=True,
        unavailable=None if root_prefix() is not None else "not root, and no passwordless sudo",
    )


def prepare_devnode(dn: Fixture, mounted: list[str]) -> None:
    """Mount fixture DN's two tmpfs, this user's, make `t/x`, `t/y`, `u/a`
    and, as root, `u/node` naming `t`'s device, and let it open them (`go`).
    What is mounted goes into `mounted` as it is made, for [`uncover`]."""
    own = f"uid={os.getuid()},gid={os.getgid()}"
    t, u = os.path.join(dn.cwd, "t"), os.path.join(dn.cwd, "u")
    node = os.path.join(u, "node")
    try:
        _mount(["-t", "tmpfs", "-o", own, "lsofdiff", t], mounted)
        _mount(["-t", "tmpfs", "-o", own, "lsofdiff", u], mounted)
        # In this order: tmpfs numbers its root 1 and each new inode after.
        for f in (os.path.join(t, "x"), os.path.join(t, "y"), os.path.join(u, "a")):
            open(f, "w").close()
        dev = os.stat(t).st_dev
        subprocess.run(
            [*(root_prefix() or []), "mknod", node, "c", str(os.major(dev)), str(os.minor(dev))],
            check=True,
            capture_output=True,
        )
        y, n = os.stat(os.path.join(t, "y")), os.stat(node)
    except (subprocess.CalledProcessError, OSError) as why:
        raise FixtureUnavailable(f"{dn.name}: could not make its file systems: {_why(why)}")
    if (y.st_ino, y.st_dev) != (n.st_ino, n.st_rdev):
        raise FixtureUnavailable(
            f"{dn.name}: y is inode {y.st_ino} on {y.st_dev:#x}, "
            f"the node inode {n.st_ino} naming {n.st_rdev:#x}"
        )
    open(os.path.join(dn.cwd, "go"), "w").close()


WALK_RACE = os.path.join(HERE, "walk_race.py")


def race_unavailable(work: str) -> str | None:
    """Why fixture WRACE cannot run here, or None. It needs an strace that
    can trace a child and delay one of its calls -- asked by doing so, as
    the cases will: an `lstat` delayed at its exit is written `(DELAYED)`
    -- and a /dev/shm on a file system of its own, where its link leads off
    the walked one."""
    strace = shutil.which("strace")
    if strace is None:
        return "no strace"
    if not is_mount_point(SHM):
        return f"{SHM} is not a mount point here"
    try:
        if os.stat(SHM).st_dev == os.stat(work).st_dev:
            return f"{SHM} is the work directory's file system"
        probe = subprocess.run(
            [
                strace, "-qq", "-o", "/dev/stdout", "-P", "/", "-e", "signal=none",
                "-e", "trace=newfstatat", "-e", "inject=newfstatat:delay_exit=1:when=1",
                sys.executable, "-I", "-c", "import os; os.lstat('/')",
            ],
            capture_output=True,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError) as why:
        return f"strace cannot run here: {_why(why)}"
    if probe.returncode != 0 or b"(DELAYED)" not in probe.stdout:
        return "strace cannot trace or delay a call here: " + _why(
            Exception(probe.stderr.decode(errors="replace").strip() or f"rc={probe.returncode}")
        )
    return None


def walk_race_holder(work: str) -> Fixture:
    """Fixture WRACE (DIVERGENCES 111): a holder of `odir`, of `odir/f` and
    of a file on /dev/shm, the three things a swapped-in name can lead a
    walk to -- a directory a link names, a file a hard link names, and a
    file on another file system. The walked directory, {WRACEDIR}, is made
    by `walk_race.py` for each run, so it holds nothing of the fixture's.
    In this directory's realpath, since strace's `-P` is given the path
    lsof `lstat`s, byte for byte. Beside it, {WRACELINKS} holds only a link
    to the /dev/shm file, for a walk with no race: under `-x l` alone the
    C enters the file, since `-x f` is judged on the link's own device."""
    wdir = os.path.realpath(os.path.join(work, "wrace"))
    os.makedirs(os.path.join(wdir, "odir"))
    with open(os.path.join(wdir, "odir", "f"), "w") as f:
        f.write("f\n")
    unavailable = race_unavailable(wdir)
    shm = wdir
    if unavailable is None:
        shm = tempfile.mkdtemp(prefix="lsof-rs-diff-", dir=SHM)
        OUTSIDE_WORK.append(shm)
    with open(os.path.join(shm, "secret"), "w") as f:
        f.write("s\n")
    os.makedirs(os.path.join(wdir, "links"))
    os.symlink(os.path.join(shm, "secret"), os.path.join(wdir, "links", "to-secret"))
    py = (
        "import os,sys,time\n"
        "d,s=sys.argv[1],sys.argv[2]\n"
        "keep=[os.open(os.path.join(d,'odir'),os.O_RDONLY|os.O_DIRECTORY),\n"
        "      os.open(os.path.join(d,'odir','f'),os.O_RDONLY),\n"
        "      os.open(os.path.join(s,'secret'),os.O_RDONLY)]\n"
        "open(os.path.join(d,'ready'),'w').close()\n"
        "time.sleep(3600)\n"
    )
    return Fixture(
        "WRACE(walk race)",
        [sys.executable, "-c", py, wdir, shm],
        cwd=wdir,
        # 0,1,2 + odir, odir/f, the secret.
        expect_fds=6,
        optional=True,
        unavailable=unavailable,
    )


def race_argv(fx: Fixture, side: str) -> list[str]:
    """`walk_race.py`'s argv up to the scenario, for one side: `c`, the
    oracle, or `rs`."""
    return [
        sys.executable, "-I", WALK_RACE,
        "--root", fx.cwd,
        "--secret", os.path.join(fx.argv[4], "secret"),
        "--side", side,
    ]


def needs_race(case: dict) -> bool:
    """Whether a case runs under fixture WRACE's swapper."""
    return "LSOF_DIFF_RACE" in case.get("env", {})


def _why(why: Exception) -> str:
    """An exception, with a failed command's stderr."""
    err = getattr(why, "stderr", b"") or b""
    return f"{why} {err.decode(errors='replace').strip()}".strip()


def uncover(mounted: list[str]) -> None:
    """Undo [`prepare_paths`] and [`cover_paths`], last mount first. A mount
    a stopped fixture still pins is detached lazily (`umount -l`) rather
    than left; one that will not go even so is named on stderr, never hidden
    behind the work directory's removal."""
    prefix = root_prefix() or []
    for target in reversed(mounted):
        if subprocess.run([*prefix, "umount", target], capture_output=True).returncode == 0:
            continue
        if subprocess.run([*prefix, "umount", "-l", target], capture_output=True).returncode != 0:
            print(f"linux_diff: WARNING: could not unmount {target}", file=sys.stderr)
    mounted.clear()


def path_spelling_holder(work: str) -> Fixture:
    """Paths spelt the way the C's `Readlink()` spells them (DIVERGENCES 62,
    63, 65, 74-78). The C replaces only a path's symbolic links and leaves the
    rest as typed, so a relative path stays relative and `/dev/shm/.` is not
    `/dev/shm`; lsof-rs had used `canonicalize()`.

    `spell/` holds `rel/` (the cwd, with `x` held and `y` not), `rel-link ->
    rel`, `abs-link -> <spell>/rel`, `deep/a/b/up -> ../../../rel`, `shm-rel`
    (a relative link, through `..`, to `/dev/shm`), `nu/` with files named by
    the bytes 0xff (held) and 0xfe (not), `dangle -> <spell>/nosuch/f`,
    `loop1 <-> loop2`, `xd/` holding only `to-x -> <spell>/rel/x`, and `xl/`
    holding only `lnk -> <spell>/rel`. The holder keeps, on fixed fds: 10
    rel/x, 11 rel/, 12 nu/, 13 nu/0xff, 14 /dev/shm/, 15 an unlinked file on
    /dev/shm, 16/17 a pipe, 18 an eventfd, 19 an unlinked file here, 20 an
    AF_UNIX socket, 21 xd/, 22 xl/. Holding each directory a case expands
    leaves one entry unlocated, so `-V` prints one line there. `vord/` is
    the opposite: `a`, `b` and `sub/c`, none held, for the cases about the
    order `-V` reports them in (DIVERGENCES 52).

    `walk/d/` is what a `+d`/`+D` walk cannot read or follow (DIVERGENCES
    111), none of it held: `nr/` unreadable (`can't opendir`), `ny/`
    readable but not searchable, so its `x` cannot be `lstat`ed (`can't
    lstat`, and `x` is no item), `lk -> nr/y`, a link a user who is not
    root cannot follow (`can't stat(...) symbolc link`), `loop -> loop`,
    which no one can, `dg -> nosuch`, which dangles (silent), and `f`. Its
    cases start in `walk/`, which is everyone's; the work directory above it
    is not, and the working directory is set before the uid is dropped.
    [`unlock`] gives the modes back before the work directory is removed."""
    rdir = os.path.join(work, "spell")
    rel = os.path.join(rdir, "rel")
    os.makedirs(rel)
    for name in ("x", "y"):
        with open(os.path.join(rel, name), "w") as f:
            f.write(name + "\n")
    os.symlink("rel", os.path.join(rdir, "rel-link"))
    os.symlink(rel, os.path.join(rdir, "abs-link"))
    os.makedirs(os.path.join(rdir, "deep", "a", "b"))
    os.symlink("../../../rel", os.path.join(rdir, "deep", "a", "b", "up"))
    os.symlink(os.path.relpath(SHM, rdir), os.path.join(rdir, "shm-rel"))
    nu = os.path.join(rdir, "nu")
    os.makedirs(nu)
    for b in (b"\xff", b"\xfe"):
        with open(os.path.join(nu.encode(), b), "w") as f:
            f.write("nu\n")
    os.symlink(os.path.join(rdir, "nosuch", "f"), os.path.join(rdir, "dangle"))
    os.symlink("loop2", os.path.join(rdir, "loop1"))
    os.symlink("loop1", os.path.join(rdir, "loop2"))
    os.makedirs(os.path.join(rdir, "xd"))
    os.symlink(os.path.join(rel, "x"), os.path.join(rdir, "xd", "to-x"))
    os.makedirs(os.path.join(rdir, "xl"))
    os.symlink(rel, os.path.join(rdir, "xl", "lnk"))
    os.makedirs(os.path.join(rdir, "vord", "sub"))
    for name in ("a", "b", os.path.join("sub", "c")):
        with open(os.path.join(rdir, "vord", name), "w") as f:
            f.write("vord\n")
    wd = os.path.join(rdir, "walk", "d")
    for sub in ("nr", "ny"):
        os.makedirs(os.path.join(wd, sub))
    for name in ("f", os.path.join("nr", "y"), os.path.join("ny", "x")):
        with open(os.path.join(wd, name), "w") as f:
            f.write("walk\n")
    os.symlink(os.path.join("nr", "y"), os.path.join(wd, "lk"))
    os.symlink("loop", os.path.join(wd, "loop"))
    os.symlink("nosuch", os.path.join(wd, "dg"))
    os.chmod(os.path.join(wd, "nr"), 0o000)
    os.chmod(os.path.join(wd, "ny"), 0o644)
    os.chmod(wd, 0o755)
    os.chmod(os.path.dirname(wd), 0o755)
    # A link named as /dev/shm's mount source is named (`tmpfs`), so that
    # `+f -- tmpfs` from here is an argument `Readlink()` turns into
    # `elsewhere`, while the source, a name and no path, stays `tmpfs`.
    shm_source = mount_source(SHM)
    if "/" not in shm_source:
        os.symlink("elsewhere", os.path.join(rdir, shm_source))
    py = (
        "import os,socket,sys,time\n"
        "R=sys.argv[1].encode()\n"
        "def keep(fd,at):\n"
        "    if fd!=at:\n"
        "        os.dup2(fd,at); os.close(fd)\n"
        "D=os.O_RDONLY|os.O_DIRECTORY\n"
        "os.chdir(os.path.join(R,b'rel'))\n"
        "keep(os.open(os.path.join(R,b'rel',b'x'),os.O_RDONLY),10)\n"
        "keep(os.open(os.path.join(R,b'rel'),D),11)\n"
        "keep(os.open(os.path.join(R,b'nu'),D),12)\n"
        "keep(os.open(os.path.join(R,b'nu',b'\\xff'),os.O_RDONLY),13)\n"
        "keep(os.open(b'/dev/shm',D),14)\n"
        "shm=b'/dev/shm/lsof-rs-diff-%d' % os.getpid()\n"
        "keep(os.open(shm,os.O_RDWR|os.O_CREAT|os.O_EXCL,0o600),15); os.unlink(shm)\n"
        "r,w=os.pipe(); keep(r,16); keep(w,17)\n"
        "keep(os.eventfd(0),18)\n"
        "g=os.path.join(R,b'gone')\n"
        "keep(os.open(g,os.O_RDWR|os.O_CREAT,0o600),19); os.unlink(g)\n"
        "keep(socket.socket(socket.AF_UNIX).detach(),20)\n"
        "keep(os.open(os.path.join(R,b'xd'),D),21)\n"
        "keep(os.open(os.path.join(R,b'xl'),D),22)\n"
        "open(os.path.join(R,b'ready'),'w').close()\n"
        "time.sleep(3600)\n"
    )
    return Fixture(
        "R(path spellings)",
        [sys.executable, "-c", py, rdir],
        cwd=rdir,
        # 0,1,2 + fds 10..22.
        expect_fds=16,
        expect_comm=os.path.basename(sys.executable).encode()[:15],
    )


# The credential shapes fixture W holds: (real, effective) uid. The C shows
# the effective one -- the owner of `/proc/<pid>/` -- and lsof-rs had shown
# the real one, so W and WR read differently in the two (DIVERGENCES 55).
# 65534 is `nobody` on every runner this harness uses. WB's effective uid has
# no account and is past 2^31: the C prints it cut to eight digits in USER and
# as a negative `int` in `-F u` and JSON (DIVERGENCES 68). Its real uid stays
# 0, so that W, its parent, may signal it: with a real uid of 3000000000 too,
# the death signal W's exit sends was refused for want of permission, and WB
# outlived the run (measured).
# WJ and WA are owned by 65010 and 65011, which have no account on the host;
# the cases that name them run beside a password file of their own
# (`LSOF_DIFF_MT=passwd`, see `mt_wrap`) in which 65010 is `jöhn` and 65011
# `ab`, a login of more bytes than characters beside a plain one: the C pads
# USER by bytes (DIVERGENCES 71). Their real uid stays 0, as WB's does, so
# that W's death signal reaches them.
OWNER_SHAPES = {
    "W": (0, 65534),
    "WR": (65534, 0),
    "WB": (0, 3000000000),
    "WJ": (0, 65010),
    "WA": (0, 65011),
    # DIVERGENCES 70: owners whose lines glibc's `files` rules read apart.
    "WL": (0, 65012),
    "WC": (0, 65013),
    "WP": (0, 65014),
    "WN": (0, 65015),
    "WG": (0, 65016),
    # DIVERGENCES 70 and 92: a login cut to 32 bytes inside a character, and
    # one that is not UTF-8.
    "WU": (0, 65017),
    "WX": (0, 65018),
}

# The password file `LSOF_DIFF_MT=passwd` binds over /etc/passwd: the host's,
# and WJ's and WA's accounts after it; then the lines of DIVERGENCES 70,
# each read as glibc's `files` service reads it: WL's name after blanks
# (`lead`), WC's commented out and WP's a NIS `+` entry (no name for either),
# WN's 40 bytes long (cut to 32), and WG's first line refused for its gid
# and its second taken (`good`).
PASSWD_EXTRA = (
    "j\u00f6hn:x:65010:65010::/:/bin/false\nab:x:65011:65011::/:/bin/false\n"
    "  lead:x:65012:65012::/:/bin/false\n"
    "#com:x:65013:65013::/:/bin/false\n"
    "+plus:x:65014:65014::/:/bin/false\n"
    + "n" * 40 + ":x:65015:65015::/:/bin/false\n"
    "bad:x:65016:\ngood:x: 65016:+65016::/:/bin/false\n"
    + "L" * 31 + "\u00e9:x:65017:65017::/:/bin/false\n"
    "ab\udcffcd:x:65018:65018::/:/bin/false\n"
)


def unlock(top: str) -> None:
    """Give the owner back read, write and search on every directory under
    `top` that a fixture took them from (R's `walk/d/nr` and `walk/d/ny`),
    so that a runner that is not root can remove what it made. A link is
    never followed: R's lead off the work directory, to /dev/shm among
    others. What cannot be changed is left to `rmtree`."""
    for root, dirs, _ in os.walk(top):
        for d in dirs:
            path = os.path.join(root, d)
            try:
                st = os.lstat(path)
                if stat.S_ISDIR(st.st_mode) and st.st_mode & 0o700 != 0o700:
                    os.chmod(path, stat.S_IMODE(st.st_mode) | 0o700)
            except OSError:
                pass


def root_prefix() -> list | None:
    """How to start a process as root: nothing when already root, `sudo -n`
    when this user may use it without a password (a CI runner), else `None`
    and the fixture that needs it is unavailable."""
    if os.getuid() == 0:
        return []
    sudo = shutil.which("sudo")
    if not sudo:
        return None
    probe = subprocess.run(
        [sudo, "-n", "true"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    return [sudo, "-n"] if probe.returncode == 0 else None


def owner_holder(work: str) -> Fixture:
    """Two processes whose real and effective uids differ, one each way, and
    one whose uid is past 2^31.

    {W} runs with real uid 0 and effective 65534, {WR} the other way round,
    and {WB} with real uid 0 and effective 3000000000, which no account has;
    {WJ} and {WA} with effective 65010 and 65011, which have one only in the
    password file `LSOF_DIFF_MT=passwd` binds over the host's, and {WL},
    {WC}, {WP}, {WN} and {WG}, 65012 to 65016, whose lines there glibc's
    `files` rules read apart (DIVERGENCES 70).
    Only root can make any, so the fixture starts through `sudo -n` when the
    runner is not root, and is unavailable when it cannot. Each writes its
    pid before it changes its credentials -- after, it could no longer write
    here -- and dies with its parent (`PR_SET_PDEATHSIG`, set after the change,
    which clears it): the others with {W}, and {W} with the harness, so
    stopping the fixture stops them all."""
    wdir = os.path.join(work, "owner")
    os.makedirs(wdir)
    prefix = root_prefix()
    py = (
        "import ctypes,os,signal,sys,time\n"
        "libc=ctypes.CDLL(None)\n"
        "d=sys.argv[1]\n"
        "def hold(key, real, eff, parent):\n"
        "    open(os.path.join(d,key+'.pid'),'w').write(str(os.getpid()))\n"
        "    os.setresgid(real, eff, real)\n"
        "    os.setresuid(real, eff, real)\n"
        "    libc.prctl(1, signal.SIGKILL, 0, 0, 0)\n"
        "    if os.getppid() != parent: os._exit(0)\n"
        "    time.sleep(3600)\n"
        "    os._exit(0)\n"
        "me=os.getpid()\n"
        "for key, (real, eff) in %r:\n"
        "    if os.fork()==0: hold(key, real, eff, me)\n"
        "hold('W', %d, %d, os.getppid())\n"
        % (
            [(k, v) for k, v in OWNER_SHAPES.items() if k != "W"],
            *OWNER_SHAPES["W"],
        )
    )
    return Fixture(
        "W(owner)",
        [*(prefix or []), sys.executable, "-c", py, wdir],
        cwd=wdir,
        expect_fds=0,  # `owners_ready` decides: the pids, then their credentials
        optional=True,
        unavailable=None if prefix is not None else "not root, and no passwordless sudo",
    )


def owners_ready(w: Fixture) -> dict[str, int]:
    """Wait until all three of fixture W's processes run with the credentials
    they are there for, and return their pids by matrix key. The `Uid:` line
    is the test, not a marker file: the credentials ARE the fixture."""
    deadline = time.monotonic() + 5.0
    pids: dict[str, int] = {}
    while time.monotonic() < deadline:
        if w.proc is not None and w.proc.poll() is not None:
            raise FixtureUnavailable(f"{w.name}: exited (rc={w.proc.returncode})")
        for key, (real, eff) in OWNER_SHAPES.items():
            if key in pids:
                continue
            try:
                with open(os.path.join(w.cwd, key + ".pid")) as f:
                    pid = int(f.read())
                with open(f"/proc/{pid}/status") as f:
                    uids = next(l for l in f if l.startswith("Uid:")).split()[1:3]
            except (OSError, ValueError, StopIteration):
                continue
            if uids == [str(real), str(eff)]:
                pids[key] = pid
        if len(pids) == len(OWNER_SHAPES):
            return pids
        time.sleep(0.02)
    raise FixtureUnavailable(f"{w.name}: credentials not in place within 5s")


def udplite_port(fx: Fixture | None) -> str:
    """The port fixture UDPL's bound socket published, or "0" without UDPL,
    whose cases are then dropped."""
    if fx is None:
        return "0"
    try:
        with open(os.path.join(fx.cwd, "port")) as f:
            port = f.read().strip()
    except OSError as e:
        infra(f"fixture UDPL did not publish its port: {e}")
    if not port.isdigit():
        infra(f"fixture UDPL published a non-numeric port: {port!r}")
    return port


def make_fixtures(work: str) -> tuple[Fixture, ...]:
    fdir = os.path.join(work, "files")
    os.makedirs(os.path.join(fdir, "sub"))
    with open(os.path.join(fdir, "f.txt"), "w") as f:
        f.write("fixture data\n")
    os.mkfifo(os.path.join(fdir, "fifo"))
    # `xdir` holds NOTHING but a symlink pointing OUT of it, at a file the
    # fixture keeps open under its real name. That shape is what makes the
    # `+d` symlink rule observable: the C skips the link, so `+d xdir` finds
    # nothing, while a port that follows links reports the target's row.
    #
    # A link pointing at a file INSIDE the same directory cannot show it — the
    # target is already in the expansion under its own name, so following the
    # link changes no selection. The first draft of this fixture did exactly
    # that and the case passed against a deliberately broken build.
    xdir = os.path.join(fdir, "xdir")
    os.makedirs(xdir)
    os.symlink(os.path.join(fdir, "f.txt"), os.path.join(xdir, "to-f.txt"))
    # Three sparse files whose lengths are the only interesting inputs to `-H`
    # (the C's human_readable_size, print.c). They cost no disk and they are
    # the cases a tidy-up of that routine would break:
    #   1023     -- the sub-1024 branch, a raw count with a `B`
    #   1048575  -- one byte under 1 MiB, which the C renders `1024.0K` because
    #               it picks the suffix BEFORE rounding, not `1.0M`
    #   25847420 -- separates the C's integer-then-float divide from the
    #               obvious `sz / unit` in floating point (24.6M vs 24.7M)
    for n in (1023, 1048575, 25847420):
        with open(os.path.join(fdir, f"sz{n}"), "wb") as f:
            f.truncate(n)
    hostile = os.path.join(fdir.encode(), HOSTILE_FILE.encode("utf-8"))
    with open(hostile, "wb") as f:
        f.write(b"x\n")
    # A second name for f.txt, deliberately OUTSIDE the fixture's own
    # directory. lsof matches a path argument by the file's identity, not its
    # name, so querying this link must find the fd opened under the other one
    # -- but leaving it inside `files/` would put two names for one inode into
    # the `+d`/`+D` expansions, where the C binds a row to one name and
    # reports the other as unlocated (DIVERGENCES 17, which lsof-rs now does
    # too, and `path-a-file-and-its-hard-link-*` asks); keeping the link out
    # of the tree lets the `+d`/`+D` cases measure one-level-vs-recursive,
    # which is their job.
    linkdir = os.path.join(work, "hardlink")
    os.makedirs(linkdir)
    # An existing file that NOTHING opens, and a path that does not exist, both
    # outside every fixture's directory so the `+d`/`+D` expansions do not see
    # them. They are the two halves of the search-item contract: an argument
    # that resolves but is never located (exit 1, `-V` says so) versus one that
    # cannot be stat'ed at all (fatal before the listing runs).
    quietdir = os.path.join(work, "search")
    os.makedirs(quietdir)
    with open(os.path.join(quietdir, "unopened.txt"), "w") as f:
        f.write("nobody holds this\n")
    os.link(os.path.join(fdir, "f.txt"), os.path.join(linkdir, "hard.txt"))
    # exec keeps the pid stable (no bash parent lingering as the "process"), and
    # <> on the FIFO opens it read/write so the open cannot block. The hostile
    # file name travels as `$1`, outside the shell text.
    a = Fixture(
        "A(files)",
        [
            b"bash",
            b"-c",
            b'exec 3>f.txt 4<"$1" 5<sub 6<>fifo 7<sz1023 8<sz1048575 9<sz25847420'
            b" && exec sleep 3600",
            b"fixture-a",
            hostile,
        ],
        cwd=fdir,
        expect_fds=10,  # 0,1,2 + 3,4,5,6 + the three -H sizes on 7,8,9
        expect_comm=b"sleep",
    )
    sdir = os.path.join(work, "sockets")
    os.makedirs(sdir)
    # The TCP listener's port is written to a file so the matrix can name it
    # ({PORT}). An OR case is only deterministic when every one of its
    # selectors names a fixture, and "-iTCP:<port>" is the one file-level
    # selector that can (see linux-matrix.toml, or-semantics-*).
    # The AF_UNIX socket states lsof can report are LISTEN (SO_ACCEPTCON, not a
    # state at all), CONNECTED (the accepted pair) and UNCONNECTED (a socket
    # that was never connected) — one fd each, because the C reads them from
    # two different columns and a fixture with only a listener cannot tell a
    # correct mapping from one that always says LISTEN.
    py = (
        "import socket,os,time\n"
        "t=socket.socket(); t.bind(('127.0.0.1',0)); t.listen(1)\n"
        "open(os.path.join(%r,'port'),'w').write(str(t.getsockname()[1]))\n"
        "u=socket.socket(socket.AF_UNIX); u.bind(os.path.join(%r,'u.sock')); u.listen(1)\n"
        "cl=socket.socket(socket.AF_UNIX); cl.connect(os.path.join(%r,'u.sock'))\n"
        "acc,_ = u.accept()\n"
        "an=socket.socket(socket.AF_UNIX)\n"
        "g=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); g.bind(('127.0.0.1',0))\n"
        "open(os.path.join(%r,'uport'),'w').write(str(g.getsockname()[1]))\n"
        "time.sleep(3600)\n" % (sdir, sdir, sdir, sdir)
    )
    # 0,1,2 + TCP listener, unix listener, unix client, unix accepted,
    # unix unconnected, UDP.
    b = Fixture("B(sockets)", [sys.executable, "-c", py], cwd=sdir, expect_fds=9)
    c = hostile_sleeper("C", work, HOSTILE_ASCII_COMM)
    d = hostile_sleeper("D", work, HOSTILE_UTF8_COMM)
    cr = hostile_sleeper("CR", work, TRAILING_CR_COMM)
    e = mapping_holder(work)
    f = lock_holder(work)
    g = anon_inode_holder(work)
    h = long_command_holder(work)
    i = thread_holder(work)
    j = netns_listener(work)
    k = packet_holder(work)
    ln = userns_socket_holder(work)
    raw = raw_holder(work)
    udpl = udplite_holder(work)
    nsraw = userns_raw_holder(work)
    nlk = unlisted_socket_holder(work)
    nsx = userns_unlisted_holder(work)
    nlc = newline_comm_holder(work)
    mq = mqueue_holder(work)
    nfs = nfs_holder(work)
    o = offset_holder(work)
    x = non_utf8_holder(work)
    z = zombie_holder(work)
    u = unreadable_holder(work)
    st = state_holder(work)
    nl = unlinked_holder(work)
    v = device_holder(work)
    q = flags_holder(work)
    y = socket_path_holder(work)
    m = mount_ns_holder(work)
    w = owner_holder(work)
    ms = mount_point_socket_holder(work)
    r = path_spelling_holder(work)
    em = exempt_mapping_holder(work)
    pn = path_note_holder(work)
    rn = relative_name_holder(work)
    t = tab_name_holder(work)
    ep = endpoint_holder(work)
    fh = fuse_probe(work)
    mz = userns_device_mapping_holder(work)
    # PTH before PTG: PTG reads the index PTH got.
    pth = pty_holder(work)
    ptg = devpts_instance_holder(work)
    dn = devnode_holder(work)
    sf = socket_file_holder(work)
    wr = walk_race_holder(work)
    ns = names_socket_holder(work)
    nett = nettables_holder(work)
    aud = audit_holder(work)
    mbj, mbn, mbe = (hostile_sleeper(key, work, comm) for key, comm in MULTIBYTE_COMMS.items())
    xk, xg = (hostile_sleeper(key, work, comm) for key, comm in EXCLUSION_COMMS.items())
    ping = ping_holder(work)
    # MT's and AUTOFS's base: a directory here, mounted over in each run's
    # namespace, where the cases' paths ({MTPLAIN}...) lead.
    os.makedirs(os.path.join(work, "mt"))
    mtwrap = mt_wrap(work, os.path.join(work, "mt"), nfs.cwd)
    mt = mt_probe(work, mtwrap, "table")
    af = mt_probe(work, mtwrap, "autofs")
    return (
        a, b, c, d, e, f, g, h, i, j, k, ln, o, x, z, u, st, nl, v, q, y, m, w, ms, r,
        em, pn, rn, t, fh, mz, pth, ptg, dn, sf, wr, mt, af, raw, udpl, nsraw, cr,
        nlk, nsx, nlc, mq, nfs, ep, ns, nett, aud, mbj, mbn, mbe, xk, xg, ping,
    )


# -------------------------------------------------------------------- matrix


def mount_source(dir_: str) -> str:
    """What `dir_` was mounted from, as `/proc/self/mounts` spells it.

    lsof accepts a mount's SOURCE as a file-system argument, not only its
    directory, so this is the other half of the rule. The value is whatever
    this host uses -- `/dev/vda`, `overlay`, `devtmpfs`, a mapper name -- and
    the cases that use it pass `+f`, which accepts any source rather than only
    a block device, so they mean the same thing on every host.

    `/dev`'s source in particular is never a block device, which is what makes
    it the case that can tell `+f`'s widening from the default rule; `/`'s
    usually is. Between them the two halves of the source test are covered
    whichever way round this host happens to be.
    """
    try:
        with open("/proc/self/mounts") as f:
            for line in f:
                parts = line.split(" ")
                if len(parts) >= 2 and parts[1] == dir_:
                    return parts[0]
    except OSError:
        pass
    return dir_


def render_matrix(template_path: str, subs: dict[str, str]) -> list[dict]:
    """Load the TOML template and substitute {A}/{B} tokens in every arg."""
    try:
        import tomllib
    except ImportError:
        infra("Python 3.11+ is required (tomllib), same as the kit runner")
    with open(template_path, "rb") as f:
        data = tomllib.load(f)
    cases = data.get("case", [])
    if not cases:
        infra(f"no [[case]] entries in {template_path}")
    out = []
    for c in cases:
        args = [substitute(str(a), subs) for a in c.get("args", [])]
        rendered = dict(c)
        rendered["args"] = args
        # A case that names a relative path starts where the path means
        # something; the kit runner gives both binaries this directory.
        if "cwd" in c:
            rendered["cwd"] = substitute(str(c["cwd"]), subs)
        # Every case compares its whitespace too, unless it says otherwise:
        # lsof's table layout is output, and collapsing blanks hid a column
        # that was left-aligned in lsof-rs and right-aligned in the C for as
        # long as this gate has existed (DIVERGENCES 35; LESSONS #070).
        rendered.setdefault("keep_whitespace", True)
        out.append(rendered)
    return out


def substitute(s: str, subs: dict[str, str]) -> str:
    for k, v in subs.items():
        s = s.replace("{" + k + "}", v)
    return s


# ----------------------------------------------------------------- preflight


def preflight(binary: str, label: str) -> None:
    """A binary that cannot even print its version is infra, not a divergence."""
    if not (os.path.isfile(binary) and os.access(binary, os.X_OK)):
        infra(f"{label} binary missing or not executable: {binary}")
    try:
        p = subprocess.run([binary, "-v"], capture_output=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired) as e:
        infra(f"{label} binary failed to run -v: {e}")
    if p.returncode != 0:
        infra(f"{label} `-v` exited {p.returncode}: {p.stderr.decode(errors='replace')[:200]}")


def preflight_locale() -> None:
    """The oracle's escaping of non-ASCII is locale-dependent; a runner without
    the pinned locale would make the C print `\\xc3\\xa9` for é and manufacture
    a divergence that is not the port's. That is infra, not a verdict."""
    try:
        p = subprocess.run(["locale", "-a"], capture_output=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired) as e:
        infra(f"cannot list locales: {e}")
    have = {ln.strip().lower().replace("-", "") for ln in p.stdout.decode(errors="replace").splitlines()}
    if LOCALE.lower().replace("-", "") not in have:
        infra(f"locale {LOCALE} is not installed (locale -a); the C oracle is compared under it")


def _raw_args(matrix_path: str, name: str) -> list:
    """The args of `name` as written in the matrix, before substitution, and
    its `cwd` if it has one.

    Used to tell which cases mention `{J}` so they can be dropped when the
    namespace fixture could not start. Reading the file again is cheap and
    keeps `render_matrix` free of skip logic.
    """
    import tomllib

    with open(matrix_path, "rb") as f:
        doc = tomllib.load(f)
    for case in doc.get("case", []):
        if case.get("name") == name:
            return [str(a) for a in case.get("args", [])] + (
                [str(case["cwd"])] if "cwd" in case else []
            )
    return []


# ---------------------------------------------------------------------- main


def _terminated(signum, frame) -> "NoReturn":  # type: ignore[name-defined]
    """SIGTERM: leave through `run`'s `finally`, as an infra failure."""
    print("linux_diff: INFRA: terminated; undoing what the fixtures did", file=sys.stderr)
    raise SystemExit(2)


def run(args) -> int:
    if not os.path.isfile(KIT_RUNNER):
        infra(f"kit runner not found at {KIT_RUNNER}")
    preflight(args.oracle, "oracle (C lsof)")
    preflight(args.rust, "rust (lsof-rs)")
    preflight_locale()

    work = tempfile.mkdtemp(prefix="lsof-rs-diff-")
    # A run killed by SIGTERM (a `timeout`, a cancelled job) still undoes
    # what it did to the host in the `finally` below -- fixture P's mounts,
    # fixture EM's directory in /dev/shm -- and exits 2: infra, not a verdict.
    signal.signal(signal.SIGTERM, _terminated)
    # What `prepare_paths` and `cover_paths` mounted, to be unmounted; each
    # mount is recorded as it is made, so none outlives an interrupted run.
    covered: list[str] = []
    fixtures: tuple = ()
    try:
        fixtures = make_fixtures(work)
        (
            a, b, c, d, e, lk, anon, longcmd, threads, netns, packet, userns,
            offsets, nonutf8, zombies, unreadable, states, unlinked, devices,
            flagfds, sockpaths, mntns, owner, mntsock, spellings, exmaps, pathnotes,
            relnames, tabname, fuseprobe, userzero, ptyhost, ptyguest, devnode,
            sockfiles, walkrace, mtprobe, autofsprobe, rawsocks, udplite, nsraw,
            crcomm, unlisted, nsunlisted, nlcomm, mqueues, nfsfiles, endpoints,
            namesocks, nettables, audit, mbj, mbn, mbe, xkeep, xgone, pingsocks,
        ) = fixtures
        # Every fixture that needs a capability the runner may not have, with the
        # matrix placeholder its cases use and the reason to print when it is
        # missing. A missing capability is neither a divergence nor a broken
        # harness: those cases are SKIPPED, by name, on stderr -- never silently
        # compared against something else, and never counted as passing.
        optional: dict[str, tuple[Fixture | None, str]] = {
            "J": (netns, "no CAP_SYS_ADMIN for `unshare --net`"),
            "K": (packet, "no CAP_NET_RAW for AF_PACKET"),
            "L": (userns, "no unprivileged user namespaces for `unshare --user --net`"),
            "RAW": (rawsocks, "no CAP_NET_RAW for SOCK_RAW"),
            # UDPL's cases name its port too.
            "UDPL": (udplite, "no UDP-Lite in this kernel"),
            "UDPLPORT": (udplite, "no UDP-Lite in this kernel"),
            "NSRAW": (nsraw, "no unprivileged user namespaces, or no UDP-Lite in this kernel"),
            "NLK": (unlisted, "no AF_NETLINK here"),
            "NSX": (nsunlisted, "no unprivileged user namespaces, or no ping sockets in one"),
            "MQ": (mqueues, "no POSIX message queues in this kernel"),
            "PING": (pingsocks, pingsocks.unavailable or "no ping sockets in a network namespace here"),
            "U": (unreadable, "no user here that cannot read a non-dumpable process"),
            # M's paths name a plain directory here whether or not M came up; a
            # case naming one without M would MATCH on nothing, so they go with it.
            "M": (mntns, "no unprivileged user namespaces for `unshare --user --mount`"),
            "MMNT": (mntns, "no unprivileged user namespaces for `unshare --user --mount`"),
            "MFILE": (mntns, "no unprivileged user namespaces for `unshare --user --mount`"),
            "MS": (mntsock, "no `/dev/shm` mount here, or no unprivileged user namespaces"),
            # EM's cases name the file system and a file on it as well as EM.
            "EM": (exmaps, f"{SHM} is not a mount point here"),
            "EMFS": (exmaps, f"{SHM} is not a mount point here"),
            "EMFSSLASH": (exmaps, f"{SHM} is not a mount point here"),
            "EMLIVE": (exmaps, f"{SHM} is not a mount point here"),
            "P": (pathnotes, "not root, and no passwordless sudo, to mount over its paths"),
            # MZ's cases run as the user it runs as, as U's do.
            "MZ": (userzero, "root, and no setpriv/nobody to drop to, or no user namespaces"),
            # PT's cases name the host's pty and the other instance's holder
            # together; PTS is the path, known only when both came up.
            "PTH": (ptyhost, "no pty here"),
            "PTG": (ptyguest, "no unprivileged user namespaces, or no devpts in one"),
            "PTS": (ptyguest, "no unprivileged user namespaces, or no devpts in one"),
            "DN": (devnode, "not root, and no passwordless sudo, to mount and mknod"),
            "DNFILE": (devnode, "not root, and no passwordless sudo, to mount and mknod"),
            "DNNODE": (devnode, "not root, and no passwordless sudo, to mount and mknod"),
            "DNT": (devnode, "not root, and no passwordless sudo, to mount and mknod"),
            "RN": (relnames, "no io_uring here"),
            "FUSE": (fuseprobe, fuse_unavailable() or "no FUSE mount here"),
            # MT's and AUTOFS's cases are known by their environment too
            # (`needs_mt`); these are their paths.
            "MT": (mtprobe, mtprobe.unavailable or "its mounts could not be made"),
            "MTPLAIN": (mtprobe, mtprobe.unavailable or "its mounts could not be made"),
            "MTGONE": (mtprobe, mtprobe.unavailable or "its mounts could not be made"),
            "MTD": (mtprobe, mtprobe.unavailable or "its mounts could not be made"),
            "MTWL": (mtprobe, mtprobe.unavailable or "its mounts could not be made"),
            "MTPIDSRC": (mtprobe, mtprobe.unavailable or "its mounts could not be made"),
            "MTL1": (mtprobe, mtprobe.unavailable or "its mounts could not be made"),
            "MTLOOPSRC": (mtprobe, mtprobe.unavailable or "its mounts could not be made"),
            "LINK_TO_MTPLAIN": (mtprobe, mtprobe.unavailable or "its mounts could not be made"),
            "MTAUTO": (autofsprobe, autofsprobe.unavailable or "no autofs mount here"),
            # WRACE's cases name the holder and the walked directory.
            "WRACE": (walkrace, walkrace.unavailable or "the holder did not come up"),
            "WRACEDIR": (walkrace, walkrace.unavailable or "the holder did not come up"),
            "WRACELINKS": (walkrace, walkrace.unavailable or "the holder did not come up"),
            # W's cases name {W} and {WR} together; both go with it, and WB.
            "W": (owner, "not root, and no passwordless sudo"),
            "WR": (owner, "not root, and no passwordless sudo"),
            "WB": (owner, "not root, and no passwordless sudo"),
            "WJ": (owner, "not root, and no passwordless sudo"),
            "WA": (owner, "not root, and no passwordless sudo"),
            "WL": (owner, "not root, and no passwordless sudo"),
            "WC": (owner, "not root, and no passwordless sudo"),
            "WP": (owner, "not root, and no passwordless sudo"),
            "WN": (owner, "not root, and no passwordless sudo"),
            "WG": (owner, "not root, and no passwordless sudo"),
            "WU": (owner, "not root, and no passwordless sudo"),
            "WX": (owner, "not root, and no passwordless sudo"),
            # A case that spells /dev/shm differently asks whether the spelling
            # still names the file system; where /dev/shm is no mount point, both
            # binaries would answer "a directory" and MATCH on nothing.
            "SHMMNT": (
                spellings if is_mount_point(SHM) else None,
                f"{SHM} is not a mount point here",
            ),
            "SHMREL": (
                spellings if is_mount_point(SHM) else None,
                f"{SHM} is not a mount point here",
            ),
            "SHMDIR": (
                spellings if is_mount_point(SHM) else None,
                f"{SHM} is not a mount point here",
            ),
            "SHMBASE": (
                spellings if is_mount_point(SHM) else None,
                f"{SHM} is not a mount point here",
            ),
            "SHMSRC": (
                spellings if is_mount_point(SHM) and "/" not in mount_source(SHM) else None,
                f"{SHM} is not a mount point here, or its source is a path",
            ),
        }
        # How fixture U's cases run as a user who cannot read it; see
        # `unprivileged_prefix`. Root with no way down skips them.
        prefix = unprivileged_prefix()
        for fx in fixtures:
            if fx.optional:
                try:
                    fx.start()
                except (FixtureUnavailable, OSError) as unavailable:
                    # NOT `as e`: `e` is fixture E in this scope, and Python
                    # unbinds the exception name at the end of the block — so
                    # `as e` deletes the fixture and the next line dies with
                    # UnboundLocalError, on the failure path only.
                    print(
                        f"linux_diff: optional fixture unavailable: {unavailable}",
                        file=sys.stderr,
                    )
                    for key, (cand, why) in optional.items():
                        if cand is fx:
                            optional[key] = (None, why)
                continue
            fx.start()
        # E's mappings land after its fds do; it writes `ready` once both
        # libraries are loaded and one is unlinked. Waiting on the marker
        # keeps a half-loaded fixture from producing a matching-but-partial
        # table on both sides, which would be a false green (LESSONS #6).
        started_optional = {k: v[0] for k, v in optional.items()}
        (
            netns, packet, userns, unreadable, mntns, owner, mntsock, exmaps, pathnotes,
            relnames, userzero, ptyhost, ptyguest, devnode, rawsocks, udplite, nsraw,
            unlisted, nsunlisted, mqueues,
        ) = (
            started_optional["J"],
            started_optional["K"],
            started_optional["L"],
            started_optional["U"],
            started_optional["M"],
            started_optional["W"],
            started_optional["MS"],
            started_optional["EM"],
            started_optional["P"],
            started_optional["RN"],
            started_optional["MZ"],
            started_optional["PTH"],
            started_optional["PTG"],
            started_optional["DN"],
            started_optional["RAW"],
            started_optional["UDPL"],
            started_optional["NSRAW"],
            started_optional["NLK"],
            started_optional["NSX"],
            started_optional["MQ"],
        )
        # FH is usable once its probe has mounted and stat()ed the server.
        if started_optional["FUSE"] is not None:
            try:
                fuse_ready(started_optional["FUSE"])
            except FixtureUnavailable as unavailable:
                print(f"linux_diff: optional fixture unavailable: {unavailable}", file=sys.stderr)
                optional["FUSE"] = (None, optional["FUSE"][1])
        # MT and AUTOFS, once their probes have mounted and taken it down.
        for probe_key, keys in (
            ("MT", ("MT", "MTPLAIN", "MTGONE", "MTD", "MTWL", "MTPIDSRC", "MTL1",
                    "MTLOOPSRC", "LINK_TO_MTPLAIN")),
            ("MTAUTO", ("MTAUTO",)),
        ):
            if started_optional[probe_key] is not None:
                try:
                    mt_ready(started_optional[probe_key])
                except FixtureUnavailable as unavailable:
                    print(f"linux_diff: optional fixture unavailable: {unavailable}", file=sys.stderr)
                    for key in keys:
                        optional[key] = (None, optional[key][1])
        # PING's pid is its Python's, known once its sockets are made.
        ping_pid = 0
        if started_optional["PING"] is not None:
            try:
                ping_pid = ping_ready(started_optional["PING"])
            except FixtureUnavailable as unavailable:
                print(f"linux_diff: optional fixture unavailable: {unavailable}", file=sys.stderr)
                optional["PING"] = (None, optional["PING"][1])
        # P maps its files only once its tmpfs is there.
        if pathnotes is not None:
            try:
                prepare_paths(pathnotes, covered)
            except FixtureUnavailable as unavailable:
                print(f"linux_diff: optional fixture unavailable: {unavailable}", file=sys.stderr)
                optional["P"] = (None, optional["P"][1])
                pathnotes = None
        # DN opens its file and node only once they are there.
        if devnode is not None:
            try:
                prepare_devnode(devnode, covered)
            except FixtureUnavailable as unavailable:
                print(f"linux_diff: optional fixture unavailable: {unavailable}", file=sys.stderr)
                for key in ("DN", "DNFILE", "DNNODE", "DNT"):
                    optional[key] = (None, optional[key][1])
                devnode = None
        for fx in [
            f
            for f in (
                e, lk, anon, threads, netns, packet, userns, offsets, nonutf8,
                unreadable, states, unlinked, devices, flagfds, sockpaths, mntns,
                mntsock, spellings, exmaps, pathnotes, relnames, tabname, userzero,
                ptyhost, ptyguest, devnode, optional["WRACE"][0], rawsocks, udplite,
                nsraw, unlisted, nsunlisted, nlcomm, mqueues, nfsfiles, endpoints,
                audit, nettables,
            )
            if f is not None
        ]:
            ready = os.path.join(fx.cwd, "ready")
            deadline = time.monotonic() + 5.0
            while not os.path.exists(ready) and time.monotonic() < deadline:
                if fx.proc is not None and fx.proc.poll() is not None:
                    infra(f"fixture {fx.name} exited early (rc={fx.proc.returncode})")
                time.sleep(0.02)
            if not os.path.exists(ready):
                infra(f"fixture {fx.name} was not ready within 5s")
        # P's paths are covered only now that it has mapped them.
        if pathnotes is not None:
            try:
                cover_paths(pathnotes, covered)
            except FixtureUnavailable as unavailable:
                print(f"linux_diff: optional fixture unavailable: {unavailable}", file=sys.stderr)
                optional["P"] = (None, optional["P"][1])
        zchild = zombies_ready(zombies)
        # W's pids are its three processes', not the `sudo` it may run under,
        # and they count only once the credentials are in place.
        owners: dict[str, int] = {}
        if owner is not None:
            try:
                owners = owners_ready(owner)
            except FixtureUnavailable as unavailable:
                print(f"linux_diff: optional fixture unavailable: {unavailable}", file=sys.stderr)
                for key in OWNER_SHAPES:
                    optional[key] = (None, optional[key][1])
        # U is only worth comparing if the user its cases run as really cannot
        # read it -- a runner with CAP_SYS_PTRACE could, and both binaries
        # would then MATCH on a readable process, a green that measured
        # nothing. Asked the way the cases will ask.
        if unreadable is not None:
            probe = None if prefix is None else subprocess.run(
                [*prefix, "readlink", f"/proc/{unreadable.pid}/cwd"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            if probe is None or probe.returncode == 0:
                print(
                    "linux_diff: optional fixture unavailable: U(unreadable): "
                    + ("root, and no setpriv/nobody to drop to" if probe is None
                       else "readable to the user its cases run as"),
                    file=sys.stderr,
                )
                optional["U"] = (None, optional["U"][1])
        # PTG has PTH's index only when PTH came up, and says which in PTH's
        # `pts`; without PTH it has given up and gone.
        pts = os.path.join(work, "no-pts")
        if ptyhost is None:
            for key in ("PTG", "PTS"):
                optional[key] = (None, optional[key][1])
        elif optional["PTG"][0] is not None:
            with open(os.path.join(ptyhost.cwd, "pts")) as f:
                pts = f.read()
        # {FILE} is a path only fixture A holds; {PORT} is fixture B's
        # listener. Both name exactly one fixture, which is what makes the
        # un-`-a`ed OR cases deterministic.
        port_file = os.path.join(b.cwd, "port")
        deadline = time.monotonic() + 3.0
        while not os.path.exists(port_file) and time.monotonic() < deadline:
            time.sleep(0.02)
        try:
            with open(port_file) as f:
                port = f.read().strip()
        except OSError as e:
            infra(f"fixture B did not publish its listener port: {e}")
        if not port.isdigit():
            infra(f"fixture B published a non-numeric port: {port!r}")
        # Its UDP socket's port, written after the listener's.
        uport_file = os.path.join(b.cwd, "uport")
        while not os.path.exists(uport_file) and time.monotonic() < deadline:
            time.sleep(0.02)
        try:
            with open(uport_file) as f:
                uport = f.read().strip()
        except OSError as e:
            infra(f"fixture B did not publish its UDP port: {e}")
        if not uport.isdigit():
            infra(f"fixture B published a non-numeric UDP port: {uport!r}")
        # Fixture NS's two ports, published together once both are bound.
        ns_file = os.path.join(namesocks.cwd, "ports")
        while not os.path.exists(ns_file) and time.monotonic() < deadline + 3.0:
            time.sleep(0.02)
        try:
            with open(ns_file) as f:
                nsport, nsuport = f.read().split()
        except (OSError, ValueError) as e:
            infra(f"fixture NS did not publish its ports: {e}")
        # The services file the `names` modes put at /etc/services names
        # those ports (DIVERGENCES 38, 154).
        write_names_services(work, port, uport, nsport, nsuport)
        supplements = write_supplements(work)
        cases = render_matrix(
            args.matrix,
            {
                # `{J}`, `{K}` and `{L}` are only defined when their optional
                # fixture came up; the cases that name one are dropped below
                # when it did not.
                **{
                    key: str(fx.pid) if fx is not None else "0"
                    for key, (fx, _) in optional.items()
                },
                "A": str(a.pid),
                "AUD": str(audit.pid),
                "MBJ": str(mbj.pid),
                "MBN": str(mbn.pid),
                "MBE": str(mbe.pid),
                "XK": str(xkeep.pid),
                "XG": str(xgone.pid),
                # PING's own pid, not its `sudo`'s (after the optional
                # fixtures' entries above, which it replaces).
                "PING": str(ping_pid),
                "NETT": str(nettables.pid),
                "NS": str(namesocks.pid),
                "NSPORT": nsport,
                "NSUPORT": nsuport,
                "SUPPART": supplements["sup-part"],
                "SUPBAD": supplements["sup-bad"],
                "SUPDUP": supplements["sup-dup"],
                "SUPEMPTY": supplements["sup-empty"],
                "SUPEX": supplements["sup-exempt"],
                "NFS": str(nfsfiles.pid),
                "NFSDIR": nfsfiles.cwd,
                "B": str(b.pid),
                "C": str(c.pid),
                "D": str(d.pid),
                "CR": str(crcomm.pid),
                "E": str(e.pid),
                "F": str(lk.pid),
                "G": str(anon.pid),
                "H": str(longcmd.pid),
                "I": str(threads.pid),
                "IT2DIR": os.path.join(threads.cwd, "t2cwd"),
                "O": str(offsets.pid),
                "X": str(nonutf8.pid),
                "Z": str(zombies.pid),
                "ZC": str(zchild),
                "S": str(states.pid),
                "N": str(unlinked.pid),
                "V": str(devices.pid),
                "Q": str(flagfds.pid),
                "Y": str(sockpaths.pid),
                "YDIR": sockpaths.cwd,
                "YSOCK": os.path.join(sockpaths.cwd, "u.sock"),
                "YLINK": os.path.join(sockpaths.cwd, "link.sock"),
                "YGONE": os.path.join(sockpaths.cwd, "gone.sock"),
                "YGONELINK": os.path.join(sockpaths.cwd, "link-gone"),
                "XSOCKLINK": os.path.join(nonutf8.cwd, "sock-link"),
                # A path and a `+d` entry that are not UTF-8: the bytes, as
                # the surrogates `os.fsencode()` turns back into them
                # (DIVERGENCES 92).
                "XMAP": os.fsdecode(os.path.join(nonutf8.cwd.encode(), b"map\xfe")),
                "XNOPE": os.fsdecode(os.path.join(nonutf8.cwd.encode(), b"nope\xff")),
                "XDIR": nonutf8.cwd,
                "EP": str(endpoints.pid),
                "EPC": open(os.path.join(endpoints.cwd, "epc.pid")).read().strip(),
                "EPFIFO": os.path.join(endpoints.cwd, "ff"),
                "EPDIR": endpoints.cwd,
                # Single bytes that are not UTF-8, as the surrogates
                # `os.fsencode()` turns back into them (DIVERGENCES 92).
                "BYTEFE": "\udcfe",
                "BYTEFF": "\udcff",
                # WU's login cut to 32 bytes inside its `é` (DIVERGENCES 70).
                "WUCUT": "L" * 31 + "\udcc3",
                "XSOCKREPL": os.path.join(nonutf8.cwd, "sock\ufffd"),
                "YCOLON": os.path.join(sockpaths.cwd, "odd", "c:lon.sock"),
                "YCOLONCUT": os.path.join(sockpaths.cwd, "odd", "c"),
                "YSPACE": os.path.join(sockpaths.cwd, "odd", "sp ace.sock"),
                "YCUT": os.path.join(sockpaths.cwd, "odd", "sp"),
                "MMNT": os.path.join(mntns.cwd if mntns else work, "mnt"),
                "MFILE": os.path.join(mntns.cwd if mntns else work, "mnt", "f"),
                "MSMNT": SHM,
                "MSLINK": os.path.join(work, "mntsock", "shm-link"),
                "R": str(spellings.pid),
                "RDIR": spellings.cwd,
                "SHMMNT": SHM,
                "SHMDIR": os.path.dirname(SHM),
                "SHMBASE": os.path.basename(SHM),
                "SHMREL": os.path.join(spellings.cwd, "shm-rel"),
                "SHMSRC": mount_source(SHM),
                "ERELINK": os.path.join(e.cwd, "relink"),
                "T": str(tabname.pid),
                "NLC": str(nlcomm.pid),
                # MQ's cases run beside an mqueue mount of their own, here.
                "MTMQ": os.path.join(work, "mt", "mq"),
                "RNPLANT": os.path.join(relnames.cwd if relnames else work, "plant"),
                "EMFS": SHM,
                "EMFSSLASH": SHM + "/",
                "EMLIVE": os.path.join(exmaps.argv[4] if exmaps else work, "live"),
                # Last, so they replace the placeholder pid the optional
                # fixtures' entries above gave them.
                **{k: str(v) for k, v in owners.items()},
                # Who the fixtures run as, for `-u` -- by number and by name.
                "UID": str(os.getuid()),
                "USER": pwd.getpwuid(os.getuid()).pw_name,
                "ROOTSRC": mount_source("/"),
                "DEVSRC": mount_source("/dev"),
                "FILE": os.path.join(a.cwd, "f.txt"),
                "HARDLINK": os.path.join(work, "hardlink", "hard.txt"),
                "UNOPENED": os.path.join(work, "search", "unopened.txt"),
                # Never created -- the point is that stat() fails on it.
                "NOPE": os.path.join(work, "search", "absent.txt"),
                "ADIR": a.cwd,
                "FUSE": os.path.join(fuseprobe.cwd, "fuse"),
                # MT's and AUTOFS's, under the base `mt-wrap.sh` mounts over.
                "MTPLAIN": os.path.join(work, "mt", "plain"),
                # The `su-ruid` and `su-euid` modes' supplement.
                "MTSUP": os.path.join(work, "mt", "su.sup"),
                "MTGONE": os.path.join(work, "mt", "gone", "m"),
                "MTD": os.path.join(work, "mt", "d"),
                "MTWL": os.path.join(work, "mt", "wl"),
                "MTPIDSRC": os.path.join(work, "mt", "pidsrc"),
                "MTL1": os.path.join(work, "mt", "l1"),
                "MTLOOPSRC": os.path.join(work, "mt", "loopsrc"),
                "LINK_TO_MTPLAIN": os.path.join(work, "mt", "link-to-plain"),
                "MTAUTO": os.path.join(work, "mt", "auto"),
                # The mount point's parent, for a walk that meets it.
                "FUSEDIR": fuseprobe.cwd,
                "ASUB": os.path.join(a.cwd, "sub"),
                # PTH's pty, which PTG has the index of too.
                "PTS": pts,
                "DNFILE": os.path.join(devnode.cwd if devnode else work, "t", "y"),
                "DNNODE": os.path.join(devnode.cwd if devnode else work, "u", "node"),
                # DN's `t`, a mount point: a file-system argument.
                "DNT": os.path.join(devnode.cwd if devnode else work, "t"),
                # P's listener's bound path, with another socket file bound
                # over it: a file-system argument.
                "PSOCK": os.path.join(pathnotes.cwd if pathnotes else work, "sock"),
                "SF": str(sockfiles.pid),
                "SFSOCK": os.path.join(sockfiles.cwd, "s.sock"),
                # The file system SF's socket file is on, by its mount point.
                "SFFS": mount_point_of(sockfiles.cwd),
                "AXDIR": os.path.join(a.cwd, "xdir"),
                # Made afresh by `walk_race.py` for each binary's run.
                "WRACEDIR": os.path.join(walkrace.cwd, "V"),
                "WRACELINKS": os.path.join(walkrace.cwd, "links"),
                "PORT": port,
                # B's UDP socket.
                "UPORT": uport,
                # UDPL's bound socket, which its connected one names too.
                "UDPLPORT": udplite_port(udplite),
            },
        )
        for key, (fx, why) in optional.items():
            if fx is not None:
                continue
            token = "{" + key + "}"
            dropped = [
                c["name"]
                for c in cases
                if any(token in a for a in _raw_args(args.matrix, c["name"]))
            ]
            if key == "FUSE":
                dropped += [c["name"] for c in cases if needs_fuse(c) and c["name"] not in dropped]
            if key == "WRACE":
                dropped += [c["name"] for c in cases if needs_race(c) and c["name"] not in dropped]
            if key == "MT":
                # The `passwd`, `mqueue` and `nfs` modes need what the table's probe
                # proved: root, and a mount namespace to make them in.
                dropped += [
                    c["name"]
                    for c in cases
                    if any(
                        needs_mt(c, mode)
                        for mode in ("table", "passwd", "mqueue", "nfs", "nfs3", "nfsws", "nomounts", "noetc", "names", "namesmulti", "namesnopw",
                                     "ping", "nettables", "pidns", "pidns-outer")
                        + tuple(f"names-{v}" for v in NAMES_VARIANTS)
                        + tuple(f"tz-{v}" for v in TZ_VARIANTS)
                        + WR_MODES
                        + SU_MODES
                    )
                    and c["name"] not in dropped
                ]
            if key == "MTAUTO":
                dropped += [c["name"] for c in cases if needs_mt(c, "autofs") and c["name"] not in dropped]
            cases = [c for c in cases if c["name"] not in dropped]
            if dropped:
                print(
                    f"linux_diff: SKIP ({why}): " + ", ".join(dropped),
                    file=sys.stderr,
                )
        matrix_json = os.path.join(work, "matrix.json")
        with open(matrix_json, "w") as f:
            json.dump({"case": [kit_case(c) for c in cases]}, f, indent=1)
        oracle, rust = args.oracle, args.rust
        fuse = (
            fuse_wrap(work, os.path.join(fuseprobe.cwd, "fuse"))
            if optional["FUSE"][0] is not None
            else None
        )
        nofile = any(
            k in c.get("env", {}) for c in cases for k in ("LSOF_DIFF_NOFILE", "LSOF_DIFF_STACK", "LSOF_DIFF_AS")
        )
        race = optional["WRACE"][0] is not None and any(needs_race(c) for c in cases)
        mt = (
            os.path.join(work, "mt-wrap.sh")
            if any("LSOF_DIFF_MT" in c.get("env", {}) for c in cases)
            else None
        )
        if prefix or fuse or nofile or race or mt:
            oracle = unprivileged_wrapper(
                work, "oracle.sh", os.path.abspath(oracle), prefix or None, fuse,
                race_argv(walkrace, "c") if race else None, mt,
            )
            rust = unprivileged_wrapper(
                work, "rust.sh", os.path.abspath(rust), prefix or None, fuse,
                race_argv(walkrace, "rs") if race else None, mt,
            )
        cmd = [
            sys.executable, KIT_RUNNER,
            "--oracle", oracle,
            "--rust", rust,
            "--matrix", matrix_json,
            "--ledger", args.ledger,
            "--rules", RULES,
        ]
        if args.json:
            cmd.append("--json")
        print(
            f"linux_diff: fixtures A={a.pid} (files, cwd {a.cwd}) B={b.pid} (sockets) "
            f"C={c.pid} D={d.pid} (hostile comms); LC_ALL={LOCALE}"
        )
        print(f"linux_diff: {len(cases)} cases -> {os.path.relpath(KIT_RUNNER, REPO)}")
        # The names modes' name server, for as long as the cases run.
        resolver = NamesResolver()
        if any(c.get("env", {}).get("LSOF_DIFF_MT", "").startswith("names") for c in cases):
            resolver.start()
        # The kit runner hands its own environment to both binaries: with
        # `RES_OPTIONS=attempts:0`, under which glibc's resolver and
        # lsof-rs's ask no name server at all, so a case that prints a
        # socket whose address no hosts file names sends no query anywhere
        # (DIVERGENCES 154). The cases that are about names set it empty,
        # in a `names` mode whose only server is this harness's.
        try:
            p = subprocess.run(cmd, env={**os.environ, **NO_DNS})
            asked_apart = compare_queries(cases, oracle, rust, resolver)
        finally:
            resolver.stop()
        if p.returncode not in (0, 1):
            # The kit runner sys.exit()s with a message on its own infra errors
            # (missing binary, unparseable matrix); those are not verdicts.
            infra(f"kit runner exited {p.returncode}")
        # A fixture that died mid-run makes both binaries find nothing of it,
        # which MATCHes -- and a ledgered divergence then reads as fixed. A
        # slow runner took twelve minutes over a run the fixtures had slept
        # ten for, and 25 ledger entries went stale at once. Not a verdict.
        dead = [
            fx.name
            for fx in fixtures
            if fx.proc is not None and not fx.skipped and fx.proc.poll() is not None
        ]
        if dead:
            infra("fixture(s) died during the run, so their cases compared nothing: " + ", ".join(dead))
        bad = invalid_json_cases(cases, rust)
        for name, why in bad:
            print(f"linux_diff: {name}: lsof-rs printed invalid JSON: {why}")
        return 1 if bad or asked_apart else p.returncode
    finally:
        for fx in fixtures:
            fx.stop()
        uncover(covered)
        if args.keep_fixtures:
            print(f"linux_diff: fixtures kept under {work} " + " ".join(OUTSIDE_WORK))
        else:
            unlock(work)
            shutil.rmtree(work, ignore_errors=True)
            for outside in OUTSIDE_WORK:
                shutil.rmtree(outside, ignore_errors=True)


def kit_case(case: dict) -> dict:
    """`case` as the kit runner reads it: without this harness's own keys
    (`compare_queries`), which it refuses."""
    return {k: v for k, v in case.items() if k != "compare_queries"}


def compare_queries(cases: list, oracle: str, rust: str, resolver: "NamesResolver") -> list:
    """Run each case that sets `compare_queries` once more on each side,
    and compare the names each asked the names modes' server, in order: the
    C's gethostbyaddr() and lsof-rs's must send the same queries (a PTR asked
    twice, or a source asked out of turn, prints the same NAME and shows
    only here; DIVERGENCES 154). The names of those that differ.

    `compare_queries = "retries"` compares the two with each run of one
    name asked again at once taken as one: where DNS comes before the hosts
    file, glibc's `gethostbyaddr()` asks again with its buffer doubled each
    time the hosts file's scan meets a line its buffer cannot hold (the
    fixture's 4,200-byte line: four times, once a run), which lsof-rs does
    not (DIVERGENCES 154, residue; measured)."""
    apart = []
    for c in cases:
        if not c.get("compare_queries"):
            continue
        asked = {}
        for side, binary in (("C", oracle), ("lsof-rs", rust)):
            before = len(resolver.queries())
            try:
                subprocess.run(
                    [binary, *c.get("args", [])], capture_output=True,
                    timeout=c.get("timeout", 60), cwd=c.get("cwd"),
                    env={**os.environ, **NO_DNS, **c.get("env", {})},
                )
            except subprocess.TimeoutExpired:
                pass
            asked[side] = resolver.queries()[before:]
        if c["compare_queries"] == "retries":
            for side in asked:
                asked[side] = [q for i, q in enumerate(asked[side]) if i == 0 or asked[side][i - 1] != q]
        same = asked["C"] == asked["lsof-rs"]
        print(f"[{'QUERIES SAME' if same else 'QUERIES DIFFER':18}] {c['name']} ({len(asked['C'])} queries)")
        if not same:
            print(f"    C       {asked['C']}\n    lsof-rs {asked['lsof-rs']}")
            apart.append(c["name"])
    return apart


def json_lines_of(out: str) -> list:
    """The JSON values a -J/-j run printed: every line but -V's `lsof: …`
    lines, which follow the document on stdout as the C writes them, and -r's
    blank separators."""
    return [json.loads(l) for l in out.split("\n") if l and not l.startswith("lsof: ")]


def invalid_json_cases(cases: list, rust: str) -> list:
    """Run lsof-rs again for every case that asks for JSON, and parse what it
    prints: each -J document and -j line must be one JSON value (DIVERGENCES
    91). The C's need not be: it writes a raw 0xff byte (93)."""
    bad = []
    for c in cases:
        args = c.get("args", [])
        if not ({"-J", "-j"} & set(args)) or c.get("env", {}).get("LSOF_DIFF_MT"):
            continue
        r = subprocess.run(
            [rust, *args], capture_output=True, timeout=c.get("timeout", 60),
            env={**os.environ, **NO_DNS, **c.get("env", {})}, cwd=c.get("cwd"),
        )
        try:
            json_lines_of(r.stdout.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as e:
            bad.append((c["name"], str(e)))
    return bad


def self_test() -> int:
    ok = True

    def check(name: str, cond: bool) -> None:
        nonlocal ok
        print(("PASS  " if cond else "FAIL  ") + name)
        ok = ok and cond

    # `sudo -n` drops RES_OPTIONS from the environment: a wrapper passes it
    # on, set or empty, by `env` (DIVERGENCES 154), checked through a real
    # shell standing in for the binary's environment.
    with tempfile.TemporaryDirectory() as td:
        script = os.path.join(td, "w.sh")
        with open(script, "w") as f:
            f.write(f'#!/bin/sh\nexec env -i {SUDO_KEEPS} env\n')
        for value in ("attempts:0", ""):
            out = subprocess.run(["sh", script], capture_output=True, text=True,
                                 env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "RES_OPTIONS": value}).stdout
            check(f"a wrapper passes RES_OPTIONS={value!r} through sudo", f"RES_OPTIONS={value}\n" in out)
        out = subprocess.run(["sh", script], capture_output=True, text=True,
                             env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")}).stdout
        check("a wrapper sets no RES_OPTIONS that was not set", "RES_OPTIONS" not in out)
        old_root = globals()["root_prefix"]
        try:
            globals()["root_prefix"] = lambda: ["sudo", "-n"]
            wrapper = unprivileged_wrapper(td, "x.sh", "/bin/true", None, "fuse.sh", None, "mt.sh")
        finally:
            globals()["root_prefix"] = old_root
        lines = [l for l in open(wrapper).read().splitlines() if "sudo" in l]
        check("every sudo line of a wrapper passes RES_OPTIONS on",
              len(lines) == 2 and all('RES_OPTIONS+RES_OPTIONS="$RES_OPTIONS"' in l for l in lines))
    check("substitute replaces every token, leaves the rest", substitute("-p {A} -x {B} {A}", {"A": "7", "B": "9"}) == "-p 7 -x 9 7")
    check("substitute is inert without tokens", substitute("-nP", {"A": "7"}) == "-nP")

    with tempfile.TemporaryDirectory() as td:
        tpl = os.path.join(td, "m.toml")
        with open(tpl, "w") as f:
            f.write('[[case]]\nname="x"\nargs=["-a","-p","{A}"]\n[[case]]\nname="y"\nargs=["-p","{B}"]\n')
        cases = render_matrix(tpl, {"A": "11", "B": "22"})
        check("render_matrix substitutes per case", [c["args"] for c in cases] == [["-a", "-p", "11"], ["-p", "22"]])
        check("render_matrix keeps names", [c["name"] for c in cases] == ["x", "y"])
        # Every case compares its whitespace unless it opts out (DIVERGENCES
        # 35): without it a layout regression MATCHes in every case.
        check("render_matrix compares every case's whitespace by default",
              all(c.get("keep_whitespace") is True for c in cases))
        with open(tpl, "w") as f:
            f.write('[[case]]\nname="z"\nargs=[]\nkeep_whitespace=false\n')
        check("render_matrix leaves a case's own keep_whitespace alone",
              render_matrix(tpl, {})[0]["keep_whitespace"] is False)

        # A fixture that really comes up: fd_count sees the expected fds.
        fx = Fixture("t", ["bash", "-c", "exec 3</dev/null && exec sleep 5"], cwd=td, expect_fds=4)
        fx.start()
        check("fixture start waits for the expected fd count", fd_count(fx.pid) >= 4)
        fx.stop()
        check("fixture stop terminates it", fx.proc.poll() is not None)

    # An OPTIONAL fixture that cannot start must raise rather than end the run
    # — and must NOT print `INFRA`, which is this harness's word for "exit 2,
    # something is broken" and made a perfectly green log read as a breakage.
    # The failure path needs its own test because it is the one CI takes: the
    # first version of the handler wrote `except ... as e`, shadowing fixture
    # E and killing the run with UnboundLocalError three lines later, and only
    # running this path with a deliberately broken `unshare` found it.
    opt = Fixture("opt", ["/bin/false"], cwd="/tmp", expect_fds=99, optional=True)
    try:
        opt.start()
        check("optional fixture failure raises", False)
    except FixtureUnavailable as unavailable:
        check("optional fixture raises FixtureUnavailable", "opt" in str(unavailable))
        check("an optional fixture that could not start is marked skipped", opt.skipped)
    finally:
        opt.stop()

        # The hostile comm really reaches the kernel, byte for byte: the
        # symlink route gives a comm equal to the basename, and the kernel
        # escapes only `\n` and `\` in /proc/<pid>/status (`\` -> `\\`).
        for label, comm in [("ascii", HOSTILE_ASCII_COMM), ("utf8", HOSTILE_UTF8_COMM)]:
            check(f"{label} comm fits TASK_COMM_LEN", len(comm.encode("utf-8")) <= 15)
            hs = hostile_sleeper(label, td, comm)
            hs.start()
            with open(f"/proc/{hs.pid}/status", "rb") as f:
                name = f.readline()
            hs.stop()
            expect = b"Name:\t" + comm.encode("utf-8").replace(b"\\", b"\\\\") + b"\n"
            check(f"{label} comm is the fixture's comm", name == expect)

        # Infra paths exit 2, never 0 or 1.
        for label, fn in [
            ("missing binary", lambda: preflight(os.path.join(td, "nope"), "t")),
            ("early-exit fixture", lambda: Fixture("t", ["bash", "-c", "exit 3"], cwd=td, expect_fds=9).start()),
        ]:
            try:
                fn()
                check(f"{label} -> exit 2", False)
            except SystemExit as e:
                check(f"{label} -> exit 2", e.code == EXIT_INFRA)

    # FH's cases are known by their environment, `-i` alone naming no {FUSE}.
    check("a case that sets LSOF_DIFF_FUSE needs fixture FH",
          needs_fuse({"args": ["-i"], "env": {"LSOF_DIFF_FUSE": "--mode hold"}}))
    check("a case that does not, does not", not needs_fuse({"args": ["{FUSE}"]}))
    check("a case that sets LSOF_DIFF_RACE needs fixture WRACE",
          needs_race({"args": [], "env": {"LSOF_DIFF_RACE": "dir-to-link"}}))
    with tempfile.TemporaryDirectory() as td:
        # The FH branch comes first, and the plain one is always last.
        w = unprivileged_wrapper(td, "w.sh", "/bin/true", None, "/x/fuse-wrap.sh")
        with open(w) as f:
            text = f.read()
        check("the wrapper runs an FH case in a private mount namespace",
              "LSOF_DIFF_FUSE" in text and "unshare -m --propagation private" in text)
        check("the wrapper runs any other case directly", text.rstrip().endswith('exec /bin/true "$@"'))
        check("the wrapper sets a case's descriptor limit first",
              text.index("LSOF_DIFF_NOFILE") < text.index("LSOF_DIFF_FUSE"))
        check("the wrapper sets a case's stack limit before it runs anything",
              'ulimit -s "$LSOF_DIFF_STACK"' in text
              and text.index("LSOF_DIFF_STACK") < text.index("LSOF_DIFF_FUSE"))
        link = os.path.join(td, "w.sh.as", "lsof-as")
        check("the wrapper runs an LSOF_DIFF_AS case through a link named lsof-as",
              f'if [ -n "$LSOF_DIFF_AS" ]; then exec {link} "$@"; fi' in text
              and os.readlink(link) == "/bin/true")
        w = unprivileged_wrapper(td, "r.sh", "/bin/true", None, None, ["race.py", "--side", "rs"])
        with open(w) as f:
            text = f.read()
        check("the wrapper runs a WRACE case through the swapper, this side's",
              'exec race.py --side rs "$LSOF_DIFF_RACE" /bin/true "$@"' in text)
        # The swapper times its swap from strace's stamp of the delayed call,
        # never from when it saw the stop: one that saw it late (a loaded
        # host, a stall) raced nothing, and must say so rather than pass.
        spec = importlib.util.spec_from_file_location("walk_race", WALK_RACE)
        wr = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(wr)
        log = os.path.join(td, "trace")
        with open(log, "w") as f:
            f.write('7 100.250000 openat(AT_FDCWD, "/v/x", O_PATH) = 3\n'
                    '7 101.500000 openat(AT_FDCWD, "/v/x", O_PATH) = 3 (DELAYED)\n')
        check("the swapper takes a delay_exit stamp from the (DELAYED) line",
              wr.delay_began(log, "/v/x", "exit", "openat") == 101.5)
        with open(log, "w") as f:
            f.write('7 100.250000 newfstatat(AT_FDCWD, "/v/x", ')
        check("the swapper takes a delay_enter stamp from the call it has begun",
              wr.delay_began(log, "/v/x", "enter", "newfstatat") == 100.25)
        check("...and none from a call on another path",
              wr.delay_began(log, "/v/y", "enter", "newfstatat") is None)
        check("a swap early in the delay raced", wr.missed(100.0, 100.4, 3.0) is None)
        check("a swap late in the delay did not", wr.missed(100.0, 102.2, 3.0) is not None)
        check("a swap after the delay did not", wr.missed(100.0, 103.6, 3.0) is not None)
        wrap = fuse_wrap(td, os.path.join(td, "fuse"))
        with open(wrap) as f:
            text = f.read()
        check("the FH script takes the server down after the binary",
              text.index('"$@"') < text.rindex("kill $srv"))
        w = unprivileged_wrapper(td, "m.sh", "/bin/true", None, None, None, "/x/mt-wrap.sh")
        with open(w) as f:
            text = f.read()
        check("the wrapper runs an MT case in a private mount namespace",
              "LSOF_DIFF_MT" in text and "unshare -m --propagation private sh /x/mt-wrap.sh" in text)
        wrap = mt_wrap(td, os.path.join(td, "mt"))
        with open(wrap) as f:
            text = f.read()
        # The `passwd` mode runs its binary first, in a branch of its own;
        # every other mode runs it at the last `"$@"`.
        check("the MT script mounts before the binary and unmounts after it",
              text.index("mount -t tmpfs lsof-rs-mt") < text.rindex('"$@"') < text.rindex('umount -l "$B"'))
        su_branch = text.split('if [ "${mode#su-}" != "$mode" ]; then', 1)[-1].split("\nfi\n", 1)[0]
        check("the MT su modes are each a branch of the script, before the table's mounts",
              all(any(spelt in su_branch for spelt in (f"    {m[3:]})", f"    {m[3:]}|", f"|{m[3:]})"))
                  for m in SU_MODES)
              and text.index('if [ "${mode#su-}"') < text.index("mount -t tmpfs lsof-rs-mt"))
        check("...su-fd9 hands descriptor 9 down on the case's first argument, and takes it off",
              'fd9) f=$1; shift; exec "$bin" "$@" 9<"$f"' in su_branch)
        check("...su-nofile3 closes stdin before the limit, and execs",
              'nofile3) exec <&-; ulimit -n 3 || exit 2; exec "$bin" "$@" ;;' in su_branch)
        check("...and every su mode ends in an exec, so that no shell is left holding what it handed down",
              all(line.rstrip().endswith(";;") and "exec " in line.rsplit(";", 3)[-3]
                  for line in su_branch.splitlines() if line.rstrip().endswith(";;") and "*) nosu" not in line))
        check("...su-ronull and su-ruid change user by number, and a mode that cannot be set up is no result",
              "--reuid 65534 --regid 65534 --clear-groups" in su_branch and 'setpriv "--$su" 65534' in su_branch
              and "no MT su $su ($$)" in su_branch and "chmod 0444 /dev/null" in su_branch
              and "chmod 0600" in su_branch)
        check("...su-self runs the binary as pid 1 with stdin and stderr closed and 9 handed down",
              "unshare -p -f --mount-proc sh -c 'exec \"$0\" \"$@\" 9</dev/null <&- 2>&-'" in su_branch)
        check("...su-null puts what the case names where /dev/null should be, and a shape it does not know is no result",
              all(f'[ "$shape" = {k} ]' in su_branch for k in ("fifo", "dir", "dangling", "loop", "sock"))
              and "mkfifo -m 666 /dev/null" in su_branch and "ln -s /dev/null /dev/null" in su_branch
              and "else nosu; fi" in su_branch)
        check("...su-fifomounts runs nothing but the binary once the FIFO is there",
              'mkfifo /proc/mounts || nosu; ulimit -v 2097152; exec "$bin" "$@" ;;' in su_branch)
        check("...su-noroot's root is a tmpfs its user may search and not open, and its shell is pid 1",
              "-o mode=0711" in su_branch and 'exec unshare -p -f sh "$B/b/run" "$B" "$@" ;;' in su_branch
              and "--reuid 65534 --regid 65534 --clear-groups /bin/sh -c" in SU_NOROOT
              and '/b/lsof "$@" -p $$ 2> /tmp/err' in SU_NOROOT_INNER and "exit $rc" in SU_NOROOT_INNER)
        check("...su-self-pipe and su-self-sock hand a FIFO's read end and a socket down on 9, and nothing else",
              '9<\"$f\" 8>&-' in su_branch.replace('"', '\\"') or '9<"$f" 8>&-' in su_branch)
        check("...and the socket is put on 9 by the process the binary replaces",
              "os.dup2(s.fileno(),9,inheritable=True)" in SU_SELF_SOCK and "os.execv(sys.argv[1],sys.argv[1:])" in SU_SELF_SOCK)
        tz_branch = text.split('if [ "${mode#tz-}" != "$mode" ]; then', 1)[-1].split("\nfi\n", 1)[0]
        check("the MT tz modes end their binary with the shell the runner kills",
              'setpriv --pdeathsig KILL -- "$@"' in tz_branch)
        check("the MT script fails a run that triggered the automount",
              "rc=3" in text and text.rindex('"$@"') < text.index("auto.state\" 2>/dev/null"))
        check("the MT passwd mode binds its password file before its binary",
              text.index("/etc/passwd") < text.index('"$@"') < text.index("mount -t tmpfs lsof-rs-mt"))
        check("...which holds the host's accounts and fixture W's",
              open(os.path.join(td, "passwd-mt"), encoding="utf-8", errors="surrogateescape").read().endswith(PASSWD_EXTRA)
              and "\nroot:" in "\n" + open(os.path.join(td, "passwd-mt"), encoding="utf-8", errors="surrogateescape").read())
        names_branch = text.split('if [ "$mode" = names ]', 1)[-1].split("\nfi\n", 1)[0]
        check("the MT names modes put their files in a tmpfs over /etc before the binary",
              '|| [ "$mode" = namesmulti ] || [ "$mode" = namesnopw ] || [ "${mode#names-}" != "$mode" ]; then' in text
              and names_branch.index("mount -t tmpfs lsof-rs-names /etc")
              < names_branch.index('cat "$N/$f" > "/etc/$f"') < names_branch.index('"$@"')
              and all(f in names_branch for f in ("passwd", "hosts", "services", "nsswitch.conf", "resolv.conf"))
              and "no MT names ($$)" in names_branch)
        check("...multi on in host.conf for namesmulti alone",
              names_branch.index('"$mode" = namesmulti') < names_branch.index("host.conf.multi")
              < names_branch.index('else cat "$N/host.conf"')
              and open(os.path.join(td, "names", "host.conf")).read() == "multi off\n"
              and open(os.path.join(td, "names", "host.conf.multi")).read() == "multi on\n")
        check("...a hosts file that names fixture B's address, and no name server that answers",
              "127.0.0.1 localhost\n" in NAMES_HOSTS and "\n::1 r38six\n" in NAMES_HOSTS
              and NAMES_HOSTS.index("127.0.0.9 r38multi") < NAMES_HOSTS.index("127.0.0.1 r38multi")
              and open(os.path.join(td, "names", "hosts")).read() == NAMES_HOSTS
              and open(os.path.join(td, "names", "resolv.conf")).read().startswith(f"nameserver {NAMES_RESOLVER}\n")
              and NAMES_RESOLVER.startswith("127.") and NAMES_RESOLVER not in ("127.0.0.1", "127.0.0.53")
              and "hosts: files dns\n" in open(os.path.join(td, "names", "nsswitch.conf")).read()
              and "\nroot:" in "\n" + open(os.path.join(td, "names", "passwd")).read())
        check("...and for namesnopw an nsswitch.conf that names no password file",
              names_branch.index('cat "$N/$f" > "/etc/$f"')
              < names_branch.index('"$mode" = namesnopw ]; then echo "passwd: sss" > /etc/nsswitch.conf')
              < names_branch.index('"$@"'))
        check("...a variant's files over those, after them and before the binary",
              names_branch.index('echo "passwd: sss" > /etc/nsswitch.conf')
              < names_branch.index('cat "$N/$f.$v" > "/etc/$f"') < names_branch.index('"$@"')
              and names_branch.index('rm -f "/etc/$f"') < names_branch.index('"$@"')
              and "no MT names variant $v ($$)" in names_branch)
        check("...each variant's files written, and the absent ones marked",
              os.path.exists(os.path.join(td, "names", "nsswitch.conf.nonss.absent"))
              and open(os.path.join(td, "names", "nsswitch.conf.broken")).read().endswith("services: files [\n")
              and not open(os.path.join(td, "names", "nsswitch.conf.nonewline")).read().endswith("\n")
              and open(os.path.join(td, "names", "passwd.compat"), encoding="utf-8",
                       errors="surrogateescape").read().startswith("-root::::::\nroot:")
              and all(set(files) <= set(NAMES_FILES) for files in NAMES_VARIANTS.values()))
        # The name server refuses a query: the same id and question, a
        # response, RCODE 5, no records; and what is no query gets nothing.
        query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03abc\x00\x00\x1c\x00\x01"
        refused = NamesResolver.refusal(query)
        check("the names modes' name server refuses a query",
              refused == b"\x12\x34\x81\x05\x00\x01" + b"\0" * 6 + query[12:]
              and NamesResolver.refusal(b"\x12\x34") is None)
        ptr = (b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
               b"\x011\x010\x0253\x03127\x07in-addr\x04arpa\x00\x00\x0c\x00\x01")
        answered = NamesResolver.answer(ptr)
        nx = NamesResolver.answer(ptr.replace(b"\x011\x010", b"\x012\x010"))
        silent = NamesResolver.answer(ptr.replace(b"\x011\x010", b"\x013\x010"))
        check("...and answers fixture NS's PTR names, each its way",
              answered is not None and answered.endswith(NAMES_PTR["1.0.53.127.in-addr.arpa"])
              and answered[2:4] == b"\x81\x80" and answered[6:8] == b"\0\x01"
              and nx is not None and nx[3] == 0x83 and silent is None
              and NamesResolver.answer(query) == refused)
        txt = (b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
               b"\x0565010\x03uid\x02ns\x07lsof-rs\x04test\x00\x00\x10\x00\x01")
        hs = NamesResolver.answer(txt)
        check("...and the Hesiod account's TXT names, and no other TXT query",
              hs is not None and hs.endswith(bytes([len(NAMES_TXT["65010.uid.ns.lsof-rs.test"])])
                                           + NAMES_TXT["65010.uid.ns.lsof-rs.test"])
              and hs[2:4] == b"\x81\x80" and hs[6:8] == b"\0\x01"
              and NamesResolver.answer(txt[:-1] + b"\x04") == NamesResolver.refusal(txt[:-1] + b"\x04")
              and NamesResolver.answer(txt.replace(b"65010", b"65011")) == NamesResolver.refusal(txt.replace(b"65010", b"65011"))
              and open(os.path.join(td, "names", "hesiod.conf.hesiod")).read() == "lhs=.ns\nrhs=.lsof-rs.test\n")
        once = (b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
                b"\x06hsonce\x06passwd\x02ns\x07lsof-rs\x04test\x00\x00\x10\x00\x01")
        first, second, third = (NamesResolver.answer(once, n) for n in range(3))
        check("...and the account found at every other lookup, at the first and the third",
              first is not None and first.endswith(NAMES_TXT["hsonce.passwd.ns.lsof-rs.test"])
              and first == third and second == NamesResolver.refusal(once)
              and NamesResolver.qtype(once) == b"\0\x10\0\x01" and NamesResolver.qtype(txt[:-1] + b"\x04") == b"\0\x10\0\x04")
        write_names_services(td, "4001", "4002")
        services = open(os.path.join(td, "names", "services")).read()
        check("...and a services file of fixture B's two ports",
              "r38tcp\t4001/tcp\tr38alias" in services and "r38udp 4002/udp\n" in services
              and "r38both 4001/tcp\nr38both 4002/udp\n" in services and "r38hex 0x50/tcp\n" in services)
        nfs_text = open(mt_wrap(td, os.path.join(td, "mt"), "/x/nfs")).read()
        nfs_branch = nfs_text.split('if [ "$mode" = nfs ]', 1)[-1].split("\nfi\n", 1)[0]
        check("the MT nfs mode lists the NFS mount on fixture NFS's directory",
              "srv:/export /x/nfs nfs4 rw,relatime 0 0" in nfs_branch
              and "cat /proc/self/mounts" in nfs_branch)
        check("...binds it over the /proc/mounts link itself, before its binary, and mounts no table",
              nfs_branch.index("O_NOFOLLOW") < nfs_branch.index('"$@"')
              and "mount -t tmpfs" not in nfs_branch and "O_PATH" in NFS_BIND
              and "'/proc/mounts'" in NFS_BIND)
        check("...and a table that cannot be bound is no result",
              "no MT nfs ($$)" in nfs_branch)
        nfs3 = nfs_branch.split('if [ "$mode" = nfs3 ]', 1)[-1].split("\n    fi\n", 1)[0]
        check("the MT nfs3 mode lists three more NFS mounts on that device, after the first",
              'if [ "$mode" = nfs ] || [ "$mode" = nfs3 ]' in nfs_text
              and "srv:/sub /x/nfs/sub nfs4" in nfs3 and "srv:/two /x/nfs2 nfs4" in nfs3
              and "srv:/zz /x/nfs2/zz nfs4" in nfs3
              and nfs_branch.index("srv:/export") < nfs_branch.index("srv:/sub")
              and nfs_branch.index("srv:/zz") < nfs_branch.index('"$@"'))
        ws = nfs_branch.split('if [ "$mode" = nfsws ]', 1)[-1].split("\n    else\n", 1)[0]
        check("the MT nfsws mode lists the NFS mount with tabs, runs of spaces and leading whitespace",
              '[ "$mode" = nfsws ]; then' in nfs_text and "printf" in ws and "/x/nfs" in ws
              and NFS_WS_LINE.startswith(" \t") and "\t\t" in NFS_WS_LINE and "  " in NFS_WS_LINE
              and NFS_WS_LINE.endswith("\\n") and "%s" in NFS_WS_LINE
              and nfs_branch.index("nfsws") < nfs_branch.index('"$@"'))
        nomounts = nfs_text.split('if [ "$mode" = nomounts ]', 1)[-1].split("\nfi\n", 1)[0]
        check("the MT nomounts mode mounts a procfs with no /proc/mounts before its binary",
              nomounts.index("subset=pid") < nomounts.index('"$@"')
              and "no MT nomounts ($$)" in nomounts
              and "mount -t tmpfs" not in nomounts)
        check("the MT mqueue mode mounts the queues under the table's base",
              text.index("mount -t tmpfs lsof-rs-mt") < text.index("mount -t mqueue")
              < text.rindex('"$@"'))
        check("the AUTOFS daemon is given a lifetime of its own",
              "--lifetime" in text.split("autofs_hold.py", 1)[-1].split("\n", 1)[0])
        # ...which ends it, says so, and answers what waits on the mount, so
        # a case that timed out leaves no namespace behind (root only).
        why = mt_unavailable()
        if why is None:
            with open("/proc/filesystems") as f:
                if not any(line.split()[-1:] == ["autofs"] for line in f):
                    why = "no autofs in this kernel"
        if why is None:
            base = os.path.join(td, "afs")
            os.makedirs(base)
            b = shlex.quote(base)
            script = (
                "cd /\n"
                f"mount -t tmpfs lsof-rs-afs-life {b} || exit 2\n"
                f"mkdir {b}/auto\n"
                f"setsid {shlex.quote(sys.executable)} -I {shlex.quote(AUTOFS_HOLD)} "
                f"{b}/auto {b}/ready {b}/state --lifetime 1 </dev/null >/dev/null 2>&1 &\n"
                "i=0\n"
                f"while [ ! -s {b}/ready ]; do i=$((i+1)); [ $i -gt 200 ] && exit 2; sleep 0.05; done\n"
                f"hp=$(cat {b}/ready)\n"
                # A lookup under a direct mount triggers it, and waits.
                f"timeout 10 ls {b}/auto/x >/dev/null 2>&1; echo \"waiter=$?\"\n"
                "i=0\n"
                "while kill -0 $hp 2>/dev/null && [ $i -lt 50 ]; do i=$((i+1)); sleep 0.1; done\n"
                "if kill -0 $hp 2>/dev/null; then echo daemon=alive; kill $hp; else echo daemon=gone; fi\n"
                f"echo \"state=$(cat {b}/state)\"\n"
                f"umount -l {b}\n"
            )
            r = subprocess.run(
                [*(root_prefix() or []), "unshare", "-m", "--propagation", "private", "sh", "-c", script],
                capture_output=True, text=True, timeout=60,
            )
            got = dict(line.split("=", 1) for line in r.stdout.split() if "=" in line)
            check("the AUTOFS daemon ends at its lifetime, saying `timeout`",
                  got.get("daemon") == "gone" and got.get("state") == "timeout")
            check("...and what waited on its mount is answered, not left waiting",
                  got.get("waiter") not in (None, "0", "124"))
        else:
            print(f"SKIP  the AUTOFS daemon's lifetime ({why})")
    # The modes that mount nothing (DIVERGENCES 159, 164, 166).
    with tempfile.TemporaryDirectory() as td:
        text = open(mt_wrap(td, os.path.join(td, "mt"))).read()
        branch = lambda mode: text.split(f'if [ "$mode" = {mode} ]; then', 1)[-1].split("\nfi\n", 1)[0]
        ping = branch("ping")
        check("the MT ping mode runs its binary in fixture PING's network namespace",
              os.path.join(td, "ping", "pid") in ping and 'exec nsenter --net="/proc/$P/ns/net" "$@"' in ping
              and "no MT ping ($$)" in ping and ping.index("no MT ping") < ping.index("nsenter"))
        check("the MT pidns mode runs its binary as PID 1 with a procfs of its own, and passes its status on",
              'unshare -n -p -f --mount-proc "$@"\n    exit $?' in branch("pidns"))
        tables = branch("nettables")
        check("the MT nettables mode puts its binary in the place of the process whose net it covers",
              'net "/proc/$$/net" ||' in tables and '    exec "$@"' in tables)
        outer = branch("pidns-outer")
        check("the MT pidns-outer mode keeps the host's /proc",
              'unshare -p -f "$@"\n    exit $?' in outer and "--mount-proc" not in outer)
    check("the multibyte comms fit TASK_COMM_LEN and hold a character of several bytes",
          all(len(c.encode()) <= 15 and len(c.encode()) > len(c) for c in MULTIBYTE_COMMS.values()))
    check("the exclusion comms fit TASK_COMM_LEN and share the prefix their cases name",
          all(len(c) <= 15 and c.startswith("lsofrsx-") for c in EXCLUSION_COMMS.values())
          and len(set(EXCLUSION_COMMS.values())) == 2)
    # Fixture AUD really holds what its cases name: a case over a fixture
    # that is not what it says compares nothing (LESSONS #6).
    with tempfile.TemporaryDirectory() as td:
        aud = audit_holder(td)
        aud.start()
        ready = os.path.join(aud.cwd, "ready")
        deadline = time.monotonic() + 10.0
        while not os.path.exists(ready) and time.monotonic() < deadline and aud.proc.poll() is None:
            time.sleep(0.02)
        up = os.path.exists(ready)
        check("fixture AUD comes up", up)
        if up:
            link = lambda fd: os.readlink(f"/proc/{aud.pid}/fd/{fd}")
            info = lambda fd: open(f"/proc/{aud.pid}/fdinfo/{fd}").read()
            field = lambda fd, key: [l.split()[1] for l in info(fd).splitlines() if l.split()[:1] == [key]]
            check("AUD's fds 20 and 21 are namespace files", re.fullmatch(r"net:\[\d+\]", link(20)) is not None
                  and re.fullmatch(r"mnt:\[\d+\]", link(21)) is not None)
            check("AUD's fd 22 is a pidfd of a reaped process, 23 of itself",
                  field(22, "Pid:") == ["-1"] and field(23, "Pid:") == [str(aud.pid)])
            check("AUD's fd 24 is at a negative position, 25 at -1",
                  field(24, "pos:") == [str(-0xa00000)] and field(25, "pos:") == ["-1"])
            with open("/proc/locks") as f:
                locked = {l.split()[5] for l in f if l.split()[4:5] == [str(aud.pid)]}
            inode = lambda fd: os.stat(f"/proc/{aud.pid}/fd/{fd}").st_ino
            check("AUD's fds 26 to 29 are each under a flock",
                  all(any(k.endswith(f":{inode(fd)}") for k in locked) for fd in (26, 27, 28, 29)))
            try:
                link(30)
                long_link = False
            except OSError as e:
                long_link = e.errno == 36  # ENAMETOOLONG
            check("AUD's fd 30 is a link too long to read, with an fdinfo that reads",
                  long_link and field(30, "pos:") == ["0"])
            check("AUD's fds 40, 41 and 42 are eventpolls watching 31, 32 and 33",
                  [len(field(fd, "tfd:")) for fd in (40, 41, 42)] == [31, 32, 33])
            comms = set()
            for tid in os.listdir(f"/proc/{aud.pid}/task"):
                with open(f"/proc/{aud.pid}/task/{tid}/comm", "rb") as f:
                    comms.add(f.read().rstrip(b"\n"))
            check("AUD has a thread named with a character of two bytes", "é".encode() in comms)
        aud.stop()
    check("a case that sets LSOF_DIFF_MT table needs fixture MT",
          needs_mt({"args": ["-V", "+f", "--", "src_dup_top"], "env": {"LSOF_DIFF_MT": "table"}}, "table"))
    check("...and not AUTOFS", not needs_mt({"env": {"LSOF_DIFF_MT": "table"}}, "autofs"))
    # Each of these makes the wrapper `exec`, so a case that set two would
    # run under the first alone and say nothing of the second.
    try:
        import tomllib
        with open(os.path.join(HERE, "linux-matrix.toml"), "rb") as f:
            matrix = tomllib.load(f).get("case", [])
        two = [c["name"] for c in matrix if sum(k in c.get("env", {}) for k in EXEC_ENVS) > 1]
        check("no case sets two of " + ", ".join(EXEC_ENVS) + (f": {two}" if two else ""), not two)
    except ImportError:
        check("tomllib to read the matrix (Python 3.11+)", False)

    check("json_lines_of skips -V's lines and -r's blanks",
          json_lines_of('{"a":1}\nlsof: process ID not located: 9\n\n{"b":2}\n') == [{"a": 1}, {"b": 2}])
    try:
        json_lines_of('{"a":"\xff"\n')
        check("json_lines_of refuses what is not JSON", False)
    except ValueError:
        check("json_lines_of refuses what is not JSON", True)
    # The rules file is the kit's defaults plus the lsof_version rule, so a
    # kit update to the defaults fails here instead of silently changing every
    # comparison.
    dumped = subprocess.run(
        [sys.executable, KIT_NORMALIZE, "--dump-default-rules"],
        capture_output=True, text=True, timeout=60,
    )
    with open(RULES) as f:
        rules = json.load(f)
    version_rule = {
        "name": "lsof-version",
        "regex": '"lsof_version":"[^"]*"',
        "replacement": '"lsof_version":"<V>"',
    }
    check("linux-rules.json is the kit's default rules, lsof_version and the usage rules",
          dumped.returncode == 0 and rules == json.loads(dumped.stdout) + [version_rule] + USAGE_RULES + [MKTIME_RULE])
    # The usage rules: the C's usage block and lsof-rs's one line come out
    # as the same one line, so that a case can compare the message before
    # it (DIVERGENCES 114 is the usage text itself); and nothing else does.
    spec = importlib.util.spec_from_file_location("kit_normalize", KIT_NORMALIZE)
    kn = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(kn)
    compiled = kn.load_rules(RULES)
    norm = lambda text: kn.normalize_text(text, rules=compiled, strip_blank=True)
    c_usage = (
        "lsof: unknown host name (x) in: -i @x\n"
        "lsof 4.99.6\n"
        " latest revision: https://github.com/lsof-org/lsof\n"
        " latest FAQ: https://github.com/lsof-org/lsof/blob/master/00FAQ\n"
        " latest (non-formatted) man page: https://github.com/lsof-org/lsof/blob/master/Lsof.8\n"
        " usage: [-?abhHKlnNoOPRtUvVX] [+|-c c] [+|-d s] [+D D] [+|-E] [+|-e s] [+|-f[gG]]\n"
        " [-F [f]] [-g [s]] [-i [i]] [+|-L [l]] [+m [m]] [-o [o]] [-p s]\n"
        " [+|-r [t]] [-s [p:s]] [-S [t]] [-T [t]] [-u s] [+|-w] [-x [fl]] [--] [names]\n"
        "Use the ``-h'' option to get more help information.\n"
    )
    rs_usage = "lsof: unknown host name (x) in: -i @x\nTry 'lsof -h' for usage.\n"
    check("the usage rules make the C's usage block and lsof-rs's line one",
          norm(c_usage) == norm(rs_usage) == "lsof: unknown host name (x) in: -i @x\n<USAGE>\n")
    check("...a wrong message before it is still a difference",
          norm(c_usage) != norm(rs_usage.replace("unknown host", "unknown  hostess")))
    check("...and a usage missing on one side is one too",
          norm(c_usage) != norm("lsof: unknown host name (x) in: -i @x\n"))
    check("...and they touch no other line",
          norm("lsof 4.99.6 x\nlsof  1\n usage\nTry 'lsof -h' for usage. \nUse the -h option\n")
          == "lsof 4.99.6 x\nlsof 1\n usage\nTry 'lsof -h' for usage.\nUse the -h option\n")
    print("\nself-test:", "OK" if ok else "FAILED")
    return 0 if ok else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--oracle", help="the C lsof built from this tree")
    ap.add_argument("--rust", help="lsof-rs binary under test")
    ap.add_argument("--matrix", default=os.path.join(HERE, "linux-matrix.toml"))
    ap.add_argument("--ledger", default=os.path.join(HERE, "..", "DIVERGENCES.md"))
    ap.add_argument("--keep-fixtures", action="store_true")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args(argv)
    if a.self_test:
        return self_test()
    if not (a.oracle and a.rust):
        ap.error("--oracle and --rust are required (or --self-test)")
    if sys.platform != "linux":
        infra("this differential needs Linux (/proc and the C oracle)")
    return run(a)


if __name__ == "__main__":
    sys.exit(main())
