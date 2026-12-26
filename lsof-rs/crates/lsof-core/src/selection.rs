//! The selection / filtering engine — the portable equivalent of the option
//! handling in lsof's `src/arg.c` + `src/main.c`.
//!
//! lsof's selection rule, which this reproduces exactly, is a set membership
//! test rather than a chain of filters (`lib/proc.c:is_file_sel`, seven lines
//! that decide everything):
//!
//! * Each **list option** is a *kind* of selector ([`SelKinds`], the C's `SEL*`
//!   bits). [`Selection::specified`] is the set of kinds this run gave — the
//!   C's `Selflags`.
//! * Every file accumulates the set of kinds *it* matched. A file starts with
//!   the set its **process** matched (`lib/proc.c:178`, `Lf->sf = Lp->sf`) and
//!   then ORs in the file-level kinds it matches itself.
//! * With no `-a`, a file is listed when that set is **non-empty** — matching
//!   any one specified selector is enough. This is lsof's documented
//!   OR-by-default ("list options that are specifically stated are ORed").
//! * With `-a`, the set must **contain every specified kind**.
//! * With no selectors at all, everything is listed (the C's `AllProc`).
//!
//! The consequence that surprises everyone, verified against the C: without
//! `-a`, `lsof -d ^mem -p PID` lists the whole host, *including* that PID's
//! `mem` rows — they inherit the PID kind from their process even though the
//! fd selector excluded them. Adding `-a` gives the intersection everyone
//! expected. lsof-rs got this wrong until it was measured (DIVERGENCES.md #4).
//!
//! `-s` is deliberately **not** a list option: the C has no `SEL*` bit for
//! socket state, so it can only veto a row, never select one. Same for the
//! `-s` exclusion form, which is the C's `SELEXCLF` — an absolute veto that
//! outranks the OR.

use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};

use crate::backend::MountEntry;
use crate::model::{tcp_state_table, FdType, FileType, OpenFile, Process, Protocol, TcpState};

/// A set of selector *kinds* — lsof's "list options", the ones that take part
/// in its OR-by-default / `-a`-ANDs rule. Mirrors the C's `SEL*` bits and their
/// `SELPROC` / `SELFILE` / `SELNW` groupings (`lib/common.h:536-580`).
///
/// A tiny hand-rolled bitset rather than a dependency: `lsof-core` is zero-dep
/// by policy, and this needs six operations.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SelKinds(u16);

impl SelKinds {
    /// No kinds — the C's `Selflags == 0` (before it defaults to `SelAll`).
    pub const NONE: Self = Self(0);
    /// `-p`, the C's `SELPID`.
    pub const PID: Self = Self(1 << 0);
    /// `-u`, the C's `SELUID`.
    pub const UID: Self = Self(1 << 1);
    /// `-c`, the C's `SELCMD`.
    pub const CMD: Self = Self(1 << 2);
    /// `-g`, the C's `SELPGID`.
    pub const PGID: Self = Self(1 << 3);
    /// `-d`, the C's `SELFD`.
    pub const FD: Self = Self(1 << 4);
    /// `-i`, the C's `SELNET`.
    pub const NET: Self = Self(1 << 5);
    /// `-U`, the C's `SELUNX`.
    pub const UNX: Self = Self(1 << 6);
    /// A path / `+d` / `+D` argument, the C's `SELNM`.
    pub const NM: Self = Self(1 << 7);
    /// `+L`, the C's `SELNLINK`.
    pub const NLINK: Self = Self(1 << 8);
    /// `-K`, the C's `SELTASK`. A task entry has it, and so does a Windows
    /// thread row. Under `-a` it is required like any other kind, and the
    /// process's own entry has it only when the process has tasks of its own
    /// (`dproc.c`: `Fand && ht && pidts`): so `lsof -K -a -p N` lists a
    /// multi-threaded N with its tasks and a single-threaded N not at all,
    /// both measured (DIVERGENCES 33). See `Selection::entry_kinds`.
    pub const TASK: Self = Self(1 << 9);
    /// `-N`, the C's `SELNFS`.
    pub const NFS: Self = Self(1 << 10);
    /// An `-i` address specification (`-iTCP`, `-i:80`), the C's `SELNA` —
    /// a kind of its own, apart from [`SelKinds::NET`] (a bare `-i`). Under
    /// `-a` the two are separate requirements: `lsof -a -p P -i -i:9` lists
    /// only P's Internet files on port 9, measured, where one shared kind
    /// listed every Internet file of P.
    pub const NA: Self = Self(1 << 11);

    /// The process selecters — the C's `SELPROC`. A file inherits these from
    /// its process; the rest it must match itself.
    pub const PROC: Self = Self(Self::PID.0 | Self::UID.0 | Self::CMD.0 | Self::PGID.0);
    /// The file and network selecters — the C's `SELFILE | SELNW`.
    ///
    /// This mask is what decides that a process with no surviving rows is not
    /// a result. Leaving a file-level kind out of it is silent: `-N` selected
    /// correctly and still printed a bare `unk unknown` line for every process
    /// on the host, because the emptiness rule did not know `-N` was a file
    /// selecter. Any new kind added below belongs here too.
    pub const FILE: Self = Self(
        Self::FD.0
            | Self::NET.0
            | Self::NA.0
            | Self::UNX.0
            | Self::NM.0
            | Self::NLINK.0
            | Self::NFS.0,
    );

    /// No selector of any kind — the run selects everything (`AllProc`).
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
    /// Every kind in `other` is present. The `-a` test.
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
    /// At least one kind in `other` is present.
    pub const fn intersects(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }
    /// The kinds present in both.
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }
    /// The kinds present in either.
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
    /// This set with `other`'s kinds removed.
    pub const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }
    /// How many kinds are present.
    pub const fn count(self) -> u32 {
        self.0.count_ones()
    }
    fn insert(&mut self, other: Self) {
        self.0 |= other.0;
    }
}

/// Parsed `-i` Internet filter.
/// Everything `-i` asked for — which is two different kinds of thing, and
/// the C keeps them apart (`main.c`, `arg.c`):
///
/// * a bare `-i`, `-i4` or `-i6` selects **every** Internet file (of one IP
///   version, or both). It is one search item, `Fnet`: the run exits 1 unless
///   such a file is *listed*, and `-V` says `no Internet files located`.
/// * each address specification — `-iTCP`, `-i:80`, `-i@10.0.0.1:22` — is
///   its **own** search item, `Nwad`, ORed with the others: `-V` names the
///   one nobody matched (`Internet address not located: :80`).
///
/// lsof-rs had one set of fields that every `-i` overwrote, so
/// `lsof -i :80 -i :443` selected port 443 alone, and every unmatched spec
/// was reported as `no Internet files located`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InetFilter {
    /// `-i` was given in any form.
    pub enabled: bool,
    /// A bare `-i`, `-i4` or `-i6` was given — the C's `Fnet`.
    pub all: bool,
    /// Which IP version the bare form selects — the C's `FnetTy`: `Some(4)`,
    /// `Some(6)`, or `None` for both. See [`InetFilter::add_all`] for how
    /// repeated forms combine.
    pub all_family: Option<u8>,
    /// The address specifications, in the order given.
    pub specs: Vec<InetSpec>,
}

/// One `-i` address specification: `[46][proto][@host][:ports]`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InetSpec {
    /// The specification as given, for `-V`.
    pub text: String,
    /// Restrict to one protocol.
    pub proto: Option<Protocol>,
    /// Restrict to IP version `4` or `6`.
    pub family: Option<u8>,
    /// Restrict to these port ranges (inclusive), local or remote; empty is
    /// any port. `:22,80` and `:1-1024` are both lists of ranges here, as in
    /// the C's `sport`/`eport`. Wider than a port, as the C's `int`s are: it
    /// takes `:99999` and `:1-65536`, and a range above 65535 matches nothing
    /// (measured). Where the C's `int` wraps (`:4294967376` is port 80) the
    /// value saturates here instead, and matches nothing (DIVERGENCES 121).
    pub ports: Vec<(u32, u32)>,
    /// Restrict to this address, local or remote. The C compares the address
    /// bytes, so this is an exact comparison — never a substring match, which
    /// let `@127.0.0.1` match `127.0.0.10`.
    pub host: Option<std::net::IpAddr>,
}

impl InetFilter {
    /// True when a requested protocol is only visible through the ETW AFD
    /// capture — RAW and ICMP have no IP Helper table — so `-iRAW`/`-iICMP`
    /// must imply the (Administrator-only) capture the way `-U` does, or the
    /// filter would silently match nothing. Those two only: UDP-Lite, the
    /// C's third `-i` protocol, is a table Linux reads and no ETW family.
    pub fn needs_etw(&self) -> bool {
        self.specs
            .iter()
            .any(|s| matches!(s.proto, Some(Protocol::Other("ICMP" | "RAW"))))
    }

    /// A bare `-i` (`family` `None`), `-i4` or `-i6`. The C's rule for
    /// combining them (`arg.c`, `enter_network_address()`), which is not
    /// symmetric: a bare `-i` resets to both versions, while a `-i4` or `-i6`
    /// after it narrows to that version, and two different versions widen
    /// back to both. So `-i4 -i6` and `-i4 -i` select both, `-i -i4` IPv4.
    pub fn add_all(&mut self, family: Option<u8>) {
        self.enabled = true;
        match family {
            None => self.all_family = None,
            Some(ft) if !self.all => self.all_family = Some(ft),
            Some(ft) => match self.all_family {
                Some(cur) if cur != ft => self.all_family = None,
                Some(_) => {}
                None => self.all_family = Some(ft),
            },
        }
        self.all = true;
    }

    /// Whether the bare form is in effect: given as such, or — for a filter
    /// built by hand as `InetFilter { enabled: true, .. }`, which is what
    /// `enabled` alone meant before specifications were a list — implied by
    /// `-i` with no specification at all.
    pub fn bare(&self) -> bool {
        self.all || (self.enabled && self.specs.is_empty())
    }

    /// Whether `f` is selected by the bare form.
    pub fn all_matches(&self, f: &OpenFile) -> bool {
        self.bare() && f.is_internet() && family_matches(self.all_family, f)
    }
}

impl InetSpec {
    /// Whether `f` satisfies this specification (`lib/misc.c`, `is_nw_addr()`).
    pub fn matches(&self, f: &OpenFile) -> bool {
        let Some(sock) = &f.socket else {
            return false;
        };
        // A FreeBSD row is compared as that dialect's `ent_inaddr()` hands
        // it to `is_nw_addr()`: by the ends it entered and the family it
        // entered them in, below (DIVERGENCES 180).
        let bsd = sock.is_bsd();
        if !f.is_internet() || !(bsd || family_matches(self.family, f)) {
            return false;
        }
        // Protocol names are family-agnostic (like TCP/UDP): `-iICMP` matches
        // both the v4 `ICMP` and v6 `ICMPV6` codes, with the `[46]` prefix as
        // the family narrower.
        let proto_ok = match self.proto {
            None => true,
            Some(p) if p == sock.protocol => true,
            Some(Protocol::Other("ICMP")) => sock.protocol == Protocol::Other("ICMPV6"),
            Some(_) => false,
        };
        if !proto_ok {
            return false;
        }
        // The C tests each end of the connection in turn, and the address and
        // the port must match on the SAME end (`is_nw_addr()` per address).
        // An end whose address and port are both zero is no end to it
        // (`dsock.c`: `if (tp->faddr || tp->fport) fa = …; else fa = NULL`),
        // so a listener's `0.0.0.0:0` far end is not port 0: measured, `-i
        // :0-` selects no listener.
        //
        // FreeBSD's dialect enters an end whatever it holds, and the foreign
        // end of every IPv4 socket (`SocketInfo::entered_ends`), so there
        // `-i :0` selects a listener by its `*:*` far end; a socket it
        // entered no end for (no PCB) no specification selects; and the
        // family a specification names is the one the ends were entered in,
        // IPv4 for an IPv6 socket whose addresses are IPv4-mapped (`af !=
        // n->af`). All measured on FreeBSD 14.5.
        let [local, remote] = sock.entered_ends();
        let end_matches = |a: Option<std::net::SocketAddr>| -> bool {
            let Some(a) = a else {
                return false;
            };
            if bsd && self.family.is_some_and(|fam| (fam == 6) != a.is_ipv6()) {
                return false;
            }
            if let Some(h) = self.host {
                if a.ip() != h {
                    return false;
                }
            }
            self.ports.is_empty()
                || self
                    .ports
                    .iter()
                    .any(|&(lo, hi)| (lo..=hi).contains(&u32::from(a.port())))
        };
        if !bsd && self.host.is_none() && self.ports.is_empty() {
            return true;
        }
        end_matches(local) || end_matches(remote)
    }
}

/// `-i4`/`-i6` narrowing: `None` is either version.
fn family_matches(family: Option<u8>, f: &OpenFile) -> bool {
    match family {
        None => true,
        Some(fam) => (fam == 6) == (f.file_type == crate::model::FileType::Ipv6),
    }
}

/// `-E` (Info) vs `+E` (Files) pipe-endpoint display modes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndpointMode {
    /// `-E`: annotate pipe rows with peer endpoint info (server/client PID
    /// and command).
    Info,
    /// `+E`: annotate, and also display the peer processes' own pipe rows
    /// even when those processes match no selector.
    Files,
}

/// `-T [fqsw]`: which TCP/TPI facts a socket row shows.
///
/// These **select**, they do not add. The C keeps one bitset (`Ftcptpi`) and
/// `-T<letters>` clears it before ORing in each letter, so `-T q` shows the
/// queues and *not* the state — the state is what `s` asks for, and it is the
/// default only because nothing else was said. A bare `-T` selects nothing at
/// all (`main.c`: `Ftcptpi = (GOp == '-') ? 0 : TCPTPI_STATE`), which is how
/// lsof is told to stop annotating socket rows; `+T` is the way back to the
/// default. [`TcpInfoFlags::default`] is therefore all-false — "show nothing" —
/// and the absence of any `-T` is [`TcpInfoFlags::DEFAULT`], state alone.
///
/// `f` is the socket's **options** (`SO=ACCEPTCON,…`), not "follow": the C's
/// `TCPTPI_FLAGS`. Its Linux dialect fills `lts.opt` only for AF_UNIX rows,
/// whose printer ignores everything but the state, so `-T f` there selects
/// something that never prints. Accepted and carried; nothing renders it yet.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcpInfoFlags {
    pub state: bool,
    pub queue: bool,
    pub window: bool,
    /// `f`: socket options. Parsed and stored; no renderer emits them.
    pub options: bool,
}

impl TcpInfoFlags {
    /// What a run with no `-T` at all shows: the connection state.
    pub const DEFAULT: Self = Self {
        state: true,
        queue: false,
        window: false,
        options: false,
    };

    /// Whether anything at all is selected — the C's `Ftcptpi` being non-zero.
    pub fn any(self) -> bool {
        self.state || self.queue || self.window || self.options
    }
}

/// `-K` / `-K i`: whether a process's other threads are listed as entries of
/// their own.
///
/// The C does not have a boolean here. Tasks are a *selector kind* (`SELTASK`),
/// and `Selflags` defaults to `SelAll` — every kind — but only when no selector
/// was given at all (`main.c`: `Selflags = SelAll`). So a bare `lsof` lists
/// threads and `lsof -p 123` does not, without either being a special case:
/// naming any selector replaces the "everything" set with that selector's bits,
/// and `SELTASK` is not among them. `-K` puts it back explicitly; `-K i` takes
/// it out of `SelAll` so even a bare run omits it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TaskMode {
    /// No `-K`: tasks are listed only when nothing else was selected.
    #[default]
    WhenUnselected,
    /// `-K`: list tasks, whatever else was selected.
    Always,
    /// `-K i`: never list tasks.
    Never,
}

/// `-f` / `+f`: how a path argument is read.
///
/// Lsof.8: "Normally a path name argument is taken to be a file system name if
/// it matches a mounted\-on directory name reported by `mount(8)`, or if it
/// represents a block device, named in the `mount` output and associated with a
/// mounted directory name." The two flags force the question either way.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FilesystemArgs {
    /// No flag: a mounted-on directory, or a **block-device** mount source, is
    /// a file system; anything else is a plain file.
    #[default]
    Auto,
    /// `-f`: every path argument is a plain file. `lsof -f -- /` looks for open
    /// files *named* `/`, not for everything on the root filesystem.
    NeverFilesystem,
    /// `+f`: every path argument is a file system, and any source name is
    /// accepted, not just a block device — "useful, for example, when the file
    /// system name (mounted-on device) isn't a block device". lsof complains
    /// and exits 1 for an argument that names no mount.
    AlwaysFilesystem,
}

/// The devices of every mounted filesystem that `path` names, under `mode`.
///
/// lsof's rule, from `arg.c`'s `ck_file_arg`: the path names a file system when
/// it equals a mount's mounted-on **directory**, or — when the mount's source
/// is a block device, or `+f` widened the test to any source — the mount's
/// **source**. Empty means "not a file system", and the caller then reads the
/// argument as a plain file (or, under `+f`, drops it).
///
/// `path` is the argument as the C's `Readlink()` left it (see
/// [`crate::readlink`]), compared byte for byte: `/dev/shm/.`, `//dev/shm` and
/// `shm` from `/dev` name the directory, not the file system.
///
/// **Every** match, not the first: one argument can name several mounts (`+f --
/// tmpfs` names all of them), the C makes a separate search item of each, and
/// a run that finds files on one and nothing on the others still exits 1.
/// One per mount, two mounts of one device included (a bind mount, or one
/// source mounted twice), in the C's order: `readmnt()` prepends each mount
/// to its list (`dmnt.c:595,658`), so the last listed comes first. A row
/// locates one of a device's items, and `-V` reports the other (DIVERGENCES
/// 84; see [`Selection::locate`]). The C skips a mount whose directory,
/// device and inode another match had (`arg.c:196-206`); here, whose
/// directory and device, the inode being the directory's.
pub fn filesystems_named(mounts: &[MountEntry], path: &OsStr, mode: FilesystemArgs) -> Vec<u64> {
    filesystem_mounts_named(mounts, path, mode)
        .into_iter()
        .map(|m| m.device.unwrap_or(0))
        .collect()
}

/// [`filesystems_named`]'s mounts themselves, one per item, in its order:
/// what an item keeps of its mount on Linux ([`FsItemMount`]).
pub fn filesystem_mounts_named<'m>(
    mounts: &'m [MountEntry],
    path: &OsStr,
    mode: FilesystemArgs,
) -> Vec<&'m MountEntry> {
    if mode == FilesystemArgs::NeverFilesystem {
        return Vec::new();
    }
    let any_source = mode == FilesystemArgs::AlwaysFilesystem;
    let mut seen = HashSet::new();
    mounts
        .iter()
        .rev()
        .filter(|m| {
            m.dir == path
                || ((any_source || m.source_is_block) && m.source_resolved.as_deref() == Some(path))
        })
        // An `-e`/`+e` mount was never `stat`ed, and the C records it, and so
        // an item naming it, with device 0 (`dmnt.c`: `mp->dev = 0` when no
        // `SB_DEV`; `arg.c`: `sfp->dev = mp->dev`). No file is on device 0 on
        // Linux, whose anonymous devices start at minor 1, so the item finds
        // nothing and `-V` says `no file system use located` of it: measured,
        // `lsof -V -a -p P -e /dev/shm /dev/shm`, P's cwd on /dev/shm, exits 1
        // with that line.
        .filter(|m| seen.insert((m.dir.as_os_str(), m.device.unwrap_or(0))))
        .collect()
}

/// The C's `CMDL`: characters of the command name the COMMAND column shows
/// when `+c` says nothing (`lib/common.h`, applied at `lsof.c:110`). Not
/// dialect-specific — the same nine on every platform the C builds for.
pub const DEFAULT_COMMAND_WIDTH: usize = 9;

/// `+c <n>`: how much of the command name the COMMAND column shows — the C's
/// `CmdLim`.
///
/// Three states, not an `Option<usize>`, because `+c 0` and "no `+c` at all"
/// are different answers and both would otherwise be `None`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CommandWidth {
    /// No `+c` given: [`DEFAULT_COMMAND_WIDTH`].
    #[default]
    Standard,
    /// `+c 0` — Lsof.8: "If w is zero (0), all command characters are printed."
    /// The C tests `CmdLim && len > CmdLim`, so zero is no cap rather than a
    /// cap of nothing.
    Unlimited,
    /// `+c <n>`.
    Chars(usize),
}

impl CommandWidth {
    /// The cap in printed characters; `None` for no cap.
    pub fn cap(self) -> Option<usize> {
        match self {
            CommandWidth::Standard => Some(DEFAULT_COMMAND_WIDTH),
            CommandWidth::Unlimited => None,
            CommandWidth::Chars(n) => Some(n),
        }
    }
}

/// Parsed `-s [proto:state[,state]]` selector. Includes/excludes apply to
/// TCP/UDP sockets only; rows without a recognized state are passed through
/// when only TCP filters are set. Multiple includes are OR-ed; an exclude
/// kills the row even if it also matches an include.
/// `-s TCP:<states>`: the C's `TcpStI` and `TcpStX` — every state any `-s`
/// named, each list kept once, in the order given.
///
/// There is one filter, not one per `-s`: the C's tables are global, so
/// `-sTCP:LISTEN -sTCP:ESTABLISHED` is one inclusion list of two (lsof-rs kept
/// only the last `-s` until 2026-09-25). It is a TCP filter only — `-s UDP:`
/// is refused where the C crashes (DIVERGENCES 32) — but on Linux it filters
/// UDP sockets too, by the TCP number the kernel reuses for them (see
/// [`SocketInfo::filter_state`](crate::model::SocketInfo::filter_state)).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StateFilter {
    /// States a TCP or UDP socket must be in to be listed at all — and each
    /// one is a **search item**: a state no examined socket was in makes the
    /// run exit 1, and `-V` says `TCP state not located: <STATE>`.
    pub include: Vec<TcpState>,
    /// States that exclude a socket absolutely, before any other selection.
    pub exclude: Vec<TcpState>,
}

impl StateFilter {
    /// Whether `-s` lets `f` through. Only a socket carrying a TCP state is
    /// tested; every other file passes. A state outside the platform's table
    /// passes too — the C checks `i < TcpNstates` before either list — which
    /// on Linux is a kernel state newer than the C's table (`NEW_SYN_RECV`).
    pub fn admits(&self, f: &OpenFile) -> bool {
        let Some(state) = f.socket.as_ref().and_then(|s| s.filter_state()) else {
            return true;
        };
        if !tcp_state_table().contains(&state) {
            return true;
        }
        if self.exclude.contains(&state) {
            return false;
        }
        self.include.is_empty() || self.include.contains(&state)
    }
}

/// A `-d` file-descriptor filter: which FD slots to include / exclude.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FdFilter {
    pub include: Vec<FdSpec>,
    pub exclude: Vec<FdSpec>,
}

/// One `-d` term.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FdSpec {
    /// A named FD kind (`cwd`, `rtd`, `txt`, `mem`, …).
    Named(FdKind),
    /// A single numeric handle value.
    Num(u64),
    /// An inclusive numeric handle-value range.
    Range(u64, u64),
}

/// The named FD kinds selectable with `-d`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FdKind {
    Cwd,
    Rtd,
    Txt,
    Mem,
    /// `DEL`: a mapped file that has been deleted.
    Del,
    /// `NOFD`: the row for an fd directory that could not be opened.
    NoFd,
    /// `unk`: a row whose kind could not be determined.
    Unknown,
    /// A name the C's table has for another dialect's kind (`ltx`, `ctty`,
    /// `jd.`, …). No row here carries one, so it selects nothing.
    OtherDialect(&'static str),
}

impl FdSpec {
    fn matches(&self, fd: &FdType) -> bool {
        match (self, fd) {
            (FdSpec::Named(FdKind::Cwd), FdType::Cwd) => true,
            (FdSpec::Named(FdKind::Rtd), FdType::Root) => true,
            (FdSpec::Named(FdKind::Txt), FdType::Txt) => true,
            (FdSpec::Named(FdKind::Mem), FdType::Mem) => true,
            (FdSpec::Named(FdKind::Del), FdType::Deleted) => true,
            (FdSpec::Named(FdKind::NoFd), FdType::NoFd) => true,
            (FdSpec::Named(FdKind::Unknown), FdType::Unknown) => true,
            // FreeBSD's two: the C's table names them `ctty` and `jd.`.
            (FdSpec::Named(FdKind::OtherDialect("ctty")), FdType::Ctty) => true,
            (FdSpec::Named(FdKind::OtherDialect("jd.")), FdType::Jail) => true,
            (FdSpec::Num(n), FdType::Handle(h)) => h == n,
            (FdSpec::Range(a, b), FdType::Handle(h)) => h >= a && h <= b,
            _ => false,
        }
    }
}

impl FdFilter {
    /// Whether `fd` passes the filter (exclusions win; an empty include = all).
    fn matches(&self, fd: &FdType) -> bool {
        if self.exclude.iter().any(|s| s.matches(fd)) {
            return false;
        }
        self.include.is_empty() || self.include.iter().any(|s| s.matches(fd))
    }
}

/// How `-c` compares its value with a command name.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CommandMatch {
    /// The C's rule, and the default: the value is a **case-sensitive
    /// prefix** of the command — `is_cmd_excl()`'s `strncmp(sp->str, cmd,
    /// sp->len)`. So `-c py` finds `python3`, while `-c ytho` and `-c PYTHON`
    /// find nothing. lsof-rs had matched case-insensitively and by substring
    /// on every platform, so on Linux both of those listed `python3` where the
    /// C exited 1.
    #[default]
    Prefix,
    /// The Windows port's rule: case-insensitive, and a substring counts.
    /// Image names are case-insensitive there (`Explorer.EXE`) and carry an
    /// extension, so the C's rule would be a poorer fit; there is no oracle
    /// to hold it to either way.
    Forgiving,
}

/// One `-u` value the platform resolved to a numeric user ID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UidSel {
    pub uid: u32,
    /// The login name it was given as, if it was given as one — `-V` reports
    /// the two differently: `login name (UID 1000) not located: alice`
    /// against `user ID not located: 1000`. Bytes, as typed: a login need
    /// not be UTF-8 (DIVERGENCES 92).
    pub login: Option<OsString>,
}

/// Which process-level search items some process located — each vector
/// parallel to the [`Selection`] list of the same name. See
/// [`Selection::locate`] for the rules.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Located {
    pub pids: Vec<bool>,
    pub pgids: Vec<bool>,
    pub uids: Vec<bool>,
    pub users: Vec<bool>,
    pub commands: Vec<bool>,
    /// Parallel to `sel.command_regexes` (the C's `CmdRx[i].mc`).
    pub command_regexes: Vec<bool>,
    /// Parallel to `sel.inet.specs`.
    pub inet: Vec<bool>,
    /// The bare `-i`/`-i4`/`-i6` item (the C's `Fnet == 2`).
    pub inet_all: bool,
    /// The `-N` item (the C's `Fnfs == 2`).
    pub nfs: bool,
    /// Parallel to `sel.state_filter`'s `include` (the C's `TcpStI[i] == 2`).
    pub states: Vec<bool>,
    /// The `-K` item (the C's `Ftask == 2`): a row of a task was kept.
    pub tasks: bool,
    /// Parallel to `sel.path_items` (the C's `Sfile[].f`).
    pub paths: Vec<bool>,
}

impl Located {
    /// What either located: the C's search items are marked found by any
    /// cycle of `-r` and never unmarked, and reported once after the loop
    /// (DIVERGENCES 54). Items are parallel to the one selection, so the
    /// two are the same length; a longer `other` adds nothing.
    pub fn merge(&mut self, other: &Located) {
        fn or(a: &mut [bool], b: &[bool]) {
            for (x, y) in a.iter_mut().zip(b) {
                *x |= *y;
            }
        }
        or(&mut self.pids, &other.pids);
        or(&mut self.pgids, &other.pgids);
        or(&mut self.uids, &other.uids);
        or(&mut self.users, &other.users);
        or(&mut self.commands, &other.commands);
        or(&mut self.command_regexes, &other.command_regexes);
        or(&mut self.inet, &other.inet);
        self.inet_all |= other.inet_all;
        self.nfs |= other.nfs;
        or(&mut self.states, &other.states);
        self.tasks |= other.tasks;
        or(&mut self.paths, &other.paths);
    }
}

/// One path argument, or one entry of a `+d`/`+D` expansion, as the search
/// item the C reports on (an `Sfile` entry).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PathItem {
    /// The identity (`st_dev`, inode) of the file it names, when the backend
    /// resolved it.
    pub id: Option<crate::model::FileId>,
    /// Set when it named a **file system**: any file on it locates it, as it
    /// has no identity of its own.
    pub fs_device: Option<u64>,
    /// The C's `aname`: what an AF_UNIX socket's bound path is compared with,
    /// and what `-V` prints when it is not located. A path argument as typed;
    /// a `+d`/`+D` directory as `Readlink()` spelt it, and each entry as that
    /// directory, a `/`, and the entry's own name, byte for byte (DIVERGENCES
    /// 63, 65). Resolved first on a backend that matches names.
    pub name: OsString,
    /// The C's `s->name`, where it is not [`PathItem::name`]: a path
    /// argument's `Readlink()`, less the slashes that end it, and a
    /// `+d`/`+D` directory's spelling less them (`arg.c:160-180`). `None`
    /// where it is `name`, as it is for every `+d`/`+D` entry, so a walk's
    /// names are held once. See [`PathItem::row_name`].
    pub spelled: Option<OsString>,
    /// For a file-system item on Linux, the mount it named: the C's `s->mp`
    /// and `s->name` (`arg.c:325-342`), which `is_file_named()` asks of a
    /// file on its device (`dfile.c:242-276`, see [`FsItemMount::names`]).
    /// `None` elsewhere, where any file on the device locates the item, as
    /// the C's `isfn.c` has it.
    pub fs_mount: Option<FsItemMount>,
}

/// The mount a file-system item named, as the C's Linux `is_file_named()`
/// asks it of a file on its device (DIVERGENCES 151).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FsItemMount {
    /// Whether the C typed the mount `N_NFS` (`smp->ty`).
    pub nfs: bool,
    /// The mounted-on directory, the item's `s->name`: never the argument as
    /// typed, nor its source, but `mp->dir`.
    pub dir: OsString,
}

impl FsItemMount {
    /// Whether a file on this item's device is named by it. `row_nfs_dir` is
    /// the directory of the file's own NFS mount where the C typed the file
    /// `N_NFS`, and `None` where it did not. A file that is not `N_NFS` is
    /// named by a file system that is not NFS; an `N_NFS` file only when its
    /// own mount's directory starts this item's, a plain `strncmp()` prefix
    /// with no regard to a component boundary (`!strncmp(nfs_mount->dir,
    /// s->name, nfs_mount->dirl)`), NFS item or not. Measured: with NFS
    /// mounts at `D/nfs` and `D/nfs/sub` on one device, `lsof D/nfs/sub`
    /// lists the files of `D/nfs` too, and `lsof D/nfs` not those of
    /// `D/nfs/sub`.
    pub fn names(&self, row_nfs_dir: Option<&OsStr>) -> bool {
        match row_nfs_dir {
            Some(d) => {
                let d = d.as_encoded_bytes();
                !d.is_empty() && self.dir.as_encoded_bytes().starts_with(d)
            }
            None => !self.nfs,
        }
    }
}

impl PathItem {
    /// What a row this item locates is named: `is_file_named()` copies the
    /// item's `s->name` over the row's NAME (`snpf(Namech, Namechl, "%s",
    /// s->name)`, `dfile.c:309`), so `lsof lnk/reg.txt` prints
    /// `fx/reg.txt`, `lsof fx//reg.txt` prints `fx//reg.txt`, and a hard
    /// link the name it was asked by (DIVERGENCES 17, 139). `None` for a
    /// file-system item: the C leaves the row's own name (`if (s->type)`,
    /// `dfile.c:303`). Its ` (DEVNAME)` tail is never added on Linux: only a
    /// file-system item has a `devnm` (`arg.c:337-368`), and it never
    /// renames; measured, `lsof //dev/null` prints `//dev/null`.
    pub fn row_name(&self) -> Option<&OsStr> {
        if self.fs_device.is_some() {
            return None;
        }
        Some(self.spelled.as_deref().unwrap_or(&self.name))
    }
}

/// One `-e`/`+e` file system, as the C's `enter_efsys()` keeps it (`arg.c`):
/// an entry of its `Efsysl`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExemptFs {
    /// The mount point: `-e`'s value as `Readlink()` spelt it where the option
    /// stood, `+e`'s as typed, either without its trailing slashes (`/` stays
    /// `/`). Bytes, not text: a link's target need not be UTF-8. A mount is
    /// exempt when its directory, as the kernel lists it, is exactly this,
    /// and a file is when its path starts with it.
    pub path: OsString,
    /// `+e`: no `Readlink()` at all — not of the value, nor of the mount's
    /// directory and source when the table is read (the C's `rdlnk`). A file
    /// on it says `(+e PATH)`, one on an `-e` mount `(-e PATH)`.
    pub plus: bool,
    /// The device the supplement gave the mount this path names (`ep->mp`
    /// with `SB_DEV` alone), shown for every file on it; `None` otherwise.
    pub device: Option<u64>,
}

/// One `+d`/`+D` directory, as the C's `enter_dir()` met it (`arg.c`).
///
/// The C expands it while it parses its options, so what holds at that point
/// is what applies: a `-x` or `-w` given after it does not reach it (`lsof +d
/// DIR -x` follows no link in DIR), and a directory that cannot be used ends
/// the run before anything is listed (DIVERGENCES 74, 75). The CLI checks it
/// at the option and keeps this; the expansion itself needs the backend and
/// comes later, except that its listing and its entries' `lstat`s and
/// `stat`s are made where the option stands too, when the CLI can tell there
/// that the run identifies files ([`DirArg::walked`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DirArg {
    /// `+D`, the whole tree; else `+d`, the directory and its entries.
    pub recursive: bool,
    /// The directory as `Readlink()` spelt it, trailing slashes kept: the
    /// name `-V` gives it, and the start of every entry's name — `+D rel`
    /// reports `rel/y`, `+d rel-link` reports `rel/y` too (DIVERGENCES 63).
    pub dir: OsString,
    /// `-x f`, as it stood: the walk may leave the directory's file system.
    pub cross_filesystems: bool,
    /// `-x l`, as it stood: the walk follows a symbolic link.
    pub cross_symlinks: bool,
    /// Whether the walk's warnings print: the C's `!Fwarn` as it stood.
    pub warn: bool,
    /// `-b`, `-O` and `-S` as they stood: the C examines the directory, and
    /// walks it, where the option stands, so `-b +d D` fails and `+d D -b`
    /// does not, and a `-S` after it does not bound its walk.
    pub blocking: crate::safefs::Blocking,
    /// The one `stat` (following links) the option made of [`DirArg::dir`]:
    /// the C's `statsafely(dn, &sb)` (`arg.c:876`), which is all it ever
    /// learns of the directory itself. Its `st_dev` is the walk's `ddev`
    /// (`arg.c:905`) and its device and inode the directory's own search
    /// item (`arg.c:915`); the walk makes no other call on the directory
    /// but its listing (DIVERGENCES 111).
    pub stat: crate::safefs::FileStat,
    /// The walk, made where the option stood as the C's `enter_dir()` makes
    /// it, so that its warnings come where the C's do, among the parse's own
    /// lines (DIVERGENCES 82): every entry in the order it was met, and what
    /// its one call said. `None` is a walk not made yet, made when the
    /// backend can identify what it meets.
    pub walked: Option<Vec<WalkedEntry>>,
}

/// One entry a `+d`/`+D` walk met: its name, the directory's and its own,
/// and what the walk's one call on it said ([`DirArg::walked`]): the
/// `lstat`, or the `stat` that followed a link under `-x l`. `None` is an
/// entry whose `lstat` failed where names are matched rather than files
/// identified, which is still a search item there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalkedEntry {
    pub path: std::path::PathBuf,
    pub stat: Option<crate::safefs::FileStat>,
}

/// The full set of user-specified filters for one run.
#[derive(Clone, Debug, Default)]
pub struct Selection {
    pub pids: Vec<u32>,
    /// `-p ^pid`: never list this process. An absolute exclusion like the
    /// other `^` forms, and not a search item — the C reports only the PIDs
    /// it was asked to *include* (`if (Spid[i].f || Spid[i].x) continue`).
    pub pid_excludes: Vec<u32>,
    /// `-g pgid`, on a platform with process groups: select by process group
    /// (the C's `SELPGID`). Windows has none and reads `-g` as
    /// [`Selection::ppid_filter`] instead.
    pub pgids: Vec<u32>,
    /// `-g ^pgid`: never list a process in this group.
    pub pgid_excludes: Vec<u32>,
    /// `-u` values matched by **name** — the Windows port's way, where an
    /// account is a SID and the comparison is against the rendered
    /// `DOMAIN\user`. On Linux every value is resolved to a numeric ID
    /// instead and lands in [`Selection::uids`].
    pub users: Vec<String>,
    /// `-u` values resolved to user IDs, as the C resolves them while it
    /// parses: a number is the ID, a name goes through the password file. The
    /// process's owner is what is compared, its effective UID on Linux
    /// (DIVERGENCES 55), so `-u 0` and `-u root` are the same selection —
    /// `-u 0` had matched nothing on Linux, because it was compared with the
    /// name `root`.
    pub uids: Vec<UidSel>,
    /// `-u ^value`, resolved the same way.
    pub uid_excludes: Vec<u32>,
    /// `-c name`: a command whose bytes begin with `name`'s selects its
    /// process. Bytes, as the C compares them (`strncmp()`): a name need not
    /// be UTF-8, and one that is not matches a command that is not either
    /// ([`Process::command_bytes`]; DIVERGENCES 92).
    pub commands: Vec<OsString>,
    /// `-c /regex/[bix]`: a command the expression matches selects its
    /// process, as one a `-c name` names does; the two are one kind
    /// (`SELCMD`). The C tries the names first and then the expressions,
    /// and marks the first that matches (`is_cmd_excl()`); every one that
    /// matches is located here, as every name is (DIVERGENCES 13, 38).
    pub command_regexes: Vec<crate::posix_regex::CommandRegex>,
    /// How [`Selection::commands`] and [`Selection::command_excludes`]
    /// compare — the C's case-sensitive prefix unless the CLI says otherwise.
    pub command_match: CommandMatch,
    /// `-u ^name` / `-u ^uid`: accounts whose processes are never listed.
    ///
    /// Lsof.8: "A negated login name or user ID selection is neither ANDed nor
    /// ORed with other selections; it is applied before all other selections
    /// and absolutely excludes the listing of the files of the process." So
    /// this is not a [`SelKinds`] kind at all — it cannot select anything, and
    /// it outranks every selector that could, `-a` or no `-a`.
    pub user_excludes: Vec<String>,
    /// `-c ^name`: commands whose processes are never listed. The same
    /// absolute exclusion as [`Selection::user_excludes`] (Lsof.8 `-c`: "then
    /// the following characters specify a command name whose processes are to
    /// be ignored"). A name may be empty (`-c ^`): it names every command,
    /// as the C's `strncmp(…, 0)` does.
    pub command_excludes: Vec<OsString>,
    /// Each `-c ^` given with **no name**, by how many `-c` names had been
    /// entered before it. The C enters an exclusion in the list it reports
    /// on (`lsof_select_process()`), and nothing ever marks one located, so
    /// its end-of-run loop names it: `command not located: `, the name
    /// empty, and the run exits 1. For a named exclusion that is the
    /// C-DEFECT lsof-rs does not copy (DIVERGENCES 13: it fails a listing
    /// that succeeded); for the empty one it is what the run came to, since
    /// it excluded every command there is, and lsof-rs says the C's line,
    /// where the C says it among the `-c` names it did not locate (last
    /// entered, first reported), and exits 1 as the C does (DIVERGENCES
    /// 168).
    pub empty_command_excludes: Vec<usize>,
    pub inet: InetFilter,
    /// `-a`: AND together the specified process selectors.
    pub and_mode: bool,
    /// `-n`: show hosts as numbers; `+n` names them again, the last of the
    /// two winning. Where a run starts is the platform's default (on Linux
    /// `LINUX_NAMES_BY_DEFAULT` in the CLI, DIVERGENCES 154).
    pub no_host_resolve: bool,
    /// `-P`: show ports as numbers; `+P` names them again.
    pub no_port_resolve: bool,
    /// `+m [m]`, the mount supplement (DIVERGENCES 153).
    pub mount_supplement: crate::backend::MountSupplement,
    /// `-t`: terse output (PIDs only).
    pub terse: bool,
    /// `-V`: verbose — report inaccessible processes and unmatched search items.
    pub verbose: bool,
    /// Bare path arguments: report files whose name equals one of these
    /// (resolved efficiently via Restart Manager when possible). Bytes as
    /// typed, not text: a file name need not be UTF-8, and `lsof
    /// $'bad\xffname'` lists the file (DIVERGENCES 92).
    pub paths: Vec<OsString>,
    /// `+D` / `+d` directory arguments: report files whose name is under one of
    /// these directory prefixes (requires full enumeration).
    pub dir_trees: Vec<String>,
    /// `+d <dir>`: report files in this directory, **one level only** — the
    /// directory itself and its immediate entries, not the tree beneath it.
    /// lsof distinguishes this from `+D`; conflating them both misses and
    /// invents rows.
    pub dirs_one_level: Vec<String>,
    /// Every `+d`/`+D`, in the order given, as the CLI checked it while it
    /// parsed — the C's `enter_dir()` runs at the option (see [`DirArg`]).
    /// [`Selection::dirs_one_level`] and [`Selection::dir_trees`] keep the
    /// same arguments as typed, for a backend that matches names.
    pub dir_args: Vec<DirArg>,
    /// The identities (`st_dev`, inode) named by the path arguments, resolved
    /// once at startup from one bounded `stat` each, through
    /// [`Backend::identify_stat`](crate::Backend), and expanded for `+d`/`+D`.
    ///
    /// lsof matches a path argument by **what the file is, not what it is
    /// called** — which is why it finds a file queried through a hard link and
    /// why naming a directory does not drag in everything under it. Empty when
    /// no path was given, or when the backend cannot identify paths; in the
    /// latter case selection falls back to matching names, which is what the
    /// Windows backend still does.
    pub path_ids: std::collections::HashSet<crate::model::FileId>,
    /// Every path argument as it was typed, and every entry a `+d`/`+D`
    /// expansion produced: the C's `aname`s, which it compares with an
    /// AF_UNIX socket's bound path when the socket file's identity did not
    /// settle it (`is_file_named()` type 2). Nothing else is matched by name.
    pub path_names: std::collections::HashSet<OsString>,
    /// Every path argument and `+d`/`+D` entry as a search item, in the order
    /// `-V` reports them; [`Selection::locate`] marks them.
    pub path_items: Vec<PathItem>,
    /// `-d`: file-descriptor filter.
    pub fd_filter: Option<FdFilter>,
    /// `-s TCP:<states>`: the socket state filter, e.g. `TCP:LISTEN`,
    /// `TCP:^TIME_WAIT`, `TCP:LISTEN,ESTABLISHED`. Only sockets carrying a TCP
    /// state are tested; every other row is unaffected. `None` when no `-s`
    /// named a state.
    pub state_filter: Option<StateFilter>,
    /// `-g <ppid>[,<ppid>...]`: Windows-extension semantics — select
    /// processes whose PPID is in this list (the closest analog to lsof's
    /// `-g` PGID filter, since Windows has no process groups).
    pub ppid_filter: Vec<u32>,
    /// `-l`: render numeric IDs (raw SID string) instead of the resolved
    /// account name in the USER column.
    pub numeric_ids: bool,
    /// `-Q`: mute every search failure, **status included**.
    ///
    /// The C clears `ErrStat` under it and never sets `LSOF_SEARCH_FAILURE`,
    /// so `lsof -Q /nope`, `lsof -Q /an/unopened/file` and
    /// `lsof -Q -p 999999` all exit 0, and an argument set where nothing could
    /// be `stat()`ed stops being fatal. Suppressing the message alone — which
    /// this did — leaves the half that `if lsof -Q …; then` branches on.
    pub quiet: bool,
    /// `-w` sets this, `+w` clears it (default `false` — warnings on):
    /// suppresses the privilege-hint and other non-fatal stderr warnings.
    pub suppress_warnings: bool,
    /// The C's `Fwarn` as it bears on ROWS: set by `-w` and by `-t` (the C's
    /// `-t` sets `Fwarn` too), cleared by `+w`, the last one winning —
    /// measured: `-t +w` lists an unreadable process and `+w -t` does not.
    ///
    /// When set, a backend makes no row for a file it cannot read, where it
    /// would otherwise report it with the reason (`/proc/1/cwd (readlink:
    /// Permission denied)`) — and a process left with none is not listed
    /// (DIVERGENCES 37). Kept apart from [`Selection::suppress_warnings`]
    /// because `-t` must not silence the Windows privilege hint: that hint is
    /// on stderr, and `kill $(lsof -t …)` reads stdout.
    pub omit_unreadable: bool,
    /// `-b`, `-O` and `-S [t]`: how a path the user named is `stat`ed, and
    /// its links read — avoided, in-process, or bounded by a time limit (see
    /// [`crate::safefs`]). The last of `-O` and `+O` wins, `-b` beats both,
    /// and a `+d`/`+D` keeps its own copy as it stood.
    pub blocking: crate::safefs::Blocking,
    /// The processes this run started to make its bounded calls
    /// ([`crate::safefs::FsCalls::helper_pids`]), set once those calls are
    /// made. A helper killed while a call outlived its limit holds what it
    /// opened for that call, on the file system that did not answer, and a
    /// scan that `stat`ed it would wait there too; the backend lists such a
    /// helper without `stat`ing what it opened (DIVERGENCES 123).
    pub helpers: Vec<u32>,
    /// `-f` / `+f`: whether a path argument may name a file system.
    pub filesystem_args: FilesystemArgs,
    /// Whether the backend identifies paths by `st_dev` and inode
    /// ([`FileId`](crate::model::FileId);
    /// [`Backend::identifies_paths`](crate::backend::Backend::identifies_paths)).
    /// When it does not, path selection compares names instead.
    pub paths_identified: bool,
    /// Devices of the filesystems named by path arguments. A file whose
    /// [`OpenFile::searched_fs_device`] (its `fs_device`, never a socket's or an
    /// `-e` row's) is in here matches the `SELNM` kind, which is how naming a
    /// mount point selects everything open on it.
    pub path_fs_devices: std::collections::HashSet<u64>,
    /// Each file-system item of a device, as its index in
    /// [`Selection::path_items`], in the order entered: a file on one of
    /// [`Selection::path_fs_devices`] matches only where one of the items of
    /// its device names it ([`FsItemMount::names`], DIVERGENCES 151). The
    /// mount itself is held once, in the item's [`PathItem::fs_mount`]; this
    /// is the index by device, so a file is asked only of its device's
    /// items. [`Selection::add_fs_item`] keeps the three in step. A device
    /// listed with no entry here is matched by the device alone.
    pub path_fs_items: HashMap<u64, Vec<usize>>,
    /// `+c <n>`: how much of the command name the COMMAND column shows.
    /// Defaults to [`CommandWidth::Standard`] — a plain `lsof` run caps it.
    pub command_width: CommandWidth,
    /// `--unicode`: enable UTF-8 output (banner / future Unicode glyphs) and
    /// switch the Windows console to CP 65001 at startup. Default (false) is
    /// pure ASCII output, which is the safe choice for legacy terminals like
    /// PowerShell 5.1 / cmd.exe whose default code page is Windows-1252.
    pub unicode_output: bool,
    /// `-Z [context]`: SELinux security contexts.
    ///
    /// `None` when not given; `Some(list)` when it was, with the optional
    /// context arguments (the C globs them with `fnmatch`). The list being
    /// empty means a bare `-Z`.
    ///
    /// The C gates the whole option on `is_selinux_enabled()`, which asks
    /// whether **selinuxfs is mounted** — not whether `/sys/fs/selinux`
    /// exists. That distinction is load-bearing: on this port's test host the
    /// directory is there and empty while the file system is not mounted, so a
    /// presence check would answer "enabled" where the C answers "disabled".
    pub selinux: Option<Vec<String>>,
    /// `-N`: select files on an NFS file system.
    ///
    /// A **search item**, exactly like `-i`: `main.c` holds `Fnfs` at 1 until
    /// a saved row carries `SELNFS` and `if (Fnfs && Fnfs < 2)` at the end is
    /// a search failure. Measured — on a host with no NFS mount, `lsof -N`
    /// prints nothing and exits **1**, `lsof -a -N -p P` prints nothing and
    /// exits 1, and `lsof -N -p P` prints all of P's files and still exits 1,
    /// because the `-N` item was never located. `-V` says
    /// `lsof: no NFS files located`.
    pub nfs_only: bool,
    /// Devices of the NFS file systems in the mount table, filled by the CLI
    /// from [`Backend::mount_table`](crate::backend::Backend::mount_table):
    /// each mount the C types `N_NFS`. A file whose [`OpenFile::fs_device`]
    /// is in here is an NFS file.
    pub nfs_devices: std::collections::HashSet<u64>,
    /// The C's `HasNFS`, from [`MountTable::has_nfs`](crate::backend::MountTable):
    /// 0 when the table lists no NFS mount (or none was read), 1 when one is
    /// listed, 2 when one was recorded. Once it is not 0 the Linux backend
    /// makes every per-file `stat` through the bounded layer, as the C makes
    /// them through `statsafely()` (DIVERGENCES 124).
    pub has_nfs: u8,
    /// The NFS mounts the table recorded with a device, newest first, as the
    /// C walks its list: filled by the CLI where the C types a file `N_NFS`
    /// by its mount (Linux, `dnode.c:735-744`), when [`Selection::has_nfs`]
    /// is 2. A file on one is named with its source and is what `-N`
    /// selects ([`Selection::nfs_mount_of`]); where this is empty, `-N` asks
    /// [`Selection::nfs_devices`].
    pub nfs_mounts: Vec<MountEntry>,
    /// The device of the POSIX message queue file system, filled by the CLI
    /// from [`MountTable::mqueue_device`](crate::backend::MountTable): the
    /// C's `MqueueDev`, the last `mqueue` mount its table recorded. A
    /// regular file on it is typed `PSXMQ` (DIVERGENCES 128). `None` on a
    /// run that read no table (`-i` alone), under `-b`, which `stat`s no
    /// mount, and where the mqueue mount was `-e`'s: in each the C types it
    /// `REG`.
    pub mqueue_device: Option<u64>,
    /// `-e <fs>` / `+e <fs>`: mount points whose files must **not** be
    /// `stat(2)`ed. The C's reason is a hung NFS server; the consequence is a
    /// row built from the link target and fdinfo alone.
    ///
    /// Membership is decided by **path prefix**, never by a stat — that is the
    /// point of the option. Measured against the C, an exempted row loses
    /// every cell that comes from `stat`:
    ///
    /// ```text
    ///   without        with -e /
    ///   a r            a            (blank)
    ///   t REG          t UNKNfd
    ///   D 0xfe00       d UNKNOWN
    ///   s 5            -            (no size)
    ///   i 1908935      -            (no inode)
    ///   k 1            -            (no link count)
    ///   o 0t0          o 0t0        (fdinfo, kept)
    ///   n <path>       n <path> (-e /)
    /// ```
    ///
    /// Each as `enter_efsys()` keeps it ([`ExemptFs`]), in the order given,
    /// once: a repeat keeps the sign it was first given.
    pub exempt_fs: Vec<ExemptFs>,
    /// `-x f` (and bare `-x`): let a `+d`/`+D` expansion cross file-system
    /// mount points. Default off — `arg.c:1029` skips an entry whose `st_dev`
    /// differs from the directory's.
    pub cross_filesystems: bool,
    /// `-x l` (and bare `-x`): let a `+d`/`+D` expansion follow a symbolic
    /// link. Default off, and this is the half lsof-rs had **backwards**: it
    /// resolved every entry through `metadata()`, so `+d DIR` selected a file
    /// that only a symlink inside DIR pointed at, where the C skips the link
    /// entirely (`arg.c:1038` — "Otherwise skip symbolic links").
    pub cross_symlinks: bool,
    /// `-X`: do not read the inet socket tables. Every `-X` flips it, as the
    /// C's `Fxopt` flips, so an even number leaves it off.
    ///
    /// The man page calls this "skip the reporting of information on all open
    /// TCP and UDP files", and **that is not what it does** — measured against
    /// the C, the rows are still printed, degraded:
    ///
    /// ```text
    /// 6u IPv4 14197 0t0 TCP 127.0.0.1:58679 (LISTEN)     without
    /// 6u sock  0,9  0t0 14197 can't identify protocol (-X specified)   with
    /// ```
    ///
    /// So it suppresses the *lookup*, not the row. `dsock.c` gates
    /// `/proc/net/{tcp,tcp6,udp,udp6,raw6}` on it — and, measured, **not**
    /// `/proc/net/raw`, `/proc/net/packet` or `/proc/net/unix`, which keep
    /// resolving. The IPv4/IPv6 raw split is an asymmetry in the C
    /// (`dsock.c:3530` has no guard where `:3761` does); see DIVERGENCES.
    pub skip_inet_tables: bool,
    /// `-H`: render the SIZE cell as a human-readable byte count in the table.
    /// A pure formatting flag — it selects nothing, and the C applies it to the
    /// table alone, leaving `-F` and JSON in raw bytes.
    pub human_size: bool,
    /// `-K` / `-K i`: whether thread entries are listed. See [`TaskMode`] —
    /// the default is not "off", it is "on when nothing else was selected",
    /// which is the C's rule and not an approximation of it.
    pub tasks: TaskMode,
    /// `-T [fqsw]`: which TCP/TPI facts socket rows show. `None` means no `-T`
    /// was given, which is **not** the same as `-T` with no letters — see
    /// [`TcpInfoFlags`] — so ask [`Selection::tcp_info`] rather than reading
    /// this directly. `q` (queue) and `w` (window) come from per-connection
    /// extended TCP stats (`GetPerTcpConnectionEStats` on Windows), which
    /// require elevation. See `docs/feature-parity-plan.md` Phase 5B.
    pub tcp_info_opt: Option<TcpInfoFlags>,
    /// Whether the output shows any of the file structure's values: `+f
    /// c`/`f`/`g`/`n`, a `-F` with `C`, `F`, `G` or `N` (the default set has
    /// them), or JSON's flags. A backend that has to read more to give them
    /// reads it only then: FreeBSD's `kern.file` (DIVERGENCES 142).
    pub file_struct: bool,
    /// `-U`: list UNIX-domain (AF_UNIX) sockets. On Windows these surface only
    /// via the ETW AFD path, so `-U` implies the (Administrator-only) ETW
    /// capture and restricts socket output to the AF_UNIX family.
    pub unix_only: bool,
    /// `-E` / `+E`: pipe endpoint info. On Windows the peer PIDs come from the
    /// documented `GetNamedPipe{Server,Client}ProcessId` APIs, queried on the
    /// already-duplicated pipe handle during enumeration. `Info` annotates
    /// pipe rows; `Files` additionally shows the peer processes' pipe rows
    /// (see [`Process::endpoint_peer`]).
    pub endpoints: Option<EndpointMode>,
    /// The backend names no endpoint itself and leaves `-E`/`+E` to
    /// [`Selection::apply_with`], which finds a pipe's, a UNIX socket's, a
    /// pseudoterminal's, an eventfd's, a message queue's or a local
    /// connection's other ends among the rows gathered and the tables the
    /// backend read beside them, as the C's tables do, and to
    /// [`Selection::locate`], which then counts every process's rows, as the
    /// C reads every process under them (Linux; DIVERGENCES 56). Windows
    /// names its pipes' ends while it gathers.
    pub endpoints_in_core: bool,
    /// `+L <count>`: select files whose link count is **less than** `count`
    /// — `+L 1` is the "unlinked but still open" case. A file selecter, so it
    /// ORs with the others unless `-a`.
    ///
    /// Only a count `stat` recorded counts (`dnode.c`: `SB_NLINK && nlink <
    /// Nlink`): a socket, whose inode the C never asks for one, or a file that
    /// could not be read, is never selected by it. `Some(0)` selects nothing,
    /// and is what a count-less `-L` or `+L` leaves after a `+L n` — the C
    /// resets `Nlink` to 0 and keeps the selection flag.
    pub max_links: Option<u64>,
    /// `--etw`: opt-in ETW realtime capture for socket families IP Helper
    /// doesn't enumerate (raw/ICMP/AF_UNIX). Off by default; needs elevation.
    /// See `docs/research-roadmap.md` §5.
    pub use_etw: bool,
}

impl Selection {
    /// Whether tasks should be listed on this run, resolving the C's rule:
    /// `SELTASK` is in the default "everything" set, so a run with **no
    /// selector at all** lists them, and naming any selector drops them unless
    /// `-K` asks explicitly.
    pub fn lists_tasks(&self) -> bool {
        match self.tasks {
            TaskMode::Always => true,
            TaskMode::Never => false,
            TaskMode::WhenUnselected => self.specified().is_empty() && !self.has_path_filter(),
        }
    }

    /// Which TCP/TPI facts to show, resolving "no `-T` given" to the default.
    ///
    /// The distinction the `Option` carries is real: `None` is "the user said
    /// nothing", which shows the state, while `Some(TcpInfoFlags::default())`
    /// is a bare `-T`, which shows nothing.
    pub fn tcp_info(&self) -> TcpInfoFlags {
        self.tcp_info_opt.unwrap_or(TcpInfoFlags::DEFAULT)
    }

    /// [`Selection::proc_kinds`] for an entry of the run's output, with what
    /// `-K -a` adds: the process's own entry counts as a task when the process
    /// has tasks of its own (`with_tasks`, from [`pids_with_tasks`]), so its
    /// rows can meet a `-a` that requires the task kind. The C enters it as a
    /// task for exactly that (`dproc.c`: `tid = (Fand && ht && pidts && …) ?
    /// pid : 0`), and only under `-a`. A single-threaded process has no task
    /// to be entered beside, so under `-K -a` it is not listed at all, and
    /// its command is never even compared: measured, `lsof -V -K -a -c
    /// python3 -p P` reports both `command not located` and `no tasks
    /// located` (DIVERGENCES 33). `pidts`, the main thread in `task/`, holds
    /// for every process the backend can read.
    fn entry_kinds(&self, p: &Process, with_tasks: &HashSet<u32>) -> SelKinds {
        let mut k = self.proc_kinds(p);
        if self.and_mode
            && self.tasks == TaskMode::Always
            && p.tid.is_none()
            && with_tasks.contains(&p.pid)
        {
            k.insert(SelKinds::TASK);
        }
        k
    }

    /// Which process selecters `p` matches — the C's `lp->sf`
    /// (`lib/proc.c:is_proc_excl`). A kind absent from
    /// [`Selection::specified`] can never appear here.
    fn proc_kinds(&self, p: &Process) -> SelKinds {
        let mut k = SelKinds::NONE;
        // A task entry matches the `-K` kind; the process's own entry does not.
        if p.tid.is_some() {
            k.insert(SelKinds::TASK);
        }
        if !self.pids.is_empty() && self.pids.contains(&p.pid) {
            k.insert(SelKinds::PID);
        }
        if self.users_match(p) {
            k.insert(SelKinds::UID);
        }
        if p.pgid.is_some_and(|g| self.pgids.contains(&g)) {
            k.insert(SelKinds::PGID);
        }
        // `-g` Windows extension: select processes whose parent is in the PPID
        // list (the closest analog to PGID selection on Unix).
        if !self.ppid_filter.is_empty() && p.ppid.is_some_and(|pp| self.ppid_filter.contains(&pp)) {
            k.insert(SelKinds::PGID);
        }
        // Under `-a`, a process that fails `-p`, `-g` or `-u` is excluded by
        // `is_proc_excl()` before `is_cmd_excl()` asks about its command
        // (`dproc.c`: `is_proc_excl(...) || is_cmd_excl(...)`), so the C
        // runs no `-c /regex/` on it, and its kinds never hold `-c`'s.
        let by_id = SelKinds::PID.union(SelKinds::UID).union(SelKinds::PGID);
        let needed = self.specified().intersection(by_id);
        if self.and_mode && !k.contains(needed) {
            return k;
        }
        // A process a `-c ^` names matches no `-c`: `is_cmd_excl()` tests
        // the exclusions first and returns before its inclusion loops can
        // set `SELCMD` (`lib/proc.c:518-523`). It matters under `-E`/`+E`
        // alone, where the process is read all the same
        // ([`Selection::excludes_process`]).
        if self.command_excluded(p) {
            return k;
        }
        if self.commands.iter().any(|c| self.command_matches(c, p))
            || self
                .command_regexes
                .iter()
                .any(|r| r.is_match(p.command_bytes()))
        {
            k.insert(SelKinds::CMD);
        }
        k
    }

    /// Which file selecters `f` matches — the bits the C ORs into `lf->sf`
    /// (`lib/proc.c:219`, `:420`, and the dialect code). Note `-d ^mem` is an
    /// *inclusion* here exactly as in the C: a file the exclusion does not name
    /// matches the fd selecter and can be listed on that basis alone
    /// (`lib/proc.c:223`, `if (fds != 1) Lf->sf |= SELFD`).
    fn file_kinds(&self, f: &OpenFile) -> SelKinds {
        let mut k = SelKinds::NONE;
        if let Some(fd) = &self.fd_filter {
            if fd.matches(&f.fd) {
                k.insert(SelKinds::FD);
            }
        }
        if self.unix_only && f.file_type == FileType::Unix {
            k.insert(SelKinds::UNX);
        }
        if self.nfs_only && self.is_nfs_file(f) {
            k.insert(SelKinds::NFS);
        }
        if self.bare_inet_selects(f) {
            k.insert(SelKinds::NET);
        }
        if self.inet.specs.iter().any(|s| s.matches(f)) {
            k.insert(SelKinds::NA);
        }
        if self.has_path_filter() && self.path_matches(f) {
            k.insert(SelKinds::NM);
        }
        if let Some(max) = self.max_links {
            // `+L count`: a recorded count below the limit. A row with no
            // count is not selected — lsof-rs had let one through, so `+L1`
            // listed every socket of the process (DIVERGENCES 42).
            if f.links.is_some_and(|n| u64::from(n) < max) {
                k.insert(SelKinds::NLINK);
            }
        }
        // A Windows thread is a row of its process, where a Linux task is an
        // entry of its own, so it is the row that carries the task kind. A
        // bare `lsof -K` had printed nothing on Windows: no row had the only
        // kind specified. The thread row is the `task` one: an open HANDLE to
        // a thread object is typed `THRD` as well, and is not a task.
        if self.tasks == TaskMode::Always && f.fd == FdType::Task {
            k.insert(SelKinds::TASK);
        }
        k
    }

    /// Whether `f`'s name is one of the path arguments or under one of the
    /// `+d`/`+D` trees. Only called when such an argument was given.
    fn path_matches(&self, f: &OpenFile) -> bool {
        // A row `-e` exempted was never `stat`ed, and the C never asks
        // `is_file_named()` about it: no argument names it.
        if f.is_exempt() {
            return false;
        }
        // A path argument that named a FILE SYSTEM matches every file on it —
        // the C's `HbyFsd` branch in `is_file_named()`, a plain `s->dev ==
        // Lf->dev`. It is tested first and independently: the argument has no
        // identity of its own, and this must hold for a row the backend could
        // not otherwise identify.
        //
        // The comparison is against the FILESYSTEM device, never the DEVICE
        // cell: that cell shows `st_rdev` for a device node, so keying on it
        // made `lsof /` match every character device on the host. This is why
        // the rule waited for `OpenFile::fs_device` to exist. Not a socket's,
        // which the C never compares: an `O_PATH` descriptor on a socket file
        // was listed under that file's file system (DIVERGENCES 101).
        //
        // On Linux the item's mount decides too: an `N_NFS` file is named only
        // by a file system its own NFS mount's directory starts, and any
        // other file only by one that is not NFS (`FsItemMount::names`,
        // DIVERGENCES 151). Only a file on one of their devices is asked, and
        // only of that device's items, from what is already held: no call.
        if !self.path_fs_devices.is_empty() {
            if let Some(dev) = f.searched_fs_device() {
                if self.fs_items_name(dev, f) {
                    return true;
                }
            }
        }
        // Identity next: a path argument names a *file*, and lsof matches the
        // file it names however that file is reached. `+d`/`+D` were already
        // expanded into this set, so a directory tree is just more identities.
        //
        // The row's identity is its `st_dev` and inode, the C's `Lf->dev ==
        // s->dev && Lf->inode == s->i` (`dfile.c`), with no regard to its
        // type. Not the DEVICE cell, which is `st_rdev` for a device node:
        // keyed on it, a mapping of `/dev/zero` the C finds by its maps line
        // (`REG 0,6`) was missed, and a node with the same device number and
        // inode on another file system was found — another devpts's pty of
        // the same index, a container's `/dev/null` (DIVERGENCES 101).
        if self.paths_identified {
            if let Some(id) = f.file_id() {
                if self.path_ids.contains(&id) {
                    return true;
                }
            }
            // An AF_UNIX socket is found by the path it is bound to as well,
            // as the C finds it (`dsock.c`): by the socket file at that path,
            // so a symlink or a relative spelling finds it, and failing that
            // by the path as typed. Nothing else falls back on its name: the C
            // matches a file by device and inode, or by file system, and a
            // file with the same path in another mount namespace is another
            // file. lsof-rs had compared every row's NAME with the arguments,
            // so it printed that file, and then said it had not found it; and
            // a socket's NAME carries its `type=` tail, so it never found a
            // socket (DIVERGENCES 60).
            return f
                .socket
                .as_deref()
                .and_then(|s| s.bound.as_deref())
                .is_some_and(|b| {
                    b.id.is_some_and(|id| self.path_ids.contains(&id))
                        || b.path
                            .as_ref()
                            .is_some_and(|p| self.path_names.contains(OsStr::new(p)))
                });
        }
        // The backend cannot identify a path, so fall back to matching names.
        // This is the Windows path today, and it is a fallback rather than a
        // second rule: the C has no name-prefix matching for a bare path
        // argument at all.
        let name = f.name.to_ascii_lowercase();
        let exact = self.paths.iter().filter_map(|p| matched_name(p)).any(|p| {
            let p = p.to_ascii_lowercase();
            name == p || name.starts_with(&p)
        });
        exact
            || self
                .dir_trees
                .iter()
                .any(|d| under_dir(&name, &d.to_ascii_lowercase()))
            || self
                .dirs_one_level
                .iter()
                .any(|d| directly_in_dir(&name, &d.to_ascii_lowercase()))
    }

    /// Whether `f` survives `-s`. An exclusion, applied before every other
    /// selection rule and never ORed or ANDed (Lsof.8's list of `^` items) —
    /// see [`StateFilter::admits`].
    fn state_matches(&self, f: &OpenFile) -> bool {
        self.state_filter
            .as_ref()
            .is_none_or(|filter| filter.admits(f))
    }

    /// Whether the bare `-i` selects `f`: [`InetFilter::all_matches`], but
    /// for a FreeBSD row once `-s` names a TCP state to include. That
    /// dialect then gives `SELNET` to a TCP socket in one of those states,
    /// whatever IP version `-i4` or `-i6` asked for, and to no other
    /// Internet socket (`dsock.c:441-447`: `if (!TcpStIn && !UdpStIn)`;
    /// `ckstate()`, `:289-292`: `TcpStI[tsnx]` alone). Measured on FreeBSD
    /// 14.5: `-i -s TCP:CLOSED` lists the closed TCP sockets and no UDP
    /// one, `-i 4 -s TCP:ESTABLISHED` the IPv6 connections too (DIVERGENCES
    /// 181).
    fn bare_inet_selects(&self, f: &OpenFile) -> bool {
        match f.socket.as_deref() {
            Some(sock) if sock.is_bsd() && self.includes_states() => {
                self.inet.bare() && self.state_selects(f)
            }
            _ => self.inet.all_matches(f),
        }
    }

    /// Whether `-s` names a TCP state to include.
    fn includes_states(&self) -> bool {
        self.state_filter
            .as_ref()
            .is_some_and(|s| !s.include.is_empty())
    }

    /// Whether `f` is a FreeBSD TCP socket in a state `-s` includes, which
    /// that dialect's `ckstate()` gives `SELNET` with no regard to `-i`
    /// (`dsock.c:288-292`, called for every TCP socket with a PCB at `:470`
    /// and `:513`), and which `is_file_sel()` then keeps under the OR, as it
    /// keeps any non-empty `lf->sf` (`lib/proc.c:566-585`). So in OR mode
    /// the C lists such a socket of every process it reads whether `-i` is
    /// bare, a specification or absent: measured on FreeBSD 14.5, `-s
    /// TCP:LISTEN -i UDP` lists the UDP sockets and every listener, `-U -s
    /// TCP:LISTEN` the UNIX sockets and every listener. Under `-a` the bit
    /// is one more the AND need not have asked for. Linux's dialect gives
    /// `SELNET` to a socket only for `-i` (`dsock.c:3882`), and its rows are
    /// not BSD ones (DIVERGENCES 181).
    fn state_selects(&self, f: &OpenFile) -> bool {
        let Some(filter) = &self.state_filter else {
            return false;
        };
        f.is_internet()
            && f.socket.as_deref().is_some_and(|s| {
                s.is_bsd()
                    && s.filter_state()
                        .is_some_and(|st| filter.include.contains(&st))
            })
    }

    /// Whether `p` is absolutely excluded by a `^` negation on `-u`, `-c`,
    /// `-g` or `-p`.
    ///
    /// Applied before everything else and never ORed or ANDed, per Lsof.8.
    /// Verified against the C: `lsof -c ^sleep -p <a sleep's pid>` prints
    /// nothing, with or without `-a`, even though `-p` names that very
    /// process.
    ///
    /// Under `-E`/`+E` on Linux ([`Selection::reads_every_process`]) a `-c
    /// ^` does not drop the process: the C asks `is_cmd_excl()` after
    /// `is_proc_excl()` has given the process its marks, and `if (!FeptE)
    /// return (1)` ignores its answer, so the process keeps those marks and
    /// is listed by them (measured: `lsof -E -c ^python3` lists every
    /// python3, and `-E -c ^kid -a -p B -d 3` B's fd 3). What the exclusion
    /// still stops there is the command selection itself: `is_cmd_excl()`
    /// returned at the exclusion, before any `-c` name or regular
    /// expression could mark the process or be marked located
    /// (`Selection::command_excluded`; measured: `lsof -E -a -d 3 -c ^fixA
    /// -c fix` lists `fixB` alone, where lsof-rs listed `fixA` too). The
    /// other three stay exclusions there, of a process that is still read
    /// ([`Selection::apply`]).
    pub fn excludes_process(&self, p: &Process) -> bool {
        (!self.reads_every_process() && self.command_excluded(p))
            || self
                .user_excludes
                .iter()
                .any(|u| user_matches(u, p.user.as_deref()))
            || p.uid.is_some_and(|u| self.uid_excludes.contains(&u))
            || self.pid_excludes.contains(&p.pid)
            || p.pgid.is_some_and(|g| self.pgid_excludes.contains(&g))
    }

    /// Whether a `-c ^` exclusion names `p`'s command: the C's first loop
    /// in `is_cmd_excl()` (`lib/proc.c:518-523`), which returns before a
    /// `-c` inclusion is compared. Such a process has no command mark
    /// ([`Selection::proc_kinds`]) and locates no `-c` name or regular
    /// expression ([`Selection::locate`]), whether or not it is read. An
    /// empty exclusion, `-c ^`, names every command, as the C's
    /// `strncmp(…, 0)` does.
    fn command_excluded(&self, p: &Process) -> bool {
        self.command_excludes
            .iter()
            .any(|c| self.command_matches(c, p))
    }

    /// Whether `p`'s owner is one of the `-u` inclusions, by name or by ID.
    fn users_match(&self, p: &Process) -> bool {
        self.users
            .iter()
            .any(|u| user_matches(u, p.user.as_deref()))
            || p.uid.is_some_and(|u| self.uids.iter().any(|s| s.uid == u))
    }

    /// `-c`'s comparison, under this run's [`CommandMatch`].
    fn command_matches(&self, needle: &OsStr, p: &Process) -> bool {
        match self.command_match {
            CommandMatch::Prefix => p.command_bytes().starts_with(needle.as_encoded_bytes()),
            CommandMatch::Forgiving => {
                let c = p.command.to_ascii_lowercase();
                let n = needle.to_string_lossy().to_ascii_lowercase();
                c.starts_with(&n) || c.contains(&n)
            }
        }
    }

    /// Which `-p`, `-g`, `-u` and `-c` values some process **located** — the
    /// C's search-item marks (`Spid[i].f`, `Spgid[i].f`, `Suid[i].f`,
    /// `str->f`), from the processes the backend gathered, before any file is
    /// selected: `lsof -a -p P -d 999` lists nothing and still exits 0.
    ///
    /// * A process an exclusion drops locates nothing. The C tests the
    ///   `-u ^`/`-g ^`/`-p ^` exclusions before it marks anything; it tests
    ///   `-c ^` *after* marking `-p`/`-g`/`-u`, so there `-c ^sleep -p <a
    ///   sleep>` does count the pid as located. lsof-rs does not follow that
    ///   ordering artefact, and loses nothing by it: under the C the same run
    ///   exits 1 anyway, because a `-c ^` value is itself never marked
    ///   (DIVERGENCES 13).
    /// * `-p`, `-g` and `-u` are located by a matching process whatever else
    ///   the run asked for — under `-a` too (`is_proc_excl()` marks each list
    ///   in turn before it decides the AND).
    /// * `-c` is located only by a process that got as far as the command
    ///   test: under `-a`, one that also matched every `-p`/`-g`/`-u` kind the
    ///   run specified (`dproc.c`: `is_proc_excl(…) || is_cmd_excl(…)`).
    /// * **Every** matching `-c` value is located, not only the first. The C
    ///   stops at the first match (`sp->f = 1; return (0);`), so `lsof -c py
    ///   -c python` exits 1 with `command not located: py` although python3
    ///   matched both — and `-c x -c x` can never succeed. That is ledgered as
    ///   a C defect and not reproduced (DIVERGENCES 13).
    /// * An `-i` address specification is located by a matching file of any
    ///   process that got past the process tests — a file-level selector that
    ///   later drops the row does not undo it (`is_nw_addr()` marks while the
    ///   file is being built). Every matching specification, again, where the
    ///   C marks only the first (`n->f = 1; return (1);`): `-i:80 -iTCP` on a
    ///   TCP port-80 socket exits 1 there.
    /// * The bare `-i` and `-N` items the same way: the C sets `Fnet = 2` and
    ///   `Fnfs = 2` in `link_lfile()`, for every file it keeps while building
    ///   the process, and `-a` is only applied at print time. So `lsof -a -p P
    ///   -i -d 3` lists nothing and exits **0** when P has a socket on another
    ///   fd — measured; judging by the listed rows had made it 1.
    /// * A socket that `-s` vetoes locates nothing: the C drops it by state
    ///   before it is linked or matched (`-a -p P -i:80 -s TCP:ESTABLISHED`
    ///   on a listener exits 1 with `Internet address not located: :80`).
    pub fn locate(&self, gathered: &[Process]) -> Located {
        let mut found = Located {
            pids: vec![false; self.pids.len()],
            pgids: vec![false; self.pgids.len()],
            uids: vec![false; self.uids.len()],
            users: vec![false; self.users.len()],
            commands: vec![false; self.commands.len()],
            command_regexes: vec![false; self.command_regexes.len()],
            inet: vec![false; self.inet.specs.len()],
            inet_all: false,
            nfs: false,
            states: vec![false; self.state_filter.as_ref().map_or(0, |f| f.include.len())],
            tasks: false,
            paths: vec![false; self.path_items.len()],
        };
        // `is_proc_excl` requires all of these under `-a` before `-c` is even
        // compared — the task kind among them, so a process that is not a
        // task under `-K -a` does not locate its command.
        let and_kinds = self.specified().intersection(
            SelKinds::PID
                .union(SelKinds::UID)
                .union(SelKinds::PGID)
                .union(SelKinds::TASK),
        );
        let with_tasks = pids_with_tasks(gathered);
        let sockets_only = self.socket_rows_only();
        let path_index = PathIndex::new(&self.path_items, self.paths_identified);
        let every = self.reads_every_process();
        for p in gathered {
            let excluded = self.excludes_process(p);
            if excluded && !every {
                continue;
            }
            // Under `-E`/`+E` an excluded process is read for its rows
            // alone: `is_proc_excl()` has said no before it marks an item,
            // and before its rows inherit a kind, the task's among them
            // (measured: `-E -K -u ^root -i UDP`, every task root's, says
            // `no tasks located`).
            let kinds = if excluded {
                SelKinds::NONE
            } else {
                self.entry_kinds(p, &with_tasks)
            };
            let passes = !excluded && (!self.and_mode || kinds.contains(and_kinds));
            if !excluded {
                self.mark_process_items(p, &mut found);
            }
            // And not one a `-c ^` names, read under `-E`/`+E`: the C's
            // `is_cmd_excl()` returned at the exclusion, before `sp->f` or
            // `CmdRx[i].mc` could be set (`lib/proc.c:518-550`).
            if passes && !self.command_excluded(p) {
                for (hit, c) in found.commands.iter_mut().zip(&self.commands) {
                    *hit |= self.command_matches(c, p);
                }
                for (hit, r) in found.command_regexes.iter_mut().zip(&self.command_regexes) {
                    *hit = *hit || r.is_match(p.command_bytes());
                }
            }
            // Its files are examined only if the process passed the command
            // test as well — or when the C reads every process.
            if !every && (!passes || (self.and_mode && !self.proc_selected(kinds))) {
                continue;
            }
            self.mark_file_items(p, kinds, &path_index, sockets_only, &mut found);
        }
        found
    }

    /// The process-level items `p` locates: `is_proc_excl()`'s marks.
    fn mark_process_items(&self, p: &Process, found: &mut Located) {
        for (hit, &pid) in found.pids.iter_mut().zip(&self.pids) {
            *hit |= p.pid == pid;
        }
        for (hit, &g) in found.pgids.iter_mut().zip(&self.pgids) {
            *hit |= p.pgid == Some(g);
        }
        for (hit, s) in found.uids.iter_mut().zip(&self.uids) {
            *hit |= p.uid == Some(s.uid);
        }
        for (hit, u) in found.users.iter_mut().zip(&self.users) {
            *hit |= user_matches(u, p.user.as_deref());
        }
    }

    /// The items `p`'s rows locate, as the C's rows locate them while it
    /// builds them; `kinds` is what the entry itself matched.
    fn mark_file_items(
        &self,
        p: &Process,
        kinds: SelKinds,
        path_index: &PathIndex<'_>,
        sockets_only: bool,
        found: &mut Located,
    ) {
        // A state is located by a socket in it, whatever else happens to
        // the row: the C marks `TcpStI` while it reads the socket, before
        // `-d`, `-i` or `-a` have had a say — measured, `lsof -a -p P -d
        // 10 -sTCP:LISTEN` exits 0 on a P whose listener is fd 4.
        if let Some(filter) = &self.state_filter {
            for f in &p.files {
                if let Some(state) = f.socket.as_ref().and_then(|s| s.filter_state()) {
                    for (hit, want) in found.states.iter_mut().zip(&filter.include) {
                        *hit |= state == *want;
                    }
                }
            }
        }
        for f in p.files.iter().filter(|f| self.state_matches(f)) {
            for (hit, spec) in found.inet.iter_mut().zip(&self.inet.specs) {
                *hit = *hit || spec.matches(f);
            }
            // The C sets `Fnet = 2` in `link_lfile()` from the same `SELNET`
            // that selects the row (`lib/proc.c:896`), so the bare `-i` is
            // located by what it selects: on FreeBSD, with a state to
            // include, a socket in that state of either version, and no
            // other (DIVERGENCES 181).
            found.inet_all |= self.bare_inet_selects(f);
            found.nfs |= self.nfs_only && self.is_nfs_file(f);
            // `Ftask = 2` in `link_lfile()`: a file is linked when it
            // matched anything, and a task's files all inherit the task
            // kind, so any row of a task locates the item — printed or not,
            // as `-a -d 999` on a multi-threaded process exits 0, measured.
            // Any row the C builds, that is: under `-a` with `-i` or `-U`
            // it builds a task's sockets alone. The Linux backend builds
            // the same (`socket_rows_only`); Windows builds only sockets
            // under `-i`/`-U` too, but adds its thread rows, which give
            // the process's sockets the task kind and are not sockets
            // themselves.
            found.tasks |= self.tasks == TaskMode::Always
                && !(sockets_only && f.fd == FdType::Task)
                && kinds.union(self.file_kinds(f)).contains(SelKinds::TASK);
            // A path is marked as the file is examined, too: the C sets
            // `Sfile[].f` in `is_file_named()` while it builds the file,
            // before `-a` is applied. So `lsof -a -p P -d 0 FILE`, P
            // holding FILE on fd 3, lists nothing and exits 0; lsof-rs had
            // asked the rows it printed, and exited 1.
            path_index.mark(
                f,
                || self.row_nfs_dir(f),
                &mut found.paths,
                || self.path_matches(f),
            );
        }
    }

    /// The set of selector kinds this run specified — the C's `Selflags`
    /// (`src/main.c:1199-1240`). Empty means "no selectors at all", the C's
    /// `AllProc`: everything is listed.
    pub fn specified(&self) -> SelKinds {
        let mut k = SelKinds::NONE;
        if !self.pids.is_empty() {
            k.insert(SelKinds::PID);
        }
        if !self.users.is_empty() || !self.uids.is_empty() {
            k.insert(SelKinds::UID);
        }
        if !self.commands.is_empty() || !self.command_regexes.is_empty() {
            k.insert(SelKinds::CMD);
        }
        if !self.pgids.is_empty() || !self.ppid_filter.is_empty() {
            k.insert(SelKinds::PGID);
        }
        if self.fd_filter.is_some() {
            k.insert(SelKinds::FD);
        }
        if self.inet.bare() {
            k.insert(SelKinds::NET);
        }
        if !self.inet.specs.is_empty() {
            k.insert(SelKinds::NA);
        }
        if self.unix_only {
            k.insert(SelKinds::UNX);
        }
        if self.nfs_only {
            k.insert(SelKinds::NFS);
        }
        // Only an explicit `-K` specifies the kind. `TaskMode::WhenUnselected`
        // is the *absence* of a selector — it lists tasks precisely because
        // nothing was specified — so adding it here would turn every bare run
        // into a selected one.
        if self.tasks == TaskMode::Always {
            k.insert(SelKinds::TASK);
        }
        if self.has_path_filter() {
            k.insert(SelKinds::NM);
        }
        if self.max_links.is_some() {
            k.insert(SelKinds::NLINK);
        }
        k
    }

    /// Whether this run asks about Internet files alone: the C's `Selinet`
    /// (`main.c:1236-1240`). No path and no `+d`/`+D` argument, and some
    /// selector given, every one of them `-i` (bare or with an address):
    /// [`SelKinds::NET`] and [`SelKinds::NA`] and nothing else — a path or a
    /// `+d`/`+D` is [`SelKinds::NM`], as the C's `GOx1 < argc` and `enter_dir()`
    /// make them `SELNM`. Exclusions, `-s`, `-T`, `-E`, `-a` and `-t` are no
    /// selectors, so `-i -p ^1` and `-t -i` are still `-i` alone, and `-s
    /// TCP:LISTEN` with no `-i` is not (no selector at all is every file).
    /// Read from what was given, before any path argument is examined:
    /// [`Selection::path_fs_devices`] is filled from the table this decides
    /// on.
    pub fn inet_only(&self) -> bool {
        let given = self.specified();
        !given.is_empty() && given.without(SelKinds::NET.union(SelKinds::NA)).is_empty()
    }

    /// The NFS mount a file on device `dev` at `path` is on, as the C's
    /// `process_proc_node()` finds it (`dnode.c:735-744`): with `HasNFS` at
    /// 2, the newest recorded NFS mount on that device whose directory is a
    /// plain prefix of the path, bytes against bytes, as `strncmp()` tests
    /// it (no component boundary: measured, a mount listed at `/tmp/d`
    /// names `/tmp/d/f` and the directory itself). The caller asks it only
    /// of what the C types `N_REGLR`: no device node, FIFO, socket or
    /// anonymous inode. A mount whose directory is empty is skipped, as the
    /// C's `mp->dirl` test skips it: only a faked table can list one, and it
    /// would otherwise make every file on its device `N_NFS`.
    pub fn nfs_mount_of(&self, dev: u64, path: &[u8]) -> Option<&MountEntry> {
        if self.has_nfs != 2 {
            return None;
        }
        self.nfs_mounts.iter().find(|m| {
            let dir = m.dir.as_encoded_bytes();
            m.device == Some(dev) && !dir.is_empty() && path.starts_with(dir)
        })
    }

    /// Whether `f` is a file `-N` selects: one the C types `N_NFS`. By its
    /// mount where the CLI recorded the mounts ([`Selection::row_nfs_mount`]),
    /// and by its device alone where it recorded only devices. Never an `-e`
    /// row, which was never `stat`ed.
    fn is_nfs_file(&self, f: &OpenFile) -> bool {
        if self.nfs_mounts.is_empty() {
            return f
                .fs_device
                .filter(|_| !f.is_exempt())
                .is_some_and(|dev| self.nfs_devices.contains(&dev));
        }
        self.row_nfs_mount(f).is_some()
    }

    /// The NFS mount the C found `f` on, where it typed it `N_NFS` (Linux,
    /// `dnode.c:735-744`): of what it types `N_REGLR` — no device node, FIFO,
    /// socket or anonymous inode — the mount [`Selection::nfs_mount_of`]
    /// finds for its device and the name the row was built from. `None` for
    /// an `-e` row, never `stat`ed, and wherever the CLI recorded no mounts.
    fn row_nfs_mount(&self, f: &OpenFile) -> Option<&MountEntry> {
        let dev = f.fs_device.filter(|_| !f.is_exempt())?;
        let reglr = !f.is_socket()
            && !matches!(
                f.file_type,
                FileType::Chr | FileType::Block | FileType::Fifo
            )
            && !matches!(&f.file_type, FileType::Other(s) if s == "a_inode");
        if !reglr {
            return None;
        }
        self.nfs_mount_of(dev, f.base_name().unwrap_or_default().as_bytes())
    }

    /// The directory of `f`'s own NFS mount, which a file-system item is
    /// asked about ([`FsItemMount::names`]).
    fn row_nfs_dir(&self, f: &OpenFile) -> Option<&OsStr> {
        if self.nfs_mounts.is_empty() {
            return None;
        }
        self.row_nfs_mount(f).map(|m| m.dir.as_os_str())
    }

    /// Whether one of the file-system items of device `dev` names `f`, a
    /// file on it: any item that recorded no mount (every backend but
    /// Linux, the C's `isfn.c`), else one whose mount [`FsItemMount::names`]
    /// it; a device of [`Selection::path_fs_devices`] with no item indexed
    /// is named by the device alone. Only `dev`'s items are asked, by
    /// [`Selection::path_fs_items`] (one lookup, which also stands for the
    /// device test), and the row's own NFS mount is looked up only when one
    /// of them has a mount to ask: no cost to a file on no named file
    /// system.
    fn fs_items_name(&self, dev: u64, f: &OpenFile) -> bool {
        let Some(of_dev) = self.path_fs_items.get(&dev) else {
            return self.path_fs_devices.contains(&dev);
        };
        let mut row = None;
        of_dev.iter().any(
            |&i| match self.path_items.get(i).and_then(|it| it.fs_mount.as_ref()) {
                None => true,
                Some(m) => m.names(*row.get_or_insert_with(|| self.row_nfs_dir(f))),
            },
        )
    }

    /// Enter a file-system item: one of the mounts a path argument named,
    /// of device `dev`, with the mount it keeps on Linux (`fs_mount`, `None`
    /// elsewhere). It is appended to [`Selection::path_items`], so the C's
    /// order of entry is kept, and indexed by its device.
    pub fn add_fs_item(&mut self, dev: u64, name: OsString, fs_mount: Option<FsItemMount>) {
        let i = self.path_items.len();
        self.path_fs_devices.insert(dev);
        self.path_fs_items.entry(dev).or_default().push(i);
        self.path_items.push(PathItem {
            id: None,
            fs_device: Some(dev),
            name,
            spelled: None,
            fs_mount,
        });
    }

    /// Whether the C reads its mount table on this run: always but under
    /// `-i` alone ([`Selection::inet_only`]), and then too when an `-e` or
    /// `+e` was given, which its check needs (`dproc.c:670-671`,
    /// `main.c:1137-1160`). Measured, counting the `alarm(15)` around each
    /// call of its child: none for `-i`, `-i -s TCP:LISTEN`, `-t -i`, `-a
    /// -i`, `-i -p ^1`, `-i -u ^root`, `-i -K i` or bare `-i -g`; 116 for
    /// `-i -d ^3`, `-i -g 1`, `-i -K`, `-i -U`, `-i -e X`, `-s TCP:LISTEN`
    /// alone, `-t`, `-U` and a plain run. `-f` does not change it: the C
    /// `stat`s the table under `-f` too, and checks `-e` against it.
    pub fn needs_mount_table(&self) -> bool {
        !self.exempt_fs.is_empty() || !self.inet_only()
    }

    /// Whether a backend must enumerate `p` at all — the only safe way to skip
    /// work, now that selection ORs.
    ///
    /// This is *not* "is `p` selected": under the OR rule a file selecter can
    /// select a file of a process that matches no process selecter, so
    /// `lsof -d 3 -p PID` has to walk every process on the host. Skipping is
    /// therefore allowed only when no file selecter was given (so nothing but
    /// the process selecters can bring a row in), or under `-a`, where a
    /// process failing any specified process selecter can contribute nothing.
    /// The C gets the same effect from `is_proc_excl`'s `Selflags == SELPID`
    /// equality tests (`lib/proc.c:684-720`) — "is this the *only* selecter".
    ///
    /// One case walks more than it needs to print, because the C does and a
    /// search item can see it: with two or more process selecters and no
    /// `-a`, `is_proc_excl` skips nothing (only `Selflags == SELPID` and its
    /// like skip), so the C reads every process — and a `-s` state is located
    /// by a socket in ANY process it read. Measured: `lsof -p P -u X
    /// -sTCP:LISTEN` exits 0 on a host with a listener elsewhere, where
    /// `-p P` or `-u X` alone exits 1. Nothing else a walk locates can differ
    /// there, so the wider walk is taken only when `-s` names a state — or
    /// when the walk itself says something: with an NFS mount listed every
    /// per-file `stat` of every process walked is avoided under `-b`, and
    /// says so unless `-w` (measured: `lsof -b -K -p P` warns of each kernel
    /// thread's `cwd` and `root`; DIVERGENCES 124).
    pub fn selects_process(&self, p: &Process) -> bool {
        if self.excludes_process(p) {
            return false;
        }
        let specified = self.specified();
        if specified.is_empty() {
            return true;
        }
        if !self.and_mode && specified.intersects(SelKinds::FILE) {
            return true;
        }
        let locates_states = self
            .state_filter
            .as_ref()
            .is_some_and(|f| !f.include.is_empty());
        // `-K` is one of `is_proc_excl`'s kinds too: `-K -p P` reads every
        // process in the C, not P and the other processes' threads.
        let walked_kinds = specified.intersection(SelKinds::PROC.union(SelKinds::TASK));
        let walk_warns = self.has_nfs != 0 && self.blocking.avoid && !self.omit_unreadable;
        if (locates_states || walk_warns) && !self.and_mode && walked_kinds.count() > 1 {
            return true;
        }
        self.proc_selected(self.proc_kinds(p))
    }

    /// Whether the process *itself* satisfied the process-level selecters,
    /// under this run's OR/AND rule. A file's fate is decided by its own kind
    /// set, not by this; the two things that still ask are the bare
    /// process-row case in [`Selection::apply`] and the backend fast path.
    fn proc_selected(&self, kinds: SelKinds) -> bool {
        let spec = self.specified().intersection(SelKinds::PROC);
        if spec.is_empty() {
            return true;
        }
        if self.and_mode {
            kinds.contains(spec)
        } else {
            !kinds.is_empty()
        }
    }

    /// Whether any process-level selector (`-p` / `-u` / `-c` / `-g`) was given.
    pub fn has_process_selector(&self) -> bool {
        self.specified().intersects(SelKinds::PROC)
    }

    /// Whether the only rows this run can print are sockets — so a backend may
    /// skip collecting everything else instead of collecting it to be dropped.
    ///
    /// Derived from [`Selection::apply`]'s rule, not guessed at: a row survives
    /// when `inherited ∪ file_kinds(f)` is non-empty. A socket satisfies `-i`
    /// and `-U`; a mapped file, a cwd, a root, an executable and a plain fd
    /// satisfy neither, and can only come back through one of the other kinds.
    /// So under the OR every one of these has to be absent:
    ///
    /// * a **process** selecter (`-p`/`-u`/`-c`/`-g`) — a process it matches
    ///   contributes `inherited`, which selects *every* file it holds. This is
    ///   the OR rule, measured in P4: `lsof -N -p P` prints all of P's files.
    /// * `-d` (FD), a path/`+d`/`+D` argument (NM), `+L` (NLINK), `-N` (NFS) —
    ///   each is a file kind a non-socket row can match.
    /// * `-K` (TASK) — a task entry inherits it and brings its whole file set.
    /// * `-E`/`+E`, which is not a `SelKinds` at all: a peer process's **pipe**
    ///   rows are force-selected past the OR (`Lf->sf = Selflags`), so pipes
    ///   survive a run that specified only `-i`.
    ///
    /// An empty specified set is `AllProc` — everything prints — so it is not
    /// socket-only either.
    ///
    /// Under `-a` any network selecter is enough, whatever else is given:
    /// every printed row must then carry a network kind, and only a socket
    /// can. That is the C's own rule, and it decides more than what prints:
    /// `dproc.c` sets `Ckscko` when `Fand || !(Selflags & ~SELNW)`, so a
    /// process's cwd, root, executable, mapped files and non-socket fds are
    /// never built — never linked, and so never locate `-K` or `-N`. Measured:
    /// `lsof -V -K -a -p P -U` on a multi-threaded P that holds no socket says
    /// `no tasks located` and exits 1; lsof-rs located the task through rows
    /// the C does not build, and exited 0 (DIVERGENCES 33).
    pub fn socket_rows_only(&self) -> bool {
        let spec = self.specified();
        let net = SelKinds::NET.union(SelKinds::NA).union(SelKinds::UNX);
        spec.intersects(net)
            && (self.and_mode || spec.without(net).is_empty())
            && (self.endpoints.is_none() || self.endpoints_in_core)
    }

    /// Whether, for `p`, nothing but its sockets can reach the output: the
    /// run's [`Selection::socket_rows_only`], or the C's per-process
    /// `Ckscko` (`dproc.c:263-286, 909-916`). When the run ORs a network
    /// selecter (`-i`, `-U`) with process selecters only — no `-a`, no
    /// `-d`, path, `+L` or `-N`, no `-E`/`+E` — the C sets `Cckreg`, and for
    /// each process it reads, `Ckscko` is set unless the process matched one
    /// of the process selecters (`sf & SelProc`, `-K` among them for a
    /// task): such a process has its fds read for sockets, and no cwd, rtd,
    /// txt or mapping at all. Nothing else of it could be listed, so the
    /// listing is the same; what differs is what the walk says and costs.
    /// Measured with an NFS mount listed: `lsof -b -U -p P` warns of P's
    /// calls and of every other process's fds, and of no other process's
    /// cwd, root, executable or mapping (DIVERGENCES 124). Under `-E`/`+E`
    /// on Linux the C sets no per-process `Ckscko` (`if (Cckreg && !FeptE)`),
    /// so the run's own, set, holds for every process, a process the
    /// selecters name included: measured, `lsof -E -p P -i UDP` lists P's
    /// sockets alone, where without `-E` it lists all of P's files (row 56).
    pub fn sockets_only_for(&self, p: &Process) -> bool {
        if self.socket_rows_only() {
            return true;
        }
        let spec = self.specified();
        let net = SelKinds::NET.union(SelKinds::NA).union(SelKinds::UNX);
        let by_process = SelKinds::PROC.union(SelKinds::TASK);
        let files = SelKinds::FILE.without(net);
        let conditional = spec.intersects(net)
            && !self.and_mode
            && !spec.intersects(files)
            && spec.intersects(by_process)
            && (self.endpoints.is_none() || self.endpoints_in_core);
        conditional && (self.reads_every_process() || !self.proc_kinds(p).intersects(by_process))
    }

    /// Whether the C reads every process, as it does under `-E`/`+E`
    /// (`process_id()`: `if (!FeptE) return (1)`), where the backend leaves
    /// them to the core ([`Selection::endpoints_in_core`]): then a process
    /// that fails the AND, or that a `^` excludes, is read, and its rows
    /// locate a search item as any process's do, though it locates no
    /// process-level item it fails and is not printed for it (DIVERGENCES
    /// 56). A process a `-p ^`, `-u ^` or `-g ^` excludes is read with none
    /// of its process-level marks (`is_proc_excl()` returns before it sets
    /// one), so a row of it that a file-level item selects (a name, `-i`,
    /// `-U`, `-d`, …) is listed when the AND holds for that row alone, as
    /// `is_file_sel()` decides; a `-c ^` is ignored
    /// ([`Selection::excludes_process`]). Measured: `lsof -V -E -K -a -p P`, P single-threaded, prints
    /// nothing and exits 0, the task some other process has locating `-K`.
    pub fn reads_every_process(&self) -> bool {
        self.endpoints.is_some() && self.endpoints_in_core
    }

    /// Whether the C reads `p` at all: not when a `-p ^`, `-u ^`, `-c ^` or
    /// `-g ^` exclusion names it. `is_proc_excl()` and `is_cmd_excl()` drop
    /// such a process before any of its files is read (`dproc.c:895-907`),
    /// whatever else is selected, except under `-E`/`+E`, where the C reads
    /// it anyway for its endpoints (`if (!FeptE) return (1)`; DIVERGENCES
    /// 56). Measured with an NFS mount listed: `lsof -b -u ^root` warns of
    /// no root process's calls, and `lsof -S 2 -p ^P` costs nothing for a
    /// P whose descriptor is on a mount that answers slowly.
    pub fn reads_process(&self, p: &Process) -> bool {
        self.endpoints.is_some() || !self.excludes_process(p)
    }

    /// Whether `-t` can be answered from the process table alone, skipping
    /// every file: nothing it prints may depend on one. That rules out every
    /// file selecter — [`SelKinds::FILE`], the mask that also decides a
    /// process with no rows is no result, so the two cannot drift apart — and
    /// `-s`, whose states are search items only a socket can locate
    /// (DIVERGENCES 32). Both backends had spelt the condition out by hand and
    /// missed `+L`, `-U` and `-N`, so `lsof -t +L1` and `lsof -t -U` printed
    /// no PID at all where the C prints every process holding such a file.
    /// An explicit `-K` needs the files too: a task is selected, and located,
    /// only through a row of its own, and the fast path builds no task
    /// entries at all, so `lsof -t -K -p P` printed P alone where the C
    /// prints every process with a task (DIVERGENCES 33).
    pub fn terse_skips_files(&self) -> bool {
        // `+E` prints the PID of a process holding an end, which only its
        // rows can tell; and where the core names the ends (Linux), under
        // either the C reads every socket, which asks the kernel for the UNIX
        // sockets' ends, and what that asking says, or the run's end where
        // it fails, is the C's (DIVERGENCES 56).
        self.terse
            && !(self.reads_every_process() && self.endpoints == Some(EndpointMode::Files))
            && !(self.endpoints_in_core && self.endpoints.is_some())
            && !self.specified().intersects(SelKinds::FILE)
            && self.state_filter.is_none()
            && self.tasks != TaskMode::Always
    }

    /// Whether any path / directory-tree filter was given.
    pub fn has_path_filter(&self) -> bool {
        !self.paths.is_empty()
            || !self.dir_trees.is_empty()
            || !self.dirs_one_level.is_empty()
            || !self.path_fs_devices.is_empty()
    }

    /// Whether a `+D`/`+d` directory filter was given — which forces full
    /// enumeration rather than the Restart Manager fast path.
    pub fn has_dir_trees(&self) -> bool {
        !self.dir_trees.is_empty() || !self.dirs_one_level.is_empty()
    }

    /// Name `f` by the path item it locates, as `is_file_named()` does: it
    /// copies the item's name over the row's (`dfile.c:301-319`) whenever it
    /// finds one, whatever else selected the row or drops it, so `lsof -p P
    /// fx/reg.txt` lists every file of P and names that one `fx/reg.txt`.
    /// The table's NAME, `-F n` and JSON's `name` all show it; an addition
    /// the backend made (`(path dev=…)`, `(stat: …)`) stays, as the C's
    /// `Lf->nma` does, and a ` (deleted)` the link carried goes, as it is in
    /// the C's `Namech` (measured on a file deleted under another link). A
    /// socket keeps its own: the C has entered its name before it asks
    /// (`dsock.c:3691`). A file-system item names nothing (DIVERGENCES 139,
    /// 17).
    fn rename_located(&self, ix: &PathIndex<'_>, f: &mut OpenFile) {
        if let Some(name) = self.located_name(ix, f) {
            f.set_base_name(&name);
        }
    }

    /// The name [`Selection::rename_located`] gives `f`, if it gives one.
    fn located_name(&self, ix: &PathIndex<'_>, f: &OpenFile) -> Option<String> {
        if f.is_socket() {
            return None;
        }
        // No NFS mount is asked for: the item a file system locates is a
        // file-system item, which names nothing (`row_name`), whichever
        // of a device's it is.
        ix.bound(f, || None)
            .and_then(|i| self.path_items.get(i))
            .and_then(PathItem::row_name)
            .map(|name| {
                if cfg!(windows) {
                    name.to_string_lossy().into_owned()
                } else {
                    crate::carried::carry(name.as_encoded_bytes()).into_owned()
                }
            })
    }

    /// Apply the full selection to a backend's raw output, returning the
    /// processes to display with their files already filtered.
    ///
    /// This is `lib/proc.c:is_file_sel` with the same structure: build the set
    /// of selecters each file matched, then test that set against the
    /// specified set — non-empty for the OR, complete for `-a`.
    pub fn apply(&self, procs: Vec<Process>) -> Vec<Process> {
        self.apply_with(procs, crate::endpoints::EndpointTables::default())
    }

    /// [`Selection::apply`], with what the backend found beside the rows for
    /// `-E`/`+E` ([`Backend::take_endpoint_tables`](crate::Backend::take_endpoint_tables)):
    /// a UNIX socket's peer and a pseudoterminal master's index, which no row
    /// carries.
    pub fn apply_with(
        &self,
        procs: Vec<Process>,
        tables: crate::endpoints::EndpointTables,
    ) -> Vec<Process> {
        if let (Some(mode), true) = (self.endpoints, self.endpoints_in_core) {
            let index = crate::endpoints::Index::build_with(
                &procs,
                self.command_width,
                tables,
                self.mqueue_device,
            );
            let candidates = (mode == EndpointMode::Files)
                .then(|| crate::endpoints::Candidates::of(&procs, &index));
            let mut out = self.apply_rows(procs);
            crate::endpoints::annotate(&index, &mut out, candidates, mode);
            return out;
        }
        self.apply_rows(procs)
    }

    /// [`Selection::apply`] but for the ends `-E`/`+E` name.
    fn apply_rows(&self, procs: Vec<Process>) -> Vec<Process> {
        let specified = self.specified();
        let with_tasks = pids_with_tasks(&procs);
        // Where a path names a row, the row is named by it (see
        // `rename_located`); only where files have identities, as only there
        // does a row locate an item the C's way.
        let naming = (self.paths_identified && !self.path_items.is_empty())
            .then(|| PathIndex::new(&self.path_items, true));
        let mut out = Vec::new();
        let every = self.reads_every_process();
        for mut p in procs {
            // Any `^` negation: before all other selection. Under `-E`/`+E`
            // the process is read all the same, with no process-level mark,
            // and a row a file-level item selects is listed (see
            // [`Selection::reads_every_process`]); with no item at all
            // (`AllProc`) none is selected, so it is not listed.
            let excluded = self.excludes_process(&p);
            if excluded && (!every || specified.is_empty()) {
                continue;
            }
            // The kinds this process matched. A file inherits them only if the
            // process matched something, the C's `PS_PRI` gate on
            // `Lf->sf = Lp->sf` (`lib/proc.c:178`).
            let inherited = if excluded {
                SelKinds::NONE
            } else {
                self.entry_kinds(&p, &with_tasks)
            };
            let peer_only = !excluded && p.endpoint_peer && inherited.is_empty();
            // A FreeBSD TCP socket in a state `-s` includes is selected by
            // that alone ([`Selection::state_selects`]), in every process the
            // C reads: not in one `is_proc_excl()` drops before its files are
            // read, as `-p Q -s TCP:LISTEN` drops every process but Q.
            let states_select = !excluded && self.includes_states() && self.selects_process(&p);
            let keeps = |f: &crate::model::OpenFile| {
                // `-s` is not a list option: it can only veto. Its exclusion
                // form is the C's `SELEXCLF`, which outranks even the OR
                // (`lib/proc.c:572`).
                if !self.state_matches(f) {
                    return false;
                }
                if specified.is_empty() {
                    return true; // AllProc
                }
                // `+E`: a pipe row of a process pulled in only as an endpoint
                // peer is force-selected, exactly as the C does it
                // (`Lf->sf = Selflags`, `lib/proc.c:958`), so it survives both
                // the OR and the `-a` test.
                let sf = if peer_only {
                    if f.file_type != FileType::Pipe {
                        return false;
                    }
                    specified
                } else {
                    let mut sf = inherited.union(self.file_kinds(f));
                    if states_select && self.state_selects(f) {
                        sf.insert(SelKinds::NET);
                    }
                    sf
                };
                if sf.is_empty() {
                    return false;
                }
                // `-a` requires every specified kind, `-K`'s included: the
                // process's own rows have it only when the process has tasks
                // ([`Selection::entry_kinds`]). It had been dropped from the
                // requirement, which matched the C on a multi-threaded process
                // and listed a single-threaded one the C does not.
                !self.and_mode || sf.contains(specified)
            };
            // A path names the rows it locates as they are read. A list no
            // row of which is renamed and every row of which is kept is left
            // as it is, and so still shared with the other entries that
            // share it: a `-K` thread's with its process's (`Files`); one
            // that loses rows is made of the rows kept alone.
            let renames = naming.as_ref().is_some_and(|ix| {
                p.files
                    .iter()
                    .any(|f| self.state_matches(f) && self.located_name(ix, f).is_some())
            });
            if let (Some(ix), true) = (&naming, renames) {
                p.files.retain_mut(|f| {
                    if !self.state_matches(f) {
                        return false;
                    }
                    self.rename_located(ix, f);
                    keeps(f)
                });
            } else if !p.files.iter().all(keeps) {
                p.files.keep(keeps);
            }
            if p.files.is_empty() {
                // A process with no rows left is a result only when it was
                // itself selected and no file selecter was given — the case
                // where the renderer prints a bare process line.
                // `-K` adds one more way to have no result: a run that
                // specified tasks, on an entry that is not one and matched
                // nothing else, is not selected at all — `lsof -K` prints the
                // tasks and no line for the process — and under `-a` an entry
                // that is not a task is not selected whatever else it matched.
                // This lives here rather than in `proc_selected` because that
                // predicate also scopes the backend's fd walk, which has to
                // read a process before anyone knows whether it has tasks.
                let task_only_miss = specified.contains(SelKinds::TASK)
                    && !inherited.contains(SelKinds::TASK)
                    && (self.and_mode || inherited.is_empty());
                // And a process its backend read and found nothing to show
                // in is not a bare line either: where the C lists a process
                // only through its files, it has no line at all.
                if excluded
                    || p.unlisted
                    || !self.proc_selected(inherited)
                    || specified.intersects(SelKinds::FILE)
                    || peer_only
                    || task_only_miss
                {
                    continue;
                }
            }
            out.push(p);
        }
        out
    }
}

/// [`Selection::path_items`] indexed for [`Selection::locate`] and
/// [`Selection::apply`], so each file examined is looked up once rather than
/// compared with every item: a `+D` makes an item of every entry under it,
/// and a whole host has thousands of files.
///
/// A row locates **one** item, the one the C's `is_file_named()` meets first
/// (`dfile.c:212-321`): it walks the items by device and inode, then the
/// file-system ones, each in a hash chain `hashSfile()` built, marks the
/// first that names the row and returns. Two names for one file, one file
/// and its file system, or one source naming two mounts of one device are
/// so two items of which a row locates one, and `-V` reports the other
/// (DIVERGENCES 17, 84, 125). Which one is the chain's order, reproduced
/// here: `ck_file_arg()` prepends each item to `Sfile` (`arg.c:249`), and
/// `hashSfile()` walks `Sfile` and puts the first it meets for a bucket at
/// the bucket's head and each later one just after it (`dfile.c:163-174`).
/// So a chain is the item entered last, then the rest in the order they were
/// entered, and of the items with one key the row takes the last entered
/// when that is the bucket's head, and else the first. Measured: `fx/reg.txt
/// fx/hard.txt` binds `hard.txt`, and adding a third argument, a file whose
/// inode falls in the same bucket, binds `reg.txt`.
struct PathIndex<'a> {
    items: &'a [PathItem],
    by_id: HashMap<crate::model::FileId, Span>,
    /// Every file-system item of a device, in the order entered: on Linux
    /// the first the chain meets may not name a file of that device, and
    /// the next is asked (`FsItemMount::names`), so a span is not enough.
    /// There is one item per mount a file-system argument names, a few.
    by_fs: HashMap<u64, Vec<usize>>,
    /// Every item by its name as typed, for a socket's bound path: the C
    /// compares that with every argument, a file system's included.
    by_name: HashMap<&'a OsStr, Span>,
    /// The item entered last in each of the C's buckets, the head of its
    /// chain: by device and inode, by file system, and by name.
    id_heads: HashMap<u16, usize>,
    fs_heads: HashMap<u16, usize>,
    name_heads: HashMap<u16, usize>,
    /// On a backend that matches names, every item, lowercased: compared with
    /// the name of a file the path filter selects, as it is selected.
    by_prefix: Vec<(usize, String)>,
}

/// The first and the last item entered with one key: all a chain needs of
/// them, as it meets one of the two first.
#[derive(Clone, Copy)]
struct Span {
    first: usize,
    last: usize,
}

impl Span {
    /// Record item `i`, entered after every item recorded before it.
    fn enter(span: Option<Span>, i: usize) -> Span {
        Span {
            first: span.map_or(i, |s| s.first),
            last: i,
        }
    }

    /// The item of this key the chain meets first, whose head is `head`.
    fn first_met(span: Option<&Span>, head: Option<&usize>) -> Option<usize> {
        let span = span?;
        Some(if head == Some(&span.last) {
            span.last
        } else {
            span.first
        })
    }
}

/// glibc's `major()` and `minor()` of a packed `dev_t`, the C's
/// `GET_MAJ_DEV` and `GET_MIN_DEV` on Linux.
fn dev_parts(dev: u64) -> (u64, u64) {
    let major = ((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff);
    let minor = (dev & 0xff) | ((dev >> 12) & 0xffff_ff00);
    (major, minor)
}

/// The C's `SFHASHDEVINO(maj, min, ino, mod)` (`dfile.c:53-55`):
/// `(((maj + 1) * (min + 1) + ino) * 31415) & (mod - 1)`. Its `int` casts
/// keep the low bits, which are all the mask takes, so wrapping 64-bit
/// arithmetic gives the same bucket. `mask` is `mod - 1`: 4093 for the
/// device-and-inode table (`SFDIHASH` is 4094, not the power of two its
/// comment asks for, so bit 1 never counts) and 1023 for the file-system one.
fn dev_ino_bucket(dev: u64, ino: u64, mask: u64) -> u16 {
    let (major, minor) = dev_parts(dev);
    let h = major
        .wrapping_add(1)
        .wrapping_mul(minor.wrapping_add(1))
        .wrapping_add(ino)
        .wrapping_mul(31415)
        & mask;
    // The masks are under 2^16.
    u16::try_from(h).unwrap_or(u16::MAX)
}

/// The C's `hashbyname(nm, SFNMHASH)` (`lib/misc.c:829-840`): each byte, a
/// signed `char` on the hosts it builds for, XORed in shifted by 0 to 7 in
/// turn, times 31415, masked to 4096 buckets.
fn name_bucket(name: &OsStr) -> u16 {
    let mut h: i32 = 0;
    let mut shift = 0u32;
    for &b in name.as_encoded_bytes() {
        h ^= i32::from(b as i8).wrapping_shl(shift);
        shift = if shift == 7 { 0 } else { shift + 1 };
    }
    // Masked to 12 bits, so it fits.
    u16::try_from(h.wrapping_mul(31415) & 4095).unwrap_or(u16::MAX)
}

const ID_MASK: u64 = 4093;
const FS_MASK: u64 = 1023;

impl<'a> PathIndex<'a> {
    /// With `identified`, an item with no identity is an argument that could
    /// not be `stat`ed. The C drops it, and nothing finds it by name here:
    /// with identities, nothing is matched by name (DIVERGENCES 60).
    fn new(items: &'a [PathItem], identified: bool) -> Self {
        let mut ix = PathIndex {
            items,
            by_id: HashMap::new(),
            by_fs: HashMap::new(),
            by_name: HashMap::new(),
            id_heads: HashMap::new(),
            fs_heads: HashMap::new(),
            name_heads: HashMap::new(),
            by_prefix: Vec::new(),
        };
        for (i, item) in items.iter().enumerate() {
            let name = item.name.as_os_str();
            let span = ix.by_name.get(name).copied();
            ix.by_name.insert(name, Span::enter(span, i));
            ix.name_heads.insert(name_bucket(name), i);
            match (&item.id, item.fs_device) {
                (_, Some(dev)) => {
                    ix.by_fs.entry(dev).or_default().push(i);
                    ix.fs_heads.insert(dev_ino_bucket(dev, 0, FS_MASK), i);
                }
                (Some(id), None) => {
                    let span = ix.by_id.get(id).copied();
                    ix.by_id.insert(*id, Span::enter(span, i));
                    ix.id_heads
                        .insert(dev_ino_bucket(id.dev, id.ino, ID_MASK), i);
                }
                (None, None) if !identified => {
                    if let Some(name) = matched_name(&item.name) {
                        ix.by_prefix.push((i, name.to_ascii_lowercase()));
                    }
                }
                (None, None) => {}
            }
        }
        ix
    }

    /// The item of this identity the C's chain meets first.
    fn by_identity(&self, id: &crate::model::FileId) -> Option<usize> {
        let head = self.id_heads.get(&dev_ino_bucket(id.dev, id.ino, ID_MASK));
        Span::first_met(self.by_id.get(id), head)
    }

    /// The one item `f` locates, as `is_file_named()` finds it: one that
    /// names it (its identity), else one that named the file system it is on
    /// (`dfile.c:226-279`). An AF_UNIX socket is asked by the socket file at
    /// its bound path, which only a file item can name, and failing that by
    /// that path as typed (`dsock.c:3716-3758`). Never a row `-e` exempted:
    /// never `stat`ed, it names nothing (see `path_matches`).
    ///
    /// Of a device's file-system items, the first in the chain that names
    /// the row ([`FsItemMount::names`], asked with `row_nfs_dir`, the
    /// directory of the row's own NFS mount where it is `N_NFS`): the
    /// bucket's head where it is one of them, then the rest in the order
    /// entered, as `hashSfile()` chains them. `row_nfs_dir` is called once,
    /// and only for a row on a device that has file-system items.
    fn bound<'r>(
        &self,
        f: &OpenFile,
        row_nfs_dir: impl FnOnce() -> Option<&'r OsStr>,
    ) -> Option<usize> {
        if f.is_exempt() {
            return None;
        }
        // A socket's own device and inode are never compared, nor its file
        // system: `file_id` and `searched_fs_device` say so.
        if let Some(b) = f.socket.as_deref().and_then(|s| s.bound.as_deref()) {
            return b
                .id
                .as_ref()
                .and_then(|id| self.by_identity(id))
                .or_else(|| {
                    let path = OsStr::new(b.path.as_deref()?);
                    let head = self.name_heads.get(&name_bucket(path));
                    Span::first_met(self.by_name.get(path), head)
                });
        }
        if let Some(i) = f.file_id().and_then(|id| self.by_identity(&id)) {
            return Some(i);
        }
        let dev = f.searched_fs_device()?;
        let of_dev = self.by_fs.get(&dev)?;
        // The bucket's head, where it is an item of this device: another
        // device may hash to the bucket (`8:1` and `0:17` both do), and the
        // C's chain skips its items (`s->dev != Lf->dev`).
        let head = self
            .fs_heads
            .get(&dev_ino_bucket(dev, 0, FS_MASK))
            .copied()
            .filter(|&h| self.items.get(h).and_then(|it| it.fs_device) == Some(dev));
        let row_nfs_dir = row_nfs_dir();
        let names = |i: &usize| {
            self.items
                .get(*i)
                .is_some_and(|item| item.fs_mount.as_ref().is_none_or(|m| m.names(row_nfs_dir)))
        };
        head.iter()
            .chain(of_dev.iter().filter(|&&i| Some(i) != head))
            .find(|i| names(i))
            .copied()
    }

    /// Mark the item `f` locates ([`PathIndex::bound`]). With no identity to
    /// go by, by name: every item that is the file itself, or a directory
    /// above it, asked only of a file `selected` says the path filter takes.
    /// Only such a name can start with an item's, and a `+D` makes an item of
    /// every entry, so asking every file on the host would cost files x
    /// entries.
    fn mark<'r>(
        &self,
        f: &OpenFile,
        row_nfs_dir: impl FnOnce() -> Option<&'r OsStr>,
        hits: &mut [bool],
        selected: impl FnOnce() -> bool,
    ) {
        if let Some(i) = self.bound(f, row_nfs_dir) {
            hits[i] = true;
        }
        if !self.by_prefix.is_empty() && !f.is_exempt() && selected() {
            let name = f.name.to_ascii_lowercase();
            for (i, needle) in &self.by_prefix {
                if name == *needle || name.starts_with(needle.as_str()) {
                    hits[*i] = true;
                }
            }
        }
    }
}

/// The processes in `procs` that have tasks of their own: those with a task
/// entry (Linux, where a task is an entry of its own, and the backend leaves
/// out the main thread and zombie ones), or with a `task` row (Windows, where
/// a thread is a row of its process; a handle to a thread object is not one).
/// This is the C's `ht`, "a task was recorded", for
/// [`Selection::entry_kinds`]. A task passes the process tests exactly when
/// its process would with the task kind added, since it has the process's
/// PID, UID, group and command, so nothing more is checked here.
fn pids_with_tasks(procs: &[Process]) -> HashSet<u32> {
    procs
        .iter()
        .filter(|p| p.tid.is_some() || p.files.iter().any(|f| f.fd == FdType::Task))
        .map(|p| p.pid)
        .collect()
}

/// Whether `name` is `dir` itself or an entry *directly* in it — `+d`, one
/// level, with nothing deeper. Used only by the name-matching fallback; where
/// the backend can identify paths, `+d` is expanded into identities instead.
fn directly_in_dir(name: &str, dir: &str) -> bool {
    if !under_dir(name, dir) {
        return false;
    }
    let dir = dir.trim_end_matches('\\');
    match name.len() > dir.len() {
        // `dir\a` is in it; `dir\a\b` is a level too deep.
        true => !name[dir.len() + 1..].contains('\\'),
        false => true, // the directory itself
    }
}

/// Whether `name` is `dir` itself or a path beneath it (matching on a `\`
/// boundary so `C:\foo` does not match `C:\foobar`).
fn under_dir(name: &str, dir: &str) -> bool {
    if name == dir {
        return true;
    }
    let dir = dir.trim_end_matches('\\');
    name.starts_with(dir) && name.as_bytes().get(dir.len()) == Some(&b'\\')
}

/// A path argument's text where a backend matches names rather than
/// identifying files (Windows): `None` for one that is not valid text, which
/// then names no file. Never its lossy spelling: a lone surrogate's U+FFFD
/// would name, and prefix-match, a file whose name holds U+FFFD at that
/// place, and Restart Manager would be asked about that other file.
pub fn matched_name(path: &OsStr) -> Option<&str> {
    path.to_str()
}

/// `-u` match: case-insensitive, against either the full `DOMAIN\user` string
/// or just the account name after the backslash.
fn user_matches(needle: &str, user: Option<&str>) -> bool {
    let Some(user) = user else { return false };
    let u = user.to_ascii_lowercase();
    let n = needle.to_ascii_lowercase();
    if u == n {
        return true;
    }
    matches!(u.rsplit('\\').next(), Some(tail) if tail == n)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock;

    /// A search item one cycle of `-r` located stays located: the C sets
    /// its `f` and never clears it, and reports once after the loop
    /// (measured: `+r 1 -p P -V`, P gone after two cycles, says nothing).
    #[test]
    fn what_any_cycle_located_stays_located() {
        let item = |v: bool| vec![v, !v];
        let cycle = |v: bool| Located {
            pids: item(v),
            pgids: item(v),
            uids: item(v),
            users: item(v),
            commands: item(v),
            command_regexes: item(v),
            inet: item(v),
            inet_all: v,
            nfs: v,
            states: item(v),
            tasks: v,
            paths: item(v),
        };
        let every = |l: &Located| {
            [
                &l.pids,
                &l.pgids,
                &l.uids,
                &l.users,
                &l.commands,
                &l.command_regexes,
                &l.inet,
                &l.states,
                &l.paths,
            ]
            .iter()
            .all(|v| v.as_slice() == [true, true])
                && l.inet_all
                && l.nfs
                && l.tasks
        };
        let mut all = cycle(true);
        all.merge(&cycle(false));
        assert!(every(&all), "{all:?}");
        let mut all = cycle(false);
        all.merge(&cycle(true));
        assert!(every(&all), "{all:?}");
        // A later cycle that locates nothing unmarks nothing.
        all.merge(&Located::default());
        assert!(every(&all), "{all:?}");
    }

    /// `-c` compares bytes: a needle that is not UTF-8 matches a command
    /// whose bytes begin with it, the raw bytes where the command is not
    /// UTF-8, and a needle cut inside a character a command that is.
    #[test]
    fn dash_c_compares_bytes() {
        #[cfg(unix)]
        let os = |b: &[u8]| {
            use std::os::unix::ffi::OsStringExt;
            OsString::from_vec(b.to_vec())
        };
        #[cfg(not(unix))]
        let os = |b: &[u8]| OsString::from(String::from_utf8_lossy(b).into_owned());
        let mut raw = who(10, "x\u{fffd}name", 0, 10);
        raw.raw_names = Some(Box::new(crate::model::RawNames {
            command: Some(b"x\xffname"[..].into()),
            login: None,
            task_command: None,
        }));
        let text = who(20, "aaaaaaaaézz", 0, 20);
        let sel = |needle: &[u8]| Selection {
            commands: vec![os(needle)],
            ..Default::default()
        };
        let pids = |s: Selection| -> Vec<u32> {
            s.apply(vec![raw.clone(), text.clone()])
                .iter()
                .map(|p| p.pid)
                .collect()
        };
        if cfg!(unix) {
            assert_eq!(pids(sel(b"x\xff")), [10]);
            assert_eq!(pids(sel("aaaaaaaaé".as_bytes())), [20]);
            assert_eq!(pids(sel(b"aaaaaaaa\xc3")), [20]);
            assert!(
                pids(sel("x\u{fffd}".as_bytes())).is_empty(),
                "not the lossy text"
            );
        }
    }

    /// Where names are matched (Windows), a path argument that is not text
    /// names no row, though a row's name holds its lossy spelling.
    #[test]
    fn a_path_argument_that_is_not_text_matches_no_name() {
        #[cfg(unix)]
        let arg = {
            use std::os::unix::ffi::OsStringExt;
            OsString::from_vec(b"/tmp/a\xff".to_vec())
        };
        #[cfg(windows)]
        let arg = {
            use std::os::windows::ffi::OsStringExt;
            let mut w: Vec<u16> = "/tmp/a".encode_utf16().collect();
            w.push(0xd800);
            OsString::from_wide(&w)
        };
        #[cfg(not(any(unix, windows)))]
        let arg = OsString::from("/tmp/a\u{fffd}");
        assert_eq!(matched_name(&arg), None.or(arg.to_str()));
        let mut procs = mock::sample_processes();
        procs[0].files[0].name = "/tmp/a\u{fffd}-other".into();
        let sel = Selection {
            paths: vec![arg.clone()],
            paths_identified: false,
            path_items: vec![PathItem {
                name: arg,
                ..PathItem::default()
            }],
            ..Default::default()
        };
        if cfg!(any(unix, windows)) {
            assert!(!sel.path_matches(&procs[0].files[0]));
            assert!(sel.apply(procs).is_empty());
        }
        // Text still matches by name.
        let mut procs = mock::sample_processes();
        procs[0].files[0].name = "/tmp/abc".into();
        let sel = Selection {
            paths: vec!["/tmp/a".into()],
            paths_identified: false,
            ..Default::default()
        };
        assert!(sel.path_matches(&procs[0].files[0]));
    }

    #[test]
    fn no_selectors_lists_all() {
        let sel = Selection::default();
        let got = sel.apply(mock::sample_processes());
        assert_eq!(got.len(), mock::sample_processes().len());
    }

    #[test]
    fn pid_selector() {
        let sel = Selection {
            pids: vec![1000],
            ..Default::default()
        };
        let got = sel.apply(mock::sample_processes());
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].pid, 1000);
    }

    #[test]
    fn user_selector() {
        // `-u` matches the bare account name or the full DOMAIN\user, either
        // case, and selects nothing when the user doesn't exist.
        for needle in ["alice", "ALICE", "EXAMPLE\\alice", "example\\ALICE"] {
            let sel = Selection {
                users: vec![needle.to_string()],
                ..Default::default()
            };
            let got = sel.apply(mock::sample_processes());
            assert!(!got.is_empty(), "-u {needle} matched nothing");
            assert!(got
                .iter()
                .all(|p| p.user.as_deref() == Some("EXAMPLE\\alice")));
        }
        let sel = Selection {
            users: vec!["nobody".to_string()],
            ..Default::default()
        };
        assert!(sel.apply(mock::sample_processes()).is_empty());
        // A domain-qualified needle must not match a different domain.
        let sel = Selection {
            users: vec!["OTHER\\alice".to_string()],
            ..Default::default()
        };
        assert!(sel.apply(mock::sample_processes()).is_empty());
    }

    #[test]
    fn inet_only_keeps_socket_files() {
        let mut sel = Selection::default();
        sel.inet.enabled = true;
        let got = sel.apply(mock::sample_processes());
        assert!(got.iter().all(|p| p.files.iter().all(|f| f.is_internet())));
        assert!(got.iter().all(|p| !p.files.is_empty()));
    }

    #[test]
    fn unix_only_keeps_af_unix_rows_and_drops_processes_without_any() {
        // `-U` was never enforced here: the Windows ETW path happened to yield
        // only AF_UNIX rows, so nothing noticed. A backend that returns every
        // open file (Linux /proc) made `-U` list the whole system.
        let sel = Selection {
            unix_only: true,
            ..Default::default()
        };
        let got = sel.apply(mock::sample_processes());
        assert!(
            got.iter()
                .all(|p| p.files.iter().all(|f| f.file_type == FileType::Unix)),
            "-U must keep only AF_UNIX rows"
        );
        assert!(
            got.iter().all(|p| !p.files.is_empty()),
            "a process with no AF_UNIX socket is not a -U result row"
        );
    }

    /// `+L n` (DIVERGENCES 42): a link count `stat` recorded, and below `n`.
    /// A row with none — a socket, a file that could not be read — is not
    /// selected, which lsof-rs had let through; and a limit of 0, which is
    /// what a count-less `-L`/`+L` leaves after `+L n`, selects nothing.
    #[test]
    fn plus_l_selects_only_a_recorded_count_below_the_limit() {
        use crate::model::{AccessMode, FdType, OpenFile};
        let row = |links: Option<u32>| OpenFile {
            rdev: None,
            fs_device: None,
            file_flags: None,
            lock: None,
            fd: FdType::Handle(3),
            access: AccessMode::Read,
            file_type: FileType::Regular,
            name: "/f".to_string(),
            device: None,
            size: None,
            offset: None,
            node: None,
            links,
            socket: None,
            name_addition: None,
        };
        let selects = |limit: u64, links: Option<u32>| {
            Selection {
                max_links: Some(limit),
                ..Default::default()
            }
            .file_kinds(&row(links))
            .contains(SelKinds::NLINK)
        };
        assert!(selects(1, Some(0)), "unlinked but open");
        assert!(!selects(1, Some(1)));
        assert!(selects(3, Some(2)) && !selects(3, Some(3)));
        assert!(!selects(1, None), "no recorded count is never selected");
        assert!(!selects(u64::MAX, None));
        assert!(selects(u64::MAX, Some(u32::MAX)), "no overflow at the top");
        assert!(!selects(0, Some(0)), "a zero limit selects nothing");
        assert!(
            !Selection::default()
                .file_kinds(&row(Some(0)))
                .contains(SelKinds::NLINK),
            "no +L, no NLINK selecter"
        );
    }

    /// `-t` may skip the files only when no file selecter and no `-s` state
    /// is present. The backends had checked `-i`, `-d`, paths and `-s` by
    /// hand, so `-t +L1` and `-t -U` skipped the files those selecters need
    /// and printed no PID at all.
    #[test]
    fn terse_skips_files_only_when_no_file_can_matter() {
        let terse = Selection {
            terse: true,
            ..Default::default()
        };
        assert!(terse.terse_skips_files(), "-t alone");
        assert!(!Selection::default().terse_skips_files(), "not -t");
        for (what, sel) in [
            (
                "-t -p",
                Selection {
                    pids: vec![1],
                    ..terse.clone()
                },
            ),
            (
                "-t -K i",
                Selection {
                    tasks: TaskMode::Never,
                    ..terse.clone()
                },
            ),
        ] {
            assert!(sel.terse_skips_files(), "{what}: only processes select");
        }
        // An explicit `-K` selects and locates a task only through a row of
        // its own, and the fast path builds no task entries: `-t -K -p P` had
        // printed P alone where the C prints every process with a task
        // (DIVERGENCES 33).
        let tasks = Selection {
            tasks: TaskMode::Always,
            ..terse.clone()
        };
        assert!(!tasks.terse_skips_files(), "-t -K needs the tasks' rows");
        let mut inet = terse.clone();
        inet.inet.enabled = true;
        for (what, sel) in [
            (
                "-t +L1",
                Selection {
                    max_links: Some(1),
                    ..terse.clone()
                },
            ),
            (
                "-t -U",
                Selection {
                    unix_only: true,
                    ..terse.clone()
                },
            ),
            (
                "-t -N",
                Selection {
                    nfs_only: true,
                    ..terse.clone()
                },
            ),
            (
                "-t -d 3",
                Selection {
                    fd_filter: Some(FdFilter::default()),
                    ..terse.clone()
                },
            ),
            (
                "-t PATH",
                Selection {
                    paths: vec!["/x".into()],
                    ..terse.clone()
                },
            ),
            (
                "-t -s",
                Selection {
                    state_filter: Some(StateFilter::default()),
                    ..terse.clone()
                },
            ),
            ("-t -i", inet),
        ] {
            assert!(!sel.terse_skips_files(), "{what} needs the files");
        }
    }

    #[test]
    fn inet_port_filter() {
        let mut sel = Selection::default();
        sel.inet.enabled = true;
        sel.inet.specs.push(InetSpec {
            text: ":445".into(),
            ports: vec![(445, 445)],
            ..Default::default()
        });
        let got = sel.apply(mock::sample_processes());
        assert!(got.iter().flat_map(|p| &p.files).all(|f| {
            f.socket
                .as_ref()
                .map(|s| {
                    s.local.map(|a| a.port()) == Some(445)
                        || s.remote.map(|a| a.port()) == Some(445)
                })
                .unwrap_or(false)
        }));
    }

    #[test]
    fn inet_etw_family_filters_icmp_raw() {
        use crate::model::{AccessMode, FdType, FileType, OpenFile, Protocol, SocketInfo};
        // ETW-shaped rows: what etw::to_open_file emits for the families IP
        // Helper can't see (v4 ICMP, v6 ICMP, v4 RAW) plus a normal TCP row.
        // "matches -i" is now "contributes the NET selecter kind" — the bit the
        // OR/AND rule then tests.
        let sock_row = |ft: FileType, proto: Protocol| OpenFile {
            rdev: None,
            fs_device: None,
            file_flags: None,
            lock: None,
            fd: FdType::Unknown,
            access: AccessMode::ReadWrite,
            file_type: ft,
            name: "*:*->127.0.0.1:0".to_string(),
            device: None,
            size: None,
            offset: None,
            node: Some(proto.as_str().to_string()),
            links: None,
            socket: Some(Box::new(SocketInfo {
                bound: None,
                protocol: proto,
                local: None,
                remote: Some("127.0.0.1:0".parse().unwrap()),
                state: None,
                tcp: None,
            })),
            name_addition: None,
        };
        let icmp4 = sock_row(FileType::Ipv4, Protocol::Other("ICMP"));
        let icmp6 = sock_row(FileType::Ipv6, Protocol::Other("ICMPV6"));
        let raw4 = sock_row(FileType::Ipv4, Protocol::Other("RAW"));
        let tcp4 = sock_row(FileType::Ipv4, Protocol::Tcp);

        let filt = |proto: Option<Protocol>, family: Option<u8>| {
            let mut sel = Selection::default();
            if proto.is_none() && family.is_none() {
                sel.inet.add_all(None);
            } else {
                sel.inet.enabled = true;
                sel.inet.specs.push(InetSpec {
                    proto,
                    family,
                    ..Default::default()
                });
            }
            sel
        };
        // A spec is the NA kind, the bare form NET; either counts as "matches -i".
        let net = SelKinds::NET.union(SelKinds::NA);

        // -iICMP matches both the v4 and v6 ICMP codes, nothing else.
        let icmp = filt(Some(Protocol::Other("ICMP")), None);
        assert!(icmp.file_kinds(&icmp4).intersects(net));
        assert!(icmp.file_kinds(&icmp6).intersects(net));
        assert!(!icmp.file_kinds(&raw4).intersects(net));
        assert!(!icmp.file_kinds(&tcp4).intersects(net));

        // -i6ICMP narrows by family.
        let icmp_v6 = filt(Some(Protocol::Other("ICMP")), Some(6));
        assert!(!icmp_v6.file_kinds(&icmp4).intersects(net));
        assert!(icmp_v6.file_kinds(&icmp6).intersects(net));

        // -iRAW matches RAW only — never ICMP (exact, not substring/prefix).
        let raw = filt(Some(Protocol::Other("RAW")), None);
        assert!(raw.file_kinds(&raw4).intersects(net));
        assert!(!raw.file_kinds(&icmp4).intersects(net));
        assert!(!raw.file_kinds(&tcp4).intersects(net));

        // Plain -i still matches every internet family.
        let any = filt(None, None);
        for r in [&icmp4, &icmp6, &raw4, &tcp4] {
            assert!(any.file_kinds(r).intersects(net));
        }
    }

    #[test]
    fn socket_rows_only_needs_every_clause() {
        // One row per clause, each asserted on its own line: a single fixture
        // carrying all of them would pin only their union, and any one clause
        // could then be deleted silently (LESSONS #050).
        let inet = InetFilter {
            enabled: true,
            ..Default::default()
        };
        let base = Selection {
            inet: inet.clone(),
            ..Default::default()
        };

        assert!(base.socket_rows_only(), "-i alone: only sockets can print");
        assert!(
            Selection {
                unix_only: true,
                ..Default::default()
            }
            .socket_rows_only(),
            "-U alone: only sockets can print"
        );
        assert!(
            Selection {
                inet: inet.clone(),
                unix_only: true,
                ..Default::default()
            }
            .socket_rows_only(),
            "-i -U: both kinds are socket kinds"
        );

        // Nothing specified is AllProc: every row prints, so nothing may be
        // skipped. This is the degenerate case a "subset of {NET,UNX}" test
        // passes by accident if it forgets that the empty set is a subset.
        assert!(
            !Selection::default().socket_rows_only(),
            "no selecter at all is AllProc, not socket-only"
        );

        // A process selecter makes every file of a matching process selected
        // (the OR rule), so non-socket rows come back.
        for (what, sel) in [
            (
                "-p",
                Selection {
                    pids: vec![1],
                    ..base.clone()
                },
            ),
            (
                "-u",
                Selection {
                    users: vec!["root".into()],
                    ..base.clone()
                },
            ),
            (
                "-c",
                Selection {
                    commands: vec!["x".into()],
                    ..base.clone()
                },
            ),
            (
                "-g",
                Selection {
                    ppid_filter: vec![1],
                    ..base.clone()
                },
            ),
        ] {
            assert!(
                !sel.socket_rows_only(),
                "{what} with -i: its processes contribute every file they hold"
            );
        }

        // Each remaining file kind is one a NON-socket row can match.
        assert!(
            !Selection {
                fd_filter: Some(FdFilter {
                    include: vec![FdSpec::Named(FdKind::Mem)],
                    exclude: vec![],
                }),
                ..base.clone()
            }
            .socket_rows_only(),
            "-d with -i: a mapped file matches FD"
        );
        assert!(
            !Selection {
                paths: vec!["/etc".into()],
                ..base.clone()
            }
            .socket_rows_only(),
            "a path argument with -i: a regular file matches NM"
        );
        assert!(
            !Selection {
                max_links: Some(1),
                ..base.clone()
            }
            .socket_rows_only(),
            "+L with -i: a regular file matches NLINK"
        );
        assert!(
            !Selection {
                nfs_only: true,
                ..base.clone()
            }
            .socket_rows_only(),
            "-N with -i: a file on NFS matches NFS"
        );
        assert!(
            !Selection {
                tasks: TaskMode::Always,
                ..base.clone()
            }
            .socket_rows_only(),
            "-K with -i: a task entry inherits TASK and brings its whole file set"
        );

        // `+E`/`-E` is not a SelKinds at all, which is exactly why it needs its
        // own clause: a peer process's PIPE rows are force-selected past the OR.
        for mode in [EndpointMode::Info, EndpointMode::Files] {
            assert!(
                !Selection {
                    endpoints: Some(mode),
                    ..base.clone()
                }
                .socket_rows_only(),
                "endpoint mode with -i: peer pipe rows survive the OR"
            );
        }

        // Under -a a network selecter is enough, beside anything else: the C's
        // `Fand` branch sets `Ckscko` (dproc.c), so a task with no socket is
        // not located by `-K -a -p P -U` (DIVERGENCES 33).
        let and = |sel: Selection| Selection {
            and_mode: true,
            ..sel
        };
        assert!(
            and(Selection {
                pids: vec![1],
                ..base.clone()
            })
            .socket_rows_only(),
            "-a -p -i: every printed row needs NET"
        );
        assert!(
            and(Selection {
                pids: vec![1],
                unix_only: true,
                tasks: TaskMode::Always,
                ..Default::default()
            })
            .socket_rows_only(),
            "-K -a -p -U: the C builds no row of a task but its sockets"
        );
        assert!(
            !and(Selection {
                pids: vec![1],
                tasks: TaskMode::Always,
                ..Default::default()
            })
            .socket_rows_only(),
            "-a without a network selecter: every row can print"
        );
        assert!(
            !and(Selection {
                pids: vec![1],
                endpoints: Some(EndpointMode::Files),
                ..base.clone()
            })
            .socket_rows_only(),
            "-a -i +E: the endpoint clause still holds"
        );
    }

    #[test]
    fn selects_process_proc_level_only() {
        let procs = mock::sample_processes();
        let sel = Selection {
            commands: vec!["server".into()],
            ..Default::default()
        };
        assert!(sel.has_process_selector());
        let matched: Vec<u32> = procs
            .iter()
            .filter(|p| sel.selects_process(p))
            .map(|p| p.pid)
            .collect();
        assert_eq!(matched, vec![1500]);
        assert!(!Selection::default().has_process_selector());
    }

    #[test]
    fn list_options_or_by_default_across_kinds() {
        // The rule this port got wrong until it was measured against the C:
        // `-p 1000 -i` is a UNION. Process 1000 has no sockets, yet all of its
        // files are listed (they inherit the PID match); process 1500 matches
        // no process selecter, yet its sockets are listed (they match `-i`).
        let mut sel = Selection {
            pids: vec![1000],
            ..Default::default()
        };
        sel.inet.enabled = true;
        let got = sel.apply(mock::sample_processes());
        assert_eq!(got.len(), 2, "both processes: {got:#?}");
        let p1000 = got.iter().find(|p| p.pid == 1000).expect("1000 listed");
        assert_eq!(p1000.files.len(), 2, "every file of the selected process");
        assert!(
            p1000.files.iter().all(|f| f.socket.is_none()),
            "including the ones `-i` does not match"
        );
        let p1500 = got.iter().find(|p| p.pid == 1500).expect("1500 listed");
        assert_eq!(p1500.files.len(), 3, "its sockets match `-i` on their own");
    }

    #[test]
    fn dash_a_ands_across_kinds() {
        // The same two selecters under `-a`: no file is both "belongs to 1000"
        // and "is an Internet socket", so the result is empty.
        let mut sel = Selection {
            pids: vec![1000],
            and_mode: true,
            ..Default::default()
        };
        sel.inet.enabled = true;
        assert!(sel.apply(mock::sample_processes()).is_empty());
    }

    #[test]
    fn an_fd_exclusion_selects_what_it_does_not_exclude() {
        // `-d ^cwd` is an *inclusion* of everything else, exactly as in the C
        // (`lib/proc.c:223`, `if (fds != 1) Lf->sf |= SELFD`) — so on its own it
        // lists the whole system minus cwd rows, rather than filtering some
        // other selecter's result.
        let sel = Selection {
            fd_filter: Some(FdFilter {
                include: vec![],
                exclude: vec![FdSpec::Named(FdKind::Cwd)],
            }),
            ..Default::default()
        };
        let got = sel.apply(mock::sample_processes());
        assert_eq!(got.len(), 2, "every process still appears");
        let files: usize = got.iter().map(|p| p.files.len()).sum();
        assert_eq!(files, 4, "5 files less the one cwd row");
        assert!(got
            .iter()
            .flat_map(|p| &p.files)
            .all(|f| f.fd != FdType::Cwd));
    }

    #[test]
    fn a_state_filter_can_only_veto_never_select() {
        // `-s` has no `SEL*` bit in the C, so it is not a list option: it
        // cannot bring a row in, only drop one. With `-s` as the only argument
        // the run still selects everything, minus the sockets it vetoes.
        let sel = Selection {
            state_filter: Some(StateFilter {
                include: vec![TcpState::Listen],
                exclude: vec![],
            }),
            ..Default::default()
        };
        assert!(sel.specified().is_empty(), "-s is not a specified kind");
        let got = sel.apply(mock::sample_processes());
        assert_eq!(got.len(), 2, "non-socket rows are untouched");
        let sockets: Vec<&str> = got
            .iter()
            .flat_map(|p| &p.files)
            .filter_map(|f| f.socket.as_ref())
            .map(|s| s.protocol.as_str())
            .collect();
        // The ESTABLISHED socket is vetoed. The sample's UDP socket carries
        // no state — Windows' shape — so no TCP state list can touch it.
        assert_eq!(
            sockets,
            ["TCP", "UDP"],
            "the LISTEN socket and the stateless UDP one"
        );
    }

    #[test]
    fn a_backend_may_not_skip_a_process_when_a_file_selecter_can_reach_it() {
        // The scoping predicate backends use to avoid work. Under the OR rule a
        // file selecter can select a file of a process that matches no process
        // selecter, so nothing may be skipped; under `-a` it may.
        let procs = mock::sample_processes();
        let other = procs.iter().find(|p| p.pid == 1500).unwrap();
        let mut sel = Selection {
            pids: vec![1000],
            ..Default::default()
        };
        assert!(!sel.selects_process(other), "-p alone can skip");
        sel.inet.enabled = true;
        assert!(
            sel.selects_process(other),
            "`-p 1000 -i` must still walk 1500 — its sockets match `-i`"
        );
        sel.and_mode = true;
        assert!(
            !sel.selects_process(other),
            "under -a a process failing -p can contribute nothing"
        );
    }

    #[test]
    fn a_file_system_argument_names_every_mount_it_matches() {
        // The C loops the whole mount table and makes a search item of each
        // match. Taking only the first is invisible on a host whose mount
        // table has no duplicate source, which is why this is a unit test and
        // not only a differential case: two tmpfs mounts cannot be created on
        // a CI runner without privileges.
        let mount = |dir: &str, source: &str, block: bool, device: u64| MountEntry {
            dir: dir.into(),
            device: Some(device),
            source_resolved: Some(source.into()),
            source_is_block: block,
            fsname: source.into(),
            kind: crate::backend::MountKind::Regular,
            supplied: false,
        };
        let table = vec![
            mount("/", "/dev/vda", true, 100),
            mount("/dev", "devtmpfs", false, 6),
            mount("/a", "tmpfs", false, 40),
            mount("/b", "tmpfs", false, 41),
            // A duplicate row for one mount, as /proc/self/mounts really does
            // emit for /dev/shm and /dev/pts: one item, as the C skips a
            // match with the directory and device of one before it.
            mount("/dev/shm", "tmpfs", false, 42),
            mount("/dev/shm", "tmpfs", false, 42),
        ];
        use FilesystemArgs::*;
        // A mounted-on directory, under any mode that allows the reading.
        assert_eq!(filesystems_named(&table, OsStr::new("/dev"), Auto), vec![6]);
        assert_eq!(
            filesystems_named(&table, OsStr::new("/dev"), AlwaysFilesystem),
            vec![6]
        );
        // `-f` refuses the reading outright.
        assert_eq!(
            filesystems_named(&table, OsStr::new("/dev"), NeverFilesystem),
            Vec::<u64>::new()
        );
        // A BLOCK-device source names its filesystem by default...
        assert_eq!(
            filesystems_named(&table, OsStr::new("/dev/vda"), Auto),
            vec![100]
        );
        // ...a non-block source does not, until `+f` widens the test.
        assert_eq!(
            filesystems_named(&table, OsStr::new("devtmpfs"), Auto),
            Vec::<u64>::new()
        );
        assert_eq!(
            filesystems_named(&table, OsStr::new("devtmpfs"), AlwaysFilesystem),
            vec![6]
        );
        // One source, several mounts: EVERY mount, the last listed first.
        assert_eq!(
            filesystems_named(&table, OsStr::new("tmpfs"), AlwaysFilesystem),
            vec![42, 41, 40]
        );
        // Two mounts of one device are two items (DIVERGENCES 84).
        let bound = vec![
            mount("/", "/dev/vda", true, 100),
            mount("/srv", "/dev/vda", true, 100),
        ];
        assert_eq!(
            filesystems_named(&bound, OsStr::new("/dev/vda"), Auto),
            vec![100, 100]
        );
        // Not a mount at all.
        assert_eq!(
            filesystems_named(&table, OsStr::new("/etc/passwd"), Auto),
            Vec::<u64>::new()
        );
        assert_eq!(
            filesystems_named(&[], OsStr::new("/"), AlwaysFilesystem),
            Vec::<u64>::new()
        );
        // A source `Readlink()` gave up on names nothing, even under `+f`.
        let mut lost = mount("/l", "/dev/loop", true, 50);
        lost.source_resolved = None;
        assert!(filesystems_named(&[lost], OsStr::new("/dev/loop"), AlwaysFilesystem).is_empty());
        // An `-e`/`+e` mount has no device: the C's item for it has device
        // 0, which no file is on (DIVERGENCES 110, m7).
        let mut exempt = mount("/x", "tmpfs", false, 0);
        exempt.device = None;
        assert_eq!(
            filesystems_named(&[exempt], OsStr::new("/x"), Auto),
            vec![0]
        );
    }

    #[test]
    fn a_file_system_argument_matches_by_device_and_nothing_by_name() {
        // DIVERGENCES #15. Naming a mount point selects every file on that
        // filesystem — the C's `s->dev == Lf->dev`. The trap this guards is
        // the one that made the first attempt over-report: a file-system
        // argument resolves NO identity, so a rule that fell back to name
        // matching whenever the identity set was empty matched every absolute
        // path against `/`.
        use crate::model::{AccessMode, FdType, FileType, OpenFile, Process};
        let row = |name: &str, fs_device: u64| OpenFile {
            rdev: None,
            fs_device: Some(fs_device),
            file_flags: None,
            lock: None,
            fd: FdType::Handle(3),
            access: AccessMode::Read,
            file_type: FileType::Regular,
            name: name.into(),
            device: Some("0,42".into()),
            size: None,
            offset: None,
            node: Some("7".into()),
            links: None,
            socket: None,
            name_addition: None,
        };
        let mut sel = Selection {
            paths: vec!["/".into()],
            paths_identified: true,
            ..Default::default()
        };
        sel.path_fs_devices.insert(65024); // the root filesystem
        let p = Process {
            tid: None,
            task_command: None,
            uid: None,
            pgid: None,
            pid: 7,
            ppid: None,
            command: "x".into(),
            user: None,
            endpoint_peer: false,
            unlisted: false,
            raw_names: None,
            file_structs: None,
            files: vec![
                row("/usr/bin/python3", 65024), // on the named filesystem
                row("/dev/null", 6),            // NOT on it — a different mount
            ]
            .into(),
        };
        let got = sel.apply(vec![p]);
        assert_eq!(got.len(), 1);
        let names: Vec<&str> = got[0].files.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, vec!["/usr/bin/python3"], "{got:#?}");
    }

    #[test]
    fn a_path_argument_matches_identity_not_a_name_prefix() {
        // lsof matches a path by what the file IS. The identity set is filled
        // by the CLI from the backend, so here it stands in directly: a row
        // whose (`st_dev`, inode) is in the set matches whatever it is called,
        // and a row merely *named* under the query does not.
        use crate::model::{AccessMode, FdType, FileId, FileType, OpenFile, Process};
        let row = |name: &str, dev: &str, node: &str| OpenFile {
            rdev: None,
            fs_device: Some(7),
            file_flags: None,
            lock: None,
            fd: FdType::Handle(3),
            access: AccessMode::Read,
            file_type: FileType::Regular,
            name: name.into(),
            device: Some(dev.into()),
            size: None,
            offset: None,
            node: Some(node.into()),
            links: None,
            socket: None,
            name_addition: None,
        };
        let mut sel = Selection {
            paths: vec!["C:\\dir".into()],
            // The backend identifies paths, so identity is authoritative and
            // the name fallback is off. Stating it is the point: inferring it
            // from a non-empty identity set is what broke `lsof /`.
            paths_identified: true,
            ..Default::default()
        };
        sel.path_ids.insert(FileId { dev: 7, ino: 42 });
        let p = Process {
            tid: None,
            task_command: None,
            uid: None,
            pgid: None,
            pid: 7,
            ppid: None,
            command: "x".into(),
            user: None,
            endpoint_peer: false,
            unlisted: false,
            raw_names: None,
            file_structs: None,
            files: vec![
                // The file itself, open under a DIFFERENT name (a hard link).
                row("C:\\other\\name.txt", "C:", "42"),
                // Named under the query, but a different file: the old
                // prefix match invented this row.
                row("C:\\dir\\inside.txt", "C:", "99"),
            ]
            .into(),
        };
        let got = sel.apply(vec![p]);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].files.len(), 1, "only the identity match: {got:#?}");
        assert_eq!(got[0].files[0].node.as_deref(), Some("42"));
    }

    /// A row as a path argument sees it: on file system `fs`, inode `ino`,
    /// showing `device` in its DEVICE cell.
    fn identified_row(
        fd: crate::model::FdType,
        file_type: crate::model::FileType,
        fs: Option<u64>,
        device: &str,
        ino: &str,
    ) -> crate::model::OpenFile {
        crate::model::OpenFile {
            rdev: None,
            fs_device: fs,
            file_flags: None,
            lock: None,
            fd,
            access: crate::model::AccessMode::Read,
            file_type,
            name: "/dev/zero".into(),
            device: Some(device.into()),
            size: None,
            offset: None,
            node: Some(ino.into()),
            links: None,
            socket: None,
            name_addition: None,
        }
    }

    fn one_process(files: Vec<crate::model::OpenFile>) -> Process {
        Process {
            tid: None,
            task_command: None,
            uid: None,
            pgid: None,
            pid: 7,
            ppid: None,
            command: "x".into(),
            user: None,
            endpoint_peer: false,
            unlisted: false,
            raw_names: None,
            file_structs: None,
            files: files.into(),
        }
    }

    /// The selection a path argument with identity `id` makes, as the CLI
    /// fills it.
    fn naming(id: crate::model::FileId) -> Selection {
        let mut sel = Selection {
            paths: vec!["/dev/zero".into()],
            paths_identified: true,
            path_items: vec![PathItem {
                id: Some(id),
                fs_device: None,
                name: "/dev/zero".into(),
                spelled: None,
                fs_mount: None,
            }],
            ..Default::default()
        };
        sel.path_ids.insert(id);
        sel
    }

    #[test]
    fn a_device_node_argument_is_its_own_inode_not_the_device_it_names() {
        // DIVERGENCES 101. `/dev/zero` is inode 4 on devtmpfs 0,6 and names
        // device 1,5. The C finds a row by `st_dev` and inode (`dfile.c`):
        // the fd's `CHR 1,5` row (devtmpfs in `fs_device`), and a mapping it
        // could not `stat` (another mount namespace, as non-root), which is
        // `REG 0,6` from its maps line. Not a node naming 1,5 with inode 4 on
        // another file system (a container's own `/dev`, 0,41). Keyed on the
        // DEVICE cell, lsof-rs missed the second and found the third.
        use crate::model::{FdType, FileId, FileType};
        let sel = naming(FileId { dev: 0x6, ino: 4 });
        let maps = identified_row(FdType::Mem, FileType::Regular, Some(0x6), "0,6", "4");
        let fd = identified_row(FdType::Handle(3), FileType::Chr, Some(0x6), "1,5", "4");
        let twin = identified_row(FdType::Handle(4), FileType::Chr, Some(0x29), "1,5", "4");
        let got = sel.apply(vec![one_process(vec![
            maps.clone(),
            fd.clone(),
            twin.clone(),
        ])]);
        let fds: Vec<&FdType> = got[0].files.iter().map(|f| &f.fd).collect();
        assert_eq!(fds, [&FdType::Mem, &FdType::Handle(3)], "{got:#?}");
        assert_eq!(sel.locate(&[one_process(vec![maps])]).paths, [true]);
        assert_eq!(sel.locate(&[one_process(vec![fd])]).paths, [true]);
        assert_eq!(
            sel.locate(&[one_process(vec![twin])]).paths,
            [false],
            "another file system's node locates nothing"
        );
    }

    #[test]
    fn a_file_is_not_a_device_named_after_its_file_system() {
        // DIVERGENCES 101, the other way round: a regular file, inode 3 on
        // the tmpfs 0,41 (0x29), and a node elsewhere (0x2a) that names
        // device 0,41 and has inode 3 too. The file argument finds the file;
        // the node's DEVICE cell and inode, `0,41` and 3, are not its
        // identity. Measured against the C with an `O_PATH` node and a block
        // device next to the file system it backs.
        use crate::model::{FdType, FileId, FileType};
        let sel = naming(FileId { dev: 0x29, ino: 3 });
        let node = identified_row(FdType::Handle(4), FileType::Chr, Some(0x2a), "0,41", "3");
        let file = identified_row(
            FdType::Handle(5),
            FileType::Regular,
            Some(0x29),
            "0,41",
            "3",
        );
        let got = sel.apply(vec![one_process(vec![node.clone(), file])]);
        let fds: Vec<&FdType> = got[0].files.iter().map(|f| &f.fd).collect();
        assert_eq!(fds, [&FdType::Handle(5)], "{got:#?}");
        assert_eq!(sel.locate(&[one_process(vec![node])]).paths, [false]);
    }

    #[test]
    fn an_exempt_row_and_a_socket_from_the_tables_have_no_identity() {
        // `-e` keeps a mapping's maps-line device and inode on its row, but
        // the C never `stat`s it nor asks whether a path names it
        // (`isefsys()`); a socket the tables describe has no `fs_device`, the
        // C handing it to `process_proc_sock()` before `is_file_named()`.
        use crate::model::{FdType, FileId, FileType};
        let id = FileId { dev: 0x6, ino: 4 };
        let live = identified_row(FdType::Mem, FileType::Regular, Some(0x6), "0,6", "4");
        assert_eq!(live.file_id(), Some(id));
        let exempt = crate::model::OpenFile {
            file_type: FileType::Exempt("mem"),
            ..live.clone()
        };
        assert_eq!(
            (exempt.file_id(), exempt.searched_fs_device()),
            (None, None)
        );
        let sock = crate::model::OpenFile {
            fs_device: None,
            node: Some("1234".into()),
            ..live.clone()
        };
        assert_eq!(sock.file_id(), None);
        // A NODE that is no inode, the protocol of an Internet socket.
        let tcp = crate::model::OpenFile {
            node: Some("TCP".into()),
            ..live
        };
        assert_eq!(tcp.file_id(), None);
        let sel = naming(id);
        assert!(sel
            .apply(vec![one_process(vec![exempt.clone()])])
            .is_empty());
        assert_eq!(sel.locate(&[one_process(vec![exempt])]).paths, [false]);
    }

    #[test]
    fn an_exempt_row_is_named_by_no_path_compared_by_name() {
        // Where paths are compared by name (a backend that cannot identify
        // files), an `-e` row still names nothing: the C never asks
        // `is_file_named()` about it. On Linux a path naming the `-e` mount
        // is a file-system item with no device since item 110, so only this
        // test reaches the name rule (mapped-rows.toml's
        // exempt-rows-selected-by-path and exempt-rows-located).
        use crate::model::{FdType, FileType};
        let live = identified_row(FdType::Mem, FileType::Regular, None, "0,6", "4");
        let exempt = crate::model::OpenFile {
            file_type: FileType::Exempt("mem"),
            ..live.clone()
        };
        let sel = Selection {
            paths: vec!["/dev/zero".into()],
            paths_identified: false,
            path_items: vec![PathItem {
                id: None,
                fs_device: None,
                name: "/dev/zero".into(),
                spelled: None,
                fs_mount: None,
            }],
            ..Default::default()
        };
        // The rule is real: the same row, not exempt, is named and located.
        assert_eq!(sel.apply(vec![one_process(vec![live.clone()])]).len(), 1);
        assert_eq!(sel.locate(&[one_process(vec![live])]).paths, [true]);
        assert!(sel
            .apply(vec![one_process(vec![exempt.clone()])])
            .is_empty());
        assert_eq!(sel.locate(&[one_process(vec![exempt])]).paths, [false]);
    }

    #[test]
    fn a_socket_no_table_names_is_found_by_no_path_and_no_file_system() {
        // DIVERGENCES 101. The C hands every socket to `process_proc_sock()`
        // (`dnode.c`), which never asks `is_file_named()` about its own device
        // and inode. Rows no table describes keep them for `-F D` and `-F i`:
        // `sock`, sockfs 0,9, the socket's inode (a TCP socket bound but not
        // listening, reached by `-x l +d /proc/PID/fd`), and `SOCK`, a socket
        // file's on 0x29 (an `O_PATH` descriptor on it, reached by its path
        // and its file system). Measured: the C lists neither, and locates no
        // argument by them. lsof-rs listed both.
        use crate::model::{FdType, FileId, FileType};
        let unnamed = identified_row(
            FdType::Handle(3),
            FileType::Socket("sock"),
            Some(0x9),
            "0,9",
            "1432541",
        );
        let held = identified_row(
            FdType::Handle(5),
            FileType::Socket("SOCK"),
            Some(0x29),
            "0,41",
            "2",
        );
        for row in [&unnamed, &held] {
            assert_eq!((row.file_id(), row.searched_fs_device()), (None, None));
            assert!(row.fs_device.is_some(), "`-F D` still prints it");
        }
        // A regular file on 0x29 is found by both, so the argument is real.
        let file = identified_row(
            FdType::Handle(6),
            FileType::Regular,
            Some(0x29),
            "0,41",
            "2",
        );
        for (id, row) in [
            (
                FileId {
                    dev: 0x9,
                    ino: 1432541,
                },
                &unnamed,
            ),
            (FileId { dev: 0x29, ino: 2 }, &held),
        ] {
            let sel = naming(id);
            assert!(sel.apply(vec![one_process(vec![row.clone()])]).is_empty());
            assert_eq!(sel.locate(&[one_process(vec![row.clone()])]).paths, [false]);
        }
        let mut fs = Selection {
            paths: vec!["/mnt".into()],
            paths_identified: true,
            path_items: vec![PathItem {
                id: None,
                fs_device: Some(0x29),
                name: "/mnt".into(),
                spelled: None,
                fs_mount: None,
            }],
            ..Default::default()
        };
        fs.path_fs_devices.insert(0x29);
        let got = fs.apply(vec![one_process(vec![held.clone(), file.clone()])]);
        let fds: Vec<&FdType> = got[0].files.iter().map(|f| &f.fd).collect();
        assert_eq!(fds, [&FdType::Handle(6)], "{got:#?}");
        assert_eq!(fs.locate(&[one_process(vec![held])]).paths, [false]);
        assert_eq!(fs.locate(&[one_process(vec![file])]).paths, [true]);
    }

    #[test]
    fn a_path_finds_no_file_by_name_and_a_unix_socket_by_its_bound_path() {
        // DIVERGENCES 60. With identities, the C matches a file by device and
        // inode alone, so a row NAMED as the argument with another identity --
        // the same path in another mount namespace -- is not found. An AF_UNIX
        // socket is, by the path it is bound to: the socket file's identity
        // there, or, with no socket file there, the path as typed.
        use crate::model::{
            AccessMode, BoundPath, FdType, FileId, FileType, OpenFile, Process, Protocol,
            SocketInfo,
        };
        // Every row is on 0,41 (`fs_device` 0x29); a socket's bound path is
        // what finds it, not its own sockfs identity.
        let row = |name: &str, node: &str, bound: Option<BoundPath>| OpenFile {
            rdev: None,
            fs_device: Some(0x29),
            file_flags: None,
            lock: None,
            fd: FdType::Handle(3),
            access: AccessMode::Read,
            file_type: FileType::Regular,
            name: name.into(),
            device: Some("0,41".into()),
            size: None,
            offset: None,
            node: Some(node.into()),
            links: None,
            socket: bound.map(|b| {
                Box::new(SocketInfo {
                    bound: Some(Box::new(b)),
                    protocol: Protocol::Other("unix"),
                    local: None,
                    remote: None,
                    state: None,
                    tcp: None,
                })
            }),
            name_addition: None,
        };
        // `/d/link` is a symlink to `/d/s.sock`: only the socket file's
        // identity can find the socket through it.
        let mut sel = Selection {
            paths: vec!["/d/mnt".into(), "/d/link".into(), "/d/gone.sock".into()],
            paths_identified: true,
            ..Default::default()
        };
        // Here, /d/mnt and /d/link's target are files on 254,0 (0xfe00)
        // with these inodes.
        sel.path_ids.insert(FileId {
            dev: 0xfe00,
            ino: 10,
        });
        sel.path_ids.insert(FileId {
            dev: 0xfe00,
            ino: 11,
        });
        for p in &sel.paths {
            sel.path_names.insert(p.clone());
        }
        let bound = |path: &str, id: Option<(u64, u64)>| BoundPath {
            path: Some(path.into()),
            id: id.map(|(dev, ino)| FileId { dev, ino }),
        };
        let p = Process {
            tid: None,
            task_command: None,
            uid: None,
            pgid: None,
            pid: 7,
            ppid: None,
            command: "x".into(),
            user: None,
            endpoint_peer: false,
            unlisted: false,
            raw_names: None,
            file_structs: None,
            files: vec![
                // The same path, another file: a tmpfs over /d/mnt elsewhere.
                row("/d/mnt", "1", None),
                // Bound at /d/s.sock, whose socket file is the argument's.
                row(
                    "/d/s.sock type=STREAM",
                    "500",
                    Some(bound("/d/s.sock", Some((0xfe00, 11)))),
                ),
                // Bound at /d/gone.sock, where no socket file is: the path.
                row(
                    "/d/gone.sock type=STREAM",
                    "501",
                    Some(bound("/d/gone.sock", None)),
                ),
                // Bound elsewhere, its NAME no argument: found by nothing.
                row(
                    "/d/other.sock type=STREAM",
                    "502",
                    Some(bound("/d/other.sock", None)),
                ),
            ]
            .into(),
        };
        let got = sel.apply(vec![p]);
        let nodes: Vec<&str> = got[0]
            .files
            .iter()
            .filter_map(|f| f.node.as_deref())
            .collect();
        assert_eq!(nodes, vec!["500", "501"], "{got:#?}");
    }

    #[test]
    fn a_path_is_located_by_a_file_the_c_examines_printed_or_not() {
        // DIVERGENCES 60. The C marks a path argument while it builds the
        // file, before `-a` is applied, for any process it examines: by
        // identity, by file system, or by an AF_UNIX socket's bound path.
        // Every row is on file system 9, whatever its DEVICE cell shows.
        use crate::model::{
            AccessMode, BoundPath, FdType, FileId, FileType, OpenFile, Process, Protocol,
            SocketInfo,
        };
        let row = |fd: u64, dev: &str, node: &str, bound: Option<BoundPath>| OpenFile {
            rdev: None,
            fs_device: Some(9),
            file_flags: None,
            lock: None,
            fd: FdType::Handle(fd),
            access: AccessMode::Read,
            file_type: FileType::Regular,
            name: "/elsewhere".into(),
            device: Some(dev.into()),
            size: None,
            offset: None,
            node: Some(node.into()),
            links: None,
            socket: bound.map(|b| {
                Box::new(SocketInfo {
                    bound: Some(Box::new(b)),
                    protocol: Protocol::Other("unix"),
                    local: None,
                    remote: None,
                    state: None,
                    tcp: None,
                })
            }),
            name_addition: None,
        };
        let proc_ = |pid: u32, files: Vec<OpenFile>| Process {
            tid: None,
            task_command: None,
            uid: None,
            pgid: None,
            pid,
            ppid: None,
            command: "x".into(),
            user: None,
            endpoint_peer: false,
            unlisted: false,
            raw_names: None,
            file_structs: None,
            files: files.into(),
        };
        let item = |id: Option<(u64, u64)>, fs: Option<u64>, name: &str| PathItem {
            id: id.map(|(dev, ino)| FileId { dev, ino }),
            fs_device: fs,
            name: name.into(),
            spelled: None,
            fs_mount: None,
        };
        // `-a -p 7 -d 0`: process 7 is examined and every row of it is
        // dropped at print; process 8 fails `-p` and is never examined.
        let sel = Selection {
            pids: vec![7],
            and_mode: true,
            fd_filter: Some(FdFilter {
                include: vec![FdSpec::Num(0)],
                exclude: vec![],
            }),
            paths_identified: true,
            path_items: vec![
                item(Some((0xfe00, 11)), None, "/d/link-to-s.sock"),
                item(None, Some(42), "/d/m"),
                item(Some((9, 99)), None, "/d/f.txt"),
                item(Some((9, 77)), None, "/d/g.txt"),
                item(None, Some(9), "/fs"),
            ],
            ..Default::default()
        };
        let bound = |path: &str, id: Option<(u64, u64)>| BoundPath {
            path: Some(path.into()),
            id: id.map(|(dev, ino)| FileId { dev, ino }),
        };
        let gathered = [
            proc_(
                7,
                vec![
                    row(
                        3,
                        "0xffff",
                        "500",
                        Some(bound("/d/s.sock", Some((0xfe00, 11)))),
                    ),
                    row(4, "0xffff", "501", Some(bound("/d/m", None))),
                    row(5, "254,0", "99", None),
                ],
            ),
            proc_(8, vec![row(3, "254,0", "77", None)]),
        ];
        assert!(
            sel.apply(gathered.to_vec()).is_empty(),
            "-d 0 prints nothing"
        );
        assert_eq!(
            sel.locate(&gathered).paths,
            [true, true, true, false, false],
            "socket by identity, socket by the typed path, a file not printed, \
             nothing from a process -a left out, and not the file system whose \
             one file another item names (DIVERGENCES 125)"
        );
        // With a second file on it, the file system is located by that one.
        let mut more = gathered.to_vec();
        more[0].files.push(row(6, "254,0", "55", None));
        assert_eq!(sel.locate(&more).paths, [true, true, true, false, true]);
    }

    /// The C's hash buckets, from its own macros compiled on this host:
    /// `SFHASHDEVINO(254, 0, ino, 4094)` for two inodes the C was measured to
    /// chain together and one whose bucket the odd mask decides, an overflow
    /// of its `int`s, the file-system table, and
    /// `hashbyname()` with a byte past 0x7f, which is a negative `char`.
    #[test]
    fn the_buckets_are_the_cs() {
        assert_eq!(dev_ino_bucket(0xfe00, 2_173_284, ID_MASK), 2757);
        assert_eq!(dev_ino_bucket(0xfe00, 2_181_476, ID_MASK), 2757);
        // Bit 1 of the product is set, and the mask drops it: 51 under 4095.
        assert_eq!(dev_ino_bucket(0xfe00, 2_173_286, ID_MASK), 49);
        let (maj, min) = (4095u64, 1_048_575u64);
        let dev = ((maj & 0xfff) << 8) | (min & 0xff) | ((min & 0xffff_ff00) << 12);
        assert_eq!(dev_parts(dev), (maj, min));
        assert_eq!(dev_ino_bucket(dev, u64::MAX, ID_MASK), 1353);
        assert_eq!(dev_ino_bucket(0xfe00, 0, FS_MASK), 73);
        assert_eq!(name_bucket(OsStr::new("fx/reg.txt")), 3734);
        assert_eq!(name_bucket(OsStr::new("/d/s.sock")), 3416);
        assert_eq!(name_bucket(OsStr::new("")), 0);
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            assert_eq!(name_bucket(OsStr::from_bytes(b"n\xff\xfeabcdefghij")), 1984);
        }
    }

    fn file_row(fd: u64, dev: u64, ino: u64, name: &str) -> OpenFile {
        OpenFile {
            fd: FdType::Handle(fd),
            access: crate::model::AccessMode::Read,
            file_type: FileType::Regular,
            name: name.into(),
            device: None,
            size: None,
            offset: None,
            node: Some(ino.to_string()),
            links: None,
            lock: None,
            fs_device: Some(dev),
            rdev: None,
            file_flags: None,
            socket: None,
            name_addition: None,
        }
    }

    /// A path item for [`named`]: its name, its `s->name` where that
    /// differs, its identity and its file system.
    type Item<'a> = (&'a str, Option<&'a str>, Option<(u64, u64)>, Option<u64>);

    fn named(items: &[Item<'_>]) -> Selection {
        Selection {
            paths_identified: true,
            path_items: items
                .iter()
                .map(|&(name, spelled, id, fs)| PathItem {
                    id: id.map(|(dev, ino)| crate::model::FileId { dev, ino }),
                    fs_device: fs,
                    name: name.into(),
                    spelled: spelled.map(Into::into),
                    fs_mount: None,
                })
                .collect(),
            ..Default::default()
        }
    }

    /// DIVERGENCES 17, 84, 125: a row locates the one item the C's chain
    /// meets first. Two names for one inode: the last given. With a third
    /// item of another inode in the same bucket entered last, the first
    /// given (both measured with `fx/reg.txt fx/hard.txt` and `col/c9`).
    /// Two file-system items of one device: the same rule. And an item that
    /// names the file outranks the file system it is on.
    #[test]
    fn a_row_locates_the_one_item_the_cs_chain_meets_first() {
        let p = one_process(vec![file_row(3, 0xfe00, 2_173_284, "/w/fx/reg.txt")]);
        let reg = Some((0xfe00, 2_173_284));
        let sel = named(&[
            ("fx/reg.txt", None, reg, None),
            ("fx/hard.txt", None, reg, None),
        ]);
        assert_eq!(sel.locate(std::slice::from_ref(&p)).paths, [false, true]);
        let sel = named(&[
            ("fx/reg.txt", None, reg, None),
            ("fx/hard.txt", None, reg, None),
            ("fx/h2.txt", None, reg, None),
        ]);
        assert_eq!(
            sel.locate(std::slice::from_ref(&p)).paths,
            [false, false, true]
        );
        let sel = named(&[
            ("fx/reg.txt", None, reg, None),
            ("fx/hard.txt", None, reg, None),
            ("col/c9", None, Some((0xfe00, 2_181_476)), None),
        ]);
        assert_eq!(
            sel.locate(std::slice::from_ref(&p)).paths,
            [true, false, false]
        );
        // The colliding item entered first changes nothing: the head is
        // then one of the two.
        let sel = named(&[
            ("col/c9", None, Some((0xfe00, 2_181_476)), None),
            ("fx/reg.txt", None, reg, None),
            ("fx/hard.txt", None, reg, None),
        ]);
        assert_eq!(
            sel.locate(std::slice::from_ref(&p)).paths,
            [false, false, true]
        );
        // File systems: `+f -- lsoftest T`, three items on one device.
        let sel = named(&[
            ("lsoftest", None, None, Some(0xfe00)),
            ("lsoftest", None, None, Some(0xfe00)),
            ("/t", None, None, Some(0xfe00)),
        ]);
        assert_eq!(
            sel.locate(std::slice::from_ref(&p)).paths,
            [false, false, true]
        );
        // A file and its file system, in either order: the file.
        for items in [
            [
                ("/t", None, None, Some(0xfe00)),
                ("fx/reg.txt", None, reg, None),
            ],
            [
                ("fx/reg.txt", None, reg, None),
                ("/t", None, None, Some(0xfe00)),
            ],
        ] {
            let sel = named(&items);
            let want: Vec<bool> = items.iter().map(|i| i.3.is_none()).collect();
            assert_eq!(sel.locate(std::slice::from_ref(&p)).paths, want);
        }
    }

    /// DIVERGENCES 139, 17: the row a file item locates is named by the
    /// item's `s->name`, its addition kept, in the table and JSON alike; a
    /// file-system item, a socket and an `-e` row keep their own; and the
    /// row is named whatever selected it.
    #[test]
    fn a_located_row_is_named_by_its_item() {
        let reg = Some((0xfe00, 2_173_284));
        let mut noted = file_row(9, 0xfe00, 2_173_284, "/w/shadow/s");
        noted.add_name_addition("(path dev=0,41, inode=2)");
        let deleted = file_row(4, 0xfe00, 2_173_284, "/w/del.txt (deleted)");
        let mut exempt = file_row(5, 0xfe00, 2_173_284, "/w/e");
        exempt.file_type = FileType::Exempt("fd");
        let other = file_row(6, 0xfe00, 1, "/w/other");
        let p = one_process(vec![
            file_row(3, 0xfe00, 2_173_284, "/w/fx/reg.txt"),
            noted,
            deleted,
            exempt,
            other,
        ]);
        let mut sel = named(&[
            ("lnk/reg.txt", Some("fx/reg.txt"), reg, None),
            ("/w", None, None, Some(0xfe00)),
        ]);
        sel.pids = vec![7];
        let got = sel.apply(vec![p]);
        let names: Vec<(&str, Option<&str>)> = got[0]
            .files
            .iter()
            .map(|f| (f.name.as_str(), f.base_name()))
            .collect();
        assert_eq!(
            names,
            [
                ("fx/reg.txt", Some("fx/reg.txt")),
                ("fx/reg.txt (path dev=0,41, inode=2)", Some("fx/reg.txt")),
                ("fx/reg.txt", Some("fx/reg.txt")),
                ("/w/e", Some("/w/e")),
                ("/w/other", Some("/w/other")),
            ]
        );
        // A socket found by its bound path keeps its own name.
        let mut sock = file_row(7, 0xfe00, 9, "/w/sock type=STREAM");
        sock.socket = Some(Box::new(crate::model::SocketInfo {
            bound: Some(Box::new(crate::model::BoundPath {
                path: Some("/w/sock".into()),
                id: Some(crate::model::FileId {
                    dev: 0xfe00,
                    ino: 50,
                }),
            })),
            protocol: Protocol::Other("unix"),
            local: None,
            remote: None,
            state: None,
            tcp: None,
        }));
        let sel = named(&[("slnk", Some("sock"), Some((0xfe00, 50)), None)]);
        let got = sel.apply(vec![one_process(vec![sock])]);
        assert_eq!(got[0].files[0].name, "/w/sock type=STREAM");
        assert_eq!(
            sel.locate(&[one_process(vec![got[0].files[0].clone()])])
                .paths,
            [true]
        );
        // Where names are matched, nothing is renamed: not even a row an item
        // would locate by identity, had it one. No name-matching backend
        // gives an item an identity, so only the `paths_identified` gate in
        // `apply` keeps this row's name.
        let mut sel = named(&[("C:\\Dir", Some("D:\\Other"), Some((1, 1)), None)]);
        sel.paths_identified = false;
        sel.paths = vec!["C:\\Dir".into()];
        let got = sel.apply(vec![one_process(vec![file_row(3, 1, 1, "C:\\Dir\\f")])]);
        assert_eq!(got[0].files[0].name, "C:\\Dir\\f");
    }

    /// A socket whose bound file has an identity no item names is asked by
    /// its bound path next, as the C searches by path after a failed device
    /// and inode search (`dsock.c:3731-3755`, `if (!f && (ss & SB_MODE))`).
    /// Measured: a socket bound at `/mnt/sd/s` with another socket file
    /// bind-mounted over that path, so the argument `/mnt/sd/s` is a file
    /// system and no file item: `lsof -a -p H /mnt/sd/s` locates it (rc 0).
    #[test]
    fn a_socket_whose_file_no_item_names_is_located_by_its_path() {
        let mut sock = file_row(3, 0xffff, 500, "/mnt/sd/s type=STREAM");
        sock.socket = Some(Box::new(crate::model::SocketInfo {
            bound: Some(Box::new(crate::model::BoundPath {
                path: Some("/mnt/sd/s".into()),
                id: Some(crate::model::FileId { dev: 0x2a, ino: 2 }),
            })),
            protocol: Protocol::Other("unix"),
            local: None,
            remote: None,
            state: None,
            tcp: None,
        }));
        let sel = named(&[
            ("/elsewhere", None, Some((0x2a, 3)), None),
            ("/mnt/sd/s", None, None, Some(0x2b)),
        ]);
        assert_eq!(sel.locate(&[one_process(vec![sock])]).paths, [false, true]);
    }

    #[test]
    fn where_paths_have_no_identity_a_path_is_located_by_name() {
        // A backend that matches names (Windows) has no identity to mark a
        // path item by: a row named as it, or under it, locates it.
        use crate::model::{AccessMode, FdType, FileType, OpenFile, Process};
        let file = |name: &str| OpenFile {
            rdev: None,
            fs_device: None,
            file_flags: None,
            lock: None,
            fd: FdType::Handle(4),
            access: AccessMode::Read,
            file_type: FileType::Regular,
            name: name.into(),
            device: None,
            size: None,
            offset: None,
            node: None,
            links: None,
            socket: None,
            name_addition: None,
        };
        let item = |name: &str| PathItem {
            name: name.into(),
            ..Default::default()
        };
        let sel = Selection {
            paths: vec!["C:\\Dir".into(), "C:\\Other".into()],
            path_items: vec![item("C:\\Dir"), item("C:\\Other")],
            ..Default::default()
        };
        let p = |name: &str| Process {
            tid: None,
            task_command: None,
            uid: None,
            pgid: None,
            pid: 7,
            ppid: None,
            command: "x".into(),
            user: None,
            endpoint_peer: false,
            unlisted: false,
            raw_names: None,
            file_structs: None,
            files: vec![file(name)].into(),
        };
        assert_eq!(sel.locate(&[p("c:\\dir\\a.txt")]).paths, [true, false]);
        // Only a file the path filter selects is compared: `+d` takes what is
        // directly in the directory, so a file two levels down, though its
        // name starts with the directory's and with its entry's, locates
        // neither.
        let sel = Selection {
            dirs_one_level: vec!["C:\\Dir".into()],
            path_items: vec![item("C:\\Dir"), item("C:\\Dir\\Sub")],
            ..Default::default()
        };
        assert_eq!(
            sel.locate(&[p("c:\\dir\\sub\\deep.txt")]).paths,
            [false, false]
        );
        assert_eq!(sel.locate(&[p("c:\\dir\\sub")]).paths, [true, true]);
        // Where paths have identities, one with none is an argument that
        // could not be `stat`ed: the C drops it, and no name finds it. Not a
        // file of the same name, which can only be another file, nor one the
        // path filter takes for another argument (a hard link to `/real`)
        // whose name happens to start with it.
        let real = crate::model::FileId { dev: 1, ino: 7 };
        let mut sel = Selection {
            paths: vec!["/gone".into(), "/real".into()],
            paths_identified: true,
            path_items: vec![
                item("/gone"),
                PathItem {
                    id: Some(real),
                    ..item("/real")
                },
            ],
            ..Default::default()
        };
        sel.path_ids.insert(real);
        let mut link = file("/gone-too");
        link.fs_device = Some(real.dev);
        link.node = Some(real.ino.to_string());
        let mut q = p("/gone");
        q.files.push(link);
        assert_eq!(sel.locate(&[q]).paths, [false, true]);
    }

    #[test]
    fn plus_d_is_one_level_where_only_names_are_available() {
        // The fallback used when a backend cannot identify paths (Windows).
        // `+d` must still mean one level, or it silently becomes `+D`.
        assert!(directly_in_dir("c:\\dir", "c:\\dir"));
        assert!(directly_in_dir("c:\\dir\\a.txt", "c:\\dir"));
        assert!(!directly_in_dir("c:\\dir\\sub\\a.txt", "c:\\dir"));
        assert!(!directly_in_dir("c:\\dirother\\a.txt", "c:\\dir"));
        // `+D` still descends.
        assert!(under_dir("c:\\dir\\sub\\a.txt", "c:\\dir"));
    }

    #[test]
    fn a_negation_excludes_absolutely_and_is_not_a_list_option() {
        // Lsof.8: "A negated login name or user ID selection is neither ANDed
        // nor ORed with other selections; it is applied before all other
        // selections and absolutely excludes the listing of the files of the
        // process." Verified against the C: `-c ^sleep -p <a sleep>` prints
        // nothing, with or without `-a`, though `-p` names that process.
        for and_mode in [false, true] {
            let sel = Selection {
                pids: vec![1000],
                command_excludes: vec!["explorer".into()],
                and_mode,
                ..Default::default()
            };
            assert!(
                sel.specified().intersects(SelKinds::PID),
                "-p is still a specified kind"
            );
            assert_eq!(
                sel.specified().0.count_ones(),
                1,
                "the negation adds no kind of its own"
            );
            let got = sel.apply(mock::sample_processes());
            assert!(
                !got.iter().any(|p| p.pid == 1000),
                "and_mode={and_mode}: the negation outranks -p"
            );
        }
        // It also stops the process from being walked at all, so a backend
        // does no work for it and `-p` does not count it as located.
        let sel = Selection {
            user_excludes: vec!["alice".into()],
            ..Default::default()
        };
        let procs = mock::sample_processes();
        assert!(!sel.selects_process(&procs[0]));
        assert!(sel.excludes_process(&procs[0]));
        assert!(sel.apply(procs).is_empty(), "every mock process is alice's");
    }

    #[test]
    fn command_and_mode() {
        // AND of a matching pid and a non-matching command yields nothing.
        let sel = Selection {
            pids: vec![1000],
            commands: vec!["does-not-exist".into()],
            and_mode: true,
            ..Default::default()
        };
        assert!(sel.apply(mock::sample_processes()).is_empty());
    }

    #[test]
    fn path_filter_keeps_only_matching_files() {
        let sel = Selection {
            paths: vec!["C:\\Users\\alice".into()],
            ..Default::default()
        };
        let got = sel.apply(mock::sample_processes());
        // Only the explorer cwd row matches that path prefix.
        assert_eq!(got.len(), 1);
        assert!(got[0]
            .files
            .iter()
            .all(|f| f.name.starts_with("C:\\Users\\alice")));
    }

    #[test]
    fn dir_tree_matches_on_boundary() {
        let sel = Selection {
            dir_trees: vec!["C:\\Users".into()],
            ..Default::default()
        };
        let got = sel.apply(mock::sample_processes());
        // C:\Users\alice is under C:\Users; C:\Windows\... is not.
        assert_eq!(got.len(), 1);
        assert!(got[0].files.iter().all(|f| f.name.starts_with("C:\\Users")));
        // Boundary: a sibling prefix must not match.
        assert!(!under_dir("c:\\usersdata\\x", "c:\\users"));
        assert!(under_dir("c:\\users\\x", "c:\\users"));
        assert!(under_dir("c:\\users", "c:\\users"));
    }

    #[test]
    fn endpoint_peer_kept_with_pipe_rows_only() {
        use crate::model::{AccessMode, FdType, OpenFile};
        let pipe = OpenFile {
            rdev: None,
            fs_device: None,
            file_flags: None,
            lock: None,
            fd: FdType::Handle(64),
            access: AccessMode::ReadWrite,
            file_type: FileType::Pipe,
            name: "\\\\.\\pipe\\x (server=1000,a.exe client=9999,b.exe)".into(),
            device: None,
            size: None,
            offset: None,
            node: None,
            links: None,
            socket: None,
            name_addition: None,
        };
        let reg = OpenFile {
            fs_device: None,
            file_flags: None,
            lock: None,
            file_type: FileType::Regular,
            name: "C:\\peer\\data.txt".into(),
            ..pipe.clone()
        };
        // 9999 matches no selector but was marked by the backend as a `+E`
        // endpoint peer: it must survive apply() with ONLY its pipe rows.
        let peer = Process {
            tid: None,
            task_command: None,
            uid: None,
            pgid: None,
            pid: 9999,
            ppid: None,
            command: "b.exe".into(),
            user: None,
            endpoint_peer: true,
            unlisted: false,
            raw_names: None,
            file_structs: None,
            files: vec![pipe.clone(), reg.clone()].into(),
        };
        // 8888 matches no selector and is no peer: dropped as usual.
        let stranger = Process {
            tid: None,
            task_command: None,
            uid: None,
            pgid: None,
            pid: 8888,
            ppid: None,
            command: "c.exe".into(),
            user: None,
            endpoint_peer: false,
            unlisted: false,
            raw_names: None,
            file_structs: None,
            files: vec![pipe, reg].into(),
        };
        let sel = Selection {
            pids: vec![1000],
            ..Default::default()
        };
        let got = sel.apply(vec![peer, stranger]);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].pid, 9999);
        assert_eq!(got[0].files.len(), 1);
        assert_eq!(got[0].files[0].file_type, FileType::Pipe);
    }

    #[test]
    fn fd_filter_includes_and_excludes() {
        use crate::model::FdType;
        // Include only cwd.
        let sel = Selection {
            fd_filter: Some(FdFilter {
                include: vec![FdSpec::Named(FdKind::Cwd)],
                exclude: vec![],
            }),
            ..Default::default()
        };
        let got = sel.apply(mock::sample_processes());
        assert!(got
            .iter()
            .flat_map(|p| &p.files)
            .all(|f| f.fd == FdType::Cwd));
        // Exclude a numeric handle.
        let sel = Selection {
            fd_filter: Some(FdFilter {
                include: vec![],
                exclude: vec![FdSpec::Num(72)],
            }),
            ..Default::default()
        };
        let got = sel.apply(mock::sample_processes());
        assert!(got
            .iter()
            .flat_map(|p| &p.files)
            .all(|f| f.fd != FdType::Handle(72)));
    }
    #[test]
    fn nfs_is_a_file_selecter_and_a_search_item() {
        // The bug the oracle caught: `-N` selected correctly but every process
        // on the host still printed a bare `unk unknown` line, because the
        // emptiness rule reads SelKinds::FILE and NFS was not in it.
        assert!(
            SelKinds::FILE.contains(SelKinds::NFS),
            "a fileless process must be dropped under -N, as it is under -U"
        );
        // And it is a kind of its own, not an alias for another selecter.
        for other in [
            SelKinds::FD,
            SelKinds::NET,
            SelKinds::NA,
            SelKinds::UNX,
            SelKinds::NM,
        ] {
            assert!(
                !other.contains(SelKinds::NFS),
                "NFS collides with {other:?}"
            );
        }
    }

    /// `-N` on Linux, as the C's `N_NFS` decides it (`dnode.c:735-744`):
    /// a file of the `N_REGLR` types on a recorded NFS mount's device whose
    /// path that mount's directory starts, the newest mount first, and only
    /// with `HasNFS` at 2. Without the mounts, the device alone decides.
    #[test]
    fn nfs_files_are_found_by_their_mount() {
        let nfs = |dir: &str, dev: u64| MountEntry {
            dir: dir.into(),
            device: Some(dev),
            source_resolved: None,
            source_is_block: false,
            fsname: "srv:/x".into(),
            kind: crate::backend::MountKind::Nfs,
            supplied: false,
        };
        let row = |name: &str, dev: u64, file_type: FileType| OpenFile {
            rdev: None,
            fs_device: Some(dev),
            file_flags: None,
            lock: None,
            fd: FdType::Handle(3),
            access: crate::model::AccessMode::Read,
            file_type,
            name: name.into(),
            device: None,
            size: None,
            offset: None,
            node: None,
            links: None,
            socket: None,
            name_addition: None,
        };
        let sel = Selection {
            nfs_only: true,
            has_nfs: 2,
            nfs_mounts: vec![nfs("/m/b", 5), nfs("/m", 5)],
            ..Default::default()
        };
        assert_eq!(
            sel.nfs_mount_of(5, b"/m/b/f").map(|m| m.dir.as_os_str()),
            Some(OsStr::new("/m/b"))
        );
        assert_eq!(
            sel.nfs_mount_of(5, b"/mx").map(|m| m.dir.as_os_str()),
            Some(OsStr::new("/m"))
        );
        assert!(sel.nfs_mount_of(6, b"/m/f").is_none());
        assert!(Selection {
            has_nfs: 1,
            ..sel.clone()
        }
        .nfs_mount_of(5, b"/m/f")
        .is_none());
        assert!(sel.is_nfs_file(&row("/m/f (srv:/x)", 5, FileType::Regular)));
        assert!(sel.is_nfs_file(&row("/m", 5, FileType::Dir)));
        assert!(
            !sel.is_nfs_file(&row("/n/f", 5, FileType::Regular)),
            "not under it"
        );
        assert!(
            !sel.is_nfs_file(&row("/m/f", 6, FileType::Regular)),
            "another device"
        );
        for ty in [
            FileType::Chr,
            FileType::Fifo,
            FileType::Other("a_inode".into()),
            FileType::Exempt("fd"),
        ] {
            assert!(!sel.is_nfs_file(&row("/m/f", 5, ty.clone())), "{ty:?}");
        }
        let by_dev = Selection {
            nfs_only: true,
            nfs_devices: [5].into_iter().collect(),
            ..Default::default()
        };
        assert!(
            by_dev.is_nfs_file(&row("/n/f", 5, FileType::Chr)),
            "the device alone"
        );
    }

    /// A file-system argument on Linux names a file on its device by the
    /// C's NFS hack (`dfile.c:242-276`, DIVERGENCES 151): an `N_NFS` file
    /// only where its own NFS mount's directory starts the item's
    /// directory, a plain prefix, and any other file only where the item's
    /// mount is not NFS. Measured with NFS mounts at `D/nfs`, `D/nfs/sub`
    /// and `D/nfs2` on the root file system's device.
    #[test]
    fn file_system_items_name_nfs_files_by_their_mount() {
        let mount = |dir: &str| MountEntry {
            dir: dir.into(),
            device: Some(5),
            source_resolved: None,
            source_is_block: false,
            fsname: "srv:/x".into(),
            kind: crate::backend::MountKind::Nfs,
            supplied: false,
        };
        let row = |fd: u64, name: &str, ty: FileType| OpenFile {
            rdev: None,
            fs_device: Some(5),
            file_flags: None,
            lock: None,
            fd: FdType::Handle(fd),
            access: crate::model::AccessMode::Read,
            file_type: ty,
            name: name.into(),
            device: None,
            size: None,
            offset: None,
            node: Some((100 + fd).to_string()),
            links: None,
            socket: None,
            name_addition: None,
        };
        // Newest first, as the CLI records them: `D/nfs2`, `D/nfs/sub`, `D/nfs`.
        let nfs_mounts = vec![mount("/D/nfs2"), mount("/D/nfs/sub"), mount("/D/nfs")];
        let files = vec![
            row(3, "/D/nfs/a", FileType::Regular),
            row(4, "/D/nfs/sub/e", FileType::Regular),
            row(5, "/D/nfsx/b", FileType::Regular),
            row(6, "/D/nfs2/c", FileType::Regular),
            row(7, "/D/plain/d", FileType::Regular),
            row(8, "/D/nfs/fifo", FileType::Fifo),
        ];
        let p = Process {
            pid: 9,
            files: files.into(),
            ..who(9, "x", 0, 9)
        };
        let listed = |args: &[(&str, bool)]| {
            let mut sel = Selection {
                has_nfs: 2,
                nfs_mounts: nfs_mounts.clone(),
                paths_identified: true,
                ..Default::default()
            };
            for &(dir, nfs) in args {
                let m = FsItemMount {
                    nfs,
                    dir: dir.into(),
                };
                sel.add_fs_item(5, dir.into(), Some(m));
            }
            let fds: Vec<u64> = sel
                .apply(vec![p.clone()])
                .iter()
                .flat_map(|p| p.files.iter())
                .filter_map(|f| match f.fd {
                    FdType::Handle(n) => Some(n),
                    _ => None,
                })
                .collect();
            (fds, sel.locate(std::slice::from_ref(&p)).paths)
        };
        // `D/nfs`: its own files and `D/nfsx`'s, which its prefix makes
        // `N_NFS`; not `D/nfs/sub`'s or `D/nfs2`'s, whose mounts are longer.
        assert_eq!(listed(&[("/D/nfs", true)]).0, vec![3, 5]);
        // `D/nfs/sub`: `D/nfs`'s files too, whose mount's directory starts it.
        assert_eq!(listed(&[("/D/nfs/sub", true)]).0, vec![3, 4, 5]);
        assert_eq!(listed(&[("/D/nfs2", true)]).0, vec![3, 5, 6]);
        // The root file system: the files on no NFS mount, the FIFO among
        // them, which the C never types `N_NFS`.
        assert_eq!(listed(&[("/", false)]).0, vec![7, 8]);
        // A non-NFS item whose directory an NFS mount starts names its files.
        assert_eq!(listed(&[("/D/nfs/z", false)]).0, vec![3, 5, 7, 8]);
        // Two items on one device: each file locates the first in the chain
        // that names it, so both are located; with none naming any file on
        // it, an item is not.
        assert_eq!(listed(&[("/", false), ("/D/nfs", true)]).1, [true, true]);
        assert_eq!(listed(&[("/D/zz", true)]), (Vec::<u64>::new(), vec![false]));
        // An item of another device names none of them: a file on the
        // NFS item's device is asked only of the items of that device.
        let mut two = Selection {
            has_nfs: 2,
            nfs_mounts: nfs_mounts.clone(),
            paths_identified: true,
            ..Default::default()
        };
        for (dev, nfs, dir) in [(5, true, "/D/nfs"), (6, false, "/other")] {
            let m = FsItemMount {
                nfs,
                dir: dir.into(),
            };
            two.add_fs_item(dev, dir.into(), Some(m));
        }
        assert_eq!(two.apply(vec![p.clone()])[0].files.len(), 2);
        assert_eq!(two.locate(std::slice::from_ref(&p)).paths, [true, false]);
        // Without the hack's mounts (any other backend), the device decides.
        let mut plain = Selection {
            paths_identified: true,
            path_fs_devices: [5].into_iter().collect(),
            path_items: vec![PathItem {
                id: None,
                fs_device: Some(5),
                name: "/D/nfs".into(),
                spelled: None,
                fs_mount: None,
            }],
            ..Default::default()
        };
        assert_eq!(plain.apply(vec![p.clone()])[0].files.len(), 6);
        plain.has_nfs = 2;
        plain.nfs_mounts = nfs_mounts.clone();
        assert_eq!(plain.locate(std::slice::from_ref(&p)).paths, [true]);
        // `names` itself: an empty mount directory names nothing (`dirl`).
        let m = FsItemMount {
            nfs: true,
            dir: "/D".into(),
        };
        assert!(!m.names(Some(OsStr::new(""))));
        assert!(m.names(Some(OsStr::new("/D"))));
        assert!(!m.names(Some(OsStr::new("/D/"))));
        assert!(!m.names(None));
        assert!(FsItemMount { nfs: false, ..m }.names(None));
        // An NFS mount listed with no directory types nothing `N_NFS`, as
        // the C's `mp->dirl` test has it: the root file system names the
        // files then, and an NFS item none.
        let empty = mount("");
        let none_dir = |dir: &str, nfs: bool| {
            let mut sel = Selection {
                has_nfs: 2,
                nfs_mounts: vec![empty.clone()],
                paths_identified: true,
                ..Default::default()
            };
            sel.add_fs_item(
                5,
                dir.into(),
                Some(FsItemMount {
                    nfs,
                    dir: dir.into(),
                }),
            );
            sel.apply(vec![p.clone()])
                .iter()
                .map(|p| p.files.len())
                .sum::<usize>()
        };
        assert_eq!(none_dir("/", false), 6);
        assert_eq!(none_dir("/D", true), 0);
        assert!(Selection {
            has_nfs: 2,
            nfs_mounts: vec![empty],
            ..Default::default()
        }
        .nfs_mount_of(5, b"/D/nfs/a")
        .is_none());
    }

    /// Two file-system arguments whose devices share a bucket of the C's
    /// `SFFSHASH` chain, `8:1` and `0:17`: a file on the one locates its
    /// own device's item even where the other's is the bucket's head (the
    /// one entered last), as the C's chain walk skips an item of another
    /// device (`s->dev != Lf->dev`). Locating the wrong one would make `-V`
    /// report it and flip the exit status.
    #[test]
    fn a_file_system_item_of_another_device_in_the_bucket_is_not_bound() {
        assert_eq!(
            dev_ino_bucket(0x801, 0, FS_MASK),
            dev_ino_bucket(17, 0, FS_MASK)
        );
        let f = OpenFile {
            rdev: None,
            fs_device: Some(0x801),
            file_flags: None,
            lock: None,
            fd: FdType::Handle(3),
            access: crate::model::AccessMode::Read,
            file_type: FileType::Regular,
            name: "/a".into(),
            device: None,
            size: None,
            offset: None,
            node: Some("5".into()),
            links: None,
            socket: None,
            name_addition: None,
        };
        let p = Process {
            pid: 9,
            files: vec![f].into(),
            ..who(9, "x", 0, 9)
        };
        for linux in [true, false] {
            let mut sel = Selection {
                paths_identified: true,
                ..Default::default()
            };
            for (dev, dir) in [(0x801, "/"), (17, "/t")] {
                let m = linux.then(|| FsItemMount {
                    nfs: false,
                    dir: dir.into(),
                });
                sel.add_fs_item(dev, dir.into(), m);
            }
            assert_eq!(sel.locate(std::slice::from_ref(&p)).paths, [true, false]);
            // And the path filter takes the file: by the item's mount on
            // Linux, by its device alone where the item has none.
            let listed: usize = sel
                .apply(vec![p.clone()])
                .iter()
                .map(|p| p.files.len())
                .sum();
            assert_eq!(listed, 1, "linux {linux}");
            assert_eq!(sel.path_fs_items[&0x801], [0]);
            assert_eq!(sel.path_fs_items[&17], [1]);
        }
    }

    /// With an NFS mount listed, a `-b` walk says what it avoids, so it
    /// walks what the C walks: every process, under two or more process
    /// selecters (`-K -p P`) and no `-a`; under `-w` it says nothing, and
    /// the narrower walk stands.
    #[test]
    fn a_walk_that_warns_walks_what_the_c_walks() {
        let other = who(20, "other", 5, 20);
        let sel = Selection {
            pids: vec![10],
            tasks: TaskMode::Always,
            ..Default::default()
        };
        assert!(!sel.selects_process(&other), "the control");
        let b = Selection {
            has_nfs: 1,
            blocking: crate::safefs::Blocking {
                avoid: true,
                ..crate::safefs::Blocking::default()
            },
            ..sel.clone()
        };
        assert!(b.selects_process(&other));
        assert!(!Selection {
            omit_unreadable: true,
            ..b.clone()
        }
        .selects_process(&other));
        assert!(!Selection {
            and_mode: true,
            ..b.clone()
        }
        .selects_process(&other));
        assert!(!Selection {
            has_nfs: 0,
            ..b.clone()
        }
        .selects_process(&other));
        assert!(
            !Selection {
                tasks: TaskMode::WhenUnselected,
                ..b
            }
            .selects_process(&other),
            "one selecter"
        );
    }

    /// A process with the identity fields `locate` and the `^` exclusions read.
    fn who(pid: u32, command: &str, uid: u32, pgid: u32) -> Process {
        Process {
            tid: None,
            task_command: None,
            uid: Some(uid),
            pgid: Some(pgid),
            pid,
            ppid: Some(1),
            command: command.into(),
            user: Some(format!("u{uid}")),
            files: Vec::new().into(),
            endpoint_peer: false,
            unlisted: false,
            raw_names: None,
            file_structs: None,
        }
    }

    /// Safety review LOW-1 (DIVERGENCES 141): under `-K` a process's thread
    /// entries share its files, and the selection leaves them shared where
    /// it keeps every row, so a run holds them once a process, not once a
    /// thread; where it drops rows, the entry it drops them from has a list
    /// of its own, and the others keep theirs.
    #[test]
    fn a_threads_files_stay_shared_where_every_row_is_kept() {
        let mut main = who(10, "thr", 0, 10);
        main.files = vec![tcp(3, 80, None, TcpState::Listen), udp(4, 81, None)].into();
        let threads: Vec<Process> = (0..3)
            .map(|t| {
                let mut p = main.clone();
                p.tid = Some(100 + t);
                p
            })
            .collect();
        assert!(threads.iter().all(|t| t.files.shares(&main.files)));
        let kept = Selection {
            pids: vec![10],
            tasks: TaskMode::Always,
            ..Default::default()
        }
        .apply(threads.clone());
        assert_eq!(kept.len(), 3);
        assert!(kept
            .iter()
            .all(|t| t.files.shares(&main.files) && t.files.len() == 2));
        // `-a -K -p 10 -d 3`: each entry keeps fd 3 alone, in its own list.
        let one = Selection {
            pids: vec![10],
            tasks: TaskMode::Always,
            and_mode: true,
            fd_filter: Some(FdFilter {
                include: vec![FdSpec::Num(3)],
                exclude: vec![],
            }),
            ..Default::default()
        }
        .apply(threads.clone());
        assert_eq!(one.len(), 3);
        assert!(one
            .iter()
            .all(|t| !t.files.shares(&main.files) && t.files.len() == 1));
        assert_eq!(main.files.len(), 2, "the process's own list is untouched");
        // `-K -p 10 /` (a path, named as rows are read): no row is renamed,
        // so the lists stay shared (the safety review's INFO-1).
        let mut named = Selection {
            pids: vec![10],
            tasks: TaskMode::Always,
            paths_identified: true,
            ..Default::default()
        };
        named.add_fs_item(99, "/".into(), None);
        let kept = named.apply(threads.clone());
        assert_eq!(kept.len(), 3);
        assert!(kept
            .iter()
            .all(|t| t.files.shares(&main.files) && t.files.len() == 2));
    }

    /// A shared list that loses rows is made of the rows kept alone, and
    /// one no other entry shares loses them in place.
    #[test]
    fn a_shared_list_that_loses_rows_is_made_of_those_kept() {
        let mut main = who(10, "thr", 0, 10);
        main.files = vec![tcp(3, 80, None, TcpState::Listen), udp(4, 81, None)].into();
        let mut thread = main.clone();
        thread.files.keep(|f| f.fd == FdType::Handle(3));
        assert!(!thread.files.shares(&main.files));
        assert_eq!((thread.files.len(), main.files.len()), (1, 2));
        let before: *const OpenFile = &main.files[0];
        main.files.keep(|f| f.fd == FdType::Handle(3));
        assert_eq!(main.files.len(), 1);
        assert!(std::ptr::eq(before, &main.files[0]), "kept in place");
    }

    /// The C's per-process `Ckscko` (`dproc.c:263-286, 909-916`): a network
    /// selecter ORed with process selecters alone makes a process they do
    /// not select sockets-only; one they select (a task, under `-K`) is read
    /// whole. Each clause on its own line (LESSONS #050).
    #[test]
    fn sockets_only_is_decided_per_process_as_the_c_does() {
        let p = who(10, "sleep", 0, 10);
        let other = who(11, "bash", 0, 11);
        let task = Process {
            tid: Some(12),
            ..who(11, "bash", 0, 11)
        };
        let unx = Selection {
            unix_only: true,
            pids: vec![10],
            ..Default::default()
        };
        assert!(!unx.socket_rows_only(), "the run as a whole is not");
        assert!(
            !unx.sockets_only_for(&p),
            "the process -p selects is read whole"
        );
        assert!(unx.sockets_only_for(&other), "another, for its sockets");
        let inet = Selection {
            inet: InetFilter {
                enabled: true,
                ..Default::default()
            },
            unix_only: false,
            ..unx.clone()
        };
        assert!(!inet.sockets_only_for(&p));
        assert!(inet.sockets_only_for(&other), "-i as -U");
        let cmd = Selection {
            pids: vec![],
            commands: vec!["nomatch".into()],
            ..unx.clone()
        };
        assert!(cmd.sockets_only_for(&p), "-c that matches nothing");
        let cmd = Selection {
            commands: vec!["sle".into()],
            ..cmd
        };
        assert!(!cmd.sockets_only_for(&p), "-c that matches");
        let k = Selection {
            pids: vec![],
            tasks: TaskMode::Always,
            ..unx.clone()
        };
        assert!(k.sockets_only_for(&other), "-K: a process entry is no task");
        assert!(!k.sockets_only_for(&task), "-K: a task is read whole");
        // Anything else and it is the run's rule again.
        let and = Selection {
            and_mode: true,
            ..unx.clone()
        };
        assert!(and.socket_rows_only());
        assert!(
            and.sockets_only_for(&p),
            "-a: the run's rule, sockets alone"
        );
        for (what, sel) in [
            (
                "-d",
                Selection {
                    fd_filter: Some(FdFilter {
                        include: vec![FdSpec::Named(FdKind::Cwd)],
                        exclude: vec![],
                    }),
                    ..unx.clone()
                },
            ),
            (
                "a path",
                Selection {
                    paths: vec!["/etc".into()],
                    ..unx.clone()
                },
            ),
            (
                "+L",
                Selection {
                    max_links: Some(1),
                    ..unx.clone()
                },
            ),
            (
                "-N",
                Selection {
                    nfs_only: true,
                    ..unx.clone()
                },
            ),
            (
                "-E",
                Selection {
                    endpoints: Some(EndpointMode::Files),
                    ..unx.clone()
                },
            ),
            (
                "no network selecter",
                Selection {
                    unix_only: false,
                    ..unx.clone()
                },
            ),
        ] {
            assert!(!sel.sockets_only_for(&other), "{what}: every process whole");
        }
        let alone = Selection {
            unix_only: true,
            ..Default::default()
        };
        assert!(alone.sockets_only_for(&p), "-U alone: the run's own rule");
    }

    /// A process an exclusion names is not read, unless `-E`/`+E` (row 56).
    #[test]
    fn an_excluded_process_is_not_read_but_for_endpoints() {
        let p = who(10, "sleep", 0, 10);
        let other = who(11, "bash", 5, 11);
        for sel in [
            Selection {
                pid_excludes: vec![10],
                ..Default::default()
            },
            Selection {
                uid_excludes: vec![0],
                ..Default::default()
            },
            Selection {
                user_excludes: vec!["u0".into()],
                ..Default::default()
            },
            Selection {
                command_excludes: vec!["sle".into()],
                ..Default::default()
            },
            Selection {
                pgid_excludes: vec![10],
                ..Default::default()
            },
        ] {
            assert!(!sel.reads_process(&p), "{sel:?}");
            assert!(sel.reads_process(&other), "{sel:?}");
            for mode in [EndpointMode::Info, EndpointMode::Files] {
                let e = Selection {
                    endpoints: Some(mode),
                    ..sel.clone()
                };
                assert!(e.reads_process(&p), "{mode:?}");
            }
        }
        assert!(Selection::default().reads_process(&p));
    }

    #[test]
    fn the_cs_command_match_is_a_case_sensitive_prefix() {
        // Measured: `-c py` finds python3; `-c ytho`, `-c PYTHON` and
        // `-c python3.11` find nothing and exit 1.
        let procs = [who(10, "python3", 0, 10)];
        let hits = |c: &str, m: CommandMatch| {
            Selection {
                commands: vec![c.into()],
                command_match: m,
                ..Default::default()
            }
            .locate(&procs)
            .commands[0]
        };
        assert!(hits("py", CommandMatch::Prefix));
        assert!(hits("python3", CommandMatch::Prefix));
        for miss in ["ytho", "PYTHON", "python3.11"] {
            assert!(!hits(miss, CommandMatch::Prefix), "{miss}");
        }
        // The Windows port's rule, kept there on purpose.
        assert!(hits("ytho", CommandMatch::Forgiving));
        assert!(hits("PYTHON", CommandMatch::Forgiving));
        assert_eq!(CommandMatch::default(), CommandMatch::Prefix);
    }

    #[test]
    fn every_matching_command_is_located_not_only_the_first() {
        // The C marks the first match only, so `-c py -c python` exits 1 with
        // `command not located: py` — ledgered as a defect (DIVERGENCES 13).
        let sel = Selection {
            commands: vec!["py".into(), "python".into(), "py".into()],
            ..Default::default()
        };
        assert_eq!(
            sel.locate(&[who(10, "python3", 0, 10)]).commands,
            [true, true, true]
        );
    }

    #[test]
    fn pid_pgid_and_uid_are_located_by_any_matching_process() {
        let sel = Selection {
            pids: vec![10, 99],
            pgids: vec![7, 98],
            uids: vec![
                UidSel {
                    uid: 1000,
                    login: Some("alice".into()),
                },
                UidSel {
                    uid: 97,
                    login: None,
                },
            ],
            ..Default::default()
        };
        let found = sel.locate(&[who(10, "a", 0, 1), who(11, "b", 1000, 7)]);
        assert_eq!(found.pids, [true, false]);
        assert_eq!(found.pgids, [true, false]);
        assert_eq!(found.uids, [true, false]);
        // And selection agrees: -g and numeric -u select the same processes.
        assert!(sel.selects_process(&who(12, "c", 1000, 3)));
        assert!(sel.selects_process(&who(13, "d", 5, 7)));
        assert!(!sel.selects_process(&who(14, "e", 5, 3)));
    }

    #[test]
    fn under_and_a_command_is_located_only_past_the_other_process_kinds() {
        // `is_proc_excl() || is_cmd_excl()`: under -a, a process failing the
        // -p part never reaches the command test — while -p itself is marked
        // by a process whatever its command.
        let sel = Selection {
            pids: vec![10],
            commands: vec!["foo".into()],
            and_mode: true,
            ..Default::default()
        };
        let found = sel.locate(&[who(10, "bar", 0, 1), who(11, "foo", 0, 1)]);
        assert_eq!(found.pids, [true]);
        assert_eq!(found.commands, [false]);
        // Without -a both are located, by different processes.
        let or = Selection {
            and_mode: false,
            ..sel
        };
        assert_eq!(
            or.locate(&[who(10, "bar", 0, 1), who(11, "foo", 0, 1)])
                .commands,
            [true]
        );
    }

    /// `-c /regex/` (DIVERGENCES 38): a command an expression matches is
    /// selected as one a name names is, the two being one kind; each
    /// expression is located by a process it matches that got to the
    /// command test, a name beside it or not (the C marks the first name or
    /// expression that matches and no other: 13).
    #[test]
    fn a_command_regex_selects_and_is_located_as_a_name_is() {
        use crate::posix_regex::CommandRegex;
        let rx = |e: &str| {
            CommandRegex::new_in(
                crate::posix_regex::Dialect::Glibc,
                e.as_bytes(),
                true,
                false,
            )
            .unwrap()
        };
        let sel = Selection {
            command_regexes: vec![rx("^py"), rx("zz")],
            ..Default::default()
        };
        assert!(sel.specified().contains(SelKinds::CMD));
        assert!(sel.selects_process(&who(10, "python3", 0, 1)));
        assert!(!sel.selects_process(&who(11, "sleep", 0, 1)));
        let procs = [who(10, "python3", 0, 1), who(11, "sleep", 0, 1)];
        let found = sel.locate(&procs);
        assert_eq!(found.command_regexes, [true, false]);
        assert_eq!(found.commands, Vec::<bool>::new());
        // With a name beside it: either selects, and each is located.
        let both = Selection {
            commands: vec!["sle".into(), "py".into()],
            ..sel.clone()
        };
        assert!(both.selects_process(&who(11, "sleep", 0, 1)));
        assert!(both.selects_process(&who(10, "python3", 0, 1)));
        assert!(!both.selects_process(&who(12, "bash", 0, 1)));
        let found = both.locate(&procs);
        assert_eq!(found.commands, [true, true]);
        assert_eq!(found.command_regexes, [true, false]);
        // Under -a a process that fails the -p part never reaches it.
        let and = Selection {
            pids: vec![11],
            and_mode: true,
            ..sel.clone()
        };
        assert_eq!(and.locate(&procs).command_regexes, [false, false]);
        assert!(!and.selects_process(&who(10, "python3", 0, 1)));
        // A `-c ^name` exclusion outranks it, and an excluded process
        // locates nothing.
        let excluded = Selection {
            command_excludes: vec!["python".into()],
            ..sel.clone()
        };
        assert!(excluded.excludes_process(&who(10, "python3", 0, 1)));
        assert_eq!(excluded.locate(&procs).command_regexes, [false, false]);
        // The command's bytes are what is matched, where it is not UTF-8.
        let raw = Process {
            raw_names: Some(Box::new(crate::RawNames {
                command: Some(b"py\xff"[..].into()),
                login: None,
                task_command: None,
            })),
            ..who(13, "py\u{fffd}", 0, 1)
        };
        let bytes = Selection {
            command_regexes: vec![CommandRegex::new_in(
                crate::posix_regex::Dialect::Glibc,
                b"^py\xff$",
                true,
                false,
            )
            .unwrap()],
            ..Default::default()
        };
        assert!(bytes.selects_process(&raw));
        assert!(!bytes.selects_process(&who(13, "py\u{fffd}", 0, 1)));
    }

    /// Under `-a`, the C asks `-c` only of a process `-p`, `-g` and `-u`
    /// have let through (`is_proc_excl() || is_cmd_excl()`), so an
    /// expression is matched against no other process's command: what a
    /// costly one costs a run is what the processes let through cost.
    #[test]
    fn under_and_a_command_regex_is_asked_only_of_what_the_ids_let_through() {
        use crate::posix_regex::CommandRegex;
        let rx = CommandRegex::new_in(crate::posix_regex::Dialect::Glibc, b"(.)\\1", true, false)
            .unwrap();
        let and = Selection {
            pids: vec![11],
            command_regexes: vec![rx.clone()],
            and_mode: true,
            ..Default::default()
        };
        let procs = [
            who(10, "aa", 0, 1),
            who(11, "bb", 0, 1),
            who(12, "cc", 0, 1),
            who(13, "dd", 0, 1),
        ];
        assert!(!and.selects_process(&procs[0]));
        assert!(and.selects_process(&procs[1]));
        assert_eq!(and.locate(&procs).command_regexes, [true]);
        assert_eq!(rx.kept(), 1);
        // Without -a, every process is asked.
        let rx = CommandRegex::new_in(crate::posix_regex::Dialect::Glibc, b"(.)\\1", true, false)
            .unwrap();
        let or = Selection {
            pids: vec![11],
            command_regexes: vec![rx.clone()],
            ..Default::default()
        };
        assert!(or.selects_process(&procs[0]));
        assert_eq!(or.locate(&procs).command_regexes, [true]);
        assert_eq!(rx.kept(), 4);
        // Under -a with -u, a process of another user is not asked either.
        let rx = CommandRegex::new_in(crate::posix_regex::Dialect::Glibc, b"(.)\\1", true, false)
            .unwrap();
        let user = Selection {
            users: vec!["u1".to_string()],
            command_regexes: vec![rx.clone()],
            and_mode: true,
            ..Default::default()
        };
        let mixed = [who(10, "aa", 1, 1), who(11, "bb", 2, 1)];
        assert!(user.selects_process(&mixed[0]));
        assert!(!user.selects_process(&mixed[1]));
        assert_eq!(rx.kept(), 1);
    }

    #[test]
    fn an_excluded_process_locates_nothing() {
        for sel in [
            Selection {
                command_excludes: vec!["sle".into()],
                ..Default::default()
            },
            Selection {
                uid_excludes: vec![1000],
                ..Default::default()
            },
            Selection {
                pgid_excludes: vec![7],
                ..Default::default()
            },
            Selection {
                pid_excludes: vec![10],
                ..Default::default()
            },
        ] {
            let sel = Selection {
                pids: vec![10],
                commands: vec!["sleep".into()],
                ..sel
            };
            let p = who(10, "sleep", 1000, 7);
            assert!(sel.excludes_process(&p), "{sel:?}");
            let found = sel.locate(&[p]);
            assert_eq!(
                (found.pids[0], found.commands[0]),
                (false, false),
                "{sel:?}"
            );
        }
    }

    /// A TCP socket row, local `127.0.0.1:<lport>`, remote `<raddr>` if any.
    fn tcp(fd: u64, lport: u16, remote: Option<&str>, state: crate::TcpState) -> OpenFile {
        use crate::model::{AccessMode, SockState, SocketInfo};
        OpenFile {
            rdev: None,
            fs_device: None,
            file_flags: None,
            lock: None,
            fd: FdType::Handle(fd),
            access: AccessMode::ReadWrite,
            file_type: FileType::Ipv4,
            name: String::new(),
            device: None,
            size: None,
            offset: Some(0),
            node: Some("TCP".into()),
            links: None,
            socket: Some(Box::new(SocketInfo {
                bound: None,
                protocol: Protocol::Tcp,
                local: Some(format!("127.0.0.1:{lport}").parse().unwrap()),
                remote: remote.map(|r| r.parse().unwrap()),
                state: Some(SockState::Tcp(state)),
                tcp: None,
            })),
            name_addition: None,
        }
    }

    fn spec(text: &str, ports: &[(u32, u32)], host: Option<&str>) -> InetSpec {
        InetSpec {
            text: text.into(),
            ports: ports.to_vec(),
            host: host.map(|h| h.parse().unwrap()),
            ..Default::default()
        }
    }

    /// Port 0 is a port the C compares, but an end that is `0.0.0.0:0` is
    /// no end to it: a listener's far end, which the kernel writes as zero,
    /// is not selected by `-i :0` (measured, `-i :0-` against a host's
    /// listeners), while a remote at port 0 of a real address would be.
    #[test]
    fn an_all_zero_end_is_no_end_to_a_port_spec() {
        let listener = tcp(3, 8080, Some("0.0.0.0:0"), crate::TcpState::Listen);
        let peer = tcp(4, 8080, Some("10.0.0.1:0"), crate::TcpState::Established);
        let zero = spec(":0-", &[(0, 0)], None);
        assert!(!zero.matches(&listener));
        assert!(zero.matches(&peer));
        assert!(spec(":8080", &[(8080, 8080)], None).matches(&listener));
        // Past 65535 nothing matches: the C's `int`, which lsof-rs saturates.
        assert!(!spec(":99999", &[(99999, 99999)], None).matches(&listener));
        assert!(spec(":1-65536", &[(1, 65536)], None).matches(&listener));
    }

    #[test]
    fn inet_specs_are_ored_and_each_is_its_own_search_item() {
        // `-i :80 -i :443 -i :9`: the first two each match a file, the third
        // nothing. lsof-rs had kept only the LAST spec, so :80 selected
        // nothing at all.
        let mut sel = Selection::default();
        sel.inet.enabled = true;
        sel.inet.specs = vec![
            spec(":80", &[(80, 80)], None),
            spec(":443", &[(443, 443)], None),
            spec(":9", &[(9, 9)], None),
        ];
        let mut p = who(10, "srv", 0, 10);
        p.files = vec![
            tcp(3, 80, None, crate::TcpState::Listen),
            tcp(4, 443, None, crate::TcpState::Listen),
            tcp(5, 5000, None, crate::TcpState::Listen),
        ]
        .into();
        assert_eq!(
            sel.locate(std::slice::from_ref(&p)).inet,
            [true, true, false]
        );
        let kept: Vec<u16> = sel
            .apply(vec![p])
            .iter()
            .flat_map(|p| &p.files)
            .map(|f| f.socket.as_ref().unwrap().local.unwrap().port())
            .collect();
        assert_eq!(kept, [80, 443]);
        assert!(!sel.inet.bare(), "specs only: no `no Internet files` item");
    }

    #[test]
    fn a_host_and_port_must_match_on_the_same_end() {
        // Local 127.0.0.1:5000, remote 10.0.0.1:80. `@127.0.0.1:80` names an
        // end that does not exist; `is_nw_addr()` tests each end whole.
        let f = tcp(3, 5000, Some("10.0.0.1:80"), crate::TcpState::Established);
        assert!(!spec("@127.0.0.1:80", &[(80, 80)], Some("127.0.0.1")).matches(&f));
        assert!(spec("@10.0.0.1:80", &[(80, 80)], Some("10.0.0.1")).matches(&f));
        assert!(spec("@127.0.0.1", &[], Some("127.0.0.1")).matches(&f));
        // Exact, never a substring: 127.0.0.1 is not 127.0.0.10.
        assert!(!spec("@127.0.0.10", &[], Some("127.0.0.10")).matches(&f));
        assert!(
            spec(":1-100", &[(1, 100)], None).matches(&f),
            "the remote end is in range"
        );
    }

    /// `f` as the FreeBSD backend makes it: that dialect's record, and the
    /// ends as it entered them.
    fn bsd(mut f: OpenFile, local: Option<&str>, remote: Option<&str>) -> OpenFile {
        use crate::model::{BsdSocket, TcpExtInfo};
        let s = f.socket.as_deref_mut().expect("a socket row");
        s.local = local.map(|a| a.parse().unwrap());
        s.remote = remote.map(|a| a.parse().unwrap());
        s.tcp = Some(TcpExtInfo {
            bsd: Some(BsdSocket::default()),
            ..Default::default()
        });
        f
    }

    /// FreeBSD's dialect enters an end whatever it holds, and the foreign
    /// end of every IPv4 socket (DIVERGENCES 180). Measured on 14.5: `-i :0`
    /// selects an IPv4 listener (its `*:*` far end), an unbound socket of
    /// either version (its `*:*` near end) and no IPv6 listener; a socket
    /// with no PCB, which has no end, is selected by no specification.
    #[test]
    fn a_freebsd_end_is_an_end_whatever_it_holds() {
        let listen = TcpState::Listen;
        let v4 = bsd(
            tcp(4, 1, None, listen),
            Some("127.0.0.1:41000"),
            Some("0.0.0.0:0"),
        );
        let mut v6 = bsd(tcp(11, 1, None, listen), Some("[::1]:41002"), None);
        v6.file_type = FileType::Ipv6;
        let mut unbound6 = bsd(tcp(10, 1, None, TcpState::Closed), Some("[::]:0"), None);
        unbound6.file_type = FileType::Ipv6;
        let no_pcb = bsd(tcp(24, 1, None, listen), None, None);
        let zero = spec(":0", &[(0, 0)], None);
        assert!(zero.matches(&v4), "the far end, 0.0.0.0:0");
        assert!(!zero.matches(&v6), "no far end was entered");
        assert!(zero.matches(&unbound6), "the near end, [::]:0");
        assert!(spec(":41000", &[(41000, 41000)], None).matches(&v4));
        assert!(spec("@127.0.0.1", &[], Some("127.0.0.1")).matches(&v4));
        assert!(!spec("@127.0.0.2", &[], Some("127.0.0.2")).matches(&v4));
        // A protocol alone needs an end to be asked about.
        let proto = InetSpec {
            text: "TCP".into(),
            proto: Some(Protocol::Tcp),
            ..Default::default()
        };
        assert!(proto.matches(&v4) && proto.matches(&unbound6));
        assert!(
            !proto.matches(&no_pcb),
            "no end, so `is_nw_addr()` is not asked"
        );
        assert!(!zero.matches(&no_pcb));
        let udp_only = InetSpec {
            proto: Some(Protocol::Udp),
            ..proto.clone()
        };
        assert!(!udp_only.matches(&v4));
        // Another backend's row with the same ends: the all-zero end is none,
        // whatever else the row carries that is not FreeBSD's record.
        let mut linux = tcp(4, 41000, Some("0.0.0.0:0"), listen);
        assert!(!zero.matches(&linux));
        assert!(proto.matches(&linux));
        if let Some(s) = linux.socket.as_deref_mut() {
            s.tcp = Some(crate::model::TcpExtInfo::default());
        }
        assert!(!zero.matches(&linux));
    }

    /// The family a specification names is the one FreeBSD's dialect entered
    /// the ends in: IPv4 for an IPv6 socket whose addresses are IPv4-mapped
    /// (measured: `-i 4TCP` lists the accepted end of a dual-stack listener,
    /// `-i 6TCP` does not), while the bare `-i4` and `-i6` go by the
    /// socket's own version (`-i 6` lists it, `-i 4` does not).
    #[test]
    fn a_freebsd_specification_names_the_family_of_the_ends() {
        let est = TcpState::Established;
        let mut mapped = bsd(
            tcp(19, 1, None, est),
            Some("127.0.0.1:41004"),
            Some("127.0.0.1:57490"),
        );
        mapped.file_type = FileType::Ipv6;
        let mut v6 = bsd(
            tcp(13, 1, None, est),
            Some("[::1]:41002"),
            Some("[::1]:40324"),
        );
        v6.file_type = FileType::Ipv6;
        let fam = |family: u8, port: u32| InetSpec {
            family: Some(family),
            ..spec("", &[(port, port)], None)
        };
        assert!(fam(4, 41004).matches(&mapped));
        assert!(!fam(6, 41004).matches(&mapped));
        assert!(fam(6, 41002).matches(&v6));
        assert!(!fam(4, 41002).matches(&v6));
        let proto = |family: u8| InetSpec {
            family: Some(family),
            proto: Some(Protocol::Tcp),
            ..Default::default()
        };
        assert!(proto(4).matches(&mapped) && !proto(6).matches(&mapped));
        assert!(proto(6).matches(&v6) && !proto(4).matches(&v6));
        // The bare form: the socket's own version.
        let mut six = InetFilter::default();
        six.add_all(Some(6));
        assert!(six.all_matches(&mapped) && six.all_matches(&v6));
        let mut four = InetFilter::default();
        four.add_all(Some(4));
        assert!(!four.all_matches(&mapped));
        // Another backend's IPv6 row is asked by its type, as before.
        let mut linux = tcp(19, 41004, Some("127.0.0.1:57490"), est);
        linux.file_type = FileType::Ipv6;
        assert!(fam(6, 41004).matches(&linux) && !fam(4, 41004).matches(&linux));
    }

    /// With a TCP state to include, FreeBSD's bare `-i` selects the TCP
    /// sockets in it, of either IP version, and no other Internet socket
    /// (DIVERGENCES 181). Measured on 14.5: `-i -s TCP:CLOSED` lists the
    /// closed TCP sockets and no UDP one; `-i 4 -s TCP:ESTABLISHED` the IPv6
    /// connections too; an exclusion alone leaves `-i` as it was.
    #[test]
    fn a_freebsd_state_inclusion_is_what_the_bare_i_selects() {
        let closed = bsd(
            tcp(3, 1, None, TcpState::Closed),
            Some("0.0.0.0:0"),
            Some("0.0.0.0:0"),
        );
        let mut est6 = bsd(
            tcp(12, 1, None, TcpState::Established),
            Some("[::1]:40324"),
            Some("[::1]:41002"),
        );
        est6.file_type = FileType::Ipv6;
        let dgram = bsd(udp(7, 1, None), Some("0.0.0.0:0"), Some("0.0.0.0:0"));
        let kept = |sel: &Selection| -> Vec<u64> {
            let mut p = who(10, "socks", 0, 10);
            p.files = vec![closed.clone(), est6.clone(), dgram.clone()].into();
            sel.apply(vec![p])
                .iter()
                .flat_map(|p| &p.files)
                .map(|f| match f.fd {
                    FdType::Handle(n) => n,
                    _ => unreachable!(),
                })
                .collect()
        };
        let with = |family: Option<u8>, include: &[TcpState], exclude: &[TcpState]| {
            let mut sel = states(include, exclude);
            sel.inet.add_all(family);
            sel
        };
        assert_eq!(kept(&with(None, &[TcpState::Closed], &[])), [3]);
        assert_eq!(kept(&with(Some(4), &[TcpState::Established], &[])), [12]);
        assert_eq!(kept(&with(Some(4), &[TcpState::Closed], &[])), [3]);
        // An exclusion alone: `-i` as ever, less the excluded state.
        assert_eq!(kept(&with(None, &[], &[TcpState::Closed])), [12, 7]);
        assert_eq!(kept(&with(Some(4), &[], &[TcpState::Established])), [3, 7]);
        // The bare `-i` is located by what it selects, as the C's `Fnet = 2`
        // comes of the same `SELNET` (`lib/proc.c:896`): by the IPv6
        // connection under `-i 4`, and not by a socket of no included state.
        let located = |sel: &Selection, files: &[&OpenFile]| {
            let mut p = who(10, "socks", 0, 10);
            p.files = files.iter().map(|&f| f.clone()).collect::<Vec<_>>().into();
            sel.locate(&[p]).inet_all
        };
        let est4 = with(Some(4), &[TcpState::Established], &[]);
        assert!(located(&est4, &[&est6]), "-i 4 -s TCP:ESTABLISHED");
        assert!(!located(&est4, &[&dgram]), "a UDP socket of version 4");
        let listen = with(None, &[TcpState::Listen], &[]);
        assert!(!located(&listen, &[&dgram]), "-i -s TCP:LISTEN");
        // An exclusion alone leaves the version to decide.
        let not_closed = with(Some(4), &[], &[TcpState::Closed]);
        assert!(located(&not_closed, &[&dgram]));
        assert!(!located(&not_closed, &[&est6]));
        // And a state with no `-i` locates no `-i`.
        assert!(!located(&states(&[TcpState::Closed], &[]), &[&closed]));
        // No `-s`: the version decides, and the UDP socket is listed.
        let mut plain = Selection::default();
        plain.inet.add_all(Some(4));
        assert_eq!(kept(&plain), [3, 7]);
        // No selector at all: every file but the ones the inclusion vetoes.
        assert_eq!(kept(&states(&[TcpState::Closed], &[])), [3, 7]);
        // `-p 99` alone: `is_proc_excl()` drops the process before its files
        // are read, so its sockets select nothing.
        let other_pid = Selection {
            pids: vec![99],
            ..states(&[TcpState::Closed], &[])
        };
        assert_eq!(
            kept(&other_pid),
            [],
            "`-p 99 -s TCP:CLOSED` selects no socket"
        );
        // Any other selector, under the OR: a TCP socket in an included state
        // is selected by that alone (`ckstate()` sets `SELNET` whatever `-i`
        // says), beside what the selectors select. Measured on FreeBSD 14.5:
        // `-s TCP:LISTEN -i :9`, `-i UDP`, `-U`, `-d 0`.
        let mut port9 = states(&[TcpState::Closed], &[]);
        port9.inet.specs.push(spec(":9", &[(9, 9)], None));
        assert_eq!(kept(&port9), [3], "-s TCP:CLOSED -i :9");
        let mut by_udp = states(&[TcpState::Closed], &[]);
        by_udp.inet.specs.push(InetSpec {
            text: "UDP".into(),
            proto: Some(Protocol::Udp),
            ..Default::default()
        });
        assert_eq!(kept(&by_udp), [3, 7], "-s TCP:CLOSED -i UDP");
        let unix = Selection {
            unix_only: true,
            ..states(&[TcpState::Closed], &[])
        };
        assert_eq!(kept(&unix), [3], "-U -s TCP:CLOSED");
        let fd0 = Selection {
            fd_filter: Some(FdFilter {
                include: vec![FdSpec::Num(0)],
                exclude: vec![],
            }),
            ..states(&[TcpState::Closed], &[])
        };
        assert_eq!(kept(&fd0), [3], "-d 0 -s TCP:CLOSED");
        // Two process selectors skip no process in the C, so the socket of
        // a process neither names is selected all the same.
        let two = Selection {
            pids: vec![99],
            users: vec!["nobody".into()],
            ..states(&[TcpState::Closed], &[])
        };
        assert_eq!(kept(&two), [3], "-p 99 -u nobody -s TCP:CLOSED");
        // A state the inclusion does not name selects nothing.
        let mut est = states(&[TcpState::Established], &[]);
        est.inet.specs.push(spec(":9", &[(9, 9)], None));
        assert_eq!(kept(&est), [12]);
        // Under `-a` the state's bit is not what the AND asked for.
        for (sel, want) in [
            (port9, &[][..]),
            (by_udp, &[7][..]),
            (unix, &[]),
            (fd0, &[]),
        ] {
            let and = Selection {
                and_mode: true,
                ..sel
            };
            assert_eq!(kept(&and), want, "under -a");
        }
        // Another backend's rows keep the rule they had: the version, and a
        // socket with no TCP state is not vetoed.
        let linux: Vec<OpenFile> = vec![tcp(3, 80, None, TcpState::Established), udp(7, 81, None)];
        let mut p = who(10, "srv", 0, 10);
        p.files = linux.into();
        let got = with(Some(4), &[TcpState::Established], &[]).apply(vec![p]);
        assert_eq!(got[0].files.len(), 2);
        // And without -i, a Linux row in an included state is no selected
        // row: the Linux C's ckstate() gives it no SELNET.
        let mut p = who(10, "srv", 0, 10);
        p.files = vec![tcp(3, 80, None, TcpState::Established)].into();
        let unix_only = Selection {
            unix_only: true,
            ..states(&[TcpState::Established], &[])
        };
        assert!(unix_only.apply(vec![p]).iter().all(|p| p.files.is_empty()));
    }

    #[test]
    fn under_and_a_bare_i_and_a_spec_are_separate_requirements() {
        // The C's SELNET and SELNA: `-a -p P -i -i:9` needs both, so P's
        // Internet file on another port is not listed — measured.
        let mut sel = Selection {
            pids: vec![10],
            and_mode: true,
            ..Default::default()
        };
        sel.inet.add_all(None);
        sel.inet.specs.push(spec(":9", &[(9, 9)], None));
        let mut p = who(10, "srv", 0, 10);
        p.files = vec![
            tcp(3, 5000, None, crate::TcpState::Listen),
            tcp(4, 9, None, crate::TcpState::Listen),
        ]
        .into();
        let kept: Vec<u16> = sel
            .apply(vec![p])
            .iter()
            .flat_map(|p| &p.files)
            .map(|f| f.socket.as_ref().unwrap().local.unwrap().port())
            .collect();
        assert_eq!(kept, [9]);
    }

    #[test]
    fn a_kept_file_locates_even_when_a_file_selector_hides_it() {
        // `-a -p P -i -d 3`, P's only socket on fd 9: nothing is listed and
        // the C exits 0 — Fnet is set when the file is linked, -a is applied
        // at print time. And a socket `-s` vetoes locates nothing.
        let mut sel = Selection {
            pids: vec![10],
            and_mode: true,
            fd_filter: Some(FdFilter {
                include: vec![FdSpec::Num(3)],
                exclude: vec![],
            }),
            ..Default::default()
        };
        sel.inet.add_all(None);
        let mut p = who(10, "srv", 0, 10);
        p.files = vec![tcp(9, 5000, None, crate::TcpState::Listen)].into();
        assert!(sel.locate(std::slice::from_ref(&p)).inet_all);
        assert!(sel
            .apply(vec![p.clone()])
            .iter()
            .all(|q| q.files.is_empty()));
        let vetoed = Selection {
            state_filter: Some(StateFilter {
                include: vec![TcpState::Established],
                exclude: vec![],
            }),
            ..sel
        };
        assert!(!vetoed.locate(&[p]).inet_all);
    }
    fn udp(fd: u64, lport: u16, state: Option<TcpState>) -> OpenFile {
        use crate::model::{SockState, SocketInfo};
        let mut f = tcp(fd, lport, None, TcpState::Listen);
        f.node = Some("UDP".into());
        f.socket = Some(Box::new(SocketInfo {
            bound: None,
            protocol: Protocol::Udp,
            local: Some(format!("127.0.0.1:{lport}").parse().unwrap()),
            remote: None,
            state: state.map(SockState::Tcp),
            tcp: None,
        }));
        f
    }

    fn states(include: &[TcpState], exclude: &[TcpState]) -> Selection {
        Selection {
            state_filter: Some(StateFilter {
                include: include.to_vec(),
                exclude: exclude.to_vec(),
            }),
            ..Default::default()
        }
    }

    // Linux's rule, on Linux's table: `CLOSE` is not a Windows state name, and
    // the Windows backend gives UDP no state, so on Windows the unconnected
    // socket here would be outside the table and pass. The platform-neutral
    // half — a TCP list vetoes TCP sockets and nothing else — is
    // `a_state_filter_can_only_veto_never_select`.
    // Not FreeBSD's either: its table (`tcpstates[]`) has no `CLOSE`, its
    // rows give a UDP socket no state, and its C's rule under `-s` is
    // another, measured there: `a_freebsd_state_inclusion_is_what_the_bare_i_selects`.
    #[test]
    #[cfg(not(any(windows, target_os = "freebsd")))]
    fn a_tcp_state_list_filters_udp_by_its_reused_state_and_nothing_else() {
        // Measured against the C on a process holding every shape: a TCP
        // listener, an established TCP socket, an unconnected UDP socket
        // (kernel state 7, CLOSE), a connected one (1, ESTABLISHED), a unix
        // socket and a regular file. lsof-rs had applied `-sTCP:` to TCP
        // sockets alone and dropped every other socket outright — the unix
        // socket included, which the C keeps.
        use crate::model::{SockState, SocketInfo, UnixState};
        let mut unix = tcp(9, 1, None, TcpState::Listen);
        unix.file_type = FileType::Unix;
        unix.socket = Some(Box::new(SocketInfo {
            bound: None,
            protocol: Protocol::Other("unix"),
            local: None,
            remote: None,
            state: Some(SockState::Unix(UnixState::Listen)),
            tcp: None,
        }));
        let mut file = tcp(10, 1, None, TcpState::Listen);
        file.socket = None;
        file.file_type = FileType::Regular;
        let files = [
            tcp(4, 80, None, TcpState::Listen),
            tcp(5, 81, Some("127.0.0.1:9"), TcpState::Established),
            udp(7, 82, Some(TcpState::Close)),
            udp(8, 83, Some(TcpState::Established)),
            unix,
            file,
        ];
        let kept = |sel: Selection| -> Vec<u64> {
            let mut p = who(10, "srv", 0, 10);
            p.files = files.to_vec().into();
            sel.apply(vec![p])
                .iter()
                .flat_map(|p| &p.files)
                .map(|f| match f.fd {
                    FdType::Handle(n) => n,
                    _ => unreachable!(),
                })
                .collect()
        };
        assert_eq!(kept(states(&[TcpState::Listen], &[])), [4, 9, 10]);
        assert_eq!(kept(states(&[TcpState::Close], &[])), [7, 9, 10]);
        assert_eq!(kept(states(&[TcpState::Established], &[])), [5, 8, 9, 10]);
        assert_eq!(kept(states(&[], &[TcpState::Close])), [4, 5, 8, 9, 10]);
        assert_eq!(
            kept(states(&[TcpState::Listen], &[TcpState::Established])),
            [4, 9, 10]
        );
    }

    #[test]
    fn a_state_outside_the_table_is_never_filtered() {
        // The C checks `i < TcpNstates` before either list, so a kernel state
        // newer than its table is neither required nor excluded.
        let sel = states(&[TcpState::Listen], &[]);
        let mut p = who(10, "srv", 0, 10);
        p.files = vec![tcp(4, 80, None, TcpState::Unknown)].into();
        assert_eq!(sel.apply(vec![p])[0].files.len(), 1);
    }

    #[test]
    fn a_state_is_located_by_any_socket_in_it_whatever_hides_the_row() {
        // `lsof -a -p P -d 10 -sTCP:SYN_SENT,CLOSED,LISTEN`, P's listener on
        // fd 4: the C marks LISTEN while it reads the socket, before `-d` or
        // `-a` decide the row, and reports the other two — measured.
        let mut sel = states(
            &[TcpState::SynSent, TcpState::Closed, TcpState::Listen],
            &[],
        );
        sel.pids = vec![10];
        sel.and_mode = true;
        sel.fd_filter = Some(FdFilter {
            include: vec![FdSpec::Num(10)],
            exclude: vec![],
        });
        let mut p = who(10, "srv", 0, 10);
        p.files = vec![tcp(4, 80, None, TcpState::Listen)].into();
        assert_eq!(sel.locate(&[p]).states, [false, false, true]);
        // An unconnected UDP socket locates CLOSE, as it is filtered by it.
        let sel = states(&[TcpState::Close], &[]);
        let mut p = who(10, "srv", 0, 10);
        p.files = vec![udp(7, 82, Some(TcpState::Close))].into();
        assert_eq!(sel.locate(&[p]).states, [true]);
    }

    #[test]
    fn two_process_selecters_without_dash_a_walk_every_process_for_states() {
        // `lsof -p P -c nosuch -sTCP:LISTEN`: the C reads every process when
        // more than one process selecter is given and there is no `-a`, so a
        // listener anywhere locates LISTEN — measured, `-V` names only the
        // command. With one selecter, or `-a`, it reads the selected alone.
        let other = who(20, "other", 0, 20);
        let mut sel = states(&[TcpState::Listen], &[]);
        sel.pids = vec![10];
        assert!(!sel.selects_process(&other), "-p alone reads P alone");
        sel.commands = vec!["nosuch".into()];
        assert!(sel.selects_process(&other), "-p and -c read everything");
        sel.and_mode = true;
        assert!(!sel.selects_process(&other), "-a reads what passes both");
        // Without a state to locate, the wider walk would only cost.
        let mut plain = Selection {
            pids: vec![10],
            commands: vec!["nosuch".into()],
            ..Default::default()
        };
        assert!(!plain.selects_process(&other));
        // `-K` counts among the C's process kinds.
        plain = states(&[TcpState::Listen], &[]);
        plain.pids = vec![10];
        plain.tasks = TaskMode::Always;
        assert!(plain.selects_process(&other), "-K -p reads everything");
    }

    #[test]
    fn an_unlisted_process_has_no_line_but_is_still_located() {
        // `lsof -w -p P` on a P nothing of which can be read: the C prints
        // nothing and exits 0 — P was found, it just has no row. Windows'
        // bare line for a fileless process is untouched: `unlisted` is set
        // only by a backend that lists processes through their files.
        let sel = Selection {
            pids: vec![10],
            ..Default::default()
        };
        let mut p = who(10, "srv", 0, 10);
        assert_eq!(sel.apply(vec![p.clone()]).len(), 1, "the bare line");
        p.unlisted = true;
        assert!(sel.apply(vec![p.clone()]).is_empty(), "no line at all");
        assert_eq!(sel.locate(&[p]).pids, [true], "and still located");
    }

    #[test]
    fn nofd_and_del_are_fd_names_dash_d_selects() {
        // The C compares a `-d` name with the FD cell, so both select the
        // rows that print them.
        let nofd = FdSpec::Named(FdKind::NoFd);
        let del = FdSpec::Named(FdKind::Del);
        assert!(nofd.matches(&FdType::NoFd) && !nofd.matches(&FdType::Handle(0)));
        assert!(del.matches(&FdType::Deleted) && !del.matches(&FdType::Mem));
        assert_eq!(FdType::NoFd.code(), "NOFD");
    }

    /// A row for the `-K` tests: a plain file, or a Windows thread row.
    fn k_row(fd: FdType, file_type: FileType) -> OpenFile {
        OpenFile {
            rdev: None,
            fs_device: None,
            file_flags: None,
            lock: None,
            fd,
            access: crate::model::AccessMode::Read,
            file_type,
            name: "/d".to_string(),
            device: None,
            size: None,
            offset: None,
            node: None,
            links: None,
            socket: None,
            name_addition: None,
        }
    }

    /// A Linux-shaped run: process 1 is single-threaded, process 2 has one
    /// task (tid 3), and the task entry repeats its process's cwd row.
    fn k_linux() -> Vec<Process> {
        let cwd = || k_row(FdType::Cwd, FileType::Dir);
        let mut one = who(1, "one", 0, 1);
        one.files = vec![cwd()].into();
        let mut two = who(2, "two", 0, 2);
        two.files = vec![cwd()].into();
        let mut task = who(2, "two", 0, 2);
        task.tid = Some(3);
        task.task_command = Some("t".into());
        task.files = vec![cwd()].into();
        vec![one, two, task]
    }

    fn entries(procs: &[Process]) -> Vec<(u32, Option<u32>)> {
        procs.iter().map(|p| (p.pid, p.tid)).collect()
    }

    /// `-K -a`: a process is listed only as a task, and is one only when it
    /// has a task of its own (`dproc.c`: `Fand && ht && pidts`), DIVERGENCES
    /// 33. The single-threaded process is not listed, its PID is still
    /// located, and no task is.
    #[test]
    fn dash_k_and_a_lists_a_process_only_as_a_task() {
        let sel = |pids: Vec<u32>| Selection {
            pids,
            and_mode: true,
            tasks: TaskMode::Always,
            ..Default::default()
        };
        assert_eq!(
            entries(&sel(vec![1, 2]).apply(k_linux())),
            vec![(2, None), (2, Some(3))],
            "the single-threaded process is not a task"
        );
        assert!(sel(vec![1]).apply(k_linux()).is_empty());
        let found = sel(vec![1]).locate(&k_linux());
        assert!(!found.tasks, "no tasks located");
        assert_eq!(found.pids, vec![true], "the PID still is");
        assert!(sel(vec![2]).locate(&k_linux()).tasks);
        // Without `-K` the task kind is not specified and plays no part.
        let plain = Selection {
            pids: vec![1],
            and_mode: true,
            ..Default::default()
        };
        assert_eq!(entries(&plain.apply(k_linux())), vec![(1, None)]);
    }

    /// Under `-K -a` the C compares `-c` only once the task test has passed,
    /// so a process that is not a task leaves its command unlocated.
    #[test]
    fn dash_k_and_a_compares_the_command_only_of_a_task() {
        let sel = |pid: u32, cmd: &str| Selection {
            pids: vec![pid],
            commands: vec![cmd.into()],
            and_mode: true,
            tasks: TaskMode::Always,
            ..Default::default()
        };
        assert_eq!(sel(1, "one").locate(&k_linux()).commands, vec![false]);
        assert_eq!(sel(2, "two").locate(&k_linux()).commands, vec![true]);
    }

    /// A task is located by a row KEPT, printed or not: `-d 999` drops every
    /// row at the AND and the item is still located (`link_lfile`).
    #[test]
    fn dash_k_is_located_by_a_row_printed_or_not() {
        let sel = |pid: u32| Selection {
            pids: vec![pid],
            fd_filter: Some(FdFilter {
                include: vec![FdSpec::Num(999)],
                exclude: vec![],
            }),
            and_mode: true,
            tasks: TaskMode::Always,
            ..Default::default()
        };
        assert!(sel(2).apply(k_linux()).is_empty());
        assert!(sel(2).locate(&k_linux()).tasks);
        assert!(!sel(1).locate(&k_linux()).tasks);
    }

    /// Under the OR, `-K` lists every task beside what else is selected, and
    /// the process's own rows never locate a task.
    #[test]
    fn dash_k_without_a_ors_the_tasks_in() {
        let sel = Selection {
            pids: vec![1],
            tasks: TaskMode::Always,
            ..Default::default()
        };
        assert_eq!(
            entries(&sel.apply(k_linux())),
            vec![(1, None), (2, Some(3))]
        );
        assert!(sel.locate(&k_linux()).tasks);
        let lone: Vec<Process> = k_linux().into_iter().filter(|p| p.pid == 1).collect();
        assert!(!sel.locate(&lone).tasks, "rows, but none of a task");
        assert_eq!(entries(&sel.apply(lone)), vec![(1, None)]);
    }

    /// Windows lists a thread as a row of its process, so the row carries the
    /// task kind, and a process with thread rows counts as having tasks. A
    /// bare `-K` had printed nothing there: no row had the only kind given.
    #[test]
    fn a_windows_thread_row_is_a_task() {
        let mut app = who(7, "app.exe", 0, 7);
        // Handle 8 is an open handle to a thread object: `THRD` too, but a
        // file the process holds, not one of its threads.
        app.files = vec![
            k_row(FdType::Handle(4), FileType::Regular),
            k_row(FdType::Handle(8), FileType::Thread),
            k_row(FdType::Task, FileType::Thread),
        ]
        .into();
        let bare = Selection {
            tasks: TaskMode::Always,
            ..Default::default()
        };
        let got = bare.apply(vec![app.clone()]);
        assert_eq!(got.len(), 1);
        let fds: Vec<&FdType> = got[0].files.iter().map(|f| &f.fd).collect();
        assert_eq!(fds, vec![&FdType::Task], "bare -K: the thread rows alone");
        assert!(bare.locate(std::slice::from_ref(&app)).tasks);
        // A thread handle alone neither is a task nor makes one.
        let mut handle_only = app.clone();
        handle_only.files.retain(|f| f.fd != FdType::Task);
        assert!(bare.apply(vec![handle_only.clone()]).is_empty());
        assert!(!bare.locate(std::slice::from_ref(&handle_only)).tasks);
        let and_p7 = Selection {
            pids: vec![7],
            and_mode: true,
            tasks: TaskMode::Always,
            ..Default::default()
        };
        assert!(
            and_p7.apply(vec![handle_only.clone()]).is_empty(),
            "-K -a: a process whose only THRD row is a handle has no task"
        );
        assert!(!and_p7.locate(std::slice::from_ref(&handle_only)).tasks);
        // Under `-a -i` the backend builds sockets and the thread rows. A
        // thread row is no socket, so it locates nothing; a socket of the
        // process, which the thread rows make a task, does.
        let and_i = Selection {
            inet: InetFilter {
                enabled: true,
                ..Default::default()
            },
            ..and_p7.clone()
        };
        let mut no_socket = who(7, "app.exe", 0, 7);
        no_socket.files = vec![k_row(FdType::Task, FileType::Thread)].into();
        assert!(!and_i.locate(std::slice::from_ref(&no_socket)).tasks);
        let mut with_socket = no_socket.clone();
        with_socket
            .files
            .push(k_row(FdType::Handle(12), FileType::Ipv4));
        assert!(and_i.locate(std::slice::from_ref(&with_socket)).tasks);
        for and_mode in [false, true] {
            let sel = Selection {
                pids: vec![7],
                and_mode,
                tasks: TaskMode::Always,
                ..Default::default()
            };
            let got = sel.apply(vec![app.clone()]);
            assert_eq!(
                got[0].files.len(),
                3,
                "-a {and_mode}: its rows and its threads"
            );
            assert!(sel.locate(std::slice::from_ref(&app)).tasks);
        }
        // Without `-K` a thread row is an ordinary row of its process.
        let plain = Selection {
            pids: vec![7],
            and_mode: true,
            ..Default::default()
        };
        assert_eq!(plain.apply(vec![app]).len(), 1);
    }

    /// DIVERGENCES 56: where the backend leaves `-E`/`+E` to the core, the C
    /// reads every process, so one `-a` leaves out still locates `-i` and
    /// `-K` through its rows, and one a `^` excludes does too; neither
    /// locates a process-level item it fails. `+E` needs the rows of `-t`.
    #[test]
    fn under_endpoints_every_process_locates_by_its_rows() {
        let mut inet = k_row(FdType::Handle(3), FileType::Ipv4);
        inet.socket = Some(Box::new(crate::model::SocketInfo {
            protocol: crate::model::Protocol::Tcp,
            local: Some("127.0.0.1:80".parse().unwrap()),
            remote: None,
            state: None,
            tcp: None,
            bound: None,
        }));
        let mut other = who(2, "other", 0, 2);
        other.files = vec![inet].into();
        let mut task = who(2, "other", 0, 2);
        task.tid = Some(5);
        task.files = vec![k_row(FdType::Cwd, FileType::Dir)].into();
        let mine = who(1, "mine", 0, 1);
        let gathered = vec![mine, other, task];
        let mut sel = Selection {
            pids: vec![1, 2],
            and_mode: true,
            inet: InetFilter {
                enabled: true,
                ..Default::default()
            },
            uids: Vec::new(),
            commands: vec!["mine".into()],
            tasks: TaskMode::Always,
            ..Default::default()
        };
        sel.pids = vec![1];
        let quiet = sel.locate(&gathered);
        assert!(!quiet.inet_all && !quiet.tasks, "without -E: {quiet:?}");
        sel.endpoints = Some(EndpointMode::Info);
        assert!(!sel.reads_every_process(), "the backend names its own");
        sel.endpoints_in_core = true;
        assert!(sel.reads_every_process());
        let got = sel.locate(&gathered);
        assert!(got.inet_all && got.tasks, "{got:?}");
        assert_eq!(got.pids, [true]);
        // `-c` is compared only past `-K -a`, which no entry but a task is.
        assert_eq!(got.commands, [false]);
        // Excluded: read for its rows, locating nothing of its own: not
        // `-p 2` or `-u 0`, which it names, not `-c other`, and not `-K`
        // through its task, whose rows inherit no kind from it.
        let excluding = Selection {
            pid_excludes: vec![2],
            pids: vec![1, 2],
            uids: vec![UidSel {
                uid: 0,
                login: None,
            }],
            commands: vec!["other".into()],
            and_mode: false,
            ..sel.clone()
        };
        let mut mine_away = gathered.clone();
        mine_away[0].uid = Some(9);
        let got = excluding.locate(&mine_away);
        assert!(got.inet_all, "{got:?}");
        assert_eq!(got.pids, [true, false], "{got:?}");
        assert_eq!(got.uids, [false], "{got:?}");
        assert_eq!(got.commands, [false], "{got:?}");
        assert!(!got.tasks, "{got:?}");
        // A `-c ^` is no exclusion under `-E`: the process locates as ever.
        let by_command = Selection {
            command_excludes: vec!["oth".into()],
            pids: vec![2],
            commands: Vec::new(),
            and_mode: false,
            ..sel.clone()
        };
        let got = by_command.locate(&gathered);
        assert_eq!(got.pids, [true], "{got:?}");
        assert!(got.tasks, "{got:?}");
        // `-t` under `+E` reads the rows that name the ends.
        let terse = Selection {
            terse: true,
            and_mode: false,
            pids: vec![1],
            commands: Vec::new(),
            inet: InetFilter::default(),
            tasks: TaskMode::default(),
            endpoints: Some(EndpointMode::Files),
            ..sel.clone()
        };
        assert!(!terse.terse_skips_files());
        let info = Selection {
            endpoints: Some(EndpointMode::Info),
            endpoints_in_core: false,
            ..terse
        };
        assert!(info.terse_skips_files());
        // Where the core names the ends, `-t -E` reads the sockets, whose
        // reading asks the kernel, as the C's does.
        let linux = Selection {
            endpoints_in_core: true,
            ..info.clone()
        };
        assert!(!linux.terse_skips_files());
        assert!(Selection {
            endpoints: None,
            ..linux
        }
        .terse_skips_files());
    }

    /// Under `-E`/`+E` (Linux) a process a `-p ^`, `-u ^` or `-g ^`
    /// excludes is still read, with no process-level mark: a row of it that a
    /// file-level item selects is listed when the AND holds for the row
    /// alone (`is_file_sel()`), and nothing of it otherwise; a `-c ^` is
    /// ignored. Measured against the C (DIVERGENCES 56).
    #[test]
    fn under_endpoints_an_excluded_process_lists_the_rows_a_file_item_selects() {
        let row = |fd: u64| {
            let mut f = k_row(FdType::Handle(fd), FileType::Regular);
            f.name = format!("/f{fd}");
            f
        };
        let mut a = who(10, "python3", 0, 10);
        a.files = vec![row(3), row(4)].into();
        let mut b = who(20, "kidb", 0, 10);
        b.files = vec![row(3)].into();
        let gathered = vec![a, b];
        let base = Selection {
            endpoints: Some(EndpointMode::Info),
            endpoints_in_core: true,
            fd_filter: Some(FdFilter {
                include: vec![FdSpec::Num(3)],
                exclude: Vec::new(),
            }),
            ..Default::default()
        };
        let pids = |sel: &Selection| -> Vec<(u32, Vec<String>)> {
            sel.apply(gathered.clone())
                .iter()
                .map(|p| (p.pid, p.files.iter().map(|f| f.fd.code()).collect()))
                .collect()
        };
        // `-E -p ^10 -d 3`: 10's fd 3 is listed.
        let sel = Selection {
            pid_excludes: vec![10],
            ..base.clone()
        };
        assert_eq!(pids(&sel), [(10, vec!["3".into()]), (20, vec!["3".into()])]);
        // Without `-E` it is not read at all.
        let plain = Selection {
            endpoints: None,
            ..sel.clone()
        };
        assert_eq!(pids(&plain), [(20, vec!["3".into()])]);
        // `-u ^0 -a -p 10 -d 3`: the row lacks the PID kind its process
        // would have given it, so the AND fails.
        let sel = Selection {
            uid_excludes: vec![0],
            pids: vec![10],
            and_mode: true,
            ..base.clone()
        };
        assert!(pids(&sel).is_empty());
        // `-g ^10` the same as `-p ^`.
        let sel = Selection {
            pgid_excludes: vec![10],
            ..base.clone()
        };
        assert_eq!(pids(&sel).len(), 2);
        // No item at all (`AllProc`): nothing of an excluded process.
        let sel = Selection {
            pid_excludes: vec![10],
            fd_filter: None,
            ..base.clone()
        };
        assert_eq!(pids(&sel), [(20, vec!["3".into()])]);
        // `-c ^python3`, alone or with `-a -p 10 -d 3`: ignored.
        let sel = Selection {
            command_excludes: vec!["python3".into()],
            fd_filter: None,
            ..base.clone()
        };
        assert_eq!(pids(&sel).len(), 2);
        assert!(!sel.excludes_process(&gathered[0]));
        let sel = Selection {
            command_excludes: vec!["python3".into()],
            pids: vec![10],
            and_mode: true,
            ..base.clone()
        };
        assert_eq!(pids(&sel), [(10, vec!["3".into()])]);
        assert!(Selection {
            endpoints: None,
            ..sel
        }
        .excludes_process(&gathered[0]));
    }

    /// Under `-E`/`+E` a process a `-c ^` names is read all the same, but
    /// it fails every `-c` inclusion and locates none of them: the C's
    /// `is_cmd_excl()` returns at the exclusion, before its inclusion loops
    /// set `SELCMD`, `sp->f` or `CmdRx[i].mc` (`lib/proc.c:518-550`), and
    /// `process_id()` then keeps the process with what `is_proc_excl()`
    /// left it (`dproc.c:899-908`). Measured: `lsof -E -a -d 3 -c ^fixA -c
    /// fix` lists `fixB` alone, `-E -t -c ^fixA -c fix` prints `fixB`'s pid
    /// alone, and `-E -a -d 3 -V -c ^fixA -c /fixA/` lists nothing and says
    /// `no command found for regex: fixA`; lsof-rs had listed `fixA` in all
    /// three.
    #[test]
    fn under_endpoints_a_command_exclusion_still_fails_every_c_inclusion() {
        let row = |fd: u64| {
            let mut f = k_row(FdType::Handle(fd), FileType::Regular);
            f.name = format!("/f{fd}");
            f
        };
        let mut a = who(10, "fixA", 0, 10);
        a.files = vec![row(3), row(4)].into();
        let mut b = who(20, "fixB", 0, 20);
        b.files = vec![row(3), row(4)].into();
        let gathered = vec![a, b];
        let rx = |s: &str| {
            crate::posix_regex::CommandRegex::new_in(
                crate::posix_regex::Dialect::Glibc,
                s.as_bytes(),
                true,
                false,
            )
            .unwrap()
        };
        let fd3 = Some(FdFilter {
            include: vec![FdSpec::Num(3)],
            exclude: Vec::new(),
        });
        let e = Selection {
            endpoints: Some(EndpointMode::Info),
            endpoints_in_core: true,
            command_excludes: vec!["fixA".into()],
            commands: vec!["fix".into()],
            ..Default::default()
        };
        let rows = |sel: &Selection| -> Vec<(u32, Vec<String>)> {
            sel.apply(gathered.clone())
                .iter()
                .map(|p| (p.pid, p.files.iter().map(|f| f.fd.code()).collect()))
                .collect()
        };
        // `-E -a -d 3 -c ^fixA -c fix`.
        let anded = Selection {
            and_mode: true,
            fd_filter: fd3.clone(),
            ..e.clone()
        };
        assert!(anded.reads_every_process());
        assert!(!anded.excludes_process(&gathered[0]), "it is read");
        assert_eq!(rows(&anded), [(20, vec!["3".into()])]);
        assert_eq!(anded.locate(&gathered).commands, [true], "fixB locates it");
        // `-E -c ^fixA -c fix` (what `-t` prints the pids of).
        assert_eq!(rows(&e), [(20, vec!["3".into(), "4".into()])]);
        // The exclusion's own process alone: nothing listed, nothing located.
        let only_a = vec![gathered[0].clone()];
        assert!(e.apply(only_a.clone()).is_empty());
        assert_eq!(e.locate(&only_a).commands, [false]);
        // `-E -a -d 3 -c ^fixA -c /fixA/`: the regular expression too.
        let by_regex = Selection {
            commands: Vec::new(),
            command_regexes: vec![rx("fixA")],
            and_mode: true,
            fd_filter: fd3.clone(),
            ..e.clone()
        };
        assert!(rows(&by_regex).is_empty());
        assert_eq!(by_regex.locate(&gathered).command_regexes, [false]);
        // ORed with `-d 3`, the excluded process's fd 3 is a row the file
        // item selects, and no other row of it is (it has no command mark
        // to give them); the other process's are all its command's.
        let ored = Selection {
            fd_filter: fd3.clone(),
            ..e.clone()
        };
        assert_eq!(
            rows(&ored),
            [(10, vec!["3".into()]), (20, vec!["3".into(), "4".into()])]
        );
        // The marks `is_proc_excl()` gave it stay: `-E -c ^fixA -a -p 10 -d
        // 3` lists its fd 3 (ledger `endpoints-E-ignores-a-c-exclusion`),
        // and `-p 10` is located.
        let by_pid = Selection {
            commands: Vec::new(),
            pids: vec![10],
            and_mode: true,
            fd_filter: fd3.clone(),
            ..e.clone()
        };
        assert_eq!(rows(&by_pid), [(10, vec!["3".into()])]);
        assert_eq!(by_pid.locate(&gathered).pids, [true]);
        // ...but not with a `-c` it would have matched ANDed in.
        let pid_and_command = Selection {
            commands: vec!["fix".into()],
            ..by_pid.clone()
        };
        assert!(rows(&pid_and_command).is_empty());
        let found = pid_and_command.locate(&gathered);
        assert_eq!((found.pids, found.commands), (vec![true], vec![false]));
        // An empty exclusion, `-c ^`, names every command.
        let all = Selection {
            command_excludes: vec!["".into()],
            ..e.clone()
        };
        assert!(all.apply(gathered.clone()).is_empty());
        assert_eq!(all.locate(&gathered).commands, [false]);
        // Without `-E` the excluded process is not read at all, as before.
        let plain = Selection {
            endpoints: None,
            ..anded.clone()
        };
        assert!(plain.excludes_process(&gathered[0]));
        assert_eq!(rows(&plain), [(20, vec!["3".into()])]);
        assert_eq!(plain.locate(&gathered).commands, [true]);
        let none = Selection {
            endpoints: None,
            command_excludes: vec!["".into()],
            commands: Vec::new(),
            ..Default::default()
        };
        assert!(gathered.iter().all(|p| none.excludes_process(p)));
        assert!(none.apply(gathered.clone()).is_empty());
    }

    /// Under `-E`/`+E` on Linux the C sets no per-process `Ckscko`, so the
    /// run's own holds for every process: `-E -p P -i` reads P's sockets
    /// alone, and `-E -a -i` stays sockets-only.
    #[test]
    fn under_endpoints_the_runs_socket_only_reading_holds_for_every_process() {
        let me = who(10, "python3", 0, 10);
        let sel = Selection {
            pids: vec![10],
            inet: InetFilter {
                enabled: true,
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(!sel.sockets_only_for(&me), "without -E it is read whole");
        let e = Selection {
            endpoints: Some(EndpointMode::Info),
            endpoints_in_core: true,
            ..sel.clone()
        };
        assert!(e.sockets_only_for(&me));
        assert!(!e.socket_rows_only());
        let windows = Selection {
            endpoints_in_core: false,
            ..e.clone()
        };
        assert!(!windows.sockets_only_for(&me));
        let anded = Selection {
            and_mode: true,
            ..e.clone()
        };
        assert!(anded.socket_rows_only());
        assert!(!Selection {
            endpoints_in_core: false,
            ..anded
        }
        .socket_rows_only());
    }

    /// [`Selection::apply`] names a pipe's other ends where the backend
    /// leaves them to it, and under `+E` lists them (DIVERGENCES 56).
    #[test]
    fn apply_names_the_ends_where_the_backend_leaves_them() {
        let pipe = |fd: u64, access| {
            let mut f = k_row(FdType::Handle(fd), FileType::Fifo);
            f.name = "pipe".into();
            f.node = Some("77".into());
            f.access = access;
            f
        };
        let mut w = who(10, "w", 0, 10);
        w.files = vec![pipe(4, crate::model::AccessMode::Write)].into();
        let mut r = who(20, "r", 0, 20);
        r.files = vec![pipe(3, crate::model::AccessMode::Read)].into();
        let gathered = vec![w, r];
        let mut sel = Selection {
            pids: vec![10],
            endpoints: Some(EndpointMode::Info),
            ..Default::default()
        };
        let names = |sel: &Selection| -> Vec<(u32, String)> {
            sel.apply(gathered.clone())
                .iter()
                .flat_map(|p| p.files.iter().map(move |f| (p.pid, f.name.clone())))
                .collect()
        };
        assert_eq!(names(&sel), [(10, "pipe".to_string())]);
        sel.endpoints_in_core = true;
        assert_eq!(names(&sel), [(10, "pipe 20,r,3r".to_string())]);
        sel.endpoints = Some(EndpointMode::Files);
        assert_eq!(
            names(&sel),
            [
                (10, "pipe 20,r,3r".to_string()),
                (20, "pipe 10,w,4w".to_string())
            ]
        );
    }
}
