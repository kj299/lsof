//! A process's open files, from `/proc/<pid>/{fd,cwd,root,exe}`.

use std::num::NonZeroU32;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use lsof_core::errno_text;
use lsof_core::model::{AccessMode, FdType, FileType, LockKind, OpenFile};
use lsof_core::{ExemptFs, FileStat, MountEntry, SafeFs};

use crate::net::{self, SocketTable};

/// `st_mode` file-type mask and its values (POSIX `S_IFMT` and friends). Spelled
/// out rather than pulled from `libc` — they are fixed by the ABI.
const S_IFMT: u32 = 0o170000;
const S_IFSOCK: u32 = 0o140000;
const S_IFLNK: u32 = 0o120000;
const S_IFREG: u32 = 0o100000;
const S_IFBLK: u32 = 0o060000;
const S_IFDIR: u32 = 0o040000;
const S_IFCHR: u32 = 0o020000;
const S_IFIFO: u32 = 0o010000;

/// The DEVICE cell for a stat result: `st_rdev` for a device node (a
/// character or block special names *its own* device), `st_dev` for everything
/// else (the filesystem the file lives on). What is shown, and only that: a
/// path argument finds a row by its `st_dev` and inode, a device node's too
/// (`OpenFile::file_id`; DIVERGENCES 101).
pub(crate) fn dev_cell(md: &FileStat) -> String {
    match type_from_mode(md.mode) {
        FileType::Chr | FileType::Block => dev_string(md.rdev),
        _ => dev_string(md.dev),
    }
}

/// Decode Linux's packed `dev_t` into lsof's `major,minor` DEVICE column.
/// The layout is glibc's: the major's low 12 bits at bit 8 and its high 20 at
/// bit 44, the minor's low 8 bits at bit 0 and its high 24 at bit 20.
pub(crate) fn dev_string(dev: u64) -> String {
    let major = ((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfffu64);
    // Bits 20-43 only, as glibc's `minor()` takes them: the bits above 43
    // are the major's.
    let minor = (dev & 0xff) | ((dev >> 12) & 0xffff_ff00);
    format!("{major},{minor}")
}

/// A `dev_t` from its major and minor, packed as glibc's `makedev()` packs it
/// — the inverse of [`dev_string`]. A device that only a maps line or
/// `/proc/locks` names (`fe:00`) is built this way, as the C builds it, and
/// `-F D` prints the result: `0,301` is `0x10002d`, which `major << 8 |
/// minor` (`0x12d`, what lsof-rs printed for a `DEL` row) is not.
pub(crate) fn makedev(major: u32, minor: u32) -> u64 {
    let (major, minor) = (u64::from(major), u64::from(minor));
    ((major & 0xfff) << 8)
        | ((major & 0xffff_f000) << 32)
        | (minor & 0xff)
        | ((minor & 0xffff_ff00) << 12)
}

pub(crate) fn type_from_mode(mode: u32) -> FileType {
    match mode & S_IFMT {
        S_IFREG => FileType::Regular,
        S_IFDIR => FileType::Dir,
        S_IFCHR => FileType::Chr,
        S_IFBLK => FileType::Block,
        // A pipe and a FIFO are the same object to the kernel; lsof prints FIFO.
        S_IFIFO => FileType::Fifo,
        S_IFLNK => FileType::Other("LINK".into()),
        // Reached only when the /proc/net join missed — a socket in another
        // network namespace, or a family not read (netlink, packet). The row is
        // still real, and its `socket:[inode]` name is the key that would
        // resolve it, so it is reported unresolved rather than guessed at.
        // Or an `O_PATH` descriptor on a socket file, whose link is its path.
        // A socket either way, which no path finds by its own device and
        // inode (`OpenFile::is_socket`; DIVERGENCES 101).
        S_IFSOCK => FileType::Socket("SOCK"),
        // Any other format, `0` included — an anonymous inode, which a
        // mapping in another mount namespace reaches through `map_files`: the
        // C's `LSOF_FILE_UNKNOWN_RAW`, the format's number in octal (`0000`),
        // printed by `-F t` too. An fd's anonymous inode never gets here: its
        // link names it, and it is `a_inode`.
        _ => FileType::Other(format!("{:04o}", (mode >> 12) & 0xf)),
    }
}

/// Access mode and file position for one fd, from `/proc/<pid>/fdinfo/<fd>`.
///
/// Two lines matter: `flags:` (octal; the low two bits are `O_ACCMODE`) and
/// `pos:` (decimal; the kernel's current file offset). Absent or unreadable
/// fdinfo yields `Unknown` and no offset, which render as lsof's `-` and an
/// empty cell. The position is what lsof shows as `0t<n>` in SIZE/OFF for any
/// file without a meaningful size — a device node, a FIFO — and what `-o`
/// asks for on every file; it was the first fidelity gap the C-vs-Rust
/// differential found, on its first fixture.
///
/// `link` is the descriptor's link text, or `None` where it would not read:
/// which lines are read at all depends on it, as in the C ([`fdinfo_wants`]).
fn fdinfo_for(base: &str, fd: &str, link: Option<&[u8]>) -> FdInfo {
    match crate::text::read_lossy(format!("{base}/fdinfo/{fd}")) {
        Some(info) => parse_fdinfo(&info, fdinfo_wants(link)),
        None => FdInfo::default(),
    }
}

/// The lines of fdinfo the C asks `get_fdinfo()` for, one bit each, as its
/// `FDINFO_*` (`dproc.c:39-52`).
pub mod want {
    /// `flags:`.
    pub const FLAGS: u8 = 0x1;
    /// `pos:`.
    pub const POS: u8 = 0x2;
    /// `eventfd-id:`.
    pub const EVENTFD_ID: u8 = 0x4;
    /// `tty-index:`.
    pub const TTY_INDEX: u8 = 0x8;
    /// `Pid:`.
    pub const PID: u8 = 0x10;
    /// `tfd:`.
    pub const TFD: u8 = 0x20;
    /// `FDINFO_BASE`: what every descriptor's read asks for.
    pub const BASE: u8 = FLAGS | POS;
}

/// The C's `fdinfo_mask` for a numbered descriptor whose link reads `link`
/// (`dproc.c:1229-1253`), `None` where it would not read: `flags:`, `pos:`
/// and `tty-index:` always (this build has `HASPTYEPT`); `eventfd-id:` only
/// where what follows the link's `:` (`getlinksrc()`'s rest) opens with
/// `[eventf`, `tfd:` only where it opens with `[eventp`, and `Pid:` only
/// where it opens with `[p` or the link is Linux 6.9's `pidfd:` with
/// something after the colon (the node is still `N_REGLR` there: the C
/// asks before `process_proc_node()` types it). A path, a link that would
/// not read and one with no `:` have no rest.
pub fn fdinfo_wants(link: Option<&[u8]>) -> u8 {
    let mut wants = want::BASE | want::TTY_INDEX;
    let Some(link) = link.filter(|l| l.first() != Some(&b'/')) else {
        return wants;
    };
    let Some(colon) = link.iter().position(|&b| b == b':') else {
        return wants;
    };
    let (source, rest) = (&link[..colon], &link[colon + 1..]);
    if let Some(after) = rest.strip_prefix(b"[event") {
        match after.first() {
            Some(b'f') => wants |= want::EVENTFD_ID,
            Some(b'p') => wants |= want::TFD,
            _ => {}
        }
    }
    if rest.starts_with(b"[p") || (!rest.is_empty() && source == b"pidfd") {
        wants |= want::PID;
    }
    wants
}

/// `O_PATH`, as the kernel's `asm-generic/fcntl.h` defines it for x86_64 and
/// aarch64 alike: an fd that names a file without opening it for either read
/// or write.
const O_PATH: u32 = 0o10000000;

/// The C keeps at most 32 of the fds an eventpoll watches, and writes `...]`
/// once it holds that many, whether or not there was a 33rd
/// (`EPOLL_MAX_TFDS`, `lib/dialects/linux/dproc.c:95, 556-559, 1911-1918`).
const EPOLL_MAX_TFDS: usize = 32;

/// What `/proc/<pid>/fdinfo/<fd>` tells us about one fd.
///
/// Beyond the access mode and offset every fd has, three anon-inode kinds
/// carry an identity here that lsof puts in NAME: an eventfd's id, a pidfd's
/// target pid, and the set of fds an eventpoll is watching.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FdInfo {
    pub access: Option<AccessMode>,
    /// `pos:`, as the C's `strtoull()` reads it and prints it, unsigned: a
    /// position the kernel writes negative (`/proc/PID/mem` read above
    /// 2^63) is the number plus 2^64, and `-1`, which that makes
    /// `ULLONG_MAX`, is none (`dproc.c:497-507`).
    pub pos: Option<u64>,
    /// `eventfd-id:` — *not* the counter value (`eventfd-count:`) and not the
    /// fd number; the C prints this one. The C's `int`: `None` where it
    /// keeps -1 ([`c_int`]).
    pub eventfd_id: Option<i32>,
    /// `Pid:` on a pidfd — the process it refers to. `None` where the C
    /// keeps -1 ([`c_int`]): no line, or the `Pid:\t-1` of a process that
    /// has been reaped, which `strtoul()` makes `ULONG_MAX` and the C skips
    /// (`dproc.c:528-538`).
    pub pidfd_pid: Option<i32>,
    /// The raw `flags:` value, octal in the file. lsof's `-F G` prints it in
    /// hex; the access mode above is derived from it.
    pub flags: Option<u32>,
    /// `tfd:` lines — the fds an eventpoll watches, ascending, the first
    /// [`EPOLL_MAX_TFDS`] the file lists. Each is the C's `int`, -1 where a
    /// number does not fit one (`dproc.c:532-538`).
    pub tfds: Vec<i32>,
    /// `tty-index:` on a pseudoterminal master, `/dev/ptmx`: the index of
    /// its slave, `/dev/pts/N`, which `-E` names (DIVERGENCES 56). `None`
    /// past the C's `int` (`dproc.c:536-541`).
    pub tty_index: Option<u32>,
}

impl FdInfo {
    /// The access mode, defaulting to unknown when `flags:` was absent.
    pub fn access(&self) -> AccessMode {
        self.access.unwrap_or(AccessMode::Unknown)
    }
}

/// The access letter the C prints for an fd with these open flags.
///
/// The C reads it off the fd link's own mode, not the flags (`dnode.c`:
/// `l->st_mode & (S_IRUSR | S_IWUSR)`), and the kernel sets that mode from
/// the open file's `f_mode`: read for `O_RDONLY`, write for `O_WRONLY`, both
/// for `O_RDWR`, and neither for access mode 3 or an `O_PATH` fd. The C prints
/// neither the way it prints both, as `u`, its catch-all (DIVERGENCES 44).
/// lsof-rs had printed an `O_PATH` fd as `r`, and access mode 3 as nothing.
/// The same answer comes from the flags this line already carries, with no
/// second syscall per fd.
fn access_from_flags(flags: u32) -> AccessMode {
    if flags & O_PATH != 0 {
        return AccessMode::ReadWrite;
    }
    match flags & 0o3 {
        0 => AccessMode::Read,
        1 => AccessMode::Write,
        _ => AccessMode::ReadWrite,
    }
}

/// The `tty-index:` of descriptor `fd` of `base` (`/proc/PID` or a task's
/// directory), where it is a pseudoterminal master (DIVERGENCES 56).
///
/// A master's link is a path (`/dev/ptmx`, `/dev/pts/ptmx`), which has no
/// rest, so its fdinfo is read for what the C reads it for any path.
pub fn tty_index(base: &str, fd: u64) -> Option<u32> {
    fdinfo_for(base, &fd.to_string(), None).tty_index
}

/// A field of a `/proc` line as the C's `strtoul(field, &ep, 0)` and
/// `strtoull(field, &ep, 0)` read it (one function here: both types are 64
/// bits wide on every Linux the backend builds for), with the test the C
/// makes of each: `None` where the conversion stops short of the field's end
/// (`!ep || *ep`) or gives `ULONG_MAX`, which is also what an overflow gives.
///
/// Base 0: `0x` and `0X` open a hexadecimal number, a leading `0` an octal
/// one, anything else is decimal. A sign is accepted, and `-N` is the two's
/// complement of N, as glibc returns it: `-10485760` is
/// `0xffffffffff600000`, and `-1` is `ULONG_MAX`, so refused. White space
/// before the number is skipped; `0x` with no digit after it is the number 0
/// and an `x` left over, so refused.
pub(crate) fn c_strtoul(field: &str) -> Option<u64> {
    c_strtoul_base(field, None)
}

/// [`c_strtoul`] for a field the C reads with `strtoul(field, &ep, 16)`: a
/// leading `0x` may stand, and a leading `0` is a digit.
pub(crate) fn c_strtoul_hex(field: &str) -> Option<u64> {
    c_strtoul_base(field, Some(16))
}

fn c_strtoul_base(field: &str, base: Option<u32>) -> Option<u64> {
    let s = field.trim_start_matches([' ', '\t', '\n', '\x0b', '\x0c', '\r']);
    let (negative, s) = match s.as_bytes().first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    let b = s.as_bytes();
    let hex = b.len() > 2 && b[0] == b'0' && (b[1] | 0x20) == b'x' && b[2].is_ascii_hexdigit();
    let (radix, digits) = if hex {
        (16, &s[2..])
    } else if let Some(base) = base {
        (base, s)
    } else if b.first() == Some(&b'0') {
        (8, s)
    } else {
        (10, s)
    };
    if digits.is_empty() {
        return None;
    }
    let mut value: u64 = 0;
    for c in digits.chars() {
        // A character that is no digit of the base is where the C's
        // conversion ends, short of the field's end.
        let d = c.to_digit(radix)?;
        // Past 64 bits the C's answer is `ULONG_MAX`, which it refuses.
        value = value
            .checked_mul(u64::from(radix))?
            .checked_add(u64::from(d))?;
    }
    let value = if negative {
        value.wrapping_neg()
    } else {
        value
    };
    (value != u64::MAX).then_some(value)
}

/// What the C keeps of a number [`c_strtoul`] accepted for one of its `int`
/// fields (`eventfd-id:`, `tty-index:`, `Pid:`, `tfd:`): `val = (int)ul; if
/// (val < 0) val = -1` (`dproc.c:532-538`). The low 32 bits, so -1 for the
/// `2147483648` an `int` cannot hold, and for `-2`.
pub(crate) fn c_int(ul: u64) -> i32 {
    // `(int)ul` keeps the low 32 bits, whatever the rest holds.
    let val = (ul & 0xffff_ffff) as u32 as i32;
    if val < 0 {
        -1
    } else {
        val
    }
}

/// The parsing half of [`fdinfo_for`], over the file's text. Pure, so the fuzz
/// target can drive it with arbitrary bytes; must never panic.
///
/// As the C's `get_fdinfo()` reads it (`dproc.c:480-575`): each line is cut
/// into fields at its blanks and tabs (`get_fields()`), the first names the
/// value and the second is it, read by `strtoul()` or `strtoull()` in base 0
/// ([`c_strtoul`]). Only the lines `wants` names are read
/// ([`fdinfo_wants`]): an `eventfd-id:` in a pidfd's fdinfo is no id. A
/// wanted line whose number the C refuses changes nothing, and one that
/// comes again replaces what the earlier one gave, until the C stops: once
/// every wanted line has been read, after the line that completed them; or,
/// on an eventpoll, at the first wanted line that is not a `tfd:` past a
/// `tfd:`, or at a `tfd:` that leaves all wanted read and the 32 kept
/// (`dproc.c:494-506, 563-573`). What follows is not read: a `pos:` after a
/// pseudoterminal master's `tty-index:` is none of its position.
pub fn parse_fdinfo(info: &str, wants: u8) -> FdInfo {
    let mut out = FdInfo::default();
    // `rv`: the wanted lines read so far.
    let mut got = 0u8;
    // '\n' only, as `fgets()` ends a line: a '\r' before it is part of the
    // last field, and no number.
    for line in info.split('\n') {
        let mut fields = line.split([' ', '\t']).filter(|f| !f.is_empty());
        let (Some(key), Some(value)) = (fields.next(), fields.next()) else {
            continue;
        };
        let bit = match key {
            "flags:" => want::FLAGS,
            "pos:" => want::POS,
            "eventfd-id:" => want::EVENTFD_ID,
            "tty-index:" => want::TTY_INDEX,
            "Pid:" => want::PID,
            "tfd:" => want::TFD,
            _ => continue,
        };
        if wants & bit == 0 {
            continue;
        }
        let Some(ul) = c_strtoul(value) else {
            continue;
        };
        got |= bit;
        match bit {
            want::FLAGS => {
                // `fi->flags = (unsigned int)ul`.
                let flags = (ul & 0xffff_ffff) as u32;
                out.flags = Some(flags);
                out.access = Some(access_from_flags(flags));
            }
            want::POS => out.pos = Some(ul),
            want::EVENTFD_ID => out.eventfd_id = Some(c_int(ul)).filter(|&id| id != -1),
            want::TTY_INDEX => out.tty_index = u32::try_from(c_int(ul)).ok(),
            want::PID => out.pidfd_pid = Some(c_int(ul)).filter(|&pid| pid != -1),
            // `tfd:  6 events: 1f data: ... pos:0 ino:28d1 sdev:9`
            _ => {
                if out.tfds.len() < EPOLL_MAX_TFDS {
                    out.tfds.push(c_int(ul));
                }
            }
        }
        let done = match bit {
            want::FLAGS | want::POS => got == wants,
            // "we can assume tfd lines are continuous": a wanted line after
            // them ends the read.
            want::TFD => got == wants && out.tfds.len() == EPOLL_MAX_TFDS,
            _ => got == wants || got & want::TFD != 0,
        };
        if done {
            break;
        }
    }
    // The C sorts before printing; fdinfo lists them most-recent first.
    out.tfds.sort_unstable();
    out
}

/// What the C's `process_proc_node()` made of the file a descriptor's link
/// names, as far as its NAME depends on it (`Lf->ntype`, `dnode.c:690-711`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkNode {
    /// `N_ANON_INODE`: a numbered descriptor whose `stat` gave no file type
    /// at all and whose link's source is `anon_inode`.
    Anon,
    /// `N_REGLR`, what a numbered descriptor is until its `stat` says
    /// otherwise: a regular file, a directory, a link, a type with no name,
    /// and a file whose `stat` failed.
    Regular,
    /// A FIFO, a device, a file on an NFS mount; and `cwd`, `rtd` and `txt`,
    /// of whose links the C asks for no rest.
    Other,
}

/// The NAME cell for a `/proc` link's text, as the C names the row.
///
/// A path (a text that opens with `/`) is the name, whole. Anything else is
/// cut at its first `:` by `getlinksrc()` (`dproc.c:587-611`), and the row
/// is named by what comes before it (`dnode.c:848-855`): `pipe` for
/// `pipe:[N]`, and `net`, `mnt`, `pid`… for the namespace files `net:[N]`,
/// `mnt:[N]`, `pid:[N]`, whose number is the NODE cell already. lsof-rs had
/// kept every text but a pipe's and an anonymous inode's whole
/// (`net:[4026531833]`). What follows the `:`, the rest, names the row in
/// two cases only, each a numbered descriptor's (`dproc.c:1283-1328`):
///
/// * an anonymous inode (`anon_inode:<kind>`): the kind, and for three kinds
///   an identity fdinfo carries is put in: `[eventfd:ID]`, `[pidfd:PID]`
///   where there is a pid (a process that has been reaped has none, and the
///   name stays `[pidfd]`), and `[eventpoll:FD,FD…]` where it watches
///   anything, ending in `...` once the C's array of [`EPOLL_MAX_TFDS`] is
///   full. Every other kind — `inotify`, `[timerfd]`, `[signalfd]`,
///   `[io_uring]` — prints bare.
/// * `pidfd:[N]`, the name the C's comment gives a pidfd on Linux 6.9, a
///   regular file there (lsof issue 317; the kernel this was measured on,
///   6.18, says `anon_inode:[pidfd]`): `[pidfd:PID]`, the
///   pid whatever it is, -1 where fdinfo gave none (the C has no test for
///   it in this branch).
pub fn name_for_target(target: &str, info: &FdInfo, node: LinkNode) -> String {
    if target.starts_with('/') {
        return target.to_string();
    }
    let Some((source, rest)) = target.split_once(':') else {
        return target.to_string();
    };
    match node {
        LinkNode::Anon if !rest.is_empty() => match rest {
            "[eventfd]" => match info.eventfd_id {
                Some(id) => format!("[eventfd:{id}]"),
                None => rest.to_string(),
            },
            "[pidfd]" => match info.pidfd_pid {
                Some(pid) => format!("[pidfd:{pid}]"),
                None => rest.to_string(),
            },
            "[eventpoll]" if !info.tfds.is_empty() => {
                let fds: Vec<String> = info.tfds.iter().map(i32::to_string).collect();
                // `tfd_count == EPOLL_MAX_TFDS`: the array is full, whether
                // or not a 33rd was there to leave out.
                let more = if info.tfds.len() == EPOLL_MAX_TFDS {
                    "..."
                } else {
                    ""
                };
                format!("[eventpoll:{}{more}]", fds.join(","))
            }
            _ => rest.to_string(),
        },
        LinkNode::Regular if !rest.is_empty() && source == "pidfd" => {
            format!("[pidfd:{}]", info.pidfd_pid.unwrap_or(-1))
        }
        _ => source.to_string(),
    }
}

/// The exempted mount point a path falls under, if any (`-e`/`+e`), as the
/// C's `isefsys()` decides it: the exempt path is a plain prefix of the
/// file's, bytes against bytes, with no `stat`. So `/` covers everything, and
/// `/dev/shm` covers `/dev/shm/x` — and `/dev/shmx/f` too: measured, `lsof
/// -e W/m` makes `W/mx/f` an `UNKNfd` row. lsof-rs had required a component
/// boundary there, which nothing had measured. The CLI has trimmed the path's
/// trailing slashes and dropped a repeat, as the C's `enter_efsys()` does,
/// and the C puts each new path at the head of its list: when two match, the
/// one named LAST is the one NAME gives, so `lsof -e / -e /dev` says `(-e
/// /dev)` of `/dev/zero` (measured).
pub(crate) fn exempt_match<'a>(path: &[u8], exempt: &'a [ExemptFs]) -> Option<&'a ExemptFs> {
    // An fd whose link target is not an absolute path -- `socket:[14197]`,
    // `pipe:[…]`, `anon_inode:…` -- lives on no file system and is exempt
    // from nothing. Measured: under `-e /` the C still resolves sockets to
    // their `IPv4 … TCP` rows. Testing `mp == "/"` alone swallowed them.
    if !path.starts_with(b"/") {
        return None;
    }
    exempt
        .iter()
        .rev()
        .find(|e| path.starts_with(e.path.as_bytes()))
}

/// What NAME adds for a file on the exempt file system `e` (the C's
/// `Lf->nma`, which JSON leaves out): `(-e PATH)`, or `(+e PATH)` for one
/// `+e` named (`dproc.c`, `isefsys()`: `"(%ce %s)",
/// ep->rdlnk ? '+' : '-'`; measured: `+e /dev/shm` names a file there
/// `(+e /dev/shm)`). The path as `enter_efsys()` kept it: `-e`'s through
/// `Readlink()`, so `-e LINK-TO-/dev/shm` says `(-e /dev/shm)`.
pub(crate) fn exempt_note(e: &ExemptFs) -> String {
    format!(
        "({}e {})",
        if e.plus { '+' } else { '-' },
        lsof_core::carried::carry(e.path.as_bytes())
    )
}

/// Whether an absolute, canonical `path` is on or under the mount point `e`,
/// whose trailing slashes the parser has already taken off (`enter_exempt`,
/// as `enter_efsys()` does).
fn under_mount(path: &[u8], e: &ExemptFs) -> bool {
    let mp = e.path.as_bytes();
    mp == b"/"
        || path == mp
        || (path.len() > mp.len() && path.starts_with(mp) && path[mp.len()] == b'/')
}

/// What an absolute path names, found as the kernel finds it, one component
/// at a time, but without looking a name up inside a `-e` file system:
/// `None` where the walk would enter one, or where the kernel would fail.
///
/// A bound path is text the binding process chose, so its spelling proves
/// nothing: `//`, `/./`, `..` or a symlink can lead into an exempt mount past
/// any test on the text. The walk keeps a path with no symlink or `.` in it,
/// which the plain prefix test is right for, and asks before each step.
fn metadata_outside(path: &[u8], exempt: &[ExemptFs], fs: Option<&SafeFs>) -> Option<FileStat> {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    // The kernel's own limit on symlinks in one lookup (`MAXSYMLINKS`).
    const MAX_LINKS: usize = 40;
    let os = std::ffi::OsStr::from_bytes;
    // Components still to walk, the next one last.
    let mut todo: Vec<Vec<u8>> = path
        .split(|&b| b == b'/')
        .rev()
        .map(<[u8]>::to_vec)
        .collect();
    // Where the walk is, as a path with no symlink in it; empty is `/`.
    let mut at: Vec<u8> = Vec::new();
    let mut at_md: Option<FileStat> = None;
    let mut at_is_dir = true;
    let mut links = 0;
    while let Some(c) = todo.pop() {
        if !at_is_dir {
            return None; // ENOTDIR: more path after a file
        }
        match c.as_slice() {
            b"" | b"." => {}
            b".." => {
                // `at` holds no symlink, so its parent is its text's parent.
                let cut = at.iter().rposition(|&b| b == b'/').unwrap_or(0);
                at.truncate(cut);
                at_md = None;
            }
            name => {
                let mut next = Vec::with_capacity(at.len() + 1 + name.len());
                next.extend_from_slice(&at);
                next.push(b'/');
                next.extend_from_slice(name);
                if exempt.iter().any(|e| under_mount(&next, e)) {
                    return None;
                }
                let md = lstat_via(fs, os(&next)).ok()?;
                if md.is_symlink() {
                    links += 1;
                    let target = readlink_via(fs, os(&next)).ok()?.into_vec();
                    if links > MAX_LINKS || target.is_empty() {
                        return None;
                    }
                    if target.starts_with(b"/") {
                        at.clear();
                        at_md = None;
                    }
                    todo.extend(target.split(|&b| b == b'/').rev().map(<[u8]>::to_vec));
                } else {
                    at_is_dir = md.is_dir();
                    at = next;
                    at_md = Some(md);
                }
            }
        }
    }
    match at_md {
        Some(md) => Some(md),
        // The walk ended on `/`, or after a `..`: what `at` names.
        None => {
            let dir: &[u8] = if at.is_empty() { b"/" } else { &at };
            if exempt.iter().any(|e| under_mount(dir, e)) {
                return None;
            }
            stat_via(fs, os(dir)).ok()
        }
    }
}

/// The identity (`st_dev`, inode) of the socket file at an AF_UNIX socket's
/// bound path, as the C takes it (`dsock.c:3200-3218`, `sb_dev` and `sb_ino`):
/// only an absolute path, `stat`ed in this process's mount namespace, and
/// only when what is there is a socket — a file put in its place after the
/// bind identifies nothing, and leaves the path to be matched as typed.
///
/// Under a `-e`, the path is walked a component at a time
/// ([`metadata_outside`]), and a socket file the walk would reach only
/// through an exempted file system identifies nothing: its name is not looked
/// up there, which is what `-e` exists to avoid. The C `stat`s it anyway; the
/// socket is then found by the path as typed only.
///
/// `raw` is the path's own bytes when they are not UTF-8
/// (`SocketTable::raw_path`): the `path` shown then carries bytes, which names
/// no file, and stat'ing it would lose the socket the way `maps` once lost a
/// mapped file.
fn socket_file_id(
    path: &str,
    raw: Option<&[u8]>,
    exempt: &[ExemptFs],
    fs: Option<&SafeFs>,
) -> Option<lsof_core::FileId> {
    if !path.starts_with('/') {
        return None;
    }
    let bytes = raw.unwrap_or(path.as_bytes());
    let md = if exempt.is_empty() {
        stat_via(fs, std::ffi::OsStr::from_bytes(bytes)).ok()?
    } else {
        metadata_outside(bytes, exempt, fs)?
    };
    (md.mode & S_IFMT == S_IFSOCK).then_some(lsof_core::FileId {
        dev: md.dev,
        ino: md.ino,
    })
}

/// `stat(2)` of `p`: through `fs`, the bounded layer, when the mount table
/// lists an NFS mount (the C's `statsafely()` under `HasNFS`), and made here
/// otherwise, as the C makes it (DIVERGENCES 124).
fn stat_via(fs: Option<&SafeFs>, p: &std::ffi::OsStr) -> std::io::Result<FileStat> {
    match fs {
        Some(fs) => fs.stat(Path::new(p)),
        None => std::fs::metadata(p).map(|md| FileStat::from(&md)),
    }
}

/// `lstat(2)` of `p`, as [`stat_via`] makes a `stat`.
fn lstat_via(fs: Option<&SafeFs>, p: &std::ffi::OsStr) -> std::io::Result<FileStat> {
    match fs {
        Some(fs) => fs.lstat(Path::new(p)),
        None => std::fs::symlink_metadata(p).map(|md| FileStat::from(&md)),
    }
}

/// `readlink(2)` of `p`, as [`stat_via`] makes a `stat`.
fn readlink_via(fs: Option<&SafeFs>, p: &std::ffi::OsStr) -> std::io::Result<std::ffi::OsString> {
    match fs {
        Some(fs) => fs.readlink(Path::new(p)),
        None => std::fs::read_link(p).map(std::path::PathBuf::into_os_string),
    }
}

/// `ENOENT`, `EACCES` and `EPERM`, fixed by the ABI as `S_IFMT` is.
const ENOENT: i32 = 2;
const EACCES: i32 = 13;
const EPERM: i32 = 1;

/// What the C's `statsafely()` of a `/proc` link, and after it fails its
/// `statEx()` of what the link names, leave a row (`dproc.c:1786-1847`)
/// when the mount table lists an NFS mount.
#[derive(Debug)]
pub(crate) enum Looked {
    /// The call answered: everything a `stat` says (`SB_ALL`).
    Full(FileStat),
    /// It did not, and a `stat` of a directory above what the link names
    /// did: that directory's device alone (`SB_DEV | SB_RDEV`), the row's
    /// DEVICE, with no type, size or inode.
    Partial(u64),
    /// Neither did: the error `statEx()` leaves in `errno`, which NAME says.
    Failed(std::io::Error),
}

/// The C's `statEx()` of `path`, the link's source as `getlinksrc()` cut it:
/// trim its last component and `stat` what is left, through `fs`, and on
/// `EACCES` or `EPERM` trim another and try again, stopping short of `/`
/// itself. The first `stat` that answers gives the row its device; one that
/// fails otherwise ends the walk with its error, and a path with no `/` past
/// its first byte (`/`, `/tmp`, `pipe`, `socket`) is `ENOENT` with no call:
/// so the C's `rtd` row under `-b` is `/ (stat: No such file or
/// directory)`, its `cwd` row in `/tmp` `(stat: Resource temporarily
/// unavailable)` after `avoiding stat(/tmp)`, measured. A relative path
/// with a `/` in it is one the C `stat`s in its working directory; it is not
/// looked up here (as DIVERGENCES 102 does not look up a mapping's), and is
/// `ENOENT`, what the C finds where nothing is there, except under `-b`,
/// which makes no call and says what it avoided, as the C says it.
fn stat_ex(fs: &SafeFs, path: &[u8]) -> Looked {
    let mut err = std::io::Error::from_raw_os_error(ENOENT);
    let mut cut = path;
    while let Some(slash) = cut.iter().rposition(|&b| b == b'/') {
        if slash == 0 {
            break;
        }
        cut = &cut[..slash];
        let p = Path::new(std::ffi::OsStr::from_bytes(cut));
        let got = if cut.starts_with(b"/") || fs.blocking().avoid {
            fs.stat(p)
        } else {
            Err(std::io::Error::from_raw_os_error(ENOENT))
        };
        match got {
            Ok(st) => return Looked::Partial(st.dev),
            Err(e) => {
                let again = matches!(e.raw_os_error(), Some(EACCES | EPERM));
                err = e;
                if !again {
                    break;
                }
            }
        }
    }
    Looked::Failed(err)
}

/// `statsafely()` (or, with `follow` false, `lstatsafely()`) of `link`,
/// then `statEx()` of `source` when it fails: one of the C's per-file looks
/// under `HasNFS` (`dproc.c:963-976`, `1178-1196`).
fn look(fs: &SafeFs, link: &Path, source: &[u8], follow: bool) -> Looked {
    let got = if follow {
        fs.stat(link)
    } else {
        fs.lstat(link)
    };
    match got {
        Ok(st) => Looked::Full(st),
        Err(_) => stat_ex(fs, source),
    }
}

/// The source of a `/proc` link as the C's `getlinksrc()` keeps it: a path
/// whole, anything else up to its first `:` (`pipe`, `socket`,
/// `anon_inode`). What `statEx()` is asked of, and what a row it could not
/// `stat` is named (`4 unknown 0t0 pipe (lstat: No such file or directory)
/// …`, measured).
fn link_source(target: &[u8]) -> &[u8] {
    if target.starts_with(b"/") {
        return target;
    }
    target
        .iter()
        .position(|&b| b == b':')
        .map_or(target, |colon| &target[..colon])
}

/// ` (SOURCE)`, the NFS mount's source, for a file the C types `N_NFS`: one
/// on device `dev` at `path` on an NFS mount the table recorded
/// (`dnode.c:735-744,858-861`, `HasNFS` at 2). Asked only of the rows the C
/// types `N_REGLR`; `None` for every other, and wherever no NFS mount was
/// recorded. Measured: `/tmp/d (srv:/export)`, `/tmp/d/f.txt
/// (srv:/export)`, `/tmp/d/gone.txt (deleted) (srv:/export)`, and the
/// same in `-F n` and JSON's `name`, where it is part of the name.
pub(crate) fn nfs_suffix(
    mounts: &[MountEntry],
    ty: &FileType,
    dev: Option<u64>,
    path: &[u8],
) -> Option<String> {
    let reglr = !matches!(
        ty,
        FileType::Chr | FileType::Block | FileType::Fifo | FileType::Socket(_)
    ) && *ty != FileType::Other("a_inode".into());
    let dev = dev?;
    if !reglr {
        return None;
    }
    let m = mounts
        .iter()
        .find(|m| m.device == Some(dev) && path.starts_with(m.dir.as_bytes()))?;
    Some(format!(
        " ({})",
        lsof_core::carried::carry(m.fsname.as_bytes())
    ))
}

/// The C's `UNKN*` TYPE code for an fd kind — `UNKNfd`, `UNKNcwd`, `UNKNrtd`,
/// `UNKNtxt`, `UNKNmem`, `UNKNdel`. Measured: an exempted numeric fd is
/// `UNKNfd`, the cwd is `UNKNcwd`, the executable is `UNKNtxt`, a mapping
/// `UNKNmem` and a deleted one `UNKNdel`.
pub(crate) fn unkn_suffix(fd: &FdType) -> &'static str {
    match fd {
        FdType::Cwd => "cwd",
        FdType::Root => "rtd",
        FdType::Txt => "txt",
        FdType::Mem => "mem",
        FdType::Deleted => "del",
        _ => "fd",
    }
}

/// Everything a row needs that is the same for every row in one gather: the
/// system-wide tables read once, the `-e` exemptions, and whether this run can
/// print anything but sockets. Threading these as separate parameters put
/// `row` at eight arguments; they travel together because they are one thing —
/// the context the walk was started with.
pub struct GatherCtx<'a> {
    pub socks: &'a SocketTable,
    pub locks: &'a crate::locks::LockTable,
    pub ns: &'a net::SockProtoNames,
    pub exempt: &'a [ExemptFs],
    /// `Selection::socket_rows_only`: nothing but a socket can reach the
    /// output, so nothing but a socket is collected — and the rows that say
    /// what could not be read, which the C builds whatever it is checking.
    pub sockets_only: bool,
    /// `Selection::omit_unreadable` — `-w`, or `-t`: make no row for a file
    /// that cannot be read, rather than one saying why.
    pub omit_unreadable: bool,
    /// Whether the run named a path: only then does an AF_UNIX row carry the
    /// path it is bound to, and a `stat` of the socket file there, for a path
    /// argument to find it by (`SocketInfo::bound`).
    pub bound_paths: bool,
    /// The inode of this process's mount namespace (`/proc/self/ns/mnt`),
    /// read once: a process whose own differs has its mappings `stat`ed
    /// through `map_files` (see [`crate::maps::rows_for`]).
    pub mnt_ns: Option<u64>,
    /// lsof-rs's helpers among the processes, whose descriptors opened for a
    /// call are neither `stat`ed nor listed ([`crate::safefs::HelperFds`]).
    pub helpers: &'a crate::safefs::HelperFds,
    /// `Selection::mqueue_device`: a regular file on this device is a POSIX
    /// message queue, `PSXMQ`.
    pub mqueue_device: Option<u64>,
    /// The bounded layer, under the run's `-b`, `-O`, `-S` and `-w`, when the
    /// mount table lists an NFS mount (`Selection::has_nfs`): then every
    /// per-file call is made through it, as the C makes it through
    /// `statsafely()`, and a failed one is followed by its `statEx()`
    /// ([`Looked`]). `None` otherwise, and each is made here, as the C makes
    /// it (DIVERGENCES 124).
    pub fs: Option<SafeFs<'a>>,
    /// `Selection::nfs_mounts`: the NFS mounts a file is named by
    /// ([`nfs_suffix`]), newest first; empty unless one was recorded.
    pub nfs_mounts: &'a [MountEntry],
    /// `-E`/`+E`: the question to the kernel for the UNIX sockets' ends,
    /// asked at the first socket that needs it ([`UnixStage`]); `None`
    /// otherwise.
    pub unix_stage: Option<&'a UnixStage<'a>>,
}

impl GatherCtx<'_> {
    /// Whether the walk ends here: the C's `Error()` at a netlink socket that
    /// could not be made ([`UnixStage`]), after which it reads, and says,
    /// nothing more.
    pub fn stopped(&self) -> bool {
        self.unix_stage.is_some_and(UnixStage::failed)
    }

    /// A socket the C takes past the tables it reads before
    /// `/proc/net/unix`: the question is asked, if it has not been.
    fn reach_unix(&self, inode: u64) {
        if let Some(stage) = self.unix_stage {
            stage.reach(inode);
        }
    }
}

/// `-E`/`+E`'s question to the kernel for every UNIX socket's ends
/// ([`crate::diag::unix_ends`]), asked where the C asks it: at the first
/// socket its `process_proc_sock()` does not find in the tables it reads
/// before `/proc/net/unix` (AX.25, IPX, IPv4 raw, netlink, packet), when
/// `get_unix()` reads that table and then `get_uxpeeri()` (`dsock.c:3234-
/// 3240, 3653-3657`), once a gather. So a run that meets no other socket
/// asks nothing, and says nothing of it (measured: `-E` in a PID namespace
/// whose processes hold no socket makes no netlink socket); and one whose
/// netlink socket cannot be made ends there, as the C's `Error()` ends it,
/// before anything more is read or said (exit 1, nothing listed).
pub struct UnixStage<'a> {
    socks: &'a SocketTable,
    say: &'a dyn Fn(&str),
    got: std::cell::RefCell<Asked>,
}

/// What the question came to, so far.
enum Asked {
    NotYet,
    Ends(std::collections::HashMap<u64, lsof_core::UnixEnds>),
    Failed,
}

impl<'a> UnixStage<'a> {
    pub fn new(socks: &'a SocketTable, say: &'a dyn Fn(&str)) -> UnixStage<'a> {
        UnixStage {
            socks,
            say,
            got: std::cell::RefCell::new(Asked::NotYet),
        }
    }

    /// Socket `inode` was met: ask, if it is none the C finds before
    /// `/proc/net/unix` and nothing was asked yet.
    fn reach(&self, inode: u64) {
        if self.socks.read_before_unix(inode) {
            return;
        }
        let mut got = self.got.borrow_mut();
        if matches!(*got, Asked::NotYet) {
            let socks = self.socks;
            *got = match crate::diag::unix_ends(&|i| socks.is_unix(i), self.say) {
                Some(ends) => Asked::Ends(ends),
                None => Asked::Failed,
            };
        }
    }

    /// Whether the question was asked, answered or not.
    #[cfg(test)]
    fn asked(&self) -> bool {
        !matches!(*self.got.borrow(), Asked::NotYet)
    }

    /// Whether no netlink socket could be made: the C's `Error()`.
    pub fn failed(&self) -> bool {
        matches!(*self.got.borrow(), Asked::Failed)
    }

    /// The ends found, if the question was asked and answered.
    pub fn into_ends(self) -> std::collections::HashMap<u64, lsof_core::UnixEnds> {
        match self.got.into_inner() {
            Asked::Ends(ends) => ends,
            Asked::NotYet | Asked::Failed => std::collections::HashMap::new(),
        }
    }
}

/// `ty`, or `PSXMQ` for a regular file on the device of the `mqueue` file
/// system the mount table recorded: a POSIX message queue, as the C's
/// `process_proc_node()` types it (`dnode.c:815-819`, DIVERGENCES 128;
/// measured with a queue `mq_open`ed on fd 3, `REG` before `mqueue` is
/// mounted and under `-b`, `PSXMQ` after). Only TYPE changes: its size (the
/// queue's `QSIZE` text), device, inode and link count are the `stat`'s.
fn psxmq(ty: FileType, dev: u64, mqueue: Option<u64>) -> FileType {
    if ty == FileType::Regular && mqueue == Some(dev) {
        FileType::Other("PSXMQ".into())
    } else {
        ty
    }
}

/// The lock `pid` holds on the file a row was built from, as the C's
/// `check_lock()` finds it for every row `process_proc_node()` makes — cwd,
/// rtd and txt, a mapping, an fd: `cwd-R`, `txt-R`, `mem-W`, `DEL-W`, `3uW`,
/// all measured. By the file's own device (`st_dev`) and inode, so a lock on
/// `/dev/null` is found on its devtmpfs inode, where looking it up by the
/// DEVICE cell (`1,3`) missed it. An `-e` row was never `stat`ed, and gets
/// none, as in the C. Only an fd had got one.
///
/// Nor does a socket row, of any kind: `process_proc_node()` hands whatever
/// `stat`s as a socket to `process_proc_sock()` and returns
/// (`dnode.c:702-705`) before it reaches `check_lock()` (`dnode.c:765-766`),
/// and `process_proc_sock()` checks none. The rows the tables name have no
/// device here to look one up by; the `sock` row of a socket no table names
/// has sockfs's, and the row of a socket file held by its path the file's,
/// under which `/proc/locks` lists a `flock()` on it (`FLOCK ADVISORY WRITE
/// PID 00:09:INO 0 EOF`), so the rule is asked of the row's type: measured,
/// `s = socket(); flock(s, LOCK_EX)` is `3u sock … protocol: TCP` in the C,
/// and was `3uW` here.
fn lock_of(locks: &crate::locks::LockTable, pid: u32, f: &OpenFile) -> Option<LockKind> {
    if f.is_socket() {
        return None;
    }
    let dev = f.fs_device?;
    let ino = f.node.as_deref()?.parse::<u64>().ok()?;
    locks.get(&(pid, dev, ino)).copied()
}

/// The kernel's name for a socket fd: `socket:[<inode>]`, for every family.
fn is_socket_link(target: &Path) -> bool {
    target
        .to_str()
        .is_some_and(|s| s.starts_with("socket:[") && s.ends_with(']'))
}

/// The row for socket `inode` held in slot `fd`, as the tables name it: this
/// namespace's `/proc/net`, or, failing that, the kernel's own name for it,
/// read through `link`, the fd's magic link, as the C reads it (`sock …
/// protocol: TCP`, or `can't identify protocol`; DIVERGENCES 22) — or, under
/// `-X`, the fixed string that replaces the lookup. `None` when no table
/// lists it and there is no `link` to ask (a mapping), or its `stat` is no
/// socket's (the C would not have taken it for one), and the caller keeps
/// the row its `stat` gives. An fd's row and a mapped socket's (a packet ring
/// in another mount namespace) are built alike; the mapping's caller then
/// blanks the offset, which it has none of.
pub(crate) fn socket_row(
    inode: u64,
    fd: &FdType,
    info: &FdInfo,
    meta: Option<&FileStat>,
    link: Option<&Path>,
    ctx: &GatherCtx<'_>,
) -> Option<OpenFile> {
    let (socks, ns) = (ctx.socks, ctx.ns);
    // What `stat`s as a socket is the C's `process_proc_sock()`'s.
    if meta.is_some_and(|m| m.mode & S_IFMT == S_IFSOCK) {
        ctx.reach_unix(inode);
    }
    if socks.get(inode).is_none() {
        // Not in this namespace's tables: the C's last branch of
        // `process_proc_sock()`, reached only for what `stat`s as a socket.
        let link = link?;
        let meta = meta?;
        if meta.mode & S_IFMT != S_IFSOCK {
            return None;
        }
        let name = ns.unlisted_name(link, inode);
        return Some(unidentified_socket(fd, info, meta, name));
    }
    let e = socks.get(inode)?;
    // NAME for AF_UNIX is the bound path plus lsof's `type=` tail; an
    // anonymous socket — and every AF_PACKET socket, which never has a path —
    // shows the tail alone. A raw socket's is the table's text.
    let name = match (&e.name, &e.type_suffix, &e.info) {
        (Some(name), _, _) => name.clone(),
        (None, Some(suffix), _) => match &e.path {
            Some(p) => format!("{p} {suffix}"),
            None => suffix.clone(),
        },
        (None, None, Some(info)) => info.display_name(false, false),
        (None, None, None) => String::new(),
    };
    // An IPX row is the one of a table's that has its `stat`'s device
    // (`dsock.c:3488-3491`).
    let own = meta.filter(|_| e.file_type == FileType::Socket("ipx"));
    // A raw socket has none: no `-i`, `-s` or `-T` looks at it.
    let sock = e.info.clone().map(|mut sock| {
        if ctx.bound_paths {
            sock.bound = e.path.as_ref().map(|path| {
                let raw = socks.raw_path(inode);
                Box::new(lsof_core::BoundPath {
                    path: raw.is_none().then(|| path.clone()),
                    id: socks.bound_id(inode, || {
                        socket_file_id(path, raw, ctx.exempt, ctx.fs.as_ref())
                    }),
                })
            });
        }
        Box::new(sock)
    });
    let mut row = OpenFile {
        rdev: None,
        // A socket has no filesystem device, so `-F D` has nothing to print;
        // its open-file flags are real and come from fdinfo just like any
        // other fd's.
        fs_device: own.map(|m| m.dev),
        file_flags: info.flags,
        lock: None,
        fd: fd.clone(),
        access: info.access(),
        file_type: e.file_type.clone(),
        name,
        device: own.map(dev_cell).or_else(|| e.device.clone()),
        size: None,
        // lsof prints `0t0` in SIZE/OFF for every socket row — a socket has
        // no size, and its offset is meaningless but always shown.
        offset: Some(0),
        node: Some(e.node.clone()),
        links: None,
        socket: sock,
        name_addition: None,
    };
    if let Some(addition) = &e.addition {
        row.add_name_addition(addition);
    }
    Some(row)
}

/// The row of a socket the C cannot name (`process_proc_sock()`'s last
/// branch, `dsock.c:4145-4166`): `sock`, the socket inode's own device and
/// inode, `0t0`, and `name`. Lowercase `sock`, the C's LSOF_FILE_SOCKET, and
/// the OFFSET rather than a size: an unidentified socket has no size worth
/// printing and the C shows `0t0`. Its device is the socket's file system's,
/// which the C records (`Lf->dev`), so `-F` gives it as `D0x9`, not as the
/// `d` string a socket from a table gets (measured). Typed a socket, whose
/// device and inode no path finds it by (DIVERGENCES 101).
fn unidentified_socket(fd: &FdType, info: &FdInfo, meta: &FileStat, name: String) -> OpenFile {
    OpenFile {
        rdev: None,
        fs_device: Some(meta.dev),
        file_flags: info.flags,
        lock: None,
        fd: fd.clone(),
        access: info.access(),
        file_type: FileType::Socket("sock"),
        name,
        device: Some(dev_cell(meta)),
        size: None,
        offset: Some(info.pos.unwrap_or(0)),
        node: Some(meta.ino.to_string()),
        links: None,
        socket: None,
        name_addition: None,
    }
}

/// One row from a path under `/proc` that is a magic symlink (an fd, or
/// `cwd`/`root`/`exe`), whose target has been read: `target` is what
/// `read_link` returned for `link`, and gives the NAME — a real path, or a
/// synthetic target like `socket:[12345]`, `pipe:[12345]`,
/// `anon_inode:[eventfd]`. `metadata` then *follows* the magic link, so the
/// kernel reports the underlying object's stat even for a socket or pipe with
/// no path; when that fails the row stays, saying why (see below). A link
/// that could not be read is [`unreadable`]'s, never this function's — the C
/// does not `stat` a file it could not name. `info.pos` is the fd's position
/// (`None` for the specials, which have none).
fn row(
    link: &Path,
    target: std::path::PathBuf,
    fd: FdType,
    info: &FdInfo,
    ctx: &GatherCtx<'_>,
) -> Option<OpenFile> {
    let (exempt, sockets_only) = (ctx.exempt, ctx.sockets_only);
    let offset = info.pos;
    // `sockets_only`: this run can print nothing but sockets
    // (`Selection::socket_rows_only`), so a row that is not one is built only
    // to be dropped. The kernel names every socket fd `socket:[<inode>]` —
    // AF_INET and AF_UNIX alike, which is why one test covers `-i` and `-U`
    // — so the link text decides it, before the `stat` that is the expensive
    // half. The `-e` exemption below cannot resurrect such a row: it matches
    // an absolute path prefix and `socket:[…]` is not a path. Not when the
    // table lists an NFS mount: the C then makes both of an fd's calls
    // through `statsafely()` whatever the link says, and keeps the row only
    // when the `stat` says socket (`dproc.c:1178-1215`), so that under `-b`
    // each is avoided, and said to be, and no row is kept.
    if sockets_only && ctx.fs.is_none() && !is_socket_link(&target) {
        return None;
    }
    // `-e <fs>`: never `stat(2)` a file on an exempted file system — that is
    // the whole option, whose reason is a hung NFS server. Membership is a
    // PATH PREFIX test on the link target, which costs a readlink and no stat.
    //
    // Measured against the C, field by field through `-F`: the row keeps what
    // the link and fdinfo give (name, flags, offset) and loses everything
    // `stat` would have supplied — the access letter goes blank, TYPE becomes
    // `UNKN<fd kind>`, DEVICE the literal `UNKNOWN`, and size, inode and link
    // count are absent. NAME gains ` (-e <fs>)`.
    if let Some(e) = exempt_match(target.as_os_str().as_bytes(), exempt) {
        if sockets_only {
            return None;
        }
        let kind = unkn_suffix(&fd);
        let mut f = OpenFile {
            rdev: None,
            fs_device: e.device,
            file_flags: info.flags,
            lock: None,
            fd,
            access: AccessMode::Unknown,
            file_type: FileType::Exempt(kind),
            name: lsof_core::carried::carry(target.as_os_str().as_bytes()).into_owned(),
            device: Some(e.device.map_or_else(|| "UNKNOWN".to_string(), dev_string)),
            size: None,
            // Pass the fdinfo position through rather than defaulting it:
            // a numeric fd has one (`o0t0`), and cwd/rtd/txt have none, so
            // the C leaves their SIZE/OFF cell empty. `unwrap_or(0)` here
            // printed `0t0` on all three.
            offset,
            node: None,
            links: None,
            socket: None,
            name_addition: None,
        };
        f.add_name_addition(&exempt_note(e));
        return Some(f);
    }
    // What `stat` could not say is said in NAME, as the C says it: the link
    // is named but the file behind it cannot be examined — a dead FUSE mount
    // (`Transport endpoint is not connected`), a file gone between the two
    // calls. Without NFS the C `lstat`s an fd's link as well and can add
    // `(lstat: …)`; that call fails only in the same race, and costs a
    // syscall per fd on every run, so lsof-rs makes the one call there.
    // With NFS listed it makes both, as the C does, each through the bounded
    // layer and each followed by `statEx()` when it fails ([`look`]): what
    // `-b` makes of every row.
    let source = link_source(target.as_os_str().as_bytes());
    let (lstat, stat) = match ctx.fs.as_ref() {
        Some(fs) => (
            matches!(fd, FdType::Handle(_)).then(|| look(fs, link, source, false)),
            look(fs, link, source, true),
        ),
        None => (
            None,
            match std::fs::metadata(link) {
                Ok(md) => Looked::Full(FileStat::from(&md)),
                Err(e) => Looked::Failed(e),
            },
        ),
    };
    if sockets_only && !matches!(&stat, Looked::Full(st) if st.mode & S_IFMT == S_IFSOCK) {
        return None;
    }
    // The access letter is the `lstat`'s of the link (`dnode.c:676-684`),
    // the same answer fdinfo's flags give; with no answer it is blank.
    let access = match &lstat {
        None | Some(Looked::Full(_)) => info.access(),
        Some(_) => AccessMode::Unknown,
    };
    // The C's `Lf->nma`, which JSON leaves out: `(lstat: …)`, then `(stat:
    // …)`, for each call that left nothing, unless `-w`.
    let mut why = Vec::new();
    if !ctx.omit_unreadable {
        for (call, got) in [("lstat", lstat.as_ref()), ("stat", Some(&stat))] {
            if let Some(Looked::Failed(e)) = got {
                why.push(format!("({call}: {})", errno_text(e)));
            }
        }
    }
    let meta = match &stat {
        Looked::Full(st) => Some(*st),
        _ => None,
    };

    let name = lsof_core::carried::carry(target.as_os_str().as_bytes()).into_owned();

    // A socket fd's link target carries only `socket:[inode]`; the inode is the
    // join key into /proc/net. A hit replaces the L0 row wholesale — real TYPE
    // (IPv4/IPv6/unix), protocol, addresses and state. A miss keeps the L0 row
    // exactly as it was, which is the honest result for a socket in another
    // network namespace. Under NFS, only what a `stat` said is a socket.
    if ctx.fs.is_none() || meta.is_some_and(|m| m.mode & S_IFMT == S_IFSOCK) {
        if let Some(inode) = net::socket_inode(&name) {
            if let Some(f) = socket_row(inode, &fd, info, meta.as_ref(), Some(link), ctx) {
                return Some(f);
            }
        }
    }

    // A link that is a path but a `stat` that is a socket's: an `O_PATH`
    // descriptor on a socket file. The C hands it to `process_proc_sock()`
    // as it would `socket:[N]`; no table lists the socket file's inode (a
    // coincidence of numbers on two file systems aside, not reproduced), and
    // the file's inode carries no `system.sockprotoname`, so it is the row
    // the C cannot name: `sock`, `0t0`, `can't identify protocol`
    // (DIVERGENCES 126). Not under NFS without a `stat` that said so.
    if let Some(m) = meta.as_ref().filter(|m| m.mode & S_IFMT == S_IFSOCK) {
        if net::socket_inode(&name).is_none() {
            ctx.reach_unix(m.ino);
            let mut f = unidentified_socket(&fd, info, m, ctx.ns.unidentified().to_string());
            f.access = access;
            for why in why {
                f.add_name_addition(&why);
            }
            return Some(f);
        }
    }

    let fs_device = match &stat {
        Looked::Full(m) => Some(m.dev),
        Looked::Partial(dev) => Some(*dev),
        Looked::Failed(_) => None,
    };
    // The C's `N_ANON_INODE` (`dnode.c:706-709`): a `stat` that gave no file
    // type at all, of a link whose source is `anon_inode`.
    let anon = meta.is_some_and(|m| m.mode & S_IFMT == 0) && source == b"anon_inode";
    let (file_type, device, size, node, links, rdev) = match &meta {
        Some(m) => {
            // An anonymous inode has no file type for `stat` to give (the
            // kernel masks one off for lsof's sake where it keeps one), and
            // lsof types it `a_inode`: the kernel object has no filesystem
            // identity. The link's source reveals it, with that `stat`.
            let ty = if anon {
                FileType::Other("a_inode".into())
            } else {
                psxmq(type_from_mode(m.mode), m.dev, ctx.mqueue_device)
            };
            // DEVICE means two different things depending on the row, and lsof
            // follows the distinction: for a device node it is that device's
            // own number (`st_rdev` — /dev/null is `1,3`), for everything else
            // it is the filesystem the file lives on (`st_dev`).
            let dev = match ty {
                FileType::Chr | FileType::Block => m.rdev,
                _ => m.dev,
            };
            // ...and `-F r` prints that raw number, on a device node and
            // nowhere else (`dnode.c` records `rdev` for N_CHR and N_BLK):
            // `r0x103` for /dev/null (DIVERGENCES 47).
            let rdev = match ty {
                FileType::Chr | FileType::Block => {
                    u32::try_from(m.rdev).ok().and_then(NonZeroU32::new)
                }
                _ => None,
            };
            // SIZE/OFF: lsof shows a size only where one means something. A
            // device node or a FIFO has an st_size of 0 that describes nothing,
            // so the C prints the offset (`0t0`) there and the size for regular
            // files and directories. Withholding the size for those types lets
            // the shared renderer fall through to the offset, matching the C
            // without a platform branch in `lsof-core`.
            let size = match ty {
                FileType::Chr | FileType::Block | FileType::Fifo => None,
                _ => Some(m.size),
            };
            // No link count for a socket: the C hands a socket inode to
            // `process_proc_sock()` before `process_proc_node()` records one,
            // so `+L` never selects it and NLINK stays blank (DIVERGENCES 42).
            // This is the socket no table named; the rows the tables do name
            // carry none either.
            let links = if m.mode & S_IFMT == S_IFSOCK {
                None
            } else {
                u32::try_from(m.nlink).ok()
            };
            (
                ty,
                Some(dev_string(dev)),
                size,
                Some(m.ino.to_string()),
                links,
                rdev,
            )
        }
        // Only the device of a directory above it (`statEx()`), shown as
        // the C shows its `Lf->dev`, with no type.
        None => (
            FileType::Unknown,
            fs_device.map(dev_string),
            None,
            None,
            None,
            None,
        ),
    };

    // What the C made of the node decides what a link that is no path is
    // named ([`name_for_target`]): its source as `getlinksrc()` cut it
    // (`pipe`, `net`, `anon_inode`), or for a numbered descriptor what
    // follows the `:`, with fdinfo's identity, where the `stat` typed it an
    // anonymous inode, and `[pidfd:PID]` for Linux 6.9's `pidfd:[N]`. A row
    // the C could not `stat` is `N_REGLR` still, so its fdinfo names nothing
    // (measured under an NFS host's `-b`: `9 unknown 0t0 anon_inode (lstat:
    // …) (stat: …)` for an eventfd).
    let nfs = nfs_suffix(ctx.nfs_mounts, &file_type, fs_device, source);
    let link_node = if !matches!(fd, FdType::Handle(_)) {
        LinkNode::Other
    } else if anon {
        LinkNode::Anon
    } else if nfs.is_some() || matches!(file_type, FileType::Chr | FileType::Block | FileType::Fifo)
    {
        LinkNode::Other
    } else {
        LinkNode::Regular
    };
    let mut name = name_for_target(&name, info, link_node);
    if let Some(nfs) = nfs {
        name.push_str(&nfs);
    }
    let mut f = OpenFile {
        rdev,
        fs_device,
        file_flags: info.flags,
        lock: None,
        fd,
        access,
        file_type,
        name,
        device,
        size,
        offset,
        node,
        links,
        socket: None,
        name_addition: None,
    };
    for why in why {
        f.add_name_addition(&why);
    }
    Some(f)
}

/// The row for a file that is there but could not be read: TYPE `unknown`,
/// every cell a `stat` would fill left blank, and NAME saying what was tried
/// and why it failed — `/proc/1/cwd (readlink: Permission denied)`.
///
/// This is what the C prints for another user's process when it is not root
/// (`dproc.c`, `process_id()`): lsof-rs printed one bare `unk unknown` line
/// instead, so a process nothing could read looked like a process with
/// nothing open. `info` is what fdinfo gave for a numbered fd — nothing where
/// a permission refused the link, since the same permission guards both, and
/// the flags and the offset where the link alone would not read: a file
/// whose path is 4096 bytes or longer (`readlink: File name too long`), or a
/// race. The C keeps those two (`dproc.c:1254-1277`) and prints no access
/// letter: it takes the letter from the `lstat` of the link, which it does
/// not make of a link it could not read (`ls = 0`, `dproc.c:1159-1170`;
/// `dnode.c:679-686`). lsof-rs had taken the letter from the flags here
/// (`3u` where the C prints `3 `; `-F a` `au`, JSON `"access":"u"`).
fn unreadable((name, why): (String, Option<String>), fd: FdType, info: &FdInfo) -> OpenFile {
    let mut f = OpenFile {
        rdev: None,
        fs_device: None,
        file_flags: info.flags,
        lock: None,
        fd,
        access: AccessMode::Unknown,
        file_type: FileType::Unknown,
        name,
        device: None,
        size: None,
        offset: info.pos,
        node: None,
        links: None,
        socket: None,
        name_addition: None,
    };
    // What was tried and why it failed is the C's `Lf->nma`, which JSON
    // leaves out: its `name` is the link alone.
    if let Some(why) = why {
        f.add_name_addition(&why);
    }
    f
}

/// NAME for a link that could not be read: the path, then the call and the C
/// library's reason for it (see [`lsof_core::errno_text`]).
///
/// One exception, the C's (`(errno != ENOENT) || uid`): the executable link
/// of a process owned by root that is simply not there is shown as the path
/// alone. That is a kernel thread, which has no executable — `kthreadd 2 root
/// txt unknown /proc/2/exe` — and saying `No such file or directory` on
/// every one of them would be noise.
fn unreadable_name(
    link: &str,
    fd: &FdType,
    err: &std::io::Error,
    root_owned: bool,
) -> (String, Option<String>) {
    if *fd == FdType::Txt && err.kind() == std::io::ErrorKind::NotFound && root_owned {
        (link.to_string(), None)
    } else {
        (
            link.to_string(),
            Some(format!("(readlink: {})", errno_text(err))),
        )
    }
}

/// Every open file of one process: the `cwd`/`rtd`/`txt` specials plus each
/// numbered fd — and, for any of them that could not be read, the row that
/// says so (see [`unreadable`]), unless `-w`/`-t` asked for none. `uid` is the
/// process's owner, which decides one of those rows' wording.
pub fn for_pid(pid: u32, uid: Option<u32>, ctx: &GatherCtx<'_>) -> Vec<OpenFile> {
    for_proc_dir(&format!("/proc/{pid}"), pid, uid, ctx)
}

/// The rows under one `/proc` directory — either a process's own
/// (`/proc/<pid>`) or a task's (`/proc/<pid>/task/<tid>`).
///
/// `-K` lists each task as its own entry repeating the whole file set, and the
/// C reads that set from the task's directory rather than copying the
/// process's: `CLONE_FS` and `CLONE_FILES` are optional, so a thread can hold
/// its own cwd, root and fds — and its mapped files come from its own `maps`
/// too (see [`crate::maps::rows_for`]). `pid` stays the process's, because
/// `/proc/locks` is keyed by process. The paths an unreadable row names are
/// this directory's, as the C's are: `/proc/85/task/86/cwd (readlink: …)`.
pub fn for_proc_dir(base: &str, pid: u32, uid: Option<u32>, ctx: &GatherCtx<'_>) -> Vec<OpenFile> {
    let sockets_only = ctx.sockets_only;
    // A row for what could not be read is never a socket row, but a run that
    // can print only sockets still makes the ones the C makes: under
    // `Ckscko` it builds and links the `NOFD` row and an fd whose link would
    // not read (`dproc.c` decides socket-or-not only after both), and a
    // linked row of a task locates `-K` — measured, `lsof -V -K -a -p P -U`
    // run as a user who cannot read P exits 0. The specials it skips
    // outright, below.
    let report_unreadable = !ctx.omit_unreadable;
    let mut out = Vec::new();

    // The specials. Unlike fds these have no access mode of their own.
    // None of the three can be a socket, so a socket-only run skips them —
    // and with them the mapped-file walk below, which is the one that costs:
    // `/proc/<pid>/maps` is a read per process and a parse per mapping, and
    // under `-i` the C opens it zero times. Measured at 577 processes:
    // lsof-rs opened 578 maps files for `lsof -i`, the C none.
    for (name, fd) in if sockets_only {
        [].as_slice()
    } else {
        [
            ("cwd", FdType::Cwd),
            ("root", FdType::Root),
            ("exe", FdType::Txt),
        ]
        .as_slice()
    } {
        let p = format!("{base}/{name}");
        match std::fs::read_link(&p) {
            Ok(target) => {
                if let Some(mut f) = row(Path::new(&p), target, fd.clone(), &FdInfo::default(), ctx)
                {
                    f.lock = lock_of(ctx.locks, pid, &f);
                    out.push(f);
                }
            }
            Err(e) if report_unreadable => {
                let name = unreadable_name(&p, fd, &e, uid == Some(0));
                out.push(unreadable(name, fd.clone(), &FdInfo::default()));
            }
            Err(_) => {}
        }
    }

    // Mapped files, after the specials and before the numbered fds — the
    // order the C emits them in. The txt row, if there is one, identifies the
    // executable's own mapping so it is not listed a second time as `mem`:
    // by its `st_dev` and inode, which an `-e` txt row has neither of, and
    // then the executable is a mapping like any other, as in the C. A `maps`
    // that cannot be read adds nothing, and says nothing: the C returns from
    // `process_proc_map()` without a row.
    if !sockets_only {
        let exe = out
            .iter()
            .find(|f| f.fd == FdType::Txt)
            .and_then(|f| Some((f.fs_device?, f.node.as_deref()?.parse::<u64>().ok()?)));
        out.extend(crate::maps::rows_for(base, pid, exe, ctx));
        if ctx.stopped() {
            return out;
        }
    }

    // The directory stays open until every descriptor it listed has been
    // read, as the C's does (`opendir(Dpath)` … `closedir(fdp)`,
    // `dproc.c:1141-1341`). It makes no difference to any process but lsof
    // itself, whose own listing then has the row the C's has, `Nr DIR …
    // /proc/PID/fd`: closed before its links were read, as it had been
    // here, the descriptor the listing named was gone, and lsof's own row
    // for it was `N unknown /proc/PID/fd/N (readlink: No such file or
    // directory)`.
    let mut dir = match std::fs::read_dir(format!("{base}/fd")) {
        Ok(dir) => dir,
        Err(e) => {
            // `NOFD`: the fd table could not be listed at all. One row says
            // so, and the walk ends — the C `return`s after it.
            if report_unreadable {
                out.push(OpenFile {
                    fd: FdType::NoFd,
                    file_type: FileType::NoType,
                    ..unreadable(
                        (
                            String::new(),
                            Some(format!("{base}/fd (opendir: {})", errno_text(&e))),
                        ),
                        FdType::NoFd,
                        &FdInfo::default(),
                    )
                });
            }
            out.shrink_to_fit();
            return out;
        }
    };
    let mut fds: Vec<(u64, String)> = dir
        .by_ref()
        .flatten()
        .filter_map(|e| {
            let n = e.file_name().to_str()?.to_string();
            Some((n.parse::<u64>().ok()?, n))
        })
        .collect();
    fds.sort_unstable_by_key(|(n, _)| *n);

    for (num, name) in fds {
        let p = format!("{base}/fd/{name}");
        // The link first, as the C reads it (`getlinksrc()`), since which
        // lines of fdinfo are read depends on it ([`fdinfo_wants`]).
        let link = std::fs::read_link(&p);
        let info = fdinfo_for(
            base,
            &name,
            link.as_ref().ok().map(|t| t.as_os_str().as_bytes()),
        );
        // What an lsof-rs helper opened for a call: the file a call could not
        // examine in time, which a `stat` here would wait on as the helper
        // does. Not listed (DIVERGENCES 123).
        if ctx.helpers.skips(pid, num, info.flags) {
            continue;
        }
        let target = match link {
            Ok(target) => target,
            Err(e) => {
                if report_unreadable {
                    let fd = FdType::Handle(num);
                    let name = unreadable_name(&p, &fd, &e, uid == Some(0));
                    out.push(unreadable(name, fd, &info));
                }
                continue;
            }
        };
        if let Some(mut f) = row(Path::new(&p), target, FdType::Handle(num), &info, ctx) {
            // The lock character lsof appends to the FD cell (`8uW`).
            f.lock = lock_of(ctx.locks, pid, &f);
            out.push(f);
        }
        if ctx.stopped() {
            break;
        }
    }
    // `closedir(fdp)`: only now, with every link read.
    drop(dir);
    // Every process's rows are held until the whole host has been walked and
    // sorted — the C does the same (`gather_proc_info()` fills `Lproc[]`,
    // `main.c` qsorts it, then prints) — so the growth slack a `Vec` keeps
    // for pushes that will never come is paid once per process for the whole
    // run. Measured at 1079 processes it was the largest single cost: 13.8 MB
    // of `Vec<OpenFile>` capacity holding 5.9 MB of rows (DIVERGENCES 30).
    out.shrink_to_fit();
    out
}

/// Whether the walk of `base` would find anything to show when unreadable
/// files make no rows: a link that reads, or a mapping (each is a row,
/// whatever a `stat` of it would say).
///
/// `-t`'s fast path asks this instead of walking. The C lists a process only
/// through its files, and `-t` sets `-w`, under which it makes no row for a
/// file it cannot read — so `lsof -t -p 1`, run by a user who cannot read
/// pid 1, prints nothing (DIVERGENCES 37). A process that can be read at all
/// answers on its first `readlink`; one that cannot costs three failed
/// `readlink`s and a failed `opendir`, and never reaches `maps`, which the
/// same permission guards.
pub fn has_readable_file(base: &str) -> bool {
    ["cwd", "root", "exe"]
        .iter()
        .any(|n| std::fs::read_link(format!("{base}/{n}")).is_ok())
        || std::fs::read_dir(format!("{base}/fd")).is_ok_and(|dir| {
            dir.flatten().any(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(|n| n.parse::<u64>().is_ok())
                    && std::fs::read_link(e.path()).is_ok()
            })
        })
        || crate::maps::has_mapping(base)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::MetadataExt;
    /// `-e` of each of `paths`, as the CLI keeps them.
    fn minus(paths: &[&str]) -> Vec<ExemptFs> {
        paths
            .iter()
            .map(|p| ExemptFs {
                path: (*p).into(),
                plus: false,
                device: None,
            })
            .collect()
    }

    /// `row` with the socket-only fast path off — what every case below wants,
    /// and what the parameter meant before it existed.
    fn row_all(
        link: &Path,
        fd: FdType,
        info: &FdInfo,
        socks: &SocketTable,
        ns: &net::SockProtoNames,
        exempt: &[ExemptFs],
    ) -> Option<OpenFile> {
        let locks = crate::locks::LockTable::default();
        // A path that is not a link (`/dev/null` itself) names its own target.
        let target = std::fs::read_link(link).unwrap_or_else(|_| link.to_path_buf());
        super::row(
            link,
            target,
            fd,
            info,
            &GatherCtx {
                socks,
                locks: &locks,
                ns,
                exempt,
                sockets_only: false,
                omit_unreadable: false,
                bound_paths: false,
                mnt_ns: None,
                helpers: &crate::safefs::HelperFds::default(),
                mqueue_device: None,
                fs: None,
                nfs_mounts: &[],
                unix_stage: None,
            },
        )
    }

    use super::*;

    /// The link text of a pidfd, an eventfd and an eventpoll, as the kernel
    /// writes it: what [`fdinfo`] is handed for each.
    const PIDFD: &str = "anon_inode:[pidfd]";
    const EVENTFD: &str = "anon_inode:[eventfd]";
    const EPOLL: &str = "anon_inode:[eventpoll]";

    /// [`parse_fdinfo`] of `text`, as the C reads the fdinfo of a
    /// descriptor whose link reads `link` ([`fdinfo_wants`]).
    fn fdinfo(text: &str, link: &str) -> FdInfo {
        parse_fdinfo(text, fdinfo_wants(Some(link.as_bytes())))
    }

    /// What a path argument naming the file `md` describes finds it by: its
    /// `st_dev` and inode, a socket file's too (DIVERGENCES 101).
    fn file_id(md: &std::fs::Metadata) -> lsof_core::FileId {
        lsof_core::FileId {
            dev: md.dev(),
            ino: md.ino(),
        }
    }

    #[test]
    fn mode_maps_to_lsof_type_codes() {
        // The bit patterns are ABI, so pin them against the rendered TYPE code.
        assert_eq!(type_from_mode(S_IFREG | 0o644).code(), "REG");
        assert_eq!(type_from_mode(S_IFDIR | 0o755).code(), "DIR");
        assert_eq!(type_from_mode(S_IFCHR | 0o666).code(), "CHR");
        assert_eq!(type_from_mode(S_IFBLK | 0o660).code(), "BLK");
        assert_eq!(type_from_mode(S_IFIFO | 0o600).code(), "FIFO");
        assert_eq!(type_from_mode(S_IFSOCK | 0o777).code(), "SOCK");
        assert_eq!(type_from_mode(S_IFLNK | 0o777).code(), "LINK");
        // Any other format is its number in octal, the C's
        // `LSOF_FILE_UNKNOWN_RAW`: an anonymous inode reached through a
        // mapping's `map_files` link is `0000` (measured: `mem 0000 0,16 0
        // 12518 anon_inode:[io_uring]`), and `-F t` prints it.
        assert_eq!(type_from_mode(0o600).code(), "0000");
        assert!(type_from_mode(0).has_code());
        assert_eq!(type_from_mode(0o160000).code(), "0016");
    }

    #[test]
    fn makedev_packs_as_glibc_and_dev_string_unpacks_it() {
        // `-F D` of a row built from a maps line: measured, the C prints
        // `D0x10002d` for device 0,301, and `D0xfe00` for 254,0.
        assert_eq!(makedev(0, 301), 0x10_002d);
        assert_eq!(makedev(254, 0), 0xfe00);
        for (maj, min) in [
            (0, 0),
            (8, 1),
            (254, 0),
            (0, 301),
            (4095, 255),
            (4096, 1 << 19),
        ] {
            assert_eq!(
                dev_string(makedev(maj, min)),
                format!("{maj},{min}"),
                "{maj},{min} round trip"
            );
        }
    }

    #[test]
    fn dev_t_decodes_to_major_minor() {
        // Mirrors glibc's gnu_dev_major/minor. The low 16 bits hold the classic
        // 8-bit major / 8-bit minor pair: /dev/sda1 is 8,1 and /dev/null is 1,3.
        assert_eq!(dev_string(0x0801), "8,1");
        assert_eq!(dev_string(0x0103), "1,3");
        // 0,6 — devtmpfs, the st_dev those device nodes live on.
        assert_eq!(dev_string(0x0006), "0,6");
        // A minor above 255 comes from bits 20.., not by overflowing into
        // major: bit 20 set with major 8 must read 8,256 — the case a naive
        // 8-bit-each decode gets wrong.
        assert_eq!(dev_string(0x0010_0800), "8,256");
    }

    // Excluded from the miri job, not from `cargo test`. Measured under
    // nightly-2026-08-31 (the pinned toolchain the job uses): miri's `stat`
    // shim leaves `st_rdev` zero, so this reads DEVICE `0,0` where the host
    // says `/dev/null` is `rdev=259` -> `1,3`. The code is right and the
    // interpreter is the odd one out; a native run asserts the real number.
    #[test]
    #[cfg_attr(miri, ignore = "miri's stat shim reports st_rdev as 0")]
    fn device_nodes_report_their_own_number_not_the_filesystem() {
        // The DEVICE column means st_rdev for a device node and st_dev for
        // everything else; /dev/null is the canonical check (1,3 not 0,6).
        let f = row_all(
            Path::new("/dev/null"),
            FdType::Handle(0),
            &FdInfo {
                access: Some(AccessMode::Read),
                ..FdInfo::default()
            },
            &SocketTable::default(),
            &net::SockProtoNames::new(false),
            &[],
        )
        .expect("/dev/null is stat-able");
        assert_eq!(f.file_type, FileType::Chr);
        assert_eq!(f.device.as_deref(), Some("1,3"));
    }

    #[test]
    fn reads_this_process_and_finds_its_own_fds() {
        // The one thing every Linux host can assert without fixtures: a process
        // can always read its own /proc entry, and always has fd 0/1/2.
        let pid: u32 = std::fs::read_to_string("/proc/self/stat")
            .expect("/proc/self/stat readable")
            .split(' ')
            .next()
            .and_then(|s| s.parse().ok())
            .expect("pid parses");
        let files = for_pid(
            pid,
            None,
            &GatherCtx {
                socks: &SocketTable::load(false, false),
                locks: &crate::locks::load(),
                ns: &net::SockProtoNames::new(false),
                exempt: &[],
                sockets_only: false,
                omit_unreadable: false,
                bound_paths: false,
                mnt_ns: None,
                helpers: &crate::safefs::HelperFds::default(),
                mqueue_device: None,
                fs: None,
                nfs_mounts: &[],
                unix_stage: None,
            },
        );
        assert!(
            files.iter().all(|f| f.fd != FdType::NoFd),
            "own /proc/<pid>/fd is readable: {files:?}"
        );

        // The rows are held for the rest of the run, so growth slack is paid
        // for the rest of the run too: 13.8 MB of capacity held 5.9 MB of rows
        // at 1079 processes before this was trimmed (DIVERGENCES 30). Too
        // small an effect on its own for the resource gate to separate on a
        // shared runner, so the capacity itself is the control.
        assert_eq!(
            files.capacity(),
            files.len(),
            "a process's rows keep no spare capacity"
        );

        assert!(
            files.iter().any(|f| f.fd == FdType::Cwd),
            "expected a cwd row"
        );
        assert!(
            files.iter().any(|f| f.fd == FdType::Txt),
            "expected a txt (exe) row"
        );
        assert!(
            files
                .iter()
                .filter(|f| matches!(f.fd, FdType::Handle(_)))
                .count()
                >= 3,
            "expected at least stdin/stdout/stderr"
        );
        // Our OWN stdio always stats, so those rows must be typed. This is the
        // part of "the backend really types fds" that is actually guaranteed.
        for n in [0u64, 1, 2] {
            let row = files
                .iter()
                .find(|f| f.fd == FdType::Handle(n))
                .unwrap_or_else(|| panic!("no row for fd {n}"));
            assert_ne!(row.file_type, FileType::Unknown, "fd {n}: {row:?}");
        }
        // `Unknown` is reachable and legitimate: it is the row for an fd whose
        // target cannot be read or cannot be `stat`ed, which says why in NAME
        // as the C does (DIVERGENCES, "Fixed by reporting what could not be
        // read"). So the invariant is not "no row is Unknown" — that is
        // stronger than true, and a GitHub runner disproved it after this
        // container and earlier runners had all agreed — but that an Unknown
        // row is *only ever* one that failed to stat, carrying none of the
        // cells a stat would have filled. A typing gap that produced Unknown
        // alongside a device and node would be a real bug, and this catches it.
        for f in files.iter().filter(|f| f.file_type == FileType::Unknown) {
            assert!(
                f.device.is_none() && f.node.is_none() && f.links.is_none(),
                "Unknown must mean the stat failed, not a typing gap: {f:?}"
            );
        }
    }

    fn self_pid() -> u32 {
        std::fs::read_to_string("/proc/self/stat")
            .expect("/proc/self/stat readable")
            .split(' ')
            .next()
            .and_then(|s| s.parse().ok())
            .expect("pid parses")
    }

    #[test]
    fn a_link_that_is_no_path_is_named_up_to_its_first_colon() {
        // `getlinksrc()` (`dproc.c:602-609`) cuts every link text that does
        // not open with `/` at its first `:`, and `process_proc_node()`
        // names the row by what is left (`dnode.c:851-852`). The C prints
        // `pipe` for a pipe (the inode is already NODE), found by the first
        // C-vs-Rust differential fixture, which showed `pipe:[12047]`; and
        // `net`, `mnt`… for a namespace file, where lsof-rs had printed
        // `net:[4026531833]` (measured against the C on `3</proc/self/ns/net`).
        let none = FdInfo::default();
        for node in [LinkNode::Regular, LinkNode::Other, LinkNode::Anon] {
            assert_eq!(name_for_target("/etc/passwd", &none, node), "/etc/passwd");
            // A path is whole, whatever it holds.
            assert_eq!(
                name_for_target("/a:b (deleted)", &none, node),
                "/a:b (deleted)"
            );
            assert_eq!(name_for_target("nocolon", &none, node), "nocolon");
            assert_eq!(name_for_target("", &none, node), "");
        }
        for node in [LinkNode::Regular, LinkNode::Other] {
            assert_eq!(name_for_target("pipe:[12047]", &none, node), "pipe");
            for ns in [
                "net",
                "mnt",
                "pid",
                "uts",
                "ipc",
                "user",
                "cgroup",
                "time",
                "pid_for_children",
                "time_for_children",
            ] {
                let link = format!("{ns}:[4026531833]");
                assert_eq!(name_for_target(&link, &none, node), ns, "{link}");
            }
            // A socket no `stat` said is one (`socket (stat: …)`).
            assert_eq!(name_for_target("socket:[99]", &none, node), "socket");
            // The first colon, wherever it is and whatever follows it.
            assert_eq!(name_for_target("pipe:[unterminated", &none, node), "pipe");
            assert_eq!(name_for_target("a:b:c", &none, node), "a");
            assert_eq!(name_for_target(":x", &none, node), "");
            assert_eq!(name_for_target("x:", &none, node), "x");
            // An anonymous inode's link the `stat` did not type as one (a
            // failed `stat`, a FIFO's): its source, never its kind.
            assert_eq!(
                name_for_target("anon_inode:[eventfd]", &none, node),
                "anon_inode"
            );
        }
    }

    #[test]
    fn a_pidfd_linux_6_9_names_pidfd_is_named_by_its_pid() {
        // Linux 6.9 named a pidfd `pidfd:[INODE]`, a regular file on pidfs,
        // by the C's comment (lsof issue 317). The kernel this was written
        // on, 6.18, says `anon_inode:[pidfd]`, so this is from the C's
        // source alone:
        // `getlinksrc()` leaves `pidfd`, and `process_id()` then names the
        // row `[pidfd:PID]` from fdinfo's `Pid:` (`dproc.c:1250-1254,
        // 1320-1328`). There is no test of the pid in that branch: a
        // process that has been reaped, `Pid:\t-1`, is `[pidfd:-1]`, where
        // an `anon_inode:[pidfd]` keeps its bare kind.
        let live = fdinfo(
            "pos:\t0\nflags:\t02000002\nmnt_id:\t16\nino:\t99\nPid:\t4242\nNSpid:\t4242\n",
            "pidfd:[99]",
        );
        let reaped = fdinfo(
            "pos:\t0\nflags:\t02000002\nPid:\t-1\nNSpid:\t-1\n",
            "pidfd:[99]",
        );
        let none = FdInfo::default();
        let reg = LinkNode::Regular;
        assert_eq!(name_for_target("pidfd:[99]", &live, reg), "[pidfd:4242]");
        assert_eq!(name_for_target("pidfd:[99]", &reaped, reg), "[pidfd:-1]");
        assert_eq!(name_for_target("pidfd:[99]", &none, reg), "[pidfd:-1]");
        // Only that source, only with something after the colon
        // (`rest && *rest`), and only where the node stayed `N_REGLR`.
        assert_eq!(name_for_target("pidfd:", &live, reg), "pidfd");
        assert_eq!(name_for_target("pidfd", &live, reg), "pidfd");
        assert_eq!(name_for_target("pidfdx:[99]", &live, reg), "pidfdx");
        assert_eq!(name_for_target("xpidfd:[99]", &live, reg), "xpidfd");
        assert_eq!(
            name_for_target("pidfd:[99]", &live, LinkNode::Other),
            "pidfd"
        );
        assert_eq!(name_for_target("pidfd:[99]", &live, LinkNode::Anon), "[99]");
        assert_eq!(name_for_target("/pidfd:[99]", &live, reg), "/pidfd:[99]");
    }

    #[test]
    fn anon_inode_kinds_are_named_the_way_the_c_names_them() {
        // The kernel writes `anon_inode:<kind>`; lsof drops the prefix and
        // prints the kind, substituting an identity from fdinfo for the three
        // kinds that have one. Every string here was read off the real C.
        let none = FdInfo::default();
        let anon = LinkNode::Anon;
        assert_eq!(
            name_for_target("anon_inode:inotify", &none, anon),
            "inotify"
        );
        // Exactly one prefix is dropped: the kind is everything after the
        // FIRST colon, as it is in the C. Found by the proc_fdinfo fuzz target
        // on CI, whose assertion had been the stronger "never starts with
        // anon_inode:" — wrong, not the parser.
        assert_eq!(
            name_for_target("anon_inode:anon_inode:3", &none, anon),
            "anon_inode:3"
        );
        assert_eq!(
            name_for_target("anon_inode:[timerfd]", &none, anon),
            "[timerfd]"
        );
        // No kind at all (`rest && *rest`): the source stays the name.
        assert_eq!(name_for_target("anon_inode:", &none, anon), "anon_inode");
        // A pseudoterminal master's slave index (DIVERGENCES 56), as the C's
        // `int`: past it, none.
        let tty = |s: &str| fdinfo(s, "/dev/ptmx").tty_index;
        assert_eq!(tty("pos:\t0\nflags:\t0102002\ntty-index:\t3\n"), Some(3));
        assert_eq!(tty("tty-index:\t2147483647\n"), Some(i32::MAX as u32));
        assert_eq!(tty("tty-index:\t2147483648\n"), None);
        assert_eq!(tty("tty-index:\t-1\n"), None);
        assert_eq!(tty("tty-index:\tx\n"), None);
        assert_eq!(tty("pos:\t0\n"), None);
        // eventfd: the *id*, not the counter and not the fd number.
        let ev = fdinfo(
            "pos:\t0\neventfd-count:\t7\neventfd-id: 6\n",
            "anon_inode:[eventfd]",
        );
        assert_eq!(
            name_for_target("anon_inode:[eventfd]", &ev, anon),
            "[eventfd:6]"
        );
        // pidfd: the process it refers to.
        let pf = fdinfo("pos:\t0\nPid:\t4242\nNSpid:\t4242\n", PIDFD);
        assert_eq!(
            name_for_target("anon_inode:[pidfd]", &pf, anon),
            "[pidfd:4242]"
        );
        // A pid of 0 is a pid to the C (a process no pid names in lsof's
        // PID namespace).
        let zero = fdinfo("Pid:\t0\n", PIDFD);
        assert_eq!(
            name_for_target("anon_inode:[pidfd]", &zero, anon),
            "[pidfd:0]"
        );
        // eventpoll: the watched fds, ascending, however fdinfo ordered them.
        let ep = fdinfo(
            "pos:\t0\ntfd:        6 events: 1f data: 0 pos:0 ino:1 sdev:9\n\
             tfd:        4 events: 1f data: 0 pos:0 ino:2 sdev:9\n",
            EPOLL,
        );
        assert_eq!(
            name_for_target("anon_inode:[eventpoll]", &ep, anon),
            "[eventpoll:4,6]"
        );
        // An eventpoll watching nothing keeps the bare kind, as the C does
        // (it substitutes only when tfd_count > 0).
        assert_eq!(
            name_for_target("anon_inode:[eventpoll]", &none, anon),
            "[eventpoll]"
        );
        // The identities belong to their kinds alone.
        assert_eq!(
            name_for_target("anon_inode:[eventfd]", &pf, anon),
            "[eventfd]"
        );
        assert_eq!(name_for_target("anon_inode:[pidfd]", &ev, anon), "[pidfd]");
        assert_eq!(
            name_for_target("anon_inode:[eventpoll]", &ev, anon),
            "[eventpoll]"
        );
    }

    #[test]
    fn a_reaped_pidfd_keeps_its_bare_kind() {
        // A supervisor that keeps a pidfd after `waitpid()`: the kernel then
        // writes `Pid:\t-1`. The C's `strtoul()` makes that `ULONG_MAX`, the
        // line is skipped, `fi.pid` stays -1 and nothing is put in
        // (`dproc.c:528-538, 1292-1295`): `[pidfd]`, measured, where lsof-rs
        // printed `[pidfd:-1]`.
        let reaped = fdinfo(
            "pos:\t0\nflags:\t02000002\nmnt_id:\t16\nino:\t155562\nPid:\t-1\nNSpid:\t-1\n",
            PIDFD,
        );
        assert_eq!(reaped.pidfd_pid, None);
        assert_eq!(
            name_for_target("anon_inode:[pidfd]", &reaped, LinkNode::Anon),
            "[pidfd]"
        );
        // And every other number an `int` cannot hold as a pid: `val =
        // (int)ul; if (val < 0) val = -1`.
        for no in [
            "-2",
            "2147483648",
            "4294967295",
            "-2147483648",
            "18446744073709551614",
        ] {
            assert_eq!(
                fdinfo(&format!("Pid:\t{no}\n"), PIDFD).pidfd_pid,
                None,
                "{no}"
            );
        }
        // The low 32 bits, as the cast keeps them: 2^32 + 7 is pid 7.
        assert_eq!(fdinfo("Pid:\t4294967303\n", PIDFD).pidfd_pid, Some(7));
        assert_eq!(
            fdinfo("Pid:\t2147483647\n", PIDFD).pidfd_pid,
            Some(i32::MAX)
        );
        // A line the C skips changes nothing: the pid an earlier line gave
        // stays; one it reads as no pid replaces it.
        assert_eq!(fdinfo("Pid:\t5\nPid:\t-1\n", PIDFD).pidfd_pid, Some(5));
        assert_eq!(fdinfo("Pid:\t5\nPid:\tx\n", PIDFD).pidfd_pid, Some(5));
        assert_eq!(fdinfo("Pid:\t5\nPid:\t-2\n", PIDFD).pidfd_pid, None);
        // The same rule for an eventfd's id.
        assert_eq!(fdinfo("eventfd-id: -1\n", EVENTFD).eventfd_id, None);
        assert_eq!(fdinfo("eventfd-id: 2147483648\n", EVENTFD).eventfd_id, None);
        assert_eq!(fdinfo("eventfd-id: 0\n", EVENTFD).eventfd_id, Some(0));
    }

    #[test]
    fn an_eventpoll_list_is_marked_once_it_holds_the_cs_32() {
        // The C stores the first 32 `tfd:` lines and writes `...]` when its
        // array is full (`tfd_count == EPOLL_MAX_TFDS`, `dproc.c:556-559,
        // 1895, 1911-1918`): at exactly 32 watched descriptors too, though
        // none was left out. Measured: 31 `…,62,64]`, 32 `…,64,66...]`, 33
        // `…,66,68...]`. lsof-rs had marked the list only past 32.
        let watching = |n: usize| {
            let text: String = (1..=n)
                .rev()
                .map(|fd| {
                    format!("tfd: {fd:8} events:       19 data: {fd:16x}  pos:0 ino:1 sdev:d\n")
                })
                .collect();
            let info = fdinfo(
                &format!("pos:\t0\nflags:\t02\nmnt_id:\t16\nino:\t61\n{text}"),
                EPOLL,
            );
            name_for_target("anon_inode:[eventpoll]", &info, LinkNode::Anon)
        };
        let list = |n: usize| {
            (1..=n)
                .map(|fd| fd.to_string())
                .collect::<Vec<_>>()
                .join(",")
        };
        assert_eq!(watching(1), "[eventpoll:1]");
        assert_eq!(watching(31), format!("[eventpoll:{}]", list(31)));
        assert_eq!(watching(32), format!("[eventpoll:{}...]", list(32)));
        // Past it: the first 32 the file lists (the most recent), sorted.
        let last32 = |n: usize| {
            ((n - 31)..=n)
                .map(|fd| fd.to_string())
                .collect::<Vec<_>>()
                .join(",")
        };
        assert_eq!(watching(33), format!("[eventpoll:{}...]", last32(33)));
        assert_eq!(watching(40), format!("[eventpoll:{}...]", last32(40)));
        let big = fdinfo(
            &(1..=40)
                .map(|n| format!("tfd:  {n} events: 1f data: 0\n"))
                .collect::<String>(),
            EPOLL,
        );
        assert_eq!(big.tfds.len(), 32, "32 kept");
        // A descriptor number an `int` cannot hold is the C's -1, and sorts
        // first; a `-1`, `ULONG_MAX` to `strtoul()`, is a line skipped.
        let odd = fdinfo(
            "tfd: 5 events: 1\ntfd: 4294967295 events: 1\ntfd: 2147483648 events: 1\ntfd: -1 events: 1\n",
            EPOLL,
        );
        assert_eq!(odd.tfds, [-1, -1, 5]);
    }

    // Excluded from the miri job, not from `cargo test`. This test correlates
    // an in-process fd with the kernel's view of it through
    // `/proc/<self>/fdinfo/<fd>`, and miri emulates its own fd table: the
    // number `as_raw_fd()` returns does not name the same file in the host's
    // /proc, so the read describes something else entirely. Same class as
    // miri's `strerror` shim, which forced `errno_text`'s test to be rewritten.
    #[test]
    #[cfg_attr(miri, ignore = "miri's emulated fds do not appear in the host's /proc")]
    fn fdinfo_reports_access_and_the_kernel_file_position() {
        use std::io::Write;
        use std::os::unix::io::AsRawFd;
        // Write five bytes: the kernel's `pos:` for this fd must read 5, and the
        // flags must decode to write-only. Real fdinfo on a real fd — no fixture
        // text — so a format change in the kernel would fail here, not in CI's
        // differential.
        let dir = crate::testdir::TestDir::new("fdinfo");
        let mut f = std::fs::File::create(dir.join("five")).unwrap();
        f.write_all(b"12345").unwrap();
        let info = fdinfo_for(
            &format!("/proc/{}", self_pid()),
            &f.as_raw_fd().to_string(),
            Some(dir.join("five").as_os_str().as_bytes()),
        );
        assert_eq!(info.access(), AccessMode::Write);
        assert_eq!(info.pos, Some(5), "pos: must track the write position");
        drop(f);
    }

    #[test]
    fn pipe_fd_is_a_fifo_named_pipe_with_offset_not_size() {
        use std::os::unix::io::AsRawFd;
        // An anonymous pipe is the exact shape the C showed: FIFO, NAME `pipe`,
        // SIZE/OFF as offset (`0t0`) because a pipe's st_size means nothing.
        let (reader, _writer) = std::io::pipe().expect("pipe(2)");
        let raw = reader.as_raw_fd();
        let link = format!("/proc/self/fd/{raw}");
        let target = std::fs::read_link(&link).unwrap();
        let info = fdinfo_for(
            &format!("/proc/{}", self_pid()),
            &raw.to_string(),
            Some(target.as_os_str().as_bytes()),
        );
        let f = row_all(
            Path::new(&link),
            FdType::Handle(raw as u64),
            &info,
            &SocketTable::default(),
            &net::SockProtoNames::new(false),
            &[],
        )
        .expect("pipe fd is stat-able");
        assert_eq!(f.file_type, FileType::Fifo);
        assert_eq!(f.name, "pipe");
        assert_eq!(f.size, None, "a FIFO has no meaningful size");
        assert_eq!(f.offset, Some(0), "offset is shown instead, as the C does");
        assert_eq!(f.access, AccessMode::Read);
    }

    #[test]
    fn fdinfo_text_is_parsed_defensively() {
        // The pure half of fdinfo_for, over text rather than a live fd.
        let ap = |s: &str| {
            let i = fdinfo(s, "/x");
            (i.access(), i.pos)
        };
        assert_eq!(
            ap("pos:\t5\nflags:\t0100001\n"),
            (AccessMode::Write, Some(5))
        );
        assert_eq!(ap("flags:\t02\n"), (AccessMode::ReadWrite, None));
        assert_eq!(ap("pos:\t12\n"), (AccessMode::Unknown, Some(12)));
        // The link's mode, which the C reads, grants neither read nor write to
        // an O_PATH fd or to access mode 3, and the C prints neither as `u`
        // (DIVERGENCES 44): measured on 012000000, 012200000 and 02100003.
        assert_eq!(ap("flags:\t012000000\n").0, AccessMode::ReadWrite, "O_PATH");
        assert_eq!(
            ap("flags:\t012200000\n").0,
            AccessMode::ReadWrite,
            "O_PATH dir"
        );
        assert_eq!(ap("flags:\t02100003\n").0, AccessMode::ReadWrite, "mode 3");
        assert_eq!(ap("flags:\t02100000\n").0, AccessMode::Read);
        assert_eq!(ap("flags:\t02100001\n").0, AccessMode::Write);
        // Non-octal flags, an absurd pos, junk lines, no newline at all:
        // each degrades to Unknown/None, none may panic.
        assert_eq!(ap("flags:\t9z\n"), (AccessMode::Unknown, None));
        assert_eq!(ap("pos:\t99999999999999999999999\n").1, None);
        assert_eq!(ap(""), (AccessMode::Unknown, None));
        assert_eq!(ap("flags:pos:flags:\u{FFFD}"), (AccessMode::Unknown, None));
        // A repeated line: the last one wins, which is what a real kernel could
        // never produce and a fuzzer always will.
        assert_eq!(ap("pos:\t1\npos:\t2\n").1, Some(2));
        // ...unless the C refuses its number, and then it changes nothing.
        assert_eq!(ap("pos:\t1\npos:\t-1\n").1, Some(1));
        assert_eq!(ap("flags:\t02\nflags:\tx\n").0, AccessMode::ReadWrite);
        // The anon-inode identities degrade the same way.
        assert_eq!(fdinfo("eventfd-id: nope\n", EVENTFD).eventfd_id, None);
        assert_eq!(
            fdinfo("tfd: nope events: 1\n", EPOLL).tfds,
            Vec::<i32>::new()
        );
    }

    #[test]
    fn a_negative_position_is_the_cs_unsigned_one() {
        // `/proc/PID/mem` read above 2^63 (what a debugger leaves at the
        // vsyscall page): the kernel writes `pos:\t-10485760`. The C reads
        // it with `strtoull(…, 0)`, which takes the sign and wraps, and
        // prints it unsigned (`dproc.c:497-507`): measured, OFFSET
        // `0xffffffffff600000`, `-F o` the same, JSON
        // `"offset":"18446744073699065856"`. lsof-rs had read no position
        // at all, and printed none.
        let pos = |s: &str| fdinfo(&format!("pos:\t{s}\nflags:\t0100000\n"), "/x").pos;
        assert_eq!(pos("-10485760"), Some(0xffff_ffff_ff60_0000));
        assert_eq!(pos("-10485760"), Some(18_446_744_073_699_065_856));
        assert_eq!(pos("-140737488355327"), Some(0xffff_8000_0000_0001));
        assert_eq!(pos("-9223372036854775808"), Some(0x8000_0000_0000_0000));
        assert_eq!(pos("9223372036854775807"), Some(i64::MAX as u64));
        assert_eq!(pos("-2"), Some(u64::MAX - 1));
        // `ULLONG_MAX` is the C's "no position": `-1`, and the number itself.
        assert_eq!(pos("-1"), None);
        assert_eq!(pos("18446744073709551615"), None);
        assert_eq!(pos("18446744073709551614"), Some(u64::MAX - 1));
        // Past 64 bits `strtoull()` answers `ULLONG_MAX` too.
        assert_eq!(pos("18446744073709551616"), None);
        assert_eq!(pos("-18446744073709551616"), None);
        assert_eq!(pos("0"), Some(0));
    }

    #[test]
    fn fdinfo_numbers_are_read_as_strtoul_base_0_reads_them() {
        // `strtoul(field, &ep, 0)` with the C's test of it: the whole field,
        // and not `ULONG_MAX` (`dproc.c:492, 503, 529`).
        let ok = |s: &str, n: u64| assert_eq!(c_strtoul(s), Some(n), "{s:?}");
        let no = |s: &str| assert_eq!(c_strtoul(s), None, "{s:?}");
        ok("0", 0);
        ok("12", 12);
        ok("+12", 12);
        // A leading 0 is octal, as the kernel writes `flags:`; `0x` hex.
        ok("0100002", 0o100002);
        ok("010", 8);
        ok("0x10", 16);
        ok("0X1f", 31);
        ok("-0x10", (-16i64) as u64);
        ok("-010", (-8i64) as u64);
        ok("-5", (-5i64) as u64);
        ok("-18446744073709551615", 1);
        ok("18446744073709551614", u64::MAX - 1);
        // White space before the number is `strtoul()`'s to skip.
        ok("\r7", 7);
        ok("\x0b\x0c7", 7);
        // What ends the conversion short of the field's end.
        for junk in [
            "", "-", "+", "x", "12x", "1 2", "08", "0x", "0xg", "0x-1", "--1", "+-1", "1-", "7\r",
            "１２", "0b11", "1e3", "1.0", "0x 1",
        ] {
            no(junk);
        }
        // `ULONG_MAX`, by value or by overflow.
        no("-1");
        no("18446744073709551615");
        no("0xffffffffffffffff");
        no("01777777777777777777777");
        no("18446744073709551616");
        no("99999999999999999999999");
        no("-99999999999999999999999");
        no("0x10000000000000000");
        // The C's `int`: the low 32 bits, and -1 for what is negative there.
        assert_eq!(c_int(0), 0);
        assert_eq!(c_int(2_147_483_647), i32::MAX);
        assert_eq!(c_int(2_147_483_648), -1);
        assert_eq!(c_int(4_294_967_295), -1);
        assert_eq!(c_int(4_294_967_296), 0);
        assert_eq!(c_int(4_294_967_303), 7);
        assert_eq!(c_int(u64::MAX - 1), -1);
        // `flags:` in base 0, kept as the C's `unsigned int`: what the
        // kernel writes is octal by its leading 0.
        let flags = |s: &str| fdinfo(&format!("flags:\t{s}\n"), "/x").flags;
        assert_eq!(flags("0100002"), Some(0o100002));
        assert_eq!(flags("02"), Some(2));
        assert_eq!(flags("0x8002"), Some(0x8002));
        assert_eq!(flags("32770"), Some(32770));
        assert_eq!(flags("040000000002"), Some(2), "the low 32 bits");
        assert_eq!(flags("-1"), None);
        assert_eq!(flags("09"), None);
        // A line is its fields, cut at blanks and tabs (`get_fields()`): the
        // first must be the name whole, the second is the number, and what
        // follows it is not read.
        let p = |s: &str| fdinfo(s, "/x").pos;
        assert_eq!(p("pos:\t5\n"), Some(5));
        assert_eq!(p("  pos: \t 5 6\n"), Some(5));
        assert_eq!(p("pos:5\n"), None, "one field, `pos:5`");
        assert_eq!(p("xpos:\t5\n"), None);
        assert_eq!(p("pos:x\t5\n"), None);
        assert_eq!(p("pos:\n"), None);
        // '\n' ends a line; a '\r' before it is the number's, and no digit.
        assert_eq!(p("pos:\t5\r\nflags:\t02\n"), None);
        assert_eq!(fdinfo("pos:\t5\r\nflags:\t02\n", "/x").flags, Some(2));
    }

    #[test]
    fn fdinfo_is_asked_for_what_the_link_names() {
        // `fdinfo_mask` (`dproc.c:1229-1253`): flags, pos and tty-index for
        // every descriptor; the rest by what follows the link's colon.
        use want::*;
        let w = |l: &str| fdinfo_wants(Some(l.as_bytes()));
        let every = BASE | TTY_INDEX;
        assert_eq!(fdinfo_wants(None), every, "a link that would not read");
        assert_eq!(w("/dev/ptmx"), every);
        assert_eq!(w("/tmp/a:[pidfd]"), every, "a path has no rest");
        assert_eq!(w("[pidfd]"), every, "no colon, no rest");
        assert_eq!(w("anon_inode:[eventfd]"), every | EVENTFD_ID);
        assert_eq!(w("anon_inode:[eventfoo"), every | EVENTFD_ID, "`[eventf`");
        assert_eq!(w("anon_inode:[eventpoll]"), every | TFD);
        assert_eq!(w("anon_inode:[eventp"), every | TFD, "`[eventp`");
        assert_eq!(w("anon_inode:[event]"), every);
        assert_eq!(w("anon_inode:[event"), every);
        assert_eq!(w("anon_inode:eventfd"), every);
        assert_eq!(w("anon_inode:[pidfd]"), every | PID);
        assert_eq!(w("anon_inode:[perf_event]"), every | PID, "`[p`");
        assert_eq!(w("anon_inode:[p"), every | PID);
        assert_eq!(w("anon_inode:[timerfd]"), every);
        assert_eq!(w("anon_inode:p"), every);
        // Linux 6.9's pidfd, by its source, with anything after the colon.
        assert_eq!(w("pidfd:[42]"), every | PID);
        assert_eq!(w("pidfd:x"), every | PID);
        assert_eq!(w("pidfd:"), every);
        assert_eq!(w("pidfdx:[42]"), every);
        assert_eq!(w("pipe:[42]"), every);
        assert_eq!(w("socket:[42]"), every);
        assert_eq!(w("net:[4026531833]"), every);
    }

    #[test]
    fn fdinfo_lines_the_link_does_not_ask_for_are_not_read() {
        // A line of another kind's: no eventfd id in a pidfd's fdinfo, no
        // pid in an eventfd's, no watched descriptor in either, no pid or id
        // in a file's.
        let pidfd = "pos:\t0\nflags:\t02\nPid:\t7\neventfd-id: 9\ntfd: 4 events: 1\n";
        let i = fdinfo(pidfd, PIDFD);
        assert_eq!(
            (i.pidfd_pid, i.eventfd_id, i.tfds.len()),
            (Some(7), None, 0)
        );
        let i = fdinfo(pidfd, EVENTFD);
        assert_eq!(
            (i.pidfd_pid, i.eventfd_id, i.tfds.len()),
            (None, Some(9), 0)
        );
        let i = fdinfo(pidfd, EPOLL);
        assert_eq!((i.pidfd_pid, i.eventfd_id, i.tfds.len()), (None, None, 1));
        let i = fdinfo(pidfd, "/tmp/f");
        assert_eq!((i.pidfd_pid, i.eventfd_id, i.tfds.len()), (None, None, 0));
        assert_eq!((i.pos, i.flags), (Some(0), Some(2)));
        // `[perf_event]` is asked for a pid too (`rest[1] == 'p'`); one its
        // fdinfo never has.
        assert_eq!(
            fdinfo("Pid:\t5\n", "anon_inode:[perf_event]").pidfd_pid,
            Some(5)
        );
    }

    #[test]
    fn fdinfo_is_read_until_every_line_asked_for_is_found() {
        // `if ((rv |= …) == msk) break;` (`dproc.c:494-506, 563-573`). A
        // pseudoterminal master's fdinfo ends in `tty-index:`, the last line
        // it is asked for; what follows it is not read. Measured on a forged
        // fdinfo, bind-mounted: the C keeps `0t0` and `u` where lsof-rs had
        // read the later `0t9` and `r`.
        let i = fdinfo(
            "pos:\t0\nflags:\t0102002\nmnt_id:\t25\nino:\t2\ntty-index:\t3\nflags:\t00\npos:\t9\n",
            "/dev/ptmx",
        );
        assert_eq!(
            (i.pos, i.flags, i.tty_index),
            (Some(0), Some(0o102002), Some(3))
        );
        // Found first, the later `tty-index:` is not read: measured, the C
        // then finds no `/dev/pts/7` to make the end of.
        let i = fdinfo(
            "tty-index:\t7\npos:\t0\nflags:\t02\nmnt_id:\t25\ntty-index:\t3\n",
            "/dev/ptmx",
        );
        assert_eq!(i.tty_index, Some(7));
        // A line the C refuses is not found, and the read goes on.
        let i = fdinfo("pos:\t0\nflags:\t02\ntty-index:\tx\npos:\t4\n", "/dev/ptmx");
        assert_eq!((i.pos, i.tty_index), (Some(4), None));
        // A file's fdinfo has no `tty-index:`: every line is read, and a
        // later one wins.
        assert_eq!(fdinfo("pos:\t1\nflags:\t02\npos:\t2\n", "/f").pos, Some(2));
        // A pidfd's has no `tty-index:` either.
        assert_eq!(
            fdinfo("Pid:\t5\npos:\t0\nflags:\t02\nPid:\t6\n", PIDFD).pidfd_pid,
            Some(6)
        );
        // With every line it is asked for, it stops after the last.
        assert_eq!(
            fdinfo(
                "tty-index:\t1\nPid:\t5\npos:\t0\nflags:\t02\nPid:\t6\n",
                PIDFD
            )
            .pidfd_pid,
            Some(5)
        );
    }

    #[test]
    fn an_eventpolls_fdinfo_ends_at_the_first_line_after_its_tfds() {
        // "we can assume tfd lines are continuous": a line asked for that is
        // not a `tfd:`, once one has been read, is read and ends the read
        // (`dproc.c:563-573`). `flags:` and `pos:` do not end it.
        let tfds = "pos:\t0\nflags:\t02\ntfd: 5 events: 1\n";
        let i = fdinfo(
            &format!("{tfds}tty-index:\t4\npos:\t9\ntfd: 6 events: 1\n"),
            EPOLL,
        );
        assert_eq!(
            (i.pos, i.tty_index, i.tfds.clone()),
            (Some(0), Some(4), vec![5])
        );
        let i = fdinfo(&format!("{tfds}pos:\t9\ntfd: 6 events: 1\n"), EPOLL);
        assert_eq!((i.pos, i.tfds.clone()), (Some(9), vec![5, 6]));
        // Whether or not that line completes what was asked for: here no
        // `pos:` or `flags:` came first, and the read still ends.
        let i = fdinfo(
            "tfd: 5 events: 1\ntty-index:\t4\npos:\t9\ntfd: 6 events: 1\n",
            EPOLL,
        );
        assert_eq!(
            (i.pos, i.tty_index, i.tfds.clone()),
            (None, Some(4), vec![5])
        );
        // A refused `tty-index:` is no line found.
        let i = fdinfo(&format!("{tfds}tty-index:\tx\ntfd: 6 events: 1\n"), EPOLL);
        assert_eq!(i.tfds, [5, 6]);
        // A `tfd:` ends it only when every line asked for is in and the 32
        // are kept: a `tty-index:` before 32 `tfd:`s.
        let many: String = (1..=40).map(|n| format!("tfd: {n} events: 1\n")).collect();
        let i = fdinfo(
            &format!("tty-index:\t1\npos:\t0\nflags:\t02\n{many}pos:\t9\n"),
            EPOLL,
        );
        assert_eq!((i.pos, i.tfds.len()), (Some(0), 32));
        assert_eq!(i.tfds.last(), Some(&32), "the first 32 the file lists");
        // Without one, all 40 are read (32 kept) and the `pos:` after them.
        let i = fdinfo(&format!("pos:\t0\nflags:\t02\n{many}pos:\t9\n"), EPOLL);
        assert_eq!((i.pos, i.tfds.len()), (Some(9), 32));
    }
    #[test]
    fn an_exempt_match_is_a_plain_prefix_and_never_a_socket() {
        let root = minus(&["/"]);
        let shm = minus(&["/dev/shm"]);
        let m = |path: &[u8], ex: &[ExemptFs]| {
            exempt_match(path, ex).map(|e| e.path.to_str().unwrap().to_string())
        };
        let some = |s: &str| Some(s.to_string());

        assert_eq!(m(b"/usr/bin/python3", &root), some("/"));
        assert_eq!(m(b"/", &root), some("/"));
        assert_eq!(m(b"/dev/shm/x", &shm), some("/dev/shm"));
        assert_eq!(m(b"/dev/shm", &shm), some("/dev/shm"));
        // A plain prefix, as the C's `isefsys()` compares: measured, `-e W/m`
        // exempts `W/mx/f`. (The CLI has trimmed `-e /dev/shm/` to this.)
        assert_eq!(m(b"/dev/shmx", &shm), some("/dev/shm"));
        assert_eq!(m(b"/dev/sh", &shm), None);
        assert_eq!(m(b"/usr/bin/python3", &shm), None);
        // Bytes: a name that is not UTF-8 is under its mount point all the
        // same.
        assert_eq!(m(b"/dev/shm/\xff", &shm), some("/dev/shm"));
        // The C puts each new `-e` at the head of its list: when two cover a
        // file, NAME gives the one named last (`-e / -e /dev`, measured).
        let both = minus(&["/", "/dev"]);
        assert_eq!(m(b"/dev/zero", &both), some("/dev"));
        assert_eq!(m(b"/usr/lib/x", &both), some("/"));

        // The bug the oracle caught: an fd whose target is not a path lives on
        // no file system, and `-e /` must not swallow it. Under `-e /` the C
        // still resolves sockets to their `IPv4 … TCP` rows.
        for target in ["socket:[14197]", "pipe:[99]", "anon_inode:[eventfd]"] {
            assert_eq!(
                exempt_match(target.as_bytes(), &root),
                None,
                "{target} is not a path"
            );
        }
        // NAME says which sign named it, and the path as it was kept.
        let plus = ExemptFs {
            path: "/dev/shm".into(),
            plus: true,
            device: None,
        };
        assert_eq!(exempt_note(&plus), "(+e /dev/shm)");
        assert_eq!(exempt_note(&shm[0]), "(-e /dev/shm)");
    }

    #[test]
    fn the_unkn_type_code_names_the_fd_kind() {
        // Measured: an exempted numeric fd is UNKNfd, the cwd UNKNcwd, the
        // executable UNKNtxt.
        assert_eq!(unkn_suffix(&FdType::Handle(3)), "fd");
        assert_eq!(unkn_suffix(&FdType::Cwd), "cwd");
        assert_eq!(unkn_suffix(&FdType::Root), "rtd");
        assert_eq!(unkn_suffix(&FdType::Txt), "txt");
        assert_eq!(unkn_suffix(&FdType::Mem), "mem");
        assert_eq!(unkn_suffix(&FdType::Deleted), "del");
    }
    /// A `/proc/<pid>`-shaped directory built from ordinary files, so the
    /// rows for what cannot be read are pinned without needing a process that
    /// cannot be read: `readlink` on a regular file fails (`EINVAL`), on a
    /// missing entry fails (`ENOENT`), and a link to nowhere reads but will
    /// not `stat`. The differential covers the real thing — a process made
    /// unreadable with `PR_SET_DUMPABLE` — on the paths a host can reach.
    ///
    /// A fresh private directory ([`crate::testdir::TestDir`]), under the
    /// canonical temp directory: the `-e` tests compare a walk through the
    /// kernel's spelling with a prefix, and a symlinked TMPDIR (macOS) made
    /// the two differ. Removed when dropped.
    fn fake_proc(tag: &str) -> crate::testdir::TestDir {
        crate::testdir::TestDir::new(&format!("unreadable-{tag}"))
    }

    fn walk(
        base: &Path,
        uid: Option<u32>,
        omit_unreadable: bool,
        sockets_only: bool,
    ) -> Vec<OpenFile> {
        let locks = crate::locks::LockTable::default();
        for_proc_dir(
            base.to_str().unwrap(),
            0,
            uid,
            &GatherCtx {
                socks: &SocketTable::default(),
                locks: &locks,
                ns: &net::SockProtoNames::new(false),
                exempt: &[],
                sockets_only,
                omit_unreadable,
                bound_paths: false,
                mnt_ns: None,
                helpers: &crate::safefs::HelperFds::default(),
                mqueue_device: None,
                fs: None,
                nfs_mounts: &[],
                unix_stage: None,
            },
        )
    }

    fn why(errno: i32) -> String {
        // The C library's text, computed the way the rows compute it, so the
        // expectation holds under miri's strerror too.
        errno_text(&std::io::Error::from_raw_os_error(errno))
    }

    const ENOENT: i32 = 2;
    const EINVAL: i32 = 22;

    #[test]
    fn a_file_that_cannot_be_read_is_a_row_that_says_why() {
        // Measured, run as a user who cannot read the process:
        //   python3 478 root  cwd  unknown   /proc/478/cwd (readlink: Permission denied)
        //   python3 478 root NOFD     0000   /proc/478/fd (opendir: Permission denied)
        // lsof-rs printed one bare `unk unknown` line for such a process.
        let dir = fake_proc("rows");
        std::fs::write(dir.join("cwd"), b"not a link").unwrap(); // EINVAL
        std::os::unix::fs::symlink("/", dir.join("root")).unwrap(); // readable
        let base = dir.to_str().unwrap();
        let rows = walk(&dir, Some(1000), false, false);
        let cells: Vec<(String, String, String)> = rows
            .iter()
            .map(|f| (f.fd.code(), f.file_type.code(), f.name.clone()))
            .collect();
        assert_eq!(
            cells,
            [
                (
                    "cwd".into(),
                    "unknown".into(),
                    format!("{base}/cwd (readlink: {})", why(EINVAL))
                ),
                ("rtd".into(), "DIR".into(), "/".into()),
                (
                    "txt".into(),
                    "unknown".into(),
                    format!("{base}/exe (readlink: {})", why(ENOENT))
                ),
                (
                    "NOFD".into(),
                    "0000".into(),
                    format!("{base}/fd (opendir: {})", why(ENOENT))
                ),
            ]
        );
        for f in rows.iter().filter(|f| f.file_type != FileType::Dir) {
            assert!(
                f.device.is_none() && f.size.is_none() && f.node.is_none() && f.offset.is_none(),
                "nothing was examined, so nothing is shown: {f:?}"
            );
            assert_eq!(f.access, AccessMode::Unknown);
        }
        // `-F` writes no `t` for the NOFD row, and a `t` for the others.
        assert!(!rows[3].file_type.has_code() && rows[0].file_type.has_code());
    }

    #[test]
    fn a_root_process_missing_its_executable_is_named_without_a_reason() {
        // The C's `(errno != ENOENT) || uid`: a kernel thread has no
        // executable, and `kthreadd 2 root txt unknown /proc/2/exe` says so
        // without a reason. Any other failure, or any other owner, gets one.
        let dir = fake_proc("kthread");
        std::os::unix::fs::symlink("/", dir.join("cwd")).unwrap();
        std::os::unix::fs::symlink("/", dir.join("root")).unwrap();
        std::fs::create_dir(dir.join("fd")).unwrap();
        let base = dir.to_str().unwrap();
        let txt = |uid| {
            walk(&dir, uid, false, false)
                .into_iter()
                .find(|f| f.fd == FdType::Txt)
                .expect("a txt row")
                .name
        };
        assert_eq!(txt(Some(0)), format!("{base}/exe"));
        assert_eq!(
            txt(Some(1000)),
            format!("{base}/exe (readlink: {})", why(ENOENT))
        );
        assert_eq!(txt(None), format!("{base}/exe (readlink: {})", why(ENOENT)));
        // Not ENOENT: a root process still gets the reason.
        std::fs::write(dir.join("exe"), b"x").unwrap();
        assert_eq!(
            txt(Some(0)),
            format!("{base}/exe (readlink: {})", why(EINVAL))
        );
    }

    #[test]
    fn an_fd_that_cannot_be_read_is_a_row_under_its_number() {
        // What root sees of a process in another user namespace here: the fd
        // directory lists, every link refuses. `3 unknown /proc/1/fd/3
        // (readlink: Permission denied)`.
        let dir = fake_proc("fds");
        std::fs::create_dir(dir.join("fd")).unwrap();
        std::fs::write(dir.join("fd").join("3"), b"x").unwrap();
        std::fs::write(dir.join("fd").join("junk"), b"x").unwrap();
        let base = dir.to_str().unwrap();
        let rows = walk(&dir, Some(1000), false, false);
        let fd3 = rows
            .iter()
            .find(|f| f.fd == FdType::Handle(3))
            .expect("fd 3");
        assert_eq!(fd3.name, format!("{base}/fd/3 (readlink: {})", why(EINVAL)));
        assert_eq!(fd3.file_type, FileType::Unknown);
        assert!(
            rows.iter().all(|f| f.fd != FdType::NoFd),
            "the directory opened"
        );
    }

    #[test]
    fn the_walk_reads_fdinfo_for_what_the_link_names() {
        // The link is read before fdinfo, as the C reads it, since which
        // lines are read depends on it (`dproc.c:1229-1253`): Linux 6.9's
        // `pidfd:[N]` is asked for its `Pid:`, a path is not. Here each link
        // is relative, to a regular file of that name beside it.
        let dir = fake_proc("wants");
        let fd = dir.join("fd");
        std::fs::create_dir(&fd).unwrap();
        std::fs::create_dir(dir.join("fdinfo")).unwrap();
        std::fs::write(fd.join("pidfd:[42]"), b"x").unwrap();
        std::fs::write(fd.join("plain"), b"x").unwrap();
        std::os::unix::fs::symlink("pidfd:[42]", fd.join("3")).unwrap();
        std::os::unix::fs::symlink("plain", fd.join("4")).unwrap();
        for n in ["3", "4"] {
            std::fs::write(
                dir.join("fdinfo").join(n),
                b"pos:\t7\nflags:\t02\nmnt_id:\t1\nPid:\t77\n",
            )
            .unwrap();
        }
        let rows = walk(&dir, Some(0), false, false);
        let at = |n: u64| rows.iter().find(|f| f.fd == FdType::Handle(n)).unwrap();
        assert_eq!(at(3).name, "[pidfd:77]", "{rows:?}");
        assert_eq!(at(3).offset, Some(7));
        assert_eq!(at(4).name, "plain");
    }

    #[test]
    fn an_fd_whose_link_will_not_read_has_no_access_letter() {
        // A file opened at a path of 4096 bytes or more: `readlink` of its
        // fd link is `ENAMETOOLONG` though fdinfo reads. The C made no
        // `lstat` of a link it could not read (`ls = 0`,
        // `dproc.c:1159-1170`), and the access letter is that `lstat`'s
        // (`dnode.c:679-686`); fdinfo still gives the offset and the flags
        // (`dproc.c:1254-1277`). Measured: `3  unknown 0t0 /proc/P/fd/3
        // (readlink: File name too long)`, `-F a` `a `, where lsof-rs
        // printed `3u` and `au`. Here the link is a regular file, whose
        // `readlink` fails (`EINVAL`) beside an fdinfo that reads.
        let dir = fake_proc("noletter");
        std::fs::create_dir(dir.join("fd")).unwrap();
        std::fs::create_dir(dir.join("fdinfo")).unwrap();
        std::fs::write(dir.join("fd").join("3"), b"x").unwrap();
        std::fs::write(dir.join("fdinfo").join("3"), "pos:\t7\nflags:\t0100002\n").unwrap();
        let base = dir.to_str().unwrap();
        let rows = walk(&dir, Some(1000), false, false);
        let fd3 = rows
            .iter()
            .find(|f| f.fd == FdType::Handle(3))
            .expect("fd 3");
        assert_eq!(fd3.name, format!("{base}/fd/3 (readlink: {})", why(EINVAL)));
        assert_eq!(fd3.access, AccessMode::Unknown, "no `lstat`, no letter");
        assert_eq!(
            (fd3.offset, fd3.file_flags),
            (Some(7), Some(0o100002)),
            "fdinfo's offset and flags stay"
        );
        // The control: fdinfo's flags do give the letter of a link that reads.
        std::os::unix::fs::symlink("/dev/null", dir.join("fd").join("4")).unwrap();
        std::fs::write(dir.join("fdinfo").join("4"), "pos:\t0\nflags:\t0100002\n").unwrap();
        let rows = walk(&dir, Some(1000), false, false);
        let fd4 = rows
            .iter()
            .find(|f| f.fd == FdType::Handle(4))
            .expect("fd 4");
        assert_eq!(fd4.access, AccessMode::ReadWrite);
    }

    #[test]
    #[cfg_attr(miri, ignore = "miri's emulated fds do not appear in the host's /proc")]
    fn a_namespace_file_is_named_by_its_kind() {
        // What a container runtime, `ip netns` and `setns()` callers hold: an
        // fd on `/proc/PID/ns/net`, whose link reads `net:[4026531833]`. The
        // C cuts it at the colon (`getlinksrc()`), so the row is `REG … NODE
        // 4026531833 NAME net` (measured); lsof-rs printed the link whole.
        use std::os::fd::AsRawFd;
        for kind in ["net", "mnt", "uts", "ipc", "pid", "user"] {
            let Ok(held) = std::fs::File::open(format!("/proc/self/ns/{kind}")) else {
                continue;
            };
            let link = std::path::PathBuf::from(format!("/proc/self/fd/{}", held.as_raw_fd()));
            let text = std::fs::read_link(&link).unwrap();
            let text = text.to_str().unwrap();
            let md = std::fs::metadata(&link).unwrap();
            assert_eq!(
                text,
                format!("{kind}:[{}]", md.ino()),
                "the link the kernel writes"
            );
            let f = row_all(
                &link,
                FdType::Handle(3),
                &FdInfo::default(),
                &SocketTable::default(),
                &net::SockProtoNames::new(false),
                &[],
            )
            .expect("a row");
            assert_eq!(f.name, kind);
            assert_eq!(f.file_type, FileType::Regular, "{f:?}");
            assert_eq!(f.node.as_deref(), Some(md.ino().to_string().as_str()));
            // The same link as a cwd would be named the same way.
            let c = row_all(
                &link,
                FdType::Cwd,
                &FdInfo::default(),
                &SocketTable::default(),
                &net::SockProtoNames::new(false),
                &[],
            )
            .expect("a row");
            assert_eq!(c.name, kind);
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "miri's emulated fds do not appear in the host's /proc")]
    fn an_anonymous_inode_is_one_by_its_stat_and_its_source() {
        // `N_ANON_INODE` is a `stat` with no file type at all of a link
        // whose source is `anon_inode` (`dnode.c:706-709`), and only then is
        // the kind the name. An eventfd is one; the same link text over a
        // file that has a type is that type, named `anon_inode`, and one
        // that cannot be `stat`ed is `unknown`, named `anon_inode` too.
        use std::os::fd::AsRawFd;
        let (r, _w) = std::io::pipe().expect("pipe(2)");
        let link = std::path::PathBuf::from(format!("/proc/self/fd/{}", r.as_raw_fd()));
        let socks = SocketTable::default();
        let locks = crate::locks::LockTable::default();
        let ns = net::SockProtoNames::new(false);
        let helpers = crate::safefs::HelperFds::default();
        let ctx = GatherCtx {
            socks: &socks,
            locks: &locks,
            ns: &ns,
            exempt: &[],
            sockets_only: false,
            omit_unreadable: false,
            bound_paths: false,
            mnt_ns: None,
            helpers: &helpers,
            mqueue_device: None,
            fs: None,
            nfs_mounts: &[],
            unix_stage: None,
        };
        let info = fdinfo("pos:\t0\nflags:\t02\neventfd-id: 6\n", EVENTFD);
        // A FIFO behind the link text of an eventfd: typed by its `stat`.
        let f = row(
            &link,
            "anon_inode:[eventfd]".into(),
            FdType::Handle(3),
            &info,
            &ctx,
        )
        .unwrap();
        assert_eq!(
            (f.file_type.clone(), f.name.as_str()),
            (FileType::Fifo, "anon_inode"),
            "{f:?}"
        );
        // A regular file behind it.
        let dir = fake_proc("anon");
        let file = dir.join("plain");
        std::fs::write(&file, b"x").unwrap();
        let f = row(
            &file,
            "anon_inode:[eventfd]".into(),
            FdType::Handle(3),
            &info,
            &ctx,
        )
        .unwrap();
        assert_eq!(
            (f.file_type.clone(), f.name.as_str()),
            (FileType::Regular, "anon_inode"),
            "{f:?}"
        );
        // Nothing behind it: the `stat` fails, and says so.
        let gone = dir.join("gone");
        let f = row(
            &gone,
            "anon_inode:[eventfd]".into(),
            FdType::Handle(3),
            &info,
            &ctx,
        )
        .unwrap();
        assert_eq!(f.file_type, FileType::Unknown);
        assert_eq!(f.name, format!("anon_inode (stat: {})", why(ENOENT)));
        // And Linux 6.9's pidfd, a regular file: named by its pid, on a
        // numbered descriptor alone.
        let pid = fdinfo("pos:\t0\nflags:\t02\nPid:\t77\n", "pidfd:[42]");
        let f = row(&file, "pidfd:[42]".into(), FdType::Handle(3), &pid, &ctx).unwrap();
        assert_eq!(
            (f.file_type.clone(), f.name.as_str()),
            (FileType::Regular, "[pidfd:77]"),
            "{f:?}"
        );
        let f = row(&gone, "pidfd:[42]".into(), FdType::Handle(3), &pid, &ctx).unwrap();
        assert_eq!(f.name, format!("[pidfd:77] (stat: {})", why(ENOENT)));
        let f = row(&link, "pidfd:[42]".into(), FdType::Handle(3), &pid, &ctx).unwrap();
        assert_eq!(
            (f.file_type.clone(), f.name.as_str()),
            (FileType::Fifo, "pidfd"),
            "a FIFO is no N_REGLR"
        );
        let f = row(&file, "pidfd:[42]".into(), FdType::Cwd, &pid, &ctx).unwrap();
        assert_eq!(f.name, "pidfd", "the C asks a cwd's link for no rest");
    }

    #[test]
    fn no_socket_row_carries_a_lock() {
        // `process_proc_node()` hands a socket to `process_proc_sock()` and
        // returns before `check_lock()` (`dnode.c:702-705, 765-766`), so no
        // socket row has a lock character, whatever `/proc/locks` lists for
        // its device and inode. The `sock` row of a socket no table names
        // carries sockfs's device, which a `flock()` on the socket is listed
        // under: measured, `3u sock … protocol: TCP` in the C, `3uW` here.
        let mut locks = crate::locks::LockTable::default();
        locks.insert((7, 9, 4242), LockKind::WriteFull);
        let meta = FileStat {
            dev: 9,
            ino: 4242,
            mode: S_IFSOCK | 0o777,
            nlink: 1,
            ..FileStat::default()
        };
        let sock = unidentified_socket(
            &FdType::Handle(3),
            &FdInfo::default(),
            &meta,
            "protocol: TCP".to_string(),
        );
        assert_eq!(
            (sock.fs_device, sock.node.as_deref()),
            (Some(9), Some("4242"))
        );
        assert_eq!(lock_of(&locks, 7, &sock), None, "a `sock` row");
        // The control: any other row on that device and inode has it.
        let file = OpenFile {
            file_type: FileType::Regular,
            ..sock.clone()
        };
        assert_eq!(lock_of(&locks, 7, &file), Some(LockKind::WriteFull));
        assert_eq!(lock_of(&locks, 8, &file), None, "another process's");
        // And every other kind of socket row, were it to carry a device.
        for ty in [
            FileType::Unix,
            FileType::Ipv4,
            FileType::Ipv6,
            FileType::Socket("raw"),
            FileType::Socket("netlink"),
            FileType::Socket("icmp"),
            FileType::Socket("SOCK"),
        ] {
            let row = OpenFile {
                socket: matches!(ty, FileType::Unix | FileType::Ipv4 | FileType::Ipv6).then(|| {
                    Box::new(lsof_core::model::SocketInfo {
                        bound: None,
                        protocol: lsof_core::model::Protocol::Tcp,
                        local: None,
                        remote: None,
                        state: None,
                        tcp: None,
                    })
                }),
                file_type: ty.clone(),
                ..sock.clone()
            };
            assert_eq!(lock_of(&locks, 7, &row), None, "{ty:?}");
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "miri's emulated fds do not appear in the host's /proc")]
    fn the_fd_directory_is_open_while_its_links_are_read() {
        // The C keeps `opendir("/proc/PID/fd")` open across its `readlink`
        // loop (`dproc.c:1141-1341`), so its own listing has `Nr DIR …
        // /proc/PID/fd`. lsof-rs had closed the directory before it read
        // the links, and its own row for that descriptor was `N unknown
        // /proc/PID/fd/N (readlink: No such file or directory)`.
        let pid = self_pid();
        let files = for_pid(
            pid,
            None,
            &GatherCtx {
                socks: &SocketTable::default(),
                locks: &crate::locks::LockTable::default(),
                ns: &net::SockProtoNames::new(false),
                exempt: &[],
                sockets_only: false,
                omit_unreadable: false,
                bound_paths: false,
                mnt_ns: None,
                helpers: &crate::safefs::HelperFds::default(),
                mqueue_device: None,
                fs: None,
                nfs_mounts: &[],
                unix_stage: None,
            },
        );
        let own: Vec<&OpenFile> = files
            .iter()
            .filter(|f| f.name == format!("/proc/{pid}/fd"))
            .collect();
        assert!(
            own.iter()
                .any(|f| f.file_type == FileType::Dir && f.access == AccessMode::Read),
            "the directory being listed is a row of its own: {files:?}"
        );
    }

    #[test]
    fn a_link_that_reads_but_will_not_stat_says_so_in_name() {
        // A dead FUSE mount is the real case: the link names the file, `stat`
        // fails. The C appends `(stat: <reason>)`; lsof-rs had shown the
        // name alone, as though nothing had gone wrong.
        let dir = fake_proc("stat");
        std::os::unix::fs::symlink("/nonexistent/lsof-rs", dir.join("cwd")).unwrap();
        let cwd = walk(&dir, Some(1000), false, false)
            .into_iter()
            .find(|f| f.fd == FdType::Cwd)
            .expect("a cwd row");
        assert_eq!(
            cwd.name,
            format!("/nonexistent/lsof-rs (stat: {})", why(ENOENT))
        );
        assert_eq!(cwd.file_type, FileType::Unknown);
        // Under -w the row stays, without the reason — the C's `!Fwarn`.
        let quiet = walk(&dir, Some(1000), true, false)
            .into_iter()
            .find(|f| f.fd == FdType::Cwd)
            .expect("still a row");
        assert_eq!(quiet.name, "/nonexistent/lsof-rs");
    }

    #[test]
    #[cfg_attr(miri, ignore = "miri supports only AF_INET and AF_INET6 sockets")]
    fn a_socket_no_table_names_has_no_link_count() {
        // The C hands every socket inode to `process_proc_sock()`, which
        // records no link count, so `+L` never selects one and NLINK is blank
        // (DIVERGENCES 42). lsof-rs's fallback row for a socket the tables do
        // not name (on the test host, an AF_VSOCK one) kept the `stat` count,
        // 1. A bound AF_UNIX socket's path stats as a socket too, which
        // reaches the same row without a namespace or a vsock module.
        let dir = fake_proc("sock");
        let sock = dir.join("bound.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let file = dir.join("plain");
        std::fs::write(&file, b"x").unwrap();
        std::fs::create_dir(dir.join("fd")).unwrap();
        std::os::unix::fs::symlink(&sock, dir.join("fd").join("3")).unwrap();
        std::os::unix::fs::symlink(&file, dir.join("cwd")).unwrap();
        let rows = walk(&dir, Some(1000), false, false);
        let s = rows
            .iter()
            .find(|f| f.fd == FdType::Handle(3))
            .expect("a row for fd 3");
        // The socket file reached by its path is the row the C cannot name
        // (DIVERGENCES 126): `sock`, `0t0`, `can't identify protocol`.
        assert_eq!(s.file_type, FileType::Socket("sock"), "{s:?}");
        assert_eq!(s.name, "can't identify protocol", "{s:?}");
        assert_eq!((s.size, s.offset), (None, Some(0)), "{s:?}");
        assert_eq!(s.links, None, "a socket has no link count: {s:?}");
        let cwd = rows
            .iter()
            .find(|f| f.fd == FdType::Cwd)
            .expect("a cwd row");
        assert_eq!(cwd.links, Some(1), "anything else keeps its count: {cwd:?}");
    }

    #[test]
    #[cfg_attr(miri, ignore = "miri supports only AF_INET and AF_INET6 sockets")]
    fn a_socket_file_held_by_path_is_found_by_no_path() {
        // DIVERGENCES 101. An fd whose link is a socket file's path (an
        // `O_PATH` descriptor on it) `stat`s as that file, on the file system
        // holding it. The C hands it to `process_proc_sock()` all the same,
        // which never asks whether a path argument names it, by identity or
        // by file system: `lsof S` lists the socket bound at S and not this
        // fd, and `lsof MNT` does not list it (measured). `-F D` still
        // prints its device.
        let dir = fake_proc("sockfile");
        let sock = dir.join("bound.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        std::fs::create_dir(dir.join("fd")).unwrap();
        std::os::unix::fs::symlink(&sock, dir.join("fd").join("3")).unwrap();
        let md = std::fs::metadata(&sock).unwrap();
        let rows = walk(&dir, Some(1000), false, false);
        let s = rows
            .iter()
            .find(|f| f.fd == FdType::Handle(3))
            .expect("a row for fd 3");
        assert!(s.is_socket(), "{s:?}");
        assert_eq!(
            (s.fs_device, s.node.as_deref()),
            (Some(md.dev()), Some(md.ino().to_string().as_str())),
            "its cells are the socket file's"
        );
        assert_eq!((s.file_id(), s.searched_fs_device()), (None, None), "{s:?}");
    }

    #[test]
    #[cfg_attr(miri, ignore = "miri supports only AF_INET and AF_INET6 sockets")]
    fn a_socket_no_table_lists_is_found_by_no_path() {
        // DIVERGENCES 101. A socket this namespace's tables do not list is a
        // `sock` row named by the kernel (`protocol: TCP`, fixture J; item
        // 22) or, under `-X`, not named at all. It keeps sockfs's device and
        // its inode for `-F D` and `-F i`, which the C never compares: `-x l
        // +d /proc/PID/fd` does not find it (measured). An empty table stands
        // in for the other namespace.
        use std::os::fd::AsRawFd;
        let s = std::os::unix::net::UnixDatagram::unbound().unwrap();
        let link = std::path::PathBuf::from(format!("/proc/self/fd/{}", s.as_raw_fd()));
        let md = std::fs::metadata(&link).unwrap();
        let socks = SocketTable::default();
        let locks = crate::locks::LockTable::default();
        let ns = net::SockProtoNames::new(true);
        let ctx = GatherCtx {
            socks: &socks,
            locks: &locks,
            ns: &ns,
            exempt: &[],
            sockets_only: false,
            omit_unreadable: false,
            bound_paths: false,
            mnt_ns: None,
            helpers: &crate::safefs::HelperFds::default(),
            mqueue_device: None,
            fs: None,
            nfs_mounts: &[],
            unix_stage: None,
        };
        let f = socket_row(
            md.ino(),
            &FdType::Handle(3),
            &FdInfo::default(),
            Some(&FileStat::from(&md)),
            Some(&link),
            &ctx,
        )
        .expect("`-X` names it");
        assert_eq!(f.file_type.code(), "sock");
        assert_eq!(f.name, "can't identify protocol (-X specified)");
        assert_eq!(f.fs_device, Some(md.dev()), "`-F D` prints its device");
        assert!(f.is_socket(), "{f:?}");
        assert_eq!((f.file_id(), f.searched_fs_device()), (None, None), "{f:?}");
        // Without `-X` the kernel names it, as the C's `getxattr()` does.
        let ns = net::SockProtoNames::new(false);
        let ctx = GatherCtx { ns: &ns, ..ctx };
        let named = |link| {
            socket_row(
                md.ino(),
                &FdType::Handle(3),
                &FdInfo::default(),
                Some(&FileStat::from(&md)),
                link,
                &ctx,
            )
        };
        let f = named(Some(&link)).expect("named");
        assert_eq!((f.name.as_str(), f.offset), ("protocol: UNIX", Some(0)));
        // A mapping has no link to ask, and leaves its row to its caller.
        assert!(named(None).is_none());
    }

    /// `-E`'s question is asked at the first socket the C takes past the
    /// tables it reads before `/proc/net/unix`, and once: a raw socket asks
    /// nothing, any other socket asks (DIVERGENCES 56).
    #[cfg(not(miri))]
    #[test]
    fn the_unix_question_is_asked_at_the_first_socket_past_the_early_tables() {
        let mut socks = SocketTable::default();
        socks.parse_raw(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n\
  85: 00000000:0001 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 71 2 00000000400092a3 0\n",
            false,
        );
        let said = std::cell::RefCell::new(Vec::new());
        let say = |l: &str| said.borrow_mut().push(l.to_string());
        let stage = UnixStage::new(&socks, &say);
        stage.reach(71);
        assert!(!stage.asked(), "a raw socket is found before");
        stage.reach(72);
        assert!(stage.asked(), "any other socket asks");
        let first = said.borrow().len();
        stage.reach(73);
        assert_eq!(said.borrow().len(), first, "asked once");
        // Asked, it failed only where no netlink socket could be made.
        assert_eq!(
            stage.failed(),
            said.borrow()
                .iter()
                .any(|l| l.contains("netlink socket error"))
        );
    }

    /// A regular file on the `mqueue` file system the mount table recorded is
    /// a POSIX message queue, `PSXMQ` (DIVERGENCES 128); anything else there,
    /// and a regular file anywhere else, keeps its type, and with no such
    /// mount recorded (no table read, `-b`, an `-e` mount) nothing is one.
    #[test]
    fn a_regular_file_on_the_mqueue_device_is_a_posix_queue() {
        let mq = Some(0x2a);
        assert_eq!(psxmq(FileType::Regular, 0x2a, mq).code(), "PSXMQ");
        assert_eq!(psxmq(FileType::Regular, 0x2b, mq), FileType::Regular);
        assert_eq!(psxmq(FileType::Dir, 0x2a, mq), FileType::Dir);
        assert_eq!(psxmq(FileType::Regular, 0x2a, None), FileType::Regular);
        // Through a row: a file on the device the table recorded.
        let dir = fake_proc("psxmq");
        let file = dir.join("queue");
        std::fs::write(&file, b"QSIZE:0").unwrap();
        let dev = std::fs::metadata(&file).unwrap().dev();
        let socks = SocketTable::default();
        let locks = crate::locks::LockTable::default();
        let ns = net::SockProtoNames::new(false);
        let ctx = GatherCtx {
            socks: &socks,
            locks: &locks,
            ns: &ns,
            exempt: &[],
            sockets_only: false,
            omit_unreadable: false,
            bound_paths: false,
            mnt_ns: None,
            helpers: &crate::safefs::HelperFds::default(),
            mqueue_device: Some(dev),
            fs: None,
            nfs_mounts: &[],
            unix_stage: None,
        };
        let f = super::row(
            &file,
            file.clone(),
            FdType::Handle(3),
            &FdInfo::default(),
            &ctx,
        )
        .expect("a row");
        assert_eq!(f.file_type.code(), "PSXMQ");
        assert_eq!(f.size, Some(7), "its size is the stat's");
        let ctx = GatherCtx {
            mqueue_device: None,
            ..ctx
        };
        let f = super::row(
            &file,
            file.clone(),
            FdType::Handle(3),
            &FdInfo::default(),
            &ctx,
        )
        .expect("a row");
        assert_eq!(f.file_type, FileType::Regular);
    }

    #[test]
    #[cfg_attr(miri, ignore = "miri's stat shim reports st_rdev as 0")]
    fn a_device_node_carries_the_raw_number_it_names() {
        // `-F r` prints `st_rdev` for a character or block special and for
        // nothing else (DIVERGENCES 47): `/dev/null` is 1,3, which the kernel
        // encodes as 0x103.
        let dir = fake_proc("rdev");
        let file = dir.join("plain");
        std::fs::write(&file, b"x").unwrap();
        std::fs::create_dir(dir.join("fd")).unwrap();
        std::os::unix::fs::symlink("/dev/null", dir.join("fd").join("0")).unwrap();
        std::os::unix::fs::symlink(&file, dir.join("fd").join("3")).unwrap();
        let rows = walk(&dir, Some(1000), false, false);
        let at = |n: u64| {
            rows.iter()
                .find(|f| f.fd == FdType::Handle(n))
                .expect("a row")
        };
        assert_eq!(at(0).file_type, FileType::Chr);
        assert_eq!(at(0).rdev.map(|r| r.get()), Some(0x103));
        assert_eq!(at(3).rdev, None, "a regular file names no device");
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "miri cannot bind a socket (bind is an unsupported operation)"
    )]
    fn a_bound_path_identifies_only_a_socket_file_not_on_an_exempt_fs() {
        // DIVERGENCES 60: the C stats an AF_UNIX socket's bound path and uses
        // the identity only when what is there is a socket file.
        let dir = fake_proc("bound");
        let sock = dir.join("s.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let path = sock.to_str().unwrap();
        let md = std::fs::metadata(&sock).unwrap();
        assert_eq!(socket_file_id(path, None, &[], None), Some(file_id(&md)));
        // A regular file in its place identifies nothing.
        let plain = dir.join("plain");
        std::fs::write(&plain, b"x").unwrap();
        assert_eq!(
            socket_file_id(plain.to_str().unwrap(), None, &[], None),
            None
        );
        // Nor does a relative path, even one that reaches that very socket
        // from here: it is relative to the cwd of whoever bound it, not this
        // one's, so the C never stats it.
        let cwd = std::env::current_dir().unwrap();
        let up = "../".repeat(cwd.components().count().saturating_sub(1));
        let relative = format!("{up}{}", path.trim_start_matches('/'));
        assert!(
            std::fs::metadata(&relative).is_ok(),
            "{relative} reaches it"
        );
        assert_eq!(socket_file_id(&relative, None, &[], None), None);
        // A path that is not UTF-8 is stat'ed by its own bytes: the U+FFFD
        // it is shown with names no file.
        {
            use std::os::unix::ffi::OsStrExt;
            let raw = [dir.to_str().unwrap().as_bytes(), b"/s\xff.sock"].concat();
            let _odd =
                std::os::unix::net::UnixListener::bind(std::ffi::OsStr::from_bytes(&raw)).unwrap();
            let shown = String::from_utf8_lossy(&raw).into_owned();
            let md = std::fs::metadata(std::ffi::OsStr::from_bytes(&raw)).unwrap();
            assert_eq!(
                socket_file_id(&shown, Some(&raw), &[], None),
                Some(file_id(&md))
            );
            assert_eq!(socket_file_id(&shown, None, &[], None), None);
        }
        // Under a `-e` elsewhere the socket is still found, through a symlink
        // too; under one that covers it, by no spelling, since each would
        // look its name up in the exempted file system.
        let id = Some(file_id(&md));
        std::fs::create_dir(dir.join("sub")).unwrap();
        std::os::unix::fs::symlink(&dir, dir.join("sub/up")).unwrap();
        let d = dir.to_str().unwrap();
        let spellings = [
            path.to_string(),
            format!("/{d}/s.sock"),
            format!("{d}/./s.sock"),
            format!("{d}/sub/../s.sock"),
            format!("{d}/sub/up/s.sock"),
        ];
        let elsewhere = minus(&["/nonexistent-fs"]);
        let exempt = minus(&[d]);
        for s in &spellings {
            assert_eq!(socket_file_id(s, None, &elsewhere, None), id, "{s}");
            assert_eq!(socket_file_id(s, None, &exempt, None), None, "{s} under -e");
        }
    }

    #[test]
    fn a_walk_outside_the_exempt_mounts_finds_what_the_kernel_finds() {
        // `metadata_outside` resolves as the kernel does, so a `-e` on another
        // file system changes nothing the C would find; and it stops before
        // it would look a name up inside an exempt one.
        let dir = fake_proc("walk");
        let d = dir.to_str().unwrap();
        std::fs::create_dir_all(dir.join("a/b")).unwrap();
        std::fs::write(dir.join("a/b/f"), b"x").unwrap();
        std::os::unix::fs::symlink("a/b", dir.join("rel")).unwrap();
        std::os::unix::fs::symlink(dir.join("a"), dir.join("abs")).unwrap();
        std::os::unix::fs::symlink("loop2", dir.join("loop1")).unwrap();
        std::os::unix::fs::symlink("loop1", dir.join("loop2")).unwrap();
        std::fs::create_dir(dir.join("ex")).unwrap();
        std::os::unix::fs::symlink("ex", dir.join("to-ex")).unwrap();
        let none = minus(&["/nonexistent-fs"]);
        let ino = |p: &str| metadata_outside(p.as_bytes(), &none, None).map(|m| m.ino);
        let want = std::fs::metadata(dir.join("a/b/f")).unwrap().ino();
        let b = std::fs::metadata(dir.join("a/b")).unwrap().ino();
        for (p, expect) in [
            (format!("{d}/a/b/f"), Some(want)),
            (format!("{d}//a/./b/f"), Some(want)),
            (format!("{d}/rel/f"), Some(want)),
            (format!("{d}/abs/b/f"), Some(want)),
            // `..` after a symlink is the target's parent, as in the kernel.
            (format!("{d}/rel/../b/f"), Some(want)),
            (format!("{d}/a/b/f/.."), None), // a file is not a directory
            (format!("{d}/a/b/f/"), None),
            (format!("{d}/a/b/"), Some(b)),
            (format!("{d}/a/b/f/../f"), None),
            (format!("{d}/loop1"), None),
            (format!("{d}/nope"), None),
            (
                "/".to_string(),
                std::fs::metadata("/").ok().map(|m| m.ino()),
            ),
        ] {
            assert_eq!(ino(&p), expect, "{p}");
            assert_eq!(
                std::fs::metadata(&p).ok().map(|m| m.ino()),
                expect,
                "the kernel on {p}"
            );
        }
        let ex = minus(&[&format!("{d}/ex")]);
        assert!(metadata_outside(format!("{d}/a/b/f").as_bytes(), &ex, None).is_some());
        for p in [
            format!("{d}/ex"),
            format!("{d}/to-ex"),
            format!("{d}/to-ex/x"),
            format!("{d}/a/../ex"),
        ] {
            assert!(metadata_outside(p.as_bytes(), &ex, None).is_none(), "{p}");
        }
        assert!(metadata_outside(b"/", &minus(&["/"]), None).is_none());
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "miri cannot bind a socket (bind is an unsupported operation)"
    )]
    fn a_sockets_bound_path_is_stated_once_for_all_its_rows() {
        // Every fd that holds a socket asks for the same socket file's
        // identity, which the C takes once per `/proc/net/unix` line. Asked
        // again after the file is gone, a second row must still have the
        // first answer: it comes from the socket's entry, not a new `stat`.
        use std::os::unix::io::AsRawFd;
        let dir = fake_proc("once");
        let path = dir.join("s.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let link = std::path::PathBuf::from(format!("/proc/self/fd/{}", listener.as_raw_fd()));
        let target = std::fs::read_link(&link).unwrap();
        let socks = SocketTable::load(false, true);
        let locks = crate::locks::LockTable::default();
        let ctx = GatherCtx {
            socks: &socks,
            locks: &locks,
            ns: &net::SockProtoNames::new(false),
            exempt: &[],
            sockets_only: false,
            omit_unreadable: false,
            bound_paths: true,
            mnt_ns: None,
            helpers: &crate::safefs::HelperFds::default(),
            mqueue_device: None,
            fs: None,
            nfs_mounts: &[],
            unix_stage: None,
        };
        let id = |f: OpenFile| f.socket.and_then(|s| s.bound).and_then(|b| b.id);
        let first = row(
            &link,
            target.clone(),
            FdType::Handle(3),
            &FdInfo::default(),
            &ctx,
        );
        let md = std::fs::metadata(&path).unwrap();
        assert_eq!(first.and_then(id), Some(file_id(&md)));
        std::fs::remove_file(&path).unwrap();
        let second = row(&link, target, FdType::Handle(4), &FdInfo::default(), &ctx);
        assert_eq!(second.and_then(id), Some(file_id(&md)));
        drop(listener);
    }

    #[test]
    fn under_dash_w_nothing_unreadable_is_a_row_and_sockets_only_skips_the_specials() {
        // `-w` and `-t`: the C makes no row for what it cannot read, so a
        // process with nothing else has none (DIVERGENCES 37).
        let dir = fake_proc("quiet");
        std::fs::write(dir.join("cwd"), b"x").unwrap();
        assert!(walk(&dir, Some(1000), true, false).is_empty());
        assert!(!walk(&dir, Some(1000), false, false).is_empty());
        // A socket-only run (`-i`, `-U`, or either under `-a`) skips the
        // specials outright, but makes the NOFD row the C builds and links
        // whatever it is checking: a task's locates `-K` (DIVERGENCES 33).
        let fds = |sockets_only| -> Vec<FdType> {
            walk(&dir, Some(1000), false, sockets_only)
                .into_iter()
                .map(|f| f.fd)
                .collect()
        };
        assert_eq!(fds(true), vec![FdType::NoFd], "no cwd row, the NOFD row");
        // And an fd whose link will not read, which the C builds before it
        // asks whether the fd is a socket; a readable non-socket fd it skips.
        std::fs::create_dir(dir.join("fd")).unwrap();
        std::fs::write(dir.join("fd").join("5"), b"x").unwrap();
        std::os::unix::fs::symlink("/dev/null", dir.join("fd").join("6")).unwrap();
        assert_eq!(fds(true), vec![FdType::Handle(5)]);
        assert_eq!(
            fds(false),
            vec![
                FdType::Cwd,
                FdType::Root,
                FdType::Txt,
                FdType::Handle(5),
                FdType::Handle(6)
            ],
            "the control: the full walk has the specials and both fds"
        );
        assert!(walk(&dir, Some(1000), true, true).is_empty(), "-w as well");
    }

    #[test]
    fn the_terse_probe_finds_any_readable_file_and_nothing_else() {
        // `-t`'s fast path asks this instead of walking: `lsof -t -p 1`
        // prints nothing for a process nothing of which can be read.
        let dir = fake_proc("probe");
        let base = dir.to_str().unwrap().to_string();
        assert!(!has_readable_file(&base), "an empty directory");
        std::fs::write(dir.join("cwd"), b"x").unwrap();
        std::fs::create_dir(dir.join("fd")).unwrap();
        std::fs::write(dir.join("fd").join("0"), b"x").unwrap();
        assert!(!has_readable_file(&base), "links that will not read");
        std::os::unix::fs::symlink("/dev/null", dir.join("fd").join("1")).unwrap();
        assert!(has_readable_file(&base), "one fd that reads is enough");
        // And a live process that can be read, itself.
        assert!(has_readable_file(&format!("/proc/{}", self_pid())));
    }

    /// A file system answering from a table, by path: `stat` and `lstat`
    /// alike give device 7 unless the table holds an errno for the path, and
    /// every call is recorded, with its kind.
    #[derive(Default)]
    struct Answers {
        errno: std::collections::HashMap<&'static str, i32>,
        socket: Vec<&'static str>,
        dirs: Vec<&'static str>,
        asked: std::cell::RefCell<Vec<String>>,
    }

    impl Answers {
        fn answer(&self, call: &str, p: &Path) -> std::io::Result<FileStat> {
            let p = p.to_str().unwrap();
            self.asked.borrow_mut().push(format!("{call} {p}"));
            match self.errno.get(p) {
                Some(&e) => Err(std::io::Error::from_raw_os_error(e)),
                None => Ok(FileStat {
                    dev: 7,
                    ino: 9,
                    mode: if self.socket.contains(&p) {
                        S_IFSOCK
                    } else if self.dirs.contains(&p) {
                        0o040_000
                    } else {
                        S_IFREG
                    } | 0o644,
                    nlink: 1,
                    ..FileStat::default()
                }),
            }
        }
        fn asked(&self) -> Vec<String> {
            self.asked.borrow().clone()
        }
    }

    impl lsof_core::FsCalls for Answers {
        fn stat(&self, p: &Path, _: u32) -> std::io::Result<FileStat> {
            self.answer("stat", p)
        }
        fn lstat(&self, p: &Path, _: u32) -> std::io::Result<FileStat> {
            self.answer("lstat", p)
        }
        fn readlink(&self, p: &Path, _: u32) -> std::io::Result<std::ffi::OsString> {
            self.asked
                .borrow_mut()
                .push(format!("readlink {}", p.display()));
            Err(std::io::Error::from_raw_os_error(22))
        }
        fn read_dir(&self, _: &Path, _: u32) -> std::io::Result<Vec<std::ffi::OsString>> {
            unreachable!("no row lists a directory")
        }
    }

    const EAGAIN: i32 = 11;

    fn avoided() -> lsof_core::Blocking {
        lsof_core::Blocking {
            avoid: true,
            ..lsof_core::Blocking::default()
        }
    }

    fn failed_with(l: &Looked) -> Option<i32> {
        match l {
            Looked::Failed(e) => e.raw_os_error(),
            _ => None,
        }
    }

    /// `statEx()`: the parent of what failed, and on `EACCES` or `EPERM`
    /// its parent in turn, never `/` itself; the first that answers gives
    /// the device, and the last error is the row's. A path with no `/`
    /// past its first byte is `ENOENT`, with no call (`rtd … / (stat: No
    /// such file or directory)`, measured), and so is a relative one, which
    /// the C would look up in its working directory and this does not.
    #[test]
    fn stat_ex_walks_up_as_the_c_does() {
        let quiet = |_: &str| {};
        let ask = |answers: &Answers, path: &str| {
            let fs = SafeFs::new(answers, &quiet);
            stat_ex(&fs, path.as_bytes())
        };
        for p in ["/", "/tmp", "pipe", "socket", "x/y", "x/y/z"] {
            let a = Answers::default();
            assert_eq!(failed_with(&ask(&a, p)), Some(ENOENT), "{p}");
            assert!(a.asked().is_empty(), "{p}: {:?}", a.asked());
        }
        let a = Answers::default();
        assert!(matches!(ask(&a, "/a/b/c"), Looked::Partial(7)));
        assert_eq!(a.asked(), ["stat /a/b"], "the first that answers ends it");
        let a = Answers {
            errno: [("/a/b", EACCES), ("/a", 0)]
                .into_iter()
                .filter(|e| e.1 != 0)
                .collect(),
            ..Answers::default()
        };
        assert!(matches!(ask(&a, "/a/b/c"), Looked::Partial(7)));
        assert_eq!(a.asked(), ["stat /a/b", "stat /a"], "EACCES walks on");
        let a = Answers {
            errno: [("/a/b", EPERM), ("/a", EACCES)].into_iter().collect(),
            ..Answers::default()
        };
        assert_eq!(failed_with(&ask(&a, "/a/b/c")), Some(EACCES));
        assert_eq!(a.asked(), ["stat /a/b", "stat /a"], "never `/`");
        let a = Answers {
            errno: [("/a/b", EAGAIN), ("/a", EACCES)].into_iter().collect(),
            ..Answers::default()
        };
        assert_eq!(failed_with(&ask(&a, "/a/b/c")), Some(EAGAIN));
        assert_eq!(a.asked(), ["stat /a/b"], "any other error ends it");
        // Under `-b` no call is made, and each is said to be avoided: a
        // relative one too, as the C says it.
        let said = std::cell::RefCell::new(Vec::new());
        let sink = |l: &str| said.borrow_mut().push(l.to_string());
        let a = Answers::default();
        let fs = SafeFs::new(&a, &sink).with(avoided(), true);
        assert_eq!(failed_with(&stat_ex(&fs, b"/usr/bin/sleep")), Some(EAGAIN));
        assert_eq!(failed_with(&stat_ex(&fs, b"x/y")), Some(EAGAIN));
        assert_eq!(failed_with(&stat_ex(&fs, b"/tmp")), Some(ENOENT));
        assert!(a.asked().is_empty());
        assert_eq!(
            *said.borrow(),
            [
                "lsof: avoiding stat(/usr/bin): -b was specified.",
                "lsof: avoiding stat(x): -b was specified.",
            ]
        );
    }

    /// Under NFS a bound socket's path is `stat`ed through the layer, and so
    /// is every step of the `-e` walk to it (`lstat`, and `readlink` of a
    /// link): none is made in lsof, where a socket file on a mount that does
    /// not answer would hold the run. Without the layer the call is made
    /// here, and the fake is asked nothing.
    #[test]
    fn a_socket_path_is_stated_through_the_layer_under_nfs() {
        let quiet = |_: &str| {};
        let a = Answers {
            socket: vec!["/srv/s.sock"],
            ..Answers::default()
        };
        let fs = SafeFs::new(&a, &quiet);
        let id = socket_file_id("/srv/s.sock", None, &[], Some(&fs));
        assert_eq!(id, Some(lsof_core::FileId { dev: 7, ino: 9 }));
        assert_eq!(a.asked(), ["stat /srv/s.sock"]);
        let exempt = [ExemptFs {
            path: "/other".into(),
            plus: false,
            device: None,
        }];
        let a = Answers {
            socket: vec!["/srv/s.sock"],
            dirs: vec!["/srv"],
            ..Answers::default()
        };
        let fs = SafeFs::new(&a, &quiet);
        let id = socket_file_id("/srv/s.sock", None, &exempt, Some(&fs));
        assert_eq!(id, Some(lsof_core::FileId { dev: 7, ino: 9 }));
        assert_eq!(a.asked(), ["lstat /srv", "lstat /srv/s.sock"]);
        // A walk under the exempt mount asks nothing at all.
        let a = Answers::default();
        let fs = SafeFs::new(&a, &quiet);
        assert_eq!(socket_file_id("/other/s", None, &exempt, Some(&fs)), None);
        assert!(a.asked().is_empty());
        // No layer: in this process, of a path that is not there.
        assert_eq!(
            socket_file_id("/nonexistent-lsof-rs/s", None, &[], None),
            None
        );
        assert_eq!(
            metadata_outside(b"/nonexistent-lsof-rs/s", &exempt, None),
            None
        );
    }

    /// `getlinksrc()`: a path whole, anything else up to its first `:`.
    #[test]
    fn a_link_source_is_cut_at_its_first_colon_unless_a_path() {
        assert_eq!(link_source(b"pipe:[123]"), b"pipe");
        assert_eq!(link_source(b"socket:[9]"), b"socket");
        assert_eq!(link_source(b"anon_inode:[eventfd]"), b"anon_inode");
        assert_eq!(link_source(b"anon_inode:a:b"), b"anon_inode");
        assert_eq!(link_source(b"/a:b (deleted)"), b"/a:b (deleted)");
        assert_eq!(link_source(b"nocolon"), b"nocolon");
        assert_eq!(link_source(b""), b"");
    }

    fn nfs_mount(dir: &str, dev: u64, src: &str) -> MountEntry {
        MountEntry {
            dir: dir.into(),
            device: Some(dev),
            source_resolved: Some(src.into()),
            source_is_block: false,
            fsname: src.into(),
            kind: lsof_core::MountKind::Nfs,
            supplied: false,
        }
    }

    /// `N_NFS` by mount: a file of the C's `N_REGLR` types on the mount's
    /// device whose path the mount's directory starts, as `strncmp()`
    /// tests it, the newest mount first.
    #[test]
    fn a_file_on_a_recorded_nfs_mount_is_named_with_its_source() {
        let mounts = [nfs_mount("/m/b", 5, "new:/b"), nfs_mount("/m", 5, "old:/m")];
        let suffix =
            |ty: FileType, dev: Option<u64>, p: &str| nfs_suffix(&mounts, &ty, dev, p.as_bytes());
        let reg = FileType::Regular;
        assert_eq!(
            suffix(reg.clone(), Some(5), "/m/f").as_deref(),
            Some(" (old:/m)")
        );
        assert_eq!(
            suffix(reg.clone(), Some(5), "/m/b/f").as_deref(),
            Some(" (new:/b)")
        );
        assert_eq!(
            suffix(FileType::Dir, Some(5), "/m").as_deref(),
            Some(" (old:/m)")
        );
        assert_eq!(
            suffix(FileType::Unknown, Some(5), "/mx").as_deref(),
            Some(" (old:/m)"),
            "a plain prefix, no component boundary"
        );
        assert_eq!(suffix(reg.clone(), Some(6), "/m/f"), None, "another device");
        assert_eq!(suffix(reg.clone(), None, "/m/f"), None, "no device");
        assert_eq!(suffix(reg, Some(5), "/n/f"), None, "another path");
        for ty in [
            FileType::Chr,
            FileType::Block,
            FileType::Fifo,
            FileType::Socket("sock"),
            FileType::Other("a_inode".into()),
        ] {
            assert_eq!(suffix(ty.clone(), Some(5), "/m/f"), None, "{ty:?}");
        }
        assert_eq!(nfs_suffix(&[], &FileType::Regular, Some(5), b"/m/f"), None);
    }

    fn nfs_ctx<'a>(
        socks: &'a SocketTable,
        locks: &'a crate::locks::LockTable,
        ns: &'a net::SockProtoNames,
        helpers: &'a crate::safefs::HelperFds,
        fs: SafeFs<'a>,
        nfs_mounts: &'a [MountEntry],
    ) -> GatherCtx<'a> {
        GatherCtx {
            socks,
            locks,
            ns,
            exempt: &[],
            sockets_only: false,
            omit_unreadable: false,
            bound_paths: false,
            mnt_ns: None,
            helpers,
            mqueue_device: None,
            fs: Some(fs),
            nfs_mounts,
            unix_stage: None,
        }
    }

    /// With an NFS mount listed, under `-b`: every row loses what a `stat`
    /// gives, its type, device, size, inode and access letter, and keeps
    /// fdinfo's flags and offset; it is named by its link's source and says
    /// why, `(lstat: …)` then `(stat: …)`, unless `-w`; and each call and
    /// each `statEx()` parent is said to be avoided, in the C's order
    /// (measured, DIVERGENCES 124).
    #[test]
    #[cfg_attr(miri, ignore = "miri has no /proc/self/fd links to read")]
    fn under_nfs_and_b_each_row_is_what_the_c_makes_of_it() {
        let dir = fake_proc("nfs-b");
        let file = dir.join("f.txt");
        std::fs::write(&file, b"hello\n").unwrap();
        let held = std::fs::File::open(&file).unwrap();
        let (r, _w) = std::os::unix::net::UnixStream::pair().unwrap();
        use std::os::fd::AsRawFd;
        let me = self_pid();
        let link = |fd: i32| std::path::PathBuf::from(format!("/proc/{me}/fd/{fd}"));
        let socks = SocketTable::default();
        let locks = crate::locks::LockTable::default();
        let ns = net::SockProtoNames::new(false);
        let helpers = crate::safefs::HelperFds::default();
        let said = std::cell::RefCell::new(Vec::new());
        let sink = |l: &str| said.borrow_mut().push(l.to_string());
        let fs = SafeFs::new(&lsof_core::InProcess, &sink).with(avoided(), true);
        let ctx = nfs_ctx(&socks, &locks, &ns, &helpers, fs, &[]);
        let info = FdInfo {
            access: Some(AccessMode::Read),
            pos: Some(0),
            flags: Some(0o100000),
            ..FdInfo::default()
        };
        let one = |fd: i32, kind: FdType, ctx: &GatherCtx<'_>| {
            let l = link(fd);
            let target = std::fs::read_link(&l).unwrap();
            row(&l, target, kind, &info, ctx).expect("a row")
        };
        let f = one(held.as_raw_fd(), FdType::Handle(3), &ctx);
        let d = dir.to_str().unwrap();
        assert_eq!(f.file_type, FileType::Unknown);
        assert_eq!(
            (f.access, f.offset, f.file_flags),
            (AccessMode::Unknown, Some(0), info.flags)
        );
        assert_eq!(
            (&f.device, f.fs_device, f.size, &f.node),
            (&None, None, None, &None)
        );
        assert_eq!(
            f.name,
            format!(
                "{d}/f.txt (lstat: Resource temporarily unavailable) \
                 (stat: Resource temporarily unavailable)"
            )
        );
        assert_eq!(
            f.base_name(),
            Some(format!("{d}/f.txt").as_str()),
            "JSON's name"
        );
        let fd = held.as_raw_fd();
        assert_eq!(
            *said.borrow(),
            [
                format!("lsof: avoiding stat(/proc/{me}/fd/{fd}): -b was specified."),
                format!("lsof: avoiding stat({d}): -b was specified."),
                format!("lsof: avoiding stat(/proc/{me}/fd/{fd}): -b was specified."),
                format!("lsof: avoiding stat({d}): -b was specified."),
            ]
        );
        said.borrow_mut().clear();
        let p = one(r.as_raw_fd(), FdType::Handle(4), &ctx);
        assert_eq!(
            p.name,
            "socket (lstat: No such file or directory) (stat: No such file or directory)"
        );
        assert_eq!(
            p.file_type,
            FileType::Unknown,
            "a socket no stat said is one"
        );
        assert_eq!(
            said.borrow().len(),
            2,
            "the link's two calls alone: {:?}",
            said.borrow()
        );
        // A special is `stat`ed alone.
        said.borrow_mut().clear();
        let l = std::path::PathBuf::from(format!("/proc/{me}/fd/{fd}"));
        let c = row(&l, file.clone(), FdType::Cwd, &FdInfo::default(), &ctx).unwrap();
        assert_eq!(
            c.name,
            format!("{d}/f.txt (stat: Resource temporarily unavailable)")
        );
        assert_eq!((c.access, c.offset), (AccessMode::Unknown, None));
        assert_eq!(said.borrow().len(), 2, "{:?}", said.borrow());
        // `-w`: no reason in NAME, and nothing said.
        said.borrow_mut().clear();
        let quiet = GatherCtx {
            omit_unreadable: true,
            fs: Some(fs.with(avoided(), false)),
            ..nfs_ctx(&socks, &locks, &ns, &helpers, fs, &[])
        };
        assert_eq!(
            one(fd, FdType::Handle(3), &quiet).name,
            format!("{d}/f.txt")
        );
        assert!(said.borrow().is_empty());
        drop(held);
    }

    /// With an NFS mount listed and every call answering, a row is the row
    /// the calls made here give, but for the name of a file on a recorded
    /// NFS mount, which carries the mount's source as part of its name; and
    /// both of an fd's calls are made, through the layer.
    #[test]
    #[cfg_attr(miri, ignore = "miri has no /proc/self/fd links to read")]
    fn under_nfs_a_row_is_made_through_the_layer_and_named_by_its_mount() {
        use std::os::fd::AsRawFd;
        let dir = fake_proc("nfs-ok");
        let file = dir.join("f.txt");
        std::fs::write(&file, b"hello\n").unwrap();
        let held = std::fs::File::open(&file).unwrap();
        let l = std::path::PathBuf::from(format!("/proc/{}/fd/{}", self_pid(), held.as_raw_fd()));
        let socks = SocketTable::default();
        let locks = crate::locks::LockTable::default();
        let ns = net::SockProtoNames::new(false);
        let helpers = crate::safefs::HelperFds::default();
        let info = FdInfo::default();
        let plain = row_all(&l, FdType::Handle(3), &info, &socks, &ns, &[]).unwrap();
        let quiet = |_: &str| {};
        let fs = SafeFs::new(&lsof_core::InProcess, &quiet);
        let ctx = nfs_ctx(&socks, &locks, &ns, &helpers, fs, &[]);
        let target = std::fs::read_link(&l).unwrap();
        assert_eq!(
            row(&l, target.clone(), FdType::Handle(3), &info, &ctx),
            Some(plain.clone())
        );
        let dev = std::fs::metadata(&file).unwrap().dev();
        let mounts = [nfs_mount(dir.to_str().unwrap(), dev, "srv:/export")];
        let named = nfs_ctx(&socks, &locks, &ns, &helpers, fs, &mounts);
        let f = row(&l, target.clone(), FdType::Handle(3), &info, &named).unwrap();
        assert_eq!(f.name, format!("{} (srv:/export)", plain.name));
        assert_eq!(
            f.base_name(),
            Some(f.name.as_str()),
            "part of the name, not an addition"
        );
        // Both calls, through the layer, and the row's own `stat`'s.
        let a = Answers::default();
        let fs = SafeFs::new(&a, &quiet);
        let ctx = nfs_ctx(&socks, &locks, &ns, &helpers, fs, &[]);
        let f = row(&l, target, FdType::Handle(3), &info, &ctx).unwrap();
        let shown = l.to_str().unwrap();
        assert_eq!(
            a.asked(),
            [format!("lstat {shown}"), format!("stat {shown}")]
        );
        assert_eq!((f.fs_device, f.node.as_deref()), (Some(7), Some("9")));
        drop(held);
    }

    /// `-U`/`-i` with an NFS mount listed: every fd's two calls are made,
    /// as the C makes them before it asks whether the `stat` said socket,
    /// and only a socket is kept; an `-e` file is neither.
    #[test]
    fn under_nfs_a_socket_only_run_stats_every_fd_and_keeps_sockets() {
        let socks = SocketTable::default();
        let locks = crate::locks::LockTable::default();
        let ns = net::SockProtoNames::new(true);
        let helpers = crate::safefs::HelperFds::default();
        let quiet = |_: &str| {};
        let a = Answers {
            socket: vec!["/proc/1/fd/4"],
            ..Answers::default()
        };
        let fs = SafeFs::new(&a, &quiet);
        let exempt = minus(&["/ex"]);
        let ctx = GatherCtx {
            sockets_only: true,
            exempt: &exempt,
            ..nfs_ctx(&socks, &locks, &ns, &helpers, fs, &[])
        };
        let info = FdInfo::default();
        let file = row(
            Path::new("/proc/1/fd/3"),
            "/a/f".into(),
            FdType::Handle(3),
            &info,
            &ctx,
        );
        assert!(file.is_none(), "a file is no socket");
        assert_eq!(a.asked(), ["lstat /proc/1/fd/3", "stat /proc/1/fd/3"]);
        let sock = row(
            Path::new("/proc/1/fd/4"),
            "socket:[9]".into(),
            FdType::Handle(4),
            &info,
            &ctx,
        )
        .expect("a socket is kept");
        assert!(sock.is_socket(), "{sock:?}");
        a.asked.borrow_mut().clear();
        let ex = row(
            Path::new("/proc/1/fd/5"),
            "/ex/f".into(),
            FdType::Handle(5),
            &info,
            &ctx,
        );
        assert!(
            ex.is_none() && a.asked().is_empty(),
            "an -e file is not stat()ed"
        );
    }
}
