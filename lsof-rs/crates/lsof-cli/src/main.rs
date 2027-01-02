//! lsof-rs CLI entry point — produces the `lsof` binary.
//!
//! Parses lsof-compatible options, asks the platform [`Backend`] to gather
//! processes and their open files, applies the selection, and renders the
//! chosen format. On Windows and Linux it uses the native backend; on any
//! other host it falls back to the mock backend so the pipeline runs anywhere.
//!
//! `#![forbid(unsafe_code)]`: the CLI only ever calls the backends, never the
//! platform. A bin and a lib in one package are two crates and the attribute
//! does not cross between them, so this is not a duplicate of `lib.rs`'s —
//! drop it and the binary is unconstrained while the library still looks safe.
#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use lsof_cli::args::{parse_reporting, read_mount_table, walk_dir, Action, HostChecks, Reports};
use lsof_core::program::program;
use lsof_core::readlink::ReadlinkError;
use lsof_core::render::{fields, json, table, Escaper, Format, TableOpts};
use lsof_core::safefs::{to_stderr, write_stderr};
use lsof_core::selection::{filesystem_mounts_named, FsItemMount};
use lsof_core::{
    errno_text, Backend, DirArg, FileId, FilesystemArgs, Located, MountKind, MountRequest,
    MountTable, PathItem, SafeFs, Selection, TaskMode, WalkedEntry,
};

/// `eprintln!`, without its panic: one line on stderr through
/// [`to_stderr`], which ignores a failed write as the C's `fprintf(stderr)`
/// does (a reader gone kills the run with `SIGPIPE` where it was inherited
/// at its default, as it kills the C).
macro_rules! say {
    ($($arg:tt)*) => {
        to_stderr(&format!($($arg)*))
    };
}

#[cfg(target_os = "freebsd")]
use lsof_backend_freebsd::FreeBsdBackend;
#[cfg(target_os = "linux")]
use lsof_backend_linux::LinuxBackend;
#[cfg(windows)]
use lsof_backend_windows::WindowsBackend;
#[cfg(not(any(windows, target_os = "linux", target_os = "freebsd")))]
use lsof_core::mock::MockBackend;
use lsof_core::posix_regex::{ByteInfo, Charset, Encoded, Multibyte, WideChar};

/// The C library's locale, as the core asks it: what is escaped, and how
/// `-c /regex/` is read.
struct LibcCtype(Arc<lsof_ctype::Locale>);

impl lsof_core::Ctype for LibcCtype {
    fn step(&self, text: &[u8]) -> (usize, bool) {
        self.0.step(text)
    }
    fn byte_prints(&self, b: u8) -> bool {
        self.0.byte_prints(b)
    }
    fn charset(&self) -> Option<Charset> {
        charset_of(&self.0)
    }
}

/// The locale's charset, for `-c /regex/` (DIVERGENCES 38). Nearly every UTF-8 locale has the classes and cases
/// the core has of its own; those that have not are the Turkic ones, where
/// the upper case of `i` is U+0130, and the Ethiopic ones, where U+1361 is a
/// space. FreeBSD's other multibyte charsets are still read as UTF-8
/// (DIVERGENCES 183).
fn charset_of(locale: &Arc<lsof_ctype::Locale>) -> Option<Charset> {
    if !locale.is_multibyte() {
        return Some(measured_charset(locale, None));
    }
    let utf8 = locale.is_utf8();
    let space = lsof_ctype::CLASSES.iter().position(|c| *c == c"space")?;
    let plain = utf8
        && locale.character(b"i").is_some_and(|i| i.upper == 0x49)
        && locale
            .character("\u{1361}".as_bytes())
            .is_some_and(|c| c.classes & (1 << space) == 0);
    (!cfg!(target_os = "freebsd")).then(|| Charset {
        plain,
        ..measured_charset(locale, Some(utf8))
    })
}

/// What the C library says of each byte and, in a charset with longer
/// characters (`utf8` says whether it is UTF-8), of each of those.
fn measured_charset(locale: &Arc<lsof_ctype::Locale>, utf8: Option<bool>) -> Charset {
    let mut charset = Charset::c_locale();
    for (b, info) in (0..=u8::MAX).zip(charset.bytes.iter_mut()) {
        let byte = locale.byte(b);
        *info = ByteInfo {
            // glibc takes every byte as a character where none is longer;
            // FreeBSD's `regcomp()` asks `mbrtowc()` there too.
            single: byte.single || (utf8.is_none() && !cfg!(target_os = "freebsd")),
            classes: byte.classes,
            upper: byte.upper,
            lower: byte.lower,
        };
    }
    charset.wide = utf8.map(|utf8| {
        let locale = Arc::clone(locale);
        Arc::new(LibcCharacters { locale, utf8 }) as Arc<dyn Multibyte>
    });
    charset
}

/// The characters of a multibyte charset.
struct LibcCharacters {
    locale: Arc<lsof_ctype::Locale>,
    utf8: bool,
}

impl Multibyte for LibcCharacters {
    fn is_utf8(&self) -> bool {
        self.utf8
    }
    fn first(&self, text: &[u8]) -> Option<WideChar> {
        let c = self.locale.character(text)?;
        let typed = text.get(..c.len)?;
        Some(WideChar {
            typed: Encoded::new(typed, c.wc, c.classes)?,
            upper: Encoded::new(c.upper_bytes().unwrap_or(typed), c.upper, c.upper_classes)?,
        })
    }
    fn stray(&self, b: u8) -> u32 {
        self.locale.number_classes(b)
    }
}

/// The resolved runtime environment: a backend plus context for messaging.
struct Env {
    backend: Box<dyn Backend>,
    elevated: bool,
    note: Option<String>,
}

#[cfg(windows)]
fn make_env() -> Env {
    let backend = WindowsBackend::new();
    let elevated = backend.is_elevated();
    Env {
        backend: Box::new(backend),
        elevated,
        note: None,
    }
}

#[cfg(target_os = "linux")]
fn make_env() -> Env {
    let backend = LinuxBackend::new();
    // Running as root is Linux's analog of an elevated Windows token: it is what
    // makes other users' /proc/<pid>/fd readable.
    let elevated = backend.is_root();
    Env {
        backend: Box::new(backend),
        elevated,
        // Phase L1 classifies sockets from /proc/net, so the L0 note that `-i`
        // matched nothing no longer applies and would now be a false warning.
        note: None,
    }
}

#[cfg(target_os = "freebsd")]
fn make_env() -> Env {
    let backend = FreeBsdBackend::new();
    // As on Linux, root is what makes every process's descriptor table
    // readable: `kern.proc.filedesc` of another user's process is EPERM.
    let elevated = backend.is_root();
    Env {
        backend: Box::new(backend),
        elevated,
        note: None,
    }
}

#[cfg(not(any(windows, target_os = "linux", target_os = "freebsd")))]
fn make_env() -> Env {
    Env {
        backend: Box::new(MockBackend),
        elevated: false,
        note: Some("no native backend for this platform: showing sample (mock) data".to_string()),
    }
}

/// Least-privilege hint predicate: the hint prints only in table mode (machine
/// formats stay clean) and only when the run will attempt system-wide handle
/// enumeration — not for `-i` network queries, `-U`, or path lookups, which
/// need no elevation. `-w` suppresses it per the lsof convention.
///
/// Kept as a pure, portable function (only the printing call site is
/// Windows-only) so both elevation branches are unit-tested on every CI push —
/// hosted runners are always elevated, so a live unelevated invocation can't
/// happen in CI; see `docs/road-to-1.0.md` (the elevation blind spot).
#[cfg_attr(not(windows), allow(dead_code))]
fn wants_privilege_hint(elevated: bool, selection: &Selection, format: &Format) -> bool {
    !elevated
        && !selection.suppress_warnings
        && matches!(format, Format::Table)
        && !selection.inet.enabled
        && !selection.unix_only
        && !selection.has_path_filter()
}

/// The help's `-n`/`-P` entries: what lsof-rs names on this platform.
#[cfg(target_os = "linux")]
const HELP_NAMES: &str =
    "    -n / +n       hosts as numbers / named (the default), the last one wins;
                  a name comes from /etc/hosts or DNS, as the C's
                  gethostbyaddr() gives it, each address asked once a run
    -P / +P       ports as numbers / service names from /etc/services (the
                  default), the last one wins
";
#[cfg(windows)]
const HELP_NAMES: &str =
    "    -n / +n       hosts as numbers / named by reverse DNS (the default), the
                  last one wins
    -P / +P       ports as numbers / named from a built-in table of common
                  services (the default), the last one wins
";
#[cfg(not(any(target_os = "linux", windows)))]
const HELP_NAMES: &str = "    -n / +n       accepted; hosts always print as numbers here
    -P / +P       accepted; ports always print as numbers here
";

/// Where the help says `-r`'s marker takes its zone from.
#[cfg(windows)]
const HELP_ZONE: &str = "TZ's rule string, else UTC";
#[cfg(not(windows))]
const HELP_ZONE: &str = "TZ, TZDIR, /etc/localtime";

/// How the help says a call that timed out fails: the C library's words for
/// `ETIMEDOUT`, which FreeBSD's `strerror()` gives as its own.
#[cfg(target_os = "freebsd")]
const HELP_TIMEOUT: &str = "Operation timed out";
#[cfg(not(target_os = "freebsd"))]
const HELP_TIMEOUT: &str = "Connection timed out";

fn usage() -> String {
    // Real newlines, not `\n\` continuations: a continuation also eats the
    // next line's leading spaces, which printed every line flush left.
    format!(
        "lsof-rs {ver} - a memory-safe lsof (list open files)

USAGE:
    lsof [options] [--] [path ...]

SELECTION:
    -p <pids>     select by PID (comma separated; ^pid excludes)
    -u <users>    select by owning user, login name or UID (^ excludes)
    -c <cmd>      select by command name: a prefix (case-insensitive substring
                  on Windows); ^cmd excludes. -c /regex/[bix] selects by a
                  POSIX regular expression: extended, or basic with b; i
                  ignores case
    -g [pgids]    process groups: the PGID column, and with pgids, selection
                  (^ excludes). On Windows: select children of these PPIDs
    -d <fds>      filter by FD: cwd,rtd,txt,mem,DEL,NOFD,unk,fd (every number),
                  numbers, a-b ranges; all ^excluded or none. Repeats add up
    -i [spec]     Internet sockets; spec = [46][tcp|udp|icmp|raw][@addr][:ports]
                  ports may be a list and ranges (:22,80,1000-2000); each -i
                  is its own item, ORed. addr may be a host name (@localhost)
                  and a port a service name (:http), looked up as it is read
                  On Windows icmp/raw come from the ETW capture (Administrator)
    -s [p:s]      TCP and UDP sockets by TCP state: TCP:LISTEN,ESTABLISHED
                  lists only those, TCP:^TIME_WAIT excludes one; each listed
                  state is a search item. A bare -s shows sizes, in a SIZE
                  column
    -U            list UNIX-domain (AF_UNIX) sockets (on Windows through ETW,
                  which needs Administrator)
    -N            list NFS files
    -K [i]        list threads: on Linux in TID and TASKCMD columns, on
                  FreeBSD each thread in a TID column, as each C does; on
                  Windows as `task` rows, the TID in NODE. -K i: none
    -T [fqsw]     TCP info on socket rows: s=state, q=queue sizes, w=window
                  (Windows); f socket options, states and TCP flags (FreeBSD;
                  elsewhere accepted and shows nothing). The letters
                  select: -T alone shows none, +T the state alone (the
                  default). On Windows q and w need Administrator
    -a            AND the selectors together (default is OR); needs one
    <path>        find who has this FILE open; +d <dir> = the dir and its
                  entries, +D <dir> = the whole tree beneath it.
                  On Linux a path matches by identity (a hard link to it
                  counts), and a MOUNT POINT's absolute path (or the block
                  device it was mounted from, or a link to either) selects
                  every open file on that file system; `/mnt/.` or a
                  relative `mnt` names the directory alone. On Windows a
                  path matches by name
    -x [fl]       with +d/+D: cross into other file systems (f), follow
                  symbolic links (l); -x alone does both
    -f / +f       never / always read a path argument as a file system;
                  +f also accepts a non-block mount source, and complains
                  if an argument names no mount

OUTPUT:
{names}    -R            add a PPID (parent PID) column
    -o [n]        an OFFSET column (0t<decimal>, 0x<hex> past n digits,
                  default 8); -o <n> alone sets the digit limit and keeps
                  SIZE/OFF
    -H            human-readable sizes in the SIZE column (2.0M); -F, -J
                  and -j keep bytes
    -t            terse: PIDs only
    -E            endpoint info: append each end's PID,cmd,FDmode to NAME
                  (Linux: pipes, FIFOs, UNIX sockets, local TCP/UDP, ptys,
                  eventfds, POSIX message queues; Windows: a pipe's peer
                  server/client PID+command, GetNamedPipe*ProcessId)
    +E            same, and also list those ends' own rows
    -l            numeric USER: the UID on Linux, the SID string on Windows
    +L [count]    an NLINK (link count) column; with a count, also select the
                  files with fewer links (`+L 1` = unlinked but still open).
                  -L: no NLINK column (the default)
    +f g / +f G   (Linux, FreeBSD) a FILE-FLAG column: each file's open flags
                  by name (W,AP,LG), or in hex; -f g hides it again
    +f c / f / n  (FreeBSD) FCT, FILE-ADDR and NODE-ID columns: the file
                  structure's count, address and node address; -f hides
    -V            verbose: report inaccessible / unmatched search items
    -F [fields]   field (machine-readable) output; 0 = NUL terminators;
                  -F ? lists the field letters
    -J            one JSON object, the C's schema; -F selects its fields
    -j            JSON Lines, one object per file (-J's keys, flattened)
    -r [t[c<n>][m<fmt>]]
                  repeat every t seconds (default 15) until interrupted, or n
                  times; after each cycle print `=======`, or the strftime(3)
                  format fmt ({zone}); -r0 is one cycle.
                  Unless m<fmt> follows, what follows t's digits is read again
                  as options, as the C reads it (-r 1c2 is also -c 2; -r 1c2mX
                  is not); beside -F, -J or -j, fmt may not hold %n.
                  As in the C: t and n wrap as a C int; %s is mktime()'s;
                  with TZ unset /etc/localtime is looked at again at each
                  marker; a closed pipe kills the run unless SIGPIPE is
                  ignored or blocked, and no write error is reported. Unlike
                  the C, a zone file that is no regular file (a FIFO, a
                  device) is waited on 3 seconds at most, where the C waits
                  for ever, and one under another process's lease is too,
                  where the C waits until the lease is broken
    +r [t[c<n>][m<fmt>]]
                  the same, ending at the first cycle that lists nothing;
                  exit 1 if that was the first (and after +r0's one cycle)
    +c <n>        cap COMMAND column width at <n> characters

MISCELLANEOUS:
    -Q            quiet: mute search failures, exit status included
    -w / +w       leave out / report files that cannot be read, and suppress /
                  enable non-fatal stderr warnings (default: report, on)
    -X            toggle: leave TCP and UDP sockets unidentified, without
                  reading their tables; -i is refused while it is on
    +m [m]        (Linux) without m: print each mount, DIR 0xDEV, and exit;
                  with m, a file of such lines: a mount whose directory is not
                  stat()ed (-b, -e, an error) takes its device from it
    -e <fs>       do not stat files on this mounted file system, nor the
                  mount point; they show as UNKN... rows. <fs> is read
                  through its links; +e <fs> is taken as typed, and the
                  mount's links are not read either
    -Z            SELinux security contexts: not supported (exits 1)
    -D <D>        (FreeBSD) the C's device cache control, ?|i|b|r|u[path],
                  read as the C reads it. lsof-rs keeps no cache: it reads
                  /dev on every run and neither reads nor writes a cache
                  file, so i, b, r and u change nothing, and -D ? reports
                  no path. Elsewhere, as in the Linux C: unsupported
    +M / -M       (FreeBSD) read, as the C's portmapper switch is; no
                  portmapper is asked
                  On FreeBSD -e, -E, -X and -Z are no options, as in its C
    -b            make none of the calls that can block on a file system
                  (stat, lstat, readlink) for a path given or a mount point;
                  say so unless -w. A path argument then fails, and +d/+D
                  after it ends the run
    -O / +O       make / stop making those calls in lsof itself, with no
                  time limit
                  (*RISKY*: a file system that does not answer hangs lsof)
    -S [t]        give each of those calls t seconds (default 15, at least
                  2), in a helper process (Linux and FreeBSD; on Windows
                  they are made in lsof). One that times out fails:
                  `{timeout}`
    --, ++        end of options; remaining args are paths. The options
                  also end at the first path, and a lone - or + is that
                  first path: it and every word after it are paths, --
                  and ++ included, as in the C (lsof f -p 1 names three
                  files)

    --etw         (Windows, opt-in) short ETW capture against the AFD
                  provider to extend `-i` coverage to socket families
                  IP Helper doesn't enumerate (raw/ICMP/AF_UNIX).
                  Needs Administrator
    --unicode     (Windows) switch the console to UTF-8 (CP 65001) once
                  the options are read. The output is the same either
                  way: a printable non-ASCII name prints as it is
    --ascii       (Windows) undo an earlier --unicode
                  These three are options on Windows alone, where an
                  option word stands; elsewhere, as in the C, they are
                  letters (--etw is an illegal -, then -e tw)

    -h, -?        show this help
    -v            show version

Without elevation, lsof-rs shows the processes you can access; run as
Administrator (Windows) or root (Linux) for a system-wide view. On Windows,
privileges are enabled only for the operations that need them.

Unlike the C, a message that quotes an argument always escapes its control
and non-UTF-8 bytes (^[, \\xNN), where the C prints some raw. lsof-rs(1)
lists these differences.
",
        ver = env!("CARGO_PKG_VERSION"),
        names = HELP_NAMES,
        zone = HELP_ZONE,
        timeout = HELP_TIMEOUT
    )
}

/// The C's `printuid()`, for the listing's writers, which call it where
/// the C calls it (DIVERGENCES 36, 39): the table twice a row, once as it
/// sizes USER and once as it prints it (`print.c:937-941`), every sizing
/// call before any printing one, and `-t` prints no USER; `-F` once a
/// process set, where `L` is selected (`:2224`); `-J` once a process and
/// `-j` once a line, where `login` is (`:2088`). The login of `p`'s owner:
/// the one the backend named it with as it gathered it (Windows), or the
/// backend's for its uid ([`lsof_core::Backend::login_name`], which keeps
/// the names it found and nothing else, as the C's cache does); `None`
/// prints the number. Under `-l` nothing is asked (`Futol`). Where no login
/// is found, `warn` is told the uid, `lsof: no pwd entry for UID N`, each
/// time, unless `-w` or `-t` (`Fwarn`, which `+w` clears again:
/// `omit_unreadable`) silences it.
fn printuid(
    p: &lsof_core::Process,
    backend: &dyn lsof_core::Backend,
    sel: &Selection,
    warn: &mut dyn FnMut(u32),
) -> Option<Box<[u8]>> {
    if let Some(login) = p.login_bytes() {
        return Some(login.into());
    }
    if sel.numeric_ids {
        return None;
    }
    let uid = p.uid?;
    let login = backend.login_name(uid);
    if login.is_none() && !sel.omit_unreadable {
        warn(uid);
    }
    login
}

/// Whether printing `procs` calls the C's `printuid()` at all: where
/// [`printuid`] says it does, for any owner: the table but `-t`, `-F` and
/// JSON with `L` and a process with a file to print. Not under `-l`, which
/// looks nothing up (`Futol`).
#[cfg(target_os = "linux")]
fn looks_up_logins(procs: &[lsof_core::Process], format: &Format, sel: &Selection) -> bool {
    if sel.numeric_ids || procs.is_empty() {
        return false;
    }
    let wants_login = |only: Option<&[char]>| {
        only.map_or_else(|| fields::field_is_default('L'), |s| s.contains(&'L'))
    };
    match format {
        Format::Table => !sel.terse,
        Format::Fields { only, .. } => {
            wants_login(only.as_deref()) && procs.iter().any(|p| !p.files.is_empty())
        }
        Format::Json(j) => {
            wants_login(j.only.as_deref()) && procs.iter().any(|p| !p.files.is_empty())
        }
    }
}

/// What `-F` writes of process `p` before it looks its login up: the
/// selected fields that come before `L` (`p`, `K`, `M`, `g`, `R`, `c`, `u`),
/// each terminated, and no end to the set, which the C never reaches: the
/// writer's own calls up to its lookup of the login, and none after it.
#[cfg(target_os = "linux")]
fn before_login(p: &lsof_core::Process, nul: bool, only: Option<&[char]>) -> Vec<Vec<u8>> {
    // Each call the C made, as `fields` writes it: one `write()` a call,
    // until the login is asked for, where the C's `Error()` ends the run.
    struct CallLog<'a>(Vec<Vec<u8>>, &'a std::cell::Cell<bool>);
    impl Write for CallLog<'_> {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            if self.1.get() {
                return Err(std::io::ErrorKind::Other.into());
            }
            self.0.push(data.to_vec());
            Ok(data.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let asked = std::cell::Cell::new(false);
    let mut log = CallLog(Vec::new(), &asked);
    let _ = fields::write_with_names(
        &mut log,
        std::slice::from_ref(p),
        (
            nul,
            only,
            lsof_core::TcpInfoFlags::default(),
            Escaper::for_host(),
        ),
        lsof_core::render::DEFAULT_OFFSET_DIGITS,
        lsof_core::render::FileFlags::Off,
        &mut |_| None,
        &mut |_| {
            asked.set(true);
            None
        },
    );
    log.0
}

/// Resolve a user-typed path selector (`+D` directory, bare path) to its
/// canonical long form so the literal prefix/equality match in the selection
/// engine sees the same spelling the backend reports — on a backend that
/// matches names (Windows). This is what bridges 8.3 short names
/// (`C:\Users\RUNNER~1\...` — the default %TEMP% on hosted Windows CI),
/// relative paths, and symlinked directories. `std::fs::canonicalize` returns
/// Windows paths in verbatim form (`\\?\C:\...`, `\\?\UNC\srv\...`); strip
/// that the same way the backend's `normalize_final` does, so both sides of
/// the comparison use one spelling. A path that can't be resolved (it doesn't
/// exist) is left as typed — the unmatched-item reporting owns that.
fn canonicalize_selector(p: &mut String) {
    let Ok(resolved) = std::fs::canonicalize(&*p) else {
        return;
    };
    // Resolved to a name that is not text: left as typed, never lossy.
    if let Some(text) = resolved.to_str() {
        *p = strip_verbatim(text);
    }
}

/// `path` without the slashes that end it, keeping one: the C's rule for a
/// path argument before it `stat`s it (`arg.c`, "Remove terminating `/'
/// characters from paths longer than one").
#[cfg_attr(not(unix), allow(dead_code))]
fn without_trailing_slashes(path: &[u8]) -> &[u8] {
    let mut end = path.len();
    while end > 1 && path[end - 1] == b'/' {
        end -= 1;
    }
    &path[..end]
}

/// `path` less the slashes that end it, where it has any: a `+d`/`+D`
/// directory's name for a row it locates. Only where files are identified,
/// which is Unix.
#[cfg(unix)]
fn trimmed(path: &std::ffi::OsStr) -> Option<OsString> {
    use std::os::unix::ffi::OsStrExt;
    let bytes = path.as_bytes();
    let kept = without_trailing_slashes(bytes);
    (kept.len() < bytes.len()).then(|| std::ffi::OsStr::from_bytes(kept).to_os_string())
}

#[cfg(not(unix))]
fn trimmed(_: &std::ffi::OsStr) -> Option<OsString> {
    None
}

/// A path argument as the C spells it before it looks at it (`arg.c`,
/// `ck_file_arg`): its `Readlink()`, less the slashes that end it. So `FILE/`
/// is FILE, `mnt` from `/` stays `mnt`, which no mount point is, and a
/// `/proc/PID/fd/N` link is the text it holds (DIVERGENCES 65). lsof-rs had
/// used `canonicalize()`, which made `lsof mnt` a file system and followed
/// such a link to the file behind it. Where names are matched instead
/// (Windows), the argument as [`spell_names_as_reported`] left it.
fn spell_path(
    typed: &std::ffi::OsStr,
    identified: bool,
    fs: &SafeFs,
) -> Result<OsString, ReadlinkError> {
    #[cfg(unix)]
    if identified {
        use std::os::unix::ffi::OsStringExt;
        let mut path = lsof_core::readlink::resolve(typed, fs)?.into_vec();
        path.truncate(without_trailing_slashes(&path).len());
        return Ok(OsString::from_vec(path));
    }
    let _ = (identified, fs);
    Ok(typed.to_os_string())
}

/// On a backend that matches names (Windows), the path arguments and the `+D`
/// trees in the long form the backend reports, which is what selection
/// compares a row's name with; see [`canonicalize_selector`]. Without it an
/// 8.3 short name (`RUNNER~1`, the hosted runner's `%TEMP%`) selects nothing.
/// A backend that identifies files needs none of it: the C's spelling is
/// [`spell_path`]'s.
fn spell_names_as_reported(sel: &mut Selection) {
    if sel.paths_identified {
        return;
    }
    // An argument that is not text is left as it is: it names nothing
    // where names are matched ([`lsof_core::selection::matched_name`]).
    for p in sel.paths.iter_mut() {
        let Some(text) = lsof_core::selection::matched_name(p) else {
            continue;
        };
        let mut text = text.to_string();
        canonicalize_selector(&mut text);
        *p = text.into();
    }
    for p in sel.dir_trees.iter_mut() {
        canonicalize_selector(p);
    }
}

/// One `+d`/`+D` directory and what is in it, entered as the C's
/// `enter_dir()` enters them (`arg.c`): the directory under the name
/// `Readlink()` gave it when the option was checked, then each entry as that
/// name, a `/` unless it ends in one, and the entry's own name, byte for byte.
/// So `+D rel` reports `rel/y`, not `$PWD/rel/y`, `+d rel-link` reports
/// `rel/y` (DIVERGENCES 63), and an entry whose name is not UTF-8 is found by
/// it, where a lossy name had found nothing (DIVERGENCES 65).
///
/// The walk is [`walk_dir`]'s, made where the option stood when the parse
/// could make it there ([`DirArg::walked`], DIVERGENCES 82), and here
/// otherwise; each entry is entered under the identity of the one call made
/// of it.
fn expand_dir(sel: &mut Selection, dir: &mut DirArg, backend: &dyn Backend, fs: &SafeFs) {
    fn enter(sel: &mut Selection, path: &Path, id: Option<FileId>, spelled: Option<OsString>) {
        if let Some(id) = id {
            sel.path_ids.insert(id);
            sel.path_names.insert(path.as_os_str().to_os_string());
        }
        sel.path_items.push(PathItem {
            id,
            fs_device: None,
            name: path.as_os_str().to_os_string(),
            spelled,
            fs_mount: None,
        });
    }
    let fs = fs.with(dir.blocking, dir.warn);
    let identified = sel.paths_identified;
    // Where names are matched, a `+D` keeps the long-form name it had.
    let base = if identified || !dir.recursive {
        PathBuf::from(&dir.dir)
    } else {
        let mut p = dir.dir.to_string_lossy().into_owned();
        canonicalize_selector(&mut p);
        PathBuf::from(p)
    };
    // The directory is the option's one `stat` (`arg.c:876`): its device and
    // inode are its search item's (`arg.c:915`). Nothing at walk time asks
    // again, so a directory gone since is still the item the C enters,
    // before it tries to open it (`arg.c:915,930`), and is reported
    // unlocated. Where names are matched there is no identity.
    let top = if identified {
        backend.identify_stat(&dir.stat)
    } else {
        None
    };
    // The directory's own item is `ck_file_arg()`'s, which drops the
    // slashes that end it from the name a row it locates is given, and only
    // from that: `+d fx//` names the directory's row `fx` and an entry's
    // `fx//reg.txt`, and `-V` reports `fx//` (measured).
    let spelled = if identified {
        trimmed(base.as_os_str())
    } else {
        None
    };
    enter(sel, &base, top, spelled);
    // The walk, made where the option stood if the parse could make it
    // there (DIVERGENCES 82), else now; then each entry is entered under the
    // identity of the one call made of it.
    let walked = match dir.walked.take() {
        Some(walked) => walked,
        None => walk_dir(dir, &base, identified, &fs),
    };
    for WalkedEntry { path, stat } in walked {
        let id = if identified {
            stat.and_then(|st| backend.identify_stat(&st))
        } else {
            None
        };
        enter(sel, &path, id, None);
    }
}

/// `\\?\C:\x` -> `C:\x`; `\\?\UNC\srv\share` -> `\\srv\share`; anything else
/// unchanged — the same spelling the backend's `normalize_final` produces.
fn strip_verbatim(s: &str) -> String {
    if let Some(rest) = s.strip_prefix("\\\\?\\UNC\\") {
        format!("\\\\{rest}")
    } else if let Some(rest) = s.strip_prefix("\\\\?\\") {
        rest.to_string()
    } else {
        s.to_string()
    }
}

/// Where what was asked for starts in a `-V` line that quotes it, `name`
/// being the program's the line opens with; `None` for a line that does not.
fn quoted_from(line: &str, name: &str) -> Option<usize> {
    const QUOTING: [&str; 5] = [
        ": command not located: ",
        ": no command found for regex: ",
        ": no file use located: ",
        ": no file system use located: ",
        ": Internet address not located: ",
    ];
    const LOGIN: (&str, &str) = (": login name (UID ", ") not located: ");
    // The name is taken off first: it may hold any of the words.
    let said = line.strip_prefix(name)?;
    let words = QUOTING.iter().find(|q| said.starts_with(**q));
    let words = words.map(|q| q.len()).or_else(|| {
        let at = said.strip_prefix(LOGIN.0)?.find(LOGIN.1)?;
        Some(LOGIN.0.len() + at + LOGIN.1.len())
    })?;
    Some(name.len() + words)
}

/// A `-V` line of [`unlocated`] as `main.c` prints it, a stdio call at a
/// time: where it quotes what was asked for, a `printf()` of the words and
/// `safestrprt(…, 1)`'s calls (a `putc()` a printable byte, an `fputs()` an
/// escape, then `putc('\n')`); else one `printf()` of the line.
fn miss_calls(line: &str, out: &mut lsof_core::render::Calls) {
    match quoted_from(line, program()).and_then(|n| line.split_at_checked(n)) {
        Some((head, arg)) => {
            out.call(&*lsof_core::carried::bytes(head));
            out.printed(arg);
            out.putc(b'\n');
        }
        None => out.call([&*lsof_core::carried::bytes(line), b"\n"].concat()),
    }
}

/// Every search item this run did not locate, as the lines `-V` prints for
/// them — in the C's order and its words (`main.c`, the block after the
/// listing): commands, files, Internet addresses, `-i`, NFS, PIDs, process
/// groups, users. Every line is a `printf` there, so they go to stdout, and
/// they come **after** the listing; lsof-rs had printed them before it, which
/// no case caught because no case printed both.
///
/// The count is what matters when nothing is printed: lsof exits 1 on any
/// unlocated item, `-V` or not, so `lsof -t <file> && …` and `if lsof …;
/// then` work. `-Q` mutes both, which the caller decides.
///
/// What "located" means differs by kind, and each is the C's:
///
/// * `-p`/`-g`/`-u`/`-c` — a gathered process matched it, before any file is
///   selected ([`Selection::locate`]): `lsof -a -p P -d 999` still exits 0.
/// * a path — a file the C examined is it, by identity, or (for a file
///   system argument) is on it, or is a socket bound at it, printed or not
///   ([`Selection::locate`]).
/// * `-i` (the bare form, and each specification) and `-N` — a file KEPT for
///   a process that passed selection, printed or not, as the C sets `Fnet`
///   and `Fnfs` when it links the file ([`Selection::locate`]).
fn unlocated(sel: &Selection, located: &Located, esc: Escaper) -> Vec<String> {
    let mut miss = Vec::new();
    // `-c`. The C keeps these in a list it PREPENDS to (`Cmdl = lpt`), so it
    // reports them last-given first. An exclusion is in that list too, and
    // nothing ever marks one: the C names every `-c ^name` here. lsof-rs
    // does not (DIVERGENCES 13), but for the exclusion with no name, `-c
    // ^`, which named every command: its line, the name empty, where the C
    // prints it, after the names entered after it and before those entered
    // before it (`-c a -c ^ -c b`: `b`, the empty one, `a`).
    for i in (0..=sel.commands.len()).rev() {
        for _ in sel.empty_command_excludes.iter().filter(|&&at| at == i) {
            miss.push(format!("{}: command not located: ", program()));
        }
        let Some(at) = i.checked_sub(1) else { continue };
        if let (Some(c), Some(false)) = (sel.commands.get(at), located.commands.get(at)) {
            miss.push(format!(
                "{}: command not located: {}",
                program(),
                esc.bytes(c.as_encoded_bytes())
            ));
        }
    }
    // `-c /regex/`, in the order given (`CmdRx[]` is an array), the text
    // between the slashes.
    for (r, hit) in sel.command_regexes.iter().zip(&located.command_regexes) {
        if !hit {
            miss.push(format!(
                "{}: no command found for regex: {}",
                program(),
                esc.bytes(r.expression())
            ));
        }
    }
    // Every path argument must be located or the run exits 1, and for
    // `+d`/`+D` each expanded ENTRY is its own item — verified against the C:
    // a directory whose every entry is open exits 0, and adding one unopened
    // file makes it 1. Identity is what "located" means, so a file queried
    // through a hard link counts as found under its other name.
    //
    // Last entered, first reported: `ck_file_arg()` PREPENDS each item to
    // `Sfile`, which the report walks. So bare paths come last given first,
    // then each `+d`/`+D` expansion backwards — its entries before the
    // directory itself — the latest option first (DIVERGENCES 52). The items
    // are entered in the C's order (`+d`/`+D` first, each walked as
    // `enter_dir` walks), so reversing them is the C's report.
    for (item, &hit) in sel.path_items.iter().zip(&located.paths).rev() {
        let PathItem {
            fs_device,
            name: display,
            ..
        } = item;
        if !hit {
            // `sfp->type ? "" : " system"` — a file-system argument has its
            // own wording, measured: `no file system use located: /mnt/x`.
            let kind = if fs_device.is_some() {
                "file system"
            } else {
                "file"
            };
            miss.push(format!(
                "{}: no {kind} use located: {}",
                program(),
                esc.bytes(display.as_encoded_bytes())
            ));
        }
    }
    // Each `-i` address specification. The C keeps them in a list it
    // prepends to, so it reports the last given first, and a text given twice
    // is one item — found if either copy was (`main.c`: "If any Internet
    // address derived from the same argument was found, consider all
    // derivations found").
    let mut reported: Vec<&str> = Vec::new();
    for spec in sel.inet.specs.iter().rev() {
        let text = spec.text.as_str();
        if reported.contains(&text) {
            continue;
        }
        reported.push(text);
        let found = sel
            .inet
            .specs
            .iter()
            .zip(&located.inet)
            .any(|(s, hit)| s.text == text && *hit);
        if !found {
            miss.push(format!(
                "{}: Internet address not located: {}",
                program(),
                esc.text(text)
            ));
        }
    }
    // A bare `-i`/`-i4`/`-i6` is a search item of its own: `main.c` keeps
    // `Fnet` at 1 until some file it KEEPS for a selected process carries
    // `SELNET`, and `if (Fnet && Fnet < 2)` at the end is a search failure.
    // So `lsof -a -i -p 1` exits 1 — pid 1 exists and was located, but has no
    // Internet file at all. `-U` has no such rule, which is why this tests
    // the inet selector alone. See `Selection::locate` for "keeps".
    if sel.inet.bare() && !located.inet_all {
        miss.push(format!("{}: no Internet files located", program()));
    }
    // Each `-s TCP:` state included: `main.c` walks its state TABLE and names
    // every entry still at 1, so the order is the table's (the kernel's
    // numbering on Linux: `CLOSED` before `SYN_SENT` before `LISTEN`), not
    // the order given, and the name is the table's spelling, not the user's.
    if let Some(filter) = &sel.state_filter {
        for state in lsof_core::model::tcp_state_table() {
            let missed = filter
                .include
                .iter()
                .zip(&located.states)
                .any(|(want, hit)| want == state && !hit);
            if missed {
                miss.push(format!(
                    "{}: TCP state not located: {}",
                    program(),
                    state.as_str()
                ));
            }
        }
    }
    // `-N` is the same shape (`main.c`'s `Fnfs < 2`), and the message is the
    // same sentence with the noun changed. Measured on a host with no NFS
    // mount: `lsof -N` and `lsof -a -N -p 1` both exit 1, and so does
    // `lsof -N -p 1`, which DOES list the pid's files — the `-N` item was
    // still never located.
    if sel.nfs_only && !located.nfs {
        miss.push(format!("{}: no NFS files located", program()));
    }
    for (pid, hit) in sel.pids.iter().zip(&located.pids) {
        if !hit {
            miss.push(format!("{}: process ID not located: {pid}", program()));
        }
    }
    // `-K` is a search item of its own, after the PIDs as the C reports it
    // (`main.c`, `Ftask < 2`): located by a row of a task, printed or not.
    // So `lsof -K -a -p P` exits 1 on a single-threaded P, which is not a task
    // and has none, and `-K i` asks for nothing to be located (DIVERGENCES 33).
    if sel.tasks == TaskMode::Always && !located.tasks {
        miss.push(format!("{}: no tasks located", program()));
    }
    for (pgid, hit) in sel.pgids.iter().zip(&located.pgids) {
        if !hit {
            miss.push(format!(
                "{}: process group ID not located: {pgid}",
                program()
            ));
        }
    }
    // A user given by name is reported by name AND ID, one given by number
    // by number: `login name (UID 1000) not located: alice`, `user ID not
    // located: 12345` — both measured.
    for (u, hit) in sel.uids.iter().zip(&located.uids) {
        if !hit {
            miss.push(match &u.login {
                Some(login) => format!(
                    "{}: login name (UID {}) not located: {}",
                    program(),
                    u.uid,
                    esc.bytes(login.as_encoded_bytes())
                ),
                None => format!("{}: user ID not located: {}", program(), u.uid),
            });
        }
    }
    // Where users are matched by name (Windows) there is no ID to report.
    for (u, hit) in sel.users.iter().zip(&located.users) {
        if !hit {
            miss.push(format!(
                "{}: login name not located: {}",
                program(),
                esc.text(u)
            ));
        }
    }
    miss
}

/// This process's local time, as glibc keeps it (DIVERGENCES 152): `TZ`,
/// `TZDIR` and the zone files read as `tzset()` reads them, again where
/// glibc reads them again; in secure-execution mode only the system's zone
/// files. On Linux a zone file that is no regular file is waited on 3
/// seconds at most (`lsof_backend_linux::zonefile`); elsewhere on Unix it is
/// not read; on Windows no file is read, only a `TZ` rule string.
fn local_time() -> lsof_core::timefmt::LocalTime {
    #[cfg(target_os = "linux")]
    let (secure, fs): (bool, Box<dyn lsof_core::timefmt::ZoneFs>) = (
        lsof_backend_linux::secure_execution(),
        Box::new(lsof_backend_linux::zonefile::LinuxZoneFs::default()),
    );
    #[cfg(all(unix, not(target_os = "linux")))]
    let (secure, fs): (bool, Box<dyn lsof_core::timefmt::ZoneFs>) =
        (false, Box::new(lsof_core::timefmt::StdZoneFs));
    #[cfg(not(unix))]
    let (secure, fs): (bool, Box<dyn lsof_core::timefmt::ZoneFs>) =
        (false, Box::new(lsof_core::timefmt::NoZoneFiles));
    lsof_core::timefmt::LocalTime::new(
        Box::new(|name| std::env::var_os(name).map(|v| v.as_encoded_bytes().to_vec())),
        secure,
        fs,
    )
}

/// What `-h`, `-F ?` and `-v` ask for, on stderr, in the C's order whatever
/// order they were given in: the help, the field letters, the version
/// (`usage.c`; measured, `-v -h` prints the help and then the version). The
/// version is lsof-rs's own, in one line, where the C's is a report of its
/// build (DIVERGENCES 150).
fn report(reports: Reports) {
    if reports.help {
        write_stderr(&usage());
    }
    if reports.field_help {
        write_stderr(&fields::field_help());
    }
    // `-D ?`, where the C's `usage()` reports its device cache
    // (`usage.c:859-860`): lsof-rs has none (DIVERGENCES 148).
    if reports.device_cache {
        write_stderr(lsof_cli::args::DEVICE_CACHE_REPORT);
    }
    if reports.version {
        write_stderr(&format!(
            "lsof-rs {} (memory-safe lsof)\n",
            env!("CARGO_PKG_VERSION")
        ));
    }
}

fn main() {
    // Before this, and before the Rust runtime: what the C's `main()` does
    // first (`main.c:173-183`). `lsof_sigpipe`'s constructor closed every
    // descriptor from 3 up this process was started with, put `/dev/null`
    // on each of 0, 1 and 2 that was closed, and ended the run, exit 1 and
    // nothing said, where `/dev/null` cannot be opened (DIVERGENCES 170,
    // 171). So nothing below finds a descriptor it did not open itself.
    //
    // The bounded layer's helper is this binary, re-executed with an argument
    // no user types (`lsof_backend_linux::safefs`). It is served before
    // anything else is looked at — options, the locale, the environment,
    // which the helper does not have — and nothing else.
    #[cfg(target_os = "linux")]
    if std::env::args_os().nth(1).as_deref()
        == Some(std::ffi::OsStr::new(lsof_backend_linux::safefs::HELPER_ARG))
    {
        lsof_cli::stdio::exit(lsof_backend_linux::safefs::serve());
    }
    // FreeBSD's helper, the C's `doinchild()` child (DIVERGENCES 144).
    #[cfg(target_os = "freebsd")]
    if std::env::args_os().nth(1).as_deref()
        == Some(std::ffi::OsStr::new(
            lsof_backend_freebsd::safefs::HELPER_ARG,
        ))
    {
        lsof_cli::stdio::exit(lsof_backend_freebsd::safefs::serve());
    }
    // `SIGPIPE` as the C has it (DIVERGENCES 36): the C never touches it, so
    // a closed pipe kills it at the write that meets it unless its parent
    // ignored or blocked the signal. The Rust runtime ignores it before
    // `main`; `lsof_sigpipe` read what was inherited before that, and the
    // default is put back where it was the default and is not blocked. (The
    // helper above keeps the runtime's `SIG_IGN`: a write to a reader that
    // has gone is an error it ends on.)
    if lsof_sigpipe::inherited_ignored() == Some(false) && !lsof_sigpipe::blocked() {
        lsof_sigpipe::restore_default();
    }
    // A backend that ends the run (`lsof: can't fopen(/proc/mounts, …)`, a
    // helper that cannot start) ends it through `lsof_core::safefs::exit`,
    // which flushes stdout first, as the C's `exit()` does.
    lsof_core::safefs::set_exit_flush(lsof_cli::stdio::flush);

    // The C's `setlocale(LC_CTYPE, "")` (`main.c:190`): from here on what is
    // printed raw and what is escaped is the environment's locale's to say
    // (DIVERGENCES 187). Off Linux and FreeBSD the core keeps its own rule.
    if let Some(locale) = lsof_ctype::Locale::from_environment() {
        lsof_core::set_ctype(Box::new(LibcCtype(Arc::new(locale))));
    }

    // The name every message opens with is the one lsof was started by, as
    // the C's `Pn` (`main.c:157-161`, DIVERGENCES 188). The helper above
    // says nothing by it.
    if let Some(argv0) = std::env::args_os().next() {
        lsof_core::program::set(&argv0);
    }

    // `args_os`, not `args`: `std::env::args()` PANICS on an argument that is
    // not UTF-8, and a Linux file name may hold any byte but `/` and NUL —
    // `lsof /tmp/$'\xff'` exited 101 with a panic message. A path is read
    // as the bytes it is, and lists the file (DIVERGENCES 92); an option
    // that reads text refuses what is not.
    let argv: Vec<OsString> = std::env::args_os().skip(1).collect();

    // Where a path the user named is `stat`ed and its links read: a helper
    // process that gives each call `-S` seconds (DIVERGENCES 94, 110). One
    // at a time, started by the first call that needs it — a `+d` while the
    // options are parsed, the mount table, or a path argument — replaced
    // after a call that times out, and ended with the run. A run that makes
    // none (`-i` alone, which reads no mount table) starts none.
    #[cfg(target_os = "linux")]
    let calls = lsof_backend_linux::safefs::Helper::new();
    #[cfg(target_os = "freebsd")]
    let calls = lsof_backend_freebsd::safefs::Helper::new();
    #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
    let calls = lsof_core::InProcess;
    let fs = SafeFs::new(&calls, &lsof_core::safefs::to_stderr);

    // The backend, made where it is first needed: by the parser, if it reads
    // the mount table where the C does (at the first `+d`/`+D`, or for the
    // `-e` check), looks a `-u` login up or asks whether SELinux is enabled
    // for `-Z` (as the C does while it parses, so their errors come before
    // `-h` is acted on: DIVERGENCES 114), else once the options are read. So
    // `-h`, `-v` and a usage error make none unless one of those asked (on
    // Windows, no token is asked whether it is elevated).
    let env_cell: std::cell::OnceCell<Env> = std::cell::OnceCell::new();
    // The local time `-r m<fmt>` is tried in where the parse reads it, as
    // the C's `util_strftime()` calls `localtime()` there, and later printed
    // in (DIVERGENCES 152): made only by a run that gives a marker format.
    // The marker tried is kept, its buffer as the C's `fmtr` is left, so
    // that no `localtime()` or `mktime()` is made the C does not make.
    let marker_time: std::cell::OnceCell<std::cell::RefCell<lsof_core::timefmt::LocalTime>> =
        std::cell::OnceCell::new();
    let tried_marker: std::cell::RefCell<Option<lsof_core::timefmt::Marker>> =
        std::cell::RefCell::new(None);
    let parsed = {
        let read_table = |req: &MountRequest, fs: &SafeFs| {
            env_cell.get_or_init(make_env).backend.mount_table(req, fs)
        };
        let lookup_user = |v: &[u8]| env_cell.get_or_init(make_env).backend.lookup_user_bytes(v);
        // `is_selinux_enabled()`, a check for a mounted selinuxfs, not for
        // the `/sys/fs/selinux` directory: on a host where the directory
        // exists unmounted (this port's own test box) a presence check
        // answers "enabled" where the C answers "disabled", so the mount
        // table is what decides — the types it lists, read as text, with no
        // mount examined (the C asks libselinux, which reads `/proc/mounts`
        // the same way, and `readmnt()` has no part in it).
        let selinux_enabled = || {
            env_cell
                .get_or_init(make_env)
                .backend
                .has_mount_type("selinuxfs")
        };
        let identifies_paths = || env_cell.get_or_init(make_env).backend.identifies_paths();
        // `-i`'s host and service names, resolved where they are read
        // (DIVERGENCES 38).
        let lookup_host =
            |name: &[u8], v6: bool| env_cell.get_or_init(make_env).backend.lookup_host(name, v6);
        let lookup_service = |name: &[u8], protocol: &str| {
            env_cell
                .get_or_init(make_env)
                .backend
                .lookup_service(name, protocol)
        };
        let marker_ok = |format: &[u8]| {
            let lt = marker_time.get_or_init(|| std::cell::RefCell::new(local_time()));
            let marker =
                lsof_core::timefmt::Marker::new(format, &mut lt.borrow_mut(), now_seconds());
            let ok = marker.is_some();
            *tried_marker.borrow_mut() = marker;
            ok
        };
        let host = HostChecks {
            lookup_user: &lookup_user,
            selinux_enabled: &selinux_enabled,
            identifies_paths: &identifies_paths,
            lookup_host: &lookup_host,
            lookup_service: &lookup_service,
            marker_ok: &marker_ok,
        };
        parse_reporting(argv, &fs, &read_table, &host)
    };
    let action = match parsed {
        (Ok(a), _) => a,
        (Err(e), reports) => {
            // An argument is escaped where the message quotes it, as the C
            // escapes it with `safestrprt()` where it does. An error the C
            // makes in silence under `-w` or `-t` comes back empty: the run
            // still ends, with the usage hint alone.
            e.each_line(|line| say!("{}: {line}", program()));
            // An error the C's `Error()` ends the run at, at once: no usage,
            // whatever `-h` asked for (`-d foo -h`, measured).
            if e.is_fatal() {
                lsof_cli::stdio::exit(1);
            }
            // The C's `usage()` after an error: its usage line, then the
            // help if `-h` was given, else a pointer to it, then the field
            // letters and the version if they were asked for and `-h` or
            // `-F ?` was, and exit 1 (`usage.c`; `-W -h -v`, `-x -F ?`,
            // measured). lsof-rs's help stands for the C's usage line and
            // help, the hint for its usage line and pointer.
            if !reports.help {
                say!("Try '{} -h' for usage.", program());
            }
            if reports.help || reports.field_help {
                report(reports);
            }
            lsof_cli::stdio::exit(1);
        }
    };

    let (selection, mut format, repeat, mut columns, mounts) = match action {
        // To stderr, as the C's `usage()` writes them, and exit 0
        // (DIVERGENCES 114, 150): `lsof -h 2>/dev/null` and `lsof -v
        // 2>/dev/null` print nothing in either.
        // Through `exit()`, which flushes stdout: what `+m` printed while
        // the parse read the mount table is in its buffer (`lsof +m +d /tmp
        // -h`, measured: the C prints it, 551 bytes).
        Action::Report(reports) => {
            report(reports);
            lsof_cli::stdio::exit(0);
        }
        Action::Run {
            selection,
            format,
            repeat,
            columns,
            mounts,
        } => (selection, format, repeat, columns, mounts),
    };
    // Default output is ASCII (safe on PowerShell 5.1 / cmd.exe whose console
    // is Windows-1252). Users on modern terminals can pass `--unicode` to
    // switch the console code page to UTF-8 (and opt in to Unicode glyphs in
    // any future output). Only a `--unicode` the parser read as the option
    // switches it, the last of `--unicode`/`--ascii` deciding: one after a
    // path, after `--`, or that an option took or gave back is a word like
    // any other. A run the parse ended (an error, `-h`, `-v`) does not
    // switch it either.
    #[cfg(windows)]
    if selection.unicode_output {
        lsof_backend_windows::enable_utf8_console();
    }
    let env = env_cell.into_inner().unwrap_or_else(make_env);
    // The path arguments, as the C's `ck_file_arg()` enters them once its
    // options are parsed (`arg.c`), and then the `+d`/`+D` directories the
    // parser checked, expanded now that a backend exists to identify what is
    // in them. lsof matches a path by what the file IS: `lsof /a/hardlink`
    // finds it under its other name, and naming a directory matches that
    // directory, not everything beneath it.
    //
    // An argument the C drops — `Readlink()` gave up on it, `+f` found no
    // file system, `stat()` failed — says why on its own, is no search item,
    // and makes the run exit 1, as the C's `ErrStat` does (`main.c`: `if (!rv
    // && ErrStat) rv = LSOF_EXIT_ERROR`). lsof-rs had made a search item of it
    // as well, so `-V` reported it a second time (DIVERGENCES 62).
    let mut dropped_an_argument = false;
    // With the selection, the C's `OffType`: whether a file's offset can be
    // told, asked where the C probes for it (below).
    let (selection, offsets_known) = {
        let mut sel = selection;
        sel.paths_identified = env.backend.identifies_paths();
        sel.endpoints_in_core = env.backend.leaves_endpoints_to_core();
        // `-Z` reaches here only where SELinux is enabled: the parse refused
        // it, in the C's words and order, where it is not ([`HostChecks`]).
        if sel.selinux.is_some() {
            // SELinux IS enabled, and this port does not implement the column.
            // Deliberately NOT written blind: `print.c:902` puts CONTEXT in the
            // PROCESS columns with a width that grows to the longest value, and
            // no host available to this port can show where it sits relative to
            // USER and FD. Guessing produces silently misaligned output on
            // exactly the hosts that use the option. A loud refusal is the
            // honest failure; DIVERGENCES records it.
            say!("{}: -Z (SELinux context) is not implemented", program());
            lsof_cli::stdio::exit(1);
        }
        // The mount table, which lsof reads once and only on a run that needs
        // it: not under `-i` alone (`Selection::needs_mount_table`), where
        // the C reads none and so no mount that does not answer can cost it
        // anything. The parse read it if the C reads it while it parses (at
        // the first `+d`/`+D`, for `-e`); else the C reads it at the first
        // path argument `Readlink()` spells (`arg.c:184`, under `-f` too),
        // after the arguments before it have said why they are dropped and
        // before anything is `stat`ed, or else just before it lists
        // (`initialize()`, `dproc.c:670`) — each under the options as they
        // ended (DIVERGENCES 87, 110, 113).
        let needs_table = table_before_listing(&sel, cfg!(target_os = "freebsd"));
        let mut table: Option<MountTable> = mounts;
        let reader = |req: &MountRequest, fs: &SafeFs| env.backend.mount_table(req, fs);
        let read_table = |sel: &Selection| read_mount_table(sel, &fs, &reader);
        let esc = Escaper::for_host();
        spell_names_as_reported(&mut sel);
        // `+d`/`+D` first: the C expands them as it parses its options, so
        // their entries are search items before any bare path is, their
        // warnings come before a bare path's status error, and they come even
        // when every bare path is then dropped. The order matters to `-V`,
        // which reports the items last-entered first (DIVERGENCES 52).
        let mut dirs = std::mem::take(&mut sel.dir_args);
        for dir in &mut dirs {
            expand_dir(&mut sel, dir, env.backend.as_ref(), &fs);
        }
        sel.dir_args = dirs;
        let identified = sel.paths_identified;
        // A bare path is examined under the options as they ended, as the C
        // examines it once they are all read (`ck_file_arg()`).
        let arg_fs = fs.with(sel.blocking, !sel.omit_unreadable);
        let mut survived = 0usize;
        for typed in sel.paths.clone() {
            let path = match spell_path(&typed, identified, &arg_fs) {
                Ok(path) => path,
                Err(e) => {
                    // A warning: `-w` mutes it, `-Q` does not.
                    if !sel.omit_unreadable {
                        say!(
                            "{}: {}",
                            program(),
                            e.message(&esc.bytes(typed.as_encoded_bytes()))
                        );
                    }
                    dropped_an_argument = true;
                    continue;
                }
            };
            // Where files have identities, the argument is reported, and
            // compared with a socket's bound path, as typed: the C's `aname`.
            let name: OsString = if identified {
                typed.clone()
            } else {
                path.clone()
            };
            // lsof reads a path argument as a FILE SYSTEM name when it
            // matches a mounted-on directory — or a block-device mount
            // source, which is why `lsof /dev/vda` means the root filesystem —
            // and then selects every open file on it. `-f` forbids that
            // reading, `+f` forces it and widens the source test to any mount
            // source. A run that names a path always reads the table
            // (`needs_mount_table`), here if not before.
            let mounted = &table.get_or_insert_with(|| read_table(&sel)).entries;
            let named = filesystem_mounts_named(mounted, &path, sel.filesystem_args);
            if !named.is_empty() {
                sel.path_names.insert(typed.clone());
                for m in named {
                    let dev = m.device.unwrap_or(0);
                    // On Linux the item keeps its mount: an `N_NFS` file is
                    // named only by a file system its NFS mount's directory
                    // starts, and any other file only by one that is not
                    // NFS (`dfile.c:242-276`, DIVERGENCES 151).
                    // One copy of the mount's directory per item.
                    let fs_mount = cfg!(target_os = "linux").then(|| FsItemMount {
                        nfs: m.kind == MountKind::Nfs,
                        dir: m.dir.clone(),
                    });
                    sel.add_fs_item(dev, name.clone(), fs_mount);
                }
                survived += 1;
                continue;
            }
            if sel.filesystem_args == FilesystemArgs::AlwaysFilesystem {
                // `+f` promised a file system. The C says this is none
                // (unless `-Q`), drops it, and lists the rest; lsof-rs had
                // ended the run (DIVERGENCES 76). `safestrprt(av[i], …)`: as
                // typed, escaped, since a script may pass along a file name
                // it did not choose.
                if !sel.quiet {
                    say!(
                        "{}: not a file system: {}",
                        program(),
                        esc.bytes(typed.as_encoded_bytes())
                    );
                }
                dropped_an_argument = true;
                continue;
            }
            if !identified {
                // Matched by name, as the backend spells names.
                sel.path_items.push(PathItem {
                    id: None,
                    fs_device: None,
                    name,
                    spelled: None,
                    fs_mount: None,
                });
                survived += 1;
                continue;
            }
            // ONE `stat`, bounded, and its own error if it fails: a path on
            // a file system that does not answer is `Connection timed out`
            // after `-S` seconds, and under `-b` `Resource temporarily
            // unavailable` (DIVERGENCES 94). lsof-rs had `stat`ed a failed
            // argument a second time, unbounded, to word the message.
            match arg_fs
                .stat(Path::new(&path))
                .map(|st| env.backend.identify_stat(&st))
            {
                Ok(Some(id)) => {
                    sel.path_ids.insert(id);
                    sel.path_names.insert(typed.clone());
                    // A row it locates is named by its `Readlink()`, less
                    // its trailing slashes (`s->name`), where `-V` reports it
                    // as typed (`s->aname`): `lnk/reg.txt/` names the row
                    // `fx/reg.txt` (DIVERGENCES 139).
                    let spelled = (path != name).then_some(path);
                    sel.path_items.push(PathItem {
                        id: Some(id),
                        fs_device: None,
                        name,
                        spelled,
                        fs_mount: None,
                    });
                    survived += 1;
                }
                // A backend that identifies paths always says what a `stat`
                // found; a `None` here is an item nothing matches, since names
                // are compared only where paths are not identified.
                Ok(None) => {
                    sel.path_items.push(PathItem {
                        id: None,
                        fs_device: None,
                        name,
                        spelled: None,
                        fs_mount: None,
                    });
                    survived += 1;
                }
                Err(e) => {
                    // Named as the C names it, by its `Readlink()`: a link
                    // to `/nonexistent/f` is `status error on
                    // /nonexistent/f`, and a `/proc/PID/fd/N` pipe is `status
                    // error on /proc/PID/fd/pipe:[N]`. `-w` does not mute it.
                    if !sel.quiet {
                        say!(
                            "{}: status error on {}: {}",
                            program(),
                            esc.bytes(path.as_encoded_bytes()),
                            errno_text(&e)
                        );
                    }
                    dropped_an_argument = true;
                }
            }
        }
        // With no argument left, `ck_file_arg` returns non-zero and `main.c`
        // answers with `Error()`: the run ends before anything is listed, `+d`
        // and `+D` or not, as the C entered those while it parsed (DIVERGENCES
        // 77). So `lsof /a/real/file /nope` still lists the first file (and
        // exits 1), while `lsof -p 123 /nope` lists nothing at all. `-Q` makes
        // it non-fatal.
        if !sel.paths.is_empty() && survived == 0 && !sel.quiet {
            lsof_cli::stdio::exit(1);
        }
        // The C's `initialize()`, called here, once the file arguments are
        // entered (`main.c:1278`): it probes whether it can tell a file's
        // offset (`dproc.c:630-656`), and where it cannot it says so if `-o`
        // asked for offsets, and shows sizes; then it reads the mount table
        // where the run needs one and none was read yet; and then, back in
        // `main()`, it drops what `+f` selected, with a second warning
        // (`main.c:1279-1286`). So with no `/proc` a run without a path
        // says `can't report offset` and then ends at the table, and one
        // with a path, a `+d` or an `-e` never gets here (DIVERGENCES 177).
        let offsets_known = env.backend.reports_offsets();
        let warns = !sel.omit_unreadable;
        if !offsets_known && columns.disregard_offset(warns) {
            say!("{}: {}", program(), lsof_cli::args::NO_OFFSET);
        }
        if table.is_none() && needs_table {
            table = Some(read_table(&sel));
        }
        if !offsets_known {
            let said = columns.disregard_flags(sel.file_struct, warns);
            sel.file_struct = false;
            if let Format::Json(j) = &mut format {
                j.file_flags = lsof_core::render::FileFlags::Off;
            }
            if said {
                say!("{}: {}", program(), lsof_cli::args::NO_FILE_FLAGS);
            }
        }
        // `+m`: the C reads its table (and prints each mount as it records
        // it) where it has not yet, and ends the run, exit 0, before
        // anything is gathered (`main.c:1326-1331`). A table read before
        // `+m` was given printed nothing, and nothing is printed now
        // (measured: `+d /tmp +m`). DIVERGENCES 153.
        if sel.mount_supplement == lsof_core::MountSupplement::Print {
            if table.is_none() {
                let _ = read_table(&sel);
            }
            #[cfg(target_os = "linux")]
            calls.finish();
            lsof_cli::stdio::exit(0);
        }
        // A POSIX message queue is a regular file on the `mqueue` file
        // system the table recorded (`dnode.c:815-819`, DIVERGENCES 128).
        sel.mqueue_device = table.as_ref().and_then(|t| t.mqueue_device);
        // The C's `HasNFS`: once the table lists an NFS mount the Linux
        // backend makes every per-file `stat` through the bounded layer, as
        // the C makes it through `statsafely()`; once one is recorded, a file
        // on it is the C's `N_NFS`, named with its source, and what `-N`
        // selects: on Linux by its mount, the newest recorded on its device
        // whose directory starts its path (`dnode.c:735-744`), and elsewhere
        // by its device (DIVERGENCES 124).
        sel.has_nfs = table.as_ref().map_or(0, |t| t.has_nfs);
        let nfs_mounts = table
            .iter()
            .flat_map(|t| t.entries.iter().rev())
            .filter(|m| m.kind == MountKind::Nfs && m.device.is_some());
        if cfg!(target_os = "linux") {
            if sel.has_nfs == 2 {
                sel.nfs_mounts = nfs_mounts.cloned().collect();
            }
        } else if sel.nfs_only {
            sel.nfs_devices = nfs_mounts.filter_map(|m| m.device).collect();
        }
        // Every bounded call this run makes is made by now. A helper killed
        // while one outlived its limit still holds what it opened for it, on
        // the file system that did not answer: the scan must not `stat` that
        // (DIVERGENCES 123), or it waits there itself.
        sel.helpers = lsof_core::FsCalls::helper_pids(&calls);
        (sel, offsets_known)
    };

    let _ = env.elevated; // read on all platforms; used for the hint on Windows.
    if let Some(note) = &env.note {
        say!("{}: {note}", program());
    }

    #[cfg(windows)]
    if wants_privilege_hint(env.elevated, &selection, &format) {
        say!(
            "{}: showing your accessible processes; re-run as Administrator for a system-wide view",
            program()
        );
    }

    // What the C keeps from one cycle to the next: the names it looked up
    // (`gethostnm()`'s and `lkup_port()`'s caches) and the search items any
    // cycle located (each item's `f`, never cleared).
    let name_service = env.backend.name_service().map(std::cell::RefCell::new);
    let names = std::cell::RefCell::new(lsof_core::sockname::SocketNames::new(
        !selection.no_host_resolve,
        !selection.no_port_resolve,
    ));
    let located_all: std::cell::RefCell<Option<Located>> = std::cell::RefCell::new(None);
    let marking = marking_of(&format);
    // Under `-r` the C re-reads the password file when it changed, and so
    // does lsof-rs (DIVERGENCES 70): a run that repeats at all.
    #[cfg(target_os = "linux")]
    let repeating = repeat.delay != 0;
    let quiet = selection.quiet;

    let run_cycle = || -> bool {
        // Under `-r` the C `stat`s `/etc/passwd` at each cycle's first login
        // and forgets the names it keeps when the file changed (DIVERGENCES
        // 70); here before the gather that names the owners.
        #[cfg(target_os = "linux")]
        let passwd = (repeating && !selection.numeric_ids)
            .then(lsof_backend_linux::passwd_new_cycle)
            .and_then(Result::err);
        let gathered = match env.backend.gather_with(&selection, &fs) {
            Ok(p) => p,
            // Said already, in the C's words.
            Err(lsof_core::BackendError::Reported) => lsof_cli::stdio::exit(1),
            Err(e) => {
                say!("{}: {e}", program());
                lsof_cli::stdio::exit(1);
            }
        };
        // Where the backend typed the NFS files itself as it gathered
        // (FreeBSD, which reads no mount table for `-N`), `-N` selects by
        // what this gather found (DIVERGENCES 182).
        let nfs_typed = with_nfs_devices(&selection, env.backend.take_nfs_devices());
        let selecting = nfs_typed.as_ref().unwrap_or(&selection);
        // The process-level search items, marked from what the backend
        // gathered BEFORE any file is selected, so a PID whose files `-a`
        // drops is still located; see `Selection::locate`.
        let located = selecting.locate(&gathered);
        let mut procs = selecting.apply_with(gathered, env.backend.take_endpoint_tables());
        // Where the C cannot tell a file's offset no file has one
        // (`Lf->off_def`, `dnode.c:774-783`, `dsock.c:3441`): `-F` prints no
        // `o`, as the table, the size's now, prints none (DIVERGENCES 177).
        if !offsets_known {
            for f in procs.iter_mut().flat_map(|p| p.files.iter_mut()) {
                f.offset = None;
            }
        }
        // JSON's numeric `name`, which looks nothing up; the table's and
        // `-F`'s names are asked as each row is written, below.
        if matches!(format, Format::Json(_)) {
            if let Some(service) = name_service.as_ref() {
                name_sockets(&mut procs, &format, &selection, &names, service);
            }
        }
        // A `stat` that failed is the C's `Error()` where it looks a login
        // up, before this cycle prints anything (`print.c:1726-1731`).
        #[cfg(target_os = "linux")]
        if let Some(e) = passwd {
            if looks_up_logins(&procs, &format, &selection) {
                // `-F` has written the first process's fields before its
                // `L` when the C looks the login up (measured: `-r1 -F pL`
                // prints `p<pid>` first); the table has printed nothing,
                // sizing its columns first. JSON's half-written document,
                // `…,"uid":0` and no more, is not valid JSON and is not
                // written (DIVERGENCES 70).
                if let (Format::Fields { nul, only }, Some(first)) =
                    (&format, procs.iter().find(|p| !p.files.is_empty()))
                {
                    for call in before_login(first, *nul, only.as_deref()) {
                        let _ = lsof_cli::stdio::Stdout.write_all(&call);
                    }
                }
                say!("{}: can't stat(/etc/passwd): {}", program(), errno_text(&e));
                lsof_cli::stdio::exit(1);
            }
        }
        let listed = prints_a_process(&procs, &format);
        // Written as it is formatted rather than built into one String and
        // printed: the table was being held three times over at the end of a
        // run (the rows, every cell, then the text), and it grows with the
        // host (DIVERGENCES 30). JSON is written a process at a time, `-F` a set at a time.
        // Into stdout's buffer, glibc's (`lsof_cli::stdio`: 4096 bytes on a
        // pipe, written as it fills, flushed before `-r`'s sleep and at
        // exit), each socket named as its row is written: a reader that goes
        // away kills lsof-rs at the next write that meets it, as it kills
        // the C, and the lookups stop there (DIVERGENCES 154). A failed
        // write is dropped, as glibc drops it, and the run goes on.
        // Each owner's login is asked where the C's `printuid()` asks
        // `getpwuid()`, as the writer reaches it ([`printuid`]), with its
        // `no pwd entry` line written then, unbuffered, as the C writes it
        // (DIVERGENCES 36, 39). A source that blocks (LDAP, SSSD) blocks
        // there, as it blocks the C; nothing bounds it there either.
        let backend = env.backend.as_ref();
        let _ = write_listing(
            &mut lsof_cli::stdio::Stdout,
            &procs,
            &format,
            &selection,
            &columns,
            (&names, name_service.as_ref()),
            &mut |p| {
                printuid(p, backend, &selection, &mut |uid| {
                    say!("{}: no pwd entry for UID {uid}", program());
                })
            },
        );
        let mut all = located_all.borrow_mut();
        match all.as_mut() {
            Some(all) => all.merge(&located),
            None => *all = Some(located),
        }
        listed
    };

    // `-r`, `+r`: the C's loop (DIVERGENCES 54, 152), its marker formatted
    // in the zone the parse read for it. Exit promptly after the final
    // cycle: handle enumeration may have abandoned a worker thread blocked
    // uninterruptibly in `NtQueryObject` (a synchronous pipe/device), which
    // can otherwise stall normal process teardown.
    let mut lt = marker_time.into_inner().map_or_else(
        lsof_core::timefmt::LocalTime::utc,
        std::cell::RefCell::into_inner,
    );
    let mut marker = tried_marker
        .into_inner()
        .filter(|m| Some(m.format()) == repeat.marker.as_deref())
        .or_else(|| {
            repeat
                .marker
                .as_deref()
                .and_then(|fmt| lsof_core::timefmt::Marker::new(fmt, &mut lt, now_seconds()))
        });
    let mut host = RunHost {
        cycle: run_cycle,
        out: lsof_cli::stdio::Stdout,
    };
    let ended = lsof_cli::repeat::run(&repeat, &mut marker, &mut lt, marking, &mut host);
    // What no cycle located, once, after the loop, on stdout; `-Q` does not
    // mute the lines, only the status (DIVERGENCES 53, 54).
    let located = located_all.into_inner().unwrap_or_default();
    let misses = unlocated(&selection, &located, Escaper::for_host());
    if selection.verbose && !misses.is_empty() {
        let mut out = lsof_cli::stdio::Stdout;
        let mut calls = lsof_core::render::Calls::new();
        for m in &misses {
            miss_calls(m, &mut calls);
            let _ = calls.write_to(&mut out);
        }
    }
    // `-Q` suppresses the search-failure status as well as the message:
    // `main.c` clears `ErrStat` under it and never sets
    // `LSOF_SEARCH_FAILURE`, so `lsof -Q /nope` and `lsof -Q -p 999999`
    // both exit 0. `+r`'s status is not muted (`if (!rv && rc) rv = ev`).
    let code = if ((!misses.is_empty() || dropped_an_argument) && !quiet) || ended.idle_error {
        1
    } else {
        0
    };
    // The helper is idle; closing its pipe ends it. Kept until now so
    // that, like the C's child, it is there when lsof lists itself.
    #[cfg(target_os = "linux")]
    calls.finish();
    #[cfg(windows)]
    {
        lsof_cli::stdio::flush();
        lsof_backend_windows::exit_now(code);
    }
    #[cfg(not(windows))]
    lsof_cli::stdio::exit(code);
}

/// Whether the mount table is read before the listing by a run that names
/// no path and no `+d`/`+D` (each of which reads it where the C's
/// `ck_file_arg()` does, `arg.c:184`, and `-e` where its check does). On
/// Linux the C's `initialize()` reads it unless the run asks about Internet
/// files alone ([`Selection::needs_mount_table`]). FreeBSD's dialect has no
/// such read: its `readmnt()` is `ck_file_arg()`'s alone, so `lsof`, `lsof
/// -p PID`, `-N`, `-U` and `-b` read no table, start no helper, and say
/// nothing of any mount (measured on FreeBSD 14.5: DIVERGENCES 182).
fn table_before_listing(sel: &Selection, freebsd: bool) -> bool {
    !freebsd && sel.needs_mount_table()
}

/// `sel` with `devices` for [`Selection::nfs_devices`], where a backend
/// typed its NFS files itself ([`lsof_core::Backend::take_nfs_devices`])
/// and `-N` asks for them; `None` where `sel` is to be used as it is.
fn with_nfs_devices(
    sel: &Selection,
    devices: Option<std::collections::HashSet<u64>>,
) -> Option<Selection> {
    devices.filter(|_| sel.nfs_only).map(|devices| Selection {
        nfs_devices: devices,
        ..sel.clone()
    })
}

/// The run's side of the repeat loop: its cycle, the clock, the sleep.
struct RunHost<F: FnMut() -> bool> {
    cycle: F,
    out: lsof_cli::stdio::Stdout,
}

impl<F: FnMut() -> bool> lsof_cli::repeat::Cycles for RunHost<F> {
    fn cycle(&mut self) -> bool {
        (self.cycle)()
    }
    fn now(&mut self) -> i64 {
        now_seconds()
    }
    fn sleep(&mut self, secs: u32) {
        std::thread::sleep(std::time::Duration::from_secs(u64::from(secs)));
    }
    fn out(&mut self) -> &mut dyn Write {
        &mut self.out
    }
    fn puts(&mut self, line: &[u8]) {
        lsof_cli::stdio::puts(line);
    }
}

/// `time(NULL)`: seconds since the epoch, before it negative.
fn now_seconds() -> i64 {
    match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        Err(e) => i64::try_from(e.duration().as_secs()).map_or(i64::MIN, |s| s.saturating_neg()),
    }
}

/// How `-r`'s marker is printed under `format`.
fn marking_of(format: &Format) -> lsof_cli::repeat::Marking {
    use lsof_cli::repeat::Marking;
    match format {
        Format::Table => Marking::Table,
        Format::Fields { nul, .. } => Marking::Fields { nul: *nul },
        Format::Json(j) if j.lines => Marking::JsonLines,
        Format::Json(_) => Marking::JsonDoc,
    }
}

/// Whether printing `procs` under `format` prints a process: what the C's
/// `print_proc()` counts, which `+r` ends on. A process with no file left
/// prints in the table alone (a blank row); JSON and `-F` leave it out.
fn prints_a_process(procs: &[lsof_core::Process], format: &Format) -> bool {
    match format {
        Format::Table => !procs.is_empty(),
        Format::Fields { .. } | Format::Json(_) => procs.iter().any(|p| !p.files.is_empty()),
    }
}

/// The names a run keeps (`gethostnm()`'s and `lkup_port()`'s caches) and
/// the service that answers them, where the backend has one.
type Naming<'a> = (
    &'a std::cell::RefCell<lsof_core::sockname::SocketNames>,
    Option<&'a std::cell::RefCell<Box<dyn lsof_core::sockname::NameService>>>,
);

/// One cycle's listing, written to `sink` in `format`. The table and `-F`
/// name each Internet socket as its row is written, where NAME prints
/// ([`renamed_socket`]), so a write that fails asks nothing more; JSON's
/// numeric `name` is [`name_sockets`]'s, made before.
fn write_listing(
    sink: &mut dyn Write,
    procs: &[lsof_core::Process],
    format: &Format,
    selection: &Selection,
    columns: &lsof_cli::args::Columns,
    (names, service): Naming<'_>,
    login: &mut dyn FnMut(&lsof_core::Process) -> Option<Box<[u8]>>,
) -> std::io::Result<()> {
    // COMMAND/NAME/USER are escaped like the C's safestrprt(); the one
    // platform rule is whether `\` is (Unix) or is the path separator
    // (Windows). See lsof_core::render::escape.
    let esc = Escaper::for_host();
    let prints = prints_names(format, selection);
    let mut names = names.borrow_mut();
    let mut service = service.map(std::cell::RefCell::borrow_mut);
    let mut rename = |f: &lsof_core::OpenFile| match service.as_mut() {
        Some(service) if prints => renamed_socket(f, &mut names, service.as_mut()),
        _ => None,
    };
    match format {
        Format::Table => table::render_naming(
            sink,
            procs,
            TableOpts {
                terse: selection.terse,
                show_ppid: columns.ppid,
                show_pgid: columns.pgid,
                show_offset: columns.offset,
                show_size: columns.size,
                offset_digits: columns.offset_digits,
                show_links: columns.nlink,
                file_flags: columns.file_flags,
                file_struct: columns.file_struct,
                human_size: selection.human_size,
                command_width: selection.command_width.cap(),
                tcp_show: selection.tcp_info(),
                ..TableOpts::new(esc)
            },
            &mut rename,
            login,
        ),
        Format::Fields { nul, only } => fields::write_with_names(
            sink,
            procs,
            (*nul, only.as_deref(), selection.tcp_info(), esc),
            columns.offset_digits,
            lsof_core::render::FsShow {
                flags: columns.file_flags,
                values: columns.file_struct,
            },
            &mut rename,
            login,
        ),
        Format::Json(j) => {
            let opts = json::JsonOpts {
                only: j.only.as_deref(),
                tcp_show: j.tcp_show,
                file_flags: j.file_flags,
                numeric_ids: selection.numeric_ids,
                version: env!("CARGO_PKG_VERSION"),
            };
            if j.lines {
                json::write_lines(sink, procs, &opts, login)
            } else {
                json::write_aggregated(sink, procs, &opts, login)
            }
        }
    }
}

/// Whether NAME is printed under `format`: the table but `-t`, `-F` and
/// JSON with `n` (the C's `printinaddr()` runs only where it is).
fn prints_names(format: &Format, sel: &Selection) -> bool {
    match format {
        Format::Table => !sel.terse,
        Format::Fields { only, .. } => only.as_ref().is_none_or(|l| l.contains(&'n')),
        Format::Json(j) => j.only.as_ref().is_none_or(|l| l.contains(&'n')),
    }
}

/// `f` as it is printed when it is an Internet socket whose NAME is still
/// the composition the backend made of it, its hosts and ports named by
/// `names` as the C's `printinaddr()` names them (DIVERGENCES 154); `None`
/// for any other row, and for one whose name does not change. So a name a
/// path argument gave it, or anything else, is left alone, and an addition
/// after it (`-E`'s ends) is kept.
fn renamed_socket(
    f: &lsof_core::OpenFile,
    names: &mut lsof_core::sockname::SocketNames,
    service: &mut dyn lsof_core::sockname::NameService,
) -> Option<lsof_core::OpenFile> {
    if !f.is_internet() {
        return None;
    }
    let info = f.socket.as_deref()?;
    // A FreeBSD row is composed of the ends the C entered, `->*:*` for a
    // foreign one that is unspecified (DIVERGENCES 180).
    let backend_name = if info.is_bsd() {
        lsof_core::sockname::SocketNames::numeric(info)
    } else {
        info.display_name(false, false)
    };
    if f.base_name().unwrap_or_default() != backend_name {
        return None;
    }
    let name = names.name(info, service);
    (name != backend_name).then(|| {
        let mut f = f.clone();
        f.set_base_name(&name);
        f
    })
}

/// Every printed Internet socket's NAME renamed in place: for the table
/// and `-F` with `names`' lookups ([`renamed_socket`], which a run asks as
/// each row is written instead, [`write_listing`]), and in JSON, whose
/// `name` the C does not print, the numeric form, with nothing looked up.
fn name_sockets(
    procs: &mut [lsof_core::Process],
    format: &Format,
    sel: &Selection,
    names: &std::cell::RefCell<lsof_core::sockname::SocketNames>,
    service: &std::cell::RefCell<Box<dyn lsof_core::sockname::NameService>>,
) {
    use lsof_core::sockname::{NoNames, SocketNames};
    if !prints_names(format, sel) {
        return;
    }
    let json = matches!(format, Format::Json(_));
    let mut names = names.borrow_mut();
    let mut service = service.borrow_mut();
    let mut numeric = SocketNames::new(false, false);
    for f in procs.iter_mut().flat_map(|p| p.files.iter_mut()) {
        let renamed = if json {
            renamed_socket(f, &mut numeric, &mut NoNames)
        } else {
            renamed_socket(f, &mut names, service.as_mut())
        };
        if let Some(r) = renamed {
            *f = r;
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(all(target_os = "linux", not(miri)))]
    use super::{charset_of, measured_charset, Arc};

    /// glibc's own table for `C.UTF-8` (`lsof-core/tests/posix_regex.rs`),
    /// with every character asked of the C library.
    #[test]
    #[cfg(all(target_os = "linux", not(miri)))]
    fn the_c_librarys_characters_read_an_expression_as_regcomp_does() {
        use lsof_core::posix_regex::{CommandRegex, Dialect, CLASSES};
        let classes: Vec<_> = lsof_ctype::CLASSES
            .map(|c| c.to_str().expect("ASCII"))
            .into();
        assert_eq!(classes, CLASSES, "the bits mean the same in both crates");
        let unhex = |t: &str| -> Vec<u8> {
            let digits = t.trim_matches('-');
            (0..digits.len() / 2)
                .map(|i| u8::from_str_radix(&digits[2 * i..2 * i + 2], 16).expect("hex"))
                .collect()
        };
        let locale = Arc::new(lsof_ctype::Locale::named(c"C.UTF-8").expect("glibc 2.35 has it"));
        assert!(charset_of(&locale).expect("asked").plain);
        let c = Arc::new(lsof_ctype::Locale::named(c"C").expect("there"));
        let c = charset_of(&c).expect("asked");
        assert!(!c.plain && c.wide.is_none());
        assert_eq!(c.bytes, super::Charset::c_locale().bytes);

        let charset = Arc::new(measured_charset(&locale, Some(true)));
        let table = include_str!("../../lsof-core/tests/posix_regex_glibc.txt");
        let mut lines = table.lines().filter(|l| !l.starts_with('#'));
        let header = lines.next().expect("the commands");
        let commands: Vec<Vec<u8>> = header[2..].split(' ').map(unhex).collect();
        let mut cases = 0;
        for line in lines {
            let [expression, flags, want] = line.splitn(3, ' ').collect::<Vec<_>>()[..] else {
                panic!("{line}");
            };
            let (extended, icase) = (!flags.contains('b'), flags.contains('i'));
            let typed = unhex(expression);
            let dialect = Dialect::Glibc;
            let got =
                match CommandRegex::new_under(dialect, Some(&charset), &typed, extended, icase) {
                    Ok(r) => commands
                        .iter()
                        .map(|c| if r.is_match(c) { '1' } else { '0' })
                        .collect(),
                    Err(e) => format!("!{}", e.text_in(dialect)),
                };
            assert_eq!(got, want, "{} {flags}", typed.escape_ascii());
            cases += 1;
        }
        assert_eq!(cases, 1500);
    }

    use super::canonicalize_selector;
    use super::wants_privilege_hint;
    use lsof_cli::args::{parse, Action};
    use lsof_core::render::Format;
    use lsof_core::Selection;

    /// FreeBSD's C reads its mount table for a path, a `+d`/`+D` or nothing
    /// (DIVERGENCES 182): no read before the listing there, whatever the
    /// run asks; elsewhere the Linux C's rule, every run but `-i` alone.
    #[test]
    fn freebsd_reads_no_mount_table_before_it_lists() {
        let plain = Selection::default();
        let mut inet = Selection::default();
        inet.inet.add_all(None);
        let nfs = Selection {
            nfs_only: true,
            ..Default::default()
        };
        for sel in [&plain, &inet, &nfs] {
            assert!(!super::table_before_listing(sel, true));
        }
        assert!(super::table_before_listing(&plain, false));
        assert!(super::table_before_listing(&nfs, false));
        assert!(!super::table_before_listing(&inet, false), "-i alone");
    }

    /// `-N` goes by the devices a backend typed NFS itself, where it did:
    /// they replace the selection's for that gather, and only under `-N`.
    #[test]
    fn nfs_devices_a_backend_typed_are_the_cycles() {
        let typed = || {
            Some(
                [7u64, 9]
                    .into_iter()
                    .collect::<std::collections::HashSet<_>>(),
            )
        };
        let nfs = Selection {
            nfs_only: true,
            nfs_devices: [1u64].into_iter().collect(),
            pids: vec![42],
            ..Default::default()
        };
        let got = super::with_nfs_devices(&nfs, typed()).expect("a selection for the cycle");
        assert_eq!(got.nfs_devices, typed().unwrap());
        assert_eq!(
            (got.nfs_only, &got.pids[..]),
            (true, &[42][..]),
            "the rest as it was"
        );
        assert!(
            super::with_nfs_devices(&nfs, None).is_none(),
            "the table's stand"
        );
        let plain = Selection::default();
        assert!(super::with_nfs_devices(&plain, typed()).is_none(), "no -N");
        // Typed, and none found: an empty set, which selects no file.
        let none = super::with_nfs_devices(&nfs, Some(Default::default())).unwrap();
        assert!(none.nfs_devices.is_empty());
    }

    /// Processes owned by `uid`, named `user` or by no password entry, with
    /// `files` files each — what [`super::printuid`] is asked about.
    fn owned(uid: u32, user: Option<&str>, files: usize) -> lsof_core::Process {
        use lsof_core::{AccessMode, FdType, FileType, OpenFile, Process};
        let file = |n| OpenFile {
            rdev: None,
            fs_device: None,
            file_flags: None,
            lock: None,
            fd: FdType::Handle(n),
            access: AccessMode::Read,
            file_type: FileType::Regular,
            name: "/x".into(),
            device: None,
            size: None,
            offset: None,
            node: None,
            links: None,
            socket: None,
            name_addition: None,
        };
        Process {
            tid: None,
            task_command: None,
            uid: Some(uid),
            pgid: None,
            pid: uid,
            ppid: None,
            command: "c".into(),
            user: user.map(Into::into),
            endpoint_peer: false,
            unlisted: false,
            raw_names: None,
            file_structs: None,
            files: (0..files as u64).map(file).collect(),
        }
    }

    /// A backend that names uid 0 `root` and 7 with bytes that are no
    /// UTF-8, and no other, and keeps each uid it is asked for.
    struct Names(std::cell::RefCell<Vec<u32>>);
    impl lsof_core::Backend for Names {
        fn name(&self) -> &str {
            "names"
        }
        fn gather(
            &self,
            _: &Selection,
        ) -> Result<Vec<lsof_core::Process>, lsof_core::BackendError> {
            Ok(Vec::new())
        }
        fn login_name(&self, uid: u32) -> Option<Box<[u8]>> {
            self.0.borrow_mut().push(uid);
            match uid {
                0 => Some(b"root"[..].into()),
                7 => Some(b"ab\xffcd"[..].into()),
                _ => None,
            }
        }
    }

    /// `procs` written under `argv` to `sink` through [`super::printuid`]
    /// and `backend`: what was written, the uids asked in order, and the
    /// uids warned about in order.
    fn listed(
        argv: &[&str],
        procs: &[lsof_core::Process],
        sink: &mut dyn std::io::Write,
    ) -> (std::io::Result<()>, Vec<u32>, Vec<u32>) {
        let (sel, format) = parsed(argv);
        let backend = Names(Default::default());
        let names = std::cell::RefCell::new(lsof_core::sockname::SocketNames::new(false, false));
        let mut warned = Vec::new();
        let got = super::write_listing(
            sink,
            procs,
            &format,
            &sel,
            &lsof_cli::args::Columns::default(),
            (&names, None),
            &mut |p| super::printuid(p, &backend, &sel, &mut |uid| warned.push(uid)),
        );
        let asked = backend.0.into_inner();
        (got, asked, warned)
    }

    /// The C's `printuid()` is asked where it prints a login, and says `lsof:
    /// no pwd entry for UID N` each time it finds none (DIVERGENCES 36, 39;
    /// measured with UID 65000 on two and three rows, and the lookups with
    /// strace): twice per table row, every sizing call first; once per `-F`
    /// process set and `-J` process when `L` is selected, once per `-j`
    /// line; nothing under `-l` or `-t`; no line under `-w` or `-t` (unless
    /// `+w` follows), nor for an owner with a name. The backend keeps what
    /// it found ([`lsof_core::Backend::login_name`]); the writers ask it
    /// each time the C asks.
    #[test]
    fn owners_are_asked_where_the_c_asks_and_warned_about_each_time() {
        let procs = [
            owned(65000, None, 2),
            owned(0, None, 1),
            owned(65001, None, 1),
            owned(5, Some("EXAMPLE\\alice"), 1),
        ];
        let run = |argv: &[&str]| {
            let mut out = Vec::new();
            let (got, asked, warned) = listed(argv, &procs, &mut out);
            assert!(got.is_ok());
            (String::from_utf8_lossy(&out).into_owned(), asked, warned)
        };
        let rows = [65000, 65000, 0, 65001];
        let (out, asked, warned) = run(&["-n"]);
        assert_eq!(asked, [rows, rows].concat());
        let nameless = [65000, 65000, 65001];
        assert_eq!(warned, [nameless, nameless].concat());
        // A backslash prints as itself on Windows, doubled elsewhere
        // (`render::escape`).
        let alice = if cfg!(windows) {
            r"EXAMPLE\alice"
        } else {
            r"EXAMPLE\\alice"
        };
        assert!(out.contains(" root ") && out.contains(alice), "{out}");
        assert!(out.contains("   65000 "), "{out}");
        for argv in [&["-F"][..], &["-FL"], &["-J"]] {
            let (_, asked, warned) = run(argv);
            assert_eq!(asked, [65000, 0, 65001], "{argv:?}");
            assert_eq!(warned, [65000, 65001], "{argv:?}");
        }
        let (out, _, _) = run(&["-F", "pL"]);
        assert!(out.contains("p0\nLroot\n"), "{out}");
        let (_, asked, warned) = run(&["-j"]);
        assert_eq!((asked, warned), (rows.to_vec(), vec![65000, 65000, 65001]));
        for none in [
            &["-Fn"][..],
            &["-J", "-Fn"],
            &["-l"],
            &["-t"],
            &["-l", "-F"],
        ] {
            let (_, asked, warned) = run(none);
            assert!(asked.is_empty() && warned.is_empty(), "{none:?}");
        }
        for quiet in [&["-w"][..], &["+w", "-w"]] {
            let (_, asked, warned) = run(quiet);
            assert_eq!(asked.len(), 8, "{quiet:?}");
            assert!(warned.is_empty(), "{quiet:?}");
        }
        assert_eq!(run(&["-w", "+w"]).2.len(), 6, "+w after -w warns again");
        // A process with no file left is one blank row in the table, and
        // nothing in -F or -J, which print no such process.
        let empty = [owned(65000, None, 0)];
        let (_, asked, warned) = listed(&["-n"], &empty, &mut Vec::new());
        assert_eq!((asked, warned), (vec![65000, 65000], vec![65000, 65000]));
        for argv in [&["-J"][..], &["-F"], &["-F", "pL"]] {
            let mut out = Vec::new();
            let (_, asked, _) = listed(argv, &empty, &mut out);
            assert!(asked.is_empty(), "{argv:?}");
            if argv[0] == "-F" {
                assert!(out.is_empty(), "{argv:?}");
            }
        }
        let names = Names(Default::default());
        let (sel, _) = parsed(&["-n"]);
        let p = owned(7, None, 1);
        assert_eq!(
            super::printuid(&p, &names, &sel, &mut |_| ()).as_deref(),
            Some(&b"ab\xffcd"[..])
        );
        let mut q = owned(9, None, 1);
        q.uid = None;
        assert_eq!(super::printuid(&q, &names, &sel, &mut |_| panic!()), None);
        assert_eq!(*names.0.borrow(), [7]);
    }

    /// A reader that goes away stops the lookups at the next write, as it
    /// stops the C's: the table has asked every row as it sized USER, and
    /// then each row it printed before the write that failed; `-F` and `-j`
    /// each set or line written. Not under miri, where the rows cost time.
    #[test]
    #[cfg_attr(miri, ignore = "hundreds of rows formatted")]
    fn the_lookups_stop_where_the_reader_goes_away() {
        struct Gone(usize);
        impl std::io::Write for Gone {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                if self.0 == 0 {
                    return Err(std::io::ErrorKind::BrokenPipe.into());
                }
                let n = buf.len().min(self.0);
                self.0 -= n;
                Ok(n)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let procs: Vec<lsof_core::Process> = (0..300).map(|i| owned(70000 + i, None, 1)).collect();
        for (argv, sized, per) in [
            (&["-n"][..], 300, 40),
            (&["-F", "pLf"], 0, 10),
            (&["-j"], 0, 60),
        ] {
            let (got, asked, _) = listed(argv, &procs, &mut Gone(2048));
            assert!(got.is_err(), "{argv:?}");
            assert!(asked.len() > sized, "{argv:?}: {}", asked.len());
            assert!(
                asked.len() <= sized + 2048 / per + 1,
                "{argv:?}: {}",
                asked.len()
            );
        }
    }

    /// Whether a run calls the C's `printuid()` at all, which decides
    /// whether a `-r` cycle's failed `stat` of `/etc/passwd` ends it: under
    /// the table but not `-t`, under `-F` and `-J` with `L`, `-J` only with
    /// a row to print, never under `-l`, never for no process (DIVERGENCES
    /// 70; measured by hand with a tmpfs over /etc).
    #[test]
    #[cfg(target_os = "linux")]
    fn a_login_is_looked_up_where_one_is_printed() {
        let procs = [owned(0, Some("root"), 1)];
        let looks = |argv: &[&str], procs: &[lsof_core::Process]| {
            let (sel, format) = parsed(argv);
            super::looks_up_logins(procs, &format, &sel)
        };
        assert!(looks(&["-n"], &procs));
        assert!(!looks(&["-t"], &procs), "-t prints no login");
        assert!(!looks(&["-l"], &procs));
        assert!(looks(&["-F"], &procs));
        assert!(looks(&["-FL"], &procs));
        assert!(!looks(&["-Fp"], &procs));
        assert!(looks(&["-J"], &procs));
        assert!(!looks(&["-J", "-Fn"], &procs));
        assert!(!looks(&["-n"], &[]), "no process, no lookup");
        let bare = [owned(0, Some("root"), 0)];
        assert!(!looks(&["-J"], &bare), "-J prints no process without a row");
        assert!(!looks(&["-F"], &bare), "-F prints no process without a row");
        assert!(looks(&["-n"], &bare), "the table prints its blank row");
    }

    /// `-V`'s lines as `main.c` writes them: the words in one `printf()`,
    /// then the argument `safestrprt(…, 1)` prints, a byte or an escape a
    /// call and a `putc('\n')`; a line with no argument quoted in one call.
    #[test]
    fn a_miss_is_written_a_c_call_at_a_time() {
        let pieces = |line: &str| {
            struct Log(Vec<String>);
            impl std::io::Write for Log {
                fn write(&mut self, d: &[u8]) -> std::io::Result<usize> {
                    self.0.push(String::from_utf8_lossy(d).into_owned());
                    Ok(d.len())
                }
                fn flush(&mut self) -> std::io::Result<()> {
                    Ok(())
                }
            }
            let mut calls = lsof_core::render::Calls::new();
            super::miss_calls(line, &mut calls);
            let mut log = Log(Vec::new());
            calls.write_to(&mut log).unwrap();
            log.0
        };
        assert_eq!(
            pieces("lsof: command not located: a\\\\b"),
            ["lsof: command not located: ", "a", "\\\\", "b", "\n"]
        );
        assert_eq!(
            pieces("lsof: login name (UID 7) not located: jo"),
            ["lsof: login name (UID 7) not located: ", "j", "o", "\n"]
        );
        assert_eq!(
            pieces("lsof: process ID not located: 9"),
            ["lsof: process ID not located: 9\n"]
        );
    }

    /// `-F` under `-r` with `/etc/passwd` gone: the first process's fields
    /// before `L`, the set left open, as the C writes them (measured).
    #[test]
    #[cfg(target_os = "linux")]
    fn the_fields_before_a_login_are_written_first() {
        let mut p = owned(0, Some("root"), 1);
        p.pgid = Some(7);
        p.ppid = Some(1);
        p.command = "sleep".into();
        let joined = |calls: Vec<Vec<u8>>| String::from_utf8(calls.concat()).unwrap_or_default();
        assert_eq!(
            joined(super::before_login(&p, false, Some(&['p', 'L']))),
            format!("p{}\n", p.pid)
        );
        assert_eq!(
            joined(super::before_login(&p, false, None)),
            format!("p{}\ng7\nR1\ncsleep\nu0\n", p.pid)
        );
        assert_eq!(
            joined(super::before_login(&p, true, Some(&['c', 'L', 'f']))),
            format!("p{}\0csleep\0", p.pid)
        );
        // A call at a time, as `print_proc()` makes them: `printf("%c%d%c")`
        // for `p`, `putchar('c')`, a `putc()` a byte, `putchar('\0')`.
        let calls = super::before_login(&p, true, Some(&['c', 'L', 'f']));
        let calls: Vec<&[u8]> = calls.iter().map(Vec::as_slice).collect();
        let pid = format!("p{}\0", p.pid);
        assert_eq!(
            calls,
            [pid.as_bytes(), b"c", b"s", b"l", b"e", b"e", b"p", b"\0"]
        );
    }

    /// A `-V` line is one `printf()` of its words, then the name's bytes, one
    /// call each: they part after the words, whatever the program is called.
    #[test]
    fn a_v_line_parts_after_its_words_whatever_the_name() {
        for name in ["lsof", "", "l", "x: command not located: y"] {
            for words in [
                ": command not located: ",
                ": no command found for regex: ",
                ": no file use located: ",
                ": no file system use located: ",
                ": Internet address not located: ",
                ": login name (UID 7) not located: ",
            ] {
                let line = format!("{name}{words}a: command not located: b");
                let at = super::quoted_from(&line, name).expect("it quotes");
                assert_eq!(line.split_at(at).1, "a: command not located: b", "{line}");
            }
            let line = format!("{name}: no Internet files located");
            assert_eq!(super::quoted_from(&line, name), None);
        }
    }

    /// Parse argv exactly as `main` does and hand back the hint inputs.
    fn parsed(argv: &[&str]) -> (Selection, Format) {
        match parse(argv.iter().map(|s| s.to_string()).collect()) {
            Ok(Action::Run {
                selection, format, ..
            }) => (selection, format),
            other => panic!("expected Action::Run for {argv:?}, got {other:?}"),
        }
    }

    /// The predicate behind the "re-run as Administrator" stderr hint. Hosted
    /// CI runners are always elevated, so the live smoke cases for the
    /// unelevated branch (`privilege-hint-unelevated`, `suppress-warnings-
    /// dash-w`) SKIP there and only run on real hardware; these tests pin the
    /// same argv → hint decisions portably on every push. The residue a unit
    /// test cannot cover — `is_elevated()`'s token query itself — is the
    /// per-release manual checkpoint in docs/road-to-1.0.md.
    #[test]
    fn privilege_hint_prints_only_unelevated_table_mode() {
        // The smoke case `privilege-hint-unelevated`: plain `-p <pid>` run.
        let (sel, fmt) = parsed(&["-p", "1234"]);
        assert!(wants_privilege_hint(false, &sel, &fmt));
        // Elevated: same argv, no hint (the smoke case's Skip branch).
        assert!(!wants_privilege_hint(true, &sel, &fmt));
        // A bare system-wide run hints too.
        let (sel, fmt) = parsed(&[]);
        assert!(wants_privilege_hint(false, &sel, &fmt));
    }

    #[test]
    fn privilege_hint_suppressed_by_dash_w() {
        // The smoke case `suppress-warnings-dash-w`: `-w -p <pid>`, unelevated.
        let (sel, fmt) = parsed(&["-w", "-p", "1234"]);
        assert!(!wants_privilege_hint(false, &sel, &fmt));
    }

    #[test]
    fn privilege_hint_absent_for_queries_needing_no_elevation() {
        // The smoke case `inet-no-privilege-hint`: `-i` never hints.
        let (sel, fmt) = parsed(&["-nP", "-i"]);
        assert!(!wants_privilege_hint(false, &sel, &fmt));
        // `-U` implies the ETW path with its own explicit privilege error.
        let (sel, fmt) = parsed(&["-U"]);
        assert!(!wants_privilege_hint(false, &sel, &fmt));
        // Path lookups go through the Restart Manager, no elevation needed.
        let (sel, fmt) = parsed(&["C:\\some\\file.txt"]);
        assert!(!wants_privilege_hint(false, &sel, &fmt));
        let temp = std::env::temp_dir().to_string_lossy().into_owned();
        let (sel, fmt) = parsed(&["+D", &temp]);
        assert!(!wants_privilege_hint(false, &sel, &fmt));
    }

    #[test]
    fn privilege_hint_never_touches_machine_formats() {
        // -F / -J / -j consumers parse the stream; the hint is table-only.
        // (`-t` is terse *table* output and keeps the hint — on stderr, so
        // `kill $(lsof -t ...)` still reads clean stdout, as with C lsof.)
        for argv in [&["-F"][..], &["-J"], &["-j"]] {
            let (sel, fmt) = parsed(argv);
            assert!(
                !wants_privilege_hint(false, &sel, &fmt),
                "hint must stay off for {argv:?}"
            );
        }
        let (sel, fmt) = parsed(&["-t"]);
        assert!(wants_privilege_hint(false, &sel, &fmt));
    }

    #[test]
    fn canonicalize_resolves_relative_and_keeps_missing() {
        // A real relative path resolves to an absolute one.
        let dir = std::env::temp_dir().join("lsof_rs_canon_test");
        std::fs::create_dir_all(&dir).unwrap();
        let prev = std::env::current_dir().unwrap();
        std::env::set_current_dir(&dir).unwrap();
        let mut p = ".".to_string();
        canonicalize_selector(&mut p);
        std::env::set_current_dir(prev).unwrap();
        assert!(
            std::path::Path::new(&p).is_absolute(),
            "relative selector should resolve absolute: {p:?}"
        );
        assert!(
            !p.starts_with("\\\\?\\"),
            "verbatim prefix must be stripped: {p:?}"
        );
        // A path that doesn't exist stays exactly as typed.
        let mut missing = "definitely/not/a/real/path-xyzzy".to_string();
        canonicalize_selector(&mut missing);
        assert_eq!(missing, "definitely/not/a/real/path-xyzzy");
    }

    /// Where names are matched, the path arguments and the `+D` trees are
    /// selected by their long form; `+d` stays as typed, as it always has. A
    /// backend that identifies files keeps every argument as typed, for
    /// `Readlink()` to spell. The Windows smoke suite found this dropped: `+D
    /// %TEMP%`, an 8.3 name on the runner, selected nothing.
    #[test]
    fn names_are_spelt_as_reported_only_where_names_are_matched() {
        use super::spell_names_as_reported;
        use lsof_core::Selection;
        let missing = "definitely/not/a/real/path-xyzzy".to_string();
        let dir = std::env::temp_dir();
        let typed = dir.join(".").to_string_lossy().into_owned();
        let selection = |identified: bool| Selection {
            paths: vec![typed.clone().into(), missing.clone().into()],
            dir_trees: vec![typed.clone()],
            dirs_one_level: vec![typed.clone()],
            paths_identified: identified,
            ..Default::default()
        };
        let mut sel = selection(false);
        spell_names_as_reported(&mut sel);
        let long = {
            let mut p = typed.clone();
            super::canonicalize_selector(&mut p);
            p
        };
        assert_ne!(
            long, typed,
            "the test needs a spelling canonicalize changes"
        );
        assert_eq!(sel.paths, [long.as_str(), missing.as_str()]);
        assert_eq!(sel.dir_trees, [long]);
        assert_eq!(sel.dirs_one_level, std::slice::from_ref(&typed));
        let mut sel = selection(true);
        spell_names_as_reported(&mut sel);
        assert_eq!(sel.paths, [typed.as_str(), missing.as_str()]);
        assert_eq!(sel.dir_trees, [typed]);
    }

    /// The help keeps its layout: an option four columns in, its wrapped
    /// lines eighteen, and nothing past eighty. A `\n\` continuation in the
    /// literal eats the next line's leading spaces, which once printed every
    /// line flush left.
    #[test]
    fn the_help_keeps_its_indentation_and_width() {
        let help = super::usage();
        assert!(help
            .lines()
            .any(|l| l.starts_with("    -p <pids>     select by PID")));
        assert!(help
            .lines()
            .any(|l| l.starts_with("                  on Windows); ^cmd excludes")));
        for line in help.lines() {
            assert!(line.chars().count() <= 80, "too wide: {line:?}");
        }
    }

    /// The help says what this platform names: Linux from /etc/hosts or DNS
    /// and /etc/services, Windows by reverse DNS and a built-in table,
    /// FreeBSD nothing; and where the marker's zone comes from.
    #[test]
    fn the_help_says_what_this_platform_names() {
        let help = super::usage();
        if cfg!(target_os = "linux") {
            assert!(help.contains("service names from /etc/services"));
            assert!(help.contains("(TZ, TZDIR, /etc/localtime)"));
        } else if cfg!(windows) {
            assert!(!help.contains("/etc/services"));
            assert!(help.contains("named by reverse DNS"));
            assert!(help.contains("(TZ's rule string, else UTC)"));
        } else {
            assert!(!help.contains("named (the default)"));
            assert!(help.contains("hosts always print as numbers"));
        }
        assert!(help.contains("after each cycle"));
        assert!(help.contains("-r 1c2mX\n                  is not"));
    }

    #[test]
    fn strip_verbatim_matches_backend_spelling() {
        // Must mirror the backend's normalize_final so both sides of the
        // selection comparison use one spelling.
        use super::strip_verbatim;
        assert_eq!(strip_verbatim("\\\\?\\C:\\a\\b.txt"), "C:\\a\\b.txt");
        assert_eq!(
            strip_verbatim("\\\\?\\UNC\\srv\\share\\f"),
            "\\\\srv\\share\\f"
        );
        assert_eq!(strip_verbatim("C:\\plain"), "C:\\plain");
        assert_eq!(strip_verbatim("/unix/path"), "/unix/path");
    }

    /// `-K`'s search item is reported after the PIDs, and only for an
    /// explicit `-K`, the last of `-K` and `-K i` deciding (DIVERGENCES 33).
    #[test]
    fn no_tasks_located_follows_the_pids_and_only_under_dash_k() {
        use lsof_core::render::Escaper;
        use lsof_core::Located;
        let lines = |argv: &[&str], tasks: bool| {
            let (sel, _) = parsed(argv);
            let located = Located {
                pids: vec![false],
                tasks,
                ..Default::default()
            };
            super::unlocated(&sel, &located, Escaper::UNIX)
        };
        assert_eq!(
            lines(&["-K", "-p", "1"], false),
            ["lsof: process ID not located: 1", "lsof: no tasks located"]
        );
        assert_eq!(
            lines(&["-K", "-p", "1"], true),
            ["lsof: process ID not located: 1"]
        );
        assert_eq!(
            lines(&["-K", "-K", "i", "-p", "1"], false),
            ["lsof: process ID not located: 1"]
        );
        assert_eq!(
            lines(&["-K", "i", "-K", "-p", "1"], false),
            ["lsof: process ID not located: 1", "lsof: no tasks located"]
        );
        assert_eq!(
            lines(&["-p", "1"], false),
            ["lsof: process ID not located: 1"]
        );
    }

    /// `-c /regex/`'s search items follow the names', in the order given,
    /// each the text between its slashes, escaped (DIVERGENCES 38; measured:
    /// `-c /a/ -c abc -V -c /zzz/ -c /yyy/i -c qqq`).
    #[test]
    fn no_command_found_for_regex_follows_the_names_in_the_order_given() {
        use lsof_core::render::Escaper;
        use lsof_core::Located;
        let (sel, _) = parsed(&[
            "-c",
            "/a/",
            "-c",
            "abc",
            "-c",
            "/zzz/",
            "-c",
            "/y\x1by/i",
            "-c",
            "qqq",
            "-p",
            "1",
        ]);
        let lines = |commands: Vec<bool>, command_regexes: Vec<bool>| {
            let located = Located {
                commands,
                command_regexes,
                pids: vec![true],
                ..Default::default()
            };
            super::unlocated(&sel, &located, Escaper::UNIX)
        };
        assert_eq!(
            lines(vec![true, false], vec![true, false, false]),
            [
                "lsof: command not located: qqq",
                "lsof: no command found for regex: zzz",
                "lsof: no command found for regex: y^[y",
            ]
        );
        assert_eq!(
            lines(vec![false, false], vec![false, true, true]),
            [
                "lsof: command not located: qqq",
                "lsof: command not located: abc",
                "lsof: no command found for regex: a",
            ]
        );
        assert!(lines(vec![true, true], vec![true, true, true]).is_empty());
    }

    /// `-c ^`, the exclusion with no name, is an item the C never locates:
    /// `-V` says `command not located: `, the name empty, where the
    /// exclusion stands in the C's list (each `-c` value prepended), and
    /// the run exits 1 (measured: `lsof -V -c ^` prints that one line). A
    /// named exclusion is no item here (DIVERGENCES 13).
    #[test]
    fn an_empty_command_exclusion_is_reported_where_the_c_reports_it() {
        use lsof_core::render::Escaper;
        use lsof_core::Located;
        let lines = |argv: &[&str], commands: Vec<bool>| {
            let (sel, _) = parsed(argv);
            let located = Located {
                commands,
                ..Default::default()
            };
            super::unlocated(&sel, &located, Escaper::UNIX)
        };
        let none = "lsof: command not located: ";
        assert_eq!(lines(&["-c", "^"], vec![]), [none]);
        assert_eq!(lines(&["-c", "^", "-c", "^"], vec![]), [none, none]);
        assert!(
            lines(&["-c", "^x"], vec![]).is_empty(),
            "a named one is no item"
        );
        // Last entered, first reported: `-c a -c ^ -c b`.
        let argv = ["-c", "a", "-c", "^", "-c", "b"];
        assert_eq!(
            lines(&argv, vec![false, false]),
            [
                "lsof: command not located: b",
                none,
                "lsof: command not located: a"
            ]
        );
        assert_eq!(lines(&argv, vec![true, true]), [none]);
        assert_eq!(
            lines(&argv, vec![true, false]),
            ["lsof: command not located: b", none]
        );
        assert_eq!(
            lines(
                &["-c", "^", "-c", "a", "-c", "b", "-c", "^"],
                vec![false, true]
            ),
            [none, "lsof: command not located: a", none]
        );
        // The line as the C prints it: its words, an empty name, a newline.
        let mut calls = lsof_core::render::Calls::new();
        super::miss_calls(none, &mut calls);
        let mut out = Vec::new();
        calls.write_to(&mut out).unwrap();
        assert_eq!(out, b"lsof: command not located: \n");
    }

    /// The C strips trailing slashes from a path argument longer than one
    /// character before it stats it (`arg.c`), keeping one.
    #[test]
    fn trailing_slashes_go_but_one_stays() {
        use super::without_trailing_slashes as strip;
        assert_eq!(strip(b"/d/f/"), b"/d/f");
        assert_eq!(strip(b"f//"), b"f");
        assert_eq!(strip(b"/"), b"/");
        assert_eq!(strip(b"//"), b"/");
        assert_eq!(strip(b"f"), b"f");
        assert_eq!(strip(b""), b"");
        assert_eq!(strip(b"nu/\xff/"), b"nu/\xff");
    }

    /// A path item `Selection::locate` did not mark is reported in its own
    /// words, as typed: `no file use located`, or `no file system use
    /// located` for one that named a file system (DIVERGENCES 60) — and the
    /// last one entered first, as the C walks the list it prepended to
    /// (DIVERGENCES 52).
    #[test]
    fn an_unlocated_path_is_reported_as_typed() {
        use lsof_core::render::Escaper;
        use lsof_core::{Located, PathItem, Selection};
        let sel = Selection {
            path_items: vec![
                PathItem {
                    id: Some(lsof_core::FileId {
                        dev: 0xfe00,
                        ino: 11,
                    }),
                    fs_device: None,
                    name: "./x".into(),
                    spelled: Some("/w/x".into()),
                    fs_mount: None,
                },
                PathItem {
                    id: None,
                    fs_device: Some(42),
                    name: "mnt".into(),
                    spelled: None,
                    fs_mount: None,
                },
            ],
            ..Default::default()
        };
        let lines = |paths: Vec<bool>| {
            let located = Located {
                paths,
                ..Default::default()
            };
            super::unlocated(&sel, &located, Escaper::UNIX)
        };
        assert_eq!(
            lines(vec![false, false]),
            [
                "lsof: no file system use located: mnt",
                "lsof: no file use located: ./x"
            ]
        );
        assert_eq!(
            lines(vec![true, false]),
            ["lsof: no file system use located: mnt"]
        );
        assert!(lines(vec![true, true]).is_empty());
    }

    /// A walk over a tree held in memory: each call it makes, through the
    /// bounded layer, with the limit `-S` gave where the `+D` stood; an
    /// entry whose `lstat` times out is said in the C's words and the walk
    /// goes on to the next; `-w` there mutes it (DIVERGENCES 94, 118). The
    /// tree is spelt with `/`; the walk joins names with the host's separator
    /// (`\\` on Windows), which the tree reads as `/`.
    #[test]
    fn a_walk_makes_every_call_through_the_layer_and_goes_on_past_a_timeout() {
        use lsof_core::safefs::{timed_out, Blocking, FileStat, FsCalls};
        use lsof_core::{Backend, DirArg, SafeFs, Selection};
        use std::cell::RefCell;
        use std::ffi::OsString;
        use std::io;
        use std::path::Path;

        struct Tree(RefCell<Vec<(&'static str, String, u32)>>);
        impl Tree {
            fn note(&self, call: &'static str, p: &Path, limit: u32) -> String {
                let p = p.to_string_lossy().replace(std::path::MAIN_SEPARATOR, "/");
                self.0.borrow_mut().push((call, p.clone(), limit));
                p
            }
            fn node(p: &str, follow: bool) -> io::Result<FileStat> {
                let (mode, ino) = match p {
                    "/w" | "/w/sub" => (0o040_755, p.len() as u64),
                    "/w/a" => (0o100_644, 4),
                    "/w/hung" => return Err(timed_out()),
                    "/w/l" if !follow => (0o120_777, 3),
                    "/w/l" => (0o100_644, 4),
                    _ => return Err(io::Error::from(io::ErrorKind::NotFound)),
                };
                Ok(FileStat {
                    dev: 1,
                    ino,
                    mode,
                    ..FileStat::default()
                })
            }
        }
        impl FsCalls for Tree {
            fn stat(&self, p: &Path, limit: u32) -> io::Result<FileStat> {
                Tree::node(&self.note("stat", p, limit), true)
            }
            fn lstat(&self, p: &Path, limit: u32) -> io::Result<FileStat> {
                Tree::node(&self.note("lstat", p, limit), false)
            }
            fn readlink(&self, p: &Path, limit: u32) -> io::Result<OsString> {
                self.note("readlink", p, limit);
                Err(io::Error::from(io::ErrorKind::InvalidInput))
            }
            fn read_dir(&self, p: &Path, limit: u32) -> io::Result<Vec<OsString>> {
                match self.note("read_dir", p, limit).as_str() {
                    "/w" => Ok(["a", "hung", "l", "sub"].map(OsString::from).to_vec()),
                    _ => Ok(Vec::new()),
                }
            }
        }
        struct Ids;
        impl Backend for Ids {
            fn name(&self) -> &str {
                "ids"
            }
            fn identify_stat(&self, st: &FileStat) -> Option<lsof_core::FileId> {
                Some(lsof_core::FileId {
                    dev: st.dev,
                    ino: st.ino,
                })
            }
            fn identifies_paths(&self) -> bool {
                true
            }
            fn gather(
                &self,
                _: &Selection,
            ) -> Result<Vec<lsof_core::model::Process>, lsof_core::BackendError> {
                Ok(Vec::new())
            }
        }

        let tree = Tree(RefCell::new(Vec::new()));
        let said = RefCell::new(Vec::<String>::new());
        let say = |l: &str| said.borrow_mut().push(l.to_string());
        let fs = SafeFs::new(&tree, &say);
        let dir = DirArg {
            recursive: true,
            dir: "/w".into(),
            cross_filesystems: false,
            cross_symlinks: true,
            warn: true,
            blocking: Blocking {
                limit: 7,
                ..Blocking::default()
            },
            // What the option's `stat` of `/w` said.
            stat: Tree::node("/w", true).unwrap(),
            walked: None,
        };
        let mut sel = Selection {
            paths_identified: true,
            ..Selection::default()
        };
        super::expand_dir(&mut sel, &mut dir.clone(), &Ids, &fs);
        let made = tree.0.take();
        for (c, p, limit) in &made {
            assert_eq!(*limit, 7, "{c} {p}: the limit where +D stood");
        }
        let calls: Vec<(&str, &str)> = made.iter().map(|(c, p, _)| (*c, p.as_str())).collect();
        // One `lstat` an entry, one `stat` more for the link `-x l` follows,
        // and none of the directory itself, which the option `stat`ed
        // (DIVERGENCES 111): the C's calls (`arg.c:876,930,1014,1047`).
        assert_eq!(
            calls,
            [
                ("read_dir", "/w"),
                ("lstat", "/w/a"),
                ("lstat", "/w/hung"),
                ("lstat", "/w/l"),
                ("stat", "/w/l"),
                ("lstat", "/w/sub"),
                ("read_dir", "/w/sub"),
            ]
        );
        // Exactly the C's words; under miri, whose strerror adds `(os error
        // 110)`, those words first.
        let hung = Path::new("/w").join("hung");
        let want = format!(
            "lsof: WARNING: can't lstat({}): {}",
            hung.display(),
            crate::HELP_TIMEOUT
        );
        let warned = said.borrow();
        assert_eq!(warned.len(), 1, "{warned:?}");
        assert!(
            warned[0] == want || (cfg!(miri) && warned[0].starts_with(&want)),
            "{warned:?}"
        );
        drop(warned);
        let items: Vec<String> = sel
            .path_items
            .iter()
            .map(|i| {
                i.name
                    .to_string_lossy()
                    .replace(std::path::MAIN_SEPARATOR, "/")
            })
            .collect();
        assert_eq!(
            items,
            ["/w", "/w/a", "/w/l", "/w/sub"],
            "on past the timeout"
        );
        // Each is its one call's device and inode (DIVERGENCES 101, 111):
        // the directory's from the option's `stat`, an entry's from its
        // `lstat`, and the link's from the `stat` that followed it, its
        // target's (4), not its own (3).
        let ids: Vec<Option<(u64, u64)>> = sel
            .path_items
            .iter()
            .map(|i| i.id.map(|id| (id.dev, id.ino)))
            .collect();
        assert_eq!(
            ids,
            [Some((1, 2)), Some((1, 4)), Some((1, 4)), Some((1, 6))]
        );

        // `-w` where the `+D` stood mutes it; nothing else changes.
        said.borrow_mut().clear();
        let quiet = DirArg { warn: false, ..dir };
        let mut sel = Selection {
            paths_identified: true,
            ..Selection::default()
        };
        super::expand_dir(&mut sel, &mut quiet.clone(), &Ids, &fs);
        assert!(said.borrow().is_empty(), "{:?}", said.borrow());
        assert_eq!(sel.path_items.len(), 4);
    }

    /// The walk's rules (DIVERGENCES 111), each on a tree held in memory
    /// whose `lstat` and `stat` of one path may answer differently, as a
    /// rename between two calls makes them answer: a walk that asked twice
    /// would take the second answer, and these tests see which it took.
    /// Every call is logged. The tree is spelt with `/`; the walk joins with
    /// the host's separator, which the log reads as `/`.
    mod walk {
        use lsof_core::safefs::{FileStat, FsCalls};
        use lsof_core::{errno_text, Backend, DirArg, SafeFs, Selection};
        use std::cell::RefCell;
        use std::ffi::OsString;
        use std::io;
        use std::path::Path;

        // `EACCES`, `ENOTDIR` and `ELOOP`. Their words are whatever this
        // host's `strerror` says, which is what lsof prints, so a test asks
        // `errno_text` for them rather than spelling them.
        const EACCES: i32 = 13;
        const ENOTDIR: i32 = 20;
        const ELOOP: i32 = 40;

        /// One answer of the tree: a file, an error number, or gone.
        #[derive(Clone, Copy, Debug)]
        pub enum Is {
            St(FileStat),
            Errno(i32),
            Gone,
        }

        impl Is {
            fn answer(self) -> io::Result<FileStat> {
                match self {
                    Is::St(st) => Ok(st),
                    Is::Errno(n) => Err(io::Error::from_raw_os_error(n)),
                    Is::Gone => Err(io::Error::from(io::ErrorKind::NotFound)),
                }
            }
        }

        fn st(dev: u64, ino: u64, mode: u32) -> FileStat {
            FileStat {
                dev,
                ino,
                mode,
                ..FileStat::default()
            }
        }
        pub fn reg(dev: u64, ino: u64) -> Is {
            Is::St(st(dev, ino, 0o100_644))
        }
        pub fn dir(dev: u64, ino: u64) -> Is {
            Is::St(st(dev, ino, 0o040_755))
        }
        pub fn lnk(dev: u64, ino: u64) -> Is {
            Is::St(st(dev, ino, 0o120_777))
        }

        /// The top directory as the option's one `stat` saw it: device 1,
        /// inode 1. The tree's own answers for `/v` differ from it, so an
        /// item that carried them would show it.
        pub fn top() -> FileStat {
            st(1, 1, 0o040_755)
        }

        #[derive(Default)]
        pub struct Tree {
            /// A path, its `lstat` and its `stat`.
            pub nodes: Vec<(&'static str, Is, Is)>,
            /// A directory's names, or the error its listing fails with. Any
            /// other path is no directory, and its listing fails as one does.
            pub lists: Vec<(&'static str, Result<Vec<&'static str>, Is>)>,
            log: RefCell<Vec<(&'static str, String)>>,
        }

        impl Tree {
            fn note(&self, call: &'static str, p: &Path) -> String {
                let p = p.to_string_lossy().replace(std::path::MAIN_SEPARATOR, "/");
                self.log.borrow_mut().push((call, p.clone()));
                p
            }
            fn node(&self, p: &str) -> Option<(Is, Is)> {
                self.nodes
                    .iter()
                    .find(|(n, _, _)| *n == p)
                    .map(|(_, l, s)| (*l, *s))
            }
            /// Each call the walk made, in order.
            pub fn calls(&self) -> Vec<(&'static str, String)> {
                self.log.borrow().clone()
            }
            /// How many times the walk made `call` of `p`.
            pub fn count(&self, call: &str, p: &str) -> usize {
                self.log
                    .borrow()
                    .iter()
                    .filter(|(c, q)| *c == call && q == p)
                    .count()
            }
        }

        impl FsCalls for Tree {
            fn stat(&self, p: &Path, _: u32) -> io::Result<FileStat> {
                let p = self.note("stat", p);
                self.node(&p).map_or(Is::Gone, |(_, s)| s).answer()
            }
            fn lstat(&self, p: &Path, _: u32) -> io::Result<FileStat> {
                let p = self.note("lstat", p);
                self.node(&p).map_or(Is::Gone, |(l, _)| l).answer()
            }
            fn readlink(&self, p: &Path, _: u32) -> io::Result<OsString> {
                self.note("readlink", p);
                Err(io::Error::from(io::ErrorKind::InvalidInput))
            }
            fn read_dir(&self, p: &Path, _: u32) -> io::Result<Vec<OsString>> {
                let p = self.note("read_dir", p);
                match self.lists.iter().find(|(n, _)| *n == p) {
                    Some((_, Ok(names))) => Ok(names.iter().map(OsString::from).collect()),
                    Some((_, Err(e))) => e.answer().map(|_| Vec::new()),
                    None => Err(io::Error::from_raw_os_error(ENOTDIR)),
                }
            }
        }

        /// A backend that identifies a file by its device and inode, as
        /// Linux's does.
        struct Ids;
        impl Backend for Ids {
            fn name(&self) -> &str {
                "ids"
            }
            fn identify_stat(&self, st: &FileStat) -> Option<lsof_core::FileId> {
                Some(lsof_core::FileId {
                    dev: st.dev,
                    ino: st.ino,
                })
            }
            fn identifies_paths(&self) -> bool {
                true
            }
            fn gather(
                &self,
                _: &Selection,
            ) -> Result<Vec<lsof_core::model::Process>, lsof_core::BackendError> {
                Ok(Vec::new())
            }
        }

        /// What a walk entered: each item's name, with `/`, and identity.
        pub type Items = Vec<(String, Option<(u64, u64)>)>;

        /// `+d /v`, or `+D /v` when `recursive`, under the `-x` that `x`
        /// spells (`""`, `"f"`, `"l"` or `"fl"`), with warnings on unless
        /// `-w` stood before it, on a backend that identifies files or, with
        /// `identified` false, one that matches names. What it entered, and
        /// what it said.
        pub fn walk_as(
            tree: &Tree,
            recursive: bool,
            x: &str,
            warn: bool,
            identified: bool,
        ) -> (Items, Vec<String>) {
            let said = RefCell::new(Vec::<String>::new());
            let say = |l: &str| said.borrow_mut().push(l.to_string());
            let fs = SafeFs::new(tree, &say);
            let arg = DirArg {
                recursive,
                dir: "/v".into(),
                cross_filesystems: x.contains('f'),
                cross_symlinks: x.contains('l'),
                warn,
                blocking: lsof_core::Blocking::default(),
                stat: top(),
                walked: None,
            };
            let mut sel = Selection {
                paths_identified: identified,
                ..Selection::default()
            };
            super::super::expand_dir(&mut sel, &mut arg.clone(), &Ids, &fs);
            let items = sel
                .path_items
                .iter()
                .map(|i| {
                    let name = i
                        .name
                        .to_string_lossy()
                        .replace(std::path::MAIN_SEPARATOR, "/");
                    (name, i.id.map(|id| (id.dev, id.ino)))
                })
                .collect();
            (items, said.into_inner())
        }

        pub fn walk(tree: &Tree, recursive: bool, x: &str) -> (Items, Vec<String>) {
            walk_as(tree, recursive, x, true, true)
        }

        fn item(name: &str, id: (u64, u64)) -> (String, Option<(u64, u64)>) {
            (name.to_string(), Some(id))
        }

        /// A warning in the C's words: `lsof: WARNING: can't CALL(P)TAIL:
        /// E`, `P` spelt as the walk spells it, `E` this host's words for the
        /// error.
        fn warning(call: &str, name: &str, tail: &str, e: io::Error) -> String {
            let p = Path::new("/v").join(name);
            format!(
                "lsof: WARNING: can't {call}({}){tail}: {}",
                p.display(),
                errno_text(&e)
            )
        }

        /// T1: an entry is what its one `lstat` says. Its `stat` names
        /// another file, on another device, which a second call would have
        /// found; no such call is made.
        #[test]
        fn an_entry_is_identified_by_its_one_lstat() {
            let tree = Tree {
                nodes: vec![("/v/e", reg(1, 10), reg(2, 99))],
                lists: vec![("/v", Ok(vec!["e"]))],
                ..Tree::default()
            };
            let (items, said) = walk(&tree, false, "");
            assert_eq!(items, [item("/v", (1, 1)), item("/v/e", (1, 10))]);
            assert!(said.is_empty(), "{said:?}");
            assert_eq!(tree.count("lstat", "/v/e"), 1);
            assert_eq!(tree.count("stat", "/v/e"), 0, "{:?}", tree.calls());
        }

        /// T2: a link, by its `lstat`, is passed over without `-x l`, with no
        /// other call and nothing said, whatever it leads to.
        #[test]
        fn a_link_by_its_lstat_is_skipped_without_x_l() {
            let tree = Tree {
                nodes: vec![("/v/l", lnk(1, 3), reg(1, 5))],
                lists: vec![("/v", Ok(vec!["l"]))],
                ..Tree::default()
            };
            for x in ["", "f"] {
                let (items, said) = walk(&tree, true, x);
                assert_eq!(items, [item("/v", (1, 1))], "-x {x}");
                assert!(said.is_empty(), "{said:?}");
            }
            assert_eq!(tree.count("stat", "/v/l"), 0, "{:?}", tree.calls());
        }

        /// T3: `+D` descends into what the `lstat` calls a directory, and
        /// into nothing else, whatever a `stat` would say now: a name that
        /// is a file to its `lstat` is not listed, so no `can't opendir` is
        /// said of it, and one that is a directory to its `lstat` is. `+d`
        /// descends into none.
        #[test]
        fn descent_is_decided_by_the_lstat_mode() {
            let tree = || Tree {
                nodes: vec![
                    ("/v/d", dir(1, 20), reg(1, 21)),
                    ("/v/f", reg(1, 30), dir(1, 31)),
                    ("/v/d/in", reg(1, 22), reg(1, 23)),
                    ("/v/f/hidden", reg(1, 32), reg(1, 32)),
                ],
                lists: vec![
                    ("/v", Ok(vec!["d", "f"])),
                    ("/v/d", Ok(vec!["in"])),
                    ("/v/f", Ok(vec!["hidden"])),
                ],
                ..Tree::default()
            };
            let t = tree();
            let (items, said) = walk(&t, true, "");
            assert_eq!(
                items,
                [
                    item("/v", (1, 1)),
                    item("/v/d", (1, 20)),
                    item("/v/f", (1, 30)),
                    item("/v/d/in", (1, 22)),
                ]
            );
            assert!(said.is_empty(), "{said:?}");
            assert_eq!(t.count("read_dir", "/v/d"), 1);
            assert_eq!(t.count("read_dir", "/v/f"), 0, "{:?}", t.calls());
            assert_eq!(t.count("stat", "/v/d") + t.count("stat", "/v/f"), 0);
            let t = tree();
            let (items, _) = walk(&t, false, "");
            assert_eq!(items.len(), 3, "{items:?}");
            assert_eq!(t.count("read_dir", "/v/d"), 0, "{:?}", t.calls());
        }

        /// T4: under `-x l` a link is followed by exactly one `stat`, and
        /// that `stat` is the entry: its identity, on another device here,
        /// and the directory `+D` then lists, by the link's name.
        #[test]
        fn under_x_l_a_link_is_followed_exactly_once() {
            let tree = Tree {
                nodes: vec![
                    ("/v/l", lnk(1, 3), dir(2, 7)),
                    ("/v/l/x", reg(1, 8), reg(1, 8)),
                ],
                lists: vec![("/v", Ok(vec!["l"])), ("/v/l", Ok(vec!["x"]))],
                ..Tree::default()
            };
            let (items, said) = walk(&tree, true, "l");
            assert_eq!(
                items,
                [
                    item("/v", (1, 1)),
                    item("/v/l", (2, 7)),
                    item("/v/l/x", (1, 8)),
                ]
            );
            assert!(said.is_empty(), "{said:?}");
            assert_eq!(tree.count("lstat", "/v/l"), 1);
            assert_eq!(tree.count("stat", "/v/l"), 1, "{:?}", tree.calls());
            assert_eq!(tree.count("read_dir", "/v/l"), 1);
        }

        /// T5: `-x f` is judged on the `lstat`'s device, the link's own, and
        /// before the link is followed: a link on the directory's file
        /// system to a file on another is entered under `-x l` alone, as
        /// that file; a file on another file system is passed over without
        /// `-x f`, and entered with it.
        #[test]
        fn x_f_is_judged_on_the_lstat_device() {
            let tree = || Tree {
                nodes: vec![
                    ("/v/l", lnk(1, 3), reg(2, 8)),
                    ("/v/r", reg(2, 9), reg(2, 9)),
                    ("/v/far", lnk(2, 4), reg(1, 5)),
                ],
                lists: vec![("/v", Ok(vec!["l", "r", "far"]))],
                ..Tree::default()
            };
            let t = tree();
            let (items, said) = walk(&t, false, "l");
            assert_eq!(items, [item("/v", (1, 1)), item("/v/l", (2, 8))]);
            assert!(said.is_empty(), "{said:?}");
            // A link on another file system is passed over before it is
            // followed.
            assert_eq!(t.count("stat", "/v/far"), 0, "{:?}", t.calls());
            let (items, _) = walk(&tree(), false, "fl");
            assert_eq!(
                items,
                [
                    item("/v", (1, 1)),
                    item("/v/l", (2, 8)),
                    item("/v/r", (2, 9)),
                    item("/v/far", (1, 5)),
                ]
            );
            let (items, _) = walk(&tree(), false, "f");
            assert_eq!(items, [item("/v", (1, 1)), item("/v/r", (2, 9))]);
        }

        /// T6: every entry is held to the top directory's file system, its
        /// option-time `st_dev`, those of a directory reached through a
        /// link to another file system too, until `-x f`.
        #[test]
        fn ddev_is_the_top_directory_device_throughout() {
            let tree = || Tree {
                nodes: vec![
                    ("/v/l", lnk(1, 3), dir(2, 7)),
                    ("/v/l/x", reg(2, 8), reg(2, 8)),
                    ("/v/l/y", reg(1, 9), reg(1, 9)),
                ],
                lists: vec![("/v", Ok(vec!["l"])), ("/v/l", Ok(vec!["x", "y"]))],
                ..Tree::default()
            };
            let (items, _) = walk(&tree(), true, "l");
            assert_eq!(
                items,
                [
                    item("/v", (1, 1)),
                    item("/v/l", (2, 7)),
                    item("/v/l/y", (1, 9)),
                ]
            );
            let (items, _) = walk(&tree(), true, "fl");
            assert_eq!(
                items,
                [
                    item("/v", (1, 1)),
                    item("/v/l", (2, 7)),
                    item("/v/l/x", (2, 8)),
                    item("/v/l/y", (1, 9)),
                ]
            );
        }

        /// T7: an entry whose `lstat` fails is said once, in the C's words
        /// and with that call's error, unless it is gone; it is no search
        /// item, it is not asked again, and the walk goes on.
        #[test]
        fn an_lstat_error_warns_once_unless_enoent() {
            let tree = Tree {
                nodes: vec![
                    ("/v/a", Is::Errno(EACCES), reg(1, 10)),
                    ("/v/b", Is::Gone, reg(1, 11)),
                    ("/v/c", reg(1, 12), reg(1, 12)),
                ],
                lists: vec![("/v", Ok(vec!["a", "b", "c"]))],
                ..Tree::default()
            };
            let (items, said) = walk(&tree, true, "fl");
            assert_eq!(items, [item("/v", (1, 1)), item("/v/c", (1, 12))]);
            let e = io::Error::from_raw_os_error(EACCES);
            assert_eq!(said, [warning("lstat", "a", "", e)]);
            for p in ["/v/a", "/v/b"] {
                assert_eq!(tree.count("lstat", p), 1, "{p}");
                assert_eq!(tree.count("stat", p), 0, "{p}");
            }
        }

        /// T8: a link `-x l` cannot follow is said in the C's words, its
        /// spelling included (`symbolc`), unless it dangles; it is no search
        /// item either way.
        #[test]
        fn a_follow_error_warns_symbolc_unless_enoent() {
            let tree = Tree {
                nodes: vec![
                    ("/v/loop", lnk(1, 3), Is::Errno(ELOOP)),
                    ("/v/dangle", lnk(1, 4), Is::Gone),
                ],
                lists: vec![("/v", Ok(vec!["loop", "dangle"]))],
                ..Tree::default()
            };
            let (items, said) = walk(&tree, true, "l");
            assert_eq!(items, [item("/v", (1, 1))]);
            let e = io::Error::from_raw_os_error(ELOOP);
            assert_eq!(said, [warning("stat", "loop", " symbolc link", e)]);
        }

        /// T10: the walk makes no call on the top directory but its listing.
        /// The directory's item is what the option's `stat` said, and it is
        /// entered before it is listed, so one gone since is still the item,
        /// unlocated, and its listing's `ENOENT` says nothing; another
        /// listing error is said in the C's words.
        #[test]
        fn the_top_directory_is_not_stated_at_walk_time() {
            let tree = Tree {
                nodes: vec![("/v", dir(9, 90), dir(9, 91))],
                lists: vec![("/v", Ok(vec![]))],
                ..Tree::default()
            };
            let (items, said) = walk(&tree, true, "fl");
            assert_eq!(items, [item("/v", (1, 1))]);
            assert!(said.is_empty(), "{said:?}");
            assert_eq!(tree.calls(), [("read_dir", "/v".to_string())]);
            let gone = Tree {
                lists: vec![("/v", Err(Is::Gone))],
                ..Tree::default()
            };
            let (items, said) = walk(&gone, false, "");
            assert_eq!(items, [item("/v", (1, 1))]);
            assert!(said.is_empty(), "{said:?}");
            let shut = Tree {
                lists: vec![("/v", Err(Is::Errno(EACCES)))],
                ..Tree::default()
            };
            let (items, said) = walk(&shut, false, "");
            assert_eq!(items, [item("/v", (1, 1))]);
            let want = format!(
                "lsof: WARNING: can't opendir(/v): {}",
                errno_text(&io::Error::from_raw_os_error(EACCES))
            );
            assert_eq!(said, [want]);
        }

        /// T11: a `-w` given before the option mutes every warning its walk
        /// would give, and changes nothing else.
        #[test]
        fn dash_w_before_the_option_mutes_every_walk_warning() {
            let tree = || Tree {
                nodes: vec![
                    ("/v/a", Is::Errno(EACCES), reg(1, 10)),
                    ("/v/loop", lnk(1, 3), Is::Errno(ELOOP)),
                    ("/v/d", dir(1, 20), dir(1, 20)),
                    ("/v/c", reg(1, 12), reg(1, 12)),
                ],
                lists: vec![
                    ("/v", Ok(vec!["a", "loop", "d", "c"])),
                    ("/v/d", Err(Is::Errno(EACCES))),
                ],
                ..Tree::default()
            };
            let (loud, said) = walk_as(&tree(), true, "l", true, true);
            assert_eq!(said.len(), 3, "{said:?}");
            let (quiet, said) = walk_as(&tree(), true, "l", false, true);
            assert!(said.is_empty(), "{said:?}");
            assert_eq!(quiet, loud);
        }

        /// Where names are matched (Windows), the walk is by name, as it
        /// was: nothing is identified, so no entry is `stat`ed for it; an
        /// entry whose `lstat` fails is still an item, and nothing is said;
        /// and there is no device to hold an entry to, so `-x f` is moot.
        #[test]
        fn where_names_are_matched_the_walk_is_by_name() {
            let tree = Tree {
                nodes: vec![
                    ("/v/a", Is::Errno(EACCES), reg(1, 10)),
                    ("/v/r", reg(2, 9), reg(3, 9)),
                    ("/v/l", lnk(1, 3), dir(2, 7)),
                ],
                lists: vec![("/v", Ok(vec!["a", "r", "l"])), ("/v/l", Ok(vec![]))],
                ..Tree::default()
            };
            let (items, said) = walk_as(&tree, true, "l", true, false);
            let names: Vec<&str> = items.iter().map(|(n, _)| n.as_str()).collect();
            assert_eq!(names, ["/v", "/v/a", "/v/r", "/v/l"]);
            assert!(items.iter().all(|(_, id)| id.is_none()), "{items:?}");
            assert!(said.is_empty(), "{said:?}");
            assert_eq!(tree.count("stat", "/v/r"), 0);
            assert_eq!(tree.count("read_dir", "/v/l"), 1);
        }
    }

    /// A name service that counts what it is asked and names everything.
    #[derive(Default)]
    struct Counting {
        hosts: std::rc::Rc<std::cell::Cell<usize>>,
    }

    impl lsof_core::sockname::NameService for Counting {
        fn host_by_addr(&mut self, _: std::net::IpAddr) -> Option<Vec<u8>> {
            self.hosts.set(self.hosts.get() + 1);
            Some(b"named".to_vec())
        }
        fn service_by_port(&mut self, _: u16, _: &[u8]) -> Option<Vec<u8>> {
            None
        }
        fn for_each_service(&mut self, _: &mut lsof_core::netnames::ServiceVisitor<'_>) {}
    }

    /// One process holding a UDP socket from 127.0.0.1:5000 to `remote`,
    /// named as the backend names it, with `addition` after it.
    fn socket_proc(remote: &str, addition: Option<&str>) -> lsof_core::Process {
        use lsof_core::{AccessMode, FdType, FileType, OpenFile, Protocol, SocketInfo};
        let info = SocketInfo {
            protocol: Protocol::Udp,
            local: Some("127.0.0.1:5000".parse().unwrap()),
            remote: Some(remote.parse().unwrap()),
            state: None,
            tcp: None,
            bound: None,
        };
        let mut f = OpenFile {
            rdev: None,
            fs_device: None,
            file_flags: None,
            lock: None,
            fd: FdType::Handle(4),
            access: AccessMode::ReadWrite,
            file_type: FileType::Ipv4,
            name: info.display_name(false, false),
            device: None,
            size: None,
            offset: None,
            node: None,
            links: None,
            socket: Some(Box::new(info)),
            name_addition: None,
        };
        if let Some(a) = addition {
            f.add_name_addition(a);
        }
        let mut p = owned(0, Some("root"), 0);
        p.files = vec![f].into();
        p
    }

    /// Hosts are named only where NAME prints (DIVERGENCES 154): the table
    /// and `-F` with `n`, never `-t`, `-F` without `n`, or JSON, which gets
    /// the numeric form; each address is asked once across calls (a run's
    /// cycles); an addition after the name is kept, and a name that is not
    /// the backend's composition is left alone.
    #[test]
    fn socket_names_are_asked_only_where_name_prints() {
        let run = |argv: &[&str], procs: &mut [lsof_core::Process]| -> usize {
            let (sel, format) = parsed(argv);
            let counting = Counting::default();
            let asked = counting.hosts.clone();
            let service: std::cell::RefCell<Box<dyn lsof_core::sockname::NameService>> =
                std::cell::RefCell::new(Box::new(counting));
            let names = std::cell::RefCell::new(lsof_core::sockname::SocketNames::new(
                !sel.no_host_resolve,
                !sel.no_port_resolve,
            ));
            super::name_sockets(procs, &format, &sel, &names, &service);
            asked.get()
        };
        let mut procs = vec![socket_proc("10.0.0.2:9", None)];
        assert_eq!(run(&["+n", "-p", "1"], &mut procs), 2);
        assert_eq!(procs[0].files[0].name, "named:5000->named:9");
        for argv in [
            &["+n", "-t", "-p", "1"][..],
            &["+n", "-F", "p", "-p", "1"],
            &["+n", "-J"],
            &["+n", "-j"],
        ] {
            let mut procs = vec![socket_proc("10.0.0.2:9", None)];
            assert_eq!(run(argv, &mut procs), 0, "{argv:?}");
            assert_eq!(
                procs[0].files[0].name, "127.0.0.1:5000->10.0.0.2:9",
                "{argv:?}"
            );
        }
        let mut procs = vec![socket_proc("10.0.0.2:9", None)];
        assert_eq!(run(&["+n", "-F", "pn", "-p", "1"], &mut procs), 2);
        // `-n`: numbers, nothing asked.
        let mut procs = vec![socket_proc("10.0.0.2:9", None)];
        assert_eq!(run(&["-n", "-p", "1"], &mut procs), 0);
        // An addition stays.
        let mut procs = vec![socket_proc("10.0.0.2:9", Some("1234,cmd,4u"))];
        run(&["+n", "-p", "1"], &mut procs);
        assert_eq!(procs[0].files[0].name, "named:5000->named:9 1234,cmd,4u");
        // A row whose NAME is not the composition is not renamed.
        let mut procs = vec![socket_proc("10.0.0.2:9", None)];
        procs[0].files[0].name = "/a/path".into();
        assert_eq!(run(&["+n", "-p", "1"], &mut procs), 0);
        assert_eq!(procs[0].files[0].name, "/a/path");
        // A FreeBSD row's unspecified foreign end is written, and its NAME
        // is the composition all the same (DIVERGENCES 185).
        let mut procs = vec![socket_proc("0.0.0.0:0", None)];
        let f = &mut procs[0].files[0];
        if let Some(info) = f.socket.as_deref_mut() {
            info.tcp = Some(lsof_core::model::TcpExtInfo {
                bsd: Some(Default::default()),
                ..Default::default()
            });
            f.name = lsof_core::sockname::SocketNames::numeric(info);
        }
        assert_eq!(procs[0].files[0].name, "127.0.0.1:5000->*:*");
        assert_eq!(run(&["+n", "-p", "1"], &mut procs), 1);
        assert_eq!(procs[0].files[0].name, "named:5000->*:*");
        // Across cycles one cache: a second pass over the same rows asks
        // nothing more.
        let (sel, format) = parsed(&["+n", "-p", "1"]);
        let counting = Counting::default();
        let asked = counting.hosts.clone();
        let service: std::cell::RefCell<Box<dyn lsof_core::sockname::NameService>> =
            std::cell::RefCell::new(Box::new(counting));
        let names = std::cell::RefCell::new(lsof_core::sockname::SocketNames::new(true, true));
        for _ in 0..3 {
            let mut procs = vec![socket_proc("10.0.0.2:9", None)];
            super::name_sockets(&mut procs, &format, &sel, &names, &service);
        }
        assert_eq!(asked.get(), 2);
    }

    /// A sink that takes `room` bytes, then fails as a pipe whose reader
    /// has gone does.
    struct Closing {
        room: usize,
    }

    impl std::io::Write for Closing {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if self.room == 0 {
                return Err(std::io::ErrorKind::BrokenPipe.into());
            }
            let n = buf.len().min(self.room);
            self.room -= n;
            Ok(n)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Each socket is named as its row is written, as the C's
    /// `printinaddr()` names it as it prints into stdout's buffer: a reader
    /// that goes away after one buffer leaves the rest of the rows unasked,
    /// in the table and under `-F` (DIVERGENCES 154; measured with 300
    /// sockets and `| head -1`: the C 84 queries, `-F pfn` 223).
    #[test]
    fn sockets_are_named_as_their_rows_are_written() {
        // Fewer rows and a smaller buffer under miri, where each row costs
        // about a quarter of a second; the same proportions.
        let (rows, room) = if cfg!(miri) { (40, 512) } else { (200, 4096) };
        let procs: Vec<lsof_core::Process> = (0..rows)
            .map(|i| socket_proc(&format!("10.0.{}.{}:9", i / 100, i % 100 + 1), None))
            .collect();
        // At most the rows `room` bytes hold, and the one local address: a
        // table row is 60 bytes or more here, a `-F pfn` set 27.
        for (argv, most) in [
            (&["+n", "-p", "1"][..], room / 60 + 2),
            (&["+n", "-F", "pfn", "-p", "1"], room / 27 + 2),
        ] {
            let (sel, format) = parsed(argv);
            let counting = Counting::default();
            let asked = counting.hosts.clone();
            let service: std::cell::RefCell<Box<dyn lsof_core::sockname::NameService>> =
                std::cell::RefCell::new(Box::new(counting));
            let names = std::cell::RefCell::new(lsof_core::sockname::SocketNames::new(true, true));
            let got = super::write_listing(
                &mut Closing { room },
                &procs,
                &format,
                &sel,
                &lsof_cli::args::Columns::default(),
                (&names, Some(&service)),
                &mut |p| p.login_bytes().map(Box::from),
            );
            assert_eq!(
                got.map_err(|e| e.kind()),
                Err(std::io::ErrorKind::BrokenPipe),
                "{argv:?}"
            );
            assert!(
                (2..=most).contains(&asked.get()),
                "{argv:?}: {}",
                asked.get()
            );
            // Written whole, every one is asked once (not under miri, where
            // the rows cost the time).
            if cfg!(miri) {
                continue;
            }
            let mut all = Vec::new();
            let names = std::cell::RefCell::new(lsof_core::sockname::SocketNames::new(true, true));
            super::write_listing(
                &mut all,
                &procs,
                &format,
                &sel,
                &lsof_cli::args::Columns::default(),
                (&names, Some(&service)),
                &mut |p| p.login_bytes().map(Box::from),
            )
            .unwrap();
            assert!(String::from_utf8(all)
                .unwrap()
                .contains("named:5000->named:9"));
        }
    }

    /// Under `-n -P` (and in JSON's numeric `name`) an IPv6 socket's NAME is
    /// the C's numeric form, not the backend's: an IPv4-mapped end makes
    /// both ends IPv4 (`dsock.c:3903-3911`), and an IPv4-compatible address
    /// is glibc's `inet_ntop()` form (`::1.2.3.4`, measured through glibc),
    /// where lsof-rs had printed Rust's (`[::ffff:127.0.0.1]`, `[::102:304]`).
    #[test]
    fn a_mapped_end_is_written_as_the_c_writes_it_under_dash_n_dash_p() {
        use lsof_core::{FileType, Protocol, SocketInfo};
        let v6 = |local: &str, remote: Option<&str>| {
            let mut p = socket_proc("10.0.0.2:9", None);
            let info = SocketInfo {
                protocol: Protocol::Tcp,
                local: Some(local.parse().unwrap()),
                remote: remote.map(|r| r.parse().unwrap()),
                state: None,
                tcp: None,
                bound: None,
            };
            p.files[0].name = info.display_name(false, false);
            p.files[0].file_type = FileType::Ipv6;
            p.files[0].socket = Some(Box::new(info));
            p
        };
        for argv in [&["-n", "-P", "-p", "1"][..], &["-J", "-p", "1"]] {
            let (sel, format) = parsed(argv);
            let service: std::cell::RefCell<Box<dyn lsof_core::sockname::NameService>> =
                std::cell::RefCell::new(Box::new(Counting::default()));
            let names = std::cell::RefCell::new(lsof_core::sockname::SocketNames::new(
                !sel.no_host_resolve,
                !sel.no_port_resolve,
            ));
            let mut procs = vec![
                v6("[::ffff:127.0.0.1]:80", Some("[::ffff:127.0.0.2]:5000")),
                v6("[::1.2.3.4]:80", None),
            ];
            let mut out = Vec::new();
            super::name_sockets(&mut procs, &format, &sel, &names, &service);
            super::write_listing(
                &mut out,
                &procs,
                &format,
                &sel,
                &lsof_cli::args::Columns::default(),
                (&names, Some(&service)),
                &mut |p| p.login_bytes().map(Box::from),
            )
            .unwrap();
            let out = String::from_utf8(out).unwrap();
            assert!(
                out.contains("127.0.0.1:80->127.0.0.2:5000"),
                "{argv:?}: {out}"
            );
            assert!(out.contains("[::1.2.3.4]:80"), "{argv:?}: {out}");
            assert!(!out.contains("::ffff"), "{argv:?}: {out}");
        }
    }

    /// What `+r` ends on: a process printed (the C's `n`).
    #[test]
    fn a_cycle_lists_when_it_prints_a_process() {
        let (_, table) = parsed(&["-p", "1"]);
        let (_, fields) = parsed(&["-F", "p", "-p", "1"]);
        let bare = owned(0, Some("root"), 0);
        let one = owned(0, Some("root"), 1);
        assert!(!super::prints_a_process(&[], &table));
        assert!(super::prints_a_process(std::slice::from_ref(&bare), &table));
        assert!(!super::prints_a_process(
            std::slice::from_ref(&bare),
            &fields
        ));
        assert!(super::prints_a_process(std::slice::from_ref(&one), &fields));
    }
}
