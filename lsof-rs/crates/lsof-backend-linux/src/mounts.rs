//! The mount table, from `/proc/mounts`, read as the C's `readmnt()`
//! reads it (`lib/dialects/linux/dmnt.c`).
//!
//! lsof reads a path argument as a **file system name** when it matches a
//! mounted-on directory, and then selects every open file on that filesystem
//! (Lsof.8; `arg.c`'s `ck_file_arg`); `-e` names one, and `-N` selects the
//! files on NFS. This supplies the table those rules need: the mounted-on
//! directory, the mount source, and the device every file on the filesystem
//! carries.
//!
//! Read and kept as bytes: the kernel escapes only space, tab, newline and
//! backslash, so any other byte of a mount point's name comes through raw, and
//! the argument is compared with it byte for byte.

use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::io::Read;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::Path;

use lsof_core::render::Escaper;
use lsof_core::{MountEntry, MountKind, MountRequest, MountSupplement, MountTable, SafeFs};

/// At most this many bytes of `/proc/mounts` are read. The table is the
/// kernel's, but a local user who may mount (a FUSE file system through
/// `fusermount`) chooses its paths, each up to 4,095 bytes and four times
/// that escaped, and `fs.mount-max` allows 100,000 mounts. 64 MiB is two
/// hundred times this host's table (about 2.5 KiB for 26 mounts), and a
/// table of 100,000 mounts of 600 bytes each; what lies past it is not read,
/// and those mounts are not in the table (DIVERGENCES 129). The C reads it
/// all, into a `malloc` per mount.
pub const MOUNTS_MAX_BYTES: u64 = 64 << 20;

/// `      Output information may be incomplete.`: the line the C prints after
/// a warning that the listing may lack something.
const INCOMPLETE: &str = "      Output information may be incomplete.";

/// `/proc/mounts`, at most `cap` bytes of it: a table longer than that
/// is cut after the last whole line within it, so no mount is read in part.
/// The C's words when it cannot be opened (`can't fopen(/proc/mounts, "r"):
/// ...`, see [`load`]); empty when a read fails once it is open, where the
/// C's `fgets()` loop ends.
fn read_capped(path: &Path, cap: u64) -> Result<Vec<u8>, String> {
    let mut text = Vec::new();
    let file = open_table(path)?;
    // One byte past the cap tells a table that ends there from a longer one.
    if file
        .take(cap.saturating_add(1))
        .read_to_end(&mut text)
        .is_err()
    {
        return Ok(Vec::new());
    }
    if text.len() as u64 > cap {
        let within = &text[..text.len() - 1];
        let keep = within
            .iter()
            .rposition(|&b| b == b'\n')
            .map_or(0, |nl| nl + 1);
        text.truncate(keep);
    }
    Ok(text)
}

/// The table at `path`, opened, or the C's words for one it cannot open
/// (`readmnt()`, `dmnt.c:391-397`): `lsof: can't fopen(/proc/mounts, "r"):
/// ERR`.
///
/// Opened without waiting ([`crate::text::open_unwaiting`]): the table is
/// read in lsof's own process, and where `/proc` is not procfs a FIFO in the
/// table's place held the open for ever, as it holds the C's `fopen()`
/// (measured). A FIFO there is refused instead, in these same words with
/// `No such device or address`, the reason the kernel gives for a socket
/// there (the C's line too, measured). A directory is opened, as the C's
/// `fopen()` opens it, and read as the empty table it reads.
///
/// A device there is a table only if it is empty: `/dev/null`, which is
/// how a sandbox masks a `/proc` file, and which the C reads as no mount
/// at all (measured). One that has a byte to give, or that would have to
/// be waited on, is refused like the FIFO, after one read of one byte. The
/// C reads it: `/dev/zero` is one line that never ends to glibc's
/// `getmntent()`, whose buffer grows with it until memory runs out
/// (measured: 4.47 GB in five seconds, and the kernel killed another
/// process for it).
fn open_table(path: &Path) -> Result<std::fs::File, String> {
    use std::os::unix::fs::FileTypeExt;
    let refused = |e: &std::io::Error| {
        format!(
            "{}: can't fopen({}, \"r\"): {}",
            lsof_core::program::program(),
            Escaper::for_host().bytes(path.as_os_str().as_encoded_bytes()),
            lsof_core::errno_text(e)
        )
    };
    let mut file = crate::text::open_unwaiting(path).map_err(|e| refused(&e))?;
    let kind = file.metadata().map_err(|e| refused(&e))?.file_type();
    let device = kind.is_char_device() || kind.is_block_device();
    if device && !matches!(file.read(&mut [0u8; 1]), Ok(0)) {
        return Err(refused(&std::io::Error::from_raw_os_error(
            crate::text::ENXIO,
        )));
    }
    Ok(file)
}

/// What the C says of the host's table where it cannot open it, `None`
/// where it can: asked where no helper can be started, since the C, whose
/// child is a fork, goes on from there to the table and ends at it
/// ([`crate::safefs::no_helper`]). The question cannot wait: the open is
/// [`open_table`]'s.
pub(crate) fn unopenable() -> Option<String> {
    open_table(Path::new(PROC_MOUNTS)).err()
}

/// Where the kernel lists this process's mounts: `/proc/mounts`, the name
/// the C opens (`dmnt.c:391`, `PROCFS "/mounts"`). It is a link to
/// `self/mounts`, so the two read the same table, except where a file is
/// bound over the link itself, which a process's own `/proc/self` does not
/// see (measured: how the differential lists an NFS mount on a host that has
/// none, DIVERGENCES 124).
const PROC_MOUNTS: &str = "/proc/mounts";

/// Read the host's mount table and examine it as the C does
/// ([`resolve_table`]), through `fs`, the bounded layer, under the options in
/// force where the C reads it.
///
/// A table that cannot be opened ends the run as the C's `readmnt()` ends
/// it: `lsof: can't fopen(/proc/mounts, "r"): No such file or directory`
/// and exit 1 (measured, with a `proc` mounted `subset=pid`, which has no
/// `/proc/mounts`; and `Permission denied` for a file bound over it that
/// cannot be read). It had been read as an empty table, in silence: no NFS
/// mount listed, so every per-file `stat` was made in lsof itself, unbounded,
/// on a host whose own `/proc/self/mounts` lists one; and `-e`, `-N`, a file
/// system argument and the mount warnings had nothing to go on. Falling back
/// to `/proc/self/mounts` would keep those, but then lsof-rs would read a
/// table the C does not, and list where the C refuses to. The C is no less
/// safe here: it stops before any file is looked at.
pub fn load(req: &MountRequest, fs: &SafeFs) -> MountTable {
    match load_from(Path::new(PROC_MOUNTS), MOUNTS_MAX_BYTES, req, fs) {
        Ok(table) => table,
        Err(line) => {
            lsof_core::safefs::to_stderr(&line);
            // The C's `Exit()`: stdout flushed, then 1.
            lsof_core::safefs::exit(1);
        }
    }
}

/// [`load`] of the table at `path`, at most `cap` bytes of it: the one place
/// the table is read for its mounts, so a test reads it under a cap it can
/// pass (DIVERGENCES 129), and the C's words where it cannot be opened.
fn load_from(path: &Path, cap: u64, req: &MountRequest, fs: &SafeFs) -> Result<MountTable, String> {
    Ok(resolve_table(
        &parse_mounts(&read_capped(path, cap)?),
        req,
        fs,
    ))
}

/// Whether a mount of type `fstype` is listed, its third field compared
/// exactly as the kernel wrote it, and nothing else: what `-Z` asks of the
/// table. No `stat`, no `readlink`, and no line decoded.
pub fn has_type(fstype: &str) -> bool {
    has_type_in(Path::new(PROC_MOUNTS), MOUNTS_MAX_BYTES, fstype)
}

/// [`has_type`] of the table at `path`, at most `cap` bytes of it, as
/// [`load_from`] reads it. A table that cannot be opened lists nothing, and
/// says nothing: `-Z`'s question is libselinux's in the C, which reads the
/// table the same way and is silent (measured: `-Z limited to SELinux`).
fn has_type_in(path: &Path, cap: u64, fstype: &str) -> bool {
    read_capped(path, cap)
        .unwrap_or_default()
        .split(|&b| b == b'\n')
        .any(|line| line.split(|&b| b == b' ').nth(2) == Some(fstype.as_bytes()))
}

/// Whether the C skips a mount before it looks at it at all (`dmnt.c:420-434`):
/// an automounter's (a source whose FIRST `:` is followed by `(pid`, in any
/// case: `server:(pid1234)`, the BSD `amd` spelling), and a mount of type
/// `autofs`, `pipefs` or `sockfs`, in any case. Nothing of it is read, `stat`ed
/// or recorded: a path argument naming its directory is a plain file, `+f` of
/// its source is `not a file system`, and `-e` of it is refused (measured).
/// So an autofs mount point is never `stat`ed, and never mounted by lsof.
fn skipped(line: &MountLine) -> bool {
    let src = line.source.as_bytes();
    let automounter = src.iter().position(|&b| b == b':').is_some_and(|colon| {
        src[colon + 1..]
            .get(..4)
            .is_some_and(|w| w.eq_ignore_ascii_case(b"(pid"))
    });
    let ty = line.fstype.as_bytes();
    automounter
        || [&b"autofs"[..], b"pipefs", b"sockfs"]
            .iter()
            .any(|t| ty.eq_ignore_ascii_case(t))
}

/// `nfs`, `nfs3` or `nfs4`, in any case (`dmnt.c:497-499`, `strcasecmp`).
fn is_nfs(fstype: &OsStr) -> bool {
    let ty = fstype.as_bytes();
    [&b"nfs"[..], b"nfs3", b"nfs4"]
        .iter()
        .any(|t| ty.eq_ignore_ascii_case(t))
}

/// The most of a mount supplement file that is read (`+m m`, DIVERGENCES
/// 153): one line a mount, so a host of 100,000 mounts of 160 bytes each.
/// A longer file is an error reading it, where the C reads any length.
pub const SUPPLEMENT_MAX_BYTES: u64 = 16 << 20;

/// What one `fgets(buf, sizeof(buf) - 1, fs)` reads of a supplement line:
/// `buf` is `(MAXPATHLEN * 2) + 1` bytes, so 8,191 of them, and a longer
/// line is read as more lines, each counted.
const SUPPLEMENT_LINE: usize = 8191;

/// A supplement's entry: the device, and the line it came from.
type SupplementEntry = (u64, usize);

/// `getmntdev()`'s reading of the supplement file's bytes (`dmnt.c:148-345`):
/// its lines, each a directory, a space, `0x` and hexadecimal digits to the
/// line's end. `None` where any line is wrong, or two give one directory
/// two devices, which the C reports and then discards the file for: every
/// line is read and every complaint made first. A line is what `fgets()`
/// reads, cut at a NUL as the C's string is, its newline dropped; the device
/// wraps past 64 bits as the C's `dev_t` does.
///
/// `first` is the length of the directory whose lookup has the file read:
/// the C compares a repeated directory's length with it rather than with the
/// line's (`mp->dir_name_len == dir_name_len`), so a repeat is found only
/// for a directory that long, and any other repeat is a second entry, the
/// later of which is the one found (the C puts each new entry first). Its
/// complaints go to `say` in its words, the line and the file escaped where
/// the C prints them raw; `warn` (no `-w`) lets the ones `-w` mutes through,
/// and `path duplicate` is said whatever it says.
pub fn parse_supplement(
    text: &[u8],
    file: &[u8],
    first: usize,
    warn: bool,
    say: &mut dyn FnMut(&str),
) -> Option<HashMap<Vec<u8>, SupplementEntry>> {
    let esc = Escaper::UNIX;
    let shown = esc.bytes(file);
    let mut found: HashMap<Vec<u8>, SupplementEntry> = HashMap::new();
    let mut err = false;
    let mut rest = text;
    let mut ln = 0usize;
    while !rest.is_empty() {
        let window = rest.get(..SUPPLEMENT_LINE).unwrap_or(rest);
        let take = window
            .iter()
            .position(|&b| b == b'\n')
            .map_or(window.len(), |nl| nl.saturating_add(1));
        let chunk = rest.get(..take).unwrap_or_default();
        rest = rest.get(take..).unwrap_or_default();
        ln = ln.saturating_add(1);
        let line = chunk.split(|&b| b == 0).next().unwrap_or_default();
        let line = line.split(|&b| b == b'\n').next().unwrap_or_default();
        let quoted = esc.bytes(line);
        if line.first() != Some(&b'/') {
            if warn {
                say(&format!(
                    "{}: {shown} line {ln}: no path: \"{quoted}\"",
                    lsof_core::program::program()
                ));
            }
            err = true;
            continue;
        }
        let space = line.iter().position(|&b| b == b' ');
        let Some(space) = space
            .filter(|&at| line.get(at.saturating_add(1)..at.saturating_add(3)) == Some(&b"0x"[..]))
        else {
            if warn {
                say(&format!(
                    "{}: {shown} line {ln}: no device: \"{quoted}\"",
                    lsof_core::program::program()
                ));
            }
            err = true;
            continue;
        };
        let path = line.get(..space).unwrap_or_default();
        let digits = line.get(space.saturating_add(3)..).unwrap_or_default();
        let hex = digits.iter().take_while(|b| b.is_ascii_hexdigit()).count();
        if hex != digits.len() {
            if warn {
                say(&format!(
                    "{}: {shown} line {ln}: illegal device: \"{quoted}\"",
                    lsof_core::program::program()
                ));
            }
            err = true;
            continue;
        }
        let dev = digits.iter().fold(0u64, |dev, &b| {
            let d = char::from(b).to_digit(16).map_or(0, u64::from);
            (dev << 4).wrapping_add(d)
        });
        if path.len() == first {
            if let Some(&(had, at)) = found.get(path) {
                if had != dev {
                    say(&format!(
                        "{}: {shown} line {ln} path duplicate of {at}: \"{quoted}\"",
                        lsof_core::program::program()
                    ));
                    err = true;
                }
                continue;
            }
        }
        found.insert(path.to_vec(), (dev, ln));
    }
    (!err).then_some(found)
}

/// The supplement of one run: read at the first mount that needs it, at
/// most once (`getmntdev()`'s `static int err`, and its hash).
#[derive(Debug, Default)]
pub struct Supplement {
    state: SupplementState,
}

#[derive(Debug, Default)]
enum SupplementState {
    #[default]
    Unread,
    Read(HashMap<Vec<u8>, SupplementEntry>),
    Failed,
}

/// The file's bytes, or the C's words for why there are none (each muted
/// by `-w`): `access()` failing (`WARNING: access F: ERR`), `fopen()`
/// failing past it (`can't open(F): ERR`: a socket, measured), a file that
/// cannot be read through to its end (`error reading F`: a directory, as the
/// C says). Where the C would wait or read with no bound, lsof-rs reads
/// nothing and says `error reading F` too: a FIFO or a pipe (measured: the
/// C's `fopen()` waits for ever on one with no writer, and reads one that
/// has a writer, `printf … | lsof +m /dev/stdin`, until the writer closes
/// it, which may be never), a device, or a file past
/// [`SUPPLEMENT_MAX_BYTES`] (opened, read to that bound and refused). No
/// FIFO or device named as the file is opened, and the rest are opened
/// without blocking: one put in a regular file's place after the look may
/// be opened, cannot hold the open, and is refused unread (DIVERGENCES 153).
///
/// A name that leads to a descriptor lsof was started with (`/dev/fd/9`,
/// `/proc/self/fd/9`, `<(cmd)`) is `WARNING: access F: No such file or
/// directory`, as in the C: both have closed every descriptor from 3 up by
/// now (`closefrom_shim(ctx, 3)`; `lsof-sigpipe`'s constructor).
fn supplement_bytes(path: &OsStr) -> Result<Vec<u8>, String> {
    supplement_bytes_as(path, &readable_by_the_real_user)
}

/// `access(path, R_OK)`, the C's `is_readable()` (`lib/misc.c:990-999`):
/// whether the **real** user and group may read the file, whatever the
/// effective ones may. The C asks it before it opens the supplement
/// (`dmnt.c:178`), so that an lsof whose effective user is another (a
/// setuid installation, a wrapper that sets the effective uid alone) reads
/// no file its caller could not read; and one the caller may read and the
/// effective user may not is refused by the open, in other words. Safe:
/// rustix's call, on the path alone.
fn readable_by_the_real_user(path: &OsStr) -> std::io::Result<()> {
    // Not under miri, which has no `access()`: the open decides there.
    if cfg!(miri) {
        return Ok(());
    }
    rustix::fs::access(path, rustix::fs::Access::READ_OK).map_err(std::io::Error::from)
}

/// [`supplement_bytes`], asking `readable` what the C asks `access()`.
fn supplement_bytes_as(
    path: &OsStr,
    readable: &dyn Fn(&OsStr) -> std::io::Result<()>,
) -> Result<Vec<u8>, String> {
    use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
    let shown = Escaper::UNIX.bytes(path.as_bytes()).into_owned();
    // `ACCESSERRFMT`: what `access()` refused, and its reason.
    let access = |e: &std::io::Error| {
        format!(
            "{}: WARNING: access {shown}: {}",
            lsof_core::program::program(),
            lsof_core::errno_text(e)
        )
    };
    // The C's words for an `fopen()` that fails once `access()` has passed
    // (`dmnt.c:192`), whatever the reason.
    let open = |e: &std::io::Error| {
        format!(
            "{}: can't open({shown}): {}",
            lsof_core::program::program(),
            lsof_core::errno_text(e)
        )
    };
    let error = || format!("{}: error reading {shown}", lsof_core::program::program());
    readable(path).map_err(|e| access(&e))?;
    // What the file is, before it is opened: where this fails `fopen()`
    // would, and of the same error.
    let meta = std::fs::metadata(path).map_err(|e| open(&e))?;
    let kind = meta.file_type();
    if kind.is_fifo() || kind.is_char_device() || kind.is_block_device() {
        return Err(error());
    }
    // Not under miri, whose `open` refuses the flag; a FIFO is refused
    // by the type check above there as well.
    let nonblocking = if cfg!(miri) {
        0
    } else {
        i32::try_from(rustix::fs::OFlags::NONBLOCK.bits()).unwrap_or(0)
    };
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nonblocking)
        .open(path)
        .map_err(|e| open(&e))?;
    if !file.metadata().is_ok_and(|m| m.is_file()) {
        return Err(error());
    }
    let mut text = Vec::new();
    file.take(SUPPLEMENT_MAX_BYTES.saturating_add(1))
        .read_to_end(&mut text)
        .map_err(|_| error())?;
    if text.len() as u64 > SUPPLEMENT_MAX_BYTES {
        return Err(error());
    }
    Ok(text)
}

impl Supplement {
    /// `getmntdev()` for mount directory `dir`: its device in the file at
    /// `path`, read now if this is the first lookup. What the read has to
    /// say goes to `fs`'s sink, warnings only where `fs` warns.
    pub fn device(&mut self, path: &OsStr, dir: &[u8], fs: &SafeFs) -> Option<u64> {
        if let SupplementState::Unread = self.state {
            let bytes = supplement_bytes(path);
            self.state = match bytes {
                Ok(text) => {
                    let mut say = |line: &str| fs.tell(line);
                    match parse_supplement(&text, path.as_bytes(), dir.len(), fs.warns(), &mut say)
                    {
                        Some(map) => SupplementState::Read(map),
                        None => SupplementState::Failed,
                    }
                }
                Err(line) => {
                    // `access()`'s and `error reading` are muted by `-w`.
                    if fs.warns() {
                        fs.tell(&line);
                    }
                    SupplementState::Failed
                }
            };
        }
        match &self.state {
            SupplementState::Read(map) => map.get(dir).map(|&(dev, _)| dev),
            _ => None,
        }
    }
}

/// `%#lx`: `0` for zero, else `0x` and the lowercase digits.
fn alternate_hex(n: u64) -> String {
    if n == 0 {
        "0".to_string()
    } else {
        format!("{n:#x}")
    }
}

/// What a `statsafely()` that failed leaves in the C's `struct stat`, which
/// the C prints as the device it assumes where the supplement has none
/// (DIVERGENCES 153): zeros where its child made the call and answered
/// (it zeroes the buffer before the call and sends it whatever happened);
/// what was there before where no child did: under `-b`, under `-O`, and
/// where the child ran out of time or went away.
fn after_failed_stat(fs: &SafeFs, e: &std::io::Error) -> Option<u64> {
    let blocking = fs.blocking();
    let lost = e.raw_os_error().is_some()
        && e.raw_os_error() == lsof_core::safefs::lost_child().raw_os_error();
    (!blocking.avoid && !blocking.in_process && !lsof_core::safefs::is_timed_out(e) && !lost)
        .then_some(0)
}

/// The table as the C's `readmnt()` makes it of the kernel's lines
/// (`dmnt.c:400-660`), mount by mount in the kernel's order:
///
/// 1. A mount it skips ([`skipped`]) is left out before anything is asked.
/// 2. An `-e`/`+e` mount is one whose directory, as the kernel spells it, is
///    exactly an exempt path. It is never `stat`ed, nor its source; `+e`'s
///    directory and source are not `Readlink()`ed either.
/// 3. The directory is spelt by `Readlink()`. One it gives up on is dropped,
///    with its message and the `Output information` line, unless `-w`; one
///    whose spelling does not start with `/` is dropped in silence.
/// 4. A directory already recorded is a duplicate: the first row stays, with
///    its source and type, and the later one is neither `stat`ed nor read.
///    For `/` alone an NFS row replaces a row that is not NFS.
/// 5. The directory is `stat`ed, once. One that cannot be (any error, a
///    timeout and `-b` included) is dropped, with `lsof: WARNING: can't
///    stat() TYPE file system DIR` and the `Output information` line unless
///    `-w`, and was never recorded: a later row of the same directory is
///    tried again (measured: as `nobody`, and under `-b`, each of a host's
///    two `/dev/shm` rows is warned of).
/// 6. The source is spelt by `Readlink()` when it is a path (one it gives up
///    on says so, with no second line, and the mount is kept), and then
///    `stat`ed for whether it is a block device: not for an `-e`/`+e`
///    mount, and in silence.
///
/// Every call goes through `fs`, whose `-b` says `avoiding readlink(DIR)` and
/// `avoiding stat(DIR)` before the warning, so under `-b` each mount prints
/// the C's four lines, a duplicate its own again. The warnings go to `fs`'s
/// sink as they are found, escaped as `safestrprt()` escapes them (`^[`,
/// `\n`), and `-w` (and `-t`) mute them: `fs.warns()`. Measured against the C
/// in a private mount namespace holding each such mount (DIVERGENCES 87, 110).
pub fn resolve_table(lines: &[MountLine], req: &MountRequest, fs: &SafeFs) -> MountTable {
    let esc = Escaper::UNIX;
    let mut table = MountTable::default();
    let mut supplement = Supplement::default();
    // The device in the C's `struct stat sb`, which it reuses for every
    // `stat` it makes and prints where the supplement has nothing for a
    // mount (`assuming dev=…`): what its last `stat` or supplement hit left
    // there, zero to begin with (measured; the C's is uninitialised).
    let mut sb_dev = 0u64;
    // Where each directory recorded is in `table.entries`: the duplicate
    // test asks it of every row, and a table may hold as many rows as the
    // cap lets in (100,000 mounts or more), so a scan of the entries for
    // each would cost the square of that.
    let mut recorded: HashMap<OsString, usize> = HashMap::new();
    for line in lines {
        if skipped(line) {
            continue;
        }
        // The C keeps its list newest first and takes the first match; a
        // path is entered once, so at most one matches.
        let exempt = req.exempt.iter().find(|e| e.path == line.dir);
        let (no_readlink, no_stat) = exempt.map_or((false, false), |e| (e.plus, true));
        let dir = if no_readlink {
            line.dir.clone()
        } else {
            match lsof_core::readlink::resolve(&line.dir, fs) {
                Ok(dir) => dir,
                Err(e) => {
                    if fs.warns() {
                        fs.tell(&format!(
                            "{}: {}",
                            lsof_core::program::program(),
                            e.message(&esc.bytes(line.dir.as_bytes()))
                        ));
                        fs.tell(INCOMPLETE);
                    }
                    continue;
                }
            }
        };
        if dir.as_bytes().first() != Some(&b'/') {
            continue;
        }
        let nfs = is_nfs(&line.fstype);
        // Before the duplicate test: an NFS row dropped as one still counts.
        if nfs && table.has_nfs == 0 {
            table.has_nfs = 1;
        }
        let duplicate = recorded.get(&dir).copied();
        if let Some(i) = duplicate {
            let replaces = dir.as_bytes() == b"/" && table.entries[i].kind != MountKind::Nfs && nfs;
            if !replaces {
                continue;
            }
        }
        let stated = (!no_stat).then(|| fs.stat(Path::new(&dir)));
        let mut supplied = false;
        let device = match stated {
            Some(Ok(st)) => {
                sb_dev = st.dev;
                Some(st.dev)
            }
            failed => {
                if let Some(Err(e)) = &failed {
                    if fs.warns() {
                        fs.tell(&format!(
                            "{}: WARNING: can't stat() {} file system {}",
                            lsof_core::program::program(),
                            esc.bytes(line.fstype.as_bytes()),
                            esc.bytes(dir.as_bytes())
                        ));
                        fs.tell(INCOMPLETE);
                    }
                    if let Some(dev) = after_failed_stat(fs, e) {
                        sb_dev = dev;
                    }
                }
                match &req.supplement {
                    // The supplement is asked for every mount not
                    // `stat`ed, an `-e` one's too, and the mount kept,
                    // with its device or none; what the C says of it is
                    // said whether or not the file had one, and `-w` does
                    // not mute it (`dmnt.c:545-560`).
                    MountSupplement::File(path) => {
                        let hit = supplement.device(path, dir.as_bytes(), fs);
                        if let Some(dev) = hit {
                            sb_dev = dev;
                        }
                        supplied = hit.is_some();
                        fs.tell(&format!(
                            "{}: assuming dev={} for {} from {}",
                            lsof_core::program::program(),
                            alternate_hex(sb_dev),
                            esc.bytes(dir.as_bytes()),
                            esc.bytes(path.as_bytes())
                        ));
                        hit
                    }
                    _ if no_stat => None,
                    _ => continue,
                }
            }
        };
        let kind = if nfs {
            table.has_nfs = 2;
            MountKind::Nfs
        } else if line.fstype.as_bytes() == b"mqueue" {
            // The last one recorded wins, an `-e` one's too, which has none.
            table.mqueue_device = device;
            MountKind::Mqueue
        } else {
            MountKind::Regular
        };
        // `+m`: each mount as it is recorded (`dmnt.c:613-620`), escaped
        // where the C prints its bytes raw.
        if req.supplement == MountSupplement::Print {
            let shown = esc.bytes(dir.as_bytes());
            let line = match device.unwrap_or(0) {
                0 => format!("{shown} 0x0\n"),
                dev => format!("{shown} {dev:#x}\n"),
            };
            table.supplement_out.extend_from_slice(line.as_bytes());
        }
        let (source_resolved, source_is_block) = source(&line.source, exempt, fs, esc, &mut sb_dev);
        let entry = MountEntry {
            dir,
            device,
            source_resolved,
            source_is_block,
            fsname: line.source.clone(),
            kind,
            supplied,
        };
        match duplicate {
            Some(i) => table.entries[i] = entry,
            None => {
                recorded.insert(entry.dir.clone(), table.entries.len());
                table.entries.push(entry);
            }
        }
    }
    table
}

/// A mount's source as the C's `readmnt()` keeps it to compare with a path
/// argument (`dmnt.c:624-656`, `fsnmres` and `fs_mode`): a path — one that
/// starts with `/` — spelt by `Readlink()`, and a block device if what that
/// names is one; a name like `tmpfs` or `proc` as it stands, and never a
/// block device. A path `Readlink()` gives up on matches nothing, and says
/// so, with no `Output information` line, unless `-w`. An `-e` mount's
/// source is read but not `stat`ed, a `+e` mount's neither (`ignrdl`,
/// `ignstat`): measured, `-e` of a mount whose source is a link loop prints
/// the loop's message, `+e` of it nothing.
///
/// `canonicalize()` had resolved both, so a relative link — `/dev/mapper/x`
/// -> `../dm-0` — became `/dev/dm-0`, where the C keeps
/// `/dev/mapper/../dm-0`, the spelling the same link gives an argument; and a
/// file in the working directory named like a source turned the name into a
/// path.
fn source(
    raw: &OsStr,
    exempt: Option<&lsof_core::ExemptFs>,
    fs: &SafeFs,
    esc: Escaper,
    sb_dev: &mut u64,
) -> (Option<OsString>, bool) {
    if exempt.is_some_and(|e| e.plus) || raw.as_bytes().first() != Some(&b'/') {
        return (Some(raw.to_os_string()), false);
    }
    match lsof_core::readlink::resolve(raw, fs) {
        Ok(path) => {
            // The C makes this `stat` into the same buffer
            // ([`resolve_table`]'s `sb_dev`).
            let is_block = exempt.is_none()
                && match fs.stat(Path::new(&path)) {
                    Ok(st) => {
                        *sb_dev = st.dev;
                        st.is_block_device()
                    }
                    Err(e) => {
                        if let Some(dev) = after_failed_stat(fs, &e) {
                            *sb_dev = dev;
                        }
                        false
                    }
                };
            (Some(path), is_block)
        }
        Err(e) => {
            if fs.warns() {
                fs.tell(&format!(
                    "{}: {}",
                    lsof_core::program::program(),
                    e.message(&esc.bytes(raw.as_bytes()))
                ));
            }
            (None, false)
        }
    }
}

/// One raw `/proc/mounts` line: what is mounted, and where.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MountLine {
    pub source: OsString,
    pub dir: OsString,
    /// Field 3 — the file-system type (`ext4`, `nfs4`, `tmpfs`), as the
    /// kernel wrote it: the C compares and prints its `fp[2]` without
    /// undoing the escapes, which a FUSE subtype may hold. Bytes, as a
    /// subtype need not be UTF-8.
    pub fstype: OsString,
}

/// The parsing half of [`load`]. Pure, so the fuzz target can drive it with
/// arbitrary bytes, and it must never panic.
///
/// The kernel writes six space-separated fields and escapes space, tab,
/// newline and backslash in the first two as `\040`, `\011`, `\012` and `\134`
/// (`fs/proc_namespace.c` via `seq_path_root`). A mount point with a space in
/// its name is therefore ordinary, not exotic — and splitting on whitespace
/// without decoding those escapes would silently mis-key it. A line with
/// fewer than three fields is no mount, as it is none to the C's `readmnt()`
/// (`get_fields(…) < 3`): it had been kept with an empty type.
///
/// Fields are split as the C's `get_fields()` splits them (`dnode.c:429`,
/// no separator list): leading spaces and tabs are skipped, a run of spaces
/// or tabs is one separator, and a NUL ends the line, as it ends the C's
/// string. Only a faked or bind-mounted table can hold such a line (the
/// kernel writes single spaces and escapes the rest), but there it is a
/// mount to the C; measured against it with tabs, runs of spaces, leading
/// whitespace and a NUL after the type, all four had been dropped or
/// misread here.
pub fn parse_mounts(text: &[u8]) -> Vec<MountLine> {
    let mut out = Vec::new();
    for line in text.split(|&b| b == b'\n') {
        let line = line.split(|&b| b == 0).next().unwrap_or_default();
        let mut f = line
            .split(|&b| b == b' ' || b == b'\t')
            .filter(|field| !field.is_empty());
        let (Some(source), Some(dir), Some(fstype)) = (f.next(), f.next(), f.next()) else {
            continue;
        };
        out.push(MountLine {
            source: unescape_octal(source),
            dir: unescape_octal(dir),
            fstype: OsStr::from_bytes(fstype).to_os_string(),
        });
    }
    out
}

/// Undo the kernel's `\OOO` octal escaping of a mounts-file field.
///
/// Only a backslash followed by exactly three octal digits is an escape; the
/// kernel emits nothing else, and anything else is kept literally rather than
/// guessed at (a mount source is attacker-influenced on a host where users can
/// mount).
fn unescape_octal(b: &[u8]) -> OsString {
    if !b.contains(&b'\\') {
        return OsStr::from_bytes(b).to_os_string();
    }
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 3 < b.len() {
            let d = &b[i + 1..i + 4];
            if d.iter().all(|c| (b'0'..=b'7').contains(c)) {
                // Widened, then masked to a byte exactly as the C does
                // (`cur_ch = temp_ch & 0xff`, dmnt.c): three octal digits reach
                // 511, so `\777` is a value no byte can hold. Computing this in
                // a `u8` overflowed and panicked — found by the fuzz target in
                // seconds, on a field a local user can influence by mounting.
                let v = (d[0] - b'0') as u32 * 64 + (d[1] - b'0') as u32 * 8 + (d[2] - b'0') as u32;
                out.push((v & 0xff) as u8);
                i += 4;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    OsString::from_vec(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use lsof_core::safefs::{Blocking, FileStat, FsCalls};
    use lsof_core::ExemptFs;
    use std::cell::RefCell;
    use std::collections::HashMap;

    #[test]
    fn well_formed_lines_yield_source_and_dir() {
        let t = "/dev/vda / ext4 rw,relatime 0 0\ntmpfs /dev/shm tmpfs rw 0 0\n";
        assert_eq!(
            parse_mounts(t.as_bytes()),
            vec![
                MountLine {
                    source: "/dev/vda".into(),
                    dir: "/".into(),
                    fstype: "ext4".into()
                },
                MountLine {
                    source: "tmpfs".into(),
                    dir: "/dev/shm".into(),
                    fstype: "tmpfs".into()
                },
            ]
        );
    }

    #[test]
    fn the_kernels_octal_escaping_is_undone() {
        // A mount point with a space is ordinary; the kernel writes `\040`.
        // Splitting on whitespace without decoding would key it as `/mnt/my`.
        let t = "/dev/sdb /mnt/my\\040disk ext4 rw 0 0\n";
        assert_eq!(parse_mounts(t.as_bytes())[0].dir, "/mnt/my disk");
        // Tab, newline and backslash are the other three the kernel escapes.
        assert_eq!(unescape_octal(b"a\\011b"), "a\tb");
        assert_eq!(unescape_octal(b"a\\012b"), "a\nb");
        assert_eq!(unescape_octal(b"a\\134b"), "a\\b");
        // Shapes the kernel never writes are kept literally, not guessed at.
        assert_eq!(unescape_octal(b"a\\b"), "a\\b");
        assert_eq!(unescape_octal(b"a\\09"), "a\\09");
        assert_eq!(unescape_octal(b"a\\999"), "a\\999");
        // Three octal digits reach 511; the C masks to a byte and so does this,
        // rather than overflowing. `\777` is 0o777 & 0xff = 0xff, kept as the
        // byte it is.
        assert_eq!(unescape_octal(b"\\101"), "A");
        assert_eq!(unescape_octal(b"\\400"), "\u{0}");
        assert_eq!(unescape_octal(b"\\777"), OsStr::from_bytes(b"\xff"));
        assert_eq!(unescape_octal(b"trailing\\"), "trailing\\");
        assert_eq!(unescape_octal(b""), "");
    }

    #[test]
    fn a_byte_that_is_not_utf8_is_kept() {
        // The kernel writes it raw; a lossy read made it U+FFFD, which no
        // argument that names the mount point can equal, and one spelt with a
        // U+FFFD could.
        let m = parse_mounts(b"/dev/sdb1 /media/\xe9t\xe9 vfat rw 0 0\n");
        assert_eq!(m[0].dir, OsStr::from_bytes(b"/media/\xe9t\xe9"));
        assert_eq!(m[0].source, "/dev/sdb1");
    }

    #[test]
    fn malformed_lines_are_skipped_not_guessed() {
        assert_eq!(parse_mounts(b""), vec![]);
        assert_eq!(parse_mounts(b"onlyonefield\n"), vec![]);
        assert_eq!(parse_mounts(b"src \n"), vec![]);
        // (l) Two fields are no mount to the C (`get_fields(…) < 3`); it had
        // been kept with an empty type.
        assert_eq!(parse_mounts(b"/dev/sda1 /\n"), vec![]);
        assert_eq!(parse_mounts(b"/dev/sda1 / \n"), vec![]);
        // A line with more fields than expected still yields the first three.
        assert_eq!(parse_mounts(b"a b c d e f g\n")[0].dir, "b");
        // Whitespace only, or two fields and a tab, is no mount either.
        assert_eq!(parse_mounts(b"   \t \n"), vec![]);
        assert_eq!(parse_mounts(b"src /d\t\n"), vec![]);
        // A NUL ends the line, as it ends the C's string: two fields left.
        assert_eq!(parse_mounts(b"src /d\0x nfs4 rw 0 0\n"), vec![]);
    }

    /// Fields split as the C's `get_fields()` splits them: leading spaces
    /// and tabs skipped, a run of either one separator, a NUL the end.
    /// Measured against the C with a faked table, each of these lines is
    /// an NFS mount at `/m` to it.
    #[test]
    fn fields_split_as_the_cs_get_fields() {
        let want = MountLine {
            source: "srv:/x".into(),
            dir: "/m".into(),
            fstype: "nfs4".into(),
        };
        for line in [
            &b"srv:/x\t/m\tnfs4\trw\t0\t0\n"[..],
            b"srv:/x   /m  nfs4 rw 0 0\n",
            b" srv:/x /m nfs4 rw 0 0\n",
            b"\tsrv:/x /m nfs4 rw 0 0\n",
            b" \t srv:/x \t /m\t\t nfs4 \trw 0 0\n",
            b"srv:/x /m nfs4 \t \n",
            b"srv:/x /m nfs4",
            b"srv:/x /m nfs4\0 rw 0 0\n",
        ] {
            assert_eq!(parse_mounts(line), vec![want.clone()], "{line:?}");
        }
        // Neither a carriage return nor a vertical tab separates.
        assert_eq!(parse_mounts(b"srv:/x /m nfs4\r\n")[0].fstype, "nfs4\r");
        assert_eq!(parse_mounts(b"srv:/x\x0b/m nfs4 rw\n")[0].dir, "nfs4");
    }

    #[test]
    fn the_file_system_type_is_field_three_as_written() {
        // `-N` selects on it. The C compares and prints field 3 as the kernel
        // wrote it, escapes and all.
        let t = "/dev/sda1 / ext4 rw,relatime 0 0\n\
                 server:/export /mnt/nfs nfs4 rw 0 0\n\
                 tmpfs /dev/shm tmpfs rw 0 0\n\
                 s /f fuse.a\\040b rw 0 0\n";
        let m = parse_mounts(t.as_bytes());
        assert_eq!(m.len(), 4);
        assert_eq!(m[0].fstype, "ext4");
        assert_eq!(m[1].fstype, "nfs4");
        assert_eq!(m[1].dir, "/mnt/nfs");
        assert_eq!(m[2].fstype, "tmpfs");
        assert_eq!(m[3].fstype, "fuse.a\\040b");
    }

    /// A past-the-cap table is cut at a line, and a short one is whole.
    #[test]
    fn a_table_past_the_cap_is_cut_after_a_whole_line() {
        let tmp = std::env::temp_dir().join(format!("lsof-rs-mounts-cap-{}", std::process::id()));
        std::fs::write(&tmp, b"a /a t 0 0\nb /b t 0 0\nc /c t 0 0\n").unwrap();
        let read = |cap| read_capped(&tmp, cap).unwrap();
        assert_eq!(read(1 << 20).len(), 33);
        assert_eq!(read(33).len(), 33, "exactly the cap is whole");
        assert_eq!(read(32), b"a /a t 0 0\nb /b t 0 0\n");
        assert_eq!(read(22), b"a /a t 0 0\nb /b t 0 0\n");
        assert_eq!(read(21), b"a /a t 0 0\n");
        assert_eq!(read(5), b"");
        std::fs::remove_file(&tmp).ok();
    }

    /// A table that cannot be opened is the C's error, in its words, not
    /// an empty table read in silence (which turned NFS routing off); `-Z`'s
    /// types are read from nothing, quietly, as libselinux's are.
    #[test]
    fn a_table_that_cannot_be_opened_is_the_cs_error() {
        let quiet = |_: &str| {};
        let fs = SafeFs::new(&lsof_core::InProcess, &quiet);
        let gone = Path::new("/nonexistent-lsof-rs/mounts");
        let e = load_from(gone, 10, &MountRequest::default(), &fs).unwrap_err();
        let want =
            "lsof: can't fopen(/nonexistent-lsof-rs/mounts, \"r\"): No such file or directory";
        // Miri's strerror() adds `(os error 2)` itself.
        assert!(e == want || (cfg!(miri) && e.starts_with(want)), "{e}");
        assert!(!has_type_in(gone, 10, "proc"));
        assert_eq!(PROC_MOUNTS, "/proc/mounts", "the name the C opens");
    }

    /// The table is opened without waiting, whatever is in its place: a
    /// FIFO, which holds the C's `fopen()` for ever (measured: a tmpfs over
    /// `/proc` and `mkfifo /proc/mounts`), is refused at once in the words
    /// the C has for a socket there, which the kernel refuses; a directory
    /// and `/dev/null` are the empty tables the C reads them as (measured).
    #[test]
    #[cfg_attr(miri, ignore = "it makes files")]
    fn a_table_that_is_no_file_is_not_waited_on() {
        let dir = crate::testdir::TestDir::new("mounts-kind");
        let refused = |p: &Path| {
            format!(
                "lsof: can't fopen({}, \"r\"): No such device or address",
                p.to_str().unwrap()
            )
        };
        let fifo = dir.join("fifo");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            std::ffi::CString::new(fifo.as_os_str().as_bytes())
                .unwrap()
                .as_c_str(),
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        // No writer ever opens it: an open that waited would never return,
        // so it is made on a thread of its own and given ten seconds.
        let (tx, rx) = std::sync::mpsc::channel();
        let path = fifo.clone();
        std::thread::spawn(move || {
            let _ = tx.send(open_table(&path).map(drop));
        });
        let opened = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the open waited on the FIFO");
        assert_eq!(opened.unwrap_err(), refused(&fifo));
        let quiet = |_: &str| {};
        let fs = SafeFs::new(&lsof_core::InProcess, &quiet);
        assert_eq!(
            load_from(&fifo, 1 << 20, &MountRequest::default(), &fs).unwrap_err(),
            refused(&fifo)
        );
        assert!(!has_type_in(&fifo, 1 << 20, "proc"));
        // With a writer, too: what it would write is not waited for.
        let writer = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&fifo)
            .unwrap();
        assert_eq!(open_table(&fifo).unwrap_err(), refused(&fifo));
        drop(writer);
        let sock = dir.join("sock");
        let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        assert_eq!(open_table(&sock).unwrap_err(), refused(&sock));
        // A directory opens, as it does for the C, and reads as no mount.
        assert!(open_table(&dir).is_ok());
        assert_eq!(read_capped(&dir, 1 << 20).unwrap(), b"");
        let t = load_from(&dir, 1 << 20, &MountRequest::default(), &fs).unwrap();
        assert!(t.entries.is_empty());
        // So does `/dev/null`, a masked table. A device that has a byte to
        // give is no table, and one byte is all that is read of it: the
        // C's `getmntent()` reads `/dev/zero` as one line with no end, into
        // a buffer that grows until memory runs out (measured).
        let null = Path::new("/dev/null");
        assert_eq!(read_capped(null, 1 << 20).unwrap(), b"");
        assert!(load_from(null, 1 << 20, &MountRequest::default(), &fs).is_ok());
        // (Under a cap of a page here, so that a reader that did read the
        // device would stop.)
        for device in ["/dev/zero", "/dev/urandom", "/dev/full"] {
            let device = Path::new(device);
            assert_eq!(open_table(device).unwrap_err(), refused(device));
            assert_eq!(read_capped(device, 1 << 12).unwrap_err(), refused(device));
            assert!(!has_type_in(device, 1 << 12, "proc"));
        }
    }

    /// Both reads of the table, the mounts and `-Z`'s types, stop at the
    /// cap: what lies past it is neither in the table nor asked about. A
    /// read that skipped the cap had passed the test above, which reads the
    /// file itself (DIVERGENCES 129).
    #[test]
    fn the_table_and_its_types_are_read_up_to_the_cap() {
        let tmp =
            std::env::temp_dir().join(format!("lsof-rs-mounts-cap-at-{}", std::process::id()));
        std::fs::write(&tmp, b"a /a t 0 0\nb /b t 0 0\nc /c u 0 0\n").unwrap();
        let host = Host::default();
        let quiet = |_: &str| {};
        let fs = SafeFs::new(&host, &quiet);
        let t = load_from(&tmp, 22, &MountRequest::default(), &fs).unwrap();
        assert_eq!(dirs(&t), ["/a", "/b"]);
        assert!(host.calls_of("/c").is_empty(), "past the cap, asked");
        assert!(has_type_in(&tmp, 22, "t"));
        assert!(!has_type_in(&tmp, 22, "u"), "past the cap, read");
        assert!(has_type_in(&tmp, 1 << 20, "u"));
        assert!(!has_type_in(&tmp, 1 << 20, "/c"), "the third field alone");
        assert!(!has_type_in(&tmp, 1 << 20, "U"), "as written, exactly");
        std::fs::remove_file(&tmp).ok();
    }

    /// A table as long as the cap may let in is read in time linear in its
    /// rows: 50,000 mounts, every one listed twice, the first row of each
    /// kept, each directory `stat`ed once. A scan of the entries per row
    /// (the duplicate test as it was) made this 2.5e9 comparisons of paths.
    #[test]
    #[cfg_attr(
        miri,
        ignore = "100,000 rows under the interpreter outlast CI's miri job; a timing test means nothing there"
    )]
    fn a_long_table_keeps_each_first_row_in_linear_time() {
        let n = 50_000;
        let mut text = String::new();
        for pass in ["a", "b"] {
            for i in 0..n {
                text.push_str(&format!("{pass}{i} /m/{i} tmpfs rw 0 0\n"));
            }
        }
        let quiet = |_: &str| {};
        let host = Host::default();
        let fs = SafeFs::new(&host, &quiet);
        let start = std::time::Instant::now();
        let t = resolve_table(&table(&text), &MountRequest::default(), &fs);
        let took = start.elapsed();
        assert_eq!(t.entries.len(), n);
        assert!(t
            .entries
            .iter()
            .all(|m| m.source_resolved.as_ref().unwrap().as_bytes()[0] == b'a'));
        assert_eq!(host.calls_of("/m/7"), ["readlink", "stat", "readlink"]);
        assert!(took < std::time::Duration::from_secs(5), "took {took:?}");
    }

    /// The host's file system as a table of answers: what each path `stat`s
    /// to (by default a directory on device 1), which paths are links, and
    /// every call asked, with its limit.
    #[derive(Default)]
    struct Host {
        stats: HashMap<&'static str, std::io::Result<FileStat>>,
        links: HashMap<&'static str, &'static str>,
        asked: RefCell<Vec<(&'static str, String, u32)>>,
    }

    impl Host {
        fn note(&self, call: &'static str, p: &Path, limit: u32) {
            self.asked
                .borrow_mut()
                .push((call, p.to_string_lossy().into_owned(), limit));
        }
        /// Every call made of `path`, by name.
        fn calls_of(&self, path: &str) -> Vec<&'static str> {
            self.asked
                .borrow()
                .iter()
                .filter(|(_, p, _)| p == path)
                .map(|(c, _, _)| *c)
                .collect()
        }
    }

    fn dir_on(dev: u64) -> std::io::Result<FileStat> {
        Ok(FileStat {
            dev,
            mode: 0o040_755,
            ..FileStat::default()
        })
    }

    fn errno(n: i32) -> std::io::Result<FileStat> {
        Err(std::io::Error::from_raw_os_error(n))
    }

    impl FsCalls for Host {
        fn stat(&self, p: &Path, limit: u32) -> std::io::Result<FileStat> {
            self.note("stat", p, limit);
            match self.stats.get(p.to_str().unwrap()) {
                Some(Ok(st)) => Ok(*st),
                Some(Err(e)) => Err(std::io::Error::from(e.kind())),
                None => dir_on(1),
            }
        }
        fn lstat(&self, _: &Path, _: u32) -> std::io::Result<FileStat> {
            unreachable!("the mount table is stat()ed, never lstat()ed")
        }
        fn readlink(&self, p: &Path, limit: u32) -> std::io::Result<OsString> {
            self.note("readlink", p, limit);
            match self.links.get(p.to_str().unwrap()) {
                Some(t) => Ok((*t).into()),
                None => Err(std::io::Error::from_raw_os_error(22)),
            }
        }
        fn read_dir(&self, _: &Path, _: u32) -> std::io::Result<Vec<OsString>> {
            unreachable!("the mount table lists no directory")
        }
    }

    fn table(text: &str) -> Vec<MountLine> {
        parse_mounts(text.as_bytes())
    }

    fn e(path: &str, plus: bool) -> ExemptFs {
        ExemptFs {
            path: path.into(),
            plus,
            device: None,
        }
    }

    /// `resolve_table` over `host`, with `exempt` and the options `blocking`
    /// and `warn`: the table, and every line it said.
    fn resolve_with(
        host: &Host,
        text: &str,
        exempt: Vec<ExemptFs>,
        blocking: Blocking,
        warn: bool,
    ) -> (MountTable, Vec<String>) {
        let said = RefCell::new(Vec::new());
        let say = |l: &str| said.borrow_mut().push(l.to_string());
        let fs = SafeFs::new(host, &say).with(blocking, warn);
        let t = resolve_table(
            &table(text),
            &MountRequest {
                exempt,
                supplement: MountSupplement::None,
            },
            &fs,
        );
        (t, said.into_inner())
    }

    fn resolve(host: &Host, text: &str, exempt: Vec<ExemptFs>) -> (MountTable, Vec<String>) {
        resolve_with(host, text, exempt, Blocking::default(), true)
    }

    /// `resolve_table` under `+m` (`supplement`), `-b`/`-O`/`-S` and `-w`.
    fn resolve_sup(
        host: &Host,
        text: &str,
        exempt: Vec<ExemptFs>,
        supplement: MountSupplement,
        blocking: Blocking,
        warn: bool,
    ) -> (MountTable, Vec<String>) {
        let said = RefCell::new(Vec::new());
        let say = |l: &str| said.borrow_mut().push(l.to_string());
        let fs = SafeFs::new(host, &say).with(blocking, warn);
        let t = resolve_table(&table(text), &MountRequest { exempt, supplement }, &fs);
        (t, said.into_inner())
    }

    fn sup_parse(
        text: &[u8],
        first: usize,
        warn: bool,
    ) -> (Option<Vec<(String, u64)>>, Vec<String>) {
        let mut said = Vec::new();
        let got = parse_supplement(text, b"F", first, warn, &mut |l: &str| {
            said.push(l.to_string())
        });
        let got = got.map(|m| {
            let mut v: Vec<(String, u64)> = m
                .into_iter()
                .map(|(k, (dev, _))| (String::from_utf8_lossy(&k).into_owned(), dev))
                .collect();
            v.sort();
            v
        });
        (got, said)
    }

    /// `getmntdev()`'s reading of a supplement, each rule measured against
    /// the C (DIVERGENCES 153).
    #[test]
    fn a_supplement_is_read_as_getmntdev_reads_it() {
        let ok =
            |pairs: &[(&str, u64)]| Some(pairs.iter().map(|(d, n)| (d.to_string(), *n)).collect());
        assert_eq!(
            sup_parse(b"/proc 0x15\n/dev 0x6\n", 5, true),
            (ok(&[("/dev", 6), ("/proc", 0x15)]), vec![])
        );
        // No newline at the end; `0x` with no digits is 0; case.
        assert_eq!(sup_parse(b"/proc 0xAb", 5, true).0, ok(&[("/proc", 0xab)]));
        assert_eq!(sup_parse(b"/proc 0x\n", 5, true).0, ok(&[("/proc", 0)]));
        // Past 64 bits the device wraps (measured: `0x1234567890abcdef12`
        // is `0x34567890abcdef12`).
        assert_eq!(
            sup_parse(b"/proc 0x1234567890abcdef12\n", 5, true).0,
            ok(&[("/proc", 0x34567890abcdef12)])
        );
        // Each wrong line said, every line read, and the file then discarded.
        let (got, said) = sup_parse(
            b"proc 0x15\n/dev 15\n/x 0x15 \n/y 0xG\n/z 0x1\r\n/ok 0x1\n",
            5,
            true,
        );
        assert_eq!(got, None);
        assert_eq!(
            said,
            [
                "lsof: F line 1: no path: \"proc 0x15\"",
                "lsof: F line 2: no device: \"/dev 15\"",
                "lsof: F line 3: illegal device: \"/x 0x15 \"",
                "lsof: F line 4: illegal device: \"/y 0xG\"",
                "lsof: F line 5: illegal device: \"/z 0x1\\r\"",
            ]
        );
        // `-w` mutes those, but not a duplicate's.
        assert_eq!(sup_parse(b"proc 0x15\n", 5, false), (None, vec![]));
        let (got, said) = sup_parse(b"/proc 0x15\n/proc 0x16\n", 5, false);
        assert_eq!(got, None);
        assert_eq!(said, ["lsof: F line 2 path duplicate of 1: \"/proc 0x16\""]);
        // A duplicate with the same device is passed over in silence.
        assert_eq!(
            sup_parse(b"/proc 0x15\n/proc 0x15\n", 5, true),
            (ok(&[("/proc", 0x15)]), vec![])
        );
        // A duplicate is found only for a directory as long as the first one
        // looked up; any other is a second entry, the later one found.
        assert_eq!(
            sup_parse(b"/proc 0x15\n/proc 0x16\n", 4, true),
            (ok(&[("/proc", 0x16)]), vec![])
        );
        // A NUL ends the line as it ends the C's string; a line longer than
        // `fgets()` reads is more lines.
        let (got, said) = sup_parse(b"/proc\0 0x15\n", 5, true);
        assert_eq!(
            (got, said),
            (
                None,
                vec!["lsof: F line 1: no device: \"/proc\"".to_string()]
            )
        );
        let mut long = b"/a 0x1\n".to_vec();
        long.extend(std::iter::repeat_n(b'/', SUPPLEMENT_LINE));
        long.extend_from_slice(b" 0x2\n");
        let (got, said) = sup_parse(&long, 2, true);
        assert_eq!(got, None);
        assert_eq!(said.len(), 2);
        assert!(
            said[0].starts_with("lsof: F line 2: no device: \"///"),
            "{said:?}"
        );
        assert_eq!(
            said[0].len(),
            "lsof: F line 2: no device: \"\"".len() + SUPPLEMENT_LINE
        );
        assert_eq!(said[1], "lsof: F line 3: no path: \" 0x2\"");
        // Hostile bytes in a complaint are escaped.
        let (_, said) = sup_parse(b"\x1b[2J 0x1\n", 5, true);
        assert_eq!(said, ["lsof: F line 1: no path: \"^[[2J 0x1\""]);
    }

    /// Under `+m m`, a mount not `stat`ed takes its device from the file and
    /// is kept; the C says so for each, with the device its `stat` buffer
    /// holds, and that is the last one there where the file has none
    /// (measured: a file of `/proc` and `/dev` alone gives `/sys` `/proc`'s
    /// 0x15 under `-b`).
    /// What the file is decides what is said of it, and nothing waits on a
    /// FIFO, which the C's `fopen()` waits on for ever (measured), or reads
    /// a device; a socket is the C's `can't open` (measured).
    #[test]
    #[cfg_attr(miri, ignore = "it makes files")]
    fn a_supplement_that_is_no_regular_file_is_not_read() {
        let dir = std::env::temp_dir().join(format!("lsof-rs-supk-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let shown = |p: &Path| p.to_str().unwrap().to_string();
        let sock = dir.join("sock");
        let _ = std::fs::remove_file(&sock);
        let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        assert_eq!(
            supplement_bytes(sock.as_os_str()).unwrap_err(),
            format!(
                "lsof: can't open({}): No such device or address",
                shown(&sock)
            )
        );
        let fifo = dir.join("fifo");
        let _ = std::fs::remove_file(&fifo);
        rustix::fs::mknodat(
            rustix::fs::CWD,
            std::ffi::CString::new(fifo.as_os_str().as_bytes())
                .unwrap()
                .as_c_str(),
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        assert_eq!(
            supplement_bytes(fifo.as_os_str()).unwrap_err(),
            format!("lsof: error reading {}", shown(&fifo))
        );
        assert_eq!(
            supplement_bytes(OsStr::new("/dev/null")).unwrap_err(),
            "lsof: error reading /dev/null"
        );
        // A pipe whose writer holds it open, the supplement in it: the C
        // reads it and takes `/proc`'s device (measured, `printf '/proc
        // 0x15\n' | lsof +m /dev/stdin`); lsof-rs refuses it unread, a read
        // that waits for as long as the writer keeps it.
        let mut holder = std::process::Command::new("sleep")
            .arg("30")
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        {
            use std::io::Write;
            let mut w = holder.stdin.take().unwrap();
            w.write_all(b"/proc 0x15\n").unwrap();
            let pipe = format!("/proc/{}/fd/0", holder.id());
            assert_eq!(
                supplement_bytes(OsStr::new(&pipe)).unwrap_err(),
                format!("lsof: error reading {pipe}")
            );
            drop(w);
        }
        let _ = holder.kill();
        let _ = holder.wait();
        assert_eq!(
            supplement_bytes(dir.as_os_str()).unwrap_err(),
            format!("lsof: error reading {}", shown(&dir))
        );
        let gone = dir.join("gone");
        assert_eq!(
            supplement_bytes(gone.as_os_str()).unwrap_err(),
            format!(
                "lsof: WARNING: access {}: No such file or directory",
                shown(&gone)
            )
        );
        let empty = dir.join("empty");
        std::fs::write(&empty, "").unwrap();
        assert_eq!(supplement_bytes(empty.as_os_str()).unwrap(), b"");
        // The bound: a file of 16 MiB is read, one byte more is not.
        let big = dir.join("big");
        let at_most = usize::try_from(SUPPLEMENT_MAX_BYTES).unwrap();
        std::fs::write(&big, vec![b'/'; at_most]).unwrap();
        assert_eq!(supplement_bytes(big.as_os_str()).unwrap().len(), at_most);
        std::fs::write(&big, vec![b'/'; at_most + 1]).unwrap();
        assert_eq!(
            supplement_bytes(big.as_os_str()).unwrap_err(),
            format!("lsof: error reading {}", shown(&big))
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The supplement is asked of `access()` first, as the C's
    /// `is_readable()` asks (`lib/misc.c:990-999`, `dmnt.c:178`): what it
    /// refuses is `WARNING: access F: ERR` and the file is not opened,
    /// though this process could read it; and once it has passed, a file
    /// that cannot be opened is the C's `can't open(F): ERR`, whatever the
    /// error (`dmnt.c:192`). lsof-rs had asked nothing and read the file as
    /// its effective user, so a caller who could not read a file was quoted
    /// its lines (DIVERGENCES 172).
    #[test]
    #[cfg_attr(miri, ignore = "it writes a file")]
    fn a_supplement_is_asked_of_access_before_it_is_opened() {
        let dir = std::env::temp_dir().join(format!("lsof-rs-supa-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("sup");
        std::fs::write(&file, "/proc 0x15\n").unwrap();
        let shown = file.to_str().unwrap().to_string();
        let asked = std::cell::RefCell::new(Vec::new());
        let refuses = |errno: i32| {
            let asked = &asked;
            move |p: &OsStr| -> std::io::Result<()> {
                asked.borrow_mut().push(p.to_os_string());
                Err(std::io::Error::from_raw_os_error(errno))
            }
        };
        let passes = |_: &OsStr| -> std::io::Result<()> { Ok(()) };
        // Refused: the file is there, and readable, and is not read.
        assert_eq!(
            supplement_bytes_as(file.as_os_str(), &refuses(13)).unwrap_err(),
            format!("lsof: WARNING: access {shown}: Permission denied")
        );
        assert_eq!(
            supplement_bytes_as(file.as_os_str(), &refuses(2)).unwrap_err(),
            format!("lsof: WARNING: access {shown}: No such file or directory")
        );
        // It is asked of the path as given, once.
        assert_eq!(*asked.borrow(), [file.as_os_str(), file.as_os_str()]);
        // Passed: the file is read.
        assert_eq!(
            supplement_bytes_as(file.as_os_str(), &passes).unwrap(),
            b"/proc 0x15\n"
        );
        // Passed, and no file to open (one removed since, or one the
        // effective user cannot reach): the open's words, with its reason.
        let gone = dir.join("gone");
        assert_eq!(
            supplement_bytes_as(gone.as_os_str(), &passes).unwrap_err(),
            format!(
                "lsof: can't open({}): No such file or directory",
                gone.to_str().unwrap()
            )
        );
        let under_a_file = file.join("x");
        assert_eq!(
            supplement_bytes_as(under_a_file.as_os_str(), &passes).unwrap_err(),
            format!(
                "lsof: can't open({}): Not a directory",
                under_a_file.to_str().unwrap()
            )
        );
        // The real question, of this process's real user: a file it wrote
        // may be read, and one that is not there is `ENOENT`.
        assert!(readable_by_the_real_user(file.as_os_str()).is_ok());
        assert_eq!(
            readable_by_the_real_user(gone.as_os_str())
                .unwrap_err()
                .raw_os_error(),
            Some(2)
        );
        assert_eq!(
            supplement_bytes(gone.as_os_str()).unwrap_err(),
            format!(
                "lsof: WARNING: access {}: No such file or directory",
                gone.to_str().unwrap()
            )
        );
        // The table's own file: the C's words where it cannot be opened.
        assert_eq!(
            open_table(&gone).unwrap_err(),
            format!(
                "lsof: can't fopen({}, \"r\"): No such file or directory",
                gone.to_str().unwrap()
            )
        );
        assert!(open_table(&file).is_ok());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// An empty supplement names no mount: each mount not `stat`ed is
    /// `assuming dev=0 … from F` and kept, and the run goes on (the C dies
    /// at its first lookup, exit 139: ledger
    /// `plus-m-file-empty-crashes-the-c`).
    #[test]
    #[cfg_attr(miri, ignore = "it writes a file")]
    fn an_empty_supplement_names_no_mount() {
        let dir = std::env::temp_dir().join(format!("lsof-rs-supe-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("empty");
        std::fs::write(&file, "").unwrap();
        let shown = file.to_str().unwrap().to_string();
        let b = Blocking {
            avoid: true,
            ..Blocking::default()
        };
        let (t, said) = resolve_sup(
            &Host::default(),
            "proc /proc proc rw 0 0\nsysfs /sys sysfs rw 0 0\n",
            vec![],
            MountSupplement::File(file.clone().into()),
            b,
            false,
        );
        assert_eq!(dirs(&t), ["/proc", "/sys"]);
        assert!(t.entries.iter().all(|m| m.device.is_none() && !m.supplied));
        assert_eq!(
            said,
            [
                format!("lsof: assuming dev=0 for /proc from {shown}"),
                format!("lsof: assuming dev=0 for /sys from {shown}"),
            ]
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    #[cfg_attr(miri, ignore = "it writes a supplement file")]
    fn a_mount_not_stated_takes_the_supplements_device() {
        let dir = std::env::temp_dir().join(format!("lsof-rs-sup-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("sup");
        std::fs::write(&file, "/proc 0x15\n/dev 0x6\n").unwrap();
        let shown = file.to_str().unwrap().to_string();
        let text =
            "proc /proc proc rw 0 0\nsysfs /sys sysfs rw 0 0\ndevtmpfs /dev devtmpfs rw 0 0\n";
        let b = Blocking {
            avoid: true,
            ..Blocking::default()
        };
        let host = Host::default();
        let (t, said) = resolve_sup(
            &host,
            text,
            vec![],
            MountSupplement::File(file.clone().into()),
            b,
            false,
        );
        assert_eq!(dirs(&t), ["/proc", "/sys", "/dev"]);
        let devs: Vec<Option<u64>> = t.entries.iter().map(|m| m.device).collect();
        assert_eq!(devs, [Some(0x15), None, Some(6)]);
        assert_eq!(
            said,
            [
                format!("lsof: assuming dev=0x15 for /proc from {shown}"),
                format!("lsof: assuming dev=0x15 for /sys from {shown}"),
                format!("lsof: assuming dev=0x6 for /dev from {shown}"),
            ]
        );
        // A failed `stat` made by the helper leaves zeros in the C's buffer,
        // a timeout what was there; an `-e` mount is never `stat`ed but asks
        // the file too.
        let mut host = Host::default();
        host.stats.insert("/proc", errno(13));
        host.stats.insert("/sys", dir_on(0x22));
        host.stats
            .insert("/dev", Err(lsof_core::safefs::timed_out()));
        let text3 = "proc /proc proc rw 0 0\nsysfs /sys sysfs rw 0 0\ndevtmpfs /dev devtmpfs rw 0 0\nnone /x tmpfs rw 0 0\n";
        let (t, said) = resolve_sup(
            &host,
            text3,
            vec![e("/x", false)],
            MountSupplement::File(file.clone().into()),
            Blocking::default(),
            false,
        );
        let devs: Vec<Option<u64>> = t.entries.iter().map(|m| m.device).collect();
        assert_eq!(devs, [Some(0x15), Some(0x22), Some(6), None]);
        // Which device came from the file (the C's `ds` of `SB_DEV` alone,
        // which `isefsys()` shows for an `-e` mount's files): a hit, for a
        // failed `stat` or a timeout as for one not made; never a `stat`'s,
        // nor a miss.
        let supplied: Vec<bool> = t.entries.iter().map(|m| m.supplied).collect();
        assert_eq!(supplied, [true, false, true, false]);
        assert_eq!(
            said,
            [
                format!("lsof: assuming dev=0x15 for /proc from {shown}"),
                format!("lsof: assuming dev=0x6 for /dev from {shown}"),
                format!("lsof: assuming dev=0x6 for /x from {shown}"),
            ]
        );
        // Where the file has no line, what the buffer held is said: what a
        // good `stat` left, kept by a timeout, zeroed by the helper's failure.
        let mut host = Host::default();
        host.stats.insert("/sys", dir_on(0x22));
        host.stats.insert("/t", Err(lsof_core::safefs::timed_out()));
        host.stats.insert("/a", errno(13));
        let text4 = "sysfs /sys sysfs rw 0 0
none /t tmpfs rw 0 0
none /a tmpfs rw 0 0
";
        let (t, said) = resolve_sup(
            &host,
            text4,
            vec![],
            MountSupplement::File(file.clone().into()),
            Blocking::default(),
            false,
        );
        let devs: Vec<Option<u64>> = t.entries.iter().map(|m| m.device).collect();
        assert_eq!(devs, [Some(0x22), None, None]);
        assert_eq!(
            said,
            [
                format!("lsof: assuming dev=0x22 for /t from {shown}"),
                format!("lsof: assuming dev=0 for /a from {shown}"),
            ]
        );
        // No file: `access()`'s warning once, every mount kept without a
        // device, its line said with the zero the buffer starts with.
        let host = Host::default();
        let missing = dir.join("nosuch");
        let (t, said) = resolve_sup(
            &host,
            text,
            vec![],
            MountSupplement::File(missing.clone().into()),
            b,
            true,
        );
        assert_eq!(t.entries.len(), 3);
        assert!(t.entries.iter().all(|m| m.device.is_none()));
        let m = missing.to_str().unwrap();
        assert!(
            said.contains(&format!(
                "lsof: WARNING: access {m}: No such file or directory"
            )),
            "{said:?}"
        );
        assert!(
            said.contains(&format!("lsof: assuming dev=0 for /sys from {m}")),
            "{said:?}"
        );
        // A directory, a FIFO or a device is an error reading it, read
        // never; so is a file past the bound.
        for path in [dir.clone(), std::path::PathBuf::from("/dev/zero")] {
            let (_, said) = resolve_sup(
                &Host::default(),
                text,
                vec![],
                MountSupplement::File(path.clone().into()),
                b,
                true,
            );
            let p = path.to_str().unwrap();
            assert!(
                said.contains(&format!("lsof: error reading {p}")),
                "{said:?}"
            );
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// `+m`: each mount recorded, as it is recorded, `DIR 0xDEV` or
    /// `DIR 0x0`; a mount left out is not printed (DIVERGENCES 153).
    #[test]
    fn plus_m_prints_each_mount_it_records() {
        let mut host = Host::default();
        host.stats.insert("/proc", dir_on(0x15));
        host.stats.insert("/gone", errno(2));
        let text = "proc /proc proc rw 0 0\nnone /gone tmpfs rw 0 0\nnone /x tmpfs rw 0 0\nnone /proc tmpfs rw 0 0\nnone /e\\033 tmpfs rw 0 0\n";
        let (t, said) = resolve_sup(
            &host,
            text,
            vec![e("/x", false)],
            MountSupplement::Print,
            Blocking::default(),
            false,
        );
        assert_eq!(dirs(&t), ["/proc", "/x", "/e\x1b"]);
        assert_eq!(t.supplement_out, b"/proc 0x15\n/x 0x0\n/e^[ 0x1\n");
        assert!(said.is_empty());
        // Without `+m`, nothing.
        let (t, _) = resolve_sup(
            &host,
            text,
            vec![],
            MountSupplement::None,
            Blocking::default(),
            false,
        );
        assert!(t.supplement_out.is_empty());
    }

    fn dirs(t: &MountTable) -> Vec<&str> {
        t.entries.iter().map(|m| m.dir.to_str().unwrap()).collect()
    }

    /// (a), (b): what the C skips is never asked about, and not recorded.
    #[test]
    fn resolve_table_skips_automounters_and_three_types_before_asking() {
        let host = Host::default();
        let (t, said) = resolve(
            &host,
            "a /a autofs rw 0 0\n\
             b /b AutoFS rw 0 0\n\
             c /c pipefs rw 0 0\n\
             d /d SOCKFS rw 0 0\n\
             srv:(PID12) /e nfs rw 0 0\n\
             srv:(pid1) /f tmpfs rw 0 0\n\
             a:b:(pid1) /g tmpfs rw 0 0\n\
             x:(pi /h tmpfs rw 0 0\n\
             autofsx /i autofsx rw 0 0\n",
            vec![],
        );
        // Only the first `:` counts, and `(pi` is not `(pid`.
        assert_eq!(dirs(&t), ["/g", "/h", "/i"]);
        for skipped in ["/a", "/b", "/c", "/d", "/e", "/f"] {
            assert!(
                host.calls_of(skipped).is_empty(),
                "{skipped} was asked about"
            );
        }
        assert_eq!(t.has_nfs, 0, "a skipped NFS row is no NFS");
        assert!(said.is_empty(), "{said:?}");
    }

    /// (c): an `-e` mount's directory and source are read, never `stat`ed; a
    /// `+e` mount's are not even read. Both are recorded with no device.
    #[test]
    fn resolve_table_never_stats_an_exempt_mount() {
        let host = Host::default();
        let text = "/dev/x /m tmpfs rw 0 0\n/dev/y /p tmpfs rw 0 0\n/dev/z /q tmpfs rw 0 0\n";
        let (t, said) = resolve(&host, text, vec![e("/m", false), e("/p", true)]);
        assert_eq!(dirs(&t), ["/m", "/p", "/q"]);
        assert_eq!(t.entries[0].device, None);
        assert_eq!(t.entries[1].device, None);
        assert_eq!(t.entries[2].device, Some(1));
        assert!(!t.entries[0].source_is_block && !t.entries[1].source_is_block);
        // `-e`: the directory's and the source's components, Readlink()ed.
        assert_eq!(host.calls_of("/m"), ["readlink"]);
        assert_eq!(host.calls_of("/dev/x"), ["readlink"]);
        assert_eq!(
            t.entries[0].source_resolved.as_deref(),
            Some(OsStr::new("/dev/x"))
        );
        // `+e`: nothing at all, and the source kept as it stands.
        assert!(host.calls_of("/p").is_empty());
        assert!(host.calls_of("/dev/y").is_empty());
        assert_eq!(
            t.entries[1].source_resolved.as_deref(),
            Some(OsStr::new("/dev/y"))
        );
        // The rest as ever: read, then stat()ed, source too.
        assert_eq!(host.calls_of("/q"), ["readlink", "stat"]);
        assert_eq!(host.calls_of("/dev/z"), ["readlink", "stat"]);
        // An exempt path is the directory as the kernel spells it, exactly.
        let (t, _) = resolve(&host, text, vec![e("/m/", false)]);
        assert_eq!(t.entries[0].device, Some(1));
        assert!(said.is_empty(), "{said:?}");
    }

    /// (d), (e): a directory listed twice is the first row's, with the top
    /// mount's device, `stat`ed once; one whose `stat` failed was not
    /// recorded, so its next row is tried again.
    #[test]
    fn resolve_table_keeps_the_first_row_of_a_directory_with_its_one_stat() {
        let mut host = Host::default();
        host.stats.insert("/dup", dir_on(0x2f));
        let (t, said) = resolve(
            &host,
            "src_dup_bottom /dup tmpfs rw 0 0\nsrc_dup_top /dup ramfs rw 0 0\n",
            vec![],
        );
        assert_eq!(t.entries.len(), 1);
        assert_eq!(
            t.entries[0].source_resolved.as_deref(),
            Some(OsStr::new("src_dup_bottom"))
        );
        assert_eq!(t.entries[0].device, Some(0x2f));
        // The second row's directory is read, for the duplicate test is on
        // its spelling, and then nothing more.
        assert_eq!(host.calls_of("/dup"), ["readlink", "stat", "readlink"]);
        // So `+f -- src_dup_top` names no file system, and the bottom does.
        use lsof_core::selection::filesystems_named;
        use lsof_core::FilesystemArgs::AlwaysFilesystem;
        let named = |p: &str| filesystems_named(&t.entries, OsStr::new(p), AlwaysFilesystem);
        assert!(named("src_dup_top").is_empty());
        assert_eq!(named("src_dup_bottom"), [0x2f]);
        assert!(said.is_empty());

        let mut host = Host::default();
        host.stats.insert("/a", errno(2));
        let (t, said) = resolve(&host, "s1 /a tmpfs rw 0 0\ns2 /a tmpfs rw 0 0\n", vec![]);
        assert!(t.entries.is_empty());
        assert_eq!(
            host.calls_of("/a"),
            ["readlink", "stat", "readlink", "stat"]
        );
        let pair = [
            "lsof: WARNING: can't stat() tmpfs file system /a",
            "      Output information may be incomplete.",
        ];
        assert_eq!(said, [pair, pair].concat());
        // A later row that can be stat()ed is recorded.
        let mut host = Host::default();
        host.stats.insert("/a", errno(2));
        let calls = RefCell::new(0);
        struct Second<'a>(&'a Host, &'a RefCell<u32>);
        impl FsCalls for Second<'_> {
            fn stat(&self, p: &Path, l: u32) -> std::io::Result<FileStat> {
                *self.1.borrow_mut() += 1;
                if *self.1.borrow() == 1 {
                    self.0.stat(p, l)
                } else {
                    dir_on(9)
                }
            }
            fn lstat(&self, p: &Path, l: u32) -> std::io::Result<FileStat> {
                self.0.lstat(p, l)
            }
            fn readlink(&self, p: &Path, l: u32) -> std::io::Result<OsString> {
                self.0.readlink(p, l)
            }
            fn read_dir(&self, p: &Path, l: u32) -> std::io::Result<Vec<OsString>> {
                self.0.read_dir(p, l)
            }
        }
        let second = Second(&host, &calls);
        let fs = SafeFs::new(&second, &|_: &str| {});
        let t = resolve_table(
            &table("s1 /a tmpfs rw 0 0\ns2 /a xfs rw 0 0\n"),
            &MountRequest::default(),
            &fs,
        );
        assert_eq!(dirs(&t), ["/a"]);
        assert_eq!(
            (t.entries[0].source_resolved.as_deref(), t.entries[0].device),
            (Some(OsStr::new("s2")), Some(9))
        );
    }

    /// (f): `/` listed twice keeps the first row unless an NFS row follows
    /// one that is not NFS, which replaces it, and is `stat`ed.
    #[test]
    fn resolve_table_lets_nfs_alone_replace_the_root() {
        let mut host = Host::default();
        host.stats.insert("/", dir_on(0xfe00));
        let (t, _) = resolve(
            &host,
            "/dev/vda / ext4 rw 0 0\nnone / tmpfs rw 0 0\nsrv:/x / nfs rw 0 0\nnone / ext4 rw 0 0\n",
            vec![],
        );
        assert_eq!(t.entries.len(), 1);
        assert_eq!(
            (t.entries[0].source_resolved.as_deref(), t.entries[0].kind),
            (Some(OsStr::new("srv:/x")), MountKind::Nfs)
        );
        assert_eq!(
            host.calls_of("/").iter().filter(|c| **c == "stat").count(),
            2
        );
        assert_eq!(t.has_nfs, 2);
        // An NFS row first is kept against another NFS row too.
        let (t, _) = resolve(&host, "a:/ / nfs4 rw 0 0\nb:/ / NFS rw 0 0\n", vec![]);
        assert_eq!(
            t.entries[0].source_resolved.as_deref(),
            Some(OsStr::new("a:/"))
        );
        // The source as listed, its escapes undone: what a file on the mount
        // is named with (`mp->fsname`), a path one not spelt by `Readlink()`.
        let (t, _) = resolve(&host, "s\\040v:/e\\134x /m nfs rw 0 0\n", vec![]);
        assert_eq!(t.entries[0].fsname, "s v:/e\\x");
        let mut linked = Host::default();
        linked.links.insert("/dev/a", "b");
        let (t, _) = resolve(&linked, "/dev/a /m nfs rw 0 0\n", vec![]);
        assert_eq!(
            (
                t.entries[0].fsname.as_os_str(),
                t.entries[0].source_resolved.as_deref()
            ),
            (OsStr::new("/dev/a"), Some(OsStr::new("/dev/b")))
        );
        // A directory but `/` is never replaced, NFS or not.
        let (t, _) = resolve(&host, "x /m ext4 rw 0 0\ns:/ /m nfs rw 0 0\n", vec![]);
        assert_eq!((t.entries[0].kind, t.has_nfs), (MountKind::Regular, 1));
    }

    /// (g), (h), and a directory `Readlink()` spells as another one.
    #[test]
    fn resolve_table_spells_a_directory_and_a_source_by_readlink() {
        let mut host = Host::default();
        host.links.insert("/x/m", "m2");
        host.links.insert("/x/m2", "m");
        host.links.insert("/l1", "l2");
        host.links.insert("/l2", "l1");
        host.links.insert("/hp/m", "/plain");
        host.links.insert("/dev/disk", "/dev/real");
        let text = "src_plain /plain tmpfs rw 0 0\n\
                    src_hidden /hp/m tmpfs rw 0 0\n\
                    src_xm /x/m tmpfs rw 0 0\n\
                    /l1 /loopsrc tmpfs rw 0 0\n\
                    /dev/disk/a /d ext4 rw 0 0\n";
        let (t, said) = resolve(&host, text, vec![]);
        // `/hp/m` spells `/plain`: a duplicate, gone; `/x/m` loops: dropped.
        assert_eq!(dirs(&t), ["/plain", "/loopsrc", "/d"]);
        assert_eq!(
            t.entries[0].source_resolved.as_deref(),
            Some(OsStr::new("src_plain"))
        );
        assert!(!host.calls_of("/plain").is_empty());
        assert_eq!(
            said,
            [
                "lsof: too many (> 20) symbolic links in readlink() path: /x/m",
                "      Output information may be incomplete.",
                "lsof: too many (> 20) symbolic links in readlink() path: /l1",
            ]
        );
        // A source that loops is kept, matching nothing, and never stat()ed.
        assert_eq!(t.entries[1].source_resolved, None);
        assert!(!host.calls_of("/l1").contains(&"stat"));
        assert_eq!(
            t.entries[2].source_resolved.as_deref(),
            Some(OsStr::new("/dev/real/a"))
        );
        // `-w` mutes both.
        let (_, said) = resolve_with(&host, text, vec![], Blocking::default(), false);
        assert!(said.is_empty(), "{said:?}");
        // A directory `Readlink()` does not spell from the root is dropped,
        // in silence, before it is `stat`ed (`if (*dn != '/') continue`).
        let (t, said) = resolve(&host, "s rel tmpfs rw 0 0\n", vec![]);
        assert!(t.entries.is_empty() && said.is_empty(), "{t:?} {said:?}");
        assert_eq!(host.calls_of("rel"), ["readlink"]);
    }

    /// (i), (j), (k): a name for a source is kept as it stands and never
    /// asked about; the types the C names; and `HasNFS`.
    #[test]
    fn resolve_table_types_mounts_as_the_c_does() {
        let mut host = Host::default();
        host.stats.insert("/q1", dir_on(0x14));
        host.stats.insert("/q2", dir_on(0x15));
        let (t, _) = resolve(
            &host,
            "tmpfs /t tmpfs rw 0 0\n\
             s:/ /n1 nfs rw 0 0\n\
             s:/ /n2 NFS3 rw 0 0\n\
             s:/ /n3 nfs4 rw 0 0\n\
             s:/ /n4 nfsd rw 0 0\n\
             mq /q1 mqueue rw 0 0\n\
             mq /q2 MQUEUE rw 0 0\n",
            vec![],
        );
        assert!(host.calls_of("tmpfs").is_empty());
        assert_eq!(
            t.entries[0].source_resolved.as_deref(),
            Some(OsStr::new("tmpfs"))
        );
        let kinds: Vec<MountKind> = t.entries.iter().map(|m| m.kind).collect();
        use MountKind::*;
        assert_eq!(kinds, [Regular, Nfs, Nfs, Nfs, Regular, Mqueue, Regular]);
        assert_eq!(t.mqueue_device, Some(0x14), "`MQUEUE` is no mqueue");
        assert_eq!(t.has_nfs, 2);
        // The last mqueue recorded is the one, an -e one's no device too.
        let (t, _) = resolve(
            &host,
            "mq /q2 mqueue rw 0 0\nmq /q1 mqueue rw 0 0\n",
            vec![],
        );
        assert_eq!(t.mqueue_device, Some(0x14));
        let (t, _) = resolve(
            &host,
            "mq /q1 mqueue rw 0 0\nmq /q2 mqueue rw 0 0\n",
            vec![e("/q2", false)],
        );
        assert_eq!(t.mqueue_device, None);
        // An NFS row seen but not recorded is 1: its stat failed.
        host.stats.insert("/n", errno(13));
        let (t, _) = resolve(&host, "s:/ /n nfs rw 0 0\n", vec![]);
        assert_eq!((t.has_nfs, t.entries.len()), (1, 0));
    }

    /// (m): the warning escapes what it quotes, as `safestrprt()` does.
    #[test]
    fn resolve_table_escapes_what_a_warning_quotes() {
        let mut host = Host::default();
        host.stats.insert("/g/\x1b[2J x\ny", errno(2));
        let (_, said) = resolve(
            &host,
            "src\\033 /g/\x1b[2J\\040x\\012y fuse.a\x1b rw 0 0\n",
            vec![],
        );
        assert_eq!(
            said,
            [
                "lsof: WARNING: can't stat() fuse.a^[ file system /g/^[[2J x\\ny",
                "      Output information may be incomplete.",
            ]
        );
    }

    /// Under `-b` every mount but an exempt one says the C's four lines, in
    /// its order, a duplicate again, and nothing is asked of anyone; `-w`
    /// mutes them all.
    #[test]
    fn resolve_table_under_b_says_four_lines_a_mount() {
        let host = Host::default();
        let b = Blocking {
            avoid: true,
            ..Blocking::default()
        };
        let text = "tmpfs /a tmpfs rw 0 0\ntmpfs /a tmpfs rw 0 0\n/dev/y /e tmpfs rw 0 0\n";
        let (t, said) = resolve_with(&host, text, vec![e("/e", false)], b, true);
        assert!(host.asked.borrow().is_empty(), "-b made a call");
        let four = [
            "lsof: avoiding readlink(/a): -b was specified.",
            "lsof: avoiding stat(/a): -b was specified.",
            "lsof: WARNING: can't stat() tmpfs file system /a",
            "      Output information may be incomplete.",
        ];
        let exempt = [
            "lsof: avoiding readlink(/e): -b was specified.",
            "lsof: avoiding readlink(/dev/y): -b was specified.",
        ];
        assert_eq!(said, [&four[..], &four[..], &exempt[..]].concat());
        assert_eq!(dirs(&t), ["/e"]);
        let (t, said) = resolve_with(&host, text, vec![e("/e", false)], b, false);
        assert!(said.is_empty(), "{said:?}");
        assert_eq!(dirs(&t), ["/e"]);
    }

    /// Every call goes through the bounded layer with the limit `-S` gave,
    /// and a mount that times out is dropped with the C's warning.
    #[test]
    fn every_mount_point_is_stated_through_the_bounded_layer() {
        let mut host = Host::default();
        host.stats
            .insert("/hung", Err(lsof_core::safefs::timed_out()));
        let four = Blocking {
            limit: 4,
            ..Blocking::default()
        };
        let (t, said) = resolve_with(
            &host,
            "/dev/vda / ext4 rw 0 0\nfuse /hung fuse.hang rw 0 0\n",
            vec![],
            four,
            true,
        );
        assert_eq!(dirs(&t), ["/"]);
        let asked = host.asked.borrow();
        assert!(
            !asked.is_empty() && asked.iter().all(|(_, _, l)| *l == 4),
            "{asked:?}"
        );
        assert_eq!(
            said,
            [
                "lsof: WARNING: can't stat() fuse.hang file system /hung",
                "      Output information may be incomplete.",
            ]
        );
    }

    /// A source that is a path is read as `Readlink()` reads it, and then
    /// `stat`ed for whether it is a block device, every call through the
    /// bounded layer with the limit `-S` gave: a source on a file system that
    /// does not answer costs the limit, not the run.
    #[test]
    fn a_source_is_read_and_stated_through_the_bounded_layer() {
        let mut host = Host::default();
        host.links.insert("/dev/disk/x", "../../vda");
        host.stats.insert(
            "/dev/disk/../../vda",
            Ok(FileStat {
                mode: 0o060_660,
                ..FileStat::default()
            }),
        );
        let four = Blocking {
            limit: 4,
            ..Blocking::default()
        };
        let said = RefCell::new(Vec::<String>::new());
        let say = |l: &str| said.borrow_mut().push(l.to_string());
        let fs = SafeFs::new(&host, &say).with(four, true);
        assert_eq!(
            source(OsStr::new("/dev/disk/x"), None, &fs, Escaper::UNIX, &mut 0),
            (Some("/dev/disk/../../vda".into()), true)
        );
        let made = host.asked.take();
        assert!(made.iter().all(|(_, _, limit)| *limit == 4), "{made:?}");
        let made: Vec<(&str, &str)> = made.iter().map(|(c, p, _)| (*c, p.as_str())).collect();
        assert_eq!(
            made,
            [
                ("readlink", "/dev"),
                ("readlink", "/dev/disk"),
                ("readlink", "/dev/disk/x"),
                // Reread past what held no link (`readlink::resolve_with`).
                ("readlink", "/dev/disk/.."),
                ("readlink", "/dev/disk/../.."),
                ("readlink", "/dev/disk/../../vda"),
                ("stat", "/dev/disk/../../vda"),
            ]
        );
        // A name is kept as it stands; an `-e` mount's path source is read
        // and not stat()ed, a `+e` one's neither.
        assert_eq!(
            source(OsStr::new("tmpfs"), None, &fs, Escaper::UNIX, &mut 0),
            (Some("tmpfs".into()), false)
        );
        let minus = e("/m", false);
        assert_eq!(
            source(
                OsStr::new("/dev/disk/x"),
                Some(&minus),
                &fs,
                Escaper::UNIX,
                &mut 0
            ),
            (Some("/dev/disk/../../vda".into()), false)
        );
        assert!(!host.asked.take().iter().any(|(c, _, _)| *c == "stat"));
        let plus = e("/m", true);
        assert_eq!(
            source(
                OsStr::new("/dev/disk/x"),
                Some(&plus),
                &fs,
                Escaper::UNIX,
                &mut 0
            ),
            (Some("/dev/disk/x".into()), false)
        );
        assert!(host.asked.take().is_empty());
        assert!(said.borrow().is_empty());
    }

    #[test]
    fn a_source_that_is_a_name_is_kept_and_a_real_one_is_read() {
        // `tmpfs`, `proc`: no Readlink(), and never a block device.
        let fs = SafeFs::in_process();
        assert_eq!(
            source(OsStr::new("tmpfs"), None, &fs, Escaper::UNIX, &mut 0),
            (Some("tmpfs".into()), false)
        );
        // A path is Readlink()'s spelling: here it holds no link.
        assert_eq!(
            source(OsStr::new("/dev/null"), None, &fs, Escaper::UNIX, &mut 0),
            (Some("/dev/null".into()), false)
        );
        // The canonical temp directory: a symlinked TMPDIR would be replaced
        // by `Readlink()`, and this compares spellings.
        let tmp = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        let dir = tmp.join(format!("lsof-rs-mnt-src-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::os::unix::fs::symlink("../null", dir.join("rel")).unwrap();
        // A relative link is replaced where it stands, `..` and all.
        let mut want = dir.clone().into_os_string();
        want.push("/../null");
        assert_eq!(
            source(
                dir.join("rel").as_os_str(),
                None,
                &fs,
                Escaper::UNIX,
                &mut 0
            ),
            (Some(want), false)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_live_table_is_readable_and_holds_the_root() {
        // A Linux host always has `/` mounted; an empty table would mean the
        // read or the parse silently dropped everything.
        use std::os::unix::fs::MetadataExt;
        let quiet = |_: &str| {};
        let fs = SafeFs::new(&lsof_core::InProcess, &quiet);
        let m = load(&MountRequest::default(), &fs);
        assert!(!m.entries.is_empty(), "expected a non-empty mount table");
        assert!(
            m.entries.iter().any(|e| e.dir == "/"),
            "no root mount: {m:?}"
        );
        let listed = std::fs::read_to_string("/proc/self/mounts").unwrap();
        let root_type = listed
            .lines()
            .find(|l| l.split(' ').nth(1) == Some("/"))
            .and_then(|l| l.split(' ').nth(2))
            .unwrap();
        assert!(has_type(root_type));
        assert!(!has_type("no-such-type"));
        // Every entry's device must match what stat says about its directory.
        for e in &m.entries {
            if let Ok(md) = std::fs::metadata(&e.dir) {
                assert_eq!(Some(md.dev()), e.device, "device mismatch for {:?}", e.dir);
            }
        }
        // One entry a directory.
        let mut seen = std::collections::HashSet::new();
        assert!(m.entries.iter().all(|e| seen.insert(e.dir.clone())));
    }
}
