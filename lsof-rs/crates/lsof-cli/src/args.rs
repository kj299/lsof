//! lsof-compatible option parsing, read the way the C's `main.c` reads it.
//!
//! The options are the ones `lsof -h` lists (`usage()` in `main.rs`). Flags may
//! be clustered (e.g. `-ai`); a value option takes the rest of the token or the
//! next argument (e.g. `-p123` or `-p 123`), and an optional value is taken
//! from the next argument only when that argument does not open an option. A
//! bare path argument names a file; `+d <dir>` names a directory and its
//! entries, `+D <dir>` the whole tree beneath it.

use std::ffi::OsString;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use lsof_core::model::tcp_state_table;
use lsof_core::program::program;
use lsof_core::readlink::ReadlinkError;
use lsof_core::render::fields::{field_is_default, field_known, FIELD_TABLE};
use lsof_core::render::{Escaper, FileFlags, Format, FsValues, JsonFormat, DEFAULT_OFFSET_DIGITS};
use lsof_core::safefs::{TMLIMIT, TMLIMMIN};
use lsof_core::selection::StateFilter;
use lsof_core::{
    errno_text, CommandMatch, CommandWidth, DirArg, EndpointMode, ExemptFs, FdFilter, FdKind,
    FdSpec, FilesystemArgs, MountRequest, MountTable, Protocol, SafeFs, Selection, TaskMode,
    TcpInfoFlags, UidSel, UserLookup, WalkedEntry,
};

/// What the CLI should do after parsing.
#[derive(Debug)]
// Built once per invocation, then matched once — the size gap between the unit
// variants and `Run` is irrelevant here, and boxing would only add an alloc.
#[allow(clippy::large_enum_variant)]
pub enum Action {
    /// `-h`, `-F ?` and `-v`, whichever were given: each is printed, on
    /// stderr, and nothing is listed ([`Reports`]).
    Report(Reports),
    Run {
        selection: Selection,
        format: Format,
        repeat: Repeat,
        columns: Columns,
        /// The mount table, when the parse read it: at the first `+d`/`+D`,
        /// or for the `-e` check, where the C reads it ([`parse_with`]).
        /// `None` is a table not read yet.
        mounts: Option<MountTable>,
    },
}

/// What `-h` (or `-?`), `-F ?` and `-v` ask for. The C's `usage()` acts on
/// all three at once, in this order whatever order they were given in: the
/// help, then the field letters, then the version (`usage.c`; measured, `-v
/// -h` and `-h -v -F ?` print each, exit 0). Given with an option error, the
/// help and the field letters are still printed after the error, and the
/// version after them, and the run exits 1; with neither, the error ends the
/// run with the usage hint alone, the version unprinted (`-W -h -v` prints the
/// error, the help and the version; `-W -v` the error; measured).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Reports {
    /// `-h` or `-?`.
    pub help: bool,
    /// `-F ?`.
    pub field_help: bool,
    /// `-v`.
    pub version: bool,
    /// `-D ?` (FreeBSD): the C's report of its device cache file's paths,
    /// which `usage()` prints after the field letters and before the
    /// version (`DChelp`, `usage.c:859-860`), and ends the run as `-h` does.
    pub device_cache: bool,
}

impl Reports {
    /// `-h` alone.
    pub const HELP: Reports = Reports {
        help: true,
        field_help: false,
        version: false,
        device_cache: false,
    };
    /// `-F ?` alone.
    pub const FIELD_HELP: Reports = Reports {
        help: false,
        field_help: true,
        version: false,
        device_cache: false,
    };
    /// `-v` alone.
    pub const VERSION: Reports = Reports {
        help: false,
        field_help: false,
        version: true,
        device_cache: false,
    };

    /// Whether any was asked for.
    pub fn any(&self) -> bool {
        self.help || self.field_help || self.version || self.device_cache
    }
}

/// What `-D ?` reports of a build that keeps no device cache, in the words
/// the C's `report_HASDCACHE()` has for a path list with nothing in it
/// (`usage.c:117-119`, `:149-151`): no file is read, and none is written
/// (DIVERGENCES 148).
pub const DEVICE_CACHE_REPORT: &str = "Device cache file read-only paths:
    none
Device cache file write paths:
    none
";

/// What a `-D` value asks of the C's device cache (`ctrl_dcache()`,
/// `arg.c:483-565`): `?`, `i`, `b`, `r` or `u`, the last three with a path
/// after them. lsof-rs keeps no cache, so each but `?` is read, checked and
/// then does nothing: `/dev` is read on every run, as under the C's `-D i`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceCache {
    /// `?`: report the cache file's paths, and list nothing.
    Report,
    /// `i`: ignore the cache. What lsof-rs always does.
    Ignore,
    /// `b[path]`: the C builds the cache file anew. Nothing is written.
    Build,
    /// `r[path]`: the C reads the cache file and writes none. Nothing is
    /// read.
    Read,
    /// `u[path]`: the C reads the cache file and rebuilds it when it must
    /// (its default). Nothing is read or written.
    Update,
}

/// A `-D` value as `ctrl_dcache()` reads it, or the C's line for one it
/// refuses (measured on FreeBSD 14.5): no value, `no device cache option
/// control string`; `?` with anything after it, `nothing should follow -D?`;
/// `i` (either case) alone; `b`, `r`, `u` (either case) and whatever follows,
/// which the C takes for the file's path after the blanks and tabs before
/// it; anything else, `unknown -D option: ` and the value as it stands. The
/// C refuses `b` and `u`, and `r` with a path, to a setuid-root lsof (`-D
/// option restricted to root`): lsof-rs is not installed so, and reads and
/// writes no file here, so it does not ask.
pub fn device_cache(value: Option<&[u8]>) -> Result<DeviceCache, String> {
    let Some(value) = value else {
        return Err("no device cache option control string".to_string());
    };
    match (value.first(), value.len()) {
        (Some(b'?'), 1) => Ok(DeviceCache::Report),
        (Some(b'?'), _) => Err("nothing should follow -D?".to_string()),
        (Some(b'i' | b'I'), 1) => Ok(DeviceCache::Ignore),
        (Some(b'b' | b'B'), _) => Ok(DeviceCache::Build),
        (Some(b'r' | b'R'), _) => Ok(DeviceCache::Read),
        (Some(b'u' | b'U'), _) => Ok(DeviceCache::Update),
        _ => Err(format!("unknown -D option: {}", shown_bytes(value))),
    }
}

/// What reads the mount table for the parser, under the options in force
/// where it is read ([`lsof_core::Backend::mount_table`]).
pub type MountReader<'a> = &'a dyn Fn(&MountRequest, &SafeFs) -> MountTable;

/// The mount table, read through `mounts` under the options as `sel` holds
/// them where it is read: its `-e`/`+e` list, which it neither `stat`s nor,
/// for `+e`, reads the links of, and the `-b`, `-O`, `-S` and `-w` the
/// bounded layer `fs` is viewed under. The parser reads it so at the first
/// `+d`/`+D` and for the `-e` check, and `lsof` at the first path argument or
/// before it lists.
pub fn read_mount_table(sel: &Selection, fs: &SafeFs, mounts: MountReader<'_>) -> MountTable {
    let req = MountRequest {
        exempt: sel.exempt_fs.clone(),
        supplement: sel.mount_supplement.clone(),
    };
    let table = mounts(&req, &fs.with(sel.blocking, !sel.omit_unreadable));
    // `+m`'s lines, into stdout's buffer, as the C `printf()`s them while it
    // reads (DIVERGENCES 153), written as glibc writes them
    // ([`crate::stdio`]).
    // A `printf("%s %#lx\n")` a line.
    for line in table.supplement_out.split_inclusive(|&b| b == b'\n') {
        use std::io::Write;
        let _ = crate::stdio::Stdout.write_all(line);
    }
    table
}

/// What the parse asks the host where the C asks it while it reads its
/// options, so that what it answers is an option error in the C's order,
/// found before `-h`, `-v` or `-F ?` is acted on (DIVERGENCES 114):
/// `enter_uid()` looks each `-u` login up as it meets it (`can't get UID for
/// X`), and `-Z` is refused where it stands when SELinux is not enabled
/// (`-Z limited to SELinux`, `main.c:1005`). `lsof -h -u nosuch` and
/// `lsof -Z -h` exit 1 with the error and no help, measured.
#[derive(Clone, Copy)]
pub struct HostChecks<'a> {
    /// `-u`'s values, each looked up as it is read, as bytes
    /// ([`lsof_core::Backend::lookup_user_bytes`]).
    pub lookup_user: &'a dyn Fn(&[u8]) -> UserLookup,
    /// Whether SELinux is enabled: the C's `CntxStatus`.
    pub selinux_enabled: &'a dyn Fn() -> bool,
    /// Whether the run identifies files ([`lsof_core::Backend::identifies_paths`]):
    /// if so, a `+d`/`+D` is walked where it stands, as the C's `enter_dir()`
    /// walks it, its warnings among the parse's own lines (DIVERGENCES 82);
    /// if not, the walk waits for the run.
    pub identifies_paths: &'a dyn Fn() -> bool,
    /// An `-i @name`'s addresses of one IP version, IPv6 (`true`) or IPv4,
    /// looked up where it is read, as the C's `lkup_hostnm()` looks it up
    /// ([`lsof_core::Backend::lookup_host`]); none for a name unknown.
    pub lookup_host: &'a dyn Fn(&[u8], bool) -> Vec<IpAddr>,
    /// An `-i :name`'s port for a protocol, the C's `getservbyname()`
    /// ([`lsof_core::Backend::lookup_service`]).
    pub lookup_service: &'a dyn Fn(&[u8], &str) -> Option<u16>,
    /// Whether `-r m<fmt>`'s format gives a marker now, in the run's time
    /// zone: the C tries it with `strftime(3)` where it reads the option
    /// (`illegal <fmt>`, `main.c:825`).
    pub marker_ok: &'a dyn Fn(&[u8]) -> bool,
}

impl HostChecks<'static> {
    /// Nothing asked of any host: each `-u` value is kept as typed
    /// ([`UserLookup::ByName`]) and SELinux is taken to be enabled, so `-Z`
    /// is read for its value alone; a `+d`/`+D` is examined but not walked,
    /// so that a fuzz input's `+D /` walks nothing. What [`parse`] and
    /// [`parse_with`] use.
    pub const DEFERRED: HostChecks<'static> = HostChecks {
        lookup_user: &kept_as_typed,
        selinux_enabled: &selinux_assumed,
        identifies_paths: &walk_deferred,
        lookup_host: &no_host,
        lookup_service: &no_service,
        marker_ok: &marker_in_utc,
    };
}

/// [`HostChecks::DEFERRED`]'s marker check: the format at the epoch, in
/// UTC, so that it asks no clock and reads no zone file.
fn marker_in_utc(format: &[u8]) -> bool {
    use lsof_core::timefmt::{LocalTime, Marker};
    Marker::new(format, &mut LocalTime::utc(), 0).is_some()
}

/// [`HostChecks::DEFERRED`]'s host lookup: no name is known, and no
/// resolver asked.
fn no_host(_: &[u8], _: bool) -> Vec<IpAddr> {
    Vec::new()
}

/// [`HostChecks::DEFERRED`]'s service lookup: no name is known.
fn no_service(_: &[u8], _: &str) -> Option<u16> {
    None
}

/// [`HostChecks::DEFERRED`]'s user lookup.
fn kept_as_typed(_: &[u8]) -> UserLookup {
    UserLookup::ByName
}

/// [`HostChecks::DEFERRED`]'s walk: none at the parse.
fn walk_deferred() -> bool {
    false
}

/// [`HostChecks::DEFERRED`]'s SELinux answer.
fn selinux_assumed() -> bool {
    true
}

/// The table [`parse`] reads: none. A test or a fuzz input holding `+d /` or
/// `-e /` examines no host mount, in-process and with no time limit, and
/// none that does not answer can hold it.
fn no_mounts(_: &MountRequest, _: &SafeFs) -> MountTable {
    MountTable::default()
}

/// What the table's columns show. Pure presentation: nothing here selects a
/// row, which is why it lives beside the [`Selection`] rather than in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Columns {
    /// `-R`: a PPID column after PID.
    pub ppid: bool,
    /// `-g` on a platform with process groups: a PGID column after PPID.
    pub pgid: bool,
    /// `-o`: the SIZE/OFF column shows offsets and only offsets, headed
    /// `OFFSET` — a row with no offset leaves it blank rather than falling
    /// back to its size.
    pub offset: bool,
    /// `-s` with no value: sizes and only sizes, headed `SIZE`.
    pub size: bool,
    /// `-o <digits>`: how many decimal digits an offset may have before it is
    /// printed in hex instead (the C's `OffDecDig`, an `int`, wrapped as the
    /// C wraps it); 0 means no limit.
    pub offset_digits: i32,
    /// `+L`: an NLINK column after SIZE/OFF. `-L` turns it off again — the
    /// C's `Fnlink`, which the prefix sets and nothing else does.
    pub nlink: bool,
    /// `+f g` / `+f G`: the open file's flags, by name or in hex, in a
    /// FILE-FLAG column and in `-F`'s `G` field (DIVERGENCES 46).
    pub file_flags: FileFlags,
    /// `+f f`, `+f c`, `+f n` (FreeBSD): the file structure's address,
    /// count and node address, in their columns and in `-F`'s `F`, `C` and
    /// `N` fields (DIVERGENCES 142).
    pub file_struct: FsValues,
    /// `-F` with the letter `o`: the C's `Foffset` set without `-o`'s
    /// column, which collides with `-s` as `-o` does and is disregarded
    /// with it where no offset can be told (DIVERGENCES 177).
    pub fields_offset: bool,
    /// `+f` with a letter it knows: the C's `FsvByf`, which nothing clears,
    /// and without which nothing is said when the file-structure selections
    /// are dropped (DIVERGENCES 177).
    pub flags_by_f: bool,
}

impl Default for Columns {
    fn default() -> Self {
        Self {
            ppid: false,
            pgid: false,
            offset: false,
            size: false,
            offset_digits: DEFAULT_OFFSET_DIGITS,
            nlink: false,
            file_flags: FileFlags::Off,
            file_struct: FsValues::default(),
            fields_offset: false,
            flags_by_f: false,
        }
    }
}

/// What the C says where it cannot tell a file's offset and `-o` asked for
/// it (`dproc.c:658-661`), and where `+f` asked for what it reads from the
/// same place (`main.c:1281-1284`), after `lsof: `.
pub const NO_OFFSET: &str = "WARNING: can't report offset; disregarding -o.";
pub const NO_FILE_FLAGS: &str = "WARNING: can't report file flags; disregarding +f.";

impl Columns {
    /// The C's first step where its probe could not tell a file's offset
    /// (`OffType` is `OFFSET_UNKNOWN`; `initialize()`, `dproc.c:657-664`),
    /// taken before it reads the mount table: `Foffset = 0; Fsize = 1`, so
    /// the column is the size's and headed `SIZE`, after [`NO_OFFSET`]
    /// where offsets were asked for (`-o`, or `-F` with `o`) and warnings
    /// are not off (`warns`: neither `-w` nor `-t`). Whether the line is to
    /// be said. An `-o` with digits asks for no offset, and says nothing.
    pub fn disregard_offset(&mut self, warns: bool) -> bool {
        let asked = self.offset || self.fields_offset;
        self.offset = false;
        self.fields_offset = false;
        self.size = true;
        asked && warns
    }

    /// The second step (`main.c:1279-1286`), taken once the table is read:
    /// `Fsv = 0`, every file-structure selection off, after
    /// [`NO_FILE_FLAGS`] where one is still set (`selected`, the C's
    /// `Fsv`), a `+f` gave one at some point (`FsvByf`: `-F`'s `G` alone
    /// says nothing) and warnings are not off. Whether the line is to be
    /// said.
    pub fn disregard_flags(&mut self, selected: bool, warns: bool) -> bool {
        self.file_flags = FileFlags::Off;
        self.file_struct = FsValues::default();
        selected && self.flags_by_f && warns
    }
}

/// What every `-F` chose, accumulated as the C accumulates it: its
/// `FieldSel[].st` flags are only ever set and its `Terminator` only ever
/// set to NUL, so a later `-F` adds to an earlier one rather than replacing
/// it.
#[derive(Debug, Default)]
struct FieldChoice {
    /// A bare `-F`, or `-F0`: the C's default set, every letter lsof-rs
    /// prints but `r`.
    defaults: bool,
    /// The letters named, less `0`.
    letters: Vec<char>,
    /// A `0` somewhere: NUL terminators.
    nul: bool,
}

impl FieldChoice {
    fn format(&self) -> Format {
        let only = if !self.defaults {
            Some(self.letters.clone())
        } else if self.letters.iter().all(|&c| field_is_default(c)) {
            None
        } else {
            // The default set and a letter it leaves out (`-F -Fr`, which the
            // C prints with the raw device number): spell the set out, since
            // no list means the default set alone.
            Some(
                FIELD_TABLE
                    .iter()
                    .filter(|f| f.default)
                    .map(|f| f.id)
                    .chain(self.letters.iter().copied())
                    .collect(),
            )
        };
        Format::Fields {
            nul: self.nul,
            only,
        }
    }
}

/// What `-J`/`-j` print, from what `-F`, `-T` and `-f` chose (`main.c:1163-1179`).
///
/// With a `-F` selection — any letter but `p` and `m`, a `0`, or a bare `-F`
/// — JSON prints those fields, as `-F` would, under `-T` and `-f` as they
/// stand. Without one, the C applies its default set once every option is
/// read (`select_default_fields()`), which also forces the file flags on
/// (in hex only if the last of `-f`'s `g`/`G` was `G`, so `-J -fg` is `-J`)
/// and every TCP/TPI member, so `-J -Tq` is `-J` (measured). Those members
/// are what Linux must collect, the queues included; Windows keeps what
/// `-T` asked for, since its extended statistics write per-connection state
/// and need Administrator.
fn json_format(
    fields: &FieldChoice,
    lines: bool,
    flags_hex: bool,
    file_flags: FileFlags,
    sel: &mut Selection,
) -> Format {
    let has_fields =
        fields.defaults || fields.nul || fields.letters.iter().any(|c| !matches!(c, 'p' | 'm'));
    if has_fields {
        let only = match fields.format() {
            Format::Fields { only, .. } => only,
            _ => None,
        };
        return Format::Json(JsonFormat {
            lines,
            only,
            file_flags,
            tcp_show: sel.tcp_info(),
        });
    }
    if cfg!(target_os = "linux") {
        let t = sel.tcp_info_opt.get_or_insert(TcpInfoFlags::default());
        t.state = true;
        t.queue = true;
    }
    Format::Json(JsonFormat {
        lines,
        only: None,
        file_flags: if flags_hex {
            FileFlags::Hex
        } else {
            FileFlags::Names
        },
        tcp_show: TcpInfoFlags {
            state: true,
            queue: true,
            window: true,
            options: false,
        },
    })
}

/// A run of ASCII digits as a count, saturating rather than wrapping: `+L`'s
/// count and `-S`'s limit, which the C accumulates in an `int` and
/// overflows. `-o`'s count and `-r`'s delay and count are the exceptions,
/// wrapped as the C wraps them ([`c_int_digits`]).
fn digits_value(digits: &str) -> usize {
    digits.bytes().fold(0usize, |n, b| {
        n.saturating_mul(10).saturating_add(usize::from(b - b'0'))
    })
}

/// Whether Linux names a socket's hosts and ports by default, as the C
/// does: `-n` and `-P` turn either off, `+n` and `+P` on again, the last one
/// winning (DIVERGENCES 154). A run that lists an Internet socket may then
/// ask DNS for its hosts' names, as the C asks. `false` here makes every
/// host and port a number unless `+n`/`+P` asks, in the C's numeric form (an
/// IPv4-mapped end written as IPv4, an IPv6 host by `inet_ntop()`), so the
/// bracketed `[::ffff:a.b.c.d]` lsof-rs printed on Linux before 2026-11-14
/// does not come back. Windows names its
/// sockets by default whatever this says (its backend resolves them as it
/// gathers, under the same `-n`/`-P`), and so does FreeBSD, by asking its
/// C library as each row is written (DIVERGENCES 185).
pub const LINUX_NAMES_BY_DEFAULT: bool = true;

/// `-r`'s delay where it gives none: the C's `RPTTM`.
pub const RPTTM: i32 = 15;

/// `-r` and `+r` as the options left them (the C's `RptTm`, `RptMaxCount`,
/// `rc` and `fmt`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Repeat {
    /// Seconds between cycles, the C's `int RptTm`: 0 is one cycle and no
    /// marker (`-r0`, and no `-r` at all); any other value repeats, and the
    /// sleep is its `unsigned int` (`sleep(RptTm)`), so a delay that wrapped
    /// negative sleeps up to 136 years, as the C's does (DIVERGENCES 121).
    pub delay: i32,
    /// `c<N>`: the C's `int RptMaxCount`, the cycles after which the run
    /// ends (`++pr_count == RptMaxCount`, in an `int` too); 0 is no such end.
    pub count: i32,
    /// `+r`: the run ends at the first cycle that lists nothing, and exits 1
    /// if none listed anything.
    pub until_idle: bool,
    /// `m<fmt>`: the marker's `strftime(3)` format, tried when it was read.
    pub marker: Option<Vec<u8>>,
}

/// What follows the delay and the count in `-r`'s value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RepeatRest {
    /// Nothing: the value was the delay's digits, or empty.
    End,
    /// `m<fmt>`: the format begins this many bytes into the value.
    Marker(usize),
    /// Anything else: the value past this many digits is read again as
    /// option letters.
    Letters(usize),
}

/// `-r`'s value as the C reads it (`main.c:779-805`).
struct RepeatValue {
    delay: i32,
    count: Option<i32>,
    rest: RepeatRest,
}

/// The delay's digits, 15 with none; then, past any spaces, `c` and the
/// count's digits (`c` alone is 0, no count); then `m` and the format, or
/// whatever else, which is given back from after the delay's digits, count
/// and all. Both numbers wrap as the C's `int` does (`i = (i * 10) + d`,
/// [`c_int_digits`]): `-r 4294967297` is a delay of 1, `c4294967296` no
/// count (measured; DIVERGENCES 121).
fn repeat_value(value: &str) -> RepeatValue {
    let bytes = value.as_bytes();
    let digits = bytes.iter().take_while(|b| b.is_ascii_digit()).count();
    let number = |from: usize, len: usize| value.get(from..from + len).map_or(0, c_int_digits);
    let delay = if digits > 0 { number(0, digits) } else { RPTTM };
    if digits == bytes.len() {
        return RepeatValue {
            delay,
            count: None,
            rest: RepeatRest::End,
        };
    }
    let mut at = digits + bytes[digits..].iter().take_while(|&&b| b == b' ').count();
    let mut count = None;
    if bytes.get(at) == Some(&b'c') {
        at += 1;
        let len = bytes[at..]
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .count();
        count = Some(number(at, len));
        at += len;
    }
    let rest = if bytes.get(at) == Some(&b'm') {
        RepeatRest::Marker(at + 1)
    } else {
        RepeatRest::Letters(digits)
    };
    RepeatValue { delay, count, rest }
}

/// `-o`'s digits as the C's `main.c` sums them: `i = (i * 10) + digit` in an
/// `int`, which wraps. Reproduced, wrap included (DIVERGENCES 117): unlike
/// `-S`'s or `-r`'s, which would set a time, this number only chooses how an
/// offset is spelt, and the C's choice past `INT_MAX - 2` (every offset in
/// hex, zero as `0`) is measured and harmless to follow — `-o 4294967296`
/// wraps to 0, no limit, and `-o 4294967297` to 1. The wrap is explicit, so
/// the release build's overflow checks never see it.
fn offset_digits_value(digits: &str) -> i32 {
    c_int_digits(digits)
}

/// Digits summed as the C sums them in an `int`, `i = (i * 10) + digit`,
/// wrapping (two's complement, as the C's build does): `-o`'s and `-r`'s
/// delay and count. The wrap is explicit, so the release build's overflow
/// checks never see it.
fn c_int_digits(digits: &str) -> i32 {
    digits.bytes().fold(0i32, |n, b| {
        n.wrapping_mul(10)
            .wrapping_add(i32::from(b.wrapping_sub(b'0')))
    })
}

/// A user-supplied argument as an error message quotes it: escaped, as the
/// C's `safestrprt(…, 1)` prints it (lib/misc.c:1385-1453), so that no byte
/// of it can drive the terminal of whoever reads the message. Where the C
/// prints such an argument raw (`%s`, `%c`: `-i`'s protocol, host and
/// service, the option letters, `-K`, `-s`, `-c`'s conflict, `-e`, the `-d`
/// mixture), that is a C-DEFECT not reproduced (DIVERGENCES 112, 122).
/// Every message that quotes an argument goes through this or [`quoting`],
/// and `no_option_error_holds_a_control_character` holds every option to it.
fn shown(arg: &str) -> std::borrow::Cow<'_, str> {
    if STAND_INS.with(std::cell::Cell::get) && arg.chars().any(|c| byte_letter(c).is_some()) {
        return std::borrow::Cow::Owned(
            Escaper::for_host().bytes(&stand_in_bytes(arg)).into_owned(),
        );
    }
    Escaper::for_host().text(arg)
}

thread_local! {
    /// Whether this thread's last parse read the words that are not UTF-8
    /// with each byte that is no character standing as a letter of its own
    /// ([`letter_for_byte`]), so that an option reading such a word as text
    /// says the C's own words about it, the byte shown `\xNN` ([`shown`];
    /// DIVERGENCES 92). Set at each parse's start ([`stand_ins_usable`]);
    /// read where its errors are formatted, which may be after it ends, on
    /// the same thread.
    static STAND_INS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Whether `args` can be read with stand-ins for their bytes: some word is
/// not UTF-8, and no word holds one of the stand-ins' own characters,
/// U+10FF00..=U+10FFFF, as text, which a stand-in could then be taken for.
fn stand_ins_usable(args: &[OsString]) -> bool {
    let mut any = false;
    for a in args {
        for chunk in a.as_encoded_bytes().utf8_chunks() {
            if chunk.valid().chars().any(|c| byte_letter(c).is_some()) {
                return false;
            }
            any |= !chunk.invalid().is_empty();
        }
    }
    any
}

/// `word` as text, each byte that is no character its stand-in
/// ([`letter_for_byte`]).
fn with_stand_ins(word: &std::ffi::OsStr) -> String {
    let mut out = String::with_capacity(word.len());
    for chunk in word.as_encoded_bytes().utf8_chunks() {
        out.push_str(chunk.valid());
        out.extend(chunk.invalid().iter().map(|&b| letter_for_byte(b)));
    }
    out
}

/// The bytes text read with stand-ins was read from: each stand-in its
/// byte, every other character its own.
fn stand_in_bytes(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    for c in text.chars() {
        match byte_letter(c) {
            Some(b) => out.push(b),
            None => out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes()),
        }
    }
    out
}

/// The bytes `arg`, text an option read, was given as: each stand-in its
/// byte where this parse has stand-ins ([`shown`]), else the text's own.
fn text_bytes(arg: &str) -> std::borrow::Cow<'_, [u8]> {
    let stand_ins = STAND_INS.with(std::cell::Cell::get);
    if stand_ins && arg.chars().any(|c| byte_letter(c).is_some()) {
        return std::borrow::Cow::Owned(stand_in_bytes(arg));
    }
    std::borrow::Cow::Borrowed(arg.as_bytes())
}

/// [`shown`] for an argument kept as bytes (a path `Readlink()` spelt).
fn shown_bytes(arg: &[u8]) -> std::borrow::Cow<'_, str> {
    Escaper::for_host().bytes(arg)
}

/// An error message that ends with the argument it quotes: `message`, then
/// `arg` [`shown`], the C's `fprintf(stderr, message); safestrprt(arg, …)`.
fn quoting(message: &str, arg: &str) -> String {
    format!("{message}{}", shown(arg))
}

/// Parse the argument list (excluding `argv[0]`), examining a `+d`/`+D`
/// directory in this process and warning on stderr, and reading no mount
/// table: what the tests and the fuzz target use. `lsof` itself parses with
/// [`parse_with`], over its bounded layer and the host's table.
pub fn parse<A: Into<OsString>>(args: Vec<A>) -> Result<Action, String> {
    parse_with(args, &SafeFs::in_process(), &no_mounts)
}

/// Parse the argument list (excluding `argv[0]`). A `+d`/`+D` directory is
/// examined where it stands, as the C's `enter_dir()` examines it, through
/// `fs` under the `-b`, `-O`, `-S` and `-w` given before it; a warning the C
/// prints while it parses (`-S time (N) changed to 2`, `avoiding stat(P)`)
/// goes to `fs`'s sink at once, before any error the parse then returns.
///
/// The mount table is read through `mounts` where the C reads it while it
/// parses: at the first `+d`/`+D` whose directory checked out (its
/// `ck_file_arg()`, `arg.c:915`), under the options and the `-e`/`+e` list
/// as they stand there; else for the `-e` check, once every option is read
/// (`main.c:1137-1160`). Its warnings come where the C's do: `+d D -S 0`
/// prints them before the `-S` warning, `-S 0 +d D` after, `+d D -w` prints
/// them and `-w +d D` does not (measured). The table goes back with the run
/// ([`Action::Run`]); a run that needs it and read none here reads it later.
pub fn parse_with<A: Into<OsString>>(
    args: Vec<A>,
    fs: &SafeFs,
    mounts: MountReader<'_>,
) -> Result<Action, String> {
    parse_with_host(args, fs, mounts, &HostChecks::DEFERRED)
}

/// [`parse_with`], asking `host` what the C asks while it parses: each `-u`
/// login is looked up where it is read and each `-Z` checked against
/// SELinux, their errors reported in option order with the parse's others,
/// before `-h`, `-v` or `-F ?` is acted on ([`HostChecks`]). What `lsof`
/// itself parses with.
pub fn parse_with_host<A: Into<OsString>>(
    args: Vec<A>,
    fs: &SafeFs,
    mounts: MountReader<'_>,
    host: &HostChecks<'_>,
) -> Result<Action, String> {
    parse_reporting(args, fs, mounts, host)
        .0
        .map_err(|e| e.to_string())
}

/// [`parse_with_host`], and the [`Reports`] the options read asked for,
/// which `lsof` still acts on when the parse ends in an error, as the C's
/// `usage()` does: `-W -h` prints the error and then the help, exit 1. They
/// are the ones read before the parse ended: an error that ends it at once
/// (DIVERGENCES 83) leaves a later `-h` unread.
pub fn parse_reporting<A: Into<OsString>>(
    args: Vec<A>,
    fs: &SafeFs,
    mounts: MountReader<'_>,
    host: &HostChecks<'_>,
) -> (Result<Action, ParseError>, Reports) {
    let mut reports = Reports::default();
    let args = args.into_iter().map(Into::into).collect();
    let parsed = parse_errors(args, fs, mounts, host, &mut reports);
    (parsed, reports)
}

/// [`parse_with_host`], with what `-h`, `-F ?` and `-v` ask for left in
/// `reports`.
fn parse_errors(
    args: Vec<OsString>,
    fs: &SafeFs,
    mounts: MountReader<'_>,
    host: &HostChecks<'_>,
    reports: &mut Reports,
) -> Result<Action, ParseError> {
    // What the C reports while it reads the options and reads on after
    // (`+J is not supported`), before whatever ends the parse: measured,
    // `-o -s +J` prints the `+J` line first.
    let mut early = Early::default();
    STAND_INS.with(|on| on.set(stand_ins_usable(&args)));
    let parsed = parse_options(args, fs, mounts, host, &mut early, reports);
    let last = match parsed {
        Ok(action) if early.is_empty() => return Ok(action),
        Ok(_) => String::new(),
        Err(e) => e,
    };
    Err(ParseError {
        early: early.detach(),
        last,
    })
}

/// A parse that ended in an error: the lines the C printed as it read on
/// (DIVERGENCES 149), then the error that ended the parse, if it was not
/// made in silence. Each is printed after `lsof: `; [`ParseError::each_line`]
/// formats them one at a time, so that a long argument list of letters that
/// are no options costs its own size and not a line of text per letter, as
/// the C, which prints each where it meets it, does not hold them at all.
/// Its `Display` is every line joined with `\nlsof: `.
#[derive(Debug)]
pub struct ParseError {
    early: Early<'static>,
    last: String,
}

impl ParseError {
    /// Whether the parse ended where the C's `Error()` ends it, at once and
    /// with no usage: `-d` naming no kind of descriptor (`invalid fd type
    /// given in -d option`, `arg.c:805-808`) and a UID both selected and
    /// excluded (`arg.c:2057-2066`). `lsof` then prints the lines and exits
    /// 1, with no usage hint and no help, whatever `-h` asked for (measured:
    /// `-d foo -h` and `-h -u 0,^0` print their line alone). Every other
    /// error ends the run in `usage()`, once every option is read
    /// (DIVERGENCES 83).
    pub fn is_fatal(&self) -> bool {
        self.early.fatal
    }

    /// Hand `line` each line in order, without its `lsof: `. The error that
    /// ended the parse is one line here even when it holds several
    /// (`errors.join("\nlsof: ")`); one made in silence under `-w` or `-t` is
    /// none.
    pub fn each_line(&self, mut line: impl FnMut(&str)) {
        self.early.each_line(&mut line);
        if !self.last.is_empty() {
            line(&self.last);
        }
    }
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut first = true;
        let mut out = Ok(());
        self.each_line(|l| {
            if out.is_ok() {
                out = if first {
                    f.write_str(l)
                } else {
                    write!(f, "\n{}: {l}", program())
                };
                first = false;
            }
        });
        out
    }
}

/// The errors the C reports and reads on after, kept no larger than the
/// arguments that made them and formatted only when printed. A letter that is
/// no option, the common case and the one an argument list can hold millions
/// of (`-WWWW…`), is the letter itself in `codes`; every other line is
/// [`Early::ESC`] and a code there, its text, if it has one, in `texts`,
/// each preceded by its length and a `:`. One `String` per line had cost
/// about 130 times the argument list's size (237 MB for 1.8 MB of `-W…`,
/// where the C peaks at 7 MB).
///
/// An error that holds a letter of an option's value (`unknown cross-over
/// option: q`, the C's `-x`, `-f`, `-F` and `-T` say one per letter) is
/// [`Early::ESC`], a kind and the letter, three characters and no text; a
/// letter is a byte to the C, so a character of several bytes is as many
/// errors, each byte held as its stand-in ([`Early::letters`]). And
/// what is held is printed through the parse's sink, where the C has printed
/// it already, once it passes [`Early::SPILL`] bytes ([`Early::spill`]), as
/// each line is stored: so that no argument list, however many errors it
/// holds, makes the parse hold more than that and one line. Checked at a
/// word's end only, one word of `-s tcp:,,,…` had held a line quoting the
/// whole word for each comma, some 17 GB for the 128 KiB Linux allows.
#[derive(Debug, Default)]
struct Early<'s> {
    codes: String,
    texts: String,
    /// An error made in silence (`-w` or `-t` muting it) was found: the run
    /// still ends in `usage()`, with nothing printed for it.
    failed: bool,
    /// The parse ended where the C's `Error()` ends it ([`ParseError::is_fatal`]).
    fatal: bool,
    /// Where what is held is printed past [`Early::SPILL`], and ahead of a
    /// line the parse prints itself ([`Early::tell`]): the parse's own view
    /// ([`parse_options`] sets it). With none, everything is held.
    sink: Option<&'s SafeFs<'s>>,
    /// Lines were printed through `sink` already: the run is to end in
    /// `usage()` though nothing may be held any more.
    told: bool,
}

impl Early<'_> {
    /// Opens a code in `codes`; a NUL letter is `ESC ESC`.
    const ESC: char = '\0';

    /// What may be held before it is printed through the sink. Under miri,
    /// which interprets what takes milliseconds natively in minutes, 4 KiB,
    /// so that the tests that pass it stay inside CI's miri budget.
    const SPILL: usize = if cfg!(miri) { 1 << 12 } else { 1 << 20 };

    /// Kinds of [`Early::letter`]: `-x`'s, `-f`'s, `-F`'s and `-T`'s.
    const CROSS_OVER: char = 'X';
    const FILE_STRUCT: char = 'S';
    const FIELD: char = 'L';
    const TCP_TPI: char = 'P';

    fn is_empty(&self) -> bool {
        self.codes.is_empty()
    }

    /// What is held, with no sink: what a [`ParseError`] keeps.
    fn detach(self) -> Early<'static> {
        Early {
            codes: self.codes,
            texts: self.texts,
            failed: self.failed,
            fatal: self.fatal,
            sink: None,
            told: self.told,
        }
    }

    /// Print what is held through the sink, if there is one, and forget it:
    /// the lines the C has printed by this point, in their order. The parse
    /// calls it ahead of a line it prints itself — the `-S` warning, what a
    /// `+d`/`+D` or an `-e` says as it is examined, the mount table's lines
    /// — since the C prints each where it meets it: measured, `-Zx -S 0`
    /// says `-Z limited to SELinux` before `-S time (0) changed to 2`, and
    /// `-S 0 -Z` after. `told` records that the run is to end.
    fn tell(&mut self) {
        let Some(sink) = self.sink else { return };
        let mut told = false;
        let mut out = String::new();
        self.drain(|e| {
            out.clear();
            out.push_str(program());
            out.push_str(": ");
            out.push_str(e);
            sink.tell(&out);
            told = true;
        });
        self.told |= told;
    }

    /// [`Early::tell`], once more than [`Early::SPILL`] bytes are held. Each
    /// way of storing a line ends here, so that what is held stays bounded
    /// inside one word as across many (DIVERGENCES 83).
    fn spill(&mut self) {
        if self.held() > Self::SPILL {
            self.tell();
        }
    }

    /// How much is held.
    fn held(&self) -> usize {
        self.codes.len().saturating_add(self.texts.len())
    }

    /// An error the C prints and reads on after, or, said in silence (an
    /// empty `message`), one it makes and prints nothing for.
    fn fail(&mut self, message: &str) {
        if message.is_empty() {
            self.failed = true;
        } else {
            self.line(message);
        }
    }

    /// The error of a `kind` naming `c`, one letter of an option's value:
    /// an ASCII letter, or a byte's stand-in ([`letter_for_byte`]).
    fn letter(&mut self, kind: char, c: char) {
        self.codes.push(Self::ESC);
        self.codes.push(kind);
        self.codes.push(c);
        self.spill();
    }

    /// The errors of a `kind` for `c`, a character of an option's value the
    /// option does not know, as the C makes them: its loops over a value
    /// read a byte at a time (`for (; *GOv; GOv++)`, `main.c:413-466,
    /// 498-546, 905-936, 963-976`) and say `%c` of each, so a character of
    /// several bytes is one line a byte (`-F é` is two, measured), the byte
    /// shown escaped (DIVERGENCES 122, 174). A byte that is no character,
    /// read as its stand-in where this parse has stand-ins, is one line, as
    /// it was; any other character past ASCII is its UTF-8 bytes, each held
    /// as its stand-in, so that a stand-in held here is always a byte.
    fn letters(&mut self, kind: char, c: char) {
        let a_byte = STAND_INS.with(std::cell::Cell::get) && byte_letter(c).is_some();
        if c.is_ascii() || a_byte {
            self.letter(kind, c);
            return;
        }
        for &b in c.encode_utf8(&mut [0; 4]).as_bytes() {
            self.letter(kind, letter_for_byte(b));
        }
    }

    /// `illegal option character: X`, `X` escaped (DIVERGENCES 122).
    fn illegal(&mut self, c: char) {
        if c == Self::ESC {
            self.codes.push(Self::ESC);
        }
        self.codes.push(c);
        self.spill();
    }

    /// `colon is an illegal option character.`
    fn colon(&mut self) {
        self.codes.push(Self::ESC);
        self.codes.push(':');
        self.spill();
    }

    /// `+J is not supported`, `+j` the same.
    fn plus_json(&mut self, c: char) {
        self.codes.push(Self::ESC);
        self.codes.push(if c == 'j' { 'j' } else { 'J' });
        self.spill();
    }

    /// `can't get UID for NAME`, `name` as shown.
    fn no_uid(&mut self, name: &str) {
        self.codes.push(Self::ESC);
        self.codes.push('U');
        self.text(name);
    }

    /// Any other line, as given.
    fn line(&mut self, line: &str) {
        self.codes.push(Self::ESC);
        self.codes.push('T');
        self.text(line);
    }

    /// A line's text; it ends each line that has one, so it spills.
    fn text(&mut self, text: &str) {
        self.texts.push_str(&text.len().to_string());
        self.texts.push(':');
        self.texts.push_str(text);
        self.spill();
    }

    /// Hand `line` each line in order, formatted in one buffer reused.
    fn each_line(&self, line: &mut impl FnMut(&str)) {
        let mut buf = String::new();
        let mut texts = self.texts.as_str();
        let mut next_text = || {
            let (len, rest) = texts.split_once(':').unwrap_or(("0", ""));
            let len = len.parse::<usize>().unwrap_or(0).min(rest.len());
            let (text, rest) = rest.split_at_checked(len).unwrap_or((rest, ""));
            texts = rest;
            text
        };
        let mut codes = self.codes.chars();
        while let Some(c) = codes.next() {
            buf.clear();
            // The letter of an `illegal option character` line, or `None`
            // when `buf` holds another kind of line.
            let letter = match (c == Self::ESC).then(|| codes.next()) {
                None => Some(c),
                Some(None) => break,
                Some(Some(':')) => {
                    buf.push_str("colon is an illegal option character.");
                    None
                }
                Some(Some(j @ ('J' | 'j'))) => {
                    buf.push('+');
                    buf.push(j);
                    buf.push_str(" is not supported");
                    None
                }
                Some(Some('U')) => {
                    buf.push_str("can't get UID for ");
                    buf.push_str(next_text());
                    None
                }
                // Handed on as it is held, not copied: such a line may be
                // as long as a word.
                Some(Some('T')) => {
                    line(next_text());
                    continue;
                }
                Some(Some(
                    kind @ (Self::CROSS_OVER | Self::FILE_STRUCT | Self::FIELD | Self::TCP_TPI),
                )) => {
                    let Some(c) = codes.next() else { break };
                    let message = match kind {
                        Self::CROSS_OVER => "unknown cross-over option: ",
                        Self::FILE_STRUCT => "unknown file struct option: ",
                        Self::FIELD => "unknown field: ",
                        _ => "unsupported TCP/TPI info selection: ",
                    };
                    buf.push_str(message);
                    // A stand-in held for these is a byte, whatever this
                    // parse's words were ([`Early::letters`]).
                    match byte_letter(c) {
                        Some(b) => buf.push_str(&shown_bytes(&[b])),
                        None => buf.push_str(&shown(c.encode_utf8(&mut [0; 4]))),
                    }
                    None
                }
                // `ESC ESC`: a NUL letter.
                Some(Some(other)) => Some(other),
            };
            if let Some(letter) = letter {
                buf.push_str(&quoting(
                    "illegal option character: ",
                    letter.encode_utf8(&mut [0; 4]),
                ));
            }
            line(&buf);
        }
    }

    /// Where what is held ends now, for [`Early::rollback`].
    fn mark(&self) -> (usize, usize, bool) {
        (self.codes.len(), self.texts.len(), self.told)
    }

    /// Forget what was held after `mark`, unless some of it was printed
    /// already: the lines an option made of a value it then may not take
    /// ([`not_text`]).
    fn rollback(&mut self, (codes, texts, told): (usize, usize, bool)) {
        if self.told == told && self.codes.len() >= codes && self.texts.len() >= texts {
            self.codes.truncate(codes);
            self.texts.truncate(texts);
        }
    }

    /// Hand each line to `line`, and forget them.
    fn drain(&mut self, mut line: impl FnMut(&str)) {
        self.each_line(&mut line);
        self.codes.clear();
        self.texts.clear();
    }
}

/// [`parse_with`], with the errors the C reports and reads on after left in
/// `early`.
fn parse_options<'s>(
    mut raw: Vec<OsString>,
    fs: &'s SafeFs<'s>,
    mounts: MountReader<'_>,
    host: &HostChecks<'_>,
    early: &mut Early<'s>,
    reports: &mut Reports,
) -> Result<Action, String> {
    let numeric = cfg!(target_os = "linux") && !LINUX_NAMES_BY_DEFAULT;
    let mut sel = Selection {
        no_host_resolve: numeric,
        no_port_resolve: numeric,
        ..Selection::default()
    };
    // What is held is printed through the parse's own view, ahead of a line
    // the parse prints itself and past [`Early::SPILL`]; `early.told` says
    // whether it has been.
    early.sink = Some(fs);
    let mut entered = EnteredIds::default();
    // The C's `readmnt()` reads once, where it is first needed (`dmnt.c`:
    // `if (Lmi || Lmist) return (Lmi)`).
    let mut table: Option<MountTable> = None;
    let read_table = |sel: &Selection| read_mount_table(sel, fs, mounts);
    // `-F` given at all, and `-J`/`-j`: the C's `Ffield` and its `Fjson`
    // and `Fjsonl`, independent of each other, so `-F` and `-J` combine in
    // either order (`-J -Fpcfn` is `-Fpcfn -J`, measured).
    let mut fields_given = false;
    let mut json_doc = false;
    let mut json_lines = false;
    let mut repeat = Repeat::default();
    // The last `m<fmt>` read, taken or refused: the C's `fmt`, which its
    // `%n` check reads whether or not `illegal <fmt>` was said of it
    // (`main.c:812-829`, `1103-1117`), so `-F -r1m%n%c%c%c` says both.
    let mut last_marker: Option<Vec<u8>> = None;
    let mut columns = Columns::default();
    // Every `-s TCP:` state, across all the `-s` options: the C's tables are
    // global, so two `-s` make one filter (lsof-rs kept the last one).
    let mut states = StateFilter::default();
    // `-F` with an explicit `o` letter switches the C's `Foffset` on too
    // (`main.c`, `if (i == LSOF_FIX_OFFSET) Foffset = 1`) — so it collides
    // with a bare `-s` exactly as `-o` does. A bare `-F` selects the field
    // without that side effect.
    let mut fields_offset = false;
    let mut fields = FieldChoice::default();
    // The C's `Fsv & FSV_FG` and `FsvFlagX`, which `-F` and the letters of
    // `-f`/`+f` set in argument order: whether the flags are shown, and
    // whether in hex. Folded into `columns.file_flags` once every option is
    // read.
    let mut flags_shown = false;
    let mut flags_hex = false;
    // The C's `FsvByf`: a `+f` gave a letter it knows, at any point.
    let mut flags_by_f = false;
    // The C's other `Fsv` bits, `FSV_FA`, `FSV_CT` and `FSV_NI`, set and
    // cleared the same way: by `+f`/`-f`'s `f`, `c` and `n`, and set by
    // `-F` where it selects `F`, `C` or `N`.
    let mut fsv = FsValues::default();
    // `-c`'s comparison. The C's case-sensitive prefix everywhere it has an
    // oracle; the Windows port keeps the forgiving match its image names were
    // designed around (see `CommandMatch`).
    if cfg!(windows) {
        sel.command_match = CommandMatch::Forgiving;
    }

    // Every argument as text, for the options to read, and as bytes in
    // `raw`, for what names a path: a bare argument, `+d`/`+D` and `-e`/`+e`
    // (DIVERGENCES 92). A file name need not be UTF-8, and the C takes one
    // as bytes like any other; what no option can read as text is refused
    // where an option reads it ([`not_text`]).
    // A word that is not UTF-8 is read as text with each byte that is no
    // character standing as a letter of its own, where that can be told
    // apart ([`stand_ins_usable`]): an option that reads it as text then
    // finds it no value of its own and says so in the C's words
    // (`illegal process ID: \xff`, DIVERGENCES 92).
    let stand_ins = STAND_INS.with(std::cell::Cell::get);
    let mut args: Vec<String> = raw
        .iter()
        .map(|a| {
            if stand_ins {
                with_stand_ins(a)
            } else {
                a.to_string_lossy().into_owned()
            }
        })
        .collect();
    let mut i = 0;
    // The next word holds what an option gave back from after its digits
    // (`GOx2 = GObk[1] + n`), its prefix put back in front: `GetOpt` reads
    // on inside it, with no word-start check, so `-r 1-` is `-` as a letter
    // and not `--`.
    let mut resumed = false;
    // Each word as the command line gave it: a name taken from inside a
    // word an option gave back after its digits is the whole word, as the
    // C's names start at `argv[GOx1]` (`-o $'1\xfft'` names `1\xfft`).
    let given: Vec<OsString> = raw.clone();
    // The last letter read, the word it stood in, and whether it ended that
    // word: an option whose rule carries a `:` is then offered the next
    // word, and one it gives back is read again from its start
    // (`GOx1 = GObk[0]; GOx2 = GObk[1]` with `GObk[1] == 0`).
    let mut last_letter: Option<(usize, char, bool)> = None;
    while i < args.len() {
        let tok = &args[i];
        let resumed_here = std::mem::take(&mut resumed);
        // lsof-rs's own long options, on Windows alone, where the C would
        // read an option word: not inside a word given back after digits,
        // not a whole word an option was offered and gave back (`-L --etw`),
        // and not after the options end (below). Elsewhere each is letters,
        // as the C reads it: `--etw` is `illegal option character: -` and
        // `-e tw` (measured).
        if long_options_are_read() && reads_long_option(resumed_here, last_letter, i) {
            let long = match tok.as_str() {
                "--etw" => {
                    sel.use_etw = true;
                    true
                }
                "--unicode" => {
                    sel.unicode_output = true;
                    true
                }
                // Explicit opt-out; redundant with the default, kept for
                // symmetry.
                "--ascii" => {
                    sel.unicode_output = false;
                    true
                }
                _ => false,
            };
            if long {
                i += 1;
                continue;
            }
        }
        // Where the C's `GetOpt()` ends the options (`main.c:1900-1915`), at
        // a word's start alone: at `--` or `++`, which it takes, and at a
        // word that opens with neither `-` nor `+`, or is `-` or `+` alone,
        // which it leaves as the first name. Every word after is a name,
        // whatever it opens with: `lsof FILE -a -p PID` names four files
        // (measured: three status errors, exit 1). lsof-rs had read options
        // wherever they stood (DIVERGENCES 12).
        if !resumed_here {
            let first_name = if tok == "--" || tok == "++" {
                Some(i + 1)
            } else if !(tok.starts_with('-') || tok.starts_with('+')) || tok.len() == 1 {
                Some(i)
            } else {
                None
            };
            if let Some(start) = first_name {
                sel.paths.extend(raw.iter().skip(start).cloned());
                break;
            }
        }

        // An option word is a cluster of letters under one prefix, `-` or `+`,
        // and the C's `GetOpt` treats the prefix as no more than a flag it
        // hands each letter: `+wa` is `+w` then `+a`, and a letter whose case
        // never consults the prefix means under `+` what it means under `-`.
        // lsof-rs read one letter per `+` word and dropped the rest, so
        // `lsof +wa -p P -d 3` ORed where the C ANDs: 28 rows where the C
        // lists one, measured.
        // Past the stop above, the word opens with `-` or `+` and holds a
        // byte after it: one given back to be read on holds the rest of
        // its word, which is never empty, behind its prefix.
        let plus = tok.starts_with('+');
        let prefix = if plus { '+' } else { '-' };

        // The letters, each byte that is no character standing as one of its
        // own ([`option_letters`]): the C's `GetOpt` reads a byte at a time,
        // and one that is no option is its `illegal option character`, after
        // which it reads on (DIVERGENCES 92). Where the word holds a
        // character those stand-ins could be taken for, the letters stop at
        // its first such byte as they did before: the letters before it are
        // read as ever, a path option may take the rest as bytes, and
        // anything else that reads it is refused ([`not_text`]). And
        // whether an option took what is not text as bytes, attached or the
        // next word, or dropped the next word unread.
        let (chars, letters_ok) = option_letters(&raw[i]);
        let text_letters = if letters_ok {
            usize::MAX
        } else {
            text_letters(&raw[i])
        };
        let not_chars = chars.iter().filter(|&&c| byte_letter(c).is_some()).count();
        let mut illegal_bytes = 0usize;
        // `-\xff`: the word the C's options end at, whose names begin there.
        let mut ended: Option<usize> = None;
        let word = i;
        let mut took_bytes = false;
        // The words an option that says the C's own words about a value
        // that is not UTF-8 read, as text with stand-ins ([`shown`]): from
        // where its letter was met to where the scan stood after it.
        let mut as_text: Vec<(usize, usize)> = Vec::new();
        let mut text_from: Option<usize> = None;
        let mut mark = early.mark();
        let mut j = 0;
        while j < chars.len() {
            if let Some(from) = text_from.take() {
                as_text.push((from, i));
            }
            if j >= text_letters {
                early.fatal = true;
                return Err(not_text(&raw[word]));
            }
            mark = early.mark();
            let c = chars[j];
            last_letter = Some((i, c, j + 1 == chars.len()));
            if let Some(b) = byte_letter(c).filter(|_| letters_ok) {
                if b == 0xff {
                    // 0xff is `(char)-1`, EOF, to `GetOpt`: it says the
                    // byte is illegal, counts no error, and ends the options
                    // there, so the next word, or this one when letters
                    // follow, is the first name (`main.c:1925-1945`,
                    // measured: `-p 1 -\xff` lists PID 1 and exits 0,
                    // `-\xff -a` reports `-a` as a file).
                    early.tell();
                    fs.tell(&format!(
                        "{}: illegal option character: {}",
                        program(),
                        shown_bytes(&[b])
                    ));
                    ended = Some(if j + 1 < chars.len() { word } else { word + 1 });
                    // Inside a word given back after an option's digits,
                    // the names start at that word as it was given.
                    if resumed_here {
                        if let (Some(w), Some(whole)) = (raw.get_mut(word), given.get(word)) {
                            *w = whole.clone();
                        }
                    }
                    break;
                }
                early.line(&format!("illegal option character: {}", shown_bytes(&[b])));
                illegal_bytes += 1;
                j += 1;
                continue;
            }
            // An option that reads its value as the C does, bytes and all,
            // where a byte that is no character is none of its grammar: it
            // says so in the C's words, the byte escaped (DIVERGENCES 92,
            // 122) ([`reads_value_as_text`]).
            let text_option = reads_value_as_text(plus, c);
            if stand_ins && text_option {
                text_from = Some(i);
            }
            match c {
                // `+J`/`+j`: the C says so and reads on (`main.c:567-584`).
                'J' | 'j' if plus => early.plus_json(c),
                // A `-` inside a word is no option letter to the C's
                // `GetOpt`: it says so and reads on through the word, so
                // `--help` is that error, then `-h`, then `-e lp` (`-e not
                // followed by a file system path: "lp"`), exit 1, and
                // `--version` the same with `-v` and `-e rsion` (measured).
                // lsof-rs had taken both as GNU-style long options and exited
                // 0 (DIVERGENCES 114).
                '-' => early.illegal('-'),
                // `+m [m]`, the C's mount supplement (`main.c:692-704`,
                // DIVERGENCES 153): with no value, or one that opens an
                // option, each mount the table records is printed and the
                // run ends; with one, the attached rest of the word or else
                // the next word, it is a file a mount whose directory is
                // not `stat`ed takes its device from. Any word: `+m /tmp`
                // names `/tmp` as that file (measured: then everything is
                // listed), and `--` is no value. The last `+m` wins. The
                // C has it on Linux alone (`HASMNTSUP`); elsewhere it says
                // `+m not supported`, its value taken.
                'm' if plus && cfg!(target_os = "linux") => {
                    match value_word(&chars, j, &args, i) {
                        None => {
                            sel.mount_supplement = lsof_core::MountSupplement::Print;
                            j = past_value(&chars, j);
                        }
                        Some((_, next)) => {
                            let bytes = if next {
                                raw.get(i + 1).map(|w| w.as_encoded_bytes())
                            } else {
                                raw.get(i).and_then(|w| {
                                    w.as_encoded_bytes()
                                        .get(letter_offset(&chars, j, letters_ok)..)
                                })
                            };
                            let path = os_from_bytes(bytes.unwrap_or_default().to_vec());
                            sel.mount_supplement = lsof_core::MountSupplement::File(path);
                            took_bytes = true;
                            if next {
                                i += 1;
                            }
                            j = chars.len();
                        }
                    }
                    continue;
                }
                'm' if plus => {
                    early.line("+m not supported");
                    if j + 1 == chars.len() && args.get(i + 1).is_some_and(|w| w != "--") {
                        i += 1;
                        took_bytes = true;
                    }
                    j = chars.len();
                    continue;
                }
                // `+d` is ONE level (the directory and its immediate entries);
                // `+D` descends the whole tree. lsof distinguishes them. Both
                // are checked here, at the option, as the C's `enter_dir()`
                // runs where it meets them (see [`enter_dir`]).
                'd' | 'D' if plus => {
                    // With no word left the C's `enter_dir()` gets no path,
                    // and says so in its own words, muted by `-w`; `--` is
                    // no path to `GetOpt` either, and ends the options after.
                    let value = path_value(&chars, j, letters_ok, &raw, &mut i).unwrap_or_default();
                    took_bytes = true;
                    early.tell();
                    // A directory the C refuses is an error it reads on
                    // after (`enter_dir()` returns 1, `err = 1`): no search
                    // item, and no `+d` for `-x` to accompany, so `-x +d
                    // /nonexist` says both (DIVERGENCES 83, measured).
                    let dir = match enter_dir(&value, c == 'D', &sel, fs) {
                        Ok(dir) => dir,
                        Err(e) => {
                            early.fail(&e);
                            j = chars.len();
                            continue;
                        }
                    };
                    // The C reads its mount table here, at the first `+d`/`+D`
                    // whose directory checked out (`ck_file_arg()` from
                    // `enter_dir()`, `arg.c:915`), under the `-b`, `-O`,
                    // `-S`, `-w` and `-e`/`+e` given so far.
                    if table.is_none() {
                        table = Some(read_table(&sel));
                    }
                    // Then the C walks it (`arg.c:930-1080`), there, so that
                    // what the walk says comes before what a later option
                    // says: `+d D -S 0` prints D's `can't stat(D/loop)
                    // symbolc link` before `-S time (0) changed to 2`, and
                    // `+d D -u nosuch` it and then the `-u` error (measured).
                    // lsof-rs had walked once the parse was over, and printed
                    // nothing of it when the parse ended in an error
                    // (DIVERGENCES 82).
                    let mut dir = dir;
                    if (host.identifies_paths)() {
                        let at = fs.with(dir.blocking, dir.warn);
                        dir.walked = Some(walk_dir(&dir, Path::new(&dir.dir), true, &at));
                    }
                    sel.dir_args.push(dir);
                    let value = value.to_string_lossy().into_owned();
                    if c == 'd' {
                        sel.dirs_one_level.push(value);
                    } else {
                        sel.dir_trees.push(value);
                    }
                    j = chars.len();
                    continue;
                }
                // `+c <n>`: cap the COMMAND column at n characters. The
                // value is attached or the next word, whatever it is; one
                // that is missing, empty or opens with anything but a digit
                // is the C's `+c not followed by width number`, which quotes
                // nothing (`main.c:316-326`; measured for `+c` last, `+c ''`,
                // `+c x`, `+cx` and `+c -p`). Then `atoi()`: the leading
                // digits are the width and the rest is ignored, so `+c 1x`
                // is `+c 1` (measured), the digits saturating where `atoi()`
                // wraps (DIVERGENCES 121).
                'c' if plus => {
                    let attached = j + 1 < chars.len();
                    let value = required_value(&chars, j, &args, &mut i);
                    let digits = value.as_deref().map_or("", |v| {
                        &v[..v.bytes().take_while(u8::is_ascii_digit).count()]
                    });
                    if digits.is_empty() {
                        // The C says so, reads on, and gives the value back
                        // (`GOx1 = GObk[0]`, `main.c:321-325`): attached, its
                        // letters are options again, so `+cW` is this and
                        // `illegal option character: W`; the next word is
                        // read again where it stands (measured).
                        early.line("+c not followed by width number");
                        if value.is_some() {
                            if attached {
                                j += 1;
                            } else {
                                i = i.saturating_sub(1);
                                j = chars.len();
                            }
                        } else {
                            j = chars.len();
                        }
                        continue;
                    }
                    let n = digits_value(digits);
                    // The C refuses a width wider than the longest command name
                    // the system can report, rather than accepting a number it
                    // could never fill, and reads on.
                    if let Some(max) = MAX_COMMAND_WIDTH {
                        if n > max {
                            early.line(&format!("+c {n} > what system provides ({max})"));
                            j = chars.len();
                            continue;
                        }
                    }
                    sel.command_width = if n == 0 {
                        CommandWidth::Unlimited
                    } else {
                        CommandWidth::Chars(n)
                    };
                    j = chars.len();
                    continue;
                }
                'a' => sel.and_mode = true,
                // `-n`/`+n` and `-P`/`+P`: hosts and ports as numbers, or
                // named, the last of each winning (`main.c:723-765`, `Fhost
                // = (GOp == '-') ? 0 : 1`; measured, `-n -P +n +P` names
                // both again). DIVERGENCES 154.
                'n' => sel.no_host_resolve = !plus,
                'P' => sel.no_port_resolve = !plus,
                // The C's `-t` sets `Fwarn` as well, which is what makes an
                // unreadable file leave no row — and a process with nothing
                // else, no PID (DIVERGENCES 37). `+w` after it undoes that.
                't' => {
                    sel.terse = true;
                    sel.omit_unreadable = true;
                }
                'r' => {
                    // `-r [t[c<N>][m<fmt>]]` and `+r`, read as `main.c:766-837`
                    // reads them ([`repeat_value`]): the value is attached or
                    // the next word, and a word that opens an option is not
                    // one. `+` repeats until a cycle lists nothing (the C's
                    // `rc`), and stays set whatever `-r` follows.
                    if plus {
                        repeat.until_idle = true;
                    }
                    let Some((value, next)) = value_word(&chars, j, &args, i) else {
                        repeat.delay = RPTTM;
                        j = past_value(&chars, j);
                        continue;
                    };
                    let read = repeat_value(&value);
                    repeat.delay = read.delay;
                    if let Some(count) = read.count {
                        repeat.count = count;
                    }
                    match read.rest {
                        RepeatRest::Marker(at) => {
                            // The format is bytes, as given: the rest of the
                            // word, whose letters before it are ASCII.
                            let bytes = if next {
                                raw.get(i + 1).map(|w| w.as_encoded_bytes())
                            } else {
                                raw.get(i).and_then(|w| {
                                    w.as_encoded_bytes()
                                        .get(letter_offset(&chars, j, letters_ok)..)
                                })
                            };
                            let format =
                                bytes.and_then(|b| b.get(at..)).unwrap_or_default().to_vec();
                            took_bytes = true;
                            last_marker = Some(format.clone());
                            if (host.marker_ok)(&format) {
                                repeat.marker = Some(format);
                            } else {
                                early.line(&format!(
                                    "illegal <fmt>: \"{}\"",
                                    Escaper::for_host().bytes(&format)
                                ));
                            }
                            if next {
                                i += 1;
                            }
                            j = chars.len();
                        }
                        RepeatRest::End => {
                            if next {
                                i += 1;
                            }
                            j = chars.len();
                        }
                        // What follows the delay's digits is options again
                        // (`GOx2 = GObk[1] + n`), the count's `c` with them:
                        // `-r 1c2` repeats twice and is `-c 2` as well
                        // (measured: it lists the commands that begin `2`).
                        RepeatRest::Letters(digits) if !next => j += 1 + digits,
                        // A next word with no digits is not taken: it is
                        // the first name (`-r c2` repeats twice and looks
                        // for a file `c2`, measured).
                        RepeatRest::Letters(0) => j = chars.len(),
                        RepeatRest::Letters(digits) => {
                            let leftover: String = value.chars().skip(digits).collect();
                            args[i + 1] = format!("{prefix}{leftover}");
                            if let Some(word) = raw.get_mut(i + 1) {
                                let mut bytes = vec![prefix as u8];
                                bytes.extend_from_slice(
                                    word.as_encoded_bytes().get(digits..).unwrap_or_default(),
                                );
                                *word = os_from_bytes(bytes);
                            }
                            resumed = true;
                            j = chars.len();
                        }
                    }
                    continue;
                }
                'J' => json_doc = true,
                'j' => json_lines = true,
                'R' => columns.ppid = true,
                'o' => {
                    // `-o [digits]`. The value is optional and only ever
                    // digits (`main.c`): digits set the offset digit limit,
                    // and anything else means there was no value — bare `-o`,
                    // with the text given back to be parsed again. So `-ot`
                    // is `-o -t`, `-o3t` is `-o3 -t`, and `-o /file` is `-o`
                    // and a file name. Note that a limit does NOT switch the
                    // offset column on: `-o 5` keeps SIZE/OFF.
                    match take_digits(
                        &chars,
                        &mut j,
                        (&mut args, &mut raw),
                        &mut i,
                        prefix,
                        &mut resumed,
                    ) {
                        Some(digits) => columns.offset_digits = offset_digits_value(&digits),
                        None => columns.offset = true,
                    }
                    continue;
                }
                'v' => reports.version = true,
                'V' => sel.verbose = true,
                'h' | '?' => reports.help = true,
                'l' => sel.numeric_ids = true,
                'L' => {
                    // `-L` / `+L [n]` (`main.c`, DIVERGENCES 41). The prefix
                    // switches the NLINK column — `-L` OFF, which is the
                    // default, and `+L` on — and only `+L` takes a count:
                    // `+L n` also selects files with fewer than n links. lsof-rs
                    // had read `-L` as "show" and refused a bare `+L`.
                    columns.nlink = plus;
                    // `-L` with a count is the C's error, and it reads on, the
                    // letters after the digits read again as options, as for
                    // `+L` (`main.c:652-666`): `-L 3x` says this and then `-x
                    // must accompany +d or +D` (measured).
                    let digits = take_digits(
                        &chars,
                        &mut j,
                        (&mut args, &mut raw),
                        &mut i,
                        prefix,
                        &mut resumed,
                    );
                    if !plus && digits.is_some() {
                        early.line("no number may follow -L");
                        continue;
                    }
                    match digits {
                        Some(digits) => sel.max_links = Some(digits_value(&digits) as u64),
                        // With no count the C sets `Nlink = 0` and leaves the
                        // selection flag an earlier `+L n` raised, so `+L1 -L`
                        // selects nothing at all rather than everything.
                        None => {
                            if let Some(limit) = sel.max_links.as_mut() {
                                *limit = 0;
                            }
                        }
                    }
                    continue;
                }
                'H' => sel.human_size = true,
                // `-X` toggles (`main.c`: `Fxopt = Fxopt ? 0 : 1`), under
                // either prefix, so `-X -X` is off again and `-X -X -i` is
                // no conflict (DIVERGENCES 45): the C judges `-i` against
                // the value every `-X` leaves.
                'X' if !freebsd_options() => sel.skip_inet_tables = !sel.skip_inet_tables,
                'N' => sel.nfs_only = true,
                // `+M`, `-M`: whether the C asks the portmapper for the
                // programs registered on a port it names (`FportMap`; `-M`
                // is its default). FreeBSD's C has the pair (`[+|-M]`) and
                // Linux's does not. lsof-rs asks no portmapper: both are
                // read, and change nothing (DIVERGENCES 183, 185).
                'M' if freebsd_options() => {}
                'Z' if !freebsd_options() => {
                    if (host.selinux_enabled)() {
                        // `-Z [context]`. The value is attached or the next
                        // word, and a word that opens an option is not one —
                        // the same rule `-K` uses (`main.c`: `*GOv != '-' &&
                        // *GOv != '+'`).
                        let context = optional_value(&chars, j, &args, &mut i);
                        let list = sel.selinux.get_or_insert_with(Vec::new);
                        list.extend(context);
                        j = past_value(&chars, j);
                        continue;
                    } else {
                        // Refused where it stands, and the parse reads on
                        // (`err = 1`). `GetOpt` hands `-Z` its value, attached
                        // or the next word whatever it opens with (`"Z:"`),
                        // `--` aside, and only the enabled branch gives a word
                        // back: `-Z -h` and `-Z -u nosuch` print this line
                        // alone, `-h -Z` prints it and no help (measured).
                        early.line("-Z limited to SELinux");
                        if j + 1 == chars.len() && args.get(i + 1).is_some_and(|w| w != "--") {
                            i += 1;
                            took_bytes = true;
                        }
                    }
                    j = chars.len();
                    continue;
                }
                'e' if !freebsd_options() => {
                    // `-e s` / `+e s`. The value may be attached or the next
                    // word, and the C takes that word WHATEVER it is — a
                    // missing value is reported by quoting what it found:
                    // `lsof: -e not followed by a file system path: "-p"`.
                    // With no word at all the C quotes a null pointer,
                    // `"(null)"` (undefined behaviour, a C-DEFECT): here
                    // `""`.
                    // The word is taken whatever it opens with, as `GetOpt`
                    // hands it over (`"e:"`), and the parse reads on after
                    // the error: `-e -W` is `-e`'s error alone, the `-W`
                    // its value (measured). `--` is no value, and ends the
                    // options after.
                    let value = path_value(&chars, j, letters_ok, &raw, &mut i).unwrap_or_default();
                    took_bytes = true;
                    early.tell();
                    if let Err(e) = enter_exempt(&mut sel, &value, plus, fs) {
                        early.fail(&e);
                    }
                    j = chars.len();
                    continue;
                }
                'x' => {
                    // `-x [fl]`: bare is both (`main.c`'s XO_ALL), otherwise
                    // each letter adds one. An unknown letter is an error the
                    // C names, each, and reads on after — `lsof: unknown
                    // cross-over option: q` — the letters it knows still
                    // set, so `-x qf` adds `-x must accompany +d or +D` and
                    // `-x q` does not (measured).
                    // The letters may be the next word (`-x f`), and a word
                    // that opens an option is not one, so `-x /tmp` is that
                    // error rather than a bare `-x` and a file name.
                    match optional_value(&chars, j, &args, &mut i) {
                        None => {
                            sel.cross_filesystems = true;
                            sel.cross_symlinks = true;
                        }
                        Some(letters) => {
                            for c in letters.chars() {
                                match c {
                                    'f' => sel.cross_filesystems = true,
                                    'l' => sel.cross_symlinks = true,
                                    other => early.letters(Early::CROSS_OVER, other),
                                }
                            }
                        }
                    }
                    j = past_value(&chars, j);
                    continue;
                }
                'U' => sel.unix_only = true,
                // `+E` also lists the peers' own files. `-E` after `+E` must
                // not downgrade that — lsof treats +E as a superset of -E.
                'E' if !freebsd_options() => {
                    if plus {
                        sel.endpoints = Some(EndpointMode::Files);
                    } else if sel.endpoints != Some(EndpointMode::Files) {
                        sel.endpoints = Some(EndpointMode::Info);
                    }
                }
                'Q' => sel.quiet = true,
                // `-w` leaves out what cannot be read and mutes the warnings;
                // `+w` restores both (the default).
                'w' => {
                    sel.suppress_warnings = !plus;
                    sel.omit_unreadable = !plus;
                }
                'f' => {
                    // `-f` alone forces every path argument to be a plain
                    // file; `+f` forces it to be a file system, and widens
                    // what counts as one to any mount source, not just a block
                    // device. With letters it is the C's kernel file-structure
                    // option instead, and leaves the path arguments alone. The
                    // letters may be the next word, and a word that opens an
                    // option is not one (`main.c`), so `lsof -f /dev/null` is
                    // refused, as the C refuses it (`unknown file struct
                    // option: /`), and the path goes after `--`.
                    match optional_value(&chars, j, &args, &mut i) {
                        None => {
                            sel.filesystem_args = if plus {
                                FilesystemArgs::AlwaysFilesystem
                            } else {
                                FilesystemArgs::NeverFilesystem
                            }
                        }
                        // Of the file-structure values Linux has only the
                        // flags: `+` shows them and `-` hides them, and the
                        // last of `g` (by name) and `G` (in hex) says how
                        // (`main.c`: `FsvFlagX = (*GOv == 'G')`, DIVERGENCES
                        // 46). Any other letter is the C's error, and so are
                        // these where no flags are recorded.
                        Some(letters) => {
                            for c in letters.chars() {
                                match c {
                                    'g' | 'G' if HAS_FILE_FLAGS => {
                                        flags_shown = plus;
                                        flags_hex = c == 'G';
                                        flags_by_f |= plus;
                                    }
                                    // FreeBSD's, as its C has them
                                    // (`main.c:412-458`, no `HASNOFS*`).
                                    'c' | 'C' if has_file_struct() => {
                                        fsv.count = plus;
                                        flags_by_f |= plus;
                                    }
                                    'f' | 'F' if has_file_struct() => {
                                        fsv.addr = plus;
                                        flags_by_f |= plus;
                                    }
                                    'n' | 'N' if has_file_struct() => {
                                        fsv.node = plus;
                                        flags_by_f |= plus;
                                    }
                                    // Each one the C's error, and it reads on.
                                    other => early.letters(Early::FILE_STRUCT, other),
                                }
                            }
                        }
                    }
                    j = past_value(&chars, j);
                    continue;
                }
                // `-b`/`+b`: make no call that can block (`main.c`: the
                // prefix is not consulted). It beats `-O` (DIVERGENCES 94).
                'b' => sel.blocking.avoid = true,
                // `-O`: make those calls in-process, with no time limit; `+O`
                // undoes it, and the last one wins (`main.c`:
                // `lsof_avoid_forking(ctx, (GOp == '-') ? 1 : 0)`, measured
                // by counting forks: `-O +O` forks, `+O -O` does not).
                'O' => sel.blocking.in_process = !plus,
                'S' => {
                    // `-S [t]` / `+S [t]`, the prefix ignored: the seconds a
                    // bounded call may take. The value is `-o`'s shape
                    // (`main.c`): only leading digits, and none, or a word
                    // that opens an option, is the default, 15. Below 2 it is
                    // raised to 2 with a warning printed there and then,
                    // whatever `-w` or `-t` say, once per such `-S` (all
                    // measured). The C sums the digits in an `int` and
                    // wraps: `-S 4294967295` warns `(-1)`, `-S 4294967297`
                    // warns `(1)`. Here they stop at `INT_MAX`, a C-DEFECT
                    // not reproduced (DIVERGENCES 121), and a limit that
                    // large waits as long as the system does (no deadline is
                    // computed that could overflow).
                    let digits = take_digits(
                        &chars,
                        &mut j,
                        (&mut args, &mut raw),
                        &mut i,
                        prefix,
                        &mut resumed,
                    );
                    sel.blocking.limit = match digits {
                        None => TMLIMIT,
                        Some(d) => {
                            let n = digits_value(&d).min(i32::MAX as usize) as u32;
                            if n < TMLIMMIN {
                                early.tell();
                                fs.tell(&format!(
                                    "{}: WARNING: -S time ({n}) changed to {TMLIMMIN}",
                                    program()
                                ));
                                TMLIMMIN
                            } else {
                                n
                            }
                        }
                    };
                    continue;
                }
                // `+T` is `-T`'s inverse only in the no-letter case: with
                // letters, `main.c` reads them identically and the prefix is
                // never consulted.
                'T' => {
                    // A value, even an empty one (`+T ''`), is letters: none
                    // selects nothing, whatever the prefix (DIVERGENCES 116).
                    let letters = optional_value(&chars, j, &args, &mut i);
                    sel.tcp_info_opt = Some(parse_tcp_info(letters.as_deref(), plus, early));
                    j = past_value(&chars, j);
                    continue;
                }
                'K' => {
                    // `-K` lists each process's threads as their own entries;
                    // `-K i` is the opposite — it removes tasks from the
                    // default selection, which is where they otherwise come
                    // from. The value may be attached (`-Ki`) or separate
                    // (`-K i`), like `-T`. Consuming it also keeps `-Ki` from
                    // misparsing the `i` as the `-i` inet flag.
                    //
                    // The separate form takes the next word WHATEVER it is,
                    // unless it opens an option (`main.c`: `if (!GOv || *GOv
                    // == '-' || *GOv == '+')` pushes the token back, else it
                    // must be `i`). So `-K x` and `-K /var/log` are usage
                    // errors, not a bare `-K` plus a name — taking only a
                    // literal `i` turned `lsof -K /var/log` into a whole-host
                    // task listing where the C exits 1.
                    match optional_value(&chars, j, &args, &mut i) {
                        None => sel.tasks = TaskMode::Always,
                        // `strcasecmp`, so `-K I` is `-K i`.
                        Some(v) if v.eq_ignore_ascii_case("i") => sel.tasks = TaskMode::Never,
                        // The C's error, and it reads on.
                        Some(v) => {
                            early.line(&format!("-K not followed by i (but by {})", shown(&v)))
                        }
                    }
                    j = past_value(&chars, j);
                    continue;
                }
                'F' => {
                    // `-F [f]`: the list is attached or the next word, and a
                    // word that opens an option is not one (`main.c`) — so
                    // `lsof -F pn` selects `p` and `n`, where lsof-rs had
                    // looked for a file called `pn` (DIVERGENCES 43). `?`
                    // alone lists the letters; any other letter the C's table
                    // lacks is fatal, where lsof-rs had printed `-Fpx` as
                    // `-Fp`. Every `-F` adds to the one choice, as the C's
                    // `FieldSel[].st` flags do: `-Fn -Fp` is `p` and `n`, and
                    // a `0` anywhere keeps NUL terminators.
                    let value = optional_value(&chars, j, &args, &mut i);
                    let this_defaults = match value.as_deref() {
                        Some("?") => {
                            reports.field_help = true;
                            j = chars.len();
                            continue;
                        }
                        // Bare, or `0` alone: the C's default set.
                        None | Some("0") => true,
                        // Each letter the C's table lacks is its error, and it
                        // reads on, the letters it knows still chosen and
                        // `-F` still given: `-F q -t` adds `-F and -t are
                        // mutually exclusive` (measured).
                        Some(list) => {
                            for bad in list.chars().filter(|f| !field_known(*f)) {
                                early.letters(Early::FIELD, bad);
                            }
                            false
                        }
                    };
                    let known: String = value
                        .as_deref()
                        .unwrap_or("")
                        .chars()
                        .filter(|f| field_known(*f))
                        .collect();
                    let letters = known.as_str();
                    fields.nul |= letters.contains('0');
                    // `-F` shows the flags, in hex, when it selects `G`: the
                    // default set does, and so does the letter (`main.c`:
                    // `Ffield = FsvFlagX = 1`, and `G`'s `FieldSel` entry sets
                    // `FSV_FG`). A `+f g` after it asks for names instead.
                    if this_defaults || letters.contains('G') {
                        flags_shown = true;
                        flags_hex = true;
                    }
                    // `F`, `C` and `N` set their `Fsv` bits as `G` sets its
                    // own (`FieldSel[].opt`, `store.c:111-125`); they print
                    // only where a backend records them (FreeBSD).
                    fsv.addr |= this_defaults || letters.contains('F');
                    fsv.count |= this_defaults || letters.contains('C');
                    fsv.node |= this_defaults || letters.contains('N');
                    if this_defaults {
                        fields.defaults = true;
                    } else {
                        fields.letters.extend(letters.chars().filter(|f| *f != '0'));
                        fields_offset |= letters.contains('o');
                    }
                    // The C's field table gives some letters a side effect:
                    // selecting one also switches on the collection it needs
                    // (`store.c` — `T` carries `Ftcptpi |= TCPTPI_ALL`). That is
                    // why bare `-F` prints `TQR=`/`TQS=` with no `-T` at all.
                    // Linux compiles the window block out of `print_tcptpi()`
                    // and rejects `-T w`, so "all" is state + queues there.
                    // The other side effects (`k`→nlink, `g`/`R`→pgid/ppid,
                    // `o`→offset) are no-ops here: those values are always
                    // gathered, so the field prints whenever it has one. The
                    // effect belongs to the `-F` that names the letter: a
                    // `-T q` between two `-F`s narrows what the first chose,
                    // and a later `-Fn` must not widen it back.
                    if this_defaults || letters.contains('T') {
                        let t = sel.tcp_info_opt.get_or_insert(TcpInfoFlags::default());
                        t.state = true;
                        t.queue = true;
                    }
                    fields_given = true;
                    j = past_value(&chars, j);
                    continue;
                }
                'i' => {
                    // `-i [spec]`: the spec is attached or the next word, and
                    // a word that opens an option is not one (`main.c`). So
                    // `-i :80` is the spec `:80` — lsof-rs had read it as a
                    // bare `-i` and a file called `:80`. No spec is the bare
                    // form; an empty one (`-i ''`) is a spec, and incomplete.
                    let spec = optional_value(&chars, j, &args, &mut i);
                    if let Err(e) = parse_inet(&mut sel, spec.as_deref(), host) {
                        early.fail(&e);
                    }
                    j = past_value(&chars, j);
                    continue;
                }
                // `-d`, `-p`, `-u` and `-c` take the rest of the word or else
                // the next word, whatever it is, but `--` (`GetOpt`). Without
                // one each is the C's own words, and the parse reads on
                // (`main.c:356-366,756-758,938-940,316-347`): `-x -p` says
                // `no process ID specified` and then `-x must accompany +d
                // or +D` (measured), where lsof-rs had said `option -p
                // requires a value` and stopped.
                'd' => {
                    // Each `-d` extends the one list, as the C's `Fdl` grows:
                    // lsof-rs kept only the last (DIVERGENCES 51).
                    let value = required_value(&chars, j, &args, &mut i).unwrap_or_default();
                    let quiet = sel.omit_unreadable;
                    enter_fd_list(&mut sel.fd_filter, &value, quiet, early)?;
                    j = chars.len();
                    continue;
                }
                'p' | 'u' | 'c' => {
                    // `-u` and `-c` read their value as bytes, as the C
                    // compares a login and a command (DIVERGENCES 92);
                    // where names are text (Windows) it must be text.
                    let value = if c != 'p' && cfg!(unix) {
                        took_bytes = true;
                        raw_value(&chars, j, letters_ok, &raw, &mut i)
                    } else {
                        required_value(&chars, j, &args, &mut i).map(OsString::from)
                    };
                    match value {
                        None => early.line(match c {
                            'p' => "no process ID specified",
                            'u' => "no UIDs specified",
                            _ => "missing -c option value",
                        }),
                        Some(value) if c == 'u' => {
                            enter_users(&mut sel, value.as_encoded_bytes(), host, early)?
                        }
                        Some(value) if c == 'p' => enter_ids(
                            &mut sel,
                            &mut entered,
                            &value.to_string_lossy(),
                            false,
                            early,
                        ),
                        Some(value) => {
                            // `main.c`: `if (GOv && (*GOv == '/'))` it is a
                            // regular expression, and else a name.
                            if value.as_encoded_bytes().starts_with(b"/") {
                                for e in enter_command_regex(&mut sel, value.as_encoded_bytes()) {
                                    early.line(&e);
                                }
                            } else if let Err(e) = enter_command(&mut sel, &value) {
                                early.line(&e);
                            }
                        }
                    }
                    j = chars.len();
                    continue;
                }
                'g' => {
                    // `-g [pgids]`: the value is optional, attached or the
                    // next word, and a word that opens an option is not one
                    // (`main.c`). With or without it, `-g` adds the PGID
                    // column; with it, it also selects by process group.
                    let value = optional_value(&chars, j, &args, &mut i);
                    apply_g(
                        &mut sel,
                        &mut entered,
                        &mut columns,
                        value.as_deref(),
                        early,
                    );
                    j = past_value(&chars, j);
                    continue;
                }
                's' => {
                    // `-s [p:s]`: with a value it is a TCP/UDP state filter;
                    // without one it is the SIZE column (`main.c`: `if (!GOv
                    // || *GOv == '-' || *GOv == '+') Fsize = 1`). The value is
                    // attached or the next word, and a word that opens an
                    // option is not one — so `-s -o` is a bare `-s` and a
                    // `-o`, not a state filter spelled `-o`. lsof-rs had taken
                    // the next word unconditionally: `lsof -s -p 1` looked for
                    // a file called `1`, and `lsof -s -o` silently filtered
                    // every socket out by a state named `-o`.
                    match optional_value(&chars, j, &args, &mut i) {
                        Some(v) => parse_state_spec(&mut states, &v, early),
                        None => columns.size = true,
                    }
                    j = past_value(&chars, j);
                    continue;
                }
                // Letters the C knows and lsof-rs does not implement, each
                // a value option to the C's `GetOpt` (`"D:"`, `"m:"`, and
                // `"k:"` on FreeBSD): the C says so, takes the rest of the
                // word or else the next word, whatever it is, as the value,
                // and reads on (`err = 1`). Measured on Linux: `-D -W -Y` and
                // `-m -W -Y` say their line and `illegal option character:
                // Y`, the `-W` taken as the value; `-Dfoo -W` and `-mfoo -W`
                // say both. `-D`'s words are the C's own on Linux, which keeps
                // no device cache; `-m`'s are `-m not supported` there, the
                // C's too, and on FreeBSD all three keep lsof-rs's
                // `unsupported option` (DIVERGENCES 148).
                // `--` is no value to `GetOpt` here either, as for `-Z`:
                // `-D -- -W` is `-D`'s line alone, `-W` a name (measured).
                // FreeBSD's `-D` is the C's device cache control
                // (`HASDCACHE`), read as `ctrl_dcache()` reads it and then
                // without effect: lsof-rs keeps no cache (DIVERGENCES 148).
                // The value is `GetOpt`'s, the rest of the word or else the
                // next word whatever it opens with (measured: `-D -p 1` is
                // `unknown -D option: -p`).
                'D' if !plus && freebsd_options() => {
                    let value = path_value(&chars, j, letters_ok, &raw, &mut i);
                    took_bytes = true;
                    match device_cache(value.as_deref().map(std::ffi::OsStr::as_encoded_bytes)) {
                        Ok(DeviceCache::Report) => reports.device_cache = true,
                        Ok(_) => {}
                        Err(line) => early.line(&line),
                    }
                    j = chars.len();
                    continue;
                }
                // FreeBSD's C has `-k` (`HASKOPT`) and `-m` (`HASMOPT`), and
                // gives back a value that opens with `-` or `+`, or none, as
                // `-K` does: `if (!GOv || *GOv == '-' || *GOv == '+')` says
                // `-k not followed by path` (or `-m …`) and reads that word
                // again as options (`main.c:600-610`, `:676-686`; `-k`
                // whatever its prefix, and its line says `-k`). Measured on
                // FreeBSD 14.5: `-k -W` is that line and `illegal option
                // character: W`, `-k -p` that line and `no process ID
                // specified`. A path is lsof-rs's `unsupported option`, as
                // before (DIVERGENCES 148, 149).
                'k' | 'm' if cfg!(target_os = "freebsd") && (c == 'k' || !plus) => {
                    match optional_value(&chars, j, &args, &mut i) {
                        None => early.line(&format!("-{c} not followed by path")),
                        Some(_) => {
                            early.line(&format!("unsupported option: {prefix}{c}"));
                            took_bytes = true;
                        }
                    }
                    j = past_value(&chars, j);
                    continue;
                }
                'D' | 'm' if !plus => {
                    if c == 'm' && !cfg!(target_os = "freebsd") {
                        early.line("-m not supported");
                    } else {
                        early.line(&format!("unsupported option: -{c}"));
                    }
                    if j + 1 == chars.len() && args.get(i + 1).is_some_and(|w| w != "--") {
                        i += 1;
                        took_bytes = true;
                    }
                    j = chars.len();
                    continue;
                }
                // A letter that is no option: the C's `GetOpt` says so in
                // these words, without the prefix, and reads on, through
                // the rest of the word too (`err = 2`, `main.c:1924-1932`).
                // Every error it then finds is printed, and the run ends in
                // `usage()`, exit 1: measured, `-Wz` is two lines, `-Wp` the
                // `W` line and then `-p`'s missing value, `-o -s -W` the `W`
                // line and then `-o and -s are mutually exclusive`, `+W` the
                // same as `-W`, and a colon is its own sentence. lsof-rs had
                // said `unsupported option: -W` and stopped (DIVERGENCES
                // 149). The letter is escaped where the C prints it raw
                // (DIVERGENCES 122).
                ':' => early.colon(),
                // A character of more than one byte is as many letters to
                // `GetOpt`, each its own line (`-é` is two; DIVERGENCES
                // 149), the byte escaped where the C prints it raw.
                other if !other.is_ascii() => {
                    for b in other.encode_utf8(&mut [0; 4]).bytes() {
                        early.line(&format!("illegal option character: {}", shown_bytes(&[b])));
                    }
                }
                other => early.illegal(other),
            }
            j += 1;
        }
        if let Some(start) = ended {
            sel.paths.extend(raw.iter().skip(start).cloned());
            break;
        }
        // The rest of a word that is not text, or a next word that is not,
        // read by an option as its value; not this word when every byte of
        // it that is no character was a letter, said to be illegal.
        // What that option made of it is forgotten: it may not take it.
        if let Some(from) = text_from.take() {
            as_text.push((from, i));
        }
        let letters_only = letters_ok && illegal_bytes == not_chars;
        if !took_bytes {
            if let Some(k) = (word..=i).find(|&k| {
                k < raw.len()
                    && raw[k].to_str().is_none()
                    && !(k == word && letters_only)
                    && !as_text.iter().any(|&(lo, hi)| (lo..=hi).contains(&k))
            }) {
                early.rollback(mark);
                early.fatal = true;
                return Err(not_text(&raw[k]));
            }
        }
        i += 1;
    }

    // A UID both selected and excluded, found as the C finds it: while it
    // parses, so before `-h` or `-v` is acted on. A login name waits for the
    // backend to resolve it (DIVERGENCES 73).
    let uid = |v: &String| {
        (!v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
            .then(|| v.parse::<u32>().ok())
            .flatten()
    };
    if let Some(both) = sel
        .users
        .iter()
        .filter_map(uid)
        .find(|u| sel.user_excludes.iter().filter_map(uid).any(|x| x == *u))
    {
        // The C's `Error()`: at once, with no usage.
        early.fatal = true;
        return Err(format!("UID {both} has been included and excluded."));
    }
    // What the C finds wrong once every option is read, it reports all of,
    // in its order (`main.c:1060-1160`), and only then acts on `-h`, `-v` or
    // `-F ?`, or ends the run: `lsof -o -s -x -e /nosuch` prints three errors,
    // `-e /nosuch -h` and `-hx` exit 1 without the help (measured;
    // DIVERGENCES 83, 115). Main prints the first `lsof: `.
    let mut errors: Vec<String> = Vec::new();
    // A state both included and excluded, from any two `-s` options, each
    // named as the C's table spells it, in table order (measured: `LISTEN`
    // and `ESTABLISHED` both, `ESTABLISHED` first, the kernel's 1 before 10).
    for both in tcp_state_table()
        .iter()
        .filter(|st| states.include.contains(st) && states.exclude.contains(st))
    {
        errors.push(format!(
            "can't include and exclude TCP state: {}",
            both.as_str()
        ));
    }
    if !states.include.is_empty() || !states.exclude.is_empty() {
        sel.state_filter = Some(states);
    }
    columns.file_flags = match (flags_shown, flags_hex) {
        (false, _) => FileFlags::Off,
        (true, false) => FileFlags::Names,
        (true, true) => FileFlags::Hex,
    };
    columns.file_struct = fsv;
    columns.fields_offset = fields_offset;
    columns.flags_by_f = flags_by_f;
    // Checked after the loop because the two may come in either order. `-o 5`
    // is only a digit limit and does not count; `-Fo` does (see above).
    if (columns.offset || fields_offset) && columns.size {
        errors.push("-o and -s are mutually exclusive".to_string());
    }
    // `-J` and `-j` set the C's `Ffield` too, so they are refused with `-t`
    // in `-F`'s words as well as their own (`main.c:1095`, measured).
    let json = json_doc || json_lines;
    if (fields_given || json) && sel.terse {
        errors.push("-F and -t are mutually exclusive".to_string());
    }
    // `-F` ends each field's line itself, so a marker may not hold a new
    // line (`main.c:1100-1117`; under `-J` and `-j` too, which set the C's
    // `Ffield` and print no marker at all).
    if let Some(format) = last_marker.as_deref().filter(|_| fields_given || json) {
        if lsof_core::timefmt::has_newline_conversion(format) {
            errors.push(format!(
                "%n illegal in -r m<fmt> when -F has been specified: \"{}\"",
                Escaper::for_host().bytes(format)
            ));
        }
    }
    //
    // `-x` only means anything to a `+d`/`+D` expansion, and the C refuses it
    // alone rather than accepting a switch that would do nothing
    // (`main.c:1122`). Checked here so the two may arrive in either order.
    if (sel.cross_filesystems || sel.cross_symlinks)
        && sel.dirs_one_level.is_empty()
        && sel.dir_trees.is_empty()
    {
        errors.push("-x must accompany +d or +D".to_string());
    }
    if json_doc && json_lines {
        errors.push("-J and -j are mutually exclusive".to_string());
    }
    if json && sel.terse {
        errors.push("-J/-j and -t are mutually exclusive".to_string());
    }
    //
    // Each `-e`/`+e` must name a mounted file system, which the C checks
    // last, whatever came before (`main.c:1137-1160`): it reads the table
    // here if no `+d` did, `-h` or `-v` or not, and checks only a table that
    // holds something (`if ((mp = readmnt(ctx)))`) — under `-b`, which
    // records an `-e` mount alone, `-b -e /nosuch` exits 0. A path is
    // compared exactly with each directory as `Readlink()` spelt it, and
    // every one that names none is reported, the last given first (the C
    // prepends to its list): measured, `-e /nosuch1 -e /nosuch2` says
    // `/nosuch2` first. The path is the one stored, `-e`'s through
    // `Readlink()` and the word `-e` for `+e` too (`"-e /nonexist/x"` for a
    // link to it); escaped, where the C prints it raw (DIVERGENCES 122).
    if !sel.exempt_fs.is_empty() {
        if table.is_none() {
            // The C prints each error where it finds it, so those found so
            // far come before what the table says as it is read: measured,
            // `-e /nosuch -x f` prints `-x must accompany +d or +D`, then a
            // mount's `can't stat()` warning, then the `-e` error.
            early.tell();
            for e in errors.drain(..) {
                fs.tell(&format!("{}: {e}", program()));
                early.told = true;
            }
        }
        let table = table.get_or_insert_with(|| read_table(&sel));
        if !table.entries.is_empty() {
            for e in sel.exempt_fs.iter_mut() {
                e.device = table
                    .entries
                    .iter()
                    .find(|m| m.dir == e.path)
                    .filter(|m| m.supplied)
                    .and_then(|m| m.device);
            }
            for e in sel.exempt_fs.iter().rev() {
                if !table.entries.iter().any(|m| m.dir == e.path) {
                    errors.push(format!(
                        "\"-e {}\" is not a mounted file system.",
                        shown_bytes(e.path.as_encoded_bytes())
                    ));
                }
            }
        }
    }
    // An error the C reported and read on after (`err = 1`: `+J`, a `-`
    // in a word or any letter that is no option, `-D`, `-m`, `-Z` without
    // SELinux, an unknown `-u` login) ends the run
    // here too, in `usage()`, before the checks below are made: `+J -a` and
    // `-u nosuch -X -i` print their first line alone (measured). Main prints
    // what `early` holds.
    if early.told || early.failed || !errors.is_empty() || !early.is_empty() {
        return Err(errors.join(&format!("\n{}: ", program())));
    }
    if reports.any() {
        return Ok(Action::Report(*reports));
    }
    // `-X` stops the inet tables being read, so `-i` has nothing left to
    // select on. The C refuses the pair outright rather than silently
    // returning nothing — measured: `lsof -X -i` exits 1 with this text.
    // Checked after the loop because the two may arrive in either order and
    // in either clustering (`-Xi`, `-i -X`, `-aXi`).
    if sel.skip_inet_tables && sel.inet.enabled {
        return Err("-i is useless when -X is specified.".to_string());
    }
    // `-a` with nothing to AND is a usage error, and the run never starts:
    // `main.c` refuses `-a` when its selection flags are all clear
    // (DIVERGENCES 50). Exclusions set none, so `-a -p ^1` or `-a -K i` is
    // refused too, where lsof-rs had listed the whole host.
    if sel.and_mode && sel.specified().is_empty() {
        return Err("no select options to AND via -a".to_string());
    }
    let format = if json {
        json_format(&fields, json_lines, flags_hex, columns.file_flags, &mut sel)
    } else if fields_given {
        fields.format()
    } else {
        Format::Table
    };
    // Whether a backend is to read what the file structure needs.
    let json_flags = matches!(&format, Format::Json(j) if j.file_flags != FileFlags::Off);
    sel.file_struct =
        columns.file_flags != FileFlags::Off || json_flags || fsv.addr || fsv.count || fsv.node;
    Ok(Action::Run {
        selection: sel,
        format,
        repeat,
        columns,
        mounts: table,
    })
}

/// How many entries a `+d`/`+D` walk takes, and how many bytes of their
/// names. The C walks on: a tree of 200,000 entries and more is taken whole,
/// and two links to `.` under `-x l` make 2^40 paths it never finishes. lsof-rs
/// stops, and says so (DIVERGENCES 81). Names count as well as entries: under
/// `-x l` a link to `.` makes every name longer than the last, and 200,000
/// of them reached a gigabyte.
pub const WALK_ENTRIES: usize = 200_000;
pub const WALK_NAME_BYTES: usize = 16 << 20;

/// What a walk has left of [`WALK_ENTRIES`] and [`WALK_NAME_BYTES`].
struct WalkBudget {
    entries: usize,
    bytes: usize,
}

impl WalkBudget {
    fn new() -> Self {
        WalkBudget {
            entries: WALK_ENTRIES,
            bytes: WALK_NAME_BYTES,
        }
    }

    /// Take one entry with a name of `len` bytes, or `false` if that would
    /// exceed either limit.
    fn take(&mut self, len: usize) -> bool {
        if self.entries == 0 || self.bytes < len {
            return false;
        }
        self.entries -= 1;
        self.bytes -= len;
        true
    }
}

/// A `+d`/`+D` walk, as the C's `enter_dir()` makes it (`arg.c:930-1080`):
/// from `base`, the directory as it is to be named, every entry listed,
/// `lstat`ed once and, if it is a link the walk follows, `stat`ed once more,
/// each warning printed through `fs` as it is met. `fs` is the bounded layer
/// under the `-b`, `-O`, `-S` and `-w` that stood where the option did.
///
/// Each entry is described by ONE `lstat`, as the C's (`arg.c:1014`): it
/// decides the `-x f` test, whether the entry is a link, whether it is
/// descended into, and what it is (DIVERGENCES 111). Only a link under `-x
/// l` gets one more call, the `stat` that follows it, and that result then
/// stands for the entry. The directory itself is what the option's one
/// `stat` said ([`DirArg::stat`]); the walk only lists it. Every call it
/// makes — each listing, each `lstat`, each follow — goes through the
/// bounded layer (DIVERGENCES 94): an entry on a file system that does not
/// answer is a `can't lstat(P): Connection timed out` and the walk goes on,
/// as the C's (its first timeout, DIVERGENCES 118).
///
/// `identified` says whether the run identifies files (every platform but
/// Windows): where it does not, an entry whose `lstat` fails is still an
/// item, and the `-x f` rule, which needs the directory's device, is off.
/// The walk stops, and says so, past [`WALK_ENTRIES`] entries or
/// [`WALK_NAME_BYTES`] bytes of names (DIVERGENCES 81).
pub fn walk_dir(dir: &DirArg, base: &Path, identified: bool, fs: &SafeFs) -> Vec<WalkedEntry> {
    let esc = Escaper::for_host();
    // The directory's `st_dev` is `ddev`, the file system every entry is held
    // to unless `-x f` (`arg.c:905`), through a followed link too. Where
    // names are matched there is no identity, and `ddev` is `None`, which
    // switches the `-x f` rule off rather than guessing.
    let ddev = identified.then_some(dir.stat.dev);
    let shown = |p: &Path| esc.bytes(p.as_os_str().as_encoded_bytes()).into_owned();
    let mut budget = WalkBudget::new();
    let mut walked = Vec::new();
    let mut stack = vec![base.to_path_buf()];
    while let Some(dn) = stack.pop() {
        let names = match fs.read_dir(&dn) {
            Ok(names) => names,
            Err(e) => {
                if dir.warn && e.kind() != std::io::ErrorKind::NotFound {
                    fs.tell(&format!(
                        "{}: WARNING: can't opendir({}): {}",
                        program(),
                        shown(&dn),
                        errno_text(&e)
                    ));
                }
                continue;
            }
        };
        for name in names {
            // `dn`, a `/` unless it ends in one, and the entry's name: the C's
            // spelling, and `DirEntry::path()`'s.
            let path = dn.join(&name);
            if !budget.take(path.as_os_str().len()) {
                if dir.warn {
                    fs.tell(&format!(
                        "{}: WARNING: stopped walking {} after {} entries",
                        program(),
                        shown(base),
                        WALK_ENTRIES - budget.entries
                    ));
                }
                return walked;
            }
            // The entry is `lstat`ed, once; then the two cross-over rules, in
            // the C's order (`arg.c:1029-1061`):
            //
            //   unless -x / -x f, skip an entry whose st_dev is not the
            //         directory's — do not leave this file system;
            //   unless -x / -x l, skip a symbolic link outright. With it, the
            //         link is followed: the TARGET is what is searched for,
            //         and for `+D` what is descended into, as the C stacks a
            //         directory by the `stat` that followed the link
            //         (DIVERGENCES 78).
            //
            // `-x` is the one in force when the option was checked
            // (DIVERGENCES 75). The type is the `lstat`'s, never the listing's
            // `d_type`, as the C's is (`arg.c:1038,1067`).
            let st = match fs.lstat(&path) {
                Ok(st) => Some(st),
                // `lstat` failed: gone, not ours to see, or timed out. The
                // C's words, with that call's own error.
                Err(err) if identified => {
                    if dir.warn && err.kind() != std::io::ErrorKind::NotFound {
                        fs.tell(&format!(
                            "{}: WARNING: can't lstat({}): {}",
                            program(),
                            shown(&path),
                            errno_text(&err)
                        ));
                    }
                    continue;
                }
                // Where names are matched, the name is still an item.
                Err(_) => None,
            };
            // The link's own device, before it is followed: a link here to a
            // file elsewhere is entered under `-x l` alone (`arg.c:1035`).
            if !dir.cross_filesystems {
                if let (Some(d), Some(st)) = (ddev, st) {
                    if d != st.dev {
                        continue;
                    }
                }
            }
            // Under `-x l` a link is followed by one `stat`, whose result
            // replaces the `lstat` (`arg.c:1047`): it is what the entry is,
            // and whether it is descended into. The name stays the link's.
            let st = match st {
                Some(st) if st.is_symlink() => {
                    if !dir.cross_symlinks {
                        continue;
                    }
                    match fs.stat(&path) {
                        Ok(st) => Some(st),
                        Err(err) => {
                            // The C's words, its spelling included.
                            if dir.warn && err.kind() != std::io::ErrorKind::NotFound {
                                fs.tell(&format!(
                                    "{}: WARNING: can't stat({}) symbolc link: {}",
                                    program(),
                                    shown(&path),
                                    errno_text(&err)
                                ));
                            }
                            continue;
                        }
                    }
                }
                st => st,
            };
            // The result of the call just made, never of another: a second
            // `stat` would describe whatever the name led to by then. The C
            // hands `ck_file_arg()` this one (`arg.c:1077`).
            if dir.recursive && st.is_some_and(|st| st.is_dir()) {
                stack.push(path.clone());
            }
            walked.push(WalkedEntry { path, stat: st });
        }
    }
    walked
}

/// One `-e`/`+e`, entered as the C's `enter_efsys()` enters it (`arg.c:576-629`)
/// where the option stands. The value must be a path from the root, for `+e`
/// too, or it is `-e not followed by a file system path: "V"` (escaped, where
/// the C prints it raw, DIVERGENCES 122); `-e`'s is spelt by `Readlink()`,
/// through `fs` under the `-b`, `-O`, `-S` and `-w` given so far, so `-b -e
/// /dev/shm` says `avoiding readlink(/dev/shm)` there and `-e /dev/shm -b`
/// does not, and a value `Readlink()` gives up on is its message; `+e`'s is
/// kept as typed. Either message is muted by a `-w` or `-t` given before the
/// option, the C's `Fwarn` as it stands then, and still ends the run (all
/// measured). Then the trailing slashes go (`/` stays `/`), and a path entered
/// already is not entered again: the first keeps its sign (`+e X -e X` is
/// `+e`'s). On Windows the value is kept as typed, as `+d`'s is.
fn enter_exempt(
    sel: &mut Selection,
    value: &std::ffi::OsStr,
    plus: bool,
    fs: &SafeFs,
) -> Result<(), String> {
    let at = AtOption::new(sel, fs);
    if !value.as_encoded_bytes().starts_with(b"/") {
        return Err(at.said(format!(
            "-e not followed by a file system path: \"{}\"",
            shown_bytes(value.as_encoded_bytes())
        )));
    }
    let path = if plus {
        value.to_os_string()
    } else {
        at.readlink(value)?
    };
    let path = without_trailing_slashes(path);
    if !sel.exempt_fs.iter().any(|e| e.path == path) {
        sel.exempt_fs.push(ExemptFs {
            path,
            plus,
            device: None,
        });
    }
    Ok(())
}

/// `path` less the slashes that end it, keeping one: `enter_efsys()`'s
/// "Remove terminating `/' characters from paths longer than one".
fn without_trailing_slashes(path: OsString) -> OsString {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        let mut bytes = path.into_vec();
        while bytes.len() > 1 && bytes.last() == Some(&b'/') {
            bytes.pop();
        }
        OsString::from_vec(bytes)
    }
    #[cfg(not(unix))]
    match path.into_string() {
        Ok(mut s) => {
            while s.len() > 1 && s.ends_with('/') {
                s.pop();
            }
            s.into()
        }
        Err(p) => p,
    }
}

/// A `+d`/`+D` directory, checked as the C's `enter_dir()` checks it
/// (`arg.c`), where the option stands: the C expands it while it parses.
///
/// The directory is spelt by `Readlink()` (DIVERGENCES 63), then `stat`ed,
/// each through the bounded layer under the `-b`, `-O` and `-S` given so far
/// — under `-b` neither is made, and the C says so (DIVERGENCES 94). That one
/// `stat` is all the walk knows of the directory ([`DirArg::stat`],
/// DIVERGENCES 111). A value that is empty or starts an option, one
/// `Readlink()` gives up on, one that cannot be `stat`ed (a timeout and `-b`
/// included) and one that is no directory each end the run, as a usage
/// error: before anything is listed, `-Q` or not, and ahead of `-h` and `-v`.
/// lsof-rs had warned and carried on (DIVERGENCES 74). The message is muted
/// by a `-w` or `-t` given before the option, the C's `Fwarn` as it stands
/// then, and the run still ends; and the `-x` given so far is the one its
/// walk obeys (DIVERGENCES 75), as are the `-b`, `-O` and `-S`.
fn enter_dir(
    value: &std::ffi::OsStr,
    recursive: bool,
    sel: &Selection,
    fs: &SafeFs,
) -> Result<DirArg, String> {
    let at = AtOption::new(sel, fs);
    // The C's own words, for `+D` too.
    let bytes = value.as_encoded_bytes();
    if bytes.is_empty() || bytes.starts_with(b"+") || bytes.starts_with(b"-") {
        return Err(at.said("+d not followed by a directory path".to_string()));
    }
    let dir = at.readlink(value)?;
    let shown = || at.esc.bytes(dir.as_encoded_bytes()).into_owned();
    match at.fs.stat(std::path::Path::new(&dir)) {
        Err(e) => Err(at.said(format!(
            "WARNING: can't stat({}): {}",
            shown(),
            errno_text(&e)
        ))),
        Ok(st) if !st.is_dir() => Err(at.said(format!("WARNING: not a directory: {}", shown()))),
        // The C keeps this one `stat` for the walk (`arg.c:905,915`), so the
        // walk does not ask again (DIVERGENCES 111).
        Ok(st) => Ok(DirArg {
            recursive,
            dir,
            cross_filesystems: sel.cross_filesystems,
            cross_symlinks: sel.cross_symlinks,
            warn: at.warn,
            blocking: sel.blocking,
            stat: st,
            walked: None,
        }),
    }
}

/// What an option that names a path (`+d`/`+D`, `-e`) is read under where it
/// stands, as the C reads it there: its `Fwarn` as it is then, which makes
/// an error it would print said in silence (the error comes back empty, and
/// still ends the run), and the bounded layer under the `-b`, `-O`, `-S` and
/// `-w` given so far.
struct AtOption<'a> {
    warn: bool,
    fs: SafeFs<'a>,
    esc: Escaper,
}

impl<'a> AtOption<'a> {
    fn new(sel: &Selection, fs: &SafeFs<'a>) -> Self {
        let warn = !sel.omit_unreadable;
        AtOption {
            warn,
            fs: fs.with(sel.blocking, warn),
            esc: Escaper::for_host(),
        }
    }

    /// `message`, unless the C would say it in silence.
    fn said(&self, message: String) -> String {
        if self.warn {
            message
        } else {
            String::new()
        }
    }

    /// `value` as `Readlink()` spells it, or the C's message for why it
    /// gave up, naming `value` escaped.
    fn readlink(&self, value: &std::ffi::OsStr) -> Result<OsString, String> {
        resolve_dir(value, &self.fs)
            .map_err(|e| self.said(e.message(&self.esc.bytes(value.as_encoded_bytes()))))
    }
}

/// A `+d`/`+D` directory as the C spells it: its `Readlink()`. Windows has no
/// such reading, and keeps it as typed.
#[cfg(unix)]
fn resolve_dir(value: &std::ffi::OsStr, fs: &SafeFs) -> Result<OsString, ReadlinkError> {
    lsof_core::readlink::resolve(value, fs)
}

#[cfg(not(unix))]
fn resolve_dir(value: &std::ffi::OsStr, _fs: &SafeFs) -> Result<OsString, ReadlinkError> {
    Ok(value.to_os_string())
}

/// One `-d` option's list, entered as `enter_fd()` enters it (`arg.c`), into
/// the run's one list: every `-d` adds to it. A leading `^` excludes, and an
/// empty item (`,`, or a `^` alone) enters nothing. The list is all
/// inclusions or all exclusions: an item of the other kind, in this option or
/// an earlier one, is refused (`exclude in an include -d list: ^4`). Under
/// `-w` or `-t` (the C's `Fwarn`) the refusal says nothing, and still ends the
/// run.
///
/// Each item's error is one the C reads on after, to the next item and the
/// next option (`enter_fd()`: `err = 1`, `arg.c:670-690`), so `-d ^2,1,foo`
/// says `1` and `foo` are inclusions (measured). The one exception is a name
/// that is no kind of descriptor, which the C's `Error()` ends the run at,
/// with no usage (`arg.c:805-808`): that comes back as the error, fatal.
fn enter_fd_list(
    filter: &mut Option<FdFilter>,
    value: &str,
    quiet: bool,
    early: &mut Early,
) -> Result<(), String> {
    if value.is_empty() {
        early.line("no file descriptor specified");
        return Ok(());
    }
    for item in value.split(',') {
        let (exclude, body) = match item.strip_prefix('^') {
            Some(rest) => (true, rest),
            None => (false, item),
        };
        if body.is_empty() {
            continue;
        }
        // A range is checked first (`ckfd_range()`), then the list's kind,
        // then a name (`enter_fd_lst()`): the C's order, and so its message.
        let range = match body.rfind('-').map(|dash| fd_range(body, dash)) {
            Some(Ok(range)) => Some(range),
            Some(Err(e)) => {
                early.line(&e);
                continue;
            }
            None => None,
        };
        let f = filter.get_or_insert_with(FdFilter::default);
        let excluding = if !f.exclude.is_empty() {
            Some(true)
        } else if !f.include.is_empty() {
            Some(false)
        } else {
            None
        };
        if let Some(was) = excluding.filter(|was| *was != exclude) {
            if quiet {
                early.failed = true;
                continue;
            }
            let kind = |x: bool| if x { "exclude" } else { "include" };
            let caret = if exclude { "^" } else { "" };
            // The item as the C quotes it: `^` and the name, the first
            // [`FD_MIXTURE_ITEM`] bytes of them. Escaped, where the C prints
            // them raw (`arg.c`, `enter_fd_lst()`: `%s`), a C-DEFECT not
            // reproduced (DIVERGENCES 122): a character the cut divides is
            // its bytes that are left, each `\xNN`.
            let item = match range {
                Some((lo, hi)) => format!("{caret}{lo}-{hi}"),
                None => {
                    let mut bytes = caret.as_bytes().to_vec();
                    bytes.extend_from_slice(&text_bytes(body));
                    bytes.truncate(FD_MIXTURE_ITEM);
                    shown_bytes(&bytes).into_owned()
                }
            };
            early.line(&format!(
                "{} in an {} -d list: {item}",
                kind(exclude),
                kind(was)
            ));
            continue;
        }
        let spec = match range {
            Some((lo, hi)) => FdSpec::Range(lo, hi),
            None => match fd_named(body) {
                Ok(spec) => spec,
                Err(FdNameError::Number(e)) => {
                    early.line(&e);
                    continue;
                }
                // The C's `Error()`: at once, with no usage.
                Err(FdNameError::Kind(e)) => {
                    early.fatal = true;
                    return Err(e);
                }
            },
        };
        // A repeat is kept, not looked for: matching takes the first hit, and
        // a search per item made a long list quadratic to enter.
        if exclude {
            f.exclude.push(spec);
        } else {
            f.include.push(spec);
        }
    }
    Ok(())
}

/// How much of an item the `-d` mixture message quotes, `^` included: the C
/// formats it into `char buf[256]` with `snpf(buf, sizeof(buf) - 1, "%s%s",
/// …)`, which keeps 254 bytes (`arg.c:707, 720-732`; measured, `-d
/// 5,^aaa…` of 300 `a`s prints `^` and 253 of them).
const FD_MIXTURE_ITEM: usize = 254;

/// `ckfd_range()`: digits on both sides of an item's last `-`, the low end
/// below the high one. `3-3` is refused, and `1-` is a high end of 0.
fn fd_range(item: &str, dash: usize) -> Result<(u64, u64), String> {
    if dash == 0 {
        return Err(quoting("illegal FD range for -d: ", item));
    }
    let number = |digits: &str| {
        if digits.bytes().all(|b| b.is_ascii_digit()) {
            fd_number(digits, item)
        } else {
            Err(quoting("non-digit in -d FD range: ", item))
        }
    };
    let lo = number(&item[..dash])?;
    let hi = number(&item[dash + 1..])?;
    if lo >= hi {
        return Err(quoting("-d FD range's low >= its high: ", item));
    }
    Ok((lo, hi))
}

/// A `-d` number, all digits, of at most `INT_MAX`. The C sums the digits in
/// an `int` with no overflow check, so a larger one wraps: `-d 4294967299` is
/// fd 3 to it. Refused here instead, a C-DEFECT not reproduced.
fn fd_number(digits: &str, item: &str) -> Result<u64, String> {
    const INT_MAX: u64 = i32::MAX as u64;
    digits
        .bytes()
        .try_fold(0u64, |n, b| {
            let n = n * 10 + u64::from(b - b'0');
            (n <= INT_MAX).then_some(n)
        })
        .ok_or_else(|| quoting("-d FD number exceeds INT_MAX: ", item))
}

/// The names of FD kinds the C's table has for dialects other than Linux's
/// (`enter_fd_lst()`). It accepts them anywhere, and here no row carries one,
/// so each selects nothing, as it selects nothing from the C on Linux.
const OTHER_DIALECTS_FD_NAMES: [&str; 10] = [
    "err", "pd", "ltx", "fp", "twd", "ctty", "jd.", "v86", "m86", "mmap",
];

/// Why an `-d` item is refused: a number past `INT_MAX`, an error the parse
/// reads on after, or a name the C's table lacks, which ends it.
#[derive(Debug)]
enum FdNameError {
    Number(String),
    Kind(String),
}

/// An `-d` item that is not a range: a number, or a name from the C's table.
/// `fd` is every numbered descriptor, 0 to `INT_MAX`.
fn fd_named(name: &str) -> Result<FdSpec, FdNameError> {
    if name.bytes().all(|b| b.is_ascii_digit()) {
        return fd_number(name, name)
            .map(FdSpec::Num)
            .map_err(FdNameError::Number);
    }
    Ok(match name {
        "cwd" => FdSpec::Named(FdKind::Cwd),
        "rtd" => FdSpec::Named(FdKind::Rtd),
        "txt" => FdSpec::Named(FdKind::Txt),
        "mem" => FdSpec::Named(FdKind::Mem),
        // The rows that carry these: a deleted mapping, a process whose fd
        // directory could not be opened, and one whose kind is unknown.
        "DEL" => FdSpec::Named(FdKind::Del),
        "NOFD" => FdSpec::Named(FdKind::NoFd),
        "unk" => FdSpec::Named(FdKind::Unknown),
        "fd" => FdSpec::Range(0, i32::MAX as u64),
        _ => match OTHER_DIALECTS_FD_NAMES.iter().find(|n| **n == name) {
            Some(n) => FdSpec::Named(FdKind::OtherDialect(n)),
            None => {
                return Err(FdNameError::Kind(
                    "invalid fd type given in -d option".to_string(),
                ))
            }
        },
    })
}

/// A `-p` or `-g` list, read as `enter_id()` reads it (`arg.c`): items
/// separated by `,` and nothing else, each digits after an optional `^`. An
/// empty item is ID 0, so `-p ,` asks for PID 0 and `-p ^` excludes it, and a
/// trailing comma ends the list (DIVERGENCES 49). Anything else, a space
/// included, makes the whole argument illegal: `illegal process ID: 1 2`. An
/// ID too large for 32 bits is too, where the C's `int` wraps it.
///
/// The items before an illegal one come back with its error, which ends the
/// list, as `enter_id()` enters each as it reads it.
fn parse_id_list(value: &str, what: &str) -> (Vec<(bool, u32)>, Option<String>) {
    let mut ids = Vec::new();
    let mut rest = value;
    while !rest.is_empty() {
        let (item, tail) = rest.split_once(',').unwrap_or((rest, ""));
        let (excl, digits) = match item.strip_prefix('^') {
            Some(rest) => (true, rest),
            None => (false, item),
        };
        let id = if digits.is_empty() {
            Some(0)
        } else if digits.bytes().all(|b| b.is_ascii_digit()) {
            digits.parse::<u32>().ok()
        } else {
            None
        };
        let Some(id) = id else {
            // `safestrprt(p, …)`: the whole argument, escaped.
            return (ids, Some(quoting(&format!("illegal {what}: "), value)));
        };
        ids.push((excl, id));
        rest = tail;
    }
    (ids, None)
}

/// `-u`'s list, entered as the C's `enter_uid()` enters it: item by item,
/// each login looked up where it is read ([`HostChecks::lookup_user`]).
///
/// `-u ^name` is a negation, not a selection: it excludes absolutely and
/// takes no part in the OR/AND rule (Lsof.8). The list is `-p`'s, so an
/// empty item is UID 0: `-u ,` selects root and `-u ^` excludes it
/// (DIVERGENCES 69). An item longer than a login name may be, `LOGINML`
/// bytes after its `^`, is refused whatever it holds, digits included.
///
/// A name the host does not know is the C's `can't get UID for X`, an error
/// the parse reports and reads on after (`err = 1`), so `-h -u nosuch`
/// exits 1 without the help (DIVERGENCES 114). A UID entered once on each
/// side ends the parse at that item, as `lsof_select_uid()` makes the C's
/// `Error()` exit there: `UID 0 has been included and excluded.` Each UID is
/// entered once, its first spelling kept. A platform that selects by name
/// ([`UserLookup::ByName`]) keeps the item as typed.
fn enter_users(
    sel: &mut Selection,
    value: &[u8],
    host: &HostChecks<'_>,
    early: &mut Early,
) -> Result<(), String> {
    // Bytes, as the C's `getpwnam()` compares a login: one need not be
    // UTF-8 (DIVERGENCES 92).
    let mut rest = value;
    while !rest.is_empty() {
        let (item, tail) = match rest.iter().position(|&b| b == b',') {
            Some(at) => (&rest[..at], &rest[at + 1..]),
            None => (rest, &rest[rest.len()..]),
        };
        rest = tail;
        let (excl, name) = match item.strip_prefix(b"^") {
            Some(name) => (true, name),
            None => (false, item),
        };
        if name.len() > LOGINML {
            // The C echoes the item with `safestrprtn()`, which has no
            // multibyte path: `é` is `\xc3\xa9` even under C.UTF-8
            // (measured), where `shown()` keeps it. Its cut at the item's
            // length is not reproduced (DIVERGENCES 133).
            let mut echo = String::new();
            for &b in item {
                if b.is_ascii() {
                    echo.push_str(&shown(char::from(b).encode_utf8(&mut [0; 4])));
                } else {
                    echo.push_str(&format!("\\x{b:02x}"));
                }
            }
            // An error the C reads on after, to the next item
            // (`arg.c:1994-2004`: `err = j = 1`, then `continue`): `-u
            // LONG,nosuch` says both (measured).
            early.line(&format!("-u login name > {LOGINML} characters: {echo}"));
            continue;
        }
        let name: &[u8] = if name.is_empty() { b"0" } else { name };
        match (host.lookup_user)(name) {
            UserLookup::Uid(uid) => {
                let other_side = if excl {
                    sel.uids.iter().any(|s| s.uid == uid)
                } else {
                    sel.uid_excludes.contains(&uid)
                };
                if other_side {
                    // The C's `Error()`: at once, with no usage.
                    early.fatal = true;
                    return Err(format!("UID {uid} has been included and excluded."));
                }
                if excl {
                    if !sel.uid_excludes.contains(&uid) {
                        sel.uid_excludes.push(uid);
                    }
                } else if !sel.uids.iter().any(|s| s.uid == uid) {
                    let login = (!name.iter().all(u8::is_ascii_digit))
                        .then(|| os_from_bytes(name.to_vec()));
                    sel.uids.push(UidSel { uid, login });
                }
            }
            UserLookup::Unknown => early.no_uid(&shown_bytes(name)),
            UserLookup::Lost => {
                // The C's `Error()`: at once, with no usage.
                early.fatal = true;
                return Err(format!("can't get UID for {}", shown_bytes(name)));
            }
            UserLookup::ByName => {
                let name = String::from_utf8_lossy(name).into_owned();
                if excl {
                    sel.user_excludes.push(name);
                } else {
                    sel.users.push(name);
                }
            }
        }
    }
    Ok(())
}

/// The IDs [`enter_ids`] has entered in each of [`Selection`]'s four lists,
/// the lists themselves keeping their order.
#[derive(Default)]
struct EnteredIds {
    pids: std::collections::HashSet<u32>,
    pid_excludes: std::collections::HashSet<u32>,
    pgids: std::collections::HashSet<u32>,
    pgid_excludes: std::collections::HashSet<u32>,
}

/// One `-p` list, or `-g`'s, entered as `enter_id()` enters it (`arg.c`):
/// item by item, so the items before one that is illegal are entered, and
/// that one ends the list (`illegal process ID: LIST`), the parse reading on.
/// An ID already entered on the other side is the C's `lsof_select_pid()`
/// refusing it where it meets it (`PID 1 has been included and excluded.`,
/// `lib/lsof.c:1080-1090`), and the list goes on; one already entered on the
/// same side is entered once. lsof-rs had found the conflict once every
/// option was read, after the errors that followed it (DIVERGENCES 83).
///
/// `entered` holds what each of the four lists holds, so that each item is
/// looked up in constant time: the C searches its tables linearly, and
/// lsof-rs searching its `Vec`s had made 290 000 PIDs in 16 words take 25 s
/// where entering them once had taken 0.03 s.
fn enter_ids(
    sel: &mut Selection,
    entered: &mut EnteredIds,
    value: &str,
    group: bool,
    early: &mut Early,
) {
    let (what, word) = if group {
        ("process group ID", "PGID")
    } else {
        ("process ID", "PID")
    };
    let (ids, bad) = parse_id_list(value, what);
    for (excl, id) in ids {
        let (list, this, other) = if group {
            if excl {
                (
                    &mut sel.pgid_excludes,
                    &mut entered.pgid_excludes,
                    &entered.pgids,
                )
            } else {
                (&mut sel.pgids, &mut entered.pgids, &entered.pgid_excludes)
            }
        } else if excl {
            (
                &mut sel.pid_excludes,
                &mut entered.pid_excludes,
                &entered.pids,
            )
        } else {
            (&mut sel.pids, &mut entered.pids, &entered.pid_excludes)
        };
        if other.contains(&id) {
            early.line(&format!("{word} {id} has been included and excluded."));
        } else if this.insert(id) {
            list.push(id);
        }
    }
    if let Some(bad) = bad {
        early.line(&bad);
    }
}

/// One `-c` value, entered as `enter_cmd()` and `lsof_select_process()`
/// enter it; its error, if any, is one the C reads on after.
fn enter_command(sel: &mut Selection, value: &std::ffi::OsStr) -> Result<(), String> {
    // Bytes, as the C compares a command (`strncmp()`): a name need not be
    // UTF-8 (DIVERGENCES 92).
    let bytes = value.as_encoded_bytes();
    // `enter_cmd()`: a value that opens an option is a missing value. One
    // that opens with `/` is a regular expression, which the caller hands
    // to [`enter_command_regex`].
    if bytes.starts_with(b"-") || bytes.starts_with(b"+") {
        return Err("missing -c option value".to_string());
    }
    // `enter_cmd()` takes the `^` off and enters what is left, empty or not
    // (`arg.c:1953-1966`; `lsof_select_process()` has no test of an empty
    // name, `lib/lsof.c:143-215`). An empty exclusion names every command
    // (`strncmp(…, 0)`, `lib/proc.c:518-523`): measured, `lsof -c ^` lists
    // nothing and exits 1 with nothing on stderr, where lsof-rs had refused
    // it in words of its own (`option -c^ requires a name`).
    let (excl, name) = match bytes.strip_prefix(b"^") {
        Some(name) => (true, name),
        None => (false, bytes),
    };
    // A name longer than the kernel keeps can never match, and the C says so
    // rather than accepting it (`lsof_select_process()`), quoting the name
    // with `safestrprt(…, 2)`: a space is `\x20` there, as in COMMAND
    // (`lib/lsof.c:178-182`, measured).
    if let Some(max) = MAX_COMMAND_WIDTH {
        if name.len() > max {
            let quoted = Escaper::for_host().bytes_spaced(name);
            return Err(format!(
                "\"-c {quoted}\" length ({}) > what system provides ({max})",
                name.len()
            ));
        }
    }
    let (this, other) = if excl {
        (&mut sel.command_excludes, &sel.commands)
    } else {
        (&mut sel.commands, &sel.command_excludes)
    };
    // Found here, at the option, as the C finds it: its
    // `lsof_select_process()` refuses the second name as it is entered
    // (`lib/lsof.c:155-165`), so `main.c:1042`'s check once every option is
    // read never finds one. The C then reads on, as after any error in its
    // loop, and so does lsof-rs (DIVERGENCES 83).
    if other.iter().any(|o| o.as_encoded_bytes() == name) {
        let name = shown_bytes(name);
        return Err(format!("-c^{name} and -c{name} conflict."));
    }
    this.push(os_from_bytes(name.to_vec()));
    // The exclusion of every command is an item the C reports unlocated,
    // where it stands among the `-c` names
    // ([`Selection::empty_command_excludes`]).
    if excl && name.is_empty() {
        sel.empty_command_excludes.push(sel.commands.len());
    }
    Ok(())
}

/// One `-c /regex/[bix]` value, as the C's `lsof_select_process_regex()`
/// reads it (`lib/lsof.c:890-1063`): the expression runs to the next `/`,
/// and what follows it is modifiers, `b` for a basic expression, `x` for an
/// extended one (which it is with neither) and `i` to ignore case. The
/// lines of every error it finds, the C's, each of which the parse reads on
/// after; none when the expression was entered.
///
/// A modifier given twice is said once, as is `b` with `x`; every other
/// letter is said each time, escaped where the C prints it raw (DIVERGENCES
/// 122). An expression `regcomp()` refuses is refused with `regerror()`'s
/// words for it ([`lsof_core::posix_regex`]; DIVERGENCES 38).
fn enter_command_regex(sel: &mut Selection, value: &[u8]) -> Vec<String> {
    let arg = shown_bytes(value);
    let rest = value.get(1..).unwrap_or_default();
    let Some(end) = rest.iter().position(|&b| b == b'/') else {
        return vec![format!("regexp doesn't end with '/': {arg}")];
    };
    let (expression, modifiers) = rest.split_at(end);
    let (mut bmod, mut imod, mut xmod) = (0u32, 0u32, 0u32);
    let (mut extended, mut icase) = (true, false);
    let mut errors = Vec::new();
    // It can arise once a value at most: the letter that conflicts has
    // been seen, and seen again it is `already used`.
    let conflict = |errors: &mut Vec<String>| {
        errors.push(format!("b and x regexp modifiers conflict: {arg}"));
    };
    let again = |count: u32, letter: char, errors: &mut Vec<String>| {
        if count == 2 {
            errors.push(format!("{letter} regexp modifier already used: {arg}"));
        }
    };
    for &m in modifiers.get(1..).unwrap_or_default() {
        match m {
            b'b' => {
                bmod = bmod.saturating_add(1);
                if bmod > 1 {
                    again(bmod, 'b', &mut errors);
                } else if xmod > 0 {
                    conflict(&mut errors);
                } else {
                    extended = false;
                }
            }
            b'i' => {
                imod = imod.saturating_add(1);
                if imod > 1 {
                    again(imod, 'i', &mut errors);
                } else {
                    icase = true;
                }
            }
            b'x' => {
                xmod = xmod.saturating_add(1);
                if xmod > 1 {
                    again(xmod, 'x', &mut errors);
                } else if bmod > 0 {
                    conflict(&mut errors);
                } else {
                    extended = true;
                }
            }
            other => errors.push(format!(
                "invalid regexp modifier: {}",
                shown_bytes(&[other])
            )),
        }
    }
    if !errors.is_empty() {
        return errors;
    }
    match lsof_core::posix_regex::CommandRegex::new(expression, extended, icase) {
        Ok(regex) => sel.command_regexes.push(regex),
        Err(e) => errors.push(format!("regexp error: {arg}: {}", e.text())),
    }
    errors
}

/// `-g`, with or without its value.
///
/// Where processes have groups this is the C's option: the PGID column, and
/// with a value, selection by process group — `-g 42` lists group 42, `-g ^42`
/// excludes it, and an unmatched group is a search item (`process group ID
/// not located`). lsof-rs had read it as a *parent* PID on every platform,
/// so on Linux `-g <pgid>` selected the wrong processes, `-g ^N` was an error,
/// and a bare `-g` was refused. Windows has no process groups and keeps the
/// PPID reading, which is its own extension (`docs/feature-parity-plan.md`).
/// Each error is one the parse reads on after, as the C's `enter_id()`'s.
fn apply_g(
    sel: &mut Selection,
    entered: &mut EnteredIds,
    columns: &mut Columns,
    value: Option<&str>,
    early: &mut Early,
) {
    if cfg!(windows) {
        let Some(value) = value else {
            early.line("option -g requires a value");
            return;
        };
        let (ppids, bad) = parse_id_list(value, "-g ppid");
        if bad.is_none() {
            for (excl, ppid) in ppids {
                if excl {
                    early.line(&format!("invalid -g ppid: ^{ppid}"));
                    return;
                }
                sel.ppid_filter.push(ppid);
            }
        }
        if let Some(bad) = bad {
            early.line(&bad);
        }
        return;
    }
    columns.pgid = true;
    // A bare `-g` enters nothing (`main.c:550-558`: no `GOv`, no `enter_id()`).
    if let Some(value) = value {
        enter_ids(sel, entered, value, true, early);
    }
}

/// The longest login name the C takes from `-u`, `LOGINML` (`common.h`).
const LOGINML: usize = 32;

/// The widest `+c` this platform accepts, mirroring the C's `MAXSYSCMDL` —
/// "what system provides". Linux's dialect pins it to 15, the kernel's
/// `char comm[16]` minus the NUL, and rejects anything wider. Windows has no
/// such ceiling on an image name, so nothing is rejected there.
#[cfg(target_os = "linux")]
const MAX_COMMAND_WIDTH: Option<usize> = Some(15);
/// FreeBSD's dialect sets it to `MAXCOMLEN` (`dlsof.h`), 19: `ki_comm` is
/// `COMMLEN + 1` bytes.
#[cfg(target_os = "freebsd")]
const MAX_COMMAND_WIDTH: Option<usize> = Some(19);
#[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
const MAX_COMMAND_WIDTH: Option<usize> = None;

/// Whether this platform can report a socket's receive window, which is what
/// decides whether `-T w` is a valid letter.
///
/// The C compiles the letter in per dialect (`HASTCPTPIW`) and its Linux
/// dialect does not define it, so `lsof -T w` there is a hard error rather
/// than a request that quietly returns nothing. Windows reads the window from
/// per-connection EStats, so it is real there.
/// FreeBSD's dialect does not define `HASTCPTPIW` either (`machine.h`).
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
const HAS_TCP_WINDOW: bool = false;
#[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
const HAS_TCP_WINDOW: bool = true;

/// Whether this platform records an open file's flags, which is what decides
/// whether `g` and `G` are letters of `-f`/`+f`.
///
/// Linux reads them from `fdinfo`. Windows has none to read, and a dialect of
/// the C without them compiles the letters out (`HASNOFSFLAGS`), so `+f g`
/// there is refused rather than answered with a column that is always blank.
/// FreeBSD reads them from `kern.file`'s `xf_flag` (DIVERGENCES 142).
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
const HAS_FILE_FLAGS: bool = true;
#[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
const HAS_FILE_FLAGS: bool = false;

/// Whether `c`, `f` and `n` are letters of `-f`/`+f`: the file structure's
/// count, address and node address, which FreeBSD's C has (`HASFSTRUCT`
/// with no `HASNOFS*`) and Linux's compiles out (DIVERGENCES 142).
#[cfg(not(test))]
fn has_file_struct() -> bool {
    cfg!(target_os = "freebsd")
}

/// [`has_file_struct`], which a test may turn on anywhere to read FreeBSD's
/// parse ([`FILE_STRUCT_LETTERS`]).
#[cfg(test)]
fn has_file_struct() -> bool {
    FILE_STRUCT_LETTERS.with(std::cell::Cell::get)
}

#[cfg(test)]
thread_local! {
    /// Whether this thread's parses read `c`, `f` and `n`, as on FreeBSD.
    static FILE_STRUCT_LETTERS: std::cell::Cell<bool> =
        const { std::cell::Cell::new(cfg!(target_os = "freebsd")) };
}

/// Whether the options are those of FreeBSD's C (measured on 14.5, the
/// autotools build): `-D` is its device cache control, `+M` and `-M` its
/// portmapper switch, `-s` knows no `UDP:` protocol, and `-e`, `-E`, `-X`
/// and `-Z`, which its `GetOpt` string lacks, are illegal option characters
/// (DIVERGENCES 148, 183).
#[cfg(not(test))]
fn freebsd_options() -> bool {
    cfg!(target_os = "freebsd")
}

/// [`freebsd_options`] in a test: off on every host, FreeBSD too, unless the
/// test turns it on ([`FREEBSD_OPTIONS`]), so that a test of `-e`, `-E`,
/// `-X` or `-Z` reads the C that has the option wherever it runs, and the
/// tests of FreeBSD's set run on every host.
#[cfg(test)]
fn freebsd_options() -> bool {
    FREEBSD_OPTIONS.with(std::cell::Cell::get)
}

#[cfg(test)]
thread_local! {
    /// Whether this thread's parses read the options as FreeBSD's C does.
    static FREEBSD_OPTIONS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Whether `--etw`, `--unicode` and `--ascii` are lsof-rs's own options:
/// on Windows alone, where there is no C to match (DIVERGENCES 155).
#[cfg(not(test))]
fn long_options_are_read() -> bool {
    cfg!(windows)
}

/// [`long_options_are_read`], which a test may turn on anywhere to read the
/// Windows parse ([`LONG_OPTIONS`]).
#[cfg(test)]
fn long_options_are_read() -> bool {
    LONG_OPTIONS.with(std::cell::Cell::get)
}

#[cfg(test)]
thread_local! {
    /// Whether this thread's parses read the long options, as on Windows.
    static LONG_OPTIONS: std::cell::Cell<bool> = const { std::cell::Cell::new(cfg!(windows)) };
}

/// Whether word `i` stands where the C would read an option word, so that a
/// long option of lsof-rs's own may be read there: not inside a word given
/// back after an option's digits, and not a whole word an option was
/// offered and gave back ([`offered_word`]). After the options end nothing
/// is read at all.
fn reads_long_option(
    resumed_here: bool,
    last_letter: Option<(usize, char, bool)>,
    i: usize,
) -> bool {
    !resumed_here && !offered_word(last_letter, i)
}

/// The letters whose rule carries a `:` in the Linux C's `GetOpt()` option
/// mask (`main.c:205-255`; measured: `-D -x`, `-m -x` and `-Z -x` take
/// `-x`, and `-A`, `-k`, `-z` are illegal there): each is offered the next
/// word when it ends its own word.
const VALUE_LETTERS: &str = "cDdefFgiKLmoprsSTuxZ";

/// Whether word `i` is one an option was offered as its value and gave back
/// whole: the last letter read ([`parse_options`]'s `last_letter`) ended the
/// word just before and carries a `:`. One that took it would have moved
/// the scan past it.
fn offered_word(last_letter: Option<(usize, char, bool)>, i: usize) -> bool {
    last_letter.is_some_and(|(word, c, at_end)| {
        at_end && word.checked_add(1) == Some(i) && VALUE_LETTERS.contains(c)
    })
}

/// The word an option's optional value would be, as the C's `GetOpt` offers
/// it to every option whose rule letter carries a `:` — the rest of this
/// word, or else the next word — and whether it is the next word. Nothing is
/// consumed.
///
/// The next word is not offered when it opens an option, because every such
/// option gives it back (`main.c`: `if (!GOv || *GOv == '-' || *GOv == '+')`).
/// That is the whole rule: `lsof -T q` takes `q`, `lsof -T /some/path` takes
/// the path and then rejects `/` as a letter, and `lsof -T -i` is a bare `-T`
/// followed by `-i`. `--` opens an option too, and ends the options after.
///
/// An attached value that opens with `-` or `+` is given back the same way
/// (`GOx1 = GObk[0]; GOx2 = GObk[1]`), and the rest of the word is read again
/// as letters: `-g-a` is a bare `-g`, the C's `illegal option character: -`
/// and `-a` (measured, as `-s-a`, `-F-a`, `-f-a`, `-x-a`, `-T-a`, `-K-a`,
/// `-i-a` and `-g-\xff`); the option's arm resumes there ([`past_value`]).
fn value_word(chars: &[char], j: usize, args: &[String], i: usize) -> Option<(String, bool)> {
    if gives_back(chars, j) {
        return None;
    }
    if j + 1 < chars.len() {
        return Some((chars[j + 1..].iter().collect(), false));
    }
    args.get(i + 1)
        .filter(|next| !next.starts_with(['-', '+']))
        .map(|next| (next.clone(), true))
}

/// The value of an option whose rule letter carries a `:` and which takes
/// whatever `GetOpt` hands it (`+c`, `+d`/`+D`, `-d`, `-e`, `-p`, `-u`,
/// `-c`): the rest of this word, or else the next word, whatever it opens
/// with, consumed. `--` is no value (`GetOpt`: `if (strcmp(GOv, "--") == 0)
/// GOv = NULL`), and is left to end the options; with no word left there is
/// none.
fn required_value(chars: &[char], j: usize, args: &[String], i: &mut usize) -> Option<String> {
    if j + 1 < chars.len() {
        return Some(chars[j + 1..].iter().collect());
    }
    let next = args.get(*i + 1).filter(|w| *w != "--")?;
    *i += 1;
    Some(next.clone())
}

/// Whether the value attached to the option at letter `j` opens with `-` or
/// `+`, which every option with an optional value gives back ([`value_word`]).
fn gives_back(chars: &[char], j: usize) -> bool {
    chars.get(j + 1).is_some_and(|c| matches!(c, '-' | '+'))
}

/// Where the scan of an option word resumes after an option with an optional
/// value at letter `j`: at the attached text it gave back ([`gives_back`]),
/// else past the word.
fn past_value(chars: &[char], j: usize) -> usize {
    if gives_back(chars, j) {
        j + 1
    } else {
        chars.len()
    }
}

/// [`value_word`], taken: the next word is consumed when it is the value.
fn optional_value(chars: &[char], j: usize, args: &[String], i: &mut usize) -> Option<String> {
    let (word, next) = value_word(chars, j, args, *i)?;
    if next {
        *i += 1;
    }
    Some(word)
}

/// An optional value whose meaning is its leading digits — `-o`, `-r`, `-S`
/// and `+L` each read theirs digit by digit and stop at the first that is
/// not one (`main.c`) — taken, with what follows the digits given back, and
/// the scan left where the C's `GetOpt` resumes:
///
/// * attached (`-o3t`), the letters after the digits are options again, so
///   the cluster goes on at the first of them — at the value's first letter
///   when there are no digits at all (`-ot` is `-o -t`);
/// * the next word (`-o 3t`) is taken only when it opens with a digit, and
///   what follows its digits is read as option letters under the same
///   prefix, as the C resumes in the middle of the word. A next word with no
///   digits is not consumed at all: `-o /file` is `-o` and a file name.
///   An **empty** next word is the exception: the C takes it as the value
///   (it does not open with `-` or `+`), finds no digits and nothing after
///   them to give back, and so consumes it — `-o ''` is `-o`, and `''` is no
///   path (DIVERGENCES 116).
fn take_digits(
    chars: &[char],
    j: &mut usize,
    (args, raw): (&mut [String], &mut [OsString]),
    i: &mut usize,
    prefix: char,
    resumed: &mut bool,
) -> Option<String> {
    if *j + 1 < chars.len() {
        let digits: String = chars[*j + 1..]
            .iter()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        *j += 1 + digits.len();
        return (!digits.is_empty()).then_some(digits);
    }
    *j = chars.len();
    let next = args.get(*i + 1)?;
    if next.is_empty() {
        *i += 1;
        return None;
    }
    let digits: String = next.chars().take_while(char::is_ascii_digit).collect();
    if digits.is_empty() {
        return None;
    }
    let leftover = next[digits.len()..].to_string();
    if leftover.is_empty() {
        *i += 1;
    } else {
        args[*i + 1] = format!("{prefix}{leftover}");
        *resumed = true;
        // The digits are ASCII, one byte each, in the bytes as in the text.
        if let Some(word) = raw.get_mut(*i + 1) {
            let mut bytes = vec![prefix as u8];
            bytes.extend_from_slice(
                word.as_encoded_bytes()
                    .get(digits.len()..)
                    .unwrap_or_default(),
            );
            *word = os_from_bytes(bytes);
        }
    }
    Some(digits)
}

/// [`required_value`] for an option whose value is a path (`+d`/`+D`,
/// `-e`/`+e`): the same word, as bytes. Attached, the rest of the word
/// after letter `j`, which is text up to there ([`text_letters`]).
fn path_value(
    chars: &[char],
    j: usize,
    stand_ins: bool,
    raw: &[OsString],
    i: &mut usize,
) -> Option<OsString> {
    if j + 1 < chars.len() {
        // The prefix, then the letters through `j`.
        let bytes = raw
            .get(*i)?
            .as_encoded_bytes()
            .get(letter_offset(chars, j, stand_ins)..)?;
        return Some(os_from_bytes(bytes.to_vec()));
    }
    let next = raw.get(*i + 1).filter(|w| *w != "--")?;
    *i += 1;
    Some(next.clone())
}

/// How many letters of option word `word`, after its prefix, are text: all
/// of them (`usize::MAX`) when it is UTF-8, else those before its first byte
/// that is not.
fn text_letters(word: &std::ffi::OsStr) -> usize {
    let bytes = word.as_encoded_bytes();
    match std::str::from_utf8(bytes) {
        Ok(_) => usize::MAX,
        Err(e) => std::str::from_utf8(bytes.get(1..e.valid_up_to()).unwrap_or_default())
            .map_or(0, |t| t.chars().count()),
    }
}

/// What stands for byte `b` of an option word that is no character, in
/// [`option_letters`]: a character of the last private-use plane's last
/// block, U+10FF00 + `b`.
fn letter_for_byte(b: u8) -> char {
    char::from_u32(0x10_FF00 + u32::from(b)).unwrap_or(char::REPLACEMENT_CHARACTER)
}

/// The byte a [`letter_for_byte`] stands for.
fn byte_letter(c: char) -> Option<u8> {
    u32::from(c)
        .checked_sub(0x10_FF00)
        .and_then(|b| u8::try_from(b).ok())
}

/// The letters of option word `word`, after its prefix: its characters, and
/// each byte that is no character as [`letter_for_byte`]; and whether those
/// stand-ins are told apart from its characters, which they are unless the
/// word is not UTF-8 and holds one of U+10FF00..=U+10FFFF as text too.
fn option_letters(word: &std::ffi::OsStr) -> (Vec<char>, bool) {
    let bytes = word.as_encoded_bytes().get(1..).unwrap_or_default();
    if let Ok(text) = std::str::from_utf8(bytes) {
        return (text.chars().collect(), true);
    }
    let mut letters = Vec::with_capacity(bytes.len());
    let mut ok = true;
    for chunk in bytes.utf8_chunks() {
        for c in chunk.valid().chars() {
            ok &= byte_letter(c).is_none();
            letters.push(c);
        }
        letters.extend(chunk.invalid().iter().map(|&b| letter_for_byte(b)));
    }
    (letters, ok)
}

/// Where in option word `word`'s bytes letter `j + 1` begins: its prefix,
/// then each letter's bytes, one for a stand-in for a byte where there are
/// stand-ins ([`option_letters`]).
fn letter_offset(chars: &[char], j: usize, stand_ins: bool) -> usize {
    1 + chars
        .iter()
        .take(j + 1)
        .map(|&c| match byte_letter(c) {
            Some(_) if stand_ins => 1,
            _ => c.len_utf8(),
        })
        .sum::<usize>()
}

/// [`required_value`] as bytes, for `-c` and `-u`, which compare bytes: the
/// rest of the word after letter `j` as the bytes it is, or the next word
/// as it stands, `--` no value.
fn raw_value(
    chars: &[char],
    j: usize,
    stand_ins: bool,
    raw: &[OsString],
    i: &mut usize,
) -> Option<OsString> {
    if j + 1 < chars.len() {
        let bytes = raw
            .get(*i)?
            .as_encoded_bytes()
            .get(letter_offset(chars, j, stand_ins)..)?;
        return Some(os_from_bytes(bytes.to_vec()));
    }
    let next = raw.get(*i + 1).filter(|w| *w != "--")?;
    *i += 1;
    Some(next.clone())
}

/// Whether option `c` under prefix `+` (`plus`) or `-` reads its value as
/// text the C's way when it is not UTF-8, saying the C's own words about it
/// (`illegal process ID: \xff`, DIVERGENCES 92): `p`, `g`, `s`, `i`, `T`,
/// `F`, `x`, `K`, `Z` and `f` under either prefix, the `+` form sharing the
/// `-` form's grammar (measured: `+p \xff` is `illegal process ID: \xff`,
/// `+f\xff` is `unknown file struct option: \xff`, `+Z\xff` is `-Z limited
/// to SELinux`); `-d`, whose FD range reads text (`non-digit in -d FD
/// range: 1-\xff`, `illegal FD range for -d: -\xff`); `-D` and `-m`, whose
/// attached value the C takes and drops; and `+c`, which reads its leading
/// digits alone, as `atoi()` does. Any other option that would read such a
/// value as text refuses it ([`not_text`]); `-c`, `-u`, `+d`/`+D` and
/// `-e`/`+e` read theirs as bytes.
fn reads_value_as_text(plus: bool, c: char) -> bool {
    matches!(c, 'p' | 'g' | 's' | 'i' | 'T' | 'F' | 'x' | 'K' | 'Z' | 'f')
        || if plus {
            c == 'c'
        } else {
            matches!(c, 'd' | 'D' | 'm')
        }
}

/// The error for an argument an option would read as text that is not
/// UTF-8: lsof-rs reads only a path as bytes (DIVERGENCES 92). Fatal, as
/// the refusal of the whole command line was.
fn not_text(arg: &std::ffi::OsStr) -> String {
    format!(
        "an argument is not valid UTF-8, which lsof-rs cannot take: {}",
        shown_bytes(arg.as_encoded_bytes())
    )
}

/// Bytes taken from an `OsString`'s encoded bytes, back as one.
#[cfg(unix)]
fn os_from_bytes(bytes: Vec<u8>) -> OsString {
    use std::os::unix::ffi::OsStringExt;
    OsString::from_vec(bytes)
}

/// Bytes taken from an `OsString`'s encoded bytes, back as one: on
/// Windows, where they are WTF-8 cut at an ASCII byte, decoded to the UTF-16
/// they encode, a lone surrogate kept. A lossy decode had made one U+FFFD of
/// it, which then named a different file ([`lsof_core::selection::matched_name`]).
#[cfg(windows)]
fn os_from_bytes(bytes: Vec<u8>) -> OsString {
    use std::os::windows::ffi::OsStringExt;
    OsString::from_wide(&wtf8_to_wide(&bytes))
}

/// Bytes taken from an `OsString`'s encoded bytes, back as one, on a target
/// that is neither Unix nor Windows: as text.
#[cfg(not(any(unix, windows)))]
fn os_from_bytes(bytes: Vec<u8>) -> OsString {
    String::from_utf8_lossy(&bytes).into_owned().into()
}

/// WTF-8 (UTF-8 that may encode a lone surrogate, as `OsStr` holds UTF-16
/// on Windows) back to its UTF-16 units. A byte that starts no sequence, or a
/// sequence cut short, is U+FFFD: never made by cutting an `OsStr`'s bytes
/// at an ASCII byte, which is all this is given.
#[cfg_attr(not(windows), allow(dead_code))]
fn wtf8_to_wide(bytes: &[u8]) -> Vec<u16> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        let (len, init) = match b {
            0x00..=0x7f => (1, u32::from(b)),
            0xc2..=0xdf => (2, u32::from(b & 0x1f)),
            0xe0..=0xef => (3, u32::from(b & 0x0f)),
            0xf0..=0xf4 => (4, u32::from(b & 0x07)),
            _ => (0, 0),
        };
        let tail = bytes.get(i + 1..i + len.max(1)).unwrap_or_default();
        if len == 0 || tail.len() + 1 != len || tail.iter().any(|&t| t & 0xc0 != 0x80) {
            out.push(0xfffd);
            i += 1;
            continue;
        }
        let cp = tail
            .iter()
            .fold(init, |cp, &t| (cp << 6) | u32::from(t & 0x3f));
        match u16::try_from(cp) {
            Ok(unit) => out.push(unit),
            Err(_) => {
                let v = cp - 0x1_0000;
                out.push(0xd800 | ((v >> 10) & 0x3ff) as u16);
                out.push(0xdc00 | (v & 0x3ff) as u16);
            }
        }
        i += len;
    }
    out
}

/// Parse the letters of a `-T` / `+T` option.
///
/// The letters **select**: the C zeroes `Ftcptpi` before ORing them in, so
/// `-T q` is queues *instead of* the state, not as well as it. With no value
/// the prefix decides — `-T` selects nothing, `+T` restores the state-only
/// default. An empty value is a value with no letters (`main.c` tests `GOv`
/// for NULL, not for empty): `+T ''` selects nothing, like `-T`, and a unix
/// socket loses its `(CONNECTED)` (DIVERGENCES 116, measured).
///
/// A letter it does not know is the C's error, each, and the parse reads on
/// after (`main.c:928-935`), the letters it knows still selected.
fn parse_tcp_info(letters: Option<&str>, plus: bool, early: &mut Early) -> TcpInfoFlags {
    let Some(letters) = letters else {
        return if plus {
            TcpInfoFlags::DEFAULT
        } else {
            TcpInfoFlags::default()
        };
    };
    let mut flags = TcpInfoFlags::default();
    for ch in letters.chars() {
        match ch {
            'f' => flags.options = true,
            'q' => flags.queue = true,
            's' => flags.state = true,
            'w' if HAS_TCP_WINDOW => flags.window = true,
            other => early.letters(Early::TCP_TPI, other),
        }
    }
    flags
}

/// Add one `-s <protocol>:<states>` value to `filter`, as the C's
/// `enter_state_spec()` (`src/arg.c`) does, with its messages.
///
/// * The protocol is `TCP:` or `UDP:`, in any case, colon included; anything
///   else is `unknown -s protocol: "<value>"`.
/// * A state is a name from [`tcp_state_table`] in any case, `^` excluding
///   it. An unknown name, an empty one (`TCP:A,,B`) and the same name twice
///   in one list — across `-s` options too, since the C's tables are global
///   — are each an error the C reads on after, to the next name and the
///   next option (`arg.c`: `err = 1; continue`), the names it knows still
///   entered: `-s tcp:FOO,BAR,,^` says four lines (measured). A comma that
///   ends the list ends it, and is no empty name (`-s tcp:LISTEN,`).
/// * `UDP:` names go through the same loop. An empty one is the C's `NULL
///   UDP state name in: V`, read on after (`-s UDP:,,` says it twice,
///   measured). The first that is not empty is refused with the message the
///   man page promises for a protocol whose states are unavailable, and ends
///   the list: the C on Linux has a UDP table whose first slot is empty and
///   `strcasecmp`s it, so every `-s UDP:<state>` is a segfault, measured
///   (DIVERGENCES 32). Windows has no UDP states.
fn parse_state_spec(filter: &mut StateFilter, value: &str, early: &mut Early) {
    let lower = value.get(..4).map(str::to_ascii_lowercase);
    let proto = match lower.as_deref() {
        Some("tcp:") => "TCP",
        // FreeBSD's C knows TCP alone (`USE_LIB_PRINT_TCPTPI`,
        // `arg.c:1750-1756`): measured, `-s UDP:Idle` is its `unknown -s
        // protocol: "UDP:Idle"`.
        Some("udp:") if !freebsd_options() => "UDP",
        _ => return early.line(&format!("unknown -s protocol: \"{}\"", shown(value))),
    };
    let names = value.get(4..).unwrap_or("");
    if names.is_empty() {
        return early.line(&quoting(&format!("no {proto} state names in: "), value));
    }
    // What an empty name says quotes the whole value: made once.
    let mut null_line: Option<String> = None;
    let mut rest = names;
    while !rest.is_empty() {
        let (exclude, term) = match rest.strip_prefix('^') {
            Some(term) => (true, term),
            None => (false, rest),
        };
        let (name, tail) = term.split_once(',').unwrap_or((term, ""));
        rest = tail;
        if name.is_empty() {
            let line = null_line
                .get_or_insert_with(|| quoting(&format!("NULL {proto} state name in: "), value));
            early.line(line);
            continue;
        }
        if proto == "UDP" {
            return early.line(&quoting("no UDP state names available: ", value));
        }
        let Some(state) = tcp_state_table()
            .iter()
            .copied()
            .find(|st| st.as_str().eq_ignore_ascii_case(name))
        else {
            early.line(&quoting("unknown TCP state name: ", name));
            continue;
        };
        let list = if exclude {
            &mut filter.exclude
        } else {
            &mut filter.include
        };
        if list.contains(&state) {
            let which = if exclude { "exclusion" } else { "inclusion" };
            early.line(&quoting(&format!("duplicate TCP {which}: "), name));
            continue;
        }
        list.push(state);
    }
}

/// The most address specifications the C takes, across every `-i`:
/// `MAXNWAD` (`lib/common.h:359`), counted in its units ([`parse_inet`]).
const MAXNWAD: usize = 100;

/// Parse an `-i` spec, `[46][proto][@host][:ports]`, as the C's
/// `enter_network_address()` parses it (`arg.c:1189-1611`), in its order and
/// with its words. No spec (`-i` alone, or before a word that opens an
/// option), and one that is only `4` or `6`, is the bare form — every
/// Internet file; anything else is an address specification of its own (see
/// [`lsof_core::InetFilter`]), `-i ''` included.
///
/// * A leading `4` or `6` is the spec's version; with none, a bare form given
///   before lends it its own (`else if (Fnet) ft = FnetTy`).
/// * The protocol is the whole word up to `@` or `:`, `tcp`, `udp` or
///   `udplite` in any case: `tcpx` is `unknown protocol name (tcpx)`. `icmp`
///   and `raw` are the Windows port's own (ETW families) and nothing on
///   Linux, where the C refuses them (measured; DIVERGENCES 108).
/// * After `@`, an IPv4 address is the C's `isIPv4addr()` ([`ipv4_addr`]:
///   decimal, leading zeros allowed); `[` takes the text up to the LAST `]`
///   as an IPv6 address, never all zero, a v4-mapped one being that IPv4
///   address; an address of the version the spec excludes is prohibited.
///   Anything else is a host name, which the C looks up and lsof-rs never
///   does: refused, not guessed (DIVERGENCES 38). So are the numeric forms
///   glibc reads without DNS (`@127.1`).
/// * The ports are `:` and then entries split by `,`: digits, or a range of
///   them, each entry checked and entered from left to right, so the first
///   error is the leftmost's. A range's end below its start (`:1-`, `:5-1`)
///   and anything but digits after the first digit are `unacceptable port
///   specification`; an empty entry, `invalid service name`. A port past
///   65535 is no error: it matches nothing (the C's `int`). A service name
///   is refused as a host name is: `-i:http` had listed every Internet file,
///   where the C lists port 80.
/// * A spec with no protocol, no address (or `0.0.0.0`) and no port is
///   `incomplete`; and past [`MAXNWAD`] entries, counting each port entry as
///   one and a spec with none as one, as `enter_nwad()` enters them, the
///   spec that crosses it is refused.
///
/// Each message is the C's, quoting the spec as the C does, escaped
/// ([`quoting`]), and the token in parentheses too, which the C prints raw
/// (DIVERGENCES 112, 122).
fn parse_inet(
    sel: &mut Selection,
    spec: Option<&str>,
    checks: &HostChecks<'_>,
) -> Result<(), String> {
    // `main.c:586-593`: no value, or one that opens an option, is `Fnet = 1;
    // FnetTy = 0`.
    let Some(spec) = spec else {
        sel.inet.add_all(None);
        return Ok(());
    };
    let unacceptable_address = || quoting("unacceptable Internet address in: -i ", spec);
    let unacceptable_port = || quoting("unacceptable port specification in: -i ", spec);
    let mut s = spec;
    let mut family = None;
    // The C's `ft`: the version the spec itself gives.
    let mut ft = None;
    if let Some(rest) = s.strip_prefix(['4', '6']) {
        family = Some(if s.starts_with('4') { 4 } else { 6 });
        ft = family;
        if rest.is_empty() {
            sel.inet.add_all(family);
            return Ok(());
        }
        s = rest;
    } else if sel.inet.all {
        family = sel.inet.all_family;
        ft = family;
    }

    let mut proto = None;
    // The protocol as `getservbyname()` is given it: in lower case.
    let mut proto_name = None;
    if !s.is_empty() && !s.starts_with(['@', ':']) {
        let end = s.find(['@', ':']).unwrap_or(s.len());
        let token = &s[..end];
        proto = Some(inet_protocol(token).ok_or_else(|| {
            format!(
                "unknown protocol name ({}) in: -i {}",
                shown(token),
                shown(spec)
            )
        })?);
        proto_name = Some(token.to_ascii_lowercase());
        s = &s[end..];
    }

    // The address the spec names: none, the one it writes, or a host name's
    // (`n.af` and `n.a`, and the `hostent` they came from).
    let mut host = None;
    let mut named: Option<NamedHost> = None;
    if let Some(after) = s.strip_prefix('@') {
        if after.is_empty() || after.starts_with(':') {
            return Err(unacceptable_address());
        }
        if let Some((octets, rest)) = ipv4_addr(after) {
            if family == Some(6) {
                return Err(quoting("IPv4 addresses are prohibited: -i ", spec));
            }
            host = Some(IpAddr::V4(octets));
            s = rest;
        } else if let Some(inner) = after.strip_prefix('[') {
            if family == Some(4) {
                return Err(quoting("IPv6 addresses are prohibited: -i ", spec));
            }
            // `strrchr()`: the last `]`, so `[::1]]` is no address.
            let close = inner.rfind(']').ok_or_else(unacceptable_address)?;
            // Rust's reading of an IPv6 address is glibc's `inet_pton()`'s:
            // the two agree on 20,045 strings (measured).
            let ip: Ipv6Addr = inner[..close].parse().map_err(|_| unacceptable_address())?;
            if ip.is_unspecified() {
                return Err(unacceptable_address());
            }
            host = Some(match ip.to_ipv4_mapped() {
                Some(_) if family == Some(6) => {
                    return Err(quoting("IPv4 addresses are prohibited: -i ", spec))
                }
                Some(v4) => IpAddr::V4(v4),
                None => IpAddr::V6(ip),
            });
            s = &inner[close + 1..];
        } else {
            // A host name, to the `:` or the end, looked up as the C looks
            // it up (`arg.c:1403-1437`): with no version given, as an IPv6
            // name first and, if that names nothing, as an IPv4 one; with a
            // version, in it alone.
            let end = after.find(':').unwrap_or(after.len());
            let name = typed_bytes(&after[..end]);
            let lookup = |v6: bool| (checks.lookup_host)(&name, v6);
            let (v6, addresses) = match ft {
                Some(4) => (false, lookup(false)),
                Some(_) => (true, lookup(true)),
                None => match lookup(true) {
                    found if found.is_empty() => (false, lookup(false)),
                    found => (true, found),
                },
            };
            if addresses.is_empty() {
                return Err(format!(
                    "unknown host name ({}) in: -i {}",
                    shown(&after[..end]),
                    shown(spec)
                ));
            }
            named = Some(NamedHost {
                name,
                v6,
                // `lkup_hostnm()` copies the first address to `n.a`.
                bytes: address_bytes(addresses.first()),
                addresses,
            });
            s = &after[end..];
        }
    }
    // An all-zero address is no constraint at all to the C (`is_nw_addr()`
    // skips the comparison when every byte is 0), and no address to its
    // incomplete-specification check.
    let host = host.filter(|ip| !ip.is_unspecified());

    // What every earlier `-i` entered, in `enter_nwad()`'s units.
    let mut entries: usize = sel.inet.specs.iter().map(|s| s.ports.len().max(1)).sum();
    // What this spec enters: an address (and the version it is held to),
    // with the port entries entered for it. One for a spec with no host
    // name; for one with a name, one for each address a port entry met.
    let mut groups: Vec<InetGroup> = Vec::new();
    let mut enter = |at: (Option<u8>, Option<IpAddr>), range: Option<(u32, u32)>| {
        if range.is_none() && proto.is_none() && at.1.is_none() {
            return Err(quoting(
                "incomplete Internet address specification: -i ",
                spec,
            ));
        }
        if entries >= MAXNWAD {
            return Err(quoting(
                &format!("network address limit ({MAXNWAD}) exceeded: -i "),
                spec,
            ));
        }
        entries += 1;
        let i = match groups.iter().position(|g| g.at == at) {
            Some(i) => i,
            None => {
                groups.push(InetGroup {
                    at,
                    ports: Vec::new(),
                });
                groups.len().saturating_sub(1)
            }
        };
        if let Some(group) = groups.get_mut(i) {
            group.ports.extend(range);
        }
        Ok(())
    };
    // `nwad_enter` (`arg.c:1578-1600`): one port entry, or the spec with
    // none, entered for the address or for each of the name's.
    let mut enter_entry = |named: &mut Option<NamedHost>, range: Option<(u32, u32)>| {
        let Some(named) = named.as_mut() else {
            return enter((family, host), range);
        };
        loop {
            // `enter_nwad()`: `n.a`, then the rest of the `hostent`'s.
            enter(named.at(named.bytes), range)?;
            for ip in named.addresses.iter().skip(1) {
                enter(named.at(address_bytes(Some(ip))), range)?;
            }
            // A name that was looked up as an IPv6 name is then looked up
            // as an IPv4 one, unless the spec is held to IPv6, and entered
            // again if it is one. The spec stays an IPv4 one from there
            // (`n.af = AF_INET`), with the IPv4 addresses for every later
            // port entry; and with the IPv6 address's first four bytes for
            // an IPv4 address when the name has none, since nothing writes
            // `n.a` then. Both as the C has it, measured (DIVERGENCES 38).
            if named.v6 && ft != Some(6) {
                named.v6 = false;
                named.addresses = (checks.lookup_host)(&named.name, false);
                if let Some(first) = named.addresses.first() {
                    named.bytes = address_bytes(Some(first));
                    continue;
                }
            }
            return Ok(());
        }
    };
    if s.is_empty() {
        enter_entry(&mut named, None)?;
    } else {
        let list = match s.strip_prefix(':') {
            Some(list) if !list.is_empty() => list,
            _ => return Err(unacceptable_port()),
        };
        let text = list;
        let list = list.as_bytes();
        // `arg.c:1461-1580`, one entry a pass. A port's digits saturate
        // where the C's `int` wraps (DIVERGENCES 121).
        let mut at = 0;
        while at < list.len() {
            let (mut start, mut end, mut range) = (0u32, 0u32, false);
            // The entry's start, and after a `-` the range's end.
            while let Some(&c) = list.get(at) {
                if !c.is_ascii_digit() {
                    // A service name runs to the next `,` and may hold a `-`,
                    // so it cannot open a range, but it can end one
                    // (`:1-http`); none at all is the C's `invalid service
                    // name`.
                    let name_end = list
                        .get(at..)
                        .and_then(|l| l.iter().position(|&b| b == b','))
                        .map_or(list.len(), |i| at.saturating_add(i));
                    if name_end == at {
                        return Err(quoting("invalid service name: -i ", spec));
                    }
                    // A `,` is one byte, so this splits between characters.
                    let name = text.get(at..name_end).unwrap_or_default();
                    let port = service_port(checks, name, proto_name.as_deref(), spec)?;
                    if range {
                        end = port;
                    } else {
                        start = port;
                    }
                    at = name_end;
                    break;
                }
                while let Some(&c) = list.get(at) {
                    match c {
                        b',' => break,
                        b'-' if range => return Err(unacceptable_port()),
                        b'-' => {
                            range = true;
                            break;
                        }
                        b'0'..=b'9' => {
                            let n = if range { &mut end } else { &mut start };
                            *n = n.saturating_mul(10).saturating_add(u32::from(c - b'0'));
                            at += 1;
                        }
                        _ => return Err(unacceptable_port()),
                    }
                }
                match list.get(at) {
                    None | Some(b',') => break,
                    // The `-`: the range's end follows, if anything does.
                    Some(_) => at += 1,
                }
            }
            if !range {
                end = start;
            }
            if end < start {
                return Err(unacceptable_port());
            }
            enter_entry(&mut named, Some((start, end)))?;
            // Past the `,` that ended the entry: a trailing one ends the list.
            at += 1;
        }
    }

    sel.inet.enabled = true;
    for group in groups {
        sel.inet.specs.push(lsof_core::InetSpec {
            text: spec.to_string(),
            proto,
            family: group.at.0,
            ports: group.ports,
            host: group.at.1,
        });
    }
    Ok(())
}

/// What one `-i` spec enters for one address: the IP version it is held
/// to and the address, if any, and its port entries.
struct InetGroup {
    at: (Option<u8>, Option<IpAddr>),
    ports: Vec<(u32, u32)>,
}

/// An `-i @name` as the C holds it between its port entries: the name, the
/// family it stands in (`n.af`), the address bytes in `n.a`, and the
/// addresses of the `hostent` it last looked up.
struct NamedHost {
    name: Vec<u8>,
    v6: bool,
    bytes: [u8; 16],
    addresses: Vec<IpAddr>,
}

impl NamedHost {
    /// `bytes` as the address the C compares in this family, which holds
    /// the entry to its IP version (`if (af && n->af && af != n->af)`): all
    /// sixteen for IPv6, the first four for IPv4; none when they are all
    /// zero, which compares with nothing.
    fn at(&self, bytes: [u8; 16]) -> (Option<u8>, Option<IpAddr>) {
        if self.v6 {
            let ip = Ipv6Addr::from(bytes);
            (Some(6), (!ip.is_unspecified()).then_some(IpAddr::V6(ip)))
        } else {
            let [a, b, c, d, ..] = bytes;
            let ip = Ipv4Addr::new(a, b, c, d);
            (Some(4), (!ip.is_unspecified()).then_some(IpAddr::V4(ip)))
        }
    }
}

/// An address as the C's `n.a` holds it: its bytes, and zeros after an
/// IPv4 address's four.
fn address_bytes(ip: Option<&IpAddr>) -> [u8; 16] {
    let mut bytes = [0u8; 16];
    match ip {
        Some(IpAddr::V4(v4)) => {
            for (to, from) in bytes.iter_mut().zip(v4.octets()) {
                *to = from;
            }
        }
        Some(IpAddr::V6(v6)) => bytes = v6.octets(),
        None => {}
    }
    bytes
}

/// A service name's port, as `enter_network_address()` asks for it
/// (`arg.c:1494-1537`): for the spec's protocol if it names one, and else
/// for TCP and for UDP, which must agree where both know the name. The
/// errors are the C's, the names escaped where it prints them raw
/// (DIVERGENCES 122).
fn service_port(
    checks: &HostChecks<'_>,
    name: &str,
    protocol: Option<&str>,
    spec: &str,
) -> Result<u32, String> {
    let bytes = typed_bytes(name);
    let lookup = |protocol: &str| (checks.lookup_service)(&bytes, protocol);
    if let Some(protocol) = protocol {
        return lookup(protocol).map(u32::from).ok_or_else(|| {
            format!(
                "unknown service {} for {protocol} in: -i {}",
                shown(name),
                shown(spec)
            )
        });
    }
    match (lookup("tcp"), lookup("udp")) {
        (None, None) => Err(format!(
            "unknown service {} in: -i {}",
            shown(name),
            shown(spec)
        )),
        (Some(tcp), Some(udp)) if tcp != udp => Err(format!(
            "TCP={tcp} and UDP={udp} {name} ports conflict;\n      specify \"tcp:{name}\" or \"udp:{name}\": -i {}",
            shown(spec),
            name = shown(name),
        )),
        (Some(port), _) | (None, Some(port)) => Ok(u32::from(port)),
    }
}

/// The bytes an argument read as text was typed as: where the parse read
/// the words that are not UTF-8 with stand-ins, each stand-in its byte.
fn typed_bytes(text: &str) -> Vec<u8> {
    if STAND_INS.with(std::cell::Cell::get) {
        stand_in_bytes(text)
    } else {
        text.as_bytes().to_vec()
    }
}

/// An `-i` protocol, as the C compares it: the whole word, in any case
/// (`strcasecmp()`, `arg.c:1295-1303`).
fn inet_protocol(token: &str) -> Option<Protocol> {
    let is = |name: &str| token.eq_ignore_ascii_case(name);
    Some(if is("tcp") {
        Protocol::Tcp
    } else if is("udp") {
        Protocol::Udp
    } else if is("udplite") {
        Protocol::UdpLite
    // ETW-only families (no IP Helper table): the filter implies the AFD
    // capture — see InetFilter::needs_etw. `-iICMP` covers v4 + v6 ICMP;
    // narrow with the `[46]` prefix (`-i6ICMP`), like TCP/UDP.
    } else if cfg!(windows) && is("icmp") {
        Protocol::Other("ICMP")
    } else if cfg!(windows) && is("raw") {
        Protocol::Other("RAW")
    } else {
        return None;
    })
}

/// The C's `isIPv4addr()` (`arg.c:2075-2141`): from a leading digit to `:`
/// or the end, exactly four decimal octets of at most 255 between three
/// dots, a leading zero no octal (`0177.0.0.1` is 177.0.0.1, measured). The
/// address, and what follows it; `None` for anything else, which the C then
/// takes for a host name. The octets saturate where the C's `int` wraps.
fn ipv4_addr(s: &str) -> Option<(Ipv4Addr, &str)> {
    let end = s.find(':').unwrap_or(s.len());
    let (text, rest) = s.split_at(end);
    if !text.starts_with(|c: char| c.is_ascii_digit()) {
        return None;
    }
    let mut octets = [0u8; 4];
    let mut parts = text.split('.');
    for octet in &mut octets {
        let part = parts.next()?;
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let value = part.bytes().fold(0u32, |v, b| {
            v.saturating_mul(10).saturating_add(u32::from(b - b'0'))
        });
        *octet = u8::try_from(value).ok()?;
    }
    parts
        .next()
        .is_none()
        .then_some((Ipv4Addr::from(octets), rest))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(argv: &[&str]) -> (Selection, Format) {
        match parse(argv.iter().map(|s| s.to_string()).collect()).unwrap() {
            Action::Run {
                selection, format, ..
            } => (selection, format),
            other => panic!("expected Run, got {other:?}"),
        }
    }

    /// A directory every host has: the parser checks a `+d`/`+D` where it
    /// stands, as the C's `enter_dir()` does, so a made-up one is an error.
    fn a_dir() -> String {
        std::env::temp_dir().to_string_lossy().into_owned()
    }

    /// Parse and hand back the column choices, or the error.
    /// `-e` (DIVERGENCES 98, 105): a file system path, or the missing
    /// value's error; kept without its trailing slashes, and once.
    #[test]
    fn dash_e_takes_a_path_once_without_its_trailing_slashes() {
        let fs = |argv: &[&str]| {
            columns(argv).map(|(_, s)| {
                s.exempt_fs
                    .into_iter()
                    .map(|e| e.path.into_string().unwrap())
                    .collect::<Vec<_>>()
            })
        };
        assert_eq!(fs(&["-e", "/dev/shm/"]).unwrap(), ["/dev/shm"]);
        assert_eq!(fs(&["-e", "///"]).unwrap(), ["/"]);
        assert_eq!(
            fs(&["-e", "/dev", "-e", "/", "-e", "/dev/"]).unwrap(),
            ["/dev", "/"],
            "a repeat keeps its first place"
        );
        assert_eq!(
            fs(&["-e", ""]).unwrap_err(),
            r#"-e not followed by a file system path: """#
        );
        assert_eq!(
            fs(&["-e", "dev/"]).unwrap_err(),
            r#"-e not followed by a file system path: "dev/""#
        );
    }

    fn columns(argv: &[&str]) -> Result<(Columns, Selection), String> {
        match parse(argv.iter().map(|s| s.to_string()).collect())? {
            Action::Run {
                columns, selection, ..
            } => Ok((columns, selection)),
            other => panic!("expected Run, got {other:?}"),
        }
    }

    /// An empty next word is an optional value, as the C's `GetOpt` offers it
    /// (it does not open with `-` or `+`), and the options whose value is
    /// digits or letters take it as one with none (DIVERGENCES 116, every one
    /// measured): it is consumed, never a path, and `+T ''` selects no TCP
    /// information at all, where `+T` alone restores the state.
    #[test]
    fn an_empty_word_is_an_empty_optional_value() {
        let tcp = |argv: &[&str]| columns(argv).unwrap().1.tcp_info();
        assert_eq!(tcp(&["+T", ""]), TcpInfoFlags::default(), "+T ''");
        assert_eq!(tcp(&["-T", ""]), TcpInfoFlags::default(), "-T ''");
        assert_eq!(tcp(&["-T", "+T"]), TcpInfoFlags::DEFAULT, "+T alone");
        assert_eq!(tcp(&["+T"]), TcpInfoFlags::DEFAULT);
        for argv in [
            &["-o", ""][..],
            &["-S", ""],
            &["-L", ""],
            &["+L", ""],
            &["-r", ""],
            &["-o", "", "-S", ""],
        ] {
            let (c, sel) = columns(argv).unwrap();
            assert!(sel.paths.is_empty(), "{argv:?}: '' is no path");
            if argv[0] == "-o" {
                assert!(c.offset && c.offset_digits == 8, "{argv:?}");
            }
        }
        let (_, sel) = columns(&["-S", ""]).unwrap();
        assert_eq!(sel.blocking.limit, 15, "no digits is the default");
        let (c, sel) = columns(&["+L", ""]).unwrap();
        assert!(c.nlink && sel.max_links.is_none(), "+L '' is +L");
        assert_eq!(repeat(&["-r", ""]).delay, 15);
        // Only an empty word: one with no digits is still given back.
        let (c, sel) = columns(&["-o", "x"]).unwrap();
        assert!(c.offset && sel.paths == ["x"]);
    }

    /// `-o [digits]`, every spelling measured against the C (DIVERGENCES 6).
    /// The value is only ever digits; anything else is given back to be
    /// parsed again, which is what makes `-ot` and `-o /file` work.
    #[test]
    fn dash_o_takes_only_digits_and_gives_the_rest_back() {
        let (c, _) = columns(&["-o"]).unwrap();
        assert!(c.offset && c.offset_digits == 8);
        // A digit limit alone does NOT switch the OFFSET column on.
        for argv in [&["-o5"][..], &["-o", "5"][..]] {
            let (c, _) = columns(argv).unwrap();
            assert!(!c.offset && c.offset_digits == 5, "{argv:?}");
        }
        let (c, _) = columns(&["-o0", "-o"]).unwrap();
        assert!(c.offset && c.offset_digits == 0, "-o0 is no limit");
        // What follows the digits is option letters again, attached or not.
        for argv in [&["-o3t"][..], &["-o", "3t"][..], &["-ot"][..]] {
            let (_, sel) = columns(argv).unwrap();
            assert!(sel.terse, "{argv:?}");
        }
        // A word that is not digits is not the value.
        let (c, sel) = columns(&["-o", "/tmp/x"]).unwrap();
        assert!(c.offset && sel.paths == ["/tmp/x"]);
        let (c, sel) = columns(&["-o", "-p", "1"]).unwrap();
        assert!(c.offset && sel.pids == [1]);
        // The C sums the digits in an int and wraps, and so does this
        // (DIVERGENCES 117): past INT_MAX - 2 every offset prints in hex.
        let (c, _) = columns(&["-o", "99999999999999999999999999"]).unwrap();
        assert_eq!(c.offset_digits, 0xE3FF_FFFF_u32 as i32);
        for (typed, int) in [
            ("2147483645", 2147483645),
            ("2147483646", 2147483646),
            ("2147483648", i32::MIN),
            ("4294967295", -1),
            ("4294967296", 0),
            ("4294967297", 1),
            ("9999999999", 1410065407),
        ] {
            let (c, _) = columns(&["-o", typed]).unwrap();
            assert_eq!(c.offset_digits, int, "-o {typed}");
        }
    }

    /// `-s` is the SIZE column without a value and a state filter with one —
    /// and a word that opens an option is not a value.
    #[test]
    fn dash_s_alone_is_the_size_column() {
        let (c, sel) = columns(&["-s"]).unwrap();
        assert!(c.size && sel.state_filter.is_none());
        // lsof-rs had read `-p` as the state and `1` as a file name.
        let (c, sel) = columns(&["-s", "-p", "1"]).unwrap();
        assert!(c.size && sel.pids == [1] && sel.paths.is_empty());
        for argv in [&["-sTCP:LISTEN"][..], &["-s", "TCP:LISTEN"][..]] {
            let (c, sel) = columns(argv).unwrap();
            assert!(!c.size && sel.state_filter.is_some(), "{argv:?}");
        }
    }

    /// `-s TCP:<states>`, every message measured against the C
    /// (`enter_state_spec()`, and `main.c`'s include/exclude check). lsof-rs
    /// had taken any text as a state and kept only the last `-s`, so a typo
    /// listed nothing and exited 0.
    #[test]
    fn dash_s_takes_the_cs_state_names_and_refuses_the_rest() {
        use lsof_core::TcpState::{Close, Established, Listen, TimeWait};
        let states = |argv: &[&str]| columns(argv).map(|(_, sel)| sel.state_filter);
        // Case is unimportant; lists and repeated options accumulate.
        let f = states(&["-stcp:listen,^Time_Wait", "-sTCP:ESTABLISHED"])
            .unwrap()
            .expect("a filter");
        assert_eq!(f.include, [Listen, Established]);
        assert_eq!(f.exclude, [TimeWait]);
        if cfg!(target_os = "freebsd") {
            // FreeBSD's names (`tcpstates[]`), each measured against its C
            // on 14.5: `CLOSED` and `SYN_RCVD`, the two `FIN_WAIT_`s with
            // their second underscore, and neither of Linux's `CLOSE` and
            // `SYN_RECV`, nor Windows' `DELETE_TCB`.
            use lsof_core::TcpState::{Closed, FinWaitOne, FinWaitTwo, SynReceived};
            assert_eq!(
                states(&["-sTCP:closed,syn_rcvd"]).unwrap().unwrap().include,
                [Closed, SynReceived]
            );
            assert_eq!(
                states(&["-sTCP:FIN_WAIT_1,fin_wait_2"])
                    .unwrap()
                    .unwrap()
                    .include,
                [FinWaitOne, FinWaitTwo]
            );
            for name in ["close", "syn_recv", "FIN_WAIT1", "DELETE_TCB"] {
                assert_eq!(
                    states(&[&format!("-sTCP:{name}")]).err(),
                    Some(format!("unknown TCP state name: {name}"))
                );
            }
            let _ = Close;
        } else if cfg!(not(windows)) {
            // The Linux names, which are not Windows': CLOSE and SYN_RECV.
            assert_eq!(states(&["-sTCP:close"]).unwrap().unwrap().include, [Close]);
            assert_eq!(
                states(&["-sTCP:SYN_RCVD"]).err().as_deref(),
                Some("unknown TCP state name: SYN_RCVD")
            );
        }
        for (argv, err) in [
            (&["-sXYZ:LISTEN"][..], "unknown -s protocol: \"XYZ:LISTEN\""),
            (&["-s", "LISTEN"][..], "unknown -s protocol: \"LISTEN\""),
            (
                &["-s", "/etc/hostname"][..],
                "unknown -s protocol: \"/etc/hostname\"",
            ),
            (&["-sTCP:"][..], "no TCP state names in: TCP:"),
            (&["-sUDP:"][..], "no UDP state names in: UDP:"),
            (
                &["-sTCP:LISTEN,,CLOSING"][..],
                "NULL TCP state name in: TCP:LISTEN,,CLOSING",
            ),
            (&["-sTCP:NOPE"][..], "unknown TCP state name: NOPE"),
            (
                &["-sTCP:LISTEN,listen"][..],
                "duplicate TCP inclusion: listen",
            ),
            (
                &["-sTCP:^LISTEN", "-sTCP:^LISTEN"][..],
                "duplicate TCP exclusion: LISTEN",
            ),
            (
                &["-sTCP:listen", "-sTCP:^LISTEN"][..],
                "can't include and exclude TCP state: LISTEN",
            ),
            // Where the C segfaults (DIVERGENCES 32): the man page's message
            // for a protocol whose states are unavailable.
            (
                &["-sUDP:Idle"][..],
                "no UDP state names available: UDP:Idle",
            ),
            (&["-sudp:^x"][..], "no UDP state names available: udp:^x"),
        ] {
            assert_eq!(states(argv).err().as_deref(), Some(err), "{argv:?}");
        }
    }

    /// The C's `-t` sets `Fwarn`, `-w` sets it and `+w` clears it, the last
    /// one winning — measured: `-t +w` lists an unreadable process, `+w -t`
    /// does not (DIVERGENCES 37). `-t` must not silence the Windows privilege
    /// hint, which is the other thing `-w` does.
    #[test]
    fn dash_t_and_dash_w_leave_unreadable_files_out_and_plus_w_after_restores() {
        let omit = |argv: &[&str]| columns(argv).unwrap().1.omit_unreadable;
        assert!(!omit(&[]));
        assert!(omit(&["-w"]) && omit(&["-t"]) && omit(&["+w", "-t"]));
        assert!(!omit(&["-t", "+w"]) && !omit(&["-w", "+w"]));
        let (_, sel) = columns(&["-t"]).unwrap();
        assert!(!sel.suppress_warnings, "-t keeps the privilege hint");
    }

    #[test]
    fn dash_d_names_the_rows_the_c_names() {
        let (_, sel) = columns(&["-d", "NOFD,DEL,unk"]).unwrap();
        let fd = sel.fd_filter.expect("a filter");
        assert_eq!(
            fd.include,
            [
                FdSpec::Named(FdKind::NoFd),
                FdSpec::Named(FdKind::Del),
                FdSpec::Named(FdKind::Unknown)
            ]
        );
        // `fd` is every numbered descriptor. Another dialect's name is no
        // error, and selects nothing here.
        let (_, sel) = columns(&["-d", "fd,ltx"]).unwrap();
        assert_eq!(
            sel.fd_filter.expect("a filter").include,
            [
                FdSpec::Range(0, i32::MAX as u64),
                FdSpec::Named(FdKind::OtherDialect("ltx"))
            ]
        );
        assert_eq!(
            columns(&["-d", "foo"]).unwrap_err(),
            "invalid fd type given in -d option"
        );
    }

    /// `-d` as `enter_fd()` reads it (DIVERGENCES 51): every `-d` adds to one
    /// list, and the list is of one kind.
    #[test]
    fn dash_d_lists_add_up_and_never_mix() {
        let fd = |argv: &[&str]| columns(argv).map(|(_, sel)| sel.fd_filter);
        let f = fd(&["-d", "3", "-d", "4"]).unwrap().unwrap();
        assert_eq!(f.include, [FdSpec::Num(3), FdSpec::Num(4)]);
        let f = fd(&["-d", "^cwd", "-d", "^rtd"]).unwrap().unwrap();
        assert_eq!(
            f.exclude,
            [FdSpec::Named(FdKind::Cwd), FdSpec::Named(FdKind::Rtd)]
        );
        // An item of the other kind, in one list or across two, is refused,
        // and named: a range as the C reads it.
        assert_eq!(
            fd(&["-d", "3,^4"]).unwrap_err(),
            "exclude in an include -d list: ^4"
        );
        assert_eq!(
            fd(&["-d", "^4", "-d", "3"]).unwrap_err(),
            "include in an exclude -d list: 3"
        );
        assert_eq!(
            fd(&["-d", "cwd", "-d", "^01-02"]).unwrap_err(),
            "exclude in an include -d list: ^1-2"
        );
        // ...in silence once `-w` or `-t` has been given, still refused.
        assert_eq!(fd(&["-t", "-d", "3,^4"]).unwrap_err(), "");
        assert_eq!(fd(&["-w", "-d", "3,^4"]).unwrap_err(), "");
        assert_eq!(
            fd(&["-d", "3,^4", "-t"]).unwrap_err(),
            "exclude in an include -d list: ^4"
        );
        // An empty item enters nothing, so no list at all.
        assert_eq!(fd(&["-d", ","]).unwrap(), None);
        assert_eq!(fd(&["-d", "^"]).unwrap(), None);
        assert_eq!(fd(&["-d", ""]).unwrap_err(), "no file descriptor specified");
        // A range: digits on both sides of the last `-`, low below high.
        assert_eq!(
            fd(&["-d", "3-3"]).unwrap_err(),
            "-d FD range's low >= its high: 3-3"
        );
        assert_eq!(
            fd(&["-d", "^3-1"]).unwrap_err(),
            "-d FD range's low >= its high: 3-1"
        );
        assert_eq!(
            fd(&["-d", "1-"]).unwrap_err(),
            "-d FD range's low >= its high: 1-"
        );
        assert_eq!(
            fd(&["-d", "-3"]).unwrap_err(),
            "illegal FD range for -d: -3"
        );
        assert_eq!(
            fd(&["-d", "1-2-3"]).unwrap_err(),
            "non-digit in -d FD range: 1-2-3"
        );
        assert_eq!(
            fd(&["-d", "01"]).unwrap().unwrap().include,
            [FdSpec::Num(1)]
        );
        // A number is at most `INT_MAX`: the C's `int` wraps a larger one.
        assert_eq!(
            fd(&["-d", "2147483647"]).unwrap().unwrap().include,
            [FdSpec::Num(2147483647)]
        );
        for item in [
            "2147483648",
            "4294967299",
            "0-2147483648",
            "99999999999999999999-1",
        ] {
            assert_eq!(
                fd(&["-d", item]).unwrap_err(),
                format!("-d FD number exceeds INT_MAX: {item}")
            );
        }
        // An argument these messages quote comes back escaped.
        assert_eq!(
            fd(&["-d", "1-2\x1b"]).unwrap_err(),
            "non-digit in -d FD range: 1-2^["
        );
    }

    /// The `-d` mixture message quotes `^` and the item, 254 bytes of them:
    /// the C formats them into `char buf[256]` with `snpf(buf, sizeof(buf) -
    /// 1, …)` (`arg.c:707, 720-732`; measured, 300 `a`s print as `^` and
    /// 253). lsof-rs had quoted the whole item (DIVERGENCES 173). The cut
    /// is of the bytes given, which are then escaped (122).
    #[test]
    fn the_dash_d_mixture_quotes_254_bytes_of_its_item() {
        let fd = |argv: &[&str]| columns(argv).map(|(_, sel)| sel.fd_filter);
        let said = |list: &str| fd(&["-d", list]).unwrap_err();
        let excl = "exclude in an include -d list: ";
        let incl = "include in an exclude -d list: ";
        // With its `^`, a name of 253 bytes is whole, and a longer one cut.
        for n in [1, 100, 252, 253] {
            assert_eq!(
                said(&format!("5,^{}", "a".repeat(n))),
                format!("{excl}^{}", "a".repeat(n)),
                "{n}"
            );
        }
        for n in [254, 255, 300, 5000] {
            assert_eq!(
                said(&format!("5,^{}", "a".repeat(n))),
                format!("{excl}^{}", "a".repeat(253)),
                "{n}"
            );
        }
        // An inclusion has no `^`: 254 bytes of the name.
        for n in [253, 254] {
            assert_eq!(
                said(&format!("^5,{}", "b".repeat(n))),
                format!("{incl}{}", "b".repeat(n)),
                "{n}"
            );
        }
        assert_eq!(
            said(&format!("^5,{}", "b".repeat(300))),
            format!("{incl}{}", "b".repeat(254))
        );
        // A character the cut divides is the bytes of it that are left,
        // each escaped: `^`, 252 bytes and the first of `é`'s two.
        assert_eq!(
            said(&format!("5,^{}\u{e9}zz", "a".repeat(252))),
            format!("{excl}^{}\\xc3", "a".repeat(252))
        );
        // The cut counts the bytes given, not the characters shown for
        // them: an ESC is one byte of the 254 and two characters.
        assert_eq!(
            said(&format!("5,^{}\x1b{}", "a".repeat(100), "b".repeat(300))),
            format!("{excl}^{}^[{}", "a".repeat(100), "b".repeat(152))
        );
        // A range is its two numbers, never that long.
        assert_eq!(said("5,^1-2"), format!("{excl}^1-2"));
        // Bytes that are no characters count one each.
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let mut list = b"5,^".to_vec();
            list.extend_from_slice(&[0xff; 300]);
            let err = parse(vec![OsString::from("-d"), OsString::from_vec(list)]).unwrap_err();
            assert_eq!(err, format!("{excl}^{}", "\\xff".repeat(253)));
        }
    }

    /// A character of several bytes among the letters of `-F`, `-T`, `-x`
    /// or `-f`/`+f` is one error a byte, as the C's loops over a value read
    /// it (`for (; *GOv; GOv++)` and `%c`, `main.c:413-466, 498-546,
    /// 905-936, 963-976`; measured, `-F é` is two lines), each byte shown
    /// escaped (DIVERGENCES 122). lsof-rs had said one line a character
    /// (DIVERGENCES 174).
    #[test]
    fn a_letter_of_several_bytes_is_an_error_a_byte() {
        let said = |argv: &[&str]| parse(argv.to_vec()).unwrap_err();
        let each = |message: &str, bytes: &[&str]| {
            bytes
                .iter()
                .map(|b| format!("{message}{b}"))
                .collect::<Vec<_>>()
                .join("\nlsof: ")
        };
        let field = "unknown field: ";
        let tcp = "unsupported TCP/TPI info selection: ";
        let cross = "unknown cross-over option: ";
        let fstruct = "unknown file struct option: ";
        for (argv, message) in [
            (&["-F", "\u{e9}"][..], field),
            (&["-F\u{e9}"], field),
            (&["+F", "\u{e9}"], field),
            (&["-T", "\u{e9}"], tcp),
            (&["+T\u{e9}"], tcp),
            (&["-x", "\u{e9}"], cross),
            (&["-x\u{e9}"], cross),
            (&["-f", "\u{e9}"], fstruct),
            (&["+f\u{e9}"], fstruct),
        ] {
            assert_eq!(said(argv), each(message, &["\\xc3", "\\xa9"]), "{argv:?}");
        }
        // Among letters the option knows, in the value's order, and the
        // known ones still taken: `-x f` there, `-x` asks for its `+d`.
        assert_eq!(said(&["-Fp\u{e9}n"]), each(field, &["\\xc3", "\\xa9"]));
        assert_eq!(said(&["-T", "q\u{e9}s"]), each(tcp, &["\\xc3", "\\xa9"]));
        assert_eq!(
            said(&["-xf\u{e9}"]),
            format!(
                "{}\nlsof: -x must accompany +d or +D",
                each(cross, &["\\xc3", "\\xa9"])
            )
        );
        assert_eq!(
            said(&["-F", "x\u{e9}y"]),
            each(field, &["x", "\\xc3", "\\xa9", "y"])
        );
        // Three bytes, four, and two characters: a line a byte.
        assert_eq!(
            said(&["-F", "\u{65e5}"]),
            each(field, &["\\xe6", "\\x97", "\\xa5"])
        );
        assert_eq!(
            said(&["-T", "\u{1f600}"]),
            each(tcp, &["\\xf0", "\\x9f", "\\x98", "\\x80"])
        );
        assert_eq!(
            said(&["+f", "\u{e9}\u{e8}"]),
            each(fstruct, &["\\xc3", "\\xa9", "\\xc3", "\\xa8"])
        );
        // A character that stands in for a byte elsewhere is, as text, its
        // own four bytes.
        assert_eq!(
            said(&["-F", "\u{10ff41}"]),
            each(field, &["\\xf4", "\\x8f", "\\xbd", "\\x81"])
        );
        // An ASCII letter is one line, as it was, and escaped as it was.
        assert_eq!(said(&["-Fpx"]), "unknown field: x");
        assert_eq!(said(&["-T", "\x1b"]), format!("{tcp}^["));
        // A backslash is doubled, but on Windows, where it is a path's
        // separator and is printed as it is (`render::escape`).
        let backslash = if cfg!(windows) { "\\" } else { "\\\\" };
        assert_eq!(said(&["-x", "\\"]), format!("{cross}{backslash}"));
        // Beside a byte that is no character, which is one line too: the
        // character's bytes, then the byte.
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let os = |b: &[u8]| OsString::from_vec(b.to_vec());
            for (argv, want) in [
                (
                    vec![os(b"-F"), os(b"\xc3\xa9\xff")],
                    each(field, &["\\xc3", "\\xa9", "\\xff"]),
                ),
                (
                    vec![os(b"-T\xff\xc3\xa9")],
                    each(tcp, &["\\xff", "\\xc3", "\\xa9"]),
                ),
                (
                    vec![os(b"+f"), os(b"\xc3\xe6\x97\xa5")],
                    each(fstruct, &["\\xc3", "\\xe6", "\\x97", "\\xa5"]),
                ),
                (vec![os(b"-x\xc3")], each(cross, &["\\xc3"])),
            ] {
                assert_eq!(parse(argv.clone()).unwrap_err(), want, "{argv:?}");
            }
        }
    }

    /// A UID both selected and excluded ends the run before `-h` or `-v` is
    /// acted on, as the C finds it while it parses `-u`. Login names are
    /// resolved later, by the backend (DIVERGENCES 73).
    #[test]
    fn a_uid_selected_and_excluded_beats_help_and_version() {
        let both = Err("UID 0 has been included and excluded.".to_string());
        for argv in [
            &["-u", ",^", "-h"][..],
            &["-h", "-u", ",^"],
            &["-u", "^,0", "-v"],
            &["-u", "0,^00"],
        ] {
            let got = parse(argv.iter().map(|s| s.to_string()).collect()).map(|_| ());
            assert_eq!(got, both, "{argv:?}");
        }
        assert!(matches!(
            parse::<String>(vec!["-u".into(), "0,^root".into(), "-h".into()]),
            Ok(Action::Report(Reports::HELP))
        ));
    }

    /// `-p`, `-g` and `-u` lists as the C reads them (DIVERGENCES 49, 69):
    /// items split by `,` alone, an empty one ID 0, a `^` alone excluding 0,
    /// and a trailing comma ending the list.
    #[test]
    fn an_empty_id_list_item_is_id_zero() {
        let sel = |argv: &[&str]| columns(argv).map(|(_, s)| s);
        assert_eq!(sel(&["-p", ","]).unwrap().pids, [0]);
        assert_eq!(sel(&["-p", ",7"]).unwrap().pids, [0, 7]);
        assert_eq!(sel(&["-p", "7,"]).unwrap().pids, [7]);
        assert_eq!(sel(&["-p", "7,,7"]).unwrap().pids, [7, 0]);
        let s = sel(&["-p", "^", "-p", "7"]).unwrap();
        assert_eq!((s.pids, s.pid_excludes), (vec![7], vec![0]));
        assert!(sel(&["-p", ""]).unwrap().pids.is_empty());
        for bad in ["1 2", "1^2", "x", "4294967296"] {
            assert_eq!(
                sel(&["-p", bad]).unwrap_err(),
                format!("illegal process ID: {bad}")
            );
        }
        assert_eq!(
            sel(&["-p", ",^"]).unwrap_err(),
            "PID 0 has been included and excluded."
        );
        #[cfg(not(windows))]
        {
            assert_eq!(sel(&["-g", ","]).unwrap().pgids, [0]);
            assert_eq!(sel(&["-g", "^", "-p", "7"]).unwrap().pgid_excludes, [0]);
            assert_eq!(
                sel(&["-g", "1 2"]).unwrap_err(),
                "illegal process group ID: 1 2"
            );
        }
        // `-u`: UID 0 is the name `0` until the backend resolves it.
        assert_eq!(sel(&["-u", ","]).unwrap().users, ["0"]);
        assert_eq!(sel(&["-u", ",65534"]).unwrap().users, ["0", "65534"]);
        assert_eq!(sel(&["-u", "^"]).unwrap().user_excludes, ["0"]);
        assert_eq!(sel(&["-u", "0,"]).unwrap().users, ["0"]);
        assert!(sel(&["-u", ""]).unwrap().users.is_empty());
        // At most `LOGINML` bytes, its `^` aside, whatever they are.
        let long = "0".repeat(33);
        assert_eq!(
            sel(&["-u", &long]).unwrap_err(),
            format!("-u login name > 32 characters: {long}")
        );
        assert_eq!(sel(&["-u", &long[1..]]).unwrap().users, [&long[1..]]);
        let excl = format!("^{}", &long[1..]);
        assert_eq!(sel(&["-u", &excl]).unwrap().user_excludes, [&long[1..]]);
        // The refusal quotes the item escaped.
        let hostile = format!("{}\x1b[2J", "a".repeat(30));
        assert_eq!(
            sel(&["-u", &hostile]).unwrap_err(),
            format!("-u login name > 32 characters: {}^[[2J", "a".repeat(30))
        );
        // `safestrprtn()` has no multibyte path: a printable `é` is its bytes
        // in hex, as the C prints it under C.UTF-8 (measured), and a C1
        // control is as `shown()` has it.
        let accented = format!("{}é\u{9b}b", "a".repeat(30));
        assert_eq!(
            sel(&["-u", &accented]).unwrap_err(),
            format!(
                "-u login name > 32 characters: {}\\xc3\\xa9\\xc2\\x9bb",
                "a".repeat(30)
            )
        );
    }

    /// `-a` with nothing to AND is refused, as the C refuses it (DIVERGENCES
    /// 50). Exclusions select nothing; `-d ^x`, `-K` and `+L0` select.
    #[test]
    fn dash_a_needs_something_to_and() {
        let err = |argv: &[&str]| columns(argv).err();
        let refused = Some("no select options to AND via -a".to_string());
        for argv in [
            &["-a"][..],
            &["-a", "-K", "i"],
            &["-a", "-K", "-K", "i"],
            &["-a", "-p", "^1"],
            &["-a", "-c", "^x"],
            &["-a", "-u", "^nobody"],
            &["-a", "-d", ","],
            &["-a", "+L"],
            &["-a", "-n", "-P", "-l"],
        ] {
            assert_eq!(err(argv), refused, "{argv:?}");
        }
        for argv in [
            &["-a", "-d", "^cwd"][..],
            &["-a", "-K"],
            &["-a", "-K", "i", "-K"],
            &["-a", "+L0"],
            &["-a", "-U"],
            &["-a", "-i"],
            &["-a", "-p", "^1", "-p", "2"],
            &["-a", "-u", "^nobody", "-u", "root"],
            &["-a", "/x"],
            &["-a", "+d", a_dir().as_str()],
        ] {
            assert_eq!(err(argv), None, "{argv:?}");
        }
        #[cfg(target_os = "linux")]
        {
            assert_eq!(err(&["-a", "-s", "TCP:LISTEN"]), refused);
            assert_eq!(err(&["-a", "-g", "^1"]), refused);
            assert_eq!(err(&["-a", "-g"]), refused);
            assert_eq!(err(&["-a", "-N"]), None);
        }
        // Help comes first, as in the C.
        assert!(matches!(
            parse::<String>(vec!["-a".into(), "-h".into()]),
            Ok(Action::Report(Reports::HELP))
        ));
    }

    /// `main.c:1091`: `-o` and `-s` cannot both be given, in either order —
    /// and `-Fo` counts as `-o`, because selecting the `o` field sets the same
    /// flag. A bare `-F` and a digit limit do not.
    #[test]
    fn dash_o_and_dash_s_are_mutually_exclusive() {
        for argv in [
            &["-o", "-s"][..],
            &["-s", "-o"][..],
            &["-os"][..],
            &["-Fo", "-s"][..],
            &["-s", "-Ffo"][..],
        ] {
            assert_eq!(
                columns(argv).err().as_deref(),
                Some("-o and -s are mutually exclusive"),
                "{argv:?}"
            );
        }
        for argv in [
            &["-F", "-s"][..],
            &["-o5", "-s"][..],
            &["-o", "-sTCP:LISTEN"][..],
        ] {
            assert!(columns(argv).is_ok(), "{argv:?}");
        }
    }

    /// `-c`'s argument rules, each measured against the C: a value that opens
    /// an option is missing, one that opens with `/` is a regular expression
    /// ([`dash_c_reads_a_regular_expression_as_the_c_reads_it`]), a name the
    /// kernel could never hold is refused, and the same name selected and
    /// excluded is a conflict.
    #[test]
    fn dash_c_refuses_what_could_never_match() {
        let err = |argv: &[&str]| parse(argv.iter().map(|s| s.to_string()).collect()).err();
        assert_eq!(
            err(&["-c", "-p"]).as_deref(),
            Some("missing -c option value")
        );
        assert_eq!(err(&["-c", "/pyt/"]), None);
        assert_eq!(
            err(&["-c", "sleep", "-c", "^sleep"]).as_deref(),
            Some("-c^sleep and -csleep conflict.")
        );
        assert_eq!(
            err(&["-c", "^sleep", "-c", "sleep"]).as_deref(),
            Some("-c^sleep and -csleep conflict.")
        );
        // A prefix of the other is not the same name, and is no conflict.
        assert!(err(&["-c", "sle", "-c", "^sleep"]).is_none());
        // Found at the option, where the C finds it, not once every option
        // is read: the first line is the C's either way round, and a name
        // excluded twice is one conflict (measured). The parse reads on
        // after it, as after every error found in the loop, so the errors
        // after it are printed too: `-c^x -cx -x` adds `-x must accompany +d
        // or +D`, as the C does (DIVERGENCES 83, measured).
        let conflict = "-c^x and -cx conflict.";
        for (argv, want) in [
            (
                &["-c^x", "-cx", "-x", "q"][..],
                vec![conflict, "unknown cross-over option: q"],
            ),
            (
                &["-x", "q", "-c^x", "-cx"][..],
                vec!["unknown cross-over option: q", conflict],
            ),
            (&["-c^x", "-c^x", "-cx"][..], vec![conflict]),
            (
                &["-c^x", "-cx", "-x"][..],
                vec![conflict, "-x must accompany +d or +D"],
            ),
            (
                &["-c^x", "-cx", "-o", "-s"][..],
                vec![conflict, "-o and -s are mutually exclusive"],
            ),
            (
                &["-c^a", "-c^b", "-ca", "-cb"][..],
                vec!["-c^a and -ca conflict.", "-c^b and -cb conflict."],
            ),
        ] {
            assert_eq!(err(argv), Some(want.join("\nlsof: ")), "{argv:?}");
        }
        if cfg!(target_os = "linux") {
            // `comm` holds 15 bytes; the C refuses 16 with this text, for an
            // exclusion too (and names it without the `^`).
            for argv in [
                &["-c", "abcdefghijklmnop"][..],
                &["-c", "^abcdefghijklmnop"][..],
            ] {
                assert_eq!(
                    err(argv).as_deref(),
                    Some("\"-c abcdefghijklmnop\" length (16) > what system provides (15)")
                );
            }
            assert!(err(&["-c", "abcdefghijklmno"]).is_none(), "15 is fine");
        }
    }

    /// `-c ^` with no name is entered, as the C's `enter_cmd()` enters it
    /// (`arg.c:1953-1966`): an exclusion of every command, recorded where
    /// it stood among the `-c` names, for the line `-V` prints of it. It
    /// conflicts with `-c ''`, the inclusion of the same (empty) name, in
    /// the C's words. lsof-rs had refused it, in words of its own.
    #[test]
    fn dash_c_with_an_empty_exclusion_is_entered() {
        let (sel, _) = run(&["-c", "^"]);
        assert_eq!(sel.command_excludes, [""]);
        assert!(sel.commands.is_empty());
        assert_eq!(sel.empty_command_excludes, [0]);
        // Attached, twice, and among names: each is entered, with how many
        // names came before it.
        let (sel, _) = run(&["-ca", "-c^", "-c", "b", "-c", "^", "-c", "^x"]);
        assert_eq!(sel.commands, ["a", "b"]);
        assert_eq!(sel.command_excludes, ["", "", "x"]);
        assert_eq!(sel.empty_command_excludes, [1, 2]);
        // A named exclusion is none of these.
        let (sel, _) = run(&["-c", "^x"]);
        assert!(sel.empty_command_excludes.is_empty());
        // `-c ''`, the empty inclusion, is a name like any other...
        let (sel, _) = run(&["-c", ""]);
        assert_eq!(sel.commands, [""]);
        assert!(sel.command_excludes.is_empty() && sel.empty_command_excludes.is_empty());
        // ...and the two conflict, either way round (`lib/lsof.c:155-165`).
        let err = |argv: &[&str]| parse(argv.iter().map(|s| s.to_string()).collect()).err();
        for argv in [&["-c", "^", "-c", ""][..], &["-c", "", "-c", "^"][..]] {
            assert_eq!(
                err(argv).as_deref(),
                Some("-c^ and -c conflict."),
                "{argv:?}"
            );
        }
    }

    /// `-p ^N` excludes, a repeated PID is one item, and one both selected and
    /// excluded is refused — `lsof: PID 1 has been included and excluded.`
    #[test]
    fn dash_p_takes_exclusions_and_refuses_contradictions() {
        let (sel, _) = run(&["-p", "^1,2", "-p", "2,3"]);
        assert_eq!(sel.pid_excludes, [1]);
        assert_eq!(sel.pids, [2, 3], "the repeat is dropped, order kept");
        let err = parse::<String>(vec!["-p".into(), "1".into(), "-p".into(), "^1".into()]).err();
        assert_eq!(
            err.as_deref(),
            Some("PID 1 has been included and excluded.")
        );
    }

    /// `-g` is the C's process-group option wherever there are process groups:
    /// the PGID column always, and with a value, selection (`^` excludes).
    #[cfg(not(windows))]
    #[test]
    fn dash_g_selects_process_groups_and_adds_the_column() {
        let (c, sel) = columns(&["-g"]).unwrap();
        assert!(c.pgid && sel.pgids.is_empty() && sel.ppid_filter.is_empty());
        // A word that opens an option is not the value.
        let (c, sel) = columns(&["-g", "-p", "1"]).unwrap();
        assert!(c.pgid && sel.pgids.is_empty() && sel.pids == [1]);
        let (c, sel) = columns(&["-g", "5,^6"]).unwrap();
        assert!(c.pgid && sel.pgids == [5] && sel.pgid_excludes == [6]);
        assert!(sel.ppid_filter.is_empty(), "not the Windows PPID extension");
        let (_, sel) = columns(&["-g7"]).unwrap();
        assert_eq!(sel.pgids, [7]);
        let err = parse::<String>(vec!["-g".into(), "1,^1".into()]).err();
        assert_eq!(
            err.as_deref(),
            Some("PGID 1 has been included and excluded.")
        );
    }

    /// Windows has no process groups; `-g` there is its PPID extension.
    #[cfg(windows)]
    #[test]
    fn dash_g_on_windows_selects_children_of_a_ppid() {
        let (c, sel) = columns(&["-g", "4"]).unwrap();
        assert!(!c.pgid && sel.ppid_filter == [4] && sel.pgids.is_empty());
        assert!(columns(&["-g"]).is_err());
    }

    #[test]
    fn flags_and_values() {
        let (sel, fmt) = run(&["-a", "-n", "-P", "-p", "123,456", "-c", "ssh"]);
        assert!(sel.and_mode && sel.no_host_resolve && sel.no_port_resolve);
        assert_eq!(sel.pids, vec![123, 456]);
        assert_eq!(sel.commands, vec![OsString::from("ssh")]);
        assert_eq!(fmt, Format::Table);
    }

    #[test]
    fn attached_value_and_clustered_flags() {
        let (sel, _) = run(&["-ai", "-p123"]);
        assert!(sel.and_mode);
        assert!(sel.inet.enabled);
        assert_eq!(sel.pids, vec![123]);
    }

    /// `-K`'s argument rule, measured against the C (`main.c` case 'K'):
    /// the next word is taken as the argument UNLESS it opens an option, and
    /// the comparison is `strcasecmp`. Both halves were wrong: lsof-rs took
    /// only a literal `i`, so `-K I` was rejected and `-K /some/path` became a
    /// bare `-K` plus a name — a whole-host task listing where the C exits 1.
    #[test]
    fn dash_k_argument_rule() {
        let bare = |argv: &[&str]| run(argv).0.tasks;
        // No argument at all, and an argument that opens an option: bare `-K`.
        assert_eq!(bare(&["-K"]), TaskMode::Always);
        assert_eq!(bare(&["-K", "-p", "1"]), TaskMode::Always);
        assert_eq!(bare(&["-K", "+c", "0"]), TaskMode::Always);
        // The `-p 1` after a bare `-K` is still parsed as an option, not eaten.
        assert_eq!(run(&["-K", "-p", "1"]).0.pids, vec![1]);
        // `i`, attached or separate, in either case.
        for argv in [
            &["-Ki"][..],
            &["-K", "i"][..],
            &["-KI"][..],
            &["-K", "I"][..],
        ] {
            assert_eq!(bare(argv), TaskMode::Never, "{argv:?}");
        }
        // Anything else is a usage error — and is CONSUMED, so it never
        // reaches `paths`. A path argument is the case that matters: it is
        // the one that used to parse as a name and list the whole host.
        for argv in [
            &["-K", "x"][..],
            &["-Kx"][..],
            &["-K", "ii"][..],
            &["-K", "/etc/passwd"][..],
        ] {
            let err = parse(argv.iter().map(|s| s.to_string()).collect())
                .expect_err(&format!("{argv:?} must be rejected"));
            assert!(err.contains("-K not followed by i"), "{argv:?}: {err}");
        }
    }

    #[test]
    fn inet_spec() {
        let (sel, _) = run(&["-iTCP@127.0.0.1:443"]);
        assert!(sel.inet.enabled && !sel.inet.all);
        let s = &sel.inet.specs[0];
        assert_eq!(s.text, "TCP@127.0.0.1:443");
        assert_eq!(s.proto, Some(Protocol::Tcp));
        assert_eq!(s.host, Some("127.0.0.1".parse().unwrap()));
        assert_eq!(s.ports, [(443, 443)]);
    }

    #[test]
    fn inet_family_and_port_only() {
        // A bare `-i6`, then a spec that inherits its version, as the C's
        // `enter_network_address()` has it.
        let (sel, _) = run(&["-i6", "-i:53"]);
        assert!(sel.inet.all && sel.inet.all_family == Some(6));
        assert_eq!(sel.inet.specs.len(), 1);
        assert_eq!(sel.inet.specs[0].family, Some(6));
        assert_eq!(sel.inet.specs[0].ports, [(53, 53)]);
    }

    /// Every `-i` is kept, not just the last: `-i :80 -i :443` is two
    /// specifications, ORed — lsof-rs had let each overwrite the one before.
    /// And the spec may be the next word, unless that word opens an option.
    #[test]
    fn every_dash_i_is_its_own_specification() {
        let (sel, _) = run(&["-i", ":80", "-i:443", "-i", "-p", "1"]);
        let texts: Vec<&str> = sel.inet.specs.iter().map(|s| s.text.as_str()).collect();
        assert_eq!(texts, [":80", ":443"]);
        assert!(sel.inet.all, "the last -i was bare");
        assert_eq!(sel.pids, [1]);
        let (sel, _) = run(&["-i:22,80,1000-2000"]);
        assert_eq!(sel.inet.specs[0].ports, [(22, 22), (80, 80), (1000, 2000)]);
        let (sel, _) = run(&["-i6@[::1]:80"]);
        assert_eq!(sel.inet.specs[0].host, Some("::1".parse().unwrap()));
        assert_eq!(sel.inet.specs[0].family, Some(6));
        // An all-zero address constrains nothing, to the C.
        assert_eq!(run(&["-i@0.0.0.0:80"]).0.inet.specs[0].host, None);
        // No spec is the bare form; an empty one is a spec, and incomplete.
        assert!(run(&["-i"]).0.inet.all);
        assert_eq!(
            parse::<String>(vec!["-i".into(), String::new()]).unwrap_err(),
            "incomplete Internet address specification: -i "
        );
    }

    /// `-i4`, `-i6` and a bare `-i` combine the C's asymmetric way.
    #[test]
    fn bare_dash_i_versions_combine_as_the_cs_do() {
        for (argv, want) in [
            (&["-i4"][..], Some(4)),
            (&["-i4", "-i6"][..], None),
            (&["-i4", "-i"][..], None),
            (&["-i", "-i4"][..], Some(4)),
            (&["-i6", "-i6"][..], Some(6)),
        ] {
            let (sel, _) = run(argv);
            assert!(sel.inet.all, "{argv:?}");
            assert_eq!(sel.inet.all_family, want, "{argv:?}");
        }
    }

    /// What [`dash_c_reads_a_regular_expression_as_the_c_reads_it`] asks of
    /// each expression it enters.
    fn dash_c_regular_expressions_match(matches: &dyn Fn(&[&str], &str) -> bool) {
        // Extended by default and under `x`; basic under `b`.
        assert!(matches(&["-c", "/x+y/"], "xxy"));
        assert!(!matches(&["-c", "/x+y/"], "x+y"));
        assert!(matches(&["-c", "/x+y/x"], "xxy"));
        assert!(matches(&["-c", "/x+y/b"], "x+y"));
        assert!(!matches(&["-c", "/x+y/b"], "xxy"));
        assert!(matches(&["-c", r"/a\(b\)/"], "a(b)"));
        assert!(matches(&["-c", r"/a\(b\)/b"], "ab"));
        // `i` ignores case, alone or with either.
        assert!(!matches(&["-c", "/abc/"], "ABC"));
        assert!(matches(&["-c", "/abc/i"], "ABC"));
        assert!(matches(&["-c", "/abc/ib"], "ABC"));
        assert!(matches(&["-c", "/abc/xi"], "ABC"));
        // Anywhere in the command, unless anchored; the empty expression
        // matches every command, where glibc reads it (FreeBSD's libc
        // refuses it: `dash_c_reads_a_regular_expression_as_the_c_reads_it`).
        assert!(matches(&["-c", "/ytho/"], "python3"));
        assert!(!matches(&["-c", "/^ytho/"], "python3"));
        if !cfg!(target_os = "freebsd") {
            assert!(matches(&["-c", "//"], "anything"));
            assert!(matches(&["-c", "//b"], ""));
        }
        // glibc's GNU operators are FreeBSD's characters (DIVERGENCES 183).
        let freebsd = cfg!(target_os = "freebsd");
        assert_eq!(matches(&["-c", r"/t\|s/b"], "thr"), !freebsd);
        assert!(matches(&["-c", r"/t\|s/b"], "t|s"));
        assert_eq!(matches(&["-c", r"/^t\+$/b"], "tt"), !freebsd);
        assert!(matches(&["-c", r"/t\+/b"], "t+"));
        assert_eq!(matches(&["-c", r"/(t)\1/"], "tt"), !freebsd);
        assert_eq!(matches(&["-c", r"/(t)\1/"], "t1"), freebsd);
        assert!(matches(&["-c", r"/\(t\)\1/b"], "tt"));
    }

    /// `-c /regex/[bix]` (DIVERGENCES 38), each measured against the C: the
    /// expression runs to the next `/`, extended unless `b` follows it, and
    /// every error is the C's, the parse reading on after each.
    #[test]
    fn dash_c_reads_a_regular_expression_as_the_c_reads_it() {
        let regexes = |argv: &[&str]| run(argv).0.command_regexes;
        let matches = |argv: &[&str], command: &str| {
            regexes(argv).iter().any(|r| r.is_match(command.as_bytes()))
        };
        assert_eq!(regexes(&["-c", "/a.c/"]).len(), 1);
        assert_eq!(regexes(&["-c", "/a.c/"])[0].expression(), b"a.c");
        assert_eq!(regexes(&["-c/a/", "-c", "/b/i", "-c", "/c/b"]).len(), 3);
        // A regular expression is no name, and a name no expression.
        assert!(run(&["-c", "/a.c/"]).0.commands.is_empty());
        assert!(run(&["-c", "a.c"]).0.command_regexes.is_empty());
        // Under miri, which interprets the engine's compiler, the table of
        // matches is `lsof-core`'s sample to run.
        if !cfg!(miri) {
            dash_c_regular_expressions_match(&matches);
        }

        let err = |argv: &[&str]| {
            parse(argv.iter().map(|s| s.to_string()).collect())
                .err()
                .unwrap_or_default()
        };
        // `regerror()`'s words: glibc's, or FreeBSD's libc's (DIVERGENCES
        // 183, each measured there).
        let fb = cfg!(target_os = "freebsd");
        let words = |glibc: &'static str, freebsd: &'static str| if fb { freebsd } else { glibc };
        let bracket = words(
            "Unmatched [, [^, [:, [., or [=",
            "brackets ([ ]) not balanced",
        );
        let regexp = |value: &str, glibc: &'static str, freebsd: &'static str| {
            (
                value.to_string(),
                format!(
                    "regexp error: {}: {}",
                    Escaper::for_host().text(value),
                    words(glibc, freebsd)
                ),
            )
        };
        let refused = [
            regexp(
                "/a[/",
                "Invalid regular expression",
                "brackets ([ ]) not balanced",
            ),
            regexp("/[a/", bracket, bracket),
            regexp("/a(/", r"Unmatched ( or \(", "parentheses not balanced"),
            regexp(
                "/*a/",
                "Invalid preceding regular expression",
                "repetition-operator operand invalid",
            ),
            regexp("/a{1/", r"Unmatched \{", "braces not balanced"),
            regexp(
                "/a{2,1}/",
                r"Invalid content of \{\}",
                "invalid repetition count(s)",
            ),
            regexp(
                "/a{99999}/",
                "Regular expression too big",
                "invalid repetition count(s)",
            ),
            regexp(
                "/[[:foo:]]/",
                "Invalid character class name",
                "invalid character class",
            ),
            regexp("/[b-a]/", "Invalid range end", "invalid character range"),
            regexp(
                "/[[.ab.]]/",
                "Invalid collation character",
                "invalid collating element",
            ),
            // FreeBSD's alone.
            regexp("/a**/", "", "repetition-operator operand invalid"),
            regexp("/a|/", "", "empty (sub)expression"),
            regexp("//", "", "empty (sub)expression"),
            regexp(r"/a\w/", "", r"trailing backslash (\)"),
        ];
        for (value, want) in refused {
            if fb || !want.ends_with(": ") {
                assert_eq!(err(&["-c", &value]), want, "{value}");
            }
        }
        for (value, want) in [
            ("/abc", "regexp doesn't end with '/': /abc"),
            ("/", "regexp doesn't end with '/': /"),
            ("/abc/q", "invalid regexp modifier: q"),
            ("/abc/b/", "invalid regexp modifier: /"),
            (
                "/a/ibq1",
                "invalid regexp modifier: q\nlsof: invalid regexp modifier: 1",
            ),
            // Said once, however often it is given.
            ("/a/bb", "b regexp modifier already used: /a/bb"),
            ("/a/bbb", "b regexp modifier already used: /a/bbb"),
            ("/a/ii", "i regexp modifier already used: /a/ii"),
            ("/a/xx", "x regexp modifier already used: /a/xx"),
            ("/a/xb", "b and x regexp modifiers conflict: /a/xb"),
            ("/a/bx", "b and x regexp modifiers conflict: /a/bx"),
            (
                "/a/bxbx",
                "b and x regexp modifiers conflict: /a/bxbx\n\
                 lsof: b regexp modifier already used: /a/bxbx\n\
                 lsof: x regexp modifier already used: /a/bxbx",
            ),
            (
                "/a/xxbb",
                "x regexp modifier already used: /a/xxbb\n\
                 lsof: b and x regexp modifiers conflict: /a/xxbb\n\
                 lsof: b regexp modifier already used: /a/xxbb",
            ),
            // A modifier's error comes before the expression is compiled.
            ("/a[/q", "invalid regexp modifier: q"),
            // The argument is escaped, as `safestrprt()` escapes it; a
            // modifier too, which the C prints raw (DIVERGENCES 122).
            ("/a/\x1b", "invalid regexp modifier: ^["),
            (
                "/a/\u{e9}",
                "invalid regexp modifier: \\xc3\nlsof: invalid regexp modifier: \\xa9",
            ),
        ] {
            assert_eq!(err(&["-c", value]), want, "{value}");
        }
        assert_eq!(
            err(&["-c", "/\x1b[2J[/"]),
            format!("regexp error: /^[[2J[/: {bracket}")
        );
        // An argument that holds a backslash, which the host's escaping
        // doubles where a backslash is no path separator (`safestrprt()`).
        let shown = |value: &str| Escaper::for_host().text(value).into_owned();
        assert_eq!(shown(r"a\b"), if cfg!(windows) { r"a\b" } else { r"a\\b" });
        let paren = words(r"Unmatched ( or \(", "parentheses not balanced");
        let back = words("Invalid back reference", "invalid backreference number");
        for (value, want) in [
            (r"/a\(/b", paren),
            (r"/a\)/b", paren),
            (r"/a\{1/b", words(r"Unmatched \{", "braces not balanced")),
            (r"/\1/b", back),
            (
                r"/a\/",
                words("Trailing backslash", r"trailing backslash (\)"),
            ),
            // A back-reference to a group still open, or to none.
            (r"/\(a\1\)/b", back),
            (r"/\(a\)\2/b", back),
        ] {
            assert_eq!(
                err(&["-c", value]),
                format!("regexp error: {}: {want}", shown(value)),
                "{value}"
            );
        }
        // An extended expression's back-reference is glibc's; to FreeBSD's
        // libc `\1` there is the character `1`.
        for value in [r"/\1/", r"/(a\1)/"] {
            let said = err(&["-c", value]);
            if fb {
                assert_eq!(said, "", "{value}");
            } else {
                assert_eq!(said, format!("regexp error: {}: {back}", shown(value)));
            }
        }
        // The parse reads on after each, as after every `-c` error, and
        // what was entered before it stays.
        assert_eq!(
            err(&["-c", "/a/", "-c", "/[/", "-c", "/b/q", "-x", "q"]),
            format!(
                "regexp error: /[/: {}\n\
                 lsof: invalid regexp modifier: q\n\
                 lsof: unknown cross-over option: q",
                words("Invalid regular expression", "brackets ([ ]) not balanced")
            )
        );
    }

    /// `-c /regex/` as bytes: an expression need not be UTF-8, and a byte of
    /// it that is no character is shown `\xNN` (measured).
    #[cfg(all(unix, not(target_os = "freebsd")))]
    #[test]
    fn dash_c_reads_a_regular_expression_that_is_not_utf8() {
        use std::os::unix::ffi::OsStringExt;
        let os = |b: &[u8]| OsString::from_vec(b.to_vec());
        let (sel, _) = match parse(vec![os(b"-c"), os(b"/bad\xffbyte/")]).unwrap() {
            Action::Run {
                selection, format, ..
            } => (selection, format),
            other => panic!("{other:?}"),
        };
        assert_eq!(sel.command_regexes[0].expression(), b"bad\xffbyte");
        assert!(sel.command_regexes[0].is_match(b"bad\xffbyte"));
        assert!(!sel.command_regexes[0].is_match(b"bad-byte"));
        assert_eq!(
            parse(vec![os(b"-c"), os(b"/\xffa[/")]).unwrap_err(),
            "regexp error: /\\xffa[/: Invalid regular expression"
        );
    }

    /// The same on FreeBSD, whose libc reads the expression by the
    /// locale's characters (UTF-8): a byte that is none is `illegal byte
    /// sequence`, wherever it is (DIVERGENCES 183, measured).
    #[cfg(target_os = "freebsd")]
    #[test]
    fn dash_c_refuses_a_byte_that_is_no_character_on_freebsd() {
        use std::os::unix::ffi::OsStringExt;
        let os = |b: &[u8]| OsString::from_vec(b.to_vec());
        for (value, shown) in [
            (&b"/bad\xffbyte/"[..], "/bad\\xffbyte/"),
            (b"/\xffa[/", "/\\xffa[/"),
        ] {
            assert_eq!(
                parse(vec![os(b"-c"), os(value)]).unwrap_err(),
                format!("regexp error: {shown}: illegal byte sequence")
            );
        }
        assert_eq!(
            parse(vec![os(b"-c"), os(b"/a/\xff")]).unwrap_err(),
            "invalid regexp modifier: \\xff"
        );
        assert_eq!(
            parse(vec![os(b"-c"), os(b"/a/\xff")]).unwrap_err(),
            "invalid regexp modifier: \\xff"
        );
    }

    /// A name no host knows is unknown, in the C's words (DIVERGENCES 38):
    /// the parse with no host asked knows none, as the C on a host whose
    /// files and name servers hold none (each measured there). The names
    /// are escaped, where the C prints them raw (122).
    #[test]
    fn names_no_host_knows_are_unknown_in_the_cs_words() {
        let err = |a: &str| parse(vec![a.to_string()]).err().unwrap_or_default();
        for (spec, name) in [
            (":http", "http"),
            (":1-http", "http"),
            // A `-` is part of a name, so a name opens no range.
            (":-1", "-1"),
            (":1--2", "-2"),
            (":x-y", "x-y"),
            (":http-90", "http-90"),
            (":80,http", "http"),
            (":a\x1b[2J", "a^[[2J"),
        ] {
            assert_eq!(
                err(&format!("-i{spec}")),
                format!(
                    "unknown service {name} in: -i {}",
                    spec.replace('\x1b', "^[")
                ),
            );
        }
        assert_eq!(
            err("-iTCP:http"),
            "unknown service http for tcp in: -i TCP:http"
        );
        assert_eq!(
            err("-iudplite:http,1"),
            "unknown service http for udplite in: -i udplite:http,1"
        );
        for (spec, name) in [
            ("@localhost", "localhost"),
            ("@localhost:80", "localhost"),
            ("4@localhost", "localhost"),
            ("6tcp@localhost", "localhost"),
            ("@1.2.3.4x", "1.2.3.4x"),
            ("@1.2.3.256", "1.2.3.256"),
            ("@0x7f.0.0.1", "0x7f.0.0.1"),
            ("@h\x1b[2J.invalid", "h^[[2J.invalid"),
        ] {
            assert_eq!(
                err(&format!("-i{spec}")),
                format!(
                    "unknown host name ({name}) in: -i {}",
                    spec.replace('\x1b', "^[")
                )
            );
        }
        // The host is looked up before the ports are read, and the entries
        // of a port list from left to right.
        assert_eq!(
            err("-i@nosuch:1x"),
            "unknown host name (nosuch) in: -i @nosuch:1x"
        );
        assert_eq!(
            err("-i:1x,nosuch"),
            "unacceptable port specification in: -i :1x,nosuch"
        );
        assert_eq!(
            err("-i:nosuch,1x"),
            "unknown service nosuch in: -i :nosuch,1x"
        );
        // Accepted now, as the C accepts it: a port is the C's `int`.
        assert!(err("-i:70000").is_empty());
        assert_eq!(err("-i:9-1"), "unacceptable port specification in: -i :9-1");
        assert_eq!(err("-iSCTP"), "unknown protocol name (SCTP) in: -i SCTP");
        assert_eq!(err("-i@[::1"), "unacceptable Internet address in: -i @[::1");
    }

    /// `-i @name` on a host that knows the name (DIVERGENCES 38), as the
    /// C's `enter_network_address()` enters it, each measured there through
    /// its address limit and the sockets it lists: looked up as an IPv6 name
    /// and, with no version given, as an IPv4 one too; every address the
    /// lookup gives is an entry; and from the second port entry on, the
    /// IPv4 addresses alone.
    #[test]
    fn dash_i_enters_a_host_names_addresses_as_the_c_enters_them() {
        /// A spec's version, address and port entries.
        type Entered = (Option<u8>, Option<String>, Vec<(u32, u32)>);
        let specs = |argv: &[&str]| -> Vec<Entered> {
            match parse_on_host(argv, false).unwrap() {
                Action::Run { selection, .. } => selection
                    .inet
                    .specs
                    .into_iter()
                    .map(|s| {
                        assert_eq!(s.text, argv[1]);
                        (s.family, s.host.map(|h| h.to_string()), s.ports)
                    })
                    .collect(),
                other => panic!("{other:?}"),
            }
        };
        let at = |family: u8, host: &str, ports: &[(u32, u32)]| {
            (
                Some(family),
                (!host.is_empty()).then(|| host.to_string()),
                ports.to_vec(),
            )
        };
        assert_eq!(specs(&["-i", "@two"]), [at(4, "127.0.0.2", &[])]);
        assert_eq!(
            specs(&["-i", "tcp@two:80"]),
            [at(4, "127.0.0.2", &[(80, 80)])]
        );
        assert_eq!(
            specs(&["-i", "@dual"]),
            [
                at(6, "::1", &[]),
                at(4, "127.0.0.2", &[]),
                at(4, "127.0.0.1", &[])
            ]
        );
        assert_eq!(
            specs(&["-i", "4@dual"]),
            [at(4, "127.0.0.2", &[]), at(4, "127.0.0.1", &[])]
        );
        assert_eq!(specs(&["-i", "6@dual"]), [at(6, "::1", &[])]);
        // The IPv6 address for the first port entry alone.
        assert_eq!(
            specs(&["-i", "@dual:1,2-3,4"]),
            [
                at(6, "::1", &[(1, 1)]),
                at(4, "127.0.0.2", &[(1, 1), (2, 3), (4, 4)]),
                at(4, "127.0.0.1", &[(1, 1), (2, 3), (4, 4)])
            ]
        );
        // Held to IPv6, it stays an IPv6 name for every entry.
        assert_eq!(
            specs(&["-i", "6@dual:1,2"]),
            [at(6, "::1", &[(1, 1), (2, 2)])]
        );
        // A name with no IPv4 address is, from the second port entry on,
        // an IPv4 one all the same, of the IPv6 address's first four bytes:
        // `fe80::1` is 254.128.0.0, and `::5` no address at all, so any
        // IPv4 one (measured: `-i @sixz:1,18080` lists 127.0.0.1:18080).
        assert_eq!(specs(&["-i", "@six3"]), [at(6, "fe80::1", &[])]);
        assert_eq!(
            specs(&["-i", "@six3:1,2,3"]),
            [
                at(6, "fe80::1", &[(1, 1)]),
                at(4, "254.128.0.0", &[(2, 2), (3, 3)])
            ]
        );
        assert_eq!(
            specs(&["-i", "@sixz:1,2"]),
            [at(6, "::5", &[(1, 1)]), at(4, "", &[(2, 2)])]
        );
        assert_eq!(
            specs(&["-i", "@sixj:1,2"]),
            [at(6, "7f00:2::", &[(1, 1)]), at(4, "127.0.0.2", &[(2, 2)])]
        );
        // The address that is none is no address, but holds the entry to
        // its version; with nothing else it is no specification.
        assert_eq!(specs(&["-i", "tcp@zero"]), [at(4, "", &[])]);
        assert_eq!(specs(&["-i", "@zero:9"]), [at(4, "", &[(9, 9)])]);
        let err = |argv: &[&str]| parse_on_host(argv, false).err().unwrap_or_default();
        assert_eq!(
            err(&["-i", "@zero"]),
            "incomplete Internet address specification: -i @zero"
        );
        // A name of the other version alone is unknown.
        assert_eq!(
            err(&["-i", "6@two"]),
            "unknown host name (two) in: -i 6@two"
        );
        assert_eq!(
            err(&["-i", "4@six3"]),
            "unknown host name (six3) in: -i 4@six3"
        );
        // The version a bare form lends holds a name too.
        assert_eq!(
            err(&["-i6", "-i", "@two"]),
            "unknown host name (two) in: -i @two"
        );
        // Each address of each port entry is one of the hundred the C
        // allows: `@dual:1,2` is five, so the twentieth is the 100th, and
        // the twenty-first's first is refused.
        let mut argv = Vec::new();
        for _ in 0..20 {
            argv.extend(["-i", "@dual:1,2"]);
        }
        assert!(parse_on_host(&argv, false).is_ok());
        argv.extend(["-i", "@two"]);
        assert_eq!(err(&argv), "network address limit (100) exceeded: -i @two");
        argv.truncate(40);
        argv.extend(["-i", "@dual"]);
        assert_eq!(err(&argv), "network address limit (100) exceeded: -i @dual");
    }

    /// `-i :name` on a host that knows the name, as the C's
    /// `getservbyname()` calls resolve it (measured over a services file
    /// bound over `/etc/services`).
    #[test]
    fn dash_i_resolves_a_service_name_as_the_c_resolves_it() {
        let ports = |argv: &[&str]| match parse_on_host(argv, false).unwrap() {
            Action::Run { selection, .. } => selection
                .inet
                .specs
                .into_iter()
                .flat_map(|s| s.ports)
                .collect::<Vec<_>>(),
            other => panic!("{other:?}"),
        };
        let err = |argv: &[&str]| parse_on_host(argv, false).err().unwrap_or_default();
        assert_eq!(ports(&["-i", ":http"]), [(80, 80)]);
        assert_eq!(ports(&["-i", "TCP:http"]), [(80, 80)]);
        assert_eq!(ports(&["-i", "udp:http"]), [(80, 80)]);
        // For the spec's protocol alone, if it names one.
        assert_eq!(ports(&["-i", "tcp:both"]), [(81, 81)]);
        assert_eq!(ports(&["-i", "UDP:both"]), [(82, 82)]);
        assert_eq!(ports(&["-i", "udplite:lite"]), [(86, 86)]);
        assert_eq!(
            err(&["-i", "tcp:uonly"]),
            "unknown service uonly for tcp in: -i tcp:uonly"
        );
        assert_eq!(
            err(&["-i", "UDPLITE:http"]),
            "unknown service http for udplite in: -i UDPLITE:http"
        );
        // With none, for TCP and for UDP, which must agree where both know
        // it; either alone will do.
        assert_eq!(ports(&["-i", ":tonly"]), [(83, 83)]);
        assert_eq!(ports(&["-i", ":uonly"]), [(84, 84)]);
        assert_eq!(
            err(&["-i", ":both"]),
            "TCP=81 and UDP=82 both ports conflict;\n      specify \"tcp:both\" or \"udp:both\": -i :both"
        );
        assert_eq!(err(&["-i", ":lite"]), "unknown service lite in: -i :lite");
        // Compared exactly.
        assert_eq!(err(&["-i", ":HTTP"]), "unknown service HTTP in: -i :HTTP");
        // A name runs to the `,`, its `-` included: it can end a range
        // and cannot open one.
        assert_eq!(ports(&["-i", ":da-sh"]), [(85, 85)]);
        assert_eq!(ports(&["-i", ":1-da-sh"]), [(1, 85)]);
        assert_eq!(ports(&["-i", ":80-http"]), [(80, 80)]);
        assert_eq!(
            err(&["-i", ":da-sh-90"]),
            "unknown service da-sh-90 in: -i :da-sh-90"
        );
        assert_eq!(
            err(&["-i", ":81-http"]),
            "unacceptable port specification in: -i :81-http"
        );
        // In a list, with numbers, entry by entry.
        assert_eq!(
            ports(&["-i", ":http,tonly,9,1-da-sh,"]),
            [(80, 80), (83, 83), (9, 9), (1, 85)]
        );
        assert_eq!(
            err(&["-i", ":http,,tonly"]),
            "invalid service name: -i :http,,tonly"
        );
        assert_eq!(
            err(&["-i", ":http,nosuch"]),
            "unknown service nosuch in: -i :http,nosuch"
        );
        // With a host name beside it.
        assert_eq!(ports(&["-i", "@two:http"]), [(80, 80)]);
    }

    /// A host or service name that is not UTF-8 is looked up as the bytes
    /// typed, and shown `\xNN` where the C prints it raw (DIVERGENCES 92,
    /// 38: `unknown service \xff for tcp in: -i TCP:\xff`, measured).
    #[cfg(unix)]
    #[test]
    fn dash_i_looks_a_name_that_is_not_utf8_up_as_bytes() {
        use std::os::unix::ffi::OsStringExt;
        let os = |b: &[u8]| OsString::from_vec(b.to_vec());
        let on_host = |argv: Vec<OsString>| {
            let host = HostChecks {
                lookup_host: &named_hosts,
                lookup_service: &named_services,
                ..HostChecks::DEFERRED
            };
            parse_with_host(argv, &SafeFs::in_process(), &no_mounts, &host)
        };
        let spec = |argv: Vec<OsString>| match on_host(argv).unwrap() {
            Action::Run { selection, .. } => selection.inet.specs.into_iter().next().unwrap(),
            other => panic!("{other:?}"),
        };
        let s = spec(vec![os(b"-i"), os(b"@bad\xffhost")]);
        assert_eq!(s.host, Some("127.0.0.9".parse().unwrap()));
        let s = spec(vec![os(b"-i"), os(b"tcp:s\xffvc")]);
        assert_eq!(s.ports, [(87, 87)]);
        for (argv, want) in [
            (
                &b"TCP:\xff"[..],
                "unknown service \\xff for tcp in: -i TCP:\\xff",
            ),
            (b":\xff", "unknown service \\xff in: -i :\\xff"),
            (b"@\xff", "unknown host name (\\xff) in: -i @\\xff"),
            (
                b"@caf\xc3\xa9\xff:1",
                "unknown host name (caf\u{e9}\\xff) in: -i @caf\u{e9}\\xff:1",
            ),
        ] {
            assert_eq!(on_host(vec![os(b"-i"), os(argv)]).unwrap_err(), want);
        }
    }

    /// Every `-i` refusal in the C's words, each measured against the C 4.99.6
    /// under C.UTF-8, the argument escaped as its `safestrprt()` escapes it,
    /// and the protocol in parentheses too, which the C prints raw
    /// (DIVERGENCES 112, 122).
    #[test]
    fn dash_i_errors_are_the_cs_words_and_escape_the_argument() {
        let err = |argv: &[&str]| {
            parse(argv.iter().map(|s| s.to_string()).collect())
                .err()
                .unwrap_or_else(|| panic!("{argv:?} must be refused"))
        };
        let address = "unacceptable Internet address in: -i ";
        let port = "unacceptable port specification in: -i ";
        for (spec, want) in [
            ("@[1::\x1b[2J", format!("{address}@[1::^[[2J")),
            ("@", format!("{address}@")),
            ("@:80", format!("{address}@:80")),
            ("6@", format!("{address}6@")),
            ("tcp@", format!("{address}tcp@")),
            ("tcp@:80", format!("{address}tcp@:80")),
            ("@[", format!("{address}@[")),
            ("@[]", format!("{address}@[]")),
            ("@[::]", format!("{address}@[::]")),
            ("@[::]:80", format!("{address}@[::]:80")),
            ("@[zz::1]", format!("{address}@[zz::1]")),
            ("@[1:2:3]", format!("{address}@[1:2:3]")),
            ("@[::1]]:80", format!("{address}@[::1]]:80")),
            ("@[1::\u{9b}", format!("{address}@[1::\\xc2\\x9b")),
            ("@[1::\u{e9}", format!("{address}@[1::\u{e9}")),
            (
                "6@1.2.3.4",
                "IPv4 addresses are prohibited: -i 6@1.2.3.4".into(),
            ),
            (
                "6@[::ffff:1.2.3.4]",
                "IPv4 addresses are prohibited: -i 6@[::ffff:1.2.3.4]".into(),
            ),
            (
                "6@[::ffff:0.0.0.0]",
                "IPv4 addresses are prohibited: -i 6@[::ffff:0.0.0.0]".into(),
            ),
            (
                "4@[::1]",
                "IPv6 addresses are prohibited: -i 4@[::1]".into(),
            ),
            ("4@[", "IPv6 addresses are prohibited: -i 4@[".into()),
            (":", format!("{port}:")),
            ("4:", format!("{port}4:")),
            ("TCP:", format!("{port}TCP:")),
            ("@1.2.3.4:", format!("{port}@1.2.3.4:")),
            ("@[::1]x", format!("{port}@[::1]x")),
            (":1x", format!("{port}:1x")),
            (":1-", format!("{port}:1-")),
            (":5-1", format!("{port}:5-1")),
            (":1-2-3", format!("{port}:1-2-3")),
            (":1\r", format!("{port}:1\\r")),
            (":1x,y", format!("{port}:1x,y")),
            (":,80", "invalid service name: -i :,80".into()),
            (":80,,81", "invalid service name: -i :80,,81".into()),
            (":,\x1b[2J", "invalid service name: -i :,^[[2J".into()),
            (":1,,\x1b", "invalid service name: -i :1,,^[".into()),
            // An octet's digits saturate where the C's `int` wraps
            // (4294967297 is 1 to it): too large, so no IPv4 address, and a
            // host name (DIVERGENCES 121).
            (
                "@4294967297.0.0.1",
                "unknown host name (4294967297.0.0.1) in: -i @4294967297.0.0.1".into(),
            ),
            (
                "@99999999999.0.0.1",
                "unknown host name (99999999999.0.0.1) in: -i @99999999999.0.0.1".into(),
            ),
            (":1-,5", "invalid service name: -i :1-,5".into()),
            ("", "incomplete Internet address specification: -i ".into()),
            (
                "@0.0.0.0",
                "incomplete Internet address specification: -i @0.0.0.0".into(),
            ),
            (
                "@[::ffff:0.0.0.0]",
                "incomplete Internet address specification: -i @[::ffff:0.0.0.0]".into(),
            ),
            ("foo:80", "unknown protocol name (foo) in: -i foo:80".into()),
            (
                "foo@1.2.3.4",
                "unknown protocol name (foo) in: -i foo@1.2.3.4".into(),
            ),
            ("tcpx", "unknown protocol name (tcpx) in: -i tcpx".into()),
            ("tcp6", "unknown protocol name (tcp6) in: -i tcp6".into()),
            ("46", "unknown protocol name (6) in: -i 46".into()),
            (
                "TCP :80",
                "unknown protocol name (TCP ) in: -i TCP :80".into(),
            ),
            (
                "a\x1b[2J",
                "unknown protocol name (a^[[2J) in: -i a^[[2J".into(),
            ),
            (":a\x1b[2J", "unknown service a^[[2J in: -i :a^[[2J".into()),
            (
                "@h\x1b[2J.invalid",
                "unknown host name (h^[[2J.invalid) in: -i @h^[[2J.invalid".into(),
            ),
        ] {
            assert_eq!(err(&["-i", spec]), want, "{spec:?}");
        }
        // The version a bare form lends a spec with none of its own, and two
        // versions that widen it back to both (measured).
        assert_eq!(
            err(&["-i4", "-i", "@[::1]"]),
            "IPv6 addresses are prohibited: -i @[::1]"
        );
        assert_eq!(
            err(&["-i", "-i4", "-i", "@[::1]"]),
            "IPv6 addresses are prohibited: -i @[::1]"
        );
        assert_eq!(
            err(&["-i6", "-i", "@1.2.3.4"]),
            "IPv4 addresses are prohibited: -i @1.2.3.4"
        );
        // Entries are judged from left to right: the first bad one names the
        // error.
        assert_eq!(err(&["-i", ":,1x"]), "invalid service name: -i :,1x");
        assert_eq!(err(&["-i", ":1x,,"]), format!("{port}:1x,,"));
    }

    /// What the C accepts, which lsof-rs refused (measured, in OR form against
    /// a sleeper, `-p S -i SPEC`).
    #[test]
    fn dash_i_accepts_what_the_c_accepts() {
        let spec = |argv: &[&str]| run(argv).0.inet.specs.pop().expect("one spec");
        assert_eq!(spec(&["-i", ":99999"]).ports, [(99999, 99999)]);
        assert_eq!(spec(&["-i", ":1-65536"]).ports, [(1, 65536)]);
        assert_eq!(spec(&["-i", ":0-"]).ports, [(0, 0)]);
        assert_eq!(spec(&["-i", ":80,"]).ports, [(80, 80)]);
        // Past `u32` the digits saturate, where the C's `int` wraps
        // (`:4294967376` is its port 80): a port nothing has.
        assert_eq!(spec(&["-i", ":4294967376"]).ports, [(u32::MAX, u32::MAX)]);
        for argv in [&["-i", "udplite"][..], &["-i", "UDPLITE:53"][..]] {
            assert_eq!(spec(argv).proto, Some(Protocol::UdpLite), "{argv:?}");
        }
        assert_eq!(spec(&["-i", "4tcp"]).proto, Some(Protocol::Tcp));
        assert_eq!(spec(&["-i", "TCP"]).proto, Some(Protocol::Tcp));
        for (arg, want) in [
            ("@127.000.000.001", "127.0.0.1"),
            ("@01.2.3.4", "1.2.3.4"),
            ("@0177.0.0.1", "177.0.0.1"),
            ("@[::ffff:1.2.3.4]", "1.2.3.4"),
            ("@[::1]:80", "::1"),
            ("@[::1]", "::1"),
        ] {
            assert_eq!(
                spec(&["-i", arg]).host,
                Some(want.parse().unwrap()),
                "{arg}"
            );
        }
        let zero = spec(&["-i", "TCP@0.0.0.0"]);
        assert_eq!((zero.host, zero.proto), (None, Some(Protocol::Tcp)));
        let zero = spec(&["-i", "@0.0.0.0:80"]);
        assert_eq!((zero.host, zero.ports), (None, vec![(80, 80)]));
        // `-i4 -i6` is both versions again, so an IPv6 address is allowed.
        assert_eq!(spec(&["-i4", "-i6", "-i", "@[::1]"]).family, None);
        assert_eq!(spec(&["-i6", "-i", "-i", "@1.2.3.4"]).family, None);
    }

    /// `MAXNWAD`: 100 entries in all, each port entry one and a spec without
    /// ports one, the spec that crosses it named (measured).
    #[test]
    fn dash_i_has_the_cs_100_address_limit() {
        let list = |n: u32| (1..=n).map(|p| p.to_string()).collect::<Vec<_>>().join(",");
        let limit = "network address limit (100) exceeded: -i ";
        assert_eq!(
            run(&["-i", &format!(":{}", list(100))]).0.inet.specs[0]
                .ports
                .len(),
            100
        );
        let l101 = format!(":{}", list(101));
        assert_eq!(
            parse::<String>(vec!["-i".into(), l101.clone()]).unwrap_err(),
            format!("{limit}{l101}")
        );
        let singles: Vec<String> = (1..=101).map(|p| format!("-i:{p}")).collect();
        assert_eq!(parse(singles[..100].to_vec()).map(|_| ()), Ok(()));
        assert_eq!(parse(singles).unwrap_err(), format!("{limit}:101"));
        // A spec with no port is one entry too (`enter_nwad()` once): 100
        // `-i tcp` are accepted and the 101st refused, as the C does
        // (measured).
        let tcps: Vec<String> = (0..101).flat_map(|_| ["-i".into(), "tcp".into()]).collect();
        assert_eq!(parse(tcps[..200].to_vec()).map(|_| ()), Ok(()));
        assert_eq!(parse(tcps).unwrap_err(), format!("{limit}tcp"));
        let argv = |tail: &str| {
            vec![
                "-i".to_string(),
                format!(":{}", list(100)),
                "-i".into(),
                tail.into(),
            ]
        };
        assert_eq!(parse(argv("TCP")).unwrap_err(), format!("{limit}TCP"));
        // The bare forms enter nothing.
        assert!(parse(argv("4")).is_ok());
        // The entry's own error comes first; the limit, before a later one's.
        let l100x = format!(":{},1x", list(100));
        assert_eq!(
            parse::<String>(vec!["-i".into(), l100x.clone()]).unwrap_err(),
            format!("unacceptable port specification in: -i {l100x}")
        );
        let l101x = format!(":{},1x", list(101));
        assert_eq!(
            parse::<String>(vec!["-i".into(), l101x.clone()]).unwrap_err(),
            format!("{limit}{l101x}")
        );
    }

    /// `icmp` and `raw` are the Windows port's ETW families; on Linux they are
    /// no protocol to the C, which types a raw socket `raw` and never selects
    /// one by `-i` (measured; DIVERGENCES 108).
    #[cfg(not(windows))]
    #[test]
    fn icmp_and_raw_are_not_protocols_on_linux() {
        for p in ["icmp", "ICMP", "raw", "6icmp", "RAW:1"] {
            let token = p.trim_start_matches('6').split(':').next().unwrap();
            assert_eq!(
                parse::<String>(vec!["-i".into(), p.into()]).unwrap_err(),
                format!("unknown protocol name ({token}) in: -i {p}")
            );
        }
        // UDP-Lite is a table Linux reads, and implies no capture.
        assert!(!run(&["-iudplite"]).0.inet.needs_etw());
    }

    #[cfg(windows)]
    #[test]
    fn inet_etw_families_icmp_raw() {
        // Roadmap §5 P3: RAW/ICMP are ETW-only families; the spec accepts
        // them like tcp/udp (case-insensitive, family prefix composes) and
        // the parsed filter reports that it implies the ETW capture.
        let (sel, _) = run(&["-iICMP"]);
        assert_eq!(sel.inet.specs[0].proto, Some(Protocol::Other("ICMP")));
        assert!(sel.inet.needs_etw());

        let (sel, _) = run(&["-i6icmp"]);
        assert_eq!(sel.inet.specs[0].family, Some(6));
        assert_eq!(sel.inet.specs[0].proto, Some(Protocol::Other("ICMP")));

        let (sel, _) = run(&["-iRAW"]);
        assert_eq!(sel.inet.specs[0].proto, Some(Protocol::Other("RAW")));
        assert!(sel.inet.needs_etw());

        // TCP/UDP/UDP-Lite/plain -i never imply the capture.
        assert!(!run(&["-iTCP"]).0.inet.needs_etw());
        assert!(!run(&["-iudplite"]).0.inet.needs_etw());
        assert!(!run(&["-i"]).0.inet.needs_etw());
    }

    /// `+c` with no width, an empty one or one that opens with anything but
    /// a digit is the C's `+c not followed by width number`, which quotes
    /// nothing; `+c 1x` is `atoi()`'s 1 (all measured).
    #[test]
    fn plus_c_takes_atois_width_and_quotes_nothing() {
        let err = |argv: &[&str]| parse(argv.iter().map(|s| s.to_string()).collect()).err();
        for argv in [
            &["+c"][..],
            &["+c", ""][..],
            &["+c", "x"][..],
            &["+c", "-p", "1"][..],
            &["+c", "\x1b[2J"][..],
            &["+c", " 1"][..],
        ] {
            assert_eq!(
                err(argv).as_deref(),
                Some("+c not followed by width number"),
                "{argv:?}"
            );
        }
        // The value is given back, and read again (`main.c:321-325`): an
        // attached one as option letters, so `+cx` is `-x` alone too, and
        // `+cW` an illegal letter (measured).
        assert_eq!(
            err(&["+cx"]).as_deref(),
            Some("+c not followed by width number\nlsof: -x must accompany +d or +D")
        );
        assert_eq!(
            err(&["+cW"]).as_deref(),
            Some("+c not followed by width number\nlsof: illegal option character: W")
        );
        assert_eq!(
            err(&["+c", "-W"]).as_deref(),
            Some("+c not followed by width number\nlsof: illegal option character: W")
        );
        let width = |argv: &[&str]| run(argv).0.command_width;
        assert_eq!(width(&["+c", "1x"]), CommandWidth::Chars(1));
        assert_eq!(width(&["+c1\x1b[2J"]), CommandWidth::Chars(1));
        assert_eq!(width(&["+c", "0"]), CommandWidth::Unlimited);
        if cfg!(target_os = "linux") {
            assert_eq!(
                err(&["+c", "16x"]).as_deref(),
                Some("+c 16 > what system provides (15)")
            );
        }
    }

    /// The `-c` length message quotes the name with `safestrprt(…, 2)`: a
    /// space is `\x20` and a control byte escaped, é raw (measured).
    #[cfg(target_os = "linux")]
    #[test]
    fn the_c_length_message_is_safestrprt_flags_2() {
        let err = |v: &str| parse::<String>(vec!["-c".into(), v.into()]).unwrap_err();
        assert_eq!(
            err("aaaaaaaaaaaaaa\x1b[2J"),
            "\"-c aaaaaaaaaaaaaa^[[2J\" length (18) > what system provides (15)"
        );
        assert_eq!(
            err("a ba ba ba ba ba b"),
            "\"-c a\\x20ba\\x20ba\\x20ba\\x20ba\\x20ba\\x20b\" length (18) > what system provides (15)"
        );
        assert_eq!(
            err("\u{e9} a\\\x7f\u{9b}bbbbbbbbbbb"),
            "\"-c \u{e9}\\x20a\\\\\\x7f\\xc2\\x9bbbbbbbbbbbb\" length (19) > what system provides (15)"
        );
    }

    /// No option's error, and no line a parse tells its sink, holds a control
    /// character (U+2028 and U+2029 included): every argument a message
    /// quotes is escaped, where the C prints several raw (DIVERGENCES 112,
    /// 122). Every letter, known or not, under both prefixes, its value
    /// attached and as the next word; then the conflicts and the lines said
    /// while parsing. A parse's error may hold several, joined by
    /// `"\nlsof: "`, and no other newline.
    #[test]
    fn no_option_error_holds_a_control_character() {
        let long = format!("{}\x1b[2J", "a".repeat(40));
        let hostile = [
            "\x1b[2J",
            "a\x1b[2J",
            "1\x1b[2J",
            "TCP:\x1b",
            "TCP:LISTEN,\x1b",
            "UDP:\x1b",
            "^x\x1b",
            "^\x1b",
            "/x\x1b[2J",
            "/no\x1b[2Jsuch/",
            "\r",
            "\x7f",
            "\u{9b}",
            "\u{2028}",
            "\u{2029}x",
            ":1\x1b",
            "@[1::\x1b",
            "@h\x1b",
            "4\x1b",
            "m\x1b",
            "1-\x1b",
            "c\x1b",
            ",\x1b[2J",
            "1,,\x1b",
            ":,\x1b[2J",
            ":1,,\x1b",
            long.as_str(),
        ];
        let bad = |s: &str| {
            s.chars()
                .any(|c| c.is_control() || c == '\u{2028}' || c == '\u{2029}')
        };
        let check = |argv: Vec<String>| {
            let said = std::cell::RefCell::new(Vec::new());
            let sink = |l: &str| said.borrow_mut().push(l.to_string());
            let fs = SafeFs::new(&lsof_core::InProcess, &sink);
            // A table that holds `/` alone, so that an `-e` of anything else
            // is the not-mounted error.
            let reader = |_: &MountRequest, _: &SafeFs| MountTable {
                entries: vec![lsof_core::MountEntry {
                    dir: "/".into(),
                    device: Some(1),
                    source_resolved: None,
                    source_is_block: false,
                    fsname: "src".into(),
                    kind: lsof_core::MountKind::Regular,
                    supplied: false,
                }],
                ..MountTable::default()
            };
            if let Err(e) = parse_with(argv.clone(), &fs, &reader) {
                for piece in e.split("\nlsof: ") {
                    assert!(!bad(piece), "{argv:?}: {e:?}");
                }
            }
            for line in said.into_inner() {
                assert!(!bad(&line), "{argv:?} said {line:?}");
            }
        };
        for letter in ('a'..='z').chain('A'..='Z').chain(['?', '0', '\x1b']) {
            for prefix in ['-', '+'] {
                for value in hostile {
                    check(vec![format!("{prefix}{letter}{value}")]);
                    check(vec![format!("{prefix}{letter}"), value.to_string()]);
                    // After `-b`, the `+d`/`-e` paths are named as avoided.
                    check(vec![
                        "-b".into(),
                        format!("{prefix}{letter}"),
                        value.to_string(),
                    ]);
                }
            }
        }
        for value in hostile {
            let v = value.to_string();
            for argv in [
                vec!["-c".into(), v.clone(), "-c".into(), format!("^{v}")],
                vec!["-c".into(), format!("^{v}"), "-c".into(), v.clone()],
                vec!["-d".into(), format!("1,^{v}")],
                vec!["-d".into(), format!("^1,{v}")],
                vec![
                    "-s".into(),
                    format!("TCP:{v}"),
                    "-s".into(),
                    format!("TCP:^{v}"),
                ],
                vec!["-e".into(), v.clone(), "-e".into(), format!("/{v}")],
                vec!["+e".into(), format!("/{v}"), "-x".into(), "q".into()],
                vec!["-S".into(), "0".into(), "+d".into(), v.clone()],
                vec!["-i".into(), format!(":{v}"), "-i".into(), format!("{v}@1")],
            ] {
                check(argv);
            }
        }
        // The joined post-loop errors, each piece on its own (item 91).
        for argv in [
            &["-o", "-s", "-J", "-t"][..],
            &["-J", "-j", "-t"],
            &["+J", "+j"],
            &["-J", "-t", "-e", "/nosuch"],
        ] {
            check(argv.iter().map(|s| s.to_string()).collect());
        }
    }

    #[test]
    fn field_and_json_formats() {
        assert_eq!(
            run(&["-F0"]).1,
            Format::Fields {
                nul: true,
                only: None
            }
        );
        assert_eq!(
            run(&["-F"]).1,
            Format::Fields {
                nul: false,
                only: None
            }
        );
        assert_eq!(
            run(&["-Fn"]).1,
            Format::Fields {
                nul: false,
                only: Some(vec!['n'])
            }
        );
        assert!(matches!(
            run(&["-J"]).1,
            Format::Json(JsonFormat { lines: false, .. })
        ));
        assert!(matches!(
            run(&["-j"]).1,
            Format::Json(JsonFormat { lines: true, .. })
        ));
    }

    fn json(argv: &[&str]) -> JsonFormat {
        match run(argv).1 {
            Format::Json(j) => j,
            other => panic!("{argv:?}: {other:?}"),
        }
    }

    fn refused(argv: &[&str]) -> String {
        parse(argv.iter().map(|s| s.to_string()).collect()).unwrap_err()
    }

    /// `-J`/`-j` and `-t` (and `-F` and `-t`, DIVERGENCES 90), `-J` and `-j`,
    /// and `+J`/`+j`: the C's words, in its order (`main.c:1091-1133`), each
    /// found and all reported, joined as main prints them (measured).
    #[test]
    fn json_refusals_are_the_cs_in_its_order() {
        let ft = "-F and -t are mutually exclusive";
        let jt = "-J/-j and -t are mutually exclusive";
        let jj = "-J and -j are mutually exclusive";
        let os = "-o and -s are mutually exclusive";
        let x = "-x must accompany +d or +D";
        let joined = |v: &[&str]| v.join("\nlsof: ");
        for argv in [
            &["-J", "-t"][..],
            &["-t", "-J"],
            &["-j", "-t"],
            &["-J", "-Fp0", "-t"],
        ] {
            assert_eq!(refused(argv), joined(&[ft, jt]), "{argv:?}");
        }
        for argv in [&["-F", "-t"][..], &["-t", "-F"], &["-tF"], &["-Fp", "-t"]] {
            assert_eq!(refused(argv), ft, "{argv:?}");
        }
        for argv in [&["-J", "-j"][..], &["-j", "-J"], &["-Jj"]] {
            assert_eq!(refused(argv), jj, "{argv:?}");
        }
        assert_eq!(refused(&["-J", "-j", "-t"]), joined(&[ft, jj, jt]));
        assert_eq!(refused(&["-o", "-s", "-J", "-t"]), joined(&[os, ft, jt]));
        assert_eq!(refused(&["-J", "-t", "-x"]), joined(&[ft, x, jt]));
        // `+J`/`+j` are said where they are met, and the parse reads on.
        assert_eq!(refused(&["+J"]), "+J is not supported");
        assert_eq!(refused(&["+j"]), "+j is not supported");
        assert_eq!(
            refused(&["+J", "+j"]),
            joined(&["+J is not supported", "+j is not supported"])
        );
        assert_eq!(
            refused(&["-o", "-s", "+J"]),
            joined(&["+J is not supported", os])
        );
        assert_eq!(refused(&["+J", "-h"]), "+J is not supported");
        assert_eq!(
            refused(&["+J", "-q"]),
            joined(&["+J is not supported", "illegal option character: q"])
        );
        // Repeating one is not a conflict.
        assert!(!json(&["-J", "-J"]).lines);
        assert!(json(&["-j", "-j"]).lines);
    }

    /// `-F` and `-J`/`-j` combine in either order: the C keeps `-F`'s choice
    /// and the JSON switch apart (`-J -Fpcfn` is `-Fpcfn -J`, measured). A
    /// selection is any letter but `p` and `m`, a `0` or a bare `-F`
    /// (`main.c:1163-1179`); without one, the default set.
    #[test]
    fn dash_f_selects_json_fields_in_either_order() {
        let only = |argv: &[&str]| json(argv).only;
        let letters = |l: &str| Some(l.chars().collect::<Vec<_>>());
        assert_eq!(only(&["-J", "-Fpcfn"]), letters("pcfn"));
        assert_eq!(only(&["-Fpcfn", "-J"]), letters("pcfn"));
        assert_eq!(only(&["-j", "-Fc"]), letters("c"));
        assert!(json(&["-j", "-Fc"]).lines);
        for argv in [
            &["-J"][..],
            &["-J", "-Fp"],
            &["-J", "-Fpm"],
            &["-J", "-Fm"],
            &["-J", "-F"],
        ] {
            assert_eq!(only(argv), None, "{argv:?}");
        }
        assert_eq!(only(&["-J", "-Fp0"]), letters("p"));
        assert_eq!(only(&["-J", "-F0"]), None);
        // -F alone is still -F.
        assert!(matches!(run(&["-Fn"]).1, Format::Fields { .. }));
    }

    /// `tcp_info`'s members: every one by default, whatever `-T` says, and
    /// collected on Linux; under a `-F` selection, `-T` as given.
    #[test]
    fn json_tcp_info_members_follow_the_cs_defaults() {
        let all = TcpInfoFlags {
            state: true,
            queue: true,
            window: true,
            options: false,
        };
        for argv in [
            &["-J"][..],
            &["-J", "-T"],
            &["-J", "-Tq"],
            &["-J", "-Ts"],
            &["-T", "-j"],
        ] {
            assert_eq!(json(argv).tcp_show, all, "{argv:?}");
        }
        #[cfg(target_os = "linux")]
        {
            let t = run(&["-J", "-T"]).0.tcp_info();
            assert!(t.state && t.queue, "the queues are read: {t:?}");
        }
        let fq = json(&["-J", "-FpfT", "-Tq"]).tcp_show;
        assert!(fq.queue && !fq.state, "{fq:?}");
        assert_eq!(json(&["-J", "-F", "-T"]).tcp_show, TcpInfoFlags::default());
        let ft = json(&["-J", "-F"]).tcp_show;
        assert!(ft.state && ft.queue, "{ft:?}");
    }

    /// `flags`: always shown by default, by name unless the last `-f`/`+f`
    /// letter was `G` (`-J -fg` is `-J`); under a `-F` selection, as `-F`
    /// shows them (measured).
    #[test]
    fn json_file_flags_follow_the_cs_defaults() {
        let ff = |argv: &[&str]| json(argv).file_flags;
        assert_eq!(ff(&["-J"]), FileFlags::Names);
        assert_eq!(ff(&["-J", "-F"]), FileFlags::Hex);
        assert_eq!(ff(&["-J", "-FG"]), FileFlags::Hex);
        // The -f letters exist only where file flags are recorded; elsewhere
        // they are refused (the_file_flags_letters_are_refused_where_none_are_recorded).
        if cfg!(target_os = "linux") {
            assert_eq!(ff(&["-J", "+fG"]), FileFlags::Hex);
            assert_eq!(ff(&["-J", "-fG"]), FileFlags::Hex);
            assert_eq!(ff(&["+fG", "-J"]), FileFlags::Hex);
            assert_eq!(ff(&["-J", "-fg"]), FileFlags::Names);
            assert_eq!(ff(&["-J", "+fg"]), FileFlags::Names);
            assert_eq!(ff(&["-J", "-F", "-fg"]), FileFlags::Off);
        }
    }

    #[test]
    fn help_and_version() {
        assert!(matches!(
            parse::<String>(vec!["-h".into()]).unwrap(),
            Action::Report(Reports::HELP)
        ));
        assert!(matches!(
            parse::<String>(vec!["-v".into()]).unwrap(),
            Action::Report(Reports::VERSION)
        ));
    }

    fn repeat(argv: &[&str]) -> Repeat {
        repeat_and_selection(argv).0
    }

    fn repeat_and_selection(argv: &[&str]) -> (Repeat, Selection) {
        match parse(argv.iter().map(|s| s.to_string()).collect()).unwrap() {
            Action::Run {
                repeat, selection, ..
            } => (repeat, selection),
            other => panic!("expected Run, got {other:?}"),
        }
    }

    fn rep(delay: i32, count: i32, until_idle: bool, marker: Option<&str>) -> Repeat {
        Repeat {
            delay,
            count,
            until_idle,
            marker: marker.map(|m| m.as_bytes().to_vec()),
        }
    }

    #[test]
    fn repeat_flag() {
        assert_eq!(repeat(&["-r"]).delay, 15);
        assert_eq!(repeat(&["-r5"]).delay, 5);
        assert_eq!(repeat(&[]), Repeat::default());
        assert!(parse::<String>(vec!["-rx".into()]).is_err());
    }

    /// `-r [t[c<N>][m<fmt>]]` and `+r`, each read as `main.c:766-837` reads
    /// it and each measured against the C (DIVERGENCES 152).
    #[test]
    fn repeat_reads_a_delay_a_count_and_a_marker_as_the_c_does() {
        assert_eq!(repeat(&["-r", "1c2mX"]), rep(1, 2, false, Some("X")));
        assert_eq!(repeat(&["-r1c2mX"]), rep(1, 2, false, Some("X")));
        assert_eq!(repeat(&["+r", "1c2mX"]), rep(1, 2, true, Some("X")));
        assert_eq!(repeat(&["-r0"]), rep(0, 0, false, None));
        assert_eq!(repeat(&["+r0"]), rep(0, 0, true, None));
        // `c` with no digits is no count; spaces before `c` and `m` are
        // passed over.
        assert_eq!(repeat(&["-r", "1cmX"]), rep(1, 0, false, Some("X")));
        assert_eq!(repeat(&["-r", "1 c1mX"]), rep(1, 1, false, Some("X")));
        assert_eq!(repeat(&["-r", "1 mX"]), rep(1, 0, false, Some("X")));
        // The format is the rest of the word, whatever it holds.
        assert_eq!(
            repeat(&["-r", "2m%H -x %%"]),
            rep(2, 0, false, Some("%H -x %%"))
        );
        // No value, or an option where one would be: 15 seconds.
        assert_eq!(repeat(&["-r", "-p", "1"]).delay, 15);
        assert_eq!(repeat(&["-r", ""]).delay, 15);
        // What follows the delay's digits but no `m` is options again, the
        // count's `c` with it: `-r 1c2` is a count of 2 and `-c 2`, `+r 1c2`
        // a count and `+c 2` (measured).
        let (r, sel) = repeat_and_selection(&["-r", "1c2"]);
        assert_eq!(r, rep(1, 2, false, None));
        assert_eq!(sel.commands, vec![OsString::from("2")]);
        let (r, sel) = repeat_and_selection(&["-r1c2"]);
        assert_eq!((r.count, sel.commands.len()), (2, 1));
        let (r, sel) = repeat_and_selection(&["+r", "1c3"]);
        assert_eq!((r.count, r.until_idle, sel.commands.len()), (3, true, 0));
        // A next word with no digits is not taken: a name, its count kept.
        let (r, sel) = repeat_and_selection(&["-r", "c2"]);
        assert_eq!((r.delay, r.count), (15, 2));
        assert_eq!(sel.paths, vec![OsString::from("c2")]);
        // A later `-r` keeps the marker and the count it does not give,
        // and `+r` stays.
        assert_eq!(repeat(&["-r1mX", "-r", "2c1"]), rep(2, 1, false, Some("X")));
        assert_eq!(repeat(&["+r", "1c1", "-r", "3"]), rep(3, 1, true, None));
        // The count wraps as the C's `int` does (DIVERGENCES 121): measured,
        // `c4294967297` one cycle, `c4294967298` two, `c4294967296` none.
        assert_eq!(
            repeat(&["-r", "1c99999999999999999999mX"]).count,
            1_661_992_959
        );
        assert_eq!(repeat(&["-r", "1c4294967297mX"]).count, 1);
        assert_eq!(repeat(&["-r", "1c4294967298mX"]).count, 2);
        assert_eq!(repeat(&["-r", "1c4294967296mX"]).count, 0);
        assert_eq!(repeat(&["-r", "1c2147483648mX"]).count, i32::MIN);
    }

    /// What follows the digits of a value in the next word is read on as
    /// letters inside that word, under the option word's prefix, as the
    /// C's `GetOpt` resumes there (`GOx2 = GObk[1] + n`) with no word-start
    /// check: `-r 1-` is `illegal option character: -`, not `--`, and
    /// `-r 1-etw` is not `--etw` (each measured against the C).
    #[test]
    fn a_next_word_read_on_after_its_digits_is_letters_not_a_word() {
        // The next word reads as the attached form reads its own rest.
        let read = |argv: &[&str]| {
            let (got, said) = parse_saying(argv);
            (format!("{got:?}"), said)
        };
        for opt in ["-r", "+r", "-o", "-S", "-L", "+L"] {
            for rest in ["-", "--", "-etw", "-unicode", "-ascii", "-p1", "+", "t"] {
                let value = format!("3{rest}");
                let attached = format!("{opt}{value}");
                assert_eq!(
                    read(&[opt, &value, "x"]),
                    read(&[&attached, "x"]),
                    "{opt} {value} x"
                );
            }
        }
        // The letters' own errors are the Linux C's words; the comparison
        // above runs everywhere.
        if !cfg!(target_os = "linux") {
            return;
        }
        let err = |argv: &[&str]| error_lines(parse_on_host(argv, false));
        let dash = || "illegal option character: -".to_string();
        for opt in ["-r", "-o", "-S"] {
            assert_eq!(err(&[opt, "3-", "x"]), [dash()], "{opt} 3- x");
            assert_eq!(err(&[opt, "3-", "-p", "1"]), [dash()], "{opt} 3- -p 1");
            assert_eq!(
                err(&[opt, "3-", "-p", "abc"]),
                [dash(), "illegal process ID: abc".to_string()],
                "{opt} 3- -p abc: the words after are options still"
            );
        }
        assert_eq!(
            err(&["-L", "1-", "-p", "1"]),
            ["no number may follow -L".to_string(), dash()]
        );
        assert_eq!(err(&["+L", "1-", "-p", "1"]), [dash()]);
        assert_eq!(err(&["+r", "1-", "-p", "1"]), [dash()]);
        // `-e` prints what the parse holds before its own line.
        let (got, said) = parse_saying(&["-r", "1-etw"]);
        assert_eq!(said, ["lsof: illegal option character: -".to_string()]);
        assert_eq!(
            error_lines(got),
            ["-e not followed by a file system path: \"tw\"".to_string()]
        );
        assert_eq!(
            err(&["-r", "1-ascii"]),
            [dash(), "unknown -s protocol: \"cii\"".to_string()]
        );
        assert_eq!(
            err(&["-r", "1-unicode"]),
            [dash(), "can't get UID for nicode".to_string()]
        );
        assert_eq!(
            err(&["-o", "1-unicode"]),
            [dash(), "can't get UID for nicode".to_string()]
        );
        // The attached form, which already read on inside its word.
        assert_eq!(err(&["-r1-", "x"]), [dash()]);
        // A word given back whole is still a word: `-r -- x` is the default
        // delay and `--` ends the options.
        let (r, sel) = repeat_and_selection(&["-r", "--", "x"]);
        assert_eq!((r.delay, sel.paths.len()), (15, 1));
    }

    /// A marker format that gives no marker now, and `%n` beside `-F`, are
    /// the C's errors (`main.c:825-829`, `1103-1117`).
    #[test]
    fn a_marker_format_is_tried_where_it_is_read() {
        let err = |argv: &[&str]| error_lines(parse_on_host(argv, false));
        assert_eq!(err(&["-r", "1c1m"]), ["illegal <fmt>: \"\"".to_string()]);
        assert_eq!(err(&["-r", "m"]), ["illegal <fmt>: \"\"".to_string()]);
        // 24 characters do not fit (2 + 1) * 8 = 24 bytes with the NUL.
        assert_eq!(err(&["-r1m%c"]), ["illegal <fmt>: \"%c\"".to_string()]);
        assert!(parse_on_host(&["-r1m%cX"], false).is_ok());
        assert_eq!(
            err(&["-r1m%99999999999999999999d"]),
            ["illegal <fmt>: \"%99999999999999999999d\"".to_string()]
        );
        // The format is quoted escaped.
        assert_eq!(
            err(&["-r1m%c%c\x1b"]),
            ["illegal <fmt>: \"%c%c^[\"".to_string()]
        );
        let n = "%n illegal in -r m<fmt> when -F has been specified: \"%n\"".to_string();
        assert_eq!(err(&["-r1m%n", "-F", "p"]), std::slice::from_ref(&n));
        assert_eq!(err(&["-r1m%n", "-J"]), std::slice::from_ref(&n));
        assert_eq!(err(&["-r1m%n", "-j"]), std::slice::from_ref(&n));
        assert!(parse_on_host(&["-r1m%n"], false).is_ok());
        assert!(parse_on_host(&["-r1m%%n", "-F", "p"], false).is_ok());
        assert!(parse_on_host(&["-r1m%_n", "-F", "p"], false).is_ok());
        // After `-F and -t`, as the C checks them.
        assert_eq!(
            err(&["-r1m%n", "-t", "-F", "p"]),
            ["-F and -t are mutually exclusive".to_string(), n]
        );
        // A format refused where it is read is still looked at for `%n`,
        // as the C's `fmt` is (measured: both lines, then the usage).
        assert_eq!(
            err(&["-F", "-r1m%n%c%c%c"]),
            [
                "illegal <fmt>: \"%n%c%c%c\"".to_string(),
                "%n illegal in -r m<fmt> when -F has been specified: \"%n%c%c%c\"".to_string()
            ]
        );
        // The last format read is the one looked at.
        assert!(parse_on_host(&["-F", "p", "-r1m%n", "-r1mX"], false).is_ok());
    }

    /// `+n`/`-n` and `+P`/`-P`, the last of each winning; the default is
    /// [`LINUX_NAMES_BY_DEFAULT`] on Linux (DIVERGENCES 154).
    #[test]
    fn names_are_switched_by_the_last_n_and_p() {
        let flags = |argv: &[&str]| {
            let (_, sel) = repeat_and_selection(argv);
            (sel.no_host_resolve, sel.no_port_resolve)
        };
        let default = cfg!(target_os = "linux") && !LINUX_NAMES_BY_DEFAULT;
        assert_eq!(flags(&["-p", "1"]), (default, default));
        assert_eq!(flags(&["-n", "-p", "1"]), (true, default));
        assert_eq!(flags(&["-P", "-p", "1"]), (default, true));
        assert_eq!(flags(&["-n", "-P", "+n", "+P", "-p", "1"]), (false, false));
        assert_eq!(flags(&["+n", "-n", "-p", "1"]), (true, default));
        assert_eq!(flags(&["-nP", "+P", "-p", "1"]), (true, false));
    }

    /// `+m [m]` (DIVERGENCES 153): no value, or an option where it would be,
    /// is the print; a word is the file, `--` none; the last one wins.
    #[test]
    #[cfg(target_os = "linux")]
    fn plus_m_reads_its_file_as_the_c_does() {
        use lsof_core::MountSupplement;
        let sup = |argv: &[&str]| repeat_and_selection(argv).1.mount_supplement;
        assert_eq!(sup(&["+m"]), MountSupplement::Print);
        assert_eq!(sup(&["+m", "-p", "1"]), MountSupplement::Print);
        assert_eq!(sup(&["+m", "/tmp"]), MountSupplement::File("/tmp".into()));
        assert_eq!(sup(&["+m/x/y"]), MountSupplement::File("/x/y".into()));
        assert_eq!(sup(&["+m", "rel"]), MountSupplement::File("rel".into()));
        let (_, sel) = repeat_and_selection(&["+m", "--", "/tmp"]);
        assert_eq!(sel.mount_supplement, MountSupplement::Print);
        assert_eq!(sel.paths, vec![OsString::from("/tmp")]);
        assert_eq!(sup(&["+m", "f", "+m"]), MountSupplement::Print);
        assert_eq!(sup(&["+m", "+m", "f"]), MountSupplement::File("f".into()));
        assert_eq!(sup(&["-p", "1"]), MountSupplement::None);
        // A file name that is not UTF-8 is its bytes.
        use std::os::unix::ffi::OsStringExt;
        let raw = vec![OsString::from("+m"), OsString::from_vec(b"s\xff".to_vec())];
        match parse(raw).unwrap() {
            Action::Run { selection, .. } => assert_eq!(
                selection.mount_supplement,
                MountSupplement::File(OsString::from_vec(b"s\xff".to_vec()))
            ),
            other => panic!("{other:?}"),
        }
    }

    /// The C accumulates `-r`'s digits in an `int` (main.c:779-783), and so
    /// does lsof-rs, wrapping as it does (DIVERGENCES 121): `-r 4294967297`
    /// repeats every second, as `-r 1` does (measured: 4 `=======` markers in
    /// 3.5 s from both), `-r4294967296` is one cycle and no marker,
    /// `-r2147483648` a delay of `INT_MIN`, which `sleep()` takes as
    /// 2147483648 s (measured with strace). A plain `n * 10 + d` would panic
    /// here, as it would in the release build, which checks overflow.
    #[test]
    fn repeat_interval_wraps_as_the_cs_int() {
        assert_eq!(repeat(&["-r99999999999999999999"]).delay, 1_661_992_959);
        assert_eq!(repeat(&["-r", "99999999999999999999"]).delay, 1_661_992_959);
        assert_eq!(repeat(&["-r4294967297"]).delay, 1);
        assert_eq!(repeat(&["-r4294967296"]).delay, 0);
        assert_eq!(repeat(&["-r2147483648"]).delay, i32::MIN);
        assert_eq!(repeat(&["-r6442450945"]).delay, i32::MIN + 1);
    }

    fn paths(argv: &[&str]) -> Vec<OsString> {
        match parse(argv.iter().map(|s| s.to_string()).collect()).unwrap() {
            Action::Run { selection, .. } => selection.paths,
            other => panic!("expected Run, got {other:?}"),
        }
    }

    fn dirs(argv: &[&str]) -> Vec<String> {
        match parse(argv.iter().map(|s| s.to_string()).collect()).unwrap() {
            Action::Run { selection, .. } => selection.dir_trees,
            other => panic!("expected Run, got {other:?}"),
        }
    }

    #[test]
    fn bare_path_vs_plus_d() {
        assert_eq!(paths(&["C:\\f.txt"]), ["C:\\f.txt"]);
        assert!(dirs(&["C:\\f.txt"]).is_empty());
        let d = a_dir();
        assert_eq!(dirs(&["+D", &d]), vec![d.clone()]);
        assert!(paths(&["+D", &d]).is_empty());
    }

    /// Parse as `lsof` does, over the in-process layer, and hand back what
    /// the parse printed on the way (the `-S` warning, `-b`'s messages).
    fn parse_saying(argv: &[&str]) -> (Result<Action, String>, Vec<String>) {
        let said = std::cell::RefCell::new(Vec::new());
        let say = |l: &str| said.borrow_mut().push(l.to_string());
        let fs = SafeFs::new(&lsof_core::InProcess, &say);
        let got = parse_with(
            argv.iter().map(|s| s.to_string()).collect(),
            &fs,
            &no_mounts,
        );
        (got, said.into_inner())
    }

    /// The `-b`/`-O`/`-S` a run ends with, and what the parse printed.
    fn blocking(argv: &[&str]) -> (lsof_core::Blocking, Vec<String>) {
        match parse_saying(argv) {
            (Ok(Action::Run { selection, .. }), said) => (selection.blocking, said),
            (other, _) => panic!("expected Run for {argv:?}, got {other:?}"),
        }
    }

    /// `-S [t]`, every spelling measured against the C (DIVERGENCES 94): the
    /// value is only leading digits, attached or the next word; none, or a
    /// word that opens an option, is 15; what follows the digits is options
    /// again; the last `-S` wins, and `+S` is `-S`.
    #[test]
    fn dash_s_upper_takes_its_seconds_as_the_c_does() {
        let limit = |argv: &[&str]| blocking(argv).0.limit;
        assert_eq!(limit(&[]), 15);
        assert_eq!(limit(&["-S"]), 15);
        assert_eq!(limit(&["-S", "-p", "1"]), 15);
        assert_eq!(limit(&["-S", "2"]), 2);
        assert_eq!(limit(&["-S2"]), 2);
        assert_eq!(limit(&["-S", "00000000000000000000000000002"]), 2);
        assert_eq!(limit(&["-S", "3", "-S"]), 15);
        assert_eq!(limit(&["-S", "3", "-S", "5"]), 5);
        assert_eq!(limit(&["+S", "7"]), 7);
        assert_eq!(limit(&["+S7"]), 7);
        // What follows the digits is option letters under the same prefix.
        for argv in [&["-S", "3t"][..], &["-S3t"]] {
            let (got, _) = parse_saying(argv);
            match got {
                Ok(Action::Run { selection, .. }) => {
                    assert!(selection.terse && selection.blocking.limit == 3, "{argv:?}")
                }
                other => panic!("{argv:?}: {other:?}"),
            }
        }
        assert_eq!(
            parse_saying(&["-Sx", "-p", "1"]).0.err().as_deref(),
            Some("-x must accompany +d or +D")
        );
        // A word with no digits is not the value: it is a name, and the
        // limit is the default.
        let (got, _) = parse_saying(&["-S", "x"]);
        match got {
            Ok(Action::Run { selection, .. }) => {
                assert_eq!(
                    (selection.blocking.limit, selection.paths),
                    (15, vec!["x".into()])
                )
            }
            other => panic!("{other:?}"),
        }
        // `--` opens an option, so it is not the value: what follows is names.
        let (got, _) = parse_saying(&["-S", "--", "-p", "1"]);
        match got {
            Ok(Action::Run { selection, .. }) => {
                assert_eq!(selection.paths, ["-p", "1"]);
                assert_eq!(selection.blocking.limit, 15);
            }
            other => panic!("{other:?}"),
        }
        // `-S -1`: a bare `-S`, then `-1`, which is no option (the C says
        // `illegal option character: 1`).
        assert_eq!(
            parse_saying(&["-S", "-1"]).0.err().as_deref(),
            Some("illegal option character: 1")
        );
    }

    /// Below 2 the limit is 2, with the C's warning, printed while the parse
    /// runs and whatever `-w` or `-t` say, once for each such `-S`.
    #[test]
    fn dash_s_upper_below_two_warns_whatever_dash_w_says() {
        let warn = |n: u32| format!("lsof: WARNING: -S time ({n}) changed to 2");
        assert_eq!(
            blocking(&["-S", "0"]),
            (
                lsof_core::Blocking {
                    limit: 2,
                    ..Default::default()
                },
                vec![warn(0)]
            )
        );
        assert_eq!(blocking(&["-S1"]).1, [warn(1)]);
        for argv in [
            &["-w", "-S", "1"][..],
            &["-S", "1", "-w"],
            &["-t", "-S", "1"],
            &["-wS1"],
            &["-S1w"],
        ] {
            assert_eq!(
                blocking(argv),
                (
                    lsof_core::Blocking {
                        limit: 2,
                        ..Default::default()
                    },
                    vec![warn(1)]
                ),
                "{argv:?}"
            );
        }
        assert_eq!(blocking(&["-S", "1", "-S", "0"]).1, [warn(1), warn(0)]);
        assert!(
            blocking(&["-S", "2"]).1.is_empty(),
            "2 is the minimum, not below it"
        );
        // Printed before an error the parse then finds, as the C prints it.
        let (got, said) = parse_saying(&["-S", "0x"]);
        assert_eq!(got.err().as_deref(), Some("-x must accompany +d or +D"));
        assert_eq!(said, [warn(0)]);
    }

    /// The C sums `-S`'s digits in an `int`: `4294967295` is -1 and warns,
    /// `4294967297` is 1 and warns, `99999999999` is 1215752191 (all
    /// measured, `strace -e alarm` for the last).
    /// lsof-rs stops at `INT_MAX` and says nothing (DIVERGENCES 121), and a
    /// limit that large computes no deadline that could overflow.
    #[test]
    fn dash_s_upper_saturates_where_the_c_wraps() {
        for v in [
            "2147483647",
            "2147483648",
            "4294967295",
            "4294967297",
            "99999999999",
            "99999999999999999999",
        ] {
            let (b, said) = blocking(&["-S", v]);
            assert_eq!(b.limit, i32::MAX as u32, "{v}");
            assert!(said.is_empty(), "{v}: {said:?}");
        }
    }

    /// `-b` and `+b` avoid; `-O` makes the calls in-process and `+O` undoes
    /// it, the last one winning; `-b` beats `-O` whichever comes first
    /// (measured: `-bO` and `-Ob` both make no call).
    #[test]
    fn dash_b_and_dash_o_upper_set_the_mode_as_the_c_does() {
        let b = |argv: &[&str]| {
            let b = blocking(argv).0;
            (b.avoid, b.in_process)
        };
        assert_eq!(b(&[]), (false, false));
        assert_eq!(b(&["-b"]), (true, false));
        assert_eq!(b(&["+b"]), (true, false));
        assert_eq!(b(&["-O"]), (false, true));
        assert_eq!(b(&["+O"]), (false, false));
        assert_eq!(b(&["-O", "+O"]), (false, false));
        assert_eq!(b(&["+O", "-O"]), (false, true));
        assert_eq!(b(&["-bO"]), (true, true));
        assert_eq!(b(&["-Ob"]), (true, true));
        // A -b says nothing while it parses, a run with no path named.
        assert!(blocking(&["-b", "-p", "1"]).1.is_empty());
    }

    /// A `+d`/`+D` is examined where it stands, under the `-b`, `-O`, `-S`
    /// and `-w` given before it, and its walk keeps them (DIVERGENCES 94):
    /// `-b +d D` ends the run, after the C's two `avoiding` lines, and `-w`
    /// mutes all three; `+d D -b` changes nothing for it.
    #[test]
    fn a_plus_d_is_examined_under_the_options_before_it() {
        let d = a_dir();
        let (got, said) = parse_saying(&["-b", "+d", &d]);
        // `Resource temporarily unavailable`, in the C library's words (miri's
        // shim adds its own `(os error 11)`, so the text is asked for).
        let eagain = errno_text(&lsof_core::safefs::would_block());
        assert_eq!(
            got.err(),
            Some(format!("WARNING: can't stat({d}): {eagain}"))
        );
        // Windows reads no links there (`resolve_dir`), so it avoids none.
        let mut avoided = Vec::new();
        if cfg!(unix) {
            avoided.push(format!("lsof: avoiding readlink({d}): -b was specified."));
        }
        avoided.push(format!("lsof: avoiding stat({d}): -b was specified."));
        assert_eq!(said, avoided);
        let (got, said) = parse_saying(&["-w", "-b", "+D", &d]);
        assert_eq!(got.err().as_deref(), Some(""));
        assert!(said.is_empty(), "{said:?}");
        let (got, said) = parse_saying(&["+d", &d, "-b", "-S", "9"]);
        let Ok(Action::Run { selection, .. }) = got else {
            panic!("{got:?}")
        };
        assert!(said.is_empty(), "{said:?}");
        assert_eq!(
            selection.dir_args[0].blocking,
            lsof_core::Blocking::default()
        );
        assert!(selection.blocking.avoid && selection.blocking.limit == 9);
        let held = |argv: &[&str]| {
            run(argv)
                .0
                .dir_args
                .iter()
                .map(|a| a.blocking)
                .collect::<Vec<_>>()
        };
        let at = |limit, in_process| lsof_core::Blocking {
            avoid: false,
            in_process,
            limit,
        };
        assert_eq!(
            held(&["-S", "4", "+d", &d, "-O", "-S", "6", "+D", &d, "+O"]),
            [at(4, false), at(6, true)]
        );
    }

    /// The C expands a `+d`/`+D` where it stands, so each keeps the `-x` and
    /// the `-w`/`-t` given before it, and none after (DIVERGENCES 75).
    #[test]
    fn a_plus_d_keeps_the_switches_given_before_it() {
        let d = a_dir();
        let held = |argv: &[&str]| {
            run(argv)
                .0
                .dir_args
                .iter()
                .map(|a| (a.cross_filesystems, a.cross_symlinks, a.warn))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            held(&["-x", "f", "+d", &d, "-x", "l", "+D", &d, "-w"]),
            [(true, false, true), (true, true, true)]
        );
        assert_eq!(held(&["+d", &d, "-x"]), [(false, false, true)]);
        assert_eq!(held(&["-w", "+d", &d]), [(false, false, false)]);
        assert_eq!(held(&["-t", "+D", &d]), [(false, false, false)]);
        assert_eq!(held(&["-w", "+w", "+d", &d]), [(false, false, true)]);
    }

    /// The one `stat` that examined a `+d`/`+D` directory is kept for its
    /// walk, which asks nothing more of the directory but its listing: the
    /// C's `statsafely(dn)` (`arg.c:876`) is its `ddev` and its identity
    /// (`arg.c:905,915`; DIVERGENCES 111). Its device, inode and type are
    /// compared; its link count and size may change under a test that runs
    /// beside others in the same directory.
    #[test]
    fn a_plus_d_keeps_the_stat_that_examined_it() {
        let d = a_dir();
        let want = lsof_core::safefs::stat_now(std::path::Path::new(&d), true).unwrap();
        for opt in ["+d", "+D"] {
            let got = run(&[opt, &d]).0.dir_args[0].stat;
            assert_eq!(
                (got.dev, got.ino, got.mode),
                (want.dev, want.ino, want.mode)
            );
            assert!(got.is_dir(), "{opt}");
        }
    }

    /// A walk stops at whichever limit it meets first, entries or the bytes
    /// of their names, and never goes below either.
    #[test]
    fn a_walk_budget_counts_entries_and_name_bytes() {
        let mut b = WalkBudget::new();
        let mut taken = 0;
        while b.take(1) {
            taken += 1;
        }
        assert_eq!(taken, WALK_ENTRIES);
        let mut b = WalkBudget::new();
        assert!(b.take(WALK_NAME_BYTES - 1));
        assert!(b.take(1));
        assert!(!b.take(1), "no bytes left");
        assert_eq!(b.entries, WALK_ENTRIES - 2);
        let mut b = WalkBudget::new();
        assert!(!b.take(WALK_NAME_BYTES + 1), "one name past the limit");
        assert_eq!((b.entries, b.bytes), (WALK_ENTRIES, WALK_NAME_BYTES));
    }

    /// DIVERGENCES 82: where the run identifies files, a `+d`/`+D` is walked
    /// where it stands, as the C's `enter_dir()` walks it, so that what the
    /// walk says comes in the C's order among the parse's own lines and its
    /// errors, and is said even when the parse then ends in an error (all
    /// measured against the C, a link to itself in the directory under `-x
    /// l`). Under [`HostChecks::DEFERRED`] nothing is walked at the parse.
    #[cfg(unix)]
    #[test]
    fn a_plus_d_is_walked_where_it_stands() {
        let dir =
            std::env::temp_dir().join(format!("lsof-rs-walk-at-parse-{}", std::process::id()));
        // Removed however the test ends, a failed assertion included.
        struct Gone(std::path::PathBuf);
        impl Drop for Gone {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let _gone = Gone(dir.clone());
        std::os::unix::fs::symlink("self", dir.join("self")).unwrap();
        std::fs::write(dir.join("f"), "").unwrap();
        let d = dir.to_string_lossy().into_owned();
        let walking = |argv: &[&str]| {
            let said = std::cell::RefCell::new(Vec::new());
            let say = |l: &str| said.borrow_mut().push(l.to_string());
            let fs = SafeFs::new(&lsof_core::InProcess, &say);
            let identifies = || true;
            let host = HostChecks {
                identifies_paths: &identifies,
                ..HostChecks::DEFERRED
            };
            let got = parse_reporting(
                argv.iter().map(|s| s.to_string()).collect(),
                &fs,
                &no_mounts,
                &host,
            )
            .0;
            (got, said.into_inner())
        };
        let looped = format!(
            "lsof: WARNING: can't stat({}) symbolc link: ",
            dir.join("self").display()
        );
        let is_loop = |l: &str| l.starts_with(&looped);
        // Before the `-S` warning after it, after the one before it.
        let (got, said) = walking(&["-x", "l", "+d", &d, "-S", "0"]);
        assert_eq!(said.len(), 2, "{said:?}");
        assert!(is_loop(&said[0]), "{said:?}");
        assert_eq!(said[1], "lsof: WARNING: -S time (0) changed to 2");
        let walked = match got {
            Ok(Action::Run { selection, .. }) => selection.dir_args[0].walked.clone(),
            other => panic!("{other:?}"),
        };
        // The link's `stat` failed, so it is no item; the file is one.
        let walked = walked.expect("walked at the parse");
        assert_eq!(walked.len(), 1, "{walked:?}");
        assert_eq!(walked[0].path, dir.join("f"));
        assert!(walked[0].stat.is_some());
        let (_, said) = walking(&["-S", "0", "-x", "l", "+d", &d]);
        assert_eq!(said[0], "lsof: WARNING: -S time (0) changed to 2");
        assert!(is_loop(&said[1]), "{said:?}");
        // Said before an error the parse then ends in, which follows it.
        for (after, want) in [
            (&["-W"][..], "illegal option character: W"),
            (&["-p", "abc"], "illegal process ID: abc"),
            (
                &["+d", "/nonexistent-lsof-rs"],
                "WARNING: can't stat(/nonexistent-lsof-rs): No such file or directory",
            ),
        ] {
            let argv: Vec<&str> = ["-x", "l", "+D", d.as_str()]
                .into_iter()
                .chain(after.iter().copied())
                .collect();
            let (got, said) = walking(&argv);
            assert!(said.len() == 1 && is_loop(&said[0]), "{argv:?} {said:?}");
            let mut lines = Vec::new();
            match got {
                Err(e) => e.each_line(|l| lines.push(l.to_string())),
                Ok(a) => panic!("{a:?}"),
            }
            // Under miri, whose strerror adds `(os error N)`, those words first.
            assert_eq!(lines.len(), 1, "{argv:?} {lines:?}");
            assert!(lines[0].starts_with(want), "{argv:?} {lines:?}");
        }
        // A `-w` before it mutes the walk; one after it does not.
        let (_, said) = walking(&["-w", "-x", "l", "+d", &d]);
        assert!(said.is_empty(), "{said:?}");
        let (_, said) = walking(&["-x", "l", "+d", &d, "-w"]);
        assert!(said.len() == 1 && is_loop(&said[0]), "{said:?}");
        // Deferred, nothing is walked, and nothing said.
        let (got, said) = parse_saying(&["-x", "l", "+d", &d]);
        assert!(said.is_empty(), "{said:?}");
        match got {
            Ok(Action::Run { selection, .. }) => assert!(selection.dir_args[0].walked.is_none()),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn plus_d_is_one_level_and_plus_d_upper_is_the_tree() {
        // lsof distinguishes them: `+d` reports the directory and its
        // immediate entries, `+D` descends the whole tree. They were parsed
        // into one list, which both missed rows and invented them.
        let one = |a: &[&str]| run(a).0.dirs_one_level;
        let d = a_dir();
        assert_eq!(one(&[&format!("+d{d}")]), vec![d.clone()]);
        assert_eq!(one(&["+d", &d]), vec![d.clone()]);
        assert!(dirs(&["+d", &d]).is_empty(), "+d is not a tree");
        assert!(one(&["+D", &d]).is_empty(), "+D is not one level");
        let walks = |a: &[&str]| run(a).0.dir_args;
        assert!(!walks(&["+d", &d])[0].recursive);
        assert!(walks(&["+D", &d])[0].recursive);
        // With nothing after it, the C's own words, for `+D` too, and an
        // earlier `-w` mutes them.
        for argv in [&["+d"][..], &["+D"]] {
            assert_eq!(
                parse(argv.iter().map(|s| s.to_string()).collect()).unwrap_err(),
                "+d not followed by a directory path"
            );
        }
        assert_eq!(
            parse::<String>(vec!["-w".into(), "+D".into()]).unwrap_err(),
            ""
        );
    }

    #[test]
    fn fd_filter_parsing() {
        let (sel, _) = run(&["-d", "cwd,txt,1-3"]);
        let f = sel.fd_filter.expect("fd filter");
        assert_eq!(
            f.include,
            vec![
                FdSpec::Named(FdKind::Cwd),
                FdSpec::Named(FdKind::Txt),
                FdSpec::Range(1, 3),
            ]
        );
        assert!(f.exclude.is_empty());
        let (sel, _) = run(&["-d", "^5,^cwd"]);
        let f = sel.fd_filter.expect("fd filter");
        assert_eq!(f.exclude, vec![FdSpec::Num(5), FdSpec::Named(FdKind::Cwd)]);
        assert!(parse::<String>(vec!["-d".into(), "bogus".into()]).is_err());
    }

    #[test]
    fn ppid_and_verbose() {
        let show_ppid = match parse::<String>(vec!["-R".into()]).unwrap() {
            Action::Run { columns, .. } => columns.ppid,
            other => panic!("expected Run, got {other:?}"),
        };
        assert!(show_ppid);
        let (sel, _) = run(&["-V"]);
        assert!(sel.verbose);
        // -v is version, distinct from -V (verbose).
        assert!(matches!(
            parse::<String>(vec!["-v".into()]).unwrap(),
            Action::Report(Reports::VERSION)
        ));
    }

    #[test]
    fn unknown_option_errors() {
        // `-y` and `-Y` are `illegal option character` to the C on this
        // dialect too, so they are stable markers for "not an option at all".
        // This test used to name `-Z`, which was unsupported until P4
        // implemented its gate — a rejection test pinned to a letter is a
        // rejection test that expires the day the letter is implemented.
        for o in ["-y", "-Y", "-M"] {
            assert!(
                parse::<String>(vec![o.into()]).is_err(),
                "{o} should be rejected"
            );
        }
        // And the letters P4 added are NOT rejected any more.
        for o in ["-X", "-N", "-Z"] {
            assert!(parse::<String>(vec![o.into()]).is_ok(), "{o} should parse");
        }
    }

    #[test]
    fn endpoint_modes() {
        assert_eq!(run(&["-E"]).0.endpoints, Some(EndpointMode::Info));
        assert_eq!(run(&["+E"]).0.endpoints, Some(EndpointMode::Files));
        // +E is a superset of -E: a later -E must not downgrade it.
        assert_eq!(run(&["+E", "-E"]).0.endpoints, Some(EndpointMode::Files));
        assert_eq!(run(&["-E", "+E"]).0.endpoints, Some(EndpointMode::Files));
        assert_eq!(run(&[]).0.endpoints, None);
    }

    #[test]
    fn user_filter_parses() {
        // `-u` takes a value, either attached or as the next argument, and
        // accepts a comma-separated list like lsof's other selectors.
        assert_eq!(run(&["-u", "alice"]).0.users, vec!["alice"]);
        assert_eq!(run(&["-ualice"]).0.users, vec!["alice"]);
        assert_eq!(
            run(&["-u", "alice,EXAMPLE\\bob"]).0.users,
            vec!["alice", "EXAMPLE\\bob"]
        );
        assert!(run(&[]).0.users.is_empty());
    }
    #[test]
    fn dash_x_and_dash_i_together_are_fatal_in_every_spelling() {
        // Measured: `lsof -X -i` exits 1 with exactly this line. -X stops the
        // inet tables being read, so -i would select against nothing; the C
        // refuses rather than silently returning an empty set.
        let want = "-i is useless when -X is specified.";
        for argv in [
            vec!["-X", "-i"],
            vec!["-i", "-X"],
            vec!["-Xi"],
            vec!["-aXi"],
            vec!["-X", "-iTCP"],
        ] {
            let got = parse(argv.iter().map(|s| s.to_string()).collect());
            match got {
                Err(e) => assert_eq!(e, want, "for {argv:?}"),
                Ok(_) => panic!("{argv:?} should be rejected"),
            }
        }
    }

    /// `-X` toggles, as the C's `Fxopt` does, whatever the prefix (DIVERGENCES
    /// 45), and `-i` is refused only when the last `-X` left it on. Measured:
    /// `lsof -X -X -i` lists the Internet files and exits 0.
    #[test]
    fn dash_x_upper_toggles_and_dash_i_is_judged_on_the_final_value() {
        let skip = |argv: &[&str]| columns(argv).unwrap().1.skip_inet_tables;
        assert!(!skip(&[]));
        assert!(skip(&["-X"]) && skip(&["+X"]));
        assert!(!skip(&["-X", "-X"]) && !skip(&["-XX"]) && !skip(&["-X", "+X"]));
        assert!(skip(&["-X", "-X", "-X"]) && skip(&["-XXX"]));
        for argv in [
            &["-X", "-X", "-i"][..],
            &["-X", "-i", "-X"][..],
            &["-aXXi"][..],
        ] {
            assert!(columns(argv).is_ok(), "{argv:?}: -X was toggled off");
        }
        assert_eq!(
            columns(&["-X", "-X", "-X", "-i"]).unwrap_err(),
            "-i is useless when -X is specified."
        );
    }

    #[test]
    fn dash_x_alone_is_accepted_and_selects_nothing() {
        // The flag suppresses a lookup; it is not a selector, so it must not
        // turn a whole-host run into a filtered one.
        match parse::<String>(vec!["-X".to_string()]).unwrap() {
            Action::Run { selection, .. } => {
                assert!(selection.skip_inet_tables);
                assert!(!selection.inet.enabled, "-X must not imply -i");
                assert!(selection.pids.is_empty());
            }
            other => panic!("unexpected action: {other:?}"),
        }
    }
    #[test]
    fn dash_x_needs_a_directory_argument_and_known_letters() {
        // Both contracts measured against the C, message for message.
        assert_eq!(
            parse::<String>(vec!["-x".into(), "-p".into(), "1".into()]).unwrap_err(),
            "-x must accompany +d or +D"
        );
        // The error is printed where it is found, before the `+d` is
        // examined, and the run still ends (DIVERGENCES 83).
        let d = a_dir();
        let (got, said) = parse_saying(&["-xq", "+d", &d]);
        assert_eq!(got.unwrap_err(), "");
        assert_eq!(said, ["lsof: unknown cross-over option: q"]);
        // A known letter alongside an unknown one still fails, and names the
        // unknown one — the C loops over the value rather than testing it
        // whole, and names each: `-x qz` is two lines.
        let (got, said) = parse_saying(&["-xfz", "+d", &d]);
        assert_eq!(got.unwrap_err(), "");
        assert_eq!(said, ["lsof: unknown cross-over option: z"]);
        assert_eq!(
            parse::<String>(vec!["-x".into(), "qz".into()]).unwrap_err(),
            "unknown cross-over option: q\nlsof: unknown cross-over option: z"
        );
        // `+D` satisfies it too, and the check is order-independent.
        assert!(parse::<String>(vec!["+D".into(), a_dir(), "-x".into()]).is_ok());
    }

    #[test]
    fn dash_x_letters_select_the_two_cross_overs_independently() {
        // Bare -x is XO_ALL; each letter is one half. Measured: `-x f` does
        // NOT follow a symlink (the oracle skipped the link either way), and
        // `-x l` does.
        let flags = |a: &[&str]| match parse(a.iter().map(|s| s.to_string()).collect()).unwrap() {
            Action::Run { selection, .. } => {
                (selection.cross_filesystems, selection.cross_symlinks)
            }
            other => panic!("unexpected action: {other:?}"),
        };
        let d = a_dir();
        assert_eq!(flags(&["-x", "+d", &d]), (true, true), "bare -x is both");
        assert_eq!(flags(&["-xf", "+d", &d]), (true, false));
        assert_eq!(flags(&["-xl", "+d", &d]), (false, true));
        assert_eq!(flags(&["-xfl", "+d", &d]), (true, true));
        assert_eq!(flags(&["+d", &d]), (false, false), "default is neither");
    }
    #[test]
    fn dash_z_takes_an_optional_context_the_way_dash_k_does() {
        let sel = |a: &[&str]| match parse(a.iter().map(|s| s.to_string()).collect()).unwrap() {
            Action::Run { selection, .. } => selection.selinux,
            other => panic!("unexpected action: {other:?}"),
        };
        // Bare -Z is Some(empty): given, with no context filter.
        assert_eq!(sel(&["-Z"]), Some(vec![]));
        // Attached and separate both take the value.
        assert_eq!(sel(&["-Zunconfined_u"]), Some(vec!["unconfined_u".into()]));
        assert_eq!(
            sel(&["-Z", "unconfined_u"]),
            Some(vec!["unconfined_u".into()])
        );
        // A word that opens an option is NOT the value (`main.c`'s rule), so
        // `-Z -p 1` is a bare -Z plus a -p, not a context named "-p".
        assert_eq!(sel(&["-Z", "-p", "1"]), Some(vec![]));
        // Repeats accumulate, as the C's hash of context arguments does.
        assert_eq!(
            sel(&["-Z", "a", "-Z", "b"]),
            Some(vec!["a".into(), "b".into()])
        );
        // Absent stays None — the gate must not fire on a run that never said -Z.
        assert_eq!(sel(&["-p", "1"]), None);
    }

    /// `-L` / `+L [n]`, every spelling measured against the C (DIVERGENCES
    /// 41): the prefix switches the column, only `+` takes a count, and a word
    /// that is not a count is given back.
    #[test]
    fn dash_l_hides_the_nlink_column_and_plus_l_shows_it() {
        let links = |argv: &[&str]| {
            let (cols, sel) = columns(argv).unwrap();
            (cols.nlink, sel.max_links)
        };
        assert_eq!(links(&[]), (false, None), "off by default");
        assert_eq!(links(&["-L"]), (false, None), "-L is the default, OFF");
        assert_eq!(links(&["+L"]), (true, None), "+L alone shows it");
        assert_eq!(links(&["+L1"]), (true, Some(1)));
        assert_eq!(
            links(&["+L", "1"]),
            (true, Some(1)),
            "the count may be the next word"
        );
        assert_eq!(
            links(&["+L", "-a", "-p", "1"]),
            (true, None),
            "an option is not a count"
        );
        assert_eq!(links(&["+L", "--", "/x"]), (true, None));
        assert_eq!(links(&["+L", "99999999999999999999999"]).1, Some(u64::MAX));
        // A count, then more: the letters after the digits are options again,
        // under the same prefix — `+L1a` is `+L1 -a`, and so is `+L 1a`.
        for argv in [&["+L1a"][..], &["+L", "1a"][..]] {
            let (cols, sel) = columns(argv).unwrap();
            assert!(cols.nlink && sel.and_mode, "{argv:?}");
            assert_eq!(sel.max_links, Some(1), "{argv:?}");
            assert!(sel.paths.is_empty(), "{argv:?}");
        }
        // A word that is no count is not consumed: a file name, or letters.
        // ...under the prefix the count came with: `+L 1w` is `+L1 +w`, which
        // restores the warnings `-w` muted, where `-w` would mute them again.
        let (_, sel) = columns(&["-w", "+L", "1w"]).unwrap();
        assert!(
            !sel.suppress_warnings && !sel.omit_unreadable,
            "+L 1w is +L1 +w"
        );
        assert_eq!(sel.max_links, Some(1));
        assert_eq!(columns(&["+L", "foo"]).unwrap().1.paths, vec!["foo"]);
        assert_eq!(columns(&["-L", "foo"]).unwrap().1.paths, vec!["foo"]);
        assert!(
            columns(&["-La", "-p", "1"]).unwrap().1.and_mode,
            "-La is -L -a"
        );
        // Only `+` takes a count, attached or not.
        for argv in [&["-L1"][..], &["-L", "1"][..], &["-L", "1a"][..]] {
            assert_eq!(
                columns(argv).unwrap_err(),
                "no number may follow -L",
                "{argv:?}"
            );
        }
        // A count-less `-L`/`+L` after a count sets it to 0 and keeps the
        // selection: `+L1 -L` selects nothing, it does not select everything.
        assert_eq!(links(&["+L1", "-L"]), (false, Some(0)));
        assert_eq!(links(&["+L1", "+L"]), (true, Some(0)));
        assert_eq!(
            links(&["+L1", "+L2"]),
            (true, Some(2)),
            "the last count wins"
        );
        assert_eq!(links(&["-L", "+L3"]), (true, Some(3)));
    }

    /// The options end where the C's `GetOpt()` ends them (DIVERGENCES 12):
    /// at the first word that opens with neither `-` nor `+`, or is one of
    /// them alone, which is the first name; at `--` and `++`, which are
    /// taken. Every word after is a name, whatever it opens with. Measured
    /// against the C: `lsof FILE -a -p PID` says a status error for each of
    /// the last three and exits 1.
    #[test]
    fn options_end_where_getopt_ends_them() {
        let names = |argv: &[&str]| run(argv).0.paths;
        let (sel, _) = run(&["/f", "-a", "-p", "1"]);
        assert_eq!(sel.paths, ["/f", "-a", "-p", "1"]);
        assert!(!sel.and_mode && sel.pids.is_empty(), "no option read");
        let (sel, _) = run(&["-p", "1", "f", "-t", "--", "-x"]);
        assert_eq!(sel.pids, [1]);
        assert_eq!(sel.paths, ["f", "-t", "--", "-x"], "`--` a name");
        assert!(!sel.terse);
        // `--` and `++` are taken, and nothing after them is an option.
        for stop in ["--", "++"] {
            assert_eq!(names(&[stop, "-p", "1"]), ["-p", "1"], "{stop}");
            let (sel, _) = run(&["-p", "1", stop]);
            assert!(sel.paths.is_empty(), "{stop} taken");
            assert_eq!(sel.pids, [1], "{stop}");
            assert_eq!(names(&[stop, stop]), [stop], "{stop} {stop}");
        }
        assert_eq!(names(&["++", "--"]), ["--"]);
        // `-` and `+` alone, and an empty word, are the first name.
        for first in ["-", "+", ""] {
            let (sel, _) = run(&[first, "-t"]);
            assert_eq!(sel.paths, [first, "-t"], "{first:?}");
            assert!(!sel.terse, "{first:?}");
        }
        // A word of two letters or more under a prefix is an option word.
        let (sel, _) = run(&["-t", "+w", "f"]);
        assert!(sel.terse);
        assert_eq!(sel.paths, ["f"]);
        // A whole next word an option gives back is read where a word
        // starts: `-o x` is `-o`, and `x` the first name.
        let (sel, _) = run(&["-o", "x", "-t"]);
        assert_eq!(sel.paths, ["x", "-t"]);
        assert!(!sel.terse);
        // `+c x` gives `x` back too: it ends the options, so `-W` after it
        // is a name, and `+c`'s own error is the only one (the C's usage).
        assert_eq!(
            error_lines(parse_on_host(&["+c", "x", "-W"], false)),
            ["+c not followed by width number"]
        );
    }

    /// `--etw`, `--unicode` and `--ascii` are lsof-rs's own on Windows alone,
    /// and only where the C would read an option word; elsewhere each is
    /// letters, as the C reads it (measured: `--etw f` is `illegal option
    /// character: -` and `-e not followed by a file system path: "tw"`).
    #[test]
    fn long_options_are_windows_words_where_an_option_stands() {
        // A word offered to a letter whose rule carries a `:`, at its word's
        // end, and given back.
        assert!(offered_word(Some((0, 'L', true)), 1));
        assert!(!offered_word(Some((0, 'L', false)), 1), "not at the end");
        assert!(!offered_word(Some((0, 'L', true)), 2), "not the next word");
        assert!(!offered_word(Some((0, 't', true)), 1), "no value");
        assert!(!offered_word(None, 0));
        assert!(!offered_word(Some((usize::MAX, 'L', true)), 0));
        for c in "cDdefFgiKLmoprsSTuxZ".chars() {
            assert!(offered_word(Some((3, c, true)), 4), "{c}");
        }
        for c in "aAbChHjJkklMnNOPQRtUvVwXz?".chars() {
            assert!(!offered_word(Some((3, c, true)), 4), "{c}");
        }
        let names = |argv: &[&str]| run(argv).0.paths;
        // Wherever a path stands, each is a path everywhere.
        for long in ["--etw", "--unicode", "--ascii"] {
            assert_eq!(names(&["f", long]), ["f", long], "{long}");
            assert_eq!(names(&["--", long]), [long], "{long}");
            assert_eq!(names(&["-o", "x", long]), ["x", long], "{long}");
        }
        assert!(reads_long_option(false, None, 0));
        assert!(!reads_long_option(true, None, 0), "a resumed word");
        assert!(
            !reads_long_option(false, Some((0, 'o', true)), 1),
            "given back"
        );
        assert!(reads_long_option(false, Some((0, 'o', false)), 1));
        // The Windows parse, read here on any platform.
        let windows = |on: bool| LONG_OPTIONS.with(|l| l.set(on));
        let was = LONG_OPTIONS.with(std::cell::Cell::get);
        windows(true);
        {
            let etw = |argv: &[&str]| {
                matches!(
                    parse(argv.iter().map(|s| s.to_string()).collect()),
                    Ok(Action::Run { selection, .. }) if selection.use_etw
                )
            };
            assert!(etw(&["--etw", "f"]));
            assert!(etw(&["-cfoo", "--etw"]), "-c took its value attached");
            assert!(etw(&["-t", "--etw"]));
            assert!(!etw(&["-L", "--etw", "f"]), "given back whole");
            assert!(!etw(&["-o", "3-etw"]), "inside a resumed word");
            assert!(!etw(&["f", "--etw"]), "after a path");
            assert!(!etw(&["--", "--etw"]), "after --");
            let (sel, _) = run(&["--etw", "--unicode", "f"]);
            assert!(sel.use_etw && sel.unicode_output);
            assert_eq!(sel.paths, ["f"]);
            let (sel, _) = run(&["--unicode", "--ascii"]);
            assert!(!sel.unicode_output, "the last decides");
            let (sel, _) = run(&["f", "--etw", "--unicode"]);
            assert!(!sel.use_etw && !sel.unicode_output, "after a path");
            let (sel, _) = run(&["--", "--unicode"]);
            assert!(!sel.unicode_output, "after --");
            let (sel, _) = run(&["-t", "--unicode", "-a", "-p", "1"]);
            assert!(sel.unicode_output && sel.and_mode, "an option word");
        }
        windows(was);
        if cfg!(target_os = "linux") && !was {
            let err = |argv: &[&str]| error_lines(parse_on_host(argv, false));
            let dash = || "illegal option character: -".to_string();
            for prefix in [&[][..], &["-L"], &["-o"], &["-T"]] {
                let argv = |long: &'static str| [prefix, &[long, "f"]].concat();
                let (got, said) = parse_saying(&argv("--etw"));
                assert_eq!(said, [format!("lsof: {}", dash())], "{prefix:?}");
                assert_eq!(
                    error_lines(got),
                    ["-e not followed by a file system path: \"tw\"".to_string()]
                );
                assert_eq!(
                    err(&argv("--unicode")),
                    [dash(), "can't get UID for nicode".to_string()]
                );
                assert_eq!(
                    err(&argv("--ascii")),
                    [dash(), "unknown -s protocol: \"cii\"".to_string()]
                );
            }
        }
    }

    /// A `+` word is a cluster, as a `-` word is, and a letter the C reads the
    /// same under either prefix means the same thing (`+wa` is `+w -a`).
    /// lsof-rs had read one letter per `+` word and dropped the rest.
    #[test]
    fn a_plus_word_is_a_cluster_of_options() {
        let (_, sel) = columns(&["+wa", "-p", "1"]).unwrap();
        assert!(sel.and_mode && !sel.suppress_warnings && !sel.omit_unreadable);
        let (_, sel) = columns(&["-w", "+aw", "-p", "1"]).unwrap();
        assert!(sel.and_mode && !sel.suppress_warnings, "+aw is -a +w");
        let (_, sel) = columns(&["+Ea", "-p", "1"]).unwrap();
        assert_eq!(sel.endpoints, Some(EndpointMode::Files));
        assert!(sel.and_mode);
        assert_eq!(columns(&["+p", "1"]).unwrap().1.pids, vec![1]);
        // `+E` then `-E` keeps the wider mode (the C's `FeptE` only grows).
        assert_eq!(
            columns(&["+E", "-E"]).unwrap().1.endpoints,
            Some(EndpointMode::Files)
        );
        // `+n`, `+P`, `+r` and `+m` are the C's (DIVERGENCES 152-154): read
        // under their `+` meanings, never as the `-` ones.
        let (_, sel) = columns(&["-n", "-P", "+nP", "-p", "1"]).unwrap();
        assert!(!sel.no_host_resolve && !sel.no_port_resolve);
        assert!(repeat(&["+r"]).until_idle);
        #[cfg(target_os = "linux")]
        {
            // `+m`'s value is never read as letters (`+mfoo` is not
            // `-f -o -o`): it is the supplement's file.
            let (_, sel) = columns(&["+mfoo", "-p", "1"]).unwrap();
            assert_eq!(
                sel.mount_supplement,
                lsof_core::MountSupplement::File("foo".into())
            );
        }
        for (o, want) in [
            ("+J", "+J is not supported"),
            ("+aq", "illegal option character: q"),
        ] {
            assert_eq!(columns(&[o]).unwrap_err(), want, "{o}");
        }
        // `+` alone is no option word: the C's options end there, and it is
        // the first name (DIVERGENCES 12).
        assert_eq!(run(&["+", "-p", "1"]).0.paths, ["+", "-p", "1"]);
        assert_eq!(columns(&["-q"]).unwrap_err(), "illegal option character: q");
    }

    /// `-F [f]` (DIVERGENCES 43): the list may be the next word, only the C's
    /// letters are fields, `?` lists them, and every `-F` adds to one choice.
    #[test]
    fn dash_f_takes_its_list_as_the_next_word_and_accumulates() {
        let fields = |argv: &[&str]| run(argv).1;
        let only = |nul: bool, letters: Option<&str>| Format::Fields {
            nul,
            only: letters.map(|l| l.chars().collect()),
        };
        assert_eq!(fields(&["-F", "pL"]), only(false, Some("pL")));
        assert!(run(&["-F", "pL"]).0.paths.is_empty(), "not a file name");
        assert_eq!(
            fields(&["-F", "0"]),
            only(true, None),
            "`0` alone is the default set"
        );
        assert_eq!(
            fields(&["-F", "-a", "-p", "1"]),
            only(false, None),
            "an option is not a list"
        );
        assert!(run(&["-F", "-a", "-p", "1"]).0.and_mode);
        assert_eq!(
            fields(&["-F00"]),
            only(true, Some("")),
            "NUL, and `p` alone"
        );
        assert_eq!(fields(&["-F0p"]), only(true, Some("p")));
        // Accumulated, as `FieldSel[].st` is.
        assert_eq!(fields(&["-Fn", "-Fp"]), only(false, Some("np")));
        assert_eq!(fields(&["-F", "-Fn"]), only(false, None));
        assert_eq!(fields(&["-Fn", "-F"]), only(false, None));
        assert_eq!(fields(&["-F0", "-Fn"]), only(true, None));
        assert_eq!(fields(&["-Fn", "-F0"]), only(true, None));
        assert!(
            matches!(fields(&["-Fn", "-J"]), Format::Json(JsonFormat { only: Some(ref l), .. }) if *l == ['n']),
            "-F selects JSON's fields"
        );
        // `?` lists the letters, attached or not, and nothing else happens.
        for argv in [&["-F?"][..], &["-F", "?"][..], &["-F", "?", "-p", "1"][..]] {
            assert!(
                matches!(
                    parse(argv.iter().map(|s| s.to_string()).collect()),
                    Ok(Action::Report(Reports::FIELD_HELP))
                ),
                "{argv:?}"
            );
        }
        // Each letter the C's table lacks is its error, named in order, and
        // the parse reads on (DIVERGENCES 83, measured).
        for (argv, want) in [
            (&["-Fpx"][..], "unknown field: x"),
            (&["-F", "/tmp"][..], "unknown field: /"),
            (
                &["-F", "p677"][..],
                "unknown field: 6\nlsof: unknown field: 7\nlsof: unknown field: 7",
            ),
            (&["-Fp?"][..], "unknown field: ?"),
            (
                &["-F", "q", "-t"][..],
                "unknown field: q\nlsof: -F and -t are mutually exclusive",
            ),
            (
                &["-F", "oq", "-s"][..],
                "unknown field: q\nlsof: -o and -s are mutually exclusive",
            ),
        ] {
            assert_eq!(
                parse(argv.iter().map(|s| s.to_string()).collect()).unwrap_err(),
                want
            );
        }
        // `r` is outside the default set (DIVERGENCES 47): `-F -Fr` is the set
        // spelt out with `r` added, in either order, and `-Fr` is `r` alone.
        let with_r = |argv: &[&str]| match run(argv).1 {
            Format::Fields { only: Some(l), .. } => l,
            other => panic!("{argv:?}: {other:?}"),
        };
        for argv in [&["-F", "-Fr"][..], &["-Fr", "-F"][..]] {
            let l = with_r(argv);
            assert!(
                l.contains(&'r') && l.contains(&'n') && l.contains(&'D'),
                "{argv:?}: {l:?}"
            );
            assert!(!l.contains(&'Z') && !l.contains(&'z'), "{argv:?}: {l:?}");
        }
        assert_eq!(with_r(&["-Fr"]), vec!['r']);
        assert_eq!(
            fields(&["-F", "-Fk"]),
            only(false, None),
            "k is a default letter"
        );
        // Every letter the C accepts is accepted, including the ones that
        // print nothing here.
        assert!(parse::<String>(vec!["-F0CDFGKLMNPRSTZacdfgiklmnoprstuz".into()]).is_ok());
        // `T`'s side effect belongs to the `-F` that names it: a later `-Fn`
        // must not widen a `-T q` back to the state as well.
        let tcp = |argv: &[&str]| {
            let t = run(argv).0.tcp_info_opt.unwrap();
            (t.state, t.queue)
        };
        assert_eq!(tcp(&["-F"]), (true, true));
        assert_eq!(tcp(&["-F", "-Tq"]), (false, true));
        assert_eq!(tcp(&["-Tq", "-F"]), (true, true));
        assert_eq!(tcp(&["-FT", "-Tq", "-Fn"]), (false, true));
        assert!(run(&["-Fn"]).0.tcp_info_opt.is_none());
    }

    /// `-r [t]`: the delay may be the next word, only its leading digits are
    /// the delay, and what follows them is given back — `lsof -r 2` had looked
    /// for a file called `2`.
    #[test]
    fn dash_r_takes_its_delay_as_the_next_word() {
        assert_eq!(repeat(&["-r", "2"]).delay, 2);
        assert!(paths(&["-r", "2"]).is_empty());
        assert_eq!(repeat(&["-r", "-p", "1"]).delay, 15);
        assert_eq!(repeat(&["-r", "abc"]).delay, 15);
        assert_eq!(
            paths(&["-r", "abc"]),
            vec!["abc"],
            "no digits: not consumed"
        );
        for argv in [&["-r2a", "-p", "1"][..], &["-r", "2a", "-p", "1"][..]] {
            let (_, sel) = columns(argv).unwrap();
            assert!(sel.and_mode, "{argv:?} is -r2 -a");
            assert_eq!(repeat(argv).delay, 2, "{argv:?}");
        }
        // The C's count and marker suffixes are read (DIVERGENCES 152; the
        // grammar is `repeat_reads_a_delay_a_count_and_a_marker_as_the_c_does`'s).
        assert_eq!(repeat(&["-r5c3"]).count, 3);
        assert_eq!(repeat(&["-r", "5m%T"]).marker.as_deref(), Some(&b"%T"[..]));
        assert_eq!(repeat(&["-r", "c3"]).count, 3);
    }

    /// `-x [fl]` and `-f`/`+f`: a value may be the next word, and one that
    /// opens an option is not one — so `-x /tmp` and `-f /dev/null` are the
    /// C's errors, not a bare switch and a file name.
    #[test]
    fn dash_x_and_dash_f_take_their_value_as_the_next_word() {
        let xover = |argv: &[&str]| {
            let (_, sel) = columns(argv).unwrap();
            (sel.cross_filesystems, sel.cross_symlinks)
        };
        let d = a_dir();
        assert_eq!(xover(&["+d", &d, "-x", "f"]), (true, false));
        assert_eq!(xover(&["+d", &d, "-x", "l"]), (false, true));
        assert_eq!(xover(&["-x", "+d", &d]), (true, true));
        // Each letter of the value its error, as the C names each (measured).
        let each = |kind: &str, letters: &str| {
            letters
                .chars()
                .map(|c| format!("{kind}{c}"))
                .collect::<Vec<_>>()
                .join("\nlsof: ")
        };
        assert_eq!(
            columns(&["+d", &d, "-x", "/tmp"]).unwrap_err(),
            each("unknown cross-over option: ", "/tmp")
        );
        // FreeBSD's C has the letter `n` (and `c` and `f`), so there
        // `/dev/null`'s `n` is no error: measured on 14.5, the eight lines.
        let no_letter = if has_file_struct() {
            "/dev/ull"
        } else {
            "/dev/null"
        };
        assert_eq!(
            columns(&["-f", "/dev/null"]).unwrap_err(),
            each("unknown file struct option: ", no_letter)
        );
        assert_eq!(
            columns(&["+f", "/dev/null"]).unwrap_err(),
            each("unknown file struct option: ", no_letter)
        );
        // `g` is the C's file-flags letter (DIVERGENCES 46): `-f g` hides the
        // flags, which is the default, and leaves the path arguments alone.
        // Where no flags are recorded it is a letter the platform lacks. The
        // platform is named, not `HAS_FILE_FLAGS`, so a wrong constant fails.
        if cfg!(any(target_os = "linux", target_os = "freebsd")) {
            let (cols, sel) = columns(&["-f", "g"]).unwrap();
            assert_eq!(cols.file_flags, FileFlags::Off);
            assert_eq!(sel.filesystem_args, FilesystemArgs::default());
        } else {
            assert_eq!(
                columns(&["-f", "g"]).unwrap_err(),
                "unknown file struct option: g"
            );
        }
        let (_, sel) = columns(&["-f", "--", "/dev/null"]).unwrap();
        assert_eq!(sel.filesystem_args, FilesystemArgs::NeverFilesystem);
        assert_eq!(sel.paths, vec!["/dev/null"]);
        let (_, sel) = columns(&["+f", "--", "/dev/null"]).unwrap();
        assert_eq!(sel.filesystem_args, FilesystemArgs::AlwaysFilesystem);
    }

    /// `-f`/`+f` with `g` or `G`, and `-F`, in argument order, as the C reads
    /// them (DIVERGENCES 46): `+` shows the flags and `-` hides them, the last
    /// of `g` and `G` chooses names or hex, and `-F` shows them in hex when it
    /// selects `G`. Every pair measured.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_file_flags_are_shown_as_the_last_option_says() {
        let flags = |argv: &[&str]| columns(argv).unwrap().0.file_flags;
        assert_eq!(flags(&[]), FileFlags::Off);
        assert_eq!(flags(&["+fg"]), FileFlags::Names);
        assert_eq!(flags(&["+f", "g"]), FileFlags::Names, "the next word");
        assert_eq!(flags(&["+fG"]), FileFlags::Hex);
        assert_eq!(flags(&["+fgG"]), FileFlags::Hex, "the last letter decides");
        assert_eq!(flags(&["+fGg"]), FileFlags::Names);
        assert_eq!(flags(&["+fg", "-fg"]), FileFlags::Off);
        assert_eq!(flags(&["-fG", "+fg"]), FileFlags::Names);
        assert_eq!(flags(&["-F"]), FileFlags::Hex);
        assert_eq!(flags(&["-FG"]), FileFlags::Hex);
        assert_eq!(flags(&["-Fn"]), FileFlags::Off, "no G, no flags");
        assert_eq!(flags(&["-F", "+fg"]), FileFlags::Names);
        assert_eq!(flags(&["+fg", "-F"]), FileFlags::Hex);
        assert_eq!(flags(&["-F", "-fG"]), FileFlags::Off);
        assert_eq!(flags(&["-F", "+fG"]), FileFlags::Hex);
        // A bare `-f`/`+f` is the path-argument switch and leaves the flags be.
        let (cols, sel) = columns(&["+fg", "-f"]).unwrap();
        assert_eq!(cols.file_flags, FileFlags::Names);
        assert_eq!(sel.filesystem_args, FilesystemArgs::NeverFilesystem);
        let (_, sel) = columns(&["+fg"]).unwrap();
        assert_eq!(sel.filesystem_args, FilesystemArgs::default());
        // Linux compiles the other file-structure letters out.
        for (argv, want) in [
            (&["+fgx"][..], "unknown file struct option: x"),
            (&["+fc"][..], "unknown file struct option: c"),
            (&["-fn"][..], "unknown file struct option: n"),
        ] {
            assert_eq!(columns(argv).unwrap_err(), want, "{argv:?}");
        }
    }

    /// FreeBSD's other file-structure letters, `c`, `f` and `n` and their
    /// capitals, as its C reads them (`main.c:412-458`): `+` shows, `-`
    /// hides, in argument order; `-F` sets the bit its letter names, and a
    /// bare `-F` all of them (DIVERGENCES 142).
    #[test]
    fn the_file_structure_values_are_shown_as_the_last_option_says() {
        // Elsewhere the letters are an error ...
        if !cfg!(target_os = "freebsd") {
            assert_eq!(
                columns(&["+fc"]).unwrap_err(),
                "unknown file struct option: c"
            );
        }
        // ... and FreeBSD's parse is read here as it is there.
        FILE_STRUCT_LETTERS.with(|on| on.set(true));
        let fsv = |argv: &[&str]| columns(argv).unwrap().0.file_struct;
        let v = |addr, count, node| FsValues { addr, count, node };
        assert_eq!(fsv(&[]), v(false, false, false));
        assert_eq!(fsv(&["+fc"]), v(false, true, false));
        assert_eq!(fsv(&["+fFCN"]), v(true, true, true));
        assert_eq!(fsv(&["+f", "fn"]), v(true, false, true), "the next word");
        assert_eq!(fsv(&["+fcfn", "-ff"]), v(false, true, true));
        assert_eq!(fsv(&["-F"]), v(true, true, true));
        assert_eq!(fsv(&["-FC"]), v(false, true, false));
        assert_eq!(fsv(&["-F", "-fc"]), v(true, false, true));
        // The flags, where the platform records them (not Windows).
        if cfg!(any(target_os = "linux", target_os = "freebsd")) {
            let (cols, sel) = columns(&["+fg"]).unwrap();
            assert_eq!(cols.file_flags, FileFlags::Names);
            assert!(sel.file_struct, "the backend is asked for the flags");
        }
        assert!(columns(&["+fc"]).unwrap().1.file_struct, "and for these");
        assert!(columns(&["-FN"]).unwrap().1.file_struct);
        assert!(!columns(&["-Fp"]).unwrap().1.file_struct);
        assert!(!columns(&[]).unwrap().1.file_struct);
        assert_eq!(
            columns(&["+fx"]).unwrap_err(),
            "unknown file struct option: x"
        );
    }

    /// Where the C cannot tell a file's offset it takes two steps
    /// (`dproc.c:657-664`, then `main.c:1279-1286`; DIVERGENCES 177): `-o`
    /// is disregarded and sizes are shown, with a warning where offsets
    /// were asked for; and every `+f` selection is dropped, with a warning
    /// where a `+f` gave one. Neither is said under `-w` or `-t`. Each rule
    /// measured on the C with no `/proc`.
    #[test]
    fn where_no_offset_can_be_told_dash_o_and_plus_f_are_disregarded() {
        let cols = |argv: &[&str]| columns(argv).unwrap().0;
        // What asks for offsets: `-o`, and `-F` with an `o`. Not `-o` with
        // digits, which is a width, nor a bare `-F`.
        for (argv, asked) in [
            (&["-o"][..], true),
            (&["-o", "-o", "10"], true),
            (&["-F", "o"], true),
            (&["-F", "pfo"], true),
            (&["-o", "10"], false),
            (&["-F"], false),
            (&["-F", "pf"], false),
            (&[], false),
        ] {
            let mut c = cols(argv);
            assert_eq!(c.offset || c.fields_offset, asked, "{argv:?}");
            assert_eq!(c.disregard_offset(true), asked, "{argv:?}");
            // `Foffset = 0; Fsize = 1`, whatever was asked.
            assert!(!c.offset && !c.fields_offset && c.size, "{argv:?}");
            // `-w` or `-t`: nothing is said, and the same is done.
            let mut c = cols(argv);
            assert!(!c.disregard_offset(false), "{argv:?}");
            assert!(!c.offset && !c.fields_offset && c.size, "{argv:?}");
        }
        // Each of the two that asks is enough by itself.
        let asks = |offset, fields_offset| Columns {
            offset,
            fields_offset,
            ..Columns::default()
        };
        assert!(asks(true, false).disregard_offset(true));
        assert!(asks(false, true).disregard_offset(true));
        assert!(!asks(false, false).disregard_offset(true));
        // The flags: said where a selection is still set, a `+f` gave one at
        // some point (the C's `FsvByf`, which `-f` does not clear and `-F`
        // does not set) and warnings are on; dropped in every case.
        let by_f = |flags_by_f| Columns {
            flags_by_f,
            file_flags: FileFlags::Names,
            file_struct: FsValues {
                addr: true,
                count: true,
                node: true,
            },
            ..Columns::default()
        };
        for (flags_by_f, selected, warns) in [
            (true, true, true),
            (false, true, true),
            (true, false, true),
            (true, true, false),
            (false, false, false),
        ] {
            let mut c = by_f(flags_by_f);
            assert_eq!(
                c.disregard_flags(selected, warns),
                flags_by_f && selected && warns,
                "{flags_by_f} {selected} {warns}"
            );
            assert_eq!(
                (c.file_flags, c.file_struct),
                (FileFlags::Off, FsValues::default())
            );
        }
        // As the options set them, where the platform records the flags.
        if cfg!(any(target_os = "linux", target_os = "freebsd")) {
            for (argv, by_f, selected) in [
                (&["+f", "g"][..], true, true),
                (&["+f", "G"], true, true),
                (&["+fg", "-fg"], true, false),
                (&["-fg"], false, false),
                (&["-F", "G"], false, true),
                (&["-F"], false, true),
                (&["-fg", "-F", "G"], false, true),
                (&["+fg", "-fg", "-F", "G"], true, true),
                (&[], false, false),
            ] {
                let (mut c, sel) = columns(argv).unwrap();
                assert_eq!(c.flags_by_f, by_f, "{argv:?}");
                assert_eq!(sel.file_struct, selected, "{argv:?}");
                assert_eq!(
                    c.disregard_flags(sel.file_struct, true),
                    by_f && selected,
                    "{argv:?}"
                );
            }
        }
        assert_eq!(NO_OFFSET, "WARNING: can't report offset; disregarding -o.");
        assert_eq!(
            NO_FILE_FLAGS,
            "WARNING: can't report file flags; disregarding +f."
        );
    }

    /// `run` with the options read as FreeBSD's C reads them
    /// ([`freebsd_options`]), on any host.
    fn as_freebsd<T>(run: impl FnOnce() -> T) -> T {
        FREEBSD_OPTIONS.with(|on| on.set(true));
        let out = run();
        FREEBSD_OPTIONS.with(|on| on.set(false));
        out
    }

    /// A `-D` value as the C's `ctrl_dcache()` reads it, each line and each
    /// acceptance measured against the C on FreeBSD 14.5 (DIVERGENCES 148).
    #[test]
    fn a_device_cache_value_is_read_as_ctrl_dcache_reads_it() {
        use DeviceCache::{Build, Ignore, Read, Report, Update};
        for (value, want) in [
            (&b"?"[..], Report),
            (b"i", Ignore),
            (b"I", Ignore),
            (b"b", Build),
            (b"B", Build),
            (b"b/tmp/built", Build),
            (b"r", Read),
            (b"R", Read),
            (b"r/tmp/nosuch", Read),
            (b"r\t /tmp/x y", Read),
            (b"r/\xff", Read),
            (b"u", Update),
            (b"U", Update),
            (b"u/tmp/upd", Update),
        ] {
            assert_eq!(device_cache(Some(value)), Ok(want), "{value:?}");
        }
        for (value, line) in [
            (None, "no device cache option control string"),
            (Some(&b"??"[..]), "nothing should follow -D?"),
            (Some(b"?x"), "nothing should follow -D?"),
            (Some(b""), "unknown -D option: "),
            (Some(b"x"), "unknown -D option: x"),
            (Some(b"ix"), "unknown -D option: ix"),
            (Some(b"i "), "unknown -D option: i "),
            (Some(b"-p"), "unknown -D option: -p"),
            (Some(b"\xff"), "unknown -D option: \\xff"),
            (Some(b"x\x1b[2J"), "unknown -D option: x^[[2J"),
        ] {
            assert_eq!(device_cache(value), Err(line.to_string()), "{value:?}");
        }
    }

    /// FreeBSD's `-D` through the parser: the value is the rest of the word
    /// or the next word whatever it opens with, `--` aside; `i`, `b`, `r`
    /// and `u` change nothing of the run; `?` is a report that ends it; and
    /// each refusal is the C's line, read on after (all measured on 14.5).
    /// Elsewhere `-D` is the Linux C's `unsupported option: -D`.
    #[test]
    #[cfg(unix)]
    fn freebsds_dash_d_is_parsed_and_changes_nothing() {
        use std::os::unix::ffi::OsStringExt;
        let os = |b: &[u8]| OsString::from_vec(b.to_vec());
        assert_eq!(
            columns(&["-D", "i"]).unwrap_err(),
            "unsupported option: -D",
            "not FreeBSD's options"
        );
        as_freebsd(|| {
            // The run as its `Debug` text: every field of the selection
            // and of the columns.
            let shape = |argv: &[&str]| format!("{:?}", columns(argv).unwrap());
            let plain = shape(&["-a", "-p", "1"]);
            for argv in [
                &["-D", "i", "-a", "-p", "1"][..],
                &["-Di", "-a", "-p", "1"],
                &["-aDi", "-p", "1"],
                &["-a", "-p", "1", "-D", "I"],
                &["-D", "r", "-a", "-p", "1"],
                &["-D", "r\t /tmp/x y", "-a", "-p", "1"],
                &["-Dr/tmp/nosuch", "-a", "-p", "1"],
                &["-D", "b", "-a", "-p", "1"],
                &["-D", "b/tmp/built", "-a", "-p", "1"],
                &["-D", "u", "-a", "-p", "1"],
                &["-D", "U", "-D", "i", "-a", "-p", "1"],
            ] {
                assert_eq!(shape(argv), plain, "{argv:?}");
            }
            // `+D` is still the directory tree.
            assert_eq!(
                columns(&["+D"]).unwrap_err(),
                "+d not followed by a directory path"
            );
            for (argv, line) in [
                (&["-D"][..], "no device cache option control string"),
                (&["-D", "--"], "no device cache option control string"),
                (&["-D", "--", "-W"], "no device cache option control string"),
                (&["-D", "-p", "1"], "unknown -D option: -p"),
                (&["-D", "x", "-p", "1"], "unknown -D option: x"),
                (&["-D", "ix"], "unknown -D option: ix"),
                (&["-D", ""], "unknown -D option: "),
                (&["-D", "??"], "nothing should follow -D?"),
                (
                    &["-D", "x", "-W"],
                    "unknown -D option: x\nlsof: illegal option character: W",
                ),
            ] {
                assert_eq!(columns(argv).unwrap_err(), line, "{argv:?}");
            }
            // A value that is not UTF-8 is a value like any other.
            for argv in [vec![os(b"-D"), os(b"\xff")], vec![os(b"-D\xff")]] {
                let (got, _) = parse_reporting(
                    argv.clone(),
                    &SafeFs::in_process(),
                    &no_mounts,
                    &HostChecks::DEFERRED,
                );
                let e = got.unwrap_err();
                assert!(!e.is_fatal(), "{argv:?}");
                assert_eq!(e.to_string(), "unknown -D option: \\xff", "{argv:?}");
            }
            let (got, _) = parse_reporting(
                vec![os(b"-Dr/\xff"), os(b"-p"), os(b"1")],
                &SafeFs::in_process(),
                &no_mounts,
                &HostChecks::DEFERRED,
            );
            assert!(matches!(got, Ok(Action::Run { .. })), "a path is bytes");
            // `-D ?`: the report, and nothing listed, whatever else was
            // asked; after an error it is recorded and the error stands.
            let reported = |argv: &[&str]| {
                parse_reporting(
                    argv.iter().map(|s| s.to_string()).collect(),
                    &SafeFs::in_process(),
                    &no_mounts,
                    &HostChecks::DEFERRED,
                )
            };
            let dc = Reports {
                device_cache: true,
                ..Reports::default()
            };
            assert!(dc.any());
            for argv in [&["-D", "?"][..], &["-D?"], &["-D", "?", "-p", "1"]] {
                let (got, reports) = reported(argv);
                assert!(matches!(got, Ok(Action::Report(r)) if r == dc), "{argv:?}");
                assert_eq!(reports, dc, "{argv:?}");
            }
            let (got, reports) = reported(&["-D", "?", "-h", "-v"]);
            let all = Reports {
                help: true,
                version: true,
                ..dc
            };
            assert!(matches!(got, Ok(Action::Report(r)) if r == all));
            assert_eq!(reports, all);
            let (got, reports) = reported(&["-D", "?", "-W"]);
            assert_eq!(got.unwrap_err().to_string(), "illegal option character: W");
            assert_eq!(reports, dc);
        });
        assert_eq!(
            DEVICE_CACHE_REPORT,
            "Device cache file read-only paths:\n    none\nDevice cache file write paths:\n    none\n"
        );
    }

    /// FreeBSD's C has no `-e`, `-E`, `-X` or `-Z` (each `illegal option
    /// character`, the word after it a name, and the letters after it read
    /// on), has `+M` and `-M`, which change nothing here, and no `UDP:`
    /// protocol for `-s`: each measured on 14.5 (DIVERGENCES 183).
    #[test]
    fn freebsds_option_letters_are_its_cs() {
        let ill = |c: &str| format!("illegal option character: {c}");
        // Elsewhere each is the option it was.
        assert!(columns(&["-X", "-p", "1"]).unwrap().1.skip_inet_tables);
        assert!(columns(&["-E", "-p", "1"]).unwrap().1.endpoints.is_some());
        assert_eq!(columns(&["-M"]).unwrap_err(), ill("M"));
        assert_eq!(
            columns(&["-sUDP:"]).unwrap_err(),
            "no UDP state names in: UDP:"
        );
        as_freebsd(|| {
            for (argv, line) in [
                (&["-e", "/tmp"][..], ill("e")),
                (&["+e", "/tmp"], ill("e")),
                (&["-E"], ill("E")),
                (&["+E"], ill("E")),
                (&["-X"], ill("X")),
                (&["-Z"], ill("Z")),
                (&["-Z", "x"], ill("Z")),
                (&["-aE", "-p", "1"], ill("E")),
                (
                    &["-Xe", "/tmp"],
                    format!("{}\nlsof: {}", ill("X"), ill("e")),
                ),
                (&["-sUDP:"], "unknown -s protocol: \"UDP:\"".to_string()),
                (
                    &["-s", "UDP:Idle"],
                    "unknown -s protocol: \"UDP:Idle\"".to_string(),
                ),
                (&["-sudp:^x"], "unknown -s protocol: \"udp:^x\"".to_string()),
                (&["-sTCP:"], "no TCP state names in: TCP:".to_string()),
            ] {
                assert_eq!(columns(argv).unwrap_err(), line, "{argv:?}");
            }
            // `-Z` takes no word there: the letter after it is read on.
            assert_eq!(
                columns(&["-ZW"]).unwrap_err(),
                format!("{}\nlsof: {}", ill("Z"), ill("W"))
            );
            // `-M` and `+M`, alone or among other letters: read, no effect.
            let shape = |argv: &[&str]| format!("{:?}", columns(argv).unwrap());
            let plain = shape(&["-a", "-p", "1"]);
            for argv in [
                &["-M", "-a", "-p", "1"][..],
                &["+M", "-a", "-p", "1"],
                &["-aM", "-p", "1"],
                &["-Ma", "-p", "1"],
            ] {
                assert_eq!(shape(argv), plain, "{argv:?}");
            }
            // TCP states are read as ever.
            assert!(columns(&["-sTCP:LISTEN"]).unwrap().1.state_filter.is_some());
        });
    }

    /// Where the backend records no flags (Windows), `g` and `G` are refused
    /// under either prefix, as a C dialect without them refuses them: asking
    /// for the flags is an error, not a FILE-FLAG column of blanks. A bare
    /// `-f`/`+f` is still the path-argument switch.
    #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
    #[test]
    fn the_file_flags_letters_are_refused_where_none_are_recorded() {
        for (argv, want) in [
            (&["+fg"][..], "unknown file struct option: g"),
            (&["+f", "G"][..], "unknown file struct option: G"),
            (&["-fg"][..], "unknown file struct option: g"),
        ] {
            assert_eq!(columns(argv).unwrap_err(), want, "{argv:?}");
        }
        let (cols, sel) = columns(&["+f", "--", "x"]).unwrap();
        assert_eq!(cols.file_flags, FileFlags::Off);
        assert_eq!(sel.filesystem_args, FilesystemArgs::AlwaysFilesystem);
    }

    /// Parse over the in-process layer with `table` for the host's mount
    /// table, and hand back what the parse printed, each table read as a
    /// line naming the `-e`/`+e` list and options it was read under, and the
    /// lines the table itself says (`say`).
    fn parse_over(
        argv: &[&str],
        table: &[&str],
        say: &[&str],
    ) -> (Result<Action, String>, Vec<String>) {
        let said = std::cell::RefCell::new(Vec::new());
        let sink = |l: &str| said.borrow_mut().push(l.to_string());
        let fs = SafeFs::new(&lsof_core::InProcess, &sink);
        let reader = |req: &MountRequest, fs: &SafeFs| {
            let exempt: Vec<String> = req
                .exempt
                .iter()
                .map(|e| {
                    format!(
                        "{}{}",
                        if e.plus { '+' } else { '-' },
                        e.path.to_string_lossy()
                    )
                })
                .collect();
            fs.tell(&format!(
                "READ exempt={exempt:?} warn={} avoid={}",
                fs.warns(),
                fs.blocking().avoid
            ));
            for l in say {
                if fs.warns() {
                    fs.tell(l);
                }
            }
            MountTable {
                entries: table
                    .iter()
                    .map(|d| lsof_core::MountEntry {
                        dir: (*d).into(),
                        device: Some(1),
                        source_resolved: Some("src".into()),
                        source_is_block: false,
                        fsname: "src".into(),
                        kind: lsof_core::MountKind::Regular,
                        supplied: false,
                    })
                    .collect(),
                ..MountTable::default()
            }
        };
        let got = parse_with(argv.iter().map(|s| s.to_string()).collect(), &fs, &reader);
        (got, said.into_inner())
    }

    /// An `-e`/`+e` path's mount, found where the C sets `ep->mp`, gives its
    /// files the device the supplement gave it (`isefsys()`: `ds` of
    /// `SB_DEV` alone), and none where the table `stat`ed it, as when it was
    /// read at a `+d` before the `-e` (row 130) or the file had no line.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_exempt_path_takes_the_device_the_supplement_gave_its_mount() {
        let fs = SafeFs::in_process();
        let reader = |_: &MountRequest, _: &SafeFs| MountTable {
            entries: [
                ("/x", Some(0x4242), true),
                ("/y", Some(5), false),
                ("/z", None, false),
            ]
            .iter()
            .map(|&(dir, device, supplied)| lsof_core::MountEntry {
                dir: dir.into(),
                device,
                source_resolved: None,
                source_is_block: false,
                fsname: "src".into(),
                kind: lsof_core::MountKind::Regular,
                supplied,
            })
            .collect(),
            ..MountTable::default()
        };
        let argv = ["-e", "/x", "+e", "/y", "-e", "/z", "-p", "1"];
        match parse_with(argv.iter().map(|s| s.to_string()).collect(), &fs, &reader) {
            Ok(Action::Run { selection, .. }) => {
                let devices: Vec<(String, Option<u64>)> = selection
                    .exempt_fs
                    .iter()
                    .map(|e| (e.path.to_string_lossy().into_owned(), e.device))
                    .collect();
                assert_eq!(
                    devices,
                    [
                        ("/x".to_string(), Some(0x4242)),
                        ("/y".to_string(), None),
                        ("/z".to_string(), None)
                    ]
                );
            }
            other => panic!("expected Run, got {other:?}"),
        }
    }

    /// The C reads its mount table iff some `-e`/`+e` was given or the run is
    /// not `-i` alone (`Selinet`): every form below measured by counting
    /// the C's `alarm(15)` calls (none, or one per request of its child), the
    /// negated and value-less ones included (DIVERGENCES 110). Linux's
    /// alone: only it has a mount table, and the Windows parser reads `-g` as
    /// parent PIDs, with a value it requires.
    #[cfg(target_os = "linux")]
    #[test]
    fn needs_mount_table_is_the_cs_selinet() {
        let d = a_dir();
        let no_table: &[&[&str]] = &[
            &["-i"],
            &["-i", "TCP:22"],
            &["-i", "@127.0.0.1"],
            &["-i", "4"],
            &["-i", "UDP"],
            &["-n", "-P", "-i", ":22"],
            &["-i", "-s", "TCP:LISTEN"],
            &["-i", "-T"],
            &["-t", "-i"],
            &["-a", "-i"],
            &["-i", "-p", "^1"],
            &["-i", "-u", "^root"],
            &["-i", "-c", "^x"],
            &["-i", "-g", "^1"],
            &["-i", "-g"],
            &["-i", "-K", "i"],
            &["-i", "+L"],
            &["-i", "-E"],
            &["-i", "+E"],
            &["-i", "-w", "-n", "-P", "-l", "-R", "-o", "-T"],
        ];
        let table: &[&[&str]] = &[
            &["-i", "-d", "^3"],
            &["-i", "-g", "1"],
            &["-i", "-K"],
            &["-i", "-U"],
            &["-i", "-N"],
            &["-i", "-e", "/x"],
            &["-i", "+e", "/x"],
            &["-i", "+L1"],
            &["-i", "-p", "1"],
            &["-i", "-a", "-p", "1"],
            &["-i", "-u", "0"],
            &["-i", "-c", "x"],
            &["/dev/null", "-i"],
            &["-s", "TCP:LISTEN"],
            &["-U"],
            &["-t"],
            &["-N"],
            &["-t", "-p", "1"],
            &["-f", "--", "/"],
            &["+f", "--", "/dev"],
            &["+d", &d],
            &["-i", "+D", &d],
            &[],
        ];
        let needs = |argv: &[&str]| match parse(argv.iter().map(|s| s.to_string()).collect()) {
            Ok(Action::Run { selection, .. }) => selection.needs_mount_table(),
            other => panic!("{argv:?}: {other:?}"),
        };
        for argv in no_table {
            assert!(!needs(argv), "{argv:?} reads no table in the C");
        }
        for argv in table {
            assert!(needs(argv), "{argv:?} reads the table in the C");
        }
        // `-i -x f` is no table case: a usage error in both.
        assert_eq!(
            parse::<String>(vec!["-i".into(), "-x".into(), "f".into()]).unwrap_err(),
            "-x must accompany +d or +D"
        );
    }

    /// `-e` is spelt by `Readlink()` where it stands, under the `-b` and `-w`
    /// given before it; `+e` is taken as typed; a path entered twice keeps
    /// the sign it was first given (DIVERGENCES 88; measured).
    #[cfg(unix)]
    #[test]
    fn dash_e_reads_its_links_and_plus_e_does_not() {
        let tmp = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        let dir = tmp.join(format!("lsof-rs-args-e-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::os::unix::fs::symlink("/nonexist/x", dir.join("bad")).unwrap();
        std::os::unix::fs::symlink("l2", dir.join("l1")).unwrap();
        std::os::unix::fs::symlink("l1", dir.join("l2")).unwrap();
        let bad = dir.join("bad").to_string_lossy().into_owned();
        let l1 = dir.join("l1").to_string_lossy().into_owned();
        let exempt = |argv: &[&str]| match parse_over(argv, &[], &[]) {
            (Ok(Action::Run { selection, .. }), _) => selection
                .exempt_fs
                .into_iter()
                .map(|e| (e.path.into_string().unwrap(), e.plus))
                .collect::<Vec<_>>(),
            other => panic!("{argv:?}: {other:?}"),
        };
        assert_eq!(exempt(&["-e", &bad]), [("/nonexist/x".to_string(), false)]);
        assert_eq!(exempt(&["+e", &bad]), [(bad.clone(), true)]);
        assert_eq!(
            exempt(&["+e", "/m/", "-e", "/m"]),
            [("/m".to_string(), true)]
        );
        assert_eq!(
            exempt(&["-e", "/m", "+e", "/m//"]),
            [("/m".to_string(), false)]
        );
        // A link loop is its message, muted by a `-w` before it alone.
        let looped = format!("too many (> 20) symbolic links in readlink() path: {l1}");
        assert_eq!(parse_over(&["-e", &l1], &[], &[]).0.unwrap_err(), looped);
        assert_eq!(parse_over(&["-w", "-e", &l1], &[], &[]).0.unwrap_err(), "");
        assert!(
            parse_over(&["+e", &l1], &[], &[]).0.is_ok(),
            "+e reads no link"
        );
        // `-b` before it: `avoiding readlink(P)` there, and P kept as typed.
        let (got, said) = parse_over(&["-b", "-e", &bad], &[], &[]);
        assert!(got.is_ok());
        assert_eq!(
            said[0],
            format!("lsof: avoiding readlink({bad}): -b was specified.")
        );
        let (_, said) = parse_over(&["-e", "/dev/shm", "-b"], &[], &[]);
        assert!(said.iter().all(|l| l.starts_with("READ")), "{said:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `-e not followed by a file system path` quotes the value escaped,
    /// `+e`'s too, and is muted by a `-w` or `-t` before the option, where
    /// the run still ends (measured: `-w -e dev/` and `-t -e dev/` print only
    /// the usage, `-e dev/ -w` the message).
    #[test]
    fn a_relative_exempt_path_is_refused_and_muted_by_w_before_it() {
        let err = |argv: &[&str]| parse_over(argv, &[], &[]).0.unwrap_err();
        assert_eq!(
            err(&["-e", "dev/"]),
            r#"-e not followed by a file system path: "dev/""#
        );
        assert_eq!(
            err(&["+e", "dev/"]),
            r#"-e not followed by a file system path: "dev/""#
        );
        assert_eq!(
            err(&["-e", "-p", "1"]),
            r#"-e not followed by a file system path: "-p""#
        );
        assert_eq!(
            err(&["-p", "1", "-e"]),
            r#"-e not followed by a file system path: """#
        );
        assert_eq!(
            err(&["-e", "d\x1b[2J"]),
            r#"-e not followed by a file system path: "d^[[2J""#
        );
        assert_eq!(err(&["-w", "-e", "dev/"]), "");
        assert_eq!(err(&["-t", "-e", "dev/"]), "");
        assert_eq!(err(&["-w", "-e", "-p", "1"]), "");
        assert_eq!(
            err(&["-t", "+w", "-e", "dev/"]),
            r#"-e not followed by a file system path: "dev/""#
        );
    }

    /// The `-e` check runs once every option is read, before `-h` and `-v`
    /// are acted on, after the other end-of-parse errors, against a table
    /// read there if no `+d` read it; and only a table that holds something.
    /// Every bad path is reported, the last given first, escaped, and the
    /// errors are one, joined as the C prints them (DIVERGENCES 83, 115).
    #[test]
    fn every_unmounted_exempt_path_is_an_error_after_the_others() {
        let mounted = ["/m", "/n"];
        let err = |argv: &[&str]| parse_over(argv, &mounted, &[]).0.unwrap_err();
        assert_eq!(
            err(&["-e", "/nosuch1", "-e", "/m", "+e", "/nosuch2"]),
            "\"-e /nosuch2\" is not a mounted file system.\n\
             lsof: \"-e /nosuch1\" is not a mounted file system."
        );
        assert_eq!(
            err(&["-e", "/nosuch", "-h"]),
            "\"-e /nosuch\" is not a mounted file system."
        );
        assert_eq!(
            err(&["-v", "-e", "/nosuch"]),
            "\"-e /nosuch\" is not a mounted file system."
        );
        assert_eq!(
            err(&["-e", "/no\x1b[2J"]),
            "\"-e /no^[[2J\" is not a mounted file system."
        );
        // What comes before the `-e` check is printed before the table is
        // read for it, and so before what the table says; one read already
        // leaves them all to the end.
        let warned = ["lsof: WARNING: can't stat() tmpfs file system /gone"];
        let (got, said) = parse_over(&["-e", "/nosuch", "-x", "f"], &mounted, &warned);
        assert_eq!(
            got.unwrap_err(),
            "\"-e /nosuch\" is not a mounted file system."
        );
        assert_eq!(said[0], "lsof: -x must accompany +d or +D");
        assert!(
            said[1].starts_with("READ ") && said[2] == warned[0],
            "{said:?}"
        );
        let (got, said) = parse_over(&["-o", "-s", "-x", "-e", "/m"], &mounted, &[]);
        assert_eq!(got.unwrap_err(), "", "printed already, and still an error");
        assert_eq!(
            said[..2],
            [
                "lsof: -o and -s are mutually exclusive",
                "lsof: -x must accompany +d or +D"
            ]
        );
        let d = a_dir();
        let (got, said) = parse_over(&["+d", &d, "-e", "/nosuch", "-o", "-s"], &mounted, &warned);
        assert_eq!(
            got.unwrap_err(),
            "-o and -s are mutually exclusive\nlsof: \"-e /nosuch\" is not a mounted file system."
        );
        assert_eq!(said.len(), 2, "the read at +d, and its line: {said:?}");
        assert_eq!(
            parse(
                ["-s", "TCP:LISTEN,^LISTEN,ESTABLISHED,^ESTABLISHED", "-x"]
                    .iter()
                    .map(|a| a.to_string())
                    .collect()
            )
            .unwrap_err(),
            // Each conflicting state in the order of the platform's state
            // table: the C's (Linux) has ESTABLISHED before LISTEN, the
            // Windows table (MIB_TCP_STATE) LISTEN first, and FreeBSD's
            // (`tcpstates[]`) too: measured against its C on 14.5.
            if cfg!(any(windows, target_os = "freebsd")) {
                "can't include and exclude TCP state: LISTEN\n\
                 lsof: can't include and exclude TCP state: ESTABLISHED\n\
                 lsof: -x must accompany +d or +D"
            } else {
                "can't include and exclude TCP state: ESTABLISHED\n\
                 lsof: can't include and exclude TCP state: LISTEN\n\
                 lsof: -x must accompany +d or +D"
            }
        );
        // `-hx` is `-x`'s error, not the help.
        assert_eq!(
            parse::<String>(vec!["-hx".into()]).unwrap_err(),
            "-x must accompany +d or +D"
        );
        assert!(matches!(
            parse_over(&["-h", "-e", "/m"], &mounted, &[]).0,
            Ok(Action::Report(Reports::HELP))
        ));
        // A mounted path, and `-f` changes nothing about it (DIVERGENCES 113).
        assert!(parse_over(&["-f", "-e", "/m", "-e", "/n/"], &mounted, &[])
            .0
            .is_ok());
        // An empty table checks nothing: `-b -e /nosuch` runs.
        assert!(parse_over(&["-e", "/nosuch"], &[], &[]).0.is_ok());
    }

    /// The table is read once, where the C reads it: at the first `+d`/`+D`,
    /// under the `-w`, `-b` and `-e`/`+e` given before it, its lines there;
    /// else for the `-e` check, under the options as they ended; else not
    /// at all while parsing (DIVERGENCES 82, 87, 110).
    #[test]
    fn the_table_is_read_at_the_first_plus_d_under_the_options_there() {
        let d = a_dir();
        let warned = ["lsof: WARNING: can't stat() tmpfs file system /gone"];
        let said = |argv: &[&str]| parse_over(argv, &["/m"], &warned).1;
        let read = |exempt: &str, warn: bool, avoid: bool| {
            format!("READ exempt={exempt} warn={warn} avoid={avoid}")
        };
        // `+d D -w` warns; `-w +d D` does not; one read for two `+d`.
        assert_eq!(
            said(&["+d", &d, "-w", "+D", &d]),
            [read("[]", true, false), warned[0].into()]
        );
        assert_eq!(said(&["-w", "+d", &d]), [read("[]", false, false)]);
        // `+d D -e M` reads with no `-e`; `-e M +d D` with it.
        assert_eq!(
            said(&["+d", &d, "-e", "/m"]),
            [read("[]", true, false), warned[0].into()]
        );
        assert_eq!(
            said(&["-e", "/m", "+d", &d])[0],
            read("[\"-/m\"]", true, false)
        );
        assert_eq!(
            said(&["+e", "/m", "+d", &d])[0],
            read("[\"+/m\"]", true, false)
        );
        // Before a later option's parse-time line, and after an earlier one's.
        assert_eq!(
            said(&["+d", &d, "-S", "0"]),
            [
                read("[]", true, false),
                warned[0].into(),
                "lsof: WARNING: -S time (0) changed to 2".into()
            ]
        );
        assert_eq!(
            said(&["-S", "0", "+d", &d])[0],
            "lsof: WARNING: -S time (0) changed to 2"
        );
        // No `+d`: read for the `-e` check, under the options as they ended.
        assert_eq!(said(&["-e", "/m", "-w"]), [read("[\"-/m\"]", false, false)]);
        assert_eq!(
            said(&["-e", "/m", "-b", "-w"]),
            [read("[\"-/m\"]", false, true)]
        );
        // Neither: not read while parsing, `-h` or not.
        assert!(said(&["-p", "1"]).is_empty());
        assert!(said(&["-h"]).is_empty());
        // A `+d` whose directory fails reads none.
        assert!(parse_over(&["+d", "/nonexistent-dir"], &["/m"], &warned)
            .1
            .iter()
            .all(|l| !l.starts_with("READ")));
        // The table travels with the run.
        match parse_over(&["+d", &d], &["/m"], &[]).0 {
            Ok(Action::Run {
                mounts: Some(t), ..
            }) => assert_eq!(t.entries.len(), 1),
            other => panic!("{other:?}"),
        }
        match parse_over(&["-p", "1"], &["/m"], &[]).0 {
            Ok(Action::Run { mounts, .. }) => assert!(mounts.is_none()),
            other => panic!("{other:?}"),
        }
    }

    /// The host names [`parse_on_host`]'s host knows, as a hosts file under
    /// `multi on` gives them to the C (each measured there, DIVERGENCES 38):
    /// `two` IPv4 alone, `dual` both and two of IPv4, `six3` and `sixz` IPv6
    /// alone, `zero` the address that is none.
    fn named_hosts(name: &[u8], v6: bool) -> Vec<IpAddr> {
        let ips = |all: &[&str]| all.iter().map(|ip| ip.parse().unwrap()).collect();
        match (name, v6) {
            (b"two", false) => ips(&["127.0.0.2"]),
            (b"dual", true) => ips(&["::1"]),
            (b"dual", false) => ips(&["127.0.0.2", "127.0.0.1"]),
            (b"six3", true) => ips(&["fe80::1"]),
            (b"sixz", true) => ips(&["::5"]),
            (b"sixj", true) => ips(&["7f00:2::"]),
            (b"zero", false) => ips(&["0.0.0.0"]),
            (b"bad\xffhost", false) => ips(&["127.0.0.9"]),
            _ => Vec::new(),
        }
    }

    /// The services it knows: `http` for both protocols, `both` on two
    /// ports, one for each protocol alone, and one with a `-` in its name.
    fn named_services(name: &[u8], protocol: &str) -> Option<u16> {
        match (name, protocol) {
            (b"http", "tcp" | "udp") => Some(80),
            (b"both", "tcp") => Some(81),
            (b"both", "udp") => Some(82),
            (b"tonly", "tcp") => Some(83),
            (b"uonly", "udp") => Some(84),
            (b"da-sh", "tcp") => Some(85),
            (b"lite", "udplite") => Some(86),
            (b"s\xffvc", "tcp") => Some(87),
            _ => None,
        }
    }

    /// Parse over a host whose password file knows `alice` (1000) and
    /// `root` (0), every number being its own UID, and whose SELinux is
    /// `selinux`, as `lsof` parses ([`parse_with_host`]).
    fn parse_on_host(argv: &[&str], selinux: bool) -> Result<Action, String> {
        let lookup = |v: &[u8]| match std::str::from_utf8(v).unwrap_or("\u{fffd}") {
            "alice" => UserLookup::Uid(1000),
            "root" => UserLookup::Uid(0),
            v if v.bytes().all(|b| b.is_ascii_digit()) => {
                v.parse().map_or(UserLookup::Unknown, UserLookup::Uid)
            }
            _ => UserLookup::Unknown,
        };
        let enabled = || selinux;
        let host = HostChecks {
            lookup_user: &lookup,
            selinux_enabled: &enabled,
            identifies_paths: &walk_deferred,
            lookup_host: &named_hosts,
            lookup_service: &named_services,
            marker_ok: &marker_in_utc,
        };
        parse_with_host(
            argv.iter().map(|s| s.to_string()).collect(),
            &SafeFs::in_process(),
            &no_mounts,
            &host,
        )
    }

    /// The lines an `Err` prints, after main's first `lsof: `.
    fn error_lines(got: Result<Action, String>) -> Vec<String> {
        match got {
            Err(e) => e.split("\nlsof: ").map(str::to_string).collect(),
            Ok(a) => panic!("expected an error, got {a:?}"),
        }
    }

    /// DIVERGENCES 114 and 73: what the C finds wrong while it parses — an
    /// unknown `-u` login, `-Z` without SELinux — beats `-h`, `-v` and
    /// `-F ?`, in option order; each measured, exit 1 with no help.
    #[test]
    fn host_errors_found_while_parsing_beat_help_and_version() {
        let nosuch = "can't get UID for nosuch";
        let z = "-Z limited to SELinux";
        for argv in [
            &["-h", "-u", "nosuch"][..],
            &["-u", "nosuch", "-h"],
            &["-h", "-u", "^nosuch"],
            &["-h", "-g", "1", "-u", "nosuch"],
            &["-h", "-w", "-u", "nosuch"],
            &["-h", "-t", "-u", "nosuch"],
            &["-v", "-u", "nosuch"],
            &["-F", "?", "-u", "nosuch"],
            &["-u", "nosuch", "-F", "?"],
        ] {
            assert_eq!(
                error_lines(parse_on_host(argv, false)),
                [nosuch],
                "{argv:?}"
            );
        }
        for argv in [
            &["-h", "-Z"][..],
            &["-Z", "-h"],
            &["-v", "-Z"],
            &["-F", "?", "-Z"],
            // `-Z` takes the next word whatever it is, `--` aside.
            &["-Z", "-u", "nosuch"],
            &["-Z", "-x"],
            &["-Z", "-p"],
            &["-Z", "-Z"],
            &["-Z", "--", "-h"],
            &["-Z"],
        ] {
            assert_eq!(error_lines(parse_on_host(argv, false)), [z], "{argv:?}");
        }
        // Both, in the order given, and the errors found after the loop next.
        assert_eq!(
            error_lines(parse_on_host(&["-u", "nosuch", "-Z"], false)),
            [nosuch, z]
        );
        assert_eq!(
            error_lines(parse_on_host(&["-Zctx", "-x"], false)),
            [z, "-x must accompany +d or +D"]
        );
        assert_eq!(
            error_lines(parse_on_host(&["-u", "nosuch", "-hx"], false)),
            [nosuch, "-x must accompany +d or +D"]
        );
        // `usage()` ends the run before the checks made after it.
        assert_eq!(
            error_lines(parse_on_host(&["-u", "nosuch", "-X", "-i"], false)),
            [nosuch]
        );
        assert_eq!(
            error_lines(parse_on_host(&["-u", "nosuch", "-a"], false)),
            [nosuch]
        );
        assert_eq!(
            error_lines(parse_on_host(&["+J", "-a"], false)),
            ["+J is not supported"]
        );
        // Where SELinux is enabled `-Z` gives an option word back, and the
        // help is the help.
        assert!(matches!(
            parse_on_host(&["-Z", "-h"], true),
            Ok(Action::Report(Reports::HELP))
        ));
        assert!(matches!(
            parse_on_host(&["-h", "-Z"], true),
            Ok(Action::Report(Reports::HELP))
        ));
        match parse_on_host(&["-Z", "ctx"], true) {
            Ok(Action::Run { selection, .. }) => {
                assert_eq!(selection.selinux, Some(vec!["ctx".into()]))
            }
            other => panic!("{other:?}"),
        }
        // A known login is no error, and `-h` is acted on.
        assert!(matches!(
            parse_on_host(&["-u", "alice", "-h"], false),
            Ok(Action::Report(Reports::HELP))
        ));
        assert!(matches!(
            parse_on_host(&["-u", "0", "-v"], false),
            Ok(Action::Report(Reports::VERSION))
        ));
    }

    /// `enter_uid()` item by item: a UID entered on both sides ends the parse
    /// at that item (`lsof_select_uid()`'s `Error()`), after the unknown
    /// logins before it and before those after it; each UID is entered once,
    /// its first spelling kept (measured: `-u nosuch,^0,0` prints both
    /// lines, `-u 0,^0,nosuch` and `-u root,^0 -u nosuch` the conflict alone).
    #[test]
    fn users_are_resolved_item_by_item() {
        let both = "UID 0 has been included and excluded.";
        assert_eq!(
            error_lines(parse_on_host(&["-u", "nosuch,^0,0"], false)),
            ["can't get UID for nosuch", both]
        );
        assert_eq!(
            error_lines(parse_on_host(&["-u", "0,^0,nosuch"], false)),
            [both]
        );
        assert_eq!(
            error_lines(parse_on_host(&["-u", "root,^0", "-u", "nosuch"], false)),
            [both]
        );
        assert_eq!(
            error_lines(parse_on_host(&["-u", "^root", "-u", "0", "-h"], false)),
            [both]
        );
        match parse_on_host(&["-u", "alice,1000,^5,^5,0"], false) {
            Ok(Action::Run { selection, .. }) => {
                assert_eq!(
                    selection.uids,
                    [
                        UidSel {
                            uid: 1000,
                            login: Some("alice".into())
                        },
                        UidSel {
                            uid: 0,
                            login: None
                        }
                    ]
                );
                assert_eq!(selection.uid_excludes, [5]);
                assert!(selection.users.is_empty() && selection.user_excludes.is_empty());
            }
            other => panic!("{other:?}"),
        }
        // A login is escaped where the message quotes it.
        assert_eq!(
            error_lines(parse_on_host(&["-u", "a\u{1b}b"], false)),
            ["can't get UID for a^[b"]
        );
        // A platform that selects by name keeps each item as typed.
        match parse::<String>(vec!["-u".into(), "alice,^bob".into()]) {
            Ok(Action::Run { selection, .. }) => {
                assert_eq!(selection.users, ["alice"]);
                assert_eq!(selection.user_excludes, ["bob"]);
                assert!(selection.uids.is_empty());
            }
            other => panic!("{other:?}"),
        }
    }

    /// An error the parse reads on after is printed where the C prints it,
    /// where it meets it: before a line the parse prints itself further on
    /// (measured: `+J -S 0` and `-Zx -S 0` say the error first, `-S 0 +J`
    /// the warning first), and the run still ends.
    #[test]
    fn read_on_errors_come_before_what_the_parse_prints_after_them() {
        let warn = "lsof: WARNING: -S time (0) changed to 2";
        let (got, said) = parse_saying(&["+J", "-S", "0"]);
        assert_eq!(said, ["lsof: +J is not supported", warn]);
        assert_eq!(got.unwrap_err(), "");
        let (got, said) = parse_saying(&["-S", "0", "+J"]);
        assert_eq!(said, [warn]);
        assert_eq!(got.unwrap_err(), "+J is not supported");
        let (got, said) = parse_saying(&["--", "x"]);
        assert!(said.is_empty() && got.is_ok());
        let (got, said) = parse_saying(&["+J", "-S", "0", "-h"]);
        assert_eq!(said, ["lsof: +J is not supported", warn]);
        assert!(got.is_err(), "no help: {got:?}");
    }

    /// DIVERGENCES 114: `--help` and `--version` are no long options to the
    /// C. A `-` in a word is `illegal option character: -`, and the word's
    /// other letters are read on: `-h`, then `-e lp` (measured, exit 1).
    #[test]
    fn double_dash_words_are_refused_as_the_c_refuses_them() {
        let dash = "illegal option character: -";
        let cases: &[(&[&str], &[&str])] = &[
            (
                &["--help"],
                &[dash, "-e not followed by a file system path: \"lp\""],
            ),
            (
                &["--version"],
                &[dash, "-e not followed by a file system path: \"rsion\""],
            ),
            (
                &["-h", "--help"],
                &[dash, "-e not followed by a file system path: \"lp\""],
            ),
            (&["--h"], &[dash]),
            (&["+-h"], &[dash]),
            (&["---"], &[dash, dash]),
            (&["--x"], &[dash, "-x must accompany +d or +D"]),
        ];
        for (argv, want) in cases {
            // What the parse printed on the way, then what main prints.
            let (got, said) = parse_saying(argv);
            let mut lines: Vec<String> = said
                .iter()
                .map(|l| l.strip_prefix("lsof: ").unwrap_or(l).to_string())
                .collect();
            lines.extend(error_lines(got).into_iter().filter(|l| !l.is_empty()));
            assert_eq!(lines, *want, "{argv:?}");
        }
        // `--` alone still ends the options.
        match parse::<String>(vec!["--".into(), "-h".into()]) {
            Ok(Action::Run { selection, .. }) => assert_eq!(selection.paths, ["-h"]),
            other => panic!("{other:?}"),
        }
    }

    /// DIVERGENCES 149: a letter that is no option is the C's `illegal option
    /// character: X`, without the prefix, and the parse reads on, through the
    /// rest of the word and the words after; `-D` and `-m`, which the C knows
    /// and lsof-rs does not implement, say so, take their value word as the
    /// C's `GetOpt` does, and read on too (all measured).
    #[test]
    fn an_illegal_option_character_is_read_past() {
        let ill = |c: &str| format!("illegal option character: {c}");
        let m = if cfg!(target_os = "freebsd") {
            "unsupported option: -m".to_string()
        } else {
            "-m not supported".to_string()
        };
        // FreeBSD's C gives `-m` no value that opens with `-` or `+`, and
        // none at all: it says `-m not followed by path` and reads that word
        // again as options (`main.c:676-686`). Linux's takes the word.
        let m_none = if cfg!(target_os = "freebsd") {
            "-m not followed by path".to_string()
        } else {
            m.clone()
        };
        let m_given_back = |after: &[&str]| -> Vec<String> {
            let mut lines = vec![m_none.clone()];
            let skip = usize::from(!cfg!(target_os = "freebsd"));
            lines.extend(after.iter().skip(skip).map(|c| ill(c)));
            lines
        };
        let cases: Vec<(&[&str], Vec<String>)> = vec![
            (&["-W"], vec![ill("W")]),
            (&["+W"], vec![ill("W")]),
            (&["-Wz"], vec![ill("W"), ill("z")]),
            (&["-W", "-W"], vec![ill("W"), ill("W")]),
            (&["-Wp"], vec![ill("W"), "no process ID specified".into()]),
            (&["-a-W"], vec![ill("-"), ill("W")]),
            (&["-+"], vec![ill("+")]),
            (&["+,"], vec![ill(",")]),
            (&["-1"], vec![ill("1")]),
            (&["-\u{1}"], vec![ill("^A")]),
            (
                &["-:"],
                vec!["colon is an illegal option character.".into()],
            ),
            (
                &["-W:"],
                vec![ill("W"), "colon is an illegal option character.".into()],
            ),
            (
                &["-o", "-s", "-W"],
                vec![ill("W"), "-o and -s are mutually exclusive".into()],
            ),
            (
                &["-W", "-o", "-s"],
                vec![ill("W"), "-o and -s are mutually exclusive".into()],
            ),
            (
                &["-W", "-x"],
                vec![ill("W"), "-x must accompany +d or +D".into()],
            ),
            (&["-W", "+J"], vec![ill("W"), "+J is not supported".into()]),
            // Ends in `usage()` before `-X -i` and `-a` are checked, and
            // before a path is looked at.
            (&["-W", "-X", "-i"], vec![ill("W")]),
            (&["-W", "-a"], vec![ill("W")]),
            (&["-W", "/nonexistent"], vec![ill("W")]),
            (&["-W", "--", "-p"], vec![ill("W")]),
            (&["-D"], vec!["unsupported option: -D".into()]),
            (
                &["-D", "-W", "-Y"],
                vec!["unsupported option: -D".into(), ill("Y")],
            ),
            (
                &["-Dfoo", "-W"],
                vec!["unsupported option: -D".into(), ill("W")],
            ),
            (&["-aD"], vec!["unsupported option: -D".into()]),
            (&["-Da"], vec!["unsupported option: -D".into()]),
            (&["-m"], vec![m_none.clone()]),
            (&["-m", "-W", "-Y"], m_given_back(&["W", "Y"])),
            (&["-mfoo", "-W"], vec![m.clone(), ill("W")]),
            (&["-W", "-m"], vec![ill("W"), m_none.clone()]),
            // `--` is no value to `-D` or `-m`, as to `-Z`: it ends the
            // options, and `-W` after it is a name (measured).
            (&["-D", "--", "-W"], vec!["unsupported option: -D".into()]),
            (&["-m", "--", "-W"], vec![m_none.clone()]),
            (
                &["-W", "-D", "--", "-Y"],
                vec![ill("W"), "unsupported option: -D".into()],
            ),
            (&["-D", "--"], vec!["unsupported option: -D".into()]),
            // `+m` is the mount supplement on Linux: no error, and an option
            // after it is no value of it; elsewhere the C's words, its value
            // taken (DIVERGENCES 153).
            (
                &["-W", "+m", "-Y"],
                if cfg!(target_os = "linux") {
                    vec![ill("W"), ill("Y")]
                } else {
                    // `-Y` is `+m`'s value there, as `GetOpt` gives it.
                    vec![ill("W"), "+m not supported".into()]
                },
            ),
            (
                &["+mfoo", "-W"],
                if cfg!(target_os = "linux") {
                    vec![ill("W")]
                } else {
                    vec!["+m not supported".into(), ill("W")]
                },
            ),
            // A backslash is escaped as row 122 escapes it, where the C
            // prints it raw; a NUL letter is shown and does not end the list.
            (
                &["-\\"],
                vec![ill(if cfg!(windows) { "\\" } else { "\\\\" })],
            ),
            (&["-\u{0}W"], vec![ill("^@"), ill("W")]),
        ];
        for (argv, want) in cases {
            assert_eq!(error_lines(parse_on_host(argv, false)), want, "{argv:?}");
        }
        // An unknown login and an illegal letter, in option order.
        assert_eq!(
            error_lines(parse_on_host(&["-u", "nosuch", "-W"], false)),
            ["can't get UID for nosuch".to_string(), ill("W")]
        );
        assert_eq!(
            error_lines(parse_on_host(&["-W", "-u", "nosuch"], false)),
            [ill("W"), "can't get UID for nosuch".to_string()]
        );
        // A refusal printed before what the parse prints after it.
        let (got, said) = parse_saying(&["-W", "-S", "0"]);
        assert_eq!(
            said,
            [
                "lsof: illegal option character: W",
                "lsof: WARNING: -S time (0) changed to 2"
            ]
        );
        assert_eq!(got.unwrap_err(), "");
        // `-k` names a kernel file on FreeBSD; elsewhere it is no option.
        let k = error_lines(parse_on_host(&["-k", "/x"], false));
        if cfg!(target_os = "freebsd") {
            assert_eq!(k, ["unsupported option: -k"]);
        } else {
            assert_eq!(k, [ill("k")]);
        }
        // Nor is `--` a value to FreeBSD's `-k`, nor a word that opens with
        // `-` or `+`, nor none: the C says `-k not followed by path` and
        // reads the word again as options (`main.c:600-610`; measured on
        // FreeBSD 14.5, `-k -W`, `-k -p`, `+k -W`, `-k -- x`, `-k-W`).
        let freebsd_k: [(&[&str], Vec<String>); 7] = [
            (&["-k", "--", "-W"], vec![]),
            (&["-k"], vec![]),
            (&["-k", "-W"], vec![ill("W")]),
            (&["-k", "-p"], vec!["no process ID specified".to_string()]),
            (&["+k", "-W"], vec![ill("W")]),
            (&["-k", "+W"], vec![ill("W")]),
            (&["-k-W"], vec![ill("-"), ill("W")]),
        ];
        for (argv, after) in freebsd_k {
            let k = error_lines(parse_on_host(argv, false));
            if cfg!(target_os = "freebsd") {
                let mut want = vec!["-k not followed by path".to_string()];
                want.extend(after);
                assert_eq!(k, want, "{argv:?}");
            } else {
                assert_eq!(
                    k.first().map(String::as_str),
                    Some(ill("k").as_str()),
                    "{argv:?}"
                );
            }
        }
        // `+k` with a path is the same option, and lsof-rs's refusal names
        // its prefix.
        let k = error_lines(parse_on_host(&["+k", "/x"], false));
        if cfg!(target_os = "freebsd") {
            assert_eq!(k, ["unsupported option: +k"]);
        }
    }

    /// DIVERGENCES 83: every error the C finds inside its option loop it
    /// prints and reads on after (`err = 1`), so each of these says its own
    /// line and then what the options after it say, in option order, before
    /// the usage; and an option it gives its value back to reads that value
    /// again. Every case measured against the C (`-x qz -W`, `-L 3x`, …).
    #[test]
    fn every_error_the_c_reads_past_is_read_past() {
        let ill = "illegal option character: W";
        let x = "-x must accompany +d or +D";
        let cases: Vec<(&[&str], Vec<&str>)> = vec![
            (&["+c", "-W"], vec!["+c not followed by width number", ill]),
            (&["+cW"], vec!["+c not followed by width number", ill]),
            (&["-L", "3", "-W"], vec!["no number may follow -L", ill]),
            (&["-L", "3x"], vec!["no number may follow -L", x]),
            (&["-L3x"], vec!["no number may follow -L", x]),
            (
                &["-x", "qz", "-W"],
                vec![
                    "unknown cross-over option: q",
                    "unknown cross-over option: z",
                    ill,
                ],
            ),
            (&["-x", "q"], vec!["unknown cross-over option: q"]),
            (&["-x", "qf"], vec!["unknown cross-over option: q", x]),
            (
                &["-f", "qz", "-W"],
                vec![
                    "unknown file struct option: q",
                    "unknown file struct option: z",
                    ill,
                ],
            ),
            (
                &["-K", "x", "-W"],
                vec!["-K not followed by i (but by x)", ill],
            ),
            (&["-F", "zq", "-W"], vec!["unknown field: q", ill]),
            (
                &["-i", "foo:bar", "-W"],
                vec!["unknown protocol name (foo) in: -i foo:bar", ill],
            ),
            (
                &["-d", "^1,2", "-W"],
                vec!["include in an exclude -d list: 2", ill],
            ),
            (
                &["-d", "^2,1,foo", "-W"],
                vec![
                    "include in an exclude -d list: 1",
                    "include in an exclude -d list: foo",
                    ill,
                ],
            ),
            (
                &["-d", "1-0", "-W"],
                vec!["-d FD range's low >= its high: 1-0", ill],
            ),
            (
                &["-d", "1-0x", "-W"],
                vec!["non-digit in -d FD range: 1-0x", ill],
            ),
            (&["-w", "-d", "1,^2", "-W"], vec![ill]),
            (&["-d", "-W"], vec!["illegal FD range for -d: -W"]),
            (&["-p", "abc", "-W"], vec!["illegal process ID: abc", ill]),
            (
                &["-p", "1,abc", "-p", "^1"],
                vec![
                    "illegal process ID: 1,abc",
                    "PID 1 has been included and excluded.",
                ],
            ),
            (
                &["-p", "1,^1", "-W"],
                vec!["PID 1 has been included and excluded.", ill],
            ),
            (&["-p", "1", "-p", "1"], vec![]),
            // Windows reads `-g` as a parent PID, and says so.
            (
                &["-g", "abc", "-W"],
                vec![
                    if cfg!(windows) {
                        "illegal -g ppid: abc"
                    } else {
                        "illegal process group ID: abc"
                    },
                    ill,
                ],
            ),
            // Each item of a list is read on after, to the next.
            (
                &["-d", "1-0,3-2", "-W"],
                vec![
                    "-d FD range's low >= its high: 1-0",
                    "-d FD range's low >= its high: 3-2",
                    ill,
                ],
            ),
            (
                &["-d", "9999999999,8888888888", "-W"],
                vec![
                    "-d FD number exceeds INT_MAX: 9999999999",
                    "-d FD number exceeds INT_MAX: 8888888888",
                    ill,
                ],
            ),
            (
                &["-s", "tcp:LISTEN,LISTEN,FOO", "-W"],
                vec![
                    "duplicate TCP inclusion: LISTEN",
                    "unknown TCP state name: FOO",
                    ill,
                ],
            ),
            // `UDP:` runs the same loop: an empty name is the C's own line,
            // read on after; the first that is not ends the list with
            // lsof-rs's refusal, where the C segfaults (DIVERGENCES 32).
            (
                &["-s", "UDP:,", "-W"],
                vec!["NULL UDP state name in: UDP:,", ill],
            ),
            (
                &["-s", "udp:,^,,", "-W"],
                vec![
                    "NULL UDP state name in: udp:,^,,",
                    "NULL UDP state name in: udp:,^,,",
                    "NULL UDP state name in: udp:,^,,",
                    ill,
                ],
            ),
            (
                &["-s", "UDP:^", "-W"],
                vec!["NULL UDP state name in: UDP:^", ill],
            ),
            (
                &["-s", "UDP:,Idle,,x", "-W"],
                vec![
                    "NULL UDP state name in: UDP:,Idle,,x",
                    "no UDP state names available: UDP:,Idle,,x",
                    ill,
                ],
            ),
            (
                &["-s", "tcp:FOO,BAR,,^", "-W"],
                vec![
                    "unknown TCP state name: FOO",
                    "unknown TCP state name: BAR",
                    "NULL TCP state name in: tcp:FOO,BAR,,^",
                    "NULL TCP state name in: tcp:FOO,BAR,,^",
                    ill,
                ],
            ),
            (
                &["-s", "tcp:LISTEN,FOO", "-s", "tcp:^LISTEN"],
                vec![
                    "unknown TCP state name: FOO",
                    "can't include and exclude TCP state: LISTEN",
                ],
            ),
            (
                &["-s", "foo", "-W"],
                vec!["unknown -s protocol: \"foo\"", ill],
            ),
            (
                &["-e", "rel", "-x"],
                vec!["-e not followed by a file system path: \"rel\"", x],
            ),
            (
                &["-e", "-W"],
                vec!["-e not followed by a file system path: \"-W\""],
            ),
            (
                &["-e", "--", "-W"],
                vec!["-e not followed by a file system path: \"\""],
            ),
            (&["-x", "-p"], vec!["no process ID specified", x]),
            (&["-x", "-d"], vec!["no file descriptor specified", x]),
            (&["-x", "-u"], vec!["no UIDs specified", x]),
            (&["-x", "-c"], vec!["missing -c option value", x]),
            (&["-p", "--"], vec!["no process ID specified"]),
            (
                &["-c", "aaaaaaaaaaaaaaaaaaaa", "-W"],
                if cfg!(target_os = "linux") {
                    vec![
                        "\"-c aaaaaaaaaaaaaaaaaaaa\" length (20) > what system provides (15)",
                        ill,
                    ]
                } else if cfg!(target_os = "freebsd") {
                    vec![
                        "\"-c aaaaaaaaaaaaaaaaaaaa\" length (20) > what system provides (19)",
                        ill,
                    ]
                } else {
                    vec![ill]
                },
            ),
        ];
        for (argv, want) in cases {
            let got = parse_on_host(argv, false);
            if want.is_empty() {
                assert!(got.is_ok(), "{argv:?}");
                continue;
            }
            // `-T z` is no letter on Linux and FreeBSD only, `+c 99` too
            // wide only where the system says how wide.
            assert_eq!(error_lines(got), want, "{argv:?}");
        }
        assert_eq!(
            error_lines(parse_on_host(&["-T", "zq", "-W"], false)),
            ["unsupported TCP/TPI info selection: z", ill]
        );
        if cfg!(target_os = "linux") {
            for argv in [&["+c", "99", "-W"][..], &["+c", "99x", "-W"]] {
                assert_eq!(
                    error_lines(parse_on_host(argv, false)),
                    ["+c 99 > what system provides (15)", ill],
                    "{argv:?}"
                );
            }
        }
        // A login too long is said, and the list read on (`arg.c:1994-2004`).
        let long = "a".repeat(LOGINML + 1);
        assert_eq!(
            error_lines(parse_on_host(&["-u", &format!("{long},nosuch")], false)),
            [
                format!("-u login name > {LOGINML} characters: {long}"),
                "can't get UID for nosuch".to_string()
            ]
        );
        // A `-s` list that ends in a comma is no error (measured).
        assert!(parse_on_host(&["-s", "tcp:LISTEN,"], false).is_ok());
        // A refused `+d` takes the rest of its word as its value, which is
        // not read again as letters (`+d/nonexist` is one line, measured).
        // Unix only: the stat's words are the host's. Under miri, whose
        // strerror adds `(os error 2)` itself, those words come first.
        if cfg!(unix) {
            let got = error_lines(parse_on_host(&["+d/nonexist", "-W"], false));
            let want = "WARNING: can't stat(/nonexist): No such file or directory";
            assert_eq!(got.len(), 2, "{got:?}");
            assert!(
                got[0] == want || (cfg!(miri) && got[0].starts_with(want)),
                "{got:?}"
            );
            assert_eq!(got[1], ill, "{got:?}");
        }
    }

    /// The two errors the C's `Error()` ends the run at, at once, before
    /// `usage()` and so before any help (DIVERGENCES 83, measured): they are
    /// fatal, the others are not, and a later option is never read.
    #[test]
    fn the_cs_error_exits_are_fatal() {
        let ended = |argv: &[&str]| {
            let lookup = |v: &[u8]| match String::from_utf8_lossy(v).parse() {
                Ok(uid) => UserLookup::Uid(uid),
                Err(_) if v == b"lost" => UserLookup::Lost,
                Err(_) => UserLookup::Unknown,
            };
            let host = HostChecks {
                lookup_user: &lookup,
                ..HostChecks::DEFERRED
            };
            let (got, reports) = parse_reporting(
                argv.iter().map(|s| s.to_string()).collect(),
                &SafeFs::in_process(),
                &no_mounts,
                &host,
            );
            let e = got.expect_err("an error");
            (e.is_fatal(), e.to_string(), reports.help)
        };
        assert_eq!(
            ended(&["-d", "foo", "-W", "-h"]),
            (
                true,
                "invalid fd type given in -d option".to_string(),
                false
            )
        );
        assert_eq!(
            ended(&["-W", "-d", "1,foo"]),
            (
                true,
                "illegal option character: W\nlsof: invalid fd type given in -d option".to_string(),
                false
            )
        );
        assert_eq!(
            ended(&["-h", "-u", "0,^0", "-W"]),
            (
                true,
                "UID 0 has been included and excluded.".to_string(),
                true
            )
        );
        assert_eq!(
            ended(&["-W", "-h"]),
            (false, "illegal option character: W".to_string(), true)
        );
        // A login found by the first `getpwnam()` and not by the second
        // (`lsof_select_login()`): `can't get UID`, at once, after what was
        // said before it, and no option after it read (DIVERGENCES 39).
        assert_eq!(
            ended(&["-u", "nosuch", "-u", "lost", "-W", "-h"]),
            (
                true,
                "can't get UID for nosuch\nlsof: can't get UID for lost".to_string(),
                false
            )
        );
        assert_eq!(
            ended(&["-u", "^lost,nosuch"]),
            (true, "can't get UID for lost".to_string(), false)
        );
        // Under `-w` a mixture is said in silence, and still ends the run.
        assert_eq!(ended(&["-w", "-d", "1,^2"]), (false, String::new(), false));
        // Where users are selected by name ([`UserLookup::ByName`], Windows'
        // and `parse()`'s), the same UID on both sides is found once every
        // option is read, and is as fatal.
        let (got, _) = parse_reporting(
            ["-u", "0", "-u", "^0", "-h"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
            &SafeFs::in_process(),
            &no_mounts,
            &HostChecks::DEFERRED,
        );
        let e = got.expect_err("an error");
        assert!(e.is_fatal());
        assert_eq!(e.to_string(), "UID 0 has been included and excluded.");
    }

    /// What the parse holds of the errors it reads on after is printed
    /// through its sink, in order, once it passes [`Early::SPILL`] at a
    /// word's end, so that it stays bounded whatever the arguments repeat
    /// (DIVERGENCES 83): every line is still said, once, in order.
    #[test]
    fn read_on_errors_spill_through_the_sink_in_order() {
        // Each word is a few thousand letters `-x` refuses, each three bytes
        // held: enough words to pass the limit, and under miri, which takes
        // minutes over what takes milliseconds here, a few hundred letters.
        let (letters, words) = if cfg!(miri) { (500, 4) } else { (4_000, 120) };
        let mut argv = Vec::new();
        for k in 0..words {
            argv.push("-x".to_string());
            argv.push(if k % 2 == 0 { "q" } else { "z" }.repeat(letters));
        }
        argv.push("-W".to_string());
        let said = std::cell::RefCell::new(Vec::new());
        let say = |l: &str| said.borrow_mut().push(l.to_string());
        let fs = SafeFs::new(&lsof_core::InProcess, &say);
        let mut early = Early::default();
        let mut reports = Reports::default();
        let got = parse_options(
            argv.into_iter().map(Into::into).collect(),
            &fs,
            &no_mounts,
            &HostChecks::DEFERRED,
            &mut early,
            &mut reports,
        );
        assert_eq!(got.unwrap_err(), "");
        assert!(
            early.held() <= Early::SPILL + 3 * letters + 64,
            "{}",
            early.held()
        );
        let mut lines = std::mem::take(&mut *said.borrow_mut());
        let spilled = lines.len();
        if !cfg!(miri) {
            assert!(spilled > 0, "nothing spilled");
        }
        early.each_line(&mut |l: &str| lines.push(format!("lsof: {l}")));
        assert_eq!(lines.len(), words * letters + 1);
        for (n, l) in lines.iter().enumerate() {
            let want = if n == words * letters {
                "lsof: illegal option character: W"
            } else if (n / letters) % 2 == 0 {
                "lsof: unknown cross-over option: q"
            } else {
                "lsof: unknown cross-over option: z"
            };
            assert_eq!(l, want, "line {n}");
        }
    }

    /// What is held is bounded inside one word too, as each line is stored
    /// (DIVERGENCES 83): one word of `-s tcp:,,,…` is a line quoting the
    /// whole word for each comma, a `-d ^1,2,2,…` and a `-p 1,^1,^1,…` a line
    /// some fifteen times their item for each item. Checked at the word's
    /// end only, the first held some 17 GB for the 128 KiB a Linux word may
    /// be. Every line is still said, once, in order.
    #[test]
    fn read_on_errors_spill_inside_one_word() {
        let said = std::cell::RefCell::new(Vec::<String>::new());
        let say = |l: &str| said.borrow_mut().push(l.to_string());
        let fs = SafeFs::new(&lsof_core::InProcess, &say);
        let collect = |early: &Early| {
            let mut lines = std::mem::take(&mut *said.borrow_mut());
            early.each_line(&mut |l: &str| lines.push(format!("lsof: {l}")));
            lines
        };
        // Enough items for their lines to pass the limit several times over;
        // under miri, whose limit is 4 KiB, a few hundred.
        let (commas, items) = if cfg!(miri) {
            (200, 400)
        } else {
            (3_000, 120_000)
        };

        let value = format!("tcp:{}", ",".repeat(commas));
        let mut early = Early {
            sink: Some(&fs),
            ..Early::default()
        };
        parse_state_spec(&mut StateFilter::default(), &value, &mut early);
        let line = format!("lsof: NULL TCP state name in: {value}");
        assert!(
            early.held() <= Early::SPILL + line.len() + 16,
            "{}",
            early.held()
        );
        assert!(early.told);
        let lines = collect(&early);
        assert_eq!(lines.len(), commas);
        assert!(lines.iter().all(|l| *l == line));

        let value = format!("^1{}", ",2".repeat(items));
        let mut early = Early {
            sink: Some(&fs),
            ..Early::default()
        };
        enter_fd_list(&mut None, &value, false, &mut early).unwrap();
        assert!(early.held() <= Early::SPILL + 64, "{}", early.held());
        assert!(early.told);
        let lines = collect(&early);
        assert_eq!(lines.len(), items);
        assert!(lines
            .iter()
            .all(|l| l == "lsof: include in an exclude -d list: 2"));

        let value = format!("1{}", ",^1".repeat(items));
        let mut early = Early {
            sink: Some(&fs),
            ..Early::default()
        };
        let mut sel = Selection::default();
        enter_ids(
            &mut sel,
            &mut EnteredIds::default(),
            &value,
            false,
            &mut early,
        );
        assert!(early.held() <= Early::SPILL + 64, "{}", early.held());
        assert!(early.told);
        let lines = collect(&early);
        assert_eq!(lines.len(), items);
        assert!(lines
            .iter()
            .all(|l| l == "lsof: PID 1 has been included and excluded."));
        assert_eq!((sel.pids, sel.pid_excludes), (vec![1], vec![]));
    }

    /// A spill that leaves nothing held still ends the run in `usage()`: the
    /// lines were printed, so the parse is an error with none of its own.
    /// The last letter of the last word is the one that passes the limit.
    #[test]
    fn a_spill_that_empties_the_store_still_ends_the_run() {
        // Three bytes a letter: the first count past the limit.
        let total = Early::SPILL / 3 + 1;
        let mut argv = Vec::new();
        let mut left = total;
        while left > 0 {
            let n = left.min(100_000);
            argv.push("-x".to_string());
            argv.push("q".repeat(n));
            left -= n;
        }
        let said = std::cell::Cell::new(0usize);
        let say = |l: &str| {
            assert_eq!(l, "lsof: unknown cross-over option: q");
            said.set(said.get() + 1);
        };
        let fs = SafeFs::new(&lsof_core::InProcess, &say);
        let (got, _) = parse_reporting(argv, &fs, &no_mounts, &HostChecks::DEFERRED);
        let e = got.expect_err("the run ends in usage()");
        assert!(!e.is_fatal());
        assert_eq!(said.get(), total);
        let mut held = 0;
        e.each_line(|_| held += 1);
        assert_eq!(held, 0, "the spill came at the last letter");
    }

    /// `-p` and `-g` enter each ID once, in the order first given, and
    /// refuse one on the other side where they meet it, whatever the lists'
    /// length: what they have entered is looked up in constant time.
    #[test]
    fn ids_are_entered_once_in_order() {
        let n: u32 = if cfg!(miri) { 300 } else { 200_000 };
        let list = |from: u32| {
            (from..n)
                .chain(from..n)
                .map(|i| i.to_string())
                .collect::<Vec<_>>()
                .join(",")
        };
        let mut sel = Selection::default();
        let mut entered = EnteredIds::default();
        let mut early = Early::default();
        enter_ids(&mut sel, &mut entered, &list(1), false, &mut early);
        enter_ids(
            &mut sel,
            &mut entered,
            &format!("^0,^{}", n - 1),
            false,
            &mut early,
        );
        enter_ids(&mut sel, &mut entered, &list(1), true, &mut early);
        assert_eq!(sel.pids, (1..n).collect::<Vec<_>>());
        assert_eq!(sel.pid_excludes, [0]);
        assert_eq!(sel.pgids, (1..n).collect::<Vec<_>>());
        let mut lines = Vec::new();
        early.each_line(&mut |l: &str| lines.push(l.to_string()));
        assert_eq!(
            lines,
            [format!("PID {} has been included and excluded.", n - 1)]
        );
    }

    /// The read-on errors cost what the arguments that made them cost, not a
    /// line of text each (DIVERGENCES 149): 200 000 letters that are no
    /// option are 200 000 bytes of codes and no text, and come back as
    /// 200 000 lines, formatted one at a time. Every other kind of line,
    /// texts holding digits, colons and multibyte characters among them,
    /// comes back as it went in, in order.
    #[test]
    fn read_on_errors_are_kept_compactly() {
        // Under miri the same path runs on 2 000 letters: the interpreter
        // spent CI's whole 25-minute miri budget on 200 000, and the size
        // bound is what the full count pins natively.
        let n = if cfg!(miri) { 2_000 } else { 200_000 };
        let word = format!("-{}", "W".repeat(n));
        let fs = SafeFs::in_process();
        let mut early = Early::default();
        let mut reports = Reports::default();
        let got = parse_options(
            vec![word.into()],
            &fs,
            &no_mounts,
            &HostChecks::DEFERRED,
            &mut early,
            &mut reports,
        );
        assert_eq!(got.unwrap_err(), "");
        assert_eq!(early.codes.len(), n);
        assert!(
            early.codes.capacity() <= 2 * n,
            "{}",
            early.codes.capacity()
        );
        assert!(early.texts.is_empty());
        let mut lines = 0usize;
        early.each_line(&mut |l: &str| {
            assert_eq!(l, "illegal option character: W");
            lines += 1;
        });
        assert_eq!(lines, n);

        let mut early = Early::default();
        early.illegal('\0');
        early.no_uid("12:ab");
        early.line("3:x é:");
        early.colon();
        early.plus_json('j');
        early.line("");
        early.illegal('é');
        early.plus_json('J');
        let mut got = Vec::new();
        early.each_line(&mut |l: &str| got.push(l.to_string()));
        assert_eq!(
            got,
            [
                "illegal option character: ^@",
                "can't get UID for 12:ab",
                "3:x é:",
                "colon is an illegal option character.",
                "+j is not supported",
                "",
                "illegal option character: é",
                "+J is not supported",
            ]
        );
        let err = ParseError {
            early,
            last: "end".into(),
        };
        assert_eq!(err.to_string(), got.join("\nlsof: ") + "\nlsof: end");
        let mut drained = Vec::new();
        let mut err = err;
        err.early.drain(|l| drained.push(l.to_string()));
        assert_eq!(drained, got);
        assert!(err.early.is_empty() && err.early.texts.is_empty());
        assert_eq!(err.to_string(), "end");
    }

    /// What `-h`, `-F ?` and `-v` ask for is kept with an error too, so `lsof`
    /// can print it after the error as the C's `usage()` does; without one,
    /// all three are one [`Action::Report`] (DIVERGENCES 150).
    #[test]
    fn help_field_help_and_version_are_reported_together() {
        let reported = |argv: &[&str]| {
            parse_reporting(
                argv.iter().map(|s| s.to_string()).collect(),
                &SafeFs::in_process(),
                &no_mounts,
                &HostChecks::DEFERRED,
            )
        };
        let all = Reports {
            help: true,
            field_help: true,
            version: true,
            device_cache: false,
        };
        for argv in [
            &["-h", "-v", "-F", "?"][..],
            &["-F?", "-vh"],
            &["-v", "-?", "-F", "?"],
        ] {
            let (got, reports) = reported(argv);
            assert!(matches!(got, Ok(Action::Report(r)) if r == all), "{argv:?}");
            assert_eq!(reports, all, "{argv:?}");
        }
        let (got, reports) = reported(&["-v", "-h"]);
        let help_and_version = Reports {
            help: true,
            field_help: false,
            version: true,
            device_cache: false,
        };
        assert!(matches!(got, Ok(Action::Report(r)) if r == help_and_version));
        assert_eq!(reports, help_and_version);
        // With an error, each is still recorded, and the parse is the error.
        let (got, reports) = reported(&["-W", "-F", "?", "-v"]);
        assert_eq!(got.unwrap_err().to_string(), "illegal option character: W");
        assert_eq!(
            reports,
            Reports {
                help: false,
                field_help: true,
                version: true,
                device_cache: false,
            }
        );
        let (got, reports) = reported(&["-x", "-h"]);
        assert_eq!(got.unwrap_err().to_string(), "-x must accompany +d or +D");
        assert_eq!(reports, Reports::HELP);
        let (got, reports) = reported(&["-p", "1"]);
        assert!(matches!(got, Ok(Action::Run { .. })));
        assert!(!reports.any());
        assert!(Reports::HELP.any() && Reports::FIELD_HELP.any() && Reports::VERSION.any());
    }

    /// A `-u` login is looked up by its bytes (the C's `getpwnam()`), and a
    /// UID named once each way is the C's error whatever the spelling.
    #[test]
    #[cfg(unix)]
    fn a_login_is_looked_up_by_its_bytes() {
        use std::os::unix::ffi::OsStringExt;
        let os = |b: &[u8]| OsString::from_vec(b.to_vec());
        let lookup = |v: &[u8]| match v {
            b"\xff\xfeuser" => UserLookup::Uid(7033),
            b"ab\xffcd" => UserLookup::Uid(7032),
            v if !v.is_empty() && v.iter().all(u8::is_ascii_digit) => String::from_utf8_lossy(v)
                .parse()
                .map_or(UserLookup::Unknown, UserLookup::Uid),
            _ => UserLookup::Unknown,
        };
        let host = HostChecks {
            lookup_user: &lookup,
            ..HostChecks::DEFERRED
        };
        let run =
            |argv: Vec<OsString>| parse_reporting(argv, &SafeFs::in_process(), &no_mounts, &host).0;
        let Ok(Action::Run { selection, .. }) =
            run(vec![os(b"-u"), os(b"ab\xffcd,\xff\xfeuser,7")])
        else {
            panic!("expected a run");
        };
        let uids: Vec<u32> = selection.uids.iter().map(|u| u.uid).collect();
        assert_eq!(uids, [7032, 7033, 7]);
        assert_eq!(selection.uids[0].login, Some(os(b"ab\xffcd")));
        assert_eq!(selection.uids[2].login, None);
        let e = run(vec![os(b"-u"), os(b"^\xff\xfeuser"), os(b"-u7033")]).unwrap_err();
        assert_eq!(e.to_string(), "UID 7033 has been included and excluded.");
        let e = run(vec![os(b"-u"), os(b"\xff\xfeuse")]).unwrap_err();
        assert_eq!(e.to_string(), "can't get UID for \\xff\\xfeuse");
        // `-u a,` is one item, `-u ,` one empty one (UID 0), as before.
        let Ok(Action::Run { selection, .. }) = run(vec![os(b"-u"), os(b"7,")]) else {
            panic!("expected a run");
        };
        assert_eq!(selection.uids.len(), 1);
        // Too long: each byte that is not ASCII as `\xNN`.
        let mut long = b"L".repeat(31);
        long.extend_from_slice("é".as_bytes());
        let e = run(vec![os(b"-u"), os(&long)]).unwrap_err();
        assert_eq!(
            e.to_string(),
            format!(
                "-u login name > 32 characters: {}\\xc3\\xa9",
                "L".repeat(31)
            )
        );
    }

    /// An option that drops its next word unread (`-D`, `-m`, a disabled
    /// `-Z`) does not read it as text, so a word that is not UTF-8 there is
    /// no refusal: the option's own line alone.
    #[test]
    #[cfg(unix)]
    fn a_dropped_word_is_not_read_as_text() {
        use std::os::unix::ffi::OsStringExt;
        let os = |b: &[u8]| OsString::from_vec(b.to_vec());
        let disabled = || false;
        let host = HostChecks {
            selinux_enabled: &disabled,
            ..HostChecks::DEFERRED
        };
        // `-m` is the Linux C's `-m not supported`; on FreeBSD, whose C
        // takes the word for its kernel memory file, lsof-rs's own
        // `unsupported option` (DIVERGENCES 148).
        let dash_m = if cfg!(target_os = "freebsd") {
            "unsupported option: -m"
        } else {
            "-m not supported"
        };
        // Twice: as the words are, read with stand-ins for their bytes; and
        // with a name that holds a stand-in's own character as text, where
        // stand-ins cannot be used, so the dropped word is not marked read
        // as text and only the option's having taken it keeps it unread.
        let stand_in = "\u{10FF41}".as_bytes();
        assert!(!stand_ins_usable(&[os(b"\xff"), os(stand_in)]));
        for extra in [None, Some(stand_in)] {
            for (letter, line) in [
                (&b"-Z"[..], "-Z limited to SELinux"),
                (b"-m", dash_m),
                (b"-D", "unsupported option: -D"),
            ] {
                let mut words = vec![os(letter), os(b"\xff")];
                words.extend(extra.map(os));
                let (got, _) = parse_reporting(words, &SafeFs::in_process(), &no_mounts, &host);
                let e = got.unwrap_err();
                assert!(!e.is_fatal(), "{letter:?} {extra:?}");
                assert_eq!(e.to_string(), line, "{letter:?} {extra:?}");
            }
        }
    }

    /// What an option said before it is refused its value is forgotten,
    /// unless it was printed already: then it stays, and the run still ends.
    #[test]
    fn a_rollback_keeps_what_was_printed() {
        let mut e = Early::default();
        let mark = e.mark();
        e.line("one");
        e.rollback(mark);
        assert!(e.is_empty(), "held, so forgotten");
        let mark = e.mark();
        e.line("two");
        e.told = true;
        e.rollback(mark);
        assert!(!e.is_empty(), "told since the mark: kept");
        let mut f = Early::default();
        f.line("kept");
        let mark = f.mark();
        f.line("gone");
        f.rollback(mark);
        let mut lines = Vec::new();
        f.each_line(&mut |l| lines.push(l.to_string()));
        assert_eq!(lines, ["kept"]);
    }

    /// WTF-8 back to UTF-16, a lone surrogate kept: what a Windows argument
    /// cut at an ASCII byte is put back together from.
    #[test]
    fn wtf8_decodes_to_the_units_it_encodes() {
        let text = "aé😀\u{7f}";
        assert_eq!(
            wtf8_to_wide(text.as_bytes()),
            text.encode_utf16().collect::<Vec<_>>()
        );
        assert_eq!(wtf8_to_wide(b"x\xed\xa0\x80y"), [0x78, 0xd800, 0x79]);
        assert_eq!(wtf8_to_wide(b"\xed\xb0\x80"), [0xdc00]);
        // Nothing an `OsStr` holds, and no panic.
        assert_eq!(wtf8_to_wide(b"\xff\xc3"), [0xfffd, 0xfffd]);
        assert_eq!(wtf8_to_wide(b"\xe2\x82"), [0xfffd, 0xfffd]);
        assert!(wtf8_to_wide(b"").is_empty());
    }

    /// Which options read a value that is not UTF-8 as text, saying the C's
    /// own words about it (DIVERGENCES 92): both prefixes of the ones the
    /// `+` form shares the grammar of, `-d`/`-D`/`-m` and `+c`; not `-c`,
    /// `-u`, `+d`/`+D` or `-e`/`+e`, which read bytes, nor the options that
    /// read digits.
    #[test]
    fn the_options_that_read_a_value_not_utf8_as_text() {
        for c in ['p', 'g', 's', 'i', 'T', 'F', 'x', 'K', 'Z', 'f'] {
            assert!(reads_value_as_text(false, c), "-{c}");
            assert!(reads_value_as_text(true, c), "+{c}");
        }
        for c in ['d', 'D', 'm'] {
            assert!(reads_value_as_text(false, c), "-{c}");
            assert!(!reads_value_as_text(true, c), "+{c}");
        }
        assert!(reads_value_as_text(true, 'c'));
        for c in ['c', 'u', 'e', 'o', 'r', 'S', 'L', 'A', 'k', 'a', 'E', 'w'] {
            assert!(!reads_value_as_text(false, c), "-{c}");
        }
        for c in ['u', 'e', 'o', 'r', 'S', 'L', 'n', 'P'] {
            assert!(!reads_value_as_text(true, c), "+{c}");
        }
    }

    /// An attached value that opens with `-` or `+` is given back, and the
    /// rest of the word read as letters, by every option whose value is
    /// optional (measured: `-g-a` is a bare `-g`, `illegal option
    /// character: -` and `-a`; `-x-a` adds `-x must accompany +d or +D`).
    #[test]
    fn an_attached_value_opening_an_option_is_read_as_letters() {
        let said = |argv: &[&str]| parse(argv.to_vec()).unwrap_err();
        // Windows says its own words for some of these options first (a
        // bare `-g` is refused there: its `-g` is the PPID extension); the
        // value is given back and read as letters all the same.
        let check = |w: &str, want: &str| {
            let got = said(&[w]);
            if cfg!(windows) {
                let c = &want[..want.find('\n').unwrap_or(want.len())];
                assert!(got.contains(c), "{w}: {got}");
            } else {
                assert_eq!(got, want, "{w}");
            }
        };
        check("-g-a", "illegal option character: -");
        check("-s+a", "illegal option character: +");
        check(
            "-F-W",
            "illegal option character: -\nlsof: illegal option character: W",
        );
        check(
            "-x-a",
            "illegal option character: -\nlsof: -x must accompany +d or +D",
        );
        for w in ["-T-a", "-K-a", "-f-a", "-i-a", "+f-a", "+K-a"] {
            check(w, "illegal option character: -");
        }
        // The letters after it are options again: `-g-h` asks for help too.
        check("-g-h", "illegal option character: -");
    }

    /// On Windows, where `-c` reads text, a value holding a lone surrogate
    /// is still refused: `-c` is no option that reads such a value as text
    /// ([`reads_value_as_text`]), and its stand-ins could match no image.
    #[test]
    #[cfg(windows)]
    fn an_option_outside_the_text_options_still_refuses_a_value_not_utf8() {
        use std::os::windows::ffi::OsStringExt;
        let lone = OsString::from_wide(&[0x61, 0xd800]);
        let err = parse(vec![OsString::from("-c"), lone]).unwrap_err();
        assert!(err.starts_with("an argument is not valid UTF-8"), "{err}");
    }

    /// On Windows a path argument holding a lone surrogate is kept as it is,
    /// attached to an option or not, and names no file: never its lossy
    /// spelling's.
    #[test]
    #[cfg(windows)]
    fn a_windows_argument_that_is_not_text_is_kept_and_matches_nothing() {
        use std::os::windows::ffi::OsStringExt;
        let lone = OsString::from_wide(&[0xd800]);
        let Ok(Action::Run { selection, .. }) = parse(vec![lone.clone()]) else {
            panic!("expected a run");
        };
        assert_eq!(selection.paths, std::slice::from_ref(&lone));
        assert_eq!(
            lsof_core::selection::matched_name(&selection.paths[0]),
            None
        );
        let mut attached: Vec<u16> = "+e".encode_utf16().collect();
        attached.push(0xd800);
        assert_eq!(
            os_from_bytes(OsString::from_wide(&attached).as_encoded_bytes()[2..].to_vec()),
            lone
        );
    }

    /// DIVERGENCES 92: a path that is not UTF-8 is a path, read as its bytes
    /// — a bare argument, after `--`, and `+d`/`+D` and `-e`/`+e`, attached
    /// or the next word — and an option that reads text refuses it, at once,
    /// with nothing it said of it kept.
    #[test]
    #[cfg(unix)]
    fn a_path_that_is_not_utf8_is_read_as_bytes() {
        use std::os::unix::ffi::{OsStrExt, OsStringExt};
        let os = |b: &[u8]| OsString::from_vec(b.to_vec());
        // A table with `/m\xff` mounted, for `+e` to name.
        let reader = |_: &MountRequest, _: &SafeFs| MountTable {
            entries: vec![lsof_core::MountEntry {
                dir: os(b"/m\xff"),
                device: Some(1),
                source_resolved: Some("src".into()),
                source_is_block: false,
                fsname: "src".into(),
                kind: lsof_core::MountKind::Regular,
                supplied: false,
            }],
            ..MountTable::default()
        };
        let sel =
            |argv: Vec<OsString>| match parse_with(argv.clone(), &SafeFs::in_process(), &reader) {
                Ok(Action::Run { selection, .. }) => selection,
                other => panic!("{argv:?}: expected Run, got {other:?}"),
            };
        let bad = os(b"bad\xffname");
        assert_eq!(sel(vec![bad.clone()]).paths, std::slice::from_ref(&bad));
        assert_eq!(
            sel(vec![os(b"-n"), os(b"--"), os(b"-x\xfe"), bad.clone()]).paths,
            [os(b"-x\xfe"), bad.clone()]
        );
        // `+e` keeps its value as typed, attached or not; `-e` would read
        // its link, which no such path has.
        for argv in [
            vec![os(b"+e"), os(b"/m\xff/"), bad.clone()],
            vec![os(b"+e/m\xff/"), bad.clone()],
            vec![os(b"+Ue/m\xff/"), bad.clone()],
        ] {
            let s = sel(argv.clone());
            assert_eq!(s.exempt_fs.len(), 1, "{argv:?}");
            assert_eq!(s.exempt_fs[0].path.as_bytes(), b"/m\xff", "{argv:?}");
            assert!(s.exempt_fs[0].plus);
        }
        // `+d`: the directory, under its own bytes.
        let dir = std::env::temp_dir().join(format!("lsof-rs-92-{}", std::process::id()));
        let named = dir.join(std::ffi::OsStr::from_bytes(b"d\xfe"));
        std::fs::create_dir_all(&named).unwrap();
        for argv in [
            vec![os(b"+d"), named.clone().into_os_string()],
            vec![{
                let mut w = b"+D".to_vec();
                w.extend_from_slice(named.as_os_str().as_bytes());
                OsString::from_vec(w)
            }],
        ] {
            let s = sel(argv.clone());
            assert_eq!(s.dir_args.len(), 1, "{argv:?}");
            assert_eq!(s.dir_args[0].dir, named.as_os_str(), "{argv:?}");
        }
        // A missing one is named by its bytes, escaped.
        let err = parse(vec![os(b"+d"), os(b"/nonexist/\xff")]).unwrap_err();
        assert!(err.contains("/nonexist/\\xff"), "{err}");
        let err = parse(vec![os(b"-e"), os(b"\xff")]).unwrap_err();
        assert!(err.contains("\"\\xff\""), "{err}");
        std::fs::remove_dir_all(&dir).unwrap();
        // An option that reads text says the C's own words about a byte
        // that is no character of its grammar, the byte escaped where the C
        // prints it raw (DIVERGENCES 92, 122), and the parse reads on.
        let says = |argv: Vec<OsString>, said: &str| {
            let (got, _) = parse_reporting(
                argv.clone(),
                &SafeFs::in_process(),
                &no_mounts,
                &HostChecks::DEFERRED,
            );
            let e = got.unwrap_err();
            assert!(!e.is_fatal(), "{argv:?}");
            assert_eq!(e.to_string(), said, "{argv:?}");
        };
        says(vec![os(b"-p\xff")], "illegal process ID: \\xff");
        says(vec![os(b"-p"), os(b"1\xfe")], "illegal process ID: 1\\xfe");
        says(
            vec![os(b"-p"), os(b"1,\xff")],
            "illegal process ID: 1,\\xff",
        );
        says(vec![os(b"-g\xc3")], "illegal process group ID: \\xc3");
        says(
            vec![os(b"-s"), os(b"\xff")],
            "unknown -s protocol: \"\\xff\"",
        );
        says(
            vec![os(b"-s"), os(b"TCP:LISTEN,\xff")],
            "unknown TCP state name: \\xff",
        );
        says(
            vec![os(b"-i\xff")],
            "unknown protocol name (\\xff) in: -i \\xff",
        );
        says(
            vec![os(b"-i"), os(b"4\xff")],
            "unknown protocol name (\\xff) in: -i 4\\xff",
        );
        says(
            vec![os(b"-T"), os(b"s\xff")],
            "unsupported TCP/TPI info selection: \\xff",
        );
        says(vec![os(b"-Fp\xc3")], "unknown field: \\xc3");
        says(
            vec![os(b"-x"), os(b"f\xff")],
            "unknown cross-over option: \\xff\nlsof: -x must accompany +d or +D",
        );
        says(
            vec![os(b"-K"), os(b"\xff")],
            "-K not followed by i (but by \\xff)",
        );
        // `-d`'s FD range, the item without its `^`, and a range with no
        // start; `-f`/`+f`, a cluster ending in it included; the `+` forms
        // of the options whose `-` grammar they share; `+Z`, and `-m`/`-D`
        // with their value attached (all measured: the C's words, exit 1).
        for (argv, said) in [
            (
                vec![os(b"-d"), os(b"1-\xff")],
                "non-digit in -d FD range: 1-\\xff",
            ),
            (vec![os(b"-d\xff-1")], "non-digit in -d FD range: \\xff-1"),
            (
                vec![os(b"-d"), os(b"mem,^1-\xff")],
                "non-digit in -d FD range: 1-\\xff",
            ),
            (
                vec![os(b"-d"), os(b"-\xff")],
                "illegal FD range for -d: -\\xff",
            ),
            (vec![os(b"-d-\xff")], "illegal FD range for -d: -\\xff"),
            (
                vec![os(b"-f"), os(b"\xff")],
                "unknown file struct option: \\xff",
            ),
            (vec![os(b"+f\xff")], "unknown file struct option: \\xff"),
            (vec![os(b"-af\xff")], "unknown file struct option: \\xff"),
            // FreeBSD's C has the letter `c`: measured on 14.5, the one
            // line for the byte.
            (
                vec![os(b"-fc\xff")],
                if has_file_struct() {
                    "unknown file struct option: \\xff"
                } else {
                    "unknown file struct option: c\nlsof: unknown file struct option: \\xff"
                },
            ),
            (vec![os(b"+p"), os(b"\xff")], "illegal process ID: \\xff"),
            (vec![os(b"+g\xff")], "illegal process group ID: \\xff"),
            (vec![os(b"+s\xff")], "unknown -s protocol: \"\\xff\""),
            (
                vec![os(b"+i\xff")],
                "unknown protocol name (\\xff) in: -i \\xff",
            ),
            (
                vec![os(b"+x"), os(b"\xff")],
                "unknown cross-over option: \\xff",
            ),
            (vec![os(b"+F\xff")], "unknown field: \\xff"),
            (vec![os(b"+K\xff")], "-K not followed by i (but by \\xff)"),
            (
                vec![os(b"+T"), os(b"\xff")],
                "unsupported TCP/TPI info selection: \\xff",
            ),
            (vec![os(b"+Z\xff")], "-Z limited to SELinux"),
            (
                vec![os(b"-m\xff")],
                if cfg!(target_os = "freebsd") {
                    "unsupported option: -m"
                } else {
                    "-m not supported"
                },
            ),
            (vec![os(b"-D\xff")], "unsupported option: -D"),
        ] {
            let (got, _) = parse_reporting(
                argv.clone(),
                &SafeFs::in_process(),
                &no_mounts,
                &HostChecks {
                    selinux_enabled: &|| false,
                    ..HostChecks::DEFERRED
                },
            );
            let e = got.unwrap_err();
            assert!(!e.is_fatal(), "{argv:?}");
            assert_eq!(e.to_string(), said, "{argv:?}");
        }
        // And reads on, as the C does: `-d 1-\xff -s foo` is both lines.
        says(
            vec![os(b"-d"), os(b"1-\xff"), os(b"-s"), os(b"foo")],
            "non-digit in -d FD range: 1-\\xff\nlsof: unknown -s protocol: \"foo\"",
        );
        // `+c` reads its leading digits, as `atoi()` does.
        assert_eq!(
            sel(vec![os(b"+c"), os(b"1\xff")]).command_width,
            lsof_core::selection::CommandWidth::Chars(1)
        );
        // `-c` and `-u` read bytes, as the C compares them.
        assert_eq!(
            sel(vec![os(b"-a"), os(b"-c"), os(b"x\xff")]).commands,
            [os(b"x\xff")]
        );
        assert_eq!(
            sel(vec![os(b"-c^\xffx"), os(b"-cz\xc3")]).command_excludes,
            [os(b"\xffx")]
        );
        assert_eq!(sel(vec![os(b"-cz\xc3")]).commands, [os(b"z\xc3")]);
        // 20 bytes: past Linux's 15 and FreeBSD's 19 (measured on FreeBSD
        // 14.5: 16 and 19 are taken there, 20 refused in these words).
        let err = parse(vec![os(b"-c"), os(&[0xff; 20])]).unwrap_err();
        assert!(
            err.contains(&format!("\"-c {}\" length (20)", "\\xff".repeat(20))),
            "{err}"
        );
        // A byte that is no character, where a letter stands, is the C's
        // `illegal option character`, each, and the parse reads on.
        let err = parse(vec![os(b"-p"), os(b"1"), os(b"-\xfea")]).unwrap_err();
        assert_eq!(err, "illegal option character: \\xfe");
        let err = parse(vec![os(b"-\xc3\xa9")]).unwrap_err();
        assert_eq!(
            err,
            "illegal option character: \\xc3\nlsof: illegal option character: \\xa9"
        );
        // 0xff is `GetOpt`'s EOF: said, not counted, and the options end
        // there, the next word or this one the first name.
        let s = sel(vec![os(b"-p"), os(b"1"), os(b"-a\xff")]);
        assert!(s.and_mode && s.paths.is_empty() && s.pids == [1]);
        assert_eq!(sel(vec![os(b"-\xff"), os(b"-a")]).paths, [os(b"-a")]);
        let s = sel(vec![os(b"-\xffa"), os(b"-p")]);
        assert_eq!(s.paths, [os(b"-\xffa"), os(b"-p")]);
        assert!(!s.and_mode);
        assert!(sel(vec![os(b"-o3\xff")]).paths.is_empty());
        assert!(sel(vec![os(b"-o"), os(b"3\xff")]).paths.is_empty());
        assert!(sel(vec![os(b"+\xff"), os(b"x")]).paths == [os(b"x")]);
        // Inside what an option gives back after its digits, the names start
        // at the word as it was given, as the C's start at `argv[GOx1]`
        // (measured: `-o $'1\xfft' f` says `status error on 1\xfft`).
        for letter in [&b"-o"[..], b"-S", b"+L", b"-r", b"+r", b"-to"] {
            assert_eq!(
                sel(vec![os(letter), os(b"1\xfft"), os(b"f")]).paths,
                [os(b"1\xfft"), os(b"f")],
                "{letter:?}"
            );
        }
        let s = sel(vec![os(b"-o"), os(b"1t\xffa")]);
        assert!(s.terse);
        assert_eq!(s.paths, [os(b"1t\xffa")]);
        // Ending it, the next word is the first.
        assert_eq!(
            sel(vec![os(b"-o"), os(b"1t\xff"), os(b"-a")]).paths,
            [os(b"-a")]
        );
        // `-o 34\xfe`: the letters after `-o`'s digits are the word's own
        // bytes under the prefix, not its digits.
        let err = parse(vec![os(b"-o"), os(b"34\xfe")]).unwrap_err();
        assert_eq!(err, "illegal option character: \\xfe");
        // A word that holds a stand-in's character as text has no stand-ins:
        // its letters stop at its first byte that is no character, as
        // before, and what its letters said stays.
        let mut w = b"-".to_vec();
        w.extend_from_slice("\u{10ff41}".as_bytes());
        w.extend_from_slice(b"\xfe\xfd");
        let (got, _) = parse_reporting(
            vec![OsString::from_vec(w.clone())],
            &SafeFs::in_process(),
            &no_mounts,
            &HostChecks::DEFERRED,
        );
        let e = got.unwrap_err();
        assert!(e.is_fatal());
        assert_eq!(
            e.to_string(),
            format!(
                "illegal option character: \\xf4\nlsof: illegal option character: \\x8f\n\
                 lsof: illegal option character: \\xbd\nlsof: illegal option character: \\x81\n\
                 lsof: an argument is not valid UTF-8, which lsof-rs cannot take: {}",
                shown_bytes(&w)
            )
        );
        // So does an option's value that is not UTF-8, in a command line
        // that holds such a character anywhere, and what was said before it
        // stays: `-W` is its own line.
        let (got, _) = parse_reporting(
            vec![
                os(b"-W"),
                os(b"-s"),
                os(b"\xff"),
                os("\u{10ff41}".as_bytes()),
            ],
            &SafeFs::in_process(),
            &no_mounts,
            &HostChecks::DEFERRED,
        );
        assert_eq!(
            got.unwrap_err().to_string(),
            "illegal option character: W\nlsof: an argument is not valid UTF-8, which lsof-rs cannot take: \\xff"
        );
        // An option that drops its next word unread does not read it.
        assert!(parse(vec![os(b"-D"), os(b"\xff")]).is_err_and(|e| !e.contains("UTF-8")));
        // `-o` takes no word without digits: the word is a path.
        assert_eq!(sel(vec![os(b"-o"), bad.clone()]).paths, [bad]);
    }
}
