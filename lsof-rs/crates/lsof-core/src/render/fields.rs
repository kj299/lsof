//! `-F` machine-readable field output (lsof's scripting format).
//!
//! Output is a flat stream of `<letter><value><terminator>` tokens. A `p` token
//! starts a process set; an `f` token starts a file within it. The terminator
//! is newline by default, or NUL with `-F0`.
//!
//! The letters and, just as importantly, their **order** come from the C's
//! `print.c`, which walks a fixed sequence and prints each selected field that
//! has a value:
//!
//! * process set — `p` pid, `K` task id and `M` task command (a `-K` task
//!   entry only), `g` pgid, `R` ppid, `c` command, `u` uid, `L` login/user;
//! * file set — `f` fd, `a` access, `l` lock, `t` type, `G` file flags,
//!   `d` device character code, `D` device number, `s` size, `o` offset,
//!   `i` node, `k` link count, `P` protocol, `n` name, then the `T` TCP/TPI
//!   tokens, which the C emits *after* the name.
//!
//! A consumer that reads `-F` as a stream keyed on the letter does not care,
//! but one that pipes both binaries through `diff` does, and so does anything
//! that treats the first `T` after `n` as the end of a record.
//!
//! Bare `-F` selects **all standard fields** — Lsof.8: "When the field
//! selection character list is empty, all standard fields are selected (except
//! the raw device field, security context and zone field for compatibility
//! reasons)". When `only` is `Some`, only those letters are emitted; `p` is
//! the one field that is "always selected", and `f` is emitted only when it is
//! asked for, so `-Fcn` yields `p`, `c`, `n` and no `f`.
//!
//! Two fields are emitted **empty rather than omitted**, because the C does:
//! `a` is a space when the access mode is unknown, and `l` is a space when the
//! file holds no lock. A consumer keying on field presence would otherwise see
//! a different record shape for those rows.
//!
//! The `c` (command), `L` (user) and `n` (name) values are escaped through
//! [`Escaper`] exactly as lsof's `print.c` passes them through
//! `safestrprt(…, 0)`: a control character in a name can neither drive the
//! terminal nor forge a field or record boundary — the terminators (`\n`, or
//! `\0` under `-F0`) cannot appear inside a value.

use crate::model::{FdType, Process};
use crate::render::fflags::{self, FileFlags, FsShow};
use crate::render::{
    access_code, device_text, lock_code, node_is_protocol, offset_text, tcp_info_socket, Calls,
    Escaper, DEFAULT_OFFSET_DIGITS,
};
use crate::selection::TcpInfoFlags;

/// One letter of the C's field table (`store.c`'s `FieldSel[]`).
#[derive(Clone, Copy, Debug)]
pub struct Field {
    /// The letter.
    pub id: char,
    /// What `-F ?` calls it.
    pub what: &'static str,
    /// Whether `-F ?` lists it.
    pub listed: bool,
    /// Whether a bare `-F` selects it (`select_default_fields()`).
    pub default: bool,
}

/// Whether `-F ?` lists the file structure's count, address and node ID:
/// on FreeBSD, the one platform that records them.
const FILE_STRUCT_LISTED: bool = cfg!(target_os = "freebsd");

/// The C's field table, in its order: every letter `-F` accepts, and
/// how `-F ?` and a bare `-F` treat it.
///
/// The C accepts every letter here, and refuses any other with `lsof: unknown
/// field: x`. Its list leaves out what its Linux build compiles away — the
/// file structure's share count, address and node ID, and zones — and the
/// security context unless SELinux is on. lsof-rs lists the same letters on
/// every platform. The default set is every letter but the raw device number
/// (left out "for compatibility"), the security context and the zone. A
/// letter the C accepts need not print anything: `C`, `F`, `N`, `z` and `Z`
/// never do here, as none does on a Linux host without SELinux. FreeBSD's C
/// lists and prints `C`, `F` and `N` (`HASFSTRUCT` with none of its
/// `HASNOFS*`, `usage.c:808-833`), and so does lsof-rs there (DIVERGENCES
/// 142).
pub const FIELD_TABLE: &[Field] = &[
    Field {
        id: 'a',
        what: "access: r = read; w = write; u = read/write",
        listed: true,
        default: true,
    },
    Field {
        id: 'c',
        what: "command name",
        listed: true,
        default: true,
    },
    Field {
        id: 'C',
        what: "file struct share count",
        listed: FILE_STRUCT_LISTED,
        default: true,
    },
    Field {
        id: 'd',
        what: "device character code",
        listed: true,
        default: true,
    },
    Field {
        id: 'D',
        what: "major/minor device number as 0x<hex>",
        listed: true,
        default: true,
    },
    Field {
        id: 'f',
        what: "file descriptor",
        listed: true,
        default: true,
    },
    Field {
        id: 'F',
        what: "file struct address as 0x<hex>",
        listed: FILE_STRUCT_LISTED,
        default: true,
    },
    Field {
        id: 'G',
        what: "file flaGs",
        listed: true,
        default: true,
    },
    Field {
        id: 'i',
        what: "inode number",
        listed: true,
        default: true,
    },
    Field {
        id: 'k',
        what: "link count",
        listed: true,
        default: true,
    },
    Field {
        id: 'K',
        what: "task ID (TID)",
        listed: true,
        default: true,
    },
    Field {
        id: 'l',
        what: "lock: r/R = read; w/W = write; u = read/write",
        listed: true,
        default: true,
    },
    Field {
        id: 'L',
        what: "login name",
        listed: true,
        default: true,
    },
    Field {
        id: 'm',
        what: "marker between repeated output",
        listed: true,
        default: true,
    },
    Field {
        id: 'M',
        what: "task comMand name",
        listed: true,
        default: true,
    },
    Field {
        id: 'n',
        what: "comment, name, Internet addresses",
        listed: true,
        default: true,
    },
    Field {
        id: 'N',
        what: "file struct node ID as 0x<hex>",
        listed: FILE_STRUCT_LISTED,
        default: true,
    },
    Field {
        id: 'o',
        what: "file offset as 0t<dec> or 0x<hex>",
        listed: true,
        default: true,
    },
    Field {
        id: 'p',
        what: "process ID (PID)",
        listed: true,
        default: true,
    },
    Field {
        id: 'g',
        what: "process group ID (PGID)",
        listed: true,
        default: true,
    },
    Field {
        id: 'P',
        what: "protocol name",
        listed: true,
        default: true,
    },
    Field {
        id: 'r',
        what: "raw device number as 0x<hex>",
        listed: true,
        default: false,
    },
    Field {
        id: 'R',
        what: "paRent PID",
        listed: true,
        default: true,
    },
    Field {
        id: 's',
        what: "file size",
        listed: true,
        default: true,
    },
    Field {
        id: 'S',
        what: "stream module and device names",
        listed: true,
        default: true,
    },
    Field {
        id: 't',
        what: "file type",
        listed: true,
        default: true,
    },
    Field {
        id: 'T',
        what: "TCP/TPI info",
        listed: true,
        default: true,
    },
    Field {
        id: 'u',
        what: "user ID (UID)",
        listed: true,
        default: true,
    },
    Field {
        id: 'z',
        what: "zone name",
        listed: false,
        default: false,
    },
    Field {
        id: 'Z',
        what: "security context",
        listed: false,
        default: false,
    },
    Field {
        id: '0',
        what: "(zero) use NUL field terminator instead of NL",
        listed: true,
        default: true,
    },
];

/// Whether `-F` accepts `c` as a field letter.
pub fn field_known(c: char) -> bool {
    FIELD_TABLE.iter().any(|f| f.id == c)
}

/// Whether a bare `-F` selects `c`. Of the letters lsof-rs prints, only `r`
/// is left out, so `-F` alone prints no raw device number and `-F -Fr` does.
pub fn field_is_default(c: char) -> bool {
    FIELD_TABLE.iter().any(|f| f.id == c && f.default)
}

/// What `-F ?` writes, which the C writes to stderr (`usage.c`): a heading,
/// then one line per listed letter.
pub fn field_help() -> String {
    let mut out = format!("{}:\tID    field description\n", crate::program::program());
    for f in FIELD_TABLE.iter().filter(|f| f.listed) {
        out.push_str(&format!("\t {}    {}\n", f.id, f.what));
    }
    out
}

/// Render `procs` in `-F` format. `nul` selects NUL line termination (`-F0`);
/// `only` restricts the emitted fields; `tcp_show` is `-T`'s selection, which
/// gates the `T` tokens the same way it gates the table's suffix; `esc` chooses
/// the platform's backslash rule.
pub fn render(
    procs: &[Process],
    nul: bool,
    only: Option<&[char]>,
    tcp_show: TcpInfoFlags,
    esc: Escaper,
) -> String {
    render_with_offset_digits(
        procs,
        nul,
        only,
        tcp_show,
        esc,
        DEFAULT_OFFSET_DIGITS,
        FileFlags::Hex,
    )
}

/// [`render`] with `-o <digits>`'s limit, which the `o` field obeys exactly as
/// the table does: `0t<dec>` up to that many digits, `0x<hex>` past it
/// (`print.c` applies `OffDecDig` in both printers), and with how the `G`
/// field shows the flags. [`render`] shows them in hex, which is what `-F`
/// asks for; a `+f g` after it asks for names, and a `-f g` for nothing.
pub fn render_with_offset_digits(
    procs: &[Process],
    nul: bool,
    only: Option<&[char]>,
    tcp_show: TcpInfoFlags,
    esc: Escaper,
    offset_digits: i32,
    file_flags: FileFlags,
) -> String {
    let mut buf = Vec::new();
    write_with_names(
        &mut buf,
        procs,
        (nul, only, tcp_show, esc),
        offset_digits,
        file_flags,
        &mut |_| None,
        &mut |p| p.login_bytes().map(Box::from),
    )
    .expect("writing to a Vec cannot fail");
    String::from_utf8(buf).expect("every field is a String, so the text is UTF-8")
}

/// [`render_with_offset_digits`], written to `w` a set at a time, each
/// file's NAME first offered to `rename`, which may give back the file as
/// it is to be printed (a socket's hosts and ports named). The C names a
/// socket as it prints its `n` into stdout's buffer, so a reader that goes
/// away stops the lookups at the next write (DIVERGENCES 154); this asks
/// `rename` only once every set before it is in `w`, and a write error
/// ends it at once.
///
/// The `L` field is `login`'s, asked as the C's `printuid()` is
/// (`print.c:2224`): once a process set, where `L` is selected, once the
/// fields before it are in `w`; `None` writes none. A process with no file
/// is no set at all, as the C prints none (`print_proc()`).
pub fn write_with_names(
    w: &mut dyn std::io::Write,
    procs: &[Process],
    (nul, only, tcp_show, esc): (bool, Option<&[char]>, TcpInfoFlags, Escaper),
    offset_digits: i32,
    file_struct: impl Into<FsShow>,
    rename: &mut dyn FnMut(&crate::model::OpenFile) -> Option<crate::model::OpenFile>,
    login: &mut dyn FnMut(&Process) -> Option<Box<[u8]>>,
) -> std::io::Result<()> {
    let FsShow {
        flags: file_flags,
        values: fsv,
    } = file_struct.into();
    let term = if nul { b'\0' } else { b'\n' };
    // No list is the C's default set, which is every letter but a few; a
    // list is exactly those letters (the parser spells out the default set
    // when a letter outside it is added to it, `-F -Fr`).
    let want = |c: char| only.map_or_else(|| field_is_default(c), |s| s.contains(&c));
    // Each field as the C's `print_proc()` prints it, a stdio call at a time
    // ([`Calls`]): most are one `printf("%c%s%c")`; `c` and `n` are a
    // `putchar()`, `safestrprt()`'s calls and a `putchar()`; `s`, `o` and
    // `i` a `putchar()`, a `printf()` and a `putchar()`.
    let mut out = Calls::new();
    // One `printf("%c%s%c", letter, value, Terminator)`.
    macro_rules! push {
        ($c:expr, $v:expr) => {{
            let mut f = Vec::with_capacity(2 + $v.len());
            f.push($c);
            f.extend_from_slice($v.as_bytes());
            f.push(term);
            out.call(f);
        }};
    }
    // `putchar(letter); printf("%s", value); putchar(Terminator)`.
    macro_rules! split {
        ($c:expr, $v:expr) => {{
            out.putc($c);
            out.call($v.as_bytes());
            out.putc(term);
        }};
    }

    for p in procs.iter().filter(|p| !p.files.is_empty()) {
        // `p` is the one field Lsof.8 calls "always selected".
        push!(b'p', &p.pid.to_string());
        // `-K`: the task id and the task's own command, emitted right after
        // `p` and only for a task entry (`print.c`'s HASTASKS block).
        if want('K') {
            if let Some(tid) = p.tid {
                push!(b'K', &tid.to_string());
            }
        }
        if want('M') {
            if let Some(tc) = p.task_command_bytes() {
                let shown = esc.bytes(tc);
                let shown = crate::carried::bytes(&shown);
                out.call([b"M", &*shown, &[term]].concat());
            }
        }
        if want('g') {
            if let Some(pgid) = p.pgid {
                push!(b'g', &pgid.to_string());
            }
        }
        if want('R') {
            if let Some(ppid) = p.ppid {
                push!(b'R', &ppid.to_string());
            }
        }
        if want('c') {
            out.putc(b'c');
            esc.bytes_calls(p.command_bytes(), &mut out);
            out.putc(term);
        }
        if want('u') {
            if let Some(uid) = p.uid {
                push!(b'u', &uid_as_the_c_prints_it(uid).to_string());
            }
        }
        if want('L') {
            out.write_to(w)?;
            if let Some(user) = login(p) {
                {
                    let shown = esc.bytes(&user);
                    let shown = crate::carried::bytes(&shown);
                    out.call([b"L", &*shown, &[term]].concat());
                }
            }
        }
        // In `-F0` a set's last field keeps its NUL and gets a NL after it —
        // `print.c` does `putchar('\0')` for the field, then `putchar('\n')`
        // for the set — so the bytes are `…\0\n`. A consumer that splits the
        // stream on NUL, the whole point of `-F0`, otherwise finds the last
        // field of one set glued to the first field of the next. In default
        // `-F` every field is already NL-terminated and there is none.
        if nul {
            out.putc(b'\n');
        }
        out.write_to(w)?;
        for f in &p.files {
            let renamed = if want('n') { rename(f) } else { None };
            let f = renamed.as_ref().unwrap_or(f);
            // Whether this set printed a field (the C's `lc`).
            let before = out.bytes().len();
            let fd = match f.fd {
                FdType::Handle(n) => n.to_string(),
                _ => f.fd.code(),
            };
            if want('f') {
                push!(b'f', &fd);
            }
            // Empty, not absent: the C prints `a ` and `l ` so every file set
            // has the same shape.
            if want('a') {
                push!(b'a', &access_code(f).unwrap_or(' ').to_string());
            }
            if want('l') {
                push!(b'l', &lock_code(f).unwrap_or(' ').to_string());
            }
            if want('t') && f.file_type.has_code() {
                push!(b't', &f.file_type.code());
            }
            // FreeBSD's file structure (DIVERGENCES 142): `F` its address and
            // `C` its count before `G`, `N` its node address after, each
            // where it is selected, shown (the C's `Fsv`) and recorded.
            let fs = p.file_struct(f);
            if want('F') && fsv.addr {
                if let Some(a) = fs.and_then(|s| s.addr) {
                    push!(b'F', &fflags::kptr(a));
                }
            }
            if want('C') && fsv.count {
                if let Some(n) = fs.and_then(|s| s.count) {
                    push!(b'C', &n.to_string());
                }
            }
            if want('G') {
                // In hex, `0x<file flags>;0x<per-open flags>` (the second is the
                // C's `pof`, which its Linux dialect never sets), or by name
                // after a `+f g` (DIVERGENCES 46).
                if let Some(g) = f.file_flags.filter(|&g| fflags::shown(g, file_flags)) {
                    push!(b'G', &fflags::text(g, file_flags));
                }
            }
            if want('N') && fsv.node {
                if let Some(a) = fs.and_then(|s| s.node) {
                    push!(b'N', &fflags::kptr(a));
                }
            }
            // `d` is the file's device CHARACTER code, `D` its device NUMBER
            // in hex — two different fields, emitted in that order (`print.c`
            // does DEVCH then DEVN), and the C emits whichever it has. `D` is
            // the FILESYSTEM device: for /dev/null the C prints the devtmpfs it
            // lives on, not the 1,3 the DEVICE column shows. On Linux the two
            // are mutually exclusive — the dialect sets a device *string* only
            // for rows with no filesystem device, such as sockets.
            if want('d') {
                if let Some(d) = device_text(f) {
                    push!(b'd', d);
                }
            }
            if want('D') {
                if let Some(dev) = f.fs_device {
                    push!(b'D', &format!("0x{dev:x}"));
                }
            }
            // The device a character or block special names, in hex, after `D`
            // where `print.c` puts it (DIVERGENCES 47).
            if want('r') {
                if let Some(rdev) = f.rdev {
                    push!(b'r', &format!("0x{:x}", rdev.get()));
                }
            }
            if want('s') {
                if let Some(s) = f.size {
                    split!(b's', &s.to_string());
                }
            }
            if want('o') {
                if let Some(o) = f.offset {
                    split!(b'o', &offset_text(o, offset_digits));
                }
            }
            // `i` and `P` are the same cell under two names, and the C picks
            // between them with one discriminant (`Lf->inp_ty`): a row's NODE
            // either *is* an inode or *is* a protocol, never both and never
            // neither. An AF_UNIX row reports its inode like a regular file
            // does, which is the split `print_tcptpi()` makes on
            // `Lf->type == LSOF_FILE_UNIX`; every other socket takes the
            // protocol branch, including AF_PACKET, whose NODE is an ethernet
            // protocol rather than an IP one (`dsock.c` sets `inp_ty = 2`).
            //
            // So `P` is emitted from NODE, not from `socket.protocol`. For an
            // internet row the two are the same string — the backends fill
            // NODE from the protocol — but a packet row's protocol names its
            // *family* and its NODE names the ethernet protocol, and it is the
            // latter the C prints here.
            let node_is_protocol = node_is_protocol(f);
            if want('i') && !node_is_protocol {
                if let Some(n) = &f.node {
                    split!(b'i', n);
                }
            }
            if want('k') {
                if let Some(n) = f.links {
                    push!(b'k', &n.to_string());
                }
            }
            if want('P') && node_is_protocol {
                if let Some(n) = &f.node {
                    push!(b'P', n);
                }
            }
            // Emit NAME only when there is one. Some rows (e.g. `-K` thread
            // `task` rows) have no name; a bare `n` field code with an empty
            // value is just noise. An Internet socket's is the exception:
            // the C prints its `n` whatever `printinaddr()` made of it, and
            // it makes nothing of a NAME too long for its buffer, so the
            // field is empty there (measured: a 4,200-byte host name in
            // the hosts file, DIVERGENCES 154).
            if want('n') && (!f.name.is_empty() || f.is_internet()) {
                out.putc(b'n');
                f.printed_name_calls(&esc, &mut out);
                out.putc(term);
            }
            // The TCP/TPI tokens come last, *after* the name: `print.c` calls
            // `print_tcptpi()` once `printname()` has run.
            // Selecting the `T` field says these tokens may appear; `-T`
            // says which of them do. `print_tcptpi()` consults `Ftcptpi` in
            // both output modes, so the two gates are independent and both
            // apply. (Bare `-F` sets `Ftcptpi` itself — see the CLI.)
            if want('T') {
                // A FreeBSD row's facts are printed only where the C keeps a
                // TCP/TPI record (`print.c:2385`); any other row's wherever it
                // has a socket.
                let bsd = f
                    .socket
                    .as_deref()
                    .and_then(|s| s.tcp.as_ref())
                    .is_some_and(|t| t.bsd.is_some());
                let sock = if bsd {
                    tcp_info_socket(f, None)
                } else {
                    f.socket.as_deref()
                };
                if let Some(sock) = sock {
                    if tcp_show.state {
                        if let Some(st) = sock.shown_state() {
                            push!(b'T', &format!("ST={}", st.as_str()));
                        }
                    }
                    // Extended info as repeated `T` fields with lsof's own
                    // prefixes: QR (read queue), QS (send queue), WR (window
                    // read size = our advertised receive window); each a
                    // `putchar('T')`, a `printf()` and a `putchar()`.
                    if let Some(tcp) = &sock.tcp {
                        if tcp_show.queue {
                            if let Some(q) = tcp.recv_queue {
                                split!(b'T', &format!("QR={q}"));
                            }
                            if let Some(q) = tcp.send_queue {
                                split!(b'T', &format!("QS={q}"));
                            }
                        }
                        if tcp_show.window {
                            if let Some(w) = tcp.recv_window {
                                split!(b'T', &format!("WR={w}"));
                            }
                        }
                        // `-T f` (FreeBSD): `TSO=…`, `TSS=…`, `TTF=…`.
                        if tcp_show.options {
                            if let Some(b) = &tcp.bsd {
                                for part in crate::render::sockopt::parts(b) {
                                    split!(b'T', &part);
                                }
                            }
                        }
                    }
                }
            }
            if nul && out.bytes().len() > before {
                out.putc(b'\n');
            }
            out.write_to(w)?;
        }
    }
    Ok(())
}

/// The uid `-F u` and JSON's `uid` print: the C's `(int)Lp->uid`
/// (`print.c:2085,2222`), so a uid of 2^31 or more is negative, 3000000000
/// being `-1294967296` (measured; DIVERGENCES 68). Two's complement, as the
/// C's cast is on every host it builds for, and never a panic.
pub(crate) fn uid_as_the_c_prints_it(uid: u32) -> i32 {
    i32::from_ne_bytes(uid.to_ne_bytes())
}

#[cfg(test)]
mod tests {

    /// `L` is asked once the fields before it are written, as the C's
    /// `printuid()` is asked once they are in stdout's buffer, and once a
    /// process set (DIVERGENCES 39).
    #[test]
    fn a_login_is_asked_once_the_fields_before_it_are_written() {
        use std::cell::RefCell;
        struct Shared<'a>(&'a RefCell<Vec<u8>>);
        impl std::io::Write for Shared<'_> {
            fn write(&mut self, d: &[u8]) -> std::io::Result<usize> {
                self.0.borrow_mut().extend_from_slice(d);
                Ok(d.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let p = crate::mock::sample_processes().remove(0);
        assert!(!p.files.is_empty());
        let out = RefCell::new(Vec::new());
        let mut at = Vec::new();
        write_with_names(
            &mut Shared(&out),
            &[p.clone(), p.clone()],
            (
                false,
                Some(&['p', 'L', 'f']),
                TcpInfoFlags::default(),
                Escaper::UNIX,
            ),
            DEFAULT_OFFSET_DIGITS,
            FileFlags::Off,
            &mut |_| None,
            &mut |_| {
                at.push(out.borrow().len());
                Some(b"who"[..].into())
            },
        )
        .unwrap_or_default();
        let set = format!("p{}\n", p.pid);
        assert_eq!(at.len(), 2, "{at:?}");
        assert_eq!(at[0], set.len());
        let text = String::from_utf8_lossy(&out.borrow()).into_owned();
        assert!(text.starts_with(&format!("{set}Lwho\nf")), "{text}");
        assert!(
            at[1] > at[0] && text[..at[1]].ends_with(&set),
            "{at:?} {text}"
        );
    }
    use super::*;

    /// Each field is written as `print_proc()`'s calls write it, one
    /// `write()` a call: `printf("%c%s%c")` for most, `putchar('c')`, a
    /// `putc()` a byte and `putchar(Terminator)` for `c` and `n`, and
    /// `putchar()`, `printf()`, `putchar()` for `s`, `o` and `i`.
    #[test]
    fn each_field_is_written_a_c_call_at_a_time() {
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
        let mut p = crate::mock::sample_processes().remove(0);
        p.files.truncate(1);
        p.command = "ab".into();
        p.raw_names = None;
        let f = &mut p.files[0];
        f.name = "n\\x".into();
        f.name_addition = None;
        f.size = Some(42);
        f.offset = None;
        f.node = Some("7".into());
        let mut log = Log(Vec::new());
        write_with_names(
            &mut log,
            std::slice::from_ref(&p),
            (
                false,
                Some(&['c', 'f', 's', 'i', 'n']),
                TcpInfoFlags::default(),
                Escaper::UNIX,
            ),
            DEFAULT_OFFSET_DIGITS,
            FileFlags::Off,
            &mut |_| None,
            &mut |_| None,
        )
        .unwrap();
        let fd = match p.files[0].fd {
            FdType::Handle(n) => n.to_string(),
            _ => p.files[0].fd.code(),
        };
        let want: Vec<String> = [
            format!("p{}\n", p.pid),
            "c".into(),
            "a".into(),
            "b".into(),
            "\n".into(),
            format!("f{fd}\n"),
            "s".into(),
            "42".into(),
            "\n".into(),
            "i".into(),
            "7".into(),
            "\n".into(),
            "n".into(),
            "n".into(),
            "\\\\".into(),
            "x".into(),
            "\n".into(),
        ]
        .to_vec();
        assert_eq!(log.0, want);
    }

    /// A command or login that is not UTF-8 is printed from its bytes, each
    /// byte that is no character `\xNN`, as `safestrprt()` prints it; JSON
    /// keeps the lossy text (DIVERGENCES 92, 93). The table's COMMAND and
    /// USER the same.
    #[test]
    fn a_command_and_login_of_bytes_print_their_bytes() {
        let mut p = crate::mock::sample_processes().remove(0);
        // A process with no file is no set in `-F`, as in the C.
        p.files.clear();
        assert_eq!(
            render(
                std::slice::from_ref(&p),
                false,
                Some(&['c', 'L']),
                TcpInfoFlags::default(),
                Escaper::UNIX,
            ),
            ""
        );
        p.files
            .push(crate::mock::sample_processes().remove(0).files.remove(0));
        p.command = "x\u{fffd}".into();
        p.user = Some("ab\u{fffd}cd".into());
        p.raw_names = Some(Box::new(crate::model::RawNames {
            command: Some(b"x\xff"[..].into()),
            login: Some(b"ab\xffcd"[..].into()),
            task_command: None,
        }));
        let out = render(
            std::slice::from_ref(&p),
            false,
            Some(&['c', 'L']),
            TcpInfoFlags::default(),
            Escaper::UNIX,
        );
        assert_eq!(out, format!("p{}\ncx\\xff\nLab\\xffcd\n", p.pid));
        // `-F M` too: a thread name's own bytes, not U+FFFD's.
        let mut task = p.clone();
        task.tid = Some(7);
        task.task_command = Some("t\u{fffd}".into());
        if let Some(raw) = task.raw_names.as_deref_mut() {
            raw.task_command = Some(b"t\xff"[..].into());
        }
        let out = render(
            std::slice::from_ref(&task),
            false,
            Some(&['M']),
            TcpInfoFlags::default(),
            Escaper::UNIX,
        );
        assert!(out.contains("Mt\\xff\n"), "{out}");
        let table = crate::render::table::render(
            std::slice::from_ref(&p),
            crate::render::table::TableOpts::new(Escaper::UNIX),
        );
        let row = table.lines().nth(1).unwrap_or_default();
        assert!(row.starts_with("x\\xff "), "{table}");
        assert!(row.contains(" ab\\xffcd"), "{table}");
    }

    /// `-F ?` is the C's text to the byte, as `lsof -F ?` wrote it to stderr
    /// on the Linux test host (no SELinux): the table's letters less the five
    /// its build does not list. FreeBSD's C lists three of those, the file
    /// structure's `C`, `F` and `N`: its text on FreeBSD 14.5, to the byte
    /// too, is the same lines with those three among them.
    #[test]
    fn field_help_is_the_cs_text() {
        // Each line, and whether FreeBSD's C alone prints it.
        let lines = [
            ("lsof:\tID    field description\n", false),
            (
                "\t a    access: r = read; w = write; u = read/write\n",
                false,
            ),
            ("\t c    command name\n", false),
            ("\t C    file struct share count\n", true),
            ("\t d    device character code\n", false),
            ("\t D    major/minor device number as 0x<hex>\n", false),
            ("\t f    file descriptor\n", false),
            ("\t F    file struct address as 0x<hex>\n", true),
            ("\t G    file flaGs\n", false),
            ("\t i    inode number\n", false),
            ("\t k    link count\n", false),
            ("\t K    task ID (TID)\n", false),
            (
                "\t l    lock: r/R = read; w/W = write; u = read/write\n",
                false,
            ),
            ("\t L    login name\n", false),
            ("\t m    marker between repeated output\n", false),
            ("\t M    task comMand name\n", false),
            ("\t n    comment, name, Internet addresses\n", false),
            ("\t N    file struct node ID as 0x<hex>\n", true),
            ("\t o    file offset as 0t<dec> or 0x<hex>\n", false),
            ("\t p    process ID (PID)\n", false),
            ("\t g    process group ID (PGID)\n", false),
            ("\t P    protocol name\n", false),
            ("\t r    raw device number as 0x<hex>\n", false),
            ("\t R    paRent PID\n", false),
            ("\t s    file size\n", false),
            ("\t S    stream module and device names\n", false),
            ("\t t    file type\n", false),
            ("\t T    TCP/TPI info\n", false),
            ("\t u    user ID (UID)\n", false),
            (
                "\t 0    (zero) use NUL field terminator instead of NL\n",
                false,
            ),
        ];
        let measured: String = lines
            .iter()
            .filter(|(_, freebsd_only)| !freebsd_only || cfg!(target_os = "freebsd"))
            .map(|(line, _)| *line)
            .collect();
        assert_eq!(field_help(), measured);
        assert_eq!(lines.iter().filter(|(_, f)| *f).count(), 3);
    }

    /// The C accepts every letter of its table and nothing else.
    #[test]
    fn a_field_letter_is_one_the_cs_table_has() {
        for c in "0CDFGKLMNPRSTZacdfgiklmnoprstuz".chars() {
            assert!(field_known(c), "{c}");
        }
        assert_eq!(FIELD_TABLE.len(), 31);
        for c in "xyqQ?/1-+ ".chars() {
            assert!(!field_known(c), "{c:?}");
        }
    }

    /// `-F ?` lists the file structure's `C`, `F` and `N` on FreeBSD alone,
    /// where they are recorded (DIVERGENCES 142); a bare `-F` selects them
    /// everywhere, as the C's table does.
    #[test]
    fn the_file_structure_fields_are_listed_on_freebsd_alone() {
        for c in ['C', 'F', 'N'] {
            let f = FIELD_TABLE.iter().find(|f| f.id == c).unwrap();
            assert_eq!(f.listed, cfg!(target_os = "freebsd"), "{c}");
            assert!(f.default, "{c}");
        }
        assert!(FIELD_TABLE
            .iter()
            .filter(|f| !"CFNZz".contains(f.id))
            .all(|f| f.listed));
    }

    /// An Internet socket's NAME prints, empty or not, as the C's `n`
    /// (DIVERGENCES 154); any other row's empty one is left out.
    #[test]
    fn an_internet_sockets_empty_name_is_an_empty_n() {
        use crate::model::{FileType, Protocol, SocketInfo};
        let mut p = crate::mock::sample_processes().remove(0);
        p.files.truncate(1);
        p.files[0].name.clear();
        let mut inet = p.files[0].clone();
        inet.file_type = FileType::Ipv4;
        inet.socket = Some(Box::new(SocketInfo {
            protocol: Protocol::Udp,
            local: Some("127.0.0.1:5000".parse().unwrap()),
            remote: None,
            state: None,
            tcp: None,
            bound: None,
        }));
        let only = Some(&['n'][..]);
        let plain = render(
            std::slice::from_ref(&p),
            false,
            only,
            TcpInfoFlags::default(),
            Escaper::UNIX,
        );
        assert!(!plain.contains("\nn\n"), "{plain:?}");
        p.files[0] = inet;
        let out = render(
            std::slice::from_ref(&p),
            false,
            only,
            TcpInfoFlags::default(),
            Escaper::UNIX,
        );
        assert!(out.ends_with("\nn\n"), "{out:?}");
    }
}
