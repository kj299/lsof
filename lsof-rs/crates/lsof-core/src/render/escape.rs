//! Terminal-safe rendering of text an unprivileged user chooses — the portable
//! equivalent of lsof's `safestrprt()`, `safestrprtn()` and `safepup()` in
//! `lib/misc.c`.
//!
//! A process names itself (`prctl(PR_SET_NAME)`, the image's basename), and
//! anyone who can create a file or a socket names it. COMMAND and NAME are
//! therefore the two cells whose bytes a local user controls outright. Printed
//! raw, an ESC sequence in either drives the terminal of whoever runs lsof —
//! clears the screen, rewrites earlier rows, retitles the window — and a bare
//! `\r` lets a row overwrite its own beginning. The C closes this by printing
//! every byte `isprint()` rejects in a visible form; this module reproduces its
//! exact output so the Linux differential can check it against the real thing.
//!
//! | input | output | rule |
//! |---|---|---|
//! | `\b` `\f` `\n` `\r` `\t` | `\b` `\f` `\n` `\r` `\t` | C-style escape |
//! | other `U+0000..=U+001F` | `^@` `^A` … `^[` … `^_` | caret + (c + 0x40) |
//! | `U+007F` (DEL) | `\x7f` | hex |
//! | space | `\x20` | COMMAND ([`Escaper::command`]) and [`Escaper::text_spaced`] |
//! | `\` | `\\` | Unix style only — see below |
//! | a character past ASCII the locale prints | raw in NAME/`-F` | `iswprint()`, or `isprint()` of its one byte |
//! | any other byte past ASCII | `\xNN` | see below |
//!
//! Two printers because the C has two. The COMMAND column goes through
//! `safestrprtn(…, flags = 2)`: a space counts as unprintable (so
//! `awk '{print $1}'` still gets the whole command) and there is no
//! wide-character path, so under a UTF-8 locale the column is pure ASCII. Only
//! a charset of one byte a character (ISO-8859-1) has bytes past ASCII that
//! `isprint()` passes there. NAME, USER and every `-F` value go through
//! `safestrprt(…, 0)`: spaces are text, and a multibyte character the locale
//! prints is passed through — what `iswprint()` rejects is escaped, byte by
//! byte.
//!
//! Which bytes past ASCII make a character, and whether it prints, is the
//! locale's to say, and this crate has none: the binary registers the C
//! library's answers at its start ([`set_ctype`]; `lsof-ctype`, DIVERGENCES
//! 187). Where nothing is registered (Windows, miri, every unit test), text
//! is UTF-8 and only the C1 controls and the two line separators are
//! escaped. Whatever is registered, a character holding an ASCII control
//! byte is never printed raw.
//!
//! What these methods return may hold bytes that are not UTF-8, carried in
//! the text ([`crate::carried`]).
//!
//! The backslash is escaped so the output is unambiguous: a name that literally
//! contains the two characters `\` `n` must not read like one that contained a
//! newline. That is right where `\` is a rare character and wrong where it is
//! the path separator — on Windows every NAME is `C:\…`, and doubling each
//! separator would make the common case unreadable to close an ambiguity the
//! JSON formats (`-J`/`-j`, the C's `json_puts_escaped()` rules) already close. So the
//! backslash is the one platform-dependent rule; the CLI passes
//! [`Escaper::for_host`].
//!
//! Nothing is allocated when nothing needs escaping — the overwhelmingly
//! common case — because the borrowing functions return [`Cow::Borrowed`].

use std::borrow::Cow;
use std::sync::{Arc, OnceLock};

use crate::posix_regex::Charset;

/// What the locale says of a byte past ASCII, as the C asks it.
pub trait Ctype: Send + Sync {
    /// The step `safestrprt()` takes at the start of `text`, which opens
    /// with a byte past ASCII: its bytes, and whether they print as they
    /// are (`mblen()` and `iswprint()`, else one byte and `isprint()`).
    fn step(&self, text: &[u8]) -> (usize, bool);
    /// `isprint(b)`, all `safestrprtn()` asks.
    fn byte_prints(&self, b: u8) -> bool;
    /// What `-c /regex/` is read by, where that is not plain UTF-8
    /// (DIVERGENCES 38). Asked once.
    fn charset(&self) -> Option<Charset> {
        None
    }
}

static CTYPE: OnceLock<Box<dyn Ctype>> = OnceLock::new();

/// Register what answers for the locale, once, before anything is printed:
/// the C's `setlocale(LC_CTYPE, "")` (`src/main.c:190`). The first
/// registration stands.
pub fn set_ctype(ctype: Box<dyn Ctype>) {
    let _ = CTYPE.set(ctype);
}

/// What answers: what was registered, else [`Utf8`].
fn ctype() -> &'static dyn Ctype {
    CTYPE.get().map_or(&Utf8, |c| &**c)
}

/// The locale's [`Ctype::charset`].
pub(crate) fn charset() -> Option<Arc<Charset>> {
    static CHARSET: OnceLock<Option<Arc<Charset>>> = OnceLock::new();
    // Nothing is kept before there is one to ask.
    let ctype = CTYPE.get()?;
    CHARSET
        .get_or_init(|| ctype.charset().map(Arc::new))
        .clone()
}

/// The rule where no C library is asked: UTF-8, every character printed but
/// [`is_unprintable_unicode`]'s.
struct Utf8;

impl Ctype for Utf8 {
    fn step(&self, text: &[u8]) -> (usize, bool) {
        let len = match text.first() {
            Some(0xc2..=0xdf) => 2,
            Some(0xe0..=0xef) => 3,
            Some(0xf0..=0xf4) => 4,
            _ => 1,
        };
        let c = text
            .get(..len)
            .and_then(|b| std::str::from_utf8(b).ok())
            .and_then(|s| s.chars().next());
        match c {
            Some(c) => (len, !is_unprintable_unicode(c)),
            None => (1, false),
        }
    }
    fn byte_prints(&self, _: u8) -> bool {
        false
    }
}

/// The one platform-dependent rule (whether `\` is escaped) plus the methods
/// that apply the table above.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Escaper {
    /// Escape `\` as `\\`. The C always does; on Windows `\` is the path
    /// separator and stays raw.
    pub backslash: bool,
}

impl Escaper {
    /// The C's behavior on every platform it runs on.
    pub const UNIX: Escaper = Escaper { backslash: true };
    /// Backslash is the path separator, so it is text.
    pub const WINDOWS: Escaper = Escaper { backslash: false };

    /// The style for the platform this binary was built for.
    pub const fn for_host() -> Escaper {
        if cfg!(windows) {
            Escaper::WINDOWS
        } else {
            Escaper::UNIX
        }
    }

    /// NAME, USER and `-F` values: `safestrprt(s, fs, 0)`. Spaces and
    /// characters the locale prints pass through. `s` is text, not carried
    /// bytes ([`crate::carried`]).
    pub fn text<'a>(&self, s: &'a str) -> Cow<'a, str> {
        self.bytes(s.as_bytes())
    }

    /// `safestrprt(s, fs, 2)`: [`Escaper::text`] with a space escaped too,
    /// `\x20`. The C quotes the `-c` name it refuses as too long this way
    /// (`lib/lsof.c:178-182`); measured, `-c 'é a\\<DEL><U+009B>b…'` prints
    /// `é\x20a\\\x7f\xc2\x9bb…`.
    pub fn text_spaced<'a>(&self, s: &'a str) -> Cow<'a, str> {
        self.bytes_spaced(s.as_bytes())
    }

    /// [`Escaper::text_spaced`] for bytes that need not be UTF-8.
    pub fn bytes_spaced<'a>(&self, b: &'a [u8]) -> Cow<'a, str> {
        self.printed(b, Mode::TextSpaced)
    }

    /// [`Escaper::text`] for a name that need not be UTF-8 — a file name, a
    /// link's target — as `safestrprt()` prints one: where `mblen()` finds
    /// no character of two bytes or more, the byte is `isprint()`'s to pass,
    /// else `\xNN`. `nu/\xfe`, measured under UTF-8.
    pub fn bytes<'a>(&self, b: &'a [u8]) -> Cow<'a, str> {
        self.printed(b, Mode::Text)
    }

    /// The COMMAND column: `safestrprtn(s, width, fs, 2)` without the width.
    pub fn command<'a>(&self, s: &'a str) -> Cow<'a, str> {
        self.command_bytes(s.as_bytes())
    }

    /// [`Escaper::command`] for a command that need not be UTF-8.
    pub fn command_bytes<'a>(&self, b: &'a [u8]) -> Cow<'a, str> {
        self.printed(b, Mode::Command)
    }

    /// How many bytes [`Escaper::command_bytes`] prints.
    pub fn command_width(&self, b: &[u8]) -> usize {
        if is_plain(b, Mode::Command, self.backslash) {
            return b.len();
        }
        let mut width = 0usize;
        walk(b, ctype(), Mode::Command, self.backslash, |unit| {
            width += unit.width();
            true
        });
        width
    }

    /// [`Escaper::command`] cut to at most `width` printed bytes — lsof's
    /// `+c`. Like `safestrprtn()`, an escape that does not fit whole is not
    /// started: the cell never ends in half an escape that a reader would take
    /// for a different character. An escape is one **byte's**, as the C's
    /// printer walks bytes (`Escaper::command_cut`): of a character of
    /// several bytes, the bytes that fit are printed (`\xe6\x97` of `日`
    /// in a cell of nine, measured).
    pub fn command_truncated(&self, s: &str, width: usize) -> String {
        self.command_bytes_truncated(s.as_bytes(), width)
    }

    /// [`Escaper::command_truncated`] for a command that need not be UTF-8.
    pub fn command_bytes_truncated(&self, b: &[u8], width: usize) -> String {
        let mut out = Vec::with_capacity(width.min(b.len().saturating_mul(4)));
        self.command_cut(b, width, |unit| unit.push(&mut out));
        crate::carried::carry(&out).into_owned()
    }

    /// `safestrprtn(b, width, fs, 2)`'s walk (`lib/misc.c:1486-1499`), which
    /// COMMAND and TASKCMD are printed by (`src/print.c:831, 871`): a byte
    /// at a time, each either one printed byte or one escape, and the walk
    /// ends at the first that does not fit in what is left of `width`
    /// (`if ((i + cl) > len) break;`), never skipping it for a later,
    /// shorter one. It has no multibyte path, so every byte past ASCII that
    /// `isprint()` does not pass is an escape of its own, `\xNN`, four wide,
    /// whether or not it is part of a character: `é` in a cell with four
    /// left is `\xc3` under UTF-8. lsof-rs had taken a character for one
    /// unit, eight wide for `é`, and printed none of it (a process named
    /// `日本語` had an empty COMMAND cell).
    ///
    /// `put` is handed each unit that fits, in order; the units' printed
    /// width is returned.
    fn command_cut(&self, b: &[u8], width: usize, mut put: impl FnMut(Unit<'_>)) -> usize {
        let mut used = 0usize;
        walk(b, ctype(), Mode::Command, self.backslash, |unit| {
            let w = unit.width();
            if used + w > width {
                return false;
            }
            used += w;
            put(unit);
            true
        });
        used
    }

    /// `b` printed whole in `mode`, borrowed where that is `b` itself, as it
    /// is for almost every cell.
    fn printed<'a>(&self, b: &'a [u8], mode: Mode) -> Cow<'a, str> {
        printed_by(b, ctype(), mode, self.backslash)
    }

    /// [`Escaper::text`] into `out` as `safestrprt()` prints it, a call at a
    /// time: a `putc()` for each byte of a character it prints, a `fputs()`
    /// for each escape.
    pub fn text_calls(&self, s: &str, out: &mut crate::render::Calls) {
        self.bytes_calls(s.as_bytes(), out);
    }

    /// [`Escaper::bytes`] into `out`, a call at a time.
    pub fn bytes_calls(&self, b: &[u8], out: &mut crate::render::Calls) {
        if is_plain(b, Mode::Text, self.backslash) {
            out.each_byte(b);
            return;
        }
        walk(b, ctype(), Mode::Text, self.backslash, |unit| {
            unit.call(out);
            true
        });
    }

    /// [`Escaper::command_bytes_truncated`] into `out`, a call at a time
    /// (`safestrprtn()`'s `putc()`s and `fputs()`s); how many bytes it
    /// printed.
    pub fn command_bytes_truncated_calls(
        &self,
        b: &[u8],
        width: usize,
        out: &mut crate::render::Calls,
    ) -> usize {
        if is_plain(b, Mode::Command, self.backslash) {
            let cut = b.get(..width).unwrap_or(b);
            out.each_byte(cut);
            return cut.len();
        }
        self.command_cut(b, width, |unit| unit.call(out))
    }

    /// [`Escaper::command`] of a string cut to `width`, a call at a time.
    pub fn command_truncated_calls(
        &self,
        s: &str,
        width: usize,
        out: &mut crate::render::Calls,
    ) -> usize {
        self.command_bytes_truncated_calls(s.as_bytes(), width, out)
    }

    /// Whether `b`, bytes said to be in printed form already, hold nothing
    /// this escaper would have kept from the terminal: no ASCII control, and
    /// past ASCII only what the locale prints. (An escape's own backslash is
    /// text here.)
    pub(crate) fn is_printed(&self, b: &[u8]) -> bool {
        let mut clean = true;
        walk(b, ctype(), Mode::Text, false, |unit| {
            clean = matches!(unit, Unit::Raw(_));
            clean
        });
        clean
    }
}

/// Which of the C's two printers is being mirrored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    /// `safestrprt(…, 0)`: space is text, multibyte characters are read.
    Text,
    /// `safestrprt(…, 2)`: space is unprintable, the rest as [`Mode::Text`].
    TextSpaced,
    /// `safestrprtn(…, 2)`: space is unprintable, bytes alone are read.
    Command,
}

/// One step of either printer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Unit<'a> {
    /// A character printed as it is, a `putc()` for each of its bytes.
    Raw(&'a [u8]),
    /// A byte printed as `safepup()` writes it, one `fputs()`.
    Escaped(u8),
}

impl Unit<'_> {
    fn width(self) -> usize {
        match self {
            Unit::Raw(b) => b.len(),
            Unit::Escaped(b) => safepup(b).1,
        }
    }

    fn push(self, out: &mut Vec<u8>) {
        match self {
            Unit::Raw(b) => out.extend_from_slice(b),
            Unit::Escaped(b) => {
                let (text, len) = safepup(b);
                out.extend_from_slice(&text[..len]);
            }
        }
    }

    fn call(self, out: &mut crate::render::Calls) {
        match self {
            Unit::Raw(b) => out.each_byte(b),
            Unit::Escaped(b) => {
                let (text, len) = safepup(b);
                out.call(&text[..len]);
            }
        }
    }
}

/// Whether [`walk`] would hand every byte of `b` over raw and by itself, with
/// no locale to ask: printable ASCII that `mode` does not escape, which
/// almost every name and command is. One pass and no call a byte.
fn is_plain(b: &[u8], mode: Mode, backslash: bool) -> bool {
    let space = mode == Mode::Text;
    b.iter()
        .all(|&c| matches!(c, b' '..=b'~') && (c != b' ' || space) && (c != b'\\' || !backslash))
}

/// `b` a step at a time as the C's two printers take it, each handed to
/// `each`, which ends the walk with `false`. ASCII is every locale's alike,
/// so `ctype` is asked of a byte past it alone; an answer of no bytes, or of
/// more than there are, is one byte that is not printed.
fn walk<'a>(
    b: &'a [u8],
    ctype: &dyn Ctype,
    mode: Mode,
    backslash: bool,
    mut each: impl FnMut(Unit<'a>) -> bool,
) {
    let mut rest = b;
    while let Some(&first) = rest.first() {
        let (len, prints) = match first {
            b'\\' => (1, !backslash),
            b' ' => (1, mode == Mode::Text),
            0..=0x7f => (1, !first.is_ascii_control()),
            _ if mode == Mode::Command => (1, ctype.byte_prints(first)),
            _ => match ctype.step(rest) {
                (len, prints) if (1..=rest.len()).contains(&len) => (len, prints),
                _ => (1, false),
            },
        };
        let (unit, after) = rest.split_at(len);
        rest = after;
        if prints && !unit.iter().any(u8::is_ascii_control) {
            if !each(Unit::Raw(unit)) {
                return;
            }
        } else {
            for &byte in unit {
                if !each(Unit::Escaped(byte)) {
                    return;
                }
            }
        }
    }
}

fn printed_by<'a>(b: &'a [u8], ctype: &dyn Ctype, mode: Mode, backslash: bool) -> Cow<'a, str> {
    if is_plain(b, mode, backslash) {
        return crate::carried::carry(b);
    }
    let mut escaped = false;
    walk(b, ctype, mode, backslash, |unit| {
        escaped = matches!(unit, Unit::Escaped(_));
        !escaped
    });
    if !escaped {
        return crate::carried::carry(b);
    }
    let mut out = Vec::with_capacity(b.len() + 8);
    walk(b, ctype, mode, backslash, |unit| {
        unit.push(&mut out);
        true
    });
    Cow::Owned(match String::from_utf8(out) {
        Ok(s) => match crate::carried::carry(s.as_bytes()) {
            Cow::Borrowed(_) => s,
            Cow::Owned(carried) => carried,
        },
        Err(e) => crate::carried::carry(e.as_bytes()).into_owned(),
    })
}

/// What is unprintable where no C library is asked, and in JSON everywhere:
/// the C0 and C1 control blocks (`char::is_control`, category Cc) and the two
/// Unicode line separators (categories Zl and Zp). JSON escapes the same set
/// (`render/json.rs`), so a name or command a terminal cannot show raw in the
/// table is never raw in `-J`/`-j` either.
pub(crate) fn is_unprintable_unicode(c: char) -> bool {
    c.is_control() || c == '\u{2028}' || c == '\u{2029}'
}

/// `safepup(b)` (`lib/misc.c:1302-1347`): the escape, and its length.
fn safepup(b: u8) -> ([u8; 4], usize) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let two = |second: u8| ([b'\\', second, 0, 0], 2);
    match b {
        0x08 => two(b'b'),
        0x0c => two(b'f'),
        b'\n' => two(b'n'),
        b'\r' => two(b'r'),
        b'\t' => two(b't'),
        b'\\' => two(b'\\'),
        0..=0x1f => ([b'^', b + 0x40, 0, 0], 2),
        _ => (
            [
                b'\\',
                b'x',
                HEX[usize::from(b >> 4)],
                HEX[usize::from(b & 0x0f)],
            ],
            4,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pieces(f: impl FnOnce(&mut crate::render::Calls)) -> Vec<String> {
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
        let mut calls = crate::render::Calls::new();
        f(&mut calls);
        let mut log = Log(Vec::new());
        calls.write_to(&mut log).unwrap();
        log.0
    }

    /// `safestrprt()` a call at a time: a `putc()` for each byte of a
    /// character it prints (each of `é`'s two), one `fputs()` for an
    /// escape, one for each byte's `\xNN` of an escaped multibyte one; and
    /// `safestrprtn()`'s cut. Text already printed is cut the same way, a
    /// `^` before `@` to `_` taken for an escape.
    #[test]
    fn escaped_text_is_cut_where_the_cs_calls_cut_it() {
        assert_eq!(
            pieces(|c| U.text_calls("a\u{1b}\\é\u{9b} ", c)),
            ["a", "^[", "\\\\", "\u{fffd}", "\u{fffd}", "\\xc2", "\\x9b", " "]
        );
        assert_eq!(
            pieces(|c| {
                U.bytes_calls(b"x\xffy", c);
            }),
            ["x", "\\xff", "y"]
        );
        assert_eq!(
            pieces(|c| {
                let used = U.command_bytes_truncated_calls(b"a b\x01c", 5, c);
                assert_eq!(used, 5);
            }),
            ["a", "\\x20"]
        );
        assert_eq!(
            pieces(|c| c.printed("x\\n^Ay\\x7f^a")),
            ["x", "\\n", "^A", "y", "\\x7f", "^", "a"]
        );
    }

    /// A command with nothing to escape is cut to the width too, a `putc()`
    /// a byte, and says how many columns it took.
    #[test]
    fn a_plain_command_is_cut_to_the_width() {
        for (width, want) in [
            (0, ""),
            (7, "abcdefg"),
            (10, "abcdefghij"),
            (12, "abcdefghij"),
        ] {
            let mut calls = crate::render::Calls::new();
            let used = U.command_bytes_truncated_calls(b"abcdefghij", width, &mut calls);
            assert_eq!(
                (used, calls.bytes()),
                (want.len(), want.as_bytes()),
                "{width}"
            );
        }
    }

    /// The pieces reach a sink in order and whole whatever it takes of them:
    /// more of them than one batch has, and a sink that takes a few bytes at
    /// a time.
    #[test]
    fn every_piece_is_written_whatever_the_sink_takes() {
        struct Few(Vec<u8>, usize);
        impl std::io::Write for Few {
            fn write(&mut self, d: &[u8]) -> std::io::Result<usize> {
                let n = d.len().min(self.1);
                self.0.extend_from_slice(&d[..n]);
                Ok(n)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let name = "/a/path/of/letters".repeat(20);
        let mut want = String::new();
        let mut calls = crate::render::Calls::new();
        for n in 0..5 {
            U.text_calls(&name, &mut calls);
            calls.call(format!("call {n}"));
            want.push_str(&format!("{name}call {n}"));
        }
        assert_eq!(calls.bytes(), want.as_bytes());
        let mut few = Few(Vec::new(), 3);
        calls.write_to(&mut few).unwrap();
        assert_eq!(few.0, want.as_bytes());
        // None is held once written, nor after a sink that takes none.
        assert!(calls.bytes().is_empty());
        calls.putc(b'x');
        assert!(calls.write_to(&mut Few(Vec::new(), 0)).is_err());
        assert!(calls.bytes().is_empty());
    }

    /// [`is_plain`]'s short way gives what the walk gives: each ASCII byte
    /// by itself, and among plain ones, in every mode and both styles.
    #[test]
    fn plain_bytes_are_those_the_walk_passes_raw() {
        for mode in [Mode::Text, Mode::TextSpaced, Mode::Command] {
            for backslash in [true, false] {
                for c in 0..=0xffu8 {
                    for b in [vec![c], vec![b'a', c, b'z']] {
                        let mut raw = 0usize;
                        walk(&b, &Utf8, mode, backslash, |u| {
                            raw += usize::from(matches!(u, Unit::Raw([_])));
                            true
                        });
                        assert_eq!(
                            is_plain(&b, mode, backslash),
                            raw == b.len(),
                            "{c:#x} {mode:?} {backslash}"
                        );
                    }
                }
            }
        }
        assert!(is_plain(b"", Mode::Text, true));
    }

    const U: Escaper = Escaper::UNIX;
    const W: Escaper = Escaper::WINDOWS;

    #[test]
    fn plain_text_is_borrowed_not_copied() {
        for s in [
            "",
            "sleep",
            "/usr/lib/x86_64-linux-gnu/libc.so.6",
            "café",
            "C:",
        ] {
            assert!(matches!(U.text(s), Cow::Borrowed(_)), "{s:?}");
            assert!(
                matches!(U.command(s), Cow::Borrowed(_)) || !s.is_ascii(),
                "{s:?}"
            );
        }
        // A space is text in NAME and unprintable in COMMAND.
        assert!(matches!(U.text("a b"), Cow::Borrowed(_)));
        assert_eq!(U.command("a b"), "a\\x20b");
        // On Windows a path is plain text.
        assert!(matches!(W.text("C:\\Windows\\System32"), Cow::Borrowed(_)));
    }

    #[test]
    fn safepup_table_named_escapes_and_carets() {
        assert_eq!(U.text("\x08\x0c\n\r\t"), "\\b\\f\\n\\r\\t");
        assert_eq!(U.text("\x00\x01\x1b\x1f"), "^@^A^[^_");
        assert_eq!(U.text("\x7f"), "\\x7f");
        // The ANSI clear-screen the fuzz target's finding pointed at.
        assert_eq!(U.text("h\x1b[2Jz"), "h^[[2Jz");
    }

    #[test]
    fn a_command_of_bytes_escapes_each_byte_that_is_no_character() {
        assert_eq!(U.command_bytes(b"abc"), "abc");
        assert_eq!(U.command_bytes(b"a\xffb c"), "a\\xffb\\x20c");
        assert_eq!(U.command_bytes("é".as_bytes()), "\\xc3\\xa9");
        assert_eq!(U.command_bytes(b"\xc3\xa9\xff"), "\\xc3\\xa9\\xff");
        // Cut whole: `\xff` needs four.
        assert_eq!(U.command_bytes_truncated(b"ab\xffcd", 5), "ab");
        assert_eq!(U.command_bytes_truncated(b"ab\xffcd", 6), "ab\\xff");
        assert_eq!(U.command_bytes_truncated(b"ab\xffcd", 9), "ab\\xffcd");
        assert_eq!(U.command_bytes_truncated(b"a b\xff", 9), "a\\x20b");
        assert_eq!(U.command_bytes_truncated(b"sleep", 3), "sle");
    }

    #[test]
    fn bytes_escape_what_is_not_utf8_byte_by_byte() {
        // Measured: `+d nu` reports `nu/\xfe` for a file named 0xfe.
        assert_eq!(U.bytes(b"nu/\xfe"), "nu/\\xfe");
        // Valid UTF-8 is `text`, borrowed when nothing needs escaping.
        assert!(matches!(U.bytes("café".as_bytes()), Cow::Borrowed("café")));
        assert_eq!(U.bytes(b"a\x1bb"), "a^[b");
        // A cut sequence is each of its bytes; what follows it is text again,
        // escaped by the same rules.
        assert_eq!(U.bytes(b"\xe2\x82(\\\xa1\xc3\xa9"), "\\xe2\\x82(\\\\\\xa1é");
        assert_eq!(W.bytes(b"C:\\\xff"), "C:\\\\xff");
    }

    #[test]
    fn backslash_is_the_platform_rule() {
        assert_eq!(U.text("a\\n"), "a\\\\n"); // literal `\` `n` stays distinguishable
        assert_eq!(W.text("a\\n"), "a\\n");
        assert_eq!(U.command("C:\\x"), "C:\\\\x");
        assert_eq!(W.command("C:\\x"), "C:\\x");
    }

    #[test]
    fn command_is_pure_ascii_text_keeps_printable_unicode() {
        // COMMAND: safestrprtn has no wide-character path — every non-ASCII
        // byte is hex. NAME/-F: a UTF-8 locale prints é; iswprint() rejects
        // the C1 controls (here U+009B, the 8-bit CSI) and U+2028/U+2029.
        assert_eq!(U.command("é"), "\\xc3\\xa9");
        assert_eq!(U.text("é"), "é");
        assert_eq!(U.text("a\u{9b}b"), "a\\xc2\\x9bb");
        assert_eq!(U.command("a\u{9b}b"), "a\\xc2\\x9bb");
        assert_eq!(
            U.text("a\u{2028}b\u{2029}"),
            "a\\xe2\\x80\\xa8b\\xe2\\x80\\xa9"
        );
        assert_eq!(U.text("\u{200b}\u{202e}"), "\u{200b}\u{202e}"); // Cf: glibc says printable
        assert_eq!(U.text("日本"), "日本");
        assert_eq!(U.command("日"), "\\xe6\\x97\\xa5");
    }

    #[test]
    fn the_differential_fixture_comm_byte_for_byte() {
        // linux_diff.py's fixture C: 15 bytes, one of each class, exactly what
        // the C prints for it in COMMAND (table) and in `-Fc` (text).
        let comm = "h\x1b[2J\r \\\x7f\t\u{e9}\u{9b}z";
        assert_eq!(comm.len(), 15, "TASK_COMM_LEN - 1");
        assert_eq!(
            U.command(comm),
            "h^[[2J\\r\\x20\\\\\\x7f\\t\\xc3\\xa9\\xc2\\x9bz"
        );
        assert_eq!(U.text(comm), "h^[[2J\\r \\\\\\x7f\\t\u{e9}\\xc2\\x9bz");
    }

    #[test]
    fn truncation_counts_printed_bytes_and_never_splits_an_escape() {
        // "a^[b": width 3 keeps the whole escape; width 2 cannot start it.
        assert_eq!(U.command_truncated("a\x1bb", 4), "a^[b");
        assert_eq!(U.command_truncated("a\x1bb", 3), "a^[");
        assert_eq!(U.command_truncated("a\x1bb", 2), "a");
        assert_eq!(U.command_truncated("a\x1bb", 0), "");
        // A 4-byte escape at the boundary is dropped whole (the C breaks, it
        // does not skip to a later, shorter unit).
        assert_eq!(U.command_truncated("a bc", 4), "a");
        assert_eq!(U.command_truncated("a bc", 5), "a\\x20");
        assert_eq!(U.command_truncated("verylongcommandname.exe", 4), "very");
        assert_eq!(U.command_truncated("ab", 99), "ab");
        // Every result is a prefix of the untruncated form and within width.
        let s = "x\u{e9}\t \\y";
        let full = U.command(s);
        for w in 0..=full.len() + 1 {
            let t = U.command_truncated(s, w);
            assert!(t.len() <= w && full.starts_with(&t), "w={w} {t:?}");
        }
    }

    /// `safestrprtn()` walks bytes (`lib/misc.c:1486-1499`): each byte of a
    /// character of several is an escape of its own, four wide, and the
    /// walk ends at the first that does not fit. Measured against the C,
    /// each in COMMAND: `日本語` in the default nine columns is `\xe6\x97`,
    /// `naïve-app` is `na\xc3`, `é` under `+c 1` (a cell of seven, the
    /// title's width) is `\xc3`, `aé` under `+c 4` is `a\xc3`. lsof-rs took
    /// a character for one escape and printed none of it.
    #[test]
    fn a_command_is_cut_between_the_bytes_of_a_character() {
        assert_eq!(U.command_truncated("日本語", 9), "\\xe6\\x97");
        assert_eq!(U.command_truncated("naïve-app", 9), "na\\xc3");
        assert_eq!(U.command_truncated("é", 7), "\\xc3");
        assert_eq!(U.command_truncated("aé", 7), "a\\xc3");
        // Width by width: an escape is started only where all four of its
        // bytes fit.
        for (width, want) in [
            (0, ""),
            (3, ""),
            (4, "\\xc3"),
            (7, "\\xc3"),
            (8, "\\xc3\\xa9"),
            (9, "\\xc3\\xa9z"),
        ] {
            assert_eq!(U.command_truncated("éz", width), want, "width {width}");
        }
        assert_eq!(U.command_truncated("aé", 4), "a");
        assert_eq!(U.command_truncated("aé", 5), "a\\xc3");
        // The walk ends there: a later, shorter unit is not printed in the
        // room the escape left.
        assert_eq!(U.command_truncated("éb", 5), "\\xc3");
        assert_eq!(U.command_truncated("aéb", 4), "a");
        // A command that is not UTF-8 is walked the same way, byte by
        // byte, whether or not its bytes make a character.
        assert_eq!(
            U.command_bytes_truncated("日本語".as_bytes(), 9),
            "\\xe6\\x97"
        );
        assert_eq!(U.command_bytes_truncated(b"\xe6\x97\xff", 9), "\\xe6\\x97");
        assert_eq!(
            U.command_bytes_truncated(b"\xff\xe6\x97\xa5", 9),
            "\\xff\\xe6"
        );
        // Backslash or no backslash, the bytes are cut alike.
        assert_eq!(W.command_truncated("日本語", 9), "\\xe6\\x97");
        // A call at a time, as the C's `fputs()`s make it, and the width
        // used, which the cell is padded from.
        assert_eq!(
            pieces(|c| {
                let used = U.command_truncated_calls("日本語", 9, c);
                assert_eq!(used, 8);
            }),
            ["\\xe6", "\\x97"]
        );
        assert_eq!(
            pieces(|c| {
                let used = U.command_bytes_truncated_calls("naïve-app".as_bytes(), 9, c);
                assert_eq!(used, 6);
            }),
            ["n", "a", "\\xc3"]
        );
        // Every cut is a prefix of the whole, within its width, and the
        // longest one that ends between two of the C's units.
        for s in ["日本語", "naïve-app", "x\u{e9}\t \\y\u{9b}z", "\u{1f600}!"] {
            let full = U.command(s);
            for w in 0..=full.len() + 1 {
                let t = U.command_truncated(s, w);
                assert!(t.len() <= w && full.starts_with(&t), "{s:?} w={w} {t:?}");
                assert_eq!(t, U.command_bytes_truncated(s.as_bytes(), w));
                // Nothing more would have fitted: what follows the cut is
                // an escape too wide for what is left, or nothing.
                let rest = &full[t.len()..];
                let next = if rest.starts_with("\\x") {
                    4
                } else if rest.starts_with('\\') || rest.starts_with('^') {
                    2
                } else {
                    usize::from(!rest.is_empty())
                };
                assert!(
                    next == 0 || t.len() + next > w,
                    "{s:?} w={w} {t:?} {rest:?}"
                );
            }
        }
    }

    /// `safestrprt(…, 2)`, measured on the C's `-c` length message: a space
    /// is `\x20`, é stays raw, the backslash, DEL and U+009B as in `text`.
    #[test]
    fn text_spaced_is_safestrprt_flags_2() {
        assert_eq!(
            U.text_spaced("\u{e9} a\\\x7f\u{9b}b"),
            "\u{e9}\\x20a\\\\\\x7f\\xc2\\x9bb"
        );
        assert_eq!(U.text_spaced("a ba b"), "a\\x20ba\\x20b");
        assert_eq!(U.text_spaced("aa\x1b[2J"), "aa^[[2J");
        assert!(matches!(U.text_spaced("sleep"), Cow::Borrowed(_)));
        assert!(matches!(U.text_spaced("café"), Cow::Borrowed(_)));
    }

    #[test]
    fn output_never_holds_a_control_character() {
        let hostile: String = (0u8..=0x9f)
            .map(char::from)
            .chain("\u{2028}\u{2029}\\ é".chars())
            .collect();
        for e in [U, W] {
            for out in [
                e.text(&hostile),
                e.command(&hostile),
                e.text_spaced(&hostile),
            ] {
                assert!(
                    !out.chars()
                        .any(|c| c.is_control() || c == '\u{2028}' || c == '\u{2029}'),
                    "{out:?}"
                );
            }
            let cmd = e.command(&hostile);
            assert!(cmd.is_ascii() && !cmd.contains(' '), "{cmd:?}");
            assert!(!e.text_spaced(&hostile).contains(' '));
        }
    }

    /// ISO-8859-1's `isprint()`: a byte a character, 0x80 to 0x9f controls.
    struct Latin1;
    impl Ctype for Latin1 {
        fn step(&self, text: &[u8]) -> (usize, bool) {
            (1, self.byte_prints(text[0]))
        }
        fn byte_prints(&self, b: u8) -> bool {
            b >= 0xa0
        }
    }

    /// A charset of two bytes a character whose second may be ASCII, as
    /// Big5's and GB18030's: 0x81 opens a printable one, 0x82 one that is
    /// not.
    struct Double;
    impl Ctype for Double {
        fn step(&self, text: &[u8]) -> (usize, bool) {
            match text {
                [0x81, _, ..] => (2, true),
                [0x82, _, ..] => (2, false),
                _ => (1, false),
            }
        }
        fn byte_prints(&self, _: u8) -> bool {
            false
        }
    }

    /// Answers no C library gives.
    struct Wrong(usize);
    impl Ctype for Wrong {
        fn step(&self, _: &[u8]) -> (usize, bool) {
            (self.0, true)
        }
        fn byte_prints(&self, _: u8) -> bool {
            true
        }
    }

    fn by(ctype: &dyn Ctype, mode: Mode, b: &[u8]) -> Vec<u8> {
        crate::carried::bytes(&printed_by(b, ctype, mode, true)).into_owned()
    }

    /// Measured against the C under `en_US.ISO-8859-1`: 0xe9 is raw in NAME
    /// and in COMMAND, 0x9b, the 8-bit CSI, is `\x9b` in both.
    #[test]
    fn a_charset_of_one_byte_prints_its_own_bytes() {
        for mode in [Mode::Text, Mode::Command] {
            assert_eq!(by(&Latin1, mode, b"a\xe9\x9b\\"), b"a\xe9\\x9b\\\\");
        }
        assert_eq!(
            by(&Latin1, Mode::Text, "é€".as_bytes()),
            b"\xc3\xa9\xe2\\x82\xac"
        );
    }

    /// Measured under `zh_CN.GB18030`: a character whose second byte is a
    /// backslash is raw, both bytes; one that is not printed is a
    /// `safepup()` for each byte, the ASCII one too.
    #[test]
    fn a_second_byte_that_is_ascii_belongs_to_its_character() {
        assert_eq!(by(&Double, Mode::Text, b"\x81\\\\n"), b"\x81\\\\\\n");
        assert_eq!(
            by(&Double, Mode::Text, b"\x8230\x82\\"),
            b"\\x82\\x330\\x82\\\\"
        );
        assert_eq!(by(&Double, Mode::Command, b"\x81\\"), b"\\x81\\\\");
        // Never a control byte, whatever the locale says of its character.
        assert_eq!(by(&Double, Mode::Text, b"\x81\x1b[2J"), b"\\x81^[[2J");
    }

    #[test]
    fn a_length_that_cannot_be_is_one_byte_escaped() {
        for len in [0, 3, usize::MAX] {
            assert_eq!(
                by(&Wrong(len), Mode::Text, b"\xe9\xe9"),
                b"\\xe9\\xe9",
                "{len}"
            );
        }
    }

    /// Text said to be printed is held to what the locale prints.
    #[test]
    fn printed_text_is_checked() {
        assert!(U.is_printed("20,a\\xc3\\\\é,3r".as_bytes()));
        for bad in [&b"a\x1b[2J"[..], b"\x7f", "\u{9b}".as_bytes(), b"\xe9"] {
            assert!(!U.is_printed(bad), "{bad:x?}");
        }
    }

    #[test]
    fn a_commands_width_is_what_it_prints() {
        for b in [&b"sleep"[..], b"a b\x01\\", "é日".as_bytes(), b"\xff\x7f"] {
            assert_eq!(U.command_width(b), U.command_bytes(b).len(), "{b:x?}");
        }
    }
}
