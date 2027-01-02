//! `-c /regex/` under a locale that is not plain UTF-8 (DIVERGENCES 38).
//!
//! The C calls `setlocale(LC_CTYPE, "")`, and `regcomp()` and `regexec()`
//! then read the expression and the command in that locale's charset: under
//! "C" every byte is a character, and none past ASCII is a letter; under
//! ISO-8859-1 0xe9 is one, whose upper case is 0xc9; under EUC-JP two bytes
//! are. What a character is, its classes and its other case are the C
//! library's to say, and reach this crate as a [`Charset`] (`lsof-ctype`
//! fills it). [`super::engine`] runs what is read here; the `regex` crate,
//! which knows UTF-8 alone, is not asked.
//!
//! `LC_COLLATE` is never set by the C lsof, so it is "C" under every
//! locale: a range goes by the value of a byte, and no list has a
//! collating symbol or an equivalence class of more than itself.
//!
//! Under `REG_ICASE` glibc puts the expression and the command in upper
//! case and compares those (`build_upper_buffer()`,
//! `build_wcs_upper_buffer()`), which is done here in the same way.

use std::sync::Arc;

/// The classes a name may ask for, in the order of their bits in
/// [`ByteInfo::classes`]: POSIX's twelve, and FreeBSD's own five.
pub const CLASSES: [&str; 17] = [
    "alpha",
    "alnum",
    "upper",
    "lower",
    "digit",
    "xdigit",
    "space",
    "blank",
    "cntrl",
    "print",
    "graph",
    "punct",
    "number",
    "rune",
    "ideogram",
    "phonogram",
    "special",
];

/// How many of [`CLASSES`] are POSIX's, all that glibc's `regcomp()` takes.
const POSIX_CLASSES: usize = 12;

/// `alpha`, `alnum` and `space`, as bits.
pub(super) const ALPHA: u32 = 1;
pub(super) const ALNUM: u32 = 1 << 1;
pub(super) const SPACE: u32 = 1 << 6;

/// The bit of the class `name`, if the grammar has it.
pub(super) fn class_bit(name: &[u8], posix_only: bool) -> Option<u32> {
    let known = if posix_only {
        CLASSES.get(..POSIX_CLASSES)?
    } else {
        &CLASSES[..]
    };
    let at = known.iter().position(|c| c.as_bytes() == name)?;
    1u32.checked_shl(u32::try_from(at).ok()?)
}

/// What the locale says of a byte.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ByteInfo {
    /// Whether it is a character of its own (`btowc()`). In an expression
    /// FreeBSD refuses one that is none (`REG_ILLSEQ`).
    pub single: bool,
    /// Its classes (`isalpha()` and the rest), a bit each ([`CLASSES`]).
    pub classes: u32,
    /// `toupper()` and `tolower()` of it.
    pub upper: u8,
    pub lower: u8,
}

/// The longest character an encoding here has, in bytes.
pub const ENCODED_MAX: usize = 7;

/// A character as it is encoded, its wide character and its classes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Encoded {
    bytes: [u8; ENCODED_MAX],
    len: u8,
    pub wc: u32,
    pub classes: u32,
}

impl Encoded {
    /// `None` for no bytes, or more than any encoding has.
    pub fn new(bytes: &[u8], wc: u32, classes: u32) -> Option<Self> {
        let mut held = [0; ENCODED_MAX];
        held.get_mut(..bytes.len())?.copy_from_slice(bytes);
        (!bytes.is_empty()).then_some(Self {
            bytes: held,
            len: u8::try_from(bytes.len()).ok()?,
            wc,
            classes,
        })
    }

    pub fn bytes(&self) -> &[u8] {
        self.bytes.get(..usize::from(self.len)).unwrap_or_default()
    }

    /// The byte it is, where it is one.
    fn single(&self) -> Option<u8> {
        match self.bytes() {
            [b] => Some(*b),
            _ => None,
        }
    }
}

/// The character a text opens with, as it is and in upper case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WideChar {
    pub typed: Encoded,
    /// `towupper()` of it, with the bytes it was typed in where the charset
    /// has not that character (`wcrtomb()` fails).
    pub upper: Encoded,
}

/// A charset whose characters may take more bytes than one.
pub trait Multibyte: Send + Sync {
    /// Whether it is UTF-8, which `regcomp()` searches by bytes where it
    /// can (`optimize_utf8()`).
    fn is_utf8(&self) -> bool;
    /// `mbrtowc()` at the start of `text`, from the initial state: `None`
    /// for bytes that are no character, or not a whole one.
    fn first(&self, text: &[u8]) -> Option<WideChar>;
    /// The classes of the wide character numbered as `b`, a byte that is no
    /// character: glibc takes it as that one where it asks whether a word
    /// ends beside it (`build_wcs_buffer()`).
    fn stray(&self, b: u8) -> u32;
}

/// The locale's charset, as `regcomp()` and `regexec()` ask about it.
#[derive(Clone)]
pub struct Charset {
    /// Each byte, by its value.
    pub bytes: Box<[ByteInfo; 256]>,
    /// `None` where every character is one byte (`MB_CUR_MAX` is 1).
    pub wide: Option<Arc<dyn Multibyte>>,
    /// Whether it is UTF-8 with the classes and cases this crate has of its
    /// own, so that only a word operator need be asked of the C library: one
    /// beside a byte that is no character, or one of the letters the `regex`
    /// crate does not count as the C library does.
    pub plain: bool,
}

impl std::fmt::Debug for Charset {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Charset")
            .field("wide", &self.wide.as_ref().map(|w| w.is_utf8()))
            .finish_non_exhaustive()
    }
}

impl Charset {
    /// The "C" locale's: every byte a character, ASCII's classes and cases.
    pub fn c_locale() -> Self {
        let mut bytes = Box::new([ByteInfo::default(); 256]);
        for (b, info) in (0..=u8::MAX).zip(bytes.iter_mut()) {
            let mut classes = 0;
            let is = [
                b.is_ascii_alphabetic(),
                b.is_ascii_alphanumeric(),
                b.is_ascii_uppercase(),
                b.is_ascii_lowercase(),
                b.is_ascii_digit(),
                b.is_ascii_hexdigit(),
                b == b' ' || (b'\t'..=b'\r').contains(&b),
                b == b' ' || b == b'\t',
                b.is_ascii_control(),
                (b' '..=b'~').contains(&b),
                b.is_ascii_graphic(),
                b.is_ascii_punctuation(),
            ];
            for (i, is) in is.into_iter().enumerate() {
                classes |= u32::from(is) << i;
            }
            *info = ByteInfo {
                single: true,
                classes,
                upper: b.to_ascii_uppercase(),
                lower: b.to_ascii_lowercase(),
            };
        }
        Charset {
            bytes,
            wide: None,
            plain: false,
        }
    }

    pub(super) fn byte(&self, b: u8) -> ByteInfo {
        self.bytes.get(usize::from(b)).copied().unwrap_or_default()
    }

    /// Whether a command's `b` is a character of its own. Where none is
    /// longer every byte is, as `regexec()` then reads none by
    /// `mbrtowc()`, in either C library.
    fn stands_alone(&self, b: u8) -> bool {
        self.wide.is_none() || self.byte(b).single
    }

    pub(super) fn is_utf8(&self) -> bool {
        self.wide.as_ref().is_some_and(|w| w.is_utf8())
    }

    /// The character `text` opens with. Bytes that are none are taken one
    /// at a time, and keep their case. `None` for no text.
    pub(super) fn first(&self, text: &[u8]) -> Option<WideChar> {
        let &b = text.first()?;
        if let Some(wide) = &self.wide {
            if let Some(c) = wide.first(text) {
                if c.typed.bytes().len() <= text.len() {
                    return Some(c);
                }
            }
            let typed = Encoded::new(&[b], u32::from(b), wide.stray(b))?;
            return Some(WideChar {
                typed,
                upper: typed,
            });
        }
        let of = |b: u8| Encoded::new(&[b], u32::from(b), self.byte(b).classes);
        Some(WideChar {
            typed: of(b)?,
            upper: of(self.byte(b).upper)?,
        })
    }

    /// The characters of `text`, one after the other.
    pub(super) fn characters(&self, text: &[u8]) -> Vec<WideChar> {
        let mut out = Vec::with_capacity(text.len());
        let mut rest = text;
        while let Some(c) = self.first(rest) {
            rest = rest.get(c.typed.bytes().len()..).unwrap_or_default();
            out.push(c);
        }
        out
    }
}

/// A set of bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Bytes([u64; 4]);

impl Bytes {
    pub(super) fn set(&mut self, b: u8) {
        if let Some(word) = self.0.get_mut(usize::from(b / 64)) {
            *word |= 1 << (b % 64);
        }
    }

    pub(super) fn has(&self, b: u8) -> bool {
        self.0
            .get(usize::from(b / 64))
            .is_some_and(|word| word & (1 << (b % 64)) != 0)
    }

    /// The bytes that are characters of their own and are (or, `negated`,
    /// are not) in the set (`bitset_not()`, `bitset_mask()` by `sb_char`).
    fn of(&self, charset: &Charset, negated: bool) -> Self {
        let mut out = Self::default();
        for b in 0..=u8::MAX {
            if charset.stands_alone(b) && self.has(b) != negated {
                out.set(b);
            }
        }
        out
    }
}

/// One character or byte of an expression: what takes one of a command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Unit {
    /// These bytes, a character's or one that is none.
    Literal(Encoded),
    /// `.`: any character, and where a search goes by characters the rest
    /// of one it is inside of, if that is more than a byte
    /// (`check_node_accept_bytes()`; an expression may hold a byte that
    /// only begins a character).
    Any,
    List(List),
}

/// A bracket expression, or `\w`, `\W`, `\s` or `\S`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct List {
    bytes: Bytes,
    negated: bool,
    /// Whether it asks anything of a character of more bytes than one
    /// (`COMPLEX_BRACKET`).
    complex: bool,
    /// Ranges of wide characters, and classes, for a character of more
    /// bytes than one.
    wide: Vec<(u32, u32)>,
    classes: u32,
}

impl List {
    pub(super) fn byte(&mut self, b: u8) {
        self.bytes.set(b);
    }

    pub(super) fn character(&mut self, c: &Encoded) {
        match c.single() {
            Some(b) => self.bytes.set(b),
            None => self.wide.push((c.wc, c.wc)),
        }
    }

    /// `build_range_exp()`: the bytes from `lo` to `hi` and, where
    /// characters are longer, the wide characters of those numbers.
    pub(super) fn range(&mut self, charset: &Charset, lo: u8, hi: u8) {
        for b in lo..=hi {
            self.bytes.set(b);
        }
        if charset.wide.is_some() {
            self.wide.push((u32::from(lo), u32::from(hi)));
        }
    }

    /// `build_charclass()`.
    pub(super) fn class(&mut self, charset: &Charset, bit: u32) {
        self.classes |= bit;
        for b in 0..=u8::MAX {
            if charset.byte(b).classes & bit != 0 {
                self.bytes.set(b);
            }
        }
    }

    /// Whether a character of more bytes than one is named in the list.
    fn has(&self, c: &Encoded) -> bool {
        if c.classes & self.classes != 0 {
            return true;
        }
        let i = self.wide.partition_point(|&(_, hi)| hi < c.wc);
        self.wide.get(i).is_some_and(|&(lo, _)| lo <= c.wc)
    }

    /// The list, all of it read.
    pub(super) fn done(mut self, charset: &Charset, negated: bool) -> Unit {
        self.complex =
            charset.wide.is_some() && (negated || self.classes != 0 || !self.wide.is_empty());
        self.bytes = self.bytes.of(charset, negated);
        self.negated = negated;
        self.wide.sort_unstable();
        // Ranges in order and apart, for [`List::has`].
        self.wide.dedup_by(|next, last| {
            let joined = next.0 <= last.1;
            if joined {
                last.1 = last.1.max(next.1);
            }
            joined
        });
        Unit::List(self)
    }
}

/// A command as the engine reads it: its characters, and where the word
/// operators hold.
pub(super) struct Text {
    pub(super) bytes: Vec<u8>,
    /// The character of more bytes than one that starts at each offset.
    wide: Vec<Option<Encoded>>,
    /// How many bytes of a character are left at each offset inside one.
    rest: Vec<u8>,
    /// Which bytes are characters of their own.
    single: Bytes,
    /// Where each character starts.
    pub(super) starts: Vec<usize>,
    /// Whether each of them is a word's.
    words: Vec<bool>,
}

impl Text {
    /// `command`, in upper case where `upper`.
    pub(super) fn new(charset: &Charset, command: &[u8], upper: bool) -> Self {
        let characters = charset.characters(command);
        let mut text = Text {
            bytes: Vec::with_capacity(command.len()),
            wide: Vec::with_capacity(command.len()),
            rest: Vec::with_capacity(command.len()),
            single: Bytes::default().of(charset, true),
            starts: Vec::with_capacity(characters.len()),
            words: Vec::with_capacity(characters.len()),
        };
        for c in &characters {
            let c = if upper { &c.upper } else { &c.typed };
            text.starts.push(text.bytes.len());
            text.words
                .push(c.classes & ALNUM != 0 || c.wc == u32::from(b'_'));
            text.wide.push((c.bytes().len() > 1).then_some(*c));
            text.bytes.extend_from_slice(c.bytes());
            text.wide.resize(text.bytes.len(), None);
            let len = c.len.max(1);
            text.rest.push(0);
            text.rest.extend((1..len).map(|i| len.saturating_sub(i)));
        }
        text
    }

    /// Where the word operator `look` holds, an answer an offset. Nothing
    /// before the command or after it is a word's.
    pub(super) fn look(&self, look: &str) -> Vec<bool> {
        let mut holds = vec![false; self.bytes.len().saturating_add(1)];
        let mut before = false;
        let ends = std::iter::once((self.bytes.len(), false));
        let starts = self.starts.iter().copied().zip(self.words.iter().copied());
        for (at, after) in starts.chain(ends) {
            if let Some(h) = holds.get_mut(at) {
                *h = match look {
                    r"\b{start}" => !before && after,
                    r"\b{end}" => before && !after,
                    r"\b" => before != after,
                    _ => before == after,
                };
            }
            before = after;
        }
        holds
    }

    /// How many bytes `unit` takes at `at`, if it does.
    pub(super) fn take(&self, unit: &Unit, by_chars: bool, at: usize) -> Option<usize> {
        let &b = self.bytes.get(at)?;
        let rest = self.rest.get(at).copied().unwrap_or_default();
        if rest > 1 && by_chars {
            match unit {
                Unit::Any => return Some(usize::from(rest)),
                Unit::List(list) if list.complex => {
                    return list.negated.then_some(usize::from(rest));
                }
                _ => {}
            }
        }
        let wide = self.wide.get(at).and_then(Option::as_ref);
        match unit {
            Unit::Literal(c) => self
                .bytes
                .get(at..)?
                .starts_with(c.bytes())
                .then(|| c.bytes().len()),
            Unit::Any => match wide {
                Some(c) => Some(c.bytes().len()),
                None => self.single.has(b).then_some(1),
            },
            Unit::List(list) => match wide {
                Some(c) => (list.has(c) != list.negated).then(|| c.bytes().len()),
                None => list.bytes.has(b).then_some(1),
            },
        }
    }
}
