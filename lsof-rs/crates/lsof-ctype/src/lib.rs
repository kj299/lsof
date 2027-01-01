//! What the C library says of a character in the locale the environment
//! names: `mbrtowc(3)`, `iswprint(3)` and `isprint_l(3)`, and for
//! `-c /regex/` its classes and its upper case.
//!
//! The C lsof calls `setlocale(LC_CTYPE, "")` when it starts
//! (`src/main.c:190`), and `safestrprt()` (`lib/misc.c:1385-1453`) then asks
//! `mblen()`, `mbtowc()` and `iswprint()` which bytes of a name are a
//! character that can be printed, and `isprint()` of every other byte.
//! `LC_ALL`, `LC_CTYPE` and `LANG` therefore decide what is escaped, and in
//! which charset a name is read. This crate is the one boundary through
//! which lsof-rs asks the same questions, kept out of `lsof-core`,
//! `lsof-cli` and `lsof-backend-linux`, which stay `#![forbid(unsafe_code)]`
//! (DIVERGENCES 187).
//!
//! `-c /regex/` is read in the same locale by the C's `regcomp()` and
//! `regexec()`, which ask `isalpha()` and the rest of a byte, `iswctype()`
//! of a longer character, and `toupper()` or `towupper()` under `REG_ICASE`:
//! [`Locale::byte`] and [`Locale::character`] (DIVERGENCES 38).
//!
//! # Not the C's calls, but their answers
//!
//! `setlocale()` changes the locale of the whole process and is not safe
//! beside other threads, and `mblen()` and `mbtowc()` keep their state in
//! static memory. Here the locale is an object of its own (`newlocale(3)`,
//! which finds it by the same variables), put in force for the calling
//! thread alone and only around each question (`uselocale(3)`), and the
//! conversion state is a fresh one on the stack for each. glibc's `mblen()`
//! starts from a fresh state each time too (`stdlib/mblen.c`). As the C's
//! `setlocale()` that fails leaves the "C" locale, so does an environment
//! that names no locale here.
//!
//! # Safety
//!
//! Each `unsafe` site has a `SAFETY` comment. No pointer the C library
//! returns is read through: the one it gives is the locale's handle, which
//! is only handed back to it, and never freed. A length it answers is
//! checked against the bytes it was given before it is used (`checked`).
#![deny(unsafe_op_in_unsafe_fn)]

/// A length `mbrtowc()` answered, as the C's `mblen()` test reads it
/// (`if (lnc > 1)`): the bytes of a character of two or more, or `None` for
/// everything `safestrprt()` then takes one byte at a time (a character of
/// one byte, a NUL, and the two errors, which are `(size_t)-1` and `-2`). A
/// length past `given`, the bytes the call was given, is no length.
#[cfg_attr(
    not(all(any(target_os = "linux", target_os = "freebsd"), not(miri))),
    allow(dead_code)
)]
fn checked(answer: usize, given: usize) -> Option<usize> {
    (answer > 1 && answer <= given).then_some(answer)
}

#[cfg(all(any(target_os = "linux", target_os = "freebsd"), not(miri)))]
mod sys {
    use std::ffi::{c_char, c_int, CStr};
    use std::sync::atomic::{AtomicPtr, Ordering};

    /// `mbstate_t`: 8 bytes in glibc and musl, 128 in FreeBSD's libc, there
    /// a union with an `int64_t`. This is as large and as aligned as the
    /// largest, and all zeros is the initial state in every C library
    /// (C11 7.29.6).
    #[repr(C, align(16))]
    struct State([u8; 128]);

    /// `wint_t`: unsigned in glibc and musl, `__ct_rune_t`, an `int`, in
    /// FreeBSD's.
    #[cfg(target_os = "linux")]
    type Wint = std::ffi::c_uint;
    #[cfg(target_os = "freebsd")]
    type Wint = c_int;

    /// `wctype_t`, an `unsigned long` in all three.
    type Class = std::ffi::c_ulong;

    /// The longest `wcrtomb()` writes: `MB_LEN_MAX`, 16 in glibc, less
    /// elsewhere.
    pub const ENCODED: usize = 16;

    extern "C" {
        fn wcrtomb(s: *mut c_char, wc: libc::wchar_t, state: *mut State) -> libc::size_t;
        fn btowc(c: c_int) -> Wint;
        fn towupper(wc: Wint) -> Wint;
        fn wctype(name: *const c_char) -> Class;
        fn iswctype(wc: Wint, class: Class) -> c_int;
        fn toupper_l(c: c_int, locale: libc::locale_t) -> c_int;
        fn tolower_l(c: c_int, locale: libc::locale_t) -> c_int;
        fn isalpha_l(c: c_int, locale: libc::locale_t) -> c_int;
        fn isalnum_l(c: c_int, locale: libc::locale_t) -> c_int;
        fn isupper_l(c: c_int, locale: libc::locale_t) -> c_int;
        fn islower_l(c: c_int, locale: libc::locale_t) -> c_int;
        fn isdigit_l(c: c_int, locale: libc::locale_t) -> c_int;
        fn isxdigit_l(c: c_int, locale: libc::locale_t) -> c_int;
        fn isspace_l(c: c_int, locale: libc::locale_t) -> c_int;
        fn isblank_l(c: c_int, locale: libc::locale_t) -> c_int;
        fn iscntrl_l(c: c_int, locale: libc::locale_t) -> c_int;
        fn isgraph_l(c: c_int, locale: libc::locale_t) -> c_int;
        fn ispunct_l(c: c_int, locale: libc::locale_t) -> c_int;
        fn mbrtowc(
            wc: *mut libc::wchar_t,
            s: *const c_char,
            n: libc::size_t,
            state: *mut State,
        ) -> libc::size_t;
        fn iswprint(wc: Wint) -> c_int;
        fn isprint_l(c: c_int, locale: libc::locale_t) -> c_int;
    }

    /// `isalpha_l()` and the rest.
    type OfByte = unsafe extern "C" fn(c_int, libc::locale_t) -> c_int;

    /// The twelve a byte is asked, in the order of [`super::CLASSES`].
    const OF_BYTE: [OfByte; 12] = [
        isalpha_l, isalnum_l, isupper_l, islower_l, isdigit_l, isxdigit_l, isspace_l, isblank_l,
        iscntrl_l, isprint_l, isgraph_l, ispunct_l,
    ];

    /// The type a `locale_t` points at.
    type Object = std::ffi::c_void;

    /// A locale's handle. Null for one the C library could not give at all.
    /// An `AtomicPtr` because it is shared between threads and is one word
    /// written once.
    #[derive(Debug)]
    pub struct Locale(AtomicPtr<Object>);

    /// Puts the calling thread's own locale back when it is dropped.
    struct Restore(libc::locale_t);

    impl Drop for Restore {
        fn drop(&mut self) {
            // SAFETY: the handle is what `uselocale()` returned on this same
            // thread, the locale in force before (or `LC_GLOBAL_LOCALE`), and
            // nothing in this crate frees a locale.
            unsafe { libc::uselocale(self.0) };
        }
    }

    impl Locale {
        /// The `LC_CTYPE` of the locale `name`; `""` is the environment's.
        pub fn named(name: &CStr) -> Option<Locale> {
            // SAFETY: `name` is a C string, and a null base asks for a new
            // object. `newlocale()` reads the environment, which nothing in
            // lsof-rs changes.
            let made = unsafe {
                libc::newlocale(libc::LC_CTYPE_MASK, name.as_ptr(), std::ptr::null_mut())
            };
            (!made.is_null()).then(|| Locale(AtomicPtr::new(made.cast())))
        }

        /// No locale: nothing past ASCII is printable, as in the "C" one.
        pub fn none() -> Locale {
            Locale(AtomicPtr::new(std::ptr::null_mut()))
        }

        /// `ask`, with this locale in force on this thread; `None`, and
        /// `ask` not run, where there is none.
        fn with<R>(&self, ask: impl FnOnce() -> R) -> Option<R> {
            let handle: libc::locale_t = self.0.load(Ordering::Acquire).cast();
            if handle.is_null() {
                return None;
            }
            // SAFETY: `handle` is not null, so it is what `newlocale()` gave,
            // and it is never freed.
            let before = unsafe { libc::uselocale(handle) };
            if before.is_null() {
                return None;
            }
            let _restore = Restore(before);
            Some(ask())
        }

        /// `isprint(b)` as it is after `setlocale()`: `isprint_l()`, not
        /// `isprint()` under `uselocale()`. FreeBSD's `isprint()` takes the
        /// bytes that are characters of their own to end where the global
        /// locale's do (`__mb_sb_limit`, `_ctype.h`), whatever locale the
        /// thread uses, and so called 0xe9 printable under UTF-8 (measured,
        /// 14.5), where the C's, and `isprint_l()`'s, is not.
        pub fn byte_prints(&self, b: u8) -> bool {
            let handle: libc::locale_t = self.0.load(Ordering::Acquire).cast();
            if handle.is_null() {
                return false;
            }
            // SAFETY: `isprint_l()` is defined for every `unsigned char`;
            // `handle` is not null, so it is what `newlocale()` gave, and it
            // is never freed.
            unsafe { isprint_l(c_int::from(b), handle) != 0 }
        }

        /// `isalpha(b)` and the rest as bits, `toupper(b)` and
        /// `tolower(b)`, as they are after `setlocale()`.
        pub fn byte(&self, b: u8) -> (u32, u8, u8) {
            let handle: libc::locale_t = self.0.load(Ordering::Acquire).cast();
            if handle.is_null() {
                return (0, b, b);
            }
            let c = c_int::from(b);
            let mut classes = 0;
            for (i, is) in OF_BYTE.into_iter().enumerate() {
                // SAFETY: each is defined for every `unsigned char`;
                // `handle` is not null, so it is what `newlocale()` gave,
                // and it is never freed.
                classes |= u32::from(unsafe { is(c, handle) } != 0) << i;
            }
            // SAFETY: as above.
            let cases = unsafe { [toupper_l(c, handle), tolower_l(c, handle)] };
            let [upper, lower] = cases.map(|c| u8::try_from(c).unwrap_or(b));
            (classes, upper, lower)
        }

        /// `btowc(b)`: the character `b` is alone, if it is one.
        pub fn single(&self, b: u8) -> Option<u32> {
            self.with(|| {
                // SAFETY: `btowc()` is defined for every `unsigned char`.
                let wc = unsafe { btowc(c_int::from(b)) } as u32;
                // `WEOF` is -1.
                (wc != u32::MAX).then_some(wc)
            })
            .flatten()
        }

        /// `mbrtowc()` of `text`: its answer, and the character.
        pub fn read(&self, text: &[u8]) -> Option<(usize, u32)> {
            self.with(|| {
                let mut wc: libc::wchar_t = 0;
                let mut state = State([0; 128]);
                let (at, given) = (text.as_ptr().cast(), text.len());
                // SAFETY: as in `wide` below.
                let answer = unsafe { mbrtowc(&mut wc, at, given, &mut state) };
                (answer, wc as u32)
            })
        }

        /// The classes of `wc`, as bits in the order of `names`, by
        /// `iswctype()`. `wc` is a character this locale gave, the upper case
        /// of one, or below 256, which every table has a place for.
        pub fn classes(&self, wc: u32, names: &[&CStr]) -> u32 {
            self.with(|| {
                let mut classes = 0;
                for (i, name) in names.iter().enumerate().take(32) {
                    // SAFETY: `name` is a C string, and the class it names
                    // is asked in the locale that gave it, which is in
                    // force; 0, for a name it has not, is none of any.
                    let is = unsafe {
                        let class = wctype(name.as_ptr());
                        class != 0 && iswctype(wc as Wint, class) != 0
                    };
                    classes |= u32::from(is) << i;
                }
                classes
            })
            .unwrap_or_default()
        }

        /// `towupper()` of a character this locale gave, and the bytes
        /// `wcrtomb()` writes it in: none where the charset has not it.
        pub fn upper(&self, wc: u32) -> (u32, [u8; ENCODED], usize) {
            self.with(|| {
                let mut bytes = [0u8; ENCODED];
                let mut state = State([0; 128]);
                // SAFETY: `wc` is a character of the locale in force.
                let upper = unsafe { towupper(wc as Wint) } as u32;
                // SAFETY: `bytes` has room for the longest character of any
                // locale, and `state` is as large and as aligned as the
                // library's `mbstate_t`; both are this frame's own.
                let len = unsafe {
                    wcrtomb(
                        bytes.as_mut_ptr().cast(),
                        upper as libc::wchar_t,
                        &mut state,
                    )
                };
                (upper, bytes, if len <= ENCODED { len } else { 0 })
            })
            .unwrap_or((wc, [0; ENCODED], 0))
        }

        /// The character of two bytes or more `text` opens with: its length
        /// and `iswprint()` of it.
        pub fn wide(&self, text: &[u8]) -> Option<(usize, bool)> {
            self.with(|| {
                let mut wc: libc::wchar_t = 0;
                let mut state = State([0; 128]);
                let (at, given) = (text.as_ptr().cast(), text.len());
                // SAFETY: `at` is `given` readable bytes, `wc` and `state`
                // are this frame's own, and `state` is at least as large and
                // as aligned as the library's `mbstate_t`.
                let answer = unsafe { mbrtowc(&mut wc, at, given, &mut state) };
                let len = super::checked(answer, given)?;
                // SAFETY: `wc` is a character `mbrtowc()` gave in the locale
                // in force, a value `iswprint()` is defined for; the cast
                // keeps its bits (`wchar_t` and `wint_t` are 32 wide).
                Some((len, unsafe { iswprint(wc as Wint) != 0 }))
            })
            .flatten()
        }
    }
}

#[cfg(not(all(any(target_os = "linux", target_os = "freebsd"), not(miri))))]
mod sys {
    pub const ENCODED: usize = 16;

    /// Where the C library is not asked there is no locale: no value of
    /// this type exists.
    #[derive(Debug)]
    pub enum Locale {}

    impl Locale {
        pub fn byte_prints(&self, _: u8) -> bool {
            match *self {}
        }
        pub fn wide(&self, _: &[u8]) -> Option<(usize, bool)> {
            match *self {}
        }
        pub fn byte(&self, _: u8) -> (u32, u8, u8) {
            match *self {}
        }
        pub fn single(&self, _: u8) -> Option<u32> {
            match *self {}
        }
        pub fn read(&self, _: &[u8]) -> Option<(usize, u32)> {
            match *self {}
        }
        pub fn classes(&self, _: u32, _: &[&std::ffi::CStr]) -> u32 {
            match *self {}
        }
        pub fn upper(&self, _: u32) -> (u32, [u8; ENCODED], usize) {
            match *self {}
        }
    }
}

/// The classes [`Byte::classes`] and [`Character::classes`] have a bit for
/// each, the first the lowest: POSIX's twelve and FreeBSD's own five.
pub const CLASSES: [&std::ffi::CStr; 17] = [
    c"alpha",
    c"alnum",
    c"upper",
    c"lower",
    c"digit",
    c"xdigit",
    c"space",
    c"blank",
    c"cntrl",
    c"print",
    c"graph",
    c"punct",
    c"number",
    c"rune",
    c"ideogram",
    c"phonogram",
    c"special",
];

/// What the locale says of a byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Byte {
    /// Whether it is a character of its own (`btowc()`).
    pub single: bool,
    /// Its classes ([`CLASSES`]).
    pub classes: u32,
    pub upper: u8,
    pub lower: u8,
}

/// A character read from a text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Character {
    /// How many bytes it is.
    pub len: usize,
    pub wc: u32,
    pub classes: u32,
    /// `towupper()` of it, and its classes.
    pub upper: u32,
    pub upper_classes: u32,
    bytes: [u8; sys::ENCODED],
    upper_len: usize,
}

impl Character {
    /// The bytes its upper case is written in, if the charset has it.
    pub fn upper_bytes(&self) -> Option<&[u8]> {
        self.bytes.get(..self.upper_len).filter(|b| !b.is_empty())
    }
}

/// The `LC_CTYPE` of a locale of the C library's.
#[derive(Debug)]
pub struct Locale(sys::Locale);

impl Locale {
    /// The locale `LC_ALL`, `LC_CTYPE` or `LANG` names, the first that is
    /// set: the C's `setlocale(LC_CTYPE, "")`. The "C" locale where that
    /// names none there is. `None` where the C library is not asked: off
    /// Linux and FreeBSD, and under miri.
    pub fn from_environment() -> Option<Locale> {
        #[cfg(all(any(target_os = "linux", target_os = "freebsd"), not(miri)))]
        return Some(Locale(
            sys::Locale::named(c"")
                .or_else(|| sys::Locale::named(c"C"))
                .unwrap_or_else(sys::Locale::none),
        ));
        #[cfg(not(all(any(target_os = "linux", target_os = "freebsd"), not(miri))))]
        None
    }

    /// The locale `name`. `None` where there is none of that name, or the C
    /// library is not asked.
    pub fn named(name: &std::ffi::CStr) -> Option<Locale> {
        #[cfg(all(any(target_os = "linux", target_os = "freebsd"), not(miri)))]
        return sys::Locale::named(name).map(Locale);
        #[cfg(not(all(any(target_os = "linux", target_os = "freebsd"), not(miri))))]
        {
            let _ = name;
            None
        }
    }

    /// `isprint(b)`: what `safestrprt()` asks of a byte that opens no
    /// character of two or more, and `safestrprtn()` of every byte.
    pub fn byte_prints(&self, b: u8) -> bool {
        self.0.byte_prints(b)
    }

    /// What `isalpha()` and the rest, `toupper()` and `tolower()` say of a
    /// byte. FreeBSD's `regcomp()` asks `iswctype()` instead, and has
    /// classes of its own, so its are that one's.
    pub fn byte(&self, b: u8) -> Byte {
        let (classes, upper, lower) = self.0.byte(b);
        Byte {
            single: self.0.single(b).is_some(),
            classes: if cfg!(target_os = "freebsd") {
                self.number_classes(b)
            } else {
                classes
            },
            upper,
            lower,
        }
    }

    /// `iswctype()` of the wide character numbered as `b`, as glibc's
    /// `regexec()` asks of a byte that is no character.
    pub fn number_classes(&self, b: u8) -> u32 {
        self.0.classes(u32::from(b), &CLASSES)
    }

    /// Whether a character may be longer than a byte (`MB_CUR_MAX` is more
    /// than 1): whether some byte begins one it does not end.
    pub fn is_multibyte(&self) -> bool {
        (0x80..=u8::MAX).any(|b| {
            self.0
                .read(&[b])
                .is_some_and(|(answer, _)| answer == usize::MAX - 1)
        })
    }

    /// Whether the charset is UTF-8, by how it reads characters of two,
    /// three and four bytes.
    pub fn is_utf8(&self) -> bool {
        ["\u{e9}", "\u{65e5}", "\u{10400}"].iter().all(|text| {
            let c = text.chars().next().map_or(0, u32::from);
            self.0.read(text.as_bytes()) == Some((text.len(), c))
        })
    }

    /// The character `text` opens with. `None` for bytes that are none or
    /// not a whole one, and for a NUL.
    pub fn character(&self, text: &[u8]) -> Option<Character> {
        let (len, wc) = self.0.read(text)?;
        if len == 0 || len > text.len() {
            return None;
        }
        let (upper, bytes, upper_len) = self.0.upper(wc);
        let classes = self.0.classes(wc, &CLASSES);
        Some(Character {
            len,
            wc,
            classes,
            upper,
            upper_classes: if upper == wc {
                classes
            } else {
                self.0.classes(upper, &CLASSES)
            },
            bytes,
            upper_len,
        })
    }

    /// The step `safestrprt()` takes at the start of `text`: how many bytes,
    /// and whether they are printed as they are. A character of two bytes or
    /// more is one step, printed if `iswprint()` says so; anything else is
    /// one byte, printed if `isprint()` does. `(0, false)` for no text.
    pub fn step(&self, text: &[u8]) -> (usize, bool) {
        let Some(&first) = text.first() else {
            return (0, false);
        };
        self.0
            .wide(text)
            .unwrap_or_else(|| (1, self.byte_prints(first)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_length_is_one_only_within_what_was_given() {
        assert_eq!(checked(2, 2), Some(2));
        assert_eq!(checked(4, 9), Some(4));
        for (answer, given) in [
            (0, 4),
            (1, 4),
            (5, 4),
            (usize::MAX, 4),
            (usize::MAX - 1, 4),
            (2, 0),
        ] {
            assert_eq!(checked(answer, given), None, "{answer} of {given}");
        }
    }

    #[cfg(all(any(target_os = "linux", target_os = "freebsd"), not(miri)))]
    mod asked {
        use super::super::*;

        fn named(name: &std::ffi::CStr) -> Option<Locale> {
            Locale::named(name)
        }

        #[test]
        fn the_c_locale_prints_ascii_alone() {
            let c = named(c"C").expect("every C library has it");
            for b in 0..=u8::MAX {
                assert_eq!(c.byte_prints(b), (0x20..0x7f).contains(&b), "{b:#x}");
            }
            assert_eq!(c.step("é".as_bytes()), (1, false));
            assert_eq!(c.step(b"a\xff"), (1, true));
            assert_eq!(c.step(b""), (0, false));
        }

        #[test]
        fn a_utf8_locale_reads_characters() {
            let u = named(c"C.UTF-8").expect("glibc 2.35 and FreeBSD 13 have it");
            assert_eq!(u.step("é".as_bytes()), (2, true));
            assert_eq!(u.step("日本".as_bytes()), (3, true));
            // The C1 controls, a code point that is not assigned, and the
            // line separator, which FreeBSD's C library prints.
            assert_eq!(u.step("\u{9b}".as_bytes()), (2, false));
            let separator = cfg!(target_os = "freebsd");
            assert_eq!(u.step("\u{2028}".as_bytes()), (3, separator));
            assert_eq!(u.step("\u{378}".as_bytes()), (2, false));
            // No character: a byte at a time, none of them printed, 0xe9 to
            // 0xff neither, which are characters' numbers but no characters.
            for b in 0x80..=0xff {
                assert!(!u.byte_prints(b), "{b:#x}");
            }
            for bad in [&b"\xc3"[..], b"\xff\xff", b"\x80a", b"\xed\xa0\x80"] {
                assert_eq!(u.step(bad), (1, false), "{bad:x?}");
            }
            // One question leaves nothing behind for the next.
            assert_eq!(u.step(b"\xc3"), (1, false));
            assert_eq!(u.step("é".as_bytes()), (2, true));
        }

        /// The bit of a class in [`CLASSES`].
        fn bit(name: &std::ffi::CStr) -> u32 {
            1 << CLASSES.iter().position(|c| *c == name).expect("a class")
        }

        #[test]
        fn the_c_locale_has_asciis_classes_and_cases() {
            let c = named(c"C").expect("there");
            assert!(!c.is_multibyte() && !c.is_utf8());
            for b in 0..=u8::MAX {
                let byte = c.byte(b);
                assert_eq!(
                    (byte.upper, byte.lower),
                    (b.to_ascii_uppercase(), b.to_ascii_lowercase())
                );
                for (class, is) in [
                    (c"alpha", b.is_ascii_alphabetic()),
                    (c"alnum", b.is_ascii_alphanumeric()),
                    (c"upper", b.is_ascii_uppercase()),
                    (c"lower", b.is_ascii_lowercase()),
                    (c"digit", b.is_ascii_digit()),
                    (c"xdigit", b.is_ascii_hexdigit()),
                    (c"space", b == b' ' || (9..=13).contains(&b)),
                    (c"blank", b == b' ' || b == b'\t'),
                    (c"cntrl", b.is_ascii_control()),
                    (c"print", (b' '..=b'~').contains(&b)),
                    (c"graph", b.is_ascii_graphic()),
                    (c"punct", b.is_ascii_punctuation()),
                ] {
                    assert_eq!(byte.classes & bit(class) != 0, is, "{b:#x} {class:?}");
                }
            }
        }

        #[test]
        fn a_utf8_locale_has_characters_with_classes_and_cases() {
            let u = named(c"C.UTF-8").expect("there");
            assert!(u.is_multibyte() && u.is_utf8());
            assert!(u.byte(b'a').single && !u.byte(0xe9).single);
            let e = u.character("é!".as_bytes()).expect("a character");
            assert_eq!((e.len, e.wc, e.upper), (2, 0xe9, 0xc9));
            assert_eq!(e.upper_bytes(), Some("É".as_bytes()));
            assert!(e.classes & bit(c"lower") != 0 && e.classes & bit(c"upper") == 0);
            assert!(e.upper_classes & bit(c"upper") != 0);
            for none in [&b""[..], b"\0", b"\xc3", b"\xff", b"\xa9\xa9"] {
                assert_eq!(u.character(none), None, "{none:x?}");
            }
        }

        #[test]
        fn a_locale_that_is_not_there_is_none() {
            assert!(named(c"no_SUCH.locale").is_none());
            let none = Locale(sys::Locale::none());
            assert_eq!(none.step("é".as_bytes()), (1, false));
            assert!(!none.byte_prints(b'a'));
            assert!(!none.is_multibyte() && !none.is_utf8());
            assert_eq!(none.character(b"a"), None);
        }

        /// Asking changes no locale but the question's own: two threads
        /// asking two locales at once each get their own's answers.
        #[test]
        fn two_locales_are_asked_side_by_side() {
            let u = named(c"C.UTF-8").expect("there");
            let c = named(c"C").expect("there");
            std::thread::scope(|s| {
                for _ in 0..2 {
                    s.spawn(|| {
                        (0..2000).for_each(|_| assert_eq!(u.step("é".as_bytes()), (2, true)))
                    });
                    s.spawn(|| {
                        (0..2000).for_each(|_| assert_eq!(c.step("é".as_bytes()), (1, false)))
                    });
                }
            });
        }
    }
}
