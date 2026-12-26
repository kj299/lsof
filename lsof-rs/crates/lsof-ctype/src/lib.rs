//! What the C library says of a character in the locale the environment
//! names: `mbrtowc(3)`, `iswprint(3)` and `isprint_l(3)`.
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

    extern "C" {
        fn mbrtowc(
            wc: *mut libc::wchar_t,
            s: *const c_char,
            n: libc::size_t,
            state: *mut State,
        ) -> libc::size_t;
        fn iswprint(wc: Wint) -> c_int;
        fn isprint_l(c: c_int, locale: libc::locale_t) -> c_int;
    }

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

    /// `isprint(b)`: what `safestrprt()` asks of a byte that opens no
    /// character of two or more, and `safestrprtn()` of every byte.
    pub fn byte_prints(&self, b: u8) -> bool {
        self.0.byte_prints(b)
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
            sys::Locale::named(name).map(Locale)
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

        #[test]
        fn a_locale_that_is_not_there_is_none() {
            assert!(named(c"no_SUCH.locale").is_none());
            let none = Locale(sys::Locale::none());
            assert_eq!(none.step("é".as_bytes()), (1, false));
            assert!(!none.byte_prints(b'a'));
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
