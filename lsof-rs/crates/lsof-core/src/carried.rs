//! Bytes that need not be UTF-8, carried in a [`String`] and taken out again
//! exactly as they were.
//!
//! A file name is bytes, and in a locale whose charset is not UTF-8 so is
//! what lsof prints of it, where the model's `name`, the messages and the
//! printed additions are `String`s. Decoded lossily, a byte that is no
//! character was U+FFFD from then on, and neither the C's `\xe9` nor, under
//! an ISO-8859-1 locale, its raw 0xe9 could be printed (DIVERGENCES 93, 187).
//!
//! Each byte that is part of no UTF-8 character is carried as one character
//! of the last private-use plane's last block, U+10FF00 + the byte, so
//! U+10FF80 to U+10FFFF. Text that really holds one of those characters has
//! its four bytes carried the same way, so no text is carried as another's
//! carrier: [`bytes`] of [`carry`] is always what was given, and nobody can
//! name a file so that it is read as bytes it does not have.
//!
//! What is carried: [`crate::OpenFile::name`] as a Unix backend sets it, and
//! everything [`crate::Escaper`] returns. The writers take the bytes out
//! ([`crate::render::Calls`], [`crate::safefs::write_stderr`]).

use std::borrow::Cow;

/// The first carrier: byte 0x80's. A byte below that is always a character.
const FIRST: u32 = 0x10_FF80;

/// The byte every carrier's UTF-8 opens with (as does every character past
/// U+100000): text without one has none to look for.
const LEAD: u8 = 0xf4;

/// What carries `b`, a byte from 0x80 up.
fn carrier(b: u8) -> char {
    char::from_u32(FIRST - 0x80 + u32::from(b)).unwrap_or(char::REPLACEMENT_CHARACTER)
}

/// The byte `c` carries, if it is a carrier.
fn carried_by(c: char) -> Option<u8> {
    u32::from(c)
        .checked_sub(FIRST)
        .and_then(|n| u8::try_from(n + 0x80).ok())
}

/// `b` as text [`bytes`] gives back as it is: borrowed where it is UTF-8 and
/// holds no carrier's own character, which is nearly always.
pub fn carry(b: &[u8]) -> Cow<'_, str> {
    if let Ok(s) = std::str::from_utf8(b) {
        if !b.contains(&LEAD) || !s.chars().any(|c| carried_by(c).is_some()) {
            return Cow::Borrowed(s);
        }
    }
    let mut out = String::with_capacity(b.len() + 8);
    for chunk in b.utf8_chunks() {
        for c in chunk.valid().chars() {
            if carried_by(c).is_some() {
                out.extend(c.encode_utf8(&mut [0; 4]).bytes().map(carrier));
            } else {
                out.push(c);
            }
        }
        out.extend(chunk.invalid().iter().map(|&b| carrier(b)));
    }
    Cow::Owned(out)
}

/// The bytes `s` carries: its own, each carrier's the byte it stands for.
pub fn bytes(s: &str) -> Cow<'_, [u8]> {
    if !s.as_bytes().contains(&LEAD) || !s.chars().any(|c| carried_by(c).is_some()) {
        return Cow::Borrowed(s.as_bytes());
    }
    let mut out = Vec::with_capacity(s.len());
    for c in s.chars() {
        match carried_by(c) {
            Some(b) => out.push(b),
            None => out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes()),
        }
    }
    Cow::Owned(out)
}

/// The text `s` carries, for a reader that must have UTF-8 (JSON): each
/// sequence that is no character is U+FFFD (DIVERGENCES 93).
pub fn lossy(s: &str) -> Cow<'_, str> {
    match bytes(s) {
        Cow::Borrowed(_) => Cow::Borrowed(s),
        Cow::Owned(b) => Cow::Owned(String::from_utf8_lossy(&b).into_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_name_comes_back_as_it_was() {
        let all: Vec<u8> = (0..=u8::MAX).collect();
        for b in [
            &b""[..],
            b"plain",
            "caf\u{e9} \u{65e5}\u{fffd}".as_bytes(),
            b"\xe9",
            b"a\xffb\xc3",
            b"\xf4\x90\x80\x80",
            "\u{10ff80}\u{10ffff}\u{10ff7f}\u{100000}".as_bytes(),
            "x\u{10ffe9}\u{e9}".as_bytes(),
            b"\xf4\x8f\xbf",
            &all,
        ] {
            assert_eq!(&*bytes(&carry(b)), b, "{b:x?}");
        }
    }

    /// A file really named with a carrier's own character is not read as the
    /// file whose name is the byte it would carry.
    #[test]
    fn no_name_is_carried_as_another() {
        let byte = carry(b"\xe9").into_owned();
        assert_eq!(byte, "\u{10ffe9}");
        let named = carry("\u{10ffe9}".as_bytes()).into_owned();
        assert_ne!(named, byte);
        assert_eq!(&*bytes(&named), "\u{10ffe9}".as_bytes());
    }

    #[test]
    fn text_is_borrowed() {
        for s in ["", "/usr/bin/caf\u{e9}", "\u{10ff7f}", "\u{1f600}"] {
            assert!(matches!(carry(s.as_bytes()), Cow::Borrowed(_)), "{s:?}");
            assert!(matches!(bytes(s), Cow::Borrowed(_)), "{s:?}");
            assert!(matches!(lossy(s), Cow::Borrowed(_)), "{s:?}");
        }
        assert_eq!(lossy(&carry(b"a\xe9b")), "a\u{fffd}b");
    }
}
