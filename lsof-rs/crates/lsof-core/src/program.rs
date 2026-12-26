//! The name lsof's messages open with: the C's `Pn`.
//!
//! The C takes the last part of `argv[0]` (`src/main.c:157-161`) and opens
//! each message, `-V` line and heading with it, so a run through a symlink
//! or a copy named `lsof-c` says `lsof-c: …` (DIVERGENCES 188). The binary
//! registers it once, at its start; unregistered, it is `lsof`.

use std::ffi::OsStr;
use std::sync::OnceLock;

use crate::render::Escaper;

static PROGRAM: OnceLock<String> = OnceLock::new();

/// Register the name from `argv0`, after the locale
/// ([`crate::set_ctype`]), as it is escaped here. The first registration
/// stands. Not on Windows, where the C does not run: a name typed there may
/// or may not end in `.exe`, and the messages keep `lsof`.
pub fn set(argv0: &OsStr) {
    if !cfg!(windows) {
        let _ = PROGRAM.set(shown(argv0.as_encoded_bytes()));
    }
}

/// The program's name, ready to print: escaped, any byte that is not UTF-8
/// carried ([`crate::carried`]).
pub fn program() -> &'static str {
    PROGRAM.get().map_or("lsof", String::as_str)
}

/// What follows `argv0`'s last `/`, or all of it (`strrchr()`): nothing for
/// one that ends in `/` or is empty, as in the C. The C prints it raw; here
/// it is escaped as every other text a caller chooses is (DIVERGENCES 122).
fn shown(argv0: &[u8]) -> String {
    let name = argv0.rsplit(|&b| b == b'/').next().unwrap_or(argv0);
    Escaper::for_host().bytes(name).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_name_is_what_follows_the_last_slash() {
        for (argv0, name) in [
            (&b"lsof"[..], "lsof"),
            (b"/usr/bin/lsof", "lsof"),
            (b"./a/lsof-c", "lsof-c"),
            (b"-lsof", "-lsof"),
            (b"my lsof", "my lsof"),
            (b"dir/", ""),
            (b"", ""),
        ] {
            assert_eq!(shown(argv0), name, "{argv0:?}");
        }
    }

    #[test]
    fn a_hostile_name_reaches_no_terminal_raw() {
        assert_eq!(shown(b"/x/\x1b[2J\n\x7f\xff"), "^[[2J\\n\\x7f\\xff");
    }

    #[test]
    fn unregistered_it_is_lsof() {
        assert_eq!(program(), "lsof");
    }
}
