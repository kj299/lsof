//! `-c /regex/`: lsof-core's reading of a POSIX regular expression against
//! glibc's own answers (DIVERGENCES 38).
//!
//! `posix_regex_glibc.txt` holds what glibc 2.39's `regcomp()` and
//! `regexec()` said of 1,500 expressions, each against 62 commands, under
//! `LC_ALL=C.UTF-8` with the flags lsof gives them: for every construct of
//! both syntaxes, every way one is refused, bytes that are no character, and
//! 900 expressions made at random. lsof-rs must say the same of each, but
//! for what DIVERGENCES 38 records: a back-reference glibc takes is refused,
//! and a word operator beside a byte that is no character is not asked.

use std::sync::Arc;

use lsof_core::posix_regex::{
    ByteInfo, Charset, CommandRegex, Dialect, Encoded, Multibyte, WideChar,
};

const TABLE: &str = include_str!("posix_regex_glibc.txt");

fn unhex(text: &str) -> Vec<u8> {
    if text == "-" {
        return Vec::new();
    }
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}

#[test]
fn every_expression_is_read_as_glibc_reads_it() {
    let mut lines = TABLE.lines().filter(|l| !l.starts_with('#'));
    let commands: Vec<Vec<u8>> = lines
        .next()
        .and_then(|l| l.strip_prefix("H "))
        .expect("the commands")
        .split(' ')
        .map(unhex)
        .collect();
    assert_eq!(commands.len(), 62);
    // Under miri, which interprets the engine's compiler, a sample.
    let step = if cfg!(miri) { 300 } else { 1 };
    let (mut cases, mut back_references) = (0, 0);
    for line in lines.step_by(step) {
        let mut fields = line.splitn(3, ' ');
        let expression = unhex(fields.next().expect("an expression"));
        let flags = fields.next().expect("flags");
        let want = fields.next().expect("glibc's answer");
        let shown = String::from_utf8_lossy(&expression).into_owned();
        cases += 1;
        let (extended, icase) = (!flags.contains('b'), flags.contains('i'));
        // Each expression by both engines: the `regex` crate where it can,
        // and lsof-rs's own, which answers for the rest.
        for own in [false, true] {
            let regex = if own {
                CommandRegex::new_own_in(Dialect::Glibc, &expression, extended, icase)
            } else {
                CommandRegex::new_in(Dialect::Glibc, &expression, extended, icase)
            };
            if let Some(text) = want.strip_prefix('!') {
                assert_eq!(
                    regex.as_ref().err().map(|e| e.text_in(Dialect::Glibc)),
                    Some(text),
                    "{shown:?} {flags}"
                );
                continue;
            }
            let regex = match regex {
                Ok(regex) => regex,
                Err(e) => panic!("{shown:?} {flags}: glibc takes it, lsof-rs says {e:?}"),
            };
            back_references += usize::from(
                !own && expression
                    .windows(2)
                    .any(|w| w[0] == b'\\' && w[1].is_ascii_digit() && w[1] != b'0'),
            );
            let word_operator = [&b"\\b"[..], b"\\B", b"\\<", b"\\>"]
                .iter()
                .any(|op| expression.windows(2).any(|w| w == *op));
            for (command, want) in commands.iter().zip(want.chars()) {
                if word_operator && std::str::from_utf8(command).is_err() {
                    continue;
                }
                assert_eq!(
                    regex.is_match(command),
                    want == '1',
                    "{shown:?} {flags} against {:?} (own engine: {own})",
                    String::from_utf8_lossy(command)
                );
            }
        }
    }
    if !cfg!(miri) {
        assert_eq!(cases, 1500);
        assert!(
            back_references >= 6,
            "the expressions with a back-reference"
        );
    }
}

const C_LOCALE: &str = include_str!("posix_regex_c_locale.txt");

/// The same expressions under `LC_CTYPE=C`, where every byte is a
/// character and none past ASCII is a letter.
#[test]
fn every_expression_is_read_as_glibc_reads_it_in_the_c_locale() {
    let charset = Arc::new(Charset::c_locale());
    let changed: std::collections::HashMap<(&str, &str), &str> = C_LOCALE
        .lines()
        .filter(|l| !l.starts_with('#'))
        .map(|l| {
            let mut f = l.splitn(3, ' ');
            let mut field = || f.next().expect("three fields");
            ((field(), field()), field())
        })
        .collect();
    assert_eq!(changed.len(), 205);
    let mut lines = TABLE.lines().filter(|l| !l.starts_with('#'));
    let header = lines.next().expect("the commands");
    let commands: Vec<Vec<u8>> = header[2..].split(' ').map(unhex).collect();
    let step = if cfg!(miri) { 300 } else { 1 };
    let mut differ = 0;
    for line in lines.step_by(step) {
        let mut fields = line.splitn(3, ' ');
        let mut field = || fields.next().expect("three fields");
        let (expression, flags, utf8) = (field(), field(), field());
        let want = changed.get(&(expression, flags)).copied();
        differ += usize::from(want.is_some());
        check(
            Dialect::Glibc,
            &charset,
            &commands,
            (expression, flags, want.unwrap_or(utf8)),
        );
    }
    if !cfg!(miri) {
        assert_eq!(differ, 205);
    }
}

/// One line of a table: the expression in hex, its flags, the C library's
/// answers.
fn check(
    dialect: Dialect,
    charset: &Arc<Charset>,
    commands: &[Vec<u8>],
    (hex, flags, want): (&str, &str, &str),
) {
    let expression = unhex(hex);
    let (extended, icase) = (!flags.contains('b'), flags.contains('i'));
    let got = match CommandRegex::new_under(dialect, Some(charset), &expression, extended, icase) {
        Err(e) => format!("!{}", e.text_in(dialect)),
        Ok(regex) if want.len() == commands.len() => commands
            .iter()
            .zip(want.chars())
            .map(|(command, want)| match (want, regex.is_match(command)) {
                ('~', _) => '~',
                (_, true) => '1',
                (_, false) => '0',
            })
            .collect(),
        Ok(_) => "taken".to_string(),
    };
    assert_eq!(got, want, "{} {flags}", expression.escape_ascii());
}

const LOCALES: &str = include_str!("posix_regex_locales.txt");

/// A multibyte charset as the table has it.
struct Measured {
    utf8: bool,
    stray: Vec<u32>,
    characters: std::collections::HashMap<Vec<u8>, WideChar>,
}

impl Multibyte for Measured {
    fn is_utf8(&self) -> bool {
        self.utf8
    }
    fn first(&self, text: &[u8]) -> Option<WideChar> {
        (1..=text.len().min(4))
            .find_map(|n| self.characters.get(&text[..n]))
            .copied()
    }
    fn stray(&self, b: u8) -> u32 {
        self.stray[usize::from(b)]
    }
}

/// Expressions in the charsets of one byte and of more, and under the
/// UTF-8 locales with a case or a class of their own, by what the C library
/// says of each character.
#[test]
fn every_locale_reads_an_expression_as_its_c_library_does() {
    let hex = |t: &str| u32::from_str_radix(t, 16).expect("hex");
    let (mut locales, mut cases) = (0, 0);
    let mut dialect = Dialect::Glibc;
    let mut charset = Charset::c_locale();
    let mut wide: Option<Measured> = None;
    let mut ready = Arc::new(charset.clone());
    let mut commands: Vec<Vec<u8>> = Vec::new();
    for line in LOCALES.lines().filter(|l| !l.starts_with('#')) {
        let fields: Vec<&str> = line.split(' ').collect();
        match fields[..] {
            ["L", _, grammar, kind] => {
                locales += 1;
                dialect = match grammar {
                    "freebsd" => Dialect::FreeBsd,
                    _ => Dialect::Glibc,
                };
                wide = (kind != "single").then(|| Measured {
                    utf8: kind == "utf8",
                    stray: Vec::new(),
                    characters: std::collections::HashMap::new(),
                });
            }
            ["B", ref bytes @ ..] => {
                assert_eq!(bytes.len(), 256);
                for (info, text) in charset.bytes.iter_mut().zip(bytes) {
                    let (classes, cases) = text.split_once(':').expect("classes:cases");
                    let (classes, cases) = (hex(classes), hex(cases));
                    *info = ByteInfo {
                        single: classes >> 20 != 0,
                        classes: classes & 0xf_ffff,
                        upper: u8::try_from(cases >> 8).expect("a byte"),
                        lower: u8::try_from(cases & 0xff).expect("a byte"),
                    };
                }
            }
            ["S", ref classes @ ..] => {
                let w = wide.as_mut().expect("a multibyte charset");
                w.stray = classes.iter().map(|c| hex(c)).collect();
            }
            ["W", typed, wc, classes, upper, upper_wc, upper_classes] => {
                let of = |bytes: &str, wc: &str, classes: &str| {
                    Encoded::new(&unhex(bytes), hex(wc), hex(classes)).expect("a character")
                };
                let c = WideChar {
                    typed: of(typed, wc, classes),
                    upper: of(upper, upper_wc, upper_classes),
                };
                let w = wide.as_mut().expect("a multibyte charset");
                w.characters.insert(unhex(typed), c);
            }
            ["H", ref names @ ..] => {
                commands = names.iter().map(|n| unhex(n)).collect();
                charset.wide = wide.take().map(|w| Arc::new(w) as Arc<dyn Multibyte>);
                ready = Arc::new(charset.clone());
            }
            _ => {
                cases += 1;
                // Under miri a sample.
                if cfg!(miri) && cases % 400 != 0 {
                    continue;
                }
                let mut f = line.splitn(3, ' ');
                let mut field = || f.next().expect("three fields");
                check(dialect, &ready, &commands, (field(), field(), field()));
            }
        }
    }
    // 220 each, and four that take a character of three bytes in two.
    assert_eq!((locales, cases), (13, 13 * 220 + 4));
}

const BACK_REFERENCES: &str = include_str!("posix_regex_backref.txt");

/// An expression with a back-reference matches where some way of binding
/// its groups gives a match (a group nested in a repetition read as glibc
/// reads it, where POSIX is unclear). glibc's search answers the
/// same here but for the matches it misses (and in this table never finds
/// one that is not there; DIVERGENCES 38 has some it does find).
#[test]
fn a_back_reference_matches_where_some_binding_of_the_groups_does() {
    let mut lines = BACK_REFERENCES.lines().filter(|l| !l.starts_with('#'));
    let commands: Vec<Vec<u8>> = lines
        .next()
        .and_then(|l| l.strip_prefix("H "))
        .expect("the commands")
        .split(' ')
        .map(unhex)
        .collect();
    assert_eq!(commands.len(), 68);
    // Under miri, which interprets every step, a sample.
    let step = if cfg!(miri) { 100 } else { 1 };
    let (mut cases, mut missed, mut asked) = (0, 0, 0);
    for line in lines.step_by(step) {
        let fields: Vec<&str> = line.split(' ').collect();
        let [expression, flags, every, glibc] = fields[..] else {
            panic!("{line}");
        };
        let expression = unhex(expression);
        let shown = String::from_utf8_lossy(&expression).into_owned();
        let regex = CommandRegex::new_in(Dialect::Glibc, &expression, !flags.contains('b'), false)
            .unwrap_or_else(|e| panic!("{shown:?} {flags}: {e:?}"));
        cases += 1;
        missed += usize::from(every != glibc);
        // Under miri, the shortest commands alone (up to three bytes).
        let most = if cfg!(miri) { 15 } else { commands.len() };
        for ((command, want), theirs) in commands
            .iter()
            .zip(every.chars())
            .zip(glibc.chars())
            .take(most)
        {
            // In this table glibc finds no match that is not there.
            assert!(theirs == want || theirs == '0', "{shown:?} {flags}");
            assert_eq!(
                regex.is_match(command),
                want == '1',
                "{shown:?} {flags} against {:?}",
                String::from_utf8_lossy(command)
            );
            // A plain search over every way of matching says the same
            // (`CommandRegex::oracle`, on commands of up to 8 bytes; not
            // under miri, which interprets every one of its steps).
            if let Some(oracle) = (!cfg!(miri))
                .then(|| regex.oracle(command, 200_000))
                .flatten()
            {
                assert_eq!(oracle, want == '1', "{shown:?} {flags} oracle");
                asked += 1;
            }
        }
    }
    if !cfg!(miri) {
        assert_eq!((cases, missed), (500, 10));
        assert!(asked > 25_000, "{asked}");
    }
}

const FREEBSD: &str = include_str!("posix_regex_freebsd.txt");

/// The same reading by FreeBSD's grammar (`Dialect::FreeBsd`, what lsof-rs
/// uses on FreeBSD) against what FreeBSD 14.5's libc said of glibc's 1,500
/// expressions, of 665 more of its own grammar and of 543 for `REG_ICASE`
/// and the escapes, each against 116 commands, under `LC_CTYPE=C.UTF-8`
/// (DIVERGENCES 183). Every answer is FreeBSD's: what it refuses, in its
/// words, and what it matches, but a word operator's beside a character
/// past ASCII.
#[test]
fn every_expression_is_read_as_freebsds_libc_reads_it() {
    let mut lines = FREEBSD.lines().filter(|l| !l.starts_with('#'));
    let commands: Vec<Vec<u8>> = lines
        .next()
        .and_then(|l| l.strip_prefix("H "))
        .expect("the commands")
        .split(' ')
        .map(unhex)
        .collect();
    assert_eq!(commands.len(), 116);
    let step = if cfg!(miri) { 300 } else { 1 };
    let (mut cases, mut refused, mut skipped) = (0, 0, 0);
    let mut wrong: Vec<String> = Vec::new();
    for line in lines.step_by(step) {
        let mut fields = line.splitn(3, ' ');
        let expression = unhex(fields.next().expect("an expression"));
        let flags = fields.next().expect("flags");
        let want = fields.next().expect("FreeBSD's answer");
        let shown = String::from_utf8_lossy(&expression).into_owned();
        cases += 1;
        let (extended, icase) = (!flags.contains('b'), flags.contains('i'));
        for own in [false, true] {
            let regex = if own {
                CommandRegex::new_own_in(Dialect::FreeBsd, &expression, extended, icase)
            } else {
                CommandRegex::new_in(Dialect::FreeBsd, &expression, extended, icase)
            };
            if let Some(text) = want.strip_prefix('!') {
                let said = regex.as_ref().err().map(|e| e.text_in(Dialect::FreeBsd));
                if said != Some(text) {
                    wrong.push(format!("{shown:?} {flags}: {text:?}, lsof-rs {said:?}"));
                }
                refused += usize::from(!own);
                continue;
            }
            let regex = match regex {
                Ok(regex) => regex,
                Err(e) => {
                    wrong.push(format!(
                        "{shown:?} {flags}: FreeBSD takes it, lsof-rs says {e:?}"
                    ));
                    continue;
                }
            };
            // Beside a character past ASCII one thing is not FreeBSD's
            // (DIVERGENCES 183): a word operator, which its matcher decides
            // by the low byte of the character (`ISWORD((uch)c)`).
            let word_operator = [&b"\\<"[..], b"\\>", b"[:<:]", b"[:>:]"]
                .iter()
                .any(|op| expression.windows(op.len()).any(|w| w == *op));
            for (command, want) in commands.iter().zip(want.chars()) {
                if word_operator && !command.is_ascii() {
                    skipped += usize::from(!own);
                    continue;
                }
                if regex.is_match(command) != (want == '1') {
                    wrong.push(format!(
                        "{shown:?} {flags} against {:?} (own engine: {own}): FreeBSD {want}",
                        String::from_utf8_lossy(command)
                    ));
                }
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "{} wrong:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
    if !cfg!(miri) {
        assert_eq!((cases, refused), (2708, 946));
        assert_eq!(skipped, 2000, "the answers not asked");
    }
}
