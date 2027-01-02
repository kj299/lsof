//! What is escaped follows the environment's locale, as the C's
//! `setlocale(LC_CTYPE, "")` makes it (DIVERGENCES 187). Every expected line
//! was measured with the C, 4.99.6 on glibc 2.39.
#![cfg(target_os = "linux")]

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command;

/// A directory of this test's own, gone with it.
struct Dir(PathBuf);

impl Dir {
    fn new(what: &str) -> Dir {
        let dir =
            std::env::temp_dir().join(format!("lsof-rs-locale-{what}-{}", std::process::id()));
        // `create_dir`, not `_all`: one that is there already is not ours.
        std::fs::create_dir(&dir).expect("a directory of our own");
        Dir(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `é` in ISO-8859-1, `é` in UTF-8, U+0378 (not assigned), the C1 CSI.
const NAME: &[u8] = b"n_\xe9_\xc3\xa9_\xcd\xb8_\xc2\x9b";

fn run(dir: &Path, env: &[(&str, &OsStr)], args: &[&OsStr]) -> (Vec<u8>, Vec<u8>) {
    let held = std::fs::File::create(dir.join(OsStr::from_bytes(NAME))).expect("the file");
    let mut lsof = Command::new(env!("CARGO_BIN_EXE_lsof"));
    for name in ["LC_ALL", "LC_CTYPE", "LANG", "LOCPATH"] {
        lsof.env_remove(name);
    }
    let out = lsof
        .env("RES_OPTIONS", "attempts:0")
        .envs(env.iter().copied())
        .args([
            "-n",
            "-P",
            "-w",
            "-a",
            "-p",
            &std::process::id().to_string(),
        ])
        .args(args)
        .output()
        .expect("run lsof");
    drop(held);
    (out.stdout, out.stderr)
}

/// The last part of the one `-F n` line that names a file in `dir`.
fn shown(dir: &Path, env: &[(&str, &OsStr)]) -> Vec<u8> {
    // No path argument: it would name the row, which is to be the kernel's.
    let (out, _) = run(dir, env, &[OsStr::new("-Fn")]);
    let of = dir.file_name().expect("a name").as_bytes();
    let line = out
        .split(|&b| b == b'\n')
        .find(|l| l.first() == Some(&b'n') && l.windows(of.len()).any(|w| w == of))
        .unwrap_or_else(|| panic!("{:?}", String::from_utf8_lossy(&out)));
    line.rsplit(|&b| b == b'/')
        .next()
        .unwrap_or_default()
        .to_vec()
}

const IN_C: &[u8] = b"n_\\xe9_\\xc3\\xa9_\\xcd\\xb8_\\xc2\\x9b";
const IN_UTF8: &[u8] = b"n_\\xe9_\xc3\xa9_\\xcd\\xb8_\\xc2\\x9b";

#[test]
#[cfg_attr(miri, ignore = "miri cannot spawn a process")]
fn a_name_is_escaped_by_the_environments_locale() {
    let dir = Dir::new("env");
    let (c, utf8, none) = (
        OsStr::new("C"),
        OsStr::new("C.UTF-8"),
        OsStr::new("no_SUCH.locale"),
    );
    // `LC_ALL`, else `LC_CTYPE`, else `LANG`; none of them, or one that
    // names no locale, is the "C" locale.
    for (env, want) in [
        (&[("LC_ALL", c)][..], IN_C),
        (&[("LC_ALL", utf8)], IN_UTF8),
        (&[], IN_C),
        (&[("LANG", utf8)], IN_UTF8),
        (&[("LANG", utf8), ("LC_CTYPE", c)], IN_C),
        (&[("LC_CTYPE", c), ("LC_ALL", utf8)], IN_UTF8),
        (&[("LC_ALL", none), ("LANG", utf8)], IN_C),
    ] {
        let got = shown(&dir.0, env);
        assert_eq!(got, want, "{env:?}: {:?}", String::from_utf8_lossy(&got));
    }
}

/// In a charset of one byte a character the byte itself is written, in the
/// listing and in a message. Skipped where `localedef(1)` or its sources
/// are not installed.
#[test]
#[cfg_attr(miri, ignore = "miri cannot spawn a process")]
fn a_latin_1_locale_is_written_its_own_bytes() {
    let dir = Dir::new("latin1");
    let made = Dir::new("latin1-locales");
    let done = Command::new("localedef")
        .args(["-i", "en_US", "-f", "ISO-8859-1"])
        .arg(made.0.join("en_US.ISO-8859-1"))
        .output();
    if !done.is_ok_and(|o| o.status.success()) {
        eprintln!("skipped: localedef made no en_US.ISO-8859-1");
        return;
    }
    let env = [
        ("LOCPATH", made.0.as_os_str()),
        ("LC_ALL", OsStr::new("en_US.ISO-8859-1")),
    ];
    let got = shown(&dir.0, &env);
    let want = b"n_\xe9_\xc3\xa9_\xcd\xb8_\xc2\\x9b";
    assert_eq!(got, want, "{:?}", String::from_utf8_lossy(&got));
    let (_, err) = run(&dir.0, &env, &[OsStr::from_bytes(b"/no/such/\xe9\x9b")]);
    assert!(
        err.windows(16).any(|w| w == b"/no/such/\xe9\\x9b: "),
        "{:?}",
        String::from_utf8_lossy(&err)
    );
}

/// A shell that names itself `name` (printf's), says so, and waits for its
/// stdin to close. (Not a copy of sleep(1) under the name: where the
/// coreutils are one program for all, that ends at once under a name it does
/// not know.)
fn named(name: &str, comm: &[u8]) -> std::process::Child {
    let mut child = Command::new("sh")
        .arg("-c")
        .arg(format!("printf '{name}' > /proc/$$/comm; echo; read x"))
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("the process");
    let mut line = [0u8; 1];
    let mut said = child.stdout.take().expect("piped");
    std::io::Read::read_exact(&mut said, &mut line).expect("it named itself");
    let got = std::fs::read(format!("/proc/{}/comm", child.id())).expect("it waits");
    assert_eq!(got, comm);
    child
}

/// Whether `-c regex` finds the process in the locale.
fn found(pid: &str, locale: &str, regex: &[u8]) -> bool {
    let out = Command::new(env!("CARGO_BIN_EXE_lsof"))
        .env_remove("LOCPATH")
        .env("LC_ALL", locale)
        .args(["-w", "-t", "-a", "-p", pid, "-c"])
        .arg(OsStr::from_bytes(regex))
        .output()
        .expect("run lsof");
    String::from_utf8(out.stdout).expect("a PID").trim() == pid
}

/// Beside a word operator glibc takes a byte that is no character for the
/// character of its number, also under UTF-8: 0xff is a letter (DIVERGENCES
/// 38). Every answer here is the C's.
#[test]
#[cfg_attr(miri, ignore = "miri cannot spawn a process")]
#[cfg(target_env = "gnu")]
fn a_word_operator_beside_a_stray_byte_is_the_c_librarys() {
    let mut child = named(r"x\377name", b"x\xffname\n");
    let pid = child.id().to_string();
    let got = [r"/\bname/", r"/\Bname/", r"/\<name/"].map(|regex| {
        (
            found(&pid, "C.UTF-8", regex.as_bytes()),
            found(&pid, "C", regex.as_bytes()),
        )
    });
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(got, [(false, true), (true, false), (false, true)]);
}

/// `-c /regex/` reads the expression and the command in the locale, as the
/// C's `regcomp()` and `regexec()` do (DIVERGENCES 38). Every answer here is
/// the C's.
#[test]
#[cfg_attr(miri, ignore = "miri cannot spawn a process")]
fn a_command_regex_is_read_in_the_environments_locale() {
    let mut child = named(r"caf\303\251", "caf\u{e9}\n".as_bytes());
    let pid = child.id().to_string();
    let found = |locale: &str, regex: &[u8]| found(&pid, locale, regex);
    let got: Vec<(bool, bool, bool)> = [
        (r"/^caf.$/", false, true),
        (r"/^caf..$/", true, false),
        (r"/^[[:alpha:]]+$/", false, true),
        (r"/^CAF\u{c9}$/i", false, true),
        (r"/^caf\u{e9}$/", true, true),
        (r"/[^[:alnum:]]$/", true, false),
        (r"/\b$/b", false, true),
    ]
    .iter()
    .map(|&(regex, c, utf8)| {
        let regex = regex
            .replace(r"\u{c9}", "\u{c9}")
            .replace(r"\u{e9}", "\u{e9}");
        let asked = regex.as_bytes();
        (
            found("C", asked) == c,
            found("no_SUCH.locale", asked) == c,
            found("C.UTF-8", asked) == utf8,
        )
    })
    .collect();
    // One byte of the two, which is a character in "C" alone.
    let half = (found("C", b"/\xc3/"), found("C.UTF-8", b"/\xc3/"));
    let _ = child.kill();
    let _ = child.wait();
    assert!(got.iter().all(|g| *g == (true, true, true)), "{got:?}");
    assert_eq!(half, (true, true));
}

/// JSON is UTF-8 whatever the locale: a byte that is no character is U+FFFD
/// (DIVERGENCES 93), and nothing depends on `LC_ALL`.
#[test]
#[cfg_attr(miri, ignore = "miri cannot spawn a process")]
fn json_is_utf8_in_every_locale() {
    let dir = Dir::new("json");
    let docs: Vec<String> = ["C", "C.UTF-8"]
        .iter()
        .map(|l| {
            let args = [OsStr::new("-J"), OsStr::new("+d"), dir.0.as_os_str()];
            let (out, _) = run(&dir.0, &[("LC_ALL", OsStr::new(l))], &args);
            String::from_utf8(out).expect("JSON is UTF-8")
        })
        .collect();
    assert!(
        docs[0].contains("/n_\u{fffd}_\u{e9}_\u{378}_\\u009b\""),
        "{}",
        docs[0]
    );
    let name = |d: &str| d.split("\"name\":").nth(1).map(str::to_string);
    assert_eq!(name(&docs[0]), name(&docs[1]));
}
