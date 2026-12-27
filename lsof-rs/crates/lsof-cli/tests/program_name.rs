//! Every message opens with the name lsof was started by, as the C's `Pn`
//! (`src/main.c:157-161`, DIVERGENCES 188). Every expected line was measured
//! with the C, 4.99.6 on glibc 2.39, but for the escaping of a control byte.
#![cfg(unix)]

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::process::Command;

/// Stdout, stderr and the exit status of lsof under `argv0`.
fn run(argv0: &[u8], args: &[&str]) -> (Vec<u8>, Vec<u8>, Option<i32>) {
    let out = Command::new(env!("CARGO_BIN_EXE_lsof"))
        .arg0(OsStr::from_bytes(argv0))
        .env("LC_ALL", "C")
        .env("RES_OPTIONS", "attempts:0")
        .args(args)
        .output()
        .expect("run lsof");
    (out.stdout, out.stderr, out.status.code())
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).expect("ASCII, escaped")
}

/// The errors of a parse: the first, the ones after it, the hint.
#[test]
#[cfg_attr(miri, ignore = "miri cannot spawn a process")]
fn errors_open_with_the_name_started_by() {
    for (argv0, name) in [
        (&b"lsof"[..], "lsof"),
        (b"lsof-c", "lsof-c"),
        (b"/opt/x y/my lsof", "my lsof"),
        (b"./dir/", ""),
        (b"", ""),
        // The C prints these raw.
        (b"/tmp/\x1b[2J\xe9", "^[[2J\\xe9"),
    ] {
        let (out, err, status) = run(argv0, &["-Q", "-W", "+J"]);
        assert_eq!(
            text(&err),
            format!(
                "{name}: illegal option character: W\n{name}: +J is not supported\n\
                 Try '{name} -h' for usage.\n"
            )
        );
        assert_eq!((out.len(), status), (0, Some(1)));
    }
}

/// `-V`'s lines, on stdout, one of them quoting; and `-F ?`'s heading.
#[test]
#[cfg_attr(miri, ignore = "miri cannot spawn a process")]
fn unlocated_lines_and_the_field_help_open_with_it() {
    let asked = ["-V", "-a", "-p", "999999999", "-c", "no\x1bsuch"];
    // The name holds one of the lines' own words, and is no part of them.
    for name in ["lsof-c", "x: command not located: y"] {
        let (out, err, status) = run(name.as_bytes(), &asked);
        assert_eq!(
            text(&out),
            format!(
                "{name}: command not located: no^[such\n\
                 {name}: process ID not located: 999999999\n"
            )
        );
        assert_eq!((text(&err).as_str(), status), ("", Some(1)));
    }
    let (_, err, status) = run(b"/usr/sbin/lsof-c", &["-F", "?"]);
    assert!(text(&err).starts_with("lsof-c:\tID    field description\n"));
    assert_eq!(status, Some(0));
}

/// A warning a backend's call makes, not the parser.
#[test]
#[cfg_attr(miri, ignore = "miri cannot spawn a process")]
fn warnings_open_with_it() {
    let (_, err, _) = run(b"lsof-c", &["+d", "/nosuch-lsof-rs"]);
    let err = text(&err);
    assert!(
        err.starts_with("lsof-c: WARNING: can't stat(/nosuch-lsof-rs): No such file"),
        "{err}"
    );
}

/// The backend's own, of the mount table: `-b` alone on FreeBSD's gives none.
#[cfg(target_os = "linux")]
#[test]
#[cfg_attr(miri, ignore = "miri cannot spawn a process")]
fn the_mount_tables_warnings_open_with_it() {
    let me = std::process::id().to_string();
    let (_, err, _) = run(b"lsof-c", &["-b", "-a", "-p", &me, "-d", "cwd"]);
    let err = text(&err);
    assert!(err.contains("lsof-c: avoiding stat("), "{err}");
    // The rest of a warning on a line of its own, after spaces, names nothing.
    assert!(
        err.lines()
            .all(|l| l.starts_with("lsof-c: ") || l.starts_with("  ")),
        "{err}"
    );
}
