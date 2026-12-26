#![no_main]

// Fuzz the Linux backend's `/proc/<pid>/maps` parser (lsof-backend-linux,
// `maps::parse_maps`) — the source of the `mem` and `DEL` rows.
//
// The kit's rule is one target per text-parsing module. This one earns it
// twice over: a maps path is *the rest of the line*, so it may contain spaces
// and any byte a filename may contain, and the kernel appends its own
// " (deleted)" marker to it — a name a user controls can therefore end in that
// exact string. Contract: no panic on arbitrary bytes, and no invention.

use libfuzzer_sys::fuzz_target;
use lsof_backend_linux::fuzz_api::{parse_maps, parse_maps_bytes};

fuzz_target!(|data: &[u8]| {
    // The BYTE parser, fed the raw input: that is what the backend runs now.
    // It used to decode the file as text first, and a mapped path that was not
    // UTF-8 then named no file and lost its row — which this target could
    // never have seen, because it decoded its input lossily before parsing it.
    let maps = parse_maps_bytes(data);

    // Never more rows than lines: the parser only ever drops or dedups.
    let lines = data.split(|&b| b == b'\n').count();
    assert!(
        maps.len() <= lines,
        "parser invented rows: {} from {} lines",
        maps.len(),
        lines
    );
    // On text, the two entry points are the same parser.
    if let Ok(text) = std::str::from_utf8(data) {
        assert_eq!(parse_maps(text), maps, "the text and byte parsers disagree");
    }

    let mut seen = Vec::new();
    for m in &maps {
        // Only a mapping with a path and a device or inode, as the C keeps
        // them: `[heap]`, `[vdso]` and anonymous mappings (0:0, inode 0)
        // must never reach a row. A path need not be absolute —
        // `anon_inode:[io_uring]` is a mapping the C lists.
        assert!(m.dev != 0 || m.inode != 0, "a 0:0 inode-0 mapping: {:?}", m.path);
        let bytes = m.raw_path.as_deref().unwrap_or(m.path.as_bytes());
        assert!(!bytes.is_empty(), "an empty path");
        // The path is the rest of the line after its padding: it starts with
        // neither a blank nor a TAB, and holds no newline.
        assert!(
            !bytes.starts_with(b" ") && !bytes.starts_with(b"\t") && !bytes.contains(&b'\n'),
            "the path field is cut wrongly: {bytes:?}"
        );
        // The kernel appends exactly ONE " (deleted)", and the parser removes
        // exactly one — as the C does (`dproc.c`: a single NUL store, not a
        // loop). So a path that still ends with the marker after parsing is
        // CORRECT whenever the flag is set: it is a file whose real name ends
        // that way. Measured, not assumed — a file named `lib (deleted)`,
        // unlinked while mapped, reads back from the kernel as
        //     .../lib (deleted) (deleted)
        // and both binaries print `.../lib (deleted)` for its DEL row.
        //
        // The invariant that IS true is the pairing: the marker survives only
        // when the parser reports having stripped one. (This assertion used to
        // forbid the suffix outright and fired on ` (deleted) (deleted)` —
        // over-strong, and it accused a parser that was matching the C.)
        assert!(
            m.deleted || !m.path.ends_with(" (deleted)"),
            "the deleted marker leaked into the name without the flag: {:?}",
            m.path
        );
        // DEVICE is rendered decimal `major,minor`, never the hex the maps
        // line carries.
        let (maj, min) = m
            .device
            .split_once(',')
            .unwrap_or_else(|| panic!("device not `maj,min`: {:?}", m.device));
        assert!(
            maj.bytes().all(|b| b.is_ascii_digit()) && min.bytes().all(|b| b.is_ascii_digit()),
            "device is not decimal: {:?}",
            m.device
        );
        // The raw bytes are kept exactly when the path's text is not them:
        // it carries a byte that is no character (or a character that
        // carries one), and gives back the very bytes, so a stat of
        // `raw_path` is a stat of the file the display names.
        if let Some(raw) = &m.raw_path {
            assert_ne!(raw.as_slice(), m.path.as_bytes(), "raw kept for plain text");
            assert_eq!(*lsof_core::carried::bytes(&m.path), raw[..]);
        } else {
            let plain = lsof_core::carried::bytes(&m.path);
            assert_eq!(*plain, *m.path.as_bytes(), "a carried path without its bytes");
        }
        // One row per file: (device, inode) is the identity, and it is unique
        // across the result however many segments the input mapped.
        let key = (m.dev, m.inode);
        assert!(!seen.contains(&key), "duplicate mapping for {key:?}");
        seen.push(key);
    }
});
