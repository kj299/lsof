#![no_main]

// Fuzz the Linux backend's `/proc/net/*` parsers (lsof-backend-linux, `net`).
//
// These read kernel-written tables — tcp, tcp6, udp, udp6, udplite,
// udplite6, raw, raw6, packet, unix, icmp —
// and join them to fds by inode. The kernel is trusted to write well-formed
// text, but the port must not *depend* on that: the AF_UNIX `Path` column is
// whatever bytes a local process bound, a future kernel may add or reorder
// columns, and a panic here takes down the tool that is diagnosing the machine.
// Contract: no panic on arbitrary bytes (PLAYBOOK Phase 4 gate 3, LESSONS #021).
//
// One input drives every table parser, because the interesting bugs are in the
// shared line/field/address decoders, not in which file a table came from.

use libfuzzer_sys::fuzz_target;
use lsof_backend_linux::fuzz_api::{
    fields_with_rest, packet_node, parse_addr, parse_queues, socket_inode, socket_type_suffix,
    tcp_state, unix_state, unix_suffix, Protocol, SocketTable,
};

fuzz_target!(|data: &[u8]| {
    // The real code path only ever sees valid UTF-8 (read_to_string fails
    // otherwise), but lossy conversion is the stronger test and costs nothing.
    let text = String::from_utf8_lossy(data);

    // Whole-table parsers, each on a fresh table so entries never interact.
    for (proto, v6, queues) in [
        (Protocol::Tcp, false, false),
        (Protocol::Tcp, true, true),
        (Protocol::Udp, false, false),
        (Protocol::Udp, true, true),
        (Protocol::UdpLite, false, true),
        (Protocol::UdpLite, true, false),
    ] {
        let mut t = SocketTable::default();
        t.parse_inet(&text, proto, v6, queues);
    }
    for v6 in [false, true] {
        let mut t = SocketTable::default();
        t.parse_raw(&text, v6);
    }
    let mut t = SocketTable::default();
    t.parse_unix(&text);
    // And as `load_unix` reads it: the bytes, so a line that is not UTF-8
    // also takes the raw-path pass, which only this entry point reaches.
    let mut t = SocketTable::default();
    t.parse_unix_bytes(data.to_vec());
    // /proc/net/packet twice. The bare input exercises the header check that
    // drops a table whose columns moved; with the real header prepended it
    // exercises the row parser behind it, which a corpus grown from empty
    // would otherwise never reach — the check wants ~60 specific bytes before
    // a single row is read, and libFuzzer is not going to guess them.
    let mut t = SocketTable::default();
    t.parse_packet(&text);
    let mut t = SocketTable::default();
    t.parse_packet(&format!(
        "sk               RefCnt Type Proto  Iface R Rmem   User   Inode\n{text}"
    ));
    // /proc/net/icmp the same two ways (DIVERGENCES 159): the bare input for
    // the header check, and behind the kernel's header for the lines.
    let mut t = SocketTable::default();
    t.parse_icmp(&text);
    let mut t = SocketTable::default();
    t.parse_icmp(&format!(
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n{text}"
    ));
    // AX.25, which has no header, and IPX and SCTP the same two ways
    // (DIVERGENCES 189), as the bytes the load reads.
    let mut t = SocketTable::default();
    t.parse_ax25(data);
    t.parse_ipx(data);
    t.parse_sctp(data, data);
    let under = |header: &str| [header.as_bytes(), data].concat();
    let mut t = SocketTable::default();
    t.parse_ipx(&under(
        "Local_Address  Remote_Address              Tx_Queue  Rx_Queue  State  Uid  Inode\n",
    ));
    t.parse_sctp(
        &under(" ASSOC     SOCK   STY SST ST HBKT ASSOC-ID TX_QUEUE RX_QUEUE UID INODE LPORT RPORT LADDRS <-> RADDRS HBINT\n"),
        &under(" ENDPT     SOCK   STY SST HBKT LPORT   UID INODE LADDRS\n"),
    );
    // A packet row's NODE is byte-truncated to 7, so the decoders that build
    // it get the input's own bytes as well as the table's fields.
    for n in text.as_bytes().chunks(4).take(64).map(|c| {
        c.iter()
            .fold(0u32, |acc, b| acc.wrapping_shl(8) | u32::from(*b))
    }) {
        let node = packet_node(n);
        assert!(
            node.len() <= 7,
            "packet_node({n}) is {} bytes: {node:?}",
            node.len()
        );
        assert!(!node.is_empty(), "packet_node({n}) produced an empty NODE");
        let suffix = socket_type_suffix(n);
        assert!(
            suffix.starts_with("type="),
            "socket_type_suffix({n}) = {suffix:?}"
        );
    }

    // Line- and field-level decoders, fed the input directly and line by line.
    let _ = socket_inode(&text);
    let _ = tcp_state(&text);
    let _ = parse_queues(&text);
    let _ = parse_addr(&text, false);
    let _ = parse_addr(&text, true);
    for line in text.lines() {
        let _ = parse_addr(line, false);
        let _ = parse_addr(line, true);
        let _ = tcp_state(line);
        for n in [1usize, 3, 8, 64] {
            let f = fields_with_rest(line, n);
            // The one structural invariant worth asserting: never more fields
            // than asked for (the last one is the untouched remainder).
            assert!(f.len() <= n, "fields_with_rest returned {} > {}", f.len(), n);
        }
        let f = fields_with_rest(line, 8);
        if f.len() >= 6 {
            // /proc/net/unix column order: Num RefCount Protocol Flags Type St.
            let _ = unix_suffix(f[4]);
            // Every AF_UNIX row has a state — an unparsable or out-of-range
            // pair is UNKNOWN, never "no state", which is what the C prints
            // once its own strtoul failure has left the value at 0.
            let st = unix_state(f[3], f[5]);
            assert!(
                !st.as_str().is_empty(),
                "unix_state({:?}, {:?}) produced an empty name",
                f[3],
                f[5]
            );
        }
    }
});
