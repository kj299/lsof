//! The socket tables few kernels have: AX.25 (`/proc/net/ax25`), IPX
//! (`/proc/net/ipx`) and SCTP (`/proc/net/sctp/assocs` and `eps`), read as
//! the C reads them (`dsock.c`, DIVERGENCES 189).
//!
//! No text here is trusted to be the kernel's: a line is cut as `fgets()`
//! cuts it, a field that does not read as the C's number drops its line, and
//! a header the C does not know ends its table. (The C also warns there,
//! `unsupported format`; no kernel writes such a header, and lsof-rs is
//! silent, as for the other tables.)

use std::collections::{HashMap, HashSet};
use std::path::Path;

use lsof_core::model::{FileType, Protocol, SocketInfo};

use crate::files::{c_strtoul, c_strtoul_hex};
use crate::net::{SocketEntry, SocketTable};

/// What one `fgets(buf, sizeof(buf) - 1, …)` gives at most: `buf` is
/// `MAXPATHLEN` (4096) bytes. A longer line comes in pieces, each read as a
/// line of its own.
const FGETS: usize = 4094;

/// The longest NAME the C builds: `Namech` holds `MAXPATHLEN + 1` bytes.
const NAME_MAX: usize = 4096;

/// The longest text `print_ax25info()` builds (`pbuf[1024]`).
const AX25_MAX: usize = 1023;

/// The lines of a table as the C's `fgets()` and `get_fields()` see them:
/// each piece's fields, cut at blanks and tabs.
fn lines(table: &[u8]) -> impl Iterator<Item = Vec<&[u8]>> {
    table
        .split(|&b| b == b'\n')
        .flat_map(|line| line.chunks(FGETS))
        .map(|piece| {
            // The C reads a string: it ends at a NUL.
            let text = piece.split(|&b| b == 0).next().unwrap_or_default();
            text.split(|b| matches!(b, b' ' | b'\t'))
                .filter(|f| !f.is_empty())
                .collect()
        })
}

/// Whether `header` has each label where the C wants it.
fn labelled(header: &[&[u8]], labels: &[(usize, &str)]) -> bool {
    labels
        .iter()
        .all(|&(at, label)| header.get(at) == Some(&label.as_bytes()))
}

/// Field `at` as text, its stray bytes carried ([`lsof_core::carried`]).
fn text(f: &[&[u8]], at: usize) -> Option<String> {
    f.get(at).map(|b| lsof_core::carried::carry(b).into_owned())
}

/// Field `at` through `strtoul(…, 0)`, or `None` where the C drops the line.
fn number(f: &[&[u8]], at: usize) -> Option<u64> {
    c_strtoul(std::str::from_utf8(f.get(at)?).ok()?)
}

/// Field `at` through `strtoul(…, 16)`.
fn hex(f: &[&[u8]], at: usize) -> Option<u64> {
    c_strtoul_hex(std::str::from_utf8(f.get(at)?).ok()?)
}

/// `s` cut to `max` bytes, as `snprintf()` cuts it, at a character.
fn cut(mut s: String, max: usize) -> String {
    let mut at = max.min(s.len());
    while !s.is_char_boundary(at) {
        at = at.saturating_sub(1);
    }
    s.truncate(at);
    s
}

/// A row of these tables, but for what its family sets.
fn entry(kind: &'static str, node: String) -> SocketEntry {
    SocketEntry {
        file_type: FileType::Socket(kind),
        info: None,
        path: None,
        device: None,
        node,
        name: Some(String::new()),
        addition: None,
        type_suffix: None,
    }
}

impl SocketTable {
    /// `/proc/net/sctp/*`, which the C looks a socket up in after the TCP
    /// and UDP tables, whatever `-X` says (`dsock.c:4039-4090`).
    pub(crate) fn load_sctp(&mut self, net: &Path) {
        let read = |name: &str| std::fs::read(net.join("sctp").join(name)).unwrap_or_default();
        self.parse_sctp(&read("assocs"), &read("eps"));
    }

    /// `/proc/net/ax25` and `/proc/net/ipx`, which the C looks a socket up
    /// in before any other table (`dsock.c:3449-3528`): called last, and
    /// what they list replaces what another table said. (Where the kernel
    /// has IPX and `/proc/net/ipx` is a directory, neither program reads
    /// anything from it.)
    pub(crate) fn load_ax25_ipx(&mut self, net: &Path) {
        let read = |name: &str| std::fs::read(net.join(name)).unwrap_or_default();
        self.parse_ipx(&read("ipx"));
        self.parse_ax25(&read("ax25"));
    }

    /// `get_ax25()` and `print_ax25info()` (`dsock.c:694-853, 3334-3379`).
    /// Pure; must never panic.
    ///
    /// No header. A line is `magic dev src dest st vs vr va t1 t1 t2 t2 t3
    /// t3 idle idle n2 n2 rtt window paclen Snd-Q Rcv-Q inode`; of two that
    /// name one inode the first stands. TYPE `ax25`, DEVICE the interface,
    /// NODE the inode, NAME `src->dest (Sq=N Rq=N State=N, NAME)`, all of it
    /// the C's `Lf->nma`: JSON has no `name` for the row.
    pub fn parse_ax25(&mut self, table: &[u8]) {
        const STATES: [&str; 5] = [
            "LISTENING",
            "SABM SENT",
            "DISC SENT",
            "ESTABLISHED",
            "RECOVERY",
        ];
        let mut found = HashMap::new();
        for f in lines(table) {
            let (Some(inode), Some(sq), Some(rq), Some(state)) = (
                number(&f, 23),
                number(&f, 21),
                number(&f, 22),
                number(&f, 4),
            ) else {
                continue;
            };
            let (Some(dev), Some(src), Some(dest)) = (text(&f, 1), text(&f, 2), text(&f, 3)) else {
                continue;
            };
            // `(int)state`.
            let state = (state & 0xffff_ffff) as u32 as i32;
            let mut name = src;
            if dest != "*" {
                name.push_str("->");
                name.push_str(&dest);
            }
            name.push_str(&format!(" (Sq={sq} Rq={rq} State={state}"));
            if let Some(s) = usize::try_from(state).ok().and_then(|s| STATES.get(s)) {
                name.push_str(", ");
                name.push_str(s);
            }
            name.push(')');
            found.entry(inode).or_insert_with(|| SocketEntry {
                device: Some(dev),
                addition: Some(cut(name, AX25_MAX)),
                ..entry("ax25", inode.to_string())
            });
        }
        self.by_inode.extend(found);
    }

    /// `get_ipx()` and `print_ipxinfo()` (`dsock.c:1662-1803, 3383-3403,
    /// 3477-3528`). Pure; must never panic.
    ///
    /// TYPE `ipx`, DEVICE the socket's own `st_dev` (the caller's to give),
    /// NODE the inode, NAME `local->remote`, a `Not_Connected` address left
    /// out, then the addition `(Tx=X Rx=X State=XX)`, in hexadecimal.
    pub fn parse_ipx(&mut self, table: &[u8]) {
        let mut rows = lines(table).filter(|f| f.len() >= 7);
        let known = rows.next().is_some_and(|h| {
            labelled(
                &h,
                &[
                    (0, "Local_Address"),
                    (1, "Remote_Address"),
                    (2, "Tx_Queue"),
                    (3, "Rx_Queue"),
                    (4, "State"),
                    (5, "Uid"),
                    (6, "Inode"),
                ],
            )
        });
        if !known {
            return;
        }
        let mut found = HashMap::new();
        for f in rows {
            let (Some(inode), Some(tx), Some(rx), Some(state)) =
                (number(&f, 6), hex(&f, 2), hex(&f, 3), hex(&f, 4))
            else {
                continue;
            };
            let address = |at| text(&f, at).filter(|a| a != "Not_Connected");
            let mut name = address(0).unwrap_or_default();
            if let Some(remote) = address(1) {
                name.push_str("->");
                name.push_str(&remote);
            }
            found.entry(inode).or_insert_with(|| SocketEntry {
                name: Some(cut(name, NAME_MAX)),
                addition: Some(format!(
                    "(Tx={tx:x} Rx={rx:x} State={:02x})",
                    state & 0xffff_ffff
                )),
                ..entry("ipx", inode.to_string())
            });
        }
        self.by_inode.extend(found);
    }

    /// `get_sctp()` and its rows (`dsock.c:2134-2489, 4039-4090`). Pure; must
    /// never panic.
    ///
    /// Several lines may name one inode, a socket with many associations or
    /// an association and its endpoint: each column gathers what it has not
    /// seen, after a comma. TYPE `sock`, DEVICE the inode, NODE `SCTP`, NAME
    /// `ENDPT: addr laddrs[lport]` or `ASSOC: addr,id laddrs[lport]<->
    /// raddrs[rport]`, `ASSOC+ENDPT` for one in both tables.
    ///
    /// Where a line has no address in the column the addresses start in, the
    /// C says `can't allocate N SCTP LADDRS bytes` (or `RADDRS`) and ends the
    /// run, having taken an empty list for a failed `malloc()`: a defect, not
    /// reproduced, and the row is printed without them.
    pub fn parse_sctp(&mut self, assocs: &[u8], eps: &[u8]) {
        let mut found: HashMap<u64, Sctp> = HashMap::new();
        for f in table_rows(assocs, 16, &ASSOC_LABELS) {
            let Some(inode) = number(&f, 10) else {
                continue;
            };
            let s = found.entry(inode).or_default();
            s.assoc = true;
            s.addr.add(f.first().copied());
            s.id.add(f.get(6).copied());
            s.lport.add(f.get(11).copied());
            s.rport.add(f.get(12).copied());
            let (laddrs, next) = addresses(&f, 13);
            s.laddrs.add(laddrs.as_deref());
            // The remote ones follow the `<->` the local ones ended at.
            if let Some(at) = next {
                s.raddrs.add(addresses(&f, at).0.as_deref());
            }
        }
        for f in table_rows(eps, 9, &ENDPT_LABELS) {
            let Some(inode) = number(&f, 7) else {
                continue;
            };
            let s = found.entry(inode).or_default();
            s.endpoint = true;
            s.addr.add(f.first().copied());
            s.lport.add(f.get(5).copied());
            s.laddrs.add(addresses(&f, 8).0.as_deref());
        }
        for (inode, s) in found {
            self.by_inode.entry(inode).or_insert_with(|| SocketEntry {
                info: Some(SocketInfo {
                    bound: None,
                    protocol: Protocol::Other("SCTP"),
                    local: None,
                    remote: None,
                    state: None,
                    tcp: None,
                }),
                device: Some(inode.to_string()),
                name: Some(cut(s.name(), NAME_MAX)),
                ..entry("sock", "SCTP".to_string())
            });
        }
    }
}

const ASSOC_LABELS: [(usize, &str); 8] = [
    (0, "ASSOC"),
    (6, "ASSOC-ID"),
    (10, "INODE"),
    (11, "LPORT"),
    (12, "RPORT"),
    (13, "LADDRS"),
    (14, "<->"),
    (15, "RADDRS"),
];

const ENDPT_LABELS: [(usize, &str); 4] = [(0, "ENDPT"), (5, "LPORT"), (7, "INODE"), (8, "LADDRS")];

/// The lines after the header of an SCTP table, of `least` fields or more,
/// or none where the first such line is not the header the C knows.
fn table_rows<'a>(
    table: &'a [u8],
    least: usize,
    labels: &[(usize, &str)],
) -> impl Iterator<Item = Vec<&'a [u8]>> {
    let mut rows = lines(table).filter(move |f| f.len() >= least);
    let known = rows.next().is_some_and(|h| labelled(&h, labels));
    rows.take_while(move |_| known)
}

/// `get_sctpaddrs()`: the addresses from field `at` on, joined by commas,
/// up to a field with neither `.` nor `:`; and, where that is the `<->`, the
/// field after it. `None` for no address.
fn addresses(f: &[&[u8]], at: usize) -> (Option<Vec<u8>>, Option<usize>) {
    let fields = f.get(at..).unwrap_or_default();
    let n = fields
        .iter()
        .take_while(|a| **a != b"<->" && a.iter().any(|b| matches!(b, b'.' | b':')))
        .count();
    let joined = fields.get(..n).filter(|a| !a.is_empty());
    let next = fields
        .get(n)
        .filter(|a| **a == b"<->")
        .map(|_| at.saturating_add(n).saturating_add(1));
    (joined.map(|a| a.join(&b',')), next)
}

/// What the tables say of one SCTP socket (the C's `struct sctpsin`).
#[derive(Default)]
struct Sctp {
    assoc: bool,
    endpoint: bool,
    addr: Gathered,
    id: Gathered,
    lport: Gathered,
    rport: Gathered,
    laddrs: Gathered,
    raddrs: Gathered,
}

impl Sctp {
    fn name(&self) -> String {
        let (addr, id) = (self.addr.text(), self.id.text());
        let (laddrs, lport) = (self.laddrs.text(), self.lport.port());
        let (raddrs, rport) = (self.raddrs.text(), self.rport.port());
        if !self.assoc {
            let blank = if laddrs.is_empty() && lport.is_empty() {
                ""
            } else {
                " "
            };
            return format!("ENDPT: {addr}{blank}{laddrs}{lport}");
        }
        let kind = if self.endpoint {
            "ASSOC+ENDPT"
        } else {
            "ASSOC"
        };
        // An association's line has every column but the addresses.
        format!("{kind}: {addr},{id} {laddrs}{lport}<->{raddrs}{rport}")
    }
}

/// One column over the lines of one socket: each new text after a comma, and
/// one already there left out, as `isainb()` finds it, part by part: so a text
/// that is itself a list is always new.
#[derive(Default)]
struct Gathered {
    text: Vec<u8>,
    /// The parts of `text` between commas, and those past where it stopped:
    /// the C searches the text again for each line.
    seen: HashSet<Vec<u8>>,
}

impl Gathered {
    fn add(&mut self, new: Option<&[u8]>) {
        let Some(new) = new.filter(|n| !n.is_empty()) else {
            return;
        };
        if self.text.is_empty() {
            self.text = new.to_vec();
        } else {
            if self.seen.contains(new) {
                return;
            }
            // Past what NAME can hold nothing more of it is ever printed.
            if self.text.len() <= NAME_MAX {
                self.text.push(b',');
                self.text.extend_from_slice(new);
            }
        }
        self.seen
            .extend(new.split(|&b| b == b',').map(<[u8]>::to_vec));
    }

    fn text(&self) -> String {
        lsof_core::carried::carry(&self.text).into_owned()
    }

    /// `[port]`, or nothing.
    fn port(&self) -> String {
        if self.text.is_empty() {
            String::new()
        } else {
            format!("[{}]", self.text())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IPX: &str =
        "Local_Address  Remote_Address              Tx_Queue  Rx_Queue  State  Uid  Inode\n";
    const ASSOC: &str = " ASSOC     SOCK   STY SST ST HBKT ASSOC-ID TX_QUEUE RX_QUEUE UID INODE LPORT RPORT LADDRS <-> RADDRS HBINT INS OUTS MAXRT T1X T2X RTXC wmema wmemq sndbuf rcvbuf\n";
    const ENDPT: &str = " ENDPT     SOCK   STY SST HBKT LPORT   UID INODE LADDRS\n";

    fn ax25(inode: &str, dest: &str, state: &str) -> String {
        format!("00000000deadbeef ax0 N0CALL-1 {dest} {state} 1 2 3 0 10 0 3 0 0 0 0 0 10 1 2 256 12 010 {inode}\n")
    }

    fn assoc(inode: u64, addr: &str, id: u32, ports: &str, addrs: &str) -> String {
        format!("{addr} ffff8800b8a5a000 2 1 3 0 {id:>4} 0 0 0 {inode} {ports} {addrs} \t 7500 10 10 10 0 0 0 1 0 212992 212992\n")
    }

    fn endpt(inode: u64, addr: &str, port: u16, addrs: &str) -> String {
        format!("{addr} ffff8800b8a5a000 2 10 9 {port:<5} 0 {inode} {addrs}\n")
    }

    /// The table's entry for `inode` as its NAME and its addition.
    fn named(t: &SocketTable, inode: u64) -> Option<(String, String)> {
        t.get(inode).map(|e| {
            (
                e.name.clone().unwrap_or_default(),
                e.addition.clone().unwrap_or_default(),
            )
        })
    }

    fn table(parse: impl Fn(&mut SocketTable)) -> SocketTable {
        let mut t = SocketTable::default();
        parse(&mut t);
        t
    }

    /// Each expected text here is the C's, run over the same lines.
    #[test]
    fn an_ax25_socket_is_named_by_its_addresses_queues_and_state() {
        let text = [
            ax25("1", "N1CALL-2,DIGI-1*", "3"),
            ax25("1", "SECOND", "0"),
            ax25("2", "*", "0"),
            ax25("3", "B", "9"),
            ax25("4", "B", "-1"),
            ax25("5x", "B", "1"),
            ax25("0x6", "B", "-2"),
            // The kernel's line for a control block no socket holds.
            ax25("*", "B", "1"),
            "too few fields 7\n".to_string(),
        ]
        .concat();
        let t = table(|t| t.parse_ax25(text.as_bytes()));
        let all = |inode| named(&t, inode).map(|(n, a)| format!("{n}|{a}"));
        assert_eq!(
            all(1).as_deref(),
            Some("|N0CALL-1->N1CALL-2,DIGI-1* (Sq=12 Rq=8 State=3, ESTABLISHED)"),
            "all of it an addition, and the first line stands"
        );
        assert_eq!(
            all(2).as_deref(),
            Some("|N0CALL-1 (Sq=12 Rq=8 State=0, LISTENING)")
        );
        assert_eq!(
            all(3).as_deref(),
            Some("|N0CALL-1->B (Sq=12 Rq=8 State=9)"),
            "a state with no name"
        );
        assert_eq!(all(4), None, "ULONG_MAX is refused");
        assert_eq!(all(5), None);
        assert_eq!(
            all(6).as_deref(),
            Some("|N0CALL-1->B (Sq=12 Rq=8 State=-2)")
        );
        assert_eq!(t.by_inode.len(), 4);
        let e = t.get(1).unwrap();
        assert_eq!(e.file_type, FileType::Socket("ax25"));
        assert_eq!(e.device.as_deref(), Some("ax0"));
        assert_eq!(e.node, "1");
        assert!(e.info.is_none());
        assert!(t.read_before_unix(1));
        // What the C's 1024-byte buffer holds.
        let long = ax25("1", &"D".repeat(2000), "3");
        let t = table(|t| t.parse_ax25(long.as_bytes()));
        assert_eq!(named(&t, 1).unwrap().1.len(), 1023);
    }

    #[test]
    fn an_ipx_socket_is_named_by_its_addresses_and_its_queues_in_hex() {
        let line = |i: u32, l: &str, r: &str, tx: &str, rx: &str, st: &str| {
            format!("{l}  {r}  {tx}  {rx}  {st}   000  {i}\n")
        };
        let (l, r, no) = ("00000001:4003", "00000002:01:0451", "Not_Connected");
        let rows = [
            line(1, l, r, "00000000", "0000001F", "01"),
            line(1, no, no, "0", "0", "02"),
            line(2, l, no, "0xAb", "010", "7"),
            line(3, no, no, "0", "0", "1ff"),
            line(4, no, r, "0", "0", "01"),
            line(5, l, r, "zz", "0", "01"),
        ]
        .concat();
        let t = table(|t| t.parse_ipx(format!("short\n{IPX}{rows}").as_bytes()));
        let pair = |n: &str, a: &str| Some((n.to_string(), a.to_string()));
        assert_eq!(
            named(&t, 1),
            pair("00000001:4003->00000002:01:0451", "(Tx=0 Rx=1f State=01)")
        );
        assert_eq!(named(&t, 2), pair(l, "(Tx=ab Rx=10 State=07)"));
        assert_eq!(named(&t, 3), pair("", "(Tx=0 Rx=0 State=1ff)"));
        assert_eq!(
            named(&t, 4),
            pair("->00000002:01:0451", "(Tx=0 Rx=0 State=01)")
        );
        assert_eq!(named(&t, 5), None);
        assert_eq!(t.get(1).unwrap().file_type, FileType::Socket("ipx"));
        assert!(t.read_before_unix(1));
        // Another header, or none, and nothing of the table is read.
        for column in IPX.split_whitespace() {
            let other = IPX.replace(column, "Other");
            let t = table(|t| t.parse_ipx(format!("{other}{rows}").as_bytes()));
            assert!(t.by_inode.is_empty(), "{column}");
        }
        assert!(table(|t| t.parse_ipx(rows.as_bytes())).by_inode.is_empty());
    }

    #[test]
    fn an_sctp_socket_gathers_its_lines_from_both_tables() {
        let assocs = [
            ASSOC.to_string(),
            assoc(
                1,
                "A1",
                3,
                "5001 41234",
                "127.0.0.1 10.0.0.5 <-> *127.0.0.1 ::1",
            ),
            assoc(2, "A1", 3, "5001 41234", "10.0.0.1 <-> 10.1.1.1"),
            assoc(2, "A2", 4, "5001 5", "10.0.0.1 <-> 10.1.1.2 10.1.1.3"),
            assoc(2, "A1", 4, "5001 5", "10.0.0.1 <-> 10.1.1.2 10.1.1.3"),
            assoc(3, "A3", 5, "7 8", "::1 <-> ::2"),
        ]
        .concat();
        let eps = [
            ENDPT.to_string(),
            endpt(3, "E3", 7, "::1"),
            endpt(4, "E4", 9, "0.0.0.0 fe80::1 junk 1.1.1.1"),
        ]
        .concat();
        let t = table(|t| t.parse_sctp(assocs.as_bytes(), eps.as_bytes()));
        let name = |inode| named(&t, inode).unwrap().0;
        assert_eq!(
            name(1),
            "ASSOC: A1,3 127.0.0.1,10.0.0.5[5001]<->*127.0.0.1,::1[41234]"
        );
        assert_eq!(
            name(2),
            "ASSOC: A1,A2,3,4 10.0.0.1[5001]<->10.1.1.1,10.1.1.2,10.1.1.3,10.1.1.2,10.1.1.3[41234,5]",
            "a value seen is left out, a list of several is always new"
        );
        assert_eq!(name(3), "ASSOC+ENDPT: A3,E3,5 ::1[7]<->::2[8]");
        assert_eq!(name(4), "ENDPT: E4 0.0.0.0,fe80::1[9]");
        let e = t.get(4).unwrap();
        assert_eq!(e.file_type, FileType::Socket("sock"));
        assert_eq!((e.device.as_deref(), e.node.as_str()), (Some("4"), "SCTP"));
        assert!(!t.read_before_unix(4));
    }

    /// The C ends the whole run here, `can't allocate 4 SCTP LADDRS bytes`.
    #[test]
    fn an_sctp_line_with_no_address_is_a_row_without_one() {
        let assocs = [
            ASSOC.to_string(),
            assoc(1, "A1", 3, "1 2", "<-> 10.0.0.1"),
            assoc(2, "A2", 3, "1 2", "10.0.0.1 <-> none"),
        ]
        .concat();
        let eps = format!("{ENDPT}{}", endpt(3, "E3", 7, "none"));
        let t = table(|t| t.parse_sctp(assocs.as_bytes(), eps.as_bytes()));
        assert_eq!(named(&t, 1).unwrap().0, "ASSOC: A1,3 [1]<->10.0.0.1[2]");
        assert_eq!(named(&t, 2).unwrap().0, "ASSOC: A2,3 10.0.0.1[1]<->[2]");
        assert_eq!(named(&t, 3).unwrap().0, "ENDPT: E3 [7]");
    }

    #[test]
    fn an_sctp_table_with_another_header_is_dropped_alone() {
        let assocs = assoc(1, "A1", 3, "1 2", "10.0.0.1 <-> 10.0.0.2");
        let eps = endpt(2, "E2", 7, "10.0.0.1");
        for (a, e, left) in [
            (ASSOC, ENDPT, vec![1, 2]),
            (&ASSOC.replace("<->", "--"), ENDPT, vec![2]),
            (ASSOC, &ENDPT.replace("INODE", "NODE"), vec![1]),
        ] {
            let t = table(|t| {
                t.parse_sctp(
                    format!("{a}{assocs}").as_bytes(),
                    format!("{e}{eps}").as_bytes(),
                );
            });
            let mut inodes: Vec<u64> = t.by_inode.keys().copied().collect();
            inodes.sort_unstable();
            assert_eq!(inodes, left);
        }
    }

    /// A name stops at the C's buffer, however many lines a socket has, and
    /// a line is cut where `fgets()` cuts it.
    #[test]
    fn long_sctp_names_and_lines_are_cut_as_the_c_cuts_them() {
        let mut assocs = ASSOC.to_string();
        for i in 0..100 {
            assocs.push_str(&assoc(
                1,
                &format!("A{i:060}"),
                3,
                "1 2",
                "1.1.1.1 <-> 1.1.1.2",
            ));
        }
        let t = table(|t| t.parse_sctp(assocs.as_bytes(), b""));
        let name = named(&t, 1).unwrap().0;
        assert_eq!(name.len(), NAME_MAX);
        assert!(name.starts_with(&format!("ASSOC: A{:060},A{:060},", 0, 1)));
        let long = [b"a ".repeat(FGETS), b"b\nc\0d\n".to_vec()].concat();
        let sizes: Vec<usize> = lines(&long).map(|f| f.len()).collect();
        assert_eq!(sizes, [FGETS / 2, FGETS / 2, 1, 1]);
    }

    /// The order the C looks a socket up in: AX.25, IPX, the tables it reads
    /// after them, and SCTP only where none of those has it.
    #[test]
    fn the_tables_are_looked_up_in_the_c_order() {
        let dir = crate::testdir::TestDir::new("sockproc");
        std::fs::create_dir(dir.join("sctp")).unwrap();
        let write = |name: &str, text: String| std::fs::write(dir.join(name), text).unwrap();
        write("ax25", ax25("1", "B", "3"));
        write("ipx", format!("{IPX}L R 0 0 01 000 1\nL R 0 0 01 000 2\n"));
        write("sctp/assocs", ASSOC.to_string());
        write(
            "sctp/eps",
            format!(
                "{ENDPT}{}",
                (1..=4).map(|i| endpt(i, "E", 7, "::1")).collect::<String>()
            ),
        );
        let mut t = SocketTable::default();
        for i in [1, 2, 3] {
            t.by_inode.insert(i, entry("raw", i.to_string()));
        }
        t.load_sctp(&dir.join(""));
        t.load_ax25_ipx(&dir.join(""));
        for (i, kind) in [(1, "ax25"), (2, "ipx"), (3, "raw"), (4, "sock")] {
            assert_eq!(t.get(i).unwrap().file_type, FileType::Socket(kind), "{i}");
        }
        // No such files: nothing, and nothing said.
        let mut none = SocketTable::default();
        none.load_sctp(&dir.join("absent"));
        none.load_ax25_ipx(&dir.join("absent"));
        assert!(none.by_inode.is_empty());
    }
}
