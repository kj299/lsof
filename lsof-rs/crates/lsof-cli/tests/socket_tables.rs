//! AX.25, IPX and SCTP sockets seen end to end in the built binary
//! (DIVERGENCES 189). Few kernels have any of the three, so the tables are
//! stand-ins: in a user and mount namespace of its own a shell binds a
//! directory of them over its own `/proc/PID/net`, which is what
//! `/proc/net` is, and becomes lsof. They name the inodes of unbound TCP
//! sockets, which no other table lists. Skipped, saying why, where the host
//! has no such namespaces or no python3 to hold the sockets.
//!
//! Each expected line is the C's, run over the same tables.
#![cfg(target_os = "linux")]

use std::process::Command;

/// Holds sockets at 20 to 24, and writes the tables that name them.
const HOLDER: &str = r#"import os,socket,sys,time
k=[socket.socket() for _ in range(5)]
for i,s in enumerate(k): os.dup2(s.fileno(),20+i)
n=[os.fstat(20+i).st_ino for i in range(5)]
os.makedirs('net/sctp')
def put(f,t): open('net/'+f,'w').write(t)
put('ax25','deadbeef ax\x1b0 N0CALL-1 N1CALL-2 3 1 2 3 0 10 0 3 0 0 0 0 0 10 1 2 256 12 0 %d\n'%n[0])
put('ipx','Local_Address  Remote_Address              Tx_Queue  Rx_Queue  State  Uid  Inode\n'
  '00000001:4003  Not_Connected  00000000  0000001F  07   000  %d\n'%n[1])
put('sctp/assocs',' ASSOC     SOCK   STY SST ST HBKT ASSOC-ID TX_QUEUE RX_QUEUE UID INODE LPORT RPORT LADDRS <-> RADDRS HBINT\n'
  'A1 S 2 1 3 0 3 0 0 0 %d 5001 41234 127.0.0.1 10.0.0.5 <-> *127.0.0.1 7500\n'%n[2])
put('sctp/eps',' ENDPT     SOCK   STY SST HBKT LPORT   UID INODE LADDRS\nE1 S 2 10 9 5001 0 %d 0.0.0.0\n'%n[3])
open('inodes','w').write(' '.join(map(str,n)))
open('ready','w').close()
time.sleep(60)"#;

const SCRIPT: &str = r#"set -e
cd "$1"
python3 holder.py & H=$!
trap 'kill $H 2>/dev/null' EXIT
i=0; while [ ! -e ready ]; do i=$((i+1)); [ $i -lt 400 ] || exit 3; sleep 0.05; done
run() { o=$1; shift; timeout 30 sh -c 'mount --bind net "/proc/$$/net" || exit 7; exec "$@"' sh "$@" > "$o" 2> "$o.err"; }
L=$2
run fields "$L" -n -P -F ftdDPin -a -p $H -d 20-24
run gated "$L" -n -P -X -F tP -a -p $H -d 20-24
run json "$L" -n -P -j -a -p $H -d 20,21
run inet "$L" -n -P -i -F f -a -p $H -d 20-24 || [ $? = 1 ]
"#;

#[test]
#[cfg_attr(miri, ignore = "it starts processes in a namespace of their own")]
fn ax25_ipx_and_sctp_sockets_are_named_from_their_tables() {
    let ns = ["--user", "--map-root-user", "--mount"];
    let runs = |c: &mut Command| c.status().is_ok_and(|s| s.success());
    if !runs(Command::new("unshare").args(ns).arg("true"))
        || !runs(Command::new("python3").args(["-c", "pass"]))
    {
        eprintln!("skipped: no unprivileged user namespace, or no python3, here");
        return;
    }
    // A private directory (`mkdir`, 0700) of the target's own: the script
    // runs what is in it.
    use std::os::unix::fs::DirBuilderExt;
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("lsof-rs-tables-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    std::fs::write(dir.join("holder.py"), HOLDER).unwrap();
    let status = Command::new("unshare")
        .args(ns)
        .args(["sh", "-c", SCRIPT, "sh"])
        .arg(&dir)
        .arg(env!("CARGO_BIN_EXE_lsof"))
        .status()
        .unwrap();
    let read = |f: &str| std::fs::read_to_string(dir.join(f)).unwrap_or_default();
    if status.code() == Some(7) {
        eprintln!("skipped: no mount over /proc here: {}", read("fields.err"));
        std::fs::remove_dir_all(&dir).unwrap();
        return;
    }
    assert!(status.success(), "{status:?} {}", read("fields.err"));
    let out = [read("fields"), read("gated"), read("json"), read("inet")];
    let inodes = read("inodes");
    std::fs::remove_dir_all(&dir).unwrap();
    let n: Vec<&str> = inodes.split(' ').collect();

    let rows: Vec<&str> = out[0].split("\nf").skip(1).map(str::trim_end).collect();
    assert_eq!(
        rows[0],
        format!(
            "20\ntax25\ndax^[0\ni{}\nnN0CALL-1->N1CALL-2 (Sq=12 Rq=0 State=3, ESTABLISHED)",
            n[0]
        )
    );
    // Its device is the socket's own, a number, as `D`.
    let (head, tail) = rows[1].split_once("\nD0x").expect(rows[1]);
    assert_eq!(head, "21\ntipx");
    assert_eq!(
        tail.split_once('\n').unwrap().1,
        format!("i{}\nn00000001:4003 (Tx=0 Rx=1f State=07)", n[1])
    );
    assert_eq!(
        rows[2],
        format!(
            "22\ntsock\nd{}\nPSCTP\nnASSOC: A1,3 127.0.0.1,10.0.0.5[5001]<->*127.0.0.1[41234]",
            n[2]
        )
    );
    assert_eq!(
        rows[3],
        format!("23\ntsock\nd{}\nPSCTP\nnENDPT: E1 0.0.0.0[5001]", n[3])
    );
    assert!(rows[4].ends_with("nprotocol: TCP"), "{}", rows[4]);

    // `-X` skips the TCP and UDP tables, and none of these.
    let types: Vec<&str> = out[1].lines().skip(1).collect();
    assert_eq!(
        types,
        ["tax25", "tipx", "tsock", "PSCTP", "tsock", "PSCTP", "tsock"]
    );

    // JSON's `name` is the name alone: an AX.25 socket has none.
    let json: Vec<&str> = out[2].lines().collect();
    assert!(!json[0].contains("\"name\""), "{}", json[0]);
    assert!(json[0].contains(r#""device":"ax\u001b0""#), "{}", json[0]);
    assert!(json[1].contains(r#""name":"00000001:4003""#), "{}", json[1]);

    assert_eq!(out[3], "", "none is an Internet file for -i");
}
