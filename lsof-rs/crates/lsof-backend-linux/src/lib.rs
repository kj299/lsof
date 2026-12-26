//! Linux data-acquisition backend for lsof-rs — phases L0 to L3 are done.
//!
//! Implements [`lsof_core::backend::Backend`] over `/proc`, with glibc's
//! `getpwnam_r()` and `getpwuid_r()` for login names (through the workspace's
//! `lsof-getpw`, and `/etc/passwd` where glibc is not asked: `users`,
//! DIVERGENCES 39): process identity from `/proc/<pid>/status`, open files from
//! `/proc/<pid>/fd` (plus the `cwd`/`root`/`exe` magic links), file attributes
//! from `stat`, and sockets from `/proc/net/*` and, for a socket no table
//! lists, the kernel's `system.sockprotoname` extended attribute.
//! `std::os::unix::fs::MetadataExt` exposes every field needed but that
//! attribute: `getxattr(2)` has no `std` API, so this crate has **one
//! third-party dependency**, `rustix` (pinned, `fs` only), for that one call
//! (DIVERGENCES 22; the maintainer chose a dependency over FFI of the crate's
//! own, 2026-10-30). See `Cargo.toml` and `THREAT-MODEL.md`.
//!
//! `#![forbid(unsafe_code)]`: unlike the Windows backend, nothing here needs
//! FFI of its own. Reading a filesystem is safe Rust all the way down, and
//! the one system call std lacks is `rustix`'s safe API.
//!
//! # What is covered
//!
//! * **L0** — processes, owners, and open files. Regular files, directories,
//!   character and **block** devices, and FIFOs are typed from `st_mode`;
//!   DEVICE, SIZE, NODE and NLINK come from the same `stat`. Enough for `-p`,
//!   `-c`, `-u`, `-t`, `-d`, `-a`, `-R`, bare paths and `+D`/`+d`.
//! * **L1** — sockets. `/proc/net/{tcp,tcp6,udp,udp6,raw,raw6,unix}` is read
//!   once per gather and indexed by inode; an fd whose link target is
//!   `socket:[N]` is resolved by that key into a real TYPE (`IPv4`/`IPv6`/
//!   `unix`), protocol, addresses and TCP state. **`-i` and `-U` work**, in
//!   every form the core supports (`-iTCP:443`, `-i@addr`, `-i4`/`-i6`,
//!   `-iUDP`, `-iICMP`, `-iRAW`), as does `-T q`.
//! * **Bounded calls** (`safefs`): every `stat`, `lstat`, `readlink` and
//!   directory listing lsof makes on a path it was given — an argument, a
//!   `+d`/`+D` tree, a mount point — runs in a helper process that gives it
//!   `-S` seconds, so a file system that never answers costs a run that limit
//!   per call that meets it, and not the run (DIVERGENCES 94, 110, 118).
//! * **L2** — everything the scope document deferred has landed:
//!   `mem` rows and the `DEL` marking from `/proc/<pid>/maps`, the lock column
//!   from `/proc/locks`, named `anon_inode` kinds (`[eventfd:6]`, `[pidfd:N]`,
//!   `[eventpoll]`, …), the mount table behind `-f`/`+f` and the mount-point
//!   rule, a container's socket named rather than left as a bare
//!   `socket:[inode]` (by its namespace's tables until 2026-10-30, by the
//!   kernel's attribute since), and the `pack` row from
//!   `/proc/net/packet`.
//! * **Sockets every way the C names them** (2026-10-30): a bound netlink
//!   socket from `/proc/net/netlink`, typed `netlink` (DIVERGENCES 109), and
//!   a socket no table of this namespace lists — AF_VSOCK, an unbound UDP,
//!   UDP-Lite, TCP or netlink socket, a ping socket never used, any socket
//!   of another network namespace — from `system.sockprotoname`, `sock …
//!   protocol: UDP` (item 22), read through a descriptor pinned `O_PATH`
//!   (`net.rs`). A ping socket that has been bound, connected or sent on
//!   is in `/proc/net/icmp`, and typed `icmp` from it (DIVERGENCES 159).
//!
//! # What it does not cover yet
//!
//! The `-Z` CONTEXT column and the rows of
//! `lsof-rs/DIVERGENCES.md` still OPEN for this backend. `lsof-rs/docs/linux-l2-plan.md` measures each;
//! the `DEBT` entries in `lsof-rs/coverage/feature-inventory-lsof-rs.toml` are
//! what the coverage gate prints on every run.
//!
//! **A file that cannot be read is a row saying why**, as it is in the C: a
//! link that will not read is TYPE `unknown` with NAME `/proc/1/cwd (readlink:
//! Permission denied)`, an fd table that will not open is one `NOFD` row, and
//! under `-w` or `-t` there is none of either (see `files::for_proc_dir`).
//! This backend left all of it out until 2026-09-25, in the belief that
//! matching it meant reproducing libc's error strings — which Rust's
//! `io::Error` already prints.
//!
//! # Differential
//!
//! Unlike the Windows backend — which has no same-host oracle, hence
//! `lsof-rs/differential/`'s oracle-substitution workaround — the real C `lsof`
//! runs here, so this backend can be diffed against it directly:
//!
//! ```text
//! lsof -p <pid>   (C)   vs   lsof -p <pid>   (this backend)
//! ```
//!
//! That comparison found the error-row difference on its first run (closed
//! 2026-09-25, once a fixture the gate could not read existed), and in L1 it caught four more before any of it shipped: the DEVICE and
//! NODE cells are filled differently per socket family (inet shows inode and
//! protocol, AF_UNIX shows the kernel socket pointer and inode — getting them
//! backwards is invisible without the diff), `-U` was never enforced in the
//! core at all, and three renderer divergences that had been latent on Windows
//! since v0.2.0 (see `docs/known-limitations.md`).
//!
//! # Privilege
//!
//! Unprivileged, `/proc/<pid>/fd` is readable only for your own processes;
//! others appear with rows saying why (above). As root, everything is readable.
//! That is the direct analog of the Windows backend's elevation split, and it
//! needs no privilege to be *requested* — Linux grants it by uid, so there is
//! nothing here matching `SeDebugPrivilege`'s enable/disable dance.

//! # Building elsewhere
//!
//! Everything is gated on `#[cfg(target_os = "linux")]`; on any other host this
//! crate compiles to an empty shell, exactly as `lsof-backend-windows` does off
//! Windows. That is what keeps `cargo check --target x86_64-pc-windows-gnu
//! --all-targets` green from Linux with both backends in one workspace. CI
//! does not run that check; its windows job builds the Windows backend
//! natively.

#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
mod backend;
#[cfg(target_os = "linux")]
mod diag;
#[cfg(target_os = "linux")]
mod dns;
#[cfg(target_os = "linux")]
mod files;
#[cfg(target_os = "linux")]
mod locks;
#[cfg(target_os = "linux")]
mod maps;
#[cfg(target_os = "linux")]
mod mounts;
#[cfg(target_os = "linux")]
mod net;
#[cfg(target_os = "linux")]
mod netnames;
#[cfg(target_os = "linux")]
mod offtype;
#[cfg(target_os = "linux")]
mod process;
#[cfg(target_os = "linux")]
pub mod safefs;
#[cfg(target_os = "linux")]
mod sockproc;
#[cfg(all(test, target_os = "linux"))]
mod testdir;
#[cfg(target_os = "linux")]
mod text;
#[cfg(target_os = "linux")]
mod users;
#[cfg(target_os = "linux")]
pub mod zonefile;

#[cfg(target_os = "linux")]
pub use backend::LinuxBackend;
/// Whether this process runs in secure-execution mode (`AT_SECURE`), where
/// glibc's loader takes `TZDIR`, `RES_OPTIONS` and the like out of the
/// environment and `tzset()` reads only the system's zone files.
#[cfg(target_os = "linux")]
pub use netnames::secure_execution;
/// The C's `-r` check of the password file, at each cycle (DIVERGENCES 70).
#[cfg(target_os = "linux")]
pub use users::new_cycle as passwd_new_cycle;

/// One `write(2)` to file descriptor 1 itself, as glibc's stdio makes
/// them: no buffer of std's between (`std::io::Stdout` is line-buffered,
/// and would cut and join the C's writes otherwise), and no retry on a
/// short count or an error. lsof-cli's `stdio` buffers above it.
#[cfg(target_os = "linux")]
pub fn write_stdout(data: &[u8]) -> std::io::Result<usize> {
    use std::os::fd::AsFd;
    rustix::io::write(std::io::stdout().as_fd(), data).map_err(std::io::Error::from)
}

/// `fstat(1)`'s `st_blksize`, which glibc sizes stdout's buffer by.
#[cfg(target_os = "linux")]
pub fn stdout_blksize() -> Option<u64> {
    use std::os::fd::AsFd;
    rustix::fs::fstat(std::io::stdout().as_fd())
        .ok()
        .and_then(|st| u64::try_from(st.st_blksize).ok())
}

/// The pure text parsers, exposed for the cargo-fuzz targets in `../../fuzz`.
///
/// Every function here takes text or bytes and touches no file: each is the parsing
/// half of a `read → parse` split, so that the exact code path the backend runs
/// on kernel-supplied text can be driven with arbitrary bytes. This module exists
/// only under the `fuzzing` feature, which the CLI never enables; it is not API.
///
/// Why these are worth fuzzing at all in a `forbid(unsafe_code)` crate: the
/// contract is *no panic on hostile input* (PLAYBOOK Phase 4 gate 3), and
/// `/proc/<pid>/status`'s `Name:` is attacker-settable, an AF_UNIX path can hold
/// arbitrary bytes, and `/etc/passwd` is only as well-formed as its last editor.
/// A panic while listing files is a denial of service against the tool that is
/// supposed to be diagnosing one (LESSONS #021).
#[cfg(all(target_os = "linux", feature = "fuzzing"))]
#[doc(hidden)]
pub mod fuzz_api {
    pub use crate::diag::{parse_reply, Ends, Step};
    pub use crate::files::{fdinfo_wants, name_for_target, parse_fdinfo, FdInfo, LinkNode};
    pub use crate::locks::parse_locks;
    pub use crate::maps::{parse_maps, parse_maps_bytes, Mapping};
    pub use crate::mounts::{parse_mounts, parse_supplement, resolve_table, MountLine};
    pub use crate::net::{
        fields_with_rest, packet_node, parse_addr, parse_queues, socket_inode, socket_type_suffix,
        tcp_state, unix_state, unix_suffix, SocketTable,
    };
    pub use crate::process::parse_status;
    pub use crate::users::parse_passwd;
    pub use lsof_core::model::Protocol;
}
