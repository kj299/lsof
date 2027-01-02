//! The system calls `std` has no API for, and the only `unsafe` in this
//! crate.
//!
//! Four libc functions, each declared with the prototype FreeBSD's headers
//! give it (`sys/sysctl.h`, `sys/mount.h`, `unistd.h`), each wrapped in one
//! safe function that owns its buffer and hands back bytes; and
//! `geteuid(2)` and `closefrom(2)`, which take no buffer; and the name
//! lookups of `netdb.h`, described at [`host_by_addr`]. What the bytes
//! mean is [`crate::kinfo`]'s business, in safe code; nothing here interprets
//! them, casts them to a struct, or keeps a pointer past the call.
//!
//! `statfs` and `getfsstat` are versioned symbols in FreeBSD's libc: the
//! unversioned name binds the default version, `FBSD_1.5` since FreeBSD 12,
//! whose `struct statfs` is the 2344-byte one `layout::sf` describes. The
//! older layout is reachable only through `FBSD_1.0` explicitly, which
//! nothing here names.

use std::ffi::{c_char, c_int, c_long, c_uint, c_void, CStr, CString};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use crate::layout;
use crate::netnames::{asked, str_at, Asked};

extern "C" {
    fn sysctl(
        name: *const c_int,
        namelen: c_uint,
        oldp: *mut c_void,
        oldlenp: *mut usize,
        newp: *const c_void,
        newlen: usize,
    ) -> c_int;
    fn sysctlbyname(
        name: *const c_char,
        oldp: *mut c_void,
        oldlenp: *mut usize,
        newp: *const c_void,
        newlen: usize,
    ) -> c_int;
    fn getfsstat(buf: *mut c_void, bufsize: c_long, mode: c_int) -> c_int;
    fn statfs(path: *const c_char, buf: *mut c_void) -> c_int;
    fn geteuid() -> u32;
    fn closefrom(lowfd: c_int);
    fn gethostbyaddr_r(
        addr: *const c_void,
        len: c_uint,
        af: c_int,
        host: *mut Hostent,
        buf: *mut c_char,
        buflen: usize,
        result: *mut *mut Hostent,
        h_errno: *mut c_int,
    ) -> c_int;
    fn getservbyport_r(
        port: c_int,
        proto: *const c_char,
        serv: *mut Servent,
        buf: *mut c_char,
        buflen: usize,
        result: *mut *mut Servent,
    ) -> c_int;
    fn getservbyname_r(
        name: *const c_char,
        proto: *const c_char,
        serv: *mut Servent,
        buf: *mut c_char,
        buflen: usize,
        result: *mut *mut Servent,
    ) -> c_int;
    fn getservent_r(
        serv: *mut Servent,
        buf: *mut c_char,
        buflen: usize,
        result: *mut *mut Servent,
    ) -> c_int;
    fn setservent(stayopen: c_int);
    fn endservent();
}

/// `struct hostent` (`netdb.h`).
#[repr(C)]
struct Hostent {
    h_name: *mut c_char,
    h_aliases: *mut *mut c_char,
    h_addrtype: c_int,
    h_length: c_int,
    h_addr_list: *mut *mut c_char,
}

/// `struct servent` (`netdb.h`).
#[repr(C)]
struct Servent {
    s_name: *mut c_char,
    s_aliases: *mut *mut c_char,
    s_port: c_int,
    s_proto: *mut c_char,
}

/// An address as `gethostbyaddr_r()` reads it: as a `struct in6_addr`,
/// whose words are of four bytes, so aligned as one.
#[repr(C, align(4))]
struct Addr([u8; 16]);

/// How many times a read that raced a growing table is tried again.
const TRIES: usize = 8;

/// A sysctl read, by MIB or by name: the size asked, a buffer of that size
/// and a quarter more (the table can grow between the two calls; the C
/// doubles for `kern.file`, whose size FreeBSD 9 under-reported), and the
/// read; `ENOMEM`, the table grew past even that, tries again from the size.
fn read_with(call: impl Fn(*mut c_void, &mut usize) -> c_int) -> io::Result<Vec<u8>> {
    let mut last = io::Error::from_raw_os_error(12);
    for _ in 0..TRIES {
        let mut len = 0usize;
        if call(std::ptr::null_mut(), &mut len) != 0 {
            return Err(io::Error::last_os_error());
        }
        let cap = len.saturating_add(len / 4).saturating_add(4096);
        let mut buf = vec![0u8; cap];
        let mut got = cap;
        if call(buf.as_mut_ptr().cast(), &mut got) == 0 {
            buf.truncate(got.min(cap));
            return Ok(buf);
        }
        last = io::Error::last_os_error();
        if last.raw_os_error() != Some(12) {
            return Err(last);
        }
    }
    Err(last)
}

/// `sysctl(3)` of a MIB.
pub fn sysctl_mib(mib: &[c_int]) -> io::Result<Vec<u8>> {
    let n = c_uint::try_from(mib.len()).map_err(|_| io::Error::from_raw_os_error(22))?;
    read_with(|old, len| {
        // SAFETY: `mib` is a live slice of `n` ints; `old` is null (the size
        // probe) or points to a buffer `read_with` owns of exactly `*len`
        // bytes, which is what the kernel writes at most; `len` is a valid
        // `&mut usize`; no new value is set (null, 0).
        unsafe { sysctl(mib.as_ptr(), n, old, len, std::ptr::null(), 0) }
    })
}

/// `sysctlbyname(3)`.
pub fn sysctl_name(name: &str) -> io::Result<Vec<u8>> {
    let name = CString::new(name).map_err(|_| io::Error::from_raw_os_error(22))?;
    read_with(|old, len| {
        // SAFETY: `name` is a NUL-terminated string that outlives the call;
        // `old` and `len` as in `sysctl_mib`.
        unsafe { sysctlbyname(name.as_ptr(), old, len, std::ptr::null(), 0) }
    })
}

/// `getfsstat(2)` under `MNT_NOWAIT`: every mounted file system's `struct
/// statfs`, from the kernel's cache, waiting on none of them.
pub fn getfsstat_all() -> io::Result<Vec<u8>> {
    let rec = layout::sf::SIZE;
    for _ in 0..TRIES {
        // SAFETY: a null buffer asks only for the count; nothing is written.
        let n = unsafe { getfsstat(std::ptr::null_mut(), 0, layout::MNT_NOWAIT) };
        let Ok(n) = usize::try_from(n) else {
            return Err(io::Error::last_os_error());
        };
        // Room for a few more, mounted between the calls.
        let cap = (n + 8).saturating_mul(rec);
        let mut buf = vec![0u8; cap];
        let size = c_long::try_from(cap).map_err(|_| io::Error::from_raw_os_error(12))?;
        // SAFETY: `buf` is `cap` bytes, and `size` tells the kernel so; it
        // writes whole records within that and returns how many.
        let got = unsafe { getfsstat(buf.as_mut_ptr().cast(), size, layout::MNT_NOWAIT) };
        let Ok(got) = usize::try_from(got) else {
            return Err(io::Error::last_os_error());
        };
        // As many as fitted: if that is all the room there was, more may
        // have been mounted, and the count is asked again.
        if got < n + 8 {
            buf.truncate(got.saturating_mul(rec).min(cap));
            return Ok(buf);
        }
    }
    Err(io::Error::from_raw_os_error(12))
}

/// `statfs(2)` of `path`: the `struct statfs` of the file system it is on.
pub fn statfs_path(path: &Path) -> io::Result<Vec<u8>> {
    let c =
        CString::new(path.as_os_str().as_bytes()).map_err(|_| io::Error::from_raw_os_error(22))?;
    let mut buf = vec![0u8; layout::sf::SIZE];
    // SAFETY: `c` is NUL-terminated and outlives the call; `buf` is exactly
    // one `struct statfs` of the version the unversioned symbol binds.
    if unsafe { statfs(c.as_ptr(), buf.as_mut_ptr().cast()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(buf)
}

/// The effective user ID.
pub fn euid() -> u32 {
    // SAFETY: `geteuid` takes nothing, cannot fail and touches no memory of
    // ours.
    unsafe { geteuid() }
}

/// `closefrom(2)` from `lowfd`: every descriptor from `lowfd` on closed.
/// Only the bounded calls' helper calls it, first thing in
/// [`crate::safefs::serve`], as the C's child calls `closefrom_shim()`
/// (`lib/misc.c:345`): what it closed were the descriptors lsof was given
/// without close-on-exec, which the exec kept. Since 2026-11-21 lsof and
/// the helper have each closed them already, before their runtime started
/// (`lsof-sigpipe`'s constructor, DIVERGENCES 170), and this finds none.
pub fn close_from(lowfd: c_int) {
    // SAFETY: `closefrom` touches no memory of ours. It closes descriptors,
    // which is unsound only where safe code owns one it closes (an
    // `OwnedFd`, a `File`, std's own): it is called by the helper before it
    // has opened anything, when the only descriptors safe code holds are
    // std's stdin, stdout and stderr, 0 to 2, below `lowfd` (3).
    unsafe { closefrom(lowfd) }
}

/// `gethostbyaddr_r(3)` of `ip` into a buffer of `room` bytes: the name it
/// found. The system's own walk of `nsswitch.conf(5)`'s `hosts:` sources,
/// waiting on a name server as long as `resolv.conf(5)` says, as the C's
/// `gethostbyaddr()`, which is this call into a buffer of libc's
/// (`lib/libc/net/gethostnamadr.c`).
///
/// This and the three calls below share their rules. Each is given a struct
/// and a buffer of this module's, and the buffer's true length; nothing is
/// read through a pointer libc wrote: a result counts only where the result
/// pointer is the struct given, and a string only where it lies in the
/// buffer given ([`str_at`]), which is where libc's sources put it. libc
/// aligns what pointers it stores there itself (`ALIGN()` in
/// `__copy_hostent()`, `_ALIGN()` in `parse_result()`). Each is
/// thread-safe: libc's state for them is the thread's.
pub fn host_by_addr(ip: std::net::IpAddr, room: usize) -> Option<Vec<u8>> {
    let mut addr = Addr([0; 16]);
    let (len, af) = match ip {
        std::net::IpAddr::V4(v4) => {
            addr.0[..4].copy_from_slice(&v4.octets());
            (4, layout::sock::AF_INET)
        }
        std::net::IpAddr::V6(v6) => {
            addr.0 = v6.octets();
            (16, layout::sock::AF_INET6)
        }
    };
    let mut host = Hostent {
        h_name: std::ptr::null_mut(),
        h_aliases: std::ptr::null_mut(),
        h_addrtype: 0,
        h_length: 0,
        h_addr_list: std::ptr::null_mut(),
    };
    let mut result = std::ptr::null_mut();
    let mut h_errno = 0;
    let mut buf = vec![0u8; room];
    // SAFETY: `addr` is aligned and holds `len` bytes of an address of family
    // `af`; `host`, `result` and `h_errno` are live locals of the types
    // `netdb.h` names; `buf` is writable for the `buf.len()` bytes given.
    let rc = unsafe {
        gethostbyaddr_r(
            addr.0.as_ptr().cast(),
            len,
            af,
            &mut host,
            buf.as_mut_ptr().cast(),
            buf.len(),
            &mut result,
            &mut h_errno,
        )
    };
    (rc == 0 && result == std::ptr::addr_of_mut!(host))
        .then(|| str_at(&buf, host.h_name as usize))
        .flatten()
        .map(<[u8]>::to_vec)
}

/// `getservbyport_r(3)` of `port` (in host order) and `proto`.
pub fn service_by_port(port: u16, proto: &CStr, buf: &mut [u8]) -> Asked {
    serv(buf, |serv, buf, result| {
        // SAFETY: `proto` is NUL-terminated and outlives the call; `serv`
        // and `result` are `serv()`'s own; `buf` is writable for its length.
        unsafe {
            getservbyport_r(
                c_int::from(port.to_be()),
                proto.as_ptr(),
                serv,
                buf.as_mut_ptr().cast(),
                buf.len(),
                result,
            )
        }
    })
}

/// `getservbyname_r(3)` of `name` and `proto`.
pub fn service_by_name(name: &CStr, proto: &CStr, buf: &mut [u8]) -> Asked {
    serv(buf, |serv, buf, result| {
        // SAFETY: as in `service_by_port`, `name` as `proto`.
        unsafe {
            getservbyname_r(
                name.as_ptr(),
                proto.as_ptr(),
                serv,
                buf.as_mut_ptr().cast(),
                buf.len(),
                result,
            )
        }
    })
}

/// `getservent_r(3)`: the next entry of this thread's scan.
pub fn next_service(buf: &mut [u8]) -> Asked {
    serv(buf, |serv, buf, result| {
        // SAFETY: as in `service_by_port`.
        unsafe { getservent_r(serv, buf.as_mut_ptr().cast(), buf.len(), result) }
    })
}

/// `endservent(3)` and, to `start` a scan, `setservent(1)` after it, as the
/// C's `fill_porttab()` opens and closes its own.
pub fn service_scan(start: bool) {
    // SAFETY: neither takes a pointer; they open, rewind and close the
    // thread's own streams of the services database, which nothing here
    // holds.
    unsafe {
        endservent();
        if start {
            setservent(1);
        }
    }
}

/// One `getserv*_r()` call, read by [`asked`].
fn serv(
    buf: &mut [u8],
    call: impl FnOnce(*mut Servent, &mut [u8], *mut *mut Servent) -> c_int,
) -> Asked {
    let mut serv = Servent {
        s_name: std::ptr::null_mut(),
        s_aliases: std::ptr::null_mut(),
        s_port: 0,
        s_proto: std::ptr::null_mut(),
    };
    let mut result = std::ptr::null_mut();
    let rc = call(&mut serv, buf, &mut result);
    let entry = (result == std::ptr::addr_of_mut!(serv)).then_some((
        serv.s_name as usize,
        serv.s_port,
        serv.s_proto as usize,
    ));
    asked(rc, entry, buf)
}
