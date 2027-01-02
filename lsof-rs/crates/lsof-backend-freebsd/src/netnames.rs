//! The names of a socket's hosts and ports, asked of FreeBSD's C library as
//! the C asks it (DIVERGENCES 185): `gethostbyaddr()`, `getservbyport()`,
//! `getservent()`, and for `-i :name` `getservbyname()`.
//!
//! Linux's backend reads the files itself by glibc's rules. FreeBSD's are
//! others (`nsswitch.conf(5)` with its `compat`, `db`, `nis` and `cache`
//! sources, its own resolver), and its libc is the one place that has them
//! all, so they are asked there, through the reentrant calls the others are
//! made of. The calls are [`crate::sys`]'s; what is here is safe code: how a
//! call is read, and the buffer libc's `getserv()` keeps.

/// `SERVENT_STORAGE_INITIAL` and `SERVENT_STORAGE_MAX`
/// (`lib/libc/net/getservent.c`): the buffer `getserv()` starts with, and
/// the largest it asks with.
pub const SERV_START: usize = 1 << 10;
pub const SERV_MAX: usize = 1 << 20;

/// What one `getserv*_r()` call gave.
#[derive(Debug, PartialEq, Eq)]
pub enum Asked {
    Found(Service),
    /// No entry, or an error, which the C's calls answer alike: NULL.
    None,
    /// `ERANGE` and no entry: the buffer was too small.
    TooSmall,
}

/// A `struct servent`, as far as lsof reads one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Service {
    pub name: Vec<u8>,
    pub port: u16,
    pub protocol: Vec<u8>,
}

/// The C string at address `at`, read from `buf`: to its first NUL. `None`
/// where `at` is not in `buf`, or no NUL ends it there.
pub fn str_at(buf: &[u8], at: usize) -> Option<&[u8]> {
    let rest = buf.get(at.checked_sub(buf.as_ptr() as usize)?..)?;
    rest.get(..rest.iter().position(|&b| b == 0)?)
}

/// One call's return code and, where its result pointed at the struct
/// given, that entry's name address, `s_port` and protocol address, read
/// against the buffer it was given.
pub fn asked(rc: i32, entry: Option<(usize, i32, usize)>, buf: &[u8]) -> Asked {
    /// `ERANGE` (`errno.h`).
    const ERANGE: i32 = 34;
    let Some((name, port, protocol)) = entry else {
        return if rc == ERANGE {
            Asked::TooSmall
        } else {
            Asked::None
        };
    };
    let (Some(name), Some(protocol)) = (str_at(buf, name), str_at(buf, protocol)) else {
        return Asked::None;
    };
    // `s_port` is an `in_port_t` in network order, in an int.
    let port = u16::try_from(port).map_or(0, u16::from_be);
    Asked::Found(Service {
        name: name.to_vec(),
        port,
        protocol: protocol.to_vec(),
    })
}

/// libc's `getserv()`: `call` into the buffer kept in `size`, twice as
/// large each time it is too small. The size is kept from one call to the
/// next, as libc keeps its buffer, and that can be seen: in a scan the entry
/// that did not fit is passed over (the file's next line is read after the
/// buffer grew), so which entries a scan gives depends on how large the
/// lookups before it made the buffer. Past [`SERV_MAX`] there is no entry,
/// and the next call starts anew.
pub fn getserv(size: &mut usize, mut call: impl FnMut(&mut [u8]) -> Asked) -> Option<Service> {
    loop {
        let mut buf = vec![0u8; *size];
        match call(&mut buf) {
            Asked::Found(service) => return Some(service),
            Asked::None => return None,
            Asked::TooSmall if size.saturating_mul(2) > SERV_MAX => {
                *size = SERV_START;
                return None;
            }
            Asked::TooSmall => *size = size.saturating_mul(2),
        }
    }
}

#[cfg(target_os = "freebsd")]
pub use system::{service_by_name, FreeBsdNames};

#[cfg(target_os = "freebsd")]
mod system {
    use std::ffi::{CStr, CString};
    use std::net::IpAddr;
    use std::sync::{Mutex, PoisonError};

    use super::{getserv, Asked, Service, SERV_START};
    use crate::sys;

    /// `sizeof(struct hostent_data)` (`lib/libc/net/netdb_private.h`), the
    /// buffer `gethostbyaddr()` gives `gethostbyaddr_r()`, with the `NIS`
    /// that FreeBSD builds its libc with.
    const HOST_ROOM: usize = if cfg!(target_pointer_width = "64") {
        8800
    } else {
        8504
    };

    /// `getserv()`'s buffer size, one for the process as libc's is one for
    /// the thread: lsof makes these lookups from one.
    static SERV_SIZE: Mutex<usize> = Mutex::new(SERV_START);

    fn ask(call: impl FnMut(&mut [u8]) -> Asked) -> Option<Service> {
        let mut size = SERV_SIZE.lock().unwrap_or_else(PoisonError::into_inner);
        getserv(&mut size, call)
    }

    /// `getservbyname(name, protocol)`: its port.
    pub fn service_by_name(name: &[u8], protocol: &str) -> Option<u16> {
        let (name, protocol) = (CString::new(name).ok()?, CString::new(protocol).ok()?);
        ask(|buf| sys::service_by_name(&name, &protocol, buf)).map(|s| s.port)
    }

    /// The names of a run's sockets, from FreeBSD's C library.
    pub struct FreeBsdNames;

    impl lsof_core::sockname::NameService for FreeBsdNames {
        fn host_by_addr(&mut self, ip: IpAddr) -> Option<Vec<u8>> {
            sys::host_by_addr(ip, HOST_ROOM)
        }

        fn service_by_port(&mut self, port: u16, protocol: &[u8]) -> Option<Vec<u8>> {
            let protocol: &CStr = if protocol == b"udp" { c"udp" } else { c"tcp" };
            ask(|buf| sys::service_by_port(port, protocol, buf)).map(|s| s.name)
        }

        fn for_each_service(&mut self, each: &mut lsof_core::netnames::ServiceVisitor<'_>) {
            sys::service_scan(true);
            while let Some(s) = ask(sys::next_service) {
                each(&s.name, s.port, &s.protocol);
            }
            sys::service_scan(false);
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use lsof_core::sockname::NameService;

        /// Every FreeBSD's `/etc/services` and `/etc/hosts` name these, and
        /// neither asks a name server.
        #[test]
        fn libc_names_the_loopback_and_a_well_known_port() {
            let mut names = FreeBsdNames;
            assert_eq!(names.service_by_port(22, b"tcp"), Some(b"ssh".to_vec()));
            assert_eq!(service_by_name(b"ssh", "tcp"), Some(22));
            assert_eq!(service_by_name(b"no-such-service", "tcp"), None);
            let mut ssh = 0;
            names.for_each_service(&mut |name, port, protocol| {
                ssh += usize::from((name, port, protocol) == (b"ssh", 22, b"tcp"));
            });
            assert_eq!(ssh, 1);
            let localhost = names.host_by_addr(IpAddr::from([127, 0, 0, 1]));
            assert!(localhost.is_some_and(|n| n.starts_with(b"localhost")));
            // A link-local address is refused before any source is asked.
            let link_local = IpAddr::from([0xfe80, 0, 0, 0, 0, 0, 0, 1]);
            assert_eq!(names.host_by_addr(link_local), None);
            // Room for no name: no name, and nothing written past it.
            assert_eq!(sys::host_by_addr(IpAddr::from([127, 0, 0, 1]), 4), None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn service(name: &str) -> Service {
        Service {
            name: name.into(),
            port: 1,
            protocol: b"tcp".to_vec(),
        }
    }

    #[test]
    fn a_string_is_read_from_the_buffer_alone() {
        let buf = *b"ssh\0tcp\0cut";
        let base = buf.as_ptr() as usize;
        assert_eq!(str_at(&buf, base), Some(&b"ssh"[..]));
        assert_eq!(str_at(&buf, base + 4), Some(&b"tcp"[..]));
        assert_eq!(str_at(&buf, base + 3), Some(&b""[..]));
        for outside in [0, base - 1, base + 8, base + buf.len(), usize::MAX] {
            assert_eq!(str_at(&buf, outside), None);
        }
    }

    #[test]
    fn a_call_is_read_by_its_entry_then_its_code() {
        let buf = *b"ssh\0tcp\0";
        let base = buf.as_ptr() as usize;
        let port = i32::from(22u16.to_be());
        let found = Asked::Found(Service {
            name: b"ssh".to_vec(),
            port: 22,
            protocol: b"tcp".to_vec(),
        });
        assert_eq!(asked(0, Some((base, port, base + 4)), &buf), found);
        // `getserv()` asks for more room only where there is no entry.
        assert_eq!(asked(34, Some((base, port, base + 4)), &buf), found);
        assert_eq!(asked(34, None, &buf), Asked::TooSmall);
        assert_eq!(asked(0, None, &buf), Asked::None);
        assert_eq!(asked(2, None, &buf), Asked::None);
        // A string libc put anywhere else is not read.
        assert_eq!(asked(0, Some((0, port, base)), &buf), Asked::None);
        assert_eq!(asked(0, Some((base, port, 0)), &buf), Asked::None);
    }

    /// An entry too long for the buffer is passed over by a scan, unless a
    /// lookup before it grew the buffer: libc's own behavior.
    #[test]
    fn the_buffer_grows_and_is_kept() {
        let mut size = SERV_START;
        let mut lines = vec![900usize, 3000, 800].into_iter();
        let scan = |size: &mut usize, lines: &mut dyn Iterator<Item = usize>| {
            getserv(size, |buf| match lines.next() {
                Some(n) if n > buf.len() => Asked::TooSmall,
                Some(n) => Asked::Found(service(&n.to_string())),
                None => Asked::None,
            })
        };
        assert_eq!(scan(&mut size, &mut lines), Some(service("900")));
        // 3000 did not fit in 1024, and was read past.
        assert_eq!(scan(&mut size, &mut lines), Some(service("800")));
        assert_eq!(size, 2048);
        assert_eq!(scan(&mut size, &mut lines), None);
        size = 4096;
        assert_eq!(
            scan(&mut size, &mut [3000].into_iter()),
            Some(service("3000"))
        );
        assert_eq!(size, 4096);
    }

    #[test]
    fn past_the_largest_buffer_there_is_no_entry_and_the_next_starts_anew() {
        let (mut size, mut sizes) = (SERV_START, Vec::new());
        let got = getserv(&mut size, |buf| {
            sizes.push(buf.len());
            Asked::TooSmall
        });
        assert_eq!(got, None);
        assert_eq!((sizes.len(), sizes.last()), (11, Some(&SERV_MAX)));
        assert_eq!(size, SERV_START);
    }
}
