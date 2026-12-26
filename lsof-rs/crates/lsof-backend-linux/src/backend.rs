//! The Linux [`Backend`] implementation: enumerate processes from `/proc`, then
//! attach the files each one has open.

use std::collections::HashSet;

use lsof_core::backend::{Backend, BackendError};
use lsof_core::model::Process;
use lsof_core::selection::Selection;

use std::os::unix::fs::MetadataExt;

use crate::net::SocketTable;
use crate::{files, mounts, process};

/// lsof-rs's native Linux data source.
pub struct LinuxBackend {
    root: bool,
    /// What the last gather found for `-E`/`+E` beside the rows, until the
    /// core takes it ([`Backend::take_endpoint_tables`]).
    ends: std::sync::Mutex<lsof_core::EndpointTables>,
}

impl LinuxBackend {
    pub fn new() -> Self {
        Self {
            root: process::is_root(),
            ends: std::sync::Mutex::new(lsof_core::EndpointTables::default()),
        }
    }

    /// Keep `tables` for the core to take.
    fn keep_ends(&self, tables: lsof_core::EndpointTables) {
        let mut held = self
            .ends
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *held = tables;
    }

    /// Whether this process is running as root. The CLI uses it the way the
    /// Windows backend uses its elevation check: to decide whether to suggest a
    /// system-wide re-run.
    pub fn is_root(&self) -> bool {
        self.root
    }
}

impl Default for LinuxBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl Backend for LinuxBackend {
    fn name(&self) -> &str {
        "linux"
    }

    fn identify_stat(&self, st: &lsof_core::FileStat) -> Option<lsof_core::FileId> {
        // `st_dev` and `st_ino`, whatever the file is: the C keeps those two
        // of the argument's `stat` (`arg.c:285,297`) and compares them with a
        // row's `Lf->dev` and `Lf->inode` (`dfile.c:226-237`), which a row
        // carries as `fs_device` and `node`. Its `st_rdev` branch needs the
        // same device and inode as well (`dfile.c:281-295`), so a device
        // node is never found by the device it names: `lsof /dev/null` is
        // devtmpfs's `0,6` and the node's inode, which the fd's `CHR 1,3` row
        // has in `fs_device`, and which a mapping the C could not `stat` has
        // from its maps line (DIVERGENCES 101). The caller's `stat` followed
        // symlinks, which is right: lsof identifies the file a name resolves
        // to, and that is what a process holding it reports.
        Some(lsof_core::FileId {
            dev: st.dev,
            ino: st.ino,
        })
    }

    fn mount_table(
        &self,
        req: &lsof_core::MountRequest,
        fs: &lsof_core::SafeFs,
    ) -> lsof_core::MountTable {
        mounts::load(req, fs)
    }

    fn has_mount_type(&self, fstype: &str) -> bool {
        mounts::has_type(fstype)
    }

    fn identifies_paths(&self) -> bool {
        true
    }

    /// The C's probe of its own `fdinfo` (`initialize()`, `dproc.c:630-656`;
    /// DIVERGENCES 177).
    fn reports_offsets(&self) -> bool {
        crate::offtype::known()
    }

    /// The C's `-E`/`+E` tables are built from every process's rows, which
    /// the core has once the gather is over (DIVERGENCES 56).
    fn leaves_endpoints_to_core(&self) -> bool {
        true
    }

    fn take_endpoint_tables(&self) -> lsof_core::EndpointTables {
        let mut held = self
            .ends
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        std::mem::take(&mut *held)
    }

    fn lookup_user(&self, value: &str) -> lsof_core::UserLookup {
        crate::users::lookup(value.as_bytes())
    }

    fn lookup_user_bytes(&self, value: &[u8]) -> lsof_core::UserLookup {
        crate::users::lookup(value)
    }

    fn login_name(&self, uid: u32) -> Option<Box<[u8]>> {
        crate::users::name_for(uid, false)
    }

    fn lookup_host(&self, name: &[u8], v6: bool) -> Vec<std::net::IpAddr> {
        crate::netnames::lookup_host(name, v6)
    }

    fn lookup_service(&self, name: &[u8], protocol: &str) -> Option<u16> {
        crate::netnames::lookup_service(name, protocol)
    }

    fn name_service(&self) -> Option<Box<dyn lsof_core::sockname::NameService>> {
        Some(Box::new(crate::netnames::LinuxNames::new()))
    }

    fn gather(&self, sel: &Selection) -> Result<Vec<Process>, BackendError> {
        self.gather_with(sel, &lsof_core::SafeFs::in_process())
    }

    /// The gather, with `fs` for the calls the C makes through
    /// `statsafely()` once its table lists an NFS mount: every per-file
    /// `stat` and `lstat`, under the run's `-b`, `-O`, `-S` and `-w`
    /// (DIVERGENCES 124). With no NFS mount listed none goes through it.
    fn gather_with(
        &self,
        sel: &Selection,
        fs: &lsof_core::SafeFs,
    ) -> Result<Vec<Process>, BackendError> {
        // `/proc` stays open until this gather has read its last file, as
        // the C's `opendir(PROCFS)` does (`dproc.c:301, 437-440`): lsof's
        // own listing then has its `/proc` row, and a run that names the
        // `/proc` file system finds lsof itself using it (measured in a PID
        // namespace of its own: `lsof /proc` exits 0 in the C, and exited 1
        // here, `no file system use located`).
        let process::Enumerated {
            mut procs,
            zombies,
            proc_dir: _proc_dir,
        } = process::enumerate();
        // Nothing of an earlier cycle's (`-r`) is left for this one.
        self.keep_ends(lsof_core::EndpointTables::default());

        // `-t` prints PIDs only, and the renderer emits a process's PID whether
        // or not it has files. When no file-level filter needs per-file data,
        // skip the entire fd walk — identical output, none of the work. Mirrors
        // the Windows backend's terse fast-path. Not under `-s`: a state it
        // names is a search item, located only by reading the sockets.
        if sel.terse_skips_files() {
            // A zombie is never listed (DIVERGENCES 31) — except through a
            // task that outlived its main thread, when tasks are listed at
            // all. Its entry stands in for that task here: the pid is the same
            // and `-t` prints nothing else.
            procs.retain(|p| {
                !zombies.contains(&p.pid) || (sel.lists_tasks() && !process::tasks_of(p).is_empty())
            });
            // `-t` sets `-w`, under which a file that cannot be read has no
            // row, and a process with no row is not printed — so the fast path
            // still has to know whether there is anything to read. Asked of
            // the processes that can be printed at all, and answered on the
            // first `readlink` for any process that can be read.
            if sel.omit_unreadable {
                for p in procs.iter_mut().filter(|p| sel.selects_process(p)) {
                    let readable = if zombies.contains(&p.pid) {
                        process::tasks_of(p).iter().any(|t| {
                            let tid = t.tid.unwrap_or(p.pid);
                            files::has_readable_file(&format!("/proc/{}/task/{tid}", p.pid))
                        })
                    } else {
                        files::has_readable_file(&format!("/proc/{}", p.pid))
                    };
                    p.unlisted = !readable;
                }
            }
            return Ok(procs);
        }

        // Scope the fd walk to processes a process-level selector can still
        // match, so `lsof -p/-c/-u …` doesn't read every process's fd table.
        // `None` means no such selector was given — inspect everything.
        // Not under `-E`/`+E`, where the C reads every process for its ends
        // (DIVERGENCES 56).
        let restrict: Option<HashSet<u32>> =
            if sel.has_process_selector() && !sel.reads_every_process() {
                Some(
                    procs
                        .iter()
                        .filter(|p| sel.selects_process(p))
                        .map(|p| p.pid)
                        .collect(),
                )
            } else {
                None
            };

        // /proc/net is system-wide, so it is read once for the whole gather
        // rather than per process. `-T q` is the only reason to pay for queue
        // depths; see SocketTable::load.
        let socks = SocketTable::load(sel.tcp_info().queue, sel.skip_inet_tables);
        // `-E`/`+E`: each UNIX socket's peer and pending connection, asked
        // of the kernel once a gather (each `-r` cycle), where the C asks,
        // at the first socket that brings it to `/proc/net/unix`
        // (`get_unix()`, `dsock.c:3234-3240`), and only then (DIVERGENCES
        // 56; [`files::UnixStage`]).
        let mut ends = lsof_core::EndpointTables::default();
        let say = |line: &str| fs.tell(line);
        let stage = files::UnixStage::new(&socks, &say);
        // The C's `Error()` at a netlink socket that could not be made: what
        // it said is said, and the run ends with exit 1, nothing listed.
        let failed = || Err(BackendError::Reported);
        // And each pseudoterminal master's slave, from its fdinfo's
        // `tty-index:`, which the C reads as it reads the descriptor
        // (`dproc.c:1313-1317`).
        let mut pty_masters =
            |base: &str, pid: u32, tid: Option<u32>, rows: &[lsof_core::OpenFile]| {
                if sel.endpoints.is_none() {
                    return;
                }
                for f in rows {
                    if let (lsof_core::FileType::Chr, Some(0x502), lsof_core::FdType::Handle(n)) =
                        (&f.file_type, f.rdev.map(std::num::NonZeroU32::get), &f.fd)
                    {
                        if let Some(index) = files::tty_index(base, *n) {
                            ends.pty_index.insert((pid, tid, *n), index);
                        }
                    }
                }
            };
        // /proc/locks is one table for the whole system, with a pid column, so
        // it is read once here rather than per process.
        let locks = crate::locks::load();
        // Built empty and filled only if a socket turns up that this
        // namespace's tables cannot explain — nothing is read on a host with
        // one network namespace.
        let nstab = crate::net::SockProtoNames::new(sel.skip_inet_tables);
        // When nothing but a socket can reach the output, collect nothing but
        // sockets. The big one is the mapped-file walk: under `-i` the C opens
        // no `/proc/<pid>/maps` at all, and this port was opening one per
        // process and parsing every mapping, to drop the rows at selection.
        // lsof-rs's helpers, this run's and any another run left waiting on
        // a file system: what each opened for a call is not `stat`ed.
        let helpers = crate::safefs::HelperFds::among(
            &sel.helpers,
            procs.iter().map(|p| (p.pid, p.command.as_str())),
        );
        let ctx = files::GatherCtx {
            socks: &socks,
            locks: &locks,
            ns: &nstab,
            exempt: &sel.exempt_fs,
            sockets_only: sel.socket_rows_only(),
            omit_unreadable: sel.omit_unreadable,
            bound_paths: sel.has_path_filter(),
            mnt_ns: std::fs::metadata("/proc/self/ns/mnt").ok().map(|m| m.ino()),
            helpers: &helpers,
            mqueue_device: sel.mqueue_device,
            fs: (sel.has_nfs != 0).then(|| fs.with(sel.blocking, !sel.omit_unreadable)),
            nfs_mounts: if sel.has_nfs == 2 {
                &sel.nfs_mounts
            } else {
                &[]
            },
            unix_stage: sel.endpoints.is_some().then_some(&stage),
        };

        // `-K`: every other thread becomes its own entry, repeating the whole
        // file set from its own `/proc/<pid>/task/<tid>` — which is what makes
        // `lsof -K` on a 3-thread process print three times the rows, mapped
        // files included. The main thread is not among them: it IS the process,
        // and shows blank TID/TASKCMD cells.
        //
        // An explicit `-K` makes tasks a selector of their own, so EVERY
        // process's tasks are candidates — `lsof -K -p N` lists N's rows
        // and every other process's task rows, because the two selectors
        // are ORed. Under `-a` they are not: a task has its process's PID,
        // UID, group and command, so it passes the process selecters
        // exactly when its process does, and the tasks of a process
        // `restrict` left out cannot be listed. Reading their fd tables
        // anyway had made `lsof -K -a -p N` walk every task on the host.
        // Without `-K` the listing is the unselected default, where
        // `restrict` is `None` anyway, so this costs nothing extra.
        let task_scope = match sel.tasks {
            lsof_core::TaskMode::Always if !sel.and_mode || sel.reads_every_process() => None,
            _ => restrict.as_ref(),
        };
        // `-K -a`: a process is listed only as a task, and the C reads one
        // with no other task not at all (`dproc.c:415-421`: it is entered as
        // a task only when it has some, `ht`), which shows where its walk
        // says something (an NFS host's `-b` warnings).
        // Under `-E`/`+E` it reads that one too.
        let tasks_only =
            sel.and_mode && sel.tasks == lsof_core::TaskMode::Always && !sel.reads_every_process();
        let mut tasks = Vec::new();
        for p in procs.iter_mut() {
            // A process an exclusion names is not read at all, nor its tasks
            // (`is_proc_excl()`): there is nothing of it to list, and what its
            // walk would say and cost the C never does (DIVERGENCES 124).
            if !sel.reads_process(p) {
                continue;
            }
            // A process's tasks are read before the process itself, as the C
            // reads them (`dproc.c:349-406`): what a walk says, the `-b`
            // warnings of an NFS host's run, comes in the C's order.
            let mut has_tasks = false;
            if sel.lists_tasks() && !task_scope.is_some_and(|s| !s.contains(&p.pid)) {
                for mut t in process::tasks_of(p) {
                    let base = format!("/proc/{}/task/{}", p.pid, t.tid.unwrap_or(p.pid));
                    let ctx = files::GatherCtx {
                        sockets_only: sel.sockets_only_for(&t),
                        ..ctx
                    };
                    t.files = files::for_proc_dir(&base, p.pid, t.uid, &ctx).into();
                    if ctx.stopped() {
                        return failed();
                    }
                    pty_masters(&base, t.pid, t.tid, &t.files);
                    t.unlisted = t.files.is_empty();
                    tasks.push(t);
                    has_tasks = true;
                }
            } else if sel.lists_tasks() && zombies.contains(&p.pid) {
                // A zombie leader has no entry of its own to be found by,
                // and the C still reads its live tasks, each with the
                // leader's owner (`dproc.c:349-406`), whose `is_proc_excl()`
                // locates a `-p`, `-g` or `-u` that names them though they
                // then fail the AND (DIVERGENCES 72): `lsof -V -K -a -u U -c
                // nomatch` does not say `user ID not located`. Entered with
                // no file read, for the search items alone: no task here
                // can be listed, as it fails the AND as its leader did.
                for mut t in process::tasks_of(p) {
                    t.unlisted = true;
                    tasks.push(t);
                }
            }
            if restrict.as_ref().is_some_and(|s| !s.contains(&p.pid)) || (tasks_only && !has_tasks)
            {
                continue;
            }
            // A zombie holds nothing — its fd table and `mm` are gone — and it
            // is dropped below; reading its empty directories would be waste.
            if zombies.contains(&p.pid) {
                continue;
            }
            // A process we cannot read — another user's, when we are not root
            // — comes back with the rows that say what could not be read, as
            // the C's do; under `-w` or `-t`, with none, and then it has no
            // line at all (it is still found: `-p` naming it is located).
            // Sockets alone, for a process the run ORs a network selecter
            // with process selecters that it does not match (`Ckscko`).
            let ctx = files::GatherCtx {
                sockets_only: sel.sockets_only_for(p),
                ..ctx
            };
            p.files = files::for_pid(p.pid, p.uid, &ctx).into();
            if ctx.stopped() {
                return failed();
            }
            pty_masters(&format!("/proc/{}", p.pid), p.pid, p.tid, &p.files);
            p.unlisted = p.files.is_empty();
        }
        if sel.lists_tasks() {
            procs.extend(tasks);
            // The C emits each process followed by its tasks in tid order; a
            // stable sort on (pid, tid) reproduces that, with `None` — the
            // process itself — sorting first.
            procs.sort_by_key(|p| (p.pid, p.tid));
        }

        // The C never lists a zombie: `read_id_stat()` says `Z` and the
        // process entry is skipped (`dproc.c`, `prv != 1`). Its live tasks,
        // gathered above, stay — that is how a process whose main thread has
        // exited is still listed, and only when tasks are. Everything else
        // about the zombie is gone: `lsof -p <zombie>` prints nothing and
        // exits 1 because the pid is no longer located, rather than printing
        // the bare `unk unknown` row the renderer draws for a fileless entry.
        if !zombies.is_empty() {
            procs.retain(|p| p.tid.is_some() || !zombies.contains(&p.pid));
        }
        ends.unix = stage.into_ends();
        self.keep_ends(ends);

        Ok(procs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identify_stat_is_st_dev_and_inode_for_a_device_node() {
        // DIVERGENCES 101: `/dev/zero` measured here as st_dev 0,6, inode 4,
        // st_rdev 1,5. The identity is the node on devtmpfs, which the fd's
        // `CHR 1,5` row and a mapping's `REG 0,6` row both carry, never the
        // device the node names.
        let zero = lsof_core::FileStat {
            dev: 0x6,
            ino: 4,
            rdev: 0x105,
            mode: 0o020_666,
            ..lsof_core::FileStat::default()
        };
        let b = LinuxBackend::new();
        assert_eq!(
            b.identify_stat(&zero),
            Some(lsof_core::FileId { dev: 0x6, ino: 4 })
        );
        // Whatever the type: a regular file, a directory, a socket file.
        for mode in [0o100_644, 0o040_755, 0o140_777, 0o060_660] {
            let st = lsof_core::FileStat { mode, ..zero };
            assert_eq!(b.identify_stat(&st).map(|id| id.dev), Some(0x6), "{mode:o}");
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "miri has no O_PATH; the rule is pinned above")]
    fn identify_stat_of_dev_null_is_where_the_node_lives() {
        // The live node, through the bounded layer's own `stat`.
        let md = std::fs::metadata("/dev/null").unwrap();
        let st = lsof_core::safefs::stat_now(std::path::Path::new("/dev/null"), true).unwrap();
        let id = LinuxBackend::new().identify_stat(&st).unwrap();
        assert_eq!((id.dev, id.ino), (md.dev(), md.ino()));
        assert_ne!(id.dev, md.rdev(), "not 1,3, the device it names");
    }

    #[test]
    fn gathers_this_host_and_includes_self() {
        let me: u32 = std::fs::read_to_string("/proc/self/stat")
            .unwrap()
            .split(' ')
            .next()
            .unwrap()
            .parse()
            .unwrap();
        // Every process; under miri this one, by the same code: the files of
        // a CI runner's every process took it 42 of its job's 60 minutes.
        let sel = Selection {
            pids: if cfg!(miri) { vec![me] } else { Vec::new() },
            ..Default::default()
        };
        let procs = LinuxBackend::new().gather(&sel).expect("gather succeeds");
        assert!(!procs.is_empty(), "/proc should list at least this process");

        let mine = procs
            .iter()
            .find(|p| p.pid == me)
            .expect("this process appears in the gather");
        assert!(!mine.command.is_empty(), "own command name is populated");
        assert!(!mine.files.is_empty(), "own files are readable");
    }

    /// lsof's own rows, as the C's are (DIVERGENCES 166): `/proc`, which it
    /// holds open for the whole scan, and its own `/proc/PID/fd`, which it
    /// holds open while it reads its links. lsof-rs had closed each before
    /// it read a link, and its own listing had neither row, but a
    /// descriptor it could no longer read (`N unknown /proc/PID/fd/N
    /// (readlink: No such file or directory)`).
    #[test]
    #[cfg_attr(miri, ignore = "miri's emulated fds do not appear in the host's /proc")]
    fn the_gather_lists_its_own_proc_and_fd_directories() {
        let me: u32 = std::fs::read_to_string("/proc/self/stat")
            .unwrap()
            .split(' ')
            .next()
            .unwrap()
            .parse()
            .unwrap();
        let sel = Selection {
            pids: vec![me],
            ..Default::default()
        };
        let procs = LinuxBackend::new().gather(&sel).expect("gather succeeds");
        let mine = procs.iter().find(|p| p.pid == me).expect("this process");
        let dir = |name: &str| {
            mine.files.iter().any(|f| {
                f.name == name
                    && f.file_type == lsof_core::FileType::Dir
                    && matches!(f.fd, lsof_core::FdType::Handle(_))
            })
        };
        assert!(dir("/proc"), "{:?}", mine.files);
        assert!(dir(&format!("/proc/{me}/fd")), "{:?}", mine.files);
    }

    #[test]
    fn terse_fast_path_skips_file_enumeration() {
        // -t asks for PIDs only; proving no fds were walked is what keeps the
        // optimization honest.
        let sel = Selection {
            terse: true,
            ..Default::default()
        };
        let procs = LinuxBackend::new().gather(&sel).unwrap();
        assert!(!procs.is_empty());
        assert!(
            procs.iter().all(|p| p.files.is_empty()),
            "terse gather must not populate files"
        );
    }

    #[test]
    fn socket_only_selection_collects_only_sockets() {
        use lsof_core::model::FdType;
        // `-i` can print nothing but sockets, so the backend must not build
        // the rows that would only be dropped: the cwd/rtd/txt specials and,
        // the expensive one, every mapped file from /proc/<pid>/maps. Measured
        // at 577 processes: this port opened 578 maps files for `lsof -i`
        // where the C opened none.
        let sel = Selection {
            inet: lsof_core::selection::InetFilter {
                enabled: true,
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(
            sel.socket_rows_only(),
            "the fixture must engage the fast path"
        );
        let procs = LinuxBackend::new().gather(&sel).unwrap();
        // A socket fd whose protocol nothing could identify still yields a
        // row -- `socket` is None and the NAME stays the kernel's
        // `socket:[<inode>]` (DIVERGENCES item 22: netlink, AF_VSOCK). It IS a
        // socket, so the test asks what the fast path actually promises: the
        // link was `socket:[...]`, not that the row resolved.
        //
        // The rows that say what could not be read stay too, as the C builds
        // them under `Ckscko` (DIVERGENCES 33): an fd closed, or a process
        // gone, between listing and reading -- which a host running other
        // tests makes routine -- is one of those, not a collected file.
        // Asked of the addition alone (the C's `Lf->nma`), so a file whose
        // own name holds the words is not taken for one.
        let unread = |f: &lsof_core::model::OpenFile| {
            let base = f.base_name().map_or(0, str::len);
            let addition = f.name.get(base..).unwrap_or_default();
            addition.contains("(readlink: ") || addition.contains("(opendir: ")
        };
        // A socket held in another network namespace is a `sock` row named
        // by its protocol (`protocol: TCP`), and a raw socket a `raw` row
        // named from `/proc/net/raw`, each with no `SocketInfo`: a socket all
        // the same (`is_socket`), and one any host running a container, or
        // a ping, has.
        let non_socket: Vec<String> = procs
            .iter()
            .flat_map(|p| p.files.iter())
            .filter(|f| !f.is_socket() && !f.name.starts_with("socket:[") && !unread(f))
            .map(|f| format!("{:?} {}", f.fd, f.name))
            .collect();
        assert!(
            non_socket.is_empty(),
            "socket-only gather produced non-socket rows: {non_socket:?}"
        );
        let specials: Vec<String> = procs
            .iter()
            .flat_map(|p| p.files.iter())
            .filter(|f| !matches!(f.fd, FdType::Handle(_) | FdType::NoFd))
            .map(|f| format!("{:?}", f.fd))
            .collect();
        assert!(
            specials.is_empty(),
            "socket-only gather kept specials/mapped rows: {specials:?}"
        );
    }

    /// The control for `socket_only_selection_collects_only_sockets`, and the
    /// reason that test cannot pass vacuously: the same backend, with the fast
    /// path OFF, must still produce exactly the kinds it skips. Delete this and
    /// that one would hold on a host where there was nothing to collect.
    ///
    /// Scoped to this process, not the host. It proves the same thing — `-p`
    /// switches the socket-only path off, so the walk that runs is the full one
    /// — and a whole-host control is the most expensive thing this backend can
    /// do: under miri it measured **227 s on its own**, and it is where the
    /// 60-minute budget of the observe-first miri job went the first time this
    /// was written. `process_selector_scopes_the_fd_walk` pins that only the
    /// named pid pays for an fd walk, so one process is all this needs.
    ///
    /// Under miri too, since a mapping is a row whatever its `stat` says:
    /// miri's shim reports `st_dev` as 0, which once made every mapping
    /// unmatched and dropped, so this was ignored there; each is now a row
    /// the maps line describes (22.7 s under the pinned miri, measured).
    #[test]
    fn default_selection_still_collects_specials_and_mapped_rows() {
        use lsof_core::model::FdType;
        let me: u32 = std::fs::read_to_string("/proc/self/stat")
            .unwrap()
            .split(' ')
            .next()
            .unwrap()
            .parse()
            .unwrap();
        let control = Selection {
            pids: vec![me],
            ..Default::default()
        };
        assert!(
            !control.socket_rows_only(),
            "a -p selection must NOT take the socket-only path"
        );
        let all = LinuxBackend::new().gather(&control).unwrap();
        let kinds: Vec<&FdType> = all
            .iter()
            .flat_map(|p| p.files.iter())
            .map(|f| &f.fd)
            .collect();
        for want in [FdType::Cwd, FdType::Txt, FdType::Mem] {
            assert!(
                kinds.contains(&&want),
                "control gather should still produce {want:?} rows"
            );
        }
    }

    /// A child that has exited and not been waited for: a zombie, until the
    /// returned [`std::process::Child`] is waited on.
    // Leaving a child unwaited is what this helper is FOR; every caller reaps
    // the one it returns, which is more than the lint can follow.
    #[expect(
        clippy::zombie_processes,
        reason = "the helper exists to make a zombie; its caller waits on the child"
    )]
    fn zombie() -> std::process::Child {
        let mut child = std::process::Command::new("true")
            .spawn()
            .expect("spawn true");
        let pid = child.id();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            // `stat`'s state is the first field after the LAST `)`.
            let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
            if stat
                .rsplit(')')
                .next()
                .is_some_and(|rest| rest.trim_start().starts_with('Z'))
            {
                return child;
            }
            if std::time::Instant::now() >= deadline {
                // Reap it rather than leave the zombie this was waiting for.
                let _ = child.wait();
                panic!("pid {pid} never became a zombie");
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    /// DIVERGENCES 31: the C never lists a zombie, even one `-p` names —
    /// `lsof -p <zombie>` prints nothing and exits 1. lsof-rs gathered it,
    /// fileless, and the renderer drew its bare `unk unknown` row.
    #[test]
    #[cfg_attr(
        miri,
        ignore = "miri cannot spawn a process (posix_spawn is an unsupported operation); this test needs a real zombie"
    )]
    fn a_zombie_is_not_gathered_even_when_named() {
        let mut child = zombie();
        let pid = child.id();
        let named = Selection {
            pids: vec![pid],
            ..Default::default()
        };
        let gathered = LinuxBackend::new().gather(&named).unwrap();
        let terse = LinuxBackend::new()
            .gather(&Selection {
                terse: true,
                ..named.clone()
            })
            .unwrap();
        // The control: the process is there to be found, and known for what it is.
        let seen = process::enumerate();
        child.wait().expect("reap the zombie");
        assert!(
            seen.procs.iter().any(|p| p.pid == pid) && seen.zombies.contains(&pid),
            "control: enumerate must find pid {pid} and know it is a zombie"
        );
        assert!(
            !gathered.iter().any(|p| p.pid == pid),
            "a zombie must not be gathered"
        );
        assert!(
            !terse.iter().any(|p| p.pid == pid),
            "nor through -t's fast path, which never walks files"
        );
    }

    /// A process could hide from lsof-rs by naming itself with a byte that is
    /// not UTF-8: `/proc/<pid>/status` then failed `read_to_string` and the
    /// process was skipped outright — `lsof -p` said it did not exist. And a
    /// mapped file with such a name emptied its process's `mem` rows the same
    /// way. The kernel takes `comm` from the exec'd file's name, so exec'ing a
    /// copy of a program named `sl\xffeep` does both at once, with no `prctl`
    /// (the differential's fixtures C and D use the same trick). The program
    /// is this test binary itself, running [`a_sleeper_for_the_renamed_copy`]:
    /// a copy of `/bin/sleep` failed on Ubuntu 26.04, whose `sleep` is a
    /// uutils multi-call binary.
    /// Set (to a number of seconds) in the environment of the renamed copy
    /// that [`a_process_named_with_a_non_utf8_byte_is_still_gathered`] runs.
    const SLEEPER: &str = "LSOF_RS_TEST_SLEEPER";

    /// The file the renamed copy creates once it is running, before it sleeps.
    const SLEEPER_READY: &str = "LSOF_RS_TEST_SLEEPER_READY";

    /// Not a test of its own: in the renamed copy, the process that test
    /// lists. Elsewhere `SLEEPER` is unset and it returns at once.
    #[test]
    fn a_sleeper_for_the_renamed_copy() {
        if let Some(secs) = std::env::var(SLEEPER).ok().and_then(|s| s.parse().ok()) {
            if let Some(ready) = std::env::var_os(SLEEPER_READY) {
                std::fs::write(ready, b"").expect("say the copy is running");
            }
            std::thread::sleep(std::time::Duration::from_secs(secs));
        }
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "miri cannot spawn a process (posix_spawn is an unsupported operation); this test needs a process named with a non-UTF-8 byte"
    )]
    fn a_process_named_with_a_non_utf8_byte_is_still_gathered() {
        use lsof_core::model::FdType;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::process::CommandExt;
        let dir = std::env::temp_dir().join(format!("lsof-rs-comm-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join(std::ffi::OsStr::from_bytes(b"sl\xffeep"));
        let me = std::env::current_exe().expect("this test binary");
        std::fs::copy(&me, &exe).expect("copy this test binary");
        // `ETXTBSY` is a race, not a failure: a test on another thread that
        // forks while the copy is still open for writing hands its child a
        // duplicate of that fd until the child execs, and exec'ing a file
        // someone holds open for writing is refused. It clears on its own.
        let mut tries = 0;
        let mut child = loop {
            // A UTF-8 argv[0]: libtest panics on one that is not, and the
            // copy died before its test body ran. The comm still comes from
            // the file's name.
            match std::process::Command::new(&exe)
                .arg0("renamed-copy")
                .args([
                    "--exact",
                    "backend::tests::a_sleeper_for_the_renamed_copy",
                    "--test-threads=1",
                ])
                .env(SLEEPER, "30")
                .env(SLEEPER_READY, dir.join("ready"))
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
            {
                Ok(child) => break child,
                Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && tries < 100 => {
                    tries += 1;
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(e) => panic!("spawn the renamed copy: {e}"),
            }
        };
        let pid = child.id();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while std::fs::read(format!("/proc/{pid}/comm")).ok().as_deref() != Some(b"sl\xffeep\n") {
            assert!(
                std::time::Instant::now() < deadline,
                "the child never exec'd"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        // Running its test body, not merely exec'd: a copy that dies at
        // startup is a zombie, which is never listed.
        while !dir.join("ready").exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "the renamed copy never started"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let strict = std::fs::read_to_string(format!("/proc/{pid}/status"));
        // What /proc showed, for the failure message: the CI image once hid
        // the process where no local host did.
        let seen: Vec<String> = ["stat", "status", "maps"]
            .iter()
            .map(|f| match std::fs::read(format!("/proc/{pid}/{f}")) {
                Ok(b) => format!("{f}: {:?}", String::from_utf8_lossy(&b[..b.len().min(400)])),
                Err(e) => format!("{f}: {e}"),
            })
            .collect();
        let procs = LinuxBackend::new()
            .gather(&Selection {
                pids: vec![pid],
                ..Default::default()
            })
            .unwrap();
        child.kill().ok();
        child.wait().ok();
        std::fs::remove_dir_all(&dir).ok();
        assert!(
            strict.is_err(),
            "control: the strict read must fail on this name"
        );
        let p = procs.iter().find(|p| p.pid == pid).unwrap_or_else(|| {
            let pids: Vec<u32> = procs.iter().map(|p| p.pid).collect();
            panic!("a non-UTF-8 name must not hide the process {pid}: gathered {pids:?}; {seen:#?}")
        });
        assert_eq!(p.command, "sl\u{FFFD}eep");
        // This binary is dynamically linked, so libc is mapped: `mem` rows exist
        // only if `maps` survived the executable's own undecodable path.
        assert!(
            p.files.iter().any(|f| f.fd == FdType::Mem),
            "the mem rows must survive a mapping whose path is not UTF-8"
        );
    }

    #[test]
    fn process_selector_scopes_the_fd_walk() {
        let me: u32 = std::fs::read_to_string("/proc/self/stat")
            .unwrap()
            .split(' ')
            .next()
            .unwrap()
            .parse()
            .unwrap();
        let sel = Selection {
            pids: vec![me],
            ..Default::default()
        };
        let procs = LinuxBackend::new().gather(&sel).unwrap();

        // Every process is still listed (selection filters later), but only the
        // selected one paid for an fd walk.
        let with_files: Vec<u32> = procs
            .iter()
            .filter(|p| !p.files.is_empty())
            .map(|p| p.pid)
            .collect();
        assert_eq!(with_files, vec![me]);
    }

    /// Not a test: the process `dash_k_and_a_reads_only_the_selected_tasks`
    /// runs beside itself, with a task other than its main thread.
    #[test]
    #[ignore = "a helper process, spawned by dash_k_and_a_reads_only_the_selected_tasks"]
    fn helper_holds_a_second_thread() {
        let idle = || std::thread::sleep(std::time::Duration::from_secs(60));
        let t = std::thread::spawn(idle);
        idle();
        let _ = t.join();
    }

    /// `-K -a -p N` reads the tasks of N alone: a task passes `-a` exactly when
    /// its process does, so another process's are never listed, and reading
    /// them had walked every task on the host. Output alone cannot pin this —
    /// the extra entries were dropped at selection — so the gather is asked.
    #[test]
    #[cfg_attr(
        miri,
        ignore = "miri cannot spawn a process (posix_spawn is an unsupported operation)"
    )]
    fn dash_k_and_a_reads_only_the_selected_tasks() {
        use std::time::{Duration, Instant};
        let me = std::process::id();
        let mut other = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "backend::tests::helper_holds_a_second_thread",
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn the helper");
        let pid = other.id();
        let tasks = || std::fs::read_dir(format!("/proc/{pid}/task")).map_or(0, |d| d.count());
        let deadline = Instant::now() + Duration::from_secs(20);
        while tasks() < 2 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        let read = |and_mode| -> HashSet<u32> {
            let sel = Selection {
                pids: vec![me],
                tasks: lsof_core::TaskMode::Always,
                and_mode,
                ..Default::default()
            };
            let procs = LinuxBackend::new().gather(&sel).unwrap();
            // A zombie leader's tasks are entered under `-K` whatever the
            // AND says, for search items alone: `unlisted`, no fd table
            // read (row 72). Any host may have one, so they are not what
            // this asks about; that they hold no file is asked here.
            for p in procs.iter().filter(|p| p.unlisted && p.tid.is_some()) {
                assert!(p.files.is_empty(), "a zombie's task {p:?} read files");
            }
            procs
                .iter()
                .filter(|p| p.tid.is_some() && !p.unlisted)
                .map(|p| p.pid)
                .collect()
        };
        let (or, and) = (read(false), read(true));
        let _ = other.kill();
        let _ = other.wait();
        assert!(
            or.contains(&pid),
            "the control: under the OR every process's tasks are read"
        );
        assert!(
            and.iter().all(|&p| p == me),
            "-K -a -p {me} read the tasks of {and:?}"
        );
    }

    /// With an NFS mount listed (`has_nfs`), the gather makes its per-file
    /// calls through the layer it is given, under the run's `-b` and `-w`:
    /// each avoided and said to be, and every row the C's shape for it. With
    /// none listed the same `-b` changes nothing: the C `stat`s in itself
    /// there, `-b` or not (DIVERGENCES 124).
    #[test]
    #[cfg_attr(miri, ignore = "miri has no /proc/self/fd links to read")]
    fn under_nfs_the_gather_goes_through_the_layer() {
        use lsof_core::model::{FdType, FileType};
        let me: u32 = std::fs::read_to_string("/proc/self/stat")
            .unwrap()
            .split(' ')
            .next()
            .unwrap()
            .parse()
            .unwrap();
        let said = std::cell::RefCell::new(Vec::new());
        let sink = |l: &str| said.borrow_mut().push(l.to_string());
        let fs = lsof_core::SafeFs::new(&lsof_core::InProcess, &sink);
        let sel = Selection {
            pids: vec![me],
            blocking: lsof_core::Blocking {
                avoid: true,
                ..lsof_core::Blocking::default()
            },
            ..Default::default()
        };
        let cwd = |procs: &[Process]| {
            procs
                .iter()
                .find(|p| p.pid == me)
                .and_then(|p| p.files.iter().find(|f| f.fd == FdType::Cwd).cloned())
                .expect("a cwd row")
        };
        let plain = LinuxBackend::new().gather_with(&sel, &fs).unwrap();
        assert_eq!(
            cwd(&plain).file_type,
            FileType::Dir,
            "no NFS: -b changes nothing"
        );
        assert!(said.borrow().is_empty(), "{:?}", said.borrow());
        let nfs = Selection {
            has_nfs: 1,
            ..sel.clone()
        };
        let got = LinuxBackend::new().gather_with(&nfs, &fs).unwrap();
        let c = cwd(&got);
        assert_eq!(c.file_type, FileType::Unknown);
        assert!(
            c.name
                .ends_with(" (stat: Resource temporarily unavailable)")
                || c.name.ends_with(" (stat: No such file or directory)"),
            "{}",
            c.name
        );
        assert_eq!(
            said.borrow().first().map(String::as_str),
            Some(format!("lsof: avoiding stat(/proc/{me}/cwd): -b was specified.").as_str())
        );
        // `-w`: the same rows, with nothing said and no reason in NAME.
        said.borrow_mut().clear();
        let quiet = Selection {
            omit_unreadable: true,
            ..nfs
        };
        let c = cwd(&LinuxBackend::new().gather_with(&quiet, &fs).unwrap());
        assert_eq!((c.file_type, c.name_addition), (FileType::Unknown, None));
        assert!(said.borrow().is_empty(), "{:?}", said.borrow());
    }

    /// `-K -a`: a process with no task but itself is not read at all, as
    /// the C enters it as a task only when it has others; with them, or
    /// without `-a`, it is.
    #[test]
    #[cfg_attr(
        miri,
        ignore = "miri cannot spawn a process (posix_spawn is an unsupported operation)"
    )]
    fn dash_k_and_a_reads_no_process_without_tasks() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = child.id();
        let read = |and_mode| {
            let sel = Selection {
                pids: vec![pid],
                tasks: lsof_core::TaskMode::Always,
                and_mode,
                ..Default::default()
            };
            let procs = LinuxBackend::new().gather(&sel).unwrap();
            procs
                .iter()
                .find(|p| p.pid == pid && p.tid.is_none())
                .map(|p| p.files.len())
        };
        let (or, and) = (read(false), read(true));
        let _ = child.kill();
        let _ = child.wait();
        assert!(
            or.is_some_and(|n| n > 0),
            "the control: -K -p reads it: {or:?}"
        );
        assert_eq!(and, Some(0), "-K -a -p reads nothing of it");
    }
}
