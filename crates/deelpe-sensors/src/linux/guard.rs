//! Opens refused before the first byte: fanotify permission events.
//!
//! Everything else on Linux acts after the fact — the touch, the cage, the
//! alert. For a guarded folder ([`deelpe_core::config::Guard`]) the kernel
//! holds the `open()` until this listener has answered, and a no comes
//! back to the caller as `EPERM`. No race, the same guarantee the browser
//! connector gives on Windows.
//!
//! The price is that every open under a marked folder **waits for us**.
//! Hence:
//!
//! * **Only the guarded folders are marked**, each directory on its own
//!   (`FAN_EVENT_ON_CHILD` covers the files directly in it) — never a mount
//!   or a filesystem, which would hang every open on the machine on this
//!   thread.
//! * **The answer comes first.** The verdict reads `/proc` and nothing else;
//!   naming the process for the alert, with the hash of its binary, runs on
//!   a thread of its own: it reads a file somebody else provides, and that
//!   can take as long as they like.
//! * **Fail-open.** A path that does not resolve, a process that is gone, a
//!   lock that is poisoned: allowed. And when the listener dies, closing the
//!   descriptor makes the kernel allow whatever was still waiting.
//! * **The answering thread opens no file under a mark.** That open would
//!   wait for the one thread that could answer it. `/proc` carries no mark,
//!   and `O_PATH` raises no event.
//!
//! What this does **not** do is refuse program starts
//! (`FAN_OPEN_EXEC_PERM`). The kernel raises that event before the new
//! program's arguments are copied in, so `/proc/<pid>/cmdline` still shows
//! the caller: `rm -rf /data` cannot be told from `rm /tmp/x` at that
//! moment, only `/usr/bin/rm` from `/usr/bin/ls`. And it would put every
//! start on the machine behind this thread.
//!
//! A guarded file with a second name elsewhere is marked on its own
//! ([`super::links`]).
//!
// ponytail: a subfolder created inside a guarded one is marked on the next
// sweep, up to REMARK later; until then its files open freely. FAN_CREATE
// would close that, but only a group that reports file handles gets it.

use super::fanotify::{cmdline, exe_of, named, ppid_of, readlink, Ctx, Exe};
use super::links::Links;
use crate::Sensor;
use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use chrono::Utc;
use deelpe_core::config::SshClient;
use deelpe_core::event::{Event, FileAction, FileEvent};
use std::cell::LazyCell;
use std::collections::HashMap;
use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

/// Walk the guarded folders again this often, for new subfolders and
/// changed rules.
pub(super) const REMARK: Duration = Duration::from_secs(30);
/// Upper bound of marked directories: each one pins an inode in the kernel,
/// and older kernels stop a group at 8192 marks.
const MAX_DIRS: usize = 8_000;
/// Whose start waits as well, see [`caller`]. The same file on most systems.
const MV: [&str; 2] = ["/usr/bin/mv", "/bin/mv"];
/// Ancestors asked for their command line.
const CHAIN: usize = 8;
const MASK: u64 = libc::FAN_OPEN_PERM | libc::FAN_EVENT_ON_CHILD;

pub struct OpenGuard;

#[async_trait]
impl Sensor for OpenGuard {
    fn name(&self) -> &'static str {
        "open guard"
    }

    async fn run(self: Box<Self>, tx: mpsc::Sender<Event>) -> Result<()> {
        let fan = init()?;
        // Its own thread, not the reactor: `poll` and `read` block, and so
        // does every open under a mark until this thread gets to it.
        tokio::task::spawn_blocking(move || listen(fan, tx))
            .await
            .context("open guard thread")?
    }
}

fn init() -> Result<OwnedFd> {
    // CONTENT: the class that may answer. Blocking reads, the thread is its
    // own; `poll` with a timeout lets it re-mark and notice the end.
    let flags = libc::FAN_CLASS_CONTENT | libc::FAN_CLOEXEC;
    let fd = unsafe {
        libc::fanotify_init(
            flags,
            (libc::O_RDONLY | libc::O_LARGEFILE | libc::O_CLOEXEC) as u32,
        )
    };
    if fd < 0 {
        let e = std::io::Error::last_os_error();
        bail!("fanotify_init (permission class): {e} (the kernel needs CONFIG_FANOTIFY_ACCESS_PERMISSIONS, the service root)");
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// A refused open that still needs a name for the alert.
struct Refused {
    pid: u32,
    exe: Option<Exe>,
    ppid: Option<u32>,
    client: Option<SshClient>,
    path: String,
    /// The name it was opened by, if that is another hard link.
    link: Option<String>,
}

/// So many refused opens may wait for their name; beyond that they are
/// counted as dropped. The refusal itself never waits.
const UNNAMED: usize = 1024;

/// Ends when [`listen`] does.
fn name_refused(refused: std::sync::mpsc::Receiver<Refused>, tx: mpsc::Sender<Event>) {
    let mut ctx = Ctx::default();
    for r in refused {
        tracing::warn!("open guard: refused {} to PID {}", r.path, r.pid);
        let file = FileEvent {
            closed_file: None,
            moved: None,
            at: Utc::now(),
            process: named(&mut ctx, r.pid, r.exe, r.ppid),
            path: r.path.into(),
            action: FileAction::Open,
            target: r.link.map(Into::into),
            inode: None,
            nlink: None,
            argv: None,
        };
        if let Err(mpsc::error::TrySendError::Full(_)) = tx.try_send(Event::Blocked(file, r.client))
        {
            crate::filter::note_dropped();
        }
    }
}

/// Returning drops `fan`, and the kernel allows every open still waiting.
fn listen(fan: OwnedFd, tx: mpsc::Sender<Event>) -> Result<()> {
    let fd = fan.as_raw_fd();
    let own = std::process::id();
    let fan = Arc::new(fan);
    let links = Arc::new(Links::default());
    let (weak, shared) = (Arc::downgrade(&fan), links.clone());
    std::thread::Builder::new()
        .name("open guard links".into())
        .spawn(move || super::links::watch(weak, shared))
        .context("open guard thread for hard links")?;
    let (to_name, unnamed) = std::sync::mpsc::sync_channel(UNNAMED);
    let events = tx.clone();
    std::thread::Builder::new()
        .name("open guard names".into())
        .spawn(move || name_refused(unnamed, events))
        .context("open guard thread for names")?;
    let mut clients = super::client::Clients::default();
    let mut marked: HashMap<(u64, u64), PathBuf> = HashMap::new();
    let mut next_mark = Instant::now();
    let mut buf = vec![0u8; 16 * 1024];
    let meta_len = std::mem::size_of::<libc::fanotify_event_metadata>();
    loop {
        if tx.is_closed() {
            return Ok(());
        }
        if Instant::now() >= next_mark {
            remark(fd, &mut marked);
            next_mark = Instant::now() + REMARK;
        }
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, 1_000) };
        if rc == 0 {
            continue;
        }
        let n = if rc > 0 {
            unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) }
        } else {
            -1
        };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if matches!(e.raw_os_error(), Some(libc::EINTR | libc::EAGAIN)) {
                continue;
            }
            return Err(e).context("read fanotify (permission class)");
        }
        let n = n as usize;
        let mut off = 0usize;
        while off + meta_len <= n {
            let meta = unsafe {
                std::ptr::read_unaligned(buf[off..].as_ptr() as *const libc::fanotify_event_metadata)
            };
            let len = meta.event_len as usize;
            let efd = (meta.fd >= 0).then(|| unsafe { OwnedFd::from_raw_fd(meta.fd) });
            if meta.vers != libc::FANOTIFY_METADATA_VERSION || len < meta_len {
                // Whatever is left in the buffer was read and not answered;
                // dropping `fan` on the way out allows it.
                bail!(
                    "fanotify: metadata version {} or length {len} does not fit this build",
                    meta.vers
                );
            }
            off += len;
            let Some(efd) = efd else { continue };
            // Resolved through our own descriptor, the verdict out of `/proc`
            // alone — no open that could wait on ourselves.
            let path = readlink(&format!("/proc/self/fd/{}", efd.as_raw_fd()));
            let pid = meta.pid as u32;
            if meta.mask & libc::FAN_OPEN_EXEC_PERM != 0 {
                caller(pid, &mut clients);
            }
            let client = LazyCell::new(|| clients.of(pid));
            let refused_as = [path.clone(), links.guarded_name(efd.as_raw_fd())]
                .into_iter()
                .flatten()
                .filter(|_| meta.mask & libc::FAN_OPEN_PERM != 0 && pid != own)
                .find(|p| crate::filter::refuses(p, || chain(pid), || *client));
            let deny = refused_as.is_some();
            // Who it was, before the answer: a refused `cat` exits at once,
            // and afterwards `/proc/<pid>` is gone. Reads in `/proc` only.
            let refused = refused_as.map(|name| Refused {
                pid,
                exe: exe_of(pid),
                ppid: ppid_of(pid),
                client: *client,
                link: path.filter(|p| *p != name),
                path: name,
            });
            respond(fd, efd.as_raw_fd(), !deny);
            drop(efd);
            if refused.is_some_and(|r| to_name.try_send(r).is_err()) {
                crate::filter::note_dropped();
            }
        }
    }
}

fn respond(fan: RawFd, event_fd: RawFd, allow: bool) {
    let r = libc::fanotify_response {
        fd: event_fd,
        response: if allow {
            libc::FAN_ALLOW
        } else {
            libc::FAN_DENY
        },
    };
    let n = unsafe {
        libc::write(
            fan,
            (&r as *const libc::fanotify_response).cast(),
            std::mem::size_of::<libc::fanotify_response>(),
        )
    };
    if n < 0 {
        // Nothing to retry with: the kernel either has the answer or the
        // process is gone. Closing the group would allow it; one lost
        // answer is not worth that.
        tracing::warn!(
            "open guard: answer not written: {}",
            std::io::Error::last_os_error()
        );
    }
}

/// Command lines of the process and its ancestors, nearest first.
pub(super) fn chain(mut pid: u32) -> Vec<String> {
    let mut out = Vec::new();
    for _ in 0..CHAIN {
        out.extend(cmdline(pid));
        match ppid_of(pid) {
            Some(p) if p > 1 && p != pid => pid = p,
            _ => break,
        }
    }
    out
}

/// Who is moving a file.
#[derive(Clone)]
pub(super) struct Caller {
    pub(super) chain: Vec<String>,
    pub(super) client: Option<SshClient>,
}

/// So long a program is remembered. Short, because its PID may be reused.
const REMEMBER: Duration = Duration::from_secs(2);

/// Who this process is, or was if it has ended since the last call.
///
/// The kernel reports a move once it is done, and `mv` ends with it: often
/// nobody is left to ask, and a client who may move the file would find it
/// back in the folder. So the start of `mv` waits for this question
/// ([`MV`]), and every later one refreshes the answer.
pub(super) fn caller(pid: u32, clients: &mut super::client::Clients) -> Caller {
    static SEEN: LazyLock<Mutex<HashMap<u32, (Instant, Caller)>>> = LazyLock::new(Mutex::default);
    let now = Caller {
        chain: chain(pid),
        client: clients.of(pid),
    };
    let mut seen = SEEN.lock().unwrap_or_else(|e| e.into_inner());
    seen.retain(|_, (at, _)| at.elapsed() < REMEMBER);
    // Asked last: it may have ended while we were reading.
    if ppid_of(pid).is_some() {
        seen.insert(pid, (Instant::now(), now.clone()));
        return now;
    }
    seen.get(&pid).map_or(now, |(_, c)| c.clone())
}

/// Mark every directory under the guarded folders, unmark what fell out.
/// Keyed by inode: a folder removed and made again is a new one.
fn remark(fan: RawFd, marked: &mut HashMap<(u64, u64), PathBuf>) {
    let mut want: HashMap<(u64, u64), PathBuf> = HashMap::new();
    for g in crate::filter::guarded() {
        walk(&g.path, &mut want);
    }
    for mv in MV {
        let op = if want.is_empty() {
            libc::FAN_MARK_REMOVE
        } else {
            // Every time: an update brings a new file.
            libc::FAN_MARK_ADD
        };
        let _ = fan_mark(fan, op, libc::FAN_OPEN_EXEC_PERM, Path::new(mv));
    }
    let before = marked.len();
    marked.retain(|k, p| {
        let keep = want.contains_key(k);
        if !keep {
            // The folder may be gone with its mark; an error here says only that.
            let _ = mark(fan, libc::FAN_MARK_REMOVE, p);
        }
        keep
    });
    for (k, p) in want {
        if marked.contains_key(&k) {
            continue;
        }
        match mark(fan, libc::FAN_MARK_ADD, &p) {
            Ok(()) => {
                marked.insert(k, p);
            }
            Err(e) => tracing::warn!("open guard: {} not marked: {e}", p.display()),
        }
    }
    if marked.len() != before {
        tracing::info!("open guard: {} folders marked", marked.len());
    }
}

/// The folder and every directory below it, without following links.
pub(super) fn walk(root: &Path, out: &mut HashMap<(u64, u64), PathBuf>) {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if out.len() >= MAX_DIRS {
            tracing::warn!("open guard: more than {MAX_DIRS} folders, the rest stays unguarded");
            return;
        }
        let Ok(md) = std::fs::symlink_metadata(&dir) else {
            continue;
        };
        if !md.is_dir() {
            continue;
        }
        out.insert((md.dev(), md.ino()), dir.clone());
        // Listing a folder raises no event: no FAN_ONDIR in the mask.
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        stack.extend(
            entries
                .flatten()
                .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
                .map(|e| e.path()),
        );
    }
}

/// No FAN_MARK_MOUNT, no FAN_MARK_FILESYSTEM: the directory's inode alone.
fn mark(fan: RawFd, op: libc::c_uint, dir: &Path) -> Result<()> {
    fan_mark(fan, op | libc::FAN_MARK_ONLYDIR, MASK, dir)
}

pub(super) fn fan_mark(fan: RawFd, op: libc::c_uint, mask: u64, path: &Path) -> Result<()> {
    let path = CString::new(path.as_os_str().as_bytes()).context("path with a null byte")?;
    let rc = unsafe { libc::fanotify_mark(fan, op, mask, libc::AT_FDCWD, path.as_ptr()) };
    if rc < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}
