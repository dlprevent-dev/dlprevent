//! Rename records name two parent handles, not an open file. Keep this
//! fanotify group independent so missing kernel support only affects moves.
//!
//! The kernel tells after the fact and cannot be asked to refuse a move. So a
//! file that must not leave is moved back ([`put_back`]). Never deleted: it
//! is the only one there is.
use super::client::Clients;
use super::fanotify::{mount_points, mount_table, process_ref, read_events, Ctx, MARK_RESCAN};
use super::guard::caller;
use crate::{filter, Sensor};
use anyhow::{bail, ensure, Context, Result};
use async_trait::async_trait;
use chrono::Utc;
use deelpe_core::event::{Event, FileAction, FileEvent, Moved};
use std::{
    cell::LazyCell,
    collections::HashMap,
    ffi::CString,
    fs::{File, OpenOptions},
    io,
    mem::size_of,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::{ffi::OsStrExt, fs::MetadataExt, fs::OpenOptionsExt},
    },
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::{io::unix::AsyncFd, sync::mpsc};

pub struct Renames;
pub(super) type FsId = [u8; 8];
pub(super) type Mounts = HashMap<FsId, PathBuf>;

pub(super) fn mount_fd(path: &Path) -> io::Result<(File, FsId)> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY)
        .open(path)?;
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatfs(file.as_raw_fd(), &mut stat) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // f_fsid consists of two native 32-bit words, opaque in libc.
    let id = unsafe { std::mem::transmute::<libc::fsid_t, FsId>(stat.f_fsid) };
    Ok((file, id))
}

fn mark(fan: RawFd) -> Result<Mounts> {
    let mut mounts = Mounts::new();
    for point in mount_points(&mount_table()?) {
        let Ok((file, id)) = mount_fd(Path::new(&point)) else {
            continue;
        };
        if id == [0; 8] || mounts.contains_key(&id) {
            continue;
        }
        // Actually try the mark. Some vendors backport FAN_RENAME.
        let rc = unsafe {
            libc::fanotify_mark(
                fan,
                libc::FAN_MARK_ADD | libc::FAN_MARK_FILESYSTEM,
                // ONDIR: a folder moved out takes everything in it along.
                libc::FAN_RENAME | libc::FAN_ONDIR,
                file.as_raw_fd(),
                std::ptr::null(),
            )
        };
        if rc == 0 {
            mounts.insert(id, point.into());
        } else {
            tracing::debug!(
                "FAN_RENAME unavailable on {point}: {}",
                io::Error::last_os_error()
            );
        }
    }
    ensure!(!mounts.is_empty(), "FAN_RENAME unavailable: no filesystem accepted the mark (needs Linux 5.17 or backport and file handles)");
    Ok(mounts)
}

#[async_trait]
impl Sensor for Renames {
    fn name(&self) -> &'static str {
        "FAN_RENAME"
    }

    async fn run(self: Box<Self>, tx: mpsc::Sender<Event>) -> Result<()> {
        let flags = libc::FAN_CLASS_NOTIF
            | libc::FAN_CLOEXEC
            | libc::FAN_NONBLOCK
            | libc::FAN_REPORT_DFID_NAME;
        // The moved file as well, if the kernel can name it. Without that a
        // move is reported and nothing more.
        let with_file = flags | libc::FAN_REPORT_FID | libc::FAN_REPORT_TARGET_FID;
        let mut fd = unsafe { libc::fanotify_init(with_file, libc::O_RDONLY as u32) };
        if fd < 0 {
            tracing::warn!(
                "FAN_RENAME: this kernel does not name the moved file, so nothing is moved back: {}",
                io::Error::last_os_error()
            );
            fd = unsafe { libc::fanotify_init(flags, libc::O_RDONLY as u32) };
        }
        if fd < 0 {
            bail!(
                "FAN_RENAME unavailable: cannot request parent handles: {}",
                io::Error::last_os_error()
            );
        }
        // SAFETY: `fd` is fresh from `fanotify_init` and has no other owner; the
        // `OwnedFd` keeps it open until the `AsyncFd` is dropped.
        let fan = unsafe { AsyncFd::register(OwnedFd::from_raw_fd(fd)) }?;
        let mut mounts = mark(fd)?;
        tracing::info!(
            "FAN_RENAME active on {:?}",
            mounts.values().collect::<Vec<_>>()
        );
        let mut scan = tokio::time::interval(MARK_RESCAN);
        scan.tick().await;
        let mut buf = vec![0; 65536];
        let mut ctx = Ctx::default();
        let mut clients = Clients::default();
        loop {
            tokio::select! {
                _ = scan.tick() => {
                    let next = mark(fd)?;
                    if mounts != next {
                        tracing::info!("FAN_RENAME active on {:?}", next.values().collect::<Vec<_>>());
                        mounts = next;
                    }
                }
                result = fan.readable() => {
                    let mut ready = result?;
                    let Ok(n) = ready.try_io(|_| read_events(fd, &mut buf)) else { continue };
                    let n = n?;
                    ensure!(n > 0, "FAN_RENAME descriptor closed");
                    dispatch(&buf[..n], &mounts, &mut ctx, &mut clients, &tx)?;
                }
            }
        }
    }
}

/// The first event in the buffer: its header, its info records, the rest.
pub(super) fn next_event(data: &[u8]) -> Result<(libc::fanotify_event_metadata, &[u8], &[u8])> {
    let header = size_of::<libc::fanotify_event_metadata>();
    ensure!(data.len() >= header, "truncated fanotify header");
    let meta =
        unsafe { std::ptr::read_unaligned(data.as_ptr().cast::<libc::fanotify_event_metadata>()) };
    let len = meta.event_len as usize;
    let start = meta.metadata_len as usize;
    ensure!(
        meta.vers == libc::FANOTIFY_METADATA_VERSION
            && header <= start
            && start <= len
            && len <= data.len(),
        "invalid fanotify metadata"
    );
    Ok((meta, &data[start..len], &data[len..]))
}

fn dispatch(
    mut data: &[u8],
    mounts: &Mounts,
    ctx: &mut Ctx,
    clients: &mut Clients,
    tx: &mpsc::Sender<Event>,
) -> Result<()> {
    while !data.is_empty() {
        let (meta, info, rest) = next_event(data)?;
        data = rest;
        if meta.mask & libc::FAN_Q_OVERFLOW != 0 {
            filter::note_dropped();
            continue;
        }
        let pid = meta.pid as u32;
        if meta.mask & libc::FAN_RENAME == 0
            || pid == std::process::id()
            || (filter::watches_nothing() && filter::guarded().is_empty())
        {
            continue;
        }
        let Some((old, new, file)) = names(info) else {
            filter::note_dropped();
            continue;
        };
        let (Ok((path, from)), Ok((target, to))) = (resolve(mounts, old), resolve(mounts, new))
        else {
            filter::note_dropped();
            continue;
        };
        let (old, new) = (path.to_string_lossy(), target.to_string_lossy());
        // Asked at once: the process may be gone in a moment, and an unknown
        // client is no exception.
        let caller = LazyCell::new(|| caller(pid, clients));
        let refused = |path: &str| filter::refuses(path, || caller.chain.clone(), || caller.client);
        let guarded = refused(&old) && !refused(&new);
        if !guarded && !filter::wanted(&old) && !filter::wanted(&new) {
            continue;
        }
        let moved = file
            .and_then(|(fsid, handle)| open_handle(mounts, fsid, handle, 0).ok())
            .map(|file| Arc::new(Moved { file, from, to }));
        let f = FileEvent {
            at: Utc::now(),
            process: process_ref(ctx, pid),
            path,
            target: Some(target),
            action: FileAction::Rename,
            inode: None,
            nlink: None,
            argv: None,
            closed_file: None,
            moved,
        };
        let event = if guarded {
            // Not left to the service: until the file is back, anybody opens it.
            let outcome = put_back(&f);
            Event::MovedOut(f, caller.client, outcome)
        } else {
            Event::File(f)
        };
        if tx.try_send(event).is_err() {
            filter::note_dropped()
        }
    }
    Ok(())
}

#[derive(Debug)]
struct Name<'a> {
    fsid: FsId,
    handle: &'a [u8],
    name: &'a str,
}

type Handle<'a> = (FsId, &'a [u8]);

/// Each variable-sized info record has a 4-byte header: its kind, and its
/// length with the header. Ends early at one that does not fit.
pub(super) fn info_records(mut info: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    std::iter::from_fn(move || {
        let size = u16::from_ne_bytes(info.get(2..4)?.try_into().ok()?) as usize;
        let rec = info.get(..size).filter(|r| r.len() >= 4)?;
        info = &info[size..];
        Some((rec[0], rec))
    })
}

// A DFID_NAME contains fsid, a struct file_handle and the NUL-terminated
// basename. The FID of the moved file is the same without a name.
fn names(info: &[u8]) -> Option<(Name<'_>, Name<'_>, Option<Handle<'_>>)> {
    let (mut old, mut new, mut file) = (None, None, None);
    for (kind, rec) in info_records(info) {
        let slot = match kind {
            libc::FAN_EVENT_INFO_TYPE_OLD_DFID_NAME => &mut old,
            libc::FAN_EVENT_INFO_TYPE_NEW_DFID_NAME => &mut new,
            libc::FAN_EVENT_INFO_TYPE_FID => {
                file = Some((rec.get(4..12)?.try_into().ok()?, rec.get(12..)?));
                continue;
            }
            _ => continue,
        };
        let len = u32::from_ne_bytes(rec.get(12..16)?.try_into().ok()?) as usize;
        if len > 128 || len == 0 || slot.is_some() {
            return None;
        }
        let end = 20 + len;
        let bytes = rec.get(end..)?;
        let name = std::str::from_utf8(&bytes[..bytes.iter().position(|&c| c == 0)?]).ok()?;
        if matches!(name, "" | "." | "..") || name.contains('/') {
            return None;
        }
        *slot = Some(Name {
            fsid: rec[4..12].try_into().ok()?,
            handle: &rec[12..end],
            name,
        });
    }
    Some((old?, new?, file))
}

pub(super) fn open_handle(mounts: &Mounts, fsid: FsId, bytes: &[u8], flags: i32) -> Result<File> {
    // Do not hold a mount open between notifications (removable devices).
    let (mount, id) = mount_fd(mounts.get(&fsid).context("unknown fsid")?)?;
    ensure!(id == fsid, "mount changed");
    // Aligned storage for file_handle's two words and flexible tail. The
    // length in it is the kernel's, and it has to be covered by our bytes.
    ensure!((8..=136).contains(&bytes.len()), "file handle size");
    let len = u32::from_ne_bytes(bytes[..4].try_into()?) as usize;
    ensure!(len <= bytes.len() - 8, "truncated file handle");
    let mut storage = [0u32; 34];
    let handle = storage.as_mut_ptr().cast::<libc::file_handle>();
    let fd = unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), handle.cast::<u8>(), bytes.len());
        libc::open_by_handle_at(
            mount.as_raw_fd(),
            handle,
            libc::O_PATH | libc::O_CLOEXEC | flags,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// The path of an entry, and the directory it is in.
fn resolve(mounts: &Mounts, entry: Name<'_>) -> Result<(PathBuf, File)> {
    let dir = open_handle(mounts, entry.fsid, entry.handle, libc::O_DIRECTORY)?;
    let base = std::fs::read_link(format!("/proc/self/fd/{}", dir.as_raw_fd()))?;
    ensure!(
        base.is_absolute() && !base.to_string_lossy().ends_with(" (deleted)"),
        "parent gone"
    );
    Ok((base.join(entry.name), dir))
}

pub const MOVED_BACK: &str = "moved back";

/// Undo a move and say what came of it.
///
/// As root in directories a user may write to, so no path is trusted: it works
/// on the two directories of the move and on the very file that was moved.
/// Whoever moved it was allowed to in both of them, so this opens no way to a
/// place they could not reach.
pub fn put_back(f: &FileEvent) -> String {
    match try_put_back(f) {
        Ok(()) => MOVED_BACK.into(),
        Err(e) => format!("left in place ({e:#})"),
    }
}

fn try_put_back(f: &FileEvent) -> Result<()> {
    let moved = f
        .moved
        .as_deref()
        .context("the kernel does not name the moved file")?;
    let name = |path: &Path| -> Result<CString> {
        Ok(CString::new(path.file_name().context("name")?.as_bytes())?)
    };
    let old = name(&f.path)?;
    let new = name(f.target.as_deref().context("target")?)?;
    // As for copies: a file system in user space or on a server answers when
    // it likes, or never.
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatfs(moved.to.as_raw_fd(), &mut stat) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    ensure!(
        matches!(
            stat.f_type,
            libc::EXT4_SUPER_MAGIC | libc::XFS_SUPER_MAGIC | libc::TMPFS_MAGIC
        ),
        "unsupported filesystem"
    );
    ensure!(
        holds(&moved.to, &new, &moved.file)?,
        "it is no longer there"
    );
    rename(&moved.to, &new, &moved.from, &old).context("moving it back")?;
    // Swapped after the look above: that one does not belong in the folder.
    if !holds(&moved.from, &old, &moved.file)? {
        rename(&moved.from, &old, &moved.to, &new).context("undoing a swap")?;
        bail!("it was swapped for another file");
    }
    Ok(())
}

/// Is it this file that has the name in the directory?
fn holds(dir: &File, name: &CString, file: &File) -> Result<bool> {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    let flags = libc::AT_SYMLINK_NOFOLLOW;
    if unsafe { libc::fstatat(dir.as_raw_fd(), name.as_ptr(), &mut stat, flags) } != 0 {
        let e = io::Error::last_os_error();
        return match e.kind() {
            io::ErrorKind::NotFound => Ok(false),
            _ => Err(e.into()),
        };
    }
    let want = file.metadata()?;
    Ok((stat.st_dev, stat.st_ino) == (want.dev(), want.ino()))
}

/// Never over something that is there by now.
fn rename(from: &File, old: &CString, to: &File, new: &CString) -> io::Result<()> {
    let rc = unsafe {
        libc::renameat2(
            from.as_raw_fd(),
            old.as_ptr(),
            to.as_raw_fd(),
            new.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn record(kind: u8, name: &str) -> Vec<u8> {
        let mut r = vec![kind, 0, 0, 0];
        r.extend([1; 8]);
        r.extend(4u32.to_ne_bytes());
        r.extend([0; 8]);
        r.extend(name.as_bytes());
        r.push(0);
        let len = r.len() as u16;
        r[2..4].copy_from_slice(&len.to_ne_bytes());
        r
    }
    #[test]
    fn no_usable_mark_reports_rename_unavailable() {
        let error = mark(-1).unwrap_err().to_string();
        assert!(error.contains("FAN_RENAME unavailable"));
    }

    #[test]
    fn parses_both_names_in_either_order_and_rejects_truncation() {
        let mut data = record(libc::FAN_EVENT_INFO_TYPE_NEW_DFID_NAME, "new name");
        data.extend(record(libc::FAN_EVENT_INFO_TYPE_OLD_DFID_NAME, "old"));
        let (old, new, file) = names(&data).unwrap();
        assert_eq!((old.name, new.name), ("old", "new name"));
        assert!(file.is_none());
        for end in 0..data.len() {
            assert!(names(&data[..end]).is_none());
        }
        data[12..16].copy_from_slice(&u32::MAX.to_ne_bytes());
        assert!(names(&data).is_none());
        assert!(names(&[10, 0, 0, 0]).is_none());
    }

    #[test]
    fn the_moved_file_is_named_if_the_kernel_does() {
        let mut data = record(libc::FAN_EVENT_INFO_TYPE_OLD_DFID_NAME, "old");
        data.extend(record(libc::FAN_EVENT_INFO_TYPE_NEW_DFID_NAME, "new"));
        let mut fid = record(libc::FAN_EVENT_INFO_TYPE_FID, "");
        fid.truncate(24);
        fid[2..4].copy_from_slice(&24u16.to_ne_bytes());
        data.extend(fid);
        let (_, _, file) = names(&data).unwrap();
        assert_eq!(file.map(|(fsid, h)| (fsid, h.len())), Some(([1; 8], 12)));
    }

    /// `strict/old` after `mv strict/old out/new`, on tmpfs.
    fn moved(dir: &Path) -> FileEvent {
        let (from, to) = (dir.join("strict"), dir.join("out"));
        std::fs::create_dir(&from).unwrap();
        std::fs::create_dir(&to).unwrap();
        std::fs::write(to.join("new"), "secret").unwrap();
        let open = |p: &Path| File::open(p).unwrap();
        FileEvent {
            at: Utc::now(),
            process: process_ref(&mut Ctx::default(), std::process::id()),
            path: from.join("old"),
            target: Some(to.join("new")),
            action: FileAction::Rename,
            inode: None,
            nlink: None,
            argv: None,
            closed_file: None,
            moved: Some(Arc::new(Moved {
                file: open(&to.join("new")),
                from: open(&from),
                to: open(&to),
            })),
        }
    }

    #[test]
    fn a_move_is_undone_even_if_the_folder_got_another_name() {
        let dir = tempfile::tempdir_in("/dev/shm").unwrap();
        let f = moved(dir.path());
        std::fs::rename(dir.path().join("strict"), dir.path().join("s2")).unwrap();
        std::fs::create_dir(dir.path().join("strict")).unwrap();
        assert_eq!(put_back(&f), MOVED_BACK);
        assert_eq!(std::fs::read(dir.path().join("s2/old")).unwrap(), b"secret");
        assert!(!dir.path().join("out/new").exists());
        assert!(put_back(&f).starts_with("left in place"), "only once");
    }

    #[test]
    fn nothing_is_replaced_and_no_other_file_is_moved() {
        let dir = tempfile::tempdir_in("/dev/shm").unwrap();
        let f = moved(dir.path());
        let (old, new) = (dir.path().join("strict/old"), dir.path().join("out/new"));
        std::fs::write(&old, "next").unwrap();
        assert!(put_back(&f).starts_with("left in place"));
        assert_eq!(std::fs::read(&old).unwrap(), b"next");
        assert_eq!(std::fs::read(&new).unwrap(), b"secret");

        std::fs::remove_file(&old).unwrap();
        std::fs::rename(&new, dir.path().join("out/kept")).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", &new).unwrap();
        assert!(put_back(&f).contains("no longer there"));
        assert!(!old.exists());
    }

    #[test]
    fn without_the_moved_file_it_stays() {
        let dir = tempfile::tempdir_in("/dev/shm").unwrap();
        let mut f = moved(dir.path());
        f.moved = None;
        assert!(put_back(&f).contains("kernel"));
        assert!(dir.path().join("out/new").exists());
    }
}
