//! Rename records name two parent handles, not an open file. Keep this
//! fanotify group independent so missing kernel support only affects moves.
use super::fanotify::{mount_points, mount_table, process_ref, read_events, Ctx, MARK_RESCAN};
use crate::{filter, Sensor};
use anyhow::{bail, ensure, Context, Result};
use async_trait::async_trait;
use chrono::Utc;
use deelpe_core::event::{Event, FileAction, FileEvent};
use std::{
    collections::HashMap,
    fs::{File, OpenOptions},
    io,
    mem::size_of,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::fs::OpenOptionsExt,
    },
    path::{Path, PathBuf},
};
use tokio::{io::unix::AsyncFd, sync::mpsc};

pub struct Renames;
type FsId = [u8; 8];
type Mounts = HashMap<FsId, PathBuf>;

fn mount_fd(path: &Path) -> io::Result<(File, FsId)> {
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
                libc::FAN_RENAME,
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
        let fd = unsafe { libc::fanotify_init(flags, libc::O_RDONLY as u32) };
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
                    dispatch(&buf[..n], &mounts, &mut ctx, &tx)?;
                }
            }
        }
    }
}

fn dispatch(
    mut data: &[u8],
    mounts: &Mounts,
    ctx: &mut Ctx,
    tx: &mpsc::Sender<Event>,
) -> Result<()> {
    let header = size_of::<libc::fanotify_event_metadata>();
    while !data.is_empty() {
        ensure!(data.len() >= header, "truncated FAN_RENAME header");
        let meta = unsafe {
            std::ptr::read_unaligned(data.as_ptr().cast::<libc::fanotify_event_metadata>())
        };
        let len = meta.event_len as usize;
        let start = meta.metadata_len as usize;
        ensure!(
            meta.vers == libc::FANOTIFY_METADATA_VERSION
                && header <= start
                && start <= len
                && len <= data.len(),
            "invalid FAN_RENAME metadata"
        );
        let info = &data[start..len];
        data = &data[len..];
        if meta.mask & libc::FAN_Q_OVERFLOW != 0 {
            filter::note_dropped();
            continue;
        }
        let pid = meta.pid as u32;
        if meta.mask & libc::FAN_RENAME == 0
            || pid == std::process::id()
            || filter::watches_nothing()
        {
            continue;
        }
        let Some((old, new)) = names(info) else {
            filter::note_dropped();
            continue;
        };
        let (Ok(path), Ok(target)) = (resolve(mounts, old), resolve(mounts, new)) else {
            filter::note_dropped();
            continue;
        };
        if !filter::wanted(&path.to_string_lossy()) && !filter::wanted(&target.to_string_lossy()) {
            continue;
        }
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
        };
        if tx.try_send(Event::File(f)).is_err() {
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

// Each variable-sized info record has a 4-byte header. A DFID_NAME
// contains fsid, a struct file_handle and the NUL-terminated basename.
fn names(mut info: &[u8]) -> Option<(Name<'_>, Name<'_>)> {
    let (mut old, mut new) = (None, None);
    while !info.is_empty() {
        let kind = info[0];
        let size = u16::from_ne_bytes(info.get(2..4)?.try_into().ok()?) as usize;
        if size < 4 {
            return None;
        }
        let rec = info.get(..size)?;
        info = &info[size..];
        let slot = match kind {
            libc::FAN_EVENT_INFO_TYPE_OLD_DFID_NAME => &mut old,
            libc::FAN_EVENT_INFO_TYPE_NEW_DFID_NAME => &mut new,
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
    Some((old?, new?))
}

fn resolve(mounts: &Mounts, entry: Name<'_>) -> Result<PathBuf> {
    // Do not hold a mount open between notifications (removable devices).
    let (mount, id) = mount_fd(mounts.get(&entry.fsid).context("unknown fsid")?)?;
    ensure!(id == entry.fsid, "mount changed");
    // Aligned storage for file_handle's two words and flexible tail.
    ensure!(entry.handle.len() <= 136, "oversized file handle");
    let mut storage = [0u32; 34];
    let handle = storage.as_mut_ptr().cast::<libc::file_handle>();
    let fd = unsafe {
        std::ptr::copy_nonoverlapping(
            entry.handle.as_ptr(),
            handle.cast::<u8>(),
            entry.handle.len(),
        );
        libc::open_by_handle_at(
            mount.as_raw_fd(),
            handle,
            libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    let dir = unsafe { OwnedFd::from_raw_fd(fd) };
    let base = std::fs::read_link(format!("/proc/self/fd/{}", dir.as_raw_fd()))?;
    ensure!(
        base.is_absolute() && !base.to_string_lossy().ends_with(" (deleted)"),
        "parent gone"
    );
    Ok(base.join(entry.name))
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
        let (old, new) = names(&data).unwrap();
        assert_eq!((old.name, new.name), ("old", "new name"));
        for end in 0..data.len() {
            assert!(names(&data[..end]).is_none());
        }
        data[12..16].copy_from_slice(&u32::MAX.to_ne_bytes());
        assert!(names(&data).is_none());
        assert!(names(&[10, 0, 0, 0]).is_none());
    }
}
