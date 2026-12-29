//! Hard links out of a guarded folder.
//!
//! [`super::guard`] holds opens by folder. A hard link gives a guarded file
//! a second name in a folder nobody holds, and `ln` opens nothing that could
//! be refused. So a file with more than one name is marked itself: every
//! open of it then waits for the verdict on its guarded name, whichever name
//! it came by. The link stays; removing one is not ours to do, a backup may
//! have made it.
//!
//! The kernel reports a link once it is there (`FAN_CREATE`), so an open in
//! the same moment is faster. Links made while the service was down, and on
//! a kernel that does not name the linked file, are found by the sweep.
//!
//! On a thread of its own: it reads every guarded folder, and the answering
//! thread has opens waiting.

use super::guard::{fan_mark, walk, REMARK};
use super::rename::{info_records, mount_fd, open_handle, Mounts};
use anyhow::{Context, Result};
use std::collections::HashMap;
use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock, Weak};
use std::time::Instant;

/// Device and inode.
type Id = (u64, u64);

/// Guarded files remembered at most, about 30 MB. A new link to one beyond
/// that is found by the next sweep instead of at once.
const MAX_FILES: usize = 200_000;

/// The guarded name of every file that has more than one.
///
/// An entry outlives its guarded name: `ln key /tmp/x; rm key` is a slow
/// `mv`. It says nothing about a file that later gets the same inode number
/// — the kernel dropped the mark with the old one, so nobody asks — unless
/// that one is guarded too, and then the sweep corrects the entry.
#[derive(Default)]
pub(super) struct Links(RwLock<HashMap<Id, PathBuf>>);

impl Links {
    /// Asked for every held open: one `fstat`, no path.
    pub(super) fn guarded_name(&self, file: RawFd) -> Option<String> {
        let links = self.0.read().ok()?;
        if links.is_empty() {
            return None;
        }
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(file, &mut st) } != 0 {
            return None;
        }
        let name = links.get(&(st.st_dev, st.st_ino))?;
        Some(name.to_string_lossy().into_owned())
    }
}

/// Runs until the guard is gone. Never holds on to its descriptor: closing
/// it is what lets waiting opens through when the guard ends.
pub(super) fn watch(guard: Weak<OwnedFd>, links: Arc<Links>) {
    let events = created_events()
        .inspect_err(|e| {
            tracing::warn!("open guard: new hard links are found up to 30 s late: {e}")
        })
        .ok();
    let mut mounts = Mounts::new();
    let mut files = HashMap::new();
    let mut next = Instant::now();
    let mut buf = vec![0u8; 65536];
    while guard.strong_count() > 0 {
        if Instant::now() >= next {
            if let Some(fan) = &events {
                // Before the sweep, so nothing falls in between.
                mark_filesystems(fan, &mut mounts);
            }
            files = sweep(&guard, &links);
            next = Instant::now() + REMARK;
        }
        let mut pfd = libc::pollfd {
            fd: events.as_ref().map_or(-1, |e| e.as_raw_fd()),
            events: libc::POLLIN,
            revents: 0,
        };
        // A negative descriptor is ignored: then this is a sleep.
        if unsafe { libc::poll(&mut pfd, 1, 1_000) } <= 0 {
            continue;
        }
        let n = unsafe { libc::read(pfd.fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n <= 0 || linked(&buf[..n as usize], &mounts, &files, &guard, &links).is_none() {
            // Something was lost: look at everything again.
            next = Instant::now();
        }
    }
}

fn created_events() -> Result<OwnedFd> {
    let flags = libc::FAN_CLASS_NOTIF
        | libc::FAN_CLOEXEC
        | libc::FAN_NONBLOCK
        | libc::FAN_REPORT_DFID_NAME
        | libc::FAN_REPORT_FID
        | libc::FAN_REPORT_TARGET_FID;
    let fd = unsafe { libc::fanotify_init(flags, libc::O_RDONLY as u32) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// A hard link stays on its filesystem, so only those of guarded folders are
/// watched. Without a guard none is: this reports every file created there.
fn mark_filesystems(fan: &OwnedFd, mounts: &mut Mounts) {
    let want: Mounts = crate::filter::guarded()
        .into_iter()
        .filter_map(|g| Some((mount_fd(&g.path).ok()?.1, g.path)))
        .collect();
    if want == *mounts {
        return;
    }
    let all = libc::FAN_MARK_FILESYSTEM;
    let fan = fan.as_raw_fd();
    let _ = fan_mark(fan, libc::FAN_MARK_FLUSH | all, 0, Path::new("/"));
    for path in want.values() {
        if let Err(e) = fan_mark(fan, libc::FAN_MARK_ADD | all, libc::FAN_CREATE, path) {
            tracing::warn!(
                "open guard: new hard links to files in {} are found up to 30 s late: {e}",
                path.display()
            );
        }
    }
    *mounts = want;
}

/// Every file in the guarded folders. Those with a second name are marked.
fn sweep(guard: &Weak<OwnedFd>, links: &Links) -> HashMap<Id, PathBuf> {
    let mut dirs = HashMap::new();
    for g in crate::filter::guarded() {
        walk(&g.path, &mut dirs);
    }
    let mut files = HashMap::new();
    for entry in dirs
        .values()
        .filter_map(|dir| std::fs::read_dir(dir).ok())
        .flat_map(|entries| entries.flatten())
    {
        let Ok(md) = entry.metadata() else { continue };
        if !md.is_file() {
            continue;
        }
        let id = (md.dev(), md.ino());
        if md.nlink() > 1 {
            let file = File::options()
                .read(true)
                .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
                .open(entry.path());
            if let Ok(file) = file {
                hold(guard, links, &file, &entry.path());
            }
        } else if links.0.read().is_ok_and(|l| l.contains_key(&id)) {
            if let Ok(mut l) = links.0.write() {
                l.remove(&id);
            }
        }
        if files.len() < MAX_FILES {
            files.insert(id, entry.path());
        }
    }
    files
}

/// `None` if events were lost or do not parse.
fn linked(
    mut data: &[u8],
    mounts: &Mounts,
    files: &HashMap<Id, PathBuf>,
    guard: &Weak<OwnedFd>,
    links: &Links,
) -> Option<()> {
    while !data.is_empty() {
        let (meta, info, rest) = super::rename::next_event(data).ok()?;
        data = rest;
        if meta.mask & libc::FAN_Q_OVERFLOW != 0 {
            return None;
        }
        let file = info_records(info)
            .find(|(kind, _)| *kind == libc::FAN_EVENT_INFO_TYPE_FID)
            .and_then(|(_, rec)| {
                let fsid = rec.get(4..12)?.try_into().ok()?;
                open_handle(mounts, fsid, rec.get(12..)?, 0).ok()
            });
        // Gone again, or a folder: nothing to hold.
        let Some((file, md)) = file.and_then(|f| f.metadata().ok().map(|md| (f, md))) else {
            continue;
        };
        if md.is_file() && md.nlink() > 1 {
            if let Some(name) = files.get(&(md.dev(), md.ino())) {
                hold(guard, links, &file, name);
            }
        }
    }
    Some(())
}

/// From here on every open of the file waits for the guard's answer.
fn hold(guard: &Weak<OwnedFd>, links: &Links, file: &File, name: &Path) {
    let result = (|| -> Result<bool> {
        let md = file.metadata()?;
        let new = links
            .0
            .write()
            .ok()
            .context("lock")?
            .insert((md.dev(), md.ino()), name.to_path_buf())
            .is_none();
        // Every time: the kernel drops the mark with the inode, and the
        // number may belong to another file by now.
        if let Some(fan) = guard.upgrade() {
            let path = format!("/proc/self/fd/{}", file.as_raw_fd());
            fan_mark(
                fan.as_raw_fd(),
                libc::FAN_MARK_ADD,
                libc::FAN_OPEN_PERM,
                Path::new(&path),
            )?;
        }
        Ok(new)
    })();
    match result {
        Ok(true) => tracing::warn!(
            "open guard: {} has another name, guarded under that one too",
            name.display()
        ),
        Ok(false) => {}
        Err(e) => tracing::warn!("open guard: hard link to {}: {e}", name.display()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_is_known_by_every_name_it_has() {
        let dir = tempfile::tempdir().unwrap();
        let (key, link) = (dir.path().join("key"), dir.path().join("link"));
        std::fs::write(&key, "x").unwrap();
        std::fs::hard_link(&key, &link).unwrap();
        let other = dir.path().join("other");
        std::fs::write(&other, "x").unwrap();
        let links = Links::default();
        let open = |p| File::open(p).unwrap();
        assert_eq!(links.guarded_name(open(&link).as_raw_fd()), None);
        // No guard to mark on: only the name is remembered.
        hold(&Weak::new(), &links, &open(&key), &key);
        std::fs::remove_file(&key).unwrap();
        assert_eq!(
            links.guarded_name(open(&link).as_raw_fd()).as_deref(),
            key.to_str()
        );
        assert_eq!(links.guarded_name(open(&other).as_raw_fd()), None);
    }
}
