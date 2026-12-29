//! Post-write intervention on Linux. The event holds the original fanotify
//! descriptor. Linux unlinkat still takes a name. Root-controlled directories
//! keep that name stable. In a user's own directory the name can change under
//! us, so the directory is pinned by descriptor and has to belong to the owner
//! of the copy: whatever the name points at by then, that user was able to
//! remove it anyway.
use anyhow::{bail, ensure, Context, Result};
use deelpe_core::{
    config::{Config, CopyAction, LinuxCopy},
    correlate::Alert,
    event::{Event, FileAction, FileEvent},
    pipeline::Enforcer,
};
use deelpe_sensors::linux::rename;
use serde::{Deserialize, Serialize};
use std::{
    ffi::{CString, OsStr},
    fs::{self, DirBuilder, File, Metadata, OpenOptions, Permissions},
    io::{self, Read, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        io::{AsRawFd, FromRawFd},
    },
    path::{Component, Path, PathBuf},
};

pub mod dashboard;

const VAULT: &str = "/var/lib/deelpe/quarantine";

pub struct LinuxEnforcer<'a> {
    pub cfg: &'a Config,
    pub event: &'a Event,
}

impl Enforcer for LinuxEnforcer<'_> {
    fn delete_copy(&self, alert: &Alert) -> String {
        self.apply(alert)
            .unwrap_or_else(|e| format!("copy left in place ({e:#})"))
    }
}

impl LinuxEnforcer<'_> {
    /// A move leaves no copy to take away, only the one file. It goes back,
    /// whether the rule says quarantine or delete.
    fn undo_move(&self, f: &FileEvent) -> Result<String> {
        let policy = &self
            .cfg
            .strict_for(&f.path)
            .filter(|s| s.enforce)
            .context("no matching rule")?
            .linux_copy;
        if policy.action == CopyAction::Report {
            return Ok("move reported only".into());
        }
        not_exempt(policy, f)?;
        if let (false, Some(moved)) = (policy.user_dirs, &f.moved) {
            ensure!(
                moved.to.metadata()?.uid() == 0,
                "directory belongs to a user, and the rule does not include home directories"
            );
        }
        Ok(rename::put_back(f))
    }

    fn apply(&self, alert: &Alert) -> Result<String> {
        if let Event::File(f) = self.event {
            if f.action == FileAction::Rename {
                return self.undo_move(f);
            }
        }
        let policy = &self
            .cfg
            .denies(&alert.files, None, None)
            .context("no matching rule")?
            .linux_copy;
        if policy.action == CopyAction::Report {
            return Ok("copy reported only".into());
        }
        let Event::File(f) = self.event else {
            bail!("no file event")
        };
        ensure!(
            f.action == FileAction::Write,
            "only closed copies can be removed"
        );
        ensure!(
            alert
                .files
                .first()
                .is_some_and(|p| p.file_name() == f.path.file_name()
                    && self
                        .cfg
                        .strict_for(p)
                        .is_some_and(|s| s.enforce && s.linux_copy == *policy)),
            "ambiguous copy source"
        );
        not_exempt(policy, f)?;
        let action = match policy.action {
            CopyAction::Delete if only_one_left(&alert.files[0], f) => CopyAction::Quarantine,
            action => action,
        };
        intervene(
            self.cfg,
            f,
            action,
            policy.user_dirs,
            alert.id,
            Path::new(VAULT),
        )
    }
}

/// Was this "copy" a move to another filesystem? Then the original is gone, or
/// will be in a moment, and deleting the copy would destroy the file.
///
/// ponytail: a program other than `mv` that moves a whole folder removes the
/// originals at the very end, and until then this cannot tell. Quarantine
/// instead of Delete is the way out, and the documentation says so.
fn only_one_left(original: &Path, f: &FileEvent) -> bool {
    f.process.path.file_name() == Some(OsStr::new("mv")) || !original.exists()
}

fn not_exempt(policy: &LinuxCopy, f: &FileEvent) -> Result<()> {
    if policy.exempt_processes.is_empty() {
        return Ok(());
    }
    ensure!(
        f.process.path.is_absolute(),
        "cannot rule out an exempt process"
    );
    ensure!(
        !policy
            .exempt_processes
            .iter()
            .any(|p| Path::new(p) == f.process.path),
        "exempt backup process"
    );
    Ok(())
}

/// Did the folder's rule take the copy away? By the note [`intervene`] leaves.
pub fn removed(a: &Alert) -> bool {
    a.reason.as_deref().is_some_and(|r| {
        [DELETED, QUARANTINED, rename::MOVED_BACK]
            .iter()
            .any(|done| r.contains(done))
    })
}

const DELETED: &str = "copy deleted";
const QUARANTINED: &str = "copy quarantined";

/// Quarantine a copy because of what is in it. The backup programs of the
/// folder it came from stay exempt. `user_dirs` is on whatever that folder
/// says: it guards a rule about places against surprises, this one is about
/// the file.
pub fn quarantine_for_content(cfg: &Config, f: &FileEvent, alert: &Alert) -> Result<String> {
    if let Some(s) = alert.files.first().and_then(|p| cfg.strict_for(p)) {
        not_exempt(&s.linux_copy, f)?;
    }
    let vault = Path::new(VAULT);
    intervene(cfg, f, CopyAction::Quarantine, true, alert.id, vault)
}

#[derive(Serialize, Deserialize)]
struct Record {
    original: PathBuf,
    uid: u32,
    gid: u32,
    mode: u32,
    mtime: i64,
    mtime_nsec: i64,
    quarantined_at: chrono::DateTime<chrono::Utc>,
    alert_id: u64,
    size: u64,
}

fn outside(cfg: &Config, path: &Path) -> Result<()> {
    ensure!(
        !cfg.is_watched(path) && cfg.guard_for(path).is_none(),
        "protected path"
    );
    for root in cfg
        .watched
        .iter()
        .chain(cfg.strict.iter().map(|r| &r.path))
        .chain(cfg.guards().map(|r| &r.path))
    {
        let real =
            fs::canonicalize(root).with_context(|| format!("cannot verify {}", root.display()))?;
        ensure!(!path.starts_with(real), "protected alias");
    }
    Ok(())
}

// A bind of any subtree can bypass a prefix comparison. Require a unique
// full-filesystem mount for each device we modify. A mount in a different
// namespace is never followed from the event descriptor.
fn unique_mount(dev: u64, table: &str) -> Result<()> {
    let device = format!("{}:{}", libc::major(dev), libc::minor(dev));
    let mut roots = table.lines().filter_map(|line| {
        let mut fields = line.split_ascii_whitespace();
        if fields.nth(2)? == device {
            fields.next()
        } else {
            None
        }
    });
    ensure!(
        roots.next() == Some("/") && roots.next().is_none(),
        "ambiguous mount or bind alias"
    );
    Ok(())
}

fn trusted_dir(dir: &Path) -> Result<File> {
    ensure!(
        dir.is_absolute() && fs::canonicalize(dir)? == dir,
        "directory alias"
    );
    // Walk from the root. A sticky parent such as /tmp protects a root-owned
    // subdirectory, but cannot itself be the final writable directory.
    for p in dir.ancestors().collect::<Vec<_>>().into_iter().rev() {
        let m = fs::symlink_metadata(p)?;
        ensure!(
            m.is_dir()
                && m.uid() == 0
                && (m.mode() & 0o022 == 0 || (p != dir && m.mode() & 0o1000 != 0)),
            "directory not controlled by root: {}",
            p.display()
        );
    }
    let fd = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(dir)?;
    unique_mount(
        fd.metadata()?.dev(),
        &fs::read_to_string("/proc/self/mountinfo")?,
    )?;
    Ok(fd)
}

fn mount_id(f: &File) -> Result<u64> {
    // Unlike fstat this never asks the filesystem: a FUSE server run by the
    // user could leave us waiting for the answer. openat2 needs Linux 5.6.
    fs::read_to_string(format!("/proc/self/fdinfo/{}", f.as_raw_fd()))?
        .lines()
        .find_map(|l| l.strip_prefix("mnt_id:"))
        .context("no mount id")?
        .trim()
        .parse()
        .context("mount id")
}

/// One path component below `dir`. Never follows a link.
fn step(dir: &File, name: &OsStr, flags: i32, cross_mounts: bool) -> Result<File> {
    let name_c = CString::new(name.as_bytes())?;
    let flags = flags | libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let fd = unsafe { libc::openat(dir.as_raw_fd(), name_c.as_ptr(), flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("cannot open {}", name.to_string_lossy()));
    }
    let next = unsafe { File::from_raw_fd(fd) };
    ensure!(
        cross_mounts || mount_id(&next)? == mount_id(dir)?,
        "mount inside a user-writable directory"
    );
    Ok(next)
}

/// Pin the directory of a copy. Root controls the whole chain or, from some
/// point down, everything belongs to `owner`, who is not root. The flag tells
/// the second case.
fn pin_dir(dir: &Path, owner: Option<u32>) -> Result<(File, bool)> {
    let mut parts = dir.components();
    ensure!(parts.next() == Some(Component::RootDir), "relative path");
    let mut fd = File::open("/")?;
    let mut users = false;
    loop {
        let next = parts.next();
        let m = fd.metadata()?;
        let writable = m.mode() & 0o022 != 0;
        // A sticky parent such as /tmp protects the directories in it, but
        // cannot itself be the final one.
        let sticky = next.is_some() && m.mode() & 0o1000 != 0;
        if users || m.uid() != 0 || (writable && !sticky) {
            ensure!(
                owner.is_some_and(|o| o != 0 && o == m.uid()),
                "directory not controlled by root or an accepted owner: {}",
                dir.display()
            );
            users = true;
        }
        match next {
            None => break,
            Some(Component::Normal(name)) => {
                fd = step(&fd, name, libc::O_DIRECTORY, !users && !writable)?;
            }
            Some(_) => bail!("directory alias"),
        }
    }
    unique_mount(
        fd.metadata()?.dev(),
        &fs::read_to_string("/proc/self/mountinfo")?,
    )?;
    Ok((fd, users))
}

fn check_name(parent: &File, f: &FileEvent, before: &Metadata) -> Result<()> {
    let name = f.path.file_name().context("copy name")?;
    let m = step(parent, name, 0, false)?.metadata()?;
    ensure!(
        m.is_file() && m.nlink() == 1 && f.nlink == Some(1),
        "non-regular file or hard link"
    );
    ensure!(
        f.inode == Some((m.dev(), m.ino()))
            && (m.dev(), m.ino()) == (before.dev(), before.ino())
            && (m.ctime(), m.ctime_nsec(), m.len())
                == (before.ctime(), before.ctime_nsec(), before.len()),
        "copy changed after observation"
    );
    Ok(())
}

fn vault_dir(path: &Path) -> Result<File> {
    trusted_dir(path.parent().context("vault parent")?)?;
    match DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => (),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
        Err(e) => return Err(e.into()),
    }
    let dir = trusted_dir(path)?;
    ensure!(
        dir.metadata()?.mode() & 0o7777 == 0o700,
        "unsafe quarantine permissions"
    );
    Ok(dir)
}

// A user decides how often and how much to copy. Leave room for the rest of
// the system instead of filling /var. Returns whether `size` more bytes fit.
fn has_room(dir: &File, size: u64) -> Result<bool> {
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatvfs(dir.as_raw_fd(), &mut s) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok((s.f_bavail * s.f_frsize).saturating_sub(size) >= s.f_blocks * s.f_frsize / 10)
}

fn intervene(
    cfg: &Config,
    f: &FileEvent,
    action: CopyAction,
    user_dirs: bool,
    alert_id: u64,
    vault: &Path,
) -> Result<String> {
    ensure!(unsafe { libc::geteuid() } == 0, "root required");
    let source = f
        .closed_file
        .as_deref()
        .context("missing kernel file reference")?;
    let before = source.metadata()?;
    // Remote servers and userspace filesystems can change directory
    // entries independently of the local directory permissions.
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatfs(source.as_raw_fd(), &mut stat) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    ensure!(
        matches!(
            stat.f_type,
            libc::EXT4_SUPER_MAGIC | libc::XFS_SUPER_MAGIC | libc::TMPFS_MAGIC
        ),
        "unsupported copy filesystem"
    );
    let (parent, users) = pin_dir(
        f.path.parent().context("copy parent")?,
        user_dirs.then_some(before.uid()),
    )?;
    ensure!(
        parent.metadata()?.dev() == before.dev() && !f.path.starts_with(vault),
        "mount or vault target"
    );
    outside(cfg, &f.path)?;
    check_name(&parent, f, &before)?;
    let name = CString::new(f.path.file_name().context("copy name")?.as_bytes())?;
    let note = match action {
        CopyAction::Report => bail!("report only"),
        CopyAction::Delete => DELETED.to_owned(),
        CopyAction::Quarantine => {
            outside(cfg, vault)?;
            let dir = vault_dir(vault)?;
            ensure!(
                !users || has_room(&dir, before.len())?,
                "quarantine volume is running full"
            );
            let now = chrono::Utc::now();
            let id = format!("{alert_id}-{}", now.timestamp_nanos_opt().context("clock")?);
            let entry = vault.join(&id);
            outside(cfg, &entry)?;
            DirBuilder::new().mode(0o700).create(&entry)?;
            let record = Record {
                original: f.path.clone(),
                uid: before.uid(),
                gid: before.gid(),
                mode: before.mode() & 0o7777,
                mtime: before.mtime(),
                mtime_nsec: before.mtime_nsec(),
                quarantined_at: now,
                alert_id,
                size: before.len(),
            };
            let create = |file| {
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(entry.join(file))
            };
            // Also works across filesystems. No deletion until both files and
            // the directory entries are durable. A partial entry without
            // metadata cannot be restored.
            let mut payload = create("data")?;
            // Bounded: somebody may still be appending.
            ensure!(
                io::copy(&mut source.take(record.size + 1), &mut payload)? == record.size,
                "size changed"
            );
            payload.sync_all()?;
            let mut metadata = create("record.json")?;
            metadata.write_all(&serde_json::to_vec_pretty(&record)?)?;
            metadata.sync_all()?;
            File::open(&entry)?.sync_all()?;
            dir.sync_all()?;
            format!("{QUARANTINED} (deelpe restore {id})")
        }
    };
    // No fallible work after the single commit point.
    outside(cfg, &f.path)?;
    check_name(&parent, f, &before)?;
    if unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), 0) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(note)
}

pub fn restore(id: &str) -> Result<()> {
    let cfg = Config::load(Path::new("/etc/deelpe/config.json"))?;
    restore_from(&cfg, Path::new(VAULT), id)
}

fn restore_from(cfg: &Config, vault: &Path, id: &str) -> Result<()> {
    ensure!(unsafe { libc::geteuid() } == 0, "root required");
    let (record, _) = dashboard::inspect(vault, id)?;
    restore_record(cfg, &vault.join(id), &record)
}

fn restore_record(cfg: &Config, entry: &Path, record: &Record) -> Result<()> {
    outside(cfg, entry)?;
    let path = &record.original;
    let dir = path.parent().context("original directory")?;
    // An administrator asked for this one file, so no rule setting here. The
    // pinned directory still has to be root's or the file owner's.
    let (parent, _) = pin_dir(dir, Some(record.uid))?;
    outside(cfg, path)?;
    let name = CString::new(path.file_name().context("original name")?.as_bytes())?;
    let mut data = File::open(entry.join("data"))?;
    // Populate an unnamed inode on the destination filesystem. linkat
    // publishes it only when complete and never replaces an existing name.
    let mut tmp = OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_TMPFILE)
        .mode(0o600)
        // The pinned directory, not the path: that may lead elsewhere by now.
        .open(format!("/proc/self/fd/{}", parent.as_raw_fd()))
        .context("restore needs O_TMPFILE")?;
    ensure!(
        io::copy(&mut data, &mut tmp)? == record.size,
        "incomplete quarantine payload"
    );
    if unsafe { libc::fchown(tmp.as_raw_fd(), record.uid, record.gid) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    tmp.set_permissions(Permissions::from_mode(record.mode & 0o777))?;
    let times = [
        libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_OMIT,
        },
        libc::timespec {
            tv_sec: record.mtime,
            tv_nsec: record.mtime_nsec,
        },
    ];
    if unsafe { libc::futimens(tmp.as_raw_fd(), times.as_ptr()) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    tmp.sync_all()?;
    outside(cfg, path)?;
    if unsafe {
        libc::linkat(
            tmp.as_raw_fd(),
            c"".as_ptr(),
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::AT_EMPTY_PATH,
        )
    } != 0
    {
        return Err(io::Error::last_os_error().into());
    }
    println!("Restored {}. Quarantine entry retained.", path.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use deelpe_core::{event::ProcessRef, identity::ProcessIdentity};
    use std::os::unix::fs::symlink;

    pub(super) fn observed(path: &Path) -> FileEvent {
        let file = File::open(path).unwrap();
        let m = file.metadata().unwrap();
        FileEvent {
            at: chrono::Utc::now(),
            path: path.into(),
            process: ProcessRef {
                pid: 42,
                ppid: None,
                responsible: None,
                path: "/usr/bin/cp".into(),
                identity: ProcessIdentity::Unknown {
                    path: "/usr/bin/cp".into(),
                },
            },
            action: FileAction::Write,
            target: None,
            argv: None,
            inode: Some((m.dev(), m.ino())),
            nlink: Some(m.nlink() as u32),
            closed_file: Some(file.into()),
            moved: None,
        }
    }

    #[test]
    fn aliases_and_replacements_fail_validation() {
        let dir = tempfile::tempdir().unwrap();
        let original = dir.path().join("original");
        let copy = dir.path().join("copy");
        fs::write(&original, b"private").unwrap();
        fs::write(&copy, b"first").unwrap();
        let f = observed(&copy);
        let before = f.closed_file.as_ref().unwrap().metadata().unwrap();
        let parent = File::open(dir.path()).unwrap();
        check_name(&parent, &f, &before).unwrap();
        fs::rename(&copy, dir.path().join("other")).unwrap();
        fs::write(&copy, b"replacement").unwrap();
        assert!(check_name(&parent, &f, &before).is_err());
        fs::remove_file(&copy).unwrap();
        symlink(&original, &copy).unwrap();
        assert!(check_name(&parent, &f, &before).is_err());
        fs::remove_file(&copy).unwrap();
        fs::hard_link(&original, &copy).unwrap();
        assert!(check_name(&parent, &observed(&copy), &fs::metadata(&original).unwrap()).is_err());
        let alias = dir.path().join("alias");
        symlink(dir.path(), &alias).unwrap();
        let cfg = Config {
            watched: vec![alias],
            ..Default::default()
        };
        assert!(outside(&cfg, &original).is_err());
        assert_eq!(fs::read(original).unwrap(), b"private");
    }

    #[test]
    fn reject_bind_mounts_in_both_directions() {
        let dev = libc::makedev(8, 1);
        assert!(unique_mount(dev, "1 0 8:1 / /").is_ok());
        assert!(unique_mount(dev, "1 0 8:1 / /\n2 1 8:1 /protected/sub /alias").is_err());
        assert!(unique_mount(dev, "2 1 8:1 /protected/sub /alias").is_err());
        assert!(unique_mount(dev, "").is_err());
    }

    #[test]
    #[ignore = "root in a disposable VM with /dev/shm"]
    fn quarantine_across_devices_and_restore_without_clobber() {
        let dir = tempfile::tempdir_in("/srv").unwrap();
        let other = tempfile::tempdir_in("/dev/shm").unwrap();
        let file = other.path().join("sample");
        let vault = dir.path().join("quarantine");
        fs::write(&file, b"copy").unwrap();
        fs::set_permissions(&file, Permissions::from_mode(0o640)).unwrap();
        let old = fs::metadata(&file).unwrap();
        assert_ne!(old.dev(), fs::metadata(dir.path()).unwrap().dev());
        let cfg = Config::default();
        let f = observed(&file);
        intervene(&cfg, &f, CopyAction::Quarantine, false, 9, &vault).unwrap();
        assert!(!file.exists());
        assert_eq!(fs::metadata(&vault).unwrap().mode() & 0o777, 0o700);
        let entry = fs::read_dir(&vault).unwrap().next().unwrap().unwrap();
        let id = entry.file_name().into_string().unwrap();
        let r: Record =
            serde_json::from_slice(&fs::read(entry.path().join("record.json")).unwrap()).unwrap();
        assert_eq!((r.alert_id, r.original), (9, file.clone()));
        restore_from(&cfg, &vault, &id).unwrap();
        let m = fs::metadata(&file).unwrap();
        assert_eq!(
            (m.uid(), m.gid(), m.mode(), m.mtime()),
            (old.uid(), old.gid(), old.mode(), old.mtime())
        );
        assert_eq!(fs::read(&file).unwrap(), b"copy");
        fs::write(&file, b"new").unwrap();
        assert!(restore_from(&cfg, &vault, &id).is_err());
        assert_eq!(fs::read(&file).unwrap(), b"new");
    }

    #[test]
    #[ignore = "root in a disposable VM"]
    fn protected_unsafe_and_failed_quarantine_never_remove() {
        let dir = tempfile::tempdir_in("/srv").unwrap();
        let file = dir.path().join("sample");
        fs::write(&file, b"keep").unwrap();
        let f = observed(&file);
        let protected = Config {
            watched: vec![dir.path().into()],
            ..Default::default()
        };
        assert!(intervene(
            &protected,
            &f,
            CopyAction::Delete,
            false,
            1,
            Path::new(VAULT)
        )
        .is_err());
        let vault = dir.path().join("bad");
        fs::write(&vault, b"unusable").unwrap();
        assert!(intervene(
            &Config::default(),
            &f,
            CopyAction::Quarantine,
            false,
            1,
            &vault
        )
        .is_err());
        fs::set_permissions(dir.path(), Permissions::from_mode(0o777)).unwrap();
        assert!(intervene(&Config::default(), &f, CopyAction::Delete, false, 1, &vault).is_err());
        assert_eq!(fs::read(file).unwrap(), b"keep");
    }

    const ALICE: u32 = 4711;

    fn give(path: &Path, uid: u32) {
        std::os::unix::fs::chown(path, Some(uid), Some(uid)).unwrap();
    }

    // /srv/<tmp>/alice/docs/sample, everything from `alice` down hers.
    fn home() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let dir = tempfile::tempdir_in("/srv").unwrap();
        fs::set_permissions(dir.path(), Permissions::from_mode(0o755)).unwrap();
        let docs = dir.path().join("alice/docs");
        fs::create_dir_all(&docs).unwrap();
        let file = docs.join("sample");
        fs::write(&file, b"copy").unwrap();
        for p in [docs.parent().unwrap(), &docs, &file] {
            give(p, ALICE);
        }
        // Group-writable, as a umask of 002 leaves it.
        fs::set_permissions(&docs, Permissions::from_mode(0o775)).unwrap();
        (dir, docs, file)
    }

    #[test]
    #[ignore = "root in a disposable VM"]
    fn user_directory_needs_the_setting_and_one_owner() {
        let (dir, docs, file) = home();
        let vault = dir.path().join("quarantine");
        let cfg = Config::default();
        let act = |on, action| intervene(&cfg, &observed(&file), action, on, 7, &vault);
        assert!(act(false, CopyAction::Delete).is_err(), "not asked for");
        give(&file, 0);
        assert!(act(true, CopyAction::Delete).is_err(), "root's file");
        give(&file, ALICE);
        give(&docs, ALICE + 1);
        assert!(act(true, CopyAction::Delete).is_err(), "someone else's");
        give(&docs, 0);
        assert!(act(true, CopyAction::Delete).is_err(), "root's below hers");
        give(&docs, ALICE);
        assert_eq!(fs::read(&file).unwrap(), b"copy");
        assert!(act(true, CopyAction::Quarantine).is_ok());
        assert!(!file.exists());

        let id = fs::read_dir(&vault).unwrap().next().unwrap().unwrap();
        let id = id.file_name().into_string().unwrap();
        restore_from(&cfg, &vault, &id).unwrap();
        let m = fs::metadata(&file).unwrap();
        assert_eq!((m.uid(), m.gid(), m.nlink()), (ALICE, ALICE, 1));
        assert_eq!(fs::read(&file).unwrap(), b"copy");
        assert!(act(true, CopyAction::Delete).is_ok());
        assert!(!file.exists());
    }

    #[test]
    #[ignore = "root in a disposable VM"]
    fn restore_does_not_follow_the_user_elsewhere() {
        let (dir, docs, file) = home();
        let vault = dir.path().join("quarantine");
        let cfg = Config::default();
        intervene(
            &cfg,
            &observed(&file),
            CopyAction::Quarantine,
            true,
            7,
            &vault,
        )
        .unwrap();
        let id = fs::read_dir(&vault).unwrap().next().unwrap().unwrap();
        let id = id.file_name().into_string().unwrap();
        let root = dir.path().join("root");
        fs::create_dir(&root).unwrap();
        fs::rename(&docs, docs.with_extension("old")).unwrap();
        symlink(&root, &docs).unwrap();
        assert!(restore_from(&cfg, &vault, &id).is_err(), "symlink");
        fs::remove_file(&docs).unwrap();
        fs::create_dir(&docs).unwrap();
        assert!(restore_from(&cfg, &vault, &id).is_err(), "root's directory");
        give(&docs, ALICE);
        symlink(root.join("sample"), &file).unwrap();
        assert!(restore_from(&cfg, &vault, &id).is_err(), "symlink as name");
        assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
        fs::remove_file(&file).unwrap();
        restore_from(&cfg, &vault, &id).unwrap();
        assert_eq!(fs::read(&file).unwrap(), b"copy");
    }

    // The race the pin is for: after the walk the path leads elsewhere.
    #[test]
    #[ignore = "root in a disposable VM"]
    fn a_pinned_directory_stays_the_one_that_was_checked() {
        let (dir, docs, file) = home();
        let f = observed(&file);
        let before = f.closed_file.as_ref().unwrap().metadata().unwrap();
        let (pin, users) = pin_dir(&docs, Some(ALICE)).unwrap();
        assert!(users);
        let root = dir.path().join("root");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("sample"), b"root's").unwrap();
        fs::rename(&docs, docs.with_extension("old")).unwrap();
        symlink(&root, &docs).unwrap();
        check_name(&pin, &f, &before).unwrap();
        assert!(pin_dir(&docs, Some(ALICE)).is_err());
        fs::rename(
            docs.with_extension("old").join("sample"),
            dir.path().join("x"),
        )
        .unwrap();
        assert!(check_name(&pin, &f, &before).is_err());
    }

    #[test]
    #[ignore = "root in a disposable VM"]
    fn no_mount_below_a_user_directory_and_no_full_vault() {
        let (_dir, docs, _) = home();
        let target = CString::new(docs.as_os_str().as_bytes()).unwrap();
        let fs_type = c"tmpfs".as_ptr();
        let opts = c"uid=4711,size=1m".as_ptr().cast();
        assert_eq!(
            unsafe { libc::mount(fs_type, target.as_ptr(), fs_type, 0, opts) },
            0
        );
        let walked = pin_dir(&docs, Some(ALICE)).map(|_| ());
        let room = File::open(&docs).map(|d| (has_room(&d, 0), has_room(&d, 1 << 20)));
        assert_eq!(unsafe { libc::umount(target.as_ptr()) }, 0);
        assert!(format!("{:#}", walked.unwrap_err()).contains("mount inside"));
        let (empty, full) = room.unwrap();
        assert!(empty.unwrap() && !full.unwrap());
    }
}
