//! Post-write intervention on Linux. The event holds the original fanotify
//! descriptor. Linux unlinkat still takes a name, so only use directories
//! where an unprivileged process cannot change that name or move an ancestor.
use anyhow::{bail, ensure, Context, Result};
use deelpe_core::{
    config::{Config, CopyAction},
    correlate::Alert,
    event::{Event, FileAction, FileEvent},
    pipeline::Enforcer,
};
use serde::{Deserialize, Serialize};
use std::{
    ffi::CString,
    fs::{self, DirBuilder, File, Metadata, OpenOptions, Permissions},
    io::{self, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        io::AsRawFd,
    },
    path::{Path, PathBuf},
};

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
    fn apply(&self, alert: &Alert) -> Result<String> {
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
        if !policy.exempt_processes.is_empty() {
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
        }
        intervene(self.cfg, f, policy.action, alert.id, Path::new(VAULT))
    }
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
        .chain(cfg.guarded.iter().map(|r| &r.path))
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

fn check_name(f: &FileEvent, before: &Metadata) -> Result<()> {
    let m = fs::symlink_metadata(&f.path)?;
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

fn intervene(
    cfg: &Config,
    f: &FileEvent,
    action: CopyAction,
    alert_id: u64,
    vault: &Path,
) -> Result<String> {
    ensure!(unsafe { libc::geteuid() } == 0, "root required");
    let mut source = f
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
    let parent = trusted_dir(f.path.parent().context("copy parent")?)?;
    ensure!(
        parent.metadata()?.dev() == before.dev() && !f.path.starts_with(vault),
        "mount or vault target"
    );
    outside(cfg, &f.path)?;
    check_name(f, &before)?;
    let name = CString::new(f.path.file_name().context("copy name")?.as_bytes())?;
    let note = match action {
        CopyAction::Report => bail!("report only"),
        CopyAction::Delete => "copy deleted".to_owned(),
        CopyAction::Quarantine => {
            outside(cfg, vault)?;
            let dir = vault_dir(vault)?;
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
            ensure!(
                io::copy(&mut source, &mut payload)? == record.size,
                "size changed"
            );
            payload.sync_all()?;
            let mut metadata = create("record.json")?;
            metadata.write_all(&serde_json::to_vec_pretty(&record)?)?;
            metadata.sync_all()?;
            File::open(&entry)?.sync_all()?;
            dir.sync_all()?;
            format!("copy quarantined (deelpe restore {id})")
        }
    };
    // No fallible work after the single commit point.
    outside(cfg, &f.path)?;
    check_name(f, &before)?;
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
    ensure!(
        !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit() || b == b'-'),
        "invalid quarantine id"
    );
    let entry = vault.join(id);
    outside(cfg, &entry)?;
    trusted_dir(&entry)?;
    let record: Record = serde_json::from_slice(&fs::read(entry.join("record.json"))?)?;
    let path = &record.original;
    let dir = path.parent().context("original directory")?;
    let parent = trusted_dir(dir)?;
    outside(cfg, path)?;
    let name = CString::new(path.file_name().context("original name")?.as_bytes())?;
    let mut data = File::open(entry.join("data"))?;
    // Populate an unnamed inode on the destination filesystem. linkat
    // publishes it only when complete and never replaces an existing name.
    let mut tmp = OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_TMPFILE)
        .mode(0o600)
        .open(dir)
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

    fn observed(path: &Path) -> FileEvent {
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
        check_name(&f, &before).unwrap();
        fs::rename(&copy, dir.path().join("other")).unwrap();
        fs::write(&copy, b"replacement").unwrap();
        assert!(check_name(&f, &before).is_err());
        fs::remove_file(&copy).unwrap();
        symlink(&original, &copy).unwrap();
        assert!(check_name(&f, &before).is_err());
        fs::remove_file(&copy).unwrap();
        fs::hard_link(&original, &copy).unwrap();
        assert!(check_name(&observed(&copy), &fs::metadata(&original).unwrap()).is_err());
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
        intervene(&cfg, &f, CopyAction::Quarantine, 9, &vault).unwrap();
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
        assert!(intervene(&protected, &f, CopyAction::Delete, 1, Path::new(VAULT)).is_err());
        let vault = dir.path().join("bad");
        fs::write(&vault, b"unusable").unwrap();
        assert!(intervene(&Config::default(), &f, CopyAction::Quarantine, 1, &vault).is_err());
        fs::set_permissions(dir.path(), Permissions::from_mode(0o777)).unwrap();
        assert!(intervene(&Config::default(), &f, CopyAction::Delete, 1, &vault).is_err());
        assert_eq!(fs::read(file).unwrap(), b"keep");
    }
}
