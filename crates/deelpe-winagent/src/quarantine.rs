//! Windows workstation quarantine. The server only sees inventory. The
//! restore path and access list always come from a local, private record.
mod ntfs;

use anyhow::{ensure, Context, Result};
use chrono::{DateTime, Utc};
use deelpe_core::{
    config::{Config, CopyAction},
    correlate::Alert,
    event::{FileAction, FileEvent},
    quarantine::{windows_path, Action, Command, Entry, Inventory, Outcome, Sync, BATCH, PAGE},
    session::Session,
};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::sync::RwLock;

const ROOT: &str = r"C:\ProgramData\deelpe\quarantine";

#[derive(Serialize, Deserialize)]
struct Record {
    original: String,
    owner: String,
    dacl: String,
    mtime: u64,
    directory: [u32; 3],
    size: u64,
    alert_id: u64,
    quarantined_at: DateTime<Utc>,
}

impl Record {
    fn entry(&self, id: &str, raw: &[u8]) -> Result<Entry> {
        let e = Entry {
            id: id.into(),
            original: self.original.clone(),
            owner_sid: Some(self.owner.clone()),
            uid: 0,
            gid: 0,
            size: self.size,
            alert_id: self.alert_id,
            quarantined_at: self.quarantined_at,
            record_sha256: deelpe_core::net::sha256_hex(raw),
        };
        ensure!(
            e.valid() && e.valid_for("windows_client"),
            "invalid vault record"
        );
        Ok(e)
    }
}

struct Vault {
    root: PathBuf,
    // Deny rename or deletion of the vault and its ancestors while in use.
    dirs: Vec<File>,
}

impl Vault {
    fn open(root: &Path, cfg: &Config, create: bool) -> Result<Self> {
        if create && !root.try_exists()? {
            let chain = ntfs::directories(root.parent().context("vault parent")?)?;
            ensure!(!cfg.is_watched(root), "vault is protected");
            ntfs::outside(chain.last().unwrap(), root.parent().unwrap(), cfg)?;
            if let Err(e) = ntfs::create_vault(root) {
                if !root.try_exists()? {
                    return Err(e);
                }
            }
        }
        let dirs = ntfs::directories(root)?;
        let dir = dirs.last().context("vault")?;
        ntfs::private(dir)?;
        ntfs::outside(dir, root, cfg)?;
        Ok(Self {
            root: root.into(),
            dirs,
        })
    }

    fn checked(&self, cfg: &Config) -> Result<()> {
        ntfs::outside(self.dirs.last().unwrap(), &self.root, cfg)?;
        ensure!(
            !cfg.watched.iter().any(|p| deelpe_core::path::under(
                &p.to_string_lossy(),
                &self.root.to_string_lossy()
            )),
            "protected folder in vault"
        );
        Ok(())
    }

    fn files(&self, id: &str) -> Result<(PathBuf, PathBuf)> {
        ensure!(
            id.len() <= 41
                && id.split_once('-').is_some_and(|(a, b)| !a.is_empty()
                    && !b.is_empty()
                    && a.bytes().chain(b.bytes()).all(|n| n.is_ascii_digit())),
            "invalid entry id"
        );
        Ok((
            self.root.join(format!("{id}.json")),
            self.root.join(format!("{id}.data")),
        ))
    }

    fn read(&self, id: &str, remove: bool) -> Result<(Entry, Record, File, File)> {
        let (meta, payload) = self.files(id)?;
        let mut file = ntfs::open_private(&meta, remove)?;
        let raw = read_small(&mut file)?;
        let record: Record = serde_json::from_slice(&raw)?;
        let entry = record.entry(id, &raw)?;
        let data = ntfs::open_private(&payload, remove)?;
        ensure!(data.metadata()?.len() == record.size, "incomplete payload");
        Ok((entry, record, file, data))
    }

    fn inventory(&self, after: String) -> Result<Inventory> {
        let mut page = Inventory {
            after,
            ..Default::default()
        };
        let mut names = std::collections::BTreeSet::new();
        for item in fs::read_dir(&self.root)? {
            let name = item?.file_name();
            let Some(id) = name.to_str().and_then(|s| s.strip_suffix(".json")) else {
                continue;
            };
            if self.files(id).is_err() || id <= page.after.as_str() {
                continue;
            }
            names.insert(id.to_owned());
            if names.len() > PAGE {
                names.pop_last();
                page.through = names.last().cloned();
            }
        }
        for id in names {
            match self.read(&id, false) {
                Ok((entry, ..)) => page.entries.push(entry),
                Err(e) => tracing::warn!("quarantine: skipped {id} ({e:#})"),
            }
        }
        Ok(page)
    }
}

fn read_small(f: &mut File) -> Result<Vec<u8>> {
    ensure!(f.metadata()?.len() <= 1024 * 1024, "oversized metadata");
    let mut raw = Vec::new();
    f.read_to_end(&mut raw)?;
    Ok(raw)
}

fn write_new(path: &Path, raw: &[u8]) -> Result<()> {
    let mut file = ntfs::create(path)?;
    file.write_all(raw)?;
    file.sync_all()?;
    Ok(())
}

/// `content`: a content rule wants the copy gone, whatever the folder's rule
/// says about copies.
fn eligible(cfg: &Config, alert: &Alert, path: &Path, content: bool) -> Result<()> {
    ensure!(
        content
            || alert.files.first().is_some_and(|p| {
                p.file_name()
                    .zip(path.file_name())
                    .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
                    && cfg.strict_for(p).is_some_and(|s| {
                        s.enforce && s.windows_copy == Some(CopyAction::Quarantine)
                    })
            }),
        "ambiguous copy source or changed policy"
    );
    ensure!(!cfg.is_watched(path), "protected target");
    Ok(())
}

pub fn capture(
    event: &FileEvent,
    alert: &Alert,
    live: &RwLock<Config>,
    content: bool,
) -> Result<String> {
    ensure!(event.action == FileAction::Write, "requires write event");
    let pin = event.closed_file.as_deref().context("missing handle")?;
    let original = event.path.to_str().context("invalid name")?;
    ensure!(
        windows_path(original) && !deelpe_core::path::under(original, ROOT),
        "unsafe destination"
    );
    let mut file = ntfs::reopen(pin)?;
    let cfg = live.blocking_read().clone();
    eligible(&cfg, alert, &event.path, content)?;
    capture_to(
        &mut file,
        &event.path,
        alert.id,
        Path::new(ROOT),
        &cfg,
        || {
            let current = live.blocking_read();
            eligible(&current, alert, &event.path, content)?;
            Ok(current)
        },
    )
}

fn capture_to<'a>(
    file: &mut File,
    path: &Path,
    alert_id: u64,
    root: &Path,
    cfg: &Config,
    current: impl FnOnce() -> Result<tokio::sync::RwLockReadGuard<'a, Config>>,
) -> Result<String> {
    let parents = ntfs::directories(path.parent().context("no parent")?)?;
    ntfs::regular(file, path)?;
    ntfs::outside(file, path, cfg)?;
    let vault = Vault::open(root, cfg, true)?;
    vault.checked(cfg)?;
    let (owner, dacl, mtime) = ntfs::metadata(file)?;
    let record = Record {
        original: path.to_str().context("invalid path")?.to_owned(),
        directory: ntfs::identity(parents.last().unwrap())?,
        owner,
        dacl,
        mtime,
        size: file.metadata()?.len(),
        alert_id,
        quarantined_at: Utc::now(),
    };
    let id = format!(
        "{alert_id}-{}",
        record
            .quarantined_at
            .timestamp_nanos_opt()
            .context("clock")?
    );
    let raw = serde_json::to_vec(&record)?;
    record.entry(&id, &raw)?;
    let (meta, payload) = vault.files(&id)?;
    let mut data = ntfs::create(&payload)?;
    let mut metadata = ntfs::create(&meta)?;
    // The record and payload remain exclusively open until the final
    // disposition succeeds. Never fall back to deleting by name.
    let result = (|| -> Result<()> {
        ensure!(io::copy(file, &mut data)? == record.size, "copy changed");
        data.sync_all()?;
        metadata.write_all(&raw)?;
        metadata.sync_all()?;
        let cfg = current()?;
        vault.checked(&cfg)?;
        ntfs::regular(file, path)?;
        ntfs::outside(file, path, &cfg)?;
        ntfs::dispose(file)
    })();
    if let Err(e) = result {
        let _ = ntfs::dispose(&metadata);
        let _ = ntfs::dispose(&data);
        return Err(e);
    }
    Ok(format!("copy quarantined ({id})"))
}

fn perform(vault: &Vault, cfg: &Config, cmd: &Command) -> Result<String> {
    vault.checked(cfg)?;
    let (entry, r, meta, mut data) = vault.read(&cmd.entry_id, cmd.action == Action::Delete)?;
    ensure!(
        entry.record_sha256 == cmd.record_sha256,
        "quarantine record changed"
    );
    if cmd.action == Action::Delete {
        ntfs::dispose(&data)?;
        return Ok(match ntfs::dispose(&meta) {
            Ok(()) => "Quarantine copy deleted.".into(),
            Err(e) => format!("Copy deleted. Check residual metadata ({e:#})."),
        });
    }
    let path = Path::new(&r.original);
    ensure!(
        !cfg.is_watched(path)
            && !deelpe_core::path::under(&r.original, &vault.root.to_string_lossy()),
        "protected restore path"
    );
    let dir = path.parent().context("missing directory")?;
    let parents = ntfs::directories(dir)?;
    let parent = parents.last().unwrap();
    ensure!(
        ntfs::identity(parent)? == r.directory,
        "original directory replaced"
    );
    ntfs::outside(parent, dir, cfg)?;
    let mut out = ntfs::create(path).context("restore requires an unused name")?;
    let result = (|| -> Result<()> {
        ntfs::outside(&out, path, cfg)?;
        ensure!(
            io::copy(&mut data, &mut out)? == r.size,
            "incomplete payload"
        );
        out.sync_all()?;
        ntfs::regular(&out, path)?;
        ntfs::apply_metadata(&out, &r)
    })();
    if let Err(e) = result {
        ntfs::dispose(&out).context("check incomplete restored file")?;
        return Err(e);
    }
    Ok("Restored. Quarantine copy retained.".into())
}

// A durable reservation prevents a lost acknowledgement or a service
// restart from running the same restore twice.
fn execute(vault: &Vault, cfg: &Config, cmd: &Command) -> Result<(Outcome, PathBuf)> {
    ensure!(
        cmd.id.len() == 36 && cmd.id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-'),
        "invalid command id"
    );
    vault.checked(cfg)?;
    let receipt = vault.root.join(format!("command-{}", cmd.id));
    if receipt.try_exists()? {
        let mut f = ntfs::open_private(&receipt, false)?;
        let saved: Outcome = serde_json::from_slice(&read_small(&mut f)?)?;
        ensure!(saved.command == *cmd, "command id reused");
        return Ok((saved, receipt));
    }
    let mut outcome = Outcome {
        command: cmd.clone(),
        success: false,
        message: "Interrupted. Check the agent before retrying.".into(),
    };
    write_new(&receipt, &serde_json::to_vec(&outcome)?)?;
    match perform(vault, cfg, cmd) {
        Ok(message) => {
            outcome.success = true;
            outcome.message = message;
        }
        Err(e) => outcome.message = format!("{e:#}"),
    }
    let tmp = receipt.with_extension("tmp");
    write_new(&tmp, &serde_json::to_vec(&outcome)?)?;
    fs::rename(tmp, &receipt)?;
    Ok((outcome, receipt))
}

pub async fn exchange(
    session: &Session,
    policy: Arc<RwLock<Config>>,
    cursor: &mut String,
) -> Result<()> {
    let root = Path::new(ROOT);
    let cfg = policy.read().await.clone();
    let after = cursor.clone();
    let page = tokio::task::spawn_blocking(move || {
        if !root.try_exists()? {
            return Ok(Inventory::default());
        }
        Vault::open(root, &cfg, false)?.inventory(after)
    })
    .await??;
    let next = page.through.clone().unwrap_or_default();
    let Some(reply) = session
        .quarantine(&Sync {
            inventory: Some(page),
            ..Default::default()
        })
        .await?
    else {
        return Ok(());
    };
    *cursor = next;
    if reply.commands.is_empty() {
        return Ok(());
    }
    ensure!(reply.commands.len() <= BATCH, "too many commands");
    let cfg = policy.read().await.clone();
    let (results, receipts) = tokio::task::spawn_blocking(move || {
        let mut receipts = Vec::new();
        let results = reply
            .commands
            .into_iter()
            .map(|command| {
                match Vault::open(root, &cfg, false)
                    .and_then(|vault| execute(&vault, &cfg, &command))
                {
                    Ok((outcome, path)) => {
                        receipts.push(path);
                        outcome
                    }
                    Err(e) => Outcome {
                        command,
                        success: false,
                        message: format!("Check the agent. {e:#}"),
                    },
                }
            })
            .collect();
        (results, receipts)
    })
    .await?;
    if session
        .quarantine(&Sync {
            inventory: None,
            results,
        })
        .await?
        .is_some()
    {
        let cfg = policy.read().await.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            let vault = Vault::open(root, &cfg, false)?;
            vault.checked(&cfg)?;
            for path in receipts {
                let f = ntfs::open_private(&path, true)?;
                ntfs::dispose(&f)?;
            }
            Ok(())
        })
        .await??;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::fs::OpenOptionsExt;
    use windows::Win32::Storage::FileSystem::FILE_READ_ATTRIBUTES;

    #[test]
    fn ntfs_capture_restore_replay_and_permanent_removal() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("deelpe-vault-test-{}", std::process::id()));
        fs::create_dir(&dir)?;
        // Windows may return an 8.3 alias for TEMP.
        let absolute = fs::canonicalize(&dir)?;
        let text = absolute.to_str().context("test directory name")?;
        let result = exercise(Path::new(text.strip_prefix(r"\\?\").unwrap_or(text)));
        fs::remove_dir_all(dir)?;
        result
    }

    fn exercise(dir: &Path) -> Result<()> {
        let path = dir.join("sample.txt");
        let root = dir.join("quarantine");
        fs::write(&path, b"sample")?;
        let cfg = Config::default();
        let live = RwLock::new(cfg.clone());
        let pin = OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES.0)
            .open(&path)?;
        let link = dir.join("link.txt");
        fs::hard_link(&path, &link)?;
        assert!(ntfs::regular(&pin, &path).is_err());
        fs::remove_file(link)?;
        let mut src = ntfs::reopen(&pin)?;
        let protected = Config {
            watched: vec![dir.into()],
            ..Default::default()
        };
        assert!(ntfs::outside(&src, &path, &protected).is_err());
        capture_to(
            &mut src,
            &path,
            42,
            &root,
            &cfg,
            || Ok(live.blocking_read()),
        )?;
        drop(src);
        drop(pin);
        assert!(!path.try_exists()?);
        let vault = Vault::open(&root, &cfg, false)?;
        let entry = vault.inventory(String::new())?.entries.pop().unwrap();
        assert_eq!(entry.alert_id, 42);
        let mut cmd = Command {
            id: "1".repeat(36),
            action: Action::Restore,
            entry_id: entry.id,
            record_sha256: entry.record_sha256,
        };
        assert!(perform(&vault, &protected, &cmd).is_err());
        assert!(execute(&vault, &cfg, &cmd)?.0.success);
        assert_eq!(fs::read(&path)?, b"sample");
        assert!(perform(&vault, &cfg, &cmd).is_err());
        fs::remove_file(&path)?;
        assert!(execute(&vault, &cfg, &cmd)?.0.success);
        assert!(!path.try_exists()?);
        fs::write(&path, b"replacement")?;
        cmd.id = "2".repeat(36);
        cmd.action = Action::Delete;
        let mut stale = cmd.clone();
        stale.record_sha256 = "f".repeat(64);
        assert!(perform(&vault, &cfg, &stale).is_err());
        assert!(execute(&vault, &cfg, &cmd)?.0.success);
        assert!(execute(&vault, &cfg, &cmd)?.0.success);
        assert!(vault.inventory(String::new())?.entries.is_empty());
        assert_eq!(fs::read(&path)?, b"replacement");
        Ok(())
    }
}
