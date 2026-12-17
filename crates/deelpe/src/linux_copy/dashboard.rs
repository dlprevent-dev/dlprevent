//! Root-owned local inventory. Central commands name an entry and the
//! digest of its metadata, never a filesystem path.
use super::*;
use deelpe_core::{
    net::sha256_hex,
    quarantine::{Action, Command, Entry, Inventory, Outcome, Sync, BATCH, PAGE},
    session::Session,
};

fn valid_id(id: &str) -> bool {
    id.len() <= 41
        && id.split_once('-').is_some_and(|(a, b)| {
            !a.is_empty() && !b.is_empty() && a.bytes().chain(b.bytes()).all(|n| n.is_ascii_digit())
        })
}

fn private_dir(path: &Path) -> Result<File> {
    let dir = trusted_dir(path)?;
    ensure!(
        dir.metadata()?.mode() & 0o7777 == 0o700,
        "unsafe vault permissions"
    );
    Ok(dir)
}

fn private_file(path: &Path, device: u64) -> Result<Metadata> {
    let m = fs::symlink_metadata(path)?;
    ensure!(
        m.is_file()
            && m.uid() == 0
            && m.nlink() == 1
            && m.dev() == device
            && m.mode() & 0o7777 == 0o600,
        "unsafe quarantine file"
    );
    Ok(m)
}

pub(super) fn inspect(vault: &Path, id: &str) -> Result<(Record, Entry)> {
    ensure!(valid_id(id), "invalid quarantine id");
    let path = vault.join(id);
    let dev = private_dir(&path)?.metadata()?.dev();
    ensure!(
        fs::metadata(vault)?.mode() & 0o7777 == 0o700,
        "unsafe vault permissions"
    );
    let meta = path.join("record.json");
    ensure!(private_file(&meta, dev)?.len() <= 32768, "oversized record");
    let raw = fs::read(meta)?;
    let record: Record = serde_json::from_slice(&raw)?;
    ensure!(
        private_file(&path.join("data"), dev)?.len() == record.size,
        "incomplete payload"
    );
    let info = Entry {
        id: id.into(),
        original: record.original.to_str().context("invalid path")?.into(),
        owner_sid: None,
        uid: record.uid,
        gid: record.gid,
        size: record.size,
        alert_id: record.alert_id,
        quarantined_at: record.quarantined_at,
        record_sha256: sha256_hex(&raw),
    };
    ensure!(info.valid(), "record does not match quarantine id");
    Ok((record, info))
}

fn inventory(vault: &Path, after: String) -> Result<Inventory> {
    let mut page = Inventory {
        after,
        ..Default::default()
    };
    if !vault.try_exists()? {
        return Ok(page);
    }
    private_dir(vault)?;
    let mut names = std::collections::BTreeSet::new();
    for item in fs::read_dir(vault)? {
        let Ok(id) = item?.file_name().into_string() else {
            continue;
        };
        if !valid_id(&id) || id <= page.after {
            continue;
        }
        names.insert(id);
        if names.len() > PAGE {
            names.pop_last();
            page.through = names.last().cloned();
        }
    }
    for id in names {
        match inspect(vault, &id) {
            Ok((_, info)) => page.entries.push(info),
            Err(e) => tracing::warn!("quarantine: skipped {id}: {e:#}"),
        }
    }
    Ok(page)
}

fn perform(cfg: &Config, vault: &Path, cmd: &Command) -> Result<String> {
    let (record, info) = inspect(vault, &cmd.entry_id)?;
    ensure!(
        info.record_sha256 == cmd.record_sha256,
        "quarantine record changed"
    );
    let dir = vault.join(&cmd.entry_id);
    match cmd.action {
        Action::Restore => {
            restore_record(cfg, &dir, &record)?;
            Ok("Restored. Quarantine copy retained.".into())
        }
        Action::Delete => {
            outside(cfg, &dir)?;
            // No recursive deletion or cleanup outside this validated pair.
            ensure!(
                fs::read_dir(&dir)?.collect::<io::Result<Vec<_>>>()?.len() == 2,
                "unexpected files in entry"
            );
            let data = dir.join("data");
            let meta = dir.join("record.json");
            outside(cfg, &data)?;
            outside(cfg, &meta)?;
            fs::remove_file(data)?;
            match fs::remove_file(meta).and_then(|_| fs::remove_dir(dir)) {
                Ok(()) => Ok("Quarantine copy deleted.".into()),
                Err(e) => Ok(format!(
                    "Copy deleted. Check residual metadata as root ({e})."
                )),
            }
        }
    }
}

// Reserve the command durably BEFORE touching the payload. On a lost reply,
// including across restarts, return the receipt. A crash at the commit point
// calls for operator review, never an automatic second restore.
fn execute(cfg: &Config, vault: &Path, cmd: &Command) -> Result<Outcome> {
    ensure!(unsafe { libc::geteuid() } == 0, "root required");
    ensure!(
        cmd.id.len() == 36 && cmd.id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-'),
        "invalid command id"
    );
    let parent = private_dir(vault)?;
    let receipt = vault.join(format!(".command-{}", cmd.id));
    outside(cfg, &receipt)?;
    let create = |p: &Path| {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(p)
    };
    let mut result = Outcome {
        command: cmd.clone(),
        success: false,
        message: "Command interrupted. Check the agent before retrying.".into(),
    };
    let mut reserved = match create(&receipt) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            private_file(&receipt, parent.metadata()?.dev())?;
            let stored: Outcome = serde_json::from_slice(&fs::read(receipt)?)?;
            ensure!(stored.command == *cmd, "conflicting command id");
            return Ok(stored);
        }
        Err(e) => return Err(e.into()),
    };
    reserved.write_all(&serde_json::to_vec(&result)?)?;
    reserved.sync_all()?;
    parent.sync_all()?;
    match perform(cfg, vault, cmd) {
        Ok(message) => {
            result.success = true;
            result.message = message;
        }
        Err(e) => result.message = format!("{e:#}"),
    }
    let tmp = receipt.with_extension("tmp");
    outside(cfg, &tmp)?;
    let mut file = create(&tmp)?;
    file.write_all(&serde_json::to_vec(&result)?)?;
    file.sync_all()?;
    fs::rename(tmp, receipt)?;
    parent.sync_all()?;
    Ok(result)
}

pub async fn exchange<F: std::future::Future<Output = Config> + Send>(
    session: &Session,
    after: &mut String,
    policy: impl Fn() -> F,
) -> Result<()> {
    let vault = Path::new(VAULT);
    let cursor = after.clone();
    let page = tokio::task::spawn_blocking(move || inventory(vault, cursor)).await??;
    let next = page.through.clone().unwrap_or_default();
    let sync = Sync {
        inventory: Some(page),
        ..Default::default()
    };
    let Some(reply) = session.quarantine(&sync).await? else {
        return Ok(());
    };
    *after = next;
    if reply.commands.is_empty() {
        return Ok(());
    }
    ensure!(reply.commands.len() <= BATCH, "too many commands");
    let cfg = policy().await;
    let (results, receipts) = tokio::task::spawn_blocking(move || {
        let mut receipts = Vec::new();
        let results = reply
            .commands
            .into_iter()
            .map(|command| match execute(&cfg, vault, &command) {
                Ok(outcome) => {
                    receipts.push(vault.join(format!(".command-{}", command.id)));
                    outcome
                }
                Err(e) => Outcome {
                    command,
                    success: false,
                    message: format!("Check the agent. {e:#}"),
                },
            })
            .collect();
        (results, receipts)
    })
    .await?;
    let ack = Sync {
        inventory: None,
        results,
    };
    if session.quarantine(&ack).await?.is_some() {
        let cfg = policy().await;
        for receipt in receipts {
            if outside(&cfg, &receipt).is_ok() && private_dir(vault).is_ok() {
                let _ = fs::remove_file(receipt);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::tests::observed;
    use super::*;

    #[test]
    fn accept_only_local_entry_names() {
        for invalid in [
            "",
            "42",
            "..",
            "42-",
            "1-2-3",
            "/1-2",
            "../1-2",
            "1-2/data",
            ".command-a",
        ] {
            assert!(!valid_id(invalid));
        }
        assert!(valid_id("42-1797360000000000000"));
    }

    #[test]
    #[ignore = "root in a disposable VM"]
    fn dashboard_validates_targets_and_does_not_replay_commands() {
        let dir = tempfile::tempdir_in("/srv").unwrap();
        let dest = dir.path().join("out");
        fs::create_dir(&dest).unwrap();
        let file = dest.join("file");
        fs::write(&file, b"retained").unwrap();
        let vault = dir.path().join("quarantine");
        let cfg = Config::default();
        intervene(
            &cfg,
            &observed(&file),
            CopyAction::Quarantine,
            false,
            42,
            &vault,
        )
        .unwrap();
        let entry = inventory(&vault, String::new())
            .unwrap()
            .entries
            .pop()
            .unwrap();
        let mut cmd = Command {
            id: "a".repeat(36),
            entry_id: entry.id.clone(),
            record_sha256: entry.record_sha256,
            action: Action::Restore,
        };
        let protected = Config {
            watched: vec![dest],
            ..Default::default()
        };
        assert!(perform(&protected, &vault, &cmd).is_err());
        assert!(!file.exists());
        assert!(execute(&cfg, &vault, &cmd).unwrap().success);
        fs::remove_file(&file).unwrap();
        assert!(execute(&cfg, &vault, &cmd).unwrap().success);
        assert!(!file.exists(), "redelivery repeated restore");
        cmd.action = Action::Delete;
        assert!(execute(&cfg, &vault, &cmd).is_err(), "reused command id");
        cmd.id = "b".repeat(36);
        let payload = vault.join(&entry.id).join("data");
        let protected = Config {
            watched: vec![vault.clone()],
            ..Default::default()
        };
        assert!(execute(&protected, &vault, &cmd).is_err());
        let mut stale = cmd.clone();
        stale.record_sha256 = "0".repeat(64);
        assert!(perform(&cfg, &vault, &stale).is_err());
        fs::hard_link(&payload, &file).unwrap();
        assert!(perform(&cfg, &vault, &cmd).is_err());
        fs::remove_file(&payload).unwrap();
        std::os::unix::fs::symlink(&file, &payload).unwrap();
        assert!(perform(&cfg, &vault, &cmd).is_err());
        fs::remove_file(&payload).unwrap();
        fs::rename(&file, &payload).unwrap();
        fs::write(&file, b"independent").unwrap();
        assert!(execute(&cfg, &vault, &cmd).unwrap().success);
        assert!(execute(&cfg, &vault, &cmd).unwrap().success);
        assert_eq!(fs::read(&file).unwrap(), b"independent");
        assert!(inventory(&vault, String::new()).unwrap().entries.is_empty());
    }

    #[test]
    #[ignore = "root in a disposable VM"]
    fn incomplete_entries_cannot_stall_a_scan() {
        let dir = tempfile::tempdir_in("/srv").unwrap();
        let vault = dir.path().join("quarantine");
        vault_dir(&vault).unwrap();
        for n in 100..=100 + PAGE {
            DirBuilder::new()
                .mode(0o700)
                .create(vault.join(format!("1-{n}")))
                .unwrap();
        }
        let first = inventory(&vault, String::new()).unwrap();
        assert!(first.entries.is_empty());
        let second = inventory(&vault, first.through.unwrap()).unwrap();
        assert!(second.through.is_none());
    }
}
