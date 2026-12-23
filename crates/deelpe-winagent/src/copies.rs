//! Content rules for copies out of a protected folder.
//!
//! What the sensor sees decides what can be checked: writes of a process that
//! has read from a protected folder before (`deelpe_sensors::filter`), under
//! the name of the file it read (`Correlator::on_file`). A copy of any other
//! file never reaches the agent.
//!
//! Without a driver the copy exists before anybody can ask. So here the
//! *copy* is checked, off the event thread, and taken away if a rule says so.
//! Where the folder rule already removes the copy, nothing is checked: it goes
//! at once, and a check first would leave it readable for that long.

use deelpe_core::config::CopyAction;
use deelpe_core::content::{strongest, summary, ContentAction, ContentFinding};
use deelpe_core::correlate::Alert;
use deelpe_core::learn::Verdict;
use std::path::Path;

/// What the findings ask of a copy. There is nothing left to refuse, so
/// "block" takes it away again.
fn removal(found: &[ContentFinding]) -> CopyAction {
    match strongest(found) {
        Some(ContentAction::Quarantine) => CopyAction::Quarantine,
        Some(ContentAction::Block) => CopyAction::Delete,
        _ => CopyAction::Report,
    }
}

/// The alert for one checked copy, out of the correlator's for the whole
/// touch. Its own alert per file: that one counts files up under one id, and
/// the next file would overwrite the finding. `None` if no rule wants to be
/// told.
fn alert_for(folder: &Alert, copy: &Path, found: Vec<ContentFinding>) -> Option<Alert> {
    let content: Vec<_> = found
        .into_iter()
        .filter(|f| f.action >= ContentAction::Alert)
        .collect();
    if content.is_empty() {
        return None;
    }
    let source = folder
        .files
        .iter()
        .find(|f| f.file_name() == copy.file_name())
        .or(folder.files.first());
    Some(Alert {
        files: source.into_iter().cloned().collect(),
        via: Some(format!("copied to {}", copy.display())),
        last_at: None,
        // Like a strict folder: never learned, never silenced.
        verdict: Verdict::Denied,
        reason: Some(format!("copy matches {}", summary(&content))),
        content,
        ..folder.clone()
    })
}

/// Reported a moment ago? One copy is many writes, and each of them can lead
/// to a check.
fn already_told<'a>(mut known: impl Iterator<Item = &'a Alert>, a: &Alert) -> bool {
    let rules = |a: &Alert| {
        a.content
            .iter()
            .map(|f| f.rule_id.clone())
            .collect::<Vec<_>>()
    };
    known.any(|k| {
        k.pid == a.pid
            && k.via == a.via
            && rules(k) == rules(a)
            && a.at - k.at < chrono::Duration::minutes(5)
    })
}

#[cfg(windows)]
pub use worker::Checker;

#[cfg(windows)]
mod worker {
    use super::*;
    use crate::client::{file_pending, State};
    use crate::procuser::User;
    use deelpe_core::central::UserRef;
    use deelpe_core::config::Config;
    use deelpe_core::event::FileEvent;
    use deelpe_core::extract::Inspector;
    use std::collections::HashSet;
    use std::fs::File;
    use std::io;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::sync::{Mutex, Notify, RwLock, Semaphore};

    /// Copies waiting for their check. Each holds one open handle.
    const QUEUE: usize = 4_096;

    pub struct Checker {
        pub rules: Arc<RwLock<Arc<Inspector>>>,
        pub cfg: Arc<RwLock<Config>>,
        pub state: Arc<Mutex<State>>,
        pub filed: Arc<Notify>,
        waiting: std::sync::Mutex<HashSet<String>>,
        at_once: Arc<Semaphore>,
    }

    impl Checker {
        pub fn new(
            rules: Arc<RwLock<Arc<Inspector>>>,
            cfg: Arc<RwLock<Config>>,
            state: Arc<Mutex<State>>,
            filed: Arc<Notify>,
        ) -> Arc<Self> {
            Arc::new(Checker {
                rules,
                cfg,
                state,
                filed,
                waiting: Default::default(),
                at_once: Arc::new(Semaphore::new(4)),
            })
        }

        /// Have a copy checked. Returns at once.
        pub fn queue(self: &Arc<Self>, copy: FileEvent, folder: Alert) {
            let key = deelpe_core::path::norm(&copy.path.to_string_lossy());
            {
                let mut w = self.waiting.lock().unwrap_or_else(|e| e.into_inner());
                if w.contains(&key) {
                    return;
                }
                if w.len() >= QUEUE {
                    tracing::warn!(file = %copy.path.display(), "content check: too many copies waiting, this one is not checked");
                    return;
                }
                w.insert(key.clone());
            }
            // Now: a copy tool is gone by the time its copy is read.
            let user = User::of(folder.pid).ok();
            let name = crate::procuser::of(folder.pid);
            let me = self.clone();
            tokio::spawn(async move {
                let _place = me.at_once.clone().acquire_owned().await;
                let worker = me.clone();
                let done = tokio::task::spawn_blocking(move || {
                    worker.check(&copy, folder, user.as_ref(), name);
                });
                if let Err(e) = done.await {
                    tracing::warn!("content check of a copy failed: {e}");
                }
                me.waiting
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&key);
            });
        }

        fn check(
            &self,
            copy: &FileEvent,
            folder: Alert,
            user: Option<&User>,
            name: Option<UserRef>,
        ) {
            let path = &copy.path;
            let (file, still_written) = open(copy, user);
            if file
                .as_ref()
                .is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
            {
                return; // A temporary file, or somebody removed it already.
            }
            let rules = self.rules.blocking_read().clone();
            let mut found = rules.file(path, file);
            // Half a document is unreadable by nature. The next write asks again.
            found.retain(|f| !still_written || f.unscannable.is_none());
            if found.is_empty() {
                return;
            }
            tracing::info!(file = %path.display(), "copy matches {}", summary(&found));
            let action = removal(&found);
            let Some(mut alert) = alert_for(&folder, path, found) else {
                return;
            };
            alert.at = copy.at;
            alert.user = name;
            {
                let mut s = self.state.blocking_lock();
                let told = already_told(s.pending.iter().chain(&s.reported), &alert);
                if action == CopyAction::Report && told {
                    return;
                }
                alert.id = s.corr.take_id();
            }
            let note = match action {
                CopyAction::Report => None,
                CopyAction::Quarantine => Some(
                    crate::quarantine::capture(copy, &alert, &self.cfg, true)
                        .unwrap_or_else(|e| format!("copy left in place ({e:#})")),
                ),
                CopyAction::Delete => {
                    let cfg = self.cfg.blocking_read().clone();
                    let remove = || Ok(crate::client::remove_copy(path, &cfg));
                    // On a share the service is nobody, its user is somebody.
                    Some(match user.filter(|_| on_a_share(path)) {
                        Some(u) => u
                            .lend(remove)
                            .unwrap_or_else(|e| format!("copy NOT deleted ({e})")),
                        None => crate::client::remove_copy(path, &cfg),
                    })
                }
            };
            if let Some(note) = note {
                alert.reason = Some(format!("{} — {note}", alert.reason.unwrap_or_default()));
            }
            tracing::warn!("ALERT #{} {:?}", alert.id, alert.reason);
            file_pending(&mut self.state.blocking_lock(), alert);
            self.filed.notify_one();
        }
    }

    fn on_a_share(path: &Path) -> bool {
        path.to_string_lossy().starts_with(r"\\")
    }

    /// The copy, once its writer has let go of it. `true`: it has not, after
    /// ten seconds, and what is there so far has to do.
    fn open(copy: &FileEvent, user: Option<&User>) -> (io::Result<File>, bool) {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 1;
        // As the user who wrote it. LocalSystem has no rights on a share, and
        // should not log on to any server a user names.
        let with = |f: &dyn Fn() -> io::Result<File>| match user {
            Some(u) => u.lend(f),
            _ if on_a_share(&copy.path) => Err(io::ErrorKind::PermissionDenied.into()),
            _ => f(),
        };
        for _ in 0..40 {
            let file = with(&|| {
                File::options()
                    .read(true)
                    .share_mode(FILE_SHARE_READ)
                    .open(&copy.path)
            });
            // ERROR_SHARING_VIOLATION
            match file {
                Err(e) if e.raw_os_error() == Some(32) => {
                    std::thread::sleep(Duration::from_millis(250));
                }
                other => return (other, false),
            }
        }
        (with(&|| File::open(&copy.path)), true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use deelpe_core::content::{Severity, Unscannable};
    use deelpe_core::identity::ProcessIdentity;

    fn finding(action: ContentAction) -> ContentFinding {
        ContentFinding {
            rule_id: "r1".into(),
            name: "IDs".into(),
            severity: Severity::High,
            action,
            count: 3,
            samples: vec!["35202-*******-1".into()],
            unscannable: None,
        }
    }

    fn folder() -> Alert {
        Alert {
            id: 7,
            at: chrono::Utc::now(),
            pid: 10,
            identity: ProcessIdentity::Unknown {
                path: "explorer.exe".into(),
            },
            files: vec!["/gl/last.txt".into(), "/gl/ids.txt".into()],
            remote: None,
            remote_port: None,
            bytes_out: 0,
            via: Some("2 files copied".into()),
            last_at: Some(chrono::Utc::now()),
            verdict: Verdict::New,
            reason: None,
            volume: None,
            copy_to: Some("/usb".into()),
            sender_read_directly: true,
            upload_url: None,
            content: Vec::new(),
            user: None,
        }
    }

    #[test]
    fn the_strictest_rule_decides_what_happens_to_the_copy() {
        use ContentAction::*;
        assert_eq!(removal(&[]), CopyAction::Report);
        assert_eq!(removal(&[finding(Alert)]), CopyAction::Report);
        assert_eq!(
            removal(&[finding(Alert), finding(Block)]),
            CopyAction::Delete
        );
        assert_eq!(
            removal(&[finding(Quarantine), finding(Block)]),
            CopyAction::Quarantine
        );
    }

    #[test]
    fn a_checked_copy_is_an_alert_of_its_own_with_the_finding() {
        use ContentAction::*;
        let copy = Path::new("/usb/ids.txt");
        assert!(alert_for(&folder(), copy, vec![finding(Monitor)]).is_none());
        let a = alert_for(&folder(), copy, vec![finding(Monitor), finding(Block)]).unwrap();
        assert_eq!(a.content, vec![finding(Block)]);
        assert_eq!(a.files, vec![std::path::PathBuf::from("/gl/ids.txt")]);
        assert_eq!((a.verdict, a.last_at), (Verdict::Denied, None));
        assert_eq!(a.copy_to, folder().copy_to);
        let reason = a.reason.clone().unwrap();
        assert!(
            reason.contains("IDs") && !reason.contains("35202"),
            "{reason}"
        );

        let unread = ContentFinding {
            count: 0,
            samples: vec![],
            unscannable: Some(Unscannable::Encrypted),
            ..finding(Block)
        };
        let b = alert_for(&folder(), copy, vec![unread]).unwrap();
        assert!(b.reason.unwrap().contains("not scannable"));

        // The next write of the same copy is no news, a later copy is.
        assert!(already_told([&a].into_iter(), &a));
        assert!(!already_told([&folder()].into_iter(), &a));
        let mut later = a.clone();
        later.at += chrono::Duration::minutes(6);
        assert!(!already_told([&a].into_iter(), &later));
        let other = alert_for(&folder(), Path::new("/usb/2.txt"), vec![finding(Block)]).unwrap();
        assert!(!already_told([&a].into_iter(), &other));
    }
}
