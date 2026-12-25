//! Content rules for copies out of a protected folder, see
//! `deelpe_core::copies`.
//!
//! What the sensor sees decides what can be checked: writes of a process that
//! has read from a protected folder before (`deelpe_sensors::filter`), under
//! the name of the file it read (`Correlator::on_file`). A copy of any other
//! file never reaches the agent.
//!
//! Where the folder rule already removes the copy, nothing is checked: it goes
//! at once, and a check first would leave it readable for that long.

use crate::client::{file_pending, State};
use crate::procuser::User;
use deelpe_core::central::UserRef;
use deelpe_core::config::Config;
use deelpe_core::content::summary;
use deelpe_core::copies::{alert_for, already_told, to_quarantine};
use deelpe_core::correlate::Alert;
use deelpe_core::event::FileEvent;
use deelpe_core::extract::Inspector;
use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, Notify, RwLock};

/// Copies waiting for their check. Each holds one open handle.
const QUEUE: usize = 4_096;

pub struct Checker {
    pub rules: Arc<RwLock<Arc<Inspector>>>,
    pub cfg: Arc<RwLock<Config>>,
    pub state: Arc<Mutex<State>>,
    pub filed: Arc<Notify>,
    /// Copies in the queue or being checked; `true` once they were written
    /// again meanwhile.
    waiting: std::sync::Mutex<HashMap<String, bool>>,
    slots: crate::slots::Slots,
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
            slots: Default::default(),
        })
    }

    /// Have a copy checked. Returns at once.
    pub fn queue(self: &Arc<Self>, copy: FileEvent, folder: Alert) {
        let key = deelpe_core::path::norm(&copy.path.to_string_lossy());
        {
            let mut w = self.waiting.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(again) = w.get_mut(&key) {
                *again = true;
                return;
            }
            if w.len() >= QUEUE {
                tracing::warn!(file = %copy.path.display(), "content check: too many copies waiting, this one is not checked");
                return;
            }
            w.insert(key.clone(), false);
        }
        // Now: a copy tool is gone by the time its copy is read.
        let user = User::of(folder.pid).ok();
        let name = crate::procuser::of(folder.pid);
        let account = name.as_ref().and_then(|u| u.sid.clone());
        let user = Arc::new(user);
        let me = self.clone();
        tokio::spawn(async move {
            loop {
                let _place = me.slots.take(account.as_deref().unwrap_or_default()).await;
                let (worker, user) = (me.clone(), user.clone());
                let (copy, folder, name) = (copy.clone(), folder.clone(), name.clone());
                let done = tokio::task::spawn_blocking(move || {
                    worker.check(&copy, folder, (*user).as_ref(), name);
                });
                if let Err(e) = done.await {
                    tracing::warn!("content check of a copy failed: {e}");
                }
                // The end of a slow copy may have been written while its
                // first part was being read.
                let mut w = me.waiting.lock().unwrap_or_else(|e| e.into_inner());
                match w.get_mut(&key) {
                    Some(again) if *again => *again = false,
                    _ => {
                        w.remove(&key);
                        break;
                    }
                }
            }
        });
    }

    fn check(&self, copy: &FileEvent, folder: Alert, user: Option<&User>, name: Option<UserRef>) {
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
        let quarantine = to_quarantine(&found);
        let Some(mut alert) = alert_for(&folder, path, found) else {
            return;
        };
        alert.at = copy.at;
        alert.user = name;
        let told;
        {
            let mut s = self.state.blocking_lock();
            told = already_told(s.pending.iter().chain(&s.reported), &alert);
            if !quarantine && told {
                return;
            }
            alert.id = s.corr.take_id();
        }
        if quarantine {
            let note = match crate::quarantine::capture(copy, &alert, &self.cfg, true) {
                Ok(note) => note,
                // It stays there, and every further write asks again.
                Err(_) if told => return,
                Err(e) => format!("copy left in place ({e:#})"),
            };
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
