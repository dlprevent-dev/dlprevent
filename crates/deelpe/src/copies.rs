//! Content rules for copies out of a protected folder, see
//! `deelpe_core::copies`.
//!
//! The kernel hands over the closed file itself, so there is no writer to wait
//! for and no name to trust. The open guard stays path-based: a check inside
//! the permission answer would hold up every program that opens the file.

use crate::daemon::State;
use deelpe_core::config::Config;
use deelpe_core::content::{summary, ContentRule, Egress};
use deelpe_core::copies::{alert_for, already_told, to_quarantine};
use deelpe_core::correlate::{Alert, Outcome, Target};
use deelpe_core::event::{Event, FileEvent};
use deelpe_core::extract::Inspector;
use std::fs::File;
use std::io::{self, Seek};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::{Mutex, Notify, Semaphore};

/// Copies waiting for their check. Each holds a descriptor, and the service
/// has 1024 of them; the file sensor needs some too.
const QUEUE: usize = 256;

pub struct Checker {
    state: Arc<Mutex<State>>,
    filed: Arc<Notify>,
    /// The rules and what was compiled out of them.
    built: std::sync::Mutex<(Vec<ContentRule>, Arc<Inspector>)>,
    waiting: AtomicUsize,
    at_once: Arc<Semaphore>,
}

/// The correlator's alert, if this event is a copy and there are rules to
/// check it against.
pub fn copied(cfg: &Config, ev: &Event, o: &Outcome) -> Option<Alert> {
    let (Outcome::New(a) | Outcome::Updated(a)) = o;
    let is_copy = matches!(a.target(), Target::Volume(_) | Target::Copy(_));
    (is_copy && matches!(ev, Event::File(_)) && cfg.content_rules.iter().any(|r| r.enabled))
        .then(|| a.clone())
}

impl Checker {
    pub fn new(state: Arc<Mutex<State>>, filed: Arc<Notify>) -> Arc<Self> {
        Arc::new(Checker {
            state,
            filed,
            built: std::sync::Mutex::new((Vec::new(), Arc::new(Inspector::new(&[], Egress::Copy)))),
            waiting: AtomicUsize::new(0),
            at_once: Arc::new(Semaphore::new(4)),
        })
    }

    fn rules(&self, cfg: &Config) -> Arc<Inspector> {
        let mut built = self.built.lock().unwrap_or_else(|e| e.into_inner());
        if built.0 != cfg.content_rules {
            let new = Inspector::new(&cfg.content_rules, Egress::Copy);
            *built = (cfg.content_rules.clone(), Arc::new(new));
        }
        built.1.clone()
    }

    /// Have a copy checked. Returns at once.
    pub fn queue(self: &Arc<Self>, ev: Event, folder: Alert, cfg: Config) {
        let Event::File(copy) = ev else { return };
        if self.waiting.fetch_add(1, Ordering::Relaxed) >= QUEUE {
            self.waiting.fetch_sub(1, Ordering::Relaxed);
            tracing::warn!(file = %copy.path.display(), "content check: too many copies waiting, this one is not checked");
            return;
        }
        let me = self.clone();
        tokio::spawn(async move {
            let _place = me.at_once.clone().acquire_owned().await;
            let worker = me.clone();
            let done =
                tokio::task::spawn_blocking(move || worker.check(&copy, &folder, &cfg)).await;
            if let Err(e) = done {
                tracing::warn!("content check of a copy failed: {e}");
            }
            me.waiting.fetch_sub(1, Ordering::Relaxed);
        });
    }

    fn check(&self, copy: &FileEvent, folder: &Alert, cfg: &Config) {
        let rules = self.rules(cfg);
        // A move names its target, a finished write is the copy.
        let path = copy.target.as_deref().unwrap_or(&copy.path);
        if rules.is_empty() || cfg.guard_for(path).is_some() {
            return;
        }
        let file = open(copy, path);
        if file
            .as_ref()
            .is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
        {
            return; // A temporary file, or somebody removed it already.
        }
        let found = rules.file(path, file);
        if let Some(pin) = &copy.closed_file {
            // The offset is shared, and the quarantine reads from the start.
            let _ = (&**pin).rewind();
        }
        if found.is_empty() {
            return;
        }
        tracing::info!(file = %path.display(), "copy matches {}", summary(&found));
        let quarantine = to_quarantine(&found);
        let Some(mut alert) = alert_for(folder, path, found) else {
            return;
        };
        alert.at = copy.at;
        let told;
        {
            let mut s = self.state.blocking_lock();
            told = already_told(s.alerts.alerts().iter(), &alert);
            if !quarantine && told {
                return;
            }
            alert.id = s.corr.take_id();
        }
        if quarantine {
            let note = match crate::linux_copy::quarantine_for_content(cfg, copy, &alert) {
                Ok(note) => note,
                // It stays there, and every further write asks again.
                Err(_) if told => return,
                Err(e) => format!("copy left in place ({e:#})"),
            };
            alert.reason = Some(format!("{} — {note}", alert.reason.unwrap_or_default()));
        }
        tracing::warn!("ALERT #{} {:?}", alert.id, alert.reason);
        if let Err(e) = self.state.blocking_lock().alerts.append(&alert) {
            tracing::error!("alert #{} not written to disk: {e:#}", alert.id);
        }
        self.filed.notify_one();
    }
}

fn open(copy: &FileEvent, path: &Path) -> io::Result<File> {
    match &copy.closed_file {
        Some(pin) => {
            let mut file = pin.try_clone()?;
            file.rewind()?;
            Ok(file)
        }
        // Moved, not written: no descriptor. A link or a pipe put there in
        // the meantime is not followed and not waited for.
        None => File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path),
    }
}
