//! Tamper protection: the half that every agent shares.
//!
//! What it is for: a user with administrator rights must not be able to stop
//! or remove the agent *in passing*, and whoever does it anyway must not stay
//! unseen. What it is **not**: a wall against SYSTEM or root. Whoever holds
//! those takes every local lock off again — then the alarm in the dashboard
//! is what remains, and that is why every event here goes to the central
//! server and the central server decides what counts as authorised.
//!
//! Two ways to release a device, both decided in the dashboard:
//!
//! * **maintenance**, for a device that is online: a point in time in the
//!   answer to its next report;
//! * the **code**, for one that is not: the device holds only its hash. The
//!   command line puts the code into [`REQUEST`], the service reads it there
//!   and opens for [`RELEASE_MINS`]. A file and not a socket: the Windows
//!   agent has no local interface an administrator could talk to, and this
//!   way both platforms do the same.
//!
//! The platform puts the locks in place ([`Platform`]); this module knows
//! when. Everything is off until the central server switches it on.

use crate::central::{Protection, ProtectionState, Report, TamperEvent, TamperKind};
use anyhow::{bail, Context, Result};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock};
use tracing::{info, warn};

/// How long the code opens a device.
pub const RELEASE_MINS: i64 = 30;
/// State between two runs, in the agent's data folder.
pub const STORE: &str = "protection.json";
/// Where the command line leaves a code for the service.
pub const REQUEST: &str = "release-request";
/// Events that wait for the central server. Past it the newest are dropped:
/// the first ones say how it began.
const MAX_EVENTS: usize = 200;
/// How many of those may come from users without root. Anybody can make such
/// an attempt in a loop; on a device without a connection they must not leave
/// no room for what an administrator does.
const MAX_USER_EVENTS: usize = MAX_EVENTS / 2;
/// Per report; the central server takes no more than this either.
pub const MAX_EVENTS_PER_REPORT: usize = 50;
/// How often the locks are checked, in ticks of [`TICK`].
const CHECK_EVERY: u32 = 15;
const TICK: std::time::Duration = std::time::Duration::from_secs(2);

// ---------- The code ----------

/// 32 characters without the ones people mix up on the phone (I/1, O/0).
const ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

/// A fresh code: 80 random bits, `ABCD-EFGH-JKLM-NPQR`.
pub fn new_code() -> Result<String> {
    use ring::rand::SecureRandom;
    let mut raw = [0u8; 16];
    ring::rand::SystemRandom::new()
        .fill(&mut raw)
        .map_err(|_| anyhow::anyhow!("no random numbers from the system"))?;
    let chars: Vec<char> = raw
        .iter()
        .map(|b| ALPHABET[(b % 32) as usize] as char)
        .collect();
    Ok(chars
        .chunks(4)
        .map(|c| c.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join("-"))
}

/// Typed by hand: case, dashes and spaces do not matter.
fn normal(code: &str) -> String {
    code.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

pub fn code_hash(code: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(format!("deelpe-release-code:{}", normal(code)))
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub fn code_fits(code: &str, hash: &str) -> bool {
    !normal(code).is_empty() && code_hash(code).eq_ignore_ascii_case(hash)
}

// ---------- What the platform does ----------

/// What came of putting the locks in place.
#[derive(Debug, Default)]
pub struct Locked {
    /// Locks that were gone although they had been in place.
    pub changed: Vec<String>,
    /// Locks this device could not put in place.
    pub errors: Vec<String>,
}

pub trait Platform: Send {
    /// Put the locks in place, or back in place. Called over and over.
    fn lock(&mut self) -> Locked;
    fn unlock(&mut self);
    /// Only let go of the files, for the agent's own change to them.
    fn open_files(&mut self);
    /// Write a file nobody but administrators can change.
    fn write(&self, path: &Path, data: &[u8]) -> Result<()>;
    /// Names this boot of the machine.
    fn boot(&self) -> String;
    fn same_boot(&self, earlier: &str) -> bool {
        self.boot() == earlier
    }
}

// ---------- State ----------

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Store {
    pub protection: Option<Protection>,
    /// Released on the device, until the central server has taken over.
    pub unlocked_until: Option<DateTime<Utc>>,
    /// The locks are in place, also after a crash.
    applied: bool,
    /// Set while the agent runs, cleared when it signs off: still there at
    /// the next start on the same boot means it was killed.
    running: Option<String>,
    /// What the agent itself wrote last, by name; see [`Protect::foreign`].
    kept: BTreeMap<String, String>,
    events: Vec<TamperEvent>,
}

impl Store {
    pub fn load(dir: &Path) -> Self {
        std::fs::read(dir.join(STORE))
            .ok()
            .and_then(|raw| serde_json::from_slice(&raw).ok())
            .unwrap_or_default()
    }

    /// Switched on and not released.
    pub fn locked(&self, now: DateTime<Utc>) -> bool {
        self.protection.as_ref().is_some_and(|p| {
            let open = |until: Option<DateTime<Utc>>| until.is_some_and(|t| t > now);
            !open(p.maintenance_until) && !open(self.unlocked_until)
        })
    }
}

pub struct Protect {
    dir: PathBuf,
    platform: Box<dyn Platform>,
    store: Store,
    /// In place in *this* run. The first round after a start puts everything
    /// back without calling it tampering.
    in_place: bool,
    errors: Vec<String>,
    signed_off: bool,
    /// Last event of each kind of attempt; with the user, if it was one
    /// without root.
    last_attempt: HashMap<(&'static str, Option<u32>), DateTime<Utc>>,
}

impl Protect {
    pub fn new(dir: PathBuf, platform: Box<dyn Platform>, now: DateTime<Utc>) -> Self {
        let store = Store::load(&dir);
        let killed = store
            .running
            .as_deref()
            .is_some_and(|b| platform.same_boot(b))
            && store.locked(now);
        let mut p = Self {
            dir,
            platform,
            store,
            in_place: false,
            errors: Vec::new(),
            signed_off: false,
            last_attempt: HashMap::new(),
        };
        if killed {
            p.event(
                TamperKind::Killed,
                "the agent ended without signing off: killed, or crashed",
                None,
                now,
            );
        }
        if p.store.protection.is_some() || p.store.applied {
            p.apply(now);
            p.save();
        }
        p
    }

    fn event(&mut self, kind: TamperKind, detail: &str, code: Option<String>, now: DateTime<Utc>) {
        warn!(?kind, "tamper protection: {detail}");
        if self.store.events.len() >= MAX_EVENTS {
            return;
        }
        // Unique without a counter that a reset would start over.
        let id = format!(
            "{}-{}",
            now.timestamp_micros(),
            NUMBER.fetch_add(1, Ordering::Relaxed)
        );
        self.store.events.push(TamperEvent {
            id,
            at: now,
            kind,
            detail: detail.into(),
            code,
        });
    }

    fn save(&mut self) {
        self.store.running =
            (self.store.protection.is_some() && !self.signed_off).then(|| self.platform.boot());
        let out = serde_json::to_vec(&self.store)
            .map_err(anyhow::Error::from)
            .and_then(|raw| self.platform.write(&self.dir.join(STORE), &raw));
        if let Err(e) = out {
            warn!("tamper protection: state not saved: {e:#}");
        }
    }

    /// Bring the locks in line with what is meant to be.
    fn apply(&mut self, now: DateTime<Utc>) {
        if self.store.locked(now) {
            let was = self.in_place;
            let out = self.platform.lock();
            self.in_place = true;
            self.store.applied = true;
            if was {
                for what in &out.changed {
                    self.event(TamperKind::Changed, what, None, now);
                }
            } else {
                info!("tamper protection in place");
            }
            if out.errors != self.errors {
                for e in &out.errors {
                    warn!("tamper protection incomplete: {e}");
                }
                self.errors = out.errors;
            }
        } else if self.in_place || self.store.applied {
            self.platform.unlock();
            self.in_place = false;
            self.store.applied = false;
            self.errors.clear();
            info!("tamper protection released");
        }
    }

    /// Every [`TICK`]; `check` looks at the locks even if nothing changed.
    pub fn tick(&mut self, now: DateTime<Utc>, check: bool) {
        let before = self.store.events.len();
        let was = self.in_place;
        self.request(now);
        if check || self.in_place != self.store.locked(now) {
            self.apply(now);
        }
        if before != self.store.events.len() || was != self.in_place {
            self.save();
        }
    }

    /// What the command line left behind: a code, or nothing — then somebody
    /// tried without one.
    fn request(&mut self, now: DateTime<Utc>) {
        let path = self.dir.join(REQUEST);
        // Not whatever lies there: on Windows any user may create a file in
        // the data folder.
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            return;
        };
        let code = (meta.is_file() && meta.len() <= 128)
            .then(|| std::fs::read_to_string(&path).ok())
            .flatten()
            .unwrap_or_default();
        let gone = if meta.is_dir() {
            std::fs::remove_dir(&path)
        } else {
            std::fs::remove_file(&path)
        };
        let Some(protection) = self.store.protection.as_ref() else {
            return;
        };
        if gone.is_err() || !self.store.locked(now) {
            return;
        }
        if code_fits(&code, &protection.code_sha256) {
            self.store.unlocked_until = Some(now + Duration::minutes(RELEASE_MINS));
            self.event(
                TamperKind::Unlocked,
                "released on the device with its code",
                Some(code.trim().to_string()),
                now,
            );
            return;
        }
        if normal(&code).is_empty() {
            self.attempt(
                "release",
                None,
                TamperKind::Refused,
                "somebody tried to stop or remove the agent without a release",
                now,
            );
        } else {
            self.attempt(
                "code",
                None,
                TamperKind::WrongCode,
                "somebody tried to release the agent with a wrong code",
                now,
            );
        }
    }

    /// One event of a sort a minute: a loop on the device must not fill the
    /// list. A `user` without root is counted apart and gets one in ten
    /// minutes, so that their noise never hides what an administrator does.
    fn attempt(
        &mut self,
        sort: &'static str,
        user: Option<u32>,
        kind: TamperKind,
        detail: &str,
        now: DateTime<Utc>,
    ) {
        if user.is_some() && self.store.events.len() >= MAX_USER_EVENTS {
            return;
        }
        let pause = Duration::minutes(if user.is_some() { 10 } else { 1 });
        let last = self.last_attempt.get(&(sort, user));
        if last.is_some_and(|t| now - *t < pause && now >= *t) {
            return;
        }
        self.last_attempt.insert((sort, user), now);
        self.event(kind, detail, None, now);
    }

    fn refuse(
        &mut self,
        sort: &'static str,
        user: Option<u32>,
        kind: TamperKind,
        detail: &str,
        now: DateTime<Utc>,
    ) -> bool {
        if !self.store.locked(now) {
            return false;
        }
        let before = self.store.events.len();
        self.attempt(sort, user, kind, detail, now);
        if before != self.store.events.len() {
            self.save();
        }
        true
    }

    fn keep(&mut self, name: &str, content: &str) {
        if self.store.kept.get(name).is_some_and(|k| k == content) {
            return;
        }
        self.store.kept.insert(name.into(), content.into());
        if self.store.protection.is_some() {
            self.save();
        }
    }

    /// Does `found` differ from what the agent wrote itself? Then that is an
    /// event, and the answer is what it wrote. While the device is released,
    /// what is found counts from now on.
    fn foreign(&mut self, name: &str, found: &str, now: DateTime<Utc>) -> Option<String> {
        let kept = self.store.kept.get(name).filter(|k| *k != found).cloned();
        let Some(kept) = kept.filter(|_| self.store.locked(now)) else {
            self.keep(name, found);
            return None;
        };
        self.event(
            TamperKind::Changed,
            &format!("{name} changed on the device, not by the agent"),
            None,
            now,
        );
        self.save();
        Some(kept)
    }

    #[cfg_attr(not(feature = "net"), allow(dead_code))]
    fn attach(&self, report: &mut Report) {
        report.tamper = self
            .store
            .events
            .iter()
            .take(MAX_EVENTS_PER_REPORT)
            .cloned()
            .collect();
        if let (Some(status), Some(_)) = (&mut report.status, &self.store.protection) {
            // Not `in_place`: that is off for a moment whenever the agent
            // writes one of its own files.
            status.protection = Some(if !self.store.locked(Utc::now()) {
                ProtectionState::Open
            } else if self.errors.is_empty() {
                ProtectionState::Locked
            } else {
                ProtectionState::Failed
            });
        }
    }

    #[cfg_attr(not(feature = "net"), allow(dead_code))]
    fn settle(&mut self, report: &Report, word: Option<&Protection>, now: DateTime<Utc>) {
        let sent = |e: &TamperEvent| report.tamper.iter().any(|s| s.id == e.id);
        let dirty = !report.tamper.is_empty() || self.store.protection.as_ref() != word;
        // The central server has seen the code and answered with its own
        // release (or with none, if it does not know the code).
        if report.tamper.iter().any(|e| e.kind == TamperKind::Unlocked) {
            self.store.unlocked_until = None;
        }
        self.store.events.retain(|e| !sent(e));
        self.store.protection = word.cloned();
        if word.is_none() {
            self.store.unlocked_until = None;
            self.store.events.clear();
        }
        if self.in_place != self.store.locked(now) {
            self.apply(now);
        }
        if dirty {
            self.save();
        }
    }

    fn sign_off(&mut self, kind: TamperKind, now: DateTime<Utc>) -> bool {
        if self.store.protection.is_none() {
            return false;
        }
        let detail = match kind {
            TamperKind::Shutdown => "the machine shuts down or restarts",
            _ => "the service was stopped",
        };
        self.event(kind, detail, None, now);
        self.save();
        true
    }

    fn ended(&mut self) {
        self.signed_off = true;
        if self.store.protection.is_some() {
            self.save();
        }
    }
}

// ---------- The one in this process ----------

static NUMBER: AtomicU32 = AtomicU32::new(0);
static CURRENT: OnceLock<Mutex<Protect>> = OnceLock::new();

fn current() -> Option<MutexGuard<'static, Protect>> {
    CURRENT
        .get()
        .map(|m| m.lock().unwrap_or_else(|e| e.into_inner()))
}

/// Called once by the service. Where nobody calls it (macOS, `run` on the
/// command line) everything below does nothing.
pub fn start(dir: &Path, platform: Box<dyn Platform>) {
    let p = Protect::new(dir.to_path_buf(), platform, Utc::now());
    if CURRENT.set(Mutex::new(p)).is_err() {
        return;
    }
    std::thread::spawn(|| {
        for n in 1u32.. {
            std::thread::sleep(TICK);
            if let Some(mut p) = current() {
                if p.signed_off {
                    return;
                }
                p.tick(Utc::now(), n % CHECK_EVERY == 0);
            }
        }
    });
}

#[cfg(feature = "net")]
pub(crate) fn attach(report: &mut Report) {
    if let Some(p) = current() {
        p.attach(report);
    }
}

#[cfg(feature = "net")]
pub(crate) fn settle(report: &Report, word: Option<&Protection>) {
    if let Some(mut p) = current() {
        p.settle(report, word, Utc::now());
    }
}

/// Revoked in the dashboard: that is a release too, and the last one this
/// device will ever hear of.
#[cfg(feature = "net")]
pub(crate) fn let_go() {
    if let Some(mut p) = current() {
        p.settle(&Report::default(), None, Utc::now());
    }
}

/// Has the central server switched it on for this device?
pub fn active() -> bool {
    current().is_some_and(|p| p.store.protection.is_some())
}

/// The service is about to end. `true`: there is something to say, so one
/// more report has to go out.
pub fn sign_off(kind: TamperKind) -> bool {
    current().is_some_and(|mut p| p.sign_off(kind, Utc::now()))
}

/// The service ends in order; the next start is not to call it killed.
pub fn ended() {
    if let Some(mut p) = current() {
        p.ended();
    }
}

/// The agent changes its own files (program, credentials). The next tick
/// puts the locks back.
pub fn with_files_open<T>(change: impl FnOnce() -> T) -> T {
    let mut guard = current();
    if let Some(p) = guard.as_mut().filter(|p| p.in_place) {
        p.platform.open_files();
        p.in_place = false;
    }
    change()
}

/// Protected and not released?
pub fn locked() -> bool {
    current().is_some_and(|p| p.store.locked(Utc::now()))
}

/// Somebody wants something that needs a release. `true`: there is none, so do
/// not do it; it has been reported.
pub fn refuse(sort: &'static str, detail: &str) -> bool {
    // `Changed`, because the central server shows its detail.
    current().is_some_and(|mut p| p.refuse(sort, None, TamperKind::Changed, detail, Utc::now()))
}

/// The same for a user without root, who is refused anyway: only the report.
pub fn refused_user(sort: &'static str, user: u32, detail: &str) {
    if let Some(mut p) = current() {
        p.refuse(sort, Some(user), TamperKind::Changed, detail, Utc::now());
    }
}

/// Remember what the agent has just written itself.
pub fn keep(name: &str, content: &str) {
    if let Some(mut p) = current() {
        p.keep(name, content);
    }
}

/// Compare what is there with what the agent wrote last. `Some`: somebody else
/// changed it on a protected device; it has been reported, and this is what to
/// put back.
pub fn foreign(name: &str, found: &str) -> Option<String> {
    current()?.foreign(name, found, Utc::now())
}

// ---------- For the command line ----------

/// Make sure the agent on this device may be stopped or removed; with the
/// code if it is protected. `write` creates the request file.
pub fn release(
    dir: &Path,
    code: Option<&str>,
    write: impl Fn(&Path, &[u8]) -> Result<()>,
) -> Result<()> {
    let store = Store::load(dir);
    let Some(protection) = store
        .protection
        .as_ref()
        .filter(|_| store.locked(Utc::now()))
    else {
        return Ok(());
    };
    // An attempt the service has not read yet must not be overwritten: it would
    // never be reported.
    let request = dir.join(REQUEST);
    for _ in 0..10 {
        if !request.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    write(&request, code.unwrap_or_default().as_bytes())
        .context("passing the request to the service (run as administrator or root)")?;
    let Some(code) = code else {
        bail!(
            "this agent is under tamper protection. Release it in the dashboard (Agents, Maintenance), \
             or pass the device's code with --code. This attempt is reported."
        );
    };
    if !code_fits(code, &protection.code_sha256) {
        bail!("that is not this device's code. This attempt is reported.");
    }
    for _ in 0..40 {
        std::thread::sleep(std::time::Duration::from_millis(500));
        if !Store::load(dir).locked(Utc::now()) {
            return Ok(());
        }
    }
    bail!("the code is right, but the service did not pick it up. Is it running? Start it and try again.")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[derive(Default)]
    struct Seen {
        locked: bool,
        missing: Vec<String>,
        boot: String,
    }
    struct Fake(Arc<Mutex<Seen>>);
    impl Platform for Fake {
        fn lock(&mut self) -> Locked {
            let mut s = self.0.lock().unwrap();
            s.locked = true;
            Locked {
                changed: std::mem::take(&mut s.missing),
                errors: vec![],
            }
        }
        fn unlock(&mut self) {
            self.0.lock().unwrap().locked = false;
        }
        fn open_files(&mut self) {}
        fn write(&self, path: &Path, data: &[u8]) -> Result<()> {
            Ok(std::fs::write(path, data)?)
        }
        fn boot(&self) -> String {
            self.0.lock().unwrap().boot.clone()
        }
    }

    fn word(code: &str) -> Protection {
        Protection {
            code_sha256: code_hash(code),
            maintenance_until: None,
        }
    }
    fn kinds(p: &Protect) -> Vec<TamperKind> {
        p.store.events.iter().map(|e| e.kind).collect()
    }
    fn setup() -> (tempfile::TempDir, Arc<Mutex<Seen>>, DateTime<Utc>) {
        (
            tempfile::tempdir().unwrap(),
            Arc::new(Mutex::new(Seen {
                boot: "one".into(),
                ..Default::default()
            })),
            Utc::now(),
        )
    }
    fn agent(dir: &tempfile::TempDir, seen: &Arc<Mutex<Seen>>, now: DateTime<Utc>) -> Protect {
        Protect::new(dir.path().into(), Box::new(Fake(seen.clone())), now)
    }

    #[test]
    fn a_code_survives_being_typed_by_hand() {
        let c = new_code().unwrap();
        assert_eq!(c.len(), 19, "{c}");
        assert_ne!(c, new_code().unwrap());
        assert!(code_fits(
            &c.to_lowercase().replace('-', " "),
            &code_hash(&c)
        ));
        assert!(!code_fits("ABCD-EFGH-JKLM-NPQR", &code_hash(&c)));
        // Nothing typed never fits, whatever the hash.
        assert!(!code_fits(" - ", &code_hash("")));
    }

    /// Off until the central server says so, and nothing on the disk.
    #[test]
    fn without_a_word_from_the_central_nothing_happens() {
        let (dir, seen, now) = setup();
        let mut p = agent(&dir, &seen, now);
        std::fs::write(dir.path().join(REQUEST), "x").unwrap();
        p.tick(now, true);
        assert!(!seen.lock().unwrap().locked);
        assert!(p.store.events.is_empty());
        assert!(!dir.path().join(STORE).exists());
        assert!(!p.sign_off(TamperKind::Stopped, now));
    }

    #[test]
    fn maintenance_opens_and_closes_by_itself() {
        let (dir, seen, now) = setup();
        let mut p = agent(&dir, &seen, now);
        let mut w = word("A");
        p.settle(&Report::default(), Some(&w), now);
        assert!(seen.lock().unwrap().locked);
        w.maintenance_until = Some(now + Duration::minutes(5));
        p.settle(&Report::default(), Some(&w), now);
        assert!(!seen.lock().unwrap().locked);
        // Offline from here on: the end of the window is enough.
        p.tick(now + Duration::minutes(6), false);
        assert!(seen.lock().unwrap().locked);
        // Switched off for good.
        p.settle(&Report::default(), None, now);
        assert!(!seen.lock().unwrap().locked);
    }

    #[test]
    fn the_code_opens_and_the_central_takes_over() {
        let (dir, seen, now) = setup();
        let mut p = agent(&dir, &seen, now);
        let code = new_code().unwrap();
        p.settle(&Report::default(), Some(&word(&code)), now);

        std::fs::write(dir.path().join(REQUEST), "WRONG").unwrap();
        p.tick(now, false);
        assert!(seen.lock().unwrap().locked);
        // An attempt without a code is an event of its own, a second one
        // within the minute is not.
        for _ in 0..2 {
            std::fs::write(dir.path().join(REQUEST), "").unwrap();
            p.tick(now, false);
        }
        assert_eq!(kinds(&p), [TamperKind::WrongCode, TamperKind::Refused]);

        std::fs::write(dir.path().join(REQUEST), format!("{code}\n")).unwrap();
        p.tick(now, false);
        assert!(!seen.lock().unwrap().locked);
        assert!(!dir.path().join(REQUEST).exists());
        assert!(!Store::load(dir.path()).locked(now), "the CLI reads this");

        // The central does not know the code after all: closed again.
        let mut r = Report::default();
        p.attach(&mut r);
        assert_eq!(r.tamper.last().unwrap().code.as_deref(), Some(&*code));
        p.settle(&r, Some(&word("OTHER")), now);
        assert!(seen.lock().unwrap().locked);
        assert!(p.store.events.is_empty(), "accepted is accepted");
    }

    #[test]
    fn a_kill_is_noticed_but_a_reboot_is_not() {
        let (dir, seen, now) = setup();
        let mut p = agent(&dir, &seen, now);
        p.settle(&Report::default(), Some(&word("A")), now);
        drop(p);
        let p = agent(&dir, &seen, now);
        assert_eq!(kinds(&p), [TamperKind::Killed]);
        assert!(
            seen.lock().unwrap().locked,
            "locked before the first report"
        );
        drop(p);
        // The power went: another boot, and no event on top.
        seen.lock().unwrap().boot = "two".into();
        let mut p = agent(&dir, &seen, now);
        assert_eq!(kinds(&p).len(), 1);
        // Signed off in order: no event either.
        assert!(p.sign_off(TamperKind::Stopped, now));
        p.ended();
        drop(p);
        let p = agent(&dir, &seen, now);
        assert_eq!(kinds(&p), [TamperKind::Killed, TamperKind::Stopped]);
    }

    #[test]
    fn a_lock_taken_away_is_reported_once_it_was_in_place() {
        let (dir, seen, now) = setup();
        let mut p = agent(&dir, &seen, now);
        seen.lock().unwrap().missing = vec!["service".into()];
        p.settle(&Report::default(), Some(&word("A")), now);
        assert!(p.store.events.is_empty(), "the first time is setting up");
        seen.lock().unwrap().missing = vec!["service".into()];
        p.tick(now, true);
        assert_eq!(kinds(&p), [TamperKind::Changed]);
    }

    #[test]
    fn a_foreign_change_is_reported_and_the_own_one_comes_back() {
        let (dir, seen, now) = setup();
        let mut p = agent(&dir, &seen, now);
        // Not protected: whatever is there counts.
        assert_eq!(p.foreign("rules", "a", now), None);
        assert_eq!(p.foreign("rules", "b", now), None);
        let mut w = word("A");
        p.settle(&Report::default(), Some(&w), now);
        assert_eq!(p.foreign("rules", "b", now), None);
        assert!(p.store.events.is_empty());
        drop(p);
        // Killed, and the file edited before the restart.
        let mut p = agent(&dir, &seen, now);
        assert_eq!(p.foreign("rules", "evil", now).as_deref(), Some("b"));
        assert_eq!(p.foreign("rules", "", now).as_deref(), Some("b"), "deleted");
        assert_eq!(kinds(&p)[..2], [TamperKind::Killed, TamperKind::Changed]);
        // The agent's own change, and one during maintenance.
        let n = kinds(&p).len();
        p.keep("rules", "c");
        assert_eq!(p.foreign("rules", "c", now), None);
        w.maintenance_until = Some(now + Duration::minutes(5));
        p.settle(&Report::default(), Some(&w), now);
        assert_eq!(p.foreign("rules", "d", now), None);
        assert_eq!(p.foreign("rules", "d", now + Duration::hours(1)), None);
        assert_eq!(kinds(&p).len(), n);
    }

    #[test]
    fn an_attempt_is_refused_only_while_locked_and_told_once_a_minute() {
        let (dir, seen, now) = setup();
        let mut p = agent(&dir, &seen, now);
        let try_it = |p: &mut Protect, at| p.refuse("rules", None, TamperKind::Changed, "x", at);
        assert!(!try_it(&mut p, now));
        p.settle(&Report::default(), Some(&word("A")), now);
        assert!(try_it(&mut p, now) && try_it(&mut p, now));
        assert_eq!(kinds(&p).len(), 1);
        assert!(try_it(&mut p, now + Duration::seconds(61)));
        assert_eq!(kinds(&p).len(), 2);
    }

    #[test]
    fn a_user_without_root_cannot_hide_what_root_does() {
        let (dir, seen, now) = setup();
        let mut p = agent(&dir, &seen, now);
        let by = |p: &mut Protect, user, at| p.refuse("x", user, TamperKind::Changed, "x", at);
        p.settle(&Report::default(), Some(&word("A")), now);
        for _ in 0..50 {
            by(&mut p, Some(1000), now);
        }
        assert_eq!(kinds(&p).len(), 1);
        by(&mut p, Some(1001), now);
        by(&mut p, None, now);
        assert_eq!(kinds(&p).len(), 3, "another user, and root");
        by(&mut p, Some(1000), now + Duration::minutes(9));
        assert_eq!(kinds(&p).len(), 3);

        // Days without a connection.
        for n in 1..500 {
            by(&mut p, Some(1000), now + Duration::minutes(10 * n));
        }
        assert_eq!(kinds(&p).len(), MAX_USER_EVENTS);
        by(&mut p, None, now + Duration::days(4));
        assert_eq!(kinds(&p).len(), MAX_USER_EVENTS + 1);
    }

    /// Both ends may be older or newer than the other.
    #[test]
    fn an_unknown_kind_still_parses() {
        let e: TamperEvent =
            serde_json::from_str(r#"{"id":"1","at":"2026-12-26T10:00:00Z","kind":"melted"}"#)
                .unwrap();
        assert_eq!(e.kind, TamperKind::Other);
    }
}
