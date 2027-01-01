//! The endpoint agent for **Windows workstations**.
//!
//! Counterpart to `deelpe daemon` on the Mac, and deliberately with the same
//! core: correlation, learning phase and the strict folder live in
//! `deelpe-core` and are only fed with different sensors here. What is new
//! are the sensors (`deelpe-sensors::windows`) and this flow.
//!
//! The case it exists for: somebody drags a file from the file server's share
//! into a session of an AI service in the browser. The file server cannot see
//! that — to it an authorised user is reading a file, just like opening it in
//! Word. It only becomes visible here: the same process that read from
//! `\\srv\GL` sends outwards afterwards.
//!
//! A denied strict copy can be reported, quarantined or deleted. The
//! network cage and Firefox connector are independent of the copy action.

use crate::config::{AgentState, CentralConfig};
use anyhow::{Context, Result};
use chrono::Utc;
use deelpe_core::central::{AgentConfig, AgentStatus, Report, Rule, SensorHealth, API_VERSION};
use deelpe_core::config::{Config, CopyAction, Strict};
use deelpe_core::content::{ContentRule, Egress};
use deelpe_core::correlate::Correlator;
#[cfg(windows)]
use deelpe_core::correlate::{Outcome, Target};
use deelpe_core::event::{Event, FileAction};
use deelpe_core::extract::Inspector;
use deelpe_core::learn::Learner;
use deelpe_core::session::Session;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::Mutex;
use tracing::{info, warn};

const UA: &str = concat!("deelpe-winagent/", env!("CARGO_PKG_VERSION"));
/// Buffer between sensor and correlation. Generous: a full channel costs
/// events, and the sensor must not come to a halt for that.
const QUEUE: usize = 8_192;
/// Upper bound of the alerts waiting for a reachable central.
const MAX_PENDING: usize = 2_000;
/// How many reported alerts stay kept so that a learn command from the
/// central can still find its pair. The click in the dashboard comes seconds
/// to hours after the alert; two hundred cover that without the state on disk
/// growing.
const MAX_REPORTED: usize = 200;
/// Blocks by the browser connector waiting for their alert. Small: a human
/// clicks slowly, and a full channel must never hold up the verdict.
const BLOCKED_QUEUE: usize = 256;

/// Shortest gap between two reports.
///
/// A new alert wakes the reporting loop right away — but a flood of alerts
/// must not set off a flood of reports. `Notify` folds several wake-up calls
/// into one anyway; this pause covers the rest, namely alerts that keep
/// coming in steadily every second.
///
/// Five seconds: imperceptible against any reporting interval, and the alerts
/// of this flood go out together instead of one by one.
const MIN_REPORT_GAP: std::time::Duration = std::time::Duration::from_secs(5);

/// Who has to know the ruleset version — and all of them together at that.
///
/// Three places hang off one version, and they must never drift apart: the
/// **sensor** decides which file events come into being at all, the **browser
/// connector** judges out of its own task before the bytes go (ADR 0002), and
/// the **correlator** holds the touches.
///
/// On 2026-09-09 one of the three had a `Config::default()`, and every upload
/// out of a strict folder went out while everything looked green in the
/// dashboard. Back then that was fixed by the three lines standing next to
/// each other — an agreement, not a seam: it holds exactly as long as until
/// somebody inserts something in between.
///
/// Hence one version, one call. [`Policy::adopt`] is the only place in the
/// agent that calls `set_config`; whoever adopts a version reaches all three
/// with it, or none.
struct Policy {
    /// The handle the browser connector reads from. Its own lock, not the
    /// state's: it must never wait on the correlator, which holds that one
    /// while it processes events.
    connector: Arc<tokio::sync::RwLock<Config>>,
    /// The content rules, compiled for the browser connector.
    browser: Arc<tokio::sync::RwLock<Arc<Inspector>>>,
    /// The same for copies.
    #[cfg(windows)]
    copies: Arc<tokio::sync::RwLock<Arc<Inspector>>>,
    state: Arc<Mutex<State>>,
}

impl Policy {
    /// Start closed: until the first version is there, there is no protected
    /// folder — so nothing that would be worth a file event either. Without
    /// that the channel fills up in the first seconds.
    ///
    /// Sits here and not at the caller so that the sensor learns of this
    /// state too only through this type.
    fn new(state: Arc<Mutex<State>>) -> Self {
        deelpe_sensors::set_watched(deelpe_sensors::Watch::Folders {
            paths: &[],
            // Without folders nothing can be touched yet; the expiry only
            // counts from the first version on, see [`Policy::adopt`].
            taint_ttl: Config::default().sensor_taint_ttl(),
        });
        Self {
            connector: Arc::new(tokio::sync::RwLock::new(Config::default())),
            browser: Arc::new(tokio::sync::RwLock::new(Arc::new(Inspector::new(
                &[],
                Egress::Browser,
            )))),
            #[cfg(windows)]
            copies: Arc::new(tokio::sync::RwLock::new(Arc::new(Inspector::new(
                &[],
                Egress::Copy,
            )))),
            state,
        }
    }

    /// The handle for the connector's task.
    fn connector(&self) -> Arc<tokio::sync::RwLock<Config>> {
        self.connector.clone()
    }

    /// Adopt a ruleset version — everywhere.
    async fn adopt(&self, mut cfg: Config, content: &[ContentRule]) {
        *self.browser.write().await = Arc::new(Inspector::new(content, Egress::Browser));
        #[cfg(windows)]
        let copies = Inspector::new(content, Egress::Copy);
        // A protected folder is reachable under its 8.3 short name as well,
        // and event tracing reports whichever spelling the program opened.
        // Asked once per ruleset, never per event — see
        // [`deelpe_core::config::add_path_aliases`].
        deelpe_core::config::add_path_aliases(&mut cfg, crate::config::short_name);
        // The sensor has to know the protected folders, otherwise it pushes
        // every file event of the system through the channel and under load
        // drops the interesting one of all things (lab log 2026-09-07). Its
        // expiry follows `touch_ttl_secs` of this version: it must never be
        // the narrower filter, otherwise it drops the copy the correlator is
        // still waiting for.
        let watched: Vec<String> = cfg
            .watched
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        deelpe_sensors::set_watched(deelpe_sensors::Watch::Folders {
            paths: &watched,
            taint_ttl: cfg.sensor_taint_ttl(),
        });
        #[cfg(windows)]
        deelpe_sensors::windows::etw::PIN_WRITES.store(
            !copies.is_empty()
                || cfg
                    .strict
                    .iter()
                    .any(|r| r.enforce && r.windows_copy == Some(CopyAction::Quarantine)),
            std::sync::atomic::Ordering::Relaxed,
        );
        #[cfg(windows)]
        {
            *self.copies.write().await = Arc::new(copies);
        }
        *self.connector.write().await = cfg.clone();
        self.state.lock().await.corr.set_config(cfg);
    }
}

pub(crate) struct State {
    pub(crate) corr: Correlator,
    learner: Learner,
    /// Not yet accepted by the central. The central writes them over the
    /// `external_id`, so sending again does no harm.
    pub(crate) pending: Vec<deelpe_core::correlate::Alert>,
    /// Already reported but still kept: a learn command names an alert id,
    /// and only the agent knows the pair behind it.
    pub(crate) reported: Vec<deelpe_core::correlate::Alert>,
}

pub async fn run(mut stop: tokio::sync::watch::Receiver<bool>) -> Result<()> {
    let cfg =
        CentralConfig::load()?.context("not enrolled — run `deelpe-winagent enroll` first")?;
    let mut session = Session::new(
        cfg.credentials(),
        crate::config::hostname(),
        UA,
        Box::new(cfg.clone()),
    )?;
    let mut st = AgentState::load();
    st.undo_foreign_rules();
    #[cfg(windows)]
    crate::protect::watch_stop_attempts();
    // An older client could have cached this generation without the
    // workstation action. Request a complete policy once on startup.
    let mut need_policy = true;
    // Counts the update attempts per checksum; see `update::Updater`.
    let mut updater = crate::update::Updater::default();
    let started = Utc::now();

    // The learning phase belongs to the stored ruleset version: after a
    // restart without the central it would otherwise be seven days again,
    // although the central said something else long ago.
    let learn_days = st.central_config.as_ref().map_or(7u32, |c| c.learn_days);
    let state = Arc::new(Mutex::new(State {
        corr: Correlator::with_next_id(
            Config::for_endpoint(Vec::new(), Vec::new(), learn_days),
            st.next_alert_id,
        ),
        learner: st
            .learner
            .take()
            .unwrap_or_else(|| Learner::new(learn_days, Utc::now())),
        pending: std::mem::take(&mut st.pending_endpoint_alerts),
        reported: std::mem::take(&mut st.reported_endpoint_alerts),
    }));
    // Its own lock, not the state's: putting up a cage costs an `OpenProcess`
    // and several calls to the filter service, and neither the reporting loop
    // nor the browser connector may wait that long.
    let cages = Arc::new(Mutex::new(crate::wfp::Cages::new()));
    // A new alert wakes the reporting loop instead of leaving it lying until
    // the next tick. The block itself falls long before that and locally
    // (`pipeline::enforce` further down) — this is only about when the
    // central learns of it.
    let alerted = Arc::new(tokio::sync::Notify::new());

    // Sensors run for themselves and are restarted after a failure: event
    // tracing can break off because somebody ended the session by hand or
    // because buffers were lost.
    let policy = Policy::new(state.clone());
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Event>(QUEUE);
    let sensor_error = Arc::new(Mutex::new(None::<String>));
    for spec in deelpe_sensors::platform_sensors() {
        let tx = tx.clone();
        let err = sensor_error.clone();
        tokio::spawn(async move {
            let mut wait = 2u64;
            loop {
                let s = (spec.make)(3);
                match s.run(tx.clone()).await {
                    Ok(()) => return,
                    Err(e) => {
                        let msg = format!("{e:#}");
                        warn!(sensor = spec.name, "{msg}");
                        *err.lock().await = Some(msg);
                    }
                }
                tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
                wait = (wait * 2).min(60);
            }
        });
    }
    // The browser asks before it sends — the only place without a race (ADR
    // 0002). Its own task: it has to answer even while the event loop is
    // busy.
    let mut skipped: Vec<String> = Vec::new();
    // The ruleset version adopted last applies again **before** the first
    // report. Without that, a workstation whose central does not answer at
    // startup protected nothing at all: the sensor knew no folder, the cage
    // no strict one, the driver had an empty policy — and the browser
    // connector let every upload through (lab 2026-09-09). Sits up here so
    // that even the connector's first question already lands on the right
    // policy.
    //
    // Deliberate consequence: a stored rule keeps applying until the central
    // sends a new one — like the Mac service, see docs/SERVER.md.
    if let Some(c) = st.central_config.clone() {
        apply(&c, &policy, &mut skipped).await;
    }
    // Until 2026-09-08 a block by the connector wrote only a log line — in
    // the dashboard the one intervention that comes before the bytes was
    // invisible. Now it creates an alert, like any other finding.
    let (blocked_tx, mut blocked_rx) =
        tokio::sync::mpsc::channel::<crate::browser::Blocked>(BLOCKED_QUEUE);
    // One listener per pipe name: Firefox reaches us at our own `PIPE_NAME`,
    // Chrome only ever at the hardwired `CHROME_PIPE_NAME`. Same verdict, same
    // alert channel — only the name on the door differs.
    for name in [crate::browser::PIPE_NAME, crate::browser::CHROME_PIPE_NAME] {
        let (policy, rules) = (policy.connector(), policy.browser.clone());
        let blocked_tx = blocked_tx.clone();
        tokio::spawn(async move {
            crate::browser::serve(name, policy, rules, blocked_tx).await;
        });
    }
    drop(blocked_tx);
    {
        let st_blocked = state.clone();
        tokio::spawn(async move {
            while let Some(b) = blocked_rx.recv().await {
                let mut s = st_blocked.lock().await;
                match s
                    .pending
                    .iter_mut()
                    .find(|a| crate::browser::same_action(a, &b))
                {
                    // The same action again: the alert grows, the list does
                    // not.
                    Some(prev) => prev.last_at = Some(b.at),
                    None => {
                        let id = s.corr.take_id();
                        let mut a = crate::browser::alert_for(&b, id);
                        a.user = crate::procuser::of(a.pid);
                        warn!(
                            "ALERT #{} blocked {} -> {}",
                            a.id,
                            a.identity.short(),
                            b.url.as_deref().unwrap_or("-")
                        );
                        push_pending(&mut s, a);
                    }
                }
            }
        });
    }

    drop(tx);

    // Process events as long as any come.
    let st_ev = state.clone();
    let cages_ev = cages.clone();
    let alerted_ev = alerted.clone();
    #[cfg(windows)]
    let captures = Arc::new(std::sync::Mutex::new(std::collections::HashSet::new()));
    #[cfg(windows)]
    let live = policy.connector();
    #[cfg(windows)]
    let checker = crate::copies::Checker::new(
        policy.copies.clone(),
        policy.connector(),
        state.clone(),
        alerted.clone(),
    );
    tokio::spawn(async move {
        while let Some(ev) = rx.recv().await {
            // The cage hangs off the touch, not off the finding: it has to
            // be up already when nobody has sent yet. That is exactly where
            // the difference to catching up afterwards lies (ADR 0002).
            //
            // The lookup happens under the state lock, **the caging without
            // it**: the filter service answers in milliseconds, and the lock
            // would otherwise hold up the reporting loop here.
            let (outcome, touches) = {
                let mut s = st_ev.lock().await;
                (s.corr.ingest(&ev), fresh_touches(&mut s))
            };
            if !touches.is_empty() {
                let now = std::time::Instant::now();
                let mut c = cages_ev.lock().await;
                for (pid, allow) in touches {
                    c.on_touch(pid, &allow, now);
                }
            }
            let Some(o) = outcome else { continue };
            let mut s = st_ev.lock().await;
            // The learning phase's verdict, the intervention and the reason
            // live in `deelpe_core::pipeline` — the same place as in the Mac
            // service. What stands here is only what this agent can intervene
            // with, and how it files the alert.
            // A copy, not a reference: behind the `MutexGuard` lies a value,
            // and `&mut s.learner` is already holding it.
            let allow = s.corr.config().allow_processes.clone();
            // Kept for the content rules, before the learning phase drops
            // what it knows: Explorer copying out of the folder is nothing
            // new, what it copies may be.
            #[cfg(windows)]
            let copied = match (&ev, &o) {
                (Event::File(f), Outcome::New(a) | Outcome::Updated(a))
                    if matches!(a.target(), Target::Volume(_) | Target::Copy(_))
                        && !checker.rules.read().await.is_empty() =>
                {
                    let mut file = f.clone();
                    // Of a move only the new name is left to read.
                    if let (FileAction::Rename, Some(target)) = (&f.action, &f.target) {
                        file.path = target.clone();
                    }
                    Some((file, a.clone()))
                }
                _ => None,
            };
            let judged = deelpe_core::pipeline::judge(&mut s.learner, &allow, o, Utc::now());
            let cfg = s.corr.config();
            #[cfg(windows)]
            if let Some((file, alert)) = copied {
                let removed = judged.as_ref().is_some_and(|(j, _)| {
                    deelpe_core::enforce::action_for(cfg, j.alert())
                        == deelpe_core::enforce::Action::DeleteCopy
                        && copy_action(cfg, j.alert()) != CopyAction::Report
                });
                if !removed {
                    checker.queue(file, alert);
                }
            }
            let Some((mut judged, _is_new)) = judged else {
                continue;
            };
            // ETW delivers a write while the writer may still be busy.
            // Never sleep or copy file contents under the correlator lock.
            #[cfg(windows)]
            if copy_action(cfg, judged.alert()) == CopyAction::Quarantine
                && deelpe_core::enforce::action_for(cfg, judged.alert())
                    == deelpe_core::enforce::Action::DeleteCopy
            {
                if let Event::File(file) = &ev {
                    let key = (
                        judged.alert().id,
                        deelpe_core::path::norm(&file.path.to_string_lossy()),
                    );
                    let mut active = captures.lock().expect("capture queue");
                    if active.contains(&key) {
                        continue;
                    }
                    if active.len() < 8 && file.closed_file.is_some() {
                        active.insert(key.clone());
                        let captures = captures.clone();
                        let state = st_ev.clone();
                        let notify = alerted_ev.clone();
                        let live = live.clone();
                        let cfg = cfg.clone();
                        let user = crate::procuser::of(judged.alert().pid);
                        tokio::task::spawn_blocking(move || {
                            let adapter = EndpointEnforcer {
                                ev: &ev,
                                cfg: &cfg,
                                live: Some(&live),
                            };
                            deelpe_core::pipeline::enforce(&cfg, &mut judged, &adapter);
                            let mut alert = judged.into_alert();
                            alert.user = user;
                            warn!("ALERT #{} {:?}", alert.id, alert.reason);
                            file_pending(&mut state.blocking_lock(), alert);
                            captures.lock().expect("capture queue").remove(&key);
                            notify.notify_one();
                        });
                        continue;
                    }
                }
            }
            deelpe_core::pipeline::enforce(
                cfg,
                &mut judged,
                &EndpointEnforcer {
                    ev: &ev,
                    cfg,
                    #[cfg(windows)]
                    live: None,
                },
            );
            let mut a = judged.into_alert();
            a.user = crate::procuser::of(a.pid);
            warn!(
                "ALERT #{} {:?} {} -> {:?} {} B",
                a.id, a.verdict, a.identity, a.remote, a.bytes_out
            );
            file_pending(&mut s, a);
            // On an update too: the numbers in it are new.
            alerted_ev.notify_one();
        }
    });

    // Whoever stops reading produces no more events — so the expiry has to
    // run out from outside, not at the next touch.
    {
        let cages_tick = cages.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(5));
            loop {
                tick.tick().await;
                cages_tick.lock().await.expire(std::time::Instant::now());
            }
        });
    }

    info!(central = %cfg.url, "endpoint agent running");
    // Checksum of the roaming state the central server last accepted; see
    // `roaming_to_send`. Empty after a start: it goes along once.
    let mut roaming_sent = String::new();
    #[cfg(windows)]
    let mut quarantine_cursor = String::new();
    loop {
        // Fetched before the state lock so that the reporting loop does not
        // wait on a cage that is just being put up.
        let cage_health = cages.lock().await.health();
        let (status, alerts, configured, roaming) = {
            let s = state.lock().await;
            let watched: Vec<String> = s
                .corr
                .config()
                .watched
                .iter()
                .map(|p| p.display().to_string())
                .collect();
            // The same question as `unconfigured` further down, and
            // deliberately the same expression: whoever judges differently
            // here than there reports a generation it is not running at all
            // — and never gets the rules again.
            let configured = !watched.is_empty();
            let phase = serde_json::to_value(s.learner.phase(Utc::now()))
                .ok()
                .and_then(|v| v.as_str().map(str::to_string))
                .unwrap_or_default();
            (
                AgentStatus {
                    version: env!("CARGO_PKG_VERSION").into(),
                    build: deelpe_core::central::build_fingerprint().into(),
                    hostname: crate::config::hostname(),
                    fqdn: crate::config::fqdn(),
                    started_at: started,
                    sensors: sensors(&*sensor_error.lock().await, &skipped, cage_health),
                    watched,
                    learn_phase: phase,
                    shares: Vec::new(),
                    addrs: deelpe_core::netaddr::local_addrs(),
                    arch: deelpe_core::central::arch().into(),
                    learn_until: s.learner.status(Utc::now()).until,
                    guard: None,
                    content_rules: Some(vec![Egress::Browser, Egress::Copy]),
                    // The session fills it in.
                    protection: None,
                },
                s.pending.clone(),
                configured,
                cfg.non_persistent
                    .then(|| roaming_to_send(&roaming_of(&s, &st), &roaming_sent))
                    .flatten(),
            )
        };
        let mut report = Report {
            api_version: Some(API_VERSION),
            status: Some(status),
            alerts,
            // Only report what we really run: then the central leaves the
            // rules out of the answer. Without a ruleset version we report
            // none and get them with the next report.
            generation: (configured && !need_policy).then_some(st.generation),
            // What has already been carried out, so that the central ticks
            // it off and does not repeat the same command in every report.
            learn_done: st.learn_done.clone(),
            roaming: roaming.as_ref().map(|(v, _)| v.clone()),
            // `log` adds the session to it so that the read cursor only
            // moves on once it is accepted.
            ..Default::default()
        };
        // Which alerts really went along — not how many. While sending,
        // other tasks may append, and with a full backlog `push_pending`
        // throws away the oldest in the process: then the front half of the
        // list is no longer the sent one, and truncating by count would have
        // discarded unsent alerts.
        // And in which version: one that goes on meanwhile stays, or the
        // central would keep the old byte count.
        let sent: std::collections::HashMap<u64, Option<String>> =
            report.alerts.iter().map(|a| (a.id, wire(a))).collect();
        // Log lines, error counters, wait time and the renewal of the
        // certificate are the session's job; what stays here is what only
        // this agent knows.
        let result = session.send(&mut report).await;
        match result {
            Ok(resp) => {
                // Taken completely apart, without `..`: a new field in the
                // wire format breaks here instead of vanishing silently. See
                // `ReportResponse`.
                let deelpe_core::central::ReportResponse {
                    accepted_alerts,
                    accepted_access_alerts: _,
                    accepted_counts: _,
                    config: new_config,
                    learn,
                } = resp;
                let _ = accepted_alerts;
                // Picked off before the adoption: the ruleset version moves
                // into the state right away, and the update order does
                // **not** hang off the generation — an agent that already
                // runs the current one would otherwise never get a new
                // program.
                let want_update = new_config.update_to_sha256.clone();
                // The operator ended the learning phase in the dashboard. Not
                // tied to the generation either, and idempotent: the server
                // stops asking once the status says "active".
                if new_config.finish_learning {
                    let mut s = state.lock().await;
                    if s.learner.phase(Utc::now()) != deelpe_core::learn::Phase::Active {
                        s.learner.confirm();
                        info!(
                            "central: learning phase finished, {} pairs known",
                            s.learner.pair_count()
                        );
                    }
                }
                st.tally.ok(Utc::now());
                if let Some((_, digest)) = roaming {
                    roaming_sent = digest;
                }
                // An accepted report means: this program really runs. Now
                // the previous version may go.
                crate::update::cleanup_old();
                let done_sent: Vec<i64> = report.learn_done.clone();
                {
                    let mut s = state.lock().await;
                    // Only what was sent along: whatever came in meanwhile
                    // stays lying. Reported does not mean forgotten — the
                    // alert moves into the ring so that a later learn command
                    // can still find its pair.
                    let (gone, stay): (Vec<_>, Vec<_>) = std::mem::take(&mut s.pending)
                        .into_iter()
                        .partition(|a| sent.get(&a.id).is_some_and(|w| *w == wire(a)));
                    s.pending = stay;
                    for a in gone {
                        push_reported(&mut s, a);
                    }
                }
                // Ticked off is ticked off: what the central has accepted
                // does not have to be reported again.
                st.learn_done.retain(|id| !done_sent.contains(id));
                // Learn commands do not hang off the generation: they apply
                // once and come again until the agent reports them.
                if !learn.is_empty() {
                    let mut s = state.lock().await;
                    let alerts: Vec<_> = s
                        .reported
                        .iter()
                        .cloned()
                        .chain(s.pending.iter().cloned())
                        .collect();
                    let out = deelpe_core::pipeline::apply_learn(
                        &mut s.learner,
                        &alerts,
                        &learn,
                        &st.learn_done,
                    );
                    for (action, key) in &out.learned {
                        info!("central: {action:?} {key}");
                    }
                    st.learn_done.extend(out.done);
                }
                // The same question as with the file server agent, and now
                // the same expression too.
                let configured = !state.lock().await.corr.config().watched.is_empty();
                if deelpe_core::central::adopt_generation(
                    new_config.generation,
                    st.generation,
                    configured && !need_policy,
                ) {
                    need_policy = false;
                    apply(&new_config, &policy, &mut skipped).await;
                    st.generation = new_config.generation;
                    // Only the adopted version, never a merely received
                    // one: otherwise something else would apply after the
                    // next restart than does right now. Agents that already
                    // reported a generation before this version come past
                    // here exactly once via `configured`.
                    //
                    // The update order stays out: what gets stored is the
                    // ruleset version that is meant to survive a restart. An
                    // update applies once, and after the restart the agent
                    // runs the new program anyway.
                    st.central_config = Some(deelpe_core::central::AgentConfig {
                        update_to_sha256: None,
                        finish_learning: false,
                        ..new_config
                    });
                }
                #[cfg(windows)]
                if let Err(e) = crate::quarantine::exchange(
                    &session,
                    policy.connector(),
                    &mut quarantine_cursor,
                )
                .await
                {
                    warn!("central quarantine: {e:#}");
                }
                if let Some(want) = want_update {
                    if let Err(e) = crate::update::apply(&session, &want, &mut updater).await {
                        warn!("agent update: {e:#}");
                    }
                }
            }
            Err(e) => {
                st.tally.failed(&e, Utc::now());
            }
        }
        remember(&mut st, &*state.lock().await);
        // Only after the state is on disk: the new agent carries on at the
        // same read cursor, with the same backlog.
        if crate::update::restart_requested() {
            info!("stopping so the service manager starts the new program");
            // One more report before it is over.
            //
            // Log lines travel along with the **next** report — and out of
            // this process there is no next one. Without this, of all things
            // the lines that make up the whole procedure get lost ("fetching
            // it", "program replaced"): the new process starts with an empty
            // ring, and the dashboard would show only a version that changed
            // unexplained. In a product that keeps evidence, exactly that
            // belongs in the central log.
            let mut last = Report {
                api_version: Some(API_VERSION),
                generation: Some(st.generation),
                ..Default::default()
            };
            if let Err(e) = session.send(&mut last).await {
                warn!("the last report before the restart did not get through: {e:#}");
            }
            #[cfg(windows)]
            crate::browser::shut_pipes();
            return Ok(());
        }
        tokio::select! {
            _ = tokio::time::sleep(session.wait()) => {}
            // Sit out the minimum pause first, then listen for an alert. If
            // one came during the pause, there is a note lying at `Notify`
            // and `notified()` returns right away — so nothing gets lost, it
            // only goes out in a bundle.
            _ = async {
                tokio::time::sleep(MIN_REPORT_GAP).await;
                alerted.notified().await;
            } => {}
            _ = stop.changed() => {
                if *stop.borrow() {
                    // The dynamic session cleans up by itself, but only
                    // once the process is really gone. Whoever stops in an
                    // orderly way leaves nobody caged behind.
                    cages.lock().await.release_all();
                    // What came in since the last report.
                    remember(&mut st, &*state.lock().await);
                    #[cfg(windows)]
                    crate::browser::shut_pipes();
                    info!("stop signal, endpoint agent shuts down");
                    session.goodbye(st.generation).await;
                    return Ok(());
                }
            }
        }
    }
}

/// Fresh touches with their allow list — everything the cage needs, fetched
/// in one go under the state lock.
///
/// Only a **strict folder that is meant to enforce** blocks the network: a
/// merely watched one reports, nothing more — otherwise switching watching on
/// would cost function right away.
fn fresh_touches(s: &mut State) -> Vec<(u32, Vec<String>)> {
    let mut out = Vec::new();
    for (pid, origin) in s.corr.drain_tainted() {
        if let Some(allow) = s.corr.cage_allow(pid, &origin) {
            out.push((pid, allow));
        }
    }
    out
}

/// An alert the way it goes out, to tell whether it has changed since.
fn wire(a: &deelpe_core::correlate::Alert) -> Option<String> {
    serde_json::to_string(a).ok()
}

/// Carry what only lives in memory over into the state on disk.
#[cfg_attr(not(windows), allow(dead_code))]
fn remember(st: &mut AgentState, s: &State) {
    st.pending_endpoint_alerts = s.pending.clone();
    st.reported_endpoint_alerts = s.reported.clone();
    st.next_alert_id = s.corr.next_id();
    st.learner = Some(s.learner.clone());
    match st.save() {
        Ok(()) => AgentState::keep_rules(),
        Err(e) => warn!("saving state: {e:#}"),
    }
}

/// Keep a reported alert so that a learn command can still find it. The
/// oldest flies out first.
fn push_reported(s: &mut State, a: deelpe_core::correlate::Alert) {
    if let Some(x) = s.reported.iter_mut().find(|x| x.id == a.id) {
        *x = a;
        return;
    }
    if s.reported.len() >= MAX_REPORTED {
        s.reported.remove(0);
    }
    s.reported.push(a);
}

/// File a judged alert: a carry-forward replaces its predecessor, a new one
/// is appended. The user is looked up when the alert is filed, and a
/// carry-forward arriving after the process has exited finds nobody — then
/// the one the alert was first filed under stays.
pub(crate) fn file_pending(s: &mut State, mut a: deelpe_core::correlate::Alert) {
    if a.user.is_none() {
        a.user = s
            .pending
            .iter()
            .chain(s.reported.iter())
            .find(|p| p.id == a.id)
            .and_then(|p| p.user.clone());
    }
    match s.pending.iter_mut().find(|p| p.id == a.id) {
        Some(prev) => *prev = a,
        None => push_pending(s, a),
    }
}

/// What a non-persistent agent keeps with the central server (see
/// `config::Roaming`), taken from the running state.
fn roaming_of(s: &State, st: &AgentState) -> crate::config::Roaming {
    crate::config::Roaming {
        learner: Some(s.learner.clone()),
        next_alert_id: s.corr.next_id(),
        reported_endpoint_alerts: s.reported.clone(),
        learn_done: st.learn_done.clone(),
        central_config: st.central_config.clone(),
    }
}

/// The roaming state and its checksum — `None` if the central server
/// already has exactly this one (`sent`). The caller remembers the checksum
/// only once the report was accepted: a lost report sends it again.
fn roaming_to_send(r: &crate::config::Roaming, sent: &str) -> Option<(serde_json::Value, String)> {
    let v = serde_json::to_value(r).ok()?;
    let digest = deelpe_core::net::sha256_hex(v.to_string().as_bytes());
    (digest != sent).then_some((v, digest))
}

/// Append and keep the upper bound while doing it: with a central
/// unreachable for days the newest counts more than the oldest.
fn push_pending(s: &mut State, a: deelpe_core::correlate::Alert) {
    if s.pending.len() >= MAX_PENDING {
        s.pending.remove(0);
    }
    s.pending.push(a);
}

/// Translate the central's rules into the correlator's configuration.
///
/// A **relative** rule path (`GL`) cannot be resolved at the workstation: the
/// agent has no share table it could derive it from. It gets skipped — and
/// the central learns of it, otherwise the dashboard would show a green rule
/// that protects nothing.
fn to_config(c: &AgentConfig, skipped: &mut Vec<String>) -> Config {
    let usable: Vec<&Rule> = c
        .rules
        .iter()
        .filter(|r| r.enabled && crate::agent::is_absolute(&r.path))
        .collect();
    *skipped = c
        .rules
        .iter()
        .filter(|r| r.enabled && !crate::agent::is_absolute(&r.path))
        .map(|r| r.path.clone())
        .collect();
    Config::for_endpoint(
        usable.iter().map(|r| PathBuf::from(&r.path)).collect(),
        usable
            .iter()
            .filter(|r| r.strict)
            .map(|r| Strict {
                path: PathBuf::from(&r.path),
                allow: r.allow_destinations.clone(),
                enforce: r.enforce || r.windows_copy.is_some(),
                linux_copy: Default::default(),
                windows_copy: r.windows_copy,
                grants: r.grants.clone(),
            })
            .collect(),
        c.learn_days,
    )
    .with_allowed(&c.allow_processes)
}

async fn apply(c: &AgentConfig, policy: &Policy, skipped: &mut Vec<String>) {
    let cfg = to_config(c, skipped);
    let n = cfg.watched.len();
    let strict = cfg.strict.len();
    // The kernel minifilter gets the strict folders reported in the main
    // loop, every round — not here: otherwise it would stand there without a
    // policy when it is loaded or reloaded after a ruleset adoption.
    policy.adopt(cfg, &c.content_rules).await;
    // The browser enrollment tokens ride the config, not the one-time
    // installer: an operator pastes or clears them in the dashboard and the
    // change has to reach the registry here, at startup from the stored config
    // and on every generation. Best effort — a service account without
    // registry rights logs it and the browser simply stays unmanaged.
    if let Err(e) = crate::browser::install_enrollment_tokens(
        c.chrome_enrollment_token.as_deref(),
        c.edge_enrollment_token.as_deref(),
    ) {
        warn!("browser enrollment token not written ({e:#}); Chrome/Edge stay unmanaged and will not block");
    }
    info!(
        generation = c.generation,
        folders = n,
        strict,
        skipped = skipped.len(),
        "configuration applied"
    );
    for p in skipped.iter() {
        warn!(path = %p, "rule path is relative; an endpoint cannot resolve it — use the full path, e.g. \\\\srv01\\GL");
    }
}

fn sensors(err: &Option<String>, skipped: &[String], cage: Option<String>) -> Vec<SensorHealth> {
    // Dropped events are no cosmetic flaw: what is missing here the
    // correlator never saw. That belongs in the dashboard, not in the log.
    let dropped = deelpe_sensors::dropped_events();
    let etw_err = match (err, dropped) {
        (Some(e), _) => Some(e.clone()),
        (None, 0) => None,
        (None, n) => Some(format!("{n} events dropped: the engine could not keep up")),
    };
    let mut out = vec![SensorHealth {
        name: "etw".into(),
        ok: etw_err.is_none(),
        error: etw_err,
    }];
    // The network cage deliberately fails **open** (ADR 0002). That is
    // exactly why its failure has to be listed here: otherwise it no longer
    // protects and everything looks green in the dashboard.
    out.push(SensorHealth {
        name: "network cage".into(),
        ok: cage.is_none(),
        error: cage,
    });
    // Can it renew itself? Otherwise the dashboard says "outdated" and
    // "Update sent", and why nothing happens is found only by whoever opens
    // the device's log.
    out.push(crate::update::readiness());
    for p in skipped {
        out.push(SensorHealth {
            name: format!("rule {p}"),
            ok: false,
            error: Some(
                "relative path; an endpoint needs the full path, e.g. \\\\srv01\\GL".into(),
            ),
        });
    }
    out
}

/// Legacy enforced rules have no action field and delete as before.
fn copy_action(cfg: &Config, alert: &deelpe_core::correlate::Alert) -> CopyAction {
    cfg.denies(&alert.files, alert.remote, alert.remote_port)
        .and_then(|rule| rule.windows_copy)
        .unwrap_or(CopyAction::Delete)
}

struct EndpointEnforcer<'a> {
    ev: &'a Event,
    cfg: &'a deelpe_core::config::Config,
    #[cfg(windows)]
    live: Option<&'a tokio::sync::RwLock<Config>>,
}

impl deelpe_core::pipeline::Enforcer for EndpointEnforcer<'_> {
    fn delete_copy(&self, alert: &deelpe_core::correlate::Alert) -> String {
        let action = copy_action(self.cfg, alert);
        if let Event::File(f) = self.ev {
            if let (FileAction::Rename, Some(target)) = (&f.action, &f.target) {
                return self.undo_move(action, &f.path, target);
            }
        }
        match action {
            CopyAction::Report => return "copy reported only".into(),
            CopyAction::Quarantine => {
                #[cfg(windows)]
                if let (Some(live), Event::File(file)) = (self.live, self.ev) {
                    return crate::quarantine::capture(file, alert, live, false)
                        .unwrap_or_else(|e| format!("copy left in place ({e:#})"));
                }
                return "copy left in place (quarantine busy or file handle unavailable)".into();
            }
            CopyAction::Delete => {}
        }
        // Never delete anything in the protected folder itself: a mistake
        // here would clear out the share.
        match copied_file(self.ev).filter(|p| !self.cfg.is_watched(p)) {
            None => "copy NOT deleted: unknown target".into(),
            // Lock first, then delete. The permission change gets through
            // even while the copier still holds the file open — the deletion
            // does not. Without it the copy would lie there readable for up
            // to ten seconds while `delete_copy_later` tries in vain.
            Some(path) => {
                // The spelling is not enough (pentest 8840/0004): through a
                // junction a path outside can lead into the share. Lock and
                // delete decide on where the file really lies, see `enforce`.
                let protected = self.protected();
                // The original comes first, but only if this is a copy of it.
                let source = alert
                    .files
                    .first()
                    .filter(|s| s.file_name() == path.file_name())
                    .map(PathBuf::as_path);
                use crate::enforce::Outcome;
                let locked = match crate::enforce::lock_copy(path, &protected) {
                    Ok(Outcome::Refused(real)) => {
                        return format!(
                            "copy NOT deleted: it leads into the protected folder ({})",
                            real.display()
                        )
                    }
                    Ok(Outcome::Gone) => return "copy already gone".into(),
                    other => other,
                };
                match crate::enforce::delete_copy(path, source, &protected) {
                    Ok(Outcome::Refused(real)) => format!(
                        "copy NOT deleted: it leads into the protected folder ({})",
                        real.display()
                    ),
                    Ok(Outcome::Gone) => "copy already gone".into(),
                    Ok(Outcome::Done) => "copy deleted".into(),
                    Ok(Outcome::OnlyOne) => format!(
                        "copy {}, NOT deleted: the original is gone, this is the only one left",
                        if locked.is_ok() {
                            "locked"
                        } else {
                            "NOT locked"
                        }
                    ),
                    // The copier still holds the file open; keep trying in
                    // the background. Until then nobody gets at it any more.
                    Err(e) => {
                        crate::enforce::delete_copy_later(
                            path.to_path_buf(),
                            source.map(PathBuf::from),
                            protected,
                        );
                        match locked {
                            Ok(_) => format!("copy locked, deletion pending ({e})"),
                            Err(le) => {
                                format!("copy NOT deleted ({e}) and NOT locked ({le}), retrying")
                            }
                        }
                    }
                }
            }
        }
    }
}

impl EndpointEnforcer<'_> {
    fn protected(&self) -> crate::enforce::Protected {
        let cfg = self.cfg.clone();
        std::sync::Arc::new(move |p: &std::path::Path| cfg.is_watched(p))
    }

    /// A move leaves no copy to take away, only the one file. It goes back,
    /// whether the rule says quarantine or delete.
    fn undo_move(&self, action: CopyAction, from: &Path, to: &Path) -> String {
        use crate::enforce::{put_back, put_back_later, Outcome};
        if action == CopyAction::Report {
            return "move reported only".into();
        }
        let protected = self.protected();
        match put_back(from, to, &protected) {
            Ok(Outcome::Done) => "moved back".into(),
            Ok(Outcome::Refused(real)) => {
                format!("NOT moved back: the target leads to {}", real.display())
            }
            // Windows announces a move before it knows whether it succeeds.
            Ok(_) if from.exists() => "nothing was moved".into(),
            Ok(_) => "NOT moved back: the file is no longer there".into(),
            Err(e) => {
                put_back_later(from.to_path_buf(), to.to_path_buf(), protected);
                format!("not moved back yet, retrying ({e:#})")
            }
        }
    }
}

/// The file that came into being outside the protected folder at this event.
/// On `Copy` the target, on a plain write the written file itself — on Windows
/// the sensor delivers only the second case.
fn copied_file(ev: &Event) -> Option<&std::path::Path> {
    match ev {
        Event::File(f) => Some(f.target.as_deref().unwrap_or(&f.path)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use deelpe_core::central::{LearnAction, LearnCommand};
    use deelpe_core::correlate::Alert;
    use deelpe_core::identity::ProcessIdentity;
    use deelpe_core::learn::Verdict;

    const GL_DIR: &str = r"C:\Freigaben\GL";
    const GL_FILE: &str = r"C:\Freigaben\GL\Zahlen.xlsx";

    /// From the move to the file back in its folder, with real events. Needs
    /// an administrator, and ends the event session of an agent running here.
    #[cfg(windows)]
    #[ignore]
    #[tokio::test(flavor = "multi_thread")]
    async fn live_moves_out_of_a_strict_folder_are_undone() {
        let temp = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        let temp = temp.to_str().unwrap().trim_start_matches(r"\\?\");
        let dir = Path::new(temp).join(format!("deelpe-live-{}", std::process::id()));
        let (gl, out) = (dir.join("GL"), dir.join("out"));
        std::fs::create_dir_all(gl.join("sub")).unwrap();
        std::fs::create_dir_all(&out).unwrap();
        let strict = Strict {
            path: gl.clone(),
            enforce: true,
            ..Default::default()
        };
        let cfg = Config::for_endpoint(vec![gl.clone()], vec![strict], 1);
        deelpe_sensors::set_watched(deelpe_sensors::Watch::Folders {
            paths: &[gl.display().to_string()],
            taint_ttl: std::time::Duration::from_secs(60),
        });
        let (tx, mut rx) = tokio::sync::mpsc::channel(4096);
        for spec in deelpe_sensors::platform_sensors() {
            let tx = tx.clone();
            tokio::spawn(async move { (spec.make)(3).run(tx).await });
        }
        let said = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (log, live) = (said.clone(), cfg.clone());
        tokio::spawn(async move {
            let mut corr = Correlator::new(live.clone());
            let mut learner = Learner::new(1, Utc::now());
            while let Some(ev) = rx.recv().await {
                let Some(o) = corr.ingest(&ev) else { continue };
                let judged =
                    deelpe_core::pipeline::judge(&mut learner, &Default::default(), o, Utc::now());
                let Some((mut j, _)) = judged else { continue };
                let enforcer = EndpointEnforcer {
                    ev: &ev,
                    cfg: &live,
                    live: None,
                };
                deelpe_core::pipeline::enforce(&live, &mut j, &enforcer);
                let line = j.into_alert().reason.unwrap_or_default();
                println!("{line}");
                log.lock().unwrap().push(line);
            }
        });
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;

        let shell = |command: String| {
            println!("> {command}");
            let ok = std::process::Command::new("powershell")
                .args(["-NoProfile", "-Command", &command])
                .status()
                .unwrap();
            assert!(ok.success(), "{command}");
        };
        let (from, to) = (gl.display().to_string(), out.display().to_string());
        let explorer = format!(
            "$s = New-Object -ComObject Shell.Application; \
             $s.NameSpace('{to}').MoveHere('{from}\\e.txt', 20); Start-Sleep 1"
        );
        let ways = [
            ("a.txt", format!("cmd /c move '{from}\\a.txt' '{to}\\'")),
            ("b.txt", format!("Move-Item '{from}\\b.txt' '{to}\\other.txt'")),
            (
                "c.txt",
                format!("cmd /c mklink /J '{to}\\j' '{to}'; cmd /c move '{from}\\c.txt' '{to}\\j\\c.txt'"),
            ),
            (
                "d.txt",
                format!("cmd /c move '{from}\\d.txt' '{to}\\d1.txt'; cmd /c move '{to}\\d1.txt' '{to}\\d2.txt'"),
            ),
            ("e.txt", explorer),
            ("sub", format!("cmd /c move '{from}\\sub' '{to}\\sub'")),
        ];
        std::fs::write(gl.join("sub").join("x.txt"), "x").unwrap();
        for (name, command) in ways {
            let file = gl.join(name);
            if name != "sub" {
                std::fs::write(&file, name).unwrap();
            }
            shell(command);
            for _ in 0..50 {
                if file.exists() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            assert!(file.exists(), "{name} is not back");
        }
        assert!(gl.join("sub").join("x.txt").exists());
        // Within the folder nothing is undone, and what is not from there stays.
        std::fs::write(gl.join("k.txt"), "k").unwrap();
        std::fs::write(out.join("own.txt"), "own").unwrap();
        shell(format!("cmd /c move '{from}\\k.txt' '{from}\\sub\\k.txt'"));
        shell(format!("cmd /c move '{to}\\own.txt' '{to}\\own2.txt'"));
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        assert!(gl.join("sub").join("k.txt").exists());
        assert!(out.join("own2.txt").exists());
        // To another volume a move is a copy, and the mover deletes the
        // original: whatever happens to the copy, the content must survive.
        if let Ok(other) = std::env::var("DEELPE_TEST_VOLUME") {
            let names: Vec<_> = (0..10).map(|n| format!("v{n}.bin")).collect();
            for (n, name) in names.iter().enumerate() {
                std::fs::write(gl.join(name), vec![7u8; 1 + n * 4_000_000]).unwrap();
            }
            shell(format!("cmd /c move '{from}\\v*.bin' '{other}'"));
            tokio::time::sleep(std::time::Duration::from_secs(13)).await;
            for name in names {
                assert!(
                    gl.join(&name).exists() || Path::new(&other).join(&name).exists(),
                    "{name} is lost"
                );
            }
        }
        let said = said.lock().unwrap().join("\n");
        assert!(said.contains("moved back"), "{said}");
        std::fs::remove_dir(out.join("j")).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Pentest 8840/0004: `mklink /J %USERPROFILE%\in C:\Share\GL`, then
    /// a tainted process writes `in\colleague.docx`. The path is spelled
    /// outside the protected folder, so the check let it through — and the
    /// service, as SYSTEM, deleted the real file inside the share. A symbolic
    /// link stands in for the junction here; both are followed the same way.
    #[cfg(unix)]
    #[test]
    fn a_copy_that_leads_into_the_protected_folder_is_not_deleted() {
        let dir = std::env::temp_dir().join(format!("deelpe-junction-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let share = dir.join("GL");
        std::fs::create_dir_all(&share).unwrap();
        let share = std::fs::canonicalize(&share).unwrap();
        std::fs::write(share.join("colleague.docx"), b"real").unwrap();
        let link = dir.join("in");
        std::os::unix::fs::symlink(&share, &link).unwrap();

        let cfg = Config {
            watched: vec![share.clone()],
            ..Default::default()
        };
        let ev = Event::File(deelpe_core::event::FileEvent {
            closed_file: None,
            moved: None,
            at: Utc::now(),
            process: deelpe_core::event::ProcessRef {
                pid: 4242,
                ppid: None,
                responsible: None,
                path: "curl.exe".into(),
                identity: ProcessIdentity::Unknown {
                    path: "curl.exe".into(),
                },
            },
            path: link.join("colleague.docx"),
            action: deelpe_core::event::FileAction::Write,
            target: None,
            inode: None,
            nlink: None,
            argv: None,
        });
        let said = deelpe_core::pipeline::Enforcer::delete_copy(
            &EndpointEnforcer { ev: &ev, cfg: &cfg },
            &alert(1),
        );
        assert!(said.contains("NOT deleted"), "{said}");
        assert!(
            share.join("colleague.docx").exists(),
            "the file in the share is still there"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn state() -> State {
        State {
            corr: Correlator::new(Config::for_endpoint(Vec::new(), Vec::new(), 0)),
            learner: Learner::new(0, Utc::now()),
            pending: Vec::new(),
            reported: Vec::new(),
        }
    }

    fn alert(id: u64) -> Alert {
        Alert {
            id,
            at: Utc::now(),
            pid: 10,
            identity: ProcessIdentity::Signed {
                signing_id: "curl.exe".into(),
                team_id: "TEAM1".into(),
            },
            files: Vec::new(),
            remote: Some("1.2.3.4".parse().unwrap()),
            remote_port: Some(443),
            bytes_out: 1000,
            via: None,
            last_at: None,
            verdict: Verdict::New,
            reason: None,
            volume: None,
            copy_to: None,
            sender_read_directly: false,
            upload_url: None,
            content: Vec::new(),
            user: None,
        }
    }

    #[test]
    fn workstation_actions_keep_the_cage_and_respect_legacy_rules() {
        use serde_json::json;
        let mut a = alert(7);
        a.files = vec![GL_FILE.into()];
        a.remote = None;
        a.remote_port = None;
        a.verdict = Verdict::Denied;
        a.copy_to = Some(r"C:\out".into());
        for (enforce, wire, expected) in [
            (true, None, CopyAction::Delete),
            (false, Some("report"), CopyAction::Report),
            (false, Some("quarantine"), CopyAction::Quarantine),
            (true, Some("delete"), CopyAction::Delete),
        ] {
            let mut rule = json!({"id":"1","name":"example","path":GL_DIR,"strict":true,
                "enforce":enforce,"hard_max_files":1,"window_secs":60});
            if let Some(choice) = wire {
                rule["windows_copy"] = json!(choice);
            }
            let c: AgentConfig = serde_json::from_value(json!({"api_version":1,"generation":1,
                "learn_days":0,"report_interval_secs":30,"rules":[rule]}))
            .unwrap();
            let cfg = to_config(&c, &mut Vec::new());
            assert!(cfg.strict[0].enforce);
            assert_eq!(copy_action(&cfg, &a), expected);
            assert_eq!(
                deelpe_core::enforce::action_for(&cfg, &a),
                deelpe_core::enforce::Action::DeleteCopy
            );
        }
    }

    /// The reason the ring exists: a learn command inevitably comes
    /// **after** the report — whoever clicks in the dashboard has already
    /// seen the alert, after all. Until 2026-09-10 the agent emptied
    /// `pending` on sending and dropped `resp.learn`; the click never took
    /// effect, and the central kept sending the same command every 30
    /// seconds.
    #[test]
    fn a_learn_command_still_finds_an_alert_that_was_already_reported() {
        let mut s = state();
        s.learner.confirm();
        let a = alert(1);
        // Reported and out of `pending` — exactly the state the command
        // arrives in.
        push_reported(&mut s, a.clone());
        assert!(s.pending.is_empty());

        let cmds = [LearnCommand {
            id: 7,
            alert_id: 1,
            action: LearnAction::Remember,
        }];
        let alerts: Vec<_> = s
            .reported
            .iter()
            .cloned()
            .chain(s.pending.iter().cloned())
            .collect();
        let out = deelpe_core::pipeline::apply_learn(&mut s.learner, &alerts, &cmds, &[]);

        assert_eq!(out.done, vec![7], "die Anweisung muss abgehakt werden");
        assert_eq!(
            out.learned.len(),
            1,
            "und das Paar muss wirklich gelernt sein"
        );

        let mut next = alert(2);
        next.id = 2;
        assert!(
            matches!(
                s.learner.judge(&next, true, Utc::now()),
                deelpe_core::learn::Decision::Drop
            ),
            "nach dem Merken muss dasselbe Paar still sein"
        );
    }

    /// The reason [`Policy`] exists.
    ///
    /// A ruleset version has to reach the sensor, the browser connector
    /// **and** the correlator. On 2026-09-09 one of the three had a
    /// `Config::default()`, and every upload out of a strict folder went out
    /// while everything looked green in the dashboard. Back then that was
    /// fixed by the three lines standing next to each other -- which holds
    /// exactly as long as until somebody inserts something in between. Now
    /// this run-through holds it.
    ///
    /// It has only been possible since `client.rs` compiles on the Mac too.
    #[tokio::test]
    async fn adopting_a_ruleset_reaches_the_sensor_the_connector_and_the_correlator() {
        let state = Arc::new(Mutex::new(state()));
        let policy = Policy::new(state.clone());

        // Started closed: without a version no folder is protected.
        assert!(
            !deelpe_sensors::filter::wanted(GL_FILE),
            "vor der ersten Fassung darf nichts durch"
        );

        let gl = std::path::PathBuf::from(GL_DIR);
        let cfg = Config::for_endpoint(vec![gl.clone()], Vec::new(), 0);
        let rule = ContentRule {
            name: "Budget".into(),
            enabled: true,
            patterns: vec![deelpe_core::content::Pattern::Keyword {
                text: "budget".into(),
                whole_word: false,
                case_sensitive: false,
            }],
            ..Default::default()
        };
        assert!(policy.browser.read().await.is_empty());
        policy.adopt(cfg, &[rule]).await;
        assert!(!policy.browser.read().await.is_empty());

        // 1. The sensor lets the folder's events through -- and only those.
        assert!(
            deelpe_sensors::filter::wanted(GL_FILE),
            "der Sensor kennt den Ordner nicht"
        );
        assert!(!deelpe_sensors::filter::wanted(
            r"C:\Freigaben\HR\Lohn.xlsx"
        ));
        // 2. The browser connector judges on the same version.
        assert_eq!(
            policy.connector().read().await.watched,
            vec![gl.clone()],
            "der Connector haelt eine andere Fassung"
        );
        // 3. And the correlator too.
        assert_eq!(
            state.lock().await.corr.config().watched,
            vec![gl],
            "der Korrelator haelt eine andere Fassung"
        );
    }

    /// The ring keeps its upper bound, and the same alert reported twice
    /// stays one entry — otherwise the state on disk grows.
    #[test]
    fn the_reported_ring_stays_bounded_and_does_not_duplicate() {
        let mut s = state();
        for id in 0..(MAX_REPORTED as u64 + 50) {
            push_reported(&mut s, alert(id));
        }
        assert_eq!(s.reported.len(), MAX_REPORTED);
        // The oldest has given way, the newest is in there.
        assert_eq!(
            s.reported.last().expect("nicht leer").id,
            MAX_REPORTED as u64 + 49
        );

        let n = s.reported.len();
        let again = s.reported[0].clone();
        push_reported(&mut s, again);
        assert_eq!(
            s.reported.len(),
            n,
            "dieselbe Kennung darf nicht zweimal liegen"
        );
    }

    /// On a terminal server the alert names whose process it was — looked
    /// up when the alert is filed. A carry-forward arriving after the
    /// process has exited finds nobody any more; it keeps the user the
    /// first report named instead of wiping it.
    #[test]
    fn a_carry_forward_keeps_the_user_the_alert_was_filed_under() {
        let mut s = state();
        let mut first = alert(1);
        first.user = Some(deelpe_core::central::UserRef {
            source: "TS-01".into(),
            name: "anna".into(),
            domain: Some("CORP".into()),
            sid: Some("S-1-5-21-9".into()),
        });
        file_pending(&mut s, first);
        let mut later = alert(1);
        later.bytes_out = 5_000;
        file_pending(&mut s, later);
        assert_eq!(s.pending.len(), 1, "the alert grows, the list does not");
        assert_eq!(s.pending[0].bytes_out, 5_000);
        assert_eq!(
            s.pending[0].user.as_ref().map(|u| u.name.as_str()),
            Some("anna")
        );
    }

    /// A non-persistent agent keeps its state with the central server. It
    /// goes along only when it has changed since the central server last
    /// took it — a terminal server sending a hundred kilobytes of learning
    /// state twice a minute for nothing would be the largest thing on the
    /// wire.
    #[test]
    fn the_roaming_state_travels_only_when_it_changed() {
        let mut s = state();
        let mut st = AgentState::default();
        let (v, sent) = roaming_to_send(&roaming_of(&s, &st), "").expect("the first time it goes");
        assert!(roaming_to_send(&roaming_of(&s, &st), &sent).is_none());
        s.corr.take_id();
        assert!(
            roaming_to_send(&roaming_of(&s, &st), &sent).is_some(),
            "a new alert number is a change"
        );
        let (_, sent) = roaming_to_send(&roaming_of(&s, &st), "").unwrap();
        st.learn_done.push(3);
        assert!(roaming_to_send(&roaming_of(&s, &st), &sent).is_some());
        let back = crate::config::AgentState::from_roaming(Some(v), Utc::now());
        assert!(back.learner.is_some());
    }
}
