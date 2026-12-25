//! When the staged agent program goes out.
//!
//! All of it is decided here, on the server: an agent updates when the
//! answer to its report carries an order (`AgentConfig::update_to_sha256`),
//! and not before. So a program can be fetched today and go out on Monday
//! night without anything changing on the devices.
//!
//! An order for a single device (`agents.update_requested`) is a decision
//! somebody made just now and does not wait for the plan.

use crate::auth::{bad, ApiError};
use crate::db;
use crate::state::Shared;
use chrono::{DateTime, Datelike, Duration, NaiveDateTime, NaiveTime, TimeZone, Utc};
use chrono_tz::Tz;
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

pub const PLAN: &str = "rollout";
pub const PAUSED: &str = "rollout_paused";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Only what somebody orders by hand.
    #[default]
    Manual,
    /// As soon as it is staged.
    Now,
    /// Once, from `start_at` on.
    At,
    /// Only inside the maintenance window.
    Window,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Plan {
    pub mode: Mode,
    pub start_at: Option<DateTime<Utc>>,
    /// ISO weekdays, 1 is Monday. A window past midnight belongs to the day
    /// it starts on.
    pub days: Vec<u32>,
    /// `HH:MM`, in the server's time zone (`report_timezone`).
    pub from: String,
    pub to: String,
}

impl Default for Plan {
    fn default() -> Self {
        Self {
            mode: Mode::Manual,
            start_at: None,
            days: vec![1, 2, 3, 4, 5],
            from: "22:00".into(),
            to: "05:00".into(),
        }
    }
}

fn clock(s: &str) -> Option<NaiveTime> {
    NaiveTime::parse_from_str(s, "%H:%M").ok()
}

/// A wall clock time as an instant. In the hour that spring skips there is no
/// such instant; an hour later there is.
fn instant(local: NaiveDateTime, tz: Tz) -> Option<DateTime<Utc>> {
    tz.from_local_datetime(&local)
        .earliest()
        .or_else(|| {
            tz.from_local_datetime(&(local + Duration::hours(1)))
                .earliest()
        })
        .map(|t| t.with_timezone(&Utc))
}

impl Plan {
    /// May a program staged at `staged` go out at `now`?
    ///
    /// An unreadable time keeps the window shut: nothing going out is the
    /// failure somebody notices without harm.
    pub fn is_open(&self, now: DateTime<Utc>, staged: DateTime<Utc>, tz: Tz) -> bool {
        match self.mode {
            Mode::Manual => false,
            Mode::Now => true,
            // Only what lay here by then. A date is a decision about that
            // program: the one fetched next month needs its own.
            Mode::At => self.start_at.is_some_and(|s| now >= s && staged <= s),
            Mode::Window => {
                let (Some(from), Some(to)) = (clock(&self.from), clock(&self.to)) else {
                    return false;
                };
                let local = now.with_timezone(&tz).naive_local();
                let (t, today) = (local.time(), local.weekday());
                let on = |d: chrono::Weekday| self.days.contains(&d.number_from_monday());
                if from < to {
                    on(today) && t >= from && t < to
                } else {
                    (on(today) && t >= from) || (on(today.pred()) && t < to)
                }
            }
        }
    }

    /// The first moment from `after` on at which it may go out.
    pub fn next_open(
        &self,
        after: DateTime<Utc>,
        staged: DateTime<Utc>,
        tz: Tz,
    ) -> Option<DateTime<Utc>> {
        if self.is_open(after, staged, tz) {
            return Some(after);
        }
        match self.mode {
            Mode::At => self.start_at.filter(|s| *s > after && staged <= *s),
            Mode::Window => {
                let from = clock(&self.from)?;
                let today = after.with_timezone(&tz).date_naive();
                (0..=8).find_map(|n| {
                    let day = today + Duration::days(n);
                    if !self.days.contains(&day.weekday().number_from_monday()) {
                        return None;
                    }
                    instant(day.and_time(from), tz).filter(|t| *t > after)
                })
            }
            _ => None,
        }
    }
}

/// What another build says about one device before the plan is asked, see
/// `Extension::update_gate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gate {
    /// The plan decides.
    Follow,
    /// It goes first, without waiting for the time in the plan.
    Now,
    /// Not yet; the instant from which the plan decides, when it is known.
    Hold(Option<DateTime<Utc>>),
}

/// Asked in every answer to an agent, with the agent and the checksum of the
/// program staged for it: it has to answer from memory.
pub type UpdateGate = fn(Uuid, &str) -> Gate;

/// What the answer to an agent needs, read together with the other settings.
#[derive(Debug, Clone)]
pub struct Current {
    pub plan: Plan,
    pub paused: bool,
    pub tz: Tz,
}

impl Current {
    pub const KEYS: [&'static str; 3] = [PLAN, PAUSED, "report_timezone"];

    /// From stored settings. A plan that cannot be read is no plan: nothing
    /// goes out.
    pub fn from_settings<'a>(get: impl Fn(&str) -> Option<&'a serde_json::Value>) -> Self {
        Self {
            plan: get(PLAN)
                .and_then(|v| serde_json::from_value(v.clone()).ok())
                .unwrap_or_default(),
            paused: get(PAUSED).and_then(|v| v.as_bool()).unwrap_or(false),
            tz: get("report_timezone")
                .and_then(|v| v.as_str())
                .and_then(|s| s.parse().ok())
                .unwrap_or(Tz::UTC),
        }
    }

    pub async fn load(pool: &sqlx::PgPool) -> anyhow::Result<Self> {
        let m = db::settings_map(pool, &Self::KEYS).await?;
        Ok(Self::from_settings(|k| m.get(k)))
    }

    /// Does the plan send this program to this device now?
    pub fn sends(&self, gate: Gate, now: DateTime<Utc>, staged: DateTime<Utc>) -> bool {
        if self.paused || self.plan.mode == Mode::Manual {
            return false;
        }
        match gate {
            Gate::Follow => self.plan.is_open(now, staged, self.tz),
            Gate::Now => true,
            Gate::Hold(_) => false,
        }
    }

    /// Would a program staged this minute go straight out?
    pub fn rolls_out_at_once(&self) -> bool {
        let now = Utc::now();
        self.sends(Gate::Follow, now, now)
    }
}

/// A device that can replace its own program, next to the one staged for it.
#[derive(Debug, Clone)]
pub struct Device {
    pub id: Uuid,
    pub name: String,
    /// `windows`, `linux-amd64` or `linux-arm64`.
    pub platform: &'static str,
    /// Checksum of the program staged for its platform.
    pub sha: String,
    pub staged_at: DateTime<Utc>,
    pub outdated: bool,
    pub online: bool,
    pub requested: bool,
    /// When it was first told to fetch **this** program.
    pub sent_at: Option<DateTime<Utc>>,
}

/// An update is a download of a few megabytes and a restart of the service.
/// Whoever still runs the old program this long after being told has failed:
/// the agent gives up after three attempts, and one that did not come back
/// up says nothing at all.
// ponytail: a laptop shut within seconds of the order counts too, until it
// is back; that needs a distinct "attempt failed" from the agent.
pub const FAILED_AFTER_MINS: i64 = 15;

impl Device {
    pub fn failed(&self, now: DateTime<Utc>) -> bool {
        self.outdated
            && self
                .sent_at
                .is_some_and(|t| now - t > Duration::minutes(FAILED_AFTER_MINS))
    }
}

/// Every device an update can reach: not revoked, able to replace itself,
/// a program staged for its platform, and saying which one it runs.
pub async fn fleet(st: &Shared) -> anyhow::Result<Vec<Device>> {
    let interval = db::setting_i64(&st.pool, "report_interval_secs", 30).await?;
    let rows: Vec<db::AgentRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {} FROM agents WHERE revoked_at IS NULL ORDER BY name",
        db::AGENT_COLS
    )))
    .fetch_all(&st.pool)
    .await?;
    // One look at the file system per platform, not one per agent.
    let mut staged = std::collections::HashMap::new();
    let now = Utc::now();
    Ok(rows
        .into_iter()
        .filter_map(|a| {
            let field = |k: &str| {
                a.status
                    .as_ref()
                    .and_then(|s| s.get(k))
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
            };
            let platform = crate::binaries::self_replacing_platform(&a.kind, field("arch"))?;
            let (sha, staged_at) = staged
                .entry(platform)
                .or_insert_with(|| crate::binaries::staged(st, platform))
                .clone()?;
            let build = field("build");
            if build.is_empty() {
                return None;
            }
            Some(Device {
                id: a.id,
                outdated: deelpe_core::central::update_due(&sha, build),
                online: a
                    .last_seen
                    .is_some_and(|t| now - t < Duration::seconds(interval * 3)),
                requested: a.update_requested.is_some(),
                sent_at: a
                    .update_sent_at
                    .filter(|_| a.update_sent_sha.as_deref() == Some(sha.as_str())),
                name: a.name,
                platform,
                sha,
                staged_at,
            })
        })
        .collect())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// Nothing planned for what is staged.
    Idle,
    /// The plan's time has not come.
    Waiting,
    Running,
    /// Another build holds the devices back ([`Gate::Hold`]).
    Held,
    Paused,
    Done,
}

#[derive(Serialize)]
pub struct View {
    #[serde(flatten)]
    plan: Plan,
    /// `start_at` as the form takes it, in `timezone`.
    start_local: Option<String>,
    timezone: String,
    stage: Stage,
    next_start: Option<DateTime<Utc>>,
    total: usize,
    done: usize,
}

fn stage(
    cur: &Current,
    fleet: &[(Device, Gate)],
    now: DateTime<Utc>,
) -> (Stage, Option<DateTime<Utc>>) {
    let open: Vec<_> = fleet.iter().filter(|(d, _)| d.outdated).collect();
    if open.is_empty() {
        return (
            if fleet.is_empty() {
                Stage::Idle
            } else {
                Stage::Done
            },
            None,
        );
    }
    if cur.paused {
        return (Stage::Paused, None);
    }
    // The ones ordered by hand go at any time. What the rollout is doing is
    // what the others are waiting for.
    let open: Vec<_> = open.into_iter().filter(|(d, _)| !d.requested).collect();
    if open.is_empty() || open.iter().any(|(d, g)| cur.sends(*g, now, d.staged_at)) {
        return (Stage::Running, None);
    }
    let next = open
        .iter()
        .filter_map(|(d, g)| {
            let from = match g {
                Gate::Hold(until) => (*until)?.max(now),
                _ => now,
            };
            cur.plan.next_open(from, d.staged_at, cur.tz)
        })
        .min();
    let held = open.iter().all(|(_, g)| matches!(g, Gate::Hold(_)));
    match (cur.plan.mode, held, next) {
        (Mode::Manual, ..) => (Stage::Idle, None),
        (_, true, next) => (Stage::Held, next),
        (_, false, None) => (Stage::Idle, None),
        (_, false, next) => (Stage::Waiting, next),
    }
}

pub(crate) async fn view(st: &Shared) -> anyhow::Result<View> {
    let cur = Current::load(&st.pool).await?;
    let fleet: Vec<_> = fleet(st)
        .await?
        .into_iter()
        .map(|d| {
            let g = (st.update_gate)(d.id, &d.sha);
            (d, g)
        })
        .collect();
    let (stage, next_start) = stage(&cur, &fleet, Utc::now());
    Ok(View {
        start_local: cur.plan.start_at.map(|t| {
            t.with_timezone(&cur.tz)
                .format("%Y-%m-%dT%H:%M")
                .to_string()
        }),
        timezone: cur.tz.name().into(),
        stage,
        next_start,
        total: fleet.len(),
        done: fleet.iter().filter(|(d, _)| !d.outdated).count(),
        plan: cur.plan,
    })
}

#[derive(Deserialize)]
pub(crate) struct Body {
    mode: Mode,
    /// `YYYY-MM-DDTHH:MM`, in the server's time zone.
    #[serde(default)]
    start_local: Option<String>,
    days: Vec<u32>,
    from: String,
    to: String,
}

pub(crate) fn check(b: Body, tz: Tz, now: DateTime<Utc>) -> Result<Plan, ApiError> {
    let start_at = match (b.mode, b.start_local.as_deref()) {
        (Mode::At, Some(s)) => {
            let t = NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M")
                .ok()
                .and_then(|l| instant(l, tz))
                .ok_or_else(|| bad("the start is not a date and a time"))?;
            if t <= now {
                return Err(bad("the start is in the past"));
            }
            Some(t)
        }
        (Mode::At, None) => return Err(bad("a start is missing")),
        _ => None,
    };
    let mut days = b.days;
    days.sort_unstable();
    days.dedup();
    if days.iter().any(|d| !(1..=7).contains(d)) {
        return Err(bad("days are 1 (Monday) to 7 (Sunday)"));
    }
    if b.mode == Mode::Window && days.is_empty() {
        return Err(bad("choose at least one day"));
    }
    match (clock(&b.from), clock(&b.to)) {
        (Some(f), Some(t)) if f != t => {}
        (Some(_), Some(_)) => return Err(bad("the window begins and ends at the same time")),
        _ => return Err(bad("times are HH:MM")),
    }
    Ok(Plan {
        mode: b.mode,
        start_at,
        days,
        from: b.from,
        to: b.to,
    })
}

/// An order was given for the program lying there at the time. Another one is
/// about to take its place: whoever has not fetched it yet waits for the plan
/// again, or for a new order. Called before the swap, so that no report in
/// between gets the new program on the old order.
pub async fn withdraw_orders(st: &Shared, platform: &str, bytes: &[u8]) -> anyhow::Result<()> {
    use sha2::{Digest, Sha256};
    let new = crate::binaries::hex(&Sha256::digest(bytes));
    if crate::binaries::sha256_of(st, platform).as_deref() == Some(new.as_str()) {
        return Ok(());
    }
    let ids: Vec<Uuid> = sqlx::query_as::<_, (Uuid, String, Option<String>)>(
        "SELECT id, kind, status->>'arch' FROM agents WHERE update_requested IS NOT NULL OR update_sent_at IS NOT NULL",
    )
    .fetch_all(&st.pool)
    .await?
    .into_iter()
    .filter(|(_, kind, arch)| {
        let arch = arch.as_deref().unwrap_or_default();
        crate::binaries::self_replacing_platform(kind, arch) == Some(platform)
    })
    .map(|(id, ..)| id)
    .collect();
    sqlx::query("UPDATE agents SET update_requested = NULL, update_sent_at = NULL, update_sent_sha = NULL WHERE id = ANY($1)")
        .bind(&ids)
        .execute(&st.pool)
        .await?;
    Ok(())
}

/// Nothing more goes out, open orders for single devices included. What a
/// device already fetched stays.
pub async fn pause(pool: &sqlx::PgPool) -> anyhow::Result<()> {
    db::set_setting(pool, PAUSED, json!(true)).await?;
    sqlx::query("UPDATE agents SET update_requested = NULL WHERE update_requested IS NOT NULL")
        .execute(pool)
        .await?;
    Ok(())
}

/// Every device that is behind, now: the order the button on a single row
/// gives, for all of them. Devices that are offline find it when they return.
/// Back comes how many were asked.
pub async fn start(st: &Shared) -> anyhow::Result<u64> {
    let ids: Vec<Uuid> = fleet(st)
        .await?
        .into_iter()
        .filter(|d| d.outdated && !d.requested)
        .map(|d| d.id)
        .collect();
    db::set_setting(&st.pool, PAUSED, json!(false)).await?;
    Ok(
        sqlx::query("UPDATE agents SET update_requested = now(), update_sent_at = NULL, update_sent_sha = NULL WHERE id = ANY($1)")
            .bind(&ids)
            .execute(&st.pool)
            .await?
            .rows_affected(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const TZ: Tz = chrono_tz::Europe::Zurich;

    /// Local time in Zurich as an instant.
    fn at(s: &str) -> DateTime<Utc> {
        instant(
            NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M").unwrap(),
            TZ,
        )
        .unwrap()
    }

    fn window(days: &[u32], from: &str, to: &str) -> Plan {
        Plan {
            mode: Mode::Window,
            days: days.to_vec(),
            from: from.into(),
            to: to.into(),
            ..Plan::default()
        }
    }

    /// 2026-12-25 is a Friday.
    #[test]
    fn a_window_past_midnight_belongs_to_the_day_it_starts_on() {
        let p = window(&[1, 2, 3, 4, 5], "22:00", "05:00");
        let open = |s: &str| p.is_open(at(s), at("2026-12-01 12:00"), TZ);
        assert!(!open("2026-12-25 21:59"));
        assert!(open("2026-12-25 22:00"));
        assert!(open("2026-12-26 04:59"), "Friday's window, on Saturday");
        assert!(!open("2026-12-26 05:00"));
        assert!(!open("2026-12-26 23:00"), "Saturday is not chosen");
        assert!(!open("2026-12-28 04:00"), "Sunday had no window");

        let next = |s: &str| p.next_open(at(s), at("2026-12-01 12:00"), TZ);
        assert_eq!(next("2026-12-26 05:00"), Some(at("2026-12-28 22:00")));
        assert_eq!(next("2026-12-26 03:00"), Some(at("2026-12-26 03:00")));

        let day = window(&[6], "08:00", "12:00");
        assert!(day.is_open(at("2026-12-26 08:00"), at("2026-12-01 12:00"), TZ));
        assert!(!day.is_open(at("2026-12-26 12:00"), at("2026-12-01 12:00"), TZ));
        // Just missed: a week later, not never.
        assert_eq!(
            day.next_open(at("2026-12-26 12:00"), at("2026-12-01 12:00"), TZ),
            Some(at("2027-01-02 08:00"))
        );
    }

    /// 2026-03-29, 02:00 to 03:00 does not exist in Zurich.
    #[test]
    fn a_window_in_the_skipped_hour_still_opens() {
        let p = window(&[7], "02:30", "04:00");
        let staged = at("2026-03-01 12:00");
        assert_eq!(
            p.next_open(at("2026-03-29 01:00"), staged, TZ),
            Some(at("2026-03-29 03:30"))
        );
        assert!(p.is_open(at("2026-03-29 03:30"), staged, TZ));
    }

    #[test]
    fn a_date_covers_only_the_program_that_lay_there_by_then() {
        let p = Plan {
            mode: Mode::At,
            start_at: Some(at("2026-12-28 22:00")),
            ..Plan::default()
        };
        let (before, after) = (at("2026-12-23 10:00"), at("2027-01-15 10:00"));
        assert!(!p.is_open(at("2026-12-28 21:59"), before, TZ));
        assert_eq!(p.next_open(before, before, TZ), p.start_at);
        assert!(p.is_open(at("2027-01-20 10:00"), before, TZ));
        assert!(
            !p.is_open(at("2027-01-20 10:00"), after, TZ),
            "next version"
        );
        assert_eq!(p.next_open(after, after, TZ), None);
    }

    #[test]
    fn a_plan_nobody_can_read_sends_nothing() {
        for v in [
            json!("now"),
            json!({"mode": "sometimes"}),
            json!({"mode": "window", "from": "late"}),
        ] {
            let c = Current::from_settings(|k| (k == PLAN).then_some(&v));
            assert!(!c.rolls_out_at_once(), "{v}");
        }
        let v = json!({"mode": "now"});
        assert!(Current::from_settings(|k| (k == PLAN).then_some(&v)).rolls_out_at_once());
    }

    #[test]
    fn the_gate_comes_before_the_plan_and_the_pause_before_both() {
        let mut c = Current {
            plan: Plan {
                mode: Mode::At,
                start_at: Some(at("2026-12-28 22:00")),
                ..Plan::default()
            },
            paused: false,
            tz: TZ,
        };
        let (early, late, staged) = (
            at("2026-12-24 12:00"),
            at("2026-12-28 23:00"),
            at("2026-12-23 12:00"),
        );
        assert!(c.sends(Gate::Now, early, staged));
        assert!(!c.sends(Gate::Follow, early, staged));
        assert!(c.sends(Gate::Follow, late, staged));
        assert!(!c.sends(Gate::Hold(None), late, staged));

        let dev = |outdated| Device {
            id: Uuid::nil(),
            name: "a".into(),
            platform: "windows",
            sha: "s".into(),
            staged_at: staged,
            outdated,
            online: true,
            requested: false,
            sent_at: None,
        };
        let s = |c: &Current, g, now| stage(c, &[(dev(false), Gate::Now), (dev(true), g)], now);
        assert_eq!(
            s(&c, Gate::Follow, early),
            (Stage::Waiting, Some(at("2026-12-28 22:00")))
        );
        assert_eq!(s(&c, Gate::Follow, late).0, Stage::Running);
        assert_eq!(s(&c, Gate::Hold(None), late), (Stage::Held, None));
        // Released after the date: from then on, not from the date.
        let until = at("2026-12-30 09:00");
        assert_eq!(
            s(&c, Gate::Hold(Some(until)), late),
            (Stage::Held, Some(until))
        );
        assert_eq!(stage(&c, &[(dev(false), Gate::Now)], late).0, Stage::Done);
        // One device ordered by hand (and perhaps switched off for weeks) is
        // not the rollout: the others still wait for their date.
        let mut asked = dev(true);
        asked.requested = true;
        let both = [(asked, Gate::Follow), (dev(true), Gate::Follow)];
        assert_eq!(stage(&c, &both, early).0, Stage::Waiting);
        assert_eq!(stage(&c, &both[..1], early).0, Stage::Running);

        c.paused = true;
        assert!(!c.sends(Gate::Now, late, staged));
        assert_eq!(s(&c, Gate::Now, late).0, Stage::Paused);
        c.paused = false;
        c.plan.mode = Mode::Manual;
        assert!(!c.sends(Gate::Now, late, staged));
        assert_eq!(s(&c, Gate::Follow, late).0, Stage::Idle);
    }

    #[test]
    fn a_plan_is_checked_before_it_is_kept() {
        let now = at("2026-12-23 12:00");
        let body = |mode, start: Option<&str>, days: &[u32], from: &str, to: &str| Body {
            mode,
            start_local: start.map(Into::into),
            days: days.to_vec(),
            from: from.into(),
            to: to.into(),
        };
        let ok = |b| check(b, TZ, now).is_ok();
        assert_eq!(
            check(
                body(Mode::At, Some("2026-12-28T22:00"), &[], "22:00", "05:00"),
                TZ,
                now
            )
            .ok()
            .and_then(|p| p.start_at),
            Some(at("2026-12-28 22:00"))
        );
        assert!(!ok(body(
            Mode::At,
            Some("2026-12-23T11:59"),
            &[],
            "22:00",
            "05:00"
        )));
        assert!(!ok(body(Mode::At, None, &[], "22:00", "05:00")));
        assert!(!ok(body(Mode::Window, None, &[], "22:00", "05:00")));
        assert!(!ok(body(Mode::Window, None, &[8], "22:00", "05:00")));
        assert!(!ok(body(Mode::Window, None, &[1], "22:00", "22:00")));
        assert!(!ok(body(Mode::Window, None, &[1], "25:00", "05:00")));
        assert!(ok(body(Mode::Window, None, &[1], "22:00", "05:00")));
    }
}
