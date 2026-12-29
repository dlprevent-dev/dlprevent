//! Tamper protection, the central server's half. What the devices do is in
//! `deelpe_core::protect`.
//!
//! The devices only say what happened; whether it was allowed is decided
//! here, against the release that stands in the database. A device that
//! claims "I was released" is not believed without the code.

use crate::db::{self, AgentRow};
use crate::state::Shared;
use anyhow::Result;
use chrono::{DateTime, Duration, Utc};
use deelpe_core::central::{Protection, ProtectionState, Report, TamperEvent, TamperKind};
use deelpe_core::protect::{code_fits, code_hash, new_code, MAX_EVENTS_PER_REPORT, RELEASE_MINS};
use serde_json::json;
use sqlx::PgPool;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

pub const SETTING: &str = "tamper_protection";

/// The clocks of two machines never agree to the second.
const CLOCK_SLACK_MINS: i64 = 2;

/// A code somebody has seen is replaced after this long. For a device that
/// stays offline it goes on working: that is what it is for.
const CODE_SEEN_HOURS: i64 = 24;

/// Which agents know how to protect themselves.
pub fn applies_to(kind: &str) -> bool {
    matches!(kind, "linux" | "windows_server" | "windows_client")
}

#[derive(Clone, Copy)]
struct Window(Option<DateTime<Utc>>, Option<DateTime<Utc>>);

impl Window {
    fn covers(self, at: DateTime<Utc>) -> bool {
        let slack = Duration::minutes(CLOCK_SLACK_MINS);
        matches!((self.0, self.1), (Some(from), Some(until)) if from - slack <= at && at <= until + slack)
    }
}

fn state_of(status: Option<&serde_json::Value>) -> Option<ProtectionState> {
    serde_json::from_value(status?.get("protection")?.clone()).ok()
}

/// Take in what a report says about the agent itself, and answer with what
/// applies to this device.
///
/// `agent` is the row from **before** this report. `known_program`: is this
/// build one we sent it or hold ready for it?
pub async fn receive(
    pool: &PgPool,
    agent: &AgentRow,
    r: &Report,
    enabled: bool,
    known_program: impl FnOnce(&str) -> bool,
) -> Result<Option<Protection>> {
    let now = Utc::now();
    // A report without a status is the last one before the end; any other
    // means the agent is there.
    let last = r.tamper.last().map(|e| e.kind);
    let signed_off = match (r.status.is_some(), last) {
        (false, Some(TamperKind::Shutdown)) => Some("shutdown"),
        (false, Some(TamperKind::Stopped)) => Some("stopped"),
        _ => None,
    };
    if signed_off != agent.signed_off.as_deref() {
        sqlx::query("UPDATE agents SET signed_off = $2 WHERE id = $1")
            .bind(agent.id)
            .bind(signed_off)
            .execute(pool)
            .await?;
    }
    if !enabled || !applies_to(&agent.kind) {
        return Ok(None);
    }

    let mut window = Window(agent.maintenance_from, agent.maintenance_until);
    let mut code = agent.release_code.clone();
    for e in r.tamper.iter().take(MAX_EVENTS_PER_REPORT) {
        let at = e.at.min(now);
        match e.kind {
            TamperKind::Shutdown => {}
            TamperKind::Unlocked if fits(e, code.as_deref()) => {
                let until = at + Duration::minutes(RELEASE_MINS);
                // A longer release from the dashboard stays.
                if !window.covers(until) {
                    window = Window(Some(at), Some(until));
                }
                // Used up: the next one is made below.
                code = None;
                sqlx::query("UPDATE agents SET maintenance_from = $2, maintenance_until = $3, release_code = NULL, release_code_shown_at = NULL WHERE id = $1")
                    .bind(agent.id)
                    .bind(window.0)
                    .bind(window.1)
                    .execute(pool)
                    .await?;
                db::audit(
                    pool,
                    db::Actor::SYSTEM,
                    "agent_release_code_used",
                    json!({ "id": agent.id, "name": agent.name, "at": at, "until": window.1 }),
                )
                .await;
            }
            // A device refuses only while it is locked, so after the end of a
            // release that is an attempt and not a clock being off.
            TamperKind::Refused | TamperKind::WrongCode if window.1.is_some_and(|t| at > t) => {
                alert(pool, agent, &e.id, at, reason(e), json!(e.kind)).await?;
            }
            _ if window.covers(at) => {}
            _ => {
                alert(pool, agent, &e.id, at, reason(e), json!(e.kind)).await?;
            }
        }
    }

    // What the device itself cannot see, because it happened while the agent
    // was down. Only against a device that was protected before.
    let before = agent.status.as_ref();
    let was_locked = matches!(
        state_of(before),
        Some(ProtectionState::Locked | ProtectionState::Failed)
    );
    if let (Some(status), true, false) = (&r.status, was_locked, window.covers(now)) {
        let old = before
            .and_then(|s| s.get("build"))
            .and_then(|b| b.as_str())
            .unwrap_or_default();
        let new = status.build.as_str();
        if !old.is_empty() && !new.is_empty() && old != new && !known_program(new) {
            alert(
                pool,
                agent,
                &format!("build:{new}:{}", status.started_at.timestamp()),
                now,
                &format!("The agent program was replaced: {old} is now {new}, and this central server did not send it"),
                json!("program"),
            )
            .await?;
        }
        // Only after a restart: a running agent loses it when it was switched
        // off here, and that may be back on before its next report.
        let same_run = before.and_then(|s| s.get("started_at")) == Some(&json!(status.started_at));
        if status.protection.is_none() && !same_run {
            alert(
                pool,
                agent,
                &format!("state:{}", status.started_at.timestamp()),
                now,
                "The agent came back without its tamper protection; it is being switched on again",
                json!("state"),
            )
            .await?;
        }
    }

    let stale = agent
        .release_code_shown_at
        .is_some_and(|t| now - t > Duration::hours(CODE_SEEN_HOURS));
    // ponytail: if exactly this answer gets lost and the device never comes
    // back online, it still holds the previous hash. Keep the previous code
    // next to the new one if that ever happens to somebody.
    let code = match code.filter(|_| !stale) {
        Some(c) => c,
        None => {
            let c = new_code()?;
            sqlx::query(
                "UPDATE agents SET release_code = $2, release_code_shown_at = NULL WHERE id = $1",
            )
            .bind(agent.id)
            .bind(&c)
            .execute(pool)
            .await?;
            c
        }
    };
    Ok(Some(Protection {
        code_sha256: code_hash(&code),
        maintenance_until: window.1.filter(|t| *t > now),
    }))
}

fn fits(e: &TamperEvent, code: Option<&str>) -> bool {
    matches!((e.code.as_deref(), code), (Some(got), Some(code)) if code_fits(got, &code_hash(code)))
}

/// In our words, not the device's, except for what was changed: only the
/// device knows that.
fn reason(e: &TamperEvent) -> &str {
    match e.kind {
        TamperKind::Stopped => "The agent was stopped without a release",
        TamperKind::Killed => "The agent was killed or crashed, and has been started again",
        TamperKind::Refused => "Somebody tried to stop or remove the agent; it was refused",
        TamperKind::WrongCode => "Somebody tried to release the agent with a wrong code",
        TamperKind::Unlocked => "The agent was released with a code that is not valid here",
        TamperKind::Changed if !e.detail.is_empty() => &e.detail,
        _ => "The agent's tamper protection was touched",
    }
}

async fn alert(
    pool: &PgPool,
    agent: &AgentRow,
    id: &str,
    at: DateTime<Utc>,
    reason: &str,
    what: serde_json::Value,
) -> Result<()> {
    let cut = |s: &str, n: usize| s.chars().take(n).collect::<String>();
    sqlx::query(
        "INSERT INTO alerts (kind, agent_id, origin_name, external_id, at, verdict, reason, detail) \
         VALUES ('tamper', $1, $2, $3, $4, 'tamper', $5, $6) \
         ON CONFLICT (COALESCE(agent_id, source_id), external_id) DO NOTHING",
    )
    .bind(agent.id)
    .bind(&agent.name)
    .bind(cut(&format!("tamper:{id}"), 100))
    .bind(at)
    .bind(cut(reason, 500))
    .bind(json!({ "tamper": what }))
    .execute(pool)
    .await?;
    Ok(())
}

/// Is this device protected, given the switch for all of them? A build that
/// decides per device brings its own, see `Extension::protection_for`. Asked
/// on every report, so it answers from memory.
pub type ProtectionFor = fn(Uuid, bool) -> bool;

/// Release a device from now on. `None`: no such agent, or a revoked one.
pub async fn maintain(pool: &PgPool, id: Uuid, minutes: i64) -> Result<Option<DateTime<Utc>>> {
    Ok(sqlx::query_scalar(
        "UPDATE agents SET maintenance_from = now(), maintenance_until = now() + ($2::bigint * interval '1 minute') \
         WHERE id = $1 AND revoked_at IS NULL RETURNING maintenance_until",
    )
    .bind(id)
    .bind(minutes)
    .fetch_optional(pool)
    .await?)
}

/// Protected devices that fell silent without a word. Workstations are left
/// out: a closed lid looks exactly the same, and an alarm every evening is
/// one nobody reads. For them there is the notice by mail (`mail::run`) and
/// the event the agent sends when it is back.
async fn silent(pool: &PgPool, grace_mins: i64, protected: impl Fn(Uuid) -> bool) -> Result<u64> {
    let devices: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM agents WHERE revoked_at IS NULL")
        .fetch_all(pool)
        .await?;
    let devices: Vec<Uuid> = devices.into_iter().filter(|id| protected(*id)).collect();
    Ok(sqlx::query(
        "INSERT INTO alerts (kind, agent_id, origin_name, external_id, at, verdict, reason, detail) \
         SELECT 'tamper', id, name, 'tamper:silent:' || extract(epoch FROM last_seen)::bigint, last_seen, 'tamper', \
                'The agent fell silent without signing off: stopped by force, or the machine lost power or network', \
                '{\"tamper\": \"silent\"}' \
         FROM agents WHERE id = ANY($2) AND revoked_at IS NULL AND signed_off IS NULL AND kind IN ('linux', 'windows_server') \
           AND status->>'protection' IN ('locked', 'failed') \
           AND GREATEST(last_seen, maintenance_until) < now() - ($1::bigint * interval '1 minute') \
         ON CONFLICT (COALESCE(agent_id, source_id), external_id) DO NOTHING",
    )
    .bind(grace_mins)
    .bind(devices)
    .execute(pool)
    .await?
    .rows_affected())
}

pub async fn run(state: Shared, stop: CancellationToken) -> Result<()> {
    let started = Utc::now();
    loop {
        tokio::select! {
            _ = tokio::time::sleep(std::time::Duration::from_secs(60)) => {}
            _ = stop.cancelled() => return Ok(()),
        }
        let pass = async {
            let grace = db::setting_i64(&state.pool, "notify_agent_down_mins", 10).await?;
            // After our own downtime every agent looks silent at first.
            if Utc::now() - started < Duration::minutes(grace) {
                return anyhow::Ok(());
            }
            let all = db::setting_bool(&state.pool, SETTING, false).await?;
            silent(&state.pool, grace, |id| (state.protection_for)(id, all)).await?;
            Ok(())
        };
        if let Err(e) = pass.await {
            tracing::warn!("tamper protection: {e:#}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn agent(pool: &PgPool) -> AgentRow {
        sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {} FROM agents",
            db::AGENT_COLS
        )))
        .fetch_one(pool)
        .await
        .unwrap()
    }

    async fn enrolled(pool: &PgPool) {
        sqlx::query("INSERT INTO agents (id, name, kind, version, cert_fingerprint, cert_not_after, last_seen, status) \
                     VALUES ($1, 'FS-1', 'linux', '0', 'x', now() + interval '1 year', now(), '{\"build\":\"aaaaaaaaaaaa\",\"protection\":\"locked\"}')")
            .bind(Uuid::new_v4())
            .execute(pool)
            .await
            .unwrap();
    }

    fn event(kind: TamperKind, at: DateTime<Utc>, code: Option<&str>) -> TamperEvent {
        TamperEvent {
            id: format!("{kind:?}-{at}"),
            at,
            kind,
            detail: String::new(),
            code: code.map(Into::into),
        }
    }

    fn said(tamper: Vec<TamperEvent>) -> Report {
        Report {
            tamper,
            ..Default::default()
        }
    }

    async fn receive_from(pool: &PgPool, r: &Report) -> Protection {
        receive(pool, &agent(pool).await, r, true, |_| false)
            .await
            .unwrap()
            .unwrap()
    }

    async fn reasons(pool: &PgPool) -> Vec<String> {
        sqlx::query_scalar(
            "SELECT reason FROM alerts WHERE kind = 'tamper' AND verdict = 'tamper' ORDER BY id",
        )
        .fetch_all(pool)
        .await
        .unwrap()
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn switched_off_nothing_is_sent_and_nothing_alarms(pool: PgPool) {
        enrolled(&pool).await;
        let r = said(vec![event(TamperKind::Killed, Utc::now(), None)]);
        let a = agent(&pool).await;
        assert_eq!(
            receive(&pool, &a, &r, false, |_| false).await.unwrap(),
            None
        );
        assert!(reasons(&pool).await.is_empty());
        assert!(agent(&pool).await.release_code.is_none());
    }

    /// The same act is an alarm or not depending on the release — and what
    /// happened before the release stays one.
    #[sqlx::test(migrations = "./migrations")]
    async fn only_the_release_makes_a_stop_legitimate(pool: PgPool) {
        enrolled(&pool).await;
        let now = Utc::now();
        let stop = said(vec![event(TamperKind::Stopped, now, None)]);
        receive_from(&pool, &stop).await;
        receive_from(&pool, &stop).await;
        assert_eq!(reasons(&pool).await.len(), 1, "a repeat does not count");
        assert_eq!(agent(&pool).await.signed_off.as_deref(), Some("stopped"));

        let id = agent(&pool).await.id;
        maintain(&pool, id, 30).await.unwrap().unwrap();
        let word = receive_from(
            &pool,
            &said(vec![
                event(TamperKind::Killed, now - Duration::hours(1), None),
                event(TamperKind::Stopped, Utc::now(), None),
            ]),
        )
        .await;
        assert!(word.maintenance_until.is_some());
        assert_eq!(reasons(&pool).await.len(), 2, "only the kill before it");

        // Just over: a stop may still be the clock, a refused attempt is not.
        sqlx::query("UPDATE agents SET maintenance_until = now() - interval '10 seconds'")
            .execute(&pool)
            .await
            .unwrap();
        receive_from(
            &pool,
            &said(vec![
                event(TamperKind::Stopped, Utc::now(), None),
                event(TamperKind::Refused, Utc::now(), None),
            ]),
        )
        .await;
        assert_eq!(reasons(&pool).await.len(), 3);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn the_code_counts_once_and_a_claim_does_not(pool: PgPool) {
        enrolled(&pool).await;
        let first = receive_from(&pool, &said(vec![])).await;
        let code = agent(&pool).await.release_code.unwrap();
        assert_eq!(first.code_sha256, code_hash(&code));

        // Claimed without the code: an alarm, and no release.
        let r = said(vec![event(TamperKind::Unlocked, Utc::now(), Some("AAAA"))]);
        assert!(receive_from(&pool, &r).await.maintenance_until.is_none());
        assert_eq!(reasons(&pool).await.len(), 1);

        let used = Utc::now();
        let r = said(vec![
            event(TamperKind::Unlocked, used, Some(&code)),
            event(TamperKind::Stopped, used, None),
        ]);
        let word = receive_from(&pool, &r).await;
        assert!(word.maintenance_until.is_some());
        assert_ne!(word.code_sha256, code_hash(&code), "used up");
        assert_eq!(reasons(&pool).await.len(), 1, "the stop was allowed");
        let (n,): (i64,) = sqlx::query_as(
            "SELECT count(*) FROM audit_log WHERE action = 'agent_release_code_used'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(n, 1);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn a_program_we_did_not_send_is_an_alarm(pool: PgPool) {
        enrolled(&pool).await;
        let mut status: deelpe_core::central::AgentStatus = serde_json::from_value(json!({
            "version": "0", "build": "bbbbbbbbbbbb", "hostname": "FS-1", "started_at": Utc::now(),
            "sensors": [], "watched": [], "learn_phase": "active", "protection": "locked",
        }))
        .unwrap();
        let r = |s: &deelpe_core::central::AgentStatus| Report {
            status: Some(s.clone()),
            ..Default::default()
        };
        let a = agent(&pool).await;
        receive(&pool, &a, &r(&status), true, |b| b == "bbbbbbbbbbbb")
            .await
            .unwrap();
        assert!(reasons(&pool).await.is_empty(), "our own update");
        receive(&pool, &a, &r(&status), true, |_| false)
            .await
            .unwrap();
        assert_eq!(reasons(&pool).await.len(), 1);
        // Same program, but its state file is gone.
        status.build = "aaaaaaaaaaaa".into();
        status.protection = None;
        receive(&pool, &a, &r(&status), true, |_| false)
            .await
            .unwrap();
        assert_eq!(reasons(&pool).await.len(), 2);
        // The same without a restart: switched off and on again up here.
        let mut before = a.clone();
        before.status.as_mut().unwrap()["started_at"] = json!(status.started_at);
        receive(&pool, &before, &r(&status), true, |_| false)
            .await
            .unwrap();
        assert_eq!(reasons(&pool).await.len(), 2);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn silence_alarms_once_and_not_after_a_goodbye(pool: PgPool) {
        enrolled(&pool).await;
        assert_eq!(
            silent(&pool, 10, |_| true).await.unwrap(),
            0,
            "still reporting"
        );
        let back = |sql: &'static str| sqlx::query(sql).execute(&pool);
        back(
            "UPDATE agents SET last_seen = now() - interval '20 minutes', signed_off = 'shutdown'",
        )
        .await
        .unwrap();
        assert_eq!(
            silent(&pool, 10, |_| true).await.unwrap(),
            0,
            "it said goodbye"
        );
        back(
            "UPDATE agents SET signed_off = NULL, maintenance_until = now() - interval '1 minute'",
        )
        .await
        .unwrap();
        assert_eq!(
            silent(&pool, 10, |_| true).await.unwrap(),
            0,
            "just released"
        );
        back("UPDATE agents SET maintenance_until = NULL")
            .await
            .unwrap();
        let none = |_| false;
        assert_eq!(silent(&pool, 10, none).await.unwrap(), 0, "not protected");
        assert_eq!(silent(&pool, 10, |_| true).await.unwrap(), 1);
        assert_eq!(
            silent(&pool, 10, |_| true).await.unwrap(),
            0,
            "once per silence"
        );
    }
}
