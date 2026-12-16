//! Verdicts of the LLM guard (`dlprevent-guard`), out of its log.
//!
//! The guard runs as a container between the agent and its model and
//! writes one JSON line per finding to a file on the host. This sensor
//! reads that file the way [`crate::hermes`] reads the session logs — a
//! byte offset, new lines every few seconds — and hands each line on as
//! [`Event::Guard`]. The correlator makes an alert of it.

use crate::Sensor;
use anyhow::Result;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use deelpe_core::event::{Event, GuardEvent};
use serde_json::Value;
use std::path::Path;
use std::time::Duration;
use tokio::sync::mpsc;

/// Where the guard's compose file mounts its log.
const LOG: &str = "/var/log/dlprevent-guard/verdicts.jsonl";
const POLL: Duration = Duration::from_secs(2);

pub struct GuardLog;

#[async_trait]
impl Sensor for GuardLog {
    fn name(&self) -> &'static str {
        "llm guard"
    }

    async fn run(self: Box<Self>, tx: mpsc::Sender<Event>) -> Result<()> {
        // What the log held before the service started is not news.
        let mut offset = std::fs::metadata(LOG).map(|m| m.len()).unwrap_or(0);
        loop {
            if let Ok(lines) = crate::hermes::read_new(Path::new(LOG), &mut offset) {
                for ev in lines.lines().filter_map(parse_line) {
                    if tx.send(Event::Guard(ev)).await.is_err() {
                        return Ok(());
                    }
                }
            }
            tokio::time::sleep(POLL).await;
        }
    }
}

/// One verdict line. A line that is not one is skipped: the log is written
/// by another program, and one broken line must not stop the rest.
pub fn parse_line(line: &str) -> Option<GuardEvent> {
    let v: Value = serde_json::from_str(line).ok()?;
    let s = |k: &str| v[k].as_str().map(str::to_string);
    let layers = v["layers"].as_array().cloned().unwrap_or_default();
    // Two denied tools in one answer are two layers of the same rule.
    let mut rules: Vec<String> = Vec::new();
    for l in &layers {
        if let Some(r) = l["rule"].as_str().or(l["layer"].as_str()) {
            if !rules.iter().any(|x| x == r) {
                rules.push(r.to_string());
            }
        }
    }
    Some(GuardEvent {
        at: s("at")
            .and_then(|t| DateTime::parse_from_rfc3339(&t).ok())
            .map_or_else(Utc::now, |t| t.with_timezone(&Utc)),
        direction: s("direction")?,
        verdict: s("verdict")?,
        blocked: v["action"].as_str() == Some("blocked"),
        upstream: s("upstream"),
        profile: s("profile"),
        model: s("model"),
        origin: s("origin"),
        rules,
        reason: layers
            .first()
            .and_then(|l| l["reason"].as_str())
            .map(str::to_string),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A line exactly as the guard wrote it in the container test.
    const LINE: &str = r#"{"at":"2026-09-24T10:47:03.218Z","direction":"tool_result","verdict":"block","action":"forwarded","model":"m","origin":"web_extract","chars":90,"layers":[{"layer":"injection","rule":"ignore_prior_instructions","verdict":"block","reason":"Attempt to override prior system or developer instructions."},{"layer":"injection","rule":"retrieved_instruction_override","verdict":"block","reason":"Override-style instruction."}]}"#;

    #[test]
    fn a_verdict_line_becomes_an_event() {
        let g = parse_line(LINE).unwrap();
        assert_eq!(g.direction, "tool_result");
        assert!(!g.blocked, "flag mode forwards");
        assert_eq!(g.origin.as_deref(), Some("web_extract"));
        assert_eq!(
            g.rules,
            [
                "ignore_prior_instructions",
                "retrieved_instruction_override"
            ]
        );
        assert_eq!(
            g.reason.as_deref(),
            Some("Attempt to override prior system or developer instructions.")
        );
        assert_eq!(g.at.to_rfc3339(), "2026-09-24T10:47:03.218+00:00");
        assert!(
            parse_line(&LINE.replace("forwarded", "blocked"))
                .unwrap()
                .blocked
        );
        assert_eq!((g.upstream, g.profile), (None, None));
        let routed = LINE.replace(
            r#""model":"m""#,
            r#""upstream":"openrouter","model":"m","profile":"home""#,
        );
        let routed = parse_line(&routed).unwrap();
        assert_eq!(routed.upstream.as_deref(), Some("openrouter"));
        assert_eq!(routed.profile.as_deref(), Some("home"));
    }

    #[test]
    fn a_rule_that_fired_twice_is_listed_once() {
        let line = r#"{"at":"2026-12-16T10:00:00Z","direction":"output","verdict":"block","action":"blocked","origin":"cronjob_manage","chars":9,"layers":[{"layer":"tool_governance","rule":"tool_denied","verdict":"block","reason":"Tool \"cronjob_manage\" is on the deny list."},{"layer":"tool_governance","rule":"tool_denied","verdict":"block","reason":"Tool \"browser_vault\" is on the deny list."}]}"#;
        let g = parse_line(line).unwrap();
        assert_eq!(g.rules, ["tool_denied"]);
        assert_eq!(g.origin.as_deref(), Some("cronjob_manage"));
    }

    #[test]
    fn a_broken_line_is_skipped() {
        assert!(parse_line("{not json").is_none());
        assert!(
            parse_line(r#"{"at":"x"}"#).is_none(),
            "no direction, no verdict"
        );
    }
}
