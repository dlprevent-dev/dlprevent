//! Folder rules: create, change, delete.

use super::*;

// ---------- Rules ----------

#[derive(Deserialize)]
pub(super) struct RuleBody {
    name: String,
    path: String,
    #[serde(default = "scope_all")]
    scope: String,
    #[serde(default)]
    agent_id: Option<Uuid>,
    #[serde(default)]
    source_id: Option<Uuid>,
    #[serde(default)]
    allowed_groups: Vec<String>,
    #[serde(default)]
    lockdown: bool,
    #[serde(default)]
    strict: bool,
    #[serde(default)]
    allow_destinations: Vec<String>,
    #[serde(default)]
    enforce: bool,
    #[serde(default)]
    linux_copy: deelpe_core::config::LinuxCopy,
    #[serde(default)]
    windows_copy: Option<deelpe_core::config::CopyAction>,
    #[serde(default)]
    linux_guard: Option<Vec<String>>,
    /// Left out, there are none: that refuses more, never less.
    #[serde(default)]
    linux_guard_exceptions: Vec<deelpe_core::config::GuardException>,
    #[serde(default = "d100")]
    hard_max_files: i32,
    #[serde(default = "d60")]
    window_secs: i32,
    #[serde(default)]
    ad_lock: bool,
    #[serde(default = "dtrue")]
    enabled: bool,
}
fn scope_all() -> String {
    "all".into()
}
fn d100() -> i32 {
    100
}
fn d60() -> i32 {
    60
}

impl RuleBody {
    fn validate(&mut self) -> Result<(), ApiError> {
        self.name = self.name.trim().to_string();
        self.path = self.path.trim().to_string();
        if self.name.is_empty() {
            return Err(bad("name is missing"));
        }
        if self.path.len() < 2 {
            return Err(bad("path is missing"));
        }
        match self.scope.as_str() {
            "all" => {
                self.agent_id = None;
                self.source_id = None;
            }
            "agent" if self.agent_id.is_some() => self.source_id = None,
            "source" if self.source_id.is_some() => self.agent_id = None,
            _ => return Err(bad("scope needs an agent or a source")),
        }
        if !(1..=100_000).contains(&self.hard_max_files) {
            return Err(bad("hard limit: 1 to 100000 files"));
        }
        if !(10..=3600).contains(&self.window_secs) {
            return Err(bad("window: 10 to 3600 seconds"));
        }
        self.allowed_groups = self
            .allowed_groups
            .iter()
            .map(|g| g.trim().to_string())
            .filter(|g| !g.is_empty())
            .collect();
        self.allow_destinations = self
            .allow_destinations
            .iter()
            .map(|d| d.trim().to_string())
            .filter(|d| !d.is_empty())
            .collect();
        for d in &self.allow_destinations {
            deelpe_core::allow::validate(d).map_err(bad)?;
        }
        // "Stop the sender" without strict mode would have nothing to react
        // to. The allow list stays: whoever switches strict mode off for a
        // moment should not have to type it in again.
        if !self.strict {
            self.enforce = false;
        }
        if let Some(processes) = &self.linux_guard {
            if self.scope == "source"
                || !self.path.starts_with('/')
                || !self
                    .path
                    .split('/')
                    .skip(1)
                    .all(|c| !matches!(c, "" | "." | ".."))
            {
                return Err(bad("An open guard needs an absolute Linux folder path without dot segments or a trailing slash"));
            }
            if processes
                .iter()
                .any(|s| s.trim().is_empty() || s.trim() != s)
            {
                return Err(bad(
                    "Remove blank guard entries and leading or trailing spaces",
                ));
            }
            for e in &self.linux_guard_exceptions {
                e.validate().map_err(bad)?;
            }
        } else {
            self.linux_guard_exceptions.clear();
        }
        if !self.enforce {
            self.linux_copy = Default::default();
        }
        if self
            .linux_copy
            .exempt_processes
            .iter()
            .any(|p| !p.starts_with('/') || p.trim() != p)
        {
            return Err(bad(
                "Linux copy exemptions require absolute executable paths",
            ));
        }
        Ok(())
    }
}

pub(super) async fn rules(State(st): State<Shared>, _u: Operator) -> R<Vec<RuleRow>> {
    let mut rules = db::all_rules(&st.pool).await?;
    // Without an endpoint there is nobody the rule could miss.
    let endpoints: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM agents WHERE kind <> 'windows_server' AND revoked_at IS NULL)",
    )
    .fetch_one(&st.pool)
    .await?;
    if endpoints {
        let servers = db::file_servers(&st.pool).await?;
        for r in &mut rules {
            r.misses_endpoints = crate::agent::misses_endpoints(r, &servers);
        }
    }
    Ok(Json(rules))
}

pub(super) async fn create_rule(
    State(st): State<Shared>,
    Admin(user): Admin,
    Json(mut b): Json<RuleBody>,
) -> R<RuleRow> {
    b.validate()?;
    let row: RuleRow = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "INSERT INTO rules (name, path, scope, agent_id, source_id, allowed_groups, lockdown, strict, allow_destinations, enforce, hard_max_files, window_secs, ad_lock, enabled, linux_copy, linux_guard, windows_copy, linux_guard_exceptions) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18) RETURNING {RULE_COLS}"
    )))
    .bind(&b.name)
    .bind(&b.path)
    .bind(&b.scope)
    .bind(b.agent_id)
    .bind(b.source_id)
    .bind(&b.allowed_groups)
    .bind(b.lockdown)
    .bind(b.strict)
    .bind(&b.allow_destinations)
    .bind(b.enforce)
    .bind(b.hard_max_files)
    .bind(b.window_secs)
    .bind(b.ad_lock)
    .bind(b.enabled)
    .bind(sqlx::types::Json(&b.linux_copy))
    .bind(&b.linux_guard)
    // Older API callers creating an enforced rule expect deletion.
    .bind(sqlx::types::Json(b.windows_copy.unwrap_or(if b.enforce {
        deelpe_core::config::CopyAction::Delete
    } else {
        deelpe_core::config::CopyAction::Report
    })))
    .bind(sqlx::types::Json(&b.linux_guard_exceptions))
    .fetch_one(&st.pool)
    .await?;
    db::bump_generation(&st.pool).await?;
    db::audit(
        &st.pool,
        (&user).into(),
        "rule_create",
        serde_json::to_value(&row).unwrap_or_default(),
    )
    .await;
    Ok(Json(row))
}

pub(super) async fn update_rule(
    State(st): State<Shared>,
    Admin(user): Admin,
    Path(id): Path<Uuid>,
    Json(mut b): Json<RuleBody>,
) -> R<RuleRow> {
    b.validate()?;
    let row: Option<RuleRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "UPDATE rules SET name = $2, path = $3, scope = $4, agent_id = $5, source_id = $6, allowed_groups = $7, lockdown = $8, strict = $9, allow_destinations = $10, enforce = $11, hard_max_files = $12, window_secs = $13, ad_lock = $14, enabled = $15, linux_copy = $16, linux_guard = $17, windows_copy = COALESCE($18, windows_copy), linux_guard_exceptions = $19, updated_at = now() \
         WHERE id = $1 RETURNING {RULE_COLS}"
    )))
    .bind(id)
    .bind(&b.name)
    .bind(&b.path)
    .bind(&b.scope)
    .bind(b.agent_id)
    .bind(b.source_id)
    .bind(&b.allowed_groups)
    .bind(b.lockdown)
    .bind(b.strict)
    .bind(&b.allow_destinations)
    .bind(b.enforce)
    .bind(b.hard_max_files)
    .bind(b.window_secs)
    .bind(b.ad_lock)
    .bind(b.enabled)
    .bind(sqlx::types::Json(&b.linux_copy))
    .bind(&b.linux_guard)
    .bind(b.windows_copy.map(sqlx::types::Json))
    .bind(sqlx::types::Json(&b.linux_guard_exceptions))
    .fetch_optional(&st.pool)
    .await?;
    let row = row.ok_or_else(not_found)?;
    db::bump_generation(&st.pool).await?;
    db::audit(
        &st.pool,
        (&user).into(),
        "rule_update",
        serde_json::to_value(&row).unwrap_or_default(),
    )
    .await;
    Ok(Json(row))
}

pub(super) async fn delete_rule(
    State(st): State<Shared>,
    Admin(user): Admin,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let n = sqlx::query("DELETE FROM rules WHERE id = $1")
        .bind(id)
        .execute(&st.pool)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(not_found());
    }
    db::bump_generation(&st.pool).await?;
    db::audit(&st.pool, (&user).into(), "rule_delete", json!({ "id": id })).await;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule_body(strict: bool, enforce: bool, allow: &[&str]) -> RuleBody {
        RuleBody {
            name: " GL ".into(),
            path: "/srv/GL".into(),
            scope: "all".into(),
            agent_id: None,
            source_id: None,
            allowed_groups: vec![],
            lockdown: false,
            strict,
            allow_destinations: allow.iter().map(|s| s.to_string()).collect(),
            enforce,
            linux_copy: Default::default(),
            windows_copy: None,
            linux_guard: None,
            linux_guard_exceptions: vec![],
            hard_max_files: 100,
            window_secs: 60,
            ad_lock: false,
            enabled: true,
        }
    }

    #[test]
    fn copy_action_requires_enforce_and_absolute_exemptions() {
        use deelpe_core::config::CopyAction;
        let mut b = rule_body(true, true, &[]);
        b.linux_copy.action = CopyAction::Quarantine;
        b.linux_copy.exempt_processes.push("cp".into());
        assert!(b.validate().is_err());
        b.linux_copy.exempt_processes = vec!["/usr/bin/cp".into()];
        assert!(b.validate().is_ok());
        assert_eq!(b.linux_copy.action, CopyAction::Quarantine);
        b.enforce = false;
        assert!(b.validate().is_ok());
        assert!(b.linux_copy.is_default());
    }

    #[test]
    fn a_guard_can_deny_every_program_but_needs_a_linux_path() {
        let mut b = rule_body(false, false, &[]);
        b.linux_guard = Some(vec![]);
        assert!(b.validate().is_ok());
        for path in ["GL", "/srv/..", "//", "/./", "/srv/../etc"] {
            b.path = path.into();
            assert!(b.validate().is_err());
        }
    }

    #[test]
    fn a_guard_exception_takes_addresses_and_networks_only() {
        use deelpe_core::config::{GuardException, GuardProtocol};
        let with = |protocol, from: &[&str]| {
            let mut b = rule_body(false, false, &[]);
            b.linux_guard = Some(vec![]);
            b.linux_guard_exceptions = vec![GuardException {
                protocol,
                from: from.iter().map(|s| s.to_string()).collect(),
            }];
            b
        };
        let sftp = GuardProtocol::Sftp;
        let mut b = with(sftp, &["10.0.5.7", "10.0.5.0/24", "2001:db8::/32"]);
        assert!(b.validate().is_ok());
        assert_eq!(b.linux_guard_exceptions.len(), 1);
        for from in [
            "backup.example.com",
            "10.0.5.7:22",
            "10.0.5.7:x",
            "10.0.5.0/33",
            " 10.0.5.7",
            "",
        ] {
            assert!(with(sftp, &[from]).validate().is_err(), "{from:?}");
        }
        assert!(with(GuardProtocol::Ssh, &["10.0.5.7"]).validate().is_ok());
        assert!(with(GuardProtocol::Ssh, &["backup.example.com"])
            .validate()
            .is_err());
        assert!(with(sftp, &[]).validate().is_err());
        assert!(with(GuardProtocol::Unknown, &["10.0.5.7"])
            .validate()
            .is_err());
        // Without the guard there is nothing to except from.
        b.linux_guard = None;
        assert!(b.validate().is_ok());
        assert!(b.linux_guard_exceptions.is_empty());
    }

    #[test]
    fn strict_rule_validation() {
        let mut b = rule_body(true, true, &[" 10.0.0.0/8 ", "", "203.0.113.9:443"]);
        assert!(b.validate().is_ok());
        assert_eq!(b.allow_destinations, ["10.0.0.0/8", "203.0.113.9:443"]);
        assert!(b.enforce);
        // A host name has been accepted since 2026-09-08 (commit "Ein Name
        // ist genauer als ein Adressbereich"): the browser connector knows
        // the destination URL, and behind `chatgpt.com` there is an address
        // range that changes by the hour. On the network path the entry is
        // skipped, not applied wrongly -- see `deelpe_core::allow`.
        let mut b = rule_body(true, false, &["chat.example.com"]);
        assert!(b.validate().is_ok());
        assert_eq!(b.allow_destinations, ["chat.example.com"]);
        // A typo still gets rejected.
        assert!(rule_body(true, false, &["kein-punkt"]).validate().is_err());
        // Stopping without strict mode has no target.
        let mut b = rule_body(false, true, &[]);
        assert!(b.validate().is_ok());
        assert!(!b.enforce);
    }
}
