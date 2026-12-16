//! Profiles of the LLM guard (`dlprevent-guard`): what each agent behind it
//! may do. Made here, carried to the machine by its agent (`crate::agent`),
//! which brings back what the guard really runs.

use super::*;
use deelpe_core::central::GuardStatus;
use sha2::{Digest, Sha256};
use sqlx::types::Json as Jsonb;
use sqlx::PgPool;
use std::collections::BTreeMap;

/// Built into the guard (`guard/profiles.ts` there). A name of these cannot
/// be taken, and every profile may extend them.
const BUILT_IN: [&str; 3] = ["research", "assistant", "operator"];

/// The part of a profile file the dashboard offers. Nothing else gets
/// through: where the guard sends text and with which key is set on its host.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Profile {
    #[serde(skip_serializing_if = "Option::is_none")]
    extends: Option<String>,
    /// `None`: as `GUARD_MODE` on the host says.
    #[serde(skip_serializing_if = "Option::is_none")]
    mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    trust_user: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_tokens: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rate: Option<u32>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    tool_allowlist: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    tool_denylist: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    models: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    upload_hosts: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    report_only_rules: Vec<String>,
}

type Profiles = BTreeMap<String, Profile>;

impl Profile {
    /// The guard checks again and would refuse the whole file; here the
    /// person who typed it still sees why.
    fn check(&mut self, name: &str, all: &Profiles) -> Result<(), ApiError> {
        if name.is_empty()
            || name.len() > 64
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(bad("name: up to 64 letters, digits, - and _"));
        }
        if BUILT_IN.contains(&name) {
            return Err(bad(format!("{name} is built in; choose another name")));
        }
        if !matches!(self.mode.as_deref(), None | Some("flag" | "block")) {
            return Err(bad("mode must be flag or block"));
        }
        if self.max_tokens == Some(0) || self.rate == Some(0) {
            return Err(bad("limits must be above 0"));
        }
        for list in [
            &mut self.tool_allowlist,
            &mut self.tool_denylist,
            &mut self.models,
            &mut self.upload_hosts,
            &mut self.report_only_rules,
        ] {
            let mut clean: Vec<String> = Vec::new();
            for s in list.iter().map(|s| s.trim()).filter(|s| !s.is_empty()) {
                if !clean.iter().any(|c| c == s) {
                    clean.push(s.into());
                }
            }
            if clean.len() > 500 || clean.iter().any(|s| s.chars().count() > 200) {
                return Err(bad("a list takes up to 500 entries of 200 characters"));
            }
            *list = clean;
        }
        let mut from = self.extends.as_deref();
        // Bounded: what is stored has no circle, but nobody should hang on it.
        for _ in 0..=all.len() {
            let Some(parent) = from else { break };
            if parent == name {
                return Err(bad(format!("{name} would extend itself")));
            }
            if BUILT_IN.contains(&parent) {
                break;
            }
            let Some(p) = all.get(parent) else {
                return Err(bad(format!("there is no profile {parent}")));
            };
            from = p.extends.as_deref();
        }
        Ok(())
    }
}

/// Which profile the routes of one guard get.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Assigned {
    /// For every route not named, `/v1/…` too.
    #[serde(skip_serializing_if = "Option::is_none")]
    default: Option<String>,
    routes: BTreeMap<String, String>,
}

impl Assigned {
    fn names(&self) -> impl Iterator<Item = &String> {
        self.routes.values().chain(&self.default)
    }
}

async fn all(pool: &PgPool) -> anyhow::Result<Profiles> {
    let rows: Vec<(String, Jsonb<Profile>)> =
        sqlx::query_as("SELECT name, body FROM guard_profiles")
            .fetch_all(pool)
            .await?;
    Ok(rows.into_iter().map(|(n, b)| (n, b.0)).collect())
}

/// The file for one guard, and its version: a number out of the content, so
/// that a change to somebody else's profile orders nothing here. Only routes
/// the guard has: one it does not know makes it refuse the file, and a
/// provider taken out of its `.env` would lock everything as it is.
fn document(a: &Assigned, g: &GuardStatus, all: &Profiles) -> (i64, serde_json::Value) {
    let routes: BTreeMap<&String, &String> = a
        .routes
        .iter()
        .filter(|(r, _)| g.routes.iter().any(|x| x.route.as_ref() == Some(r)))
        .collect();
    let mut profiles: BTreeMap<&str, &Profile> = BTreeMap::new();
    for name in routes.values().copied().chain(&a.default) {
        let mut next = Some(name.as_str());
        while let Some((n, p)) = next.and_then(|n| all.get_key_value(n)) {
            if profiles.insert(n, p).is_some() {
                break;
            }
            next = p.extends.as_deref();
        }
    }
    let mut doc = json!({ "profiles": profiles, "routes": routes });
    if let Some(d) = &a.default {
        doc["default"] = json!(d);
    }
    let hash = Sha256::digest(doc.to_string().as_bytes());
    // 52 bits: the guard counts in JavaScript's numbers.
    let version = hash[..7].iter().fold(0i64, |n, b| n << 8 | i64::from(*b)) >> 4;
    doc["version"] = json!(version);
    (version, doc)
}

/// What an agent is to write for the guard beside it: nothing while that one
/// does not take it, nobody said anything, or it already runs it.
pub(crate) async fn order(
    pool: &PgPool,
    agent: Uuid,
    g: &GuardStatus,
) -> anyhow::Result<Option<serde_json::Value>> {
    if !g.managed {
        return Ok(None);
    }
    let assigned: Option<Jsonb<Assigned>> =
        sqlx::query_scalar("SELECT guard_routes FROM agents WHERE id = $1")
            .bind(agent)
            .fetch_one(pool)
            .await?;
    let Some(a) = assigned else { return Ok(None) };
    let (version, doc) = document(&a, g, &all(pool).await?);
    Ok((g.version != Some(version)).then_some(doc))
}

#[derive(sqlx::FromRow)]
struct HostRow {
    id: Uuid,
    name: String,
    last_seen: Option<DateTime<Utc>>,
    guard: Option<serde_json::Value>,
    guard_routes: Option<Jsonb<Assigned>>,
}

async fn hosts(pool: &PgPool) -> anyhow::Result<Vec<HostRow>> {
    Ok(sqlx::query_as(
        "SELECT id, name, last_seen, status->'guard' AS guard, guard_routes FROM agents \
         WHERE revoked_at IS NULL AND (status->'guard' IS NOT NULL OR guard_routes IS NOT NULL) ORDER BY name",
    )
    .fetch_all(pool)
    .await?)
}

/// Every profile, and every machine with a guard: what it is to run, what it
/// does run.
pub(super) async fn guard(State(st): State<Shared>, _u: Admin) -> R<serde_json::Value> {
    let interval = db::setting_i64(&st.pool, "report_interval_secs", 30).await?;
    let all = all(&st.pool).await?;
    let hosts: Vec<_> = hosts(&st.pool)
        .await?
        .into_iter()
        .map(|h| {
            let status: Option<GuardStatus> = h.guard.and_then(|g| serde_json::from_value(g).ok());
            let in_force = match (&status, &h.guard_routes) {
                (Some(g), Some(a)) => g.version == Some(document(a, g, &all).0),
                _ => true,
            };
            let online = h
                .last_seen
                .is_some_and(|t| Utc::now() - t < Duration::seconds(interval * 3));
            json!({
                "agent_id": h.id, "name": h.name, "online": online, "in_force": in_force,
                "status": status, "assigned": h.guard_routes.map(|a| a.0).unwrap_or_default(),
            })
        })
        .collect();
    Ok(Json(json!({ "profiles": all, "hosts": hosts })))
}

/// Create or change. `POST` creates and refuses a name that is taken, `PUT`
/// changes one that is there: nobody overwrites a profile by its name alone.
async fn save(st: Shared, user: User, name: String, mut p: Profile, new: bool) -> R<Profile> {
    let name = name.trim();
    p.check(name, &all(&st.pool).await?)?;
    let sql = if new {
        "INSERT INTO guard_profiles (name, body) VALUES ($1, $2) ON CONFLICT DO NOTHING"
    } else {
        "UPDATE guard_profiles SET body = $2, updated_at = now() WHERE name = $1"
    };
    let n = sqlx::query(sql)
        .bind(name)
        .bind(Jsonb(&p))
        .execute(&st.pool)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(if new {
            bad(format!("there is already a profile {name}"))
        } else {
            not_found()
        });
    }
    db::audit(
        &st.pool,
        (&user).into(),
        if new {
            "guard_profile_create"
        } else {
            "guard_profile_update"
        },
        json!({ "name": name, "profile": p }),
    )
    .await;
    Ok(Json(p))
}

pub(super) async fn create_profile(
    State(st): State<Shared>,
    Admin(user): Admin,
    Path(name): Path<String>,
    Json(p): Json<Profile>,
) -> R<Profile> {
    save(st, user, name, p, true).await
}

pub(super) async fn update_profile(
    State(st): State<Shared>,
    Admin(user): Admin,
    Path(name): Path<String>,
    Json(p): Json<Profile>,
) -> R<Profile> {
    save(st, user, name, p, false).await
}

pub(super) async fn delete_profile(
    State(st): State<Shared>,
    Admin(user): Admin,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiError> {
    let used = hosts(&st.pool)
        .await?
        .into_iter()
        .find(|h| {
            h.guard_routes
                .as_ref()
                .is_some_and(|a| a.names().any(|n| *n == name))
        })
        .map(|h| h.name);
    let child = all(&st.pool)
        .await?
        .into_iter()
        .find(|(_, p)| p.extends.as_deref() == Some(&name))
        .map(|(n, _)| n);
    if let Some(by) = used.or(child) {
        return Err(bad(format!("{name} is still used by {by}")));
    }
    let n = sqlx::query("DELETE FROM guard_profiles WHERE name = $1")
        .bind(&name)
        .execute(&st.pool)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(not_found());
    }
    db::audit(
        &st.pool,
        (&user).into(),
        "guard_profile_delete",
        json!({ "name": name }),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn assign(
    State(st): State<Shared>,
    Admin(user): Admin,
    Path(agent): Path<Uuid>,
    Json(a): Json<Assigned>,
) -> R<Assigned> {
    let all = all(&st.pool).await?;
    if let Some(n) = a
        .names()
        .find(|n| !BUILT_IN.contains(&n.as_str()) && !all.contains_key(*n))
    {
        return Err(bad(format!("there is no profile {n}")));
    }
    let host: Option<String> = sqlx::query_scalar(
        "UPDATE agents SET guard_routes = $2 WHERE id = $1 AND revoked_at IS NULL RETURNING name",
    )
    .bind(agent)
    .bind(Jsonb(&a))
    .fetch_optional(&st.pool)
    .await?;
    let host = host.ok_or_else(not_found)?;
    db::audit(
        &st.pool,
        (&user).into(),
        "guard_assign",
        json!({ "agent": agent, "name": host, "assigned": a }),
    )
    .await;
    Ok(Json(a))
}
