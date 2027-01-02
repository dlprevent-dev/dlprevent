//! Temporary permissions: for a while, one device may send a file or a
//! folder out of a strict folder to named destinations, and SFTP clients
//! there get through the Linux open guard.

use super::*;
use crate::db::GrantRow;

const MAX_MINUTES: i64 = 7 * 24 * 60;

#[derive(Deserialize)]
pub(super) struct GrantBody {
    rule_id: Uuid,
    agent_id: Uuid,
    /// Inside the folder of the rule, relative or in full. Empty: all of it.
    #[serde(default)]
    path: String,
    destinations: Vec<String>,
    minutes: i64,
    reason: String,
}

/// `file` relative to the folder, for which `folders` are all the names.
fn inside(file: &str, folders: &[String]) -> Result<String, ApiError> {
    fn parts(p: &str) -> Vec<&str> {
        p.split(['/', '\\']).filter(|c| !c.is_empty()).collect()
    }
    let file = file.trim();
    let drive = file.as_bytes().get(1) == Some(&b':');
    let absolute = drive || file.starts_with(['/', '\\']);
    let mut rest = parts(file);
    if absolute {
        let folder = folders
            .iter()
            .find(|f| deelpe_core::path::under(file, f))
            .ok_or_else(|| {
                bad(format!(
                    "'{file}' is not in the folder of this rule; write the path within the folder"
                ))
            })?;
        rest.drain(..parts(folder).len());
    }
    if rest.iter().any(|c| matches!(*c, "." | "..")) {
        return Err(bad("the path must not contain . or .."));
    }
    Ok(rest.join("/"))
}

async fn find(st: &Shared, id: Uuid) -> Result<GrantRow, ApiError> {
    let all = db::grants(&st.pool, None).await?;
    all.into_iter().find(|g| g.id == id).ok_or_else(not_found)
}

pub(super) async fn grants(State(st): State<Shared>, _u: Operator) -> R<Vec<GrantRow>> {
    Ok(Json(db::grants(&st.pool, None).await?))
}

pub(super) async fn create(
    State(st): State<Shared>,
    Admin(user): Admin,
    Json(b): Json<GrantBody>,
) -> R<GrantRow> {
    let reason = protection::reason(&b.reason)?;
    if !(5..=MAX_MINUTES).contains(&b.minutes) {
        return Err(bad("a permission lasts between 5 minutes and 7 days"));
    }
    let destinations: Vec<String> = b
        .destinations
        .iter()
        .map(|d| d.trim().to_string())
        .filter(|d| !d.is_empty())
        .collect();
    if destinations.is_empty() {
        return Err(bad("a destination is missing"));
    }
    for d in &destinations {
        deelpe_core::allow::validate(d).map_err(bad)?;
    }

    let kind: Option<String> =
        sqlx::query_scalar("SELECT kind FROM agents WHERE id = $1 AND revoked_at IS NULL")
            .bind(b.agent_id)
            .fetch_optional(&st.pool)
            .await?;
    let kind = kind.ok_or_else(not_found)?;
    if kind == "windows_server" {
        return Err(bad(
            "nothing leaves through a file server; choose the device that sends the file",
        ));
    }
    let rules = db::rules_for_endpoint(&st.pool, b.agent_id).await?;
    let rule = rules
        .iter()
        .find(|r| r.id == b.rule_id)
        .ok_or_else(|| bad("this rule is off or does not apply to this device"))?;
    if !rule.strict {
        if rule.linux_guard.is_none() || kind != "linux" {
            return Err(bad(
                "only a strict folder or the Linux open guard needs a permission",
            ));
        }
        // The guard knows the client by its address and nothing else.
        if let Some(d) = destinations
            .iter()
            .find(|d| !matches!(deelpe_core::allow::as_net(d), Some((_, _, None))))
        {
            return Err(bad(format!(
                "'{d}' is not an IP or a network; the open guard knows no names and no ports"
            )));
        }
    }
    let servers = db::file_servers(&st.pool).await?;
    let mut folders: Vec<String> = crate::agent::endpoint_rules(rule, &servers)
        .into_iter()
        .map(|r| r.path)
        // What the other kind of system cannot resolve, its agent skips.
        .filter(|p| p.starts_with('/') == (kind != "windows_client"))
        .collect();
    if folders.is_empty() {
        return Err(bad("the folder of this rule does not exist on this device"));
    }
    folders.push(rule.path.clone());
    let path = inside(&b.path, &folders)?;

    // Only what runs is of use here; what was is in the audit log.
    sqlx::query("DELETE FROM transfer_grants WHERE until <= now()")
        .execute(&st.pool)
        .await?;
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO transfer_grants (rule_id, rule_path, agent_id, path, destinations, reason, created_by, until) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, now() + ($8::bigint * interval '1 minute')) RETURNING id",
    )
    .bind(rule.id)
    .bind(&rule.path)
    .bind(b.agent_id)
    .bind(&path)
    .bind(&destinations)
    .bind(reason)
    .bind(&user.name)
    .bind(b.minutes)
    .fetch_one(&st.pool)
    .await?;
    db::bump_generation(&st.pool).await?;
    let row = find(&st, id).await?;
    db::audit(&st.pool, (&user).into(), "grant_create", json!(row)).await;
    Ok(Json(row))
}

pub(super) async fn end(
    State(st): State<Shared>,
    Admin(user): Admin,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let row = find(&st, id).await?;
    sqlx::query("DELETE FROM transfer_grants WHERE id = $1")
        .bind(id)
        .execute(&st.pool)
        .await?;
    db::bump_generation(&st.pool).await?;
    db::audit(&st.pool, (&user).into(), "grant_end", json!(row)).await;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_is_taken_relative_to_the_folder_under_any_of_its_names() {
        let folders = [r"\\FS-01\GL".to_string(), r"C:\Freigaben\GL".to_string()];
        let ok = |p: &str| inside(p, &folders).ok();
        for p in [
            r"Offer\Plan.pdf",
            r"\\fs-01\gl\Offer\Plan.pdf",
            r"\\fs-01.corp.example\GL\Offer\Plan.pdf",
            r" c:\freigaben\GL\Offer\Plan.pdf ",
        ] {
            assert_eq!(ok(p).as_deref(), Some("Offer/Plan.pdf"), "{p}");
        }
        assert_eq!(ok("").as_deref(), Some(""), "the whole folder");
        assert_eq!(ok(r"\\FS-01\GL\").as_deref(), Some(""));
        for p in [r"G:\Offer\Plan.pdf", r"\\FS-01\HR\x", r"..\HR\x", "/etc/x"] {
            assert!(ok(p).is_none(), "{p}");
        }
    }
}
