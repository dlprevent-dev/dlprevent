//! Tamper protection: the switch, the release for maintenance and the code
//! for a device that is offline. What it means is in `crate::protection`.

use super::*;
use crate::protection as tamper;

#[derive(Serialize, Deserialize)]
pub(super) struct Switch {
    enabled: bool,
}

pub(super) async fn protection(State(st): State<Shared>, _u: Admin) -> R<Switch> {
    Ok(Json(Switch {
        enabled: db::setting_bool(&st.pool, tamper::SETTING, false).await?,
    }))
}

/// Its own request and not a field of the settings: a page that does not know
/// the field would otherwise switch the protection off on the next save.
pub(super) async fn put_protection(
    State(st): State<Shared>,
    Admin(user): Admin,
    Json(b): Json<Switch>,
) -> R<Switch> {
    db::set_setting(&st.pool, tamper::SETTING, json!(b.enabled)).await?;
    db::audit(
        &st.pool,
        (&user).into(),
        "tamper_protection",
        json!({ "enabled": b.enabled }),
    )
    .await;
    Ok(Json(b))
}

#[derive(Deserialize)]
pub(super) struct MaintenanceBody {
    minutes: i64,
    reason: String,
}

#[derive(Deserialize)]
pub(super) struct CodeBody {
    reason: String,
}

pub(super) fn reason(text: &str) -> Result<&str, ApiError> {
    let text = text.trim();
    if text.is_empty() || text.chars().count() > 200 {
        return Err(bad("a reason is needed (at most 200 characters)"));
    }
    Ok(text)
}

/// The agent's name, if it can be released at all.
async fn releasable(st: &Shared, id: Uuid) -> Result<String, ApiError> {
    let row: Option<(String, String, bool)> =
        sqlx::query_as("SELECT name, kind, revoked_at IS NOT NULL FROM agents WHERE id = $1")
            .bind(id)
            .fetch_optional(&st.pool)
            .await?;
    let Some((name, kind, revoked)) = row else {
        return Err(not_found());
    };
    if revoked {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "the agent is revoked".into(),
        ));
    }
    if !tamper::applies_to(&kind) {
        return Err(bad("this agent has no tamper protection"));
    }
    let all = db::setting_bool(&st.pool, tamper::SETTING, false).await?;
    if !(st.protection_for)(id, all) {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "tamper protection is switched off".into(),
        ));
    }
    Ok(name)
}

pub(super) async fn start_maintenance(
    State(st): State<Shared>,
    Admin(user): Admin,
    Path(id): Path<Uuid>,
    Json(b): Json<MaintenanceBody>,
) -> R<serde_json::Value> {
    let why = reason(&b.reason)?;
    if !(5..=1440).contains(&b.minutes) {
        return Err(bad("maintenance lasts between 5 minutes and 24 hours"));
    }
    let name = releasable(&st, id).await?;
    let until = tamper::maintain(&st.pool, id, b.minutes)
        .await?
        .ok_or_else(not_found)?;
    db::audit(
        &st.pool,
        (&user).into(),
        "agent_maintenance",
        json!({ "id": id, "name": name, "minutes": b.minutes, "until": until, "reason": why }),
    )
    .await;
    Ok(Json(json!({ "until": until })))
}

pub(super) async fn end_maintenance(
    State(st): State<Shared>,
    Admin(user): Admin,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let name = releasable(&st, id).await?;
    // The end moves to now instead of away: what was done until now was
    // allowed, also if it is only reported later.
    sqlx::query(
        "UPDATE agents SET maintenance_until = now() WHERE id = $1 AND maintenance_until > now()",
    )
    .bind(id)
    .execute(&st.pool)
    .await?;
    db::audit(
        &st.pool,
        (&user).into(),
        "agent_maintenance_end",
        json!({ "id": id, "name": name }),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// Show this device's code. Every look is in the audit log, with the reason;
/// the code itself is not.
pub(super) async fn release_code(
    State(st): State<Shared>,
    Admin(user): Admin,
    Path(id): Path<Uuid>,
    Json(b): Json<CodeBody>,
) -> R<serde_json::Value> {
    let why = reason(&b.reason)?;
    let name = releasable(&st, id).await?;
    let code: Option<String> = sqlx::query_scalar(
        "UPDATE agents SET release_code_shown_at = COALESCE(release_code_shown_at, now()) \
         WHERE id = $1 AND release_code IS NOT NULL RETURNING release_code",
    )
    .bind(id)
    .fetch_optional(&st.pool)
    .await?;
    let Some(code) = code else {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "this device has not reported since the protection was switched on, so it knows no code yet".into(),
        ));
    };
    db::audit(
        &st.pool,
        (&user).into(),
        "agent_release_code",
        json!({ "id": id, "name": name, "reason": why }),
    )
    .await;
    Ok(Json(
        json!({ "code": code, "minutes": deelpe_core::protect::RELEASE_MINS }),
    ))
}
