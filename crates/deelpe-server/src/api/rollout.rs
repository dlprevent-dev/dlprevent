//! The rollout plan for agent programs. What it means is in `crate::rollout`.

use super::*;
use crate::rollout::{self as plan, View};

pub(super) async fn rollout(State(st): State<Shared>, _u: Admin) -> R<View> {
    Ok(Json(plan::view(&st).await?))
}

pub(super) async fn put_rollout(
    State(st): State<Shared>,
    Admin(user): Admin,
    Json(b): Json<plan::Body>,
) -> R<View> {
    let tz = plan::Current::load(&st.pool).await?.tz;
    let new = json!(plan::check(b, tz, Utc::now())?);
    db::set_setting(&st.pool, plan::PLAN, new.clone()).await?;
    db::audit(&st.pool, (&user).into(), "rollout_plan", new).await;
    Ok(Json(plan::view(&st).await?))
}

pub(super) async fn pause_rollout(
    State(st): State<Shared>,
    Admin(user): Admin,
) -> Result<StatusCode, ApiError> {
    plan::pause(&st.pool).await?;
    db::audit(&st.pool, (&user).into(), "rollout_pause", json!({})).await;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn resume_rollout(
    State(st): State<Shared>,
    Admin(user): Admin,
) -> Result<StatusCode, ApiError> {
    db::set_setting(&st.pool, plan::PAUSED, json!(false)).await?;
    db::audit(&st.pool, (&user).into(), "rollout_resume", json!({})).await;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn start_rollout(
    State(st): State<Shared>,
    Admin(user): Admin,
) -> R<serde_json::Value> {
    let done = json!({ "agents": plan::start(&st).await? });
    db::audit(&st.pool, (&user).into(), "rollout_start", done.clone()).await;
    Ok(Json(done))
}
