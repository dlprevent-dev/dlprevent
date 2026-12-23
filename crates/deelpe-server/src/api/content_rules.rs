//! Content rules: create, change, delete, and try one on a text.

use super::*;
use deelpe_core::content::{ContentFinding, ContentRule, Matcher};

const MAX_TEST_TEXT: usize = 1 << 20;

/// With every other rule that is on: the agents compile them together, and
/// together they have a size limit.
async fn validate(st: &Shared, id: Option<Uuid>, b: &mut ContentRule) -> Result<(), ApiError> {
    b.id = id.map(|id| id.to_string()).unwrap_or_default();
    b.name = b.name.trim().to_string();
    if b.name.is_empty() {
        return Err(bad("name is missing"));
    }
    if !(1..=100_000).contains(&b.min_matches) {
        return Err(bad("matches needed: 1 to 100000"));
    }
    let mut rules = db::content_rules(&st.pool).await?;
    rules.retain(|r| r.enabled && r.id != b.id);
    rules.push(b.clone());
    compile(rules).await.map(|_| ())
}

/// Off the async threads: many patterns take a while.
async fn compile(rules: Vec<ContentRule>) -> Result<Matcher, ApiError> {
    tokio::task::spawn_blocking(move || Matcher::compile(&rules))
        .await
        .map_err(anyhow::Error::from)?
        .map_err(|e| bad(format!("{e:#}")))
}

pub(super) async fn content_rules(State(st): State<Shared>, _u: Admin) -> R<Vec<ContentRule>> {
    Ok(Json(db::content_rules(&st.pool).await?))
}

pub(super) async fn create(
    State(st): State<Shared>,
    Admin(user): Admin,
    Json(mut b): Json<ContentRule>,
) -> R<ContentRule> {
    let id = Uuid::new_v4();
    validate(&st, Some(id), &mut b).await?;
    sqlx::query("INSERT INTO content_rules (id, body) VALUES ($1, $2)")
        .bind(id)
        .bind(sqlx::types::Json(&b))
        .execute(&st.pool)
        .await?;
    changed(&st, &user, "content_rule_create", json!(b)).await?;
    Ok(Json(b))
}

pub(super) async fn update(
    State(st): State<Shared>,
    Admin(user): Admin,
    Path(id): Path<Uuid>,
    Json(mut b): Json<ContentRule>,
) -> R<ContentRule> {
    validate(&st, Some(id), &mut b).await?;
    let done = sqlx::query("UPDATE content_rules SET body = $2, updated_at = now() WHERE id = $1")
        .bind(id)
        .bind(sqlx::types::Json(&b))
        .execute(&st.pool)
        .await?;
    if done.rows_affected() == 0 {
        return Err(not_found());
    }
    changed(&st, &user, "content_rule_update", json!(b)).await?;
    Ok(Json(b))
}

pub(super) async fn delete(
    State(st): State<Shared>,
    Admin(user): Admin,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let done = sqlx::query("DELETE FROM content_rules WHERE id = $1")
        .bind(id)
        .execute(&st.pool)
        .await?;
    if done.rows_affected() == 0 {
        return Err(not_found());
    }
    changed(&st, &user, "content_rule_delete", json!({ "id": id })).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn changed(
    st: &Shared,
    user: &crate::auth::User,
    action: &str,
    detail: serde_json::Value,
) -> Result<(), ApiError> {
    db::bump_generation(&st.pool).await?;
    db::audit(&st.pool, user.into(), action, detail).await;
    Ok(())
}

#[derive(Deserialize)]
pub(super) struct Trial {
    rule: ContentRule,
    text: String,
}

/// The same code that runs on the agents, so a regex behaves the same. The
/// text is neither stored nor logged.
pub(super) async fn test(_u: Admin, Json(t): Json<Trial>) -> R<Vec<ContentFinding>> {
    if t.text.len() > MAX_TEST_TEXT {
        return Err(bad("text: 1 MB at most"));
    }
    let matcher = compile(vec![t.rule]).await?;
    let found = tokio::task::spawn_blocking(move || matcher.scan(&t.text))
        .await
        .map_err(anyhow::Error::from)?;
    Ok(Json(found))
}
