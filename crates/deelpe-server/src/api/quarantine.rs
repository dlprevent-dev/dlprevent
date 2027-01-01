//! The dashboard selects an existing record. Only its owning mTLS peer
//! may submit inventory, collect an order or report the outcome.
use super::*;
use deelpe_core::quarantine::{Action, Command, Reply, Sync, BATCH, PAGE};
use serde_json::Value;
use sqlx::PgPool;

pub(super) async fn list(State(st): State<Shared>, Operator(user): Operator) -> R<Vec<Value>> {
    let rows = sqlx::query_scalar(
        "SELECT to_jsonb(q) || jsonb_build_object(
             'agent', a.name, 'kind', a.kind, 'last_seen', a.last_seen, 'revoked', a.revoked_at IS NOT NULL,
             'alert', l.id)
         FROM quarantine q JOIN agents a ON a.id = q.agent_id
         LEFT JOIN alerts l ON COALESCE(l.agent_id,l.source_id) = q.agent_id
            AND l.agent_id = q.agent_id AND l.external_id = q.metadata->>'alert_id'
         WHERE (q.present OR q.pending IS NOT NULL OR q.result = 'failed')
           AND ($1::uuid[] IS NULL OR q.agent_id = ANY($1))
         ORDER BY (q.pending IS NOT NULL) DESC, (q.metadata->>'quarantined_at')::timestamptz DESC",
    )
    .bind(&user.scope)
    .fetch_all(&st.pool)
    .await?;
    Ok(Json(rows))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RequestAction {
    revision: Uuid,
    action: Action,
}

fn verb(action: Action) -> &'static str {
    match action {
        Action::Restore => "restore",
        Action::Delete => "delete",
    }
}

pub(super) async fn queue(
    State(st): State<Shared>,
    Admin(user): Admin,
    Path((agent, entry)): Path<(Uuid, String)>,
    Json(req): Json<RequestAction>,
) -> R<Value> {
    let mut tx = st.pool.begin().await?;
    let action = verb(req.action);
    let (id, path): (Uuid, String) = sqlx::query_as(
        "UPDATE quarantine q SET pending=$3, revision=gen_random_uuid(),
             requested_by=$4, requested_at=now(), result=NULL, message=NULL, completed_at=NULL
         FROM agents a WHERE q.agent_id=$1 AND q.entry_id=$2 AND q.revision=$5
           AND q.present AND q.pending IS NULL AND a.id=q.agent_id
           AND a.kind IN ('linux','windows_client') AND a.revoked_at IS NULL
         RETURNING q.revision, q.metadata->>'original'",
    )
    .bind(agent)
    .bind(&entry)
    .bind(action)
    .bind(&user.name)
    .bind(req.revision)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| {
        ApiError(
            StatusCode::CONFLICT,
            "This entry changed or is unavailable. Refresh and check its status.".into(),
        )
    })?;
    sqlx::query("INSERT INTO audit_log (user_id,user_name,action,detail) VALUES ($1,$2,'quarantine_queued',$3)")
        .bind(user.id).bind(user.name)
        .bind(json!({"agent":agent,"entry":entry,"path":path,"command":id,"action":action}))
        .execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(Json(json!({"command":id})))
}

pub(crate) async fn sync(pool: &PgPool, agent: Uuid, sync: Sync) -> R<Reply> {
    if sync.results.len() > BATCH {
        return Err(bad("too many quarantine outcomes"));
    }
    let mut tx = pool.begin().await?;
    for outcome in sync.results {
        let cmd = outcome.command;
        let action = verb(cmd.action);
        let result = match (outcome.success, cmd.action) {
            (false, _) => "failed",
            (true, Action::Restore) => "restored",
            (true, Action::Delete) => "deleted",
        };
        let message = outcome.message.chars().take(1024).collect::<String>();
        // Retransmissions and stale results cannot complete another order.
        let path: Option<String> = sqlx::query_scalar(
            "UPDATE quarantine SET pending=NULL, completed_at=now(), result=$5,
               message=$6, present=present AND $5 <> 'deleted'
             WHERE agent_id=$1 AND entry_id=$2 AND pending=$3 AND revision::text=$4
               AND metadata->>'record_sha256'=$7 RETURNING metadata->>'original'",
        )
        .bind(agent)
        .bind(&cmd.entry_id)
        .bind(action)
        .bind(&cmd.id)
        .bind(result)
        .bind(&message)
        .bind(&cmd.record_sha256)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(path) = path {
            sqlx::query("INSERT INTO audit_log (user_name,action,detail) VALUES ('system','quarantine_result',$1)")
                .bind(json!({"agent":agent,"entry":cmd.entry_id,"path":path,"command":cmd.id,
                      "action":action,"result":result,"message":message})).execute(&mut *tx).await?;
        }
    }

    let mut reply = Reply::default();
    if let Some(page) = sync.inventory {
        let mut last = page.after.as_str();
        if page.entries.len() > PAGE
            || page
                .through
                .as_ref()
                .is_some_and(|end| end <= &page.after || end.len() > 41)
            || page.entries.iter().any(|e| {
                let invalid = !e.valid()
                    || e.id.as_str() <= last
                    || page.through.as_ref().is_some_and(|end| &e.id > end);
                last = &e.id;
                invalid
            })
        {
            return Err(bad("invalid quarantine page"));
        }
        let ids: Vec<_> = page.entries.iter().map(|e| e.id.as_str()).collect();
        // Only reconcile the reported slice. An offline agent or interrupted
        // scan must never make the remaining inventory disappear.
        sqlx::query("UPDATE quarantine SET present=false WHERE agent_id=$1 AND present
            AND entry_id > $2 AND ($3::text IS NULL OR entry_id <= $3) AND NOT (entry_id = ANY($4))")
            .bind(agent).bind(&page.after).bind(&page.through).bind(&ids).execute(&mut *tx).await?;
        sqlx::query(
            "INSERT INTO quarantine (agent_id,entry_id,metadata)
            SELECT $1, item->>'id', item FROM jsonb_array_elements($2) item
            ON CONFLICT (agent_id,entry_id) DO UPDATE SET present=true
            WHERE NOT quarantine.present AND quarantine.result IS DISTINCT FROM 'deleted'
              AND quarantine.metadata = excluded.metadata",
        )
        .bind(agent)
        .bind(json!(page.entries))
        .execute(&mut *tx)
        .await?;
        let rows: Vec<(String, String, String, String)> = sqlx::query_as(
            "SELECT revision::text,entry_id,metadata->>'record_sha256',pending
             FROM quarantine WHERE agent_id=$1 AND pending IS NOT NULL ORDER BY requested_at LIMIT $2",
        )
        .bind(agent)
        .bind(BATCH as i64)
        .fetch_all(&mut *tx)
        .await?;
        for (id, entry_id, record_sha256, pending) in rows {
            reply.commands.push(Command {
                id,
                entry_id,
                record_sha256,
                action: match pending.as_str() {
                    "restore" => Action::Restore,
                    "delete" => Action::Delete,
                    _ => return Err(bad("unknown action")),
                },
            });
        }
    }
    tx.commit().await?;
    Ok(Json(reply))
}
