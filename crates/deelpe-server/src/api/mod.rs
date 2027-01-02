//! The dashboard's JSON API. Everything under `/api`, session cookie
//! mandatory except for signing in (`/api/login`, `/api/login/...`).

//!
//! One module per resource; here is only what all of them need: the router,
//! the origin check and the full-text search.
use crate::auth::{self, bad, not_found, Admin, ApiError, Operator, User};
use crate::db::{
    self, AgentRow, AlertRow, RuleRow, SourceRow, AGENT_COLS, ALERT_COLS, RULE_COLS, SOURCE_COLS,
};
use crate::sql::{order_by, Binder, ListQuery};
use crate::state::{PeerAddr, Shared};
use anyhow::anyhow;
use axum::extract::Request;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Extension, Json, Router};
use chrono::{DateTime, Duration, Utc};
use deelpe_core::central::API_VERSION;
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

mod account;
mod agents;
mod alerts;
mod assist;
mod audit;
mod content_rules;
mod grants;
pub(crate) mod guard;
mod investigate;
mod keys;
mod notify;
mod protection;
pub(crate) mod quarantine;
mod release;
mod reputation;
mod rollout;
mod rules;
mod session;
mod settings;
mod sources;
mod sso;
mod users;

type R<T> = Result<Json<T>, ApiError>;

/// `extra`: routes of an [`crate::Extension`], merged in before the origin
/// check so that it covers them too.
pub fn router(state: Shared, extra: Router<Shared>) -> Router {
    Router::new()
        .route("/api/login", post(session::login))
        .route("/api/login/totp", post(session::login_totp))
        .route("/api/login/passkey", post(session::passkey_login_start))
        .route(
            "/api/login/passkey/finish",
            post(session::passkey_login_finish),
        )
        .route("/api/logout", post(session::logout))
        .route("/api/me", get(session::me))
        .route("/api/account", get(account::account))
        .route(
            "/api/account/totp",
            post(account::totp_start).delete(account::totp_disable),
        )
        .route("/api/account/totp/enable", post(account::totp_enable))
        .route("/api/account/passkeys", post(account::passkey_start))
        .route(
            "/api/account/passkeys/finish",
            post(account::passkey_finish),
        )
        .route(
            "/api/account/passkeys/{id}",
            delete(account::delete_passkey),
        )
        .route("/api/quarantine", get(quarantine::list))
        .route("/api/quarantine/{agent}/{entry}", post(quarantine::queue))
        .route("/api/overview", get(alerts::overview))
        .route("/api/alerts", get(alerts::alerts))
        .route("/api/alerts/count", get(alerts::alert_count))
        .route("/api/investigate", get(investigate::investigate))
        .route("/api/investigate/summary", post(investigate::summary))
        .route("/api/alerts/{id}/ack", post(alerts::ack_alert))
        .route("/api/alerts/ack", post(alerts::ack_alerts))
        .route("/api/alerts/{id}/learn", post(alerts::learn_alert))
        .route(
            "/api/alerts/{id}/explain",
            get(assist::insight).post(assist::explain),
        )
        .route("/api/counts", get(alerts::counts))
        .route("/api/reputation", get(reputation::reputation))
        .route("/api/reputation/{ip}", post(reputation::refresh))
        .route("/api/assist", get(assist::assist))
        .route("/api/assist/test", post(assist::test))
        .route("/api/rules", get(rules::rules).post(rules::create_rule))
        .route(
            "/api/rules/{id}",
            axum::routing::put(rules::update_rule).delete(rules::delete_rule),
        )
        .route(
            "/api/content-rules",
            get(content_rules::content_rules).post(content_rules::create),
        )
        .route("/api/content-rules/test", post(content_rules::test))
        .route(
            "/api/content-rules/{id}",
            axum::routing::put(content_rules::update).delete(content_rules::delete),
        )
        .route("/api/grants", get(grants::grants).post(grants::create))
        .route("/api/grants/{id}", delete(grants::end))
        .route("/api/guard", get(guard::guard))
        .route(
            "/api/guard/profiles/{name}",
            post(guard::create_profile)
                .put(guard::update_profile)
                .delete(guard::delete_profile),
        )
        .route(
            "/api/guard/hosts/{agent}",
            axum::routing::put(guard::assign),
        )
        .route("/api/agents", get(agents::agents))
        .route("/api/groups", get(agents::groups))
        .route("/api/agents/{id}", delete(agents::revoke_agent))
        .route("/api/agents/{id}/log", get(agents::agent_log))
        .route("/api/agents/{id}/update", post(agents::request_update))
        .route(
            "/api/agents/{id}/finish-learning",
            post(agents::finish_learning),
        )
        .route(
            "/api/agents/finish-learning",
            post(agents::finish_learning_all),
        )
        .route("/api/agents/bulk", post(agents::bulk))
        .route(
            "/api/rollout",
            get(rollout::rollout).put(rollout::put_rollout),
        )
        .route(
            "/api/protection",
            get(protection::protection).put(protection::put_protection),
        )
        .route(
            "/api/agents/{id}/maintenance",
            post(protection::start_maintenance).delete(protection::end_maintenance),
        )
        .route(
            "/api/agents/{id}/release-code",
            post(protection::release_code),
        )
        .route("/api/rollout/pause", post(rollout::pause_rollout))
        .route("/api/rollout/resume", post(rollout::resume_rollout))
        .route("/api/rollout/start", post(rollout::start_rollout))
        .route("/api/release", get(release::release))
        .route("/api/release/check", post(release::check))
        .route("/api/release/fetch", post(release::fetch))
        .route("/api/agents/{id}/delete", delete(agents::delete_agent))
        .route("/api/sources", get(sources::sources))
        .route(
            "/api/sources/{id}",
            axum::routing::put(sources::update_source).delete(sources::delete_source),
        )
        .route(
            "/api/tokens",
            get(agents::tokens).post(agents::create_token),
        )
        .route("/api/tokens/{id}", delete(agents::delete_token))
        .route("/api/users", get(users::users).post(users::create_user))
        .route("/api/users/{id}", delete(users::delete_user))
        .route("/api/users/{id}/password", post(users::set_password))
        .route(
            "/api/users/{id}/second-factor",
            delete(users::reset_second_factor),
        )
        .route("/api/keys", get(keys::keys).post(keys::create_key))
        .route("/api/keys/{id}", delete(keys::delete_key))
        .route(
            "/api/settings",
            get(settings::settings).put(settings::update_settings),
        )
        .route("/api/notifications", get(notify::notifications))
        .route("/api/notifications/test", post(notify::test))
        .route("/api/audit", get(audit::audit))
        .route("/api/sso", get(sso::get).put(sso::put))
        .route("/api/sso/test", post(sso::test))
        // The sign-in itself: public, like /api/login.
        .route("/api/sso/available", get(sso::available))
        .route("/api/sso/start", get(sso::start))
        .route("/api/sso/callback", get(sso::callback))
        // Agent programs for download; its own router because of the larger
        // upper bound for uploads.
        .merge(crate::binaries::router())
        .merge(extra)
        .layer(middleware::from_fn_with_state(state.clone(), same_origin))
        .with_state(state)
}

/// A second bolt next to `SameSite=Strict`: writing requests from a foreign
/// origin are refused. If the `Origin` header is missing (command line, old
/// browsers on the same origin), the cookie protection is all there is.
async fn same_origin(State(st): State<Shared>, req: Request, next: Next) -> Response {
    if !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS) {
        let h = req.headers();
        let str_header = |n: &str| h.get(n).and_then(|v| v.to_str().ok());
        let expected = st.public_host(h);
        if let Some(origin) = str_header("origin") {
            let origin_host = origin.split_once("://").map(|(_, h)| h).unwrap_or(origin);
            if Some(origin_host) != expected {
                return ApiError(StatusCode::FORBIDDEN, "cross-origin request refused".into())
                    .into_response();
            }
        }
    }
    next.run(req).await
}

/// Default `true` for a `#[serde(default)]` field. It stands here because
/// rules and settings both need it.
fn dtrue() -> bool {
    true
}

/// Search terms: words, LIKE metacharacters defused, at most eight.
fn search_terms(q: Option<&str>) -> Vec<String> {
    q.unwrap_or("")
        .split_whitespace()
        .map(|w| {
            format!(
                "%{}%",
                w.to_lowercase()
                    .replace('\\', "\\\\")
                    .replace('%', "\\%")
                    .replace('_', "\\_")
            )
        })
        .take(8)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tower::ServiceExt;

    /// The fields of an interface from `types.ts`, top level.
    ///
    /// Braces are counted so that a nested object literal
    /// (`sensors: { name: string }[]`) belongs to its field and does not
    /// count as fields of its own.
    fn ts_fields(src: &str, iface: &str) -> Vec<String> {
        let head = format!("export interface {iface} ");
        let at = src
            .find(&head)
            .unwrap_or_else(|| panic!("interface {iface} fehlt in types.ts"));
        let body = &src[at + head.len()..];
        let open = body.find('{').expect("Rumpf");
        let (mut depth, mut end) = (0usize, 0usize);
        for (i, c) in body[open..].char_indices() {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = open + i;
                        break;
                    }
                }
                _ => {}
            }
        }
        let mut out = Vec::new();
        let (mut depth, mut field) = (0usize, String::new());
        for c in body[open + 1..end].chars() {
            match c {
                '{' | '(' | '[' => depth += 1,
                '}' | ')' | ']' => depth -= 1,
                ';' | '\n' if depth == 0 => {
                    if let Some((name, _)) = field.split_once(':') {
                        let name = name.trim().trim_end_matches('?').trim();
                        if !name.is_empty() && !name.starts_with("/") && !name.starts_with("*") {
                            out.push(name.to_string());
                        }
                    }
                    field.clear();
                }
                _ => field.push(c),
            }
        }
        out
    }

    /// The database's row types are at the same time the dashboard's
    /// response types: the SELECT column list **is** the JSON. That is cheap
    /// and stays that way — but it means that a renamed column breaks the UI
    /// without any module in between noticing a thing.
    ///
    /// `apps/web/src/lib/types.ts` is maintained by hand. That nobody looks
    /// at it was proven by a doubly declared `ShareInfo` which TypeScript
    /// quietly merged.
    ///
    /// What is checked is the dangerous direction: **what the UI expects,
    /// the API has to deliver**. The other way round the API may deliver
    /// more than the dashboard uses — that harms nobody.
    #[test]
    fn every_field_the_dashboard_expects_is_one_the_api_delivers() {
        let ts = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../apps/web/src/lib/types.ts"
        ))
        .expect("types.ts neben dem Server");
        // Interface, column list, and fields that do not come from the
        // database row.
        let checks: &[(&str, &str, &[&str])] = &[
            ("Alert", db::ALERT_COLS, &[]),
            // Computed by the rule list from the reported shares.
            ("Rule", db::RULE_COLS, &["misses_endpoints"]),
            ("Grant", db::GRANT_COLS, &[]),
            // Both computed by `AgentView`.
            ("Agent", db::AGENT_COLS, &["online", "tamper_protection"]),
            ("Source", db::SOURCE_COLS, &[]),
            // Second factor: computed, not selected as a column.
            ("UserRow", users::USER_COLS, &["totp_enabled", "passkeys"]),
            ("Passkey", account::PASSKEY_COLS, &[]),
            ("Token", agents::TOKEN_COLS, &[]),
            ("ApiKey", keys::KEY_COLS, &[]),
            ("AuditRow", audit::AUDIT_COLS, &[]),
            ("Insight", crate::assist::INSIGHT_COLS, &[]),
            // `cached` says whether the row came out of the table or the model.
            (
                "Investigation",
                investigate::INVESTIGATION_COLS,
                &["cached"],
            ),
        ];
        for (iface, cols, extra) in checks {
            let api: Vec<&str> = cols.split(',').map(str::trim).collect();
            let fields = ts_fields(&ts, iface);
            assert!(
                !fields.is_empty(),
                "{iface}: keine Felder gelesen — Parser oder Datei kaputt"
            );
            for f in fields {
                assert!(
                    api.contains(&f.as_str()) || extra.contains(&f.as_str()),
                    "types.ts erwartet {iface}.{f}, aber die API liefert es nicht (Spalten: {cols})",
                );
            }
        }

        // Content rules come from the core, not from a column list: what
        // serde writes is what the dashboard gets.
        use deelpe_core::content::{ContentFinding, ContentRule, Unscannable};
        let rule = ContentRule::default();
        let finding = ContentFinding {
            rule_id: String::new(),
            name: String::new(),
            severity: rule.severity,
            action: rule.action,
            count: 1,
            // Left out of the JSON when empty.
            samples: vec!["****".into()],
            unscannable: Some(Unscannable::Encrypted),
        };
        let from_core = [
            ("ContentRule", serde_json::json!(rule)),
            ("ContentFinding", serde_json::json!(finding)),
        ];
        for (iface, json) in &from_core {
            let fields = ts_fields(&ts, iface);
            assert!(!fields.is_empty(), "{iface}: no fields read");
            for f in fields {
                assert!(
                    json.get(&f).is_some(),
                    "types.ts expects {iface}.{f}, the API does not deliver it: {json}"
                );
            }
        }

        // And no interface may be added on the quiet. What does not come
        // from a column list cannot be compared here — but at least somebody
        // should have decided that this is how it is. Without that
        // `types.ts` keeps growing unchecked; a doubly declared `ShareInfo`
        // got in in exactly that way.
        let exempt = [
            // Hand-built response shapes with no row type behind them.
            "Account",
            "AgentStatus",
            "AssistProbe",
            "AssistView",
            "Findings",
            "Binary",
            "Counts",
            "LogRow",
            "NotifyView",
            "Overview",
            "ReleaseView",
            "Reputation",
            "ReputationView",
            "ShareInfo",
            "TotpSetup",
            "User",
            // One-off answers when creating something: the secret comes out
            // exactly here and stands in no column list.
            "ApiKeyCreated",
            "TokenCreated",
            // Have tests of their own: `every_setting_that_goes_in_comes_back_out`,
            // `the_rollout_plan_goes_in_and_moves_the_fleet`.
            "Settings",
            "Rollout",
        ];
        let declared: Vec<&str> = ts
            .match_indices("export interface ")
            .map(|(i, m)| {
                ts[i + m.len()..]
                    .split_whitespace()
                    .next()
                    .unwrap_or_default()
            })
            .collect();
        for iface in declared {
            assert!(
                checks.iter().any(|(c, _, _)| *c == iface)
                    || from_core.iter().any(|(c, _)| *c == iface)
                    || exempt.contains(&iface),
                "types.ts erklaert {iface}, und nichts prueft es: entweder in `checks` aufnehmen oder in `exempt` mit Grund",
            );
        }
    }

    /// The same rule stands there in two forms: as an SQL condition for the
    /// lists (`alerts::IS_ALERT`) and as a list for sending mail
    /// (`mail::ALARM_VERDICTS`). An SQL literal and a Rust slice cannot be
    /// built from the same constant — so at least it is checked that the two
    /// agree. If they drift apart, the overview counts a verdict as an alarm
    /// that nobody gets an email about.
    #[test]
    /// A destination address's reputation is judged twice: in SQL, so that
    /// the filter works, and in TypeScript, so that the badge colours itself.
    /// That cannot be merged -- a language boundary lies in between -- but it
    /// can be held together.
    ///
    /// Until 2026-09-10 a comment did that. Whoever adjusts the threshold
    /// from the AbuseIPDB docs and touches only one side got a filter that
    /// means something other than the colour next to it.
    fn the_dashboard_and_the_filter_agree_on_what_a_ruf_is() {
        let svelte = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../apps/web/src/lib/api.ts"
        ))
        .expect("api.ts neben dem Server");
        let line = svelte
            .lines()
            .find(|l| l.contains("function repClass"))
            .expect("repClass in api.ts");
        let nums: Vec<i64> = line
            .split(|c: char| !c.is_ascii_digit())
            .filter(|t| !t.is_empty())
            .map(|t| t.parse().expect("Zahl"))
            .collect();
        assert_eq!(
            nums,
            vec![alerts::REP_SUSPICIOUS, alerts::REP_MALICIOUS],
            "repClass urteilt nach anderen Schwellen als der Filter: {line}"
        );

        // And the SQL side really does carry the same numbers.
        let sql = format!("{:?}", alerts::rep_where_for_test("warn"));
        assert!(sql.contains(&alerts::REP_SUSPICIOUS.to_string()), "{sql}");
        let sql = format!("{:?}", alerts::rep_where_for_test("bad"));
        assert!(sql.contains(&alerts::REP_MALICIOUS.to_string()), "{sql}");
    }

    #[test]
    fn the_dashboard_and_the_mailer_agree_on_what_an_alarm_is() {
        let sql = alerts::IS_ALERT;
        for v in crate::mail::ALARM_VERDICTS {
            assert!(sql.contains(&format!("'{v}'")), "{v} fehlt in {sql}");
        }
        assert_eq!(
            sql.matches('\'').count() / 2,
            crate::mail::ALARM_VERDICTS.len(),
            "verschieden viele Urteile: {sql}"
        );
    }

    /// Real sessions and the HTTP router, isolated by sqlx in a fresh database.
    /// Run with DATABASE_URL pointing at a development Postgres with CREATEDB.
    fn test_app(pool: sqlx::PgPool) -> Shared {
        test_app_in(pool, std::env::temp_dir().join("deelpe-test"))
    }

    /// The same with a data directory of its own — for a test that puts a
    /// file in there. The default one is shared by every test in this
    /// module, and two of them writing the same agent program would be a
    /// race nobody finds again.
    fn test_app_in(pool: sqlx::PgPool, data_dir: std::path::PathBuf) -> Shared {
        // Match main(): workspace builds can enable more than one TLS provider.
        rustls::crypto::ring::default_provider()
            .install_default()
            .ok();
        let dir = std::env::temp_dir().join(format!("deelpe-api-test-{}", Uuid::new_v4()));
        let pki = crate::pki::Pki::load_or_create(&dir, &["localhost".into()]).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
        std::sync::Arc::new(crate::state::AppState::new(
            pool,
            std::sync::Arc::new(pki),
            false,
            8444,
            false,
            data_dir,
        ))
    }

    async fn test_session(pool: &sqlx::PgPool, role: &str) -> String {
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO users (name, pw_hash, role) VALUES ($1, '', $1) RETURNING id",
        )
        .bind(role)
        .fetch_one(pool)
        .await
        .unwrap();
        let token = auth::random_token();
        sqlx::query("INSERT INTO sessions (id, user_id, expires_at) VALUES ($1, $2, now() + interval '12 hours')")
            .bind(auth::sha256_hex(&token)).bind(id).execute(pool).await.unwrap();
        format!("{}={token}", auth::COOKIE)
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn an_account_from_an_identity_provider_brings_its_own_second_factor(pool: sqlx::PgPool) {
        db::set_setting(&pool, "require_2fa_admin", json!(true))
            .await
            .unwrap();
        let add = |name: &'static str, external: bool| {
            sqlx::query_scalar::<_, Uuid>("INSERT INTO users (name, pw_hash, role, external) VALUES ($1, '', 'admin', $2) RETURNING id").bind(name).bind(external)
        };
        let local = add("local", false).fetch_one(&pool).await.unwrap();
        let sso = add("sso", true).fetch_one(&pool).await.unwrap();
        assert!(
            auth::second_factor_required(&pool, local).await.unwrap(),
            "the local admin still has to set one up"
        );
        assert!(
            !auth::second_factor_required(&pool, sso).await.unwrap(),
            "the identity provider did the second factor"
        );
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn an_account_from_an_identity_provider_does_not_sign_in_with_a_password(
        pool: sqlx::PgPool,
    ) {
        sqlx::query(
            "INSERT INTO users (name, pw_hash, role, external) VALUES ('anna', $1, 'admin', true)",
        )
        .bind(auth::hash_password("korrekt-und-lang-genug").unwrap())
        .execute(&pool)
        .await
        .unwrap();
        let app = with_peer(router(test_app(pool.clone()), Router::new()));
        let r = send(
            &app,
            "POST",
            "/api/login",
            ("x-test", "1"),
            json!({ "name": "anna", "password": "korrekt-und-lang-genug" }),
        )
        .await;
        assert_eq!(
            r.status(),
            StatusCode::UNAUTHORIZED,
            "a password set locally must not skip the provider"
        );
        assert!(r.headers().get(header::SET_COOKIE).is_none());
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn the_user_list_tells_an_account_from_an_identity_provider_apart(pool: sqlx::PgPool) {
        sqlx::query(
            "INSERT INTO users (name, pw_hash, role, external) VALUES ('anna', '', 'viewer', true)",
        )
        .execute(&pool)
        .await
        .unwrap();
        let admin = test_session(&pool, "admin").await;
        let app = router(test_app(pool.clone()), Router::new());
        let users = response_json(get(&app, "/api/users", &admin).await).await;
        let external = |name: &str| {
            users
                .as_array()
                .unwrap()
                .iter()
                .find(|u| u["name"] == name)
                .unwrap()["external"]
                .clone()
        };
        assert_eq!(external("anna"), true);
        assert_eq!(external("admin"), false);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn an_account_from_an_identity_provider_gets_no_password(pool: sqlx::PgPool) {
        let anna: Uuid = sqlx::query_scalar("INSERT INTO users (name, pw_hash, role, external) VALUES ('anna', '', 'viewer', true) RETURNING id").fetch_one(&pool).await.unwrap();
        let admin = test_session(&pool, "admin").await;
        let app = router(test_app(pool.clone()), Router::new());
        let r = send(
            &app,
            "POST",
            &format!("/api/users/{anna}/password"),
            (header::COOKIE.as_str(), &admin),
            json!({ "password": "neues-langes-passwort" }),
        )
        .await;
        assert_eq!(
            r.status(),
            StatusCode::BAD_REQUEST,
            "it could never be used to sign in"
        );
        let (hash,): (String,) = sqlx::query_as("SELECT pw_hash FROM users WHERE id = $1")
            .bind(anna)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(hash, "");
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn single_sign_on_is_set_up_by_an_administrator_and_offered_once_it_is(
        pool: sqlx::PgPool,
    ) {
        let app = router(test_app(pool.clone()), Router::new());
        let enabled = |app: Router| async move {
            response_json(get(&app, "/api/sso/available", "").await).await["enabled"].clone()
        };
        assert_eq!(
            enabled(app.clone()).await,
            false,
            "no button before it is set up"
        );
        let viewer = test_session(&pool, "viewer").await;
        assert_eq!(
            get(&app, "/api/sso", &viewer).await.status(),
            StatusCode::FORBIDDEN
        );

        let admin = test_session(&pool, "admin").await;
        let cfg = json!({ "issuer": "https://idp.example.ch/realms/x/", "client_id": "dlp", "secret": "s3cret", "admin_group": "dlp-admins" });
        let r = send_h(
            &app,
            "PUT",
            "/api/sso",
            &[
                (header::COOKIE.as_str(), &admin),
                ("host", "dlp.example.ch"),
            ],
            cfg,
        )
        .await;
        assert_eq!(r.status(), StatusCode::OK);
        let v = response_json(r).await;
        assert_eq!(
            v["issuer"], "https://idp.example.ch/realms/x",
            "trailing slash trimmed"
        );
        assert_eq!(v["secret_set"], true);
        assert!(
            v.get("client_secret").is_none(),
            "the secret never leaves the server"
        );
        assert_eq!(v["redirect_uri"], "http://dlp.example.ch/api/sso/callback");
        assert_eq!(enabled(app).await, true);
    }

    async fn get(app: &Router, path: &str, cookie: &str) -> Response {
        app.clone()
            .oneshot(
                Request::builder()
                    .uri(path)
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    async fn send(
        app: &Router,
        method: &str,
        path: &str,
        header: (&str, &str),
        body: serde_json::Value,
    ) -> Response {
        send_h(app, method, path, &[header], body).await
    }

    async fn send_h(
        app: &Router,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: serde_json::Value,
    ) -> Response {
        let mut b = Request::builder().method(method).uri(path);
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        if !body.is_null() {
            b = b.header(axum::http::header::CONTENT_TYPE, "application/json");
        }
        let body = if body.is_null() {
            axum::body::Body::empty()
        } else {
            axum::body::Body::from(body.to_string())
        };
        app.clone().oneshot(b.body(body).unwrap()).await.unwrap()
    }

    async fn response_json(response: Response) -> serde_json::Value {
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    /// Until this existed such a rule stood green in the list, no agent got
    /// it and nobody was told.
    #[sqlx::test(migrations = "./migrations")]
    async fn the_rule_list_names_a_rule_that_reaches_no_workstation(pool: sqlx::PgPool) {
        let admin = test_session(&pool, "admin").await;
        let app = router(test_app(pool.clone()), Router::new());
        sqlx::query("INSERT INTO rules (name, path) VALUES ('GL', 'GL'), ('HR', 'HR')")
            .execute(&pool)
            .await
            .unwrap();
        let missed = || async {
            let rules = response_json(get(&app, "/api/rules", &admin).await).await;
            let name = |r: &serde_json::Value| r["name"].as_str().unwrap().to_string();
            let rules = rules.as_array().unwrap();
            rules
                .iter()
                .filter(|r| r["misses_endpoints"] == true)
                .map(name)
                .collect::<Vec<_>>()
        };
        let agent = |name: &'static str, kind: &'static str, status: serde_json::Value| {
            sqlx::query(
                "INSERT INTO agents (id, name, kind, version, cert_fingerprint, cert_not_after, status) \
                 VALUES ($1, $2, $3, '0.3.3', $2, now() + interval '1 year', $4)",
            )
            .bind(Uuid::new_v4())
            .bind(name)
            .bind(kind)
            .bind(status)
        };
        let shares = json!({ "shares": [{ "name": "GL", "path": "C:\\Freigaben\\GL" }] });
        agent("FS-01", "windows_server", shares)
            .execute(&pool)
            .await
            .unwrap();
        assert!(
            missed().await.is_empty(),
            "no workstation, nobody misses it"
        );
        agent("WS-01", "windows_client", json!({}))
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(missed().await, ["HR"], "GL is a share, HR is not");
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn viewer_can_monitor_but_cannot_read_administration(pool: sqlx::PgPool) {
        let viewer = test_session(&pool, "viewer").await;
        let admin = test_session(&pool, "admin").await;
        let state = test_app(pool);
        state.release.lock().unwrap().server_update = Some("1.2.3".into());
        let app = router(state, Router::new());
        let overview = |cookie| get(&app, "/api/overview", cookie);
        assert!(response_json(overview(&viewer).await).await["server_update"].is_null());
        assert_eq!(
            response_json(overview(&admin).await).await["server_update"],
            "1.2.3"
        );
        for path in [
            "/api/me",
            "/api/overview",
            "/api/alerts?open=true",
            "/api/counts",
        ] {
            assert_eq!(
                get(&app, path, &viewer).await.status(),
                StatusCode::OK,
                "viewer {path}"
            );
            assert_eq!(
                get(&app, path, "").await.status(),
                StatusCode::UNAUTHORIZED,
                "anonymous {path}"
            );
        }
        let mut exposed = Vec::new();
        for path in [
            "/api/audit",
            "/api/quarantine",
            "/api/settings",
            "/api/release",
            "/api/notifications",
            "/api/tokens",
            "/api/keys",
            "/api/users",
            "/api/assist",
            "/api/alerts/1/explain",
            "/api/investigate",
            "/api/rules",
            "/api/grants",
            "/api/guard",
            "/api/agents",
            "/api/sources",
            "/api/groups",
        ] {
            let status = get(&app, path, &viewer).await.status();
            if status != StatusCode::FORBIDDEN {
                exposed.push(format!("{path}: expected 403, got {status}"));
            }
            assert_eq!(
                get(&app, path, &admin).await.status(),
                StatusCode::OK,
                "admin {path}"
            );
            assert_eq!(
                get(&app, path, "").await.status(),
                StatusCode::UNAUTHORIZED,
                "anonymous {path}"
            );
        }
        assert!(
            exposed.is_empty(),
            "viewer can read administration: {}",
            exposed.join(", ")
        );
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn guard_profiles_reach_the_guard_and_only_what_it_needs(pool: sqlx::PgPool) {
        use crate::state::PeerCert;
        let admin = test_session(&pool, "admin").await;
        let viewer = test_session(&pool, "viewer").await;
        let st = test_app(pool.clone());
        let ui = router(st.clone(), Router::new());
        let cookie = ("cookie", admin.as_str());
        let profile = |n: &str| format!("/api/guard/profiles/{n}");
        let status = |m: &'static str, path: String, who: &'static str, body| {
            let (ui, viewer, admin) = (ui.clone(), viewer.clone(), admin.clone());
            async move {
                let c = if who == "viewer" { viewer } else { admin };
                send(&ui, m, &path, ("cookie", &c), body).await.status()
            }
        };
        let lab = json!({"extends":"operator","mode":"block","tool_denylist":[" mcp__*__delete_* ","","mcp__*__delete_*"],"rate":60,
            "text_rules":[{"name":"project","text":"blue house","direction":"both"}]});
        assert_eq!(
            status("POST", profile("lab"), "viewer", lab.clone()).await,
            StatusCode::FORBIDDEN
        );
        let saved =
            response_json(send(&ui, "POST", &profile("lab"), cookie, lab.clone()).await).await;
        assert_eq!(saved["tool_denylist"], json!(["mcp__*__delete_*"]));
        assert_eq!(saved["text_rules"][0]["action"], "flag");
        let mut blocked = saved.clone();
        blocked["text_rules"][0]["action"] = json!("block");
        assert_eq!(
            status("POST", profile("copy"), "admin", blocked.clone()).await,
            StatusCode::BAD_REQUEST
        );
        let mut edited = blocked.clone();
        edited["text_rules"][0]["text"] = json!("new phrase");
        assert_eq!(
            status("PUT", profile("lab"), "admin", edited).await,
            StatusCode::BAD_REQUEST
        );
        for invalid in [
            json!({"name":"bad:name","text":"test","direction":"input"}),
            json!({"name":"ok","text":" ","direction":"input"}),
            json!({"name":"ok","text":"x","direction":"invalid"}),
            json!({"name":"ok","text":"x".repeat(201),"direction":"both"}),
        ] {
            assert_eq!(
                status(
                    "POST",
                    profile("x"),
                    "admin",
                    json!({"text_rules":[invalid]})
                )
                .await,
                StatusCode::BAD_REQUEST
            );
        }
        for (m, name, body) in [
            ("POST", "lab", lab.clone()),
            ("POST", "operator", json!({})),
            ("POST", "a.b", json!({})),
            ("POST", "x", json!({"mode":"blok"})),
            ("POST", "x", json!({"rate":0})),
            ("POST", "x", json!({"extends":"gone"})),
            ("PUT", "lab", json!({"extends":"lab"})),
        ] {
            assert_eq!(
                status(m, profile(name), "admin", body.clone()).await,
                StatusCode::BAD_REQUEST,
                "{m} {name} {body}"
            );
        }
        assert_eq!(
            status("PUT", profile("gone"), "admin", json!({})).await,
            StatusCode::NOT_FOUND
        );
        // Where the guard sends what it reads is not the dashboard's to say.
        let elsewhere = json!({"classifier_endpoint_url":"http://evil.example"});
        assert!(status("POST", profile("x"), "admin", elsewhere)
            .await
            .is_client_error());
        for (name, body) in [
            ("child", json!({"extends":"lab"})),
            ("other", json!({"mode":"flag"})),
        ] {
            assert_eq!(
                status("POST", profile(name), "admin", body).await,
                StatusCode::OK
            );
        }
        assert_eq!(
            status("PUT", profile("lab"), "admin", json!({"extends":"child"})).await,
            StatusCode::BAD_REQUEST,
            "a circle of two"
        );

        let id = Uuid::new_v4();
        let cert = "d".repeat(64);
        sqlx::query(
            "INSERT INTO agents (id,name,kind,version,cert_fingerprint,cert_not_after)
            VALUES ($1,'hermes','linux','test',$2,now()+interval '1 day')",
        )
        .bind(id)
        .bind(&cert)
        .execute(&pool)
        .await
        .unwrap();
        let peer = crate::agent::router(st)
            .layer(Extension(PeerCert(cert)))
            .layer(Extension(PeerAddr("10.0.0.9:1".parse().unwrap())));
        let report = |guard: serde_json::Value| {
            let peer = peer.clone();
            async move {
                let body = json!({"status":{"version":"t","hostname":"h","started_at":Utc::now(),
                    "sensors":[],"watched":[],"learn_phase":"active","guard":guard}});
                let r = send(&peer, "POST", "/agent/report", ("x-test", "1"), body).await;
                response_json(r).await["config"]["guard"].clone()
            }
        };
        let runs = |version: serde_json::Value, managed: bool| {
            json!({"running":true,"managed":managed,"version":version,"error":null,
                "routes":[{"route":"home","profile":null,"mode":"flag"}]})
        };
        assert!(report(runs(json!(null), true)).await.is_null(), "not asked");
        let host = format!("/api/guard/hosts/{id}");
        assert_eq!(
            status("PUT", host.clone(), "admin", json!({"default":"gone"})).await,
            StatusCode::BAD_REQUEST
        );
        // `old` is a route its .env no longer has.
        let wanted = json!({"default":"assistant","routes":{"home":"child","old":"other"}});
        assert_eq!(status("PUT", host, "admin", wanted).await, StatusCode::OK);
        assert!(report(runs(json!(null), false)).await.is_null(), "opt-in");
        let doc = report(runs(json!(null), true)).await;
        assert_eq!(doc["routes"], json!({"home":"child"}));
        assert_eq!(doc["default"], "assistant");
        assert_eq!(
            doc["profiles"],
            json!({"child":{"extends":"lab"},"lab":saved}),
            "with what it extends, without the others"
        );
        assert!(doc["version"].as_i64().unwrap() < 1 << 53);
        assert!(report(runs(doc["version"].clone(), true)).await.is_null());
        let view = response_json(get(&ui, "/api/guard", &admin).await).await;
        assert_eq!(view["hosts"][0]["in_force"], true);
        assert_eq!(view["hosts"][0]["online"], true);

        let mut duplicate = lab.clone();
        duplicate["extends"] = json!("lab");
        assert_eq!(
            status("PUT", profile("child"), "admin", duplicate).await,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            status("PUT", profile("lab"), "admin", blocked.clone()).await,
            StatusCode::OK
        );
        let only = json!({"report_only_rule":"text:project"});
        assert_eq!(
            status("PUT", profile("child"), "viewer", only.clone()).await,
            StatusCode::FORBIDDEN
        );
        for invalid in ["text:missing", "rate_limited", "agent_x, agent_y"] {
            assert_eq!(
                status(
                    "PUT",
                    profile("child"),
                    "admin",
                    json!({"report_only_rule":invalid})
                )
                .await,
                StatusCode::BAD_REQUEST
            );
        }
        for _ in 0..2 {
            assert_eq!(
                status("PUT", profile("child"), "admin", only.clone()).await,
                StatusCode::OK
            );
        }
        let changed = report(runs(doc["version"].clone(), true)).await;
        assert_eq!(changed["profiles"]["lab"], blocked);
        assert_eq!(
            changed["profiles"]["child"],
            json!({"extends":"lab","report_only_rules":["text:project"]})
        );
        assert_eq!(
            status("PUT", profile("lab"), "admin", only).await,
            StatusCode::OK
        );
        let result = response_json(
            send(
                &ui,
                "PUT",
                &profile("lab"),
                cookie,
                json!({"report_only_rule":"agent_secret_path"}),
            )
            .await,
        )
        .await;
        let mut expected = saved.clone();
        expected["report_only_rules"] = json!(["agent_secret_path"]);
        assert_eq!(result, expected);
        let leaked: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM audit_log WHERE detail::text LIKE '%blue house%'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(leaked, 0);
        assert_eq!(
            status("PUT", profile("lab"), "admin", saved.clone()).await,
            StatusCode::OK
        );
        assert_eq!(
            status("PUT", profile("child"), "admin", json!({"extends":"lab"})).await,
            StatusCode::OK
        );
        status("PUT", profile("other"), "admin", json!({"rate":5})).await;
        assert!(report(runs(doc["version"].clone(), true)).await.is_null());
        status("PUT", profile("lab"), "admin", json!({"rate":5})).await;
        let next = report(runs(doc["version"].clone(), true)).await;
        assert_ne!(next["version"], doc["version"]);
        let view = response_json(get(&ui, "/api/guard", &admin).await).await;
        assert_eq!(view["hosts"][0]["in_force"], false);

        for (name, code) in [
            ("child", StatusCode::BAD_REQUEST),
            ("lab", StatusCode::BAD_REQUEST),
            ("gone", StatusCode::NOT_FOUND),
        ] {
            assert_eq!(
                status("DELETE", profile(name), "admin", json!(null)).await,
                code,
                "{name}"
            );
        }
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn content_rules_are_checked_saved_and_tried(pool: sqlx::PgPool) {
        let admin = test_session(&pool, "admin").await;
        let viewer = test_session(&pool, "viewer").await;
        let ui = router(test_app(pool.clone()), Router::new());
        let cookie = ("cookie", admin.as_str());
        let generation = || async { db::agent_settings(&pool).await.unwrap().generation };
        let rule = |patterns: serde_json::Value| json!({"name":" IDs ","min_matches":1,"action":"block","severity":"high","patterns":patterns});
        let ids = rule(json!([{"builtin":"cnic"}]));

        let before = generation().await;
        let made = send(&ui, "POST", "/api/content-rules", cookie, ids.clone()).await;
        assert_eq!(made.status(), StatusCode::OK);
        let made = response_json(made).await;
        assert_eq!(
            (&made["name"], &made["action"]),
            (&json!("IDs"), &json!("block"))
        );
        assert!(generation().await > before, "the agents have to hear of it");
        let path = format!("/api/content-rules/{}", made["id"].as_str().unwrap());

        for broken in [json!([{"regex":{"expr":"(open"}}]), json!([])] {
            let r = send(
                &ui,
                "POST",
                "/api/content-rules",
                cookie,
                rule(broken.clone()),
            )
            .await;
            assert_eq!(r.status(), StatusCode::BAD_REQUEST);
            let error = axum::body::to_bytes(r.into_body(), 4096).await.unwrap();
            let error = String::from_utf8_lossy(&error).into_owned();
            assert!(error.contains("IDs"), "names the rule: {error}");
            let r = send(&ui, "PUT", &path, cookie, rule(broken)).await;
            assert_eq!(r.status(), StatusCode::BAD_REQUEST);
        }
        let mut off = ids.clone();
        off["enabled"] = json!(false);
        assert_eq!(
            send(&ui, "PUT", &path, cookie, off).await.status(),
            StatusCode::OK
        );
        let all = response_json(get(&ui, "/api/content-rules", &admin).await).await;
        assert_eq!(
            (all.as_array().unwrap().len(), &all[0]["enabled"]),
            (1, &json!(false))
        );
        assert_eq!(all[0]["id"], made["id"]);

        let trial = json!({"rule":ids,"text":"ID 35202-1234567-1"});
        let found = send(
            &ui,
            "POST",
            "/api/content-rules/test",
            cookie,
            trial.clone(),
        )
        .await;
        let found = response_json(found).await;
        assert_eq!(found[0]["count"], 1);
        assert!(
            !found.to_string().contains("35202-1234567-1"),
            "masked: {found}"
        );
        let long = json!({"rule":ids,"text":"x".repeat((1 << 20) + 1)});
        let r = send(&ui, "POST", "/api/content-rules/test", cookie, long).await;
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);

        let other = ("cookie", viewer.as_str());
        for (method, path) in [
            ("POST", "/api/content-rules"),
            ("POST", "/api/content-rules/test"),
            ("DELETE", &*path),
        ] {
            let r = send(&ui, method, path, other, trial.clone()).await;
            assert_eq!(r.status(), StatusCode::FORBIDDEN, "{method} {path}");
        }
        assert_eq!(
            send(&ui, "DELETE", &path, cookie, json!(null))
                .await
                .status(),
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            send(&ui, "DELETE", &path, cookie, json!(null))
                .await
                .status(),
            StatusCode::NOT_FOUND
        );
        let actions: Vec<String> = sqlx::query_scalar(
            "SELECT action FROM audit_log WHERE action LIKE 'content_rule_%' ORDER BY id",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(
            actions,
            [
                "content_rule_create",
                "content_rule_update",
                "content_rule_delete"
            ]
        );
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn a_permission_reaches_its_device_only_and_ends(pool: sqlx::PgPool) {
        use crate::state::{PeerAddr, PeerCert};
        let admin = test_session(&pool, "admin").await;
        let viewer = test_session(&pool, "viewer").await;
        let st = test_app(pool.clone());
        let ui = router(st.clone(), Router::new());
        let cookie = ("cookie", admin.as_str());
        let agent = |key: &'static str, kind: &'static str| {
            let pool = pool.clone();
            async move {
                sqlx::query_scalar::<_, Uuid>(
                    "INSERT INTO agents (id,name,kind,version,cert_fingerprint,cert_not_after)
                    VALUES ($1,$2,$3,'test',$4,now()+interval '1 day') RETURNING id",
                )
                .bind(Uuid::new_v4())
                .bind(key)
                .bind(kind)
                .bind(key.repeat(64))
                .fetch_one(&pool)
                .await
                .unwrap()
            }
        };
        let (a, _b) = (agent("a", "linux").await, agent("b", "linux").await);
        let (win, server) = (
            agent("c", "windows_client").await,
            agent("d", "windows_server").await,
        );
        let rule: Uuid = sqlx::query_scalar(
            "INSERT INTO rules (name, path, strict, enforce) VALUES ('GL', '/srv/GL', true, true) RETURNING id",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        let granted = |key: &'static str| {
            let peer = crate::agent::router(st.clone())
                .layer(Extension(PeerCert(key.repeat(64))))
                .layer(Extension(PeerAddr("10.0.0.9:1".parse().unwrap())));
            async move {
                let r = send(&peer, "POST", "/agent/report", ("x-test", "1"), json!({})).await;
                response_json(r).await["config"]["rules"][0]["grants"].clone()
            }
        };
        let body = json!({"rule_id":rule,"agent_id":a,"path":"/srv/GL/plan.pdf",
            "destinations":[" 203.0.113.9:443 ",""],"minutes":60,"reason":"tender"});
        let post = |who, b| send(&ui, "POST", "/api/grants", ("cookie", who), b);

        let refused = post(&viewer, body.clone()).await.status();
        assert_eq!(refused, StatusCode::FORBIDDEN);
        for (field, wrong) in [
            ("minutes", json!(1)),
            ("minutes", json!(7 * 24 * 60 + 1)),
            ("reason", json!(" ")),
            ("destinations", json!([])),
            ("destinations", json!(["not a host"])),
            ("path", json!("/srv/HR/x")),
            ("agent_id", json!(win)),
            ("agent_id", json!(server)),
            ("rule_id", json!(Uuid::new_v4())),
        ] {
            let mut b = body.clone();
            b[field] = wrong.clone();
            let status = post(&admin, b).await.status();
            assert_eq!(status, StatusCode::BAD_REQUEST, "{field} {wrong}");
        }
        assert!(granted("a").await.is_null());

        let before = db::agent_settings(&pool).await.unwrap().generation;
        let made = post(&admin, body.clone()).await;
        assert_eq!(made.status(), StatusCode::OK);
        let made = response_json(made).await;
        let after = db::agent_settings(&pool).await.unwrap().generation;
        assert!(after > before, "the agents have to hear of it");
        let g = granted("a").await;
        assert_eq!(
            (&g[0]["path"], &g[0]["to"], &g[0]["until"]),
            (
                &json!("plan.pdf"),
                &json!(["203.0.113.9:443"]),
                &made["until"]
            )
        );
        assert!(granted("b").await.is_null(), "another device");

        let list = || async { response_json(get(&ui, "/api/grants", &admin).await).await };
        assert_eq!(list().await[0]["rule_name"], "GL");
        let set = |sql: &'static str| sqlx::query(sql).execute(&pool);
        set("UPDATE rules SET path = '/srv/HR'").await.unwrap();
        assert!(granted("a").await.is_null(), "not for another folder");
        set("UPDATE rules SET path = '/srv/GL'").await.unwrap();
        set("UPDATE transfer_grants SET until = now()")
            .await
            .unwrap();
        assert!(granted("a").await.is_null(), "expired");
        assert_eq!(list().await, json!([]));

        let made = response_json(post(&admin, body).await).await;
        let path = format!("/api/grants/{}", made["id"].as_str().unwrap());
        let end = || send(&ui, "DELETE", &path, cookie, json!(null));
        assert_eq!(end().await.status(), StatusCode::NO_CONTENT);
        assert_eq!(end().await.status(), StatusCode::NOT_FOUND);
        assert!(granted("a").await.is_null(), "ended by hand");

        // A folder that is not strict: only the open guard, only on Linux,
        // and only for clients it can tell.
        set("UPDATE rules SET strict = false, enforce = false")
            .await
            .unwrap();
        let guarded = |to: &str| json!({"rule_id":rule,"agent_id":a,"destinations":[to],"minutes":60,"reason":"tender"});
        let status = |b| async { post(&admin, b).await.status() };
        let sftp = guarded("192.168.130.18");
        assert_eq!(status(sftp.clone()).await, StatusCode::BAD_REQUEST);
        set("UPDATE rules SET linux_guard = '{}'").await.unwrap();
        for to in ["192.168.130.18:22", "client.example"] {
            assert_eq!(status(guarded(to)).await, StatusCode::BAD_REQUEST, "{to}");
        }
        assert_eq!(status(sftp).await, StatusCode::OK);
        assert_eq!(granted("a").await[0]["to"], json!(["192.168.130.18"]));

        let log: Vec<(String, String)> = sqlx::query_as(
            "SELECT action, detail->>'reason' FROM audit_log WHERE action LIKE 'grant_%' ORDER BY id",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        let entry = |a: &str| (a.to_string(), "tender".to_string());
        assert_eq!(
            log,
            [
                entry("grant_create"),
                entry("grant_create"),
                entry("grant_end"),
                entry("grant_create")
            ]
        );
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn workstations_get_the_content_rules_and_report_findings(pool: sqlx::PgPool) {
        use crate::state::{PeerAddr, PeerCert};
        let admin = test_session(&pool, "admin").await;
        let st = test_app(pool.clone());
        let ui = router(st.clone(), Router::new());
        let cookie = ("cookie", admin.as_str());
        for (name, enabled) in [("on", true), ("off", false)] {
            let rule = json!({"name":name,"enabled":enabled,"min_matches":2,"patterns":[{"builtin":"iban"}]});
            let r = send(&ui, "POST", "/api/content-rules", cookie, rule).await;
            assert_eq!(r.status(), StatusCode::OK);
        }
        for (key, kind, expected) in [
            ("a", "windows_client", 1),
            ("b", "linux", 1),
            ("c", "windows_server", 0),
        ] {
            sqlx::query(
                "INSERT INTO agents (id,name,kind,version,cert_fingerprint,cert_not_after)
                VALUES ($1,$2,$2,'test',$3,now()+interval '1 day')",
            )
            .bind(Uuid::new_v4())
            .bind(kind)
            .bind(key.repeat(64))
            .execute(&pool)
            .await
            .unwrap();
            let peer = crate::agent::router(st.clone())
                .layer(Extension(PeerCert(key.repeat(64))))
                .layer(Extension(PeerAddr("10.0.0.9:1".parse().unwrap())));
            let report = |body| send(&peer, "POST", "/agent/report", ("x-test", "1"), body);
            let config = response_json(report(json!({})).await).await["config"].clone();
            let rules = config["content_rules"].as_array().map_or(0, Vec::len);
            assert_eq!(rules, expected, "{kind}");
            let known = json!({"generation": config["generation"]});
            let again = response_json(report(known).await).await;
            assert!(
                again["config"].get("content_rules").is_none(),
                "only on a change"
            );
        }
        let peer = crate::agent::router(st)
            .layer(Extension(PeerCert("a".repeat(64))))
            .layer(Extension(PeerAddr("10.0.0.9:1".parse().unwrap())));
        let alert = json!({"id":3,"at":Utc::now(),"pid":4,"identity":{"Unknown":{"path":"x.exe"}},
            "files":["C:\\a.docx"],"remote":null,"remote_port":null,"bytes_out":0,"verdict":"denied",
            "content":[{"rule_id":"r","name":"on","severity":"high","action":"block","count":2,"samples":["CH93 **** 57"]}]});
        let r = send(
            &peer,
            "POST",
            "/agent/report",
            ("x-test", "1"),
            json!({"alerts":[alert]}),
        )
        .await;
        assert_eq!(r.status(), StatusCode::OK);
        let list = response_json(get(&ui, "/api/alerts", &admin).await)
            .await
            .to_string();
        assert!(list.contains("CH93 **** 57"), "{list}");
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn windows_quarantine_uses_the_admin_queue_and_preserves_policy(pool: sqlx::PgPool) {
        use crate::state::PeerCert;
        let admin = test_session(&pool, "admin").await;
        let st = test_app(pool.clone());
        let ui = router(st.clone(), Router::new());
        let cookie = ("cookie", admin.as_str());
        let mut rule = json!({"name":"Strict","path":r"C:\Finance","strict":true,"enforce":true});
        let created =
            response_json(send(&ui, "POST", "/api/rules", cookie, rule.clone()).await).await;
        assert_eq!(created["windows_copy"], "delete", "legacy API default");
        let path = format!("/api/rules/{}", created["id"].as_str().unwrap());
        for action in ["quarantine", "report", "delete", "quarantine"] {
            rule["windows_copy"] = json!(action);
            let saved = response_json(send(&ui, "PUT", &path, cookie, rule.clone()).await).await;
            assert_eq!(saved["windows_copy"], action);
        }
        rule.as_object_mut().unwrap().remove("windows_copy");
        let edited = response_json(send(&ui, "PUT", &path, cookie, rule).await).await;
        assert_eq!(
            edited["windows_copy"], "quarantine",
            "an old editor must preserve the action"
        );

        let id = Uuid::new_v4();
        let cert = "e".repeat(64);
        sqlx::query(
            "INSERT INTO agents (id,name,kind,version,cert_fingerprint,cert_not_after)
            VALUES ($1,'Win','windows_client','test',$2,now()+interval '1 day')",
        )
        .bind(id)
        .bind(&cert)
        .execute(&pool)
        .await
        .unwrap();
        let peer = crate::agent::router(st).layer(Extension(PeerCert(cert)));
        let now = Utc::now();
        let entry = format!("7-{}", now.timestamp_nanos_opt().unwrap());
        let owner = "S-1-5-21-123-456-789-1001";
        let page = json!({"inventory":{"entries":[{
            "id":entry,"original":r"C:\out\file.txt","owner_sid":owner,
            "alert_id":7,"quarantined_at":now,"size":10,"record_sha256":"f".repeat(64)
        }]}});
        let route = "/agent/quarantine";
        let dummy = ("x-test", "1");
        assert_eq!(
            send(&peer, "POST", route, dummy, page.clone())
                .await
                .status(),
            StatusCode::OK
        );
        let list = "/api/quarantine";
        let rows = response_json(get(&ui, list, &admin).await).await;
        assert_eq!(rows[0]["kind"], "windows_client");
        assert_eq!(rows[0]["metadata"]["owner_sid"], owner);
        let order = json!({"action":"restore","revision":rows[0]["revision"]});
        assert_eq!(
            send(&ui, "POST", &format!("{list}/{id}/{entry}"), cookie, order)
                .await
                .status(),
            StatusCode::OK
        );
        let reply = response_json(send(&peer, "POST", route, dummy, page).await).await;
        let cmd = &reply["commands"][0];
        assert_eq!(cmd["entry_id"], entry);
        assert!(cmd.get("original").is_none());
        let outcome = json!({"results":[{"command":cmd,"success":false,"message":"File exists"}]});
        assert_eq!(
            send(&peer, "POST", route, dummy, outcome).await.status(),
            StatusCode::OK
        );
        let rows = response_json(get(&ui, list, &admin).await).await;
        assert_eq!(rows[0]["result"], "failed");
        assert_eq!(rows[0]["message"], "File exists");
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn quarantine_binds_requests_and_receipts_to_the_agent(pool: sqlx::PgPool) {
        use crate::state::PeerCert;
        let admin = test_session(&pool, "admin").await;
        let viewer = test_session(&pool, "viewer").await;
        let state = test_app(pool.clone());
        let ui = router(state.clone(), Router::new());
        let peer = |fp: &str| {
            crate::agent::router(state.clone()).layer(Extension(PeerCert(fp.repeat(64))))
        };
        let agent = Uuid::new_v4();
        for (id, key, kind) in [
            (agent, "a", "linux"),
            (Uuid::new_v4(), "b", "linux"),
            (Uuid::new_v4(), "c", "windows_server"),
        ] {
            sqlx::query(
                "INSERT INTO agents (id,name,kind,version,cert_fingerprint,cert_not_after)
                VALUES ($1,$2,$3,'test',$4,now()+interval '1 day')",
            )
            .bind(id)
            .bind(key)
            .bind(kind)
            .bind(key.repeat(64))
            .execute(&pool)
            .await
            .unwrap();
        }
        let linux = peer("a");
        let endpoint = "/agent/quarantine";
        let list = "/api/quarantine";
        let now = Utc::now();
        let entry = format!("42-{}", now.timestamp_nanos_opt().unwrap());
        let path = format!("{list}/{agent}/{entry}");
        let inventory = json!({"inventory":{"entries":[{
            "id":entry,"original":"/srv/copy","uid":1,"gid":2,"size":17,
            "alert_id":42,"quarantined_at":now,"record_sha256":"d".repeat(64)
        }]}});
        let post = |app: Router, url: String, cookie: String, data| async move {
            send(&app, "POST", &url, ("cookie", &cookie), data).await
        };
        let exchange = |app: &Router, data| post(app.clone(), endpoint.into(), String::new(), data);
        assert_eq!(
            exchange(&crate::agent::router(state.clone()), inventory.clone())
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            exchange(&peer("c"), inventory.clone()).await.status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            exchange(&linux, inventory.clone()).await.status(),
            StatusCode::OK
        );
        // A partial scan ending before this entry, and a malformed
        // subsequent page, must both leave the existing entry alone.
        let partial = json!({"inventory":{"through":"1-1","entries":[]}});
        assert_eq!(exchange(&linux, partial).await.status(), StatusCode::OK);
        let mut invalid = inventory.clone();
        invalid["inventory"]["after"] = json!(entry);
        assert_eq!(
            exchange(&linux, invalid).await.status(),
            StatusCode::BAD_REQUEST
        );
        let rows = response_json(get(&ui, list, &admin).await).await;
        assert_eq!(rows[0]["metadata"]["original"], "/srv/copy");
        let request = json!({"revision":rows[0]["revision"],"action":"restore"});
        let order = |cookie: &str, data| post(ui.clone(), path.clone(), cookie.into(), data);
        assert_eq!(
            order(&viewer, request.clone()).await.status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            order(&admin, request.clone()).await.status(),
            StatusCode::OK
        );
        assert_eq!(
            order(&admin, request.clone()).await.status(),
            StatusCode::CONFLICT
        );
        let command =
            response_json(exchange(&linux, inventory.clone()).await).await["commands"][0].clone();
        assert_eq!(command["action"], "restore");
        let result = json!({"results":[{"command":command,"success":true}]});
        assert_eq!(
            exchange(&peer("b"), result.clone()).await.status(),
            StatusCode::OK
        );
        assert_eq!(
            response_json(exchange(&linux, inventory.clone()).await).await["commands"][0],
            command
        );
        for _ in 0..2 {
            assert_eq!(
                exchange(&linux, result.clone()).await.status(),
                StatusCode::OK
            );
        }
        let rows = response_json(get(&ui, list, &admin).await).await;
        assert_eq!(rows[0]["result"], "restored");
        assert_eq!(order(&admin, request).await.status(), StatusCode::CONFLICT);
        let delete = json!({"revision":rows[0]["revision"],"action":"delete"});
        assert_eq!(order(&admin, delete).await.status(), StatusCode::OK);
        let next =
            response_json(exchange(&linux, inventory.clone()).await).await["commands"][0].clone();
        assert_eq!(next["action"], "delete");
        // Deletion succeeded on disk but the reply was lost. The agent
        // must receive the original order again to return its receipt.
        let empty = json!({"inventory":{"entries":[]}});
        assert_eq!(
            response_json(exchange(&linux, empty).await).await["commands"][0],
            next
        );
        let done = json!({"results":[{"command":next,"success":true}]});
        assert_eq!(exchange(&linux, done).await.status(), StatusCode::OK);
        assert_eq!(
            exchange(&linux, inventory.clone()).await.status(),
            StatusCode::OK
        );
        assert_eq!(response_json(get(&ui, list, &admin).await).await, json!([]));
        let events: i64 =
            sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action LIKE 'quarantine_%'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(events, 4);
        sqlx::query("UPDATE agents SET revoked_at=now() WHERE id=$1")
            .bind(agent)
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            exchange(&linux, inventory).await.status(),
            StatusCode::FORBIDDEN
        );
    }

    /// An agent's log: write it in, get it back out filtered. The filter is
    /// the part that can go wrong — compared as text, `error` would stand
    /// before `info` and „warn and above" would show the wrong thing.
    #[sqlx::test(migrations = "./migrations")]
    async fn agent_log_is_stored_and_filtered_by_severity(pool: sqlx::PgPool) {
        let admin = test_session(&pool, "admin").await;
        let viewer = test_session(&pool, "viewer").await;
        let agent = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO agents (id, name, kind, version, cert_fingerprint, cert_not_after) \
             VALUES ($1, 'srv01', 'windows_server', '0.1.0', 'fp', now() + interval '1 day')",
        )
        .bind(agent)
        .execute(&pool)
        .await
        .unwrap();
        let at = Utc::now();
        let lines: Vec<deelpe_core::central::LogLine> = [
            ("info", "agent running"),
            ("warn", "report not accepted"),
            ("error", "sensor is dead"),
        ]
        .iter()
        .map(|(lvl, msg)| deelpe_core::central::LogLine {
            at,
            level: (*lvl).into(),
            target: "t".into(),
            msg: (*msg).into(),
        })
        .collect();
        assert_eq!(db::insert_agent_log(&pool, agent, &lines).await.unwrap(), 3);
        // Lost answer: the agent sends the same lines again. That must not
        // duplicate anything.
        db::insert_agent_log(&pool, agent, &lines).await.unwrap();
        // Postgres does not accept a NUL byte in `text`. It has to drop out
        // here, otherwise a single line would block every further report
        // from this agent.
        let nul = deelpe_core::central::LogLine {
            at: Utc::now(),
            level: "warn".into(),
            target: "t".into(),
            msg: "pfad\u{0}kaputt".into(),
        };
        db::insert_agent_log(&pool, agent, &[nul])
            .await
            .expect("Nullbyte darf den Bericht nicht kippen");
        let (n,): (i64,) = sqlx::query_as("SELECT count(*) FROM agent_log WHERE agent_id = $1")
            .bind(agent)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(
            n, 4,
            "dieselben Zeilen zweimal duerfen nicht doppelt dastehen"
        );

        let app = router(test_app(pool), Router::new());
        let all = response_json(get(&app, &format!("/api/agents/{agent}/log"), &admin).await).await;
        assert_eq!(all.as_array().unwrap().len(), 4);
        let warn =
            response_json(get(&app, &format!("/api/agents/{agent}/log?level=warn"), &admin).await)
                .await;
        let levels: Vec<&str> = warn
            .as_array()
            .unwrap()
            .iter()
            .map(|l| l["level"].as_str().unwrap())
            .collect();
        assert_eq!(
            levels,
            ["warn", "warn"],
            "der Filter zeigt genau die gewaehlte Stufe: {levels:?}"
        );
        let info =
            response_json(get(&app, &format!("/api/agents/{agent}/log?level=info"), &admin).await)
                .await;
        let levels: Vec<&str> = info
            .as_array()
            .unwrap()
            .iter()
            .map(|l| l["level"].as_str().unwrap())
            .collect();
        assert_eq!(levels, ["info"], "Info zeigt keine Warnungen: {levels:?}");
        let found =
            response_json(get(&app, &format!("/api/agents/{agent}/log?q=accepted"), &admin).await)
                .await;
        assert_eq!(found.as_array().unwrap().len(), 1, "{found}");
        // The log belongs to administration: it names the device's paths,
        // addresses and error messages.
        assert_eq!(
            get(&app, &format!("/api/agents/{agent}/log"), &viewer)
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
    }

    /// When an agent is deleted, `ON DELETE SET NULL` sets the `agent_id` of
    /// its alerts to NULL; the rows deliberately stay. Then `origin_name` is
    /// all that still marks their origin — and it has to be able to filter,
    /// otherwise half the list in the dashboard is dead.
    #[sqlx::test(migrations = "./migrations")]
    async fn alerts_filter_by_origin_name_when_the_agent_is_gone(pool: sqlx::PgPool) {
        let admin = test_session(&pool, "admin").await;
        for (id, origin) in [(1, "DESKTOP-EXAMPLE"), (2, "DESKTOP-EXAMPLE"), (3, "NAS01")] {
            sqlx::query(
                "INSERT INTO alerts (id, kind, origin_name, external_id, at, verdict, detail) \
                VALUES ($1, 'endpoint', $2, $1::text, now(), 'hard_limit', '{}')",
            )
            .bind(id as i64)
            .bind(origin)
            .execute(&pool)
            .await
            .unwrap();
        }
        let app = router(test_app(pool), Router::new());
        let rows =
            response_json(get(&app, "/api/alerts?origin=DESKTOP-EXAMPLE", &admin).await).await;
        assert_eq!(
            rows.as_array()
                .unwrap()
                .iter()
                .map(|a| a["id"].as_i64().unwrap())
                .collect::<Vec<_>>(),
            vec![2, 1]
        );
        // And the same „all" for the bulk acknowledge: NAS01 stays open.
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/alerts/ack")
                    .header(header::COOKIE, &admin)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(axum::body::Body::from(
                        json!({"all": true, "origin": "DESKTOP-EXAMPLE"}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response_json(response).await["acked"], 2);
        let open = response_json(get(&app, "/api/alerts?open=true", &admin).await).await;
        assert_eq!(
            open.as_array()
                .unwrap()
                .iter()
                .map(|a| a["id"].as_i64().unwrap())
                .collect::<Vec<_>>(),
            vec![3]
        );
    }

    /// The link from the alarm email points at **one** alert. It has to hit
    /// it without anybody having to search — even when it has been
    /// acknowledged in the meantime (the list otherwise shows only open
    /// ones), even when it sits under „Notices" (the reputation trigger
    /// mails those too), and without taking the neighbours along.
    ///
    /// The full-text search cannot do that: it runs LIKE over a string that
    /// also contains `id::text` — `q=1` thereby catches the 1, the 17 and
    /// every name with a one in it, here `srv01`. Hence a filter of its own.
    #[sqlx::test(migrations = "./migrations")]
    async fn an_email_link_finds_exactly_its_alert(pool: sqlx::PgPool) {
        let viewer = test_session(&pool, "viewer").await;
        for (id, verdict, done) in [
            (1_i64, "denied", false),
            (2, "denied", true),
            (17, "known", false),
        ] {
            sqlx::query("INSERT INTO alerts (id, kind, origin_name, external_id, at, verdict, detail, acknowledged_at) \
                VALUES ($1, 'access', 'srv01', $1::text, now(), $2, '{}', CASE WHEN $3 THEN now() END)")
                .bind(id).bind(verdict).bind(done).execute(&pool).await.unwrap();
        }
        let app = router(test_app(pool), Router::new());
        let ids = |v: serde_json::Value| {
            v.as_array()
                .unwrap()
                .iter()
                .map(|a| a["id"].as_i64().unwrap())
                .collect::<Vec<_>>()
        };
        for (query, expected) in [
            ("id=1", vec![1]),
            ("id=2", vec![2]),
            ("id=17", vec![17]),
            ("id=99", vec![]),
        ] {
            let rows =
                response_json(get(&app, &format!("/api/alerts?{query}"), &viewer).await).await;
            assert_eq!(ids(rows), expected, "{query}");
        }
        // The 17 is a notice, not an alarm: the list's category would
        // otherwise hold it back, the link still has to find it.
        for query in ["id=17", "id=17&category=alerts", "id=17&category=notices"] {
            let rows =
                response_json(get(&app, &format!("/api/alerts?{query}"), &viewer).await).await;
            assert_eq!(ids(rows), vec![17], "{query}");
        }
        // Without an id the category keeps filtering as it always did.
        let rows = response_json(get(&app, "/api/alerts?category=alerts", &viewer).await).await;
        assert_eq!(
            ids(rows),
            vec![2, 1],
            "die Kategorie gilt, wo keine Zeile benannt ist"
        );

        // The reason for the filter of its own, as a test: `q=1` catches the
        // 1, the 17 and, via `srv01`, the 2 as well — all three.
        let rows = response_json(get(&app, "/api/alerts?q=1&category=all", &viewer).await).await;
        assert_eq!(
            ids(rows),
            vec![17, 2, 1],
            "die Volltextsuche trifft jede Eins"
        );
        // What is not a number is a bad request — not a silent filter that
        // shows everything.
        assert_eq!(
            get(&app, "/api/alerts?id=abc", &viewer).await.status(),
            StatusCode::BAD_REQUEST
        );
    }

    /// The reputation filter goes through a JOIN onto the cache, and for
    /// that the address has to be cut out of `remote` — with a port, in
    /// brackets, without either, and sometimes there is no address there at
    /// all. Everything here hangs on exactly that, hence against a real
    /// database.
    #[sqlx::test(migrations = "./migrations")]
    async fn alerts_filter_by_the_reputation_of_their_destination(pool: sqlx::PgPool) {
        let admin = test_session(&pool, "admin").await;
        for (id, remote) in [
            (1i64, Some("1.2.3.4:443")),
            (2, Some("[2606:4700::1111]:443")),
            (3, Some("9.9.9.9")),
            (4, Some("volume /Volumes/Stick")),
            (5, None),
        ] {
            sqlx::query("INSERT INTO alerts (id, kind, origin_name, external_id, at, verdict, detail, remote) \
                VALUES ($1, 'endpoint', 'test', $1::text, now(), 'hard_limit', '{}', $2)")
                .bind(id).bind(remote).execute(&pool).await.unwrap();
        }
        for (ip, score, white) in [
            ("1.2.3.4", 90, false),
            ("2606:4700::1111", 40, false),
            ("9.9.9.9", 100, true),
        ] {
            sqlx::query(
                "INSERT INTO ip_reputations (ip, score, is_whitelisted) VALUES ($1, $2, $3)",
            )
            .bind(ip)
            .bind(score)
            .bind(white)
            .execute(&pool)
            .await
            .unwrap();
        }
        let app = router(test_app(pool), Router::new());
        let ids = |v: serde_json::Value| {
            v.as_array()
                .unwrap()
                .iter()
                .map(|a| a["id"].as_i64().unwrap())
                .collect::<Vec<_>>()
        };
        let list = |query: &str| {
            let (app, admin) = (app.clone(), admin.clone());
            let uri = format!("/api/alerts?{query}");
            async move { ids(response_json(get(&app, &uri, &admin).await).await) }
        };
        assert_eq!(list("rep=bad").await, vec![1], "nur die 90");
        assert_eq!(
            list("rep=warn").await,
            vec![2, 1],
            "verdaechtig schliesst boesartig ein"
        );
        // On the whitelist the score does not count, not even the 100.
        assert_eq!(list("rep=ok").await, vec![3]);
        assert_eq!(
            list("rep=none").await,
            vec![5, 4],
            "kein Eintrag und keine Adresse"
        );
        assert_eq!(
            list("").await,
            vec![5, 4, 3, 2, 1],
            "ohne Filter bleibt alles stehen"
        );
        assert_eq!(
            list("rep=quatsch").await,
            vec![5, 4, 3, 2, 1],
            "ein unbekannter Wert filtert nicht"
        );
        // And sorting by the same number. The 100 on the whitelist counts as
        // 0, unchecked stands at the bottom in both directions.
        assert_eq!(
            list("sort=reputation&dir=desc").await,
            vec![1, 2, 3, 5, 4],
            "90, 40, Whitelist, dann ungeprueft"
        );
        assert_eq!(list("sort=reputation&dir=asc").await, vec![5, 4, 3, 2, 1]);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn dashboard_counts_only_alarms_and_keeps_notices_separate(pool: sqlx::PgPool) {
        let viewer = test_session(&pool, "viewer").await;
        let admin = test_session(&pool, "admin").await;
        // Both origins, open and closed alarms, old alarms, and every notice verdict.
        for (id, kind, verdict, days, done) in [
            (1, "access", "hard_limit", 0, false),
            (2, "endpoint", "deviation", 0, false),
            (3, "endpoint", "new", 0, false),
            (4, "endpoint", "flagged", 0, false),
            (5, "access", "no_profile", 0, false),
            (6, "endpoint", "known", 0, false),
            (7, "endpoint", "learning", 0, true),
            (8, "access", "hard_limit", 0, true),
            (9, "endpoint", "deviation", 2, false),
        ] {
            sqlx::query("INSERT INTO alerts (id, kind, origin_name, external_id, at, verdict, detail, acknowledged_at) \
                VALUES ($1, $2, 'test', $1::text, now() - ($4::int * interval '1 day'), $3, '{}', CASE WHEN $5 THEN now() END)")
                .bind(id as i64).bind(kind).bind(verdict).bind(days).bind(done).execute(&pool).await.unwrap();
        }
        let app = router(test_app(pool), Router::new());
        let overview = response_json(get(&app, "/api/overview", &viewer).await).await;
        assert_eq!(
            overview["alerts_open"], 3,
            "new/flagged/no_profile/known are notices, not alarms"
        );
        assert_eq!(
            overview["alerts_24h"], 3,
            "24h includes closed alarms but not old alarms or notices"
        );
        // The Central server card names the version this server runs.
        assert_eq!(overview["server_version"], env!("CARGO_PKG_VERSION"));
        assert!(
            overview["server_build"]
                .as_str()
                .is_some_and(|b| b.len() == 12),
            "{}",
            overview["server_build"]
        );
        let mut recent_ids: Vec<_> = overview["recent"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a["id"].as_i64().unwrap())
            .collect();
        recent_ids.sort();
        assert_eq!(recent_ids, vec![1, 2, 8, 9]);
        for (query, ids) in [
            ("open=true", vec![9, 2, 1]),
            ("category=notices&open=true", vec![6, 5, 4, 3]),
            ("category=notices&open=false", vec![7]),
            ("category=all&open=true", vec![9, 6, 5, 4, 3, 2, 1]),
            ("category=alerts&open=true&limit=1&offset=1", vec![2]),
            ("category=notices&open=true&q=new&sort=id&dir=asc", vec![3]),
            ("category=alerts&verdict=new", vec![]),
        ] {
            let rows =
                response_json(get(&app, &format!("/api/alerts?{query}"), &viewer).await).await;
            assert_eq!(
                rows.as_array()
                    .unwrap()
                    .iter()
                    .map(|a| a["id"].as_i64().unwrap())
                    .collect::<Vec<_>>(),
                ids,
                "{query}"
            );
        }
        assert_eq!(
            get(&app, "/api/alerts?category=invalid", &viewer)
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );

        // Bulk-close uses exactly the same category/search filter as the list.
        for (body, expected) in [
            (json!({"all": true, "category": "notices", "q": "new"}), 1),
            (json!({"all": true}), 3),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/alerts/ack")
                        .header(header::COOKIE, &admin)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(axum::body::Body::from(body.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response_json(response).await["acked"], expected);
        }
        let overview = response_json(get(&app, "/api/overview", &viewer).await).await;
        assert_eq!(overview["alerts_open"], 0);
        let notices =
            response_json(get(&app, "/api/alerts?category=notices&open=true", &viewer).await).await;
        assert_eq!(
            notices
                .as_array()
                .unwrap()
                .iter()
                .map(|a| a["id"].as_i64().unwrap())
                .collect::<Vec<_>>(),
            vec![6, 5, 4]
        );
        let all = response_json(get(&app, "/api/alerts?category=all", &viewer).await).await;
        assert_eq!(
            all.as_array().unwrap().len(),
            9,
            "separation/acknowledgement must not delete records"
        );
    }

    /// An API key is a reading account, and the master switch is the bolt
    /// above it: with the switch off, no key is valid — not even a freshly
    /// created one. That is the part that can go wrong, because a key that
    /// opens up administration or gets through despite „off" is something
    /// nobody notices in day-to-day operation.
    /// The SMTP password goes in and never comes back out — neither in the
    /// answer nor into the audit log. That is exactly where the mistake is
    /// expensive: every administrator reads the log, and it is never deleted.
    #[sqlx::test]
    /// Every field the page sends has to come back out again.
    ///
    /// Until 2026-09-10 the keys stood as bare strings once in the reading
    /// and once in the writing. Whoever adds a field and forgets one of the
    /// two places compiles cleanly: the value is saved, the default is read,
    /// and in the dashboard the value silently jumps back at the next load.
    /// That is exactly what this test catches.
    async fn every_setting_that_goes_in_comes_back_out(pool: sqlx::PgPool) {
        let admin = test_session(&pool, "admin").await;
        let app = router(test_app(pool.clone()), Router::new());

        let mut set = response_json(get(&app, "/api/settings", &admin).await).await;
        assert_eq!(set["release_auto_fetch"], false);
        // Away from the defaults, every field to a value of its own. The
        // secrets stay out of it: they deliberately never come back. Likewise
        // what the server merely *reports* and does not accept: `…_set`,
        // whether a secret is on file, `…_built_in`, whether a value was
        // already fixed at compile time and therefore cannot be stored at
        // all, and `alert_retain_max_days`, the build's limit.
        let secrets = ["smtp_pass", "abuseipdb_key", "assist_key"];
        let obj = set.as_object_mut().expect("Einstellungen sind ein Objekt");
        let mut n = 0i64;
        for (k, v) in obj.iter_mut() {
            if secrets.contains(&k.as_str())
                || k.ends_with("_set")
                || k.ends_with("_built_in")
                || k == "config_generation"
                || k == "alert_retain_max_days"
            {
                continue;
            }
            n += 1;
            match v {
                serde_json::Value::Bool(b) => *b = !*b,
                // Stay within the bounds the validation allows.
                serde_json::Value::Number(_) => {
                    *v = json!(match k.as_str() {
                        "learn_days" => 21,
                        "report_interval_secs" => 120,
                        "alert_retain_days" => 365,
                        "count_retain_days" => 14,
                        "abuseipdb_daily_limit" => 500,
                        "assist_daily_limit" => 25,
                        "smtp_port" => 465,
                        "notify_abuse_min_score" => 60,
                        "notify_digest_mins" => 15,
                        "notify_agent_down_mins" => 30,
                        _ => 7,
                    })
                }
                _ => {}
            }
        }
        assert!(
            n > 20,
            "der Durchlauf soll die ganze Seite abdecken, nicht drei Felder ({n})"
        );
        // Text fields that have to have a shape.
        set["smtp_host"] = json!("mail.example.com");
        set["smtp_from"] = json!("dlp@example.com");
        set["smtp_to"] = json!("ops@example.com");
        set["smtp_security"] = json!("tls");
        set["notify_base_url"] = json!("https://dlp.example.com");
        set["report_timezone"] = json!("Europe/Zurich");
        set["allow_processes"] = json!("teams.exe");
        set["assist_base_url"] = json!("https://ai.example.com");
        set["assist_model"] = json!("some-model");
        set["smtp_enabled"] = json!(true);
        // The self-lockout guard refuses that as long as this account has no
        // second factor -- that has a test of its own.
        set["require_2fa_admin"] = json!(false);

        let saved = response_json(
            send(
                &app,
                "PUT",
                "/api/settings",
                (header::COOKIE.as_str(), &admin),
                set.clone(),
            )
            .await,
        )
        .await;
        let reloaded = response_json(get(&app, "/api/settings", &admin).await).await;

        for (k, want) in set.as_object().expect("Objekt") {
            if secrets.contains(&k.as_str()) || k.ends_with("_set") || k == "config_generation" {
                continue;
            }
            assert_eq!(&saved[k], want, "{k} kam aus dem Speichern anders zurueck");
            assert_eq!(&reloaded[k], want, "{k} ueberlebt das erneute Laden nicht");
        }
    }

    #[sqlx::test(migrations = "./migrations")]
    /// Ten years here; a build may allow more. A value above the limit that
    /// is already stored is the limit: a license that lapsed must not force
    /// anyone to cut short a record that already runs longer, nor keep them
    /// from shortening it a little.
    async fn alert_retention_stops_where_the_build_says(pool: sqlx::PgPool) {
        let admin = test_session(&pool, "admin").await;
        let with_max = |max: fn() -> i64| {
            let mut st = std::sync::Arc::try_unwrap(test_app(pool.clone()))
                .ok()
                .expect("nobody else holds it");
            st.alert_retain_max_days = max;
            router(std::sync::Arc::new(st), Router::new())
        };
        let put = |app: Router, days: i64| {
            let admin = admin.clone();
            async move {
                let mut set = response_json(get(&app, "/api/settings", &admin).await).await;
                set["alert_retain_days"] = json!(days);
                send(
                    &app,
                    "PUT",
                    "/api/settings",
                    (header::COOKIE.as_str(), &admin),
                    set,
                )
                .await
                .status()
            }
        };

        let oss = with_max(|| crate::state::ALERT_RETAIN_MAX_DAYS);
        let s = response_json(get(&oss, "/api/settings", &admin).await).await;
        assert_eq!(s["alert_retain_max_days"], json!(3650));
        assert_eq!(s["alert_retain_days"], json!(730), "two years by default");
        assert_eq!(put(oss.clone(), 3650).await, StatusCode::OK);
        assert_eq!(put(oss.clone(), 3651).await, StatusCode::BAD_REQUEST);

        let longer = with_max(|| 36_500);
        assert_eq!(
            response_json(get(&longer, "/api/settings", &admin).await).await
                ["alert_retain_max_days"],
            json!(36_500)
        );
        assert_eq!(put(longer.clone(), 7300).await, StatusCode::OK);
        assert_eq!(put(longer, 36_501).await, StatusCode::BAD_REQUEST);

        assert_eq!(
            response_json(get(&oss, "/api/settings", &admin).await).await["alert_retain_max_days"],
            json!(7300),
            "the dashboard lets it be saved"
        );
        assert_eq!(
            put(oss.clone(), 7300).await,
            StatusCode::OK,
            "unchanged, it stays"
        );
        assert_eq!(
            put(oss.clone(), 7301).await,
            StatusCode::BAD_REQUEST,
            "but it cannot grow"
        );
        assert_eq!(
            put(oss.clone(), 5000).await,
            StatusCode::OK,
            "it can shrink"
        );
        assert_eq!(
            put(oss.clone(), 7300).await,
            StatusCode::BAD_REQUEST,
            "and not grow back"
        );
        assert_eq!(put(oss, 29).await, StatusCode::BAD_REQUEST);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn the_smtp_password_goes_in_and_never_comes_back_out(pool: sqlx::PgPool) {
        let admin = test_session(&pool, "admin").await;
        let app = router(test_app(pool.clone()), Router::new());
        let put = |body: serde_json::Value| {
            send(
                &app,
                "PUT",
                "/api/settings",
                (header::COOKIE.as_str(), &admin),
                body,
            )
        };

        let mut set = response_json(get(&app, "/api/settings", &admin).await).await;
        assert_eq!(set["smtp_enabled"], json!(false), "ab Werk aus: {set}");
        assert_eq!(set["smtp_port"], json!(587));
        assert_eq!(set["smtp_security"], json!("starttls"));
        assert!(
            set.get("smtp_pass").is_none(),
            "das Passwortfeld gehoert nicht in die Antwort: {set}"
        );

        set["smtp_enabled"] = json!(true);
        set["smtp_host"] = json!("  smtp.example.com  ");
        set["smtp_from"] = json!("dlp@example.com");
        set["smtp_to"] = json!("ops@example.com; duty@example.com");
        set["smtp_pass"] = json!("geheim");
        set["notify_base_url"] = json!("https://dlp.example.com/");
        let back = response_json(put(set.clone()).await).await;
        assert_eq!(
            back["smtp_host"],
            json!("smtp.example.com"),
            "Leerraum faellt weg: {back}"
        );
        assert_eq!(
            back["smtp_to"],
            json!("ops@example.com, duty@example.com"),
            "vereinheitlicht: {back}"
        );
        assert_eq!(
            back["notify_base_url"],
            json!("https://dlp.example.com"),
            "Schraegstrich am Ende faellt weg: {back}"
        );
        assert_eq!(back["smtp_pass_set"], json!(true));
        assert!(back.get("smtp_pass").is_none(), "{back}");

        // Saving with an empty field leaves the password standing — the UI
        // never gets to see it and would otherwise delete it every time.
        set["smtp_pass"] = json!("");
        assert_eq!(
            response_json(put(set.clone()).await).await["smtp_pass_set"],
            json!(true)
        );

        // And it stands nowhere in the audit log.
        let audit = response_json(get(&app, "/api/audit", &admin).await).await;
        assert!(
            !audit.to_string().contains("geheim"),
            "das Passwort steht im Protokoll: {audit}"
        );

        // A hyphen deletes.
        set["smtp_pass"] = json!("-");
        assert_eq!(
            response_json(put(set.clone()).await).await["smtp_pass_set"],
            json!(false)
        );

        // Switched on without recipients, or with a typo in them: no. An
        // error shows up when saving, not only once there is a fire.
        set["smtp_pass"] = json!("");
        for bad in ["", "ops@example.com, kein-mail"] {
            set["smtp_to"] = json!(bad);
            assert_eq!(
                put(set.clone()).await.status(),
                StatusCode::BAD_REQUEST,
                "{bad:?}"
            );
        }
        set["smtp_to"] = json!("ops@example.com");
        set["smtp_from"] = json!("kein-mail");
        assert_eq!(put(set.clone()).await.status(), StatusCode::BAD_REQUEST);
        set["smtp_from"] = json!("dlp@example.com");
        set["notify_base_url"] = json!("dlp.example.com");
        assert_eq!(
            put(set.clone()).await.status(),
            StatusCode::BAD_REQUEST,
            "ein Verweis ohne Schema ist ein toter Verweis"
        );
        set["notify_base_url"] = json!("");
        set["notify_digest_mins"] = json!(0);
        assert_eq!(put(set.clone()).await.status(), StatusCode::BAD_REQUEST);

        // Switched off, the form may be saved half filled in.
        set["notify_digest_mins"] = json!(5);
        set["smtp_enabled"] = json!(false);
        set["smtp_host"] = json!("");
        assert_eq!(put(set).await.status(), StatusCode::OK);
    }

    /// A rollout token: weeks instead of the one day a single machine needs,
    /// and no count unless one is given. Still usable after a thousand enrollments — including for
    /// fetching the installer, which is the first line of the command.
    #[sqlx::test(migrations = "./migrations")]
    async fn a_rollout_token_lasts_weeks_and_serves_many_devices(pool: sqlx::PgPool) {
        let admin = test_session(&pool, "admin").await;
        let st = test_app(pool.clone());
        let app = router(st.clone(), Router::new());
        let cookie = (header::COOKIE.as_str(), admin.as_str());
        let created = response_json(
            send(
                &app,
                "POST",
                "/api/tokens",
                cookie,
                json!({ "label": "rollout", "hours": 24 * 7 * 8 }),
            )
            .await,
        )
        .await;
        let expires: chrono::DateTime<chrono::Utc> =
            created["expires_at"].as_str().unwrap().parse().unwrap();
        let weeks = (expires - chrono::Utc::now()).num_days();
        assert!(
            (55..=56).contains(&weeks),
            "eight weeks, not capped at two: {weeks} days"
        );

        let listed = response_json(get(&app, "/api/tokens", &admin).await).await;
        assert!(
            listed[0]["max_uses"].is_null() && listed[0]["uses"].as_i64() == Some(0),
            "no count means unlimited: {listed}"
        );

        // Neither a count nor a lifetime without bounds.
        let silly = response_json(
            send(
                &app,
                "POST",
                "/api/tokens",
                cookie,
                json!({ "label": "x", "hours": 1_000_000, "max_uses": 0 }),
            )
            .await,
        )
        .await;
        let expires: chrono::DateTime<chrono::Utc> =
            silly["expires_at"].as_str().unwrap().parse().unwrap();
        assert!((expires - chrono::Utc::now()).num_days() <= 365);
        let min: i32 = sqlx::query_scalar("SELECT max_uses FROM enroll_tokens WHERE label = 'x'")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(min, 1);

        sqlx::query(
            "UPDATE enroll_tokens SET uses = 1000, used_at = now() WHERE label = 'rollout'",
        )
        .execute(&pool)
        .await
        .unwrap();
        let agent = crate::binaries::agent_router().with_state(st);
        let token = created["token"].as_str().unwrap();
        let download = send(
            &agent,
            "GET",
            "/agent/binary/windows",
            ("x-deelpe-token", token),
            serde_json::Value::Null,
        )
        .await;
        // No program uploaded in the test: 404 means the token got through.
        assert_eq!(
            download.status(),
            StatusCode::NOT_FOUND,
            "a token without a count still fetches the installer after a thousand devices"
        );
    }

    /// Only the File server button makes a token that enrols a file server
    /// (`agent::enroll`); every other platform, and none, makes one that
    /// does not.
    #[sqlx::test(migrations = "./migrations")]
    async fn only_a_token_made_for_a_file_server_enrols_one(pool: sqlx::PgPool) {
        let admin = test_session(&pool, "admin").await;
        let app = router(test_app(pool.clone()), Router::new());
        let cookie = (header::COOKIE.as_str(), admin.as_str());
        for (label, platform) in [
            ("srv", json!("windows_server")),
            ("pc", json!("windows_client")),
            ("none", serde_json::Value::Null),
        ] {
            send(
                &app,
                "POST",
                "/api/tokens",
                cookie,
                json!({ "label": label, "platform": platform }),
            )
            .await;
        }
        let listed = response_json(get(&app, "/api/tokens", &admin).await).await;
        let mut flags: Vec<(String, bool)> = listed
            .as_array()
            .unwrap()
            .iter()
            .map(|t| {
                (
                    t["label"].as_str().unwrap().to_string(),
                    t["file_server"].as_bool().unwrap_or_default(),
                )
            })
            .collect();
        flags.sort();
        assert_eq!(
            flags,
            vec![
                ("none".into(), false),
                ("pc".into(), false),
                ("srv".into(), true)
            ]
        );
    }

    /// A token for machines reset every night is a workstation token with
    /// one more flag, and its command says so to the agent. Any other
    /// platform with the flag is a mistake to refuse, not to ignore.
    #[sqlx::test(migrations = "./migrations")]
    async fn a_non_persistent_token_is_a_workstation_token(pool: sqlx::PgPool) {
        let admin = test_session(&pool, "admin").await;
        let app = router(test_app(pool.clone()), Router::new());
        let cookie = (header::COOKIE.as_str(), admin.as_str());
        let created = response_json(
            send(
                &app,
                "POST",
                "/api/tokens",
                cookie,
                json!({ "label": "citrix", "platform": "windows_client", "non_persistent": true }),
            )
            .await,
        )
        .await;
        assert!(
            created["command"]
                .as_str()
                .unwrap()
                .ends_with("--endpoint --non-persistent"),
            "{created}"
        );
        let refused = send(
            &app,
            "POST",
            "/api/tokens",
            cookie,
            json!({ "label": "fs", "platform": "windows_server", "non_persistent": true }),
        )
        .await;
        assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
        let listed = response_json(get(&app, "/api/tokens", &admin).await).await;
        let flags: Vec<(String, bool)> = listed
            .as_array()
            .unwrap()
            .iter()
            .map(|t| {
                (
                    t["label"].as_str().unwrap().to_string(),
                    t["non_persistent"].as_bool().unwrap_or_default(),
                )
            })
            .collect();
        assert_eq!(flags, vec![("citrix".into(), true)]);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn api_key_reads_only_and_only_while_switched_on(pool: sqlx::PgPool) {
        let admin = test_session(&pool, "admin").await;
        let app = router(test_app(pool.clone()), Router::new());
        let created = response_json(
            send(
                &app,
                "POST",
                "/api/keys",
                (header::COOKIE.as_str(), &admin),
                json!({ "label": "siem", "days": 30 }),
            )
            .await,
        )
        .await;
        let key = created["key"].as_str().unwrap().to_string();
        let id = created["id"].as_str().unwrap().to_string();
        assert!(key.starts_with(auth::API_KEY_PREFIX), "{key}");
        assert!(created["expires_at"].is_string());
        // The plaintext may stand only in the answer to the creation.
        let listed = response_json(get(&app, "/api/keys", &admin).await).await;
        assert_eq!(listed.as_array().unwrap().len(), 1);
        assert!(
            listed[0].get("key").is_none(),
            "der Schluessel selbst gehoert nicht in die Liste: {listed}"
        );

        let bearer = format!("Bearer {key}");
        let with_key = |path: &'static str| {
            send(
                &app,
                "GET",
                path,
                ("authorization", &bearer),
                serde_json::Value::Null,
            )
        };
        // Out of the box access is off: the key is not valid yet.
        assert_eq!(
            with_key("/api/overview").await.status(),
            StatusCode::UNAUTHORIZED
        );

        db::set_setting(&pool, "api_keys_enabled", json!(true))
            .await
            .unwrap();
        assert_eq!(with_key("/api/overview").await.status(), StatusCode::OK);
        assert_eq!(
            with_key("/api/alerts?open=true").await.status(),
            StatusCode::OK
        );
        // Reading yes, administration no — and certainly not the keys
        // themselves. `/api/binaries` only demands `User`, not `Admin`:
        // without the path list a key would have downloaded the agent program
        // with it, even though UI and manual promise „read alarms only".
        for path in [
            "/api/users",
            "/api/settings",
            "/api/keys",
            "/api/audit",
            "/api/binaries",
            "/api/binaries/windows",
        ] {
            assert_eq!(
                with_key(path).await.status(),
                StatusCode::FORBIDDEN,
                "{path}"
            );
        }
        assert_eq!(
            send(
                &app,
                "POST",
                "/api/alerts/ack",
                ("authorization", &bearer),
                json!({ "all": true })
            )
            .await
            .status(),
            StatusCode::FORBIDDEN,
            "ein Schluessel darf nichts schliessen"
        );
        // Used means used: the column carries the evidence.
        let listed = response_json(get(&app, "/api/keys", &admin).await).await;
        assert!(listed[0]["last_used_at"].is_string(), "{listed}");

        let wrong = format!("Bearer {}", auth::new_api_key());
        assert_eq!(
            send(
                &app,
                "GET",
                "/api/overview",
                ("authorization", &wrong),
                serde_json::Value::Null
            )
            .await
            .status(),
            StatusCode::UNAUTHORIZED
        );

        // Expired does not count, and neither does deleted.
        sqlx::query("UPDATE api_keys SET expires_at = now() - interval '1 hour'")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            with_key("/api/overview").await.status(),
            StatusCode::UNAUTHORIZED
        );
        sqlx::query("UPDATE api_keys SET expires_at = NULL")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            with_key("/api/overview").await.status(),
            StatusCode::OK,
            "ohne Ablauf gilt er weiter"
        );
        assert_eq!(
            send(
                &app,
                "DELETE",
                &format!("/api/keys/{id}"),
                (header::COOKIE.as_str(), &admin),
                serde_json::Value::Null
            )
            .await
            .status(),
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            with_key("/api/overview").await.status(),
            StatusCode::UNAUTHORIZED
        );
    }

    /// Signing in needs the peer's address for the lockout; in production
    /// the TLS listener puts it in (`tls.rs`), here the test does.
    fn with_peer(app: Router) -> Router {
        app.layer(Extension(PeerAddr("127.0.0.1:4711".parse().unwrap())))
    }

    /// The lockout counted a failure only after the password check, so a
    /// burst of parallel attempts had all passed the gate before the first
    /// one counted: forty guesses where ten were promised.
    #[sqlx::test(migrations = "./migrations")]
    async fn a_burst_of_parallel_logins_gets_no_more_guesses_than_the_lockout_allows(
        pool: sqlx::PgPool,
    ) {
        sqlx::query("INSERT INTO users (name, pw_hash, role) VALUES ('hans', $1, 'viewer')")
            .bind(auth::hash_password("korrekt-und-lang-genug").unwrap())
            .execute(&pool)
            .await
            .unwrap();
        let app = with_peer(router(test_app(pool.clone()), Router::new()));
        let mut burst = tokio::task::JoinSet::new();
        for i in 0..40 {
            let app = app.clone();
            burst.spawn(async move {
                send(
                    &app,
                    "POST",
                    "/api/login",
                    ("x-test", "1"),
                    json!({ "name": "hans", "password": format!("falsch-{i}") }),
                )
                .await
                .status()
            });
        }
        let statuses = burst.join_all().await;
        let checked = statuses
            .iter()
            .filter(|s| **s == StatusCode::UNAUTHORIZED)
            .count();
        assert!(
            checked <= crate::state::LOGIN_MAX_FAILS as usize,
            "{checked} guesses reached the password check"
        );
        assert_eq!(
            statuses
                .iter()
                .filter(|s| **s == StatusCode::TOO_MANY_REQUESTS)
                .count(),
            40 - checked
        );
        // Locked means locked: the right password does not get in either.
        let r = send(
            &app,
            "POST",
            "/api/login",
            ("x-test", "1"),
            json!({ "name": "hans", "password": "korrekt-und-lang-genug" }),
        )
        .await;
        assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    /// The cookie from a sign-in answer, as the browser sends it back.
    fn cookie_of(r: &Response) -> String {
        r.headers()
            .get(header::SET_COOKIE)
            .expect("Set-Cookie")
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string()
    }

    /// The second factor from front to back: password alone, then mandatory
    /// by setting, setup via the account page, sign-in in two steps, a code
    /// is valid once, and the administrator resets it. A factor that can be
    /// bypassed is something nobody notices in day-to-day operation — hence
    /// every door on its own.
    #[sqlx::test(migrations = "./migrations")]
    async fn totp_is_a_second_step_that_can_be_required_and_reset(pool: sqlx::PgPool) {
        let admin = test_session(&pool, "admin").await;
        let uid: Uuid = sqlx::query_scalar(
            "INSERT INTO users (name, pw_hash, role) VALUES ('hans', $1, 'viewer') RETURNING id",
        )
        .bind(auth::hash_password("korrekt-und-lang-genug").unwrap())
        .fetch_one(&pool)
        .await
        .unwrap();
        let st = test_app(pool.clone());
        let app = with_peer(router(st.clone(), Router::new()));
        let login = |pw: &'static str| {
            send(
                &app,
                "POST",
                "/api/login",
                ("x-test", "1"),
                json!({ "name": "hans", "password": pw }),
            )
        };

        // Without a second factor: the password alone opens the session.
        let r = login("korrekt-und-lang-genug").await;
        assert_eq!(r.status(), StatusCode::OK);
        let cookie = cookie_of(&r);
        assert_eq!(response_json(r).await["second_factor_required"], false);
        assert_eq!(login("falsch").await.status(), StatusCode::UNAUTHORIZED);

        // Mandatory for read-only: the account only gets at itself any more.
        db::set_setting(&pool, "require_2fa_viewer", json!(true))
            .await
            .unwrap();
        assert_eq!(
            response_json(get(&app, "/api/me", &cookie).await).await["second_factor_required"],
            true
        );
        assert_eq!(
            get(&app, "/api/overview", &cookie).await.status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            get(&app, "/api/account", &cookie).await.status(),
            StatusCode::OK
        );
        // For administrators the requirement only goes on if whoever saves
        // has a factor themselves — otherwise they lock themselves out.
        let mut settings = response_json(get(&app, "/api/settings", &admin).await).await;
        assert_eq!(
            send(
                &app,
                "PUT",
                "/api/settings",
                (header::COOKIE.as_str(), &admin),
                settings.clone()
            )
            .await
            .status(),
            StatusCode::OK,
            "Speichern ohne Pflicht geht wie vorher"
        );
        settings["require_2fa_admin"] = json!(true);
        assert_eq!(
            send(
                &app,
                "PUT",
                "/api/settings",
                (header::COOKIE.as_str(), &admin),
                settings
            )
            .await
            .status(),
            StatusCode::BAD_REQUEST
        );

        // Setup: fetch the secret, compute the code, arm it.
        let setup = response_json(
            send(
                &app,
                "POST",
                "/api/account/totp",
                (header::COOKIE.as_str(), &cookie),
                json!({}),
            )
            .await,
        )
        .await;
        let secret = match st
            .pending
            .lock()
            .unwrap()
            .get(&format!("totp-setup:{uid}"))
            .map(|(_, p)| p)
        {
            Some(crate::state::Pending::TotpSetup(s)) => s.clone(),
            _ => panic!("kein angefangenes Geheimnis"),
        };
        assert_eq!(setup["secret"], auth::base32(&secret));
        assert!(setup["otpauth"]
            .as_str()
            .unwrap()
            .starts_with("otpauth://totp/DLPrevent:hans?"));
        assert!(setup["qr_svg"].as_str().unwrap().contains("<svg"));
        let code = |t: i64| format!("{:06}", auth::totp_code(&secret, t / auth::TOTP_STEP_SECS));
        let enable = |c: String| {
            send(
                &app,
                "POST",
                "/api/account/totp/enable",
                (header::COOKIE.as_str(), &cookie),
                json!({ "code": c }),
            )
        };
        assert_eq!(
            enable("000000".into()).await.status(),
            StatusCode::BAD_REQUEST
        );
        // A token from the network does not reach the setup in progress: it
        // has a prefix of its own in the table.
        assert_eq!(
            send(
                &app,
                "POST",
                "/api/login/totp",
                ("x-test", "1"),
                json!({ "token": format!("totp-setup:{uid}"), "code": "000000" })
            )
            .await
            .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            enable(code(Utc::now().timestamp())).await.status(),
            StatusCode::NO_CONTENT,
            "ein Tippfehler darf die Einrichtung nicht verwerfen"
        );
        assert_eq!(
            get(&app, "/api/overview", &cookie).await.status(),
            StatusCode::OK,
            "eingerichtet: die Pflicht ist erfuellt"
        );
        assert_eq!(
            response_json(get(&app, "/api/account", &cookie).await).await["totp_enabled"],
            true
        );

        // Signing in now takes two steps; the code is valid once.
        let first = response_json(login("korrekt-und-lang-genug").await).await;
        let token = first["totp"]
            .as_str()
            .expect("Aufforderung zum zweiten Schritt")
            .to_string();
        assert!(
            first.get("id").is_none(),
            "vor dem Code gibt es kein Konto: {first}"
        );
        let step = |t: &str, c: String| {
            send(
                &app,
                "POST",
                "/api/login/totp",
                ("x-test", "1"),
                json!({ "token": t, "code": c }),
            )
        };
        assert_eq!(
            step(&token, "123456".into()).await.status(),
            StatusCode::UNAUTHORIZED
        );
        let now = Utc::now().timestamp() + auth::TOTP_STEP_SECS;
        let r = step(&token, code(now)).await;
        assert_eq!(
            r.status(),
            StatusCode::OK,
            "ein Schritt Uhrenversatz gilt, auch nach einem Tippfehler"
        );
        let second = cookie_of(&r);
        assert_eq!(
            get(&app, "/api/overview", &second).await.status(),
            StatusCode::OK
        );
        assert_eq!(
            step(&token, code(now)).await.status(),
            StatusCode::UNAUTHORIZED,
            "die Kennung ist verbraucht"
        );
        let again = response_json(login("korrekt-und-lang-genug").await).await;
        assert_eq!(
            step(again["totp"].as_str().unwrap(), code(now))
                .await
                .status(),
            StatusCode::UNAUTHORIZED,
            "derselbe Code oeffnet keine zweite Sitzung"
        );
        let users = response_json(get(&app, "/api/users", &admin).await).await;
        let hans = users
            .as_array()
            .unwrap()
            .iter()
            .find(|u| u["name"] == "hans")
            .unwrap();
        assert_eq!(hans["totp_enabled"], true);
        assert_eq!(hans["passkeys"], 0);
        assert!(
            hans.get("totp_secret").is_none(),
            "das Geheimnis gehoert nicht in die Liste"
        );

        // Phone gone: the administrator resets, the requirement bites again.
        assert_eq!(
            send(
                &app,
                "DELETE",
                &format!("/api/users/{uid}/second-factor"),
                (header::COOKIE.as_str(), &cookie),
                serde_json::Value::Null
            )
            .await
            .status(),
            StatusCode::FORBIDDEN,
            "nur Administratoren"
        );
        assert_eq!(
            send(
                &app,
                "DELETE",
                &format!("/api/users/{uid}/second-factor"),
                (header::COOKIE.as_str(), &admin),
                serde_json::Value::Null
            )
            .await
            .status(),
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            get(&app, "/api/overview", &second).await.status(),
            StatusCode::UNAUTHORIZED,
            "das verlorene Geraet bleibt nicht angemeldet"
        );
        let r = login("korrekt-und-lang-genug").await;
        assert_eq!(r.status(), StatusCode::OK);
        assert!(
            r.headers().contains_key(header::SET_COOKIE),
            "ohne Faktor wieder in einem Schritt"
        );
        // The requirement bites again — but your own password still works.
        let third = cookie_of(&r);
        assert_eq!(
            get(&app, "/api/overview", &third).await.status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            send(&app, "POST", &format!("/api/users/{uid}/password"), (header::COOKIE.as_str(), &third), json!({ "password": "neues-langes-passwort", "old_password": "korrekt-und-lang-genug" })).await.status(),
            StatusCode::NO_CONTENT
        );
        // Passkeys only, requirement on: the password alone opens nothing any
        // more, the answer sends the browser down the passkey route.
        sqlx::query("INSERT INTO passkeys (user_id, label, credential) VALUES ($1, 'x', '{}')")
            .bind(uid)
            .execute(&pool)
            .await
            .unwrap();
        let r = login("neues-langes-passwort").await;
        assert_eq!(r.status(), StatusCode::OK);
        assert!(!r.headers().contains_key(header::SET_COOKIE));
        assert_eq!(response_json(r).await["passkey"], true);
        db::set_setting(&pool, "require_2fa_viewer", json!(false))
            .await
            .unwrap();
        assert!(
            login("neues-langes-passwort")
                .await
                .headers()
                .contains_key(header::SET_COOKIE),
            "ohne Pflicht ist der Passkey Bequemlichkeit, kein Zwang"
        );
    }

    /// Several agents at once. A fleet of a thousand devices cannot be
    /// walked through one row at a time — but a tick in a box must not do
    /// more than the button on the row does either.
    ///
    /// What is checked is what the bulk **skips**: a file server's baseline
    /// ends by itself and takes no confirm; an agent already asked is not
    /// asked twice; and deleting reaches only what is revoked — otherwise a
    /// select-all would sweep the running fleet off the list, and the
    /// certificates would stay valid while the devices are gone from the
    /// dashboard.
    #[sqlx::test(migrations = "./migrations")]
    async fn a_selection_of_agents_does_per_agent_what_the_row_would_do(pool: sqlx::PgPool) {
        let admin = test_session(&pool, "admin").await;
        let viewer = test_session(&pool, "viewer").await;
        let agent = |name: &'static str,
                     kind: &'static str,
                     phase: &'static str,
                     revoked: bool,
                     asked: bool| {
            let pool = pool.clone();
            async move {
                let id = Uuid::new_v4();
                sqlx::query(
                    "INSERT INTO agents (id, name, kind, version, cert_fingerprint, cert_not_after, status, revoked_at, learn_confirm_requested) \
                     VALUES ($1, $2, $3, '0.1.4', $2, now() + interval '1 day', jsonb_build_object('learn_phase', $4::text), \
                             CASE WHEN $5 THEN now() END, CASE WHEN $6 THEN now() END)",
                )
                .bind(id).bind(name).bind(kind).bind(phase).bind(revoked).bind(asked)
                .execute(&pool).await.unwrap();
                id
            }
        };
        let learner = agent("pc-hans", "windows_client", "review", false, false).await;
        let fileserver = agent("srv01", "windows_server", "review", false, false).await;
        let already = agent("pc-eva", "windows_client", "learning", false, true).await;
        let revoked = agent("pc-alt", "mac", "active", true, false).await;
        let app = router(test_app(pool.clone()), Router::new());
        let ids = json!([learner, fileserver, already, revoked]);

        // Administration, not monitoring: a viewer cannot revoke a fleet.
        assert_eq!(
            send(
                &app,
                "POST",
                "/api/agents/bulk",
                (header::COOKIE.as_str(), &viewer),
                json!({ "action": "revoke", "ids": ids })
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );

        // Finishing the learning phase reaches the one endpoint that is
        // waiting for it — not the file server, not the one already asked,
        // not the revoked one.
        let r = response_json(
            send(
                &app,
                "POST",
                "/api/agents/bulk",
                (header::COOKIE.as_str(), &admin),
                json!({ "action": "finish_learning", "ids": ids }),
            )
            .await,
        )
        .await;
        assert_eq!(r["changed"], 1, "nur der wartende Arbeitsplatz: {r}");
        assert_eq!(r["asked"], 4);
        let asked_at: Vec<Option<DateTime<Utc>>> = sqlx::query_scalar(
            "SELECT learn_confirm_requested FROM agents WHERE id = ANY($1) ORDER BY name",
        )
        .bind(&[learner, fileserver, revoked][..])
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(
            asked_at.iter().filter(|t| t.is_some()).count(),
            1,
            "pc-hans ja, srv01 und pc-alt nicht"
        );

        // Deleting reaches only what is revoked. The other three stay — and
        // a second bulk after revoking them takes the whole selection.
        let r = response_json(
            send(
                &app,
                "POST",
                "/api/agents/bulk",
                (header::COOKIE.as_str(), &admin),
                json!({ "action": "delete", "ids": ids }),
            )
            .await,
        )
        .await;
        assert_eq!(r["changed"], 1, "nur der gesperrte: {r}");
        let (left,): (i64,) = sqlx::query_as("SELECT count(*) FROM agents")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(left, 3);

        let r = response_json(
            send(
                &app,
                "POST",
                "/api/agents/bulk",
                (header::COOKIE.as_str(), &admin),
                json!({ "action": "revoke", "ids": ids }),
            )
            .await,
        )
        .await;
        assert_eq!(r["changed"], 3, "die drei laufenden: {r}");
        // Revoking again reaches nobody — and that is not an error, it is a
        // selection that has already been dealt with.
        let r = response_json(
            send(
                &app,
                "POST",
                "/api/agents/bulk",
                (header::COOKIE.as_str(), &admin),
                json!({ "action": "revoke", "ids": ids }),
            )
            .await,
        )
        .await;
        assert_eq!(r["changed"], 0, "{r}");
        let r = response_json(
            send(
                &app,
                "POST",
                "/api/agents/bulk",
                (header::COOKIE.as_str(), &admin),
                json!({ "action": "delete", "ids": ids }),
            )
            .await,
        )
        .await;
        assert_eq!(r["changed"], 3, "{r}");
        let (left,): (i64,) = sqlx::query_as("SELECT count(*) FROM agents")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(left, 0);

        // An empty selection is a mistake, not a no-op: a button that does
        // nothing and says nothing is how "it didn't work" reports get made.
        assert_eq!(
            send(
                &app,
                "POST",
                "/api/agents/bulk",
                (header::COOKIE.as_str(), &admin),
                json!({ "action": "revoke", "ids": [] })
            )
            .await
            .status(),
            StatusCode::BAD_REQUEST
        );
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn the_rollout_plan_goes_in_and_moves_the_fleet(pool: sqlx::PgPool) {
        let admin = test_session(&pool, "admin").await;
        let viewer = test_session(&pool, "viewer").await;
        let data_dir = std::env::temp_dir().join(format!("deelpe-rollout-{}", Uuid::new_v4()));
        std::fs::create_dir_all(data_dir.join("agents")).unwrap();
        std::fs::write(data_dir.join("agents/deelpe-winagent.exe"), "neu").unwrap();
        let sha = auth::sha256_hex("neu");
        for (name, build) in [
            ("pc-alt", "0123456789ab"),
            (
                "pc-neu",
                &sha[..deelpe_core::central::BUILD_FINGERPRINT_HEX],
            ),
        ] {
            sqlx::query(
                "INSERT INTO agents (id, name, kind, version, cert_fingerprint, cert_not_after, status) \
                 VALUES (gen_random_uuid(), $1, 'windows_client', '0.3.7', $1, now() + interval '1 day', jsonb_build_object('build', $2::text))",
            )
            .bind(name)
            .bind(build)
            .execute(&pool)
            .await
            .unwrap();
        }
        let app = router(test_app_in(pool.clone(), data_dir.clone()), Router::new());
        let cookie = header::COOKIE;
        let call = async |method: &str, path: &str, who: &str, body: serde_json::Value| {
            send(&app, method, path, (cookie.as_str(), who), body).await
        };
        let view = async || response_json(get(&app, "/api/rollout", &admin).await).await;

        let v = view().await;
        assert_eq!(
            (&v["mode"], &v["stage"]),
            (&json!("manual"), &json!("idle"))
        );
        assert_eq!((&v["total"], &v["done"]), (&json!(2), &json!(1)));
        let ts = include_str!("../../../../apps/web/src/lib/types.ts");
        for f in ts_fields(ts, "Rollout") {
            assert!(v.get(&f).is_some(), "Rollout.{f} is not delivered: {v}");
        }

        let mut plan = json!({ "mode": "at", "start_local": "2099-12-28T22:00", "days": [1], "from": "22:00", "to": "05:00" });
        assert_eq!(
            call("PUT", "/api/rollout", &viewer, plan.clone())
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
        let v = response_json(call("PUT", "/api/rollout", &admin, plan.clone()).await).await;
        assert_eq!(v["stage"], "waiting", "{v}");
        assert_eq!(v["start_local"], "2099-12-28T22:00", "comes back as typed");
        assert!(v["next_start"].is_string());
        plan["start_local"] = json!("2020-01-01T00:00");
        assert_eq!(
            call("PUT", "/api/rollout", &admin, plan).await.status(),
            StatusCode::BAD_REQUEST
        );

        // By hand, for whoever is behind; then a pause takes it back.
        let ordered = async || -> Vec<String> {
            sqlx::query_scalar("SELECT name FROM agents WHERE update_requested IS NOT NULL")
                .fetch_all(&pool)
                .await
                .unwrap()
        };
        let r = response_json(call("POST", "/api/rollout/start", &admin, json!(null)).await).await;
        assert_eq!(r["agents"], 1);
        assert_eq!(ordered().await, ["pc-alt"]);
        assert_eq!(view().await["stage"], "running");
        call("POST", "/api/rollout/pause", &admin, json!(null)).await;
        assert!(ordered().await.is_empty());
        assert_eq!(view().await["stage"], "paused");
        call("POST", "/api/rollout/resume", &admin, json!(null)).await;
        assert_eq!(view().await["stage"], "waiting");
        std::fs::remove_dir_all(data_dir).ok();
    }

    /// „Update the selected ones" must reach exactly those that have
    /// something to fetch. Whoever ticks two hundred rows to update the one
    /// outdated device among them would otherwise stamp an order on all two
    /// hundred: they all stand there as „Update sent" for a report cycle,
    /// and on the one whose order is genuinely stuck the re-stamp wipes out
    /// the „not picked up" mark — the single hint that says this agent runs
    /// a build from before self-replacement and will never see the order.
    #[sqlx::test(migrations = "./migrations")]
    async fn a_bulk_update_is_ordered_only_of_agents_that_run_something_else(pool: sqlx::PgPool) {
        let admin = test_session(&pool, "admin").await;
        // A real file, because that is where the server takes the checksum
        // from. Its fingerprint is what an agent already running it reports.
        let data_dir = std::env::temp_dir().join(format!("deelpe-bulk-update-{}", Uuid::new_v4()));
        std::fs::create_dir_all(data_dir.join("agents")).unwrap();
        std::fs::write(
            data_dir.join("agents").join("deelpe-winagent.exe"),
            "das neue programm",
        )
        .unwrap();
        // The same checksum the server computes over the file it finds
        // there, and the agent over its own copy.
        let sha = auth::sha256_hex("das neue programm");
        let running = &sha[..deelpe_core::central::BUILD_FINGERPRINT_HEX];
        let agent = |name: &'static str, kind: &'static str, build: String, asked: bool| {
            let pool = pool.clone();
            async move {
                let id = Uuid::new_v4();
                sqlx::query(
                    "INSERT INTO agents (id, name, kind, version, cert_fingerprint, cert_not_after, status, update_requested) \
                     VALUES ($1, $2, $3, '0.1.4', $2, now() + interval '1 day', jsonb_build_object('learn_phase', 'active', 'build', $4::text), \
                             CASE WHEN $5 THEN now() - interval '1 hour' END)",
                )
                .bind(id).bind(name).bind(kind).bind(build).bind(asked)
                .execute(&pool).await.unwrap();
                id
            }
        };
        let outdated = agent("pc-hans", "windows_client", "0123456789ab".into(), false).await;
        let current = agent("pc-eva", "windows_client", running.to_string(), false).await;
        // Stuck: asked an hour ago and still on the old program. The order
        // stays as it was, so the row keeps saying "not picked up".
        let stuck = agent("pc-alt", "windows_client", "0123456789ab".into(), true).await;
        // A Mac cannot replace itself at all (`self_replacing_platform`).
        let mac = agent("mac-eva", "mac", "0123456789ab".into(), false).await;

        let app = router(test_app_in(pool.clone(), data_dir.clone()), Router::new());
        let ids = json!([outdated, current, stuck, mac]);
        let r = response_json(
            send(
                &app,
                "POST",
                "/api/agents/bulk",
                (header::COOKIE.as_str(), &admin),
                json!({ "action": "update", "ids": ids }),
            )
            .await,
        )
        .await;
        assert_eq!(r["changed"], 1, "nur das veraltete Geraet: {r}");
        let stamped: Vec<(String, Option<DateTime<Utc>>)> =
            sqlx::query_as("SELECT name, update_requested FROM agents ORDER BY name")
                .fetch_all(&pool)
                .await
                .unwrap();
        let named = |n: &str| stamped.iter().find(|(name, _)| name == n).unwrap().1;
        assert!(
            named("pc-hans").is_some(),
            "das veraltete bekommt den Auftrag"
        );
        assert!(
            named("pc-eva").is_none(),
            "wer das Programm schon laeuft, bekommt keinen"
        );
        assert!(
            named("mac-eva").is_none(),
            "der Mac kann sich nicht selbst ersetzen"
        );
        // Untouched, not refreshed: `updateStuck` in the dashboard reads the
        // distance between this and the last report.
        assert!(
            named("pc-alt").unwrap() < Utc::now() - Duration::minutes(30),
            "ein haengender Auftrag wird nicht neu gestempelt"
        );
        assert_eq!(
            send(
                &app,
                "POST",
                "/api/agents/bulk",
                (header::COOKIE.as_str(), &admin),
                json!({ "action": "revoke", "ids": [] })
            )
            .await
            .status(),
            StatusCode::BAD_REQUEST
        );
    }

    /// Passkeys without a browser: what can be checked is the frame — the
    /// challenge carries the name from the Host header, an IP does not work,
    /// adding one demands the password, and an unknown name gets the same
    /// answer as an account without keys. The signature check itself is
    /// webauthn-rs's business.
    #[sqlx::test(migrations = "./migrations")]
    async fn passkeys_are_bound_to_the_host_name_and_do_not_reveal_accounts(pool: sqlx::PgPool) {
        let uid: Uuid = sqlx::query_scalar(
            "INSERT INTO users (name, pw_hash, role) VALUES ('hans', $1, 'viewer') RETURNING id",
        )
        .bind(auth::hash_password("korrekt-und-lang-genug").unwrap())
        .fetch_one(&pool)
        .await
        .unwrap();
        let app = with_peer(router(test_app(pool.clone()), Router::new()));
        let r = send(
            &app,
            "POST",
            "/api/login",
            ("x-test", "1"),
            json!({ "name": "hans", "password": "korrekt-und-lang-genug" }),
        )
        .await;
        let cookie = cookie_of(&r);
        let (app_ref, cookie_ref) = (&app, cookie.as_str());
        let start = move |host: &'static str, pw: &'static str| async move {
            send_h(
                app_ref,
                "POST",
                "/api/account/passkeys",
                &[(header::COOKIE.as_str(), cookie_ref), ("host", host)],
                json!({ "password": pw }),
            )
            .await
        };
        assert_eq!(
            start("localhost:8443", "falsch").await.status(),
            StatusCode::FORBIDDEN,
            "ein Passkey ist ein Dauerzugang: das Passwort muss mit"
        );
        assert_eq!(
            start("10.0.0.1:8443", "korrekt-und-lang-genug")
                .await
                .status(),
            StatusCode::BAD_REQUEST,
            "WebAuthn kennt keine IP-Adressen"
        );
        let options = response_json(start("localhost:8443", "korrekt-und-lang-genug").await).await;
        assert_eq!(options["publicKey"]["rp"]["id"], "localhost");
        assert_eq!(options["publicKey"]["user"]["name"], "hans");
        assert_eq!(
            options["publicKey"]["authenticatorSelection"]["userVerification"],
            "required"
        );
        assert!(options["publicKey"]["challenge"].as_str().unwrap().len() >= 32);
        let garbage = json!({ "label": "Telefon", "credential": { "id": "AAAA", "rawId": "AAAA", "type": "public-key",
            "response": { "attestationObject": "AAAA", "clientDataJSON": "AAAA" } } });
        let r = send_h(
            &app,
            "POST",
            "/api/account/passkeys/finish",
            &[
                (header::COOKIE.as_str(), &cookie),
                ("host", "localhost:8443"),
            ],
            garbage,
        )
        .await;
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            response_json(get(&app, "/api/account", &cookie).await).await["passkeys"]
                .as_array()
                .unwrap()
                .len(),
            0
        );
        let users_row: (i64,) = sqlx::query_as("SELECT count(*) FROM passkeys WHERE user_id = $1")
            .bind(uid)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(users_row.0, 0);

        // Sign-in: a name without keys and a name that does not exist get
        // back the same shape — namely that of a real challenge (32 bytes of
        // base64url are 43 characters).
        let mut shapes = Vec::new();
        for name in ["hans", "niemand"] {
            let r = send_h(
                &app,
                "POST",
                "/api/login/passkey",
                &[("host", "localhost:8443")],
                json!({ "name": name }),
            )
            .await;
            let v = response_json(r).await;
            let pk = &v["publicKey"];
            assert_eq!(pk["rpId"], "localhost", "{name}");
            assert_eq!(pk["userVerification"], "required");
            assert_eq!(
                pk["challenge"].as_str().unwrap().len(),
                options["publicKey"]["challenge"].as_str().unwrap().len(),
                "{name}: so lang wie eine echte"
            );
            shapes.push((
                pk["allowCredentials"].as_array().unwrap().len(),
                pk["challenge"].as_str().unwrap().len(),
            ));
            let finish = json!({ "name": name, "credential": { "id": "AAAA", "rawId": "AAAA", "type": "public-key",
                "response": { "authenticatorData": "AAAA", "clientDataJSON": "AAAA", "signature": "AAAA", "userHandle": null } } });
            let r = send_h(
                &app,
                "POST",
                "/api/login/passkey/finish",
                &[("host", "localhost:8443")],
                finish,
            )
            .await;
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "{name}");
            assert!(!r.headers().contains_key(header::SET_COOKIE));
        }
        assert_eq!(
            shapes[0], shapes[1],
            "hans (kein Schluessel) und niemand (kein Konto) muessen gleich aussehen"
        );
        assert_eq!(
            send_h(
                &app,
                "POST",
                "/api/login/passkey",
                &[("host", "10.0.0.1")],
                json!({ "name": "hans" })
            )
            .await
            .status(),
            StatusCode::BAD_REQUEST
        );
    }

    /// A directory that knows one person, under two names. `down` fails,
    /// `slow` never answers, and `local` vouches for an account that is not
    /// the directory's.
    fn fake_directory(
        st: Shared,
        who: auth::Claimant,
        password: String,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<Option<Uuid>>> + Send>>
    {
        Box::pin(async move {
            let account = match who {
                auth::Claimant::Account(id) => {
                    return Ok((password == "directory-password").then_some(id))
                }
                auth::Claimant::Name(n) if n == "down" => anyhow::bail!("unreachable"),
                auth::Claimant::Name(n) if n == "slow" => std::future::pending().await,
                auth::Claimant::Name(n) if n == "local" => "hans",
                auth::Claimant::Name(n) if n == "anna" || n == "anna@example.ch" => "anna",
                auth::Claimant::Name(_) => return Ok(None),
            };
            if password != "directory-password" {
                return Ok(None);
            }
            let id = sqlx::query_scalar("SELECT id FROM users WHERE name = $1")
                .bind(account)
                .fetch_one(&st.pool)
                .await?;
            Ok(Some(id))
        })
    }

    async fn directory_app(pool: &sqlx::PgPool) -> (Router, Uuid) {
        let anna = sqlx::query_scalar("INSERT INTO users (name, pw_hash, role, directory) VALUES ('anna', $1, 'viewer', true) RETURNING id")
            .bind(auth::hash_password("a-password-from-before").unwrap())
            .fetch_one(pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO users (name, pw_hash, role) VALUES ('hans', $1, 'viewer')")
            .bind(auth::hash_password("korrekt-und-lang-genug").unwrap())
            .execute(pool)
            .await
            .unwrap();
        let mut st = test_app(pool.clone());
        std::sync::Arc::get_mut(&mut st).unwrap().password_check = Some(fake_directory);
        (with_peer(router(st, Router::new())), anna)
    }

    async fn sign_in(app: &Router, name: &str, password: &str) -> Response {
        send(
            app,
            "POST",
            "/api/login",
            ("x-test", "1"),
            json!({ "name": name, "password": password }),
        )
        .await
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn a_directory_vouches_for_its_own_accounts_only(pool: sqlx::PgPool) {
        let (app, _) = directory_app(&pool).await;
        for name in ["anna", "anna@example.ch"] {
            let r = sign_in(&app, name, "directory-password").await;
            assert_eq!(r.status(), StatusCode::OK, "{name}");
            assert_eq!(response_json(r).await["name"], "anna");
        }
        // A local account is the server's, whatever the directory says.
        let r = sign_in(&app, "hans", "korrekt-und-lang-genug").await;
        assert_eq!(r.status(), StatusCode::OK);
        let mut answers = Vec::new();
        for (name, password) in [
            ("anna", "wrong"),
            ("anna", "a-password-from-before"),
            ("nobody", "directory-password"),
            ("hans", "directory-password"),
            ("local", "directory-password"),
            ("down", "directory-password"),
            ("slow", "directory-password"),
        ] {
            let r = sign_in(&app, name, password).await;
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "{name}");
            answers.push(axum::body::to_bytes(r.into_body(), 1024).await.unwrap());
        }
        answers.dedup();
        assert_eq!(
            answers.len(),
            1,
            "every refusal reads the same: {answers:?}"
        );
        // They count towards the lockout like any other.
        for _ in 0..crate::state::LOGIN_MAX_FAILS {
            sign_in(&app, "anna", "wrong").await;
        }
        assert_eq!(
            sign_in(&app, "anna", "directory-password").await.status(),
            StatusCode::TOO_MANY_REQUESTS
        );
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn a_directory_account_keeps_its_second_factor_and_has_no_password_here(
        pool: sqlx::PgPool,
    ) {
        let (app, anna) = directory_app(&pool).await;
        db::set_setting(&pool, "require_2fa_viewer", json!(true))
            .await
            .unwrap();
        let r = sign_in(&app, "anna", "directory-password").await;
        let cookie = cookie_of(&r);
        assert_eq!(response_json(r).await["second_factor_required"], true);
        assert_eq!(
            get(&app, "/api/overview", &cookie).await.status(),
            StatusCode::FORBIDDEN
        );
        // Its own password once more: the directory's, not one from here.
        for (password, status) in [
            ("a-password-from-before", StatusCode::FORBIDDEN),
            ("directory-password", StatusCode::OK),
        ] {
            let r = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/account/passkeys")
                        .header(header::COOKIE, &cookie)
                        .header(header::HOST, "localhost")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(axum::body::Body::from(
                            json!({ "password": password }).to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), status, "{password}");
        }
        let admin = test_session(&pool, "admin").await;
        let r = send(
            &app,
            "POST",
            &format!("/api/users/{anna}/password"),
            (header::COOKIE.as_str(), &admin),
            json!({ "password": "a-password-set-here" }),
        )
        .await;
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);

        sqlx::query("UPDATE users SET totp_secret = 'x' WHERE id = $1")
            .bind(anna)
            .execute(&pool)
            .await
            .unwrap();
        let r = sign_in(&app, "anna", "directory-password").await;
        assert!(r.headers().get(header::SET_COOKIE).is_none());
        assert!(response_json(r).await["totp"].is_string());

        sqlx::query("UPDATE users SET disabled = true WHERE id = $1")
            .bind(anna)
            .execute(&pool)
            .await
            .unwrap();
        let r = sign_in(&app, "anna", "directory-password").await;
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    }

    /// A build that cannot ask the directory would never learn that somebody
    /// was dropped there.
    #[sqlx::test(migrations = "./migrations")]
    async fn without_a_directory_check_its_accounts_stay_out(pool: sqlx::PgPool) {
        let (app, _) = directory_app(&pool).await;
        let cookie = cookie_of(&sign_in(&app, "anna", "directory-password").await);
        let community = with_peer(router(test_app(pool.clone()), Router::new()));
        assert_eq!(
            get(&community, "/api/me", &cookie).await.status(),
            StatusCode::UNAUTHORIZED
        );
        for password in ["directory-password", "a-password-from-before"] {
            let r = sign_in(&community, "anna", password).await;
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        }
    }

    /// Operators are named `op…`, and accounts with `scoped` see what stands
    /// in the setting `test_scope`.
    fn fake_access(
        st: Shared,
        id: Uuid,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<auth::Access>> + Send>>
    {
        Box::pin(async move {
            let (name, scoped): (String, bool) =
                sqlx::query_as("SELECT name, scoped FROM users WHERE id = $1")
                    .bind(id)
                    .fetch_one(&st.pool)
                    .await?;
            anyhow::ensure!(name != "broken", "no answer");
            let scope: Option<Vec<Uuid>> = if scoped {
                let v: serde_json::Value =
                    sqlx::query_scalar("SELECT value FROM settings WHERE key = 'test_scope'")
                        .fetch_one(&st.pool)
                        .await?;
                Some(serde_json::from_value(v)?)
            } else {
                None
            };
            Ok(auth::Access {
                operator: name.starts_with("op"),
                scope,
            })
        })
    }

    async fn access_app(pool: &sqlx::PgPool) -> Router {
        let mut st = test_app(pool.clone());
        std::sync::Arc::get_mut(&mut st).unwrap().access = Some(fake_access);
        with_peer(router(st, Router::new()))
    }

    async fn session_of(pool: &sqlx::PgPool, name: &str, scoped: bool) -> String {
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO users (name, pw_hash, role, scoped) VALUES ($1, '', 'viewer', $2) RETURNING id",
        )
        .bind(name)
        .bind(scoped)
        .fetch_one(pool)
        .await
        .unwrap();
        format!(
            "{}={}",
            auth::COOKIE,
            auth::new_session(pool, id).await.unwrap()
        )
    }

    /// Every route of this API as (method, path), from the source of the two
    /// routers.
    fn all_routes() -> Vec<(&'static str, String)> {
        let mut out = Vec::new();
        for src in [include_str!("mod.rs"), include_str!("../binaries.rs")] {
            let src = src.split("#[cfg(test)]").next().unwrap();
            // Put together, or whoever reads this file the same way finds a
            // route here.
            for call in src.split(concat!(".", "route(")).skip(1) {
                let Some(rest) = call.trim_start().strip_prefix('"') else {
                    continue;
                };
                let (path, handlers) = rest.split_once('"').unwrap();
                for (method, verb) in [
                    ("GET", "get("),
                    ("POST", "post("),
                    ("PUT", "put("),
                    ("DELETE", "delete("),
                ] {
                    let named = handlers.match_indices(verb).any(|(i, _)| {
                        !handlers[..i].ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
                    });
                    if named {
                        out.push((method, path.to_string()));
                    }
                }
            }
        }
        out
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn an_account_with_a_scope_reaches_listed_routes_only(pool: sqlx::PgPool) {
        db::set_setting(&pool, "test_scope", json!([]))
            .await
            .unwrap();
        let app = access_app(&pool).await;
        let cookie = session_of(&pool, "op-scoped", true).await;
        // Signing in and out asks for no session.
        let public = |p: &str| {
            p.starts_with("/api/login")
                || p == "/api/logout"
                || p.starts_with("/api/sso/") && p != "/api/sso/test"
        };
        let (mut open, mut closed) = (0, 0);
        for (method, path) in all_routes() {
            if !path.starts_with("/api/") || public(&path) {
                continue;
            }
            let id = Uuid::new_v4().to_string();
            let real: Vec<&str> = path
                .split('/')
                .map(|s| if s.starts_with('{') { &id } else { s })
                .collect();
            let real = real.join("/");
            let refused = "limited to part of the fleet";
            let r = send(
                &app,
                method,
                &real,
                (header::COOKIE.as_str(), &cookie),
                json!({}),
            )
            .await;
            let status = r.status();
            let body = axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap();
            let refused =
                status == StatusCode::FORBIDDEN && String::from_utf8_lossy(&body).contains(refused);
            if auth::open_to_scoped(method, &real) {
                assert!(!refused, "{method} {path} is on the list");
                open += 1;
            } else {
                assert!(refused, "{method} {path} answered {status}");
                closed += 1;
            }
        }
        assert_eq!(open, auth::SCOPED_ROUTES.len(), "a listed route is gone");
        assert!(closed > 50, "routes not found ({closed})");
    }

    /// Two sites with one agent and one source each: nothing of the other
    /// one, neither in rows nor in totals.
    #[sqlx::test(migrations = "./migrations")]
    async fn a_scope_hides_the_other_site_everywhere(pool: sqlx::PgPool) {
        let mut sites = Vec::new();
        for site in ["bern", "genf"] {
            let agent: Uuid = sqlx::query_scalar("INSERT INTO agents (id, name, kind, cert_fingerprint, cert_not_after, last_seen) VALUES (gen_random_uuid(), $1, 'linux', $1, now(), now()) RETURNING id")
                .bind(format!("pc-{site}")).fetch_one(&pool).await.unwrap();
            let source: Uuid = sqlx::query_scalar(
                "INSERT INTO sources (name, kind, address) VALUES ($1, 'synology', $2) RETURNING id",
            )
            .bind(format!("nas-{site}"))
            .bind(if site == "bern" { "10.0.0.1" } else { "10.0.0.2" })
            .fetch_one(&pool)
            .await
            .unwrap();
            let mut alerts = Vec::new();
            for (kind, a, s) in [
                ("endpoint", Some(agent), None),
                ("access", None, Some(source)),
            ] {
                let id: i64 = sqlx::query_scalar("INSERT INTO alerts (kind, agent_id, source_id, origin_name, external_id, at, verdict, detail) VALUES ($1, $2, $3, $4, '1', now(), 'denied', '{}') RETURNING id")
                    .bind(kind).bind(a).bind(s).bind(site).fetch_one(&pool).await.unwrap();
                alerts.push(id);
            }
            sqlx::query("INSERT INTO access_counts (origin, path, user_key, user_display, bucket, files, bytes) VALUES ($1, $2, 'u', 'u', now(), 7, 70)")
                .bind(source).bind(format!("/{site}")).execute(&pool).await.unwrap();
            sqlx::query("INSERT INTO quarantine (agent_id, entry_id, metadata, present) VALUES ($1, 'e', $2, true)")
                .bind(agent).bind(json!({ "original": format!("/{site}/x"), "quarantined_at": "2027-01-01T00:00:00Z" })).execute(&pool).await.unwrap();
            sqlx::query(
                "INSERT INTO rules (name, path, scope, agent_id) VALUES ($1, '/x', 'agent', $2)",
            )
            .bind(site)
            .bind(agent)
            .execute(&pool)
            .await
            .unwrap();
            sites.push((agent, source, alerts));
        }
        let (bern, genf) = (&sites[0], &sites[1]);
        db::set_setting(&pool, "test_scope", json!([bern.0, bern.1]))
            .await
            .unwrap();
        let app = access_app(&pool).await;
        let cookie = session_of(&pool, "op-bern", true).await;

        for (path, rows) in [
            ("/api/alerts", 2),
            ("/api/agents", 1),
            ("/api/sources", 1),
            ("/api/quarantine", 1),
        ] {
            let body = response_json(get(&app, path, &cookie).await).await;
            assert_eq!(body.as_array().unwrap().len(), rows, "{path}");
            assert!(!body.to_string().contains("genf"), "{path}: {body}");
        }
        let o = response_json(get(&app, "/api/overview", &cookie).await).await;
        assert!(!o.to_string().contains("genf"), "{o}");
        for (field, n) in [
            ("agents", 1),
            ("agents_online", 1),
            ("sources", 1),
            ("rules", 1),
            ("alerts_open", 2),
            ("alerts_24h", 2),
        ] {
            assert_eq!(o[field], n, "{field}");
        }
        let c = response_json(get(&app, "/api/alerts/count", &cookie).await).await;
        assert_eq!(c["total"], 2);
        let c = response_json(get(&app, "/api/counts", &cookie).await).await;
        assert_eq!(c["per_hour"][0]["files"], 7);
        assert!(!c.to_string().contains("genf"), "{c}");

        // One row of the other site: as if it did not exist.
        let post = |path: String, body: serde_json::Value| {
            let (app, cookie) = (app.clone(), cookie.clone());
            async move {
                send(
                    &app,
                    "POST",
                    &path,
                    (header::COOKIE.as_str(), &cookie),
                    body,
                )
                .await
            }
        };
        let r = post(format!("/api/alerts/{}/ack", genf.2[0]), json!({})).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
        let r = post(format!("/api/agents/{}/update", genf.0), json!({})).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
        let r = get(&app, &format!("/api/agents/{}/log", genf.0), &cookie).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
        let r = post("/api/alerts/ack".into(), json!({ "ids": genf.2 })).await;
        assert_eq!(response_json(r).await["acked"], 0);
        let r = post(format!("/api/alerts/{}/ack", bern.2[0]), json!({})).await;
        assert_eq!(r.status(), StatusCode::OK);
        let r = post("/api/alerts/ack".into(), json!({ "all": true })).await;
        assert_eq!(response_json(r).await["acked"], 1);
        let open: i64 =
            sqlx::query_scalar("SELECT count(*) FROM alerts WHERE acknowledged_at IS NULL")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(open, 2, "the other site's are still open");
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn an_operator_does_the_daily_work_and_changes_no_protection(pool: sqlx::PgPool) {
        let app = access_app(&pool).await;
        let operator = session_of(&pool, "op", false).await;
        let viewer = session_of(&pool, "viewer", false).await;
        let broken = session_of(&pool, "broken", false).await;
        let me = response_json(get(&app, "/api/me", &operator).await).await;
        assert_eq!(
            (&me["operator"], &me["scoped"]),
            (&json!(true), &json!(false))
        );
        for path in [
            "/api/agents",
            "/api/rules",
            "/api/grants",
            "/api/sources",
            "/api/quarantine",
            "/api/assist",
        ] {
            assert_eq!(get(&app, path, &operator).await.status(), StatusCode::OK);
            assert_eq!(
                get(&app, path, &viewer).await.status(),
                StatusCode::FORBIDDEN,
                "{path}"
            );
        }
        for path in [
            "/api/users",
            "/api/settings",
            "/api/tokens",
            "/api/audit",
            "/api/sso",
            "/api/keys",
        ] {
            assert_eq!(
                get(&app, path, &operator).await.status(),
                StatusCode::FORBIDDEN,
                "{path}"
            );
        }
        let ack = |cookie: String| {
            let app = app.clone();
            async move {
                send(
                    &app,
                    "POST",
                    "/api/alerts/ack",
                    (header::COOKIE.as_str(), &cookie),
                    json!({ "all": true }),
                )
                .await
                .status()
            }
        };
        assert_eq!(ack(operator).await, StatusCode::OK);
        assert_eq!(ack(viewer).await, StatusCode::FORBIDDEN);
        assert_eq!(
            get(&app, "/api/me", &broken).await.status(),
            StatusCode::INTERNAL_SERVER_ERROR,
            "no answer is no permission"
        );
    }

    /// Back on a build without `Extension::access`, a limited account would
    /// otherwise see everything.
    #[sqlx::test(migrations = "./migrations")]
    async fn without_scopes_a_scoped_account_stays_out(pool: sqlx::PgPool) {
        let cookie = session_of(&pool, "op-bern", true).await;
        let app = with_peer(router(test_app(pool.clone()), Router::new()));
        assert_eq!(
            get(&app, "/api/alerts", &cookie).await.status(),
            StatusCode::FORBIDDEN
        );
        sqlx::query("UPDATE users SET pw_hash = $1")
            .bind(auth::hash_password("korrekt-und-lang-genug").unwrap())
            .execute(&pool)
            .await
            .unwrap();
        let r = sign_in(&app, "op-bern", "korrekt-und-lang-genug").await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        assert!(r.headers().get(header::SET_COOKIE).is_none());
    }

    /// Every writing route checks `Admin`, a few named ones `Operator`. Reads
    /// the sources under
    /// `src/api` at run time: a new module is thereby checked along with the
    /// rest by itself, instead of being forgotten in an `include_str!` list.
    #[test]
    fn every_mutating_route_requires_admin() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/api");
        let src: String = std::fs::read_dir(&dir)
            .expect("src/api")
            .filter_map(|e| std::fs::read_to_string(e.ok()?.path()).ok())
            .collect();
        // Signing in, signing out, your own password and your own second
        // factor check for themselves.
        const SELF_SERVICE: [&str; 12] = [
            "login",
            "login_totp",
            "passkey_login_start",
            "passkey_login_finish",
            "logout",
            "set_password",
            "totp_start",
            "totp_enable",
            "totp_disable",
            "passkey_start",
            "passkey_finish",
            "delete_passkey",
        ];
        // The daily work, and nothing that weakens protection.
        const OPERATORS: [&str; 5] = [
            "ack_alert",
            "ack_alerts",
            "summary",
            "explain",
            "request_update",
        ];
        let routes = src
            .split("pub fn router")
            .nth(1)
            .expect("router()")
            .split("\n}")
            .next()
            .unwrap();
        let mut seen = 0;
        for verb in ["post(", "put(", "delete("] {
            for part in routes.split(verb).skip(1) {
                let handler = part
                    .split(')')
                    .next()
                    .unwrap()
                    .trim()
                    .rsplit("::")
                    .next()
                    .unwrap();
                if SELF_SERVICE.contains(&handler) {
                    continue;
                }
                let sig = src
                    .split(&format!("async fn {handler}("))
                    .nth(1)
                    .unwrap_or_else(|| panic!("{handler} nicht gefunden"));
                let sig = sig.split('{').next().unwrap();
                let right = if OPERATORS.contains(&handler) {
                    "Operator"
                } else {
                    "Admin"
                };
                assert!(
                    sig.contains(right),
                    "schreibende Route {handler} ohne {right}-Prüfung"
                );
                seen += 1;
            }
        }
        assert!(
            seen >= 12,
            "Routen nicht gefunden, Test greift ins Leere ({seen})"
        );
    }

    #[test]
    fn terms_are_split_and_escaped() {
        assert!(search_terms(None).is_empty());
        assert!(search_terms(Some("   ")).is_empty());
        assert_eq!(search_terms(Some("Hans GL")), vec!["%hans%", "%gl%"]);
        assert_eq!(search_terms(Some("100%_x")), vec!["%100\\%\\_x%"]);
        assert_eq!(search_terms(Some("a b c d e f g h i j")).len(), 8);
    }

    /// With a release key, an upload reaches the fleet only with that key's
    /// signature — otherwise one administrator login could hand every
    /// endpoint any program past the key. Upload and removal land in the
    /// audit log either way.
    /// Review 2026-09-30: a server without a key of its own (built with an
    /// empty DEELPE_UPDATE_PUBKEY, nothing in the settings) threw away the
    /// .sig uploaded with the official program, and every agent that
    /// carries the key refused the update for want of a statement. The
    /// server cannot check it; the agents can, so it is passed on as it is.
    #[sqlx::test(migrations = "./migrations")]
    async fn without_a_key_the_uploaded_statement_is_passed_on_unchecked(pool: sqlx::PgPool) {
        let data_dir = std::env::temp_dir().join(format!("deelpe-upload-test-{}", Uuid::new_v4()));
        let st = test_app_in(pool.clone(), data_dir.clone());
        let app = router(st.clone(), Router::new());
        let admin = test_session(&pool, "admin").await;
        let upload = |q: &'static str| {
            let req = Request::builder()
                .method("POST")
                .uri(format!("/api/binaries/windows{q}"))
                .header(header::COOKIE, &admin)
                .body(axum::body::Body::from(&b"MZ ein Programm"[..]))
                .unwrap();
            app.clone().oneshot(req)
        };
        assert_eq!(
            upload("?sig=deelpe-release-v1%0Afile%3A%20deelpe-winagent.exe%0A")
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            crate::binaries::release_statement(&st, "windows").as_deref(),
            Some("deelpe-release-v1\nfile: deelpe-winagent.exe\n")
        );
        // Without a .sig there is nothing to pass on, and nothing stale stays.
        assert_eq!(upload("").await.unwrap().status(), StatusCode::OK);
        assert_eq!(crate::binaries::release_statement(&st, "windows"), None);
        let _ = std::fs::remove_dir_all(data_dir);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn an_uploaded_agent_program_needs_the_release_key_and_is_audited(pool: sqlx::PgPool) {
        use base64::Engine;
        use ring::signature::KeyPair;
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        let pkcs8 =
            ring::signature::Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new())
                .unwrap();
        let kp = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        db::set_setting(
            &pool,
            "release_pubkey",
            json!(b64(kp.public_key().as_ref())),
        )
        .await
        .unwrap();

        let data_dir = std::env::temp_dir().join(format!("deelpe-upload-test-{}", Uuid::new_v4()));
        let st = test_app_in(pool.clone(), data_dir.clone());
        let app = router(st.clone(), Router::new());
        let admin = test_session(&pool, "admin").await;
        let exe: &[u8] = b"MZ ein Programm";
        let upload = |q: String| {
            let req = Request::builder()
                .method("POST")
                .uri(format!("/api/binaries/windows{q}"))
                .header(header::COOKIE, &admin)
                .body(axum::body::Body::from(exe))
                .unwrap();
            app.clone().oneshot(req)
        };
        let enc = |s: &str| {
            s.replace('%', "%25")
                .replace('+', "%2B")
                .replace('/', "%2F")
                .replace('=', "%3D")
                .replace('\n', "%0A")
                .replace(' ', "%20")
                .replace(':', "%3A")
        };
        // What `deelpe-sign sign <key> <file> <version>` writes: the statement
        // (file, version, checksum) and the signature over it.
        let signed =
            |kp: &ring::signature::Ed25519KeyPair, file: &str, version: &str, bytes: &[u8]| {
                let st =
                    deelpe_core::signing::statement(file, version, &crate::pki::fingerprint(bytes));
                format!("{st}sig: {}\n", b64(kp.sign(st.as_bytes()).as_ref()))
            };

        assert_eq!(
            upload(String::new()).await.unwrap().status(),
            StatusCode::BAD_REQUEST,
            "no signature"
        );
        let other = ring::signature::Ed25519KeyPair::from_pkcs8(
            ring::signature::Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new())
                .unwrap()
                .as_ref(),
        )
        .unwrap();
        assert_eq!(
            upload(format!(
                "?sig={}",
                enc(&signed(&other, "deelpe-winagent.exe", "0.1.8", exe))
            ))
            .await
            .unwrap()
            .status(),
            StatusCode::BAD_REQUEST,
            "someone else's key"
        );
        // The old form, a bare signature over the file, said nothing about
        // the version: an old build signed back then passed as any version.
        assert_eq!(
            upload(format!("?sig={}", enc(&b64(kp.sign(exe).as_ref()))))
                .await
                .unwrap()
                .status(),
            StatusCode::BAD_REQUEST,
            "a bare signature no longer counts"
        );
        assert_eq!(
            upload(format!(
                "?sig={}",
                enc(&signed(&kp, "DLPrevent.zip", "0.1.8", exe))
            ))
            .await
            .unwrap()
            .status(),
            StatusCode::BAD_REQUEST,
            "signed for another slot"
        );
        assert!(
            !data_dir.join("agents/deelpe-winagent.exe").exists(),
            "nothing staged before a valid signature"
        );

        assert_eq!(
            upload(format!(
                "?sig={}",
                enc(&signed(&kp, "deelpe-winagent.exe", "0.1.8", exe))
            ))
            .await
            .unwrap()
            .status(),
            StatusCode::OK
        );
        // The statement stays with the program: the agent checks it again
        // before it swaps, the server alone is not enough to vouch.
        assert_eq!(
            crate::binaries::release_statement(&st, "windows").as_deref(),
            Some(signed(&kp, "deelpe-winagent.exe", "0.1.8", exe).as_str())
        );
        // Rollback: an old build, genuinely signed, is still an old build.
        let r = upload(format!(
            "?sig={}",
            enc(&signed(&kp, "deelpe-winagent.exe", "0.1.7", exe))
        ))
        .await
        .unwrap();
        assert_eq!(
            r.status(),
            StatusCode::BAD_REQUEST,
            "an older version does not replace a newer one"
        );
        assert_eq!(
            upload(format!(
                "?sig={}",
                enc(&signed(&kp, "deelpe-winagent.exe", "0.1.8", exe))
            ))
            .await
            .unwrap()
            .status(),
            StatusCode::OK,
            "the same version again is fine"
        );
        let r = send(
            &app,
            "DELETE",
            "/api/binaries/windows",
            (header::COOKIE.as_str(), &admin),
            serde_json::Value::Null,
        )
        .await;
        assert_eq!(r.status(), StatusCode::NO_CONTENT);
        let actions: Vec<String> = sqlx::query_scalar(
            "SELECT action FROM audit_log WHERE action LIKE 'binary_%' ORDER BY id",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(actions, ["binary_upload", "binary_upload", "binary_remove"]);
        // Deleting the program does not reset the record: delete, then upload
        // the old build, would otherwise be the same rollback.
        let r = upload(format!(
            "?sig={}",
            enc(&signed(&kp, "deelpe-winagent.exe", "0.1.7", exe))
        ))
        .await
        .unwrap();
        assert_eq!(
            r.status(),
            StatusCode::BAD_REQUEST,
            "an emptied slot still remembers its version"
        );
        let _ = std::fs::remove_dir_all(data_dir);
    }
}
