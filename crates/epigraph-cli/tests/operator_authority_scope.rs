//! `epigraph-operator grant-authority-scope` / `revoke-authority-scope`
//! (backlog b22dcead), driven through the real binary against a
//! `#[sqlx::test]` database migrated 001 -> head, and end to end against the
//! real `/oauth/token` endpoint and the team-authority read (migration 431).
//!
//! What is pinned:
//! * exactly one scope, `groups:authority`: every other scope is refused by
//!   name, before any connection is opened;
//! * a grant takes `active` `service` and `human` clients only, a revoke any
//!   client; a refusal writes neither a scope nor an audit row, on the harness
//!   superuser and on a NOSUPERUSER maintenance login alike;
//! * both scope arrays end up holding it, every other element kept in order;
//!   one audit row per CHANGE, none for a dry run or a repeat;
//! * the scope reaches a minted token for both client kinds, armed admin
//!   scopes or not, and then a REGISTERED reader (or a live admin of the
//!   team) is answered while the scope alone is still refused.
//!
//! `groups:authority` is spelled here only as `epigraph_auth`'s constant, so
//! the verb's own allowlist cannot drift from what the route checks.

mod viewer_fixture;

use std::process::Command;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use epigraph_api::oauth::providers::{
    ExternalIdentity, ExternalIdentityProvider, ProviderError, ProviderRegistry,
};
use epigraph_api::{create_router, ApiConfig, AppState};
use epigraph_auth::GROUPS_AUTHORITY_SCOPE as SCOPE;
use epigraph_db::{ScopedPool, SessionGucMode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;
use viewer_fixture as fixture;

const BIN: &str = env!("CARGO_BIN_EXE_epigraph-operator");
const DSN_ENV: &str = "EPIGRAPH_OPERATOR_MAINTENANCE_DSN";
const GRANT: &str = "grant-authority-scope";
const REVOKE: &str = "revoke-authority-scope";

struct Run {
    code: i32,
    stdout: String,
    stderr: String,
}

impl Run {
    fn show(&self) -> String {
        format!(
            "exit={}\n--- stdout\n{}\n--- stderr\n{}",
            self.code, self.stdout, self.stderr
        )
    }
}

fn run_dsn(args: &[&str], dsn: &str) -> Run {
    let out = Command::new(BIN)
        .args(args)
        .env("RUST_LOG", "warn")
        .env_remove("DATABASE_URL")
        .env_remove("MAINTENANCE_DATABASE_URL")
        .env(DSN_ENV, dsn)
        .output()
        .expect("spawn epigraph-operator");
    Run {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

/// `<verb> --client <id> --scope <scope> --reason <reason> [--apply]`.
fn act(dsn: &str, verb: &str, client: Uuid, scope: &str, apply: bool) -> Run {
    let id = client.to_string();
    let mut args = vec![
        verb, "--client", &id, "--scope", scope, "--reason", "a reason",
    ];
    if apply {
        args.push("--apply");
    }
    run_dsn(&args, dsn)
}

/// A fresh NOSUPERUSER login, in `epigraph_maintenance` when `member`:
/// `(role, dsn)`.
async fn login(pool: &PgPool, member: bool) -> (String, String) {
    let url = fixture::database_url_for(pool).await;
    let role = format!("authority_scope_{}", Uuid::new_v4().simple());
    sqlx::query(&format!(
        "CREATE ROLE {role} LOGIN PASSWORD 'probe-only' NOSUPERUSER {}",
        if member {
            "IN ROLE epigraph_maintenance"
        } else {
            ""
        }
    ))
    .execute(pool)
    .await
    .expect("create role");
    let (scheme, rest) = url.split_once("://").expect("scheme");
    let (_, host) = rest.split_once('@').expect("credentials");
    (role.clone(), format!("{scheme}://{role}:probe-only@{host}"))
}

fn with_application_name(dsn: &str, name: &str) -> String {
    let sep = if dsn.contains('?') { '&' } else { '?' };
    format!("{dsn}{sep}application_name={name}")
}

async fn drop_role(pool: &PgPool, role: &str) {
    sqlx::query(&format!("DROP ROLE {role}"))
        .execute(pool)
        .await
        .expect("drop role");
}

fn v(xs: &[&str]) -> Vec<String> {
    xs.iter().map(|s| (*s).to_string()).collect()
}

struct Seed<'a> {
    client_id: String,
    kind: &'a str,
    status: &'a str,
    allowed: &'a [&'a str],
    granted: &'a [&'a str],
    agent: Option<Uuid>,
    owner: Option<Uuid>,
    secret_hash: Option<Vec<u8>>,
}

impl<'a> Seed<'a> {
    /// An active client of `kind` whose two arrays differ, as a real one's may.
    fn of(kind: &'a str) -> Self {
        Seed {
            client_id: format!("authority-scope-{}", Uuid::new_v4().simple()),
            kind,
            status: "active",
            allowed: &["claims:read", "evidence:write", "claims:write"],
            granted: &["claims:write", "claims:read"],
            agent: None,
            owner: None,
            secret_hash: None,
        }
    }

    async fn insert(self, pool: &PgPool) -> Uuid {
        let service = self.kind == "service";
        sqlx::query_scalar(
            "INSERT INTO oauth_clients (client_id, client_secret_hash, client_name, client_type, \
                                        allowed_scopes, granted_scopes, status, agent_id, \
                                        owner_id, legal_entity_name, legal_contact_email) \
             VALUES ($1, $2, 'authority scope fixture', $3, $4, $5, $6, $7, $8, $9, $10) \
             RETURNING id",
        )
        .bind(self.client_id)
        .bind(self.secret_hash)
        .bind(self.kind)
        .bind(v(self.allowed))
        .bind(v(self.granted))
        .bind(self.status)
        .bind(self.agent)
        .bind(self.owner)
        .bind(service.then_some("Fixture Org"))
        .bind(service.then_some("fixture@example.invalid"))
        .fetch_one(pool)
        .await
        .expect("seed client")
    }
}

async fn scopes(pool: &PgPool, client: Uuid) -> (Vec<String>, Vec<String>) {
    sqlx::query_as("SELECT allowed_scopes, granted_scopes FROM oauth_clients WHERE id = $1")
        .bind(client)
        .fetch_one(pool)
        .await
        .expect("client")
}

/// Every scope audit row of the database, oldest first.
async fn audits(pool: &PgPool) -> Vec<(String, Option<Uuid>, Value)> {
    sqlx::query_as(
        "SELECT event_type::text, agent_id, details FROM security_events \
          WHERE event_type LIKE 'oauth.client_scope_%' ORDER BY created_at, id",
    )
    .fetch_all(pool)
    .await
    .expect("audit rows")
}

/// The granted scope lands in both arrays of either client kind, once, with
/// one audit row; a dry run and a repeat write nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn a_grant_reaches_both_arrays_once_and_is_audited_once(pool: PgPool) {
    let (role, dsn) = login(&pool, true).await;
    let dsn = with_application_name(&dsn, "authority-scope-audit-test");
    for kind in ["service", "human"] {
        let (agent, _) = fixture::seed_agent_with_group(&pool, "grant").await;
        let client = Seed {
            agent: Some(agent),
            ..Seed::of(kind)
        }
        .insert(&pool)
        .await;
        let before = scopes(&pool, client).await;
        let audited = audits(&pool).await.len();

        let dry = act(&dsn, GRANT, client, SCOPE, false);
        assert_eq!(dry.code, 0, "{kind}: {}", dry.show());
        assert!(
            dry.stdout.contains("DRY RUN"),
            "{kind}: a run without --apply says so: {}",
            dry.show()
        );
        assert_eq!(
            scopes(&pool, client).await,
            before,
            "{kind}: dry run writes"
        );
        assert_eq!(
            audits(&pool).await.len(),
            audited,
            "{kind}: dry run audited"
        );

        let applied = act(&dsn, GRANT, client, SCOPE, true);
        assert_eq!(applied.code, 0, "{kind}: {}", applied.show());
        let after = (
            v(&["claims:read", "evidence:write", "claims:write", SCOPE]),
            v(&["claims:write", "claims:read", SCOPE]),
        );
        assert_eq!(scopes(&pool, client).await, after, "{kind}");
        let rows = audits(&pool).await;
        assert_eq!(rows.len(), audited + 1, "{kind}: one row per change");
        let (event, subject, d) = rows.last().expect("the row");
        assert_eq!(event, "oauth.client_scope_granted", "{kind}");
        assert_eq!(*subject, Some(agent), "{kind}: keyed on the client's agent");
        assert_eq!(d["command"], GRANT, "{kind}");
        assert_eq!(d["scope"], SCOPE, "{kind}");
        assert_eq!(d["reason"], "a reason", "{kind}");
        assert_eq!(d["operator"]["session_user"], role.as_str(), "{kind}");
        assert_eq!(
            d["operator"]["application_name"], "authority-scope-audit-test",
            "{kind}: where the connection came from: {d}"
        );
        for fact in ["client_addr", "process_uid"] {
            assert!(!d["operator"][fact].is_null(), "{kind}: no {fact}: {d}");
        }
        assert_eq!(d["client"]["id"], client.to_string(), "{kind}");
        assert_eq!(d["client"]["client_type"], kind);
        assert_eq!(d["before"]["allowed_scopes"], json!(before.0), "{kind}");
        assert_eq!(d["before"]["granted_scopes"], json!(before.1), "{kind}");
        assert_eq!(d["after"]["allowed_scopes"], json!(after.0), "{kind}");
        assert_eq!(d["after"]["granted_scopes"], json!(after.1), "{kind}");

        let again = act(&dsn, GRANT, client, SCOPE, true);
        assert_eq!(again.code, 0, "{kind}: {}", again.show());
        assert!(
            again.stdout.contains("UNCHANGED"),
            "{kind}: a repeat says it did nothing: {}",
            again.show()
        );
        assert_eq!(scopes(&pool, client).await, after, "{kind}: repeat");
        assert_eq!(
            audits(&pool).await.len(),
            audited + 1,
            "{kind}: a repeat grant writes no second row"
        );
    }
    drop_role(&pool, &role).await;
}

/// A client holding the scope in ONE array only is not "already granted":
/// the token mints from `granted_scopes`, and approval writes that one alone.
#[sqlx::test(migrations = "../../migrations")]
async fn a_scope_held_in_one_array_only_is_completed_and_audited(pool: PgPool) {
    let (role, dsn) = login(&pool, true).await;
    for (n, (allowed, granted)) in [
        (&["claims:read", SCOPE][..], &["claims:read"][..]),
        (&["claims:read"][..], &["claims:read", SCOPE][..]),
    ]
    .into_iter()
    .enumerate()
    {
        let client = Seed {
            allowed,
            granted,
            ..Seed::of("service")
        }
        .insert(&pool)
        .await;
        let run = act(&dsn, GRANT, client, SCOPE, true);
        assert_eq!(run.code, 0, "{}", run.show());
        let both = v(&["claims:read", SCOPE]);
        assert_eq!(
            scopes(&pool, client).await,
            (both.clone(), both),
            "case {n}"
        );
        assert_eq!(audits(&pool).await.len(), n + 1, "case {n} is a change");
    }
    drop_role(&pool, &role).await;
}

/// Every refusal names its cause and writes nothing, on the harness superuser
/// and on a plain maintenance login: none of them leans on what the login is.
#[sqlx::test(migrations = "../../migrations")]
async fn a_refused_grant_writes_nothing_on_either_login(pool: PgPool) {
    let (role, maintenance) = login(&pool, true).await;
    let superuser = fixture::database_url_for(&pool).await;
    let owner = Seed::of("human").insert(&pool).await;
    let mut cases: Vec<(Uuid, &str)> = Vec::new();
    for kind in ["service", "human"] {
        for (status, why) in [
            ("pending", "\"pending\", not \"active\""),
            ("suspended", "\"suspended\", not \"active\""),
            ("revoked", "\"revoked\", not \"active\""),
        ] {
            let seed = Seed {
                status,
                ..Seed::of(kind)
            };
            cases.push((seed.insert(&pool).await, why));
        }
    }
    let agent_client = Seed {
        owner: Some(owner),
        ..Seed::of("agent")
    };
    cases.push((agent_client.insert(&pool).await, "its type is \"agent\""));

    for (login, dsn) in [("superuser", &superuser), ("maintenance", &maintenance)] {
        for (client, why) in &cases {
            let before = scopes(&pool, *client).await;
            for apply in [false, true] {
                let run = act(dsn, GRANT, *client, SCOPE, apply);
                assert_ne!(run.code, 0, "{login} {why}: {}", run.show());
                assert!(run.stderr.contains(why), "{login} {why}: {}", run.show());
            }
            assert_eq!(scopes(&pool, *client).await, before, "{login} {why}");
        }
        let unknown = act(dsn, GRANT, Uuid::new_v4(), SCOPE, true);
        assert_ne!(unknown.code, 0, "{login}: {}", unknown.show());
        assert!(
            unknown.stderr.contains("no OAuth client has id"),
            "{login}: {}",
            unknown.show()
        );
    }
    assert_eq!(audits(&pool).await.len(), 0, "a refusal is no grant");
    drop_role(&pool, &role).await;
}

/// Every scope but the one is refused BY NAME, and so is a blank reason,
/// before a connection is opened: the DSN here answers nobody.
#[test]
fn any_other_scope_and_a_blank_reason_are_refused_before_connecting() {
    let nowhere = "postgres://nobody:nothing@127.0.0.1:1/none";
    let client = Uuid::new_v4();
    let (upper, padded) = (SCOPE.to_uppercase(), format!("{SCOPE} "));
    for verb in [GRANT, REVOKE] {
        for scope in [
            "groups:admin",
            "groups:read",
            "groups:write",
            "claims:admin",
            "claims:write",
            "platform:admin",
            "groups:authority,claims:admin",
            "",
            &upper,
            &padded,
        ] {
            let run = act(nowhere, verb, client, scope, true);
            assert_ne!(run.code, 0, "{verb} {scope:?}: {}", run.show());
            assert!(
                run.stderr.contains(&format!("refusing scope {scope:?}")),
                "{verb}: the refusal names {scope:?}: {}",
                run.show()
            );
        }
        let id = client.to_string();
        let blank = run_dsn(
            &[
                verb, "--client", &id, "--scope", SCOPE, "--reason", "  ", "--apply",
            ],
            nowhere,
        );
        assert_ne!(blank.code, 0, "{verb}: {}", blank.show());
        assert!(
            blank.stderr.contains("--reason must not be blank"),
            "{verb}: {}",
            blank.show()
        );
    }
}

/// A login outside `epigraph_maintenance` is refused with nothing written.
#[sqlx::test(migrations = "../../migrations")]
async fn a_login_outside_maintenance_is_refused(pool: PgPool) {
    let (role, dsn) = login(&pool, false).await;
    let client = Seed::of("service").insert(&pool).await;
    let before = scopes(&pool, client).await;
    let run = act(&dsn, GRANT, client, SCOPE, true);
    drop_role(&pool, &role).await;
    assert_ne!(run.code, 0, "{}", run.show());
    assert!(
        run.stderr.contains("not a member of epigraph_maintenance"),
        "{}",
        run.show()
    );
    assert_eq!(scopes(&pool, client).await, before);
    assert_eq!(audits(&pool).await.len(), 0);
}

/// The inverse: any status and any client kind (taking authority away is
/// always safe, and `approve-client` can give an `agent` client the scope),
/// only this scope, one audit row per change.
#[sqlx::test(migrations = "../../migrations")]
async fn a_revoke_removes_only_this_scope_on_any_status(pool: PgPool) {
    let (role, dsn) = login(&pool, true).await;
    let owner = Seed::of("human").insert(&pool).await;
    let mut rows = 0;
    for (kind, status) in [
        ("service", "active"),
        ("human", "pending"),
        ("human", "suspended"),
        ("service", "revoked"),
        ("agent", "active"),
    ] {
        let client = Seed {
            status,
            owner: (kind == "agent").then_some(owner),
            allowed: &["a:read", SCOPE, "b:write"],
            granted: &[SCOPE, "b:write"],
            ..Seed::of(kind)
        }
        .insert(&pool)
        .await;
        let held = scopes(&pool, client).await;
        let dry = act(&dsn, REVOKE, client, SCOPE, false);
        assert_eq!(dry.code, 0, "{kind} {status}: {}", dry.show());
        assert_eq!(scopes(&pool, client).await, held, "{kind} {status}: dry");

        let run = act(&dsn, REVOKE, client, SCOPE, true);
        assert_eq!(run.code, 0, "{kind} {status}: {}", run.show());
        let left = (v(&["a:read", "b:write"]), v(&["b:write"]));
        assert_eq!(scopes(&pool, client).await, left, "{kind} {status}");
        rows += 1;
        let again = act(&dsn, REVOKE, client, SCOPE, true);
        assert_eq!(again.code, 0, "{kind} {status}: {}", again.show());
        assert!(again.stdout.contains("UNCHANGED"), "{}", again.show());
        let audited = audits(&pool).await;
        assert_eq!(audited.len(), rows, "{kind} {status}: one row per change");
        let (event, _, d) = audited.last().expect("the row");
        assert_eq!(event, "oauth.client_scope_revoked");
        assert_eq!(d["command"], REVOKE);
        assert_eq!(d["client"]["client_type"], kind);
        assert_eq!(d["client"]["status"], status);
    }
    drop_role(&pool, &role).await;
}

// ── End to end: grant, mint, read ────────────────────────────────────────────

/// An identity provider that vouches for whatever subject the assertion
/// names. Only the client it resolves to, and that client's scopes, matter.
struct StubProvider;

#[async_trait::async_trait]
impl ExternalIdentityProvider for StubProvider {
    fn name(&self) -> &str {
        "stub"
    }
    fn grant_type(&self) -> &str {
        "stub_id_token"
    }
    async fn validate(&self, assertion: &str) -> Result<ExternalIdentity, ProviderError> {
        Ok(ExternalIdentity {
            subject: assertion.to_string(),
            email: Some(format!("{assertion}@example.invalid")),
            email_verified: true,
            name: Some(assertion.to_string()),
            raw_claims: Value::Null,
        })
    }
    fn auto_provision(&self) -> bool {
        false
    }
    fn default_scopes(&self) -> &[String] {
        &[]
    }
}

/// The API as deployed: every pool connection is the application role.
async fn api(pool: &PgPool) -> AppState {
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let raw = fixture::downgraded_pool(pool, "epigraph_app").await;
    let mut providers = ProviderRegistry::empty();
    providers
        .register(
            Arc::new(StubProvider) as Arc<dyn ExternalIdentityProvider>,
            None,
        )
        .expect("register the stub provider");
    let config = ApiConfig {
        allow_all_identities: true,
        ..ApiConfig::default()
    };
    let mut state = AppState::with_db(raw, config)
        .with_dev_jwt_fallback()
        .with_providers(Arc::new(providers));
    state.scoped = Some(scoped);
    state
}

async fn send(state: &AppState, req: Request<Body>) -> (StatusCode, Value) {
    let resp = create_router(state.clone())
        .oneshot(req)
        .await
        .expect("response");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let body = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes) }));
    (status, body)
}

/// Mint through `/oauth/token`: the bearer and the scopes INSIDE it.
async fn mint(state: &AppState, body: Value) -> (String, Vec<String>) {
    let req = Request::builder()
        .method(Method::POST)
        .uri("/oauth/token")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .expect("request");
    let (status, body) = send(state, req).await;
    assert_eq!(status, StatusCode::OK, "mint: {body}");
    let token = body["access_token"]
        .as_str()
        .expect("access_token")
        .to_string();
    let claims = state
        .jwt_config
        .validate_token(&token)
        .expect("the minted token validates");
    (token, claims.scopes)
}

async fn read_authority(
    state: &AppState,
    group: Uuid,
    agent: Uuid,
    bearer: &str,
) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!("/api/v1/groups/{group}/authority/{agent}"))
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .body(Body::empty())
        .expect("request");
    send(state, req).await
}

/// `success` of every `team_authority.read` audit row, oldest first.
async fn reads(pool: &PgPool) -> Vec<Option<bool>> {
    sqlx::query_scalar(
        "SELECT success FROM security_events WHERE event_type = 'team_authority.read' \
          ORDER BY created_at, id",
    )
    .fetch_all(pool)
    .await
    .expect("read audit")
}

/// The host resolver's path, in the runbook's order: an ACTIVE service client
/// gets the scope, mints it, and is still refused until it is REGISTERED.
/// Admin scopes are armed throughout: this scope is not one of them, so
/// arming neither blocks the grant nor strips the mint.
#[sqlx::test(migrations = "../../migrations")]
async fn a_service_client_mints_the_scope_but_reads_only_once_registered(pool: PgPool) {
    sqlx::query("SELECT * FROM public.epigraph_set_admin_scope_enforcement(true, 'armed')")
        .execute(&pool)
        .await
        .expect("arm the admin-scope switch");
    let (owner, _) = fixture::seed_human_operator(&pool, "scope-owner").await;
    let group = fixture::verb_team_group(&pool, "Synthetic Scope Team", owner).await;
    let secret: [u8; 32] = *blake3::hash(Uuid::new_v4().as_bytes()).as_bytes();
    let client_id = format!("epigraph_{}", hex::encode(&secret[..16]));
    let client = Seed {
        client_id: client_id.clone(),
        secret_hash: Some(blake3::hash(&secret).as_bytes().to_vec()),
        ..Seed::of("service")
    }
    .insert(&pool)
    .await;
    let credentials = json!({
        "grant_type": "client_credentials",
        "client_id": client_id,
        "client_secret": hex::encode(secret),
    });
    let state = api(&pool).await;
    let (role, dsn) = login(&pool, true).await;

    let (before, held) = mint(&state, credentials.clone()).await;
    assert_eq!(
        held,
        v(&["claims:write", "claims:read"]),
        "before the grant"
    );
    let (status, body) = read_authority(&state, group, owner, &before).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "without the scope: {body}");
    assert_eq!(reads(&pool).await, [], "the scope refuses first");

    let granted = act(&dsn, GRANT, client, SCOPE, true);
    assert_eq!(granted.code, 0, "{}", granted.show());
    let (bearer, held) = mint(&state, credentials).await;
    assert_eq!(held, v(&["claims:write", "claims:read", SCOPE]));

    let (status, body) = read_authority(&state, group, owner, &bearer).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "not registered: {body}");
    assert_eq!(reads(&pool).await, [Some(false)], "an audited refusal");

    let id = client.to_string();
    let registered = run_dsn(
        &[
            "register-team-authority-reader",
            "--client",
            &id,
            "--reason",
            "the resolver",
            "--apply",
        ],
        &dsn,
    );
    drop_role(&pool, &role).await;
    assert_eq!(registered.code, 0, "{}", registered.show());
    let (status, body) = read_authority(&state, group, owner, &bearer).await;
    assert_eq!(status, StatusCode::OK, "registered: {body}");
    assert_eq!(body["admin"], true, "{body}");
    assert_eq!(reads(&pool).await, [Some(false), Some(true)]);
}

/// A human client: the scope reaches its next login, and answers for the
/// live admin of the team alone. A plain writer holding it is refused.
#[sqlx::test(migrations = "../../migrations")]
async fn a_human_client_mints_the_scope_but_only_the_team_admin_reads(pool: PgPool) {
    let (admin, _) = fixture::seed_human_operator(&pool, "scope-admin").await;
    let (writer, _) = fixture::seed_human_operator(&pool, "scope-writer").await;
    let group = fixture::verb_team_group(&pool, "Synthetic Scope Team", admin).await;
    fixture::verb_team_group_add(&pool, group, writer, "writer").await;
    let state = api(&pool).await;
    let (role, dsn) = login(&pool, true).await;

    for (who, agent, expected) in [
        ("admin", admin, StatusCode::OK),
        ("writer", writer, StatusCode::FORBIDDEN),
    ] {
        let client = Seed {
            client_id: format!("stub:{who}"),
            agent: Some(agent),
            ..Seed::of("human")
        }
        .insert(&pool)
        .await;
        let assertion = json!({ "grant_type": "stub_id_token", "assertion": who });
        let (_, held) = mint(&state, assertion.clone()).await;
        assert!(!held.contains(&SCOPE.to_string()), "{who}: {held:?}");

        let granted = act(&dsn, GRANT, client, SCOPE, true);
        assert_eq!(granted.code, 0, "{who}: {}", granted.show());
        let (bearer, held) = mint(&state, assertion).await;
        assert_eq!(held, v(&["claims:write", "claims:read", SCOPE]), "{who}");
        let (status, body) = read_authority(&state, group, writer, &bearer).await;
        assert_eq!(status, expected, "{who}: {body}");
    }
    drop_role(&pool, &role).await;
    assert_eq!(
        reads(&pool).await,
        [Some(true), Some(false)],
        "both reached the database, which decided"
    );
}
