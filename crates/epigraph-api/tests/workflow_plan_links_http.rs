//! The REST workflow edits under migration 482 (backlog 63018764):
//! `POST /api/v1/workflows/steps` inserts a step between two others wherever
//! the plan gate admits the caller, whichever group owns the link the insert
//! replaces, and a link the rule refuses is a 403 carrying `LNK01`, never a
//! 500.
//!
//! The router runs on an `epigraph_app` `ScopedPool`. The MCP twin, with the
//! whole matrix, is `crates/epigraph-mcp/tests/workflow_plan_links_app_role.rs`.
#![cfg(feature = "db")]

#[path = "viewer_fixture.rs"]
mod fixture;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::{ScopedPool, SessionGucMode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const NAME: &str = "m482-http-plan";

struct Cast {
    pool: PgPool,
    router: axum::Router,
    /// The router's own application-role pool, for a second session.
    scoped: ScopedPool,
    team: Uuid,
    writer_agent: Uuid,
    admin_agent: Uuid,
    outsider: Uuid,
    /// A team writer's token, and a live `claims:admin` one whose agent writes
    /// no team.
    writer: String,
    admin: String,
    /// The same admin agent, by a token without the scope, and by one whose
    /// client record grants nothing.
    admin_unscoped: String,
    admin_ungranted: String,
}

fn token(state: &AppState, client: Uuid, agent: Uuid, scopes: &[&str]) -> String {
    state
        .jwt_config
        .issue_access_token(
            client,
            scopes.iter().map(|s| (*s).to_string()).collect(),
            "agent",
            None,
            Some(agent),
            chrono::Duration::minutes(15),
            epigraph_auth::AccessTokenBinding::NONE,
        )
        .expect("mint")
        .0
}

fn extraction(steps: &[&str], generation: u32) -> Value {
    let steps: Vec<Value> = steps
        .iter()
        .map(|s| {
            json!({"compound": s, "rationale": "r", "operations": [], "generality": [],
                   "confidence": 0.8})
        })
        .collect();
    json!({
        "source": {"canonical_name": NAME, "goal": "Edit a team's public plan over HTTP",
                   "generation": generation, "metadata": {}},
        "thesis_derivation": "TopDown",
        "phases": [{"title": "Body", "summary": "The one phase", "steps": steps}],
        "relationships": []
    })
}

/// A team writer has published `First`, `Second` as `NAME`, public in the team.
async fn cast(pool: PgPool) -> Cast {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(&pool)
            .await
            .expect("read epigraph_app");
    assert!(!bypassrls, "PREMISE: row security binds epigraph_app");
    let scoped = ScopedPool::connect_downgraded_for_tests(
        &fixture::database_url_for(&pool).await,
        SessionGucMode::Session,
        "epigraph_app",
    )
    .await
    .expect("app-role ScopedPool");
    let state = AppState::with_scoped_pool(scoped.clone(), ApiConfig::default())
        .with_dev_jwt_fallback()
        .with_admin_scope_arming_ttl(std::time::Duration::ZERO);
    state
        .load_entity_type_cache()
        .await
        .expect("load the entity-type cache");
    let (lead, _) = fixture::seed_human_operator(&pool, "m482-http-lead").await;
    let (writer, _) = fixture::seed_human_operator(&pool, "m482-http-writer").await;
    let (outsider, _) = fixture::seed_human_operator(&pool, "m482-http-outsider").await;
    let (z, _) = fixture::seed_human_operator(&pool, "m482-http-admin").await;
    let team = fixture::verb_team_group(&pool, "m482 http plan team", lead).await;
    fixture::verb_team_group_add(&pool, team, writer, "writer").await;
    let client = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO oauth_clients (id, client_id, client_name, client_type, allowed_scopes, \
                                    granted_scopes, status, agent_id) \
         VALUES ($1, 'm482-' || $1::text, 'm482 admin', 'human', ARRAY['claims:admin'], \
                 ARRAY['claims:admin'], 'active', $2)",
    )
    .bind(client)
    .bind(z)
    .execute(&pool)
    .await
    .expect("the admin's client record");
    let write = ["claims:read", "claims:write", "edges:write"];
    let admin = ["claims:read", "claims:write", "edges:write", "claims:admin"];
    let c = Cast {
        router: epigraph_api::routes::create_router(state.clone()),
        writer: token(&state, Uuid::new_v4(), writer, &write),
        admin: token(&state, client, z, &admin),
        admin_unscoped: token(&state, client, z, &write),
        admin_ungranted: token(&state, Uuid::new_v4(), z, &admin),
        pool,
        scoped,
        team,
        writer_agent: writer,
        admin_agent: z,
        outsider,
    };
    let mut plan = extraction(&["First", "Second"], 0);
    plan["tenancy"] = json!({"visibility": "public", "owner_group_id": team});
    let (status, body) = c.post("/api/v1/workflows/ingest", &c.writer, &plan).await;
    assert_eq!(status, StatusCode::OK, "PREMISE: the team's plan: {body}");
    c
}

impl Cast {
    async fn post(&self, uri: &str, token: &str, body: &Value) -> (StatusCode, String) {
        let req = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .expect("request");
        let resp = self.router.clone().oneshot(req).await.expect("router");
        let status = resp.status();
        let bytes = resp.into_body().collect().await.expect("body").to_bytes();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    async fn step(&self, token: &str, text: &str, position: Option<u32>) -> (StatusCode, String) {
        let mut body = json!({"canonical_name": NAME, "step_text": text});
        if let Some(p) = position {
            body["position"] = json!(p);
        }
        self.post("/api/v1/workflows/steps", token, &body).await
    }

    async fn stepped(&self, token: &str, text: &str, position: Option<u32>) {
        let (status, body) = self.step(token, text, position).await;
        assert_eq!(status, StatusCode::OK, "{text}: {body}");
    }

    /// Every `step_follows` link, `source > target`, sorted.
    async fn chain(&self) -> Vec<String> {
        sqlx::query_scalar(
            "SELECT s.content || ' > ' || t.content FROM edges e \
               JOIN claims s ON s.id = e.source_id JOIN claims t ON t.id = e.target_id \
              WHERE e.relationship = 'step_follows' ORDER BY 1",
        )
        .fetch_all(&self.pool)
        .await
        .expect("the chain")
    }

    /// `(arm, source content)` of each removal 482's definer recorded.
    async fn removals(&self) -> Vec<(String, String)> {
        sqlx::query_as(
            "SELECT ev.details->>'arm', s.content FROM security_events ev \
               JOIN claims s ON s.id = (ev.details->>'source_claim_id')::uuid \
              WHERE ev.event_type = 'workflows.plan_step_link_remove' ORDER BY ev.created_at",
        )
        .fetch_all(&self.pool)
        .await
        .expect("removals")
    }

    async fn rows(&self) -> (i64, i64, i64, i64) {
        sqlx::query_as(
            "SELECT (SELECT count(*) FROM claims), (SELECT count(*) FROM edges), \
                    (SELECT count(*) FROM workflows), \
                    (SELECT count(*) FROM security_events WHERE event_type LIKE 'workflows.plan%')",
        )
        .fetch_one(&self.pool)
        .await
        .expect("rows")
    }
}

fn removal(arm: &str, after: &str) -> (String, String) {
    (arm.to_string(), after.to_string())
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_team_writer_inserts_after_a_step_another_group_owns(pool: PgPool) {
    let c = cast(pool).await;
    c.stepped(&c.admin, "X", None).await;
    c.stepped(&c.writer, "Y", None).await;
    c.stepped(&c.writer, "Between", Some(3)).await;
    assert_eq!(
        c.chain().await,
        ["Between > Y", "First > Second", "Second > X", "X > Between"]
    );
    assert_eq!(c.removals().await, [removal("owner_group_writer", "X")]);
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_admin_arm_inserts_after_a_team_step(pool: PgPool) {
    let c = cast(pool).await;
    c.stepped(&c.admin, "X", None).await;
    c.stepped(&c.admin, "Between", Some(2)).await;
    assert_eq!(
        c.chain().await,
        ["Between > X", "First > Second", "Second > Between"]
    );
    assert_eq!(c.removals().await, [removal("admin", "Second")]);
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_admin_arm_inserts_in_its_own_new_generation(pool: PgPool) {
    let c = cast(pool).await;
    let (status, body) = c
        .post(
            "/api/v1/workflows/ingest",
            &c.admin,
            &extraction(&["First", "Second", "Third"], 1),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "the admin's generation: {body}");
    c.stepped(&c.admin, "Between", Some(2)).await;
    assert_eq!(
        c.chain().await,
        ["Between > Third", "First > Second", "Second > Between"]
    );
    let removals = c.removals().await;
    assert_eq!(removals.len(), 1, "{removals:?}");
    assert_eq!(removals[0].1, "Second");
}

/// A step another workflow executes too is not the plan's own: a team writer's
/// link from it, by `add_step` or by a new generation, is a 403 with `LNK01`,
/// nothing written, and names no group.
#[sqlx::test(migrations = "../../migrations")]
async fn a_link_the_rule_refuses_is_a_403_with_its_code(pool: PgPool) {
    let c = cast(pool).await;
    c.stepped(&c.admin, "X", None).await;
    sqlx::query(
        "WITH other AS ( \
             INSERT INTO workflows (id, canonical_name, generation, goal, metadata, visibility, \
                                    owner_group_id) \
             SELECT gen_random_uuid(), 'm482-http-other', 0, 'other', '{}'::jsonb, 'public', g.id \
               FROM groups g WHERE g.kind = 'personal' AND g.created_by_agent_id = $1 \
             RETURNING id) \
         INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         SELECT other.id, 'workflow', c.id, 'claim', 'executes', '{\"level\": 2}'::jsonb \
           FROM other, claims c WHERE c.content = 'X'",
    )
    .bind(c.outsider)
    .execute(&c.pool)
    .await
    .expect("another workflow executes X");
    let before = c.rows().await;
    let appended = c.step(&c.writer, "Y", None).await;
    let generation = c
        .post(
            "/api/v1/workflows/ingest",
            &c.writer,
            &extraction(&["First", "Second", "X", "Y"], 1),
        )
        .await;
    for (what, (status, body)) in [("add_step", appended), ("ingest", generation)] {
        assert_eq!(status, StatusCode::FORBIDDEN, "{what}: {body}");
        assert!(body.contains("LNK01"), "{what}: {body}");
        assert!(!body.contains(&c.team.to_string()), "{what}: {body}");
        assert_eq!(c.rows().await, before, "{what}: nothing written");
    }
}

/// The MCP twin's `a_team_writer_states_nothing_out_of_a_step_another_group_owns`:
/// a 403 with `LNK01`, nothing written, no group named; the step is still built
/// on.
#[sqlx::test(migrations = "../../migrations")]
async fn a_statement_out_of_another_groups_step_is_a_403(pool: PgPool) {
    let c = cast(pool).await;
    c.stepped(&c.admin, "X", None).await;
    let linked = |steps: &[&str], source: usize, target: usize| {
        let mut plan = extraction(steps, 1);
        plan["relationships"] = json!([{
            "source_path": format!("phases/0/steps/{source}"),
            "target_path": format!("phases/0/steps/{target}"),
            "relationship": "supports",
        }]);
        plan
    };
    let uri = "/api/v1/workflows/ingest";
    let before = c.rows().await;
    let (status, body) = c
        .post(uri, &c.writer, &linked(&["First", "Second", "X"], 2, 0))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.contains("LNK01"), "{body}");
    assert!(!body.contains(&c.team.to_string()), "{body}");
    assert_eq!(c.rows().await, before, "nothing written");
    let (status, body) = c
        .post(
            uri,
            &c.writer,
            &linked(&["First", "Second", "X", "Y"], 0, 2),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "a step after X: {body}");
}

/// The MCP twin's `a_step_is_removed_where_the_owner_has_no_such_order`: an
/// order the reused steps' team does not have is a 403 with its text, and a
/// removal answers with the gap it left open, or with none.
#[sqlx::test(migrations = "../../migrations")]
async fn a_removal_names_the_gap_it_left_open(pool: PgPool) {
    let c = cast(pool).await;
    c.stepped(&c.writer, "Third", None).await;
    let uri = "/api/v1/workflows/ingest";
    let (status, body) = c
        .post(uri, &c.admin, &extraction(&["First", "Second", "Third"], 1))
        .await;
    assert_eq!(status, StatusCode::OK, "PREMISE: its generation: {body}");
    let before = c.rows().await;
    let (status, body) = c
        .post(uri, &c.admin_unscoped, &extraction(&["Third", "First"], 2))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.contains("LNK01"), "{body}");
    assert!(
        body.contains("does not lead from this one to that one"),
        "{body}"
    );
    assert_eq!(c.rows().await, before, "nothing written");

    let (status, body) = c
        .post(
            uri,
            &c.admin_unscoped,
            &extraction(&["Third", "Mine", "First", "Last"], 2),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "steps of its own: {body}");
    let id = |content: &'static str| {
        sqlx::query_scalar::<_, Uuid>("SELECT id FROM claims WHERE content = $1")
            .bind(content)
            .fetch_one(&c.pool)
    };
    let (first, third) = (
        id("First").await.expect("First"),
        id("Third").await.expect("Third"),
    );
    for (step, gap) in [("Last", json!([])), ("Mine", json!([[third, first]]))] {
        let lineage: Uuid =
            sqlx::query_scalar("SELECT step_lineage_id FROM claims WHERE content = $1")
                .bind(step)
                .fetch_one(&c.pool)
                .await
                .expect("lineage");
        let (status, body) = c
            .post(
                "/api/v1/workflows/steps/delete",
                &c.admin_unscoped,
                &json!({"canonical_name": NAME, "step_lineage_id": lineage}),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{step}: {body}");
        let body: Value = serde_json::from_str(&body).expect("JSON");
        assert_eq!(body["gap_left_open"], gap, "{step}: {body}");
    }
}

/// The MCP twin's `a_new_generation_repeats_a_stored_cross_reference`: the
/// repeat is a 200, a new link in that relationship a 400 whose text names it
/// and the accepted ones, nothing written.
#[sqlx::test(migrations = "../../migrations")]
async fn a_new_generation_repeats_a_stored_cross_reference(pool: PgPool) {
    let c = cast(pool).await;
    let linked = |steps: &[&str], generation, source: usize, target: usize| {
        let mut plan = extraction(steps, generation);
        plan["relationships"] = json!([{
            "source_path": format!("phases/0/steps/{source}"),
            "target_path": format!("phases/0/steps/{target}"),
            "relationship": "enables",
        }]);
        plan
    };
    let uri = "/api/v1/workflows/ingest";
    let (status, body) = c
        .post(uri, &c.writer, &linked(&["First", "Second"], 1, 0, 1))
        .await;
    assert_eq!(status, StatusCode::OK, "the team's generation: {body}");
    let stored = "SELECT count(*) FROM edges WHERE relationship = 'enables'";
    let count = || async {
        sqlx::query_scalar::<_, i64>(stored)
            .fetch_one(&c.pool)
            .await
            .expect("count")
    };
    assert_eq!(count().await, 1, "PREMISE: the team wrote the link");

    let steps = ["First", "Second", "Third"];
    let (status, body) = c.post(uri, &c.admin, &linked(&steps, 2, 0, 1)).await;
    assert_eq!(status, StatusCode::OK, "the admin repeats it: {body}");
    assert_eq!(count().await, 1, "one link");

    let before = c.rows().await;
    let (status, body) = c.post(uri, &c.admin, &linked(&steps, 3, 1, 0)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    for text in ["WFO08", "enables", "supports", "relates_to"] {
        assert!(body.contains(text), "{text}: {body}");
    }
    assert_eq!(c.rows().await, before, "nothing written");
}

/// The MCP twin's `a_new_generation_states_alternatives_and_successions`: the
/// links are the team's, and a succession stated both ways is a 409 that says
/// why.
#[sqlx::test(migrations = "../../migrations")]
async fn a_new_generation_states_alternatives_and_successions(pool: PgPool) {
    let c = cast(pool).await;
    let linked = |steps: &[&str], generation, links: &[(usize, usize, &str)]| {
        let mut plan = extraction(steps, generation);
        plan["relationships"] = links
            .iter()
            .map(|(source, target, relationship)| {
                json!({
                    "source_path": format!("phases/0/steps/{source}"),
                    "target_path": format!("phases/0/steps/{target}"),
                    "relationship": relationship,
                })
            })
            .collect();
        plan
    };
    let uri = "/api/v1/workflows/ingest";
    let (status, body) = c
        .post(uri, &c.writer, &extraction(&["First", "Second"], 1))
        .await;
    assert_eq!(status, StatusCode::OK, "the team's generation: {body}");
    let both = [(0, 1, "alternative_of"), (0, 1, "shifted_to")];
    let (status, body) = c
        .post(
            uri,
            &c.admin,
            &linked(&["First", "Second", "Third"], 2, &both),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "the admin's generation: {body}");
    let stored: Vec<(String, bool)> = sqlx::query_as(
        "SELECT e.relationship, e.owner_group_id = s.owner_group_id \
           FROM edges e JOIN claims s ON s.id = e.source_id \
          WHERE e.relationship IN ('alternative_of', 'shifted_to') ORDER BY 1",
    )
    .fetch_all(&c.pool)
    .await
    .expect("the links");
    assert_eq!(
        stored,
        [("alternative_of".into(), true), ("shifted_to".into(), true)]
    );

    let before = c.rows().await;
    let steps = ["First", "Second", "Third", "Fourth"];
    let reversed = [(1, 0, "shifted_to")];
    let (status, body) = c.post(uri, &c.admin, &linked(&steps, 3, &reversed)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(body.contains("shifted_to"), "{body}");
    assert_eq!(c.rows().await, before, "nothing written");
}

/// Over a generation its own group owns, the admin states a link out of the
/// team's reused step by the audited admin arm, asked for the link itself (523).
#[sqlx::test(migrations = "../../migrations")]
async fn an_admins_own_generation_links_out_of_a_reused_step_by_the_admin_arm_alone(pool: PgPool) {
    let c = cast(pool).await;
    let uri = "/api/v1/workflows/ingest";
    let (status, body) = c
        .post(uri, &c.admin, &extraction(&["First", "Second"], 1))
        .await;
    assert_eq!(status, StatusCode::OK, "PREMISE: its generation: {body}");
    let mut plan = extraction(&["First", "Second", "Third"], 2);
    plan["relationships"] = json!([{
        "source_path": "phases/0/steps/0",
        "target_path": "phases/0/steps/1",
        "relationship": "supports",
    }]);
    let acts = || async {
        sqlx::query_scalar::<_, String>(
            "SELECT details->>'arm' FROM security_events \
              WHERE event_type = 'workflows.plan_claim_link_write' \
                AND details->>'relationship' = 'supports'",
        )
        .fetch_all(&c.pool)
        .await
        .expect("audit rows")
    };
    let arm = |on: bool| {
        sqlx::query("SELECT * FROM public.epigraph_set_admin_scope_enforcement($1, 'w260')")
            .bind(on)
            .execute(&c.pool)
    };
    let before = c.rows().await;
    for (who, token, armed) in [
        ("no scope", &c.admin_unscoped, false),
        ("no grant", &c.admin_ungranted, false),
        ("not elevated", &c.admin, true),
    ] {
        arm(armed).await.expect("set the switch");
        let (status, body) = c.post(uri, token, &plan).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{who}: {body}");
        assert!(body.contains("LNK01"), "{who}: {body}");
        assert_eq!(c.rows().await, before, "{who}: nothing written");
        assert!(acts().await.is_empty(), "{who}");
    }
    arm(false).await.expect("set the switch");
    let (status, body) = c.post(uri, &c.admin, &plan).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the admin arm, for the link: {body}"
    );
    assert_eq!(acts().await, ["admin"], "one audited act");
}

/// `steps` as generation `generation`, with one cross-reference.
fn stating(steps: &[&str], generation: u32, (source, target, rel): (usize, usize, &str)) -> Value {
    let mut plan = extraction(steps, generation);
    plan["relationships"] = json!([{
        "source_path": format!("phases/0/steps/{source}"),
        "target_path": format!("phases/0/steps/{target}"),
        "relationship": rel,
    }]);
    plan
}

const INGEST: &str = "/api/v1/workflows/ingest";

impl Cast {
    async fn claim(&self, content: &str) -> Uuid {
        sqlx::query_scalar("SELECT id FROM claims WHERE content = $1 ORDER BY created_at LIMIT 1")
            .bind(content)
            .fetch_one(&self.pool)
            .await
            .expect("the claim")
    }

    /// Every `relationship` link, `source > target`.
    async fn stated(&self, relationship: &str) -> Vec<String> {
        sqlx::query_scalar(
            "SELECT s.content || ' > ' || t.content FROM edges e \
               JOIN claims s ON s.id = e.source_id JOIN claims t ON t.id = e.target_id \
              WHERE e.relationship = $1 ORDER BY 1",
        )
        .bind(relationship)
        .fetch_all(&self.pool)
        .await
        .expect("the links")
    }
}

/// `alternative_of` stated the other way round finds the stored link where the
/// caller writes the source's group (the ordinary insert) and where it does not
/// (the definer), whichever of the two wrote it.
#[sqlx::test(migrations = "../../migrations")]
async fn an_alternative_stated_the_other_way_round_is_the_stored_one(pool: PgPool) {
    let c = cast(pool).await;
    for (generation, token, link) in [
        (1, &c.writer, (0, 1, "alternative_of")),
        (2, &c.writer, (1, 0, "alternative_of")),
        (3, &c.admin, (1, 0, "alternative_of")),
        (4, &c.admin, (0, 1, "alternative_of")),
    ] {
        let (status, body) = c
            .post(
                INGEST,
                token,
                &stating(&["First", "Second"], generation, link),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "generation {generation}: {body}");
        assert_eq!(c.stated("alternative_of").await, ["First > Second"]);
    }
}

/// A link of the pair the caller cannot read: `alternative_of` and `shifted_to`
/// are one 409, in either direction and on both write paths, that does not say
/// a link is stored; nothing is written.
#[sqlx::test(migrations = "../../migrations")]
async fn a_pair_link_the_caller_cannot_read_is_a_neutral_conflict(pool: PgPool) {
    let c = cast(pool).await;
    let (first, second) = (c.claim("First").await, c.claim("Second").await);
    let mut ids = Vec::new();
    for relationship in ["alternative_of", "shifted_to"] {
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
             VALUES ($1, 'claim', $2, 'claim', $3) RETURNING id",
        )
        .bind(first)
        .bind(second)
        .bind(relationship)
        .fetch_one(&c.pool)
        .await
        .expect("a link");
        let sealed: String = sqlx::query_scalar(
            "UPDATE edges SET visibility = 'group', owner_group_id = \
                    (SELECT g.id FROM groups g \
                      WHERE g.kind = 'personal' AND g.created_by_agent_id = $2) \
              WHERE id = $1 RETURNING visibility::text",
        )
        .bind(id)
        .bind(c.outsider)
        .fetch_one(&c.pool)
        .await
        .expect("the outsider's private link");
        assert_eq!(sealed, "group", "PREMISE");
        ids.push(id.to_string());
    }
    let before = c.rows().await;
    let mut bodies = std::collections::BTreeSet::new();
    for (path, token) in [("ordinary", &c.writer), ("definer", &c.admin)] {
        for relationship in ["alternative_of", "shifted_to"] {
            for (source, target) in [(0, 1), (1, 0)] {
                let plan = stating(&["First", "Second"], 1, (source, target, relationship));
                let (status, body) = c.post(INGEST, token, &plan).await;
                let what = format!("{path} {relationship} {source} > {target}: {body}");
                assert_eq!(status, StatusCode::CONFLICT, "{what}");
                assert!(body.contains(epigraph_db::PAIR_LINK_REFUSAL), "{what}");
                for word in ["already", "alternative_of", "shifted_to", "uniq"] {
                    assert!(!body.contains(word), "{word}: {what}");
                }
                assert!(ids.iter().all(|id| !body.contains(id)), "{what}");
                assert_eq!(c.rows().await, before, "nothing written: {what}");
                bodies.insert(body);
            }
        }
    }
    assert_eq!(bodies.len(), 1, "one answer for all: {bodies:?}");
}

/// An ingest that meets the opposite `alternative_of` of a session still in
/// flight waits, then finds that link: a 200, one link.
#[sqlx::test(migrations = "../../migrations")]
async fn an_ingest_waits_for_the_opposite_alternative_in_flight(pool: PgPool) {
    let c = cast(pool).await;
    let (first, second) = (c.claim("First").await, c.claim("Second").await);
    let viewer = epigraph_db::visibility::Viewer::resolve(&c.pool, c.writer_agent)
        .await
        .expect("viewer");
    for (generation, token) in [(1, &c.writer), (2, &c.admin)] {
        sqlx::query("DELETE FROM edges WHERE relationship = 'alternative_of'")
            .execute(&c.pool)
            .await
            .expect("a pair with no link");
        let mut held = c.scoped.begin_as(&viewer).await.expect("begin_as");
        epigraph_db::EdgeRepository::create_if_not_exists_signed_conn(
            &mut held,
            None,
            first,
            "claim",
            second,
            "claim",
            "alternative_of",
            None,
            None,
            None,
        )
        .await
        .expect("the link in flight");
        let plan = stating(&["First", "Second"], generation, (1, 0, "alternative_of"));
        let release = async {
            a_session_waits(&c.pool).await;
            held.commit().await.expect("commit");
        };
        let ((status, body), ()) = tokio::join!(c.post(INGEST, token, &plan), release);
        assert_eq!(status, StatusCode::OK, "generation {generation}: {body}");
        assert_eq!(c.stated("alternative_of").await, ["First > Second"]);
    }
}

/// Returns once a session of this database waits for another's transaction.
async fn a_session_waits(pool: &PgPool) {
    for _ in 0..600 {
        let blocked: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity a \
                             WHERE a.datname = current_database() \
                               AND cardinality(pg_blocking_pids(a.pid)) > 0)",
        )
        .fetch_one(pool)
        .await
        .expect("read the waits");
        if blocked {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("no session waited: the two writers never met");
}

/// Two real ingests of one lineage at once, a lineage a round, stating one pair in opposite
/// directions: never a 500, and one link each round.
#[sqlx::test(migrations = "../../migrations")]
async fn two_opposite_ingests_at_once_store_one_alternative(pool: PgPool) {
    let c = cast(pool).await;
    for round in 0..8_u32 {
        let (a, b) = (format!("A{round}"), format!("B{round}"));
        let steps = [a.as_str(), b.as_str()];
        let name = format!("{NAME}-{round}");
        let mut plan = extraction(&steps, 0);
        plan["source"]["canonical_name"] = json!(name);
        plan["tenancy"] = json!({"visibility": "public", "owner_group_id": c.team});
        let (status, body) = c.post(INGEST, &c.writer, &plan).await;
        assert_eq!(status, StatusCode::OK, "PREMISE, round {round}: {body}");
        let mut forward = stating(&steps, 1, (0, 1, "alternative_of"));
        let mut backward = stating(&steps, 2, (1, 0, "alternative_of"));
        for plan in [&mut forward, &mut backward] {
            plan["source"]["canonical_name"] = json!(name);
        }
        // The admin's link goes through the definer, the writer's does not.
        let other = [&c.admin, &c.writer][round as usize % 2];
        let (one, two) = tokio::join!(
            c.post(INGEST, &c.writer, &forward),
            c.post(INGEST, other, &backward)
        );
        for (status, body) in [one, two] {
            assert_eq!(status, StatusCode::OK, "round {round}: {body}");
        }
        let stored = c.stated("alternative_of").await;
        assert_eq!(
            stored.iter().filter(|l| l.contains(&a)).count(),
            1,
            "round {round}: {stored:?}"
        );
    }
}

/// A link staged for review (`POST /api/v1/candidates/edges`), decided as
/// `decision` says, and then stated by the plan of a `claims:admin` caller who
/// does not write the team: that is a statement of its own, so a live link
/// stands beside the reviewed row, which stays as it is. A repeat adds none.
/// Beside a REJECTED one the answer names it, and so does one audit row, once.
async fn stated_beside_the_reviewed_link(pool: PgPool, decision: Option<&str>, by_admin: bool) {
    let c = cast(pool).await;
    let caller = if by_admin { &c.admin } else { &c.writer };
    let (first, second) = (c.claim("First").await, c.claim("Second").await);
    let staged = json!({"source_id": first, "target_id": second, "relationship": "supports"});
    let (status, body) = c.post("/api/v1/candidates/edges", &c.writer, &staged).await;
    assert!(status.is_success(), "PREMISE: staged: {status} {body}");
    let id = serde_json::from_str::<Value>(&body).expect("json")["id"].clone();
    if let Some(decision) = decision {
        let act = json!({"ids": [id], "decision": decision, "reason": "a test"});
        let (status, body) = c
            .post("/api/v1/candidates/edges/decide", &c.writer, &act)
            .await;
        assert_eq!(status, StatusCode::OK, "PREMISE: {decision}: {body}");
    }
    // State, whether it is in force, and whether the team owns it.
    let links = || async {
        sqlx::query_as::<_, (String, bool, bool)>(
            "SELECT candidate_state::text, valid_to IS NULL, owner_group_id = $3 FROM edges \
              WHERE source_id = $1 AND target_id = $2 AND relationship = 'supports' \
              ORDER BY created_at, id",
        )
        .bind(first)
        .bind(second)
        .bind(c.team)
        .fetch_all(&c.pool)
        .await
        .expect("the links")
    };
    let reviewed = match decision {
        None => ("candidate".to_string(), true, true),
        Some(_) => ("rejected".to_string(), false, true),
    };
    let live = ("committed".to_string(), true, true);
    assert_eq!(
        links().await,
        std::slice::from_ref(&reviewed),
        "PREMISE: no live link"
    );

    for generation in [1, 2] {
        let plan = stating(&["First", "Second"], generation, (0, 1, "supports"));
        let (status, body) = c.post(INGEST, caller, &plan).await;
        assert_eq!(status, StatusCode::OK, "generation {generation}: {body}");
        assert_eq!(
            links().await,
            [reviewed.clone(), live.clone()],
            "generation {generation}"
        );

        let said = serde_json::from_str::<Value>(&body).expect("json");
        let said = said.get("restores_rejected_links").cloned();
        let recorded: Vec<(Value, Uuid, String)> = sqlx::query_as(
            "SELECT details->'links', agent_id, details->>'workflow_id' FROM security_events \
              WHERE event_type = 'workflows.rejected_link_restated'",
        )
        .fetch_all(&c.pool)
        .await
        .expect("the records");
        if decision.is_none() {
            assert_eq!(said, None, "a link that waits was not rejected: {body}");
            assert!(recorded.is_empty(), "{recorded:?}");
            continue;
        }
        let live_id: Uuid = sqlx::query_scalar(
            "SELECT id FROM edges WHERE source_id = $1 AND target_id = $2 \
                AND relationship = 'supports' AND candidate_state = 'committed'",
        )
        .bind(first)
        .bind(second)
        .fetch_one(&c.pool)
        .await
        .expect("the live link");
        let named = json!([{
            "edge_id": live_id, "rejected_edge_id": id, "source_id": first,
            "target_id": second, "relationship": "supports",
        }]);
        assert_eq!(recorded.len(), 1, "generation {generation}: {recorded:?}");
        assert_eq!(recorded[0].0, named, "generation {generation}");
        if generation == 1 {
            assert_eq!(said, Some(named), "{body}");
            let answer = serde_json::from_str::<Value>(&body).expect("json");
            assert_eq!(answer["workflow_id"], json!(recorded[0].2));
            let author: Uuid = if by_admin {
                c.admin_agent
            } else {
                c.writer_agent
            };
            assert_eq!(recorded[0].1, author, "the caller is on record");
        } else {
            assert_eq!(said, None, "it wrote no link, so it restored none: {body}");
        }
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_staged_link_stated_by_the_admins_plan_is_live(pool: PgPool) {
    stated_beside_the_reviewed_link(pool, None, true).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_rejected_staged_link_stated_by_the_admins_plan_is_live(pool: PgPool) {
    stated_beside_the_reviewed_link(pool, Some("reject"), true).await;
}

/// The same by a writer of the team, whose link is an ordinary insert.
#[sqlx::test(migrations = "../../migrations")]
async fn a_rejected_staged_link_stated_by_a_team_writers_plan_is_live(pool: PgPool) {
    stated_beside_the_reviewed_link(pool, Some("reject"), false).await;
}
