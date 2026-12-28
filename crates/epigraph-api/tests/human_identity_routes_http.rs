#![cfg(feature = "db")]
//! The human-identity disclosure rule (migration 309) on the REST surfaces,
//! through the full router (spec
//! `docs/superpowers/specs/2026-11-24-human-identity-visibility-design.md`,
//! section 7 and T1).
//!
//! For each surface, an outsider's view of an UNNAMED human H equals its view
//! of N, a production-shaped nameless non-human agent, once ids, keys and
//! timestamps are replaced; and a teammate of H sees H's name (CALIBRATION),
//! so no test passes by redacting everyone.
//!
//! Both pools run on the APPLICATION ROLE, as in
//! `agents_profile_visibility_http.rs`: on the superuser pool
//! `epigraph_bypass()` is true and every human would be named.
//!
//! All names are invented.

mod common;
mod viewer_fixture;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use epigraph_api::create_router;
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::{ScopedPool, SessionGucMode};
use http_body_util::BodyExt;
use serde_json::Value;
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;
use viewer_fixture::{database_url_for, downgraded_pool};

async fn app_role_state(pool: &PgPool) -> AppState {
    let url = database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let bypass: bool = sqlx::query_scalar("SELECT public.epigraph_bypass()")
        .fetch_one(scoped.inner())
        .await
        .expect("epigraph_bypass on the scoped pool");
    assert!(
        !bypass,
        "CALIBRATION: the scoped pool must not be privileged"
    );
    let raw = downgraded_pool(pool, "epigraph_app").await;
    let mut state = AppState::with_db(raw, ApiConfig::default()).with_dev_jwt_fallback();
    state.scoped = Some(scoped);
    state
}

async fn call(
    state: &AppState,
    caller: Uuid,
    method: Method,
    uri: &str,
    scopes: &[&str],
    body: Option<Value>,
) -> (StatusCode, Value) {
    let token = common::mint_token_with_agent(scopes, caller);
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"));
    let body = match body {
        Some(b) => {
            req = req.header(header::CONTENT_TYPE, "application/json");
            Body::from(b.to_string())
        }
        None => Body::empty(),
    };
    let resp = create_router(state.clone())
        .oneshot(req.body(body).expect("request"))
        .await
        .expect("response");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn get(state: &AppState, caller: Uuid, uri: &str) -> (StatusCode, Value) {
    call(state, caller, Method::GET, uri, &["claims:read"], None).await
}

/// An `oauth_clients` row of `client_type`, linked through the real
/// provisioning path (`ensure_for_client`), as a token mint does. A human
/// client gets a provider-form id so the asserted name is adopted.
async fn provisioned(pool: &PgPool, client_type: &str, name: &str) -> Uuid {
    let client_id = if client_type == "human" {
        format!("fixtureprovider:{}", Uuid::new_v4().simple())
    } else {
        format!("epigraph_{}", Uuid::new_v4().simple())
    };
    let row: Uuid = sqlx::query_scalar(
        "INSERT INTO oauth_clients (client_id, client_name, client_type, allowed_scopes, \
                                    status, legal_entity_name, legal_contact_email) \
         VALUES ($1, $2, $3, ARRAY['claims:write'], 'active', 'Fixture Org', \
                 'fixture@example.invalid') RETURNING id",
    )
    .bind(&client_id)
    .bind(name)
    .bind(client_type)
    .fetch_one(pool)
    .await
    .expect("client row");
    let mut tx = pool.begin().await.expect("begin");
    let agent = epigraph_db::AgentRepository::ensure_for_client(&mut tx, row)
        .await
        .expect("ensure_for_client");
    tx.commit().await.expect("commit");
    agent.into()
}

/// H (a provider-provisioned person under its real name, profile `group` as
/// migration 311 provisions it) and N (a production-shaped nameless OAuth
/// service principal, left exactly as `ensure_for_client` mints it:
/// `oauth:<client row id>`, profile `public`, label `oauth-principal`).
/// Operator ruling C7: an unnamed H reads as THIS N on every surface.
async fn h_and_n(pool: &PgPool, name: &str) -> (Uuid, Uuid) {
    let h = provisioned(pool, "human", name).await;
    let n = provisioned(pool, "service", "fixture service").await;
    (h, n)
}

/// The one OAuth client a provisioned fixture is linked to, read from the
/// link (not from the placeholder function under test).
async fn client_of(pool: &PgPool, agent: Uuid) -> Uuid {
    let rows: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM oauth_clients WHERE agent_id = $1")
        .bind(agent)
        .fetch_all(pool)
        .await
        .expect("linked clients");
    assert_eq!(rows.len(), 1, "a provisioned fixture has one client");
    rows[0]
}

async fn team_of(pool: &PgPool, members: &[Uuid]) -> Uuid {
    let id = Uuid::new_v4();
    let pk: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO groups (id, did_key, public_key, kind, display_name) \
         VALUES ($1, $2, $3, 'team', $4)",
    )
    .bind(id)
    .bind(format!("did:key:human-identity-{id}"))
    .bind(&pk)
    .bind(format!("team {id}"))
    .execute(pool)
    .await
    .expect("team");
    for m in members {
        sqlx::query(
            "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
             VALUES ($1, $2, ''::bytea, 0, 'writer')",
        )
        .bind(id)
        .bind(m)
        .execute(pool)
        .await
        .expect("membership");
    }
    id
}

async fn public_key_hex(pool: &PgPool, agent: Uuid) -> String {
    let k: Vec<u8> = sqlx::query_scalar("SELECT public_key FROM agents WHERE id = $1")
        .bind(agent)
        .fetch_one(pool)
        .await
        .expect("key");
    hex::encode(k)
}

/// Replace every occurrence of each `(value, placeholder)` in a JSON value's
/// strings, so H's and N's bodies compare modulo identity.
fn masked(v: &Value, subs: &[(String, &str)]) -> Value {
    match v {
        Value::String(s) => {
            let mut s = s.clone();
            for (from, to) in subs {
                s = s.replace(from.as_str(), to);
            }
            Value::String(s)
        }
        Value::Array(a) => Value::Array(a.iter().map(|x| masked(x, subs)).collect()),
        Value::Object(o) => Value::Object(
            o.iter()
                .map(|(k, x)| {
                    let x = if k == "created_at" {
                        Value::String("<t>".into())
                    } else {
                        masked(x, subs)
                    };
                    (k.clone(), x)
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

/// The masks for one agent's body: its id, its key and, for a provisioned
/// principal, the client row id inside its `oauth:` placeholder name.
async fn subs_for(pool: &PgPool, agent: Uuid) -> Vec<(String, &'static str)> {
    let mut subs = vec![
        (agent.to_string(), "<id>"),
        (public_key_hex(pool, agent).await, "<key>"),
    ];
    let clients: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM oauth_clients WHERE agent_id = $1")
        .bind(agent)
        .fetch_all(pool)
        .await
        .expect("linked clients");
    for c in clients {
        subs.push((c.to_string(), "<client>"));
    }
    subs
}

/// C1, C2, C3: `GET /api/v1/agents/:id`, `GET /agents/:id`,
/// `GET /api/v1/agents?public_key=` and `GET /agents/:id/reputation` answer
/// an outsider about an unnamed human exactly as about N (200, no name, no
/// marker); a teammate gets the name (CALIBRATION).
#[sqlx::test(migrations = "../../migrations")]
async fn the_agent_routes_show_an_unnamed_human_as_a_nameless_agent(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (h, n) = h_and_n(&pool, "Marisol Unheard").await;
    let (outsider, _) = viewer_fixture::seed_agent_with_group(&pool, "outsider").await;
    let (mate, _) = viewer_fixture::seed_agent_with_group(&pool, "teammate").await;
    team_of(&pool, &[h, mate]).await;
    let (sh, sn) = (subs_for(&pool, h).await, subs_for(&pool, n).await);

    for route in [
        "/api/v1/agents/{id}",
        "/agents/{id}",
        "/agents/{id}/reputation",
    ] {
        let (st_h, body_h) = get(&state, outsider, &route.replace("{id}", &h.to_string())).await;
        let (st_n, body_n) = get(&state, outsider, &route.replace("{id}", &n.to_string())).await;
        assert_eq!(st_h, StatusCode::OK, "{route}: {body_h}");
        assert_eq!(st_n, StatusCode::OK, "{route}: {body_n}");
        assert_eq!(
            masked(&body_h, &sh),
            masked(&body_n, &sn),
            "{route}: H must read as N to an outsider"
        );
        let (_, mine) = get(&state, mate, &route.replace("{id}", &h.to_string())).await;
        assert_eq!(
            mine["display_name"], "Marisol Unheard",
            "{route}: CALIBRATION, a teammate sees the name"
        );
    }

    let by_key = |agent: Uuid| {
        let state = state.clone();
        let pool = pool.clone();
        async move {
            let k = public_key_hex(&pool, agent).await;
            get(&state, outsider, &format!("/api/v1/agents?public_key={k}")).await
        }
    };
    let (_, list_h) = by_key(h).await;
    let (_, list_n) = by_key(n).await;
    assert_eq!(list_h["total"], 1, "{list_h}");
    assert_eq!(masked(&list_h, &sh), masked(&list_n, &sn), "?public_key=");

    // The unfiltered page: H's item carries no name, N's neither.
    let (_, page) = get(&state, outsider, "/api/v1/agents?limit=100").await;
    let item = |id: Uuid| {
        page["items"]
            .as_array()
            .expect("items")
            .iter()
            .find(|i| i["id"] == id.to_string())
            .cloned()
            .unwrap_or_else(|| panic!("{id} listed"))
    };
    assert_eq!(masked(&item(h), &sh), masked(&item(n), &sn), "page item");
}

/// C4: posting an existing human principal's public key (which
/// `GET /api/v1/agents` serves) is a find-hit that returns that row; its
/// name follows the rule, as `GET /api/v1/agents/:id` does.
#[sqlx::test(migrations = "../../migrations")]
async fn a_create_find_hit_reads_back_no_name_it_may_not_see(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (h, _n) = h_and_n(&pool, "Marisol Unheard").await;
    let (outsider, _) = viewer_fixture::seed_agent_with_group(&pool, "outsider").await;
    let (mate, _) = viewer_fixture::seed_agent_with_group(&pool, "teammate").await;
    team_of(&pool, &[h, mate]).await;
    let key = public_key_hex(&pool, h).await;
    let post = |who: Uuid| {
        let state = state.clone();
        let key = key.clone();
        async move {
            call(
                &state,
                who,
                Method::POST,
                "/api/v1/agents",
                &["agents:write"],
                Some(serde_json::json!({"public_key": key})),
            )
            .await
        }
    };
    let (st, body) = post(outsider).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["id"], h.to_string(), "the find-hit is H: {body}");
    assert_eq!(
        body["display_name"],
        Value::from(format!("oauth:{}", client_of(&pool, h).await)),
        "C7: shown as a nameless service principal: {body}"
    );
    let (_, body) = post(mate).await;
    assert_eq!(
        body["display_name"], "Marisol Unheard",
        "CALIBRATION: {body}"
    );
}

/// An explicit `authored` edge from `author` to a new paper, as `ingester`'s
/// document ingest writes it when it attaches an existing agent: the
/// extraction's spelling (`author_name`) and the name-derived node it
/// replaced (`replaces_author`). Returns the paper.
async fn explicit_authorship(pool: &PgPool, ingester: Uuid, author: Uuid, name: &str) -> Uuid {
    let paper: Uuid =
        sqlx::query_scalar("INSERT INTO papers (doi, title) VALUES ($1, 'T') RETURNING id")
            .bind(format!(
                "10.0000/human-identity.{}",
                Uuid::new_v4().simple()
            ))
            .fetch_one(pool)
            .await
            .expect("paper");
    let mut conn = pool.acquire().await.expect("conn");
    epigraph_db::create_ingest_written_edge_if_absent_conn(
        &mut conn,
        None,
        "ingest_document",
        ingester,
        author,
        "agent",
        paper,
        "paper",
        "authored",
        Some(serde_json::json!({
            "position": 0,
            "role": "author",
            "explicit_agent_id": true,
            "author_name": name,
            "replaces_author": Uuid::new_v4().to_string(),
        })),
    )
    .await
    .expect("authored edge");
    paper
}

/// Rows E2 / E3 (review 2, leaks#2): `GET /api/v1/edges` serves NO explicit
/// `authored` edge with `author_name` or `replaces_author` to a
/// non-privileged caller, whoever its agent is. Withholding the spelling only
/// for an unnamed human left `explicit_agent_id: true` with no `author_name`,
/// a shape no other agent's explicit edge had, so an outsider's read of the
/// edge alone marked the id as a hidden human (C7: an unnamed human reads as a
/// nameless OAuth service principal on every surface). So: an outsider's read
/// of H's edge equals its read of N's (a production-shaped nameless service
/// principal's) edge; position, role and the explicit flag stay; a teammate,
/// to whom H is named, reads the same edge (CALIBRATION that the rule, not
/// the reader, decides).
#[sqlx::test(migrations = "../../migrations")]
async fn an_unnamed_humans_authorship_edge_carries_no_spelling_of_its_name(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (h, n) = h_and_n(&pool, "Leocadia Spelled").await;
    let (outsider, _) = viewer_fixture::seed_agent_with_group(&pool, "outsider").await;
    let (mate, _) = viewer_fixture::seed_agent_with_group(&pool, "teammate").await;
    let (ingester, _) = viewer_fixture::seed_agent_with_group(&pool, "ingester").await;
    team_of(&pool, &[h, mate]).await;
    explicit_authorship(&pool, ingester, h, "Leocadia Spelled").await;
    explicit_authorship(&pool, ingester, n, "A Service Spelling").await;

    let edge_of = |who: Uuid, agent: Uuid| {
        let state = state.clone();
        async move {
            let (st, body) = get(
                &state,
                who,
                &format!("/api/v1/edges?source_id={agent}&relationship=authored"),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "{body}");
            let edges = body.as_array().expect("edges").clone();
            assert_eq!(edges.len(), 1, "{body}");
            edges[0]["properties"].clone()
        }
    };
    let p_h = edge_of(outsider, h).await;
    assert!(p_h.get("author_name").is_none(), "{p_h}");
    assert!(p_h.get("replaces_author").is_none(), "{p_h}");
    assert_eq!(p_h["position"], 0, "the edge's other data stays: {p_h}");
    assert_eq!(p_h["role"], "author");
    assert_eq!(p_h["explicit_agent_id"], true, "the flag stays: {p_h}");
    let p_n = edge_of(outsider, n).await;
    assert_eq!(
        p_h, p_n,
        "an outsider's read of an unnamed person's explicit authored edge equals its read of a \
         nameless service principal's"
    );
    let p_mate = edge_of(mate, h).await;
    assert_eq!(
        p_mate, p_h,
        "CALIBRATION: a reader H is named to reads the same edge (no per-agent marker)"
    );
    // CALIBRATION: the spelling is still stored (the ingest-time matcher reads
    // the stored row, spec row A6), so the redaction, not the writer, hid it.
    let stored: Option<String> = sqlx::query_scalar(
        "SELECT properties ->> 'author_name' FROM edges \
          WHERE source_id = $1 AND relationship = 'authored'",
    )
    .bind(h)
    .fetch_one(&pool)
    .await
    .expect("stored edge");
    assert_eq!(stored.as_deref(), Some("Leocadia Spelled"));
}

/// The document ingest's record of an author, inside the edge's
/// `ingest_written` marker, is withheld like the keys above: `GET
/// /api/v1/edges` and the response of `PATCH /api/v1/edges/:id` give a caller
/// who is not privileged, the ingester included, the marker every other
/// ingest-written edge has (`tool`, `by`), for an author matched on ORCID and
/// for a name-only one. A privileged session reads the stored record.
#[sqlx::test(migrations = "../../migrations")]
async fn an_authored_edge_shows_its_author_record_only_to_a_privileged_reader(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let mut privileged =
        AppState::with_db(pool.clone(), ApiConfig::default()).with_dev_jwt_fallback();
    privileged.scoped = Some(
        ScopedPool::connect(&database_url_for(&pool).await, SessionGucMode::Session)
            .await
            .expect("privileged ScopedPool"),
    );
    let (outsider, _) = viewer_fixture::seed_agent_with_group(&pool, "outsider").await;
    let (ingester, group) = viewer_fixture::seed_agent_with_group(&pool, "ingester").await;
    // A public authorship edge is world-owned and no application session
    // patches it; the ingester patches the one on its own private paper.
    let mut papers = Vec::new();
    for (visibility, owner) in [("public", Uuid::nil()), ("group", group)] {
        let paper: Uuid = sqlx::query_scalar(
            "INSERT INTO papers (doi, title, visibility, owner_group_id) \
             VALUES ($1, 'T', $2, $3) RETURNING id",
        )
        .bind(format!("10.0000/author-record.{visibility}"))
        .bind(visibility)
        .bind(owner)
        .fetch_one(&pool)
        .await
        .expect("paper");
        papers.push((paper, visibility == "group"));
    }
    let records = [
        epigraph_db::AuthorRecord::Orcid {
            orcid: "0000-0002-1825-0097".into(),
            spelling: "Marguerite Quill".into(),
        },
        epigraph_db::AuthorRecord::Name {
            name: "marguerite quill".into(),
        },
    ];
    let cases = papers
        .iter()
        .flat_map(|p| records.iter().map(move |r| (p, r)))
        .enumerate();
    for (i, ((paper, private), record)) in cases {
        let author = provisioned(&pool, "service", &format!("author {i}")).await;
        // Written as the ingester's own session writes it, so the edge is its.
        let viewer = epigraph_db::visibility::Viewer::resolve(&pool, ingester)
            .await
            .expect("viewer");
        let mut tx = state
            .scoped
            .as_ref()
            .expect("scoped")
            .begin_as(&viewer)
            .await
            .expect("begin_as");
        let (edge, _) = epigraph_db::create_ingest_author_edge_if_absent_conn(
            &mut tx,
            None,
            "ingest_document",
            ingester,
            author,
            *paper,
            Some(serde_json::json!({"position": i, "role": "author"})),
            Some(record),
        )
        .await
        .expect("authored edge");
        tx.commit().await.expect("commit");
        let bare = serde_json::json!({"tool": "ingest_document", "by": ingester.to_string()});

        let list = format!("/api/v1/edges?source_id={author}&relationship=authored");
        let readers: &[Uuid] = if *private {
            &[ingester]
        } else {
            &[outsider, ingester]
        };
        for &who in readers {
            let (st, body) = get(&state, who, &list).await;
            assert_eq!(st, StatusCode::OK, "{body}");
            assert_eq!(body[0]["id"], edge.id.to_string(), "{body}");
            assert_eq!(body[0]["properties"]["ingest_written"], bare, "{body}");
            assert_eq!(body[0]["properties"]["position"], i, "{body}");
        }
        let patch = |state: AppState, id: Uuid| async move {
            let (st, body) = call(
                &state,
                ingester,
                Method::PATCH,
                &format!("/api/v1/edges/{id}"),
                &["edges:write"],
                Some(serde_json::json!({"properties": {"note": "checked"}})),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "{body}");
            assert_eq!(body["properties"]["note"], "checked", "{body}");
            body["properties"].clone()
        };
        if *private {
            let shown = patch(state.clone(), edge.id).await;
            assert_eq!(shown["ingest_written"], bare, "{shown}");
        }

        let stored: Value =
            sqlx::query_scalar("SELECT properties -> 'ingest_written' FROM edges WHERE id = $1")
                .bind(edge.id)
                .fetch_one(&pool)
                .await
                .expect("stored edge");
        assert_ne!(stored, bare, "CALIBRATION: the record is stored");
        let (st, body) = get(&privileged, ingester, &list).await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body[0]["properties"]["ingest_written"], stored, "{body}");
        let shown = patch(privileged.clone(), edge.id).await;
        assert_eq!(shown["ingest_written"], stored, "{shown}");

        // The record of which author this one replaced names a person too.
        let replaced = provisioned(&pool, "service", &format!("replaced {i}")).await;
        let mut conn = pool.acquire().await.expect("conn");
        let replacement = epigraph_db::record_author_replacement_signed_conn(
            &mut conn,
            None,
            "ingest_document",
            ingester,
            *paper,
            author,
            replaced,
            serde_json::json!({"position": i}),
            Some(record),
        )
        .await
        .expect("replacement record");
        drop(conn);
        let list = format!("/api/v1/edges?source_id={author}&relationship=author_replacement");
        for &who in readers {
            let (st, body) = get(&state, who, &list).await;
            assert_eq!(st, StatusCode::OK, "{body}");
            assert_eq!(body[0]["id"], replacement.to_string(), "{body}");
            assert_eq!(body[0]["properties"]["ingest_written"], bare, "{body}");
            assert!(!body.to_string().contains(&replaced.to_string()), "{body}");
        }
        if *private {
            let shown = patch(state.clone(), replacement).await;
            assert_eq!(shown["ingest_written"], bare, "{shown}");
            assert!(
                !shown.to_string().contains(&replaced.to_string()),
                "{shown}"
            );
        }
        let shown = patch(privileged.clone(), replacement).await;
        assert_eq!(
            shown[epigraph_db::AUTHORED_REPLACES_KEY],
            replaced.to_string(),
            "{shown}"
        );
        let (st, body) = get(&privileged, ingester, &list).await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(
            body[0]["properties"][epigraph_db::AUTHORED_REPLACES_KEY],
            replaced.to_string(),
            "{body}"
        );
    }
}

/// Row H6 (finding L5): a graph-query predicate on an agent's `properties`
/// (`full_name`, `email`) is a matcher on a profile detail; it never returns
/// an unnamed human to an outsider, and returns it to a teammate
/// (CALIBRATION).
#[sqlx::test(migrations = "../../migrations")]
async fn a_graph_query_cannot_match_an_unnamed_humans_profile(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (h, _n) = h_and_n(&pool, "Seraphine Queried").await;
    sqlx::query(
        "UPDATE agents SET properties = '{\"full_name\": \"Seraphine Queried\", \
                                          \"email\": \"seraphine@example.invalid\"}'::jsonb \
          WHERE id = $1",
    )
    .bind(h)
    .execute(&pool)
    .await
    .expect("properties");
    let (outsider, _) = viewer_fixture::seed_agent_with_group(&pool, "outsider").await;
    let (mate, _) = viewer_fixture::seed_agent_with_group(&pool, "teammate").await;
    team_of(&pool, &[h, mate]).await;
    let hits = |who: Uuid, q: &'static str| {
        let state = state.clone();
        async move {
            let (st, body) = call(
                &state,
                who,
                Method::POST,
                "/api/v1/graph/query",
                &["claims:read"],
                Some(serde_json::json!({ "query": q })),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "{q}: {body}");
            body["nodes"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|n| n["id"].as_str().map(str::to_string))
                .collect::<Vec<_>>()
        }
    };
    for q in [
        "MATCH (a:agent) WHERE a.full_name = 'Seraphine Queried' RETURN *",
        "MATCH (a:agent) WHERE a.email = 'seraphine@example.invalid' RETURN *",
    ] {
        assert!(
            !hits(outsider, q).await.contains(&h.to_string()),
            "{q}: an outsider matched the unnamed human"
        );
        assert!(
            hits(mate, q).await.contains(&h.to_string()),
            "{q}: CALIBRATION, a teammate matches"
        );
    }
}

/// Row H2: the graph builder (`load_subgraph_conn`, behind
/// `POST /api/v1/graph/query` and `graph_full`) gives an unnamed human's
/// node the `display_name` and label a nameless service principal's gets
/// (its `oauth:` placeholder, operator ruling C7); a teammate sees the name
/// (CALIBRATION).
#[sqlx::test(migrations = "../../migrations")]
async fn the_graph_view_labels_an_unnamed_human_as_a_nameless_agent(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (h, n) = h_and_n(&pool, "Ottilie Graphed").await;
    let (outsider, _) = viewer_fixture::seed_agent_with_group(&pool, "outsider").await;
    let (mate, _) = viewer_fixture::seed_agent_with_group(&pool, "teammate").await;
    team_of(&pool, &[h, mate]).await;
    let (sh, sn) = (subs_for(&pool, h).await, subs_for(&pool, n).await);
    let node = |who: Uuid, id: Uuid| {
        let state = state.clone();
        let subs = if id == h { sh.clone() } else { sn.clone() };
        async move {
            let (st, body) = call(
                &state,
                who,
                Method::POST,
                "/api/v1/graph/query",
                &["claims:read"],
                Some(serde_json::json!({ "query": "MATCH (a:agent) RETURN * LIMIT 200" })),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "{body}");
            let n = body["nodes"]
                .as_array()
                .expect("nodes")
                .iter()
                .find(|x| x["id"] == id.to_string())
                .cloned()
                .unwrap_or_else(|| panic!("{id} in the graph: {body}"));
            (
                masked(&n["display_name"], &subs),
                masked(&n["label"], &subs)
                    .as_str()
                    .unwrap_or_default()
                    .replace(&id.to_string()[..8], "<id>"),
            )
        }
    };
    assert_eq!(
        node(outsider, h).await,
        node(outsider, n).await,
        "H's node reads as N's"
    );
    assert_eq!(
        node(mate, h).await.0,
        serde_json::json!("Ottilie Graphed"),
        "CALIBRATION"
    );
}

/// Row F1: `GET /api/v1/agents/:id/epistemic-profile` answers an outsider
/// about an unnamed human exactly as about N (under its `oauth:` placeholder,
/// operator ruling C7); a teammate gets the name (CALIBRATION). Rows F2 and F3
/// (`/api/v1/agents/compare`, a claim's `/genealogy`) and the inflation
/// leaderboard went with the political module (backlog bd13e0e0).
#[sqlx::test(migrations = "../../migrations")]
async fn the_epistemic_profile_shows_an_unnamed_human_as_a_nameless_agent(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (h, n) = h_and_n(&pool, "Cosima Amplified").await;
    let (outsider, _) = viewer_fixture::seed_agent_with_group(&pool, "outsider").await;
    let (mate, _) = viewer_fixture::seed_agent_with_group(&pool, "teammate").await;
    team_of(&pool, &[h, mate]).await;
    let (sh, sn) = (subs_for(&pool, h).await, subs_for(&pool, n).await);

    let route = |id: Uuid| format!("/api/v1/agents/{id}/epistemic-profile");
    let (st, body_h) = get(&state, outsider, &route(h)).await;
    assert_eq!(st, StatusCode::OK, "{body_h}");
    let (_, body_n) = get(&state, outsider, &route(n)).await;
    assert_eq!(
        masked(&body_h, &sh),
        masked(&body_n, &sn),
        "epistemic profile"
    );
    let (_, mine) = get(&state, mate, &route(h)).await;
    assert_eq!(mine["display_name"], "Cosima Amplified", "CALIBRATION");
}

/// Review finding tests#5: REST `GET /api/v1/agents/search` (named by the
/// brief) does not find an unnamed human by name, and `GET /api/v1/agents?label=`
/// serves H's item exactly as N's (both provisioned principals carry
/// `oauth-principal`); a teammate finds and sees the name (CALIBRATION).
#[sqlx::test(migrations = "../../migrations")]
async fn search_and_label_listing_show_an_unnamed_human_as_a_nameless_agent(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (h, n) = h_and_n(&pool, "Philippa Searchless").await;
    let (outsider, _) = viewer_fixture::seed_agent_with_group(&pool, "search outsider").await;
    let (mate, _) = viewer_fixture::seed_agent_with_group(&pool, "search teammate").await;
    team_of(&pool, &[h, mate]).await;

    let search = "/api/v1/agents/search?name=Philippa%20Searchless";
    let (st, body) = get(&state, outsider, search).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert!(
        !body.to_string().contains(&h.to_string()) && !body.to_string().contains("Philippa"),
        "search found an unnamed human by name: {body}"
    );
    let (st, body) = get(&state, mate, search).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert!(
        body.to_string().contains(&h.to_string()),
        "CALIBRATION: {body}"
    );

    let (sh, sn) = (subs_for(&pool, h).await, subs_for(&pool, n).await);
    let (st, page) = get(
        &state,
        outsider,
        "/api/v1/agents?label=oauth-principal&limit=100",
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{page}");
    let item = |page: &Value, id: Uuid| {
        page["items"]
            .as_array()
            .unwrap_or_else(|| panic!("items: {page}"))
            .iter()
            .find(|i| i["id"] == id.to_string())
            .cloned()
            .unwrap_or_else(|| panic!("{id} listed: {page}"))
    };
    assert_eq!(
        masked(&item(&page, h), &sh),
        masked(&item(&page, n), &sn),
        "?label=: H's item reads as N's"
    );
    let (_, page) = get(
        &state,
        mate,
        "/api/v1/agents?label=oauth-principal&limit=100",
    )
    .await;
    assert_eq!(
        item(&page, h)["display_name"],
        "Philippa Searchless",
        "CALIBRATION"
    );
}
