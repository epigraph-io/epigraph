#![cfg(feature = "db")]
//! The organization node `POST /api/v1/claims/:id/provenance` finds or creates
//! for an author's affiliation is the claim's: a group claim's organization is
//! the owning group's own node (migration 405, backlog 34864fb5), a public
//! claim's the public one, as before. Over the full router, with both pools of
//! the `AppState` on the APPLICATION ROLE; the harness superuser only seeds
//! and reads rows back. All names are invented.

mod common;
mod viewer_fixture;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use epigraph_api::create_router;
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_crypto::did_key;
use epigraph_db::{AgentRepository, ScopedPool, SessionGucMode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;
use viewer_fixture::{as_role, database_url_for, downgraded_pool};

const ORG: &str = "Wexcombe Institute of Tidal Physics";
/// `ORG`, as the node's display name spells it.
const ORG_NODE: &str = "org:wexcombe_institute_of_tidal_physics";

async fn app_role_state(pool: &PgPool) -> AppState {
    let url = database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let raw = downgraded_pool(pool, "epigraph_app").await;
    let mut state = AppState::with_db(raw, ApiConfig::default()).with_dev_jwt_fallback();
    state.scoped = Some(scoped);
    state
}

async fn send(state: &AppState, caller: Uuid, req: (Method, &str, Body)) -> (StatusCode, Value) {
    let token =
        common::mint_token_with_agent(&["claims:read", "claims:write", "edges:write"], caller);
    let (method, uri, body) = req;
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(body)
        .expect("request");
    let resp = create_router(state.clone())
        .oneshot(req)
        .await
        .expect("response");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, body)
}

async fn get(state: &AppState, caller: Uuid, uri: &str) -> (StatusCode, Value) {
    send(state, caller, (Method::GET, uri, Body::empty())).await
}

/// The public author node a name derives, operated by `human`, so the route
/// lets `human` attach it.
async fn operated_author(pool: &PgPool, human: Uuid, name: &str) -> Uuid {
    let node: Uuid = sqlx::query_scalar(
        "INSERT INTO agents (public_key, display_name) VALUES ($1, $2) RETURNING id",
    )
    .bind(did_key::did_key_for_author(None, name).1.as_slice())
    .bind(name)
    .fetch_one(pool)
    .await
    .expect("author node");
    let link = as_role(pool, "epigraph_maintenance", |mut conn| async move {
        let r = AgentRepository::link_operator(&mut conn, node, human).await;
        (conn, r)
    })
    .await
    .expect("link");
    assert!(link.link_live, "CALIBRATION: the link is live");
    node
}

/// The route's answer to attaching `author`, affiliated with `orgs`, to `claim`.
async fn post(
    state: &AppState,
    caller: Uuid,
    claim: Uuid,
    author: &str,
    orgs: &[&str],
) -> (StatusCode, Value) {
    let body = json!({"authors": [{"name": author, "position": 0, "affiliations": orgs}]});
    let uri = format!("/api/v1/claims/{claim}/provenance");
    send(
        state,
        caller,
        (Method::POST, &uri, Body::from(body.to_string())),
    )
    .await
}

/// Attach `author`, affiliated with `org`, to `claim`: the organization's node
/// and whether the route says it created it.
async fn affiliate(
    state: &AppState,
    caller: Uuid,
    claim: Uuid,
    author: &str,
    org: &str,
) -> (Uuid, bool) {
    let (status, got) = post(state, caller, claim, author, &[org]).await;
    assert_eq!(status, StatusCode::OK, "{got}");
    let node = &got["organization_agents"][0];
    (
        node["agent_id"]
            .as_str()
            .unwrap_or_else(|| panic!("an organization node: {got}"))
            .parse()
            .expect("uuid"),
        node["created"].as_bool().expect("created"),
    )
}

/// Whether each reader surface shows `org` to `caller`: the name search
/// (`find_agent`'s code), the label list and the node by id.
async fn seen(state: &AppState, caller: Uuid, org: Uuid) -> [bool; 3] {
    let holds = |body: &Value| body.to_string().contains(&org.to_string());
    let (status, found) = get(
        state,
        caller,
        &format!("/api/v1/agents/search?name={ORG_NODE}"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{found}");
    let (status, listed) = get(state, caller, "/api/v1/agents?label=organization&limit=100").await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    let (status, _) = get(state, caller, &format!("/api/v1/agents/{org}")).await;
    [holds(&found), holds(&listed), status == StatusCode::OK]
}

/// The whole event list as `caller` reads it, as text.
async fn events(state: &AppState, caller: Uuid) -> String {
    let (status, body) = get(state, caller, "/api/v1/events?limit=1000").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body.to_string()
}

/// A PUBLIC claim by `agent` that its `group` owns: the route admits a writer
/// of the owning group, and the world group has none.
async fn public_claim_owned_by(pool: &PgPool, agent: Uuid, group: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id) \
         VALUES ($1, 'a public claim', $2, 0.8, $3, true, 'public', $4)",
    )
    .bind(id)
    .bind(id.as_bytes().repeat(2))
    .bind(agent)
    .bind(group)
    .execute(pool)
    .await
    .expect("seed claim");
    id
}

/// (visibility, owner group) of each affiliation edge onto `org`.
async fn affiliation_edges(pool: &PgPool, org: Uuid) -> Vec<(String, Uuid)> {
    sqlx::query_as(
        "SELECT visibility::text, owner_group_id FROM edges \
          WHERE target_id = $1 AND relationship = 'AFFILIATED_WITH'",
    )
    .bind(org)
    .fetch_all(pool)
    .await
    .expect("affiliation edges")
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_group_claims_organization_is_invisible_to_a_stranger(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (human, _) = viewer_fixture::seed_human_operator(&pool, "org-human").await;
    let (member, _) = viewer_fixture::seed_human_operator(&pool, "org-member").await;
    let (stranger, _) = viewer_fixture::seed_agent_with_group(&pool, "org-stranger").await;
    let team = viewer_fixture::verb_team_group(&pool, "org-team", human).await;
    viewer_fixture::verb_team_group_add(&pool, team, member, "reader").await;
    let author = operated_author(&pool, human, "Idony Farrant").await;
    let claim = viewer_fixture::seed_group_claim(&pool, human, team, "the team's claim").await;

    let (org, created) = affiliate(&state, human, claim, "Idony Farrant", ORG).await;
    assert!(created, "the first call creates the node");

    let row: (Option<Uuid>, String, Vec<String>, String) = sqlx::query_as(
        "SELECT scope_group_id, display_name, labels, key_kind::text FROM agents WHERE id = $1",
    )
    .bind(org)
    .fetch_one(&pool)
    .await
    .expect("node");
    assert_eq!(
        row,
        (
            Some(team),
            ORG_NODE.to_string(),
            vec!["organization".to_string()],
            "seed-derived".to_string()
        )
    );

    assert_eq!(seen(&state, member, org).await, [true; 3], "a member");
    let uri = format!("/api/v1/agents/search?name={ORG_NODE}");
    let (_, search) = get(&state, member, &uri).await;
    assert_eq!(
        search["results"][0]["kind"], "ingest_author",
        "the kind the public node of an organization has: {search}"
    );
    assert_eq!(seen(&state, stranger, org).await, [false; 3], "a stranger");
    let listed = events(&state, stranger).await.to_lowercase();
    assert!(
        !listed.contains(&org.to_string()) && !listed.contains("wexcombe"),
        "no event names the organization: {listed}"
    );
    let registered: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM events WHERE payload::text ILIKE '%wexcombe%' \
            OR payload::text LIKE '%' || $1::text || '%'",
    )
    .bind(org)
    .fetch_one(&pool)
    .await
    .expect("events");
    assert_eq!(registered, 0, "none is stored for any reader");

    // The affiliation itself is the group's, though its author is public.
    assert_eq!(
        affiliation_edges(&pool, org).await,
        vec![("group".to_string(), team)],
        "author {author}"
    );

    // Another claim of the group finds the node again, however it is spelled.
    let second = viewer_fixture::seed_group_claim(&pool, human, team, "a second claim").await;
    assert_eq!(
        affiliate(
            &state,
            human,
            second,
            "Idony Farrant",
            "WEXCOMBE  Institute of Tidal Physics"
        )
        .await,
        (org, false)
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn each_group_and_the_public_have_their_own_organization_node(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (human, own) = viewer_fixture::seed_human_operator(&pool, "orgs-human").await;
    let (stranger, _) = viewer_fixture::seed_agent_with_group(&pool, "orgs-stranger").await;
    let team = viewer_fixture::verb_team_group(&pool, "orgs-team", human).await;
    operated_author(&pool, human, "Idony Farrant").await;

    // The public claim first: a group claim must not take its node.
    let public = public_claim_owned_by(&pool, human, own).await;
    let (public_org, created) = affiliate(&state, human, public, "Idony Farrant", ORG).await;
    assert!(created);
    let (scope, name, key): (Option<Uuid>, String, Vec<u8>) =
        sqlx::query_as("SELECT scope_group_id, display_name, public_key FROM agents WHERE id = $1")
            .bind(public_org)
            .fetch_one(&pool)
            .await
            .expect("public node");
    assert_eq!((scope, name.as_str()), (None, ORG_NODE));
    assert_eq!(
        key,
        did_key::group_organization_key(ORG).to_vec(),
        "the public node is stored under the organization's own key"
    );
    assert_eq!(seen(&state, stranger, public_org).await, [true; 3]);
    assert!(events(&state, stranger)
        .await
        .contains(&public_org.to_string()));
    let edges = affiliation_edges(&pool, public_org).await;
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0].0, "public");

    let mut nodes = vec![public_org];
    for (group, content) in [(own, "own group's claim"), (team, "the team's claim")] {
        let claim = viewer_fixture::seed_group_claim(&pool, human, group, content).await;
        let (org, created) = affiliate(&state, human, claim, "Idony Farrant", ORG).await;
        assert!(created, "{content}: a node of its own");
        assert_eq!(
            affiliation_edges(&pool, org).await,
            vec![("group".to_string(), group)]
        );
        nodes.push(org);
    }
    nodes.sort_unstable();
    nodes.dedup();
    assert_eq!(nodes.len(), 3, "one node for the public, one per group");
    assert_eq!(
        affiliation_edges(&pool, public_org).await.len(),
        1,
        "the group claims' affiliations are not on the public node"
    );
}

/// A member through a role alone, with no membership row of its own: a writer
/// attaches, a reader reads and attaches nothing, and both lose sight of the
/// organization when the role ends.
#[sqlx::test(migrations = "../../migrations")]
async fn a_member_by_role_has_the_groups_organization_while_the_role_lasts(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (admin, _) = viewer_fixture::seed_human_operator(&pool, "org-role-admin").await;
    let (writer, _) = viewer_fixture::seed_human_operator(&pool, "org-role-writer").await;
    let (reader, _) = viewer_fixture::seed_human_operator(&pool, "org-role-reader").await;
    let team = viewer_fixture::verb_team_group(&pool, "org-role-team", admin).await;
    let mut assignments = Vec::new();
    for (role, member_role, holder) in [
        ("role:org-writer", "writer", writer),
        ("role:org-reader", "reader", reader),
    ] {
        viewer_fixture::bind_new_role_to_group(&pool, role, team, member_role, true).await;
        assignments.push(viewer_fixture::grant_role_now(&pool, role, holder).await);
        assert!(
            !viewer_fixture::has_unrevoked_row(&pool, team, holder).await,
            "CALIBRATION: {role} alone makes the member"
        );
    }
    operated_author(&pool, writer, "Idony Farrant").await;
    operated_author(&pool, reader, "Corin Ashdown").await;
    let claim = viewer_fixture::seed_group_claim(&pool, admin, team, "the team's claim").await;

    let (org, created) = affiliate(&state, writer, claim, "Idony Farrant", ORG).await;
    assert!(created);
    for member in [admin, writer, reader] {
        assert_eq!(seen(&state, member, org).await, [true; 3]);
    }

    let (status, body) = post(&state, reader, claim, "Corin Ashdown", &[ORG]).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(affiliation_edges(&pool, org).await.len(), 1);

    for assignment in assignments {
        viewer_fixture::end_role_assignment(&pool, assignment).await;
    }
    for former in [writer, reader] {
        assert_eq!(seen(&state, former, org).await, [false; 3]);
    }
}

/// Requests that create the same organizations at once all succeed, for a
/// group's claims and for public ones, however each lists and spells them.
#[sqlx::test(migrations = "../../migrations")]
async fn concurrent_requests_for_new_organizations_all_succeed(pool: PgPool) {
    const ROUNDS: usize = 8;
    const ORGS: usize = 8;
    let state = app_role_state(&pool).await;
    let (human, own) = viewer_fixture::seed_human_operator(&pool, "org-race").await;
    operated_author(&pool, human, "Idony Farrant").await;
    for group_claims in [true, false] {
        for round in 0..ROUNDS {
            let mut claims = Vec::new();
            for i in 0..3 {
                claims.push(if group_claims {
                    let content = format!("race claim {round} {i}");
                    viewer_fixture::seed_group_claim(&pool, human, own, &content).await
                } else {
                    public_claim_owned_by(&pool, human, own).await
                });
            }
            // Sorted by spelling, a capital comes first: the second list then
            // begins where the first one is half through.
            let name = |i: usize| format!("race org {group_claims} {round} {i}");
            let plain: Vec<String> = (0..ORGS).map(name).collect();
            let mixed: Vec<String> = (0..ORGS)
                .map(|i| match i {
                    i if i < ORGS / 2 => name(i),
                    i => name(i).replacen("race", "Race", 1),
                })
                .collect();
            let plain: Vec<&str> = plain.iter().map(String::as_str).collect();
            let mixed: Vec<&str> = mixed.iter().map(String::as_str).collect();
            let attach = |claim, orgs| post(&state, human, claim, "Idony Farrant", orgs);
            let (a, b, c) = tokio::join!(
                attach(claims[0], &plain[..]),
                attach(claims[1], &mixed[..]),
                attach(claims[2], &plain[..]),
            );
            for (status, body) in [a, b, c] {
                assert_eq!(status, StatusCode::OK, "round {round}: {body}");
            }
        }
    }
    let nodes: i64 =
        sqlx::query_scalar("SELECT count(*) FROM agents WHERE 'organization' = ANY(labels)")
            .fetch_one(&pool)
            .await
            .expect("nodes");
    assert_eq!(nodes, (2 * ROUNDS * ORGS) as i64, "one node a name");
}

/// Public organizations whose names differ in any letter are two nodes, each
/// under its own name, and each is found again.
#[sqlx::test(migrations = "../../migrations")]
async fn public_organizations_of_different_names_are_different_nodes(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (human, own) = viewer_fixture::seed_human_operator(&pool, "org-names-human").await;
    operated_author(&pool, human, "Idony Farrant").await;
    let claim = public_claim_owned_by(&pool, human, own).await;
    let mut nodes = Vec::new();
    for (name, stored) in [
        (
            "\u{5317}\u{4eac}\u{5927}\u{5b66}",
            "org:\u{5317}\u{4eac}\u{5927}\u{5b66}",
        ),
        (
            "\u{4eac}\u{90fd}\u{5927}\u{5b66}",
            "org:\u{4eac}\u{90fd}\u{5927}\u{5b66}",
        ),
        ("M\u{fc}ller Labs", "org:m\u{fc}ller_labs"),
        ("M\u{f6}ller Labs", "org:m\u{f6}ller_labs"),
        ("Mller Labs", "org:mller_labs"),
    ] {
        let (node, created) = affiliate(&state, human, claim, "Idony Farrant", name).await;
        assert!(created, "{name}: a node of its own");
        let second = public_claim_owned_by(&pool, human, own).await;
        assert_eq!(
            affiliate(&state, human, second, "Idony Farrant", name).await,
            (node, false),
            "{name}: found again"
        );
        let shown: String = sqlx::query_scalar("SELECT display_name FROM agents WHERE id = $1")
            .bind(node)
            .fetch_one(&pool)
            .await
            .expect("name");
        assert_eq!(shown, stored);
        nodes.push(node);
    }
    nodes.sort_unstable();
    nodes.dedup();
    assert_eq!(nodes.len(), 5);
}

/// The holder of the key derived from `org:<name>`, where such nodes used to be
/// stored, is the organization only as an identifier labelled so, of this name.
/// Nor is a row somebody registered under the organization's own key.
#[sqlx::test(migrations = "../../migrations")]
async fn a_public_organization_is_the_node_stored_for_that_name(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (human, own) = viewer_fixture::seed_human_operator(&pool, "org-held-human").await;
    operated_author(&pool, human, "Idony Farrant").await;
    // An organization of its own for each case.
    let org = &["organization"][..];
    let ror = Some("042nb2s44");
    let orcid = Some("0000-0002-1825-0097");
    for (n, (own_key, same_name, kind, labels, ror, orcid, taken)) in [
        (false, true, "seed-derived", org, None, None, true),
        (false, false, "seed-derived", org, None, None, false),
        (false, true, "ed25519", org, None, None, false),
        (false, true, "seed-derived", &["person"], None, None, false),
        (
            false,
            true,
            "seed-derived",
            &["organization", "x"],
            None,
            None,
            false,
        ),
        (false, true, "seed-derived", org, ror, None, false),
        (false, true, "seed-derived", org, None, orcid, false),
        (true, true, "ed25519", org, None, None, false),
    ]
    .into_iter()
    .enumerate()
    {
        let org_name = format!("{ORG} {n}");
        let node = format!("{ORG_NODE}_{n}");
        let key = if own_key {
            did_key::group_organization_key(&org_name)
        } else {
            did_key::keypair_from_name(&node).public_key()
        };
        let name = if same_name { &node } else { "org:another" };
        let held: Uuid = sqlx::query_scalar(
            "INSERT INTO agents (public_key, display_name, key_kind, labels, ror_id, orcid) \
             VALUES ($1, $2, $3, $4, $5, $6) RETURNING id",
        )
        .bind(key.as_slice())
        .bind(name)
        .bind(kind)
        .bind(labels)
        .bind(ror)
        .bind(orcid)
        .fetch_one(&pool)
        .await
        .expect("a holder");
        let claim = public_claim_owned_by(&pool, human, own).await;
        let (org, created) = affiliate(&state, human, claim, "Idony Farrant", &org_name).await;
        assert_eq!(
            (org == held, created),
            (taken, !taken),
            "{name} {kind} {labels:?} {ror:?} {orcid:?}"
        );
    }
}

/// An organization whose own key a row of somebody else's holds is one node all
/// the same: every later claim, and requests at one time, name the node made
/// for it first.
#[sqlx::test(migrations = "../../migrations")]
async fn an_organization_whose_key_is_held_is_one_node(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (human, own) = viewer_fixture::seed_human_operator(&pool, "org-one-human").await;
    operated_author(&pool, human, "Idony Farrant").await;
    let hold = |org_name: String| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, Uuid>(
                "INSERT INTO agents (public_key, display_name, key_kind, labels) \
                 VALUES ($1, $2, 'ed25519', ARRAY['organization']) RETURNING id",
            )
            .bind(did_key::group_organization_key(&org_name).as_slice())
            .bind(format!("holder of {org_name}"))
            .fetch_one(&pool)
            .await
            .expect("a holder")
        }
    };

    let org_name = format!("{ORG} in turn");
    let held = hold(org_name.clone()).await;
    let mut nodes = Vec::new();
    for _ in 0..4 {
        let claim = public_claim_owned_by(&pool, human, own).await;
        nodes.push(affiliate(&state, human, claim, "Idony Farrant", &org_name).await);
    }
    let first = nodes[0].0;
    assert_ne!(first, held);
    assert_eq!(
        nodes,
        [
            (first, true),
            (first, false),
            (first, false),
            (first, false)
        ]
    );
    // Another organization is not that node, whatever holds its key.
    let other = format!("{ORG} other");
    hold(other.clone()).await;
    let claim = public_claim_owned_by(&pool, human, own).await;
    let (node, created) = affiliate(&state, human, claim, "Idony Farrant", &other).await;
    assert!(created && node != first);

    for round in 0..5 {
        let org_name = format!("{ORG} at once {round}");
        hold(org_name.clone()).await;
        let mut claims = Vec::new();
        for _ in 0..3 {
            claims.push(public_claim_owned_by(&pool, human, own).await);
        }
        let (a, b, c) = tokio::join!(
            affiliate(&state, human, claims[0], "Idony Farrant", &org_name),
            affiliate(&state, human, claims[1], "Idony Farrant", &org_name),
            affiliate(&state, human, claims[2], "Idony Farrant", &org_name),
        );
        assert_eq!([b.0, c.0], [a.0, a.0], "round {round}");
        let created = [a.1, b.1, c.1].into_iter().filter(|c| *c).count();
        assert_eq!(created, 1, "round {round}");
    }
}
