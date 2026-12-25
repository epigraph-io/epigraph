//! The `edges` reads of `GET /api/v1/evidence/:id` (`edges::get_evidence`)
//! and `GET /api/v1/claims/:id/provenance` (`edges::claim_provenance`), which
//! go through `EvidenceRepository::{linked_claim_id, cited_evidence_ids}`
//! (backlog b71d217b).
//!
//! Every arm runs on two states: `app role`, both pools on the application
//! role with row security in force, and `predicate only`, a stamped pool on
//! the harness role, where the in-query predicate alone decides.
#![cfg(feature = "db")]

mod viewer_fixture;

use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use epigraph_api::errors::ApiError;
use epigraph_api::middleware::bearer::ViewerExtractor;
use epigraph_api::routes::edges::{claim_provenance, get_evidence, EvidenceAccessParams};
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::visibility::Viewer;
use epigraph_db::{EvidenceRepository, ScopedPool, SessionGucMode};
use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture::{
    database_url_for, downgraded_pool, scoped_pool, seed_agent_with_group, seed_evidence,
    seed_group_claim, seed_public_claim, seed_reasoning_trace, world_group,
};

async fn app_role_state(pool: &PgPool) -> AppState {
    let raw = downgraded_pool(pool, "epigraph_app").await;
    let privileged: bool = sqlx::query_scalar(
        "SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user",
    )
    .fetch_one(&raw)
    .await
    .expect("role");
    assert!(
        !privileged,
        "the application role must be under row security"
    );
    let url = database_url_for(pool).await;
    let mut state = AppState::with_db(raw, ApiConfig::default());
    state.scoped = Some(
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool"),
    );
    state
}

async fn states(pool: &PgPool) -> [(&'static str, AppState); 2] {
    let mut predicate_only = AppState::with_db(
        downgraded_pool(pool, "epigraph_app").await,
        ApiConfig::default(),
    );
    predicate_only.scoped = Some(scoped_pool(pool).await);
    [
        ("app role", app_role_state(pool).await),
        ("predicate only", predicate_only),
    ]
}

/// An edge with the given tenancy, set after the insert: the insert trigger
/// stamps the meet of the endpoints.
async fn edge(
    pool: &PgPool,
    (source, source_type): (Uuid, &str),
    (target, target_type): (Uuid, &str),
    relationship: &str,
    (visibility, owner): (&str, Uuid),
) -> Uuid {
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, $2, $3, $4, $5) RETURNING id",
    )
    .bind(source)
    .bind(source_type)
    .bind(target)
    .bind(target_type)
    .bind(relationship)
    .fetch_one(pool)
    .await
    .expect("seed edge");
    sqlx::query(
        "UPDATE edges SET visibility = $2, owner_group_id = $3, co_owner_group_id = NULL \
         WHERE id = $1",
    )
    .bind(id)
    .bind(visibility)
    .bind(owner)
    .execute(pool)
    .await
    .expect("set edge tenancy");
    id
}

async fn viewer(pool: &PgPool, agent: Uuid) -> ViewerExtractor {
    ViewerExtractor(Viewer::resolve(pool, agent).await.expect("resolve"))
}

/// `claim_id` of the evidence response `agent` gets.
async fn claim_id_for(
    pool: &PgPool,
    state: &AppState,
    agent: Uuid,
    evidence: Uuid,
) -> Result<Option<Uuid>, ApiError> {
    get_evidence(
        State(state.clone()),
        Path(evidence),
        Query(EvidenceAccessParams { agent_id: None }),
        viewer(pool, agent).await,
    )
    .await
    .map(|r| r.0.claim_id)
}

/// The whole provenance response `agent` gets: status, headers and body, with
/// `ids` replaced by their position.
async fn provenance(
    pool: &PgPool,
    state: &AppState,
    agent: Uuid,
    claim: Uuid,
    ids: &[Uuid],
) -> (u16, String, String) {
    let response = claim_provenance(
        State(state.clone()),
        Path(claim),
        Query(EvidenceAccessParams { agent_id: None }),
        viewer(pool, agent).await,
    )
    .await
    .into_response();
    let status = response.status().as_u16();
    let headers = format!("{:?}", response.headers());
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("body");
    let mut body = String::from_utf8(bytes.to_vec()).expect("utf-8");
    for (i, id) in ids.iter().enumerate() {
        body = body.replace(&id.to_string(), &format!("<{i}>"));
    }
    (status, headers, body)
}

/// Either stored direction names the claim.
#[sqlx::test(migrations = "../../migrations")]
async fn evidence_names_its_claim_in_either_stored_direction(pool: PgPool) {
    let (agent, _) = seed_agent_with_group(&pool, "ev-dir").await;
    let world = ("public", world_group(&pool).await);
    let new = seed_public_claim(&pool, agent, "canonical direction").await;
    let old = seed_public_claim(&pool, agent, "older direction").await;
    let bare = seed_public_claim(&pool, agent, "no edge").await;
    let ev_new = seed_evidence(&pool, new, "document").await;
    let ev_old = seed_evidence(&pool, old, "document").await;
    let ev_bare = seed_evidence(&pool, bare, "document").await;
    edge(
        &pool,
        (ev_new, "evidence"),
        (new, "claim"),
        "supports",
        world,
    )
    .await;
    edge(
        &pool,
        (old, "claim"),
        (ev_old, "evidence"),
        "DERIVED_FROM",
        world,
    )
    .await;

    for (label, state) in states(&pool).await {
        for (evidence, want) in [(ev_new, Some(new)), (ev_old, Some(old)), (ev_bare, None)] {
            let got = claim_id_for(&pool, &state, agent, evidence).await;
            assert_eq!(got.expect("served"), want, "{label}");
        }
    }
}

/// Several links are ranked, one rule at a time: in force, then
/// the claim the row is filed on, then the canonical direction, then age.
/// Each case stores the edge that must lose first.
#[sqlx::test(migrations = "../../migrations")]
async fn evidence_with_several_links_names_one_claim_by_a_fixed_order(pool: PgPool) {
    let (agent, _) = seed_agent_with_group(&pool, "ev-order").await;
    let world = ("public", world_group(&pool).await);
    let claim = |text: &'static str| seed_public_claim(&pool, agent, text);
    let retire = |id: Uuid| {
        sqlx::query("UPDATE edges SET valid_to = now() - interval '1 hour' WHERE id = $1")
            .bind(id)
            .execute(&pool)
    };
    let mut cases = Vec::new();

    // The filed claim, by the older direction, over a canonical link elsewhere.
    let (filed, other) = (claim("filed 1").await, claim("other 1").await);
    let ev = seed_evidence(&pool, filed, "document").await;
    edge(&pool, (ev, "evidence"), (other, "claim"), "supports", world).await;
    edge(
        &pool,
        (other, "claim"),
        (ev, "evidence"),
        "DERIVED_FROM",
        world,
    )
    .await;
    edge(
        &pool,
        (filed, "claim"),
        (ev, "evidence"),
        "DERIVED_FROM",
        world,
    )
    .await;
    cases.push(("filed claim", ev, filed));

    // A link in force over a retired one to the filed claim.
    let (filed, other) = (claim("filed 2").await, claim("other 2").await);
    let ev = seed_evidence(&pool, filed, "document").await;
    let retired = edge(&pool, (ev, "evidence"), (filed, "claim"), "supports", world).await;
    retire(retired).await.expect("retire");
    edge(&pool, (ev, "evidence"), (other, "claim"), "supports", world).await;
    cases.push(("in force", ev, other));

    // Neither is the filed claim: the canonical direction.
    let (filed, old, new) = (
        claim("filed 3").await,
        claim("old 3").await,
        claim("new 3").await,
    );
    let ev = seed_evidence(&pool, filed, "document").await;
    edge(
        &pool,
        (old, "claim"),
        (ev, "evidence"),
        "DERIVED_FROM",
        world,
    )
    .await;
    edge(&pool, (ev, "evidence"), (new, "claim"), "supports", world).await;
    cases.push(("canonical direction", ev, new));

    // Same direction: the older edge, here the one stored second.
    let (filed, late, early) = (
        claim("filed 4").await,
        claim("late 4").await,
        claim("early 4").await,
    );
    let ev = seed_evidence(&pool, filed, "document").await;
    edge(&pool, (ev, "evidence"), (late, "claim"), "supports", world).await;
    let id = edge(&pool, (ev, "evidence"), (early, "claim"), "supports", world).await;
    sqlx::query("UPDATE edges SET created_at = now() - interval '1 day' WHERE id = $1")
        .bind(id)
        .execute(&pool)
        .await
        .expect("age");
    cases.push(("oldest", ev, early));

    for (label, state) in states(&pool).await {
        for &(rule, evidence, want) in &cases {
            let got = claim_id_for(&pool, &state, agent, evidence).await;
            assert_eq!(got.expect("served"), Some(want), "{label}: {rule}");
        }
    }
}

/// The claim is named through an edge and a claim the reader reads.
#[sqlx::test(migrations = "../../migrations")]
async fn evidence_names_a_claim_only_through_a_readable_link(pool: PgPool) {
    let (reader, _) = seed_agent_with_group(&pool, "ev-reader").await;
    let (member, group) = seed_agent_with_group(&pool, "ev-member").await;
    let world = ("public", world_group(&pool).await);
    let filed = seed_public_claim(&pool, member, "public claim, group edge").await;
    let by_edge = seed_evidence(&pool, filed, "document").await;
    edge(
        &pool,
        (by_edge, "evidence"),
        (filed, "claim"),
        "supports",
        ("group", group),
    )
    .await;
    let host = seed_public_claim(&pool, member, "public host").await;
    let by_claim = seed_evidence(&pool, host, "document").await;
    let grouped = seed_group_claim(&pool, member, group, "group claim").await;
    edge(
        &pool,
        (by_claim, "evidence"),
        (grouped, "claim"),
        "supports",
        world,
    )
    .await;

    for (label, state) in states(&pool).await {
        for (evidence, claim) in [(by_edge, filed), (by_claim, grouped)] {
            let mine = claim_id_for(&pool, &state, member, evidence).await;
            assert_eq!(mine.expect("served"), Some(claim), "{label}: member");
            let theirs = claim_id_for(&pool, &state, reader, evidence).await;
            assert_eq!(theirs.expect("served"), None, "{label}: reader");
        }
    }
}

/// `linked_claim_id` applies the evidence predicate itself, without relying on
/// its caller to have read the evidence first.
#[sqlx::test(migrations = "../../migrations")]
async fn linked_claim_id_reads_the_evidence_as_the_viewer(pool: PgPool) {
    let (reader, _) = seed_agent_with_group(&pool, "ev-row-reader").await;
    let (member, group) = seed_agent_with_group(&pool, "ev-row-member").await;
    let world = ("public", world_group(&pool).await);
    let host = seed_group_claim(&pool, member, group, "group host").await;
    let evidence = seed_evidence(&pool, host, "document").await;
    let linked = seed_public_claim(&pool, member, "public claim").await;
    edge(
        &pool,
        (evidence, "evidence"),
        (linked, "claim"),
        "supports",
        world,
    )
    .await;

    for (label, state) in states(&pool).await {
        for (agent, want) in [(member, Some(linked)), (reader, None)] {
            let viewer = Viewer::resolve(&pool, agent).await.expect("resolve");
            let mut read = state.read_as(&viewer).await.expect("stamped read");
            let got = EvidenceRepository::linked_claim_id(&mut *read, &viewer, evidence).await;
            assert_eq!(got.expect("read"), want, "{label}");
        }
    }
}

/// A failed edge read is an error, not a response without a claim.
#[sqlx::test(migrations = "../../migrations")]
async fn evidence_returns_a_failed_edge_read_as_an_error(pool: PgPool) {
    let (agent, _) = seed_agent_with_group(&pool, "ev-err").await;
    let claim = seed_public_claim(&pool, agent, "claim").await;
    let evidence = seed_evidence(&pool, claim, "document").await;
    let state = app_role_state(&pool).await;
    let before = claim_id_for(&pool, &state, agent, evidence).await;
    assert_eq!(before.expect("served"), None);

    sqlx::query("REVOKE SELECT ON edges FROM epigraph_app")
        .execute(&pool)
        .await
        .expect("revoke");
    let after = claim_id_for(&pool, &state, agent, evidence).await;
    assert!(
        matches!(after, Err(ApiError::InternalError { .. })),
        "{after:?}"
    );
}

/// `claim_provenance` reads its evidence edges through the shared predicate
/// and returns one shape.
#[sqlx::test(migrations = "../../migrations")]
async fn claim_provenance_returns_one_shape(pool: PgPool) {
    let (reader, _) = seed_agent_with_group(&pool, "pv-reader").await;
    let (member, group) = seed_agent_with_group(&pool, "pv-member").await;
    let world = ("public", world_group(&pool).await);
    let host = seed_group_claim(&pool, member, group, "host").await;
    let evidence = seed_evidence(&pool, host, "document").await;
    let open_host = seed_public_claim(&pool, member, "open host").await;
    let open = seed_evidence(&pool, open_host, "document").await;
    // One label for every subject: they differ after its 57 characters.
    let text = |n: &str| format!("{} {n}", "a claim with one label ".repeat(3));

    for traced in [true, false] {
        let mut subjects = Vec::new();
        for link in [
            None,
            Some((evidence, world)),
            Some((evidence, ("group", group))),
            Some((open, ("group", group))),
        ] {
            let claim = seed_public_claim(&pool, member, &text(&Uuid::new_v4().to_string())).await;
            let trace = if traced {
                seed_reasoning_trace(&pool, claim, "deductive").await
            } else {
                Uuid::nil()
            };
            if let Some((evidence, tenancy)) = link {
                let (from, to) = ((claim, "claim"), (evidence, "evidence"));
                edge(&pool, from, to, "DERIVED_FROM", tenancy).await;
            }
            subjects.push((claim, trace, link.map(|l| l.0)));
        }
        for (label, state) in states(&pool).await {
            let mut responses = Vec::new();
            for &(claim, trace, cited) in &subjects {
                let ids = [claim, trace, cited.unwrap_or_default()];
                responses.push(provenance(&pool, &state, reader, claim, &ids).await);

                let (_, _, body) = provenance(&pool, &state, member, claim, &ids).await;
                assert_eq!(body.contains("<2>"), cited.is_some(), "{label}: {body}");
            }
            assert_eq!(responses[0].0, 200, "{label}");
            assert_eq!(responses[0].2.contains("<1>"), traced, "{label}");
            for response in &responses[1..] {
                assert_eq!(response, &responses[0], "{label}, traced: {traced}");
            }
        }
    }
}
