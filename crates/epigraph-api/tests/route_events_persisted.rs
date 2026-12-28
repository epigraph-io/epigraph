#![cfg(feature = "db")]
//! Backlog 8fcc36a0: the events the REST frame, evidence and community
//! handlers emit are PERSISTED to the `events` table, the log
//! `GET /api/v1/events` and MCP `list_events` read.
//!
//! They used to be pushed to a second, in-process store (`OnceLock` +
//! uncapped `Vec`): lost on every restart, invisible to MCP, and growing for
//! the life of the process. The assertions read the table directly, not
//! `GET /api/v1/events`, whose old merge of that process-global store would
//! have answered the same with or without the fix.
//!
//! The handlers run on the `#[sqlx::test]` superuser pools (where the events
//! land is under test, not row security).

mod viewer_fixture;

use axum::extract::{Path, State};
use axum::Json;
use epigraph_api::middleware::bearer::{
    AuthContext, RequireScopeEvidenceWrite, RequireScopeGroupsWrite, RequireScopeWrite,
    ViewerExtractor,
};
use epigraph_api::routes::belief::{create_frame, submit_evidence};
use epigraph_api::routes::community::create_community;
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::visibility::Viewer;
use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture::{scoped_pool, seed_agent_with_group, seed_public_claim};

async fn state(pool: &PgPool) -> AppState {
    let mut state = AppState::with_db(pool.clone(), ApiConfig::default());
    state.scoped = Some(scoped_pool(pool).await);
    state
}

fn auth(principal: Uuid, scope: &str) -> AuthContext {
    AuthContext {
        client_id: principal,
        agent_id: Some(principal),
        owner_id: Some(principal),
        client_type: epigraph_api::middleware::ClientType::Service,
        scopes: vec![scope.to_string()],
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    }
}

/// `(actor_id, payload)` of every persisted `event_type` row whose payload
/// `key` is `id`, oldest first.
async fn persisted(
    pool: &PgPool,
    event_type: &str,
    key: &str,
    id: Uuid,
) -> Vec<(Option<Uuid>, serde_json::Value)> {
    sqlx::query_as(
        "SELECT actor_id, payload FROM events \
          WHERE event_type = $1 AND payload->>$2 = $3 \
          ORDER BY graph_version",
    )
    .bind(event_type)
    .bind(key)
    .bind(id.to_string())
    .fetch_all(pool)
    .await
    .unwrap_or_else(|e| panic!("read persisted {event_type} events: {e}"))
}

async fn new_frame(state: &AppState, caller: Uuid, name: &str) -> Uuid {
    let request = serde_json::from_value(serde_json::json!({
        "name": name,
        "hypotheses": ["h0", "h1"],
    }))
    .expect("frame request");
    let (_, Json(frame)) = create_frame(
        RequireScopeWrite(auth(caller, "claims:write")),
        ViewerExtractor(
            Viewer::resolve(&state.db_pool, caller)
                .await
                .expect("resolve caller"),
        ),
        State(state.clone()),
        Json(request),
    )
    .await
    .unwrap_or_else(|e| panic!("create_frame failed: {e:?}"));
    frame.id
}

#[sqlx::test(migrations = "../../migrations")]
async fn create_frame_persists_frame_created(pool: PgPool) {
    let state = state(&pool).await;
    let (caller, _) = seed_agent_with_group(&pool, "evt-frame-caller").await;
    let frame = new_frame(&state, caller, "evt_persisted_frame").await;
    drop(state);

    let rows = persisted(&pool, "frame.created", "frame_id", frame).await;
    assert_eq!(
        rows,
        vec![(
            None,
            serde_json::json!({
                "frame_id": frame,
                "name": "evt_persisted_frame",
                "hypothesis_count": 2,
            })
        )],
        "exactly one persisted frame.created"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn submit_evidence_persists_evidence_submitted(pool: PgPool) {
    let state = state(&pool).await;
    let (caller, _) = seed_agent_with_group(&pool, "evt-evidence-caller").await;
    let (author, _) = seed_agent_with_group(&pool, "evt-evidence-author").await;
    let claim = seed_public_claim(&pool, author, "evt persisted: evidence target").await;
    let frame = new_frame(&state, caller, "evt_persisted_evidence_frame").await;

    let request = serde_json::from_value(serde_json::json!({
        "claim_id": claim,
        "agent_id": caller,
        "reliability": 1.0,
        "masses": {"0": 0.6, "0,1": 0.4},
    }))
    .expect("evidence request");
    let viewer = Viewer::resolve(&pool, caller)
        .await
        .expect("resolve caller");
    let (_, Json(resp)) = submit_evidence(
        RequireScopeEvidenceWrite(auth(caller, "evidence:write")),
        ViewerExtractor(viewer),
        State(state.clone()),
        Path(frame),
        Json(request),
    )
    .await
    .unwrap_or_else(|e| panic!("submit_evidence failed: {e:?}"));
    drop(state);

    let rows = persisted(
        &pool,
        "evidence.submitted",
        "mass_function_id",
        resp.mass_function_id,
    )
    .await;
    assert_eq!(rows.len(), 1, "exactly one persisted evidence.submitted");
    let (actor, payload) = &rows[0];
    assert_eq!(*actor, Some(caller), "attributed to the submitting agent");
    assert_eq!(payload["claim_id"], serde_json::json!(claim));
    assert_eq!(payload["frame_id"], serde_json::json!(frame));
}

#[sqlx::test(migrations = "../../migrations")]
async fn create_community_persists_community_formed(pool: PgPool) {
    let state = state(&pool).await;
    let (caller, _) = seed_agent_with_group(&pool, "evt-community-caller").await;
    let viewer = Viewer::resolve(&pool, caller)
        .await
        .expect("resolve caller");
    let request = serde_json::from_value(serde_json::json!({
        "name": "evt persisted community",
    }))
    .expect("community request");
    let (_, Json(community)) = create_community(
        RequireScopeGroupsWrite(auth(caller, "groups:write")),
        ViewerExtractor(viewer),
        State(state.clone()),
        Json(request),
    )
    .await
    .unwrap_or_else(|e| panic!("create_community failed: {e:?}"));
    drop(state);

    let rows = persisted(&pool, "community.formed", "community_id", community.id).await;
    assert_eq!(rows.len(), 1, "exactly one persisted community.formed");
    assert_eq!(rows[0].1["name"], "evt persisted community");
}

/// Backlog c8f3f96a: `contradiction.predicted` follows the direction of the
/// mass that is stored. It used to model every submission as support as strong
/// as its `reliability`, so evidence agreeing with a refutation was reported
/// as contradicting it, and evidence refuting a supported claim was not
/// reported at all.
#[sqlx::test(migrations = "../../migrations")]
async fn contradiction_predicted_follows_the_direction_of_the_mass(pool: PgPool) {
    struct Case {
        name: &'static str,
        existing_edge: &'static str,
        /// The claim's `claim_frames.hypothesis_index`; `None` = no link yet.
        linked_at: Option<i32>,
        reliability: f64,
        masses: serde_json::Value,
        predicted: bool,
        /// The existing edge's `candidate_state`.
        edge_state: &'static str,
    }
    let case = |name, existing_edge, linked_at, reliability, masses, predicted| Case {
        name,
        existing_edge,
        linked_at,
        reliability,
        masses,
        predicted,
        edge_state: "committed",
    };
    let refuting = serde_json::json!({"1": 0.9, "0,1": 0.1});
    let supporting = serde_json::json!({"0": 0.9, "0,1": 0.1});
    let not_h0 = serde_json::json!({"~0": 0.9, "0,1": 0.1});
    let near_vacuous = serde_json::json!({"0": 0.05, "0,1": 0.95});
    let cases = [
        case(
            "agreeing refutation",
            "refutes",
            None,
            1.0,
            refuting.clone(),
            false,
        ),
        case(
            "refuting a supported claim",
            "supports",
            None,
            1.0,
            refuting.clone(),
            true,
        ),
        case(
            "upper-case edge",
            "SUPPORTS",
            None,
            1.0,
            refuting.clone(),
            true,
        ),
        case("complement refutation", "supports", None, 1.0, not_h0, true),
        case(
            "agreeing support",
            "supports",
            None,
            1.0,
            supporting.clone(),
            false,
        ),
        case(
            "supporting a refuted claim",
            "refutes",
            None,
            1.0,
            supporting.clone(),
            true,
        ),
        case(
            "near-vacuous mass",
            "refutes",
            None,
            1.0,
            near_vacuous,
            false,
        ),
        // 0.9 * 0.3 = 0.27 is stored: the discount is in the strength.
        case(
            "discounted away",
            "refutes",
            None,
            0.3,
            supporting.clone(),
            false,
        ),
        // The claim asserts hypothesis 1, so mass on "1" supports it.
        case(
            "linked at 1, support",
            "supports",
            Some(1),
            1.0,
            refuting,
            false,
        ),
        case(
            "linked at 1, refutation",
            "supports",
            Some(1),
            1.0,
            supporting,
            true,
        ),
        // Not committed, so there is nothing to contradict (migration 417).
        Case {
            edge_state: "candidate",
            ..case(
                "refuting under a waiting support",
                "supports",
                None,
                1.0,
                serde_json::json!({"1": 0.9, "0,1": 0.1}),
                false,
            )
        },
    ];

    let state = state(&pool).await;
    let (caller, _) = seed_agent_with_group(&pool, "evt-predict-caller").await;
    let (author, _) = seed_agent_with_group(&pool, "evt-predict-author").await;
    let frame = new_frame(&state, caller, "evt_predict_frame").await;
    for c in cases {
        let target = seed_public_claim(&pool, author, &format!("target: {}", c.name)).await;
        let other = seed_public_claim(&pool, author, &format!("other: {}", c.name)).await;
        sqlx::query(
            "INSERT INTO edges (id, source_id, source_type, target_id, target_type, \
                                relationship, properties, candidate_state) \
             VALUES (gen_random_uuid(), $1, 'claim', $2, 'claim', $3, '{\"strength\": 0.8}', \
                     $4::epigraph_candidate_state)",
        )
        .bind(other)
        .bind(target)
        .bind(c.existing_edge)
        .bind(c.edge_state)
        .execute(&pool)
        .await
        .expect("existing edge");
        if let Some(index) = c.linked_at {
            sqlx::query(
                "INSERT INTO claim_frames (claim_id, frame_id, hypothesis_index) \
                 VALUES ($1, $2, $3)",
            )
            .bind(target)
            .bind(frame)
            .bind(index)
            .execute(&pool)
            .await
            .expect("claim_frames link");
        }

        let request = serde_json::from_value(serde_json::json!({
            "claim_id": target,
            "agent_id": caller,
            "reliability": c.reliability,
            "masses": c.masses,
        }))
        .expect("evidence request");
        let viewer = Viewer::resolve(&pool, caller)
            .await
            .expect("resolve caller");
        let _ = submit_evidence(
            RequireScopeEvidenceWrite(auth(caller, "evidence:write")),
            ViewerExtractor(viewer),
            State(state.clone()),
            Path(frame),
            Json(request),
        )
        .await
        .unwrap_or_else(|e| panic!("{}: submit_evidence failed: {e:?}", c.name));

        let events = persisted(&pool, "contradiction.predicted", "claim_id", target).await;
        assert_eq!(
            events.len(),
            usize::from(c.predicted),
            "{}: {events:?}",
            c.name
        );
        if let Some((_, payload)) = events.first() {
            let parties = payload["contradicting_claims"].as_array().expect("parties");
            assert!(
                parties.contains(&serde_json::json!(other)),
                "{}: names the claim it contradicts; got {payload}",
                c.name
            );
        }
    }
}

/// The prediction names claims that still speak to the target: a retired edge
/// contradicts nothing, one whose `valid_to` is still ahead does.
#[sqlx::test(migrations = "../../migrations")]
async fn contradiction_predicted_ignores_a_retired_edge(pool: PgPool) {
    let state = state(&pool).await;
    let (caller, _) = seed_agent_with_group(&pool, "evt-retired-caller").await;
    let (author, _) = seed_agent_with_group(&pool, "evt-retired-author").await;
    let frame = new_frame(&state, caller, "evt_retired_frame").await;
    for (name, offset, predicted) in [
        ("live", None, true),
        ("scheduled", Some("1 hour"), true),
        ("retired", Some("-1 second"), false),
    ] {
        let target = seed_public_claim(&pool, author, &format!("target: {name}")).await;
        let other = seed_public_claim(&pool, author, &format!("other: {name}")).await;
        sqlx::query(
            "INSERT INTO edges (id, source_id, source_type, target_id, target_type, \
                                relationship, properties, valid_to) \
             VALUES (gen_random_uuid(), $1, 'claim', $2, 'claim', 'supports', \
                     '{\"strength\": 0.8}', now() + $3::interval)",
        )
        .bind(other)
        .bind(target)
        .bind(offset)
        .execute(&pool)
        .await
        .expect("existing edge");
        let request = serde_json::from_value(serde_json::json!({
            "claim_id": target,
            "agent_id": caller,
            "reliability": 1.0,
            "masses": {"1": 0.9, "0,1": 0.1},
        }))
        .expect("evidence request");
        let viewer = Viewer::resolve(&pool, caller)
            .await
            .expect("resolve caller");
        let _ = submit_evidence(
            RequireScopeEvidenceWrite(auth(caller, "evidence:write")),
            ViewerExtractor(viewer),
            State(state.clone()),
            Path(frame),
            Json(request),
        )
        .await
        .unwrap_or_else(|e| panic!("{name}: submit_evidence failed: {e:?}"));
        let events = persisted(&pool, "contradiction.predicted", "claim_id", target).await;
        assert_eq!(events.len(), usize::from(predicted), "{name}: {events:?}");
    }
}
