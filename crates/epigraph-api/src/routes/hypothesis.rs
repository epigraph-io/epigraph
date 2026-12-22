//! Hypothesis lifecycle endpoints.
//!
//! - POST /api/v1/hypothesis — Create hypothesis claim with VOI
//! - GET  /api/v1/hypothesis/:id/status — Belief, evidence chains, promotion readiness
//! - POST /api/v1/hypothesis/:id/promote — Promote to research_validity
//!
//! # Tenancy: one raw-pool site remains, in `create_hypothesis`
//!
//! It is the lookup of the caller's personal group (the tenancy declaration),
//! which mints the group when it is missing; the neighborhood read moved onto
//! the claim's stamped transaction (backlog 2e64b8a2).
//!
//! Conversion shard 6 converted the six sites of `hypothesis_status`;
//! backlog b9c4e809 then moved `promote_hypothesis` off the raw pool (below).
//! Shard 6: `hypothesis_status` is the only wholly-convertible
//! handler here and it is the shard's densest: all six of its sites — two
//! viewer-spliced repo reads, one viewer-less repo read, one viewer-spliced
//! count and two inline `sqlx` statements — now run on one viewer-stamped
//! connection from [`AppState::read_as`]. A promotion verdict assembled from six
//! separate checkouts is a verdict assembled under six independent tenancy
//! stamps; this makes it one stamp. It does not make it one snapshot — see the
//! comment at the acquire.
//!
//! **One of those six WIDENS what the caller sees rather than narrowing it**, and
//! the handler comments say which and why rather than letting the diff read as
//! uniformly restrictive. The `frames` lookup is the site; the same shape is
//! already on record as `F-SHARD4-A5`.
//!
//! NOT converted by that shard: `create_hypothesis` and `promote_hypothesis`
//! both WRITE, so [`AppState::read_as`] — which is read-only, and whose
//! `ScopedRead` is rolled back on drop under `SessionGucMode::Transaction` — is
//! the wrong instrument. `viewer_route_table_lint.rs::ROUTE_LAYER_WRITES` still
//! carries `("hypothesis.rs", 2)` for them. `create_hypothesis` writes on
//! [`AppState::begin_claim_write`]; `promote_hypothesis` runs its frame reads,
//! its source-BBA read and every write on ONE transaction from
//! [`AppState::write_as`] (backlog b9c4e809), and answers 404 / 403 / 409 from
//! `ClaimRepository::promotion_standing_of` read on that transaction.
//!
//! [`AppState::read_as`]: crate::AppState::read_as
//! [`AppState::write_as`]: crate::AppState::write_as
//! [`AppState::begin_claim_write`]: crate::AppState::begin_claim_write

#[cfg(feature = "db")]
use axum::{
    extract::{Path, State},
    Json,
};
#[cfg(feature = "db")]
use serde::Deserialize;
#[cfg(feature = "db")]
use uuid::Uuid;

#[cfg(feature = "db")]
use crate::errors::ApiError;
use crate::middleware::bearer::ViewerExtractor;
#[cfg(feature = "db")]
use crate::state::AppState;

#[cfg(feature = "db")]
#[derive(Debug, Deserialize)]
pub struct CreateHypothesisRequest {
    pub statement: String,
    pub research_question: Option<String>,
    pub search_radius: Option<f64>,
    pub agent_id: Uuid,
}

/// POST /api/v1/hypothesis — Create a hypothesis claim with VOI assessment.
#[cfg(feature = "db")]
pub async fn create_hypothesis(
    // `claims:write`, checked before the body is parsed (backlog f00d75ab).
    _scope: crate::middleware::bearer::RequireScopeWrite,
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Json(request): Json<CreateHypothesisRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // ONE EXTRACTOR, NOT TWO, AND IT IS THE VIEWER.
    //
    // The first revision of this change took `RequirePrincipal`, arguing that
    // "the derivation needs a principal id, not a visibility predicate". That
    // is inverted for this handler: step 4 below is a corpus-wide read whose
    // aggregates go into the response, so it needs the predicate too — and
    // `RequirePrincipal` would have guaranteed no lint ever noticed, because
    // the registers key on which extractor a handler holds. `ViewerExtractor`
    // supplies BOTH: `viewer.principal()` is the same uuid, and the viewer is
    // spent on the neighborhood read rather than left unspent.
    //
    // Identical 401 posture either way — both extractors refuse a missing
    // `AuthContext` and a token whose `agent_id` is `None`, in that order.
    //
    // `None` here is a bypass viewer, which `ViewerExtractor` never produces;
    // it is refused rather than defaulted, because the alternative is deriving
    // a row's owner from nothing.
    let principal = viewer.principal().ok_or_else(|| ApiError::Unauthorized {
        reason: "a hypothesis must be owned by a principal".into(),
    })?;
    let search_radius = request.search_radius.unwrap_or(0.3);

    // 1. Embed the hypothesis
    let embedder = state.embedding_service().ok_or(ApiError::InternalError {
        message: "Embedding service not configured".into(),
    })?;
    let embedding =
        embedder
            .generate(&request.statement)
            .await
            .map_err(|e| ApiError::InternalError {
                message: format!("Failed to embed hypothesis: {e}"),
            })?;

    // 2. Create claim with hypothesis labels and properties
    //
    // Tenancy declaration. This statement binds no parent, so migration 074 has
    // nothing to inherit from and the write must name both columns.
    //
    // THE OWNER COMES FROM THE AUTHENTICATED PRINCIPAL, not from the body.
    // `routes/claims.rs::create_claim` made this move already and this handler
    // could not, for a stated reason that no longer holds: it had no principal
    // at all. `ViewerExtractor` supplies one, so the divergence closes. The
    // argument is the same one recorded there: `owner_group_id` decides whose
    // group a later privatization acts on, and deriving it from an
    // unauthenticated body field lets a caller place rows into a group it is
    // not a member of.
    //
    // AUTHORSHIP IS A SEPARATE QUESTION AND IS STILL OPEN. `claims.agent_id`
    // continues to come from the body; nothing here checks that the caller may
    // author as it, and this handler deliberately does not invent that check --
    // see `routes/claims.rs::create_claim`, which documents the same decoupling
    // and the in-repo consumer that constrains any answer. Tracked as
    // `D-PR16-claim-authorship-is-not-a-credential` in
    // `docs/tenancy/progress.json`, with an owner.
    //
    // THE CLAIM IS WRITTEN ON A TRANSACTION STAMPED WITH THE VIEWER, so that
    // migration 122's claims trigger binds the authenticated caller whenever
    // the body's `agent_id` names someone else (the caller must be bound, and
    // may name only an author of its own human). The frame bind and the prior
    // (step 3) go on the SAME transaction: `claim_frames` and `mass_functions`
    // admit a row only for an owner group in the session's writable set, so on
    // the unstamped pool, after the claim had committed, they were refused by
    // row security (a 500 after commit, and a retry duplicated the claim).
    let content_hash = epigraph_crypto::ContentHasher::hash(request.statement.as_bytes());
    let decl =
        epigraph_db::ClaimRepository::default_decl_for_author_pool(&state.db_pool, principal)
            .await?;
    let mut tx = state
        .begin_claim_write(&viewer, "create_hypothesis")
        .await?;
    let claim_id: (Uuid,) = sqlx::query_as(
        r#"
        INSERT INTO claims (content, content_hash, agent_id, truth_value, labels, properties, embedding, visibility, owner_group_id)
        VALUES ($1, $2, $3, 0.5, ARRAY['hypothesis'], $4, $5::vector, $6, $7)
        RETURNING id
        "#,
    )
    .bind(&request.statement)
    .bind(content_hash.as_slice())
    .bind(request.agent_id)
    .bind(serde_json::json!({
        "hypothesis_status": "active",
        "research_question": request.research_question,
        "search_radius": search_radius,
    }))
    // Stored only from the provider that owns `claims.embedding` (backlog
    // 211bd623). The vector itself is still used below to rank the
    // neighbourhood, a query any provider may serve; for a mock or Jina
    // fallback the claim is written with no vector, as every other write path
    // leaves it.
    .bind(
        state
            .may_store_embeddings()
            .then(|| epigraph_db::pgvector_literal(&embedding)),
    )
    .bind(decl.visibility_bind())
    .bind(decl.owner_group_bind())
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| {
        let e = epigraph_db::DbError::from(e);
        if e.is_write_authority_refusal() {
            ApiError::from(e)
        } else {
            ApiError::InternalError {
                message: format!("Failed to create hypothesis claim: {e}"),
            }
        }
    })?;

    // 3. Add to hypothesis_assessment frame, and submit a vacuous mass
    //    function as the prior (m(Theta) = 1.0), on the claim's transaction.
    let frame_id: (Uuid,) =
        sqlx::query_as("SELECT id FROM frames WHERE name = 'hypothesis_assessment'")
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| ApiError::InternalError {
                message: format!("hypothesis_assessment frame not found: {e}"),
            })?;

    sqlx::query(
        "INSERT INTO claim_frames (claim_id, frame_id, hypothesis_index) VALUES ($1, $2, 0)",
    )
    .bind(claim_id.0)
    .bind(frame_id.0)
    .execute(&mut *tx)
    .await
    .map_err(|e| ApiError::InternalError {
        message: format!("Failed to bind claim to frame: {e}"),
    })?;

    let vacuous_masses = serde_json::json!({"0,1": 1.0});
    epigraph_db::MassFunctionRepository::store_with_perspective(
        &mut *tx,
        claim_id.0,
        frame_id.0,
        Some(request.agent_id),
        None,
        &vacuous_masses,
        None,
        Some("prior"),
        None,
        None,
        "unknown", // vacuous prior; no evidence yet (issue #197)
        None,      // vacuous prior — no evidence row (issue #197 Phase 3)
    )
    .await
    .map_err(|e| ApiError::InternalError {
        message: format!("Failed to store prior mass function: {e}"),
    })?;

    // 4. Compute VOI from neighborhood — only grounded claims count.
    //    A grounded claim has at least one non-claim provenance chain
    //    (paper, evidence, or analysis source). Claim-to-claim propagation
    //    alone is not grounded evidence and is excluded from the neighborhood.
    //
    //    READ THROUGH THE VIEWER. This was an inline, pool-level `SELECT ...
    //    FROM claims c` in the route layer, and every number in the `voi`
    //    object below — plus `neighborhood_size` — is an aggregate over its
    //    rows. `statement` and `search_radius` are both caller-supplied, so an
    //    unfiltered scan makes the response a function of claims the caller may
    //    not read. Inert while the corpus is entirely public; not inert once
    //    `routes/privatization.rs` has run, which it can today.
    //
    //    Moved to `ClaimRepository::grounded_neighborhood`, where CLAUDE.md
    //    says the SQL belongs, and where BOTH relations are marked — see that
    //    function for why the grounding subquery's `edges` needs the predicate
    //    as much as `claims` does.
    //
    //    SCOPED TO THE HYPOTHESIS'S READERS AS WELL (backlog 2e64b8a2): the
    //    score is stored on the claim in step 5, so whoever reads the claim
    //    reads it. This claim is public, so only public neighbours count and
    //    the caller's own group claims do not move a public number
    //    (`audience` = `None`). Read on the claim's stamped transaction, not a
    //    second unstamped checkout. Written up in `docs/deploy.md`.
    let neighbors = epigraph_db::ClaimRepository::grounded_neighborhood(
        &mut *tx,
        &viewer,
        &epigraph_db::pgvector_literal(&embedding),
        claim_id.0,
        search_radius,
        50,
        decl.audience_group(),
    )
    .await
    .map_err(|e| ApiError::InternalError {
        message: format!("Failed to query neighborhood: {e}"),
    })?;

    let voi_neighbors: Vec<epigraph_engine::Neighbor> = neighbors
        .iter()
        .map(|n| epigraph_engine::Neighbor {
            belief: n.belief.unwrap_or(0.0),
            plausibility: n.plausibility.unwrap_or(1.0),
            similarity: n.similarity.unwrap_or(0.0),
        })
        .collect();

    let voi = epigraph_engine::compute_voi(&voi_neighbors);

    // 5. Cache the VOI score on the claim, on the claim's OWN stamped
    //    transaction, before it commits (delta review round 4 COR-R4-3). It
    //    ran on the unstamped pool after the commit with its error discarded,
    //    so on a schema without the orphan permissive `claims_privacy` policy
    //    row security refused it and the route answered 200 with a score it
    //    never stored. The neighborhood read above excludes the new claim by
    //    id and does not need it committed.
    sqlx::query("UPDATE claims SET properties = properties || $2 WHERE id = $1")
        .bind(claim_id.0)
        .bind(serde_json::json!({"voi_score": voi.score}))
        .execute(&mut *tx)
        .await
        .map_err(|e| ApiError::InternalError {
            message: format!("Failed to cache the VOI score: {e}"),
        })?;

    tx.commit().await.map_err(|e| ApiError::InternalError {
        message: format!("Failed to commit hypothesis claim: {e}"),
    })?;

    Ok(Json(serde_json::json!({
        "hypothesis_id": claim_id.0,
        "frame_id": frame_id.0,
        "voi": {
            "score": voi.score,
            "neighbor_count": voi.neighbor_count,
            "avg_belief_gap": voi.avg_belief_gap,
        },
        "neighborhood_size": neighbors.len(),
    })))
}

/// GET /api/v1/hypothesis/:id/status — Hypothesis status with promotion readiness.
#[cfg(feature = "db")]
pub async fn hypothesis_status(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // Get claim.
    //
    // PR-07 follow-up: this ran `SELECT id, content, truth_value, belief,
    // plausibility, labels, properties FROM claims WHERE id = $1` inline, with
    // no viewer — while the handler held one and spent it only on two scalar
    // reads below. A viewer-invisible claim now 404s here instead of having its
    // content, belief and properties returned.
    let mut read = state.read_as(&viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "hypothesis_status",
            "could not acquire a viewer-stamped connection"
        );
        ApiError::InternalError {
            message: "Failed to acquire a scoped connection".to_string(),
        }
    })?;

    let (claim_content, claim_properties) =
        epigraph_db::ClaimRepository::content_and_properties(&mut *read, &viewer, id)
            .await
            .map_err(|e| ApiError::InternalError {
                message: format!("Failed to fetch hypothesis: {e}"),
            })?
            .ok_or(ApiError::NotFound {
                entity: "hypothesis".into(),
                id: id.to_string(),
            })?;

    // Get experiments. `experiments` carries no RLS and this read takes no
    // viewer; it shares the connection so the whole status is assembled under
    // one tenancy stamp rather than six.
    let experiments = epigraph_db::ExperimentRepository::get_for_hypothesis(&mut *read, id)
        .await
        .map_err(|e| ApiError::InternalError {
            message: format!("{e}"),
        })?;

    // Get mass functions in hypothesis_assessment frame.
    //
    // THIS SITE WIDENS RATHER THAN NARROWS, and saying so is the point of the
    // comment. `frames` is FORCEd. On an unstamped connection the session
    // carries no group GUCs, so this lookup could only ever see a PUBLIC frame:
    // if `hypothesis_assessment` is not public the handler silently degraded to
    // `frame_id = None` and reported `bel_supported`/`bel_unsupported` as 0.0 —
    // to its own owner, with a 200. Stamping admits the viewer's own groups, so
    // the frame resolves for a caller entitled to it. No leak was closed here;
    // a fail-closed degradation was. Same shape as `F-SHARD4-A5`.
    //
    // A PROMOTED hypothesis reads `research_validity` instead: the promotion
    // moved its evidence there and retired the source (backlog 090221d9).
    let belief_frame = epigraph_engine::promotion::status_belief_frame(
        claim_properties
            .get("hypothesis_status")
            .and_then(serde_json::Value::as_str),
    );
    let frame_id: Option<(Uuid,)> = sqlx::query_as("SELECT id FROM frames WHERE name = $1")
        .bind(belief_frame)
        .fetch_optional(&mut *read)
        .await
        .map_err(|e| ApiError::InternalError {
            message: format!("{e}"),
        })?;

    let (bel_supported, bel_unsupported) = if let Some((fid,)) = frame_id {
        // THE FOLD, not one row (backlog 4146768d): every BBA on the frame
        // (each analysis, each edge factor, each evidence row), discounted and
        // combined by the same pipeline that writes the claim's cache
        // (`recompute_claim_belief_on_frame`), so this status, the promotion
        // gate it feeds and `get_belief` read one value. This read used to
        // take `mass_rows.last()`, the most recent row alone, so a second
        // analysis or an edge factor changed `get_belief` and left the status
        // where it was. Propagated, not swallowed: this is the first of the
        // statements that share one connection, so under
        // `SessionGucMode::Transaction` a swallow here would abort the
        // transaction and make the later defaults fire silently.
        match epigraph_engine::edge_factor::preview_claim_belief_on_frame(
            &mut read, &viewer, id, fid,
        )
        .await
        .map_err(|e| ApiError::InternalError {
            message: format!("Failed to fold the hypothesis's belief: {e}"),
        })? {
            Some(fold) => (fold.belief, fold.disbelief),
            None => (0.0, 0.0),
        }
    } else {
        (0.0, 0.0)
    };

    // Count completed experiments with analysis.
    //
    // PROPAGATED, not swallowed, and the change is a consequence of the
    // conversion rather than a tidy-up. This statement and the two below now
    // share ONE connection. Under `SessionGucMode::Transaction` a `ScopedRead`
    // is a `sqlx::Transaction` with no per-statement savepoint, so the first
    // error aborts it and Postgres rejects every later command with `25P02` —
    // and an `.unwrap_or(0)` here would turn that into a 200 reporting zero
    // completed experiments and, two statements on, no scope limitation. Both
    // feed `evaluate_promotion`, so the handler would render a confident
    // verdict out of three defaults. Before the conversion each statement had
    // its own checkout and a failure was isolated to it; sharing a connection
    // is what makes the swallow unsafe, so the swallow goes.
    let completed_with_analysis =
        epigraph_db::ExperimentRepository::count_completed_with_analysis(&mut *read, &viewer, id)
            .await
            .map_err(|e| ApiError::InternalError {
                message: format!("{e}"),
            })?;

    // Check scope: find analyses that conclude on this hypothesis with
    // scope_limitations. The experiment loop writes `concludes` since backlog
    // 6e68279f; analyses it filed before that carry `provides_evidence`, so
    // both are read.
    //
    // An analysis counts only when it also `analyzes` a result of one of this
    // hypothesis's experiments. `/api/v1/edges` admits `concludes` from any
    // analysis, and `POST /api/v1/analyses` lets any writer file one with
    // `scope_limitations`, so without this an outsider could clear
    // `NoExplicitScope` on a hypothesis it may not write. `analyzes` is not in
    // the edge route's allow-list: only the gated experiment loop (and the
    // operator CLI) writes it.
    //
    // NO `{VISIBILITY}` MARKER AND NONE TO ADD, stated here in the shape the two
    // `EXECUTOR_WITHOUT_VIEWER` rows this shard wrote use, so a later reader does
    // not have to re-derive it. Measured on the throwaway at migration head 92:
    // `analyses` reports `relrowsecurity` and `relforcerowsecurity` both false,
    // carries zero rows in `pg_policies`, and has neither a `visibility` nor an
    // `owner_group_id` column — so there is no column to attach a predicate to
    // and no policy for a session GUC to select. Stamping this statement
    // therefore narrows nothing; it shares the connection so the verdict is
    // assembled under one tenancy stamp. Its JOIN partner `edges` IS FORCEd and
    // does carry the stamp. The residual — that this is an unspliced read over a
    // relation with no tenancy of its own — is not new, not created here, and is
    // registered in `docs/tenancy/progress.json` as `F-SHARD6-A1` with its
    // location and owner; nothing about its reachability is recorded in this
    // repository.
    let has_scope: (bool,) = sqlx::query_as(
        r#"
        SELECT EXISTS (
            SELECT 1 FROM analyses a
            JOIN edges e ON e.source_id = a.id
                        AND e.source_type = 'analysis'
                        AND e.target_id = $1
                        AND e.target_type = 'claim'
                        AND e.relationship IN ('concludes', 'provides_evidence')
            WHERE a.properties->>'scope_limitations' IS NOT NULL
              AND a.properties->'scope_limitations' != '[]'::jsonb
              AND EXISTS (
                  SELECT 1 FROM edges az
                  JOIN experiment_results er ON er.id = az.target_id
                  JOIN experiments x ON x.id = er.experiment_id
                  WHERE az.source_id = a.id
                    AND az.source_type = 'analysis'
                    AND az.target_type = 'experiment_result'
                    AND az.relationship = 'analyzes'
                    AND x.hypothesis_id = $1
              )
        )
        "#,
    )
    .bind(id)
    .fetch_one(&mut *read)
    .await
    .map_err(|e| ApiError::InternalError {
        message: format!("{e}"),
    })?;

    let promotion_input = epigraph_engine::PromotionInput {
        bel_supported,
        bel_unsupported,
        completed_experiments_with_analysis: completed_with_analysis as usize,
        has_explicit_scope: has_scope.0,
    };
    let promotion = epigraph_engine::evaluate_promotion(&promotion_input);

    Ok(Json(serde_json::json!({
        "hypothesis_id": id,
        "content": claim_content,
        "status": claim_properties.get("hypothesis_status"),
        "belief": {
            "supported": bel_supported,
            "unsupported": bel_unsupported,
        },
        "experiments": experiments.len(),
        "completed_with_analysis": completed_with_analysis,
        "promotion": {
            "ready": promotion.ready,
            "failures": promotion.failures.iter().map(|f| format!("{f:?}")).collect::<Vec<_>>(),
        },
    })))
}

/// POST /api/v1/hypothesis/:id/promote — Promote hypothesis to research_validity.
#[cfg(feature = "db")]
pub async fn promote_hypothesis(
    // `claims:write`, checked before the body is parsed (backlog f00d75ab).
    _scope: crate::middleware::bearer::RequireScopeWrite,
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // Authority before readiness (backlog b9c4e809): a hypothesis the caller
    // cannot read is 404, one it may read but not write is 403, and only then
    // is "already promoted" a 409. Decided again on the promotion's own
    // stamped transaction below; this first answer keeps a caller without
    // write authority from being told about readiness or a prior promotion.
    {
        let mut read = state.read_as(&viewer).await?;
        let standing =
            epigraph_db::ClaimRepository::promotion_standing_of(&mut *read, &viewer, id).await?;
        refuse_unless_promotable(standing, id, false)?;
    }

    // Re-check promotion gate. `hypothesis_status` is an axum handler, so its
    // viewer arrives BY VALUE through the extractor and this call needs a
    // second owned one while `viewer` is still live for the mass-function read
    // inside the promotion transaction below. `epigraph_db::Viewer` is no
    // longer `Clone` — see its type doc — so the second one comes from
    // `detach_scoped`, which hands back only the caller's own scoped read
    // authority, so this re-check reads exactly what the extractor's viewer
    // reads and nothing more. `ViewerExtractor` 401s a principal-less token and
    // resolves an `agents.id`, so it never produces anything else and the
    // refusal arm is not reachable; it is written as a refusal rather than an
    // `expect` because the state it would represent is a widening of the
    // caller's authority, and those fail closed.
    //
    // SCOPE, so the paragraph above is not over-read: it is about the VIEWER
    // this call is given, and it changes nothing else about this handler. A
    // separate question concerning this handler is filed as `F-SBC-A2` in
    // `docs/tenancy/progress.json`, with an owner; the analysis is held outside
    // this repository.
    let status_viewer = viewer.detach_scoped().ok_or_else(|| ApiError::Forbidden {
        reason: "promotion re-check requires the caller's own read authority".to_string(),
    })?;
    let status_response = hypothesis_status(
        ViewerExtractor(status_viewer),
        State(state.clone()),
        Path(id),
    )
    .await?;
    let status_json = status_response.0;

    // Promoted once: the status now reads the promoted evidence, so the gate
    // would pass again and move whatever `hypothesis_assessment` BBA was filed
    // since onto `research_validity` beside (or over) it.
    if status_json["status"].as_str() == Some(epigraph_engine::promotion::PROMOTED_STATUS) {
        return Err(ApiError::Conflict {
            reason: format!("hypothesis {id} is already promoted; nothing was written"),
        });
    }

    let ready = status_json["promotion"]["ready"].as_bool().unwrap_or(false);
    if !ready {
        return Err(ApiError::BadRequest {
            message: format!(
                "Hypothesis not ready for promotion: {:?}",
                status_json["promotion"]["failures"]
            ),
        });
    }

    // Execute promotion as ONE transaction stamped with the caller's viewer,
    // all-or-nothing. Every statement below runs on it, so row security
    // decides each read and write by the caller's own groups: an unstamped
    // transaction on the application role sees only public rows, and refused
    // the status write of every group-owned hypothesis as a "conflict".
    let mut tx = state.write_as(&viewer, "promote_hypothesis").await?;

    // The target frame's id, for the response (the BBA and factor moves name
    // both frames themselves).
    let rv_frame: (Uuid,) =
        sqlx::query_as("SELECT id FROM frames WHERE name = 'research_validity'")
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| ApiError::InternalError {
                message: format!("research_validity frame not found: {e}"),
            })?;

    // The standing, decided on THIS transaction (backlog b9c4e809): 404, 403
    // or 409 before anything is written.
    let standing =
        epigraph_db::ClaimRepository::promotion_standing_of(&mut *tx, &viewer, id).await?;
    refuse_unless_promotable(standing, id, false)?;

    // 0. The status write comes FIRST and is conditional, so the gate is
    //    atomic (backlog 03b1508f): the gate above read the status before this
    //    transaction, so two concurrent promotions could both pass it. This
    //    UPDATE takes the claim row's lock; a promotion that waited on another
    //    one that has since committed re-checks the row, changes nothing and is
    //    refused before anything else is written.
    let flipped = sqlx::query(
        "UPDATE claims SET properties = properties || '{\"hypothesis_status\": \"promoted\"}' \
          WHERE id = $1 AND properties->>'hypothesis_status' IS DISTINCT FROM 'promoted'",
    )
    .bind(id)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        if crate::errors::is_insufficient_privilege(&e) {
            status_write_refused(id)
        } else {
            ApiError::InternalError {
                message: format!("Failed to update status: {e}"),
            }
        }
    })?
    .rows_affected();
    if flipped != 1 {
        // The standing above read it promotable, so a 0-row write has exactly
        // two causes, told apart by reading the row again (a new statement, so
        // a new snapshot): a promotion that committed meanwhile (409), or a
        // write the database would not let this caller make (403).
        let now =
            epigraph_db::ClaimRepository::promotion_standing_of(&mut *tx, &viewer, id).await?;
        refuse_unless_promotable(now, id, true)?;
        return Err(status_write_refused(id));
    }

    // 1. MOVE every BBA of the hypothesis from hypothesis_assessment to
    //    research_validity (backlog 4146768d). This copied the most recent
    //    row alone and retired it, so every other input of the fold the gate
    //    above read (another analysis, another agent's analysis, an edge
    //    factor) stayed behind on a frame no reader of a promoted hypothesis
    //    reads. Migration 422's definer updates each row's frame in place,
    //    keeping its id, owner group, author and slot: the promoter could not
    //    move another agent's row itself (it is owned by that agent's group),
    //    and a copy would re-own it. It refuses a session that does not write
    //    this (already promoted, step 0) claim, and refuses rather than merge
    //    a row whose key research_validity already holds (409).
    epigraph_db::MassFunctionRepository::promote_hypothesis_bbas(&mut tx, id)
        .await
        .map_err(|e| {
            if crate::errors::db_is_insufficient_privilege(&e) {
                status_write_refused(id)
            } else if let epigraph_db::DbError::Refused { message, .. } = &e {
                ApiError::Conflict {
                    reason: format!("{message}; nothing was written"),
                }
            } else {
                ApiError::InternalError {
                    message: format!("Failed to move the hypothesis's BBAs: {e}"),
                }
            }
        })?;

    // 2. Add to research_validity frame
    sqlx::query(
        "INSERT INTO claim_frames (claim_id, frame_id, hypothesis_index) VALUES ($1, $2, 0) ON CONFLICT DO NOTHING"
    )
    .bind(id)
    .bind(rv_frame.0)
    .execute(&mut *tx)
    .await
    .map_err(|e| ApiError::InternalError { message: format!("Failed to add to frame: {e}") })?;

    // 3. Move the hypothesis's factors from hypothesis_assessment to
    //    research_validity. Since migration 345 the application role holds no
    //    UPDATE on `factors.frame_id`: the move runs through a definer that
    //    names both frames itself and refuses a session that does not write
    //    this (already promoted, step 0) claim.
    epigraph_db::FactorRepository::promote_hypothesis_factors(&mut tx, id)
        .await
        .map_err(|e| {
            if crate::errors::db_is_insufficient_privilege(&e) {
                status_write_refused(id)
            } else {
                ApiError::InternalError {
                    message: format!("Failed to move the hypothesis's factors: {e}"),
                }
            }
        })?;

    // 4. Refold the cache from the frame that now holds the evidence, by
    //    the owner rule every recompute uses, so `get_belief` serves the fold
    //    the gate read (research_validity) and not the moved frame's.
    epigraph_engine::edge_factor::recompute_claim_cached_belief(&mut tx, &viewer, id)
        .await
        .map_err(|e| ApiError::InternalError {
            message: format!("Failed to refold the promoted hypothesis's belief: {e}"),
        })?;

    // 5. The status was written first (step 0).

    tx.commit().await.map_err(|e| ApiError::InternalError {
        message: format!("Promotion transaction failed: {e}"),
    })?;

    Ok(Json(serde_json::json!({
        "hypothesis_id": id,
        "promoted": true,
        "research_validity_frame_id": rv_frame.0,
    })))
}

/// Answer a promotion's [`epigraph_db::PromotionStanding`]: `Ok` only for a
/// promotable hypothesis. `concurrent` names the race in the 409, for the
/// standing re-read after a 0-row status write.
#[cfg(feature = "db")]
fn refuse_unless_promotable(
    standing: epigraph_db::PromotionStanding,
    id: Uuid,
    concurrent: bool,
) -> Result<(), ApiError> {
    use epigraph_db::PromotionStanding as S;
    match standing {
        S::Promotable => Ok(()),
        S::NotFound => Err(ApiError::NotFound {
            entity: "hypothesis".into(),
            id: id.to_string(),
        }),
        S::NotWritable { .. } => Err(crate::routes::experiment_loop::hypothesis_not_writable(
            id, "promote",
        )),
        S::AlreadyPromoted if concurrent => Err(ApiError::Conflict {
            reason: format!(
                "hypothesis {id} is already promoted (a concurrent promotion committed \
                 first); nothing was written"
            ),
        }),
        S::AlreadyPromoted => Err(ApiError::Conflict {
            reason: format!("hypothesis {id} is already promoted; nothing was written"),
        }),
    }
}

/// The `403` for a status write the database refused this caller although the
/// standing read it writable. The same `not_owner` / `not_claim_writer` shape
/// as the standing's [`epigraph_db::PromotionStanding::NotWritable`] answer, so
/// a client keyed on the rule reads both refusals alike.
#[cfg(feature = "db")]
fn status_write_refused(id: Uuid) -> ApiError {
    ApiError::ClaimNotWritable {
        claim_id: id,
        message: format!(
            "cannot promote: the database refused this caller's status write on \
             hypothesis {id}; nothing was written"
        ),
    }
}

// ── Internal types ──

// `ClaimRow` was deleted with the inline claim-content read in
// `hypothesis_status`. Its replacement is
// `ClaimRepository::content_and_properties`, whose row type lives in the repo
// layer where the `/* {VISIBILITY:c} */` marker convention applies.
//
// `NeighborRow` went the same way, with the VOI neighborhood scan: its
// replacement is `epigraph_db::GroundedNeighbor`. A row type in the route layer
// is where an unfiltered read hides, so both are deliberately absent rather
// than kept "in case".
