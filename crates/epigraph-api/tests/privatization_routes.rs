//! `POST /api/v1/admin/privatization/plans` and the read surface over the plans
//! it persists.
//!
//! # What this file measures, and what it explicitly does not
//!
//! The handlers are called DIRECTLY, not over HTTP, and the reason CHANGED
//! under this file in conversion shard 4. It used to be that `spawn_app` built
//! `AppState` through `AppState::with_db`, leaving `scoped` as `None`, so every
//! handler here would have returned 500 through that fixture. That is no longer
//! true: `build_app_for_tests` now goes through `AppState::with_scoped_pool`,
//! and `AppState::maintenance_viewer` would succeed on it. The reason to keep
//! invoking directly is the one that survives — `with_scoped_pool` sets
//! `db_pool = scoped.inner().clone()`, so on `spawn_app` the two arms are the
//! SAME pool and nothing about the split is observable, whereas `split_state`
//! below gives `db_pool` a genuinely filtered pool. It is the same shape three
//! conversion shards already use. The HTTP-level (bearer-auth, FILTERED-pool)
//! fixture gap is recorded in `docs/tenancy/progress.json` with an owner and
//! this file does not close it.
//!
//! One consequence of that change worth stating where a reader of THESE
//! handlers will see it: `spawn_app` can now mint a maintenance lease, so the
//! bypass path in `create_plan` and `maintenance` is reachable from an HTTP
//! fixture. Measured at the time of the change, no `epigraph-api` integration
//! binary reaches either over HTTP — this file is the only one that names them
//! and it does not use `spawn_app`. See `AppState::scoped`'s own doc.
//!
//! **The plan tables' RLS policy is NOT under test here.** `split_state`'s
//! `scoped` arm connects as the `#[sqlx::test]` superuser, which is
//! `rolbypassrls`, so migration 087's SELECT policies admit everything on it.
//! What IS under test here is the handler wiring, the authorization refusals,
//! and the sec-F7 response shape — the spliced viewer predicate in the rendering
//! pass survives a superuser connection, and it is what the
//! `not_visible_to_actor` arm below measures. The policy half is asserted on
//! downgraded connections in
//! `crates/epigraph-db/tests/privatization_plan_policies.rs`. Neither file is
//! sufficient alone.

mod viewer_fixture;

use axum::extract::{Path, Query, State};
use axum::Json;
use epigraph_api::errors::ApiError;
use epigraph_api::middleware::bearer::ViewerExtractor;
use epigraph_api::routes::privatization::{
    abort_plan, apply_plan, approve_plan, create_plan, get_plan, get_plan_items, list_plans,
    ApplyRequest, ClosureBody, CreatePlanRequest, PlanItemQuery, PlanListQuery, PlanSeeds, SeedIds,
    SeedPredicate,
};
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_auth::{AuthContext, ClientType};
use epigraph_db::repos::instance_admin::InstanceAdminRepository;
use epigraph_db::visibility::Viewer;
use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture::{
    downgraded_pool, scoped_pool, seed_agent_with_group, seed_group_claim, seed_public_claim,
};

/// Retire the `embedding_generation` job migration 375's outbox queued at the
/// fixture claim's insert, as the drain would have long before the dispatch.
/// The tests that call it count the whole queue or dequeue its head, and their
/// subject is the privatization job alone.
async fn retire_outbox_job(pool: &PgPool, claim: Uuid) {
    sqlx::query(
        "DELETE FROM jobs WHERE job_type = 'embedding_generation' \
           AND payload #>> '{EmbeddingGeneration,claim_id}' = $1::text",
    )
    .bind(claim)
    .execute(pool)
    .await
    .expect("retire the outbox's embedding job for the fixture claim");
}

// ===========================================================================
// The happy path, and the sec-F7 response shape.
// ===========================================================================

/// A plan is created, frozen and previewed; an item the actor cannot read
/// appears as a COUNT and contributes no id and no content.
///
/// This is FINAL-PLAN's PR-18 acceptance clause 1's `not_visible_to_actor` "as a
/// count with no ids", asserted at the shape the wire actually carries. Before
/// this slice the subtraction existed only in a test body — there was no
/// production code that assembled the figure.
///
/// The negative direction is the one that fails silently: "the preview reported
/// two items" is satisfied by a preview that also leaked both ids and their
/// content, so the assertions below are on the ABSENCE of the invisible claim's
/// id from `sample`, calibrated by the visible one's PRESENCE.
#[sqlx::test(migrations = "../../migrations")]
async fn a_preview_counts_what_the_actor_cannot_read_and_names_only_what_it_can(pool: PgPool) {
    let world = World::seed(&pool).await;

    // Two seeds: one the actor can read (its own group's), one it cannot
    // (private to a group it is not a member of).
    let (outsider, elsewhere) = seed_agent_with_group(&pool, "pr-elsewhere").await;
    let unreadable = seed_group_claim(&pool, outsider, elsewhere, "not for you").await;
    let readable = seed_group_claim(&pool, world.actor, world.target_group, "yours").await;

    // A claim just OUTSIDE the selection, joined to a selected one by a
    // relationship the default closure does not traverse. This is what makes
    // the boundary survey and the omitted-edge-type warning non-zero — asserted
    // below at the RESPONSE shape, which is the thing this slice adds. The repo
    // primitives behind them were already covered in `privatization_boundary.rs`;
    // what was not covered is that `create_plan` assembles them into the body.
    let neighbour = seed_group_claim(&pool, world.actor, world.target_group, "next door").await;
    viewer_fixture::seed_edge(&pool, readable, neighbour).await;

    let state = split_state(&pool).await;
    let viewer = Viewer::resolve(&pool, world.actor)
        .await
        .expect("resolve the actor");

    // CALIBRATION: the actor's own viewer really cannot read the other group's
    // claim. Without this the count below is zero for the wrong reason.
    assert!(
        !viewer
            .group_bind()
            .is_some_and(|groups| groups.contains(&elsewhere)),
        "CALIBRATION: the actor must not be a member of the other group"
    );

    let (status, Json(preview)) = create_plan(
        ViewerExtractor(viewer),
        State(state.clone()),
        Some(axum::Extension(world.auth())),
        Json(plan_body(world.target_group, vec![readable, unreadable])),
    )
    .await
    .expect("the plan must be created");

    assert_eq!(status, axum::http::StatusCode::CREATED);
    assert_eq!(
        preview.counts.total, 2,
        "selection is UNFILTERED: both seeds are in the plan, including the one the actor \
         cannot read. A selection narrowed to the actor would produce a plan that misses the \
         rows privatization exists to find"
    );
    assert_eq!(
        preview.counts.frozen, 2,
        "both selected claims must be frozen into privatization_plan_items"
    );
    assert_eq!(
        preview.counts.not_visible_to_actor, 1,
        "the item the actor cannot read must be COUNTED"
    );
    assert!(
        preview.plan_digest.starts_with("b3:"),
        "the digest an apply must echo is returned, tagged: {}",
        preview.plan_digest
    );

    // PR-20 / FINAL-PLAN §6.7 point 1: the preview is the THIRD home of the
    // revocation disclosure, and the only one an operator reads BEFORE acting.
    //
    // Asserted on the SERIALIZED value rather than on the field, because the
    // field access is a compile-time fact and the property at issue is a
    // runtime one: whether the sentence still reaches the caller. A rename of
    // the JSON key, a `#[serde(skip)]`, or `side_effects` dropping off
    // `PlanPreview` all leave `preview.side_effects.revocation` compiling and
    // the disclosure gone. `group_rotation.rs` asserts the complementary half —
    // that the value is the shared constant and not a fourth copy of the
    // sentence that can drift.
    let wire = serde_json::to_value(&preview).expect("the preview serializes");
    assert_eq!(
        wire["side_effects"]["revocation"].as_str(),
        Some(epigraph_api::tenancy_disclosure::ROTATION_DOES_NOT_REVOKE_PAST_ACCESS),
        "the preview must carry §6.7's disclosure ON THE WIRE: {wire}"
    );

    let named: Vec<Uuid> = preview.sample.iter().map(|s| s.id).collect();
    assert!(
        named.contains(&readable),
        "CALIBRATION: the sample must name the claim the actor CAN read, or the absence below is \
         satisfied by an empty sample"
    );
    assert!(
        !named.contains(&unreadable),
        "an item the actor cannot read must contribute a count and NOTHING else — no id, no \
         content, no placeholder. It appeared in the sample: {named:?}"
    );
    assert!(
        !preview
            .sample
            .iter()
            .any(|s| s.preview.contains("not for you")),
        "no byte of an unreadable claim's content may reach the preview"
    );
    assert!(
        preview
            .warnings
            .iter()
            .any(|w| w.contains("not visible to you")),
        "the operator is told there is something they cannot see: {:?}",
        preview.warnings
    );

    // ---- The three OTHER sub-reports acceptance clause 1 names, at the
    // response shape rather than at the repo primitive. ----
    assert_eq!(
        preview.counts.authors_losing_own_claims, 1,
        "exactly the outsider loses access to their own claim; the actor is a member of the \
         target group and so loses nothing. A fixture where both authors were members would \
         satisfy `>= 0` and measure nothing"
    );
    assert!(
        preview.requires_second_approver,
        "an author losing their own claims is one of the two thresholds, so the flag the counts \
         drive must be set"
    );
    assert_eq!(
        preview.boundary_edges.claim_to_claim, 1,
        "the edge from a selected claim to the neighbour outside the selection straddles the \
         boundary and must be surveyed: {:?}",
        preview.boundary_edges
    );
    assert_eq!(
        preview.boundary_edges.by_relationship.get("supports"),
        Some(&1),
        "the survey is keyed BY RELATIONSHIP, so an operator can see which kind of link is being \
         cut: {:?}",
        preview.boundary_edges.by_relationship
    );
    assert!(
        preview
            .warnings
            .iter()
            .any(|w| w.contains("supports") && w.contains("omits")),
        "`supports` was not traversed and one claim hangs off it, so the operator is warned \
         rather than left to discover it after the apply: {:?}",
        preview.warnings
    );

    // The persisted plan reads back, and its item page applies the SAME
    // rendering pass: the unreadable item is a count there too.
    let Json(items) = get_plan_items(
        ViewerExtractor(
            Viewer::resolve(&pool, world.actor)
                .await
                .expect("resolve again"),
        ),
        State(state.clone()),
        Some(axum::Extension(world.auth())),
        Path(preview.plan_id),
        Query(PlanItemQuery::default()),
    )
    .await
    .expect("the item page must be served");
    assert_eq!(items.not_visible_to_actor, 1);
    assert_eq!(items.items.len(), 1);
    assert_eq!(items.items[0].id, readable);

    let Json(listed) = list_plans(
        ViewerExtractor(
            Viewer::resolve(&pool, world.actor)
                .await
                .expect("resolve again"),
        ),
        State(state),
        Some(axum::Extension(world.auth())),
        Query(PlanListQuery::default()),
    )
    .await
    .expect("the list must be served");
    assert!(listed.plans.iter().any(|p| p.plan_id == preview.plan_id));
}

/// **Paging the frozen set one row at a time yields no id the actor may not
/// read — in the body OR in the cursor.**
///
/// The item page is the one surface where the sec-F7 rule has to hold across
/// REQUESTS rather than within one response: `not_visible_to_actor` says some
/// rows on this page must be counted and not named, and a pagination token is
/// as much a response field as `items` is. `PlanItemQuery::default()` cannot
/// see this — it asks for 100 rows over a two-row plan, so `rows.len() != limit`
/// and the handler never emits a cursor at all.
///
/// So this walks the whole set at `limit = 1`, which is a legal request, and
/// asserts on every page that neither the items nor `next_cursor` mentions the
/// claim the actor cannot read. The calibration is that the walk actually
/// terminates by exhausting the set and that it DID surface the readable claim
/// — without it, "no unreadable id appeared" is satisfied by a walk that
/// returned nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn walking_the_item_pages_one_at_a_time_names_no_id_the_actor_cannot_read(pool: PgPool) {
    let world = World::seed(&pool).await;
    let (outsider, elsewhere) = seed_agent_with_group(&pool, "pr-page-elsewhere").await;
    let unreadable = seed_group_claim(&pool, outsider, elsewhere, "not for you").await;
    let readable = seed_group_claim(&pool, world.actor, world.target_group, "yours").await;

    let state = split_state(&pool).await;
    let (_, Json(preview)) = create_plan(
        ViewerExtractor(Viewer::resolve(&pool, world.actor).await.expect("resolve")),
        State(state.clone()),
        Some(axum::Extension(world.auth())),
        Json(plan_body(world.target_group, vec![readable, unreadable])),
    )
    .await
    .expect("the plan must be created");
    assert_eq!(
        preview.counts.total, 2,
        "CALIBRATION: the frozen set must hold both claims, or there is nothing to page over"
    );

    let mut cursor: Option<String> = None;
    let mut pages = 0;
    let mut named: Vec<Uuid> = Vec::new();
    let mut counted = 0i64;
    let mut tokens: Vec<String> = Vec::new();

    loop {
        pages += 1;
        assert!(
            pages <= 8,
            "the walk must terminate; it did not by page {pages}"
        );
        let Json(page) = get_plan_items(
            ViewerExtractor(Viewer::resolve(&pool, world.actor).await.expect("resolve")),
            State(state.clone()),
            Some(axum::Extension(world.auth())),
            Path(preview.plan_id),
            Query(PlanItemQuery {
                limit: Some(1),
                cursor: cursor.clone(),
                ..PlanItemQuery::default()
            }),
        )
        .await
        .expect("the item page must be served");

        named.extend(page.items.iter().map(|i| i.id));
        counted += page.not_visible_to_actor;
        if let Some(token) = page.next_cursor.clone() {
            tokens.push(token.clone());
            cursor = Some(token);
        } else {
            break;
        }
    }

    assert!(
        named.contains(&readable),
        "CALIBRATION: the walk must have named the claim the actor CAN read, or the absence below \
         is satisfied by a walk that returned nothing. Named: {named:?}"
    );
    assert!(
        !named.contains(&unreadable),
        "an item the actor cannot read must never be named, on any page: {named:?}"
    );
    assert_eq!(
        counted, 1,
        "it is COUNTED instead, exactly once across the walk"
    );

    let forbidden = unreadable.to_string();
    assert!(
        !tokens.iter().any(|t| t.contains(&forbidden)),
        "the pagination token must carry a position and not an entity id; tokens were {tokens:?}"
    );
    assert!(
        !tokens.is_empty(),
        "CALIBRATION: at least one page must have emitted a token, or the assertion above is \
         vacuous"
    );

    // A caller-chosen ordering key is not a cursor. The handler accepts a
    // position and nothing else, so the previous spelling is a 400 rather than
    // a query it will answer.
    let err = get_plan_items(
        ViewerExtractor(Viewer::resolve(&pool, world.actor).await.expect("resolve")),
        State(state),
        Some(axum::Extension(world.auth())),
        Path(preview.plan_id),
        Query(PlanItemQuery {
            limit: Some(1),
            cursor: Some(format!("claim:{unreadable}")),
            ..PlanItemQuery::default()
        }),
    )
    .await
    .expect_err("an entity id is not a cursor this handler accepts");
    assert!(
        matches!(&err, ApiError::BadRequest { message } if message.contains("cursor")),
        "expected the malformed-cursor refusal, got {err:?}"
    );
}

/// **Every field of every plan response is checked at once: an entity the
/// reader may not read is counted and never named, in any field.**
///
/// The two tests above assert the rule field by field (`sample`, `items`,
/// `next_cursor`). This one serialises each WHOLE response body — the preview,
/// every item page of a `limit = 1` walk, `GET /plans/:id` and `GET /plans` —
/// and searches the JSON text for the ids of everything the reader cannot read
/// (the selected claim, the boundary edge, the claim at that edge's far end,
/// their owning group and their author) and for the content of both claims. A field added to any of these
/// responses later is covered without editing this test.
///
/// Two readers. The plan's author, who seeded it; and a co-admin of the target
/// group who did not, and so has supplied none of these ids in any request.
/// The selection is a PREDICATE over a label, not an id list, so the author
/// has not supplied them either.
///
/// The counts still include them (`total`, `not_visible_to_actor`, the
/// boundary total). Each absence is calibrated by the PRESENCE of the readable
/// counterpart in the same body, so an empty response cannot pass.
#[sqlx::test(migrations = "../../migrations")]
async fn every_plan_response_field_names_only_what_the_reader_can_read(pool: PgPool) {
    const LABEL: &str = "pr-all-fields";
    let world = World::seed(&pool).await;
    let co_admin = add_admin(&pool, world.target_group, "pr-all-fields-co").await;
    viewer_fixture::make_custodian(&pool, co_admin).await;

    let (outsider, elsewhere) = seed_agent_with_group(&pool, "pr-all-fields-elsewhere").await;
    const UNREADABLE_TEXT: &str = "pr-all-fields unreadable selected text";
    const FAR_UNREADABLE_TEXT: &str = "pr-all-fields unreadable far-end text";
    const READABLE_TEXT: &str = "pr-all-fields readable selected text";
    let unreadable = seed_group_claim(&pool, outsider, elsewhere, UNREADABLE_TEXT).await;
    let readable = seed_group_claim(&pool, world.actor, world.target_group, READABLE_TEXT).await;
    for id in [unreadable, readable] {
        sqlx::query("UPDATE claims SET labels = ARRAY[$2] WHERE id = $1")
            .bind(id)
            .bind(LABEL)
            .execute(&pool)
            .await
            .expect("label the selected claim");
    }

    // Two claims just OUTSIDE the selection, one per side, each joined to the
    // readable selected claim by an edge owned on its own side.
    let far_readable = seed_public_claim(&pool, world.actor, "next door").await;
    let far_unreadable = seed_group_claim(&pool, outsider, elsewhere, FAR_UNREADABLE_TEXT).await;
    let world_group = viewer_fixture::world_group(&pool).await;
    let readable_edge =
        viewer_fixture::seed_edge_owned_by(&pool, readable, far_readable, "public", world_group)
            .await;
    let unreadable_edge =
        viewer_fixture::seed_edge_owned_by(&pool, readable, far_unreadable, "group", elsewhere)
            .await;

    let forbidden: Vec<(&str, Uuid)> = vec![
        ("the selected claim the reader cannot read", unreadable),
        ("the boundary edge the reader cannot read", unreadable_edge),
        ("the claim at that edge's far end", far_unreadable),
        ("their owning group", elsewhere),
        ("their author", outsider),
    ];
    let forbidden_text: [(&str, &str); 2] = [
        ("the selected claim's content", UNREADABLE_TEXT),
        ("the far-end claim's content", FAR_UNREADABLE_TEXT),
    ];
    let assert_names_none = |what: &str, wire: &serde_json::Value| {
        let text = wire.to_string();
        for (name, id) in &forbidden {
            for form in [id.hyphenated().to_string(), id.simple().to_string()] {
                assert!(
                    !text.contains(&form),
                    "{what}: {name} ({id}) appears in the response body: {text}"
                );
            }
        }
        for (name, content) in &forbidden_text {
            assert!(
                !text.contains(content),
                "{what}: {name} appears in the response body: {text}"
            );
        }
    };
    let state = split_state(&pool).await;

    // ---- The preview, as the author. ----
    let mut body = plan_body(world.target_group, vec![]);
    body.seeds = PlanSeeds {
        ids: None,
        predicate: Some(SeedPredicate {
            labels: vec![LABEL.to_string()],
            exclude_labels: Vec::new(),
            current_only: Some(true),
            agent_id: None,
            properties_contains: None,
            created_before: None,
        }),
        saved_query: None,
    };
    let (status, Json(preview)) = create_plan(
        ViewerExtractor(Viewer::resolve(&pool, world.actor).await.expect("resolve")),
        State(state.clone()),
        Some(axum::Extension(world.auth())),
        Json(body),
    )
    .await
    .expect("the plan must be created");
    assert_eq!(status, axum::http::StatusCode::CREATED);

    assert_eq!(
        preview.counts.total, 2,
        "the selection is unfiltered and COUNTS the claim the reader cannot read"
    );
    assert_eq!(preview.counts.not_visible_to_actor, 1);
    assert_eq!(
        preview.boundary_edges.claim_to_claim, 2,
        "the boundary total COUNTS both edges, including the one the reader cannot read: {:?}",
        preview.boundary_edges
    );
    let preview_wire = wire(&preview);
    let preview_text = preview_wire.to_string();
    assert!(
        preview_text.contains(&readable.to_string())
            && preview_text.contains(&readable_edge.to_string())
            && preview_text.contains(READABLE_TEXT),
        "CALIBRATION: the preview must name the readable selected claim, render its content \
         and name the readable boundary edge, or the absences below are satisfied by an \
         empty body: {preview_text}"
    );
    assert_names_none("POST /plans (the preview)", &preview_wire);

    // ---- The read endpoints, as the author AND as a co-admin. ----
    for (who, reader) in [("the author", world.actor), ("a co-admin", co_admin)] {
        let viewer = || async { Viewer::resolve(&pool, reader).await.expect("resolve") };

        let mut cursor: Option<String> = None;
        let mut named_readable = false;
        let mut counted = 0i64;
        let mut pages = 0;
        loop {
            pages += 1;
            assert!(pages <= 8, "{who}: the walk must terminate");
            let Json(page) = get_plan_items(
                ViewerExtractor(viewer().await),
                State(state.clone()),
                Some(axum::Extension(auth_for(reader))),
                Path(preview.plan_id),
                Query(PlanItemQuery {
                    limit: Some(1),
                    cursor: cursor.clone(),
                    ..PlanItemQuery::default()
                }),
            )
            .await
            .unwrap_or_else(|e| panic!("{who}: the item page must be served: {e:?}"));
            let page_wire = wire(&page);
            assert_names_none(
                &format!("{who}: GET /plans/:id/items page {pages}"),
                &page_wire,
            );
            named_readable |= page.items.iter().any(|i| i.id == readable);
            counted += page.not_visible_to_actor;
            match page.next_cursor {
                Some(token) => cursor = Some(token),
                None => break,
            }
        }
        assert!(
            named_readable,
            "CALIBRATION: {who}'s walk must name the readable claim"
        );
        assert_eq!(counted, 1, "{who}: the unreadable claim is COUNTED once");
        assert!(
            pages >= 2,
            "CALIBRATION: {who}'s walk must have followed at least one cursor"
        );

        let Json(summary) = get_plan(
            ViewerExtractor(viewer().await),
            State(state.clone()),
            Some(axum::Extension(auth_for(reader))),
            Path(preview.plan_id),
        )
        .await
        .unwrap_or_else(|e| panic!("{who}: GET /plans/:id must be served: {e:?}"));
        assert_eq!(
            summary.item_count, 2,
            "{who}: the summary COUNTS both items"
        );
        assert_names_none(&format!("{who}: GET /plans/:id"), &wire(&summary));

        let Json(listed) = list_plans(
            ViewerExtractor(viewer().await),
            State(state.clone()),
            Some(axum::Extension(auth_for(reader))),
            Query(PlanListQuery::default()),
        )
        .await
        .unwrap_or_else(|e| panic!("{who}: GET /plans must be served: {e:?}"));
        assert!(
            listed.plans.iter().any(|p| p.plan_id == preview.plan_id),
            "CALIBRATION: {who} must see the plan in the list"
        );
        assert_names_none(&format!("{who}: GET /plans"), &wire(&listed));
    }
}

/// A response body as the wire carries it.
fn wire<T: serde::Serialize>(response: &T) -> serde_json::Value {
    serde_json::to_value(response).expect("the response serializes")
}

// ===========================================================================
// The three-condition check, on the CREATE path and on a READ path.
// ===========================================================================

/// A caller with the scope but no `role:platform-custodian` assignment is refused.
///
/// Condition 1 is a claim the token makes about itself; condition 2 is the
/// instance's own record, and it is what makes condition 1 insufficient rather
/// than decorative.
#[sqlx::test(migrations = "../../migrations")]
async fn the_scope_alone_does_not_authorise_a_plan(pool: PgPool) {
    let world = World::seed(&pool).await;
    let claim = seed_group_claim(&pool, world.actor, world.target_group, "subject").await;
    let state = split_state(&pool).await;

    // A second principal holding the same token scopes, with no grant.
    let (ungranted, _) = seed_agent_with_group(&pool, "pr-ungranted").await;
    let auth = auth_for(ungranted);
    assert!(
        auth.has_scope("instance:admin"),
        "CALIBRATION: the refusal below must be attributable to condition 2, so condition 1 must \
         pass"
    );

    let err = create_plan(
        ViewerExtractor(Viewer::resolve(&pool, ungranted).await.expect("resolve")),
        State(state),
        Some(axum::Extension(auth)),
        Json(plan_body(world.target_group, vec![claim])),
    )
    .await
    .expect_err("a caller with no custodian assignment must be refused");
    assert!(
        matches!(&err, ApiError::Forbidden { reason } if reason == "not a platform custodian"),
        "expected the condition-2 refusal (no role:platform-custodian assignment), got {err:?}"
    );
}

/// **`GET /plans/:id` carries the same check as `POST /plans` (sec F7b).**
///
/// FINAL-PLAN §6.5.2 point 2 records that the previous revision authorised
/// creation correctly and read loosely, and that this is what shipped the
/// cross-tenant read oracle. The actor here creates a plan legitimately, then a
/// SECOND instance admin — one who does not administer the target group — asks
/// for it by id and is refused.
#[sqlx::test(migrations = "../../migrations")]
async fn a_read_endpoint_refuses_an_instance_admin_who_does_not_administer_the_target(
    pool: PgPool,
) {
    let world = World::seed(&pool).await;
    let claim = seed_group_claim(&pool, world.actor, world.target_group, "subject").await;
    let state = split_state(&pool).await;

    let (_, Json(preview)) = create_plan(
        ViewerExtractor(Viewer::resolve(&pool, world.actor).await.expect("resolve")),
        State(state.clone()),
        Some(axum::Extension(world.auth())),
        Json(plan_body(world.target_group, vec![claim])),
    )
    .await
    .expect("the plan must be created");

    // A live instance admin with no membership of the target group.
    let (outsider, _own) = seed_agent_with_group(&pool, "pr-outsider").await;
    // Since 123: a role:platform-custodian assignment of a registered human.
    viewer_fixture::make_custodian(&pool, outsider).await;
    // CALIBRATION: the outsider really is an instance admin, so the refusal is
    // attributable to the target-group conditions and not to condition 2.
    assert!(
        InstanceAdminRepository::is_active(&pool, outsider)
            .await
            .expect("is_active"),
        "CALIBRATION: the outsider must be a live instance admin"
    );

    let err = get_plan(
        ViewerExtractor(Viewer::resolve(&pool, outsider).await.expect("resolve")),
        State(state),
        Some(axum::Extension(auth_for(outsider))),
        Path(preview.plan_id),
    )
    .await
    .expect_err("instance:admin alone must not read another admin's plan");
    assert!(
        matches!(err, ApiError::Forbidden { .. }),
        "expected a 403 from the target-group conditions, got {err:?}"
    );
}

/// A target group that is too young is refused, and the refusal names the
/// condition.
///
/// FINAL-PLAN §6.6 (sec F4): `POST /api/v1/groups` needs only `groups:write` and
/// inserts the creator as `role='admin'`, so without a maturity condition a
/// rogue instance admin manufactured a compliant target group in one request.
/// This is acceptance clause 5's HTTP half.
#[sqlx::test(migrations = "../../migrations")]
async fn a_target_group_younger_than_the_threshold_is_refused(pool: PgPool) {
    let world = World::seed(&pool).await;
    let claim = seed_group_claim(&pool, world.actor, world.target_group, "subject").await;
    let state = split_state(&pool).await;

    // Un-backdate the group. Everything else about the world is unchanged, so
    // the refusal is attributable to maturity alone.
    sqlx::query("UPDATE groups SET created_at = now() WHERE id = $1")
        .bind(world.target_group)
        .execute(&pool)
        .await
        .expect("re-date the target group");

    let err = create_plan(
        ViewerExtractor(Viewer::resolve(&pool, world.actor).await.expect("resolve")),
        State(state),
        Some(axum::Extension(world.auth())),
        Json(plan_body(world.target_group, vec![claim])),
    )
    .await
    .expect_err("a target group younger than the threshold must be refused");
    assert!(
        matches!(&err, ApiError::Forbidden { reason } if reason.contains("pre-exist")),
        "expected the maturity refusal, got {err:?}"
    );
}

// ===========================================================================
// Request validation.
// ===========================================================================

/// FINAL-PLAN §3.1's ceilings reach the wire as a 400, not as a truncation, and
/// a `saved_query` seed is a 501.
#[sqlx::test(migrations = "../../migrations")]
async fn the_request_ceilings_and_the_unimplemented_selector_reach_the_wire(pool: PgPool) {
    let world = World::seed(&pool).await;
    let claim = seed_group_claim(&pool, world.actor, world.target_group, "subject").await;
    let state = split_state(&pool).await;

    let mut body = plan_body(world.target_group, vec![claim]);
    body.closure = Some(ClosureBody {
        edge_types: None,
        direction: None,
        max_depth: Some(7),
        node_cap: None,
    });
    let err = create_plan(
        ViewerExtractor(Viewer::resolve(&pool, world.actor).await.expect("resolve")),
        State(state.clone()),
        Some(axum::Extension(world.auth())),
        Json(body),
    )
    .await
    .expect_err("max_depth above the system ceiling must be refused");
    assert!(
        matches!(&err, ApiError::BadRequest { message } if message.contains("max_depth")),
        "the ceiling must be a 400 naming the parameter, not a clamp; got {err:?}"
    );

    let mut body = plan_body(world.target_group, vec![claim]);
    body.seeds = PlanSeeds {
        ids: None,
        predicate: None,
        saved_query: Some(serde_json::json!({ "name": "nda-corpus" })),
    };
    let err = create_plan(
        ViewerExtractor(Viewer::resolve(&pool, world.actor).await.expect("resolve")),
        State(state),
        Some(axum::Extension(world.auth())),
        Json(body),
    )
    .await
    .expect_err("a saved_query seed must be refused");
    assert!(
        matches!(&err, ApiError::NotImplemented { feature } if feature.contains("saved_query")),
        "FINAL-PLAN §6.5.1 ships the schema slot and not the semantics; got {err:?}"
    );
}

/// A seed set larger than `closure.node_cap` is REFUSED, not truncated.
///
/// The predicate arm goes through `ClaimRepository::list_by_labels`, which takes
/// a `LIMIT` and no total ordering — so a truncated seed set would be an
/// ARBITRARY subset, frozen into a plan and digested as if the operator had
/// chosen it. This is the same refusal `select_closure` makes about the closure,
/// one layer earlier, and it is the direction FINAL-PLAN §3.1 names: a 400, not
/// a truncation.
///
/// Both arms are asserted. The `ids` arm is exact by construction and refuses on
/// length; the `predicate` arm cannot know the true cardinality without asking
/// for one row more than the cap allows.
#[sqlx::test(migrations = "../../migrations")]
async fn a_seed_set_larger_than_the_node_cap_is_refused_rather_than_truncated(pool: PgPool) {
    let world = World::seed(&pool).await;
    let state = split_state(&pool).await;

    let mut labelled = Vec::new();
    for i in 0..3 {
        let id = seed_group_claim(
            &pool,
            world.actor,
            world.target_group,
            &format!("labelled {i}"),
        )
        .await;
        sqlx::query("UPDATE claims SET labels = ARRAY['pr-overflow'] WHERE id = $1")
            .bind(id)
            .execute(&pool)
            .await
            .expect("label the claim");
        labelled.push(id);
    }

    let tiny_cap = ClosureBody {
        edge_types: None,
        direction: None,
        max_depth: None,
        node_cap: Some(2),
    };

    // CALIBRATION: the same predicate under a cap that FITS is accepted, so the
    // refusals below are attributable to the cap and not to the selector.
    let mut ok_body = plan_body(world.target_group, vec![]);
    ok_body.seeds = predicate_seeds();
    ok_body.closure = Some(ClosureBody {
        node_cap: Some(10),
        ..tiny_cap.clone()
    });
    let (status, _) = create_plan(
        ViewerExtractor(Viewer::resolve(&pool, world.actor).await.expect("resolve")),
        State(state.clone()),
        Some(axum::Extension(world.auth())),
        Json(ok_body),
    )
    .await
    .expect("CALIBRATION: three seeds under a cap of ten must be accepted");
    assert_eq!(status, axum::http::StatusCode::CREATED);

    let mut body = plan_body(world.target_group, vec![]);
    body.seeds = predicate_seeds();
    body.closure = Some(tiny_cap.clone());
    let err = create_plan(
        ViewerExtractor(Viewer::resolve(&pool, world.actor).await.expect("resolve")),
        State(state.clone()),
        Some(axum::Extension(world.auth())),
        Json(body),
    )
    .await
    .expect_err("a predicate matching more claims than node_cap must be refused");
    assert!(
        matches!(&err, ApiError::BadRequest { message } if message.contains("seeds.predicate")),
        "the refusal must name the SELECTOR, so the operator narrows the right thing; got {err:?}"
    );

    let mut body = plan_body(world.target_group, labelled);
    body.closure = Some(tiny_cap);
    let err = create_plan(
        ViewerExtractor(Viewer::resolve(&pool, world.actor).await.expect("resolve")),
        State(state),
        Some(axum::Extension(world.auth())),
        Json(body),
    )
    .await
    .expect_err("an explicit id list longer than node_cap must be refused");
    assert!(
        matches!(&err, ApiError::BadRequest { message } if message.contains("seeds.ids")),
        "expected the ids-arm refusal, got {err:?}"
    );
}

// ===========================================================================
// Operator decision D9 (batch W12a): the lifecycle is dark on a request unit
// ===========================================================================

/// **Without a maintenance pool -- every real `server` under D9 -- every
/// privatization lifecycle route answers 501 MOVED and writes nothing, even on
/// a PRIVILEGED application DSN.**
///
/// The state here is `split_state`'s shape WITHOUT the attached maintenance
/// pool: its `ScopedPool` is the superuser test pool, i.e. the posture of a
/// deployment whose application DSN can bypass row security (any deployment
/// before its app-role move). Before D9's gate in `AppState::maintenance_viewer`,
/// `ScopedPool`'s fallback would have leased that privileged pool and kept
/// serving the lifecycle. Asserted: the typed MOVED error for a create, a
/// read, a list and an approve; the wire contract (status 501, the JSON body);
/// and that no plan row was written.
#[sqlx::test(migrations = "../../migrations")]
async fn the_lifecycle_is_not_served_without_a_maintenance_pool(pool: PgPool) {
    let world = World::seed(&pool).await;
    let claim = seed_group_claim(&pool, world.actor, world.target_group, "d9 dark").await;
    let raw = downgraded_pool(&pool, "epigraph_app").await;
    let mut state = AppState::with_db(raw, ApiConfig::default());
    state.scoped = Some(scoped_pool(&pool).await);
    let privileged: bool = sqlx::query_scalar("SELECT public.epigraph_bypass()")
        .fetch_one(state.scoped.as_ref().expect("scoped").inner())
        .await
        .expect("probe the scoped pool");
    assert!(
        privileged,
        "CALIBRATION: the application DSN here is privileged, so a 501 is the D9 gate and not \
         an unprivileged pool"
    );
    assert!(!state.serves_maintenance_surface());
    let viewer = || async {
        ViewerExtractor(
            Viewer::resolve(&pool, world.actor)
                .await
                .expect("resolve the actor"),
        )
    };
    let plans_before: i64 = sqlx::query_scalar("SELECT count(*) FROM privatization_plans")
        .fetch_one(&pool)
        .await
        .expect("count plans");

    let expect_moved = |surface: &str, err: ApiError| match err {
        ApiError::MaintenanceSurfaceNotServed {
            surface: s,
            runs_on_kind,
            runs_on_name,
        } => {
            assert_eq!(s, surface);
            assert_eq!(runs_on_kind, "none", "the lifecycle has no serving unit");
            assert_eq!(
                runs_on_name,
                epigraph_api::errors::PRIVATIZATION_LIFECYCLE_NOT_SERVED
            );
        }
        other => panic!("{surface} answered {other:?}, not MOVED"),
    };

    let err = create_plan(
        viewer().await,
        State(state.clone()),
        Some(axum::Extension(world.auth())),
        Json(plan_body(world.target_group, vec![claim])),
    )
    .await
    .expect_err("create_plan was served");
    expect_moved("create_plan", err);
    let err = get_plan(
        viewer().await,
        State(state.clone()),
        Some(axum::Extension(world.auth())),
        Path(Uuid::new_v4()),
    )
    .await
    .expect_err("get_plan was served");
    expect_moved("get_plan", err);
    let err = list_plans(
        viewer().await,
        State(state.clone()),
        Some(axum::Extension(world.auth())),
        Query(PlanListQuery::default()),
    )
    .await
    .expect_err("list_plans was served");
    expect_moved("list_plans", err);
    let err = approve_plan(
        viewer().await,
        State(state.clone()),
        Some(axum::Extension(world.auth())),
        Path(Uuid::new_v4()),
    )
    .await
    .expect_err("approve_plan was served");
    expect_moved("approve_plan", err);

    // The wire contract.
    let resp = axum::response::IntoResponse::into_response(
        ApiError::privatization_lifecycle_not_served("create_plan"),
    );
    assert_eq!(resp.status(), axum::http::StatusCode::NOT_IMPLEMENTED);
    let body = http_body_util::BodyExt::collect(resp.into_body())
        .await
        .expect("body")
        .to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&body).expect("JSON body");
    assert_eq!(json["error"], "maintenance_surface_not_served", "{json}");
    assert_eq!(
        json["runs_on"],
        serde_json::json!({
            "kind": "none",
            "name": epigraph_api::errors::PRIVATIZATION_LIFECYCLE_NOT_SERVED,
        }),
        "{json}"
    );
    assert_eq!(json["retryable"], false, "{json}");
    assert_eq!(json["decision"], "D9", "{json}");

    let plans_after: i64 = sqlx::query_scalar("SELECT count(*) FROM privatization_plans")
        .fetch_one(&pool)
        .await
        .expect("count plans");
    assert_eq!(plans_after, plans_before, "a MOVED route wrote a plan");
}

// ===========================================================================
// Fixtures local to this file
// ===========================================================================

/// An `AppState` whose `scoped` pool is stamped-but-superuser and whose raw
/// `db_pool` is filtered-but-unstamped.
///
/// The same shape `claims_query_scoped_read.rs`, `lineage_scoped_read.rs` and
/// `search_voids_methods_scoped_read.rs` build, and for the same reason: it is
/// the only `AppState` in the test suite on which `read_as` and
/// `maintenance_viewer` do not refuse.
///
/// The superuser pool is ATTACHED as the maintenance pool: under operator
/// decision D9 (batch W12a) a real `server` attaches none, and the lifecycle
/// answers 501 MOVED (`the_lifecycle_is_not_served_without_a_maintenance_pool`
/// below). The suites here exercise the handlers behind that gate.
async fn split_state(pool: &PgPool) -> AppState {
    let raw = downgraded_pool(pool, "epigraph_app").await;
    let scoped = scoped_pool(pool).await.with_maintenance_pool(pool.clone());

    let mut state = AppState::with_db(raw, ApiConfig::default());
    state.scoped = Some(scoped);

    assert!(
        state.scoped.is_some(),
        "CALIBRATION: AppState.scoped must be populated, or read_as refuses and every handler \
         here returns 500"
    );
    let raw_user: String = sqlx::query_scalar("SELECT current_user")
        .fetch_one(&state.db_pool)
        .await
        .expect("current_user on the raw pool");
    assert_eq!(
        raw_user, "epigraph_app",
        "CALIBRATION: AppState.db_pool must be DOWNGRADED, or a handler reverted to it is \
         invisible"
    );
    state
}

/// The seeded world: an instance admin who administers a mature target group
/// with two other live admins.
struct World {
    actor: Uuid,
    target_group: Uuid,
}

impl World {
    async fn seed(pool: &PgPool) -> Self {
        let (actor, target_group) = seed_agent_with_group(pool, "pr-actor").await;
        viewer_fixture::grant_app_privileges(pool, "epigraph_app").await;

        sqlx::query("UPDATE groups SET created_at = now() - interval '48 hours' WHERE id = $1")
            .bind(target_group)
            .execute(pool)
            .await
            .expect("backdate the target group");
        add_admin(pool, target_group, "pr-co-1").await;
        add_admin(pool, target_group, "pr-co-2").await;

        // Since 123: a role:platform-custodian assignment of a registered human.
        viewer_fixture::make_custodian(pool, actor).await;

        Self {
            actor,
            target_group,
        }
    }

    fn auth(&self) -> AuthContext {
        auth_for(self.actor)
    }
}

/// An `AuthContext` carrying `instance:admin` for `agent`.
fn auth_for(agent: Uuid) -> AuthContext {
    AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: Some(agent),
        owner_id: None,
        client_type: ClientType::Agent,
        scopes: vec!["instance:admin".to_string(), "claims:read".to_string()],
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    }
}

/// A minimal `restrict` plan body over explicit seed ids.
fn plan_body(target_group_id: Uuid, claims: Vec<Uuid>) -> CreatePlanRequest {
    CreatePlanRequest {
        mode: None,
        target_group_id,
        seeds: PlanSeeds {
            ids: Some(SeedIds { claims }),
            predicate: None,
            saved_query: None,
        },
        closure: None,
        on_conflict: None,
        pad_to: None,
    }
}

/// A `predicate` seed arm over the label the overflow test stamps.
fn predicate_seeds() -> PlanSeeds {
    PlanSeeds {
        ids: None,
        predicate: Some(SeedPredicate {
            labels: vec!["pr-overflow".to_string()],
            exclude_labels: Vec::new(),
            current_only: Some(true),
            agent_id: None,
            properties_contains: None,
            created_before: None,
        }),
        saved_query: None,
    }
}

/// Add a live `role='admin'` membership to `group`.
async fn add_admin(pool: &PgPool, group: Uuid, label: &str) -> Uuid {
    let (agent, _) = seed_agent_with_group(pool, label).await;
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'admin')",
    )
    .bind(group)
    .bind(agent)
    .execute(pool)
    .await
    .expect("seed co-admin membership");
    agent
}

// ===========================================================================
// PR-18's apply-time surface: approve, apply, abort.
//
// Acceptance clauses 2 and 3 live here. Clause 4 does NOT, and its absence is
// the finding rather than an omission — see
// `an_instance_admin_who_does_not_administer_the_target_gets_404_not_409`.
// ===========================================================================

/// **Acceptance clause 3.** `approve` by the plan's own author is a `409`.
///
/// Two independent controls say so and both are exercised. The handler compares
/// the actor with `created_by` and answers with a sentence; migration 080's
/// `pp_four_eyes` CHECK would raise `23514` on the same UPDATE if the handler
/// forgot. The assertion is on the 409 because that is the clause, and the
/// calibration below — a DIFFERENT admin's approval succeeding — is what makes
/// it a measurement of four-eyes rather than of an approve route that never
/// worked.
#[sqlx::test(migrations = "../../migrations")]
async fn approve_by_the_plans_own_author_is_refused_with_409(pool: PgPool) {
    let world = World::seed(&pool).await;
    let state = split_state(&pool).await;
    let claim = seed_public_claim(&pool, world.actor, "four eyes").await;

    let (_, Json(preview)) = create_plan(
        ViewerExtractor(Viewer::resolve(&pool, world.actor).await.expect("resolve")),
        State(state.clone()),
        Some(axum::Extension(world.auth())),
        Json(plan_body(world.target_group, vec![claim])),
    )
    .await
    .expect("create the plan");

    let err = approve_plan(
        ViewerExtractor(Viewer::resolve(&pool, world.actor).await.expect("resolve")),
        State(state.clone()),
        Some(axum::Extension(world.auth())),
        Path(preview.plan_id),
    )
    .await
    .expect_err("the author must not be able to approve their own plan");
    assert!(
        matches!(&err, ApiError::Conflict { reason } if reason.contains("created it")),
        "expected a four-eyes 409, got {err:?}"
    );

    // CALIBRATION. A second instance admin who also administers the target group
    // CAN approve. Without this the assertion above is satisfied by an approve
    // route that refuses everybody.
    let second = add_admin(&pool, world.target_group, "second-eyes").await;
    // Since 123: a role:platform-custodian assignment of a registered human.
    viewer_fixture::make_custodian(&pool, second).await;
    let Json(approved) = approve_plan(
        ViewerExtractor(Viewer::resolve(&pool, second).await.expect("resolve")),
        State(state),
        Some(axum::Extension(auth_for(second))),
        Path(preview.plan_id),
    )
    .await
    .expect("a second instance admin who administers the target group must be able to approve");
    assert_eq!(approved.state, "approved");
}

/// **Acceptance clause 2.** `apply` with a stale digest is a `409`.
///
/// The digest is the staleness token: it covers the SELECTION SET, so echoing
/// the wrong one means the caller is applying a plan whose contents they have
/// not seen. The calibration is the same request with the CORRECT digest
/// returning `202`, which is what tells a 409-for-everything apart from a 409
/// for the reason under test.
#[sqlx::test(migrations = "../../migrations")]
async fn apply_with_a_stale_digest_is_refused_with_409(pool: PgPool) {
    let world = World::seed(&pool).await;
    let state = split_state(&pool).await;
    let claim = seed_public_claim(&pool, world.actor, "digest subject").await;
    retire_outbox_job(&pool, claim).await;

    let (_, Json(preview)) = create_plan(
        ViewerExtractor(Viewer::resolve(&pool, world.actor).await.expect("resolve")),
        State(state.clone()),
        Some(axum::Extension(world.auth())),
        Json(plan_body(world.target_group, vec![claim])),
    )
    .await
    .expect("create the plan");

    for wrong in [
        // A well-formed digest of a different set.
        format!("b3:{}", "00".repeat(32)),
        // A malformed token. The SAME 409, deliberately: both mean "you did not
        // echo this plan's digest", and splitting them tells a caller whether
        // their guess was well-formed.
        "not-a-digest".to_string(),
        preview.plan_digest.replace("b3:", ""),
    ] {
        let err = apply_plan(
            ViewerExtractor(Viewer::resolve(&pool, world.actor).await.expect("resolve")),
            State(state.clone()),
            Some(axum::Extension(world.auth())),
            Path(preview.plan_id),
            Json(ApplyRequest {
                plan_digest: wrong.clone(),
                acknowledge_author_loss: None,
            }),
        )
        .await
        .expect_err("a stale or malformed digest must be refused");
        assert!(
            matches!(&err, ApiError::Conflict { .. }),
            "expected a 409 for digest {wrong:?}, got {err:?}"
        );
    }

    let plan_state: String =
        sqlx::query_scalar("SELECT state FROM privatization_plans WHERE id = $1")
            .bind(preview.plan_id)
            .fetch_one(&pool)
            .await
            .expect("read the plan state");
    assert_eq!(
        plan_state, "previewed",
        "a refused apply must not move the plan"
    );
    let queued: i64 = sqlx::query_scalar("SELECT count(*) FROM jobs")
        .fetch_one(&pool)
        .await
        .expect("count jobs");
    assert_eq!(queued, 0, "a refused apply must enqueue nothing");

    // CALIBRATION: the correct digest is accepted.
    let (status, Json(dispatched)) = apply_plan(
        ViewerExtractor(Viewer::resolve(&pool, world.actor).await.expect("resolve")),
        State(state),
        Some(axum::Extension(world.auth())),
        Path(preview.plan_id),
        Json(ApplyRequest {
            plan_digest: preview.plan_digest.clone(),
            acknowledge_author_loss: None,
        }),
    )
    .await
    .expect("the plan's own digest must be accepted");
    assert_eq!(status, axum::http::StatusCode::ACCEPTED);
    assert_eq!(dispatched.state, "applying");
}

/// `apply` writes the `security_events` row the handler's sixth condition looks
/// for, flips the plan and enqueues exactly one job — all or nothing.
///
/// The three are asserted together because they are ONE transaction and the
/// reason they are is the sixth condition: an event that commits while the flip
/// rolls back leaves a correlation id that would authorise a plan nobody
/// dispatched.
#[sqlx::test(migrations = "../../migrations")]
async fn apply_writes_the_event_flips_the_plan_and_enqueues_one_job(pool: PgPool) {
    let world = World::seed(&pool).await;
    let state = split_state(&pool).await;
    let claim = seed_public_claim(&pool, world.actor, "dispatch subject").await;
    retire_outbox_job(&pool, claim).await;

    let (_, Json(preview)) = create_plan(
        ViewerExtractor(Viewer::resolve(&pool, world.actor).await.expect("resolve")),
        State(state.clone()),
        Some(axum::Extension(world.auth())),
        Json(plan_body(world.target_group, vec![claim])),
    )
    .await
    .expect("create the plan");

    let (_, Json(dispatched)) = apply_plan(
        ViewerExtractor(Viewer::resolve(&pool, world.actor).await.expect("resolve")),
        State(state.clone()),
        Some(axum::Extension(world.auth())),
        Path(preview.plan_id),
        Json(ApplyRequest {
            plan_digest: preview.plan_digest.clone(),
            acknowledge_author_loss: None,
        }),
    )
    .await
    .expect("apply");

    let attributed: Option<Uuid> = sqlx::query_scalar(
        "SELECT agent_id FROM security_events \
          WHERE event_type = 'privatization_dispatch' AND correlation_id = $1",
    )
    .bind(&dispatched.correlation_id)
    .fetch_optional(&pool)
    .await
    .expect("read the dispatch event");
    assert_eq!(
        attributed,
        Some(world.actor),
        "the dispatch must be audited and attributed, or the handler refuses it on condition 6"
    );

    let (job_type, payload): (String, serde_json::Value) =
        sqlx::query_as("SELECT job_type, payload FROM jobs WHERE id = $1")
            .bind(dispatched.job_id)
            .fetch_one(&pool)
            .await
            .expect("read the enqueued job");
    assert_eq!(job_type, "privatization_apply");
    assert_eq!(
        payload["PrivatizationApply"]["correlation_id"],
        serde_json::json!(dispatched.correlation_id),
        "the correlation id must ride in the payload; `privatization_plans` has no column for it"
    );

    let jobs: i64 = sqlx::query_scalar("SELECT count(*) FROM jobs")
        .fetch_one(&pool)
        .await
        .expect("count jobs");
    assert_eq!(jobs, 1, "exactly one job per dispatch");

    // A second apply against a plan that is already `applying` is refused by the
    // conditional flip, so two operators racing cannot enqueue two runs.
    let err = apply_plan(
        ViewerExtractor(Viewer::resolve(&pool, world.actor).await.expect("resolve")),
        State(state),
        Some(axum::Extension(world.auth())),
        Path(preview.plan_id),
        Json(ApplyRequest {
            plan_digest: preview.plan_digest,
            acknowledge_author_loss: None,
        }),
    )
    .await
    .expect_err("a plan already applying must not be dispatched twice");
    assert!(matches!(&err, ApiError::Conflict { .. }), "got {err:?}");
}

/// The job `apply` enqueues survives its own dequeue and reaches a handler.
///
/// # Why this goes through `PostgresJobQueue::dequeue` and not through
/// `JobHandler::handle`
///
/// Every other regression in this slice constructs the handler and calls it
/// directly, which is correct for what those tests measure and structurally
/// blind to this: `JobRunner`'s worker loop evaluates
/// `job.retry_count >= job.max_retries` and marks the job `failed` BEFORE it
/// looks a handler up, so a row whose two columns are both `0` is failed without
/// the handler ever running. The route would still write its `security_events`
/// row, flip the plan to `applying` and return `202` with a job id, and nothing
/// would ever move a claim — with no automatic recovery, because
/// `recover_stale_jobs` only resets jobs in `state='running'`.
///
/// So the assertion is on the row as the QUEUE reads it back: the runner's
/// precondition, `retry_count < max_retries`, must hold at first dequeue. That
/// is the invariant, stated where the invariant lives, rather than a restatement
/// of the literal in the INSERT.
#[sqlx::test(migrations = "../../migrations")]
async fn the_enqueued_job_satisfies_the_runners_precondition_at_first_dequeue(pool: PgPool) {
    use epigraph_jobs::{JobQueue, PostgresJobQueue};

    let world = World::seed(&pool).await;
    let state = split_state(&pool).await;
    let claim = seed_public_claim(&pool, world.actor, "dequeue subject").await;
    retire_outbox_job(&pool, claim).await;

    let (_, Json(preview)) = create_plan(
        ViewerExtractor(Viewer::resolve(&pool, world.actor).await.expect("resolve")),
        State(state.clone()),
        Some(axum::Extension(world.auth())),
        Json(plan_body(world.target_group, vec![claim])),
    )
    .await
    .expect("create the plan");

    let (_, Json(dispatched)) = apply_plan(
        ViewerExtractor(Viewer::resolve(&pool, world.actor).await.expect("resolve")),
        State(state),
        Some(axum::Extension(world.auth())),
        Path(preview.plan_id),
        Json(ApplyRequest {
            plan_digest: preview.plan_digest,
            acknowledge_author_loss: None,
        }),
    )
    .await
    .expect("apply");

    let queue = PostgresJobQueue::new(pool.clone());
    let job = queue
        .dequeue()
        .await
        .expect("the enqueued job must be dequeueable");
    assert_eq!(job.id, dispatched.job_id.into());
    assert_eq!(job.job_type, "privatization_apply");
    assert!(
        job.retry_count < job.max_retries,
        "the runner fails a job whose retry_count has already reached max_retries, BEFORE it \
         invokes the handler — so a job dequeued with retry_count={} and max_retries={} would \
         never run, and the 202 this dispatch returned would be a privatization that never \
         happens",
        job.retry_count,
        job.max_retries
    );
    assert_eq!(
        job.max_retries, 1,
        "one attempt and no retry ladder: recovery from a partial apply is the stale-job reaper \
         re-dispatching, which re-runs the full re-validation"
    );
}

/// `abort` stops a running plan and is refused on one that is not running.
///
/// §6.5.5: abort "sets `state='failed'`; the applied prefix stays applied". It
/// is deliberately not an undo — the undo is `revert`, which echoes the digest
/// and is separately audited.
#[sqlx::test(migrations = "../../migrations")]
async fn abort_stops_a_running_plan_and_refuses_one_that_is_not(pool: PgPool) {
    let world = World::seed(&pool).await;
    let state = split_state(&pool).await;
    let claim = seed_public_claim(&pool, world.actor, "abort subject").await;

    let (_, Json(preview)) = create_plan(
        ViewerExtractor(Viewer::resolve(&pool, world.actor).await.expect("resolve")),
        State(state.clone()),
        Some(axum::Extension(world.auth())),
        Json(plan_body(world.target_group, vec![claim])),
    )
    .await
    .expect("create the plan");

    let err = abort_plan(
        ViewerExtractor(Viewer::resolve(&pool, world.actor).await.expect("resolve")),
        State(state.clone()),
        Some(axum::Extension(world.auth())),
        Path(preview.plan_id),
    )
    .await
    .expect_err("a previewed plan is not running and cannot be aborted");
    assert!(matches!(&err, ApiError::Conflict { .. }), "got {err:?}");

    let _ = apply_plan(
        ViewerExtractor(Viewer::resolve(&pool, world.actor).await.expect("resolve")),
        State(state.clone()),
        Some(axum::Extension(world.auth())),
        Path(preview.plan_id),
        Json(ApplyRequest {
            plan_digest: preview.plan_digest,
            acknowledge_author_loss: None,
        }),
    )
    .await
    .expect("apply");

    let Json(aborted) = abort_plan(
        ViewerExtractor(Viewer::resolve(&pool, world.actor).await.expect("resolve")),
        State(state),
        Some(axum::Extension(world.auth())),
        Path(preview.plan_id),
    )
    .await
    .expect("a running plan can be aborted");
    assert_eq!(aborted.state, "failed");

    let actions: Vec<String> =
        sqlx::query_scalar("SELECT action FROM privatization_audit WHERE plan_id = $1 ORDER BY id")
            .bind(preview.plan_id)
            .fetch_all(&pool)
            .await
            .expect("read the audit trail");
    assert!(
        actions.iter().any(|a| a == "plan.dispatch") && actions.iter().any(|a| a == "plan.abort"),
        "both the dispatch and the abort must be audited, got {actions:?}"
    );
}

/// **Acceptance clause 4, and the divergence it produces.** An instance admin
/// who does NOT administer the target group is refused — and NOT with the `409`
/// the plan specifies.
///
/// FINAL-PLAN's PR-18 acceptance line asks for a 409 on "approve by an instance
/// admin who is not an admin of the target group". This build cannot answer that
/// way, because two earlier controls answer first and both of them are the §6.6
/// conjunction rather than the four-eyes rule:
///
/// * in PRODUCTION, migration 087's `privatization_plans_read` requires
///   instance-admin AND group-admin-of-target, so the plan is not visible and
///   `load_plan_for_actor` answers `404`;
/// * on ANY connection where that policy does not bind — including this fixture,
///   whose `scoped` pool is the `#[sqlx::test]` superuser — `require_plan_authority`
///   answers `403` on §6.6's fourth condition.
///
/// Both are strictly MORE conservative than the specified 409: a 409 would have
/// to tell a caller that a plan they may not read exists, and distinguishing
/// "wrong approver" from "no such plan" is an existence oracle over every other
/// admin's plans. The assertion is therefore on the DISJUNCTION, with 409
/// excluded by name, and the divergence is recorded in
/// `docs/tenancy/progress.json` rather than papered over.
#[sqlx::test(migrations = "../../migrations")]
async fn an_instance_admin_who_does_not_administer_the_target_is_refused_but_not_with_409(
    pool: PgPool,
) {
    let world = World::seed(&pool).await;
    let state = split_state(&pool).await;
    let claim = seed_public_claim(&pool, world.actor, "outsider subject").await;

    let (_, Json(preview)) = create_plan(
        ViewerExtractor(Viewer::resolve(&pool, world.actor).await.expect("resolve")),
        State(state.clone()),
        Some(axum::Extension(world.auth())),
        Json(plan_body(world.target_group, vec![claim])),
    )
    .await
    .expect("create the plan");

    // An instance admin with no membership in the target group at all.
    let (outsider, _) = seed_agent_with_group(&pool, "outsider").await;
    // Since 123: a role:platform-custodian assignment of a registered human.
    viewer_fixture::make_custodian(&pool, outsider).await;

    let err = approve_plan(
        ViewerExtractor(Viewer::resolve(&pool, outsider).await.expect("resolve")),
        State(state),
        Some(axum::Extension(auth_for(outsider))),
        Path(preview.plan_id),
    )
    .await
    .expect_err("an instance admin who does not administer the target must be refused");
    assert!(
        matches!(&err, ApiError::Forbidden { .. } | ApiError::NotFound { .. }),
        "expected the §6.6 check or the read policy to answer, got {err:?}"
    );
    assert!(
        !matches!(&err, ApiError::Conflict { .. }),
        "a 409 here would mean the caller learned that a plan they may not read exists, which is \
         the cross-tenant read FINAL-PLAN §6.5.2 records"
    );

    let plan_state: String =
        sqlx::query_scalar("SELECT state FROM privatization_plans WHERE id = $1")
            .bind(preview.plan_id)
            .fetch_one(&pool)
            .await
            .expect("read the plan state");
    assert_eq!(
        plan_state, "previewed",
        "a refused approve must not move the plan"
    );
}

/// Migration 123: every privatization plan WRITE is a custodial act. Creating
/// a plan, approving, applying (the dispatch), aborting and reverting it each
/// record one `platform.custodial_act` naming the acting custodian's live
/// assignment, the act and the plan, in the write's own transaction; a caller
/// whose assignment has ended is refused at condition 2 ("not a platform
/// custodian") and writes nothing. An assignment that ends BETWEEN the
/// authority check and the write (here: inside the dispatch's own
/// transaction) is the record's `CUS04`, answered 403 with the whole dispatch
/// rolled back (review TST-MTC-7).
///
/// Verified to fail: the create handler's `record_custodial_act` call removed
/// -> no act for the plan; the approve handler's removed -> no transition act;
/// the dispatch's removed -> no apply or revert act; the abort's removed -> no
/// abort act; the helper's CUS04 arm removed (every error through
/// `plan_write_error`) -> the race answers 500, not 403.
#[sqlx::test(migrations = "../../migrations")]
async fn plan_writes_are_recorded_as_custodial_acts(pool: PgPool) {
    let world = World::seed(&pool).await;
    let state = split_state(&pool).await;
    let claim = seed_public_claim(&pool, world.actor, "custodial act subject").await;
    let actor_assignment = viewer_fixture::make_custodian(&pool, world.actor).await;

    let (_, Json(preview)) = create_plan(
        ViewerExtractor(Viewer::resolve(&pool, world.actor).await.expect("resolve")),
        State(state.clone()),
        Some(axum::Extension(world.auth())),
        Json(plan_body(world.target_group, vec![claim])),
    )
    .await
    .expect("create the plan");
    let acts = |plan: Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query_as::<_, (Uuid, String, String)>(
                "SELECT agent_id, details->>'assignment_id', details->>'act' \
                   FROM security_events \
                  WHERE event_type = 'platform.custodial_act' AND details->>'target' = $1::text \
                  ORDER BY created_at, id",
            )
            .bind(plan)
            .fetch_all(&pool)
            .await
            .expect("acts")
        }
    };
    assert_eq!(
        acts(preview.plan_id).await,
        vec![(
            world.actor,
            actor_assignment.to_string(),
            "privatization.plan_create".to_string()
        )],
        "the create is one custodial act naming the actor's assignment"
    );

    let second = add_admin(&pool, world.target_group, "second-eyes").await;
    let second_assignment = viewer_fixture::make_custodian(&pool, second).await;
    let _ = approve_plan(
        ViewerExtractor(Viewer::resolve(&pool, second).await.expect("resolve")),
        State(state.clone()),
        Some(axum::Extension(auth_for(second))),
        Path(preview.plan_id),
    )
    .await
    .expect("a second custodian approves");
    let recorded = acts(preview.plan_id).await;
    assert_eq!(recorded.len(), 2, "{recorded:?}");
    assert_eq!(
        recorded[1],
        (
            second,
            second_assignment.to_string(),
            "privatization.plan_transition".to_string()
        ),
        "the approval is a custodial act of the approver's assignment"
    );

    // Apply (the dispatch), abort, revert: one act each, by the actor.
    let transitions = |plan: Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query_as::<_, (Uuid, String, String)>(
                "SELECT agent_id, details->>'assignment_id', details->'details'->>'transition' \
                   FROM security_events \
                  WHERE event_type = 'platform.custodial_act' AND details->>'target' = $1::text \
                    AND details->>'act' = 'privatization.plan_transition' \
                  ORDER BY created_at, id",
            )
            .bind(plan)
            .fetch_all(&pool)
            .await
            .expect("transitions")
        }
    };
    let digest = preview.plan_digest.clone();
    let _ = apply_plan(
        ViewerExtractor(Viewer::resolve(&pool, world.actor).await.expect("resolve")),
        State(state.clone()),
        Some(axum::Extension(world.auth())),
        Path(preview.plan_id),
        Json(ApplyRequest {
            plan_digest: digest.clone(),
            acknowledge_author_loss: None,
        }),
    )
    .await
    .expect("apply");
    let _ = abort_plan(
        ViewerExtractor(Viewer::resolve(&pool, world.actor).await.expect("resolve")),
        State(state.clone()),
        Some(axum::Extension(world.auth())),
        Path(preview.plan_id),
    )
    .await
    .expect("abort the running plan");
    // The race: the assignment ends INSIDE the revert's dispatch transaction,
    // after the authority check (a test trigger on the dispatch's audit row).
    // The record refuses (CUS04): a 403, and nothing of the dispatch survives.
    sqlx::raw_sql(
        "CREATE FUNCTION test_end_on_dispatch() RETURNS trigger LANGUAGE plpgsql AS $$ \
         BEGIN \
           IF NEW.action = 'plan.dispatch' THEN \
             UPDATE role_assignments SET revoked_at = now(), revoked_by = session_user, \
                    revoked_reason = 'ended mid-dispatch' \
              WHERE holder_person_id = NEW.actor_agent_id AND revoked_at IS NULL; \
           END IF; \
           RETURN NEW; \
         END $$; \
         CREATE TRIGGER test_end_on_dispatch AFTER INSERT ON privatization_audit \
           FOR EACH ROW EXECUTE FUNCTION test_end_on_dispatch();",
    )
    .execute(&pool)
    .await
    .expect("a test trigger that ends the actor's assignment mid-dispatch");
    let revert = || {
        let (pool, state, digest) = (pool.clone(), state.clone(), digest.clone());
        let (actor, auth, plan) = (world.actor, world.auth(), preview.plan_id);
        async move {
            epigraph_api::routes::privatization::revert_plan(
                ViewerExtractor(Viewer::resolve(&pool, actor).await.expect("resolve")),
                State(state),
                Some(axum::Extension(auth)),
                Path(plan),
                Json(epigraph_api::routes::privatization::RevertRequest {
                    plan_digest: digest,
                }),
            )
            .await
        }
    };
    let raced_err = revert()
        .await
        .expect_err("an assignment ended mid-dispatch refuses the dispatch");
    assert!(
        matches!(&raced_err, ApiError::Forbidden { reason } if reason == "not a platform custodian"),
        "CUS04 is the caller's 403: {raced_err:?}"
    );
    sqlx::raw_sql(
        "DROP TRIGGER test_end_on_dispatch ON privatization_audit; \
         DROP FUNCTION test_end_on_dispatch();",
    )
    .execute(&pool)
    .await
    .expect("drop the test trigger");
    let (raced_state, dispatch_rows, still_live): (String, i64, bool) = sqlx::query_as(
        "SELECT (SELECT state FROM privatization_plans WHERE id = $1), \
                (SELECT count(*) FROM privatization_audit \
                  WHERE plan_id = $1 AND action = 'plan.dispatch'), \
                (SELECT revoked_at IS NULL FROM role_assignments WHERE id = $2)",
    )
    .bind(preview.plan_id)
    .bind(actor_assignment)
    .fetch_one(&pool)
    .await
    .expect("read back");
    assert_eq!(
        (raced_state.as_str(), dispatch_rows, still_live),
        ("failed", 1, true),
        "the refused revert rolled back whole, the test's own end included"
    );

    let _ = revert().await.expect("revert the aborted plan");
    let mine = actor_assignment.to_string();
    assert_eq!(
        transitions(preview.plan_id).await,
        vec![
            (second, second_assignment.to_string(), "approve".to_string()),
            (world.actor, mine.clone(), "dispatch".to_string()),
            (world.actor, mine.clone(), "abort".to_string()),
            (world.actor, mine, "dispatch".to_string()),
        ],
        "apply, abort and revert are each one custodial act of the actor's assignment"
    );

    // An ended assignment: refused at condition 2, nothing written.
    let ended: bool =
        sqlx::query_scalar("SELECT public.epigraph_end_role_assignment($1, 'test end')")
            .bind(actor_assignment)
            .fetch_one(&pool)
            .await
            .expect("end the actor's assignment");
    assert!(ended);
    let other = seed_public_claim(&pool, world.actor, "a second subject").await;
    let err = create_plan(
        ViewerExtractor(Viewer::resolve(&pool, world.actor).await.expect("resolve")),
        State(state),
        Some(axum::Extension(world.auth())),
        Json(plan_body(world.target_group, vec![other])),
    )
    .await
    .expect_err("an ended custodian creates nothing");
    assert!(
        matches!(&err, ApiError::Forbidden { reason } if reason == "not a platform custodian"),
        "{err:?}"
    );
}
