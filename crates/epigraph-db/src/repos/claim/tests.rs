use super::*;

/// [`is_telemetry_shaped`] against the cases on which `EMBEDDABLE_POPULATION`'s
/// telemetry clauses decide: exact-case label, an `event` of any non-null
/// JSON type, a JSON-null `event`, and a `properties` that is not an object.
#[test]
fn is_telemetry_shaped_matches_the_population_predicate() {
    use serde_json::json;
    let none: &[String] = &[];
    let labelled = ["src:host".to_string(), "telemetry".to_string()];
    let cases: [(&[String], Option<serde_json::Value>, bool); 12] = [
        (none, None, false),
        (none, Some(json!({})), false),
        (none, Some(json!({"kind": "note"})), false),
        (none, Some(json!({"event": null})), false),
        (none, Some(json!({"event": "some_future_event"})), true),
        (none, Some(json!({"event": "container_exited"})), true),
        (none, Some(json!({"event": 0})), true),
        (none, Some(json!({"event": false})), true),
        (none, Some(json!({"event": {"kind": "x"}})), true),
        (none, Some(json!(["event"])), false),
        (&labelled, None, true),
        (
            &["Telemetry".to_string(), "telemetry-adjacent".to_string()],
            None,
            false,
        ),
    ];
    for (labels, properties, expected) in cases {
        assert_eq!(
            is_telemetry_shaped(labels, properties.as_ref()),
            expected,
            "labels {labels:?}, properties {properties:?}"
        );
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn test_claim_crud(_pool: sqlx::PgPool) {
    // Placeholder: full CRUD coverage is in tests/claim_tests.rs
}

#[sqlx::test(migrations = "../../migrations")]
async fn test_find_claims_needing_embeddings(pool: sqlx::PgPool) {
    let agent_id = sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO agents (public_key, display_name, agent_type, labels)
             VALUES (sha256(gen_random_uuid()::text::bytea), 'test-embed-regen', 'system', ARRAY['test'])
             RETURNING id"
    ).fetch_one(&pool).await.unwrap();

    let content = format!("test-embed-regen-{}", Uuid::new_v4());
    let claim_id = sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id, embedding)
             VALUES ($1, sha256($1::bytea), 0.5, $2, NULL)
             RETURNING id",
    )
    .bind(&content)
    .bind(agent_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    // Host-provenance telemetry must be EXCLUDED: one via the `telemetry`
    // label, one via the `properties->>'event'` marker (covers rows whose
    // label back-fill / post-submit PATCH never landed). (backlog a4aaa487)
    let tele_labeled = sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id, embedding, labels)
             VALUES ($1, sha256($1::bytea), 0.5, $2, NULL, ARRAY['telemetry','epiclaw'])
             RETURNING id",
    )
    .bind(format!(
        "Container epiclaw-x exited code 0 after 5ms {}",
        Uuid::new_v4()
    ))
    .bind(agent_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    let tele_event_prop = sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id, embedding, properties)
             VALUES ($1, sha256($1::bytea), 0.5, $2, NULL, '{\"event\":\"task_executed\"}'::jsonb)
             RETURNING id",
    )
    .bind(format!(
        "Task t-{} executed, status: completed",
        Uuid::new_v4()
    ))
    .bind(agent_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    let missing = ClaimRepository::find_claims_needing_embeddings(
        &pool,
        &crate::visibility::Viewer::test_bypass(crate::visibility::SystemReason::EmbeddingBackfill),
        &[],
        1000,
    )
    .await
    .unwrap();
    assert!(
        missing.iter().any(|(id, _)| *id == claim_id),
        "substantive claim must be returned"
    );
    assert!(
        !missing.iter().any(|(id, _)| *id == tele_labeled),
        "telemetry-labeled claim must be excluded"
    );
    assert!(
        !missing.iter().any(|(id, _)| *id == tele_event_prop),
        "event-property telemetry claim must be excluded"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn contents_by_ids_returns_current_only_and_skips_missing(pool: sqlx::PgPool) {
    let agent_id = sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO agents (public_key, display_name, agent_type, labels)
             VALUES (sha256(gen_random_uuid()::text::bytea), 'test-contents-by-ids', 'system', ARRAY['test'])
             RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .unwrap();

    let current_text = format!("current-claim-{}", Uuid::new_v4());
    let current_id = sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id, is_current)
             VALUES ($1, sha256($1::bytea), 0.5, $2, true)
             RETURNING id",
    )
    .bind(&current_text)
    .bind(agent_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    // A superseded (is_current = false) row must NOT be returned — the
    // rerank pool must never score retired claim text.
    let stale_text = format!("stale-claim-{}", Uuid::new_v4());
    let stale_id = sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id, is_current)
             VALUES ($1, sha256($1::bytea), 0.5, $2, false)
             RETURNING id",
    )
    .bind(&stale_text)
    .bind(agent_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    let absent_id = Uuid::new_v4();
    let map = ClaimRepository::contents_by_ids(
        &pool,
        &crate::visibility::Viewer::test_scoped(uuid::Uuid::nil(), vec![]),
        &[current_id, stale_id, absent_id],
    )
    .await
    .unwrap();

    assert_eq!(
        map.get(&current_id).map(String::as_str),
        Some(current_text.as_str()),
        "current claim content must be returned verbatim"
    );
    assert!(
        !map.contains_key(&stale_id),
        "non-current (superseded) claim must be absent from the map"
    );
    assert!(
        !map.contains_key(&absent_id),
        "id with no matching row must be absent from the map"
    );
    assert_eq!(
        map.len(),
        1,
        "only the single current claim should be present"
    );

    // Empty input short-circuits to an empty map without touching the DB.
    let empty = ClaimRepository::contents_by_ids(
        &pool,
        &crate::visibility::Viewer::test_scoped(uuid::Uuid::nil(), vec![]),
        &[],
    )
    .await
    .unwrap();
    assert!(empty.is_empty());
}

/// The sibling that does NOT filter `is_current`, and the reason it exists.
///
/// `routes/cross_source.rs::list_candidates` renders excerpts for a queue
/// of `match_candidates` rows that outlive the claims they name — nothing
/// prunes the queue when `supersede_claim` / `mark_duplicate` flips
/// `is_current`. Calling `contents_by_ids` there returns `None` for every
/// such pair, and `excerpt(None)` renders the literal
/// `"(claim not found)"` for a claim that exists. This test is the
/// discriminator between the two functions: swap the call under test to
/// `contents_by_ids` and the `stale_id` assertion fails.
#[sqlx::test(migrations = "../../migrations")]
async fn contents_by_ids_any_version_returns_superseded_rows_too(pool: sqlx::PgPool) {
    let agent_id = sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO agents (public_key, display_name, agent_type, labels)
             VALUES (sha256(gen_random_uuid()::text::bytea), 'test-any-version', 'system', ARRAY['test'])
             RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .unwrap();

    let current_text = format!("current-claim-{}", Uuid::new_v4());
    let current_id = sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id, is_current)
             VALUES ($1, sha256($1::bytea), 0.5, $2, true)
             RETURNING id",
    )
    .bind(&current_text)
    .bind(agent_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    let stale_text = format!("superseded-claim-{}", Uuid::new_v4());
    let stale_id = sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id, is_current)
             VALUES ($1, sha256($1::bytea), 0.5, $2, false)
             RETURNING id",
    )
    .bind(&stale_text)
    .bind(agent_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    let absent_id = Uuid::new_v4();
    let viewer = crate::visibility::Viewer::test_scoped(uuid::Uuid::nil(), vec![]);
    let map = ClaimRepository::contents_by_ids_any_version(
        &pool,
        &viewer,
        &[current_id, stale_id, absent_id],
    )
    .await
    .unwrap();

    assert_eq!(
        map.get(&stale_id).map(String::as_str),
        Some(stale_text.as_str()),
        "a superseded claim's content MUST come back — this is the whole difference from `contents_by_ids`, and the reason `list_candidates` calls this one"
    );
    assert_eq!(
        map.get(&current_id).map(String::as_str),
        Some(current_text.as_str()),
        "current rows are unaffected"
    );
    assert!(
        !map.contains_key(&absent_id),
        "an id naming no row is still absent"
    );
    assert_eq!(map.len(), 2);

    // The visibility predicate is NOT relaxed alongside the version scope.
    // A stranger's viewer (empty group set) must still be refused a
    // group-private superseded row.
    // A REAL group, not the world group: `claims_group_needs_real_group`
    // (migration 062) refuses `visibility = 'group'` paired with the
    // all-zero world group id, which is exactly what makes an unbackfilled
    // row unable to masquerade as private.
    let group_id: Uuid = sqlx::query_scalar(
        "INSERT INTO groups (display_name, did_key, public_key, kind, created_by_agent_id)
             VALUES ('t', 'did:epigraph:test:' || gen_random_uuid()::text, ''::bytea,
                     'personal', $1)
             RETURNING id",
    )
    .bind(agent_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    let private_text = format!("private-superseded-{}", Uuid::new_v4());
    let private_id = sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id, is_current,
                                 visibility, owner_group_id)
             VALUES ($1, sha256($1::bytea), 0.5, $2, false, 'group', $3)
             RETURNING id",
    )
    .bind(&private_text)
    .bind(agent_id)
    .bind(group_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    let stranger_map = ClaimRepository::contents_by_ids_any_version(&pool, &viewer, &[private_id])
        .await
        .unwrap();
    assert!(
        stranger_map.is_empty(),
        "dropping the `is_current` filter must not drop the visibility predicate with it"
    );

    let member = crate::visibility::Viewer::test_scoped(uuid::Uuid::nil(), vec![group_id]);
    let member_map = ClaimRepository::contents_by_ids_any_version(&pool, &member, &[private_id])
        .await
        .unwrap();
    assert_eq!(
        member_map.get(&private_id).map(String::as_str),
        Some(private_text.as_str()),
        "a member of the owning group must still read it — otherwise the assertion above is satisfied by a function that returns nothing"
    );
}

/// `hidden_claim_ids` is the Rust half of `EventRepository::list`'s rule,
/// used by `epigraph-api`'s webhook fan-out (and, until backlog 8fcc36a0,
/// to filter an in-process event store `list_events` merged). Its contract is narrower than "absent
/// from the visible set": an id naming NO row must not be reported, or the
/// caller would drop events for hard-deleted claims and agent ids.
///
/// **This is the OWNER-SIDE calibration and is NOT the acceptance test for
/// migration 086.** `#[sqlx::test]` hands out a pool connected as the
/// owning superuser, for whom RLS does not apply and `FORCE` is irrelevant,
/// so it returned exactly these answers before 086 and returns them after —
/// it cannot distinguish a working probe from a collapsed one. Its value is
/// the other direction: it proves the fixture can detect a hidden id at all.
/// The discriminating test is
/// `crates/epigraph-db/tests/rls_enforcement.rs::hidden_claim_ids_still_classifies_on_the_app_role_under_force`,
/// which runs under `SET SESSION AUTHORIZATION epigraph_app`.
#[sqlx::test(migrations = "../../migrations")]
async fn hidden_claim_ids_reports_existing_but_invisible_ids_only(pool: sqlx::PgPool) {
    let agent_id = sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO agents (public_key, display_name, agent_type, labels)
             VALUES (sha256(gen_random_uuid()::text::bytea), 'test-hidden-ids', 'system', ARRAY['test'])
             RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    // A REAL group, not the world group: `claims_group_needs_real_group`
    // (migration 062) refuses `visibility = 'group'` paired with the
    // all-zero world group id, which is exactly what makes an unbackfilled
    // row unable to masquerade as private.
    let group_id: Uuid = sqlx::query_scalar(
        "INSERT INTO groups (display_name, did_key, public_key, kind, created_by_agent_id)
             VALUES ('t', 'did:epigraph:test:' || gen_random_uuid()::text, ''::bytea,
                     'personal', $1)
             RETURNING id",
    )
    .bind(agent_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    let public_text = format!("public-{}", Uuid::new_v4());
    let public_id = sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id)
             VALUES ($1, sha256($1::bytea), 0.5, $2) RETURNING id",
    )
    .bind(&public_text)
    .bind(agent_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    let private_text = format!("private-{}", Uuid::new_v4());
    let private_id = sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id,
                                 visibility, owner_group_id)
             VALUES ($1, sha256($1::bytea), 0.5, $2, 'group', $3) RETURNING id",
    )
    .bind(&private_text)
    .bind(agent_id)
    .bind(group_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    let absent_id = Uuid::new_v4();
    let stranger = crate::visibility::Viewer::test_scoped(uuid::Uuid::nil(), vec![]);
    let hidden =
        ClaimRepository::hidden_claim_ids(&pool, &stranger, &[public_id, private_id, absent_id])
            .await
            .unwrap();

    assert!(
        hidden.contains(&private_id),
        "an existing row the viewer cannot read IS hidden"
    );
    assert!(!hidden.contains(&public_id), "a public row is not hidden");
    assert!(
        !hidden.contains(&absent_id),
        "an id naming no row has no owner to protect and must NOT be reported — reporting it would make the caller drop every event carrying an agent_id or a hard-deleted claim id"
    );
    assert_eq!(hidden.len(), 1);

    let member = crate::visibility::Viewer::test_scoped(uuid::Uuid::nil(), vec![group_id]);
    let for_member = ClaimRepository::hidden_claim_ids(&pool, &member, &[public_id, private_id])
        .await
        .unwrap();
    assert!(
        for_member.is_empty(),
        "nothing is hidden from a member of the owning group — without this, a function that reports EVERY id passes the assertions above"
    );
}

/// `get_by_id_conn` must report retirement state, not the old placeholder
/// defaults.
///
/// PR-23 makes the `*_conn` sibling the shape a conversion shard writes
/// when it moves a handler onto `AppState::read_as`, and this one used to
/// project seven columns where its pool-taking twin projects nine — so a
/// superseded claim came back reporting `is_current = true, supersedes =
/// None`. No gate could catch it: the dropped fields default to *plausible*
/// values instead of erroring, so the only failure is a widened answer.
///
/// Asserted against `get_by_id` on the same row rather than against
/// literals, so the two cannot drift apart again for either value of the
/// field. The CALIBRATION half is the retired row: without it, two
/// functions that both returned the defaults would agree and pass.
#[sqlx::test(migrations = "../../migrations")]
async fn get_by_id_conn_reports_the_same_retirement_state_as_get_by_id(pool: sqlx::PgPool) {
    let agent_id = sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO agents (public_key, display_name, agent_type, labels)
             VALUES (sha256(gen_random_uuid()::text::bytea), 'conn-parity', 'system', ARRAY['test'])
             RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .unwrap();

    let live_text = format!("live-{}", Uuid::new_v4());
    let live_id = sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id)
             VALUES ($1, sha256($1::bytea), 0.5, $2) RETURNING id",
    )
    .bind(&live_text)
    .bind(agent_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    // The retired row: is_current = false AND supersedes set, so both
    // dropped columns carry a value that differs from the default.
    let retired_text = format!("retired-{}", Uuid::new_v4());
    let retired_id = sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id,
                                 is_current, supersedes)
             VALUES ($1, sha256($1::bytea), 0.5, $2, false, $3) RETURNING id",
    )
    .bind(&retired_text)
    .bind(agent_id)
    .bind(live_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    let viewer = crate::visibility::Viewer::test_scoped(uuid::Uuid::nil(), vec![]);
    let mut conn = pool.acquire().await.unwrap();

    for id in [live_id, retired_id] {
        let via_pool = ClaimRepository::get_by_id(&pool, &viewer, ClaimId::from_uuid(id))
            .await
            .unwrap()
            .expect("public claim is readable");
        let via_conn = ClaimRepository::get_by_id_conn(&mut conn, &viewer, ClaimId::from_uuid(id))
            .await
            .unwrap()
            .expect("public claim is readable on a connection too");

        assert_eq!(
            via_conn.is_current, via_pool.is_current,
            "get_by_id_conn must report the same is_current as get_by_id for {id}; a \
             *_conn sibling that drops the column reports every claim as live"
        );
        let conn_sup: Option<Uuid> = via_conn.supersedes.map(Into::into);
        let pool_sup: Option<Uuid> = via_pool.supersedes.map(Into::into);
        assert_eq!(
            conn_sup, pool_sup,
            "get_by_id_conn must report the same supersedes as get_by_id for {id}"
        );
    }

    // CALIBRATION: the retired row really does differ from the defaults, or
    // the parity above is satisfied by two functions returning the same
    // wrong answer.
    let retired =
        ClaimRepository::get_by_id_conn(&mut conn, &viewer, ClaimId::from_uuid(retired_id))
            .await
            .unwrap()
            .unwrap();
    assert!(
        !retired.is_current,
        "CALIBRATION: the retired fixture must not be current"
    );
    let retired_sup: Option<Uuid> = retired.supersedes.map(Into::into);
    assert_eq!(
        retired_sup,
        Some(live_id),
        "CALIBRATION: the retired fixture must name what it supersedes"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn set_properties_writes_jsonb_column(pool: sqlx::PgPool) {
    // Seed agent inline (no epigraph_test_support helper available),
    // following the existing pattern in this test module.
    let (agent_id, agent_pk): (Uuid, Vec<u8>) = sqlx::query_as(
        "INSERT INTO agents (public_key, display_name, agent_type, labels)
             VALUES (sha256(gen_random_uuid()::text::bytea), 'set-props-test', 'system', ARRAY['test'])
             RETURNING id, public_key",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let mut public_key = [0u8; 32];
    public_key.copy_from_slice(&agent_pk);

    let claim = Claim::new(
        "Test claim for properties".to_string(),
        AgentId::from_uuid(agent_id),
        public_key,
        TruthValue::clamped(0.5),
    );
    let persisted = ClaimRepository::create(&pool, &claim, epigraph_core::TenancyDecl::Inherited)
        .await
        .unwrap();
    let props = serde_json::json!({"level": 3, "section": "Body", "source_type": "Wiki"});

    ClaimRepository::set_properties(&pool, persisted.id, props.clone())
        .await
        .unwrap();

    let row: (serde_json::Value,) = sqlx::query_as("SELECT properties FROM claims WHERE id = $1")
        .bind(Uuid::from(persisted.id))
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(row.0, props);
}

/// `merge_properties` shallow-merges a patch into `properties`, preserving
/// untouched keys and OVERWRITING the patched key on a repeat call. This is
/// what makes the workflow-promotion flag bidirectional: re-running the
/// pass with promotable=false replaces a prior promotable=true rather than
/// leaving a stale mark, while sibling keys (e.g. `level`) survive.
#[sqlx::test(migrations = "../../migrations")]
async fn merge_properties_preserves_siblings_and_overwrites_target(pool: sqlx::PgPool) {
    let (agent_id, agent_pk): (Uuid, Vec<u8>) = sqlx::query_as(
        "INSERT INTO agents (public_key, display_name, agent_type, labels)
             VALUES (sha256(gen_random_uuid()::text::bytea), 'merge-props-test', 'system', ARRAY['test'])
             RETURNING id, public_key",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let mut public_key = [0u8; 32];
    public_key.copy_from_slice(&agent_pk);
    let claim = Claim::new(
        "Test claim for merge".to_string(),
        AgentId::from_uuid(agent_id),
        public_key,
        TruthValue::clamped(0.5),
    );
    let persisted = ClaimRepository::create(&pool, &claim, epigraph_core::TenancyDecl::Inherited)
        .await
        .unwrap();
    ClaimRepository::set_properties(&pool, persisted.id, serde_json::json!({"level": 2}))
        .await
        .unwrap();

    let owner: Uuid = sqlx::query_scalar("SELECT owner_group_id FROM claims WHERE id = $1")
        .bind(Uuid::from(persisted.id))
        .fetch_one(&pool)
        .await
        .unwrap();
    let writer = crate::visibility::Viewer::test_scoped(agent_id, vec![owner]);
    let mut conn = pool.acquire().await.unwrap();

    // Merge a promotion verdict — `level` must survive.
    let written = ClaimRepository::merge_properties(
        &mut conn,
        &writer,
        persisted.id,
        &serde_json::json!({"promotion": {"promotable": true, "lower_bound": 0.72}}),
    )
    .await
    .unwrap();
    assert!(written);
    let row: (serde_json::Value,) = sqlx::query_as("SELECT properties FROM claims WHERE id = $1")
        .bind(Uuid::from(persisted.id))
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(row.0["level"], 2, "sibling key preserved");
    assert_eq!(row.0["promotion"]["promotable"], true);

    // Re-merge with promotable=false (a demotion) — overwrites the promotion
    // sub-object, `level` still preserved.
    let written = ClaimRepository::merge_properties(
        &mut conn,
        &writer,
        persisted.id,
        &serde_json::json!({"promotion": {"promotable": false}}),
    )
    .await
    .unwrap();
    assert!(written);
    let row2: (serde_json::Value,) = sqlx::query_as("SELECT properties FROM claims WHERE id = $1")
        .bind(Uuid::from(persisted.id))
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        row2.0["level"], 2,
        "sibling key still preserved after re-merge"
    );
    assert_eq!(
        row2.0["promotion"]["promotable"], false,
        "promotion sub-object overwritten — bidirectional, no stale mark"
    );

    // A viewer that does not write the claim's group matches no row, on this
    // superuser harness too: the predicate is the statement's own.
    let stranger = crate::visibility::Viewer::test_scoped(Uuid::new_v4(), vec![Uuid::new_v4()]);
    let written = ClaimRepository::merge_properties(
        &mut conn,
        &stranger,
        persisted.id,
        &serde_json::json!({"promotion": {"promotable": true}}),
    )
    .await
    .unwrap();
    assert!(!written, "a non-writer writes nothing");
}

#[sqlx::test(migrations = "../../migrations")]
async fn test_pairwise_cosine_distance(pool: sqlx::PgPool) {
    // Find two claims that both have embeddings — a fresh test DB has none,
    // so we skip gracefully rather than fail.
    let pairs: Vec<(Uuid, Uuid, f64)> = sqlx::query_as(
        r"SELECT c1.id, c2.id, (c1.embedding <=> c2.embedding)::float8
              FROM claims c1, claims c2
              WHERE c1.embedding IS NOT NULL AND c2.embedding IS NOT NULL
                AND c1.id < c2.id
              LIMIT 1",
    )
    .fetch_all(&pool)
    .await
    .unwrap();

    if pairs.is_empty() {
        // No embeddings in fresh test DB; the function is exercised elsewhere.
        return;
    }

    let (id1, id2, expected_distance) = &pairs[0];
    let results = ClaimRepository::pairwise_cosine_distance(
        &pool,
        &crate::visibility::Viewer::test_scoped(uuid::Uuid::nil(), vec![]),
        &[*id1, *id2],
        1.0,
    )
    .await
    .unwrap();

    assert!(!results.is_empty());
    let first = &results[0];
    assert!((first.distance - expected_distance).abs() < 1e-6);
}

#[sqlx::test(migrations = "../../migrations")]
async fn create_with_id_if_absent_is_idempotent(pool: sqlx::PgPool) {
    let agent_id = sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO agents (public_key, display_name, agent_type, labels)
             VALUES (sha256(gen_random_uuid()::text::bytea), 'test-create-idempotent', 'system', ARRAY['test'])
             RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .unwrap();

    let id = uuid::Uuid::new_v4();
    let hash = blake3::hash(b"x");
    let was_new1 = ClaimRepository::create_with_id_if_absent(
        &pool,
        id,
        "x",
        hash.as_bytes(),
        agent_id,
        TruthValue::clamped(0.5),
        &["test".to_string()],
        epigraph_core::TenancyDecl::Inherited,
    )
    .await
    .unwrap();
    let was_new2 = ClaimRepository::create_with_id_if_absent(
        &pool,
        id,
        "x",
        hash.as_bytes(),
        agent_id,
        TruthValue::clamped(0.5),
        &["test".to_string()],
        epigraph_core::TenancyDecl::Inherited,
    )
    .await
    .unwrap();
    assert!(was_new1);
    assert!(!was_new2);
}

/// Which bulk slots a run takes: one per 128 locks, the first eighth of them
/// left to runs that fit in it, a run larger than the rest capped at the rest,
/// and at least one slot on the smallest server.
#[test]
fn a_run_takes_its_slots_past_the_reserve_and_at_most_all_of_those() {
    // (max_locks_per_transaction, sessions, locks) -> (first, last, needed)
    for ((per_transaction, sessions, locks), expected) in [
        // 25 slots, 3 of them reserved.
        ((64, 100, 17), (1, 25, 1)),
        ((64, 100, 128), (1, 25, 1)),
        ((64, 100, 129), (1, 25, 2)),
        ((64, 100, 3 * 128), (1, 25, 3)),
        ((64, 100, 3 * 128 + 1), (4, 25, 4)),
        ((64, 100, 22 * 128), (4, 25, 22)),
        ((64, 100, 22 * 128 + 1), (4, 25, 22)),
        ((64, 100, 1_000_000), (4, 25, 22)),
        // Eight slots reserve one, seven none.
        ((64, 32, 128), (1, 8, 1)),
        ((64, 32, 129), (2, 8, 2)),
        ((64, 32, 9 * 128), (2, 8, 7)),
        ((64, 28, 129), (1, 7, 2)),
        ((64, 28, 9 * 128), (1, 7, 7)),
        // Room for less than one slot: one run at a time.
        ((10, 20, 5), (1, 1, 1)),
        ((10, 20, 5_000), (1, 1, 1)),
    ] {
        let slots = bulk_slots(per_transaction, sessions, locks);
        assert_eq!(
            (slots.first, slots.last, slots.needed),
            expected,
            "{per_transaction} x {sessions}, {locks} locks"
        );
    }
}

/// A run that asks again takes only the slots it does not hold yet, also when it
/// began in the reserve and has grown past it, on a small server and a large one.
/// The settings are arguments, so this server's own do not matter.
#[sqlx::test(migrations = "../../migrations")]
async fn a_run_that_grows_past_the_reserve_keeps_its_slots(pool: sqlx::PgPool) {
    async fn held(conn: &mut sqlx::PgConnection) -> Vec<i64> {
        sqlx::query_scalar(
            "SELECT objid::int8 FROM pg_locks \
              WHERE pid = pg_backend_pid() AND locktype = 'advisory' AND objsubid = 2 \
                AND classid::int8 = (hashtext('epigraph.claim_dedup_bulk')::int8 & 4294967295) \
              ORDER BY 1",
        )
        .fetch_all(conn)
        .await
        .expect("read the locks")
    }
    for ((per_transaction, sessions), steps) in [
        // 25 slots, 3 of them reserved: past the reserve, further, and more than
        // there are above it.
        (
            (64, 100),
            vec![
                (2, (1..=2).collect::<Vec<i64>>()),
                (5, vec![1, 2, 4, 5, 6]),
                (6, vec![1, 2, 4, 5, 6, 7]),
                (3, vec![1, 2, 4, 5, 6, 7]),
                (1000, (1..=2).chain(4..=23).collect()),
            ],
        ),
        // 200 slots, 25 of them reserved: it stays within the reserve.
        ((256, 200), vec![(2, vec![1, 2]), (5, (1..=5).collect())]),
    ] {
        let mut tx = pool.begin().await.expect("begin");
        for (fills, expected) in steps {
            let slots = bulk_slots(per_transaction, sessions, fills * 128);
            assert!(ClaimRepository::try_bulk_slots(&mut tx, slots)
                .await
                .expect("try"));
            assert_eq!(
                held(&mut tx).await,
                expected,
                "{per_transaction} x {sessions}, {fills}"
            );
        }
        // Where the slots it lacks are not free, it keeps what it had.
        let had = held(&mut tx).await;
        let mut other = pool.begin().await.expect("begin");
        let rest = BulkSlots {
            first: 1,
            last: 200,
            needed: 200 - had.len() as i64,
        };
        assert!(ClaimRepository::try_bulk_slots(&mut other, rest)
            .await
            .expect("try"));
        let more = BulkSlots {
            first: 1,
            last: 200,
            needed: had.len() as i64 + 1,
        };
        assert!(!ClaimRepository::try_bulk_slots(&mut tx, more)
            .await
            .expect("try"));
        assert_eq!(held(&mut tx).await, had);
        other.rollback().await.expect("roll back");
        tx.rollback().await.expect("roll back");
    }
}
