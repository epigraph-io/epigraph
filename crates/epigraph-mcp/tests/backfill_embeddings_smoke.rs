//! Smoke tests for the `backfill_embeddings` MCP tool — the server-side,
//! MCP-executable embed stage of the decomposition-cycle pipeline.
//!
//! The build harness constructs the server with a MOCK embedder
//! (`McpEmbedder::new(pool, None)`), so the real OpenAI generate+store happy
//! path cannot run in CI (same scaffold boundary as the `decompose_claims`
//! LLM call). These tests pin the two behaviors that DO run without a network
//! round-trip: candidate selection (`dry_run`) and the fail-loud guard when
//! the server has no API key. The generate→store mechanics themselves are
//! covered by `ClaimRepository::store_embedding` /
//! `find_claims_needing_embeddings` unit tests in epigraph-db.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_crypto::AgentSigner;
use epigraph_mcp::tools;
use epigraph_mcp::tools::embeddings::BackfillEmbeddingsParams;
use epigraph_mcp::{embed::McpEmbedder, EpiGraphMcpFull};
use rmcp::model::{CallToolResult, ContentBlock};
use sqlx::PgPool;
use uuid::Uuid;

async fn build_server(pool: PgPool, read_only: bool) -> EpiGraphMcpFull {
    // None => mock embedder: `generate` errors, exercising the fail-loud guard.
    let embedder = McpEmbedder::new(pool.clone(), None);
    build_server_with(pool, read_only, embedder)
}

fn build_server_with(pool: PgPool, read_only: bool, embedder: McpEmbedder) -> EpiGraphMcpFull {
    let signer = AgentSigner::from_bytes(&[0x2au8; 32]).expect("signer");
    {
        // Every deployed server carries a ScopedPool; content reads refuse
        // without one (`EpiGraphMcpFull::read_as`). Lazy, on this fixture's
        // own connect options.
        let scoped = epigraph_db::ScopedPool::connect_lazy_for_tests(
            (*pool.connect_options()).clone(),
            epigraph_db::SessionGucMode::Session,
        );
        EpiGraphMcpFull::new(pool, signer, embedder, read_only).with_scoped_pool(scoped)
    }
}

async fn insert_agent(pool: &PgPool) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO agents (id, public_key, created_at, updated_at)
         VALUES ($1, sha256($1::text::bytea), NOW(), NOW())",
    )
    .bind(id)
    .execute(pool)
    .await
    .expect("agent");
    id
}

/// A current claim with `embedding IS NULL` — exactly what backfill targets.
async fn insert_unembedded_claim(pool: &PgPool, agent: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    let content = format!("backfill candidate {id} with enough length to pass filters");
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, embedding)
         VALUES ($1, $2, sha256($2::bytea), 0.5, $3, true, NULL)",
    )
    .bind(id)
    .bind(&content)
    .bind(agent)
    .execute(pool)
    .await
    .expect("claim");
    id
}

fn result_text(out: CallToolResult) -> String {
    let first = out.content.first().cloned().expect("first content");
    match first {
        ContentBlock::Text(t) => t.text,
        other => panic!("expected text content, got {other:?}"),
    }
}

fn parse(out: CallToolResult) -> serde_json::Value {
    serde_json::from_str(&result_text(out)).expect("valid json body")
}

#[sqlx::test(migrations = "../../migrations")]
async fn dry_run_counts_candidates_without_writing(pool: PgPool) {
    // backfill_embeddings is a maintenance enumerator: `find_claims_needing_embeddings`
    // debug_asserts a Bypass viewer, because a Scoped one would leave every other
    // tenant unembedded. Hold the ScopedPool — dropping it closes the pool.
    // The tool now takes a MaintenanceSession (batch H1), minted at the call
    // below over this test database: its bypass viewer is what the old
    // `fixture::bypass` supplied here.
    let server = build_server(pool.clone(), false).await;
    let agent = insert_agent(&pool).await;
    for _ in 0..3 {
        insert_unembedded_claim(&pool, agent).await;
    }

    let out = tools::embeddings::backfill_embeddings(
        &server,
        &mut fixture::scoped_pool(&pool)
            .await
            .maintenance_session(epigraph_db::visibility::SystemReason::EmbeddingBackfill)
            .await
            .expect("a maintenance session over the test database"),
        BackfillEmbeddingsParams {
            limit: Some(100),
            dry_run: Some(true),
            send_held: None,
        },
    )
    .await
    .expect("dry_run succeeds even with a mock embedder");

    let body = parse(out);
    assert_eq!(
        body["candidates"], 3,
        "all three NULL-embedding claims counted"
    );
    assert_eq!(body["embedded"], 0, "dry_run writes nothing");
    assert_eq!(body["dry_run"], true);

    // And nothing was actually written.
    let still_null: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM claims WHERE embedding IS NULL AND agent_id = $1")
            .bind(agent)
            .fetch_one(&pool)
            .await
            .expect("count");
    assert_eq!(still_null, 3, "dry_run must not have stored any embeddings");
}

#[sqlx::test(migrations = "../../migrations")]
async fn limit_is_respected_and_clamped(pool: PgPool) {
    // backfill_embeddings is a maintenance enumerator: `find_claims_needing_embeddings`
    // debug_asserts a Bypass viewer, because a Scoped one would leave every other
    // tenant unembedded. Hold the ScopedPool — dropping it closes the pool.
    // The tool now takes a MaintenanceSession (batch H1), minted at the call
    // below over this test database: its bypass viewer is what the old
    // `fixture::bypass` supplied here.
    let server = build_server(pool.clone(), false).await;
    let agent = insert_agent(&pool).await;
    for _ in 0..5 {
        insert_unembedded_claim(&pool, agent).await;
    }

    let out = tools::embeddings::backfill_embeddings(
        &server,
        &mut fixture::scoped_pool(&pool)
            .await
            .maintenance_session(epigraph_db::visibility::SystemReason::EmbeddingBackfill)
            .await
            .expect("a maintenance session over the test database"),
        BackfillEmbeddingsParams {
            limit: Some(2),
            dry_run: Some(true),
            send_held: None,
        },
    )
    .await
    .expect("dry_run");
    assert_eq!(
        parse(out)["candidates"],
        2,
        "limit caps the candidate window"
    );

    // limit below 1 clamps up to 1 rather than returning everything/nothing.
    let out = tools::embeddings::backfill_embeddings(
        &server,
        &mut fixture::scoped_pool(&pool)
            .await
            .maintenance_session(epigraph_db::visibility::SystemReason::EmbeddingBackfill)
            .await
            .expect("a maintenance session over the test database"),
        BackfillEmbeddingsParams {
            limit: Some(0),
            dry_run: Some(true),
            send_held: None,
        },
    )
    .await
    .expect("dry_run");
    assert_eq!(parse(out)["candidates"], 1, "limit 0 clamps to 1");
}

#[sqlx::test(migrations = "../../migrations")]
async fn non_dry_run_with_mock_embedder_fails_loudly(pool: PgPool) {
    // backfill_embeddings is a maintenance enumerator: `find_claims_needing_embeddings`
    // debug_asserts a Bypass viewer, because a Scoped one would leave every other
    // tenant unembedded. Hold the ScopedPool — dropping it closes the pool.
    // The tool now takes a MaintenanceSession (batch H1), minted at the call
    // below over this test database: its bypass viewer is what the old
    // `fixture::bypass` supplied here.
    let server = build_server(pool.clone(), false).await;
    let agent = insert_agent(&pool).await;
    insert_unembedded_claim(&pool, agent).await;

    let err = tools::embeddings::backfill_embeddings(
        &server,
        &mut fixture::scoped_pool(&pool)
            .await
            .maintenance_session(epigraph_db::visibility::SystemReason::EmbeddingBackfill)
            .await
            .expect("a maintenance session over the test database"),
        BackfillEmbeddingsParams {
            limit: Some(100),
            dry_run: Some(false),
            send_held: None,
        },
    )
    .await
    .expect_err("must refuse to churn through a batch with no API key");

    let msg = format!("{err:?}");
    assert!(
        msg.contains("OPENAI_API_KEY") || msg.contains("embeddings disabled"),
        "error must explain the missing-key cause: {msg}"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn zero_candidates_succeeds_even_without_a_key(pool: PgPool) {
    // backfill_embeddings is a maintenance enumerator: `find_claims_needing_embeddings`
    // debug_asserts a Bypass viewer, because a Scoped one would leave every other
    // tenant unembedded. Hold the ScopedPool — dropping it closes the pool.
    // The tool now takes a MaintenanceSession (batch H1), minted at the call
    // below over this test database: its bypass viewer is what the old
    // `fixture::bypass` supplied here.
    // No unembedded claims at all => candidates==0 short-circuits BEFORE the
    // mock-embedder guard, so a scheduled run on a drained backlog is a clean
    // no-op rather than a config error.
    let server = build_server(pool.clone(), false).await;

    let out = tools::embeddings::backfill_embeddings(
        &server,
        &mut fixture::scoped_pool(&pool)
            .await
            .maintenance_session(epigraph_db::visibility::SystemReason::EmbeddingBackfill)
            .await
            .expect("a maintenance session over the test database"),
        BackfillEmbeddingsParams {
            limit: Some(100),
            dry_run: Some(false),
            send_held: None,
        },
    )
    .await
    .expect("empty backlog is a no-op, not an error");

    let body = parse(out);
    assert_eq!(body["candidates"], 0);
    assert_eq!(body["embedded"], 0);
    assert_eq!(body["failed"], 0);
}

/// Each text is read just before it is sent: a claim retired while an earlier
/// one is at the provider is not sent. The generator is a plain function, so it
/// makes the change on a thread with a connection of its own.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_that_changes_after_the_selection_is_not_sent(pool: PgPool) {
    use std::sync::{Arc, Mutex};

    let sent = Arc::new(Mutex::new(Vec::<String>::new()));
    let options = (*pool.connect_options()).clone();
    let seen = sent.clone();
    let generator = move |text: &str| {
        seen.lock().expect("sent").push(text.to_string());
        let (options, text) = (options.clone(), text.to_string());
        std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime")
                .block_on(async {
                    let mut conn = sqlx::ConnectOptions::connect(&options)
                        .await
                        .expect("connect");
                    sqlx::query(
                        "UPDATE claims SET is_current = false \
                          WHERE content <> $1 AND embedding IS NULL",
                    )
                    .bind(text)
                    .execute(&mut conn)
                    .await
                    .expect("retire the others");
                });
        })
        .join()
        .expect("join");
        Ok(vec![0.01_f32; 1536])
    };
    let embedder = McpEmbedder::new(pool.clone(), None).with_generator(Arc::new(generator));
    let server = build_server_with(pool.clone(), false, embedder);
    let agent = insert_agent(&pool).await;
    for _ in 0..3 {
        insert_unembedded_claim(&pool, agent).await;
    }

    let out = tools::embeddings::backfill_embeddings(
        &server,
        &mut fixture::scoped_pool(&pool)
            .await
            .maintenance_session(epigraph_db::visibility::SystemReason::EmbeddingBackfill)
            .await
            .expect("a maintenance session over the test database"),
        BackfillEmbeddingsParams {
            limit: Some(100),
            dry_run: Some(false),
            send_held: None,
        },
    )
    .await
    .expect("run");
    let body = parse(out);
    assert_eq!(
        body["candidates"], 3,
        "CALIBRATION: all three were selected"
    );
    assert_eq!(sent.lock().expect("sent").len(), 1);
    assert_eq!((&body["embedded"], &body["failed"]), (&1.into(), &2.into()));
}

/// A claim that is due to be sealed is reported and not sent, and leaves `limit`
/// to the others; `send_held` sends it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_due_to_be_sealed_is_held(pool: PgPool) {
    use std::sync::{Arc, Mutex};

    let sent = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen = sent.clone();
    let generator = move |text: &str| {
        seen.lock().expect("sent").push(text.to_string());
        Ok(vec![0.01_f32; 1536])
    };
    let embedder = McpEmbedder::new(pool.clone(), None).with_generator(Arc::new(generator));
    let server = build_server_with(pool.clone(), false, embedder);
    let (agent, group) = fixture::seed_agent_with_group(&pool, "backfill-held").await;
    let held = fixture::seed_group_claim(&pool, agent, group, "held").await;
    fixture::seed_group_claim(&pool, agent, group, "free").await;
    fixture::seed_seal_plan(&pool, agent, group, &[held], 0).await;
    let backfill = |dry_run: bool, send_held: Option<Vec<String>>| {
        let (server, pool) = (&server, &pool);
        async move {
            tools::embeddings::backfill_embeddings(
                server,
                &mut fixture::scoped_pool(pool)
                    .await
                    .maintenance_session(epigraph_db::visibility::SystemReason::EmbeddingBackfill)
                    .await
                    .expect("a maintenance session over the test database"),
                BackfillEmbeddingsParams {
                    limit: Some(1),
                    dry_run: Some(dry_run),
                    send_held,
                },
            )
            .await
            .map(parse)
        }
    };

    for dry_run in [true, false] {
        let body = backfill(dry_run, None).await.expect("run");
        assert_eq!(body["candidates"], 1, "{body}");
        assert_eq!(body["failed"], 0, "{body}");
        assert_eq!(body["held"], 1, "{body}");
        assert_eq!(body["held_claims"][0]["claim_id"], held.to_string());
        assert!(body["held_claims"][0]["until"].is_string(), "{body}");
    }
    assert_eq!(*sent.lock().expect("sent"), ["free"]);

    let body = backfill(false, Some(vec![held.to_string()]))
        .await
        .expect("run");
    assert_eq!((&body["embedded"], &body["held"]), (&1.into(), &0.into()));
    assert_eq!(*sent.lock().expect("sent"), ["free", "held"]);

    backfill(true, Some(vec!["not an id".into()]))
        .await
        .expect_err("an override that names no claim is refused");
}

/// The hold is asked again just before each send: a claim that a seal plan
/// takes up while an earlier one is at the provider is held, not sent.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_planned_for_a_seal_after_the_selection_is_held(pool: PgPool) {
    use std::sync::{Arc, Mutex};

    let (agent, group) = fixture::seed_agent_with_group(&pool, "backfill-planned").await;
    let claims = [
        fixture::seed_group_claim(&pool, agent, group, "first").await,
        fixture::seed_group_claim(&pool, agent, group, "second").await,
    ];
    let sent = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen = sent.clone();
    let options = (*pool.connect_options()).clone();
    let generator = move |text: &str| {
        let calls = {
            let mut seen = seen.lock().expect("sent");
            seen.push(text.to_string());
            seen.len()
        };
        if calls == 1 {
            let other = claims[usize::from(text == "first")];
            let options = options.clone();
            std::thread::spawn(move || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("runtime")
                    .block_on(async {
                        let pool = PgPool::connect_with(options).await.expect("connect");
                        fixture::seed_seal_plan(&pool, agent, group, &[other], 0).await;
                        pool.close().await;
                    });
            })
            .join()
            .expect("join");
        }
        Ok(vec![0.01_f32; 1536])
    };
    let embedder = McpEmbedder::new(pool.clone(), None).with_generator(Arc::new(generator));
    let server = build_server_with(pool.clone(), false, embedder);

    let out = tools::embeddings::backfill_embeddings(
        &server,
        &mut fixture::scoped_pool(&pool)
            .await
            .maintenance_session(epigraph_db::visibility::SystemReason::EmbeddingBackfill)
            .await
            .expect("a maintenance session over the test database"),
        BackfillEmbeddingsParams {
            limit: Some(100),
            dry_run: Some(false),
            send_held: None,
        },
    )
    .await
    .expect("run");
    let body = parse(out);
    assert_eq!(body["candidates"], 2, "CALIBRATION: both were selected");
    let sent = sent.lock().expect("sent").clone();
    assert_eq!(sent.len(), 1, "{sent:?}");
    let held = claims[usize::from(sent[0] == "first")];
    assert_eq!(
        (&body["embedded"], &body["failed"], &body["held"]),
        (&1.into(), &0.into(), &1.into()),
        "{body}"
    );
    assert_eq!(body["held_claims"][0]["claim_id"], held.to_string());
}

/// The store checks the text again: a claim edited while its text is at the
/// provider gets no vector, and is reported as failed.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_edited_during_its_request_is_not_stored(pool: PgPool) {
    use std::sync::Arc;

    let agent = insert_agent(&pool).await;
    let edited = insert_unembedded_claim(&pool, agent).await;
    let kept = insert_unembedded_claim(&pool, agent).await;
    let options = (*pool.connect_options()).clone();
    let generator = move |text: &str| {
        if text.contains(&edited.to_string()) {
            let options = options.clone();
            std::thread::spawn(move || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("runtime")
                    .block_on(async {
                        let mut conn = sqlx::ConnectOptions::connect(&options)
                            .await
                            .expect("connect");
                        sqlx::query("UPDATE claims SET content = 'another text' WHERE id = $1")
                            .bind(edited)
                            .execute(&mut conn)
                            .await
                            .expect("edit the claim");
                    });
            })
            .join()
            .expect("join");
        }
        Ok(vec![0.01_f32; 1536])
    };
    let embedder = McpEmbedder::new(pool.clone(), None).with_generator(Arc::new(generator));
    let server = build_server_with(pool.clone(), false, embedder);

    let out = tools::embeddings::backfill_embeddings(
        &server,
        &mut fixture::scoped_pool(&pool)
            .await
            .maintenance_session(epigraph_db::visibility::SystemReason::EmbeddingBackfill)
            .await
            .expect("a maintenance session over the test database"),
        BackfillEmbeddingsParams {
            limit: Some(100),
            dry_run: Some(false),
            send_held: None,
        },
    )
    .await
    .expect("run");
    let body = parse(out);
    assert_eq!((&body["embedded"], &body["failed"]), (&1.into(), &1.into()));
    let errors = body["errors"].to_string();
    for reason in ["edited", "opted out", "labelled telemetry"] {
        assert!(errors.contains(reason), "{reason}: {errors}");
    }
    let embedded: Vec<Uuid> =
        sqlx::query_scalar("SELECT id FROM claims WHERE embedding IS NOT NULL")
            .fetch_all(&pool)
            .await
            .expect("embedded claims");
    assert_eq!(embedded, [kept]);
}
