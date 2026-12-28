//! `sweep_semantic_duplicates` (backlog e3732d16 / design F4).
//!
//! The properties worth pinning are the destructive ones: that a dry run
//! really does not mutate, that a survivor is chosen by the stated rule, that
//! transitive similarity clusters through union-find, and — the deliberate
//! divergence from the design sketch — that claims which merely RESEMBLE each
//! other are never auto-collapsed, because mark_duplicate discards the
//! duplicate's text.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_mcp::tools::dedup_sweep::sweep_semantic_duplicates;
use epigraph_mcp::types::SweepSemanticDuplicatesParams;
use sqlx::PgPool;
use uuid::Uuid;

const DIM: usize = 1536;

/// A server carrying a `ScopedPool`, which `link_epistemic`'s belief wiring now
/// REQUIRES: it writes `claim_frames` / `mass_functions` / `UPDATE claims` on the
/// target, and a server with no `ScopedPool` refuses that rather than falling
/// back to the unstamped pool. Without the stamp this fixture's
/// `belief_wired == true` precondition fails — which is the conversion working,
/// not an inconvenience to route around.
async fn build_server(pool: PgPool) -> epigraph_mcp::EpiGraphMcpFull {
    use epigraph_crypto::AgentSigner;
    use epigraph_mcp::embed::McpEmbedder;
    use epigraph_mcp::EpiGraphMcpFull;
    let scoped = fixture::scoped_pool(&pool).await;
    let signer = AgentSigner::from_bytes(&[0u8; 32]).expect("signer");
    let embedder = McpEmbedder::new(pool.clone(), None).with_scoped_pool(scoped.clone());
    EpiGraphMcpFull::new(pool, signer, embedder, false).with_scoped_pool(scoped)
}

/// Unit vector pointing at `axis`, tilted by `tilt` toward axis+1 so distances
/// are controllable.
fn pgvec(axis: usize, tilt: f32) -> String {
    let mut v = vec![0.0f32; DIM];
    v[axis] = 1.0;
    if tilt != 0.0 {
        v[axis + 1] = tilt;
    }
    let s: Vec<String> = v.iter().map(std::string::ToString::to_string).collect();
    format!("[{}]", s.join(","))
}

async fn seed_agent(pool: &PgPool) -> Uuid {
    sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO agents (public_key, display_name, agent_type, labels)
         VALUES (sha256(gen_random_uuid()::text::bytea), 'test-sweep', 'system', ARRAY['test'])
         RETURNING id",
    )
    .fetch_one(pool)
    .await
    .expect("seed agent")
}

/// The operator agent a collapse is attributed to (`--acting-agent` on the
/// CLI; the server's own agent in the MCP tool). Every collapsed pair's
/// `cascade.admin_applied` row names it.
async fn acting_agent(pool: &PgPool) -> Uuid {
    seed_agent(pool).await
}

/// `content` drives content_hash, so identical content => exact-restatement.
async fn seed(
    pool: &PgPool,
    agent: Uuid,
    content: &str,
    truth: f64,
    v: &str,
    labels: &[&str],
) -> Uuid {
    let labels: Vec<String> = labels.iter().map(ToString::to_string).collect();
    sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id, is_current, labels, embedding)
         VALUES ($1, sha256($1::bytea), $2, $3, true, $4, $5::vector) RETURNING id",
    )
    .bind(content).bind(truth).bind(agent).bind(&labels).bind(v)
    .fetch_one(pool).await.expect("seed claim")
}

fn params(dry_run: bool) -> SweepSemanticDuplicatesParams {
    SweepSemanticDuplicatesParams {
        similarity_threshold: Some(0.10),
        agent_scope: None,
        labels_scope: None,
        dry_run: Some(dry_run),
        limit: Some(100),
        after: None,
        offset: Some(0),
    }
}

fn json_of(out: rmcp::model::CallToolResult) -> serde_json::Value {
    let text = out
        .content
        .iter()
        .find_map(|c| c.as_text().map(|t| t.text.clone()))
        .unwrap();
    serde_json::from_str(&text).unwrap()
}

/// A claim that waits for review, or was rejected, is in no cluster, whether
/// the sweep reaches it from its own row or as a neighbour.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_that_is_not_committed_is_in_no_cluster(pool: PgPool) {
    let live = seed_agent(&pool).await;
    seed(&pool, live, "a staged text", 0.9, &pgvec(0, 0.0), &[]).await;
    for (state, tilt) in [("candidate", 0.001), ("rejected", 0.002)] {
        let agent = seed_agent(&pool).await;
        let mut tx = pool.begin().await.expect("begin");
        // Only a principal decides (417's guard).
        sqlx::query("SELECT set_config('epigraph.principal_id', $1, true)")
            .bind(agent.to_string())
            .execute(&mut *tx)
            .await
            .expect("principal");
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO claims (content, content_hash, truth_value, agent_id, is_current, \
                                 labels, embedding, candidate_state) \
             VALUES ('a staged text', sha256('a staged text'::bytea), 0.5, $1, true, '{}', \
                     $2::vector, 'candidate') RETURNING id",
        )
        .bind(agent)
        .bind(pgvec(0, tilt))
        .fetch_one(&mut *tx)
        .await
        .expect("stage a claim");
        if state == "rejected" {
            sqlx::query(
                "UPDATE claims SET candidate_state = 'rejected', candidate_reason = 'no source' \
                  WHERE id = $1",
            )
            .bind(id)
            .execute(&mut *tx)
            .await
            .expect("reject it");
        }
        tx.commit().await.expect("commit");
    }

    let j = json_of(
        sweep_semantic_duplicates(
            &mut fixture::scoped_pool(&pool)
                .await
                .maintenance_session(epigraph_db::visibility::SystemReason::DedupSweep)
                .await
                .expect("a maintenance session over the test database"),
            params(false),
            acting_agent(&pool).await,
        )
        .await
        .expect("sweep"),
    );
    assert_eq!(j["scanned"], serde_json::json!(1), "{j}");
    assert_eq!(j["clusters"], serde_json::json!([]), "{j}");
    assert_eq!(j["failures"], serde_json::json!([]), "{j}");
}

/// Dry run is the default and must not mutate. A sweep that silently retired
/// claims on a default-arg call would be the worst possible failure here.
#[sqlx::test(migrations = "../../migrations")]
async fn dry_run_reports_without_mutating(pool: PgPool) {
    // Identical content from DISTINCT agents: that is the shape of the real
    // duplicate corpus this sweep targets (cross-agent restatements). The
    // database no longer enforces (content_hash, agent_id) uniqueness (013's
    // uq_claims_content_hash_agent is dropped from migration 150); the
    // app-layer dedup lock does, so within-agent twins are not the sweep's job.
    let a1 = seed_agent(&pool).await;
    let a2 = seed_agent(&pool).await;
    let a = seed(&pool, a1, "identical text", 0.9, &pgvec(0, 0.0), &[]).await;
    let b = seed(&pool, a2, "identical text", 0.5, &pgvec(0, 0.001), &[]).await;

    let j = json_of(
        sweep_semantic_duplicates(
            &mut fixture::scoped_pool(&pool)
                .await
                .maintenance_session(epigraph_db::visibility::SystemReason::DedupSweep)
                .await
                .expect("a maintenance session over the test database"),
            params(true),
            acting_agent(&pool).await,
        )
        .await
        .expect("sweep"),
    );

    assert_eq!(j["dry_run"], serde_json::json!(true));
    assert_eq!(j["pairs_marked"], serde_json::json!(0));
    assert_eq!(
        j["clusters"].as_array().unwrap().len(),
        1,
        "the duplicate pair is reported"
    );

    let current: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM claims WHERE id = ANY($1) AND is_current")
            .bind(vec![a, b])
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(current, 2, "dry run mutated nothing");
    let events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_events WHERE event_type LIKE 'cascade.%'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(events, 0, "the dry run recorded a cascade row");
}

/// Executing collapses the exact-restatement pair, keeping the higher-truth
/// claim and forwarding the other at it.
#[sqlx::test(migrations = "../../migrations")]
async fn execute_collapses_exact_restatements_keeping_highest_truth(pool: PgPool) {
    let a1 = seed_agent(&pool).await;
    let a2 = seed_agent(&pool).await;
    let strong = seed(&pool, a1, "same words", 0.9, &pgvec(0, 0.0), &[]).await;
    let weak = seed(&pool, a2, "same words", 0.4, &pgvec(0, 0.001), &[]).await;

    let j = json_of(
        sweep_semantic_duplicates(
            &mut fixture::scoped_pool(&pool)
                .await
                .maintenance_session(epigraph_db::visibility::SystemReason::DedupSweep)
                .await
                .expect("a maintenance session over the test database"),
            params(false),
            acting_agent(&pool).await,
        )
        .await
        .expect("sweep"),
    );

    assert_eq!(j["pairs_marked"], serde_json::json!(1));
    assert!(j["failures"].as_array().unwrap().is_empty());

    let r = sqlx::query!(
        "SELECT is_current, supersedes FROM claims WHERE id=$1",
        weak
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(!r.is_current, "lower-truth duplicate retired");
    assert_eq!(
        r.supersedes,
        Some(strong),
        "forwarded at the higher-truth survivor"
    );

    let s = sqlx::query!("SELECT is_current FROM claims WHERE id=$1", strong)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(s.is_current, "survivor stays current");
}

/// THE DELIBERATE DIVERGENCE from the design sketch: claims that are close in
/// embedding space but NOT identical in text are never auto-collapsed, because
/// mark_duplicate discards the duplicate's wording. They surface as
/// merge_candidates for consolidate_claims instead.
#[sqlx::test(migrations = "../../migrations")]
async fn similar_but_distinct_text_is_never_auto_collapsed(pool: PgPool) {
    let agent = seed_agent(&pool).await;
    let a = seed(
        &pool,
        agent,
        "the reactor runs at 300K",
        0.9,
        &pgvec(0, 0.0),
        &[],
    )
    .await;
    let b = seed(
        &pool,
        agent,
        "the reactor operates at 300 kelvin",
        0.8,
        &pgvec(0, 0.001),
        &[],
    )
    .await;

    let j = json_of(
        sweep_semantic_duplicates(
            &mut fixture::scoped_pool(&pool)
                .await
                .maintenance_session(epigraph_db::visibility::SystemReason::DedupSweep)
                .await
                .expect("a maintenance session over the test database"),
            params(false),
            acting_agent(&pool).await,
        )
        .await
        .expect("sweep"),
    );

    assert_eq!(
        j["pairs_marked"],
        serde_json::json!(0),
        "differing wording must NOT be collapsed — mark_duplicate would discard text"
    );
    assert_eq!(
        j["merge_candidates"].as_array().unwrap().len(),
        1,
        "surfaced for consolidate_claims instead"
    );
    assert_eq!(j["clusters"].as_array().unwrap().len(), 0);

    let current: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM claims WHERE id = ANY($1) AND is_current")
            .bind(vec![a, b])
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(current, 2, "both survive");
}

/// Union-find: A~B and B~C cluster together even though A and C were never
/// directly compared. A pairwise-only implementation would emit two clusters.
#[sqlx::test(migrations = "../../migrations")]
async fn transitive_similarity_forms_one_cluster(pool: PgPool) {
    let (a1, a2, a3) = (
        seed_agent(&pool).await,
        seed_agent(&pool).await,
        seed_agent(&pool).await,
    );
    seed(&pool, a1, "chain text", 0.9, &pgvec(0, 0.000), &[]).await;
    seed(&pool, a2, "chain text", 0.8, &pgvec(0, 0.010), &[]).await;
    seed(&pool, a3, "chain text", 0.7, &pgvec(0, 0.020), &[]).await;

    let j = json_of(
        sweep_semantic_duplicates(
            &mut fixture::scoped_pool(&pool)
                .await
                .maintenance_session(epigraph_db::visibility::SystemReason::DedupSweep)
                .await
                .expect("a maintenance session over the test database"),
            params(true),
            acting_agent(&pool).await,
        )
        .await
        .expect("sweep"),
    );

    let clusters = j["clusters"].as_array().unwrap();
    assert_eq!(
        clusters.len(),
        1,
        "transitive members form ONE cluster: {clusters:?}"
    );
    assert_eq!(clusters[0]["duplicates"].as_array().unwrap().len(), 2);
}

/// `agent_scope` restricts what an executing sweep collapses: a pair by the
/// scoped agents collapses, an identical-shaped pair by two other agents is
/// left current. The tool's string scope reaches the service sweep through its
/// conversion (`sweep_input`, backlog ac09c8d7), so a conversion that dropped
/// the scope would collapse BOTH pairs across every agent.
#[sqlx::test(migrations = "../../migrations")]
async fn agent_scope_limits_an_executing_sweep_to_the_scoped_agents(pool: PgPool) {
    let (a1, a2, a3, a4) = (
        seed_agent(&pool).await,
        seed_agent(&pool).await,
        seed_agent(&pool).await,
        seed_agent(&pool).await,
    );
    // Two exact-restatement pairs on axes far apart, so neither is the
    // other's neighbour.
    let in_strong = seed(&pool, a1, "scoped pair", 0.9, &pgvec(0, 0.0), &[]).await;
    let in_weak = seed(&pool, a2, "scoped pair", 0.4, &pgvec(0, 0.001), &[]).await;
    let out_a = seed(&pool, a3, "unscoped pair", 0.9, &pgvec(4, 0.0), &[]).await;
    let out_b = seed(&pool, a4, "unscoped pair", 0.4, &pgvec(4, 0.001), &[]).await;

    let mut p = params(false);
    p.agent_scope = Some(vec![a1.to_string(), a2.to_string()]);
    let j = json_of(
        sweep_semantic_duplicates(
            &mut fixture::scoped_pool(&pool)
                .await
                .maintenance_session(epigraph_db::visibility::SystemReason::DedupSweep)
                .await
                .expect("a maintenance session over the test database"),
            p,
            acting_agent(&pool).await,
        )
        .await
        .expect("sweep"),
    );

    assert_eq!(j["pairs_marked"], serde_json::json!(1), "{j}");
    let supersedes: Option<Uuid> =
        sqlx::query_scalar("SELECT supersedes FROM claims WHERE id = $1")
            .bind(in_weak)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(supersedes, Some(in_strong), "the scoped pair collapsed");
    let out_current: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM claims WHERE id = ANY($1) AND is_current")
            .bind(vec![out_a, out_b])
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(out_current, 2, "the out-of-scope pair was collapsed");
}

/// Policy exclusions: telemetry claims and document-structure rows never enter
/// the sweep, and neither do already-superseded claims.
#[sqlx::test(migrations = "../../migrations")]
async fn excluded_claim_classes_are_not_swept(pool: PgPool) {
    let a1 = seed_agent(&pool).await;
    let a2 = seed_agent(&pool).await;
    seed(
        &pool,
        a1,
        "telemetry dupe",
        0.9,
        &pgvec(0, 0.0),
        &["telemetry"],
    )
    .await;
    seed(
        &pool,
        a2,
        "telemetry dupe",
        0.8,
        &pgvec(0, 0.001),
        &["telemetry"],
    )
    .await;

    // Document-structure rows (properties.level set).
    for (i, t) in [0.9_f64, 0.8].into_iter().enumerate() {
        let owner = if i == 0 { a1 } else { a2 };
        let id = seed(&pool, owner, "paragraph dupe", t, &pgvec(2, 0.0), &[]).await;
        sqlx::query(
            "UPDATE claims SET properties = jsonb_build_object('level', 2::int) WHERE id=$1",
        )
        .bind(id)
        .execute(&pool)
        .await
        .unwrap();
    }

    let j = json_of(
        sweep_semantic_duplicates(
            &mut fixture::scoped_pool(&pool)
                .await
                .maintenance_session(epigraph_db::visibility::SystemReason::DedupSweep)
                .await
                .expect("a maintenance session over the test database"),
            params(true),
            acting_agent(&pool).await,
        )
        .await
        .expect("sweep"),
    );

    assert_eq!(
        j["scanned"],
        serde_json::json!(0),
        "telemetry and level-tagged structure rows are excluded by policy"
    );
    assert_eq!(j["clusters"].as_array().unwrap().len(), 0);
}

/// Paging is resumable: next_offset advances by what was scanned.
#[sqlx::test(migrations = "../../migrations")]
async fn next_offset_advances_for_resumable_paging(pool: PgPool) {
    let agent = seed_agent(&pool).await;
    for i in 0..3 {
        seed(
            &pool,
            agent,
            &format!("page {i}"),
            0.7,
            &pgvec(10 + i, 0.0),
            &[],
        )
        .await;
    }

    let mut p = params(true);
    p.limit = Some(2);
    let j = json_of(
        sweep_semantic_duplicates(
            &mut fixture::scoped_pool(&pool)
                .await
                .maintenance_session(epigraph_db::visibility::SystemReason::DedupSweep)
                .await
                .expect("a maintenance session over the test database"),
            p,
            acting_agent(&pool).await,
        )
        .await
        .expect("sweep"),
    );

    assert_eq!(j["scanned"], serde_json::json!(2));
    assert_eq!(
        j["next_offset"],
        serde_json::json!(2),
        "resume point for the next call"
    );
}

/// One page of the sweep, as the CLI runs it.
async fn sweep_page(pool: &PgPool, p: SweepSemanticDuplicatesParams) -> serde_json::Value {
    let j = json_of(
        sweep_semantic_duplicates(
            &mut fixture::scoped_pool(pool)
                .await
                .maintenance_session(epigraph_db::visibility::SystemReason::DedupSweep)
                .await
                .expect("a maintenance session over the test database"),
            p,
            acting_agent(pool).await,
        )
        .await
        .expect("sweep"),
    );
    assert!(j["failures"].as_array().unwrap().is_empty(), "{j}");
    j
}

/// An executing sweep that follows `next_offset` to the end visits every
/// claim. A page's own collapses take rows out of the enumeration the next
/// offset indexes, so the offset moves by the rows the page LEFT in it: three
/// exact-restatement pairs, swept four claims at a time, all collapse.
///
/// Verified to fail with `next_offset = offset + scanned`: the first page
/// retires two claims, the second starts two too far on, and the third pair
/// is never read.
#[sqlx::test(migrations = "../../migrations")]
async fn an_executing_sweep_that_follows_next_offset_skips_no_claim(pool: PgPool) {
    let (a1, a2) = (seed_agent(&pool).await, seed_agent(&pool).await);
    for i in 0..3 {
        let text = format!("restated {i}");
        seed(&pool, a1, &text, 0.9, &pgvec(4 * i, 0.0), &[]).await;
        seed(&pool, a2, &text, 0.4, &pgvec(4 * i, 0.001), &[]).await;
    }
    let mut offset = 0;
    let mut offsets = Vec::new();
    let mut marked = 0;
    // Three pages at most (two with rows, one empty); bounded so an offset
    // that stopped advancing fails instead of looping.
    for _ in 0..6 {
        let mut p = params(false);
        p.limit = Some(4);
        p.offset = Some(offset);
        let j = sweep_page(&pool, p).await;
        if j["scanned"] == serde_json::json!(0) {
            break;
        }
        marked += j["pairs_marked"].as_i64().unwrap();
        offset = j["next_offset"].as_i64().unwrap();
        offsets.push(offset);
    }
    let current: i64 = sqlx::query_scalar("SELECT count(*) FROM claims WHERE is_current")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        (marked, current),
        (3, 3),
        "every pair collapses in one walk; offsets {offsets:?}"
    );
    assert_eq!(
        offsets,
        [2, 3],
        "each page resumes after the rows it left current"
    );
}

/// Only a retired claim that sat at or before the page's end, in the sweep's
/// own scope, moves `next_offset` back. A page can also retire a claim an
/// EARLIER page read (it counts), one AFTER the page (it does not: the next
/// page simply no longer meets it), and one outside the label scope (it was
/// never in the enumeration).
///
/// Verified to fail both with `offset + scanned` (5, past the last claim) and
/// with every retired claim subtracted (2, which re-reads two claims).
#[sqlx::test(migrations = "../../migrations")]
async fn next_offset_counts_only_retired_claims_the_scope_had_already_passed(pool: PgPool) {
    let (a1, a2) = (seed_agent(&pool).await, seed_agent(&pool).await);
    let scope: &[&str] = &["swept"];
    let outside = seed(&pool, a2, "text z", 0.4, &pgvec(8, 0.001), &[]).await;
    let earlier = seed(&pool, a2, "text x", 0.4, &pgvec(0, 0.001), scope).await;
    seed(&pool, a1, "alone", 0.7, &pgvec(20, 0.0), scope).await;
    // The page: offset 2, limit 3.
    seed(&pool, a1, "text x", 0.9, &pgvec(0, 0.0), scope).await;
    seed(&pool, a1, "text y", 0.9, &pgvec(4, 0.0), scope).await;
    seed(&pool, a1, "text z", 0.9, &pgvec(8, 0.0), scope).await;
    let after = seed(&pool, a2, "text y", 0.4, &pgvec(4, 0.001), scope).await;
    seed(&pool, a1, "the last claim", 0.7, &pgvec(24, 0.0), scope).await;

    let mut p = params(false);
    p.labels_scope = Some(vec!["swept".to_string()]);
    p.limit = Some(3);
    p.offset = Some(2);
    let j = sweep_page(&pool, p).await;
    assert_eq!(j["scanned"], serde_json::json!(3));
    let retired: i64 =
        sqlx::query_scalar("SELECT count(*) FROM claims WHERE id = ANY($1) AND NOT is_current")
            .bind(vec![outside, earlier, after])
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(retired, 3, "CALIBRATION: the page retires all three: {j}");
    assert_eq!(
        j["next_offset"],
        serde_json::json!(4),
        "2 + 3 read, less the one retired claim the walk had passed"
    );

    let mut p = params(true);
    p.labels_scope = Some(vec!["swept".to_string()]);
    p.offset = Some(4);
    let j = sweep_page(&pool, p).await;
    assert_eq!(
        j["scanned"],
        serde_json::json!(1),
        "the next page is exactly the last claim"
    );
}

/// The BULK collapse path repairs belief too (backlog 20e9ed83).
///
/// `sweep_semantic_duplicates` was rewired from `ClaimRepository::mark_duplicate`
/// to `retraction_cascade::mark_duplicate_with_cascade`, but every pre-existing
/// fixture here seeds bare claims with no edges, so the duplicate never carried
/// an edge-factor BBA and the cascade was always a no-op: the wiring could have
/// been reverted with the whole suite green. A bulk path that skipped the
/// repair would reintroduce the orphaned/stranded-BBA defect at scale, which is
/// exactly where it hurts most.
#[sqlx::test(migrations = "../../migrations")]
async fn execute_repairs_the_survivors_belief_not_just_the_supersedes_pointer(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let a1 = seed_agent(&pool).await;
    let a2 = seed_agent(&pool).await;
    let a3 = seed_agent(&pool).await;
    let strong = seed(&pool, a1, "same words", 0.9, &pgvec(0, 0.0), &[]).await;
    let weak = seed(&pool, a2, "same words", 0.4, &pgvec(0, 0.001), &[]).await;

    // A supporter with a real interval, far away in embedding space so it is
    // never itself a sweep candidate.
    let supporter = seed(
        &pool,
        a3,
        "an independent supporting claim",
        0.8,
        &pgvec(50, 0.0),
        &[],
    )
    .await;
    sqlx::query("UPDATE claims SET belief = 0.7, plausibility = 0.85 WHERE id = $1")
        .bind(supporter)
        .execute(&pool)
        .await
        .expect("plant supporter interval");

    let server = build_server(pool.clone()).await;
    let link = epigraph_mcp::tools::link_epistemic::do_link_epistemic(
        &server,
        &viewer,
        epigraph_mcp::types::LinkEpistemicParams {
            source_claim_id: supporter.to_string(),
            target_claim_id: weak.to_string(),
            relationship: "supports".to_string(),
            properties: None,
        },
        None,
    )
    .await
    .expect("link_epistemic");
    assert_eq!(
        json_of(link)["belief_wired"],
        serde_json::json!(true),
        "fixture precondition: the duplicate must carry an edge-factor BBA"
    );
    let weak_betp_before: Option<f64> =
        sqlx::query_scalar("SELECT pignistic_prob FROM claims WHERE id = $1")
            .bind(weak)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(weak_betp_before.is_some(), "fixture: duplicate has a BetP");

    let j = json_of(
        sweep_semantic_duplicates(
            &mut fixture::scoped_pool(&pool)
                .await
                .maintenance_session(epigraph_db::visibility::SystemReason::DedupSweep)
                .await
                .expect("a maintenance session over the test database"),
            params(false),
            acting_agent(&pool).await,
        )
        .await
        .expect("sweep"),
    );
    assert_eq!(j["pairs_marked"], serde_json::json!(1));
    assert!(
        j["failures"].as_array().unwrap().is_empty(),
        "no collapse and no cascade failure: {}",
        j["failures"]
    );

    // MemTX I2 on the bulk path: no phantom and no invisible supporter.
    let orphaned: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM mass_functions mf \
         WHERE mf.slot_kind = 'edge' \
           AND NOT EXISTS (SELECT 1 FROM edges e WHERE e.id = mf.slot_id)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let stranded: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM mass_functions mf \
         JOIN edges e ON mf.slot_kind = 'edge' AND e.id = mf.slot_id \
         WHERE e.target_type = 'claim' AND e.target_id <> mf.claim_id",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        orphaned, 0,
        "no orphaned edge-factor BBA after a bulk collapse"
    );
    assert_eq!(stranded, 0, "the migrated BBA moved onto the survivor");

    // The survivor inherited the supporter, and its cache says so.
    let frame_id = epigraph_engine::edge_factor::ensure_binary_frame(
        &mut pool.acquire().await.expect("acquire"),
        &viewer,
    )
    .await
    .expect("binary frame");
    let coherent = epigraph_engine::edge_factor::preview_claim_belief_on_frame(
        &mut pool.acquire().await.expect("acquire"),
        &viewer,
        strong,
        frame_id,
    )
    .await
    .expect("preview")
    .expect("the survivor inherited the duplicate's supporter");
    let cached: Option<f64> = sqlx::query_scalar("SELECT pignistic_prob FROM claims WHERE id = $1")
        .bind(strong)
        .fetch_one(&pool)
        .await
        .unwrap();
    let cached = cached.expect("survivor must have a cached BetP");
    assert!(
        (cached - coherent.pignistic_prob).abs() < 1e-12,
        "the survivor's cached BetP ({cached}) must equal the canonical combine \
         of its post-collapse mass_functions set ({})",
        coherent.pignistic_prob
    );

    // ...and the retired duplicate is no longer believed on evidence it lost.
    let weak_betp_after: Option<f64> =
        sqlx::query_scalar("SELECT pignistic_prob FROM claims WHERE id = $1")
            .bind(weak)
            .fetch_one(&pool)
            .await
            .unwrap();
    // The retired duplicate is marked unbacked with the explicit vacuous
    // cache (BetP 0.5), never NULL (backlog 75726018): a derived record with
    // nothing behind it is written as vacuous, not left stale.
    assert_eq!(
        weak_betp_after,
        Some(0.5),
        "the duplicate's supporter moved to the survivor; its cache is the \
         explicit vacuous value, not its old derived BetP"
    );
}

/// Operator decision D1's audit rule on the bulk path (batch W12a): every
/// collapsed pair goes through the administrative cascade and gets EXACTLY ONE
/// `cascade.admin_applied` row naming the acting agent, cause `dedup`, the
/// duplicate as subject and the survivor as object, and the report returns
/// that row's id. Before W12a the sweep collapsed inline
/// (`mark_duplicate_with_cascade`) and wrote no audit row at all. Two pairs,
/// so a sweep that audited only the first would be caught.
#[sqlx::test(migrations = "../../migrations")]
async fn every_collapsed_pair_is_audited_under_the_acting_agent(pool: PgPool) {
    let a1 = seed_agent(&pool).await;
    let a2 = seed_agent(&pool).await;
    let a3 = seed_agent(&pool).await;
    let strong = seed(&pool, a1, "thrice said", 0.9, &pgvec(0, 0.0), &[]).await;
    let weak1 = seed(&pool, a2, "thrice said", 0.5, &pgvec(0, 0.001), &[]).await;
    let weak2 = seed(&pool, a3, "thrice said", 0.4, &pgvec(0, 0.002), &[]).await;
    let operator = acting_agent(&pool).await;

    let scoped = fixture::scoped_pool(&pool).await;
    let mut session = scoped
        .maintenance_session(epigraph_db::visibility::SystemReason::DedupSweep)
        .await
        .expect("a maintenance session over the test database");
    let report = epigraph_mcp::tools::dedup_sweep::sweep(&mut session, &params(false), operator)
        .await
        .expect("sweep");
    drop(session);
    assert_eq!(report.pairs_marked, 2, "{report:?}");
    assert!(report.failures.is_empty(), "{report:?}");

    let rows: Vec<(Uuid, Option<Uuid>, String, String, String)> = sqlx::query_as(
        "SELECT id, agent_id, details->>'cause', details#>>'{trigger,subject_id}', \
                details#>>'{trigger,object_id}' \
           FROM security_events WHERE event_type = 'cascade.admin_applied' ORDER BY created_at",
    )
    .fetch_all(&pool)
    .await
    .expect("the applied rows");
    assert_eq!(
        rows.len(),
        2,
        "one applied row per collapsed pair: {rows:?}"
    );
    let mut subjects: Vec<String> = rows.iter().map(|r| r.3.clone()).collect();
    subjects.sort();
    let mut want = vec![weak1.to_string(), weak2.to_string()];
    want.sort();
    assert_eq!(subjects, want);
    for (id, agent, cause, _, object) in &rows {
        assert_eq!(*agent, Some(operator), "attributed to the acting agent");
        assert_eq!(cause, "dedup");
        assert_eq!(object, &strong.to_string(), "forwarded at the survivor");
        assert!(
            report.audit_event_ids.contains(id),
            "the report names its audit rows"
        );
    }

    // Each act recorded its pending cascade in its own transaction (through
    // 117's definer, naming the acting agent), and each applied row answers
    // exactly that deferral, so a finished sweep leaves NOTHING pending: the
    // replay timer must not apply these pairs a second time.
    let deferred: Vec<(Uuid, Option<Uuid>, String)> = sqlx::query_as(
        "SELECT id, agent_id, details->>'recorded_by' FROM security_events \
          WHERE event_type = 'cascade.deferred' ORDER BY created_at",
    )
    .fetch_all(&pool)
    .await
    .expect("the deferred rows");
    assert_eq!(
        deferred.len(),
        2,
        "one deferral per collapsed pair: {deferred:?}"
    );
    for (_, agent, recorded_by) in &deferred {
        assert_eq!(*agent, Some(operator));
        assert_eq!(recorded_by, "epigraph_record_cascade_deferral");
    }
    let answered: Vec<(Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT details#>>'{replay_of,deferred_event_id}', details#>>'{replay_of,replayed_by}' \
           FROM security_events WHERE event_type = 'cascade.admin_applied'",
    )
    .fetch_all(&pool)
    .await
    .expect("the applied rows' replay_of");
    let mut answered_ids: Vec<String> = answered
        .iter()
        .map(|(id, by)| {
            assert_eq!(
                by.as_deref(),
                Some(epigraph_mcp::tools::dedup_sweep::SWEEP_REPLAYED_BY)
            );
            id.clone().expect("an applied row that answers no deferral")
        })
        .collect();
    answered_ids.sort();
    let mut deferred_ids: Vec<String> = deferred.iter().map(|r| r.0.to_string()).collect();
    deferred_ids.sort();
    assert_eq!(answered_ids, deferred_ids);
    assert_eq!(
        pending(&pool).await,
        0,
        "a finished sweep left cascades pending: the replay would apply them again"
    );
}

/// Pending cascades, as the replay timer reads them.
async fn pending(pool: &PgPool) -> usize {
    epigraph_db::repos::admin_cascade::pending_replays(
        pool,
        100,
        epigraph_engine::admin_cascade::DEFAULT_MAX_FAILURES,
    )
    .await
    .expect("pending replays")
    .len()
}

/// The replay timer's pass, on a connection downgraded to
/// `epigraph_maintenance` (the timer's login shape).
async fn replay(pool: &PgPool) -> epigraph_engine::admin_cascade::ReplayReport {
    let maintenance = fixture::downgraded_pool(pool, "epigraph_maintenance").await;
    let scoped = fixture::scoped_pool(pool)
        .await
        .with_maintenance_pool(maintenance);
    let mut session = scoped
        .maintenance_session(epigraph_db::visibility::SystemReason::DedupSweep)
        .await
        .expect("maintenance session");
    session
        .assert_privileged()
        .await
        .expect("the replay's connection is privileged");
    let (conn, viewer) = session.split();
    epigraph_engine::admin_cascade::replay_deferred(
        conn,
        viewer,
        "w12a-test",
        50,
        epigraph_engine::admin_cascade::DEFAULT_MAX_FAILURES,
    )
    .await
    .expect("replay")
}

/// The applied row for `subject`: its agent and the deferral it answers.
async fn applied_for(pool: &PgPool, subject: Uuid) -> Vec<(Option<Uuid>, Option<String>)> {
    sqlx::query_as(
        "SELECT agent_id, details#>>'{replay_of,deferred_event_id}' FROM security_events \
          WHERE event_type = 'cascade.admin_applied' \
            AND details#>>'{trigger,subject_id}' = $1::text",
    )
    .bind(subject)
    .fetch_all(pool)
    .await
    .expect("applied rows")
}

/// The window between the act and its administrative cascade (two
/// transactions). A sweep that dies after the act commits must not leave a
/// collapsed pair with no cascade row: the act's own transaction records it as
/// pending, on the maintenance login, so the replay timer finds it and applies
/// it under the acting agent. Driven by running the act half alone, which is
/// exactly the state a process killed before its apply leaves.
#[sqlx::test(migrations = "../../migrations")]
async fn a_collapse_that_dies_before_its_cascade_is_left_pending_for_the_replay(pool: PgPool) {
    let a1 = seed_agent(&pool).await;
    let a2 = seed_agent(&pool).await;
    let strong = seed(&pool, a1, "said once", 0.9, &pgvec(0, 0.0), &[]).await;
    let weak = seed(&pool, a2, "said once", 0.4, &pgvec(0, 0.001), &[]).await;
    let operator = acting_agent(&pool).await;

    let maintenance = fixture::downgraded_pool(&pool, "epigraph_maintenance").await;
    let scoped = fixture::scoped_pool(&pool)
        .await
        .with_maintenance_pool(maintenance);
    let mut session = scoped
        .maintenance_session(epigraph_db::visibility::SystemReason::DedupSweep)
        .await
        .expect("maintenance session");
    let (conn, _) = session.split();
    let (_, deferral) =
        epigraph_mcp::tools::dedup_sweep::collapse_pair_act(conn, operator, weak, strong)
            .await
            .expect("the act");
    drop(session);

    let (is_current, supersedes): (Option<bool>, Option<Uuid>) =
        sqlx::query_as("SELECT is_current, supersedes FROM claims WHERE id = $1")
            .bind(weak)
            .fetch_one(&pool)
            .await
            .expect("weak");
    assert_eq!(
        (is_current, supersedes),
        (Some(false), Some(strong)),
        "the act committed"
    );
    assert!(
        applied_for(&pool, weak).await.is_empty(),
        "nothing applied yet"
    );
    let rows = epigraph_db::repos::admin_cascade::pending_replays(
        &pool,
        100,
        epigraph_engine::admin_cascade::DEFAULT_MAX_FAILURES,
    )
    .await
    .expect("pending");
    assert_eq!(
        rows.len(),
        1,
        "the interrupted collapse is not pending: {rows:?}"
    );
    assert_eq!(rows[0].event_id, deferral);
    assert_eq!(rows[0].details["cause"], "dedup");
    assert_eq!(rows[0].details["trigger"]["subject_id"], weak.to_string());
    assert_eq!(rows[0].details["trigger"]["agent_id"], operator.to_string());

    let r = replay(&pool).await;
    assert_eq!(r.applied, 1, "{r:?}");
    assert_eq!(
        applied_for(&pool, weak).await,
        vec![(Some(operator), Some(deferral.to_string()))],
        "the replay's applied row names the acting agent and answers the deferral"
    );
    assert_eq!(pending(&pool).await, 0);
}

/// While a replay run holds the replay's advisory lock, the sweep does not
/// apply a pair's cascade itself (the replay could be applying the same fresh
/// deferral): the act commits with its pending row, the pair is reported in
/// `left_to_replay` (not as a failure), and the replay timer applies it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_pair_is_left_to_the_replay_while_a_replay_run_holds_its_lock(pool: PgPool) {
    let a1 = seed_agent(&pool).await;
    let a2 = seed_agent(&pool).await;
    let strong = seed(&pool, a1, "said twice", 0.9, &pgvec(0, 0.0), &[]).await;
    let weak = seed(&pool, a2, "said twice", 0.4, &pgvec(0, 0.001), &[]).await;
    let operator = acting_agent(&pool).await;

    let mut holder = pool.acquire().await.expect("a replay run's connection");
    assert!(epigraph_db::repos::maintenance_lock::try_take(
        &mut holder,
        epigraph_db::repos::maintenance_lock::REPLAY_LOCK_KEY
    )
    .await
    .expect("take the replay lock"));

    let scoped = fixture::scoped_pool(&pool).await;
    let mut session = scoped
        .maintenance_session(epigraph_db::visibility::SystemReason::DedupSweep)
        .await
        .expect("maintenance session");
    let report = epigraph_mcp::tools::dedup_sweep::sweep(&mut session, &params(false), operator)
        .await
        .expect("sweep");
    drop(session);
    assert_eq!(report.pairs_marked, 1, "{report:?}");
    assert!(report.failures.is_empty(), "{report:?}");
    assert!(report.audit_event_ids.is_empty(), "{report:?}");
    assert_eq!(report.left_to_replay, vec![format!("{weak} -> {strong}")]);
    assert!(
        applied_for(&pool, weak).await.is_empty(),
        "the sweep applied a cascade while the replay held its lock"
    );
    assert_eq!(pending(&pool).await, 1);

    epigraph_db::repos::maintenance_lock::release(
        &mut holder,
        epigraph_db::repos::maintenance_lock::REPLAY_LOCK_KEY,
    )
    .await
    .expect("release");
    drop(holder);
    let r = replay(&pool).await;
    assert_eq!(r.applied, 1, "{r:?}");
    assert_eq!(applied_for(&pool, weak).await.len(), 1);
    assert_eq!(applied_for(&pool, weak).await[0].0, Some(operator));
    assert_eq!(pending(&pool).await, 0);
}

/// `collapse_pair_act`'s two halves commit together or not at all (review
/// W12a-D2). Every other test drives the definer's success path, which cannot
/// tell one transaction from two. Here the deferral half FAILS after the act
/// half has run: the acting agent names no `agents` row, so the definer's
/// `security_events` INSERT is refused (the `agent_id` foreign key). If the act
/// had committed on its own, before the deferral's transaction, the duplicate
/// would now be retired with no cascade row to answer for it, which is the
/// window the single transaction exists to close. So: an error, the duplicate
/// still current and unforwarded, its embedding intact, and no `cascade.*` row.
#[sqlx::test(migrations = "../../migrations")]
async fn a_failed_deferral_rolls_the_act_back_with_it(pool: PgPool) {
    let a1 = seed_agent(&pool).await;
    let a2 = seed_agent(&pool).await;
    let strong = seed(&pool, a1, "said thrice", 0.9, &pgvec(0, 0.0), &[]).await;
    let weak = seed(&pool, a2, "said thrice", 0.4, &pgvec(0, 0.001), &[]).await;
    let not_an_agent = Uuid::new_v4();

    let maintenance = fixture::downgraded_pool(&pool, "epigraph_maintenance").await;
    let scoped = fixture::scoped_pool(&pool)
        .await
        .with_maintenance_pool(maintenance);
    let mut session = scoped
        .maintenance_session(epigraph_db::visibility::SystemReason::DedupSweep)
        .await
        .expect("maintenance session");
    let (conn, _) = session.split();
    let err = epigraph_mcp::tools::dedup_sweep::collapse_pair_act(conn, not_an_agent, weak, strong)
        .await
        .expect_err("the deferral names no agent, so the definer must refuse it");
    drop(session);
    // The refusal is the deferral's, not the act's: the act alone succeeds on
    // this pair (the success tests above), and the violated constraint is the
    // audit row's agent key, which only the definer's INSERT touches.
    assert!(
        format!("{err:?}").contains("security_events_agent_id_fkey"),
        "the failure did not come from the deferral half: {err:?}"
    );

    let (is_current, supersedes, embedded): (Option<bool>, Option<Uuid>, bool) = sqlx::query_as(
        "SELECT is_current, supersedes, embedding IS NOT NULL FROM claims WHERE id = $1",
    )
    .bind(weak)
    .fetch_one(&pool)
    .await
    .expect("weak");
    assert_eq!(
        (is_current, supersedes, embedded),
        (Some(true), None, true),
        "the act committed without its deferral: a collapse with no cascade row"
    );
    let cascade_rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_events \
          WHERE event_type LIKE 'cascade.%' \
            AND details#>>'{trigger,subject_id}' = $1::text",
    )
    .bind(weak)
    .fetch_one(&pool)
    .await
    .expect("cascade rows");
    assert_eq!(cascade_rows, 0);
    assert_eq!(pending(&pool).await, 0);
}

// ---- An un-mark sticks (backlog 9e9fdef8) ----
//
// An operator who un-marks a duplicate has ruled the two claims distinct. The
// un-mark retracts the dedup's identity edge (`same_as`, `valid_to` set) and
// makes the duplicate current again; once it is re-embedded, the sweep finds
// the same exact-restatement pair. These pin that the sweep reads the
// retracted identity edge and leaves the pair apart.

/// A maintenance session on the `epigraph_maintenance` login shape (the
/// operator CLIs' and the replay timer's).
async fn maintenance_session(pool: &PgPool) -> epigraph_db::ScopedPool {
    let maintenance = fixture::downgraded_pool(pool, "epigraph_maintenance").await;
    fixture::scoped_pool(pool)
        .await
        .with_maintenance_pool(maintenance)
}

/// One executing sweep page, attributed to `operator`.
async fn sweep_apply(
    pool: &PgPool,
    operator: Uuid,
) -> epigraph_service::dedup_sweep::SweepResponse {
    let scoped = maintenance_session(pool).await;
    let mut session = scoped
        .maintenance_session(epigraph_db::visibility::SystemReason::DedupSweep)
        .await
        .expect("maintenance session");
    epigraph_mcp::tools::dedup_sweep::sweep(&mut session, &params(false), operator)
        .await
        .expect("sweep")
}

/// The `unmark_duplicate` CLI's apply path: under the replay's lock,
/// `admin_cascade::apply_unmark` (act, reversal and an `undedup` audit row),
/// then the restored claim re-embedded at `v`, as the CLI does when it has an
/// embedder (or `embed_backfill` does later).
async fn unmark_and_reembed(pool: &PgPool, operator: Uuid, dup: Uuid, canonical: Uuid, v: &str) {
    use epigraph_db::repos::maintenance_lock;
    use epigraph_engine::admin_cascade::{apply_unmark, CascadeCause, CascadeTrigger};
    let scoped = maintenance_session(pool).await;
    let mut session = scoped
        .maintenance_session(epigraph_db::visibility::SystemReason::DedupSweep)
        .await
        .expect("maintenance session");
    let (conn, viewer) = session.split();
    assert!(
        maintenance_lock::try_take(&mut *conn, maintenance_lock::REPLAY_LOCK_KEY)
            .await
            .expect("take the replay lock"),
        "nothing else holds the replay lock in this test"
    );
    let trigger = CascadeTrigger::new(
        CascadeCause::Undedup,
        Some(operator),
        None,
        dup,
        Some(canonical),
    );
    apply_unmark(&mut *conn, viewer, viewer, &trigger, dup, canonical)
        .await
        .expect("the un-mark");
    maintenance_lock::release(&mut *conn, maintenance_lock::REPLAY_LOCK_KEY)
        .await
        .expect("release the replay lock");
    assert!(
        epigraph_db::ClaimRepository::store_embedding_if_unsealed(&mut *conn, viewer, dup, v)
            .await
            .expect("re-embed the restored claim"),
        "the restored claim was not re-embedded"
    );
}

/// `(is_current, supersedes, embedded)` of `id`.
async fn state_of(pool: &PgPool, id: Uuid) -> (Option<bool>, Option<Uuid>, bool) {
    sqlx::query_as("SELECT is_current, supersedes, embedding IS NOT NULL FROM claims WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("claim state")
}

/// In-force `same_as` edges joining `a` and `b`, either direction.
async fn live_identity_edges(pool: &PgPool, a: Uuid, b: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM edges \
          WHERE relationship = 'same_as' AND valid_to IS NULL \
            AND ((source_id = $1 AND target_id = $2) OR (source_id = $2 AND target_id = $1))",
    )
    .bind(a)
    .bind(b)
    .fetch_one(pool)
    .await
    .expect("identity edges")
}

/// The report's `skipped_unmarked`, read from its serialized form (the shape
/// the CLI prints).
fn skipped_unmarked(report: &epigraph_service::dedup_sweep::SweepResponse) -> serde_json::Value {
    serde_json::to_value(report).expect("serialize the report")["skipped_unmarked"].clone()
}

/// Mark, un-mark, re-embed, sweep again: the un-marked pair is not marked
/// again, and the same sweep still collapses an unrelated exact pair (the
/// skip is the pair's, not the page's).
#[sqlx::test(migrations = "../../migrations")]
async fn an_unmarked_pair_is_not_marked_again_by_the_next_sweep(pool: PgPool) {
    let operator = acting_agent(&pool).await;
    let a1 = seed_agent(&pool).await;
    let a2 = seed_agent(&pool).await;
    let kept = seed(&pool, a1, "ruled distinct", 0.9, &pgvec(0, 0.0), &[]).await;
    let restored_v = pgvec(0, 0.001);
    let restored = seed(&pool, a2, "ruled distinct", 0.4, &restored_v, &[]).await;

    let first = sweep_apply(&pool, operator).await;
    assert_eq!(first.pairs_marked, 1, "{first:?}");
    assert_eq!(state_of(&pool, restored).await.1, Some(kept), "marked");

    unmark_and_reembed(&pool, operator, restored, kept, &restored_v).await;
    assert_eq!(
        state_of(&pool, restored).await,
        (Some(true), None, true),
        "the un-mark restored the claim and it is embedded again, so the sweep sees it"
    );
    assert_eq!(live_identity_edges(&pool, kept, restored).await, 0);

    // An unrelated exact pair, far from the first in embedding space.
    let a3 = seed_agent(&pool).await;
    let a4 = seed_agent(&pool).await;
    let c = seed(
        &pool,
        a3,
        "an ordinary restatement",
        0.9,
        &pgvec(10, 0.0),
        &[],
    )
    .await;
    let d = seed(
        &pool,
        a4,
        "an ordinary restatement",
        0.4,
        &pgvec(10, 0.001),
        &[],
    )
    .await;

    let second = sweep_apply(&pool, operator).await;
    assert_eq!(
        state_of(&pool, restored).await,
        (Some(true), None, true),
        "the sweep marked the un-marked claim again: {second:?}"
    );
    assert_eq!(
        live_identity_edges(&pool, kept, restored).await,
        0,
        "the sweep wrote a new identity edge for the un-marked pair"
    );
    assert_eq!(state_of(&pool, kept).await.0, Some(true));
    assert_eq!(state_of(&pool, d).await.1, Some(c), "the control pair");
    assert_eq!(second.pairs_marked, 1, "{second:?}");
    assert!(second.failures.is_empty(), "{second:?}");
    assert_eq!(second.clusters.len(), 1, "{second:?}");
    assert_eq!(second.clusters[0].survivor, c.to_string());
    assert_eq!(skipped_unmarked(&second), serde_json::json!(1));
}

/// A third identical claim close to both halves of an un-marked pair joins
/// them in one cluster through itself. The survivor is then one half of the
/// pair: the third claim is forwarded at it, but the other half is not.
#[sqlx::test(migrations = "../../migrations")]
async fn a_bridging_restatement_does_not_carry_the_unmarked_claim_back_onto_its_canonical(
    pool: PgPool,
) {
    let operator = acting_agent(&pool).await;
    let a1 = seed_agent(&pool).await;
    let a2 = seed_agent(&pool).await;
    let a3 = seed_agent(&pool).await;
    let kept = seed(&pool, a1, "kept apart", 0.9, &pgvec(0, 0.0), &[]).await;
    let restored_v = pgvec(0, 0.002);
    let restored = seed(&pool, a2, "kept apart", 0.4, &restored_v, &[]).await;
    assert_eq!(sweep_apply(&pool, operator).await.pairs_marked, 1);
    unmark_and_reembed(&pool, operator, restored, kept, &restored_v).await;

    let bridge = seed(&pool, a3, "kept apart", 0.5, &pgvec(0, 0.001), &[]).await;
    let report = sweep_apply(&pool, operator).await;
    assert_eq!(
        state_of(&pool, restored).await,
        (Some(true), None, true),
        "the un-marked claim was forwarded at its old canonical through the bridge: {report:?}"
    );
    assert_eq!(live_identity_edges(&pool, kept, restored).await, 0);
    assert_eq!(
        state_of(&pool, bridge).await.1,
        Some(kept),
        "the bridge is still a restatement of the survivor"
    );
    assert_eq!(report.pairs_marked, 1, "{report:?}");
    assert!(report.failures.is_empty(), "{report:?}");
    assert_eq!(skipped_unmarked(&report), serde_json::json!(1));
}

/// The skipped pair does not join the two clusters: a restatement close to
/// the un-marked claim only (far from its old canonical) is forwarded at the
/// un-marked claim, not carried across the skipped pair onto the canonical.
/// Angles: canonical 0°, restored about 20°, restatement about 40°, so with
/// the 0.10 cosine threshold canonical~restored and restored~restatement
/// pair, and canonical~restatement (about 0.23) does not.
#[sqlx::test(migrations = "../../migrations")]
async fn the_skipped_pair_does_not_join_its_two_sides_into_one_cluster(pool: PgPool) {
    let operator = acting_agent(&pool).await;
    let a1 = seed_agent(&pool).await;
    let a2 = seed_agent(&pool).await;
    let a3 = seed_agent(&pool).await;
    let kept = seed(&pool, a1, "two facts", 0.9, &pgvec(0, 0.0), &[]).await;
    let restored_v = pgvec(0, 0.364);
    let restored = seed(&pool, a2, "two facts", 0.5, &restored_v, &[]).await;
    assert_eq!(sweep_apply(&pool, operator).await.pairs_marked, 1);
    unmark_and_reembed(&pool, operator, restored, kept, &restored_v).await;

    let restatement = seed(&pool, a3, "two facts", 0.3, &pgvec(0, 0.839), &[]).await;
    let report = sweep_apply(&pool, operator).await;
    assert_eq!(
        state_of(&pool, restored).await,
        (Some(true), None, true),
        "{report:?}"
    );
    assert_eq!(
        state_of(&pool, restatement).await.1,
        Some(restored),
        "the restatement was carried across the skipped pair: {report:?}"
    );
    assert_eq!(report.pairs_marked, 1, "{report:?}");
    assert_eq!(skipped_unmarked(&report), serde_json::json!(1));
}

/// The parameters for the page after `page`.
fn next_page(
    mut p: SweepSemanticDuplicatesParams,
    page: &serde_json::Value,
) -> SweepSemanticDuplicatesParams {
    p.after = page["next_cursor"].as_str().map(str::to_string);
    p
}

/// An executing sweep pages through every claim, although the claims it
/// retires leave the listing: the first page here retires two of its three
/// rows, and the pair right after it is still found.
#[sqlx::test(migrations = "../../migrations")]
async fn an_executing_sweep_skips_no_claim_between_pages(pool: PgPool) {
    // Listing order is (created_at, id); each insert commits on its own.
    let mut first = Vec::new();
    for tilt in [0.0, 0.001, 0.002] {
        let agent = seed_agent(&pool).await;
        first.push(seed(&pool, agent, "first text", 0.9, &pgvec(0, tilt), &[]).await);
    }
    let mut second = Vec::new();
    for tilt in [0.0, 0.001] {
        let agent = seed_agent(&pool).await;
        second.push(seed(&pool, agent, "second text", 0.9, &pgvec(8, tilt), &[]).await);
    }
    let acting = acting_agent(&pool).await;

    let page_params = || {
        let mut p = params(false);
        p.limit = Some(3);
        p.offset = None;
        p
    };
    let mut p = page_params();
    let mut pages = Vec::new();
    for _ in 0..5 {
        let page = json_of(
            sweep_semantic_duplicates(
                &mut fixture::scoped_pool(&pool)
                    .await
                    .maintenance_session(epigraph_db::visibility::SystemReason::DedupSweep)
                    .await
                    .expect("a maintenance session over the test database"),
                p,
                acting,
            )
            .await
            .expect("sweep"),
        );
        let done = page["next_cursor"].is_null();
        p = next_page(page_params(), &page);
        pages.push(page);
        if done {
            break;
        }
    }
    assert_eq!(pages[0]["pairs_marked"], 2, "CALIBRATION: {pages:?}");
    assert!(
        pages.last().unwrap()["next_cursor"].is_null(),
        "the sweep reaches the end: {pages:?}"
    );
    assert_eq!(
        pages[0]["next_offset"], 1,
        "the page started at an offset: three rows read, less the two it retired: {pages:?}"
    );
    assert!(
        pages[1..].iter().all(|p| p["next_offset"].is_null()),
        "a page resumed from a cursor offers no offset to resume at: {pages:?}"
    );
    let current: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM claims WHERE is_current")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert!(current.contains(&first[0]) && current.contains(&second[0]));
    assert_eq!(
        current.len(),
        2,
        "one survivor per text; the second pair was never swept: {pages:?}"
    );
}

/// A cursor nothing handed out, and a cursor together with an offset, are the
/// caller's error and sweep nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn a_bad_cursor_is_refused_as_invalid_params(pool: PgPool) {
    let acting = acting_agent(&pool).await;
    let good = "k1.1790000000123456.0f1e2d3c4b5a69788796a5b4c3d2e1f0";
    for (after, offset) in [("not-a-cursor", None), (good, Some(5))] {
        let mut p = params(true);
        p.after = Some(after.to_string());
        p.offset = offset;
        let err = sweep_semantic_duplicates(
            &mut fixture::scoped_pool(&pool)
                .await
                .maintenance_session(epigraph_db::visibility::SystemReason::DedupSweep)
                .await
                .expect("a maintenance session over the test database"),
            p,
            acting,
        )
        .await
        .expect_err("refused");
        assert_eq!(err.code.0, -32602, "{err:?}");
    }
}

// ---- A cluster across owner groups or visibilities is held ----

/// Give `claim` this tenancy.
async fn set_tenancy(pool: &PgPool, claim: Uuid, visibility: &str, owner: Uuid) {
    sqlx::query("UPDATE claims SET visibility = $2, owner_group_id = $3 WHERE id = $1")
        .bind(claim)
        .bind(visibility)
        .bind(owner)
        .execute(pool)
        .await
        .expect("set tenancy");
    let got: (String, Uuid) =
        sqlx::query_as("SELECT visibility::text, owner_group_id FROM claims WHERE id = $1")
            .bind(claim)
            .fetch_one(pool)
            .await
            .expect("read tenancy");
    assert_eq!(got, (visibility.to_string(), owner), "fixture tenancy");
}

/// An exact pair on its own axis, each half with the given tenancy:
/// `(survivor, duplicate)`.
async fn seed_pair(
    pool: &PgPool,
    axis: usize,
    survivor: (&str, Uuid),
    dup: (&str, Uuid),
) -> (Uuid, Uuid) {
    let (a1, a2) = (seed_agent(pool).await, seed_agent(pool).await);
    let text = format!("tenancy pair {axis}");
    let s = seed(pool, a1, &text, 0.9, &pgvec(axis, 0.0), &[]).await;
    let d = seed(pool, a2, &text, 0.4, &pgvec(axis, 0.001), &[]).await;
    set_tenancy(pool, s, survivor.0, survivor.1).await;
    set_tenancy(pool, d, dup.0, dup.1).await;
    (s, d)
}

/// The `(survivor, duplicates)` of each cluster, sorted.
fn members(clusters: &serde_json::Value) -> Vec<(String, Vec<String>)> {
    let mut out: Vec<(String, Vec<String>)> = clusters
        .as_array()
        .expect("a cluster list")
        .iter()
        .map(|c| {
            let mut dups: Vec<String> = c["duplicates"]
                .as_array()
                .expect("duplicates")
                .iter()
                .map(|d| d.as_str().expect("id").to_string())
                .collect();
            dups.sort();
            (c["survivor"].as_str().expect("id").to_string(), dups)
        })
        .collect();
    out.sort();
    out
}

fn sorted_pairs(pairs: &[(Uuid, Uuid)]) -> Vec<(String, Vec<String>)> {
    let mut out: Vec<_> = pairs
        .iter()
        .map(|(s, d)| (s.to_string(), vec![d.to_string()]))
        .collect();
    out.sort();
    out
}

/// Pairs across owner groups or visibilities are listed in `held_cross_group`
/// and left as they are, in a dry run and in an executing one. Pairs with one
/// owner group and one visibility, seeded beside them, collapse in the same
/// run.
#[sqlx::test(migrations = "../../migrations")]
async fn a_cluster_across_owner_groups_or_visibilities_is_held(pool: PgPool) {
    let operator = acting_agent(&pool).await;
    let (_, g1) = fixture::seed_agent_with_group(&pool, "sweep-hold-1").await;
    let (_, g2) = fixture::seed_agent_with_group(&pool, "sweep-hold-2").await;
    let held = [
        seed_pair(&pool, 0, ("public", g1), ("public", g2)).await,
        seed_pair(&pool, 10, ("group", g1), ("group", g2)).await,
        seed_pair(&pool, 20, ("group", g1), ("public", g2)).await,
        seed_pair(&pool, 30, ("public", g1), ("group", g1)).await,
        seed_pair(&pool, 60, ("group", g1), ("public", g1)).await,
    ];
    let collapsed = [
        seed_pair(&pool, 40, ("public", g1), ("public", g1)).await,
        seed_pair(&pool, 50, ("group", g1), ("group", g1)).await,
    ];

    let dry = sweep_page(&pool, params(true)).await;
    assert_eq!(members(&dry["held_cross_group"]), sorted_pairs(&held));
    assert_eq!(members(&dry["clusters"]), sorted_pairs(&collapsed));

    let applied = sweep_apply(&pool, operator).await;
    let j = serde_json::to_value(&applied).expect("serialize the report");
    for (s, d) in held {
        assert_eq!(state_of(&pool, s).await, (Some(true), None, true), "{j}");
        assert_eq!(state_of(&pool, d).await, (Some(true), None, true), "{j}");
        assert_eq!(live_identity_edges(&pool, s, d).await, 0, "{j}");
    }
    for (s, d) in collapsed {
        assert_eq!(state_of(&pool, d).await.1, Some(s), "{j}");
        assert_eq!(state_of(&pool, d).await.0, Some(false), "{j}");
    }
    assert_eq!(members(&j["held_cross_group"]), sorted_pairs(&held));
    assert_eq!(applied.pairs_marked, collapsed.len() as u64, "{j}");
    assert!(applied.failures.is_empty(), "{j}");
}

/// One member of another owner group holds the whole cluster, its
/// same-group duplicate included.
#[sqlx::test(migrations = "../../migrations")]
async fn one_member_of_another_group_holds_the_whole_cluster(pool: PgPool) {
    let operator = acting_agent(&pool).await;
    let (_, g1) = fixture::seed_agent_with_group(&pool, "sweep-whole-1").await;
    let (_, g2) = fixture::seed_agent_with_group(&pool, "sweep-whole-2").await;
    let (survivor, same_group) = seed_pair(&pool, 0, ("public", g1), ("public", g1)).await;
    let a3 = seed_agent(&pool).await;
    let other = seed(&pool, a3, "tenancy pair 0", 0.3, &pgvec(0, 0.002), &[]).await;
    set_tenancy(&pool, other, "public", g2).await;

    let report = sweep_apply(&pool, operator).await;
    assert_eq!(report.held_cross_group.len(), 1, "{report:?}");
    assert_eq!(
        report.held_cross_group[0].survivor,
        survivor.to_string(),
        "{report:?}"
    );
    assert_eq!(report.held_cross_group[0].duplicates.len(), 2, "{report:?}");
    assert_eq!(report.pairs_marked, 0, "{report:?}");
    for id in [survivor, same_group, other] {
        assert_eq!(
            state_of(&pool, id).await,
            (Some(true), None, true),
            "{report:?}"
        );
    }
}

/// The act checks the tenancy itself, with both claims locked, so a pair whose
/// tenancy changed after the page was read is left as it is and reported. The
/// change is made by the page's first collapse (a trigger), the earliest
/// point between the read and the second pair's act.
#[sqlx::test(migrations = "../../migrations")]
async fn a_pair_re_owned_after_the_page_was_read_is_not_collapsed(pool: PgPool) {
    let operator = acting_agent(&pool).await;
    let (_, g1) = fixture::seed_agent_with_group(&pool, "sweep-race-1").await;
    let (_, g2) = fixture::seed_agent_with_group(&pool, "sweep-race-2").await;
    let pairs = [
        seed_pair(&pool, 0, ("public", g1), ("public", g1)).await,
        seed_pair(&pool, 10, ("public", g1), ("public", g1)).await,
    ];
    // When one pair's duplicate is retired, the other pair's duplicate moves
    // to the other group, whichever pair the sweep takes first.
    sqlx::raw_sql(&format!(
        "CREATE FUNCTION public.test_reown() RETURNS trigger LANGUAGE plpgsql AS $f$ \
         BEGIN \
           UPDATE public.claims SET owner_group_id = '{g2}' \
            WHERE id = CASE NEW.id WHEN '{d0}' THEN '{d1}'::uuid ELSE '{d0}'::uuid END; \
           RETURN NULL; \
         END $f$; \
         CREATE TRIGGER test_reown AFTER UPDATE OF is_current ON public.claims \
         FOR EACH ROW WHEN (OLD.is_current AND NOT NEW.is_current) \
         EXECUTE FUNCTION public.test_reown();",
        d0 = pairs[0].1,
        d1 = pairs[1].1,
    ))
    .execute(&pool)
    .await
    .expect("install the re-owning trigger");

    let report = sweep_apply(&pool, operator).await;
    assert_eq!(
        report.clusters.len(),
        2,
        "calibration: the page read both pairs as one group's: {report:?}"
    );
    assert_eq!(report.pairs_marked, 1, "{report:?}");
    let mut left = Vec::new();
    for (_, d) in pairs {
        if state_of(&pool, d).await == (Some(true), None, true) {
            left.push(d);
        }
    }
    assert_eq!(left.len(), 1, "one duplicate is untouched: {report:?}");
    assert_eq!(report.failures.len(), 1, "{report:?}");
    assert!(
        report.failures[0].contains(&left[0].to_string())
            && report.failures[0].contains("different owner groups"),
        "{report:?}"
    );
}

/// Wait until some session of this database waits on a lock.
async fn wait_for_lock_waiter(pool: &PgPool) {
    for _ in 0..600 {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity \
              WHERE datname = current_database() AND wait_event_type = 'Lock' \
                AND pid <> pg_backend_pid()",
        )
        .fetch_one(pool)
        .await
        .expect("read pg_stat_activity");
        if waiting > 0 {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("no session waited on a lock within 30 s");
}

/// The guard reads the pair with both rows locked. Another session has moved
/// one claim of the pair to another owner group and not committed: the page
/// still reads one group, the act waits for that session, and after its commit
/// the act sees the new owner and leaves the pair as it is. Once for the
/// duplicate and once for the survivor.
#[sqlx::test(migrations = "../../migrations")]
async fn the_act_waits_for_another_sessions_owner_change_and_sees_it(pool: PgPool) {
    let operator = acting_agent(&pool).await;
    let (_, g1) = fixture::seed_agent_with_group(&pool, "sweep-lock-1").await;
    let (_, g2) = fixture::seed_agent_with_group(&pool, "sweep-lock-2").await;
    for (axis, survivor_moves) in [(0, false), (10, true)] {
        let (survivor, dup) = seed_pair(&pool, axis, ("public", g1), ("public", g1)).await;
        let mut other = pool.begin().await.expect("the other session");
        sqlx::query("UPDATE claims SET owner_group_id = $2 WHERE id = $1")
            .bind(if survivor_moves { survivor } else { dup })
            .bind(g2)
            .execute(&mut *other)
            .await
            .expect("move the claim");

        let (report, ()) = tokio::join!(sweep_apply(&pool, operator), async {
            wait_for_lock_waiter(&pool).await;
            other.commit().await.expect("commit the move");
        });
        let case = format!("survivor_moves={survivor_moves}: {report:?}");
        assert_eq!(
            report.clusters.len(),
            1,
            "calibration: the page read the pair as one group's: {case}"
        );
        assert_eq!(report.pairs_marked, 0, "{case}");
        assert_eq!(report.failures.len(), 1, "{case}");
        assert!(
            report.failures[0].contains("different owner groups"),
            "{case}"
        );
        for id in [survivor, dup] {
            assert_eq!(
                state_of(&pool, id).await,
                (Some(true), None, true),
                "{case}"
            );
        }
    }
}

/// The same for a visibility: another session has made one claim of a public
/// pair a group claim and not committed. The page still reads the pair as
/// public, the act waits, and after the commit it leaves the pair as it is.
/// Once for the duplicate and once for the survivor.
#[sqlx::test(migrations = "../../migrations")]
async fn the_act_waits_for_another_sessions_visibility_change_and_sees_it(pool: PgPool) {
    let operator = acting_agent(&pool).await;
    let (_, g1) = fixture::seed_agent_with_group(&pool, "sweep-narrow").await;
    for (axis, survivor_narrows) in [(0, false), (10, true)] {
        let (survivor, dup) = seed_pair(&pool, axis, ("public", g1), ("public", g1)).await;
        let mut other = pool.begin().await.expect("the other session");
        sqlx::query("UPDATE claims SET visibility = 'group' WHERE id = $1")
            .bind(if survivor_narrows { survivor } else { dup })
            .execute(&mut *other)
            .await
            .expect("narrow the claim");

        let (report, ()) = tokio::join!(sweep_apply(&pool, operator), async {
            wait_for_lock_waiter(&pool).await;
            other.commit().await.expect("commit the narrowing");
        });
        let case = format!("survivor_narrows={survivor_narrows}: {report:?}");
        assert_eq!(
            report.clusters.len(),
            1,
            "calibration: the page read the pair as one visibility's: {case}"
        );
        assert_eq!(report.pairs_marked, 0, "{case}");
        assert_eq!(report.failures.len(), 1, "{case}");
        assert!(
            report.failures[0].contains("different owner groups or visibilities"),
            "{case}"
        );
        for id in [survivor, dup] {
            assert_eq!(
                state_of(&pool, id).await,
                (Some(true), None, true),
                "{case}"
            );
        }
    }
}
