//! `memory_health_stats` (backlog c9e81bb0): write-path operation-classification
//! telemetry, counted from the one verb-edge every `submit_claim` / `memorize`
//! submission writes: `AUTHORED` for an insertion, `CORROBORATED` for a
//! corroboration or an exact resubmit (ownership spec P4), and `AUTHORED` for
//! all of them on rows written before P4, which are counted alike.
//!
//! # How the gate is made to land in each band
//!
//! The server's embedder is `McpEmbedder::with_generator` (nothing leaves the
//! process). A claim whose content starts `[k,d]` embeds to
//! `(1-d)·e(2k) + sqrt(1-(1-d)²)·e(2k+1)`: at cosine distance exactly `d` from
//! `[k,0]`, and orthogonal (distance 1) to every other axis `k`. Content that
//! starts `skip` makes the generator fail, so the gate is skipped. Every
//! decision then runs through the real `submit_claim` / `memorize` paths and
//! pgvector's distance.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;
use common::*;

use epigraph_crypto::AgentSigner;
use epigraph_db::visibility::Viewer;
use epigraph_mcp::types::{MemorizeParams, MemoryHealthStatsParams, SubmitClaimParams};
use epigraph_mcp::{embed::McpEmbedder, tools, EpiGraphMcpFull};
use sqlx::PgPool;
use uuid::Uuid;

const DIM: usize = 1536;

/// The generator described in the module docs.
fn axis_vector(text: &str) -> Result<Vec<f32>, String> {
    if text.starts_with("skip") {
        return Err("generator refused (test)".to_string());
    }
    let spec = text
        .strip_prefix('[')
        .and_then(|t| t.split_once(']'))
        .map(|(spec, _)| spec)
        .ok_or_else(|| format!("no [k,d] prefix: {text}"))?;
    let (k, d) = spec
        .split_once(',')
        .ok_or_else(|| format!("bad spec {spec}"))?;
    let k: usize = k.trim().parse().map_err(|e| format!("{e}"))?;
    let d: f32 = d.trim().parse().map_err(|e| format!("{e}"))?;
    let cos = 1.0 - d;
    let mut v = vec![0.0f32; DIM];
    v[2 * k] = cos;
    v[2 * k + 1] = (1.0 - cos * cos).max(0.0).sqrt();
    Ok(v)
}

async fn server(pool: &PgPool) -> EpiGraphMcpFull {
    let scoped = fixture::scoped_pool(pool).await;
    let embedder = McpEmbedder::new(pool.clone(), None)
        .with_scoped_pool(scoped.clone())
        .with_generator(std::sync::Arc::new(axis_vector));
    let signer = AgentSigner::from_bytes(&[0x5du8; 32]).expect("signer");
    let server =
        EpiGraphMcpFull::new(pool.clone(), signer, embedder, false).with_scoped_pool(scoped);
    server.server_agent_id().await.expect("server agent");
    server
}

/// The canonical binary frame a corroboration files on, get-or-create.
async fn binary_truth(pool: &PgPool) {
    let existing: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM frames WHERE name = 'binary_truth'")
            .fetch_optional(pool)
            .await
            .expect("read binary_truth");
    if existing.is_none() {
        epigraph_db::FrameRepository::create(
            pool,
            "binary_truth",
            Some("canonical binary frame"),
            &["TRUE".to_string(), "FALSE".to_string()],
        )
        .await
        .expect("binary_truth");
    }
}

fn submit(content: &str, evidence: &str, visibility: &str) -> SubmitClaimParams {
    SubmitClaimParams {
        content: content.to_string(),
        methodology: "deductive_logic".to_string(),
        evidence_data: evidence.to_string(),
        evidence_type: "logical".to_string(),
        confidence: 0.7,
        source_url: None,
        reasoning: None,
        labels: vec![],
        novelty_threshold: None,
        visibility: Some(visibility.to_string()),
        group_id: None,
        dataset: None,
    }
}

async fn submit_ok(
    server: &EpiGraphMcpFull,
    viewer: &Viewer,
    params: SubmitClaimParams,
) -> serde_json::Value {
    let what = params.content.clone();
    let r = tools::claims::submit_claim(server, viewer, params, None)
        .await
        .unwrap_or_else(|e| panic!("submit_claim {what:?}: {e:?}"));
    first_text(&r)
}

async fn stats(server: &EpiGraphMcpFull, viewer: &Viewer, agent: Uuid) -> serde_json::Value {
    let r = tools::memory_health::memory_health_stats(
        server,
        viewer,
        MemoryHealthStatsParams {
            agent_id: Some(agent.to_string()),
            window_days: None,
        },
    )
    .await
    .expect("memory_health_stats");
    first_text(&r)
}

/// `(relationship, novelty_band)` of every verb-edge `agent -> claim`, in
/// write order: what each submission naming `claim` recorded.
async fn bands_on(pool: &PgPool, agent: Uuid, claim: Uuid) -> Vec<(String, Option<String>)> {
    sqlx::query_as(
        "SELECT relationship, properties->>'novelty_band' FROM edges \
         WHERE source_id = $1 AND target_id = $2 \
           AND relationship IN ('AUTHORED', 'CORROBORATED') \
         ORDER BY created_at, id",
    )
    .bind(agent)
    .bind(claim)
    .fetch_all(pool)
    .await
    .expect("verb-edge bands")
}

/// One insertion's verb-edge: `AUTHORED` carrying `band`.
fn authored(band: &str) -> Vec<(String, Option<String>)> {
    vec![("AUTHORED".to_string(), Some(band.to_string()))]
}

fn claim_id(json: &serde_json::Value) -> Uuid {
    parse_uuid_field(json, "claim_id")
}

#[sqlx::test(migrations = "../../migrations")]
async fn every_write_path_band_is_recorded_and_counted(pool: PgPool) {
    binary_truth(&pool).await;
    let server = server(&pool).await;
    let agent = server.server_agent_id().await.expect("server agent");
    let viewer = Viewer::resolve(&pool, agent).await.expect("viewer");

    // Fresh: nothing near.
    let s1 = claim_id(&submit_ok(&server, &viewer, submit("[1,0] seed one", "e1", "public")).await);
    // Near-duplicate: 0.10 from S1.
    let s2 = submit_ok(&server, &viewer, submit("[1,0.1] near one", "e2", "public")).await;
    let s2 = claim_id(&s2);
    assert_ne!(s2, s1);
    // Corroborated: distance 0 to S1, same audience.
    let s3 = submit_ok(
        &server,
        &viewer,
        submit("[1,0] restated one", "e3", "public"),
    )
    .await;
    assert_eq!(
        claim_id(&s3),
        s1,
        "fixture: a distance-0 public restatement corroborates S1; got {s3}"
    );
    // Exact resubmit of S1's content.
    let s4 = submit_ok(&server, &viewer, submit("[1,0] seed one", "e4", "public")).await;
    assert_eq!(claim_id(&s4), s1, "fixture: exact resubmit; got {s4}");
    // Fresh on another axis, then a FALSE CREATE: 0.20 from it, past the
    // near-duplicate band (fresh) but inside the false-create band.
    let s5 = claim_id(&submit_ok(&server, &viewer, submit("[2,0] seed two", "e5", "public")).await);
    let s6 =
        claim_id(&submit_ok(&server, &viewer, submit("[2,0.2] mid two", "e6", "public")).await);
    // Duplicate inserted: distance 0 to S1, but a private write may not
    // corroborate a public claim, so the caller's own claim is inserted.
    let s7 = submit_ok(
        &server,
        &viewer,
        submit("[1,0] private copy", "e7", "private"),
    )
    .await;
    assert!(
        s7["corroboration"]["refused"].is_string(),
        "fixture: the private copy's corroboration is refused; got {s7}"
    );
    let s7 = claim_id(&s7);
    // A memory on a third axis: fresh, through memorize.
    let m1 = tools::memory::memorize(
        &server,
        &viewer,
        MemorizeParams {
            content: "[3,0] a memory".to_string(),
            confidence: None,
            tags: None,
            novelty_threshold: None,
            visibility: Some("public".to_string()),
            group_id: None,
        },
        None,
    )
    .await
    .expect("memorize");
    let m1 = claim_id(&first_text(&m1));
    // Skipped: the generator fails.
    let k1 = submit_ok(&server, &viewer, submit("skip this one", "e9", "public")).await;
    assert!(
        k1["gate_skipped"].is_object() || k1["gate_skipped"].is_string(),
        "{k1}"
    );
    let k1 = claim_id(&k1);

    // What each verb-edge records: the creation is AUTHORED, and the two
    // re-assertions of S1 (S3's attach, S4's exact resubmit) are CORROBORATED,
    // never a second AUTHORED (ownership spec P4).
    assert_eq!(
        bands_on(&pool, agent, s1).await,
        vec![
            ("AUTHORED".to_string(), Some("fresh".to_string())),
            ("CORROBORATED".to_string(), Some("corroborated".to_string())),
            (
                "CORROBORATED".to_string(),
                Some("exact_resubmit".to_string())
            ),
        ]
    );
    assert_eq!(bands_on(&pool, agent, s2).await, authored("near_duplicate"));
    assert_eq!(bands_on(&pool, agent, s5).await, authored("fresh"));
    assert_eq!(bands_on(&pool, agent, s6).await, authored("fresh"));
    assert_eq!(
        bands_on(&pool, agent, s7).await,
        authored("duplicate_inserted")
    );
    assert_eq!(bands_on(&pool, agent, m1).await, authored("fresh"));
    assert_eq!(bands_on(&pool, agent, k1).await, authored("skipped"));

    // Pre-P4 re-assertions, which were written as AUTHORED: a corroboration
    // and an exact resubmit. They count exactly as their CORROBORATED
    // successors do (the classification reads the properties, not the verb).
    for props in [
        r#"{"tool": "submit_claim", "was_created": false, "corroboration": true,
            "distance": 0.0, "novelty_band": "corroborated", "nearest_distance": 0.0}"#,
        r#"{"tool": "memorize", "was_created": false, "novelty_band": "exact_resubmit"}"#,
    ] {
        sqlx::query(
            "INSERT INTO edges (id, source_id, source_type, target_id, target_type, \
                                relationship, properties) \
             VALUES (gen_random_uuid(), $1, 'agent', $2, 'claim', 'AUTHORED', $3::jsonb)",
        )
        .bind(agent)
        .bind(s6)
        .bind(props)
        .execute(&pool)
        .await
        .expect("legacy AUTHORED re-assertion");
    }

    // A pre-telemetry submission: an AUTHORED edge without a band.
    sqlx::query(
        "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         VALUES (gen_random_uuid(), $1, 'agent', $2, 'claim', 'AUTHORED', \
                 '{\"tool\": \"submit_claim\", \"was_created\": false}'::jsonb)",
    )
    .bind(agent)
    .bind(s5)
    .execute(&pool)
    .await
    .expect("legacy AUTHORED edge");

    let got = stats(&server, &viewer, agent).await;
    let n = |path: &[&str]| -> i64 {
        let mut v = &got;
        for p in path {
            v = &v[*p];
        }
        v.as_i64()
            .unwrap_or_else(|| panic!("{path:?} must be an integer; got {got}"))
    };
    assert_eq!(n(&["submissions"]), 12, "{got}");
    assert_eq!(n(&["insertions"]), 7, "{got}");
    assert_eq!(
        n(&["deduplicated", "content_hash"]),
        3,
        "S4 (CORROBORATED), the legacy AUTHORED exact resubmit and the unbanded legacy edge; {got}"
    );
    assert_eq!(
        n(&["deduplicated", "corroborated"]),
        2,
        "S3 (CORROBORATED) and the legacy AUTHORED corroboration; {got}"
    );
    let dist = |k: &str| n(&["operation_distribution", k]);
    assert_eq!(dist("fresh"), 4, "S1, S5, S6, M1; {got}");
    assert_eq!(dist("near_duplicate"), 1, "{got}");
    assert_eq!(dist("duplicate_inserted"), 1, "{got}");
    assert_eq!(dist("corroborated"), 2, "{got}");
    assert_eq!(dist("exact_resubmit"), 2, "{got}");
    assert_eq!(dist("skipped"), 1, "{got}");
    assert_eq!(dist("unrecorded"), 1, "{got}");
    assert_eq!(n(&["gated_insertions"]), 6, "{got}");
    assert_eq!(n(&["false_creates"]), 2, "S2 (0.10) and S6 (0.20); {got}");
    assert_eq!(n(&["near_duplicate_labelled"]), 2, "S2 and S7; {got}");
    let rate = |k: &str| got[k].as_f64().unwrap_or_else(|| panic!("{k}: {got}"));
    assert!(
        (rate("false_create_rate") - 2.0 / 6.0).abs() < 1e-9,
        "{got}"
    );
    assert!(
        (rate("near_duplicate_rate") - 1.0 / 6.0).abs() < 1e-9,
        "{got}"
    );
    assert!((rate("dedup_rate") - 5.0 / 12.0).abs() < 1e-9, "{got}");

    // A STRANGER counts only what it can read. S7 is private to the agent;
    // its AUTHORED edge is forced public, so only the claim predicate keeps
    // it out.
    let s7_edges = sqlx::query(
        "UPDATE edges SET visibility = 'public', co_owner_group_id = NULL \
         WHERE source_id = $1 AND target_id = $2 AND relationship = 'AUTHORED'",
    )
    .bind(agent)
    .bind(s7)
    .execute(&pool)
    .await
    .expect("force the S7 AUTHORED edge public")
    .rows_affected();
    assert_eq!(s7_edges, 1, "fixture: one AUTHORED edge to S7");
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "stranger").await;
    let stranger_viewer = Viewer::resolve(&pool, stranger).await.expect("viewer");
    let readable =
        epigraph_db::ClaimRepository::visible_claim_ids(&pool, &stranger_viewer, &[s7, s1])
            .await
            .expect("visibility");
    assert!(!readable.contains(&s7) && readable.contains(&s1), "fixture");
    let theirs = stats(&server, &stranger_viewer, agent).await;
    assert_eq!(
        theirs["operation_distribution"]["duplicate_inserted"].as_i64(),
        Some(0),
        "a stranger must not count a submission whose claim it cannot read; got {theirs}"
    );
}

/// Bounds and defaults.
#[sqlx::test(migrations = "../../migrations")]
async fn the_window_is_bounded_and_an_empty_window_has_no_rates(pool: PgPool) {
    let server = server(&pool).await;
    let agent = server.server_agent_id().await.expect("server agent");
    let viewer = Viewer::resolve(&pool, agent).await.expect("viewer");

    for bad in [0u32, 366] {
        let err = tools::memory_health::memory_health_stats(
            &server,
            &viewer,
            MemoryHealthStatsParams {
                agent_id: None,
                window_days: Some(bad),
            },
        )
        .await
        .expect_err("out-of-range window");
        assert!(err.message.contains("window_days"), "{}", err.message);
    }

    // Defaults: the caller's own agent, seven days, nothing yet.
    let r = tools::memory_health::memory_health_stats(
        &server,
        &viewer,
        MemoryHealthStatsParams::default(),
    )
    .await
    .expect("defaults");
    let got = first_text(&r);
    assert_eq!(got["agent_id"].as_str(), Some(agent.to_string().as_str()));
    assert_eq!(got["window_days"].as_u64(), Some(7));
    assert_eq!(got["submissions"].as_i64(), Some(0));
    assert!(got["false_create_rate"].is_null(), "{got}");
    assert!(got["dedup_rate"].is_null(), "{got}");

    // The window bounds what is counted: one submission now, and one whose
    // AUTHORED edge is 30 days old, which only a window of more than 30 days
    // reaches.
    binary_truth(&pool).await;
    let now = claim_id(&submit_ok(&server, &viewer, submit("[1,0] recent", "w1", "public")).await);
    let old = claim_id(&submit_ok(&server, &viewer, submit("[2,0] older", "w2", "public")).await);
    let backdated = sqlx::query(
        "UPDATE edges SET created_at = now() - interval '30 days' \
         WHERE source_id = $1 AND target_id = $2 AND relationship = 'AUTHORED'",
    )
    .bind(agent)
    .bind(old)
    .execute(&pool)
    .await
    .expect("back-date the older AUTHORED edge")
    .rows_affected();
    assert_eq!(
        backdated, 1,
        "fixture: one AUTHORED edge to the older claim"
    );
    assert_ne!(now, old);
    let in_window = |days: u32| {
        let server = &server;
        let viewer = &viewer;
        async move {
            let r = tools::memory_health::memory_health_stats(
                server,
                viewer,
                MemoryHealthStatsParams {
                    agent_id: None,
                    window_days: Some(days),
                },
            )
            .await
            .expect("stats");
            first_text(&r)
        }
    };
    let week = in_window(7).await;
    assert_eq!(
        week["submissions"].as_i64(),
        Some(1),
        "a 7-day window must not count a 30-day-old submission; got {week}"
    );
    let two_months = in_window(60).await;
    assert_eq!(
        two_months["submissions"].as_i64(),
        Some(2),
        "a 60-day window counts both; got {two_months}"
    );
}

/// The band and distance on an AUTHORED edge are measured against the
/// nearest claim the EDGE's readers can read (review finding on c9e81bb0).
///
/// The gate finds the caller's own nearest claim, which may be private. A
/// public claim's AUTHORED edge is public, so a band or distance taken from a
/// private neighbour would tell everyone that a claim they cannot read lies
/// that close to it, which the `near-duplicate` label rule
/// (`novelty_gate::neighbour_covers_write`) already refuses to do.
#[sqlx::test(migrations = "../../migrations")]
async fn gate_telemetry_names_only_neighbours_the_edge_readers_can_read(pool: PgPool) {
    binary_truth(&pool).await;
    let server = server(&pool).await;
    let agent = server.server_agent_id().await.expect("server agent");
    let viewer = Viewer::resolve(&pool, agent).await.expect("viewer");

    // Q: a PUBLIC claim 0.01 from the agent's PRIVATE claim. The corroboration
    // is refused (other audience) and Q is inserted.
    let sub = |content: &str, evidence: &str, visibility: &str| {
        submit_ok(&server, &viewer, submit(content, evidence, visibility))
    };
    sub("[4,0] private four", "a", "private").await;
    let q = sub("[4,0.01] public four", "b", "public").await;
    assert!(
        q["corroboration"]["refused"].is_string(),
        "fixture: the public copy may not corroborate the private claim; got {q}"
    );
    let q = claim_id(&q);
    // T: a PUBLIC claim 0.20 from a PRIVATE one (inside the false-create band).
    sub("[5,0] private five", "c", "private").await;
    let t = claim_id(&sub("[5,0.2] public five", "d", "public").await);
    // Positive control: V is 0.10 from a PUBLIC claim U.
    sub("[6,0] public six", "e", "public").await;
    let v = claim_id(&sub("[6,0.1] public six b", "f", "public").await);
    // X: 0.01 from a PRIVATE claim, ~0.062 from a PUBLIC one (W, itself 0.12
    // from that private claim). X is measured against W.
    sub("[7,0] private seven", "g", "private").await;
    let w = claim_id(&sub("[7,0.12] public seven", "h", "public").await);
    let x = sub("[7,0.01] public seven b", "i", "public").await;
    assert!(
        x["corroboration"]["refused"].is_string(),
        "fixture: X's nearest is the private claim, which it may not corroborate; got {x}"
    );
    let x = claim_id(&x);

    let recorded = |claim: Uuid| {
        let pool = pool.clone();
        async move {
            let row: (String, Option<String>, Option<f64>) = sqlx::query_as(
                "SELECT visibility::text, properties->>'novelty_band', \
                        (properties->>'nearest_distance')::float8 \
                 FROM edges \
                 WHERE source_id = $1 AND target_id = $2 AND relationship = 'AUTHORED'",
            )
            .bind(agent)
            .bind(claim)
            .fetch_one(&pool)
            .await
            .expect("the AUTHORED edge");
            row
        }
    };
    let near = |got: Option<f64>, want: f64| got.is_some_and(|d| (d - want).abs() < 1e-3);

    let (vis, band, dist) = recorded(q).await;
    assert_eq!(vis, "public", "fixture: Q's AUTHORED edge is public");
    assert_eq!(
        (band.as_deref(), dist),
        (Some("fresh"), None),
        "Q's public edge must carry nothing measured from the private claim 0.01 away"
    );
    let (_, band, dist) = recorded(t).await;
    assert_eq!(band.as_deref(), Some("fresh"));
    assert!(
        near(dist, 1.0),
        "T's distance is to the nearest PUBLIC claim (orthogonal, 1.0), not the private one \
         at 0.20; got {dist:?}"
    );
    let (_, band, dist) = recorded(v).await;
    assert_eq!(band.as_deref(), Some("near_duplicate"));
    assert!(
        near(dist, 0.1),
        "a public neighbour is still measured; got {dist:?}"
    );
    let (_, band, dist) = recorded(w).await;
    assert_eq!(band.as_deref(), Some("fresh"));
    assert!(near(dist, 1.0), "W: {dist:?}");
    let (_, band, dist) = recorded(x).await;
    assert_eq!(
        band.as_deref(),
        Some("near_duplicate"),
        "X is classified against W, the nearest claim its readers can read"
    );
    assert!(near(dist, 0.0618), "X: {dist:?}");

    // A stranger sees the six public submissions, and no trace of the private
    // claims they sat next to.
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "stranger").await;
    let stranger_viewer = Viewer::resolve(&pool, stranger).await.expect("viewer");
    let theirs = stats(&server, &stranger_viewer, agent).await;
    let n = |k: &str| theirs["operation_distribution"][k].as_i64();
    assert_eq!(theirs["submissions"].as_i64(), Some(6), "{theirs}");
    assert_eq!(n("duplicate_inserted"), Some(0), "{theirs}");
    assert_eq!(n("fresh"), Some(4), "Q, T, U, W; {theirs}");
    assert_eq!(n("near_duplicate"), Some(2), "V, X; {theirs}");
    assert_eq!(
        theirs["false_creates"].as_i64(),
        Some(2),
        "V (0.10) and X (~0.062) only: T and W sat near private claims; {theirs}"
    );
}
