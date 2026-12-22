//! `EvidenceRepository::search_by_embedding` (`GET /api/v1/search/evidence`)
//! against evidence rows the viewer cannot read (backlogs b00aa40e, 28b79b1e).
//!
//! The read orders `evidence` by cosine distance, which `idx_evidence_embedding`
//! (HNSW, migration 001) serves, and applies the visibility predicate AFTER the
//! index scan. A plain HNSW scan yields at most `hnsw.ef_search` rows (pgvector
//! default 40), so a foreign group whose evidence sits nearer a query than the
//! viewer's own emptied the viewer's page, and the shortfall told the viewer
//! how many hidden rows sit near the query. The claims-side reads already run
//! an iterative scan and retry a short pass exactly (`repos/vector_scan.rs`,
//! `recall_hidden_rows_side_channel.rs`); this file pins the same for the
//! evidence read:
//!
//! * [`hidden_rows_do_not_change_the_evidence_page`]: twice the `ef_search`
//!   window of hidden rows nearer the query (the iterative scan's case);
//! * [`evidence_page_fills_past_max_scan_tuples`]: five times a scaled-down
//!   `hnsw.max_scan_tuples` (the exact retry's case), and its twin on an
//!   `epigraph_app` session stamped as the viewer, where row security is live
//!   as it is for the route, which reads on a viewer-stamped connection.
//!
//! Each test measures the viewer's page BEFORE and AFTER seeding the hidden
//! rows, on a connection forced onto the index plan, and asserts the pages are
//! identical. Calibrations keep a green honest: the HNSW graph reaches every
//! evidence row, the index was actually scanned, the HNSW knobs start at
//! pgvector's defaults, and (past the bound) the bound really cuts an
//! iterative scan of the viewer's own rows short.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::visibility::Viewer;
use epigraph_db::EvidenceRepository;
use sqlx::{Connection, PgConnection, PgPool};
use uuid::Uuid;

/// The viewer's evidence rows: more than `LIMIT`, so "full page" is checkable.
const VISIBLE: usize = 12;
/// Hidden rows for the `ef_search` case: twice the default window.
const HIDDEN: usize = 80;
/// Stand-in for pgvector's default `hnsw.max_scan_tuples` of 20,000.
const SCALED_MAX_SCAN_TUPLES: i64 = 60;
/// Hidden rows for the bound case: five times the scaled bound.
const HIDDEN_PAST_BOUND: usize = 300;
const LIMIT: i64 = 10;

/// A unit vector at `deg` degrees in the dim-0/dim-1 plane. Rows on one arc
/// give a well-connected HNSW graph (see `semantic_search_flat_hnsw.rs`).
fn vec_angle(deg: f64) -> String {
    let (s, c) = deg.to_radians().sin_cos();
    let mut v: Vec<String> = vec!["0.0".to_string(); 1536];
    v[0] = format!("{c:.6}");
    v[1] = format!("{s:.6}");
    format!("[{}]", v.join(","))
}

struct World {
    viewer: Viewer,
    /// The viewer's group claim, which carries every visible evidence row.
    own_claim: Uuid,
    /// The foreign group's claim, which carries every hidden evidence row.
    foreign_claim: Uuid,
    visible: Vec<Uuid>,
}

/// One evidence row on `claim`, embedded at `deg` in the INSERT itself (a
/// later UPDATE of the vector leaves a dead HNSW node behind). Its tenancy is
/// inherited from the claim (migration 070), so evidence on the foreign
/// group's claim is the foreign group's and unreadable to the viewer.
async fn seed_evidence_at(pool: &PgPool, claim: Uuid, tag: &str, deg: f64) -> Uuid {
    let hash = blake3::hash(format!("{claim}:{tag}").as_bytes());
    sqlx::query_scalar(
        "INSERT INTO evidence (claim_id, evidence_type, content_hash, raw_content, embedding) \
         VALUES ($1, 'document', $2, $3, $4::vector) RETURNING id",
    )
    .bind(claim)
    .bind(hash.as_bytes().as_slice())
    .bind(format!("evidence search side channel {tag}"))
    .bind(vec_angle(deg))
    .fetch_one(pool)
    .await
    .expect("seed embedded evidence")
}

/// A viewer that is a member of its own group (so the group-bind arm of the
/// predicate is exercised), with `VISIBLE` evidence rows at 30°..35.5° on its
/// own group claim, and a foreign group's claim to hang hidden rows on.
async fn world(pool: &PgPool) -> World {
    let (agent, group) = fixture::seed_agent_with_group(pool, "evidence-search-viewer").await;
    let (foreign_agent, foreign_group) =
        fixture::seed_agent_with_group(pool, "evidence-search-foreign").await;
    let viewer = Viewer::resolve(pool, agent).await.expect("resolve viewer");
    let own_claim =
        fixture::seed_group_claim(pool, agent, group, "evidence search viewer claim").await;
    let foreign_claim = fixture::seed_group_claim(
        pool,
        foreign_agent,
        foreign_group,
        "evidence search foreign claim",
    )
    .await;
    let mut visible = Vec::with_capacity(VISIBLE);
    for i in 0..VISIBLE {
        visible.push(
            seed_evidence_at(
                pool,
                own_claim,
                &format!("visible {i}"),
                30.0 + 0.5 * i as f64,
            )
            .await,
        );
    }
    World {
        viewer,
        own_claim,
        foreign_claim,
        visible,
    }
}

/// `n` foreign evidence rows, all nearer the query (0°..29°) than every
/// visible row.
async fn seed_hidden(pool: &PgPool, w: &World, n: usize) {
    for i in 0..n {
        seed_evidence_at(
            pool,
            w.foreign_claim,
            &format!("hidden {i}"),
            29.0 * i as f64 / n as f64,
        )
        .await;
    }
}

/// Seq scans and explicit sorts off, as prod runs on a corpus too large to
/// seq-scan; session level, so the code under test cannot have set it.
async fn force_index_plans(conn: &mut PgConnection) {
    for s in [
        "SET enable_seqscan = off",
        "SET enable_bitmapscan = off",
        "SET enable_sort = off",
    ] {
        sqlx::query(s).execute(&mut *conn).await.expect(s);
    }
}

/// Calibration: with `ef_search` above the table size the HNSW plan reaches
/// every embedded evidence row, so a short page can only be truncation.
async fn hnsw_graph_reaches_every_row(conn: &mut PgConnection, n: i64) {
    let mut tx = conn.begin().await.expect("BEGIN");
    sqlx::query("SET LOCAL hnsw.ef_search = 1000")
        .execute(&mut *tx)
        .await
        .expect("SET LOCAL ef_search");
    let reached: i64 = sqlx::query_scalar(&format!(
        "SELECT COUNT(*) FROM (SELECT e.id FROM evidence e \
         WHERE e.embedding IS NOT NULL \
         ORDER BY e.embedding <=> '{}'::vector LIMIT 1000) s",
        vec_angle(0.0)
    ))
    .fetch_one(&mut *tx)
    .await
    .expect("graph reach probe");
    tx.rollback().await.expect("ROLLBACK");
    assert_eq!(
        reached, n,
        "calibration: HNSW graph reaches only {reached} of {n} evidence rows"
    );
}

/// Calibration: the connection's HNSW knobs are pgvector's defaults, so a
/// green cannot come from a setting the code under test did not make. Needs
/// the `vector` library loaded on `conn` (the reach probe loads it).
async fn assert_hnsw_knobs_at_default(conn: &mut PgConnection) {
    let (iterative, ef): (String, String) = sqlx::query_as(
        "SELECT current_setting('hnsw.iterative_scan'), current_setting('hnsw.ef_search')",
    )
    .fetch_one(&mut *conn)
    .await
    .expect("read hnsw settings");
    assert_eq!(
        (iterative.as_str(), ef.as_str()),
        ("off", "40"),
        "calibration: hnsw knobs not at pgvector defaults on the test connection"
    );
}

/// `hnsw.max_scan_tuples = SCALED_MAX_SCAN_TUPLES` at session level, set
/// after the `vector` library is loaded (a value set before can be
/// discarded), and read back.
async fn bound_the_scan(conn: &mut PgConnection) {
    sqlx::query(&format!(
        "SET hnsw.max_scan_tuples = {SCALED_MAX_SCAN_TUPLES}"
    ))
    .execute(&mut *conn)
    .await
    .expect("SET hnsw.max_scan_tuples");
    let bound: String = sqlx::query_scalar("SELECT current_setting('hnsw.max_scan_tuples')")
        .fetch_one(&mut *conn)
        .await
        .expect("read hnsw.max_scan_tuples");
    assert_eq!(
        bound,
        SCALED_MAX_SCAN_TUPLES.to_string(),
        "calibration: hnsw.max_scan_tuples did not take on the test connection"
    );
}

/// Calibration: an iterative HNSW scan of the viewer's OWN evidence rows
/// under the scaled bound returns FEWER than `LIMIT` rows, so a full page
/// can only come from the read's exact retry.
async fn assert_bound_cuts_the_iterative_scan(conn: &mut PgConnection, own_claim: Uuid) {
    let mut tx = conn.begin().await.expect("BEGIN");
    sqlx::query(
        "SELECT set_config('hnsw.iterative_scan', 'strict_order', true), \
                set_config('hnsw.ef_search', '40', true)",
    )
    .execute(&mut *tx)
    .await
    .expect("iterative scan settings");
    let reached: i64 = sqlx::query_scalar(&format!(
        "SELECT COUNT(*) FROM (SELECT e.id FROM evidence e \
         WHERE e.embedding IS NOT NULL AND e.claim_id = $1 \
         ORDER BY e.embedding <=> '{}'::vector LIMIT {LIMIT}) s",
        vec_angle(0.0)
    ))
    .bind(own_claim)
    .fetch_one(&mut *tx)
    .await
    .expect("bounded iterative probe");
    tx.rollback().await.expect("ROLLBACK");
    assert!(
        reached < LIMIT,
        "calibration: hnsw.max_scan_tuples = {SCALED_MAX_SCAN_TUPLES} did not cut the \
         iterative scan short ({reached} of {LIMIT} visible rows reached), so this test \
         cannot tell an exact retry from no retry"
    );
}

/// Index scans this transaction has made on `idx_evidence_embedding`.
async fn evidence_hnsw_scans(conn: &mut PgConnection) -> i64 {
    sqlx::query_scalar(
        "SELECT COALESCE(sum(pg_stat_get_xact_numscans(i.indexrelid)), 0)::bigint \
         FROM pg_index i JOIN pg_class ix ON ix.oid = i.indexrelid \
         WHERE i.indrelid = 'evidence'::regclass \
           AND ix.relname = 'idx_evidence_embedding'",
    )
    .fetch_one(&mut *conn)
    .await
    .expect("pg_stat_get_xact_numscans")
}

/// The epigraph session GUCs a viewer-stamped connection carries, as
/// `hidden_evidence_read_probe.rs` stamps them.
async fn stamp(conn: &mut PgConnection, v: &Viewer) {
    let join = |ids: Option<&[Uuid]>| {
        ids.unwrap_or(&[])
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",")
    };
    sqlx::query(
        "SELECT set_config('epigraph.group_ids', $1, false), \
                set_config('epigraph.writable_group_ids', $2, false), \
                set_config('epigraph.principal_id', $3, false)",
    )
    .bind(join(v.group_bind()))
    .bind(join(v.writable_bind()))
    .bind(v.principal().map(|p| p.to_string()).unwrap_or_default())
    .execute(&mut *conn)
    .await
    .expect("stamp GUCs");
}

/// How a page is measured.
#[derive(Clone, Copy)]
struct Setup {
    /// Lower `hnsw.max_scan_tuples` to [`SCALED_MAX_SCAN_TUPLES`].
    bounded: bool,
    /// Read as `epigraph_app` stamped with the viewer, so row security is live.
    app_session: bool,
}

/// The viewer's page `(evidence id, similarity)` for the query at 0°, on a
/// fresh connection set up per `setup`, plus whether `idx_evidence_embedding`
/// served the read. `n_rows` is the number of embedded evidence rows (for the
/// reach calibration); `calibrate_bound` runs the bound calibration first.
async fn measured_page(
    pool: &PgPool,
    w: &World,
    n_rows: i64,
    setup: Setup,
    calibrate_bound: bool,
) -> (Vec<(Uuid, f64)>, bool) {
    let mut conn = pool.acquire().await.expect("acquire");
    force_index_plans(&mut conn).await;
    hnsw_graph_reaches_every_row(&mut conn, n_rows).await;
    assert_hnsw_knobs_at_default(&mut conn).await;
    if setup.bounded {
        bound_the_scan(&mut conn).await;
        if calibrate_bound {
            assert_bound_cuts_the_iterative_scan(&mut conn, w.own_claim).await;
        }
    }
    if setup.app_session {
        sqlx::query("SET SESSION AUTHORIZATION epigraph_app")
            .execute(&mut *conn)
            .await
            .expect("become epigraph_app");
        let bypass: bool = sqlx::query_scalar("SELECT public.epigraph_bypass()")
            .fetch_one(&mut *conn)
            .await
            .expect("epigraph_bypass()");
        assert!(
            !bypass,
            "calibration: epigraph_app must not bypass, or this arm is vacuous"
        );
        stamp(&mut conn, &w.viewer).await;
    }
    let mut tx = conn.begin().await.expect("BEGIN");
    let before = evidence_hnsw_scans(&mut tx).await;
    let page: Vec<(Uuid, f64)> =
        EvidenceRepository::search_by_embedding(&mut tx, &w.viewer, &vec_angle(0.0), LIMIT)
            .await
            .expect("search_by_embedding")
            .into_iter()
            .map(|r| (r.id, r.similarity))
            .collect();
    let after = evidence_hnsw_scans(&mut tx).await;
    tx.rollback().await.expect("ROLLBACK");
    if setup.app_session {
        sqlx::query("RESET SESSION AUTHORIZATION")
            .execute(&mut *conn)
            .await
            .expect("reset session authorization");
    }
    (page, after > before)
}

/// The page before and after `hidden` foreign rows are seeded nearer the
/// query, asserting it did not move.
async fn assert_page_unmoved(pool: &PgPool, hidden: usize, setup: Setup, case: &str) {
    let w = world(pool).await;
    let (before, _) = measured_page(pool, &w, VISIBLE as i64, setup, false).await;
    assert_eq!(
        before.len(),
        LIMIT as usize,
        "{case}: calibration: the baseline page is not full ({} of {LIMIT})",
        before.len()
    );
    assert!(
        before.iter().all(|(id, _)| w.visible.contains(id)),
        "{case}: calibration: the baseline must be the viewer's own rows only"
    );

    seed_hidden(pool, &w, hidden).await;
    let (after, used_index) =
        measured_page(pool, &w, (VISIBLE + hidden) as i64, setup, setup.bounded).await;
    assert!(
        used_index,
        "{case}: calibration: the first pass was not served by idx_evidence_embedding"
    );
    assert_eq!(
        after,
        before,
        "{case}: {hidden} evidence rows the viewer cannot read, nearer the query than its own, \
         changed its page (count {} -> {}): the read's scan stopped before the viewer's rows",
        before.len(),
        after.len()
    );
}

/// The `ef_search` window: a plain HNSW scan yields 40 candidates, every one
/// hidden, so the viewer's page came back empty.
#[sqlx::test(migrations = "../../migrations")]
async fn hidden_rows_do_not_change_the_evidence_page(pool: PgPool) {
    assert_page_unmoved(
        &pool,
        HIDDEN,
        Setup {
            bounded: false,
            app_session: false,
        },
        "ef_search window",
    )
    .await;
}

/// Past `hnsw.max_scan_tuples` (scaled down): the iterative scan stops at the
/// bound, so only the exact retry fills the page.
#[sqlx::test(migrations = "../../migrations")]
async fn evidence_page_fills_past_max_scan_tuples(pool: PgPool) {
    assert_page_unmoved(
        &pool,
        HIDDEN_PAST_BOUND,
        Setup {
            bounded: true,
            app_session: false,
        },
        "past max_scan_tuples",
    )
    .await;
}

/// As [`evidence_page_fills_past_max_scan_tuples`], on an `epigraph_app`
/// session stamped as the viewer: row security filters the hidden rows too,
/// and the retry's planner settings must still take under the app role.
#[sqlx::test(migrations = "../../migrations")]
async fn evidence_page_fills_past_max_scan_tuples_on_an_app_session(pool: PgPool) {
    assert_page_unmoved(
        &pool,
        HIDDEN_PAST_BOUND,
        Setup {
            bounded: true,
            app_session: true,
        },
        "past max_scan_tuples, epigraph_app",
    )
    .await;
}
