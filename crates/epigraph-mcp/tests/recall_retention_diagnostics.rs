//! `recall(retention_diagnostics: true)` (backlog bd1ab376): a count of the
//! relevant claims that were retired out of reach, beside the page and
//! outside it.
//!
//! A retired claim has no embedding (`chk_deprecated_no_embedding`), so the
//! diagnostic reuses the two viewer-scoped legs `include_superseded` reads:
//! the retired predecessors of the page's claims (lineage), and retired claims
//! whose own text matches the query (lexical). Pinned here:
//!
//! - the counts: `n_evicted_relevant` is the distinct retired claims the two
//!   legs reach, `top_evicted_ids` the first five of them, and
//!   `estimated_retention_ceiling` is current / (current + evicted);
//! - the default response has no `retention_diagnostics` key, and the flag
//!   changes neither `results` nor whether `historical` is served;
//! - a retired claim the caller cannot read is neither counted nor named, on
//!   the application role (row security) and on a superuser connection,
//!   where the viewer predicate alone holds the line;
//! - `current` is the hybrid pool's well-matched count on the hybrid path and
//!   the page's claims on the embedder-down fallback, and `saturated` is set
//!   whenever either side of the ceiling was cut by a cap (a saturated pool,
//!   a full fallback page), not only when a historical leg was.
//!
//! `RecallParams` is built with `serde_json::from_value`, so this file
//! compiles on a tree without the flag and each failure there is behavioural.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;

use common::build_scoped_test_server;
use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_mcp::tools::memory::__test_only::recall_with_pgvec;
use epigraph_mcp::tools::memory::recall;
use epigraph_mcp::EpiGraphMcpFull;
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

/// The server production runs: one `ScopedPool` on the application role.
async fn app_role_server(pool: &PgPool) -> EpiGraphMcpFull {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(!bypassrls, "epigraph_app holds BYPASSRLS");
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let plain = scoped.inner().clone();
    build_scoped_test_server(plain, scoped)
}

async fn claim(pool: &PgPool, agent: Uuid, content: &str, visibility: &str, group: Uuid) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id) \
         VALUES ($1, sha256($1::bytea), 0.8, $2, true, $3, $4) RETURNING id",
    )
    .bind(content)
    .bind(agent)
    .bind(visibility)
    .bind(group)
    .fetch_one(pool)
    .await
    .expect("seed claim")
}

async fn public_claim(pool: &PgPool, agent: Uuid, content: &str) -> Uuid {
    let world = fixture::world_group(pool).await;
    claim(pool, agent, content, "public", world).await
}

async fn retire(pool: &PgPool, id: Uuid) {
    sqlx::query("UPDATE claims SET is_current = false, updated_at = now() WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await
        .expect("retire claim");
}

async fn link_supersedes(pool: &PgPool, successor: Uuid, predecessor: Uuid) {
    sqlx::query("UPDATE claims SET supersedes = $2 WHERE id = $1")
        .bind(successor)
        .bind(predecessor)
        .execute(pool)
        .await
        .expect("set supersedes");
}

fn params(v: Value) -> epigraph_mcp::types::RecallParams {
    serde_json::from_value(v).expect("RecallParams")
}

async fn envelope_text(server: &EpiGraphMcpFull, viewer: &Viewer, p: Value) -> String {
    recall(server, viewer, params(p))
        .await
        .expect("recall")
        .content
        .iter()
        .find_map(|c| c.as_text().map(|t| t.text.clone()))
        .expect("text content")
}

async fn envelope(server: &EpiGraphMcpFull, viewer: &Viewer, p: Value) -> Value {
    serde_json::from_str(&envelope_text(server, viewer, p).await).expect("recall envelope")
}

fn ids(arr: &Value) -> Vec<String> {
    arr.as_array()
        .expect("array")
        .iter()
        .map(|r| {
            r.get("claim_id")
                .unwrap_or(r)
                .as_str()
                .expect("id")
                .to_string()
        })
        .collect()
}

const QUERY: &str = "vorpelline flux limit";

/// The successor is on the page; its retired predecessor (lineage) and a
/// withdrawn claim matching the query (lexical) are evicted and relevant; a
/// retired claim that neither matches nor descends from the page is not.
#[sqlx::test(migrations = "../../migrations")]
async fn the_diagnostic_counts_evicted_relevant_claims(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "ret-count").await;
    let predecessor = public_claim(&pool, agent, "an obsolete figure of thirty kelvin").await;
    let successor = public_claim(&pool, agent, "the vorpelline flux limit is 45 kelvin").await;
    link_supersedes(&pool, successor, predecessor).await;
    retire(&pool, predecessor).await;
    let withdrawn = public_claim(&pool, agent, "withdrawn: vorpelline flux limit unknown").await;
    retire(&pool, withdrawn).await;
    let unrelated = public_claim(&pool, agent, "a retired note about gravel prices").await;
    retire(&pool, unrelated).await;
    let server = app_role_server(&pool).await;
    let viewer = Viewer::resolve(&pool, agent).await.expect("viewer");

    let default = envelope(&server, &viewer, json!({"query": QUERY, "min_truth": 0.0})).await;
    assert!(
        default.get("retention_diagnostics").is_none(),
        "no flag, no key: {default}"
    );
    let off = envelope(
        &server,
        &viewer,
        json!({"query": QUERY, "min_truth": 0.0, "retention_diagnostics": false}),
    )
    .await;
    assert!(off.get("retention_diagnostics").is_none(), "{off}");

    let on = envelope(
        &server,
        &viewer,
        json!({"query": QUERY, "min_truth": 0.0, "retention_diagnostics": true}),
    )
    .await;
    assert_eq!(
        ids(&on["results"]),
        ids(&default["results"]),
        "the flag does not change results"
    );
    assert_eq!(ids(&on["results"]), vec![successor.to_string()]);
    assert!(
        on.get("historical").is_none(),
        "the diagnostic does not serve the historical rows: {on}"
    );
    let d = &on["retention_diagnostics"];
    assert_eq!(d["n_evicted_relevant"], json!(2), "{d}");
    let top = ids(&d["top_evicted_ids"]);
    let mut want = vec![predecessor.to_string(), withdrawn.to_string()];
    let mut got = top.clone();
    want.sort();
    got.sort();
    assert_eq!(got, want, "{d}");
    assert!(!top.contains(&unrelated.to_string()));
    // One current claim on the page (the embedder-down fallback has no
    // candidate pool, so the page is the current count) against two evicted.
    let ceiling = d["estimated_retention_ceiling"].as_f64().expect("ceiling");
    assert!((ceiling - 1.0 / 3.0).abs() < 1e-9, "{d}");
    assert_eq!(d["saturated"], json!(false), "{d}");

    // With include_superseded too, `historical` is what it was without the
    // diagnostic.
    let both = envelope(
        &server,
        &viewer,
        json!({"query": QUERY, "min_truth": 0.0, "retention_diagnostics": true, "include_superseded": true}),
    )
    .await;
    let hist_only = envelope(
        &server,
        &viewer,
        json!({"query": QUERY, "min_truth": 0.0, "include_superseded": true}),
    )
    .await;
    assert_eq!(both["historical"], hist_only["historical"]);
    assert_eq!(both["retention_diagnostics"], on["retention_diagnostics"]);
}

/// `top_evicted_ids` names at most five; the count covers them all.
#[sqlx::test(migrations = "../../migrations")]
async fn top_evicted_ids_is_capped_at_five(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "ret-cap").await;
    public_claim(&pool, agent, "glorbex anchor current value").await;
    for i in 0..7 {
        let id = public_claim(&pool, agent, &format!("glorbex anchor old value {i}")).await;
        retire(&pool, id).await;
    }
    let server = app_role_server(&pool).await;
    let viewer = Viewer::resolve(&pool, agent).await.expect("viewer");
    let on = envelope(
        &server,
        &viewer,
        json!({"query": "glorbex anchor", "min_truth": 0.0, "retention_diagnostics": true}),
    )
    .await;
    let d = &on["retention_diagnostics"];
    assert_eq!(d["n_evicted_relevant"], json!(7), "{d}");
    assert_eq!(ids(&d["top_evicted_ids"]).len(), 5, "{d}");
    let ceiling = d["estimated_retention_ceiling"].as_f64().expect("ceiling");
    assert!((ceiling - 1.0 / 8.0).abs() < 1e-9, "{d}");
}

/// A group-private retired predecessor of a public successor (lineage leg)
/// and a group-private withdrawn claim matching the query (lexical leg): the
/// member counts both, an outsider counts neither, and neither id appears
/// anywhere in the outsider's response.
async fn assert_unreadable_evicted_claims_are_not_counted(pool: &PgPool, server: &EpiGraphMcpFull) {
    let (member, group) = fixture::seed_agent_with_group(pool, "ret-member").await;
    let (outsider, _) = fixture::seed_agent_with_group(pool, "ret-outsider").await;
    let predecessor = claim(
        pool,
        member,
        "the dravenite ceiling was twelve tonnes",
        "group",
        group,
    )
    .await;
    let successor = public_claim(pool, member, "the dravenite yield ceiling is 19 tonnes").await;
    link_supersedes(pool, successor, predecessor).await;
    retire(pool, predecessor).await;
    let withdrawn = claim(
        pool,
        member,
        "withdrawn: dravenite yield ceiling disputed",
        "group",
        group,
    )
    .await;
    retire(pool, withdrawn).await;
    let p = json!({"query": "dravenite yield ceiling", "min_truth": 0.0, "retention_diagnostics": true});

    let member_viewer = Viewer::resolve(pool, member).await.expect("member viewer");
    let mine = envelope(server, &member_viewer, p.clone()).await;
    assert_eq!(
        mine["retention_diagnostics"]["n_evicted_relevant"],
        json!(2),
        "control: the member counts its group's retired claims: {mine}"
    );

    let outsider_viewer = Viewer::resolve(pool, outsider)
        .await
        .expect("outsider viewer");
    let text = envelope_text(server, &outsider_viewer, p).await;
    let theirs: Value = serde_json::from_str(&text).expect("envelope");
    assert_eq!(
        ids(&theirs["results"]),
        vec![successor.to_string()],
        "the public successor is still served: {theirs}"
    );
    let d = &theirs["retention_diagnostics"];
    assert_eq!(
        d["n_evicted_relevant"],
        json!(0),
        "an unreadable retired claim must not be counted: {d}"
    );
    assert_eq!(d["estimated_retention_ceiling"].as_f64(), Some(1.0), "{d}");
    for hidden in [predecessor, withdrawn] {
        assert!(
            !text.contains(&hidden.to_string()),
            "a private retired id appears nowhere in the outsider's response: {text}"
        );
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn unreadable_evicted_claims_are_not_counted_on_the_app_role(pool: PgPool) {
    let server = app_role_server(&pool).await;
    assert_unreadable_evicted_claims_are_not_counted(&pool, &server).await;
}

/// The same on a superuser connection, which row security does not filter:
/// the viewer predicate in each leg is the only thing keeping the private
/// rows out of the count.
#[sqlx::test(migrations = "../../migrations")]
async fn unreadable_evicted_claims_are_not_counted_by_the_viewer_predicate(pool: PgPool) {
    let server = common::build_test_server(pool.clone());
    assert_unreadable_evicted_claims_are_not_counted(&pool, &server).await;
}

/// A unit vector along dim 0: the query vector, and the embedding of every
/// embedded claim below, so each is a dense match at similarity 1.
fn axis_pgvec() -> String {
    let mut v: Vec<String> = vec!["0.0".to_string(); 1536];
    v[0] = "1.0".to_string();
    format!("[{}]", v.join(","))
}

/// `recall` on the hybrid path, with `axis_pgvec` as the query vector.
async fn hybrid_envelope(server: &EpiGraphMcpFull, viewer: &Viewer, p: Value) -> Value {
    let out = recall_with_pgvec(server, viewer, params(p), Some(axis_pgvec()))
        .await
        .expect("recall");
    let text = out
        .content
        .iter()
        .find_map(|c| c.as_text().map(|t| t.text.clone()))
        .expect("text content");
    serde_json::from_str(&text).expect("recall envelope")
}

/// `n` public claims `"{prefix} {i}"`, embedded along `axis_pgvec` when
/// `embedded`, retired when `retired`.
async fn bulk_claims(
    pool: &PgPool,
    agent: Uuid,
    prefix: &str,
    n: i32,
    embedded: bool,
    retired: bool,
) {
    let world = fixture::world_group(pool).await;
    let embedding = embedded.then(axis_pgvec);
    sqlx::query(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id, embedding) \
         SELECT $1 || ' ' || g, sha256(($1 || ' ' || g)::bytea), 0.8, $2, true, 'public', $3, \
                $4::vector \
         FROM generate_series(1, $5) AS g",
    )
    .bind(prefix)
    .bind(agent)
    .bind(world)
    .bind(embedding)
    .bind(n)
    .execute(pool)
    .await
    .expect("seed claims");
    if retired {
        sqlx::query(
            "UPDATE claims SET is_current = false, embedding = NULL, updated_at = now() \
             WHERE content LIKE $1 || ' %'",
        )
        .bind(prefix)
        .execute(pool)
        .await
        .expect("retire claims");
    }
}

/// The embedder-down fallback has no candidate pool, so `current` is the
/// page's claims. A one-row page out of three matching current claims
/// undercounts it, and the diagnostic says so with `saturated`; a page that
/// holds all three reads both sides in full.
#[sqlx::test(migrations = "../../migrations")]
async fn a_full_fallback_page_marks_the_ceiling_saturated(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "ret-full-page").await;
    for i in 0..3 {
        public_claim(&pool, agent, &format!("quillorb gauge reading {i}")).await;
    }
    let old = public_claim(&pool, agent, "quillorb gauge reading withdrawn").await;
    retire(&pool, old).await;
    let server = app_role_server(&pool).await;
    let viewer = Viewer::resolve(&pool, agent).await.expect("viewer");

    let full = envelope(
        &server,
        &viewer,
        json!({"query": "quillorb gauge", "min_truth": 0.0, "limit": 10, "retention_diagnostics": true}),
    )
    .await;
    assert_eq!(ids(&full["results"]).len(), 3, "{full}");
    let d = &full["retention_diagnostics"];
    assert_eq!(d["n_evicted_relevant"], json!(1), "{d}");
    let ceiling = d["estimated_retention_ceiling"].as_f64().expect("ceiling");
    assert!((ceiling - 3.0 / 4.0).abs() < 1e-9, "{d}");
    assert_eq!(d["saturated"], json!(false), "every row was read: {d}");

    let one = envelope(
        &server,
        &viewer,
        json!({"query": "quillorb gauge", "min_truth": 0.0, "limit": 1, "retention_diagnostics": true}),
    )
    .await;
    assert_eq!(ids(&one["results"]).len(), 1, "{one}");
    let d = &one["retention_diagnostics"];
    let ceiling = d["estimated_retention_ceiling"].as_f64().expect("ceiling");
    assert!(
        (ceiling - 1.0 / 2.0).abs() < 1e-9,
        "precondition: the full one-row page undercounts current: {d}"
    );
    assert_eq!(
        d["saturated"],
        json!(true),
        "a full fallback page is a capped count, not an exact one: {d}"
    );
}

/// On the hybrid path `current` is the pool's well-matched count, the
/// `n_total_candidates` the response reports, not the page: three matching
/// current claims behind a one-row page give 3 / (3 + 1).
#[sqlx::test(migrations = "../../migrations")]
async fn the_hybrid_ceiling_counts_the_candidate_pool(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "ret-hybrid").await;
    bulk_claims(&pool, agent, "pellucine drift", 3, true, false).await;
    bulk_claims(&pool, agent, "pellucine drift retired", 1, false, true).await;
    let server = app_role_server(&pool).await;
    let viewer = Viewer::resolve(&pool, agent).await.expect("viewer");

    let on = hybrid_envelope(
        &server,
        &viewer,
        json!({"query": "pellucine drift", "min_truth": 0.0, "limit": 1, "retention_diagnostics": true}),
    )
    .await;
    assert_eq!(ids(&on["results"]).len(), 1, "{on}");
    assert_eq!(on["n_total_candidates"], json!(3), "precondition: {on}");
    assert_eq!(on["candidate_pool_saturated"], json!(false), "{on}");
    let d = &on["retention_diagnostics"];
    assert_eq!(d["n_evicted_relevant"], json!(1), "{d}");
    let ceiling = d["estimated_retention_ceiling"].as_f64().expect("ceiling");
    assert!(
        (ceiling - 3.0 / 4.0).abs() < 1e-9,
        "current is the pool's count, not the one-row page: {d}"
    );
    assert_eq!(d["saturated"], json!(false), "{d}");
}

/// A saturated hybrid pool undercounts `current`, so the diagnostic is
/// `saturated` even though neither historical leg hit its cap. The same call
/// pins that the diagnostic's wider lexical read (200 rows, against 20 for
/// `include_superseded` alone) leaves `historical` as it was, with more
/// retired matches than the narrow read takes.
#[sqlx::test(migrations = "../../migrations")]
async fn a_saturated_pool_marks_the_ceiling_saturated(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "ret-pool").await;
    bulk_claims(&pool, agent, "brontavel sieve", 60, false, false).await;
    bulk_claims(&pool, agent, "brontavel sieve retired", 25, false, true).await;
    let server = app_role_server(&pool).await;
    let viewer = Viewer::resolve(&pool, agent).await.expect("viewer");

    let base = json!({"query": "brontavel sieve", "min_truth": 0.0});
    let with = |extra: Value| {
        let mut p = base.clone();
        p.as_object_mut()
            .expect("object")
            .extend(extra.as_object().expect("object").clone());
        p
    };
    let on = hybrid_envelope(
        &server,
        &viewer,
        with(json!({"retention_diagnostics": true})),
    )
    .await;
    assert_eq!(
        on["candidate_pool_saturated"],
        json!(true),
        "precondition: sixty lexical matches saturate the pool: {on}"
    );
    let d = &on["retention_diagnostics"];
    assert_eq!(
        d["n_evicted_relevant"],
        json!(25),
        "precondition: no historical leg is at its cap: {d}"
    );
    assert_eq!(
        d["saturated"],
        json!(true),
        "a saturated pool undercounts current, so the ceiling is not exact: {d}"
    );

    let both = hybrid_envelope(
        &server,
        &viewer,
        with(json!({"retention_diagnostics": true, "include_superseded": true})),
    )
    .await;
    let hist_only =
        hybrid_envelope(&server, &viewer, with(json!({"include_superseded": true}))).await;
    assert_eq!(
        ids(&both["historical"]).len(),
        10,
        "precondition: historical is served at its cap: {both}"
    );
    assert_eq!(both["historical"], hist_only["historical"]);
    assert_eq!(ids(&both["results"]), ids(&hist_only["results"]));
}
