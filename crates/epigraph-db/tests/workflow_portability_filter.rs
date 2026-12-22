//! The portability filter on every `workflows` finder statement (backlog
//! 893cb6d6), on the repository functions the MCP finders call.
//!
//! * `the_text_search_filters_its_matched_rows`: `search_hierarchical_by_text`
//!   returns, under `portable`, only rows stored as "portable"; under
//!   `host:<name>` only that exact marker; under `host-bound` every other row,
//!   unmarked and malformed ones included; with no filter, all of them. With
//!   `resolve_to_latest` the filter narrows the matched rows and the lineage
//!   head is still added, unfiltered (the documented contract the MCP tool
//!   reads the true head from), and a filter-only LIMIT is spent on admitted
//!   rows.
//! * `both_embedding_searches_filter_their_rows`:
//!   `find_hierarchical_by_embedding` (both forms) and
//!   `search_hierarchical_by_embedding_scored` apply the same rule.
//! * `the_lineage_listing_tests_the_live_generation`:
//!   `list_hierarchical_lineage_heads` tests the live generation (the head
//!   when none is live), reports that generation's marker, and pages full
//!   under the filter.
//! * `the_setter_touches_only_its_key`: `set_portability` stores and clears
//!   the marker with the `wfd1` digest of its plan and leaves every other key
//!   (the recorded submitter included); `stored_portability` and
//!   `lock_stored_portability` read both back.
//!
//! # Verified to fail
//!
//! On the old code no statement took a filter. Measured by mutation, each
//! restored after: replacing `portability_predicate`'s body with `true` fails
//! every filter assertion here; dropping `AND {portable}` from one statement
//! fails that statement's test only (text: the matched CTE and the plain
//! form; embedding: each of the three); testing the head's metadata instead
//! of the live generation's in the listing fails
//! `the_lineage_listing_tests_the_live_generation`.

use epigraph_db::visibility::Viewer;
use epigraph_db::{PortabilityFilter, PortabilityMarker, StoredPortability, WorkflowRepository};
use sqlx::PgPool;
use uuid::Uuid;

const GOAL: &str = "portability filter probe goal";

async fn row(pool: &PgPool, name: &str, generation: i32, metadata: serde_json::Value) -> Uuid {
    let id = Uuid::new_v4();
    WorkflowRepository::insert_root(
        pool,
        id,
        name,
        generation,
        GOAL,
        None,
        metadata,
        epigraph_core::TenancyDecl::inherited(),
    )
    .await
    .expect("insert workflow row");
    id
}

fn marked(value: &str) -> serde_json::Value {
    serde_json::json!({ "portability": value, "use_count": 2 })
}

fn filter(value: &str) -> PortabilityFilter {
    PortabilityFilter::parse(value).expect("a filter")
}

fn ids<T>(rows: &[T], id: impl Fn(&T) -> Uuid) -> std::collections::BTreeSet<Uuid> {
    rows.iter().map(id).collect()
}

/// The five shapes a row can be stored in.
struct Fixture {
    portable: Uuid,
    host_x: Uuid,
    host_y: Uuid,
    unmarked: Uuid,
    malformed: Uuid,
}

impl Fixture {
    async fn seed(pool: &PgPool) -> Self {
        Self {
            portable: row(pool, "pf-portable", 0, marked("portable")).await,
            host_x: row(pool, "pf-host-x", 0, marked("host:x")).await,
            host_y: row(pool, "pf-host-y", 0, marked("host:y")).await,
            unmarked: row(
                pool,
                "pf-unmarked",
                0,
                serde_json::json!({ "use_count": 1 }),
            )
            .await,
            // Not a marker: case matters, so this row is host-bound.
            malformed: row(pool, "pf-malformed", 0, marked("Portable")).await,
        }
    }

    fn all(&self) -> std::collections::BTreeSet<Uuid> {
        [
            self.portable,
            self.host_x,
            self.host_y,
            self.unmarked,
            self.malformed,
        ]
        .into_iter()
        .collect()
    }

    /// What each filter must return, `None` = no filter.
    fn expected(&self) -> Vec<(Option<PortabilityFilter>, std::collections::BTreeSet<Uuid>)> {
        let set = |v: &[Uuid]| v.iter().copied().collect();
        vec![
            (None, self.all()),
            (Some(filter("portable")), set(&[self.portable])),
            (Some(filter("host:x")), set(&[self.host_x])),
            (
                Some(filter("host-bound")),
                set(&[self.host_x, self.host_y, self.unmarked, self.malformed]),
            ),
        ]
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_text_search_filters_its_matched_rows(pool: PgPool) {
    let f = Fixture::seed(&pool).await;
    for (portability, want) in f.expected() {
        for resolve in [false, true] {
            let got = WorkflowRepository::search_hierarchical_by_text(
                &pool,
                GOAL,
                50,
                0.0,
                resolve,
                portability.as_ref(),
            )
            .await
            .expect("text search");
            assert_eq!(
                ids(&got, |r| r.id),
                want,
                "filter {portability:?}, resolve_to_latest={resolve}"
            );
            if let Some(p) = portability.as_ref() {
                assert!(got.iter().all(|r| p.admits(&r.metadata)), "{p:?}");
            }
        }
    }

    // A matched portable generation under a newer, unmarked head: the filter
    // narrows the match, and resolve_to_latest still adds the head unfiltered.
    let head = row(&pool, "pf-portable", 1, serde_json::json!({})).await;
    let portable = filter("portable");
    let plain = WorkflowRepository::search_hierarchical_by_text(
        &pool,
        GOAL,
        50,
        0.0,
        false,
        Some(&portable),
    )
    .await
    .expect("plain");
    assert_eq!(
        ids(&plain, |r| r.id),
        [f.portable].into_iter().collect(),
        "the plain form returns only admitted rows"
    );
    let resolved = WorkflowRepository::search_hierarchical_by_text(
        &pool,
        GOAL,
        50,
        0.0,
        true,
        Some(&portable),
    )
    .await
    .expect("resolved");
    assert_eq!(
        ids(&resolved, |r| r.id),
        [f.portable, head].into_iter().collect(),
        "the head is added unfiltered so the caller can tell the true head"
    );

    // The LIMIT is spent on admitted rows: one slot, five non-portable rows
    // created after the portable one, and the portable row is still found.
    for i in 0..5 {
        row(&pool, &format!("pf-late-{i}"), 0, serde_json::json!({})).await;
    }
    let one = WorkflowRepository::search_hierarchical_by_text(
        &pool,
        GOAL,
        1,
        0.0,
        false,
        Some(&portable),
    )
    .await
    .expect("limit 1");
    assert_eq!(ids(&one, |r| r.id), [f.portable].into_iter().collect());
}

#[sqlx::test(migrations = "../../migrations")]
async fn both_embedding_searches_filter_their_rows(pool: PgPool) {
    let f = Fixture::seed(&pool).await;
    let mut qvec = vec![0.0f32; 1536];
    qvec[0] = 1.0;
    for id in f.all() {
        WorkflowRepository::set_goal_embedding(&pool, id, &qvec)
            .await
            .expect("embed");
    }
    // The rows are public (an inherited tenancy on an unstamped insert).
    let viewer = Viewer::public_only();
    let literal = epigraph_db::pgvector_literal(&qvec);
    for (portability, want) in f.expected() {
        for resolve in [false, true] {
            let got = WorkflowRepository::find_hierarchical_by_embedding(
                &pool,
                &qvec,
                0.5,
                0.0,
                50,
                resolve,
                portability.as_ref(),
            )
            .await
            .expect("embedding search");
            assert_eq!(
                ids(&got, |r| r.id),
                want,
                "find_hierarchical_by_embedding, filter {portability:?}, resolve={resolve}"
            );
        }
        let mut conn = pool.acquire().await.expect("conn");
        let scored = WorkflowRepository::search_hierarchical_by_embedding_scored(
            &mut conn,
            &viewer,
            &literal,
            0.0,
            50,
            portability.as_ref(),
        )
        .await
        .expect("scored search");
        assert_eq!(
            ids(&scored, |r| r.id),
            want,
            "search_hierarchical_by_embedding_scored, filter {portability:?}"
        );
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_lineage_listing_tests_the_live_generation(pool: PgPool) {
    // la: portable gen 0, unmarked gen 1 RETIRED -> live is gen 0: portable.
    let la0 = row(&pool, "pl-a", 0, marked("portable")).await;
    let la1 = row(&pool, "pl-a", 1, serde_json::json!({})).await;
    sqlx::query("UPDATE workflows SET retired_at = now() WHERE id = $1")
        .bind(la1)
        .execute(&pool)
        .await
        .expect("retire");
    // lb: portable gen 0, unmarked LIVE gen 1 -> live is gen 1: host-bound.
    row(&pool, "pl-b", 0, marked("portable")).await;
    let lb1 = row(&pool, "pl-b", 1, serde_json::json!({})).await;
    // lc: one portable generation.
    let lc0 = row(&pool, "pl-c", 0, marked("portable")).await;
    // ld: every generation retired, head marked portable -> tested on the head.
    let ld0 = row(&pool, "pl-d", 0, marked("portable")).await;
    sqlx::query("UPDATE workflows SET retired_at = now() WHERE id = $1")
        .bind(ld0)
        .execute(&pool)
        .await
        .expect("retire");

    let portable = filter("portable");
    let list = |after: Option<String>, include: bool, limit: i64, p: Option<PortabilityFilter>| {
        let pool = pool.clone();
        async move {
            WorkflowRepository::list_hierarchical_lineage_heads(
                &pool,
                after.as_deref(),
                include,
                limit,
                p.as_ref(),
            )
            .await
            .expect("list")
        }
    };

    let got = list(None, false, 50, Some(portable.clone())).await;
    let names: Vec<&str> = got.iter().map(|r| r.canonical_name.as_str()).collect();
    assert_eq!(names, ["pl-a", "pl-c"], "live generation decides");
    assert_eq!(
        (got[0].id, got[0].live_id, got[0].portability.as_deref()),
        (la1, Some(la0), Some("portable")),
        "the entry is still the head; portability is the live generation's"
    );
    assert_eq!(got[1].live_id, Some(lc0));

    let with_dead = list(None, true, 50, Some(portable.clone())).await;
    let names: Vec<&str> = with_dead
        .iter()
        .map(|r| r.canonical_name.as_str())
        .collect();
    assert_eq!(
        names,
        ["pl-a", "pl-c", "pl-d"],
        "no live generation: the head is tested"
    );

    let host_bound = list(None, false, 50, Some(filter("host-bound"))).await;
    let ours: Vec<(&str, Option<Uuid>, Option<&str>)> = host_bound
        .iter()
        .filter(|r| r.canonical_name.starts_with("pl-"))
        .map(|r| {
            (
                r.canonical_name.as_str(),
                r.live_id,
                r.portability.as_deref(),
            )
        })
        .collect();
    assert_eq!(ours, [("pl-b", Some(lb1), None)]);

    // Paging under the filter: a full page, then the rest, keyed on name.
    let first = list(None, false, 1, Some(portable.clone())).await;
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].canonical_name, "pl-a");
    let second = list(Some("pl-a".into()), false, 1, Some(portable)).await;
    assert_eq!(second.len(), 1);
    assert_eq!(
        second[0].canonical_name, "pl-c",
        "the non-admitted pl-b is skipped, not a short page"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_setter_touches_only_its_key(pool: PgPool) {
    let submitter = Uuid::new_v4();
    let id = row(
        &pool,
        "ps-a",
        0,
        serde_json::json!({ "epigraph_submitted_by": submitter.to_string(), "use_count": 4 }),
    )
    .await;
    let read = |pool: PgPool| async move {
        sqlx::query_scalar::<_, serde_json::Value>("SELECT metadata FROM workflows WHERE id = $1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .expect("metadata")
    };

    assert_eq!(
        WorkflowRepository::stored_portability(&pool, id)
            .await
            .unwrap(),
        Some(StoredPortability::default())
    );
    let host = PortabilityMarker::parse("host:x").unwrap();
    assert_eq!(
        WorkflowRepository::set_portability(&pool, id, Some((&host, "wfd1:aa")))
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        read(pool.clone()).await,
        serde_json::json!({
            "epigraph_submitted_by": submitter.to_string(),
            "use_count": 4,
            "portability": "host:x",
            "portability_wfd1": "wfd1:aa",
        })
    );
    let stored = StoredPortability {
        marker: Some("host:x".to_string()),
        digest: Some("wfd1:aa".to_string()),
    };
    assert_eq!(
        WorkflowRepository::stored_portability(&pool, id)
            .await
            .unwrap(),
        Some(stored.clone())
    );
    assert_eq!(
        WorkflowRepository::lock_stored_portability(&pool, id)
            .await
            .unwrap(),
        Some(stored)
    );
    WorkflowRepository::set_portability(&pool, id, None)
        .await
        .unwrap();
    assert_eq!(
        read(pool.clone()).await,
        serde_json::json!({ "epigraph_submitted_by": submitter.to_string(), "use_count": 4 }),
        "clearing removes the marker and its digest and nothing else"
    );

    // A `metadata` that is not an object becomes one.
    let odd = row(&pool, "ps-b", 0, serde_json::json!(null)).await;
    WorkflowRepository::set_portability(
        &pool,
        odd,
        Some((&PortabilityMarker::Portable, "wfd1:bb")),
    )
    .await
    .unwrap();
    let stored: serde_json::Value =
        sqlx::query_scalar("SELECT metadata FROM workflows WHERE id = $1")
            .bind(odd)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        stored,
        serde_json::json!({ "portability": "portable", "portability_wfd1": "wfd1:bb" })
    );

    assert_eq!(
        WorkflowRepository::set_portability(&pool, Uuid::new_v4(), None)
            .await
            .unwrap(),
        0,
        "no such row: nothing matched"
    );
    assert_eq!(
        WorkflowRepository::stored_portability(&pool, Uuid::new_v4())
            .await
            .unwrap(),
        None
    );
}
