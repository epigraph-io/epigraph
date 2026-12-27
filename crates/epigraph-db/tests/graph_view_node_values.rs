//! What a graph projection serves for one node: the frame it names and the
//! confidence it reads from a claim's free-form `properties`.
//!
//! `#[sqlx::test]` hands out a SUPERUSER pool, which bypasses row security, so
//! the predicate `Viewer::splice` renders is the only control on the frame
//! rows below (see `graph_view_edge_scope.rs`).

mod viewer_fixture;

use epigraph_db::visibility::Viewer;
use epigraph_db::{GqlColumn, GqlCondition, GqlNodeTable, GqlOp, GqlValue, GraphViewRepository};
use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture::{seed_agent_with_group, seed_public_claim};

// ── frame_id ──

/// `n` frames, ids ascending.
async fn frames(pool: &PgPool, n: usize) -> Vec<Uuid> {
    let mut ids = Vec::new();
    for i in 0..n {
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO frames (name, hypotheses) VALUES ($1, ARRAY['h0','h1']::text[]) \
             RETURNING id",
        )
        .bind(format!("gnv frame {i}"))
        .fetch_one(pool)
        .await
        .expect("seed frame");
        ids.push(id);
    }
    ids.sort();
    ids
}

/// Put `claim` in `frame` with a `claim_frames` row private to `group`. The
/// tenancy is forced after the insert, which would otherwise inherit the
/// public claim's.
async fn in_frame_of(pool: &PgPool, claim: Uuid, frame: Uuid, group: Uuid) {
    sqlx::query(
        "INSERT INTO claim_frames (claim_id, frame_id, hypothesis_index) VALUES ($1, $2, 0)",
    )
    .bind(claim)
    .bind(frame)
    .execute(pool)
    .await
    .expect("seed claim_frames");
    let forced: (String, Uuid) = sqlx::query_as(
        "UPDATE claim_frames SET visibility = 'group', owner_group_id = $3 \
          WHERE claim_id = $1 AND frame_id = $2 \
         RETURNING visibility::text, owner_group_id",
    )
    .bind(claim)
    .bind(frame)
    .bind(group)
    .fetch_one(pool)
    .await
    .expect("force claim_frames tenancy");
    assert_eq!(
        forced,
        ("group".to_string(), group),
        "CALIBRATION: the forced claim_frames tenancy must stick"
    );
}

/// A clustering run with one neighborhood holding `members`; its id.
async fn neighborhood_of(pool: &PgPool, members: &[Uuid]) -> Uuid {
    let (run, theme, neighborhood) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    sqlx::query("INSERT INTO claim_themes (id, label) VALUES ($1, 'node-values-theme')")
        .bind(theme)
        .execute(pool)
        .await
        .expect("seed theme");
    sqlx::query(
        "INSERT INTO graph_cluster_runs (run_id, cluster_count, degraded) VALUES ($1, 1, FALSE)",
    )
    .bind(run)
    .execute(pool)
    .await
    .expect("seed run");
    sqlx::query(
        "INSERT INTO graph_neighborhoods (id, run_id, theme_id, label, size, mean_betp) \
         VALUES ($1, $2, $3, 'neighborhood-0', 2, 0.5)",
    )
    .bind(neighborhood)
    .bind(run)
    .bind(theme)
    .execute(pool)
    .await
    .expect("seed neighborhood");
    for claim in members {
        sqlx::query(
            "INSERT INTO claim_neighborhood_membership (run_id, claim_id, neighborhood_id) \
             VALUES ($1, $2, $3)",
        )
        .bind(run)
        .bind(claim)
        .bind(neighborhood)
        .execute(pool)
        .await
        .expect("seed membership");
    }
    neighborhood
}

/// Both neighborhood node reads name the LOWEST frame whose `claim_frames` row
/// the viewer can read.
///
/// Each claim's rows are inserted highest frame first, and the lowest frame's
/// row belongs to a stranger's group:
///
/// - with no visibility predicate, the lowest frame (hidden) is named;
/// - with no order, a scan in insertion order names the highest;
/// - a predicate that drops every row names none.
///
/// Index scans are off on the reading connection, so "insertion order" does
/// not depend on whether the planner walks the (claim, frame) key.
#[sqlx::test(migrations = "../../migrations")]
async fn neighborhood_nodes_name_the_lowest_frame_the_viewer_can_read(pool: PgPool) {
    let (me, my_group) = seed_agent_with_group(&pool, "gnv-mine").await;
    let (_, their_group) = seed_agent_with_group(&pool, "gnv-theirs").await;
    let viewer = Viewer::resolve(&pool, me).await.expect("resolve");
    let f = frames(&pool, 3).await;

    let compound = seed_public_claim(&pool, me, "gnv: a compound").await;
    let atom = seed_public_claim(&pool, me, "gnv: its atom").await;
    let standalone = seed_public_claim(&pool, me, "gnv: a standalone claim").await;
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', 'decomposes_to')",
    )
    .bind(compound)
    .bind(atom)
    .execute(&pool)
    .await
    .expect("seed decomposes_to");
    for claim in [compound, atom, standalone] {
        in_frame_of(&pool, claim, f[2], my_group).await;
        in_frame_of(&pool, claim, f[1], my_group).await;
        in_frame_of(&pool, claim, f[0], their_group).await;
    }
    let neighborhood = neighborhood_of(&pool, &[atom, standalone]).await;

    let mut conn = pool.acquire().await.expect("acquire");
    for off in [
        "SET enable_indexscan = off",
        "SET enable_indexonlyscan = off",
        "SET enable_bitmapscan = off",
    ] {
        sqlx::query(off).execute(&mut *conn).await.expect(off);
    }

    let mut compounds =
        GraphViewRepository::neighborhood_compound_nodes(&mut *conn, &viewer, neighborhood)
            .await
            .expect("neighborhood_compound_nodes")
            .into_iter()
            .map(|n| (n.kind, n.id, n.frame_id))
            .collect::<Vec<_>>();
    compounds.sort();
    assert_eq!(
        compounds,
        vec![
            ("compound".to_string(), compound, Some(f[1])),
            ("standalone".to_string(), standalone, Some(f[1])),
        ],
        "each arm names the lowest readable frame; frames {f:?}"
    );

    let mut atoms =
        GraphViewRepository::neighborhood_atomic_nodes(&mut *conn, &viewer, neighborhood)
            .await
            .expect("neighborhood_atomic_nodes")
            .into_iter()
            .map(|n| (n.id, n.frame_id))
            .collect::<Vec<_>>();
    atoms.sort();
    let mut expected = vec![(atom, Some(f[1])), (standalone, Some(f[1]))];
    expected.sort();
    assert_eq!(atoms, expected, "frames {f:?}");
}

// ── compound_id ──

/// An atom of several compounds names the one with the lowest id, whatever
/// order the edges were written in. Index scans are off, as above.
#[sqlx::test(migrations = "../../migrations")]
async fn an_atom_of_several_compounds_names_the_lowest_one(pool: PgPool) {
    let (me, _) = seed_agent_with_group(&pool, "gnv-compound").await;
    let viewer = Viewer::resolve(&pool, me).await.expect("resolve");
    let atom = seed_public_claim(&pool, me, "gnv: a shared atom").await;
    let mut compounds = Vec::new();
    for i in 0..3 {
        compounds.push(seed_public_claim(&pool, me, &format!("gnv: compound {i}")).await);
    }
    compounds.sort();
    for compound in compounds.iter().rev() {
        sqlx::query(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
             VALUES ($1, 'claim', $2, 'claim', 'decomposes_to')",
        )
        .bind(compound)
        .bind(atom)
        .execute(&pool)
        .await
        .expect("seed decomposes_to");
    }
    let neighborhood = neighborhood_of(&pool, &[atom]).await;

    let mut conn = pool.acquire().await.expect("acquire");
    for off in [
        "SET enable_indexscan = off",
        "SET enable_indexonlyscan = off",
        "SET enable_bitmapscan = off",
    ] {
        sqlx::query(off).execute(&mut *conn).await.expect(off);
    }
    let atoms = GraphViewRepository::neighborhood_atomic_nodes(&mut *conn, &viewer, neighborhood)
        .await
        .expect("neighborhood_atomic_nodes")
        .into_iter()
        .map(|n| (n.id, n.compound_id))
        .collect::<Vec<_>>();
    assert_eq!(atoms, vec![(atom, Some(compounds[0]))], "{compounds:?}");
}

// ── confidence ──

/// A `properties.confidence` that is not a finite number reads as "no confidence": it
/// fails neither the node projection nor a filter on confidence, and the claims
/// beside it keep their values. A numeric string is a number, as it always was.
#[sqlx::test(migrations = "../../migrations")]
async fn a_non_numeric_confidence_is_no_confidence_and_fails_no_read(pool: PgPool) {
    let (me, _) = seed_agent_with_group(&pool, "gnv-conf").await;
    let viewer = Viewer::resolve(&pool, me).await.expect("resolve");
    let mut expected: Vec<(Uuid, Option<f64>)> = Vec::new();
    for (i, (properties, confidence)) in [
        (r#"{"confidence": 0.9}"#, Some(0.9)),
        (r#"{"confidence": "0.7"}"#, Some(0.7)),
        (r#"{"confidence": 0.2}"#, Some(0.2)),
        (r#"{"confidence": "high"}"#, None),
        (r#"{"confidence": ""}"#, None),
        (r#"{"confidence": {"score": 1}}"#, None),
        // A JSON number, but no float8 holds it.
        (r#"{"confidence": 1e999}"#, None),
        // Strings float8 accepts that are no finite number.
        (r#"{"confidence": "NaN"}"#, None),
        (r#"{"confidence": "Infinity"}"#, None),
        (r#"{"confidence": "-inf"}"#, None),
        (r#"{"confidence": null}"#, None),
        ("{}", None),
    ]
    .into_iter()
    .enumerate()
    {
        let id = seed_public_claim(&pool, me, &format!("gnv confidence {i}")).await;
        sqlx::query("UPDATE claims SET properties = $2::jsonb WHERE id = $1")
            .bind(id)
            .bind(properties)
            .execute(&pool)
            .await
            .expect("set properties");
        expected.push((id, confidence));
    }
    expected.sort_by_key(|(id, _)| *id);

    let ids: Vec<Uuid> = expected.iter().map(|(id, _)| *id).collect();
    let mut served: Vec<(Uuid, Option<f64>)> =
        GraphViewRepository::subgraph_claims(&pool, &viewer, &ids)
            .await
            .expect("subgraph_claims")
            .into_iter()
            .map(|r| (r.id, r.confidence))
            .collect();
    served.sort_by_key(|(id, _)| *id);
    assert_eq!(served, expected);

    for (op, wanted) in [(GqlOp::Gte, vec![0.7, 0.9]), (GqlOp::Lt, vec![0.2])] {
        let mut matched = GraphViewRepository::graph_query_node_ids(
            &pool,
            &viewer,
            GqlNodeTable::Claims,
            &[GqlCondition {
                column: GqlColumn::Confidence,
                op,
                value: GqlValue::Number(0.5),
            }],
            100,
            None,
        )
        .await
        .expect("graph_query_node_ids");
        matched.sort();
        let want: Vec<Uuid> = expected
            .iter()
            .filter(|(_, c)| c.is_some_and(|c| wanted.contains(&c)))
            .map(|(id, _)| *id)
            .collect();
        assert_eq!(matched, want, "{op:?}");
    }
}

// ── graph-query comparisons ──

async fn matching(
    pool: &PgPool,
    viewer: &Viewer,
    table: GqlNodeTable,
    column: GqlColumn,
    op: GqlOp,
    value: GqlValue,
) -> Result<Vec<Uuid>, epigraph_db::DbError> {
    let conditions = [GqlCondition { column, op, value }];
    GraphViewRepository::graph_query_node_ids(pool, viewer, table, &conditions, 100, None).await
}

/// A property against a number compares as numbers, whether it is stored as a
/// JSON number or as a numeric string: 10 is above 9, which text order denies.
/// A value that is no finite number matches nothing and stops nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn a_property_compares_with_a_number_as_a_number(pool: PgPool) {
    let (me, _) = seed_agent_with_group(&pool, "gnv-number").await;
    let viewer = Viewer::resolve(&pool, me).await.expect("resolve");
    let mut ids = Vec::new();
    for (i, size) in [
        "10",
        r#""10""#,
        "2",
        r#""large""#,
        r#""NaN""#,
        r#""1e999""#,
        "null",
    ]
    .iter()
    .enumerate()
    {
        let id = seed_public_claim(&pool, me, &format!("gnv: size {i}")).await;
        sqlx::query(
            "UPDATE claims SET properties = jsonb_build_object('size', $2::jsonb) WHERE id = $1",
        )
        .bind(id)
        .bind(size)
        .execute(&pool)
        .await
        .expect("set size");
        ids.push(id);
    }
    for (op, bound, want) in [
        (GqlOp::Gt, 9.0, vec![ids[0], ids[1]]),
        (GqlOp::Eq, 10.0, vec![ids[0], ids[1]]),
        (GqlOp::Lt, 9.0, vec![ids[2]]),
    ] {
        let mut got = matching(
            &pool,
            &viewer,
            GqlNodeTable::Claims,
            GqlColumn::Property("size".into()),
            op,
            GqlValue::Number(bound),
        )
        .await
        .expect("a number comparison runs");
        got.sort();
        let mut want = want;
        want.sort();
        assert_eq!(got, want, "{op:?} {bound}");
    }
}

/// A property equals a boolean by its text; every comparison with no meaning is
/// `InvalidData`, not a statement the database refuses.
#[sqlx::test(migrations = "../../migrations")]
async fn a_comparison_with_no_meaning_is_invalid_data(pool: PgPool) {
    let (me, _) = seed_agent_with_group(&pool, "gnv-bool").await;
    let viewer = Viewer::resolve(&pool, me).await.expect("resolve");
    let on = seed_public_claim(&pool, me, "gnv: flag on").await;
    let off = seed_public_claim(&pool, me, "gnv: flag off").await;
    for (id, flag) in [(on, true), (off, false)] {
        sqlx::query(
            "UPDATE claims SET properties = jsonb_build_object('flag', $2::bool) WHERE id = $1",
        )
        .bind(id)
        .bind(flag)
        .execute(&pool)
        .await
        .expect("set flag");
    }
    let flag = || GqlColumn::Property("flag".into());
    for (value, want) in [(true, on), (false, off)] {
        let got = matching(
            &pool,
            &viewer,
            GqlNodeTable::Claims,
            flag(),
            GqlOp::Eq,
            GqlValue::Bool(value),
        )
        .await
        .expect("a boolean equality runs");
        assert_eq!(got, vec![want], "{value}");
    }

    let text = || GqlValue::Text("high".into());
    for (table, column, op, value) in [
        (
            GqlNodeTable::Claims,
            flag(),
            GqlOp::Gt,
            GqlValue::Bool(true),
        ),
        (
            GqlNodeTable::Claims,
            GqlColumn::TruthValue,
            GqlOp::Gt,
            text(),
        ),
        (
            GqlNodeTable::Claims,
            GqlColumn::TruthValue,
            GqlOp::Eq,
            GqlValue::Bool(true),
        ),
        (
            GqlNodeTable::Claims,
            GqlColumn::Confidence,
            GqlOp::Gt,
            text(),
        ),
        (
            GqlNodeTable::Agents,
            GqlColumn::TruthValue,
            GqlOp::Gt,
            GqlValue::Number(0.5),
        ),
        (
            GqlNodeTable::Evidence,
            GqlColumn::TruthValue,
            GqlOp::Gt,
            GqlValue::Number(0.5),
        ),
        (
            GqlNodeTable::ReasoningTraces,
            GqlColumn::TruthValue,
            GqlOp::Gt,
            GqlValue::Number(0.5),
        ),
    ] {
        let case = format!("{table:?} {column:?} {op:?} {value:?}");
        let got = matching(&pool, &viewer, table, column, op, value).await;
        assert!(
            matches!(got, Err(epigraph_db::DbError::InvalidData { .. })),
            "{case}: {got:?}"
        );
    }
}
