//! The shape migrations 062–067 create, and the `-- no-transaction` rule they
//! introduced.
//!
//! Three of these assertions are named on PR-04's Tests line and belong to no
//! existing file:
//!
//! * `-- no-transaction` is honoured, and no index is left INVALID;
//! * `idx_claims_embedding_hnsw_public` does not exist;
//! * migration 062 applies twice.
//!
//! The fourth is a **source lint** with no counterpart anywhere else: a
//! `-- no-transaction` migration must contain exactly one statement. That is not
//! style. sqlx-postgres 0.8.6's `execute_migration` runs
//! `conn.execute(&*migration.sql)` (`src/migrate.rs:280`), i.e. the whole file as
//! ONE simple-query message; PostgreSQL wraps a multi-statement simple query in
//! an implicit transaction block; and `CREATE INDEX CONCURRENTLY` inside one
//! raises 25001. Reproduced against this cluster. Without the lint, the next
//! person merges the four index migrations back into one file and the entire
//! workspace suite goes red at once, with an error message that names sqlx
//! rather than the edit.

use sqlx::{PgPool, Row};
use std::collections::BTreeSet;

/// The migration file itself, embedded so the replay test cannot drift from it.
const MIGRATION_062: &str = include_str!("../../../migrations/062_tenancy_columns.sql");

/// The `-- no-transaction` index migrations, and the index each creates.
const INDEX_MIGRATIONS: &[(&str, &str)] = &[
    (
        "063_idx_claims_group_current.sql",
        "idx_claims_group_current",
    ),
    (
        "064_idx_evidence_owner_group.sql",
        "idx_evidence_owner_group",
    ),
    ("065_idx_edges_owner_group.sql", "idx_edges_owner_group"),
    ("066_idx_claims_world_owned.sql", "idx_claims_world_owned"),
    // PR-13. Not a 06x file: `-- no-transaction` is a property of the file, not
    // of a version range, and `no_transaction_files_contain_exactly_one_statement`
    // discovers them by reading the first bytes of every `.sql` in the
    // directory rather than by number.
    ("073_idx_edges_co_owner.sql", "idx_edges_co_owner"),
    // Backlog 57917c13: the covering partial index the themes overview's
    // per-theme readable-member count scans.
    (
        "196_idx_claims_theme_current_tenancy.sql",
        "idx_claims_theme_current_tenancy",
    ),
    // The two partial indexes the disclosure core's claim arms probe per bound
    // agent from its binding start (human-identity visibility spec, section
    // 11; operator ruling C5). They supersede 312's and 313's, which 326 and
    // 327 drop (`the_superseded_claim_arm_indexes_are_dropped`).
    (
        "323_idx_claims_public_by_agent_since.sql",
        "idx_claims_public_by_agent_since",
    ),
    (
        "324_idx_claims_group_by_agent_since.sql",
        "idx_claims_group_by_agent_since",
    ),
    // The per-bound-agent probes of 332's arm for every other kind of public
    // assertion (operator ruling C6), as 339 narrowed it to the agent's own
    // assertions (Addendum 5): challenges, assessment-slot BBAs (340).
    (
        "329_idx_challenges_public_by_challenger.sql",
        "idx_challenges_public_by_challenger",
    ),
    (
        "340_idx_mass_functions_public_assessments_by_source.sql",
        "idx_mass_functions_public_assessments_by_source",
    ),
    (
        "336_idx_edges_public_ingest_records_by_ingester_lp.sql",
        "idx_edges_public_ingest_records_by_ingester_lp",
    ),
    // The per-bound-agent probe of 334's countersigned-authorship arm
    // (operator ruling C2).
    (
        "333_idx_security_events_countersigned.sql",
        "idx_security_events_countersigned",
    ),
    // Backlog 41d7b27a: the symmetric-dedup backstop for workflow
    // `related_to` references.
    (
        "353_edges_related_to_symmetric_uniq.sql",
        "edges_related_to_symmetric_uniq",
    ),
    // Backlog d639d492: the anti-symmetric pair key for `shifted_to`.
    ("358_shifted_to_edge_type.sql", "edges_shifted_to_pair_uniq"),
    // Backlog d24e7189: the review queue's claim pages, then its edge pages.
    (
        "525_idx_claims_candidate_queue.sql",
        "idx_claims_candidate_queue",
    ),
    (
        "526_idx_edges_candidate_queue.sql",
        "idx_edges_candidate_queue",
    ),
    // The cascading foreign keys of the neighbourhood tables, one index each
    // (`neighborhood_fk_indexes.rs`).
    (
        "532_idx_claim_neighborhood_membership_neighborhood.sql",
        "idx_claim_neighborhood_membership_neighborhood",
    ),
    (
        "533_idx_claim_neighborhood_membership_claim.sql",
        "idx_claim_neighborhood_membership_claim",
    ),
    (
        "534_idx_neighborhood_edges_a.sql",
        "idx_neighborhood_edges_a",
    ),
    (
        "535_idx_neighborhood_edges_b.sql",
        "idx_neighborhood_edges_b",
    ),
];

/// `-- no-transaction` index files whose index no longer exists at head: 312 and
/// 313 created the claim-arm indexes 326 and 327 drop (superseded by 323 and
/// 324, operator ruling C5). Each is still one CONCURRENTLY statement, so the
/// one-statement lint reads them; validity is not checked (there is no index).
const DROPPED_INDEX_MIGRATIONS: &[&str] = &[
    "312_idx_claims_public_by_agent.sql",
    "313_idx_claims_group_by_agent.sql",
    "326_drop_idx_claims_public_by_agent.sql",
    "327_drop_idx_claims_group_by_agent.sql",
    // 331's index on the bare `->>` could be no index condition under the
    // core's row security; 336 (on 335's LEAKPROOF accessor) replaces it and
    // 338 drops it.
    "331_idx_edges_public_ingest_records_by_ingester.sql",
    "338_drop_idx_edges_public_ingest_records_by_ingester.sql",
    // 339 counts only an agent's own assertions (Addendum 5): evidence is no
    // longer probed (342 drops 328's index) and a BBA only on an assessment
    // slot (340's index; 341 drops 330's).
    "328_idx_evidence_public_by_signer.sql",
    "330_idx_mass_functions_public_by_source.sql",
    "341_drop_idx_mass_functions_public_by_source.sql",
    "342_drop_idx_evidence_public_by_signer.sql",
];

/// The tier-A set migration 062 widens, less the two harvester tables
/// migration 354 drops with their backfill ledger rows, plus migration 420's
/// `claim_embeddings` (claim-derived, created in 062's shape with its own
/// ledger row). Duplicated here on purpose: a test that re-derived the list from the
/// migration file would pass whatever the migration did.
const TIER_A: &[&str] = &[
    "claims",
    "evidence",
    "edges",
    "triples",
    "entity_mentions",
    "claim_versions",
    "mass_functions",
    "ds_combined_beliefs",
    "ds_bayesian_divergence",
    "claim_frames",
    "challenges",
    "reasoning_traces",
    "experiment_triples",
    "experiment_entity_mentions",
    "claim_clusters",
    "claim_cluster_membership",
    "claim_neighborhood_membership",
    "claim_signature_revocations",
    "claim_embeddings",
    "frames",
    "contexts",
    "perspectives",
    "communities",
    "recall_events",
];

const WORLD_GROUP: &str = "00000000-0000-0000-0000-000000000000";
const SEED_GROUP: &str = "00000000-0000-0000-0000-00000000dead";

fn migrations_dir() -> std::path::PathBuf {
    std::path::PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../../migrations"))
}

// ===========================================================================
// 1 — `-- no-transaction` was honoured, and every index is valid
// ===========================================================================

/// That this test's database exists at all is the proof that `-- no-transaction`
/// was honoured: without it, migration 063 raises
/// `CREATE INDEX CONCURRENTLY cannot run inside a transaction block` and every
/// `#[sqlx::test]` in the workspace fails at setup. The assertions below add the
/// part that a mere "it applied" does not cover — a CIC can succeed as a
/// statement and still leave an index `indisvalid = false`.
#[sqlx::test(migrations = "../../migrations")]
async fn no_transaction_is_honoured_and_every_index_is_valid(pool: PgPool) {
    for (file, index) in INDEX_MIGRATIONS {
        let row = sqlx::query(
            "SELECT i.indisvalid FROM pg_class c \
               JOIN pg_index i ON i.indexrelid = c.oid \
              WHERE c.relname = $1",
        )
        .bind(index)
        .fetch_optional(&pool)
        .await
        .expect("pg_index lookup")
        .unwrap_or_else(|| panic!("{index} does not exist — did {file} apply?"));

        let valid: bool = row.get("indisvalid");
        assert!(
            valid,
            "{index} exists but is INVALID. A failed CREATE INDEX CONCURRENTLY \
             leaves an unusable index behind and, because the migration ran with \
             no transaction, no _sqlx_migrations row either. Recovery: \
             DROP INDEX CONCURRENTLY {index}; then re-run the migration."
        );
    }

    let invalid: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_class c JOIN pg_index i ON i.indexrelid = c.oid \
          WHERE NOT i.indisvalid",
    )
    .fetch_one(&pool)
    .await
    .expect("invalid-index count");
    assert_eq!(
        invalid, 0,
        "the migrated schema contains {invalid} INVALID index(es). Detect them \
         with: SELECT c.relname FROM pg_class c JOIN pg_index i ON \
         i.indexrelid = c.oid WHERE NOT i.indisvalid;"
    );
}

/// 326 and 327 drop 312's and 313's claim-arm indexes, which 323's and 324's
/// (the same predicates, `created_at` appended) supersede: only the windowed
/// pair is left to maintain on every claim insert.
#[sqlx::test(migrations = "../../migrations")]
async fn the_superseded_claim_arm_indexes_are_dropped(pool: PgPool) {
    for index in ["idx_claims_public_by_agent", "idx_claims_group_by_agent"] {
        let found: Option<String> = sqlx::query_scalar("SELECT to_regclass('public.' || $1)::text")
            .bind(index)
            .fetch_one(&pool)
            .await
            .expect("to_regclass");
        assert_eq!(found, None, "{index} must be dropped (326 / 327)");
    }
    for index in [
        "idx_evidence_public_by_signer",
        "idx_mass_functions_public_by_source",
    ] {
        let found: Option<String> = sqlx::query_scalar("SELECT to_regclass('public.' || $1)::text")
            .bind(index)
            .fetch_one(&pool)
            .await
            .expect("to_regclass");
        assert_eq!(found, None, "{index} must be dropped (341 / 342)");
    }
    for index in [
        "idx_claims_public_by_agent_since",
        "idx_claims_group_by_agent_since",
    ] {
        let found: Option<String> = sqlx::query_scalar("SELECT to_regclass('public.' || $1)::text")
            .bind(index)
            .fetch_one(&pool)
            .await
            .expect("to_regclass");
        assert!(found.is_some(), "CALIBRATION: {index} exists");
    }
}

/// Every per-bound-agent probe of the disclosure core reaches its index WITH
/// the core's row security in force (human-identity visibility spec, section
/// 11.1, after the C5 / C6 / C2 measurement).
///
/// The core is a maintenance-owned definer and the probed tables are FORCE
/// RLS, so in the definer frame each probe runs under its table's policy. A
/// qual that is not leakproof (a jsonb `->>`, a uuid-to-text cast on a Var)
/// cannot be evaluated ahead of the policy qual, so it can be no index
/// condition: 334's ingest-record probe (`(r.properties ->> 'ingested_by') =
/// b.agent_id::text`) fell back to `idx_edges_created_at` and took 198 s per
/// evaluation on the harness shape. The pins in
/// `the_partial_tenancy_indexes_serve_an_explicit_visibility_qual` run on the
/// superuser pool, where row security never applies, and passed regardless.
/// These run under `SET ROLE epigraph_maintenance`, the core's owner, as the
/// perf harness does, in the core's own per-bound-agent shape.
#[sqlx::test(migrations = "../../migrations")]
async fn the_disclosure_probes_reach_their_indexes_under_the_cores_row_security(pool: PgPool) {
    let mut conn = pool.acquire().await.expect("acquire");
    for stmt in ["SET ROLE epigraph_maintenance", "SET enable_seqscan = off"] {
        sqlx::query(stmt)
            .execute(&mut *conn)
            .await
            .unwrap_or_else(|e| panic!("{stmt}: {e}"));
    }
    async fn explain(conn: &mut sqlx::PgConnection, sql: &str) -> String {
        sqlx::query_scalar::<_, String>(&format!("EXPLAIN (COSTS OFF) {sql}"))
            .fetch_all(conn)
            .await
            .unwrap_or_else(|e| panic!("EXPLAIN {sql}: {e}"))
            .join("\n")
    }
    let rows_from =
        "ROWS FROM (pg_catalog.unnest(ARRAY['00000000-0000-0000-0000-00000000feed'::uuid, \
                                                   '00000000-0000-0000-0000-00000000f00d'::uuid]), \
                                pg_catalog.unnest(ARRAY['-infinity'::timestamptz, now()])) \
                     AS b(agent_id, since)";
    let text_rows_from = "ROWS FROM (pg_catalog.unnest(ARRAY['00000000-0000-0000-0000-00000000feed', \
                                                        '00000000-0000-0000-0000-00000000f00d']::text[]), \
                                     pg_catalog.unnest(ARRAY['-infinity'::timestamptz, now()])) \
                          AS b(agent_text, since)";
    let lateral =
        |body: &str| format!("SELECT 1 FROM {rows_from} CROSS JOIN LATERAL ({body} LIMIT 1) x");
    for (label, sql, index) in [
        (
            "public claim (325)",
            lateral(
                "SELECT 1 FROM public.claims c WHERE c.agent_id = b.agent_id \
                   AND c.visibility = 'public' AND c.created_at >= b.since",
            ),
            "idx_claims_public_by_agent_since",
        ),
        (
            "readable claim (325)",
            format!(
                "SELECT 1 FROM {rows_from} \
                  CROSS JOIN pg_catalog.unnest(ARRAY['00000000-0000-0000-0000-00000000beef'::uuid]) \
                             vg(group_id) \
                  CROSS JOIN LATERAL (SELECT 1 FROM public.claims c \
                                       WHERE c.agent_id = b.agent_id \
                                         AND c.owner_group_id = vg.group_id \
                                         AND c.visibility <> 'public' \
                                         AND c.created_at >= b.since LIMIT 1) x"
            ),
            "idx_claims_group_by_agent_since",
        ),
        (
            "challenge (332)",
            lateral(
                "SELECT 1 FROM public.challenges ch WHERE ch.challenger_id = b.agent_id \
                   AND ch.visibility = 'public' AND ch.created_at >= b.since",
            ),
            "idx_challenges_public_by_challenger",
        ),
        (
            "assessment BBA (339)",
            lateral(
                "SELECT 1 FROM public.mass_functions m WHERE m.source_agent_id = b.agent_id \
                   AND m.slot_kind = 'assessment' \
                   AND m.visibility = 'public' AND m.created_at >= b.since",
            ),
            "idx_mass_functions_public_assessments_by_source",
        ),
        (
            "ingest record (337)",
            format!(
                "SELECT 1 FROM {text_rows_from} \
                  CROSS JOIN LATERAL (SELECT 1 FROM public.edges r \
                                       WHERE public.epigraph_ingest_record_ingester(r.properties) \
                                             = b.agent_text \
                                         AND r.relationship = 'ingested_claim' \
                                         AND r.visibility = 'public' \
                                         AND r.created_at >= b.since \
                                         AND (r.properties -> 'ingest_written' ->> 'by') \
                                             = public.epigraph_ingest_record_ingester(r.properties) \
                                       LIMIT 1) x"
            ),
            "idx_edges_public_ingest_records_by_ingester_lp",
        ),
        (
            "countersign act (337)",
            lateral(
                "SELECT s.agent_id FROM public.security_events s WHERE s.agent_id = b.agent_id \
                   AND s.event_type = 'authorship.countersigned' AND s.created_at >= b.since",
            ),
            "idx_security_events_countersigned",
        ),
    ] {
        let plan = explain(&mut conn, &sql).await;
        assert!(
            plan.contains(index) && plan.contains("created_at >="),
            "{label}: under the core's row security the probe must reach {index} with the \
             binding start as an index bound. Plan:\n{plan}"
        );
    }

    // The countersign arm's paper: the paper id is computed in a fenced
    // subquery so the join is `uuid = Var` (leakproof) and reaches papers' key.
    let plan = explain(
        &mut conn,
        &lateral(
            "SELECT 1 FROM (SELECT (s.details ->> 'paper_id')::uuid AS paper_id \
                              FROM public.security_events s \
                             WHERE s.agent_id = b.agent_id \
                               AND s.event_type = 'authorship.countersigned' \
                               AND s.created_at >= b.since OFFSET 0) s \
               JOIN public.papers p ON p.id = s.paper_id \
              WHERE (p.visibility = 'public' \
                     OR p.owner_group_id = ANY (ARRAY['00000000-0000-0000-0000-00000000beef'::uuid]))",
        ),
    )
    .await;
    assert!(
        plan.contains("papers_pkey"),
        "the countersign arm must look its paper up by key under row security. Plan:\n{plan}"
    );

    // CALIBRATION, and the record of why 337 exists: 334's spelling of the
    // ingest-record probe reaches no ingester index under row security.
    let plan = explain(
        &mut conn,
        &lateral(
            "SELECT 1 FROM public.edges r \
              WHERE (r.properties ->> 'ingested_by') = b.agent_id::text \
                AND r.relationship = 'ingested_claim' AND r.visibility = 'public' \
                AND r.created_at >= b.since",
        ),
    )
    .await;
    // The planner may still pick a partial index for its predicate and the
    // created_at range, but the ingester comparison is left as a row filter.
    assert!(
        plan.lines()
            .any(|l| l.contains("Filter:") && l.contains("ingested_by"))
            && !plan
                .lines()
                .any(|l| l.contains("Index Cond:") && l.contains("ingested_by")),
        "CALIBRATION: a non-leakproof `->>` is no index condition under row security. \
         Plan:\n{plan}"
    );
}

/// The three partial tenancy indexes must all spell their predicate the SAME
/// way, and it must be `<> 'public'`.
///
/// This is not tidiness. `check_index_predicates` proves implication
/// syntactically and never consults table CHECK constraints, so
/// `visibility = 'group'` and `visibility <> 'public'` are NOT interchangeable
/// even though `claims_visibility_check` makes them match the same rows (and
/// that constraint ships `NOT VALID`, which `plancat.c` skips outright). `=` is
/// provable from the btree opfamily to imply `<>`, but not conversely, so
/// `<> 'public'` is the dominant spelling. An earlier draft had `claims` on `=`
/// and `evidence`/`edges` on `<>`, which means one uniformly generated qual
/// index-scans two of them and seq-scans the third.
#[sqlx::test(migrations = "../../migrations")]
async fn the_three_partial_tenancy_indexes_share_one_predicate_spelling(pool: PgPool) {
    for index in [
        "idx_claims_group_current",
        "idx_evidence_owner_group",
        "idx_edges_owner_group",
    ] {
        let def: String =
            sqlx::query_scalar("SELECT indexdef FROM pg_indexes WHERE indexname = $1")
                .bind(index)
                .fetch_one(&pool)
                .await
                .unwrap_or_else(|e| panic!("{index} must exist: {e}"));
        assert!(
            def.contains("WHERE ((visibility)::text <> 'public'::text)"),
            "{index} must predicate on `visibility <> 'public'`, the spelling that \
             is implied by BOTH `<> 'public'` and `= 'group'` quals. Got: {def}"
        );
    }
}

/// A planner pin for what those indexes actually serve.
///
/// They are reachable from an EXPLICIT `visibility` qual — the D4 admin surface
/// and PR-18's privatization plans — and NOT from the ordinary D3 read
/// predicate, because `A OR B` implies neither disjunct. Both halves are
/// asserted, so a later reshuffle of either the index predicate or the emitted
/// qual cannot silently orphan the indexes (or silently start relying on them).
#[sqlx::test(migrations = "../../migrations")]
async fn the_partial_tenancy_indexes_serve_an_explicit_visibility_qual(pool: PgPool) {
    // ONE connection for the whole test: `SET enable_seqscan` is session-scoped,
    // and a pool is free to hand the next statement a different backend.
    let mut conn = pool.acquire().await.expect("acquire");

    // Force the choice: on an empty table a seq scan is always cheapest, so
    // without this the plan says nothing about whether the index is a CANDIDATE.
    // With seqscan disabled, a Seq Scan in the output means `predOK` was false —
    // the index was not even considered.
    sqlx::query("SET enable_seqscan = off")
        .execute(&mut *conn)
        .await
        .expect("disable seqscan");

    async fn explain(conn: &mut sqlx::PgConnection, sql: &str) -> String {
        sqlx::query_scalar::<_, String>(&format!("EXPLAIN (COSTS OFF) {sql}"))
            .fetch_all(conn)
            .await
            .expect("EXPLAIN")
            .join("\n")
    }

    // Reachable: an explicit `visibility = 'group'` qual.
    //
    // 324's `idx_claims_group_by_agent_since (agent_id, owner_group_id,
    // created_at) WHERE visibility <> 'public'` shares this predicate, so on an
    // EMPTY table (all costs near zero) the planner may pick it through a skip
    // scan on its second column, which says nothing about whether
    // idx_claims_group_current is a candidate. It is hidden inside a
    // rolled-back transaction for this one EXPLAIN, so the assertion keeps
    // testing what it was written for.
    sqlx::query("BEGIN")
        .execute(&mut *conn)
        .await
        .expect("begin");
    sqlx::query("DROP INDEX idx_claims_group_by_agent_since")
        .execute(&mut *conn)
        .await
        .expect("hide 324's index for this EXPLAIN");
    let plan = explain(
        &mut conn,
        "SELECT id FROM claims WHERE visibility = 'group' \
           AND owner_group_id = '00000000-0000-0000-0000-00000000beef'::uuid",
    )
    .await;
    sqlx::query("ROLLBACK")
        .execute(&mut *conn)
        .await
        .expect("rollback");
    assert!(
        plan.contains("idx_claims_group_current"),
        "an explicit `visibility = 'group'` qual must reach idx_claims_group_current \
         (this is the D4/PR-18 shape the index exists for). Plan:\n{plan}"
    );

    // 325's per-bound-agent probes, windowed from the binding start (C5),
    // reach 323's and 324's indexes with created_at in the index condition.
    let plan = explain(
        &mut conn,
        "SELECT 1 FROM claims c \
          WHERE c.agent_id = '00000000-0000-0000-0000-00000000feed'::uuid \
            AND c.visibility = 'public' \
            AND c.created_at >= '2026-01-01'::timestamptz LIMIT 1",
    )
    .await;
    assert!(
        plan.contains("idx_claims_public_by_agent_since") && plan.contains("created_at >="),
        "325's public-claim probe must reach idx_claims_public_by_agent_since with the \
         binding start as an index bound. Plan:\n{plan}"
    );
    let plan = explain(
        &mut conn,
        "SELECT 1 FROM claims c \
          WHERE c.agent_id = '00000000-0000-0000-0000-00000000feed'::uuid \
            AND c.owner_group_id = '00000000-0000-0000-0000-00000000beef'::uuid \
            AND c.visibility <> 'public' \
            AND c.created_at >= '2026-01-01'::timestamptz \
          LIMIT 1",
    )
    .await;
    assert!(
        plan.contains("idx_claims_group_by_agent_since") && plan.contains("created_at >="),
        "325's readable-claim probe must reach idx_claims_group_by_agent_since with the \
         binding start as an index bound. Plan:\n{plan}"
    );

    // Also reachable from the `<>` spelling, which `= 'group'` does not admit.
    let plan = explain(
        &mut conn,
        "SELECT id FROM evidence WHERE visibility <> 'public' \
           AND owner_group_id = '00000000-0000-0000-0000-00000000beef'::uuid",
    )
    .await;
    assert!(
        plan.contains("idx_evidence_owner_group"),
        "a `visibility <> 'public'` qual must reach idx_evidence_owner_group. Plan:\n{plan}"
    );

    // NOT reachable: the D3 read predicate. Recorded so nobody adds an index
    // "for the read path" on the same false premise the deleted
    // idx_claims_embedding_hnsw_public rested on.
    let plan = explain(
        &mut conn,
        "SELECT id FROM claims WHERE (visibility = 'public' \
           OR owner_group_id = ANY(ARRAY['00000000-0000-0000-0000-00000000beef'::uuid]))",
    )
    .await;
    assert!(
        !plan.contains("idx_claims_group_current"),
        "the D3 read predicate must NOT be served by a partial index on `visibility`: \
         `A OR B` implies neither disjunct. If this now passes, the emitted qual \
         changed shape and PR-06's index story needs revisiting. Plan:\n{plan}"
    );
}

// ===========================================================================
// 2 — the one-statement-per-file rule, as a source lint
// ===========================================================================

/// Strip SQL comments (`--` to end of line, and `/* … */`) and collapse string
/// literals, so `;` inside either does not count as a statement terminator.
///
/// Dollar-quoted bodies (`$$ … $$`, `$tag$ … $tag$`) are kept as ONE opaque
/// `$$` token, so the `;` inside a `DO` block does not count as a statement
/// terminator. Migration 126 is the first `-- no-transaction` file with `DO`
/// blocks; before it the scanner did not need this.
fn strip_sql_noise(src: &str) -> String {
    let b = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'-' && i + 1 < b.len() && b[i + 1] == b'-' {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
        } else if b[i] == b'/' && i + 1 < b.len() && b[i + 1] == b'*' {
            i += 2;
            while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(b.len());
        } else if b[i] == b'$' {
            // A dollar-quote opener is `$` + an optional identifier + `$`.
            let mut j = i + 1;
            while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_') {
                j += 1;
            }
            if j < b.len() && b[j] == b'$' {
                let tag = &src[i..=j];
                let body_start = j + 1;
                match src[body_start..].find(tag) {
                    Some(end) => {
                        out.push_str("$$");
                        i = body_start + end + tag.len();
                    }
                    // Unterminated: keep the rest opaque too.
                    None => {
                        out.push_str("$$");
                        i = b.len();
                    }
                }
            } else {
                out.push('$');
                i += 1;
            }
        } else if b[i] == b'\'' {
            // A single-quoted literal. '' is an escaped quote.
            i += 1;
            while i < b.len() {
                if b[i] == b'\'' {
                    if i + 1 < b.len() && b[i + 1] == b'\'' {
                        i += 2;
                        continue;
                    }
                    break;
                }
                i += 1;
            }
            i += 1;
        } else {
            out.push(b[i] as char);
            i += 1;
        }
    }
    out
}

#[test]
fn no_transaction_files_contain_exactly_one_statement() {
    let dir = migrations_dir();
    let mut checked = 0usize;

    let mut entries: Vec<_> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", dir.display()))
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "sql"))
        .collect();
    entries.sort();

    for path in entries {
        let src = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));

        // sqlx-core 0.8.6 `src/migrate/source.rs:127` does
        // `sql.starts_with("-- no-transaction")`, on the LITERAL first bytes of
        // the file. No BOM, no blank line, no `-- <name>.sql` header above it.
        if !src.starts_with("-- no-transaction") {
            continue;
        }
        checked += 1;
        // The second safe shape, checked by
        // `a_policy_arm_no_transaction_file_commits_each_table` below.
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        if POLICY_ARM_MIGRATIONS.contains(&name.as_ref()) {
            continue;
        }

        let stripped = strip_sql_noise(&src);
        let statements: Vec<&str> = stripped
            .split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();

        assert_eq!(
            statements.len(),
            1,
            "{} is a `-- no-transaction` migration with {} statements.\n\
             \n\
             sqlx-postgres 0.8.6 executes the WHOLE FILE as one simple query \
             (src/migrate.rs:280), PostgreSQL wraps a multi-statement simple \
             query in an implicit transaction block, and CREATE INDEX \
             CONCURRENTLY inside one raises 25001. Interleaving `COMMIT;` does \
             not help — that was tested. Split it into one file per statement.",
            path.file_name().unwrap_or_default().to_string_lossy(),
            statements.len()
        );

        assert!(
            statements[0].to_ascii_uppercase().contains("CONCURRENTLY"),
            "{} is `-- no-transaction` but does not run a CONCURRENTLY \
             statement. A migration that does not need to escape the transaction \
             should not: without one, a failure leaves no _sqlx_migrations row \
             AND a partially applied file.",
            path.file_name().unwrap_or_default().to_string_lossy()
        );
    }

    assert_eq!(
        checked,
        INDEX_MIGRATIONS.len() + POLICY_ARM_MIGRATIONS.len() + DROPPED_INDEX_MIGRATIONS.len(),
        "expected exactly {} `-- no-transaction` migrations (063-066, 073, 126, 196); found \
         {checked}. Adding one is fine — add it to INDEX_MIGRATIONS so its index validity \
         is checked too, to POLICY_ARM_MIGRATIONS if it has that shape, or to \
         DROPPED_INDEX_MIGRATIONS if it drops an index (or created one a later file drops).",
        INDEX_MIGRATIONS.len() + POLICY_ARM_MIGRATIONS.len() + DROPPED_INDEX_MIGRATIONS.len()
    );
}

/// The `-- no-transaction` files that are NOT index files: per-table policy
/// DDL committed one table at a time (migration 126, the elevated arms).
const POLICY_ARM_MIGRATIONS: &[&str] = &["126_elevated_arms.sql"];

/// The second safe `-- no-transaction` shape: per-table policy DDL, each table
/// committed on its own.
///
/// sqlx sends the file as ONE simple query, which PostgreSQL runs as one
/// IMPLICIT transaction block, so a multi-statement file without `COMMIT;` is
/// a single transaction after all: every table's ACCESS EXCLUSIVE lock would be
/// held until the end, and a lock timeout on the last table would roll back
/// the first. Measured on the 5433 cluster before 126 was written: with a
/// `COMMIT;` after each `DO` block, a later table's lock timeout left the
/// earlier tables' policies in place; without it, it rolled all of them back.
/// (`CREATE INDEX CONCURRENTLY` refuses even the implicit block, which is why
/// the index files stay one statement each.)
///
/// So each listed file must be, statement for statement: `DO $$ … $$`, then
/// `COMMIT`, repeated; every `DO` body sets a TRANSACTION-LOCAL lock timeout
/// (`set_config('lock_timeout', …, true)`; a plain `SET` would outlive the
/// file on the migrator's connection), and drops each policy (`IF EXISTS`)
/// before it creates it, so a rerun after a lock timeout resumes.
///
/// Verified to fail with one `COMMIT;` removed, with one block's lock timeout
/// made session-wide (`false`), and with one `DROP POLICY IF EXISTS` removed.
#[test]
fn a_policy_arm_no_transaction_file_commits_each_table() {
    for name in POLICY_ARM_MIGRATIONS {
        let path = migrations_dir().join(name);
        let src = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
        assert!(
            src.starts_with("-- no-transaction"),
            "{name} is listed as a policy-arm `-- no-transaction` file but does not start with \
             the marker"
        );
        let stripped = strip_sql_noise(&src);
        let statements: Vec<String> = stripped
            .split(';')
            .map(|s| s.trim().to_ascii_uppercase())
            .filter(|s| !s.is_empty())
            .collect();
        assert!(
            statements.len() >= 2 && statements.len().is_multiple_of(2),
            "{name}: expected DO/COMMIT pairs, found {} statements",
            statements.len()
        );
        for (k, pair) in statements.chunks(2).enumerate() {
            assert!(
                pair[0].starts_with("DO $$"),
                "{name}: statement {} is not a DO block: {}",
                2 * k + 1,
                pair[0]
            );
            assert_eq!(
                pair[1],
                "COMMIT",
                "{name}: DO block {} is not followed by its own COMMIT, so it would share \
                 one implicit transaction (and its locks) with the next",
                k + 1
            );
        }

        // The DO bodies, read from the source (the scanner made them opaque).
        let bodies: Vec<&str> = src.split("DO $$").skip(1).collect();
        assert_eq!(
            bodies.len(),
            statements.len() / 2,
            "{name}: every DO block must open with `DO $$`"
        );
        for (k, body) in bodies.iter().enumerate() {
            let body = body.split("$$").next().unwrap_or_default();
            assert!(
                body.contains("set_config('lock_timeout', '3s', true)"),
                "{name}: DO block {} does not bound its lock wait with a transaction-local \
                 lock_timeout",
                k + 1
            );
            let creates = body.matches("CREATE POLICY ").count();
            let drops = body.matches("DROP POLICY IF EXISTS ").count();
            assert!(
                creates > 0 && creates == drops,
                "{name}: DO block {} creates {creates} policies but drops-if-exists {drops}; \
                 every CREATE needs its DROP so a rerun resumes",
                k + 1
            );
            for create in body.split("CREATE POLICY ").skip(1) {
                let policy = create.split_whitespace().next().unwrap_or_default();
                assert!(
                    body.contains(&format!("DROP POLICY IF EXISTS {policy} ON")),
                    "{name}: policy {policy} is created without being dropped first"
                );
            }
        }
    }
}

/// The lint's own instrument, tested. A statement scanner that silently returned
/// 1 for everything would make the ratchet above vacuous.
#[test]
fn the_statement_scanner_is_not_vacuous() {
    assert_eq!(
        strip_sql_noise("SELECT 1; -- ; ; ;\n").matches(';').count(),
        1
    );
    assert_eq!(
        strip_sql_noise("SELECT ';;;'::text;").matches(';').count(),
        1
    );
    assert_eq!(
        strip_sql_noise("/* ; ; */ SELECT 1;").matches(';').count(),
        1
    );
    assert_eq!(
        strip_sql_noise("SELECT 1; SELECT 2;").matches(';').count(),
        2
    );
    // Dollar quoting: a DO body's semicolons are not statement terminators,
    // tagged quotes included, and a positional parameter is not a quote.
    assert_eq!(
        strip_sql_noise("DO $$ BEGIN PERFORM 1; PERFORM 2; END $$; COMMIT;")
            .matches(';')
            .count(),
        2
    );
    assert_eq!(
        strip_sql_noise("DO $x$ BEGIN PERFORM '$$;'; END $x$; COMMIT;")
            .matches(';')
            .count(),
        2
    );
    assert_eq!(
        strip_sql_noise("SELECT $1; SELECT $2;")
            .matches(';')
            .count(),
        2
    );
}

// ===========================================================================
// 3 — the public HNSW index the plan called for does not exist
// ===========================================================================

/// PR-04 acceptance, stated as a negative.
///
/// `idx_claims_embedding_hnsw_public` was deleted from the plan because under D3
/// the anonymous caller cannot exist, and the only app-emitted qual on `claims`
/// becomes `… AND (visibility = 'public' OR owner_group_id = ANY($V))`. `A OR B`
/// does not imply `A`, so PostgreSQL can never prove the index's predicate and
/// the index is unreachable — a second HNSW index on the largest table, built and
/// maintained for nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn no_public_hnsw_index_exists(pool: PgPool) {
    let reg: Option<String> =
        sqlx::query_scalar("SELECT to_regclass('public.idx_claims_embedding_hnsw_public')::text")
            .fetch_one(&pool)
            .await
            .expect("to_regclass");
    assert!(
        reg.is_none(),
        "idx_claims_embedding_hnsw_public exists ({reg:?}). It is unreachable \
         under the D3 predicate; do not reintroduce it without the two-leg UNION \
         rewrite the plan defers as `062b`."
    );

    // And more generally: no partial index on `claims` combines `hnsw` with a
    // `visibility` predicate, whatever it is called.
    let rows = sqlx::query(
        "SELECT c.relname, pg_get_expr(i.indpred, i.indrelid) AS pred, am.amname \
           FROM pg_index i \
           JOIN pg_class c  ON c.oid = i.indexrelid \
           JOIN pg_class t  ON t.oid = i.indrelid \
           JOIN pg_am    am ON am.oid = c.relam \
          WHERE t.relname = 'claims' AND i.indpred IS NOT NULL",
    )
    .fetch_all(&pool)
    .await
    .expect("partial index scan");

    for row in rows {
        let name: String = row.get("relname");
        let pred: Option<String> = row.get("pred");
        let am: String = row.get("amname");
        let pred = pred.unwrap_or_default();
        assert!(
            !(am == "hnsw" && pred.contains("visibility")),
            "partial ANN index {name} predicates on visibility ({pred}); see above"
        );
    }
}

// ===========================================================================
// 4 — migration 062 is idempotent
// ===========================================================================

/// A `lock_timeout` abort inside 062 leaves no `_sqlx_migrations` row, so the
/// operator's remedy is to re-run the file. Every statement in it is
/// `IF NOT EXISTS` or catalog-guarded for that reason, and this replays it to
/// prove it.
///
/// Replayed inside a transaction: 062 opens with `SET LOCAL lock_timeout`, which
/// merely WARNs outside one, and the whole file is transactional anyway. (The
/// index migrations cannot be replayed this way — `CREATE INDEX CONCURRENTLY`
/// raises 25001 inside a transaction — which is exactly why their idempotence is
/// asserted as `indisvalid` above instead.)
///
/// 062 names two harvester tables migration 354 dropped, so the replay first
/// recreates them with `docs/runbooks/354-undo.sql` (their pre-354 shape),
/// after `docs/runbooks/370-undo.sql` (370 re-states two of 354's bodies), and
/// that after the undos of the later re-statements, newest first.
#[sqlx::test(migrations = "../../migrations")]
async fn migration_062_is_idempotent(pool: PgPool) {
    // 545 edits bodies of 516, 482 and 479, and 544 re-states 482's, so their undos run
    // before those.
    for undo in [
        include_str!("../../../docs/runbooks/570-undo.sql"),
        include_str!("../../../docs/runbooks/569-undo.sql"),
        include_str!("../../../docs/runbooks/545-undo.sql"),
        include_str!("../../../docs/runbooks/544-undo.sql"),
    ] {
        sqlx::raw_sql(undo)
            .execute(&pool)
            .await
            .expect("the undos of 545 and 544 apply at head");
    }
    // 517 re-states functions of 503, 476 and 406, so its undo runs next.
    let undo_517 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/517-undo.sql"),
    )
    .expect("517-undo.sql");
    sqlx::raw_sql(&undo_517)
        .execute(&pool)
        .await
        .expect("the 517 undo applies at head");
    // 516 re-states 455's narrowing and calls 476's functions, so its undo runs
    // before theirs.
    let undo_516 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/516-undo.sql"),
    )
    .expect("516-undo.sql");
    sqlx::raw_sql(&undo_516)
        .execute(&pool)
        .await
        .expect("the 516 undo applies at head");
    // 503 re-states 476's merge functions, so its undo runs next.
    let undo_503 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/503-undo.sql"),
    )
    .expect("503-undo.sql");
    sqlx::raw_sql(&undo_503)
        .execute(&pool)
        .await
        .expect("the 503 undo applies at head");
    // 554 re-states 484's attach trigger, so its undo runs next.
    let undo_554 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/554-undo.sql"),
    )
    .expect("554-undo.sql");
    sqlx::raw_sql(&undo_554)
        .execute(&pool)
        .await
        .expect("the 554 undo applies at head");
    // 484 re-states 479's attach trigger, so its undo runs next.
    let undo_484 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/484-undo.sql"),
    )
    .expect("484-undo.sql");
    sqlx::raw_sql(&undo_484)
        .execute(&pool)
        .await
        .expect("the 484 undo applies at head");
    // 479 re-states 456's share, so its undo runs next.
    let undo_479 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/479-undo.sql"),
    )
    .expect("479-undo.sql");
    sqlx::raw_sql(&undo_479)
        .execute(&pool)
        .await
        .expect("the 479 undo applies at head");
    // 476 re-states 406's paper step, so its undo runs next.
    let undo_476 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/476-undo.sql"),
    )
    .expect("476-undo.sql");
    sqlx::raw_sql(&undo_476)
        .execute(&pool)
        .await
        .expect("the 476 undo applies at head");
    // 456 re-states 455's share, so its undo runs next.
    let undo_456 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/456-undo.sql"),
    )
    .expect("456-undo.sql");
    sqlx::raw_sql(&undo_456)
        .execute(&pool)
        .await
        .expect("the 456 undo applies next");
    // 546 re-states 491's propagation, reads columns of 472 and 426, and reads
    // the hold 482's undo removes, so its undo runs before theirs.
    let undo_546 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/546-undo.sql"),
    )
    .expect("546-undo.sql");
    sqlx::raw_sql(&undo_546)
        .execute(&pool)
        .await
        .expect("the 546 undo applies at head");
    // 482 re-states 413's edge tenancy and 455's publicize, so its undo runs
    // before theirs (its runbook's ORDER note).
    let undo_482 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/482-undo.sql"),
    )
    .expect("482-undo.sql");
    sqlx::raw_sql(&undo_482)
        .execute(&pool)
        .await
        .expect("the 482 undo applies at head");
    // 455 re-states 430's share, 413's publicize and 396's narrow, so its undo
    // runs before theirs (its runbook's ORDER note).
    let undo_455 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/455-undo.sql"),
    )
    .expect("455-undo.sql");
    sqlx::raw_sql(&undo_455)
        .execute(&pool)
        .await
        .expect("the 455 undo applies next");
    // 430 re-states 406's share (and 253's legacy re-own), and 406's undo
    // refuses a share body that is not 406's, so 430's undo runs next (its
    // runbook's ORDER note).
    let undo_430 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/430-undo.sql"),
    )
    .expect("430-undo.sql");
    sqlx::raw_sql(&undo_430)
        .execute(&pool)
        .await
        .expect("the 430 undo applies next");
    // 494 re-states 426's stamp, 472's record oracle and 475's principal rule,
    // so its undo runs before theirs.
    let undo_494 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/494-undo.sql"),
    )
    .expect("494-undo.sql");
    sqlx::raw_sql(&undo_494)
        .execute(&pool)
        .await
        .expect("the 494 undo applies at head");
    // 475 re-states 406's and 368's edge followers, and its triggers name columns
    // that 405's undo drops, so its undo runs before theirs and 470's.
    let undo_475 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/475-undo.sql"),
    )
    .expect("475-undo.sql");
    sqlx::raw_sql(&undo_475)
        .execute(&pool)
        .await
        .expect("the 475 undo applies at head");
    // 472 re-states 426's `epigraph_node_tenancy` and 421's record oracle (the
    // analysis arms), whose bodies their undos check, so its undo runs first.
    let undo_472 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/472-undo.sql"),
    )
    .expect("472-undo.sql");
    sqlx::raw_sql(&undo_472)
        .execute(&pool)
        .await
        .expect("the 472 undo applies at head");
    // 470's follow triggers name columns that 426's and 405's undos drop, so
    // 470's undo runs before theirs.
    let undo_470 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/470-undo.sql"),
    )
    .expect("470-undo.sql");
    sqlx::raw_sql(&undo_470)
        .execute(&pool)
        .await
        .expect("the 470 undo applies at head");
    // 426 re-states 405's `epigraph_node_tenancy` (the experiment arms),
    // whose body 405's undo checks, so its undo runs before 405's.
    let undo_426 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/426-undo.sql"),
    )
    .expect("426-undo.sql");
    sqlx::raw_sql(&undo_426)
        .execute(&pool)
        .await
        .expect("the 426 undo applies at head");
    // 457's INSERT trigger on `provenance_log` reads a column 421's undo drops,
    // so 457's undo runs before it.
    let undo_457 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/457-undo.sql"),
    )
    .expect("457-undo.sql");
    sqlx::raw_sql(&undo_457)
        .execute(&pool)
        .await
        .expect("the 457 undo applies at head");
    // 519's INSERT trigger on `provenance_log` runs 421's append-only function,
    // which 421's undo drops, so 519's undo runs before it.
    let undo_519 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/519-undo.sql"),
    )
    .expect("519-undo.sql");
    sqlx::raw_sql(&undo_519)
        .execute(&pool)
        .await
        .expect("the 519 undo applies at head");
    // 421's follow arm on `agents` names 405's `scope_group_id`, which 405's
    // undo drops, so 421's undo runs first.
    let undo_421 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/421-undo.sql"),
    )
    .expect("421-undo.sql");
    sqlx::raw_sql(&undo_421)
        .execute(&pool)
        .await
        .expect("the 421 undo applies at head");
    // 449's `evidence_embeddings` references 420's `embedding_spaces`, which
    // 420's undo drops, so 449's undo runs first.
    let undo_449 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/449-undo.sql"),
    )
    .expect("449-undo.sql");
    sqlx::raw_sql(&undo_449)
        .execute(&pool)
        .await
        .expect("the 449 undo applies at head");
    // 491 re-states 420's propagation, whose body 420's undo checks, so its
    // undo runs first.
    let undo_491 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/491-undo.sql"),
    )
    .expect("491-undo.sql");
    sqlx::raw_sql(&undo_491)
        .execute(&pool)
        .await
        .expect("the 491 undo applies at head");
    // 420 re-states 405's propagation (the vector store in its derived
    // list), whose body 405's undo checks, so its undo runs first.
    let undo_420 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/420-undo.sql"),
    )
    .expect("420-undo.sql");
    sqlx::raw_sql(&undo_420)
        .execute(&pool)
        .await
        .expect("the 420 undo applies at head");
    // 413 re-states publicize again (the source-owned edge rule) and is the
    // newest, so its undo runs before 406's.
    let undo_413 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/413-undo.sql"),
    )
    .expect("413-undo.sql");
    sqlx::raw_sql(&undo_413)
        .execute(&pool)
        .await
        .expect("the 413 undo applies at head");
    // 406 re-states 370's publicize and share (the paper step), whose bodies
    // 370's undo checks, so its undo runs before 370's.
    let undo_406 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/406-undo.sql"),
    )
    .expect("406-undo.sql");
    sqlx::raw_sql(&undo_406)
        .execute(&pool)
        .await
        .expect("the 406 undo applies at head");
    // 405 re-states 354's propagation (the agent arm), so its undo runs
    // before 354's.
    let undo_405 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/405-undo.sql"),
    )
    .expect("405-undo.sql");
    sqlx::raw_sql(&undo_405)
        .execute(&pool)
        .await
        .expect("the 405 undo applies at head");
    let undo_370 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/370-undo.sql"),
    )
    .expect("370-undo.sql");
    sqlx::raw_sql(&undo_370)
        .execute(&pool)
        .await
        .expect("the 370 undo applies at head");
    let undo = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/354-undo.sql"),
    )
    .expect("354-undo.sql");
    sqlx::raw_sql(&undo)
        .execute(&pool)
        .await
        .expect("the 354 undo applies at head");
    let mut tx = pool.begin().await.expect("begin");
    sqlx::raw_sql(MIGRATION_062)
        .execute(&mut *tx)
        .await
        .expect("re-applying migration 062 must succeed");

    // A guard that silently created a differently named duplicate would not be
    // caught by "the statement did not error".
    //
    // CONRELID-QUALIFIED, matching the migration's own guards. `conname` is
    // unique per RELATION, not per database, so a bare name lookup here would
    // share the migration's blind spot exactly — a same-named constraint on any
    // other table would satisfy both, and the test could never disagree with
    // the guard it is checking.
    let n: (i64,) = sqlx::query_as(
        "SELECT count(*) FROM pg_constraint \
          WHERE conrelid = 'public.claims'::regclass \
            AND conname = 'claims_visibility_check'",
    )
    .fetch_one(&mut *tx)
    .await
    .expect("constraint count");
    assert_eq!(n.0, 1, "expected exactly one claims_visibility_check");

    // The transcription-log FK is guarded on the COLUMN, not on a name (the
    // inline REFERENCES is auto-named). A name guard there would add a
    // duplicate on every fresh database; this catches that.
    let fks: (i64,) = sqlx::query_as(
        "SELECT count(*) FROM pg_constraint \
          WHERE conrelid = 'public.tenancy_transcription_log'::regclass \
            AND contype = 'f'",
    )
    .fetch_one(&mut *tx)
    .await
    .expect("fk count");
    assert_eq!(
        fks.0, 1,
        "tenancy_transcription_log must carry exactly one FK after a replay"
    );

    // And the world/seed rows were not duplicated by the ON CONFLICT DO NOTHING.
    let g: (i64,) = sqlx::query_as("SELECT count(*) FROM groups WHERE kind IN ('world','seed')")
        .fetch_one(&mut *tx)
        .await
        .expect("group count");
    assert_eq!(g.0, 2);

    tx.commit().await.expect("commit");
}

// ===========================================================================
// 5 — the world and seed groups
// ===========================================================================

/// `world` is a SHAPE CONSTANT, not an owner. `seed` exists so migration 074's
/// backfill has something real to stamp: plan §8.2 A4 requires
/// `count(*) FROM claims WHERE owner_group_id = <world>` to reach zero, which is
/// unachievable if the backfill stamps world.
#[sqlx::test(migrations = "../../migrations")]
async fn world_and_seed_groups_exist_with_the_right_shape(pool: PgPool) {
    for (id, kind) in [(WORLD_GROUP, "world"), (SEED_GROUP, "seed")] {
        let row = sqlx::query(
            "SELECT kind, octet_length(public_key) AS keylen, status \
               FROM groups WHERE id = $1::uuid",
        )
        .bind(id)
        .fetch_optional(&pool)
        .await
        .expect("groups lookup")
        .unwrap_or_else(|| panic!("the {kind} group ({id}) must exist"));

        assert_eq!(row.get::<String, _>("kind"), kind);
        assert_eq!(
            row.get::<i32, _>("keylen"),
            0,
            "groups_public_key_shape requires octet_length(public_key) = 0 for \
             every kind <> 'team'; the {kind} group carries no key material"
        );
        assert_eq!(row.get::<String, _>("status"), "active");

        let epochs: i64 =
            sqlx::query_scalar("SELECT count(*) FROM group_key_epochs WHERE group_id = $1::uuid")
                .bind(id)
                .fetch_one(&pool)
                .await
                .expect("epoch count");
        assert_eq!(epochs, 1, "{kind} has exactly one (keyless) epoch row");
    }

    // The world group has NO members, by design: that is what makes a
    // `visibility = 'group'` row owned by it a black hole, and it is why the
    // `_group_needs_real_group` CHECK exists.
    let members: i64 =
        sqlx::query_scalar("SELECT count(*) FROM group_memberships WHERE group_id = $1::uuid")
            .bind(WORLD_GROUP)
            .fetch_one(&pool)
            .await
            .expect("membership count");
    assert_eq!(
        members, 0,
        "the world group must have no memberships — `owner_group_id = ANY(<viewer \
         groups>)` must never be satisfiable by it"
    );
}

/// The pairing invariant is enforced by the database, not only by convention.
///
/// A `NOT VALID` CHECK still applies to every new row, which is the half that
/// matters: existing rows are the backfill's problem, new ones are not.
/// BOTH arms, and the CONSTRAINT NAME, not just the SQLSTATE.
///
/// The seed group is the same black hole as the world group and is the likelier
/// one to be hit: it has no `group_memberships` rows either, and migration 074
/// arm 4 deliberately stamps it as the owner of legacy rows. An earlier draft
/// excluded only `world`, and nothing here caught it.
///
/// Two traps this test used to fall into, both fixed by the closing positive
/// control:
///
/// * `frames` carries a PRE-EXISTING `frames_not_empty` CHECK
///   (`array_length(hypotheses, 1) >= 2`), and the earlier probe row supplied
///   ONE hypothesis. It was rejected — by the wrong constraint. Both raise
///   SQLSTATE 23514, so asserting the code alone made the whole test vacuous.
///   It now asserts `constraint()`.
/// * A CHECK that rejects everything would also have passed. The final INSERT
///   is the control: `('public', seed)` is precisely the pairing migration 074
///   creates and must remain legal.
#[sqlx::test(migrations = "../../migrations")]
async fn a_group_visible_row_cannot_be_owned_by_a_memberless_group(pool: PgPool) {
    for (id, name) in [(WORLD_GROUP, "world"), (SEED_GROUP, "seed")] {
        // The premise: neither group has members, so `owner_group_id = ANY(<viewer
        // groups>)` can never be satisfied by either.
        let members: i64 =
            sqlx::query_scalar("SELECT count(*) FROM group_memberships WHERE group_id = $1::uuid")
                .bind(id)
                .fetch_one(&pool)
                .await
                .expect("membership count");
        assert_eq!(members, 0, "the {name} group must have no memberships");

        let err = sqlx::query(
            "INSERT INTO frames (name, description, hypotheses, visibility, owner_group_id) \
             VALUES ($2, 'x', ARRAY['h1','h2'], 'group', $1::uuid)",
        )
        .bind(id)
        .bind(format!("black-hole-probe-{name}"))
        .execute(&pool)
        .await
        .expect_err("frames_group_needs_real_group must reject this");

        let db_err = err.as_database_error().expect("a database error");
        assert_eq!(
            db_err.code().map(std::borrow::Cow::into_owned).as_deref(),
            Some("23514"),
            "expected a CHECK violation (23514). Got: {err}"
        );
        assert_eq!(
            db_err.constraint(),
            Some("frames_group_needs_real_group"),
            "rejected by the WRONG constraint. A group-visible row owned by the \
             {name} group is unreadable by ANYBODY, including its author, and \
             `_group_needs_real_group` is what must say so. Got: {err}"
        );
    }

    // The control. Without it a CHECK that rejected every row would pass above.
    // `('public', seed)` is exactly what migration 074 arm 4 writes.
    sqlx::query(
        "INSERT INTO frames (name, description, hypotheses, visibility, owner_group_id) \
         VALUES ('seed-owns-public', 'x', ARRAY['h1','h2'], 'public', $1::uuid)",
    )
    .bind(SEED_GROUP)
    .execute(&pool)
    .await
    .expect("a PUBLIC row owned by seed is exactly what migration 074 creates");
}

// ===========================================================================
// 6 — tier-A coverage
// ===========================================================================

#[sqlx::test(migrations = "../../migrations")]
async fn every_tier_a_table_has_both_columns(pool: PgPool) {
    for table in TIER_A {
        let rows = sqlx::query(
            "SELECT column_name, data_type, is_nullable, column_default \
               FROM information_schema.columns \
              WHERE table_schema = 'public' AND table_name = $1 \
                AND column_name IN ('owner_group_id','visibility') \
              ORDER BY column_name",
        )
        .bind(table)
        .fetch_all(&pool)
        .await
        .expect("information_schema lookup");

        let observed: Vec<(String, String, String)> = rows
            .iter()
            .map(|r| {
                (
                    r.get::<String, _>("column_name"),
                    r.get::<String, _>("data_type"),
                    r.get::<String, _>("is_nullable"),
                )
            })
            .collect();

        assert_eq!(
            observed,
            vec![
                (
                    "owner_group_id".to_string(),
                    "uuid".to_string(),
                    "NO".to_string()
                ),
                (
                    "visibility".to_string(),
                    "character varying".to_string(),
                    "NO".to_string()
                ),
            ],
            "public.{table} does not carry the tenancy columns in the shape 062 \
             creates. A NULLABLE visibility would make every later predicate \
             silently drop rows."
        );

        // INVERTED BY PR-16. This asserted the transition DEFAULTs were still
        // PRESENT, with the reason: without them, 062's ADD COLUMN is a table
        // rewrite on a live `claims` table and every pre-PR-06 INSERT fails.
        // That reason was about migration 062's own application, and it is
        // spent — the columns exist, the backfill has run, the call sites are
        // patched, and migration 074 drops the defaults. This file measures the
        // schema at HEAD, so the assertion has to face the same direction the
        // schema does.
        //
        // The full acceptance for the drop is `tenancy_required.rs` (§8.2 A1)
        // and `locked_decisions.rs::d1_no_tier_a_tenancy_column_carries_a_default`.
        // What is asserted here is the narrower thing this file is for: the
        // per-table SHAPE, so a tier-A table that somehow kept its default
        // fails next to its own name rather than inside a corpus-wide query.
        for r in &rows {
            let default: Option<String> = r.get("column_default");
            assert!(
                default.is_none(),
                "public.{table}.{} still carries a DEFAULT after migration 074. A \
                 DEFAULT means the column is never NULL inside a BEFORE trigger, \
                 which makes the require-tenancy arm unreachable — the row lands on \
                 a value nobody chose and no error is raised.",
                r.get::<String, _>("column_name")
            );
        }

        // All three constraints, and after migrations 075/076 all VALIDATED.
        //
        // INVERTED BY PR-16, and the original reason is kept because it is what
        // justifies the two-stage shape: 062 ships them NOT VALID because
        // validating is a full scan under SHARE UPDATE EXCLUSIVE and belongs
        // AFTER the backfill. 075 (claims) and 076 (everything else) are that
        // second stage, split into two files so the largest table's lock is not
        // held for the sum of every scan.
        for suffix in [
            "_visibility_check",
            "_owner_group_fkey",
            "_group_needs_real_group",
        ] {
            let name = format!("{table}{suffix}");
            // conrelid-qualified: see migration_062_is_idempotent for why a bare
            // `conname` lookup shares the migration guard's blind spot.
            let row = sqlx::query(
                "SELECT convalidated FROM pg_constraint \
                  WHERE conrelid = format('public.%I', $2::text)::regclass AND conname = $1",
            )
            .bind(&name)
            .bind(table)
            .fetch_optional(&pool)
            .await
            .expect("pg_constraint lookup")
            .unwrap_or_else(|| panic!("constraint {name} is missing"));
            let validated: bool = row.get("convalidated");
            assert!(
                validated,
                "{name} is still NOT VALID after migrations 075/076. A NOT VALID \
                 constraint IS enforced on new rows, so this is not an open write \
                 hole — what it leaves open is the EXISTING corpus: an \
                 owner_group_id pointing at no group, or a ('group', world) black \
                 hole, that every later RLS policy and privatization plan would \
                 silently skip."
            );
        }

        // The backfill ledger names every tier-A table.
        let seeded: i64 =
            sqlx::query_scalar("SELECT count(*) FROM tenancy_backfill_progress WHERE entity = $1")
                .bind(table)
                .fetch_one(&pool)
                .await
                .expect("tenancy_backfill_progress lookup");
        assert_eq!(seeded, 1, "tenancy_backfill_progress is missing {table}");
    }

    // Exactly the tier-A tables, no more: a table that gained the columns
    // without being registered in the tier-A array (or derived by the
    // migration that gave them, as 240 does) is a table nothing backfills.
    let widened: Vec<String> = sqlx::query_scalar(
        "SELECT table_name FROM information_schema.columns \
          WHERE table_schema = 'public' AND column_name = 'owner_group_id' \
          ORDER BY table_name",
    )
    .fetch_all(&pool)
    .await
    .expect("owner_group_id census");

    let observed: BTreeSet<&str> = widened.iter().map(String::as_str).collect();
    // Plus migration 183's `workflows` (ruling R-74): it carries the columns
    // in 062's shape (`workflows_tenancy.rs::workflow_rows_carry_the_tier_a_shape`) and is
    // backfilled by that migration itself, so it has no ledger row.
    let expected: BTreeSet<&str> = TIER_A
        .iter()
        .copied()
        .chain(std::iter::once("workflows"))
        // Plus migration 210's Atlas team-map tables (backlog 77f4bf09): new
        // tables declared at creation, so there is nothing to backfill.
        .chain(["atlas_map_runs", "atlas_map_levels"])
        // Plus migration 452's `readable_set_epochs` (backlog f5b980b5), 210's
        // `atlas_map_epochs` until then: the same, its rows carried over whole.
        .chain(std::iter::once("readable_set_epochs"))
        // Plus migration 240's `behavioral_executions` (backlog 88cf603b): its
        // runs are derived from their workflow by that migration itself, which
        // refuses when it cannot, so it has no ledger row either.
        .chain(std::iter::once("behavioral_executions"))
        // Plus migration 246's `papers` (backlog 34864fb5): the columns in
        // 062's shape (`papers_tenancy.rs::paper_rows_carry_the_tier_a_shape`),
        // backfilled by that migration itself, so it has no ledger row.
        .chain(std::iter::once("papers"))
        // Plus migration 363's `workflow_outcome_reports` (backlog 1b2a760b):
        // each report is derived from its workflow by that migration itself,
        // so it has no ledger row either.
        .chain(std::iter::once("workflow_outcome_reports"))
        // Plus migration 421's `provenance_log` (backlog 95c3f4fc): each row
        // takes its record's pair from that migration itself, so it has no
        // ledger row either.
        .chain(std::iter::once("provenance_log"))
        // Plus migration 426's `experiments` and `experiment_results` (backlog
        // 75d6dd3c): each row takes its parent's pair from that migration
        // itself, which refuses when it cannot, so neither has a ledger row.
        .chain(["experiments", "experiment_results"])
        // Plus migration 449's `evidence_embeddings` (backlog 770e32e0): the
        // table is created empty and each row takes its evidence row's pair at
        // INSERT, so there is nothing to back-fill and no ledger row.
        .chain(std::iter::once("evidence_embeddings"))
        // Plus migration 471's `claim_resolutions` (backlog 915dc064): the
        // table is created empty and each row takes its resolution claim's
        // pair at INSERT, so there is nothing to back-fill and no ledger row.
        .chain(std::iter::once("claim_resolutions"))
        // Plus migration 472's `analyses` (backlog 75d6dd3c): that migration
        // derives every row itself, so it has no ledger row either.
        .chain(std::iter::once("analyses"))
        .collect();
    assert_eq!(
        observed, expected,
        "the set of tables carrying owner_group_id has drifted from the tier-A \
         array. PR-05's tenancy_coverage.rs re-runs the plan §2.4 generator; \
         this is the cheap pin in the meantime."
    );

    let ledger: i64 = sqlx::query_scalar("SELECT count(*) FROM tenancy_backfill_progress")
        .fetch_one(&pool)
        .await
        .expect("ledger count");
    assert_eq!(
        ledger,
        TIER_A.len() as i64,
        "tenancy_backfill_progress must be seeded from exactly the tier-A array"
    );
}
