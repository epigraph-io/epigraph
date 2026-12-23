//! Migration 472 (backlog 75d6dd3c): an `analyses` row carries the tenancy of
//! the claims it concludes on, under FORCEd row security, measured AS the
//! application role under real stamps.
//!
//! The operator's ruling is "readers of the conclusion": whoever can read the
//! claim an analysis concludes on can read the analysis, whatever its inputs.
//!
//! * A non-member, stamped or not, reads no analysis of a group conclusion;
//!   everyone reads a public one's, private inputs included.
//! * The analysis follows its conclusions when they are re-tenanted, and so do
//!   the ledger rows about it.
//! * A `concludes` edge written after the row changes nothing.
//! * Several conclusions never widen each other.
//! * A session files an analysis only into a group it writes.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use sqlx::PgPool;
use uuid::Uuid;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

struct World {
    scoped: ScopedPool,
    /// An UNSTAMPED `epigraph_app` session: the raw application DSN.
    plain: PgPool,
    member: Viewer,
    stranger: Viewer,
    author: Uuid,
    group: Uuid,
    stranger_id: Uuid,
    stranger_group: Uuid,
    /// A claim private to `group`.
    private: Uuid,
    /// A public claim owned by `group`.
    public: Uuid,
}

async fn world(pool: &PgPool) -> World {
    let (author, group) = fixture::seed_human_operator(pool, "ana-member").await;
    let (stranger_id, stranger_group) = fixture::seed_agent_with_group(pool, "ana-stranger").await;
    let private = fixture::seed_group_claim(pool, author, group, "ana private").await;
    let public = fixture::seed_group_claim(pool, author, group, "ana public").await;
    set_claim_visibility(pool, public, "public").await;
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    World {
        scoped,
        plain: fixture::downgraded_pool(pool, "epigraph_app").await,
        member: Viewer::resolve(pool, author).await.expect("member viewer"),
        stranger: Viewer::resolve(pool, stranger_id)
            .await
            .expect("stranger viewer"),
        author,
        group,
        stranger_id,
        stranger_group,
        private,
        public,
    }
}

/// Set a claim's visibility on the harness superuser, as a maintenance
/// re-tenant does (a widening through the declassification switch 238 reads).
async fn set_claim_visibility(pool: &PgPool, claim: Uuid, visibility: &str) {
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SELECT set_config('epigraph.allow_declassify', 'yes', true)")
        .execute(&mut *tx)
        .await
        .expect("allow declassify");
    sqlx::query("UPDATE claims SET visibility = $2 WHERE id = $1")
        .bind(claim)
        .bind(visibility)
        .execute(&mut *tx)
        .await
        .expect("re-tenant the claim");
    tx.commit().await.expect("commit");
}

const INSERT: &str = "INSERT INTO analyses \
     (analysis_type, method_description, agent_id, concluded_claim_ids) \
     VALUES ('t', $1, $2, $3) RETURNING id";

/// An analysis written on the harness superuser, as a maintenance writer does.
async fn seeded(pool: &PgPool, text: &str, agent: Uuid, claims: &[Uuid]) -> Uuid {
    sqlx::query_scalar(INSERT)
        .bind(text)
        .bind(agent)
        .bind(claims)
        .fetch_one(pool)
        .await
        .expect("seed analysis")
}

/// `Err(SQLSTATE)` or the id of an analysis `viewer` files on the application
/// role, committed.
async fn filed(
    w: &World,
    viewer: &Viewer,
    text: &str,
    agent: Uuid,
    claims: &[Uuid],
) -> Result<Uuid, String> {
    let mut tx = w.scoped.begin_as(viewer).await.expect("stamped tx");
    // No RETURNING through row security: the id is chosen here.
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO analyses (id, analysis_type, method_description, agent_id, \
                               concluded_claim_ids) VALUES ($1, 't', $2, $3, $4)",
    )
    .bind(id)
    .bind(text)
    .bind(agent)
    .bind(claims)
    .execute(&mut *tx)
    .await
    .map_err(code)?;
    tx.commit().await.expect("commit");
    Ok(id)
}

fn code(e: sqlx::Error) -> String {
    e.as_database_error()
        .and_then(|d| d.code().map(|c| c.to_string()))
        .unwrap_or_else(|| e.to_string())
}

const READ: &str = "SELECT method_description FROM analyses ORDER BY 1";

async fn read_as(w: &World, viewer: &Viewer) -> Vec<String> {
    let mut read = w.scoped.read_as(viewer).await.expect("stamped read");
    let out = sqlx::query_scalar(READ)
        .fetch_all(&mut *read)
        .await
        .expect("read analyses");
    read.commit().await.expect("close read");
    out
}

async fn read_unstamped(w: &World) -> Vec<String> {
    sqlx::query_scalar(READ)
        .fetch_all(&w.plain)
        .await
        .expect("unstamped read")
}

async fn pair(pool: &PgPool, table: &str, id: Uuid) -> (String, Uuid) {
    sqlx::query_as(&format!(
        "SELECT visibility::text, owner_group_id FROM {table} WHERE id = $1"
    ))
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("pair")
}

fn grp(g: Uuid) -> (String, Uuid) {
    ("group".to_string(), g)
}

async fn edge(pool: &PgPool, s: (Uuid, &str), t: (Uuid, &str), rel: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, $2, $3, $4, $5) RETURNING id",
    )
    .bind(s.0)
    .bind(s.1)
    .bind(t.0)
    .bind(t.1)
    .bind(rel)
    .fetch_one(pool)
    .await
    .expect("seed edge")
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_analysis_is_read_by_the_readers_of_its_conclusion(pool: PgPool) {
    let w = world(&pool).await;
    seeded(&pool, "a public", w.author, &[w.public]).await;
    seeded(&pool, "b private", w.author, &[w.private]).await;

    assert_eq!(read_unstamped(&w).await, ["a public"], "the raw DSN");
    assert_eq!(read_as(&w, &w.stranger).await, ["a public"], "a non-member");
    assert_eq!(
        read_as(&w, &w.member).await,
        ["a public", "b private"],
        "a member of the conclusion's group"
    );
}

/// The ruling's other half: a public conclusion's analysis is public although
/// it drew on another group's evidence. The private input edge stays private.
#[sqlx::test(migrations = "../../migrations")]
async fn private_inputs_do_not_hide_the_analysis_of_a_public_conclusion(pool: PgPool) {
    let w = world(&pool).await;
    let a = seeded(&pool, "drew on private data", w.author, &[w.public]).await;
    let e: Uuid = sqlx::query_scalar(
        "INSERT INTO evidence (claim_id, evidence_type, content_hash) \
         VALUES ($1, 'observation', sha256('ana'::bytea)) RETURNING id",
    )
    .bind(w.private)
    .fetch_one(&pool)
    .await
    .expect("private evidence");
    let input = edge(&pool, (e, "evidence"), (a, "analysis"), "interpreted_by").await;

    assert_eq!(read_as(&w, &w.stranger).await, ["drew on private data"]);
    assert_eq!(pair(&pool, "edges", input).await, grp(w.group));
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_analysis_and_its_ledger_rows_follow_the_conclusion(pool: PgPool) {
    let w = world(&pool).await;
    let a = seeded(&pool, "x", w.author, &[w.public]).await;
    // `submitted_by` and `principal_id` both reference `oauth_clients`.
    let client = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO oauth_clients (id, client_id, client_name, client_type, allowed_scopes, \
                                    granted_scopes, status, created_at, updated_at) \
         VALUES ($1, $1::text, 'analyses-ledger-client', 'human', ARRAY['claims:write'], \
                 ARRAY['claims:write'], 'active', now(), now())",
    )
    .bind(client)
    .execute(&pool)
    .await
    .expect("oauth client");
    let p: Uuid = sqlx::query_scalar(
        "INSERT INTO provenance_log (record_type, record_id, action, submitted_by, principal_id, \
             authorization_chain, authorization_type, content_hash, provenance_sig, token_jti, \
             scopes_used) \
         VALUES ('analysis', $1, 'create', $2, $2, '{}', 'auto_policy', ''::bytea, ''::bytea, \
                 $1, '{}') RETURNING id",
    )
    .bind(a)
    .bind(client)
    .fetch_one(&pool)
    .await
    .expect("ledger row");
    assert_eq!(pair(&pool, "provenance_log", p).await.0, "public");

    set_claim_visibility(&pool, w.public, "group").await;
    assert_eq!(read_as(&w, &w.stranger).await, [""; 0]);
    assert_eq!(read_unstamped(&w).await, [""; 0]);
    assert_eq!(read_as(&w, &w.member).await, ["x"]);
    assert_eq!(pair(&pool, "analyses", a).await, grp(w.group));
    assert_eq!(pair(&pool, "provenance_log", p).await, grp(w.group));

    set_claim_visibility(&pool, w.public, "public").await;
    assert_eq!(read_as(&w, &w.stranger).await, ["x"], "restored");
    assert_eq!(pair(&pool, "provenance_log", p).await.0, "public");
}

/// Whoever may write an edge may write a `concludes` edge from an analysis it
/// knows the id of. Neither one onto a public claim nor a later narrowing of
/// that claim changes who reads the analysis.
#[sqlx::test(migrations = "../../migrations")]
async fn a_later_concludes_edge_changes_nothing(pool: PgPool) {
    let w = world(&pool).await;
    let private = seeded(&pool, "b private", w.author, &[w.private]).await;
    let none = seeded(&pool, "c none", w.author, &[]).await;
    let public = seeded(&pool, "a public", w.author, &[w.public]).await;
    let theirs = fixture::seed_group_claim(&pool, w.stranger_id, w.stranger_group, "theirs").await;
    for (a, c) in [(private, w.public), (none, w.public), (public, theirs)] {
        edge(&pool, (a, "analysis"), (c, "claim"), "concludes").await;
    }
    // Re-tenanting the late target re-derives nothing for `public`.
    set_claim_visibility(&pool, theirs, "public").await;
    set_claim_visibility(&pool, theirs, "group").await;

    assert_eq!(read_as(&w, &w.stranger).await, ["a public"]);
    assert_eq!(pair(&pool, "analyses", private).await, grp(w.group));
}

#[sqlx::test(migrations = "../../migrations")]
async fn several_conclusions_never_widen_each_other(pool: PgPool) {
    let w = world(&pool).await;
    let (_, other_group) = (w.stranger_id, w.stranger_group);
    let theirs = fixture::seed_group_claim(&pool, w.stranger_id, other_group, "theirs").await;

    let mixed = seeded(&pool, "mixed", w.author, &[w.public, w.private]).await;
    assert_eq!(pair(&pool, "analyses", mixed).await, grp(w.group));

    // Private to two groups: a third agent wrote it, and neither group alone
    // may read what concludes on the other's claim.
    let (third, third_group) = fixture::seed_agent_with_group(&pool, "ana-third").await;
    let two = seeded(&pool, "two groups", third, &[w.private, theirs]).await;
    assert_eq!(pair(&pool, "analyses", two).await, grp(third_group));
    assert_eq!(read_as(&w, &w.stranger).await, [""; 0]);
    assert_eq!(read_as(&w, &w.member).await, ["mixed"]);

    // One of the two is published: the other one's group decides alone.
    set_claim_visibility(&pool, theirs, "public").await;
    assert_eq!(pair(&pool, "analyses", two).await, grp(w.group));
}

/// A deleted conclusion still counts. The owner of two private claims deletes
/// one and publishes the other with the product act: the analysis of both stays
/// closed, in its agent's personal group, while the one whose claims all exist
/// behaves as before. The same after a public conclusion is narrowed and
/// published again, and when the claim left is private to one group.
#[sqlx::test(migrations = "../../migrations")]
async fn a_deleted_conclusion_never_opens_the_analysis(pool: PgPool) {
    let w = world(&pool).await;
    let (third, third_group) = fixture::seed_agent_with_group(&pool, "ana-third").await;
    let publish = |claim: Uuid| {
        let w = &w;
        async move {
            let mut tx = w.scoped.begin_as(&w.member).await.expect("tx");
            let outcome: String = sqlx::query_scalar(
                "SELECT outcome FROM public.epigraph_publicize_claims(ARRAY[$1], 'open it up')",
            )
            .bind(claim)
            .fetch_one(&mut *tx)
            .await
            .expect("publicize");
            tx.commit().await.expect("commit");
            outcome
        }
    };

    let kept = fixture::seed_group_claim(&pool, w.author, w.group, "kept").await;
    let gone = fixture::seed_group_claim(&pool, w.author, w.group, "gone").await;
    let control = seeded(&pool, "control", third, &[kept]).await;
    let named_gone = seeded(&pool, "names a deleted claim", third, &[kept, gone]).await;
    let was_public = seeded(&pool, "was public", third, &[w.public, w.private]).await;
    assert_eq!(pair(&pool, "analyses", named_gone).await, grp(w.group));

    let mut tx = w.scoped.begin_as(&w.member).await.expect("tx");
    for claim in [gone, w.private] {
        let n = sqlx::query("DELETE FROM claims WHERE id = $1")
            .bind(claim)
            .execute(&mut *tx)
            .await
            .expect("the owner deletes its claim")
            .rows_affected();
        assert_eq!(n, 1);
    }
    tx.commit().await.expect("commit");
    assert_eq!(
        pair(&pool, "analyses", named_gone).await,
        grp(w.group),
        "the deletion itself moves nothing"
    );

    assert_eq!(publish(kept).await, "publicized");
    assert_eq!(pair(&pool, "analyses", control).await.0, "public");
    assert_eq!(pair(&pool, "analyses", named_gone).await, grp(third_group));

    // One claim left, private to one group: that group alone does not decide.
    set_claim_visibility(&pool, w.public, "group").await;
    assert_eq!(pair(&pool, "analyses", was_public).await, grp(third_group));
    assert_eq!(publish(w.public).await, "publicized");
    assert_eq!(pair(&pool, "analyses", was_public).await, grp(third_group));

    assert_eq!(read_as(&w, &w.stranger).await, ["control"]);
    assert_eq!(read_unstamped(&w).await, ["control"]);
}

/// A result published for good keeps the owner it had, which decides who may
/// delete it: here the conclusion's group, not the writing agent's own.
#[sqlx::test(migrations = "../../migrations")]
async fn a_published_result_keeps_its_owner(pool: PgPool) {
    let w = world(&pool).await;
    let (third, third_group) = fixture::seed_agent_with_group(&pool, "ana-third").await;
    let a = seeded(&pool, "x", third, &[w.private]).await;
    assert_eq!(pair(&pool, "analyses", a).await, grp(w.group));
    assert_ne!(w.group, third_group);

    set_claim_visibility(&pool, w.private, "public").await;
    assert_eq!(
        pair(&pool, "analyses", a).await,
        ("public".to_string(), w.group)
    );
}

/// Until a session of this database is seen waiting for a lock.
async fn wait_for_a_lock(pool: &PgPool) {
    for _ in 0..200 {
        let waiting: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
              WHERE datname = current_database() AND wait_event_type = 'Lock')",
        )
        .fetch_one(pool)
        .await
        .expect("activity");
        if waiting {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

/// An analysis filed while its conclusion is being narrowed waits for that
/// transaction and is stamped from what it left: the follow of the narrowing
/// cannot see a row that is not committed, so nothing else would close it.
#[sqlx::test(migrations = "../../migrations")]
async fn an_insert_waits_for_an_uncommitted_narrowing(pool: PgPool) {
    let w = world(&pool).await;
    let mut narrowing = pool.begin().await.expect("begin");
    sqlx::query("UPDATE claims SET visibility = 'group' WHERE id = $1")
        .bind(w.public)
        .execute(&mut *narrowing)
        .await
        .expect("narrow");
    let insert = tokio::spawn({
        let (pool, author, claim) = (pool.clone(), w.author, w.public);
        async move { seeded(&pool, "x", author, &[claim]).await }
    });
    wait_for_a_lock(&pool).await;
    narrowing.commit().await.expect("commit");
    let a = insert.await.expect("join");
    assert_eq!(pair(&pool, "analyses", a).await, grp(w.group));
    assert_eq!(read_as(&w, &w.stranger).await, [""; 0]);
}

/// Two conclusions narrowed by two concurrent transactions: the second waits
/// for the first and derives from both.
#[sqlx::test(migrations = "../../migrations")]
async fn concurrent_narrowings_of_two_conclusions_are_both_counted(pool: PgPool) {
    let w = world(&pool).await;
    let theirs = fixture::seed_group_claim(&pool, w.stranger_id, w.stranger_group, "theirs").await;
    set_claim_visibility(&pool, theirs, "public").await;
    let (third, third_group) = fixture::seed_agent_with_group(&pool, "ana-third").await;
    let a = seeded(&pool, "x", third, &[w.public, theirs]).await;

    let narrow = "UPDATE claims SET visibility = 'group' WHERE id = $1";
    let mut first = pool.begin().await.expect("begin");
    sqlx::query(narrow)
        .bind(w.public)
        .execute(&mut *first)
        .await
        .expect("first");
    let second = tokio::spawn({
        let pool = pool.clone();
        async move { sqlx::query(narrow).bind(theirs).execute(&pool).await }
    });
    wait_for_a_lock(&pool).await;
    assert!(!second.is_finished(), "the second narrowing waits");
    first.commit().await.expect("commit first");
    second.await.expect("join").expect("second");
    assert_eq!(pair(&pool, "analyses", a).await, grp(third_group));
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_session_files_an_analysis_only_into_a_group_it_writes(pool: PgPool) {
    let w = world(&pool).await;
    filed(&w, &w.member, "m private", w.author, &[w.private])
        .await
        .expect("a writer of the conclusion's group");
    assert_eq!(
        filed(&w, &w.stranger, "s private", w.stranger_id, &[w.private]).await,
        Err("42501".into()),
        "a stranger concludes on nothing it does not write into"
    );
    assert_eq!(
        filed(
            &w,
            &w.stranger,
            "s missing",
            w.stranger_id,
            &[Uuid::new_v4()]
        )
        .await,
        Err("23503".into())
    );
    // A reader of a public claim may publish its own analysis of it: the row
    // is the writer's, not the claim owner's.
    let own = filed(&w, &w.stranger, "s public", w.stranger_id, &[w.public])
        .await
        .expect("an analysis of a public claim");
    assert_eq!(
        pair(&pool, "analyses", own).await,
        ("public".to_string(), w.stranger_group)
    );
    // Without a conclusion it stays with its writer.
    let none = filed(&w, &w.stranger, "s none", w.stranger_id, &[])
        .await
        .expect("an analysis without a conclusion");
    assert_eq!(pair(&pool, "analyses", none).await, grp(w.stranger_group));
    assert_eq!(read_as(&w, &w.member).await, ["m private", "s public"]);
    assert_eq!(read_as(&w, &w.stranger).await, ["s none", "s public"]);

    let mut conn = w.plain.acquire().await.expect("unstamped");
    let err = sqlx::query(INSERT)
        .bind("raw")
        .bind(w.stranger_id)
        .bind(vec![w.public])
        .fetch_one(&mut *conn)
        .await
        .expect_err("an unstamped session writes none");
    assert_eq!(code(err), "42501");
}

/// A role that could UPDATE the table still changes neither the conclusions
/// nor the visibility (ANL03).
#[sqlx::test(migrations = "../../migrations")]
async fn an_application_session_changes_neither_conclusions_nor_visibility(pool: PgPool) {
    let w = world(&pool).await;
    let a = seeded(&pool, "x", w.author, &[w.private]).await;
    sqlx::query("GRANT UPDATE ON analyses TO epigraph_app")
        .execute(&pool)
        .await
        .expect("grant");
    for sql in [
        "UPDATE analyses SET concluded_claim_ids = '{}' WHERE id = $1",
        "UPDATE analyses SET visibility = 'public' WHERE id = $1",
    ] {
        let mut tx = w.scoped.begin_as(&w.member).await.expect("tx");
        let err = sqlx::query(sql)
            .bind(a)
            .execute(&mut *tx)
            .await
            .expect_err("refused");
        assert!(err.to_string().contains("ANL03"), "{sql}: {err}");
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_edge_onto_a_private_analysis_is_a_group_edge(pool: PgPool) {
    let w = world(&pool).await;
    let a = seeded(&pool, "x", w.author, &[w.private]).await;
    let b = seeded(&pool, "y", w.author, &[w.public]).await;
    let to_private = edge(&pool, (a, "analysis"), (w.public, "claim"), "refers_to").await;
    let to_public = edge(&pool, (b, "analysis"), (w.public, "claim"), "refers_to").await;
    assert_eq!(pair(&pool, "edges", to_private).await, grp(w.group));
    assert_eq!(pair(&pool, "edges", to_public).await.0, "public");
}

/// The migrations up to and including `version`.
fn migrator_through(version: i64) -> sqlx::migrate::Migrator {
    sqlx::migrate::Migrator {
        migrations: std::borrow::Cow::Owned(
            MIGRATOR
                .migrations
                .iter()
                .filter(|m| m.version <= version)
                .cloned()
                .collect(),
        ),
        ignore_missing: false,
        locking: true,
        no_tx: false,
    }
}

async fn migrate(pool: &PgPool, migrator: &sqlx::migrate::Migrator) {
    let mut conn = pool.acquire().await.expect("acquire");
    migrator.run(&mut *conn).await.expect("migrate");
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
}

#[sqlx::test(migrations = false)]
async fn the_backfill_derives_each_analysis_from_its_concludes_edges(pool: PgPool) {
    migrate(&pool, &migrator_through(471)).await;
    let (m, g) = fixture::seed_agent_with_group(&pool, "ana-bf").await;
    let (n, h) = fixture::seed_agent_with_group(&pool, "ana-bf-other").await;
    let private = fixture::seed_group_claim(&pool, m, g, "bf private").await;
    let theirs = fixture::seed_group_claim(&pool, n, h, "bf theirs").await;
    let public = fixture::seed_public_claim(&pool, m, "bf public").await;
    let mut rows = Vec::new();
    // The experiment command tied its analyses with `provides_evidence` where the
    // route wrote `concludes`.
    for (text, claims, want, rel) in [
        ("private", vec![private], grp(g), "concludes"),
        ("command", vec![private], grp(g), "provides_evidence"),
        (
            "public command",
            vec![public],
            ("public".to_string(), g),
            "provides_evidence",
        ),
        (
            "public",
            vec![public],
            ("public".to_string(), g),
            "concludes",
        ),
        ("mixed", vec![public, private], grp(g), "concludes"),
        ("two groups", vec![private, theirs], grp(g), "concludes"),
        ("none", vec![], grp(g), "concludes"),
    ] {
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO analyses (analysis_type, method_description, agent_id) \
             VALUES ('t', $1, $2) RETURNING id",
        )
        .bind(text)
        .bind(m)
        .fetch_one(&pool)
        .await
        .expect("pre-472 analysis");
        for c in &claims {
            edge(&pool, (id, "analysis"), (*c, "claim"), rel).await;
        }
        rows.push((text, id, claims, want));
    }
    // An edge with no other private end: only the analysis narrows it.
    let link = edge(
        &pool,
        (rows[0].1, "analysis"),
        (public, "claim"),
        "refers_to",
    )
    .await;
    assert_eq!(pair(&pool, "edges", link).await.0, "public", "CALIBRATION");

    migrate(&pool, &MIGRATOR).await;

    for (text, id, mut claims, want) in rows {
        assert_eq!(pair(&pool, "analyses", id).await, want, "{text}");
        let recorded: Vec<Uuid> =
            sqlx::query_scalar("SELECT unnest(concluded_claim_ids) FROM analyses WHERE id = $1")
                .bind(id)
                .fetch_all(&pool)
                .await
                .expect("conclusions");
        claims.sort();
        assert_eq!(recorded, claims, "{text}");
    }
    assert_eq!(pair(&pool, "edges", link).await, grp(g), "re-met");
}

/// The `public` catalog by name: relations with their row-security flags,
/// functions (definition md5, owner, ACL), policies, triggers, constraints,
/// the table's columns, the entity-type tiers and the exemption registry.
async fn catalog(pool: &PgPool) -> std::collections::BTreeSet<String> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT 'rel ' || c.relname || ' ' || c.relkind::text || ' ' \
                || c.relrowsecurity::text || ' ' || c.relforcerowsecurity::text \
           FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'col ' || a.attrelid::regclass::text || '.' || a.attname || ' ' \
                || format_type(a.atttypid, a.atttypmod) || ' ' || a.attnotnull::text \
           FROM pg_attribute a \
          WHERE a.attrelid = 'public.analyses'::regclass \
            AND a.attnum > 0 AND NOT a.attisdropped \
         UNION ALL \
         SELECT 'fn ' || p.proname || '(' || pg_get_function_identity_arguments(p.oid) || ') ' \
                || CASE WHEN p.prokind IN ('f', 'p') THEN md5(pg_get_functiondef(p.oid)) \
                        ELSE md5(p.prosrc) END \
                || ' ' || p.proowner::regrole::text || ' ' \
                || COALESCE(p.proacl::text, '-') \
           FROM pg_proc p WHERE p.pronamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'pol ' || c.relname || '.' || pol.polname || ' ' || pol.polcmd::text || ' ' \
                || COALESCE(pg_get_expr(pol.polqual, pol.polrelid), '-') || ' ' \
                || COALESCE(pg_get_expr(pol.polwithcheck, pol.polrelid), '-') \
           FROM pg_policy pol JOIN pg_class c ON c.oid = pol.polrelid \
          WHERE c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'trg ' || c.relname || '.' || t.tgname || ' ' || pg_get_triggerdef(t.oid) \
           FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid \
          WHERE NOT t.tgisinternal AND c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'con ' || c.relname || '.' || k.conname || ' ' || pg_get_constraintdef(k.oid) \
           FROM pg_constraint k JOIN pg_class c ON c.oid = k.conrelid \
          WHERE c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'tier ' || type_name || ' ' || tenancy_tier FROM entity_types \
         UNION ALL \
         SELECT 'exempt ' || table_name || ' ' || md5(reason || residual || reviewed_by) \
           FROM tenancy_exempt",
    )
    .fetch_all(pool)
    .await
    .expect("catalog");
    rows.into_iter().collect()
}

async fn undo(pool: &PgPool) -> Result<(), sqlx::Error> {
    let sql = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/472-undo.sql"),
    )
    .expect("472-undo.sql");
    sqlx::raw_sql(&sql).execute(pool).await.map(|_| ())
}

/// `docs/runbooks/472-undo.sql` returns the catalog exactly to the one below
/// 472, a second run changes nothing, and it refuses (55000) an oracle a later
/// migration re-stated.
#[sqlx::test(migrations = false)]
async fn the_472_undo_returns_the_catalog_below_472(pool: PgPool) {
    migrate(&pool, &migrator_through(471)).await;
    let before = catalog(&pool).await;
    migrate(&pool, &migrator_through(472)).await;
    assert!(
        catalog(&pool)
            .await
            .difference(&before)
            .any(|e| e.starts_with("pol analyses.analyses_tenancy ")),
        "CALIBRATION: 472 adds the tenancy policy"
    );
    for run in ["first", "second"] {
        undo(&pool)
            .await
            .unwrap_or_else(|e| panic!("the {run} run of the undo applies: {e}"));
        assert_eq!(
            catalog(&pool)
                .await
                .symmetric_difference(&before)
                .collect::<Vec<_>>(),
            Vec::<&String>::new(),
            "after the {run} run"
        );
    }

    let def: String = sqlx::query_scalar(
        "SELECT pg_get_functiondef('public.epigraph_node_tenancy(uuid, text)'::regprocedure)",
    )
    .fetch_one(&pool)
    .await
    .expect("definition");
    sqlx::raw_sql(&def.replacen("BEGIN", "BEGIN\n    -- a later migration's arm", 1))
        .execute(&pool)
        .await
        .expect("re-state the oracle");
    let err = undo(&pool).await.expect_err("a re-stated oracle is kept");
    assert_eq!(code(err), "55000");
}
