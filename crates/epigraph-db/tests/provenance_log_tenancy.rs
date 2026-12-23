//! Migration 421 (backlog 95c3f4fc): `provenance_log` carries the tenancy of
//! the record each row is about, under FORCEd row security, measured AS the
//! application role under real stamps.
//!
//! A provenance row names a record (`record_type`, `record_id`), what was done
//! to it (`action`) and, for a patch, the patch itself (`patch_payload`). Before
//! 421 the table had no tenancy and no row security, so ANY application
//! session read every row: the corrected content of a patch to a group-private
//! claim, and the existence of the record.
//!
//! * A non-member, stamped or unstamped, reads no row about a group-private
//!   record; a member reads them; everyone reads the rows about public records.
//! * The pair is copied from the record per kind (`claim`, `evidence`,
//!   `trace`, `edge`, `frame`, `agent`, `analysis`), whatever the writer
//!   declared; an edge's row also carries the edge's co-owner, so a member of
//!   only one of a co-owned edge's two groups reads neither the edge nor its
//!   provenance.
//! * A row FOLLOWS its record: narrowing a claim hides the rows about it and
//!   about its evidence, edges and reasoning traces (which the claim's
//!   propagation re-stamps); narrowing a frame or scoping an agent hides
//!   theirs.
//! * Except that a patch row is not WIDENED (migration 457, backlog 4e88eb1c):
//!   publishing a record leaves its earlier patch rows with the group that wrote
//!   them, and a group the record moves to afterwards does not get them. It
//!   RETURNS when its record is back at exactly the pair it was written under,
//!   which 457 records in a table no application session reads.
//! * A row whose record does not exist is an ORPHAN: no application session
//!   reads it, and the backfill classifies existing rows the same way.
//! * A session records provenance only about a record it reads, and no
//!   application session edits or deletes a row; the maintenance role may
//!   re-stamp the tenancy columns and nothing else.
//!
//! # Verified to fail
//!
//! `a_non_member_reads_no_patch_to_a_group_private_record` and
//! `a_patch_follows_its_claim_when_the_claim_is_narrowed` name no column 421
//! adds, so they run on a pre-421 schema: with
//! `migrations/421_provenance_log_tenancy.sql` moved out of the directory both
//! fail on the stranger's first read (it reads the private patch).
//!
//! With 421's follow body in force (what `docs/runbooks/457-undo.sql`
//! restores) every `publish...` test and
//! `an_owner_change_of_a_public_claim_does_not_widen_a_kept_patch_row` fail on
//! a read of the pre-publish patch. Each arm of 457's condition has a test that
//! fails without it: (a) those; (b)
//! `publishing_one_end_of_a_co_owned_edge_keeps_its_patch_with_both_groups`;
//! (c) `a_group_the_claim_moves_to_later_does_not_get_the_kept_patches`.
//! Without the return, `sharing_one_end_of_an_edge_and_taking_it_back...`,
//! `sealing_and_unsealing_the_other_end...` and the end of
//! `publishing_a_claim_leaves...` fail on the read of the row that must be back.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use sqlx::PgPool;
use uuid::Uuid;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

/// An ACTIVE `oauth_clients` row: `provenance_log.submitted_by` and
/// `principal_id` both reference it.
async fn oauth_client(pool: &PgPool) -> Uuid {
    let client = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO oauth_clients (id, client_id, client_name, client_type, allowed_scopes, \
                                    granted_scopes, status, created_at, updated_at) \
         VALUES ($1, $2, '95c3f4fc-provenance-client', 'human', ARRAY['claims:write'], \
                 ARRAY['claims:write'], 'active', now(), now())",
    )
    .bind(client)
    .bind(client.to_string())
    .execute(pool)
    .await
    .expect("an oauth client");
    client
}

/// The provenance INSERT every writer issues (`ProvenanceRepository::append`),
/// naming no tenancy column, on `conn`.
const APPEND_SQL: &str = "INSERT INTO provenance_log \
       (record_type, record_id, action, submitted_by, principal_id, authorization_chain, \
        authorization_type, content_hash, provenance_sig, token_jti, scopes_used, patch_payload) \
     VALUES ($1, $2, $3, $4, $4, ARRAY['00000000-0000-0000-0000-000000000001'::uuid], \
             'auto_policy', '\\x00'::bytea, '\\x'::bytea, gen_random_uuid(), \
             ARRAY['claims:write'], jsonb_build_object('marker', $5::text))";

/// One provenance row about `(kind, record)` whose `patch_payload.marker` is
/// `marker`, written on the harness superuser.
async fn seeded_row(pool: &PgPool, client: Uuid, kind: &str, record: Uuid, marker: &str) {
    sqlx::query(APPEND_SQL)
        .bind(kind)
        .bind(record)
        .bind("patch")
        .bind(client)
        .bind(marker)
        .execute(pool)
        .await
        .unwrap_or_else(|e| panic!("seed provenance row {marker}: {e}"));
}

struct World {
    scoped: ScopedPool,
    /// An UNSTAMPED `epigraph_app` session: the raw application DSN.
    plain: PgPool,
    member: Viewer,
    stranger: Viewer,
    member_agent: Uuid,
    group: Uuid,
    client: Uuid,
    private_claim: Uuid,
    public_claim: Uuid,
}

async fn world(pool: &PgPool) -> World {
    let (m, g) = fixture::seed_agent_with_group(pool, "prov-member").await;
    let (s, _) = fixture::seed_agent_with_group(pool, "prov-stranger").await;
    let private_claim = fixture::seed_group_claim(pool, m, g, "prov private claim").await;
    let public_claim = fixture::seed_public_claim(pool, m, "prov public claim").await;
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    World {
        scoped,
        plain: fixture::downgraded_pool(pool, "epigraph_app").await,
        member: Viewer::resolve(pool, m).await.expect("member viewer"),
        stranger: Viewer::resolve(pool, s).await.expect("stranger viewer"),
        member_agent: m,
        group: g,
        client: oauth_client(pool).await,
        private_claim,
        public_claim,
    }
}

/// The markers of every provenance row `viewer`'s stamped session reads.
async fn markers_as(w: &World, viewer: &Viewer) -> Vec<String> {
    let mut read = w.scoped.read_as(viewer).await.expect("stamped read");
    let rows: Vec<String> =
        sqlx::query_scalar("SELECT patch_payload->>'marker' FROM provenance_log ORDER BY 1")
            .fetch_all(&mut *read)
            .await
            .expect("stamped read of provenance_log");
    read.commit().await.expect("close read");
    rows
}

/// The markers of every provenance row an UNSTAMPED application session reads.
async fn markers_unstamped(w: &World) -> Vec<String> {
    sqlx::query_scalar("SELECT patch_payload->>'marker' FROM provenance_log ORDER BY 1")
        .fetch_all(&w.plain)
        .await
        .expect("unstamped read of provenance_log")
}

fn strings(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_string()).collect()
}

/// `Err(SQLSTATE)` or `Ok(rows affected)` of `sql` on a transaction stamped
/// from `viewer`, rolled back. Binds `$1..$5` as [`APPEND_SQL`] does when
/// `append` is set, else `$1` only.
async fn outcome_as(w: &World, viewer: &Viewer, sql: &str, record: Uuid) -> Result<u64, String> {
    let mut tx = w.scoped.begin_as(viewer).await.expect("stamped tx");
    let q = if sql == APPEND_SQL {
        sqlx::query(sql)
            .bind("claim")
            .bind(record)
            .bind("patch")
            .bind(w.client)
            .bind("app-written")
    } else {
        sqlx::query(sql).bind(record)
    };
    let r = q.execute(&mut *tx).await;
    let out = match r {
        Ok(done) => Ok(done.rows_affected()),
        Err(sqlx::Error::Database(d)) => Err(d.code().map(|c| c.to_string()).unwrap_or_default()),
        Err(e) => panic!("unexpected error: {e}"),
    };
    drop(tx);
    out
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_non_member_reads_no_patch_to_a_group_private_record(pool: PgPool) {
    let w = world(&pool).await;
    seeded_row(&pool, w.client, "claim", w.private_claim, "private-patch").await;
    seeded_row(&pool, w.client, "claim", w.public_claim, "public-patch").await;

    assert_eq!(
        markers_as(&w, &w.stranger).await,
        strings(&["public-patch"]),
        "a stamped non-member read the patch to a group-private claim"
    );
    assert_eq!(
        markers_unstamped(&w).await,
        strings(&["public-patch"]),
        "an unstamped application session read the patch to a group-private claim"
    );
    assert_eq!(
        markers_as(&w, &w.member).await,
        strings(&["private-patch", "public-patch"]),
        "the owning group's member must still read its own claim's patch"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_patch_follows_its_claim_when_the_claim_is_narrowed(pool: PgPool) {
    let w = world(&pool).await;
    let evidence = fixture::seed_evidence(&pool, w.public_claim, "document").await;
    let other = fixture::seed_public_claim(&pool, w.member_agent, "prov other public").await;
    let edge = fixture::seed_edge(&pool, w.public_claim, other).await;
    let trace = fixture::seed_reasoning_trace(&pool, w.public_claim, "deductive").await;
    seeded_row(&pool, w.client, "claim", w.public_claim, "claim-patch").await;
    seeded_row(&pool, w.client, "evidence", evidence, "evidence-patch").await;
    seeded_row(&pool, w.client, "edge", edge, "edge-patch").await;
    seeded_row(&pool, w.client, "trace", trace, "trace-patch").await;
    let all = strings(&["claim-patch", "edge-patch", "evidence-patch", "trace-patch"]);
    assert_eq!(
        markers_as(&w, &w.stranger).await,
        all,
        "calibration: every row is about a public record"
    );

    sqlx::query("UPDATE claims SET visibility = 'group', owner_group_id = $2 WHERE id = $1")
        .bind(w.public_claim)
        .bind(w.group)
        .execute(&pool)
        .await
        .expect("narrow the claim");
    let trace_pair: (String, Uuid) = sqlx::query_as(
        "SELECT visibility::text, owner_group_id FROM reasoning_traces WHERE id = $1",
    )
    .bind(trace)
    .fetch_one(&pool)
    .await
    .expect("trace pair");
    assert_eq!(
        trace_pair,
        ("group".to_string(), w.group),
        "PREMISE: the claim's propagation narrows its reasoning trace"
    );

    assert_eq!(
        markers_as(&w, &w.stranger).await,
        Vec::<String>::new(),
        "after the claim narrowed, a non-member still read provenance about it, its \
         evidence, its edge or its reasoning trace"
    );
    assert_eq!(
        markers_as(&w, &w.member).await,
        all,
        "the narrowed claim's group must read every row the narrowing hid"
    );
}

/// No code path re-tenants a frame or an agent today; the `frames` and
/// `agents` follow arms are defensive, so a maintenance UPDATE stands in for
/// whatever re-tenant comes later. Each arm is proven on its own record.
#[sqlx::test(migrations = "../../migrations")]
async fn a_frames_row_follows_the_frame_when_it_is_narrowed(pool: PgPool) {
    let w = world(&pool).await;
    let frame: Uuid = sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses, visibility, owner_group_id) \
         VALUES ('prov-follow-frame-' || gen_random_uuid(), ARRAY['a','b'], 'public', $1) \
         RETURNING id",
    )
    .bind(fixture::world_group(&pool).await)
    .fetch_one(&pool)
    .await
    .expect("public frame");
    seeded_row(&pool, w.client, "frame", frame, "frame-patch").await;
    assert_eq!(
        markers_as(&w, &w.stranger).await,
        strings(&["frame-patch"]),
        "calibration: the frame starts public"
    );

    sqlx::query("UPDATE frames SET visibility = 'group', owner_group_id = $2 WHERE id = $1")
        .bind(frame)
        .bind(w.group)
        .execute(&pool)
        .await
        .expect("narrow the frame");

    assert_eq!(
        pair_of(&pool, "frame-patch").await,
        ("group".to_string(), w.group, None, "record".to_string()),
        "the row carries the frame's new pair"
    );
    assert!(
        markers_as(&w, &w.stranger).await.is_empty(),
        "the stranger still reads the narrowed frame's provenance"
    );
    assert_eq!(
        markers_as(&w, &w.member).await,
        strings(&["frame-patch"]),
        "the frame's new group reads its provenance"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_agents_row_follows_the_agent_when_it_is_scoped(pool: PgPool) {
    let w = world(&pool).await;
    // Only a name-derived author node may be scoped (405).
    let author: Uuid = sqlx::query_scalar(
        "INSERT INTO agents (public_key, display_name, key_kind) \
         VALUES (sha256(convert_to(gen_random_uuid()::text, 'UTF8')), \
                 'prov-follow-author', 'seed-derived') RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .expect("an unscoped author node");
    seeded_row(&pool, w.client, "agent", author, "agent-patch").await;
    assert_eq!(
        markers_as(&w, &w.stranger).await,
        strings(&["agent-patch"]),
        "calibration: an unscoped agent is public"
    );

    sqlx::query(
        "UPDATE agents SET scope_group_id = $2, \
                scoped_name_key = sha256(convert_to('prov-follow-author', 'UTF8')) \
          WHERE id = $1",
    )
    .bind(author)
    .bind(w.group)
    .execute(&pool)
    .await
    .expect("scope the agent to its group");

    assert_eq!(
        pair_of(&pool, "agent-patch").await,
        ("group".to_string(), w.group, None, "record".to_string()),
        "the row carries the agent's new scope"
    );
    assert!(
        markers_as(&w, &w.stranger).await.is_empty(),
        "the stranger still reads the scoped agent's provenance"
    );
}

/// `(visibility, owner_group_id, co_owner_group_id, tenancy_basis)` of the one
/// provenance row whose marker is `marker`, read on the harness superuser.
async fn pair_of(pool: &PgPool, marker: &str) -> (String, Uuid, Option<Uuid>, String) {
    sqlx::query_as(
        "SELECT visibility::text, owner_group_id, co_owner_group_id, tenancy_basis::text \
           FROM provenance_log WHERE patch_payload->>'marker' = $1",
    )
    .bind(marker)
    .fetch_one(pool)
    .await
    .unwrap_or_else(|e| panic!("read the pair of {marker}: {e}"))
}

#[sqlx::test(migrations = "../../migrations")]
async fn each_kind_takes_its_records_pair_whatever_the_writer_declared(pool: PgPool) {
    let w = world(&pool).await;
    let world_group = fixture::world_group(&pool).await;
    let evidence = fixture::seed_evidence(&pool, w.private_claim, "document").await;
    let trace = fixture::seed_reasoning_trace(&pool, w.private_claim, "deductive").await;
    let frame: Uuid = sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses, visibility, owner_group_id) \
         VALUES ('prov-frame-' || gen_random_uuid(), ARRAY['a','b'], 'group', $1) RETURNING id",
    )
    .bind(w.group)
    .fetch_one(&pool)
    .await
    .expect("group frame");
    let analysis: Uuid = sqlx::query_scalar(
        "INSERT INTO analyses (analysis_type, method_description, agent_id, concluded_claim_ids) \
         VALUES ('test', 'prov analysis', $1, ARRAY[$2]) RETURNING id",
    )
    .bind(w.member_agent)
    .bind(w.private_claim)
    .fetch_one(&pool)
    .await
    .expect("analysis");

    seeded_row(&pool, w.client, "evidence", evidence, "k-evidence").await;
    seeded_row(&pool, w.client, "trace", trace, "k-trace").await;
    seeded_row(&pool, w.client, "frame", frame, "k-frame").await;
    seeded_row(&pool, w.client, "agent", w.member_agent, "k-agent").await;
    seeded_row(&pool, w.client, "analysis", analysis, "k-analysis").await;
    // A writer that DECLARES a public pair for a private claim's row is
    // overridden by the stamp.
    sqlx::query(
        "INSERT INTO provenance_log \
           (record_type, record_id, action, submitted_by, principal_id, authorization_chain, \
            authorization_type, content_hash, provenance_sig, token_jti, scopes_used, \
            patch_payload, visibility, owner_group_id, tenancy_basis) \
         VALUES ('claim', $1, 'patch', $2, $2, ARRAY[$2], 'auto_policy', '\\x00', '\\x', \
                 gen_random_uuid(), ARRAY['x'], '{\"marker\":\"k-declared\"}', 'public', $3, \
                 'record')",
    )
    .bind(w.private_claim)
    .bind(w.client)
    .bind(world_group)
    .execute(&pool)
    .await
    .expect("declared row");

    let group = ("group".to_string(), w.group, None, "record".to_string());
    let public = (
        "public".to_string(),
        world_group,
        None,
        "record".to_string(),
    );
    assert_eq!(pair_of(&pool, "k-evidence").await, group, "evidence");
    assert_eq!(pair_of(&pool, "k-trace").await, group, "trace");
    assert_eq!(pair_of(&pool, "k-frame").await, group, "frame");
    assert_eq!(
        pair_of(&pool, "k-declared").await,
        group,
        "a declared pair must not stand"
    );
    assert_eq!(
        pair_of(&pool, "k-agent").await,
        public,
        "an unscoped agent is public"
    );
    assert_eq!(
        pair_of(&pool, "k-analysis").await,
        group,
        "an analysis carries its conclusion's pair (migration 462)"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_co_owned_edges_row_is_read_only_by_members_of_both_groups(pool: PgPool) {
    let w = world(&pool).await;
    let (other_agent, other_group) = fixture::seed_agent_with_group(&pool, "prov-other").await;
    let theirs = fixture::seed_group_claim(&pool, other_agent, other_group, "prov theirs").await;
    let edge = fixture::seed_edge(&pool, w.private_claim, theirs).await;
    let (e_vis, e_owner, e_co): (String, Uuid, Option<Uuid>) = sqlx::query_as(
        "SELECT visibility::text, owner_group_id, co_owner_group_id FROM edges WHERE id = $1",
    )
    .bind(edge)
    .fetch_one(&pool)
    .await
    .expect("edge pair");
    assert!(
        e_co.is_some(),
        "calibration: an edge across two groups is co-owned"
    );
    seeded_row(&pool, w.client, "edge", edge, "co-edge").await;
    assert_eq!(
        pair_of(&pool, "co-edge").await,
        (e_vis, e_owner, e_co, "record".to_string()),
        "the row carries the edge's pair AND its co-owner"
    );

    let other = Viewer::resolve(&pool, other_agent)
        .await
        .expect("other viewer");
    assert!(
        markers_as(&w, &w.member).await.is_empty(),
        "a member of only the owner group read a co-owned edge's provenance"
    );
    assert!(
        markers_as(&w, &other).await.is_empty(),
        "a member of only the co-owner group read a co-owned edge's provenance"
    );
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'reader')",
    )
    .bind(other_group)
    .bind(w.member_agent)
    .execute(&pool)
    .await
    .expect("member joins the other group");
    let both = Viewer::resolve(&pool, w.member_agent)
        .await
        .expect("both viewer");
    assert_eq!(
        markers_as(&w, &both).await,
        strings(&["co-edge"]),
        "a member of both groups must read the co-owned edge's provenance"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_orphan_row_is_read_by_no_application_session(pool: PgPool) {
    let w = world(&pool).await;
    seeded_row(&pool, w.client, "claim", Uuid::new_v4(), "orphan-claim").await;
    seeded_row(
        &pool,
        w.client,
        "no-such-kind",
        w.public_claim,
        "orphan-kind",
    )
    .await;
    for marker in ["orphan-claim", "orphan-kind"] {
        let (v, g, co, basis) = pair_of(&pool, marker).await;
        assert_eq!(
            (v.as_str(), basis.as_str(), co),
            ("group", "orphan", None),
            "{marker}: an orphan is classified, not public"
        );
        assert_eq!(
            g,
            Uuid::from_u128(0xdead),
            "{marker}: owned by the memberless seed group"
        );
    }
    assert!(
        markers_as(&w, &w.member).await.is_empty(),
        "a member read an orphan"
    );
    assert!(
        markers_unstamped(&w).await.is_empty(),
        "an unstamped session read an orphan"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_session_records_provenance_only_about_a_record_it_reads(pool: PgPool) {
    let w = world(&pool).await;
    assert_eq!(
        outcome_as(&w, &w.member, APPEND_SQL, w.private_claim).await,
        Ok(1),
        "the owning group's member must record provenance about its claim"
    );
    assert_eq!(
        outcome_as(&w, &w.stranger, APPEND_SQL, w.public_claim).await,
        Ok(1),
        "any reader of a public claim records provenance about it"
    );
    assert_eq!(
        outcome_as(&w, &w.stranger, APPEND_SQL, w.private_claim).await,
        Err("42501".to_string()),
        "a non-member recorded provenance about a group-private claim"
    );
    assert_eq!(
        outcome_as(&w, &w.stranger, APPEND_SQL, Uuid::new_v4()).await,
        Err("42501".to_string()),
        "a missing record must be refused exactly as a private one (no existence oracle)"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_ledger_stays_append_only_but_maintenance_may_restamp_tenancy(pool: PgPool) {
    let w = world(&pool).await;
    seeded_row(&pool, w.client, "claim", w.private_claim, "ledger").await;
    for sql in [
        "UPDATE provenance_log SET action = 'forged' WHERE record_id = $1",
        "UPDATE provenance_log SET visibility = 'public', owner_group_id = \
           '00000000-0000-0000-0000-000000000000' WHERE record_id = $1",
        "DELETE FROM provenance_log WHERE record_id = $1",
    ] {
        let r = outcome_as(&w, &w.member, sql, w.private_claim).await;
        assert!(
            r.is_err() || r == Ok(0),
            "the application role changed a row: {sql} -> {r:?}"
        );
    }
    let still: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM provenance_log WHERE record_id = $1 AND action = 'patch' \
            AND visibility = 'group'",
    )
    .bind(w.private_claim)
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(still, 1, "the row must be unchanged");

    // Maintenance (here the harness superuser) re-stamps the tenancy columns,
    // but never a ledger column, and never deletes.
    let forged = sqlx::query("UPDATE provenance_log SET action = 'forged' WHERE record_id = $1")
        .bind(w.private_claim)
        .execute(&pool)
        .await;
    assert!(forged.is_err(), "a ledger column changed under maintenance");
    let deleted = sqlx::query("DELETE FROM provenance_log WHERE record_id = $1")
        .bind(w.private_claim)
        .execute(&pool)
        .await;
    assert!(
        deleted.is_err(),
        "a ledger row was deleted under maintenance"
    );
    sqlx::query(
        "UPDATE provenance_log SET visibility = 'public', \
           owner_group_id = '00000000-0000-0000-0000-000000000000' WHERE record_id = $1",
    )
    .bind(w.private_claim)
    .execute(&pool)
    .await
    .expect("maintenance re-stamps the tenancy columns");
}

/// The migrations up to and including `version`.
fn migrator_through(migrator: &sqlx::migrate::Migrator, version: i64) -> sqlx::migrate::Migrator {
    sqlx::migrate::Migrator {
        migrations: std::borrow::Cow::Owned(
            migrator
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

#[sqlx::test(migrations = false)]
async fn the_backfill_copies_each_kinds_pair_and_classifies_orphans(pool: PgPool) {
    let all = &MIGRATOR;
    let mut conn = pool.acquire().await.expect("acquire");
    migrator_through(all, 420)
        .run(&mut *conn)
        .await
        .expect("migrate to 420");
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
    drop(conn);

    let (m, g) = fixture::seed_agent_with_group(&pool, "prov-bf").await;
    let private_claim = fixture::seed_group_claim(&pool, m, g, "bf private").await;
    let public_claim = fixture::seed_public_claim(&pool, m, "bf public").await;
    let evidence = fixture::seed_evidence(&pool, private_claim, "document").await;
    let edge = fixture::seed_edge(&pool, private_claim, public_claim).await;
    let client = oauth_client(&pool).await;
    for (kind, id, marker) in [
        ("claim", private_claim, "bf-private"),
        ("claim", public_claim, "bf-public"),
        ("evidence", evidence, "bf-evidence"),
        ("edge", edge, "bf-edge"),
        ("agent", m, "bf-agent"),
        ("claim", Uuid::new_v4(), "bf-orphan"),
        ("retired-kind", private_claim, "bf-unknown"),
    ] {
        seeded_row(&pool, client, kind, id, marker).await;
    }

    let mut conn = pool.acquire().await.expect("acquire");
    all.run(&mut *conn).await.expect("migrate 420 -> head");
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
    drop(conn);

    let world_group = Uuid::from_u128(0);
    let seed = Uuid::from_u128(0xdead);
    let rec = |v: &str, g: Uuid| (v.to_string(), g, None, "record".to_string());
    let orphan = ("group".to_string(), seed, None, "orphan".to_string());
    assert_eq!(pair_of(&pool, "bf-private").await, rec("group", g));
    assert_eq!(
        pair_of(&pool, "bf-public").await,
        rec("public", world_group)
    );
    assert_eq!(pair_of(&pool, "bf-evidence").await, rec("group", g));
    assert_eq!(pair_of(&pool, "bf-edge").await, rec("group", g));
    assert_eq!(pair_of(&pool, "bf-agent").await, rec("public", world_group));
    assert_eq!(
        pair_of(&pool, "bf-orphan").await,
        orphan,
        "a missing record"
    );
    assert_eq!(
        pair_of(&pool, "bf-unknown").await,
        orphan,
        "an unknown kind"
    );
}

/// The `public` catalog by name, as `agents_tenancy_405.rs` reads it, with
/// `provenance_log`'s columns: relations, functions (whole definition, owner
/// and ACL), policies (with their expressions), triggers (with their
/// definitions), constraints, and the table's row-security flags.
async fn catalog(pool: &PgPool) -> std::collections::BTreeSet<String> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT 'rel ' || c.relname || ' ' || c.relkind::text || ' ' \
                || c.relrowsecurity::text || ' ' || c.relforcerowsecurity::text \
           FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'col provenance_log.' || a.attname || ' ' \
                || format_type(a.atttypid, a.atttypmod) || ' ' || a.attnotnull::text \
           FROM pg_attribute a \
          WHERE a.attrelid = 'public.provenance_log'::regclass AND a.attnum > 0 \
            AND NOT a.attisdropped \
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
          WHERE c.relnamespace = 'public'::regnamespace",
    )
    .fetch_all(pool)
    .await
    .expect("catalog");
    rows.into_iter().collect()
}

/// `docs/runbooks/421-undo.sql` returns the catalog exactly to the one below
/// 421 (001's `provenance_log_immutable` restored verbatim), and a second run
/// changes nothing.
#[sqlx::test(migrations = false)]
async fn the_421_undo_returns_the_catalog_below_421(pool: PgPool) {
    let all = &MIGRATOR;
    let mut conn = pool.acquire().await.expect("acquire");
    migrator_through(all, 420)
        .run(&mut *conn)
        .await
        .expect("migrate to 420");
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
    drop(conn);
    let before = catalog(&pool).await;

    let mut conn = pool.acquire().await.expect("acquire");
    migrator_through(all, 421)
        .run(&mut *conn)
        .await
        .expect("migrate 420 -> 421");
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
    drop(conn);
    let through = catalog(&pool).await;
    assert!(
        through
            .difference(&before)
            .any(|e| e.starts_with("pol provenance_log.provenance_log_read ")),
        "CALIBRATION: 421 adds the read policy"
    );

    let undo = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/421-undo.sql"),
    )
    .expect("421-undo.sql");
    for run in ["first", "second"] {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the {run} run of the undo applies: {e}"));
        let after = catalog(&pool).await;
        assert_eq!(
            after.symmetric_difference(&before).collect::<Vec<_>>(),
            Vec::<&String>::new(),
            "after the {run} run the catalog is exactly the one below 421"
        );
    }
}

/// A record 074 left PUBLIC and owned by the seed group (its legacy arm, as
/// `tenancy_migration_shape.rs`'s control inserts) is a record like any other:
/// its rows take (`public`, seed) with basis `record`, at the backfill and at
/// INSERT. Only a GROUP-visible row may not be seed-owned unless it is an
/// orphan.
#[sqlx::test(migrations = false)]
async fn a_public_seed_owned_records_rows_keep_their_pair(pool: PgPool) {
    let all = &MIGRATOR;
    let mut conn = pool.acquire().await.expect("acquire");
    migrator_through(all, 420)
        .run(&mut *conn)
        .await
        .expect("migrate to 420");
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
    drop(conn);

    let seed = Uuid::from_u128(0xdead);
    let frame: Uuid = sqlx::query_scalar(
        "INSERT INTO frames (name, description, hypotheses, visibility, owner_group_id) \
         VALUES ('95c3f4fc-seed-owns-public', 'x', ARRAY['h1','h2'], 'public', $1) \
         RETURNING id",
    )
    .bind(seed)
    .fetch_one(&pool)
    .await
    .expect("a PUBLIC frame owned by seed, as 074 leaves legacy rows");
    let client = oauth_client(&pool).await;
    seeded_row(&pool, client, "frame", frame, "seed-public-before").await;

    let mut conn = pool.acquire().await.expect("acquire");
    all.run(&mut *conn)
        .await
        .expect("421's backfill admits a public seed-owned record's row");
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
    drop(conn);

    seeded_row(&pool, client, "frame", frame, "seed-public-after").await;
    let want = ("public".to_string(), seed, None, "record".to_string());
    assert_eq!(pair_of(&pool, "seed-public-before").await, want, "backfill");
    assert_eq!(pair_of(&pool, "seed-public-after").await, want, "stamp");
}

/// An UPDATE that moves only an edge's ENDPOINT re-stamps the edge's pair in
/// `edges_tenancy` (a BEFORE trigger), naming no tenancy column. The edge's
/// provenance follows it: a follow arm keyed on `UPDATE OF <the pair>` would
/// not fire, and the stranger would keep reading the row.
#[sqlx::test(migrations = "../../migrations")]
async fn an_edges_row_follows_the_edge_when_an_endpoint_moves(pool: PgPool) {
    let w = world(&pool).await;
    let other = fixture::seed_public_claim(&pool, w.member_agent, "prov re-point public").await;
    let edge = fixture::seed_edge(&pool, w.public_claim, other).await;
    seeded_row(&pool, w.client, "edge", edge, "repointed-edge").await;
    assert_eq!(
        markers_as(&w, &w.stranger).await,
        strings(&["repointed-edge"]),
        "calibration: the edge starts public"
    );

    sqlx::query("UPDATE edges SET target_id = $2 WHERE id = $1")
        .bind(edge)
        .bind(w.private_claim)
        .execute(&pool)
        .await
        .expect("re-point the edge at the group-private claim");
    let edge_pair: (String, Uuid) =
        sqlx::query_as("SELECT visibility::text, owner_group_id FROM edges WHERE id = $1")
            .bind(edge)
            .fetch_one(&pool)
            .await
            .expect("edge pair");
    assert_eq!(
        edge_pair,
        ("group".to_string(), w.group),
        "PREMISE: edges_tenancy narrows the edge to its private endpoint's group"
    );

    let (v, g, _, _) = pair_of(&pool, "repointed-edge").await;
    assert_eq!((v, g), edge_pair, "the row carries the edge's new pair");
    assert!(
        markers_as(&w, &w.stranger).await.is_empty(),
        "the stranger no longer reads the re-pointed edge's provenance"
    );
}

/// A live PATCH holds a `claims` row lock and then records provenance on the
/// same transaction (`patch_claim`, step 11). 421 must take its locks in that
/// order (records, then the ledger), so the patch's ledger INSERT goes through
/// while the migration waits, and both then finish. In the file's own order
/// (the ledger at section 1, `claims` at section 5) the two wait on each
/// other and one is aborted as a deadlock.
#[sqlx::test(migrations = false)]
async fn a_live_patch_and_the_migration_do_not_deadlock(pool: PgPool) {
    let all = &MIGRATOR;
    let mut conn = pool.acquire().await.expect("acquire");
    migrator_through(all, 420)
        .run(&mut *conn)
        .await
        .expect("migrate to 420");
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
    drop(conn);

    let (m, _) = fixture::seed_agent_with_group(&pool, "prov-lock").await;
    let claim = fixture::seed_public_claim(&pool, m, "prov lock-order claim").await;
    let client = oauth_client(&pool).await;

    // The patch: the claims row first.
    let mut patch = pool.begin().await.expect("patch tx");
    sqlx::query("UPDATE claims SET updated_at = updated_at WHERE id = $1")
        .bind(claim)
        .execute(&mut *patch)
        .await
        .expect("the patch locks its claim");

    // Once the migration waits on that lock, the patch records its provenance
    // and commits.
    let patching = {
        let pool = pool.clone();
        tokio::spawn(async move {
            let mut waiting = false;
            for _ in 0..500 {
                let n: i64 = sqlx::query_scalar(
                    "SELECT count(*) FROM pg_stat_activity \
                      WHERE wait_event_type = 'Lock' AND datname = current_database()",
                )
                .fetch_one(&pool)
                .await
                .expect("pg_stat_activity");
                if n > 0 {
                    waiting = true;
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            assert!(waiting, "PREMISE: the migration waits on the patch's lock");
            sqlx::query(APPEND_SQL)
                .bind("claim")
                .bind(claim)
                .bind("patch")
                .bind(client)
                .bind("lock-order-patch")
                .execute(&mut *patch)
                .await
                .map_err(|e| e.to_string())?;
            patch.commit().await.map_err(|e| e.to_string())
        })
    };

    let mut conn = pool.acquire().await.expect("acquire");
    let migrated = MIGRATOR.run(&mut *conn).await.map_err(|e| e.to_string());
    drop(conn);
    let patched = patching.await.expect("join the patch");
    assert_eq!(
        patched,
        Ok(()),
        "the patch's provenance INSERT must not deadlock with migration 421"
    );
    assert_eq!(migrated, Ok(()), "421 applies once the patch has committed");
    assert_eq!(
        pair_of(&pool, "lock-order-patch").await,
        (
            "public".to_string(),
            fixture::world_group(&pool).await,
            None,
            "record".to_string()
        ),
        "the backfill stamps the patch's row"
    );
}

/// One row about `(kind, record)` written as `ProvenanceRepository::append` writes it, with
/// `action` and no payload; its id.
async fn payload_free_row(
    pool: &PgPool,
    client: Uuid,
    kind: &str,
    record: Uuid,
    action: &str,
) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO provenance_log \
           (record_type, record_id, action, submitted_by, principal_id, authorization_chain, \
            authorization_type, content_hash, provenance_sig, token_jti, scopes_used) \
         VALUES ($4, $1, $2, $3, $3, ARRAY[$3], 'auto_policy', '\\x00', '\\x', \
                 gen_random_uuid(), ARRAY['claims:write']) RETURNING id",
    )
    .bind(record)
    .bind(action)
    .bind(client)
    .bind(kind)
    .fetch_one(pool)
    .await
    .expect("a payload-free row")
}

/// `action`, plus the marker when there is a payload, of every row about
/// `record` that `viewer`'s stamped application session reads.
async fn history_as(w: &World, viewer: &Viewer, record: Uuid) -> Vec<String> {
    let mut read = w.scoped.read_as(viewer).await.expect("stamped read");
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT action || COALESCE(':' || (patch_payload->>'marker'), '') \
           FROM provenance_log WHERE record_id = $1 ORDER BY 1",
    )
    .bind(record)
    .fetch_all(&mut *read)
    .await
    .expect("stamped read of a claim's history");
    read.commit().await.expect("close read");
    rows
}

/// The shipped publish act, as the application role stamped from `viewer`.
async fn publish(w: &World, viewer: &Viewer, claim: Uuid) {
    let mut tx = w.scoped.begin_as(viewer).await.expect("stamped tx");
    let outcome: String = sqlx::query_scalar(
        "SELECT outcome FROM public.epigraph_publicize_claims(ARRAY[$1]::uuid[], 'publish it')",
    )
    .bind(claim)
    .fetch_one(&mut *tx)
    .await
    .expect("publish");
    tx.commit().await.expect("commit the publish");
    assert_eq!(outcome, "publicized", "PREMISE: the act widened the claim");
}

/// A world whose group claim is owned by a person who may publish it, that
/// person's viewer, and the claim.
async fn publishable(pool: &PgPool) -> (World, Viewer, Uuid, Uuid) {
    let w = world(pool).await;
    let (person, home) = fixture::seed_human_operator(pool, "prov-publisher").await;
    let claim = fixture::seed_group_claim(pool, person, home, "prov publishable claim").await;
    let viewer = Viewer::resolve(pool, person)
        .await
        .expect("publisher viewer");
    (w, viewer, home, claim)
}

/// Migration 457 (backlog 4e88eb1c). Publishing publishes what the claim says
/// now: a stranger reads the claim's payload-free rows and any LATER patch, and
/// no row whose payload was written while the claim was the group's, whatever
/// its action. A member reads all of them, and narrowing hides all of them.
#[sqlx::test(migrations = "../../migrations")]
async fn publishing_a_claim_leaves_its_earlier_patch_rows_with_the_group(pool: PgPool) {
    let (w, member, home, claim) = publishable(&pool).await;
    payload_free_row(&pool, w.client, "claim", claim, "create").await;
    seeded_row(&pool, w.client, "claim", claim, "before-publish").await;
    // The other claim row the API writes with a payload (a free-text reason).
    sqlx::query(APPEND_SQL)
        .bind("claim")
        .bind(claim)
        .bind("mark_duplicate")
        .bind(w.client)
        .bind("dup-reason")
        .execute(&pool)
        .await
        .expect("a mark_duplicate row");
    assert!(
        history_as(&w, &w.stranger, claim).await.is_empty(),
        "calibration: the claim starts private"
    );

    publish(&w, &member, claim).await;
    seeded_row(&pool, w.client, "claim", claim, "after-publish").await;

    let public_history = strings(&["create", "patch:after-publish"]);
    assert_eq!(
        history_as(&w, &w.stranger, claim).await,
        public_history,
        "a stranger reads the payload-free rows and the later patch, and no earlier payload"
    );
    let unstamped: Vec<String> = sqlx::query_scalar(
        "SELECT patch_payload->>'marker' FROM provenance_log WHERE patch_payload IS NOT NULL",
    )
    .fetch_all(&w.plain)
    .await
    .expect("unstamped read of provenance_log");
    assert_eq!(
        unstamped,
        strings(&["after-publish"]),
        "an unstamped application session read a payload from before the publish"
    );
    let all = strings(&[
        "create",
        "mark_duplicate:dup-reason",
        "patch:after-publish",
        "patch:before-publish",
    ]);
    assert_eq!(
        history_as(&w, &member, claim).await,
        all,
        "the group that wrote the patches still reads them"
    );
    assert_eq!(
        pair_of(&pool, "before-publish").await,
        ("group".to_string(), home, None, "record".to_string()),
        "the row keeps the pair it was written with"
    );

    // Narrowed back to its own group, every row is hidden and none is lost.
    retenant(&pool, claim, "group", home).await;
    assert!(
        history_as(&w, &w.stranger, claim).await.is_empty(),
        "narrowing hides every row"
    );
    assert_eq!(
        history_as(&w, &member, claim).await,
        all,
        "the group reads every row of the claim it narrowed"
    );

    // Widened again to the pair it had, the row written while it was public is
    // public again; the ones written under the group are not.
    retenant(&pool, claim, "public", home).await;
    assert_eq!(
        history_as(&w, &w.stranger, claim).await,
        public_history,
        "a second widening publishes exactly the rows written while public"
    );
}

/// A maintenance re-tenant of `claim` to `(visibility, owner)`.
async fn retenant(pool: &PgPool, claim: Uuid, visibility: &str, owner: Uuid) {
    let mut tx = pool.begin().await.expect("tx");
    sqlx::query("SELECT set_config('epigraph.allow_declassify', 'yes', true)")
        .execute(&mut *tx)
        .await
        .expect("arm the widening");
    sqlx::query("UPDATE claims SET visibility = $2, owner_group_id = $3 WHERE id = $1")
        .bind(claim)
        .bind(visibility)
        .bind(owner)
        .execute(&mut *tx)
        .await
        .expect("re-tenant the claim");
    tx.commit().await.expect("commit");
}

/// Group A, public, then group B, then group C: B and C read what was public
/// when they got the claim, never A's private-era patches, which A keeps
/// reading. The second hop matters: by then the claim's previous tenancy is a
/// group's again, so a rule that only looked for "was public" would hand them
/// to C.
#[sqlx::test(migrations = "../../migrations")]
async fn a_group_the_claim_moves_to_later_does_not_get_the_kept_patches(pool: PgPool) {
    let (w, member, home, claim) = publishable(&pool).await;
    let (c_agent, c_group) = fixture::seed_agent_with_group(&pool, "prov-third").await;
    let third = Viewer::resolve(&pool, c_agent).await.expect("third viewer");
    payload_free_row(&pool, w.client, "claim", claim, "create").await;
    seeded_row(&pool, w.client, "claim", claim, "before-publish").await;
    publish(&w, &member, claim).await;
    seeded_row(&pool, w.client, "claim", claim, "while-public").await;

    let inherited = strings(&["create", "patch:while-public"]);
    for (to, reader, hop) in [(w.group, &w.member, "first"), (c_group, &third, "second")] {
        retenant(&pool, claim, "group", to).await;
        assert_eq!(
            history_as(&w, reader, claim).await,
            inherited,
            "the {hop} group after the publish read the earlier group's patch"
        );
        assert_eq!(
            history_as(&w, &member, claim).await,
            strings(&["patch:before-publish"]),
            "the group that wrote the patch still reads it, and nothing newer"
        );
    }
    assert_eq!(pair_of(&pool, "before-publish").await.1, home);
}

/// A claim that moves between groups WITHOUT being published takes every row
/// along, payload or not, as 421 does: the new group has the claim's history.
#[sqlx::test(migrations = "../../migrations")]
async fn a_move_between_groups_still_takes_the_patches_along(pool: PgPool) {
    let (w, member, _, claim) = publishable(&pool).await;
    seeded_row(&pool, w.client, "claim", claim, "moved-patch").await;
    retenant(&pool, claim, "group", w.group).await;
    assert_eq!(
        history_as(&w, &w.member, claim).await,
        strings(&["patch:moved-patch"])
    );
    assert!(history_as(&w, &member, claim).await.is_empty());
}

/// 457's condition reads where the claim now is, not where it was: an owner
/// change of a claim that is ALREADY public fires the follow arm too, and must
/// not widen the row the publish kept.
#[sqlx::test(migrations = "../../migrations")]
async fn an_owner_change_of_a_public_claim_does_not_widen_a_kept_patch_row(pool: PgPool) {
    let (w, member, home, claim) = publishable(&pool).await;
    let create = payload_free_row(&pool, w.client, "claim", claim, "create").await;
    seeded_row(&pool, w.client, "claim", claim, "before-publish").await;
    publish(&w, &member, claim).await;

    sqlx::query("UPDATE claims SET owner_group_id = $2 WHERE id = $1")
        .bind(claim)
        .bind(w.group)
        .execute(&pool)
        .await
        .expect("a maintenance re-own of the public claim");

    let moved: (String, Uuid) =
        sqlx::query_as("SELECT visibility::text, owner_group_id FROM provenance_log WHERE id = $1")
            .bind(create)
            .fetch_one(&pool)
            .await
            .expect("create row");
    assert_eq!(
        moved,
        ("public".to_string(), w.group),
        "CALIBRATION: the follow arm ran and moved the public row"
    );
    assert_eq!(
        history_as(&w, &w.stranger, claim).await,
        strings(&["create"]),
        "the re-own published the kept patch"
    );
    assert_eq!(
        pair_of(&pool, "before-publish").await.1,
        home,
        "the kept row stays with the group that wrote it"
    );
}

/// Publishing a claim publishes its edges to public claims. An edge's patch
/// rows carry a payload too, and stay with the group; the edge's and the
/// evidence's payload-free rows are published with them.
#[sqlx::test(migrations = "../../migrations")]
async fn publishing_an_edge_leaves_its_earlier_patch_rows_with_the_group(pool: PgPool) {
    let (w, member, home, claim) = publishable(&pool).await;
    let evidence = fixture::seed_evidence(&pool, claim, "document").await;
    let other = fixture::seed_public_claim(&pool, w.member_agent, "prov other end").await;
    let edge = fixture::seed_edge(&pool, claim, other).await;
    payload_free_row(&pool, w.client, "evidence", evidence, "create").await;
    payload_free_row(&pool, w.client, "edge", edge, "create").await;
    seeded_row(&pool, w.client, "edge", edge, "edge-before").await;
    assert!(
        history_as(&w, &w.stranger, edge).await.is_empty(),
        "calibration: the edge starts private"
    );

    publish(&w, &member, claim).await;
    seeded_row(&pool, w.client, "edge", edge, "edge-after").await;

    assert_eq!(
        history_as(&w, &w.stranger, evidence).await,
        strings(&["create"])
    );
    assert_eq!(
        history_as(&w, &w.stranger, edge).await,
        strings(&["create", "patch:edge-after"]),
        "a stranger reads the published edge's rows, and no earlier payload"
    );
    assert_eq!(
        history_as(&w, &member, edge).await,
        strings(&["create", "patch:edge-after", "patch:edge-before"]),
        "the group that wrote the patch still reads it"
    );
    assert_eq!(
        pair_of(&pool, "edge-before").await,
        ("group".to_string(), home, None, "record".to_string())
    );
}

/// An edge between two groups' claims is read by members of BOTH. When one end
/// is published the edge becomes the other group's alone, which is wider: a
/// member of only that group reads the edge and its payload-free rows, and not
/// the patch written while both were needed. A member of both still reads it.
#[sqlx::test(migrations = "../../migrations")]
async fn publishing_one_end_of_a_co_owned_edge_keeps_its_patch_with_both_groups(pool: PgPool) {
    let (w, member, home, claim) = publishable(&pool).await;
    let edge = fixture::seed_edge(&pool, claim, w.private_claim).await;
    payload_free_row(&pool, w.client, "edge", edge, "create").await;
    seeded_row(&pool, w.client, "edge", edge, "co-owned-patch").await;
    let (_, owner, co, _) = pair_of(&pool, "co-owned-patch").await;
    assert_eq!(
        std::collections::BTreeSet::from([Some(owner), co]),
        std::collections::BTreeSet::from([Some(home), Some(w.group)]),
        "calibration: the edge is co-owned"
    );
    assert!(history_as(&w, &w.member, edge).await.is_empty());

    publish(&w, &member, claim).await;
    assert_eq!(
        history_as(&w, &w.member, edge).await,
        strings(&["create"]),
        "a member of one group reads the edge's history without the co-owned patch"
    );
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'reader')",
    )
    .bind(home)
    .bind(w.member_agent)
    .execute(&pool)
    .await
    .expect("the member joins the publisher's group");
    let both = Viewer::resolve(&pool, w.member_agent)
        .await
        .expect("both viewer");
    assert_eq!(
        history_as(&w, &both, edge).await,
        strings(&["create", "patch:co-owned-patch"]),
        "a member of both groups still reads it"
    );
}

/// Another agent that reads `group` and nothing else of `w`'s.
async fn reader_of(pool: &PgPool, group: Uuid, label: &str) -> Viewer {
    let (agent, _) = fixture::seed_agent_with_group(pool, label).await;
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'reader')",
    )
    .bind(group)
    .bind(agent)
    .execute(pool)
    .await
    .expect("seed a reader");
    Viewer::resolve(pool, agent).await.expect("reader viewer")
}

/// Run one of the visibility definers on the application role, stamped as
/// `viewer`, and require `outcome` for every claim.
async fn act(w: &World, viewer: &Viewer, sql: &str, claims: &[Uuid], arg: &str, outcome: &str) {
    let mut tx = w.scoped.begin_as(viewer).await.expect("act tx");
    let got: Vec<String> = sqlx::query_scalar(sql)
        .bind(claims)
        .bind(arg)
        .fetch_all(&mut *tx)
        .await
        .unwrap_or_else(|e| panic!("{sql}: {e}"));
    tx.commit().await.expect("commit the act");
    assert_eq!(got, vec![outcome.to_string(); claims.len()], "{sql}");
}

const SHARE_SQL: &str =
    "SELECT outcome FROM public.epigraph_share_claims_with_team($1, $2::uuid, 'share')";
const NARROW_SQL: &str = "SELECT outcome FROM public.epigraph_narrow_claims($1, $2, 'take back')";

/// Two claims of one person's own group with an edge between them, a team that
/// person writes, and one reader of each group alone.
struct Linked {
    w: World,
    person: Viewer,
    home: Uuid,
    team: Uuid,
    home_reader: Viewer,
    team_reader: Viewer,
    ends: [Uuid; 2],
    edge: Uuid,
}

async fn linked(pool: &PgPool) -> Linked {
    let w = world(pool).await;
    let (person, home) = fixture::seed_human_operator(pool, "prov-sharer").await;
    let name = format!("prov team {}", Uuid::new_v4());
    let team = fixture::verb_team_group(pool, &name, person).await;
    // A verb-made team's member counts only while its human is an operator.
    let (teammate, _) = fixture::seed_human_operator(pool, "prov-team-reader").await;
    fixture::verb_team_group_add(pool, team, teammate, "reader").await;
    let ends = [
        fixture::seed_group_claim(pool, person, home, "prov end one").await,
        fixture::seed_group_claim(pool, person, home, "prov end two").await,
    ];
    let edge = fixture::seed_edge(pool, ends[0], ends[1]).await;
    payload_free_row(pool, w.client, "edge", edge, "create").await;
    seeded_row(pool, w.client, "edge", edge, "before").await;
    let home_reader = reader_of(pool, home, "prov-home-reader").await;
    // 455 refuses a share while a home reader would lose the claim: the
    // membership ends, the resolved viewer keeps the group.
    sqlx::query(
        "UPDATE group_memberships SET revoked_at = now() WHERE group_id = $1 AND role = 'reader'",
    )
    .bind(home)
    .execute(pool)
    .await
    .expect("end the reader's membership");
    Linked {
        person: Viewer::resolve(pool, person).await.expect("person viewer"),
        home_reader,
        team_reader: Viewer::resolve(pool, teammate).await.expect("teammate"),
        w,
        home,
        team,
        ends,
        edge,
    }
}

/// Migration 457: one end of an edge is shared with a team and taken back. In
/// between, the edge and its rows are for members of both groups; afterwards a
/// reader of the home group alone reads the patch it could read before, and the
/// patch written in between stays with members of both.
#[sqlx::test(migrations = "../../migrations")]
async fn sharing_one_end_of_an_edge_and_taking_it_back_returns_its_patch(pool: PgPool) {
    for end in [0, 1] {
        let l = linked(&pool).await;
        let own = strings(&["create", "patch:before"]);
        assert_eq!(history_as(&l.w, &l.home_reader, l.edge).await, own);

        let team = l.team.to_string();
        act(
            &l.w,
            &l.person,
            SHARE_SQL,
            &l.ends[end..=end],
            &team,
            "shared",
        )
        .await;
        seeded_row(&pool, l.w.client, "edge", l.edge, "during").await;
        let all = strings(&["create", "patch:before", "patch:during"]);
        assert_eq!(history_as(&l.w, &l.person, l.edge).await, all);
        for one in [&l.home_reader, &l.team_reader] {
            assert!(
                history_as(&l.w, one, l.edge).await.is_empty(),
                "calibration: end {end}: the edge is co-owned"
            );
        }

        act(
            &l.w,
            &l.person,
            NARROW_SQL,
            &l.ends[end..=end],
            "private",
            "narrowed",
        )
        .await;
        assert_eq!(
            history_as(&l.w, &l.home_reader, l.edge).await,
            own,
            "end {end}: the group reads the patch it wrote, not the one both groups wrote"
        );
        assert!(history_as(&l.w, &l.team_reader, l.edge).await.is_empty());
        assert_eq!(history_as(&l.w, &l.person, l.edge).await, all);
    }
}

/// Both ends of an edge moved in ONE act take the edge's rows along; moved in
/// two, the edge is co-owned in between and its patch stays with members of
/// both. Taken back in two acts, it is the home group's again either way.
#[sqlx::test(migrations = "../../migrations")]
async fn moving_both_ends_together_or_one_at_a_time(pool: PgPool) {
    for together in [true, false] {
        let l = linked(&pool).await;
        let team = l.team.to_string();
        let steps: Vec<&[Uuid]> = if together {
            vec![&l.ends[..]]
        } else {
            vec![&l.ends[..1], &l.ends[1..]]
        };
        for step in steps {
            act(&l.w, &l.person, SHARE_SQL, step, &team, "shared").await;
        }
        assert_eq!(
            history_as(&l.w, &l.team_reader, l.edge).await,
            if together {
                strings(&["create", "patch:before"])
            } else {
                strings(&["create"])
            },
            "together = {together}"
        );
        for end in 0..2 {
            act(
                &l.w,
                &l.person,
                NARROW_SQL,
                &l.ends[end..=end],
                "private",
                "narrowed",
            )
            .await;
        }
        assert_eq!(
            history_as(&l.w, &l.home_reader, l.edge).await,
            strings(&["create", "patch:before"]),
            "together = {together}: the edge is the home group's again"
        );
        assert!(history_as(&l.w, &l.team_reader, l.edge).await.is_empty());
    }
}

/// The public end of a group's edge is restricted into a team and SEALED, then
/// unsealed and restored, each through the privatization repository's own
/// statements. The edge passes through co-ownership and its patch returns.
#[sqlx::test(migrations = "../../migrations")]
async fn sealing_and_unsealing_the_other_end_of_an_edge_returns_its_patch(pool: PgPool) {
    use epigraph_db::repos::privatization::{
        PrivatizationRepository as Repo, SealCommitItem, UnsealCommitItem,
    };
    let w = world(&pool).await;
    let (person, team) = (w.member_agent, w.group);
    let (home_agent, home) = fixture::seed_agent_with_group(&pool, "prov-edge-home").await;
    let writer = Viewer::resolve(&pool, home_agent).await.expect("viewer");
    let mine = fixture::seed_group_claim(&pool, home_agent, home, "prov private end").await;
    let other = w.public_claim;
    let edge = fixture::seed_edge(&pool, mine, other).await;
    seeded_row(&pool, w.client, "edge", edge, "before").await;
    assert_eq!(
        history_as(&w, &writer, edge).await,
        strings(&["patch:before"])
    );
    sqlx::query("INSERT INTO group_key_epochs (group_id, epoch, status) VALUES ($1, 0, 'active')")
        .bind(team)
        .execute(&pool)
        .await
        .expect("a key epoch");
    sqlx::query("UPDATE groups SET created_at = now() - interval '48 hours' WHERE id = $1")
        .bind(team)
        .execute(&pool)
        .await
        .expect("a target group old enough for a plan");
    // ... with two live admins besides the plan's author.
    for label in ["prov-admin-one", "prov-admin-two"] {
        let (admin, _) = fixture::seed_agent_with_group(&pool, label).await;
        sqlx::query(
            "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
             VALUES ($1, $2, ''::bytea, 0, 'admin')",
        )
        .bind(team)
        .bind(admin)
        .execute(&pool)
        .await
        .expect("a team admin");
    }
    let plan: Uuid = sqlx::query_scalar(
        "INSERT INTO privatization_plans (mode, target_group_id, selector, created_by) \
         VALUES ('restrict', $1, '{}'::jsonb, $2) RETURNING id",
    )
    .bind(team)
    .bind(person)
    .fetch_one(&pool)
    .await
    .expect("a plan");
    sqlx::query(
        "INSERT INTO privatization_plan_items (plan_id, kind, entity_id, depth, via, \
             before_visibility, before_owner_group_id, before_had_embedding) \
         SELECT $1, 'claim', id, 0, 'seed', visibility, owner_group_id, false \
           FROM claims WHERE id = $2",
    )
    .bind(plan)
    .bind(other)
    .execute(&pool)
    .await
    .expect("a plan item");

    let mut tx = pool.begin().await.expect("restrict tx");
    Repo::restrict_claims_conn(&mut tx, &[other], team)
        .await
        .expect("restrict");
    Repo::recompute_boundary_meet_conn(&mut tx, &[other])
        .await
        .expect("re-meet");
    tx.commit().await.expect("commit");
    let ct = b"ciphertext".to_vec();
    let mut tx = pool.begin().await.expect("seal tx");
    let sealed = Repo::seal_claims_conn(
        &mut tx,
        team,
        0,
        &[SealCommitItem {
            claim_id: other,
            content_hash: blake3::hash(&ct).as_bytes().to_vec(),
            content_ct: ct,
            labels_ct: b"labels".to_vec(),
            properties_ct: b"properties".to_vec(),
            versions: Vec::new(),
            evidence: Vec::new(),
        }],
        None,
    )
    .await
    .expect("seal");
    tx.commit().await.expect("commit");
    assert_eq!(sealed, vec![other], "PREMISE: the other end was sealed");
    for one in [&writer, &w.member] {
        assert!(
            history_as(&w, one, edge).await.is_empty(),
            "calibration: the edge is co-owned"
        );
    }

    let mut tx = pool.begin().await.expect("unseal tx");
    let content = "prov public claim";
    let restored = Repo::unseal_claims_conn(
        &mut tx,
        team,
        &[UnsealCommitItem {
            claim_id: other,
            content: content.to_string(),
            content_hash: blake3::hash(content.as_bytes()).as_bytes().to_vec(),
            labels: Vec::new(),
            properties: serde_json::json!({}),
            versions: Vec::new(),
            evidence: Vec::new(),
        }],
    )
    .await
    .expect("unseal");
    assert_eq!(restored, vec![other], "PREMISE: it was unsealed");
    assert_eq!(
        Repo::restore_claims_conn(&mut tx, plan, &[other], team)
            .await
            .expect("restore"),
        1
    );
    Repo::recompute_boundary_meet_conn(&mut tx, &[other])
        .await
        .expect("re-meet");
    tx.commit().await.expect("commit");

    assert_eq!(
        history_as(&w, &writer, edge).await,
        strings(&["patch:before"]),
        "the group reads the patch it wrote again"
    );
    assert!(history_as(&w, &w.member, edge).await.is_empty());
}

/// `(owner, visibility, co-owner)` recorded for the row `marker`, if any.
async fn written_of(pool: &PgPool, marker: &str) -> Option<(Uuid, String, Option<Uuid>)> {
    sqlx::query_as(
        "SELECT t.written_owner_group_id, t.written_visibility::text, t.written_co_owner_group_id \
           FROM provenance_log_written_tenancy t \
           JOIN provenance_log p ON p.id = t.provenance_id \
          WHERE p.patch_payload->>'marker' = $1",
    )
    .bind(marker)
    .fetch_optional(pool)
    .await
    .expect("written pair")
}

/// What 457 records, and who may read it. The recorded pair is the record's,
/// whatever the writer declared; a row without a payload and an orphan record
/// none. When the claim is shared, the team reads its rows, payloads included,
/// and no application session, the team's included, reads, writes or removes a
/// recorded pair: it names the group the claim came from.
#[sqlx::test(migrations = "../../migrations")]
async fn the_written_pair_is_the_records_and_no_application_session_reads_it(pool: PgPool) {
    let l = linked(&pool).await;
    let claim = l.ends[0];
    payload_free_row(&pool, l.w.client, "claim", claim, "create").await;
    sqlx::query(
        "INSERT INTO provenance_log \
           (record_type, record_id, action, submitted_by, principal_id, authorization_chain, \
            authorization_type, content_hash, provenance_sig, token_jti, scopes_used, \
            patch_payload, owner_group_id, visibility, co_owner_group_id, tenancy_basis) \
         SELECT 'claim', $1, 'patch', submitted_by, principal_id, authorization_chain, \
                authorization_type, content_hash, provenance_sig, gen_random_uuid(), \
                scopes_used, '{\"marker\": \"declared\"}'::jsonb, $2, 'group', $3, 'record' \
           FROM provenance_log WHERE record_id = $1 LIMIT 1",
    )
    .bind(claim)
    .bind(l.team)
    .bind(l.w.group)
    .execute(&pool)
    .await
    .expect("a row that declares another pair");
    seeded_row(&pool, l.w.client, "claim", Uuid::new_v4(), "orphan").await;
    let home = Some((l.home, "group".to_string(), None));
    assert_eq!(written_of(&pool, "declared").await, home);
    assert_eq!(written_of(&pool, "before").await, home);
    assert_eq!(written_of(&pool, "orphan").await, None);
    let recorded: i64 = sqlx::query_scalar("SELECT count(*) FROM provenance_log_written_tenancy")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(recorded, 2, "a row without a payload recorded a pair");

    let team = l.team.to_string();
    act(&l.w, &l.person, SHARE_SQL, &[claim], &team, "shared").await;
    assert_eq!(
        history_as(&l.w, &l.team_reader, claim).await,
        strings(&["create", "patch:declared"]),
        "PREMISE: the team reads the shared claim's rows"
    );
    assert_eq!(
        written_of(&pool, "declared").await,
        home,
        "a move rewrites no recorded pair"
    );
    for sql in [
        "SELECT * FROM provenance_log_written_tenancy WHERE provenance_id = $1",
        "INSERT INTO provenance_log_written_tenancy VALUES ($1, $1, 'group', NULL)",
        "UPDATE provenance_log_written_tenancy SET written_visibility = 'public' \
          WHERE provenance_id = $1",
        "DELETE FROM provenance_log_written_tenancy WHERE provenance_id = $1",
    ] {
        for viewer in [&l.team_reader, &l.person] {
            assert_eq!(
                outcome_as(&l.w, viewer, sql, claim).await,
                Err("42501".to_string()),
                "{sql}"
            );
        }
    }
}

/// Migrate `pool` through `version`.
async fn migrate_to(pool: &PgPool, version: i64) {
    let mut conn = pool.acquire().await.expect("acquire");
    migrator_through(&MIGRATOR, version)
        .run(&mut *conn)
        .await
        .unwrap_or_else(|e| panic!("migrate to {version}: {e}"));
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
}

/// A payload row from before 457 has no recorded pair and is not given one:
/// it stays with its group whenever its record is public, also when it was
/// itself written while the record was public.
#[sqlx::test(migrations = false)]
async fn a_payload_row_from_before_457_stays_with_its_group(pool: PgPool) {
    migrate_to(&pool, 456).await;
    let (w, member, home, claim) = publishable(&pool).await;
    retenant(&pool, claim, "public", home).await;
    payload_free_row(&pool, w.client, "claim", claim, "create").await;
    seeded_row(&pool, w.client, "claim", claim, "old-public").await;
    retenant(&pool, claim, "group", home).await;
    seeded_row(&pool, w.client, "claim", claim, "old-private").await;
    migrate_to(&pool, 457).await;
    assert_eq!(written_of(&pool, "old-public").await, None);

    retenant(&pool, claim, "public", home).await;
    seeded_row(&pool, w.client, "claim", claim, "new-public").await;
    assert_eq!(
        history_as(&w, &w.stranger, claim).await,
        strings(&["create", "patch:new-public"])
    );
    assert_eq!(
        history_as(&w, &member, claim).await,
        strings(&[
            "create",
            "patch:new-public",
            "patch:old-private",
            "patch:old-public"
        ])
    );
}

/// `docs/runbooks/457-undo.sql` returns the catalog to the one below 457, twice,
/// widens no row by itself, and both files refuse a body they do not know.
#[sqlx::test(migrations = false)]
async fn the_457_undo_restores_421s_body_and_publishes_nothing(pool: PgPool) {
    let undo = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/457-undo.sql"),
    )
    .expect("457-undo.sql");
    let undo_421 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/421-undo.sql"),
    )
    .expect("421-undo.sql");
    migrate_to(&pool, 456).await;
    let before = catalog(&pool).await;
    migrate_to(&pool, 457).await;
    let with_457 = catalog(&pool).await;
    let mut changed: Vec<String> = with_457
        .symmetric_difference(&before)
        .map(|l| l.split([' ', '(']).take(2).collect::<Vec<_>>().join(" "))
        .collect();
    changed.sort();
    assert_eq!(
        changed,
        strings(&[
            "con provenance_log_written_tenancy.provenance_log_written_tenancy_pkey",
            "fn epigraph_provenance_log_follow",
            "fn epigraph_provenance_log_follow",
            "fn epigraph_provenance_log_record_written_tenancy",
            "rel provenance_log_written_tenancy",
            "rel provenance_log_written_tenancy_pkey",
            "trg provenance_log.provenance_log_record_written_tenancy",
        ]),
        "457 re-states one function and adds one table, function and trigger"
    );
    // What the undo leaves: the recorded pairs cannot be computed again.
    let below: std::collections::BTreeSet<String> = before
        .iter()
        .cloned()
        .chain(
            with_457
                .iter()
                .filter(|l| {
                    l.starts_with("rel provenance_log_written_tenancy")
                        || l.starts_with("con provenance_log_written_tenancy.")
                })
                .cloned(),
        )
        .collect();

    // The wrong order is refused and changes nothing.
    {
        let mut conn = pool.acquire().await.expect("acquire");
        let err = sqlx::raw_sql(&undo_421)
            .execute(&mut *conn)
            .await
            .expect_err("421's undo runs only after 457's");
        let code = err.as_database_error().and_then(|d| d.code());
        assert_eq!(code.as_deref(), Some("2BP01"), "{err}");
        sqlx::raw_sql("ROLLBACK").execute(&mut *conn).await.ok();
    }
    assert_eq!(catalog(&pool).await, with_457);

    let (w, member, home, claim) = publishable(&pool).await;
    seeded_row(&pool, w.client, "claim", claim, "kept").await;
    publish(&w, &member, claim).await;
    let kept = ("group".to_string(), home, None, "record".to_string());
    assert_eq!(pair_of(&pool, "kept").await, kept);

    for run in ["first", "second"] {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the {run} run of the undo applies: {e}"));
        assert_eq!(
            catalog(&pool)
                .await
                .symmetric_difference(&below)
                .collect::<Vec<_>>(),
            Vec::<&String>::new(),
            "after the {run} run the catalog is the one below 457, and its table"
        );
        assert_eq!(pair_of(&pool, "kept").await, kept, "the undo widened a row");
        assert_eq!(
            written_of(&pool, "kept").await,
            Some((home, "group".to_string(), None)),
            "the undo lost a recorded pair"
        );
    }

    // A later re-statement (one comment line is enough) is never reverted.
    sqlx::raw_sql(
        "DO $x$ DECLARE d text := pg_get_functiondef(\
           'public.epigraph_provenance_log_follow()'::regprocedure); \
         BEGIN EXECUTE replace(d, 'RETURN NULL;', 'RETURN NULL; -- later'); END $x$",
    )
    .execute(&pool)
    .await
    .expect("a later re-statement");
    let migration = MIGRATOR
        .iter()
        .find(|m| m.version == 457)
        .expect("457 is embedded")
        .sql
        .to_string();
    for (what, sql) in [("457", &migration), ("457-undo", &undo)] {
        let mut conn = pool.acquire().await.expect("acquire");
        let err = sqlx::raw_sql(sql)
            .execute(&mut *conn)
            .await
            .expect_err("a body neither file knows is refused");
        let code = err
            .as_database_error()
            .and_then(|d| d.code())
            .map(|c| c.to_string());
        assert_eq!(code.as_deref(), Some("55000"), "{what}: {err}");
        sqlx::raw_sql("ROLLBACK").execute(&mut *conn).await.ok();
    }
}
