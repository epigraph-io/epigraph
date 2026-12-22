//! Migration 430: two database guards that keyed control on authorship now key
//! it on the owning group (umbrella backlog 2e2c3ec3, "teams own, writers get
//! credit").
//!
//! * SHARE. `epigraph_share_claims_with_team` admitted a private claim only
//!   when the caller WROTE it or is an admin of its home group
//!   (`refused_not_author`). Control follows the owner group: any live
//!   writer (or admin) of the claim's owner group, which the act already
//!   requires to be the caller's home group, shares it, whoever wrote it;
//!   an author that is not a live writer of that group is refused
//!   (`refused_not_writer`). The operated-agent refusal (`refused_not_human`)
//!   and the private-to-home rule (`refused_not_private`) are unchanged.
//! * REOWN. `epigraph_reown_legacy_edges_to_signer`'s arm (d) excluded a
//!   signing-key holder only while it had authored NO claim, so a server
//!   signer credited with one claim lost its exclusion and its legacy edges
//!   were re-owned to its group. Every attested signing-key holder that
//!   signed an edge is now excluded, whatever it authored.
//! * Each re-statement refuses (55000, nothing changed) over a body other
//!   than the one it was written from, and `docs/runbooks/430-undo.sql`
//!   returns the catalog to the one below 430.
//!
//! All names and keys are invented.

#[path = "viewer_fixture.rs"]
mod fixture;

use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

const SHARE: &str = "public.epigraph_share_claims_with_team(uuid[], uuid, text)";
const REOWN: &str = "public.epigraph_reown_legacy_edges_to_signer(integer, uuid[])";
const WORLD: Uuid = Uuid::nil();

/// The SQLSTATE of an error, or its text.
fn code(e: &sqlx::Error) -> String {
    e.as_database_error()
        .and_then(|d| d.code())
        .map(|c| c.to_string())
        .unwrap_or_else(|| e.to_string())
}

fn csv(ids: &[Uuid]) -> String {
    ids.iter()
        .map(Uuid::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

async fn set_gucs(conn: &mut PgConnection, groups: &str, writable: &str, principal: &str) {
    sqlx::query(
        "SELECT set_config('epigraph.group_ids', $1, false), \
                set_config('epigraph.writable_group_ids', $2, false), \
                set_config('epigraph.principal_id', $3, false)",
    )
    .bind(groups)
    .bind(writable)
    .bind(principal)
    .execute(&mut *conn)
    .await
    .expect("stamp session gucs");
}

/// Stamp `conn` for `agent` exactly as `ScopedPool::begin_as` would.
async fn stamp(conn: &mut PgConnection, pool: &PgPool, agent: Uuid) {
    let v = epigraph_db::visibility::Viewer::resolve(pool, agent)
        .await
        .expect("resolve viewer");
    let groups = csv(v.group_bind().expect("scoped viewer"));
    let writable = csv(v.writable_groups());
    set_gucs(conn, &groups, &writable, &agent.to_string()).await;
}

// ===========================================================================
// 1. Share: the owner group's writers control it
// ===========================================================================

/// A registered person (455: nobody else shares), its personal (home) group,
/// and its OWN membership of that group
/// at `role` (production gives the creator `admin`; a `writer` or `reader`
/// row is the shape whose authority the share arm decides).
async fn principal_with_home(pool: &PgPool, label: &str, role: &str) -> (Uuid, Uuid) {
    let agent = Uuid::new_v4();
    let pk: Vec<u8> = agent.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query("INSERT INTO agents (id, public_key, agent_type) VALUES ($1, $2, 'system')")
        .bind(agent)
        .bind(&pk)
        .execute(pool)
        .await
        .expect("seed agent");
    let home: Uuid = sqlx::query_scalar(
        "INSERT INTO groups (display_name, did_key, public_key, kind, created_by_agent_id) \
         VALUES ($1, 'did:epigraph:personal:' || $2::text, ''::bytea, 'personal', $2) \
         RETURNING id",
    )
    .bind(format!("{label}:{agent}"))
    .bind(agent)
    .fetch_one(pool)
    .await
    .expect("seed personal group");
    add_member(pool, home, agent, role).await;
    fixture::make_human_operator(pool, agent).await;
    (agent, home)
}

async fn add_member(pool: &PgPool, group: Uuid, agent: Uuid, role: &str) {
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, $3)",
    )
    .bind(group)
    .bind(agent)
    .bind(role)
    .execute(pool)
    .await
    .expect("seed membership");
}

/// A keyed TEAM group with `agent` as a writer.
async fn team_with_writer(pool: &PgPool, agent: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    let key: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO groups (id, display_name, did_key, public_key, kind) \
         VALUES ($1, 'team', 'did:epigraph:test-team:' || $1::text, $2, 'team')",
    )
    .bind(id)
    .bind(&key)
    .execute(pool)
    .await
    .expect("seed team");
    add_member(pool, id, agent, "writer").await;
    id
}

type Outcomes = Vec<(Uuid, String)>;

/// `agent` shares `claims` with `team` on the application role, stamped as
/// itself.
async fn share(pool: &PgPool, agent: Uuid, claims: &[Uuid], team: Uuid) -> Outcomes {
    share_stamped(pool, agent, claims, team, None).await
}

/// As `share`, but with the session's readable and writable group GUCs set
/// to `gucs` when given (a self-stamping session), rather than resolved from
/// the agent's live memberships.
async fn share_stamped(
    pool: &PgPool,
    agent: Uuid,
    claims: &[Uuid],
    team: Uuid,
    gucs: Option<(String, String)>,
) -> Outcomes {
    let p = pool.clone();
    let claims = claims.to_vec();
    fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        match gucs {
            None => stamp(&mut conn, &p, agent).await,
            Some((groups, writable)) => {
                set_gucs(&mut conn, &groups, &writable, &agent.to_string()).await
            }
        }
        let out: Outcomes = sqlx::query_as(
            "SELECT claim_id, outcome \
               FROM public.epigraph_share_claims_with_team($1, $2, 'share the draft')",
        )
        .bind(&claims)
        .bind(team)
        .fetch_all(&mut *conn)
        .await
        .expect("share on the app role");
        (conn, out)
    })
    .await
}

async fn owner_of(pool: &PgPool, claim: Uuid) -> (String, Uuid) {
    sqlx::query_as("SELECT visibility::text, owner_group_id FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("claim tenancy")
}

/// The red case: W is a live WRITER (not an admin) of its home group H, and a
/// claim private to H was written by someone else (X). Before 430 the share
/// refused it `refused_not_author`; the owner group's writer now shares it.
/// The claim's credit (`agent_id`) stays X's.
#[sqlx::test(migrations = "../../migrations")]
async fn a_group_writer_shares_a_claim_it_did_not_write(pool: PgPool) {
    let (w, home) = principal_with_home(&pool, "home-writer", "writer").await;
    let (x, _) = fixture::seed_agent_with_group(&pool, "other-writer").await;
    let team = team_with_writer(&pool, w).await;
    let theirs = fixture::seed_group_claim(&pool, x, home, "X's draft in W's home").await;

    let out = share(&pool, w, &[theirs], team).await;
    assert_eq!(out, vec![(theirs, "shared".to_string())]);
    assert_eq!(owner_of(&pool, theirs).await, ("group".to_string(), team));
    let author: Uuid = sqlx::query_scalar("SELECT agent_id FROM claims WHERE id = $1")
        .bind(theirs)
        .fetch_one(&pool)
        .await
        .expect("author");
    assert_eq!(author, x, "credit is untouched: X still wrote it");
}

/// The other direction of the same arm: R wrote the claim, but holds only a
/// READER membership of its home group H. Before 430 authorship alone
/// admitted it; now it is refused `refused_not_writer` and nothing moves.
/// The claim stays readable to R, so the refusal is the authority arm, not
/// `not_found`.
#[sqlx::test(migrations = "../../migrations")]
async fn a_non_writer_author_is_refused_share_of_its_own_claim(pool: PgPool) {
    let (r, home) = principal_with_home(&pool, "home-reader", "reader").await;
    let team = team_with_writer(&pool, r).await;
    let own = fixture::seed_group_claim(&pool, r, home, "R's own draft").await;

    let out = share(&pool, r, &[own], team).await;
    assert_eq!(out, vec![(own, "refused_not_writer".to_string())]);
    assert_eq!(owner_of(&pool, own).await, ("group".to_string(), home));
}

/// Controls on the same fixture shape: the home group's ADMIN still shares a
/// claim another agent wrote (unchanged), and a refusal of one id refuses the
/// whole call (all or nothing): in a call that mixes a claim the admin may
/// share with a refused one, the shareable claim is classified `share` and
/// does not move either.
#[sqlx::test(migrations = "../../migrations")]
async fn the_home_admin_still_shares_and_a_refusal_moves_nothing(pool: PgPool) {
    let (a, home) = principal_with_home(&pool, "home-admin", "admin").await;
    let (x, _) = fixture::seed_agent_with_group(&pool, "other-writer").await;
    let team = team_with_writer(&pool, a).await;
    let theirs = fixture::seed_group_claim(&pool, x, home, "X's draft in A's home").await;
    assert_eq!(
        share(&pool, a, &[theirs], team).await,
        vec![(theirs, "shared".to_string())]
    );

    let held = fixture::seed_group_claim(&pool, x, home, "X's second draft in A's home").await;
    let public = fixture::seed_public_claim(&pool, x, "X's public claim").await;
    let out = share(&pool, a, &[held, public], team).await;
    let mut want = vec![
        (held, "share".to_string()),
        (public, "refused_not_private".to_string()),
    ];
    want.sort();
    assert_eq!(out, want);
    assert_eq!(
        owner_of(&pool, held).await,
        ("group".to_string(), home),
        "the shareable claim stays in the home group when the call is refused"
    );
}

/// The "live" in "live writer": W's writer row in its home group H is
/// revoked. A session that still stamps H as readable (the group GUCs are
/// self-settable) can read the claim, so the refusal rests on the membership
/// being live, not on readability: it is `refused_not_writer`, and nothing
/// moves.
#[sqlx::test(migrations = "../../migrations")]
async fn a_revoked_home_writer_is_refused_share(pool: PgPool) {
    let (w, home) = principal_with_home(&pool, "revoked-writer", "writer").await;
    let (x, _) = fixture::seed_agent_with_group(&pool, "other-writer").await;
    let team = team_with_writer(&pool, w).await;
    let theirs = fixture::seed_group_claim(&pool, x, home, "X's draft in W's home").await;
    sqlx::query(
        "UPDATE group_memberships SET revoked_at = now() WHERE group_id = $1 AND agent_id = $2",
    )
    .bind(home)
    .bind(w)
    .execute(&pool)
    .await
    .expect("revoke W's home writer row");

    let gucs = (csv(&[home, team]), csv(&[team]));
    let out = share_stamped(&pool, w, &[theirs], team, Some(gucs)).await;
    assert_eq!(out, vec![(theirs, "refused_not_writer".to_string())]);
    assert_eq!(owner_of(&pool, theirs).await, ("group".to_string(), home));
}

/// Unchanged by 430: an operated agent is refused `refused_not_human` on a
/// claim it wrote into its human's home group, although it writes that
/// group and the target team itself (the operator, not the agent, decides
/// what leaves private).
#[sqlx::test(migrations = "../../migrations")]
async fn an_operated_agent_is_still_refused_not_human_on_share(pool: PgPool) {
    let (human, human_home) = fixture::seed_human_operator(&pool, "operator").await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "operated").await;
    {
        let mut conn = pool.acquire().await.expect("acquire");
        let out = epigraph_db::AgentRepository::link_operator(&mut conn, agent, human)
            .await
            .expect("link the agent to its operator on the harness connection");
        assert!(out.link_live, "CALIBRATION: the link is live");
    }
    let team = team_with_writer(&pool, agent).await;
    let own = fixture::seed_group_claim(&pool, agent, human_home, "the agent's draft").await;

    let out = share(&pool, agent, &[own], team).await;
    assert_eq!(out, vec![(own, "refused_not_human".to_string())]);
    assert_eq!(
        owner_of(&pool, own).await,
        ("group".to_string(), human_home)
    );
}

// ===========================================================================
// 2. Reown arm (d): a signing-key holder stays excluded whatever it authored
// ===========================================================================

async fn sign_edge(pool: &PgPool, edge: Uuid, signer: Uuid) {
    sqlx::query(
        "UPDATE edges SET signature = decode(repeat('ab', 64), 'hex'), signer_id = $2 \
          WHERE id = $1",
    )
    .bind(edge)
    .bind(signer)
    .execute(pool)
    .await
    .expect("sign (privileged)");
}

/// An attested `signing` key row for `agent`, written privileged as a
/// maintenance session would (161's guard refuses it to the app role).
async fn signing_row(pool: &PgPool, agent: Uuid, byte: &str) {
    sqlx::query(
        "INSERT INTO agent_keys (agent_id, public_key, key_type, status) \
         VALUES ($1, decode(repeat($2, 32), 'hex'), 'signing', 'active')",
    )
    .bind(agent)
    .bind(byte)
    .execute(pool)
    .await
    .expect("signing row (privileged)");
}

async fn reown(pool: &PgPool) -> Result<i64, String> {
    fixture::as_role(pool, "epigraph_maintenance", |mut conn| async move {
        set_gucs(&mut conn, "", "", "").await;
        let r: Result<i64, String> = sqlx::query_scalar(
            "SELECT public.epigraph_reown_legacy_edges_to_signer(100, ARRAY[]::uuid[])",
        )
        .fetch_one(&mut *conn)
        .await
        .map_err(|e| code(&e));
        (conn, r)
    })
    .await
}

async fn edge_owner(pool: &PgPool, edge: Uuid) -> (Uuid, Option<Uuid>) {
    sqlx::query_as("SELECT owner_group_id, writer_group_id FROM edges WHERE id = $1")
        .bind(edge)
        .fetch_one(pool)
        .await
        .expect("edge")
}

/// The red case. S holds an attested signing row and signs a legacy edge,
/// and it is CREDITED with one claim (a raw INSERT standing in for the stdio
/// supersede, which since ownership P3 credits the server's write identity;
/// MCP `require_owner_or_admin_transport.rs` drives the real act). No other
/// arm names S: its display name is not the API signer's, its claim is
/// unsigned (so it signed no claim another agent wrote), and its edges carry
/// no recorded writer. Before 430 arm (d) skipped S because it had authored a
/// claim, and the run re-owned S's edge to S's personal group; now S stays
/// excluded and its edge world-owned.
///
/// Controls: a genuine signer G (no signing row) that signs its own legacy
/// edge is still followed, so the exclusion is not vacuous; and a signing-key
/// holder K with no claim (253's shape) is still excluded.
#[sqlx::test(migrations = "../../migrations")]
async fn a_server_signer_that_authored_a_claim_keeps_its_reown_exclusion(pool: PgPool) {
    let (author, _) = fixture::seed_agent_with_group(&pool, "author").await;
    let (s, _) = fixture::seed_agent_with_group(&pool, "server-signer").await;
    let (k, _) = fixture::seed_agent_with_group(&pool, "keyed-signer").await;
    let (g, g_home) = fixture::seed_agent_with_group(&pool, "genuine-signer").await;
    signing_row(&pool, s, "c1").await;
    signing_row(&pool, k, "c2").await;
    let credited = fixture::seed_public_claim(&pool, s, "a claim credited to the server").await;
    let a = fixture::seed_public_claim(&pool, author, "public A").await;
    let b = fixture::seed_public_claim(&pool, author, "public B").await;

    let by_s = fixture::seed_edge(&pool, a, b).await;
    let by_k = fixture::seed_edge(&pool, b, a).await;
    let by_g = fixture::seed_edge(&pool, a, credited).await;
    for (edge, signer) in [(by_s, s), (by_k, k), (by_g, g)] {
        sign_edge(&pool, edge, signer).await;
        assert_eq!(
            edge_owner(&pool, edge).await,
            (WORLD, None),
            "CALIBRATION: a legacy-shaped world edge with no recorded writer"
        );
    }

    assert_eq!(reown(&pool).await, Ok(1), "only the genuine signer's edge");
    assert_eq!(
        edge_owner(&pool, by_g).await,
        (g_home, Some(g_home)),
        "the control: a signer with no signing row is still followed"
    );
    assert_eq!(
        edge_owner(&pool, by_s).await,
        (WORLD, None),
        "a signing-key holder credited with a claim is never followed"
    );
    assert_eq!(
        edge_owner(&pool, by_k).await,
        (WORLD, None),
        "a signing-key holder with no claim is never followed (253's shape)"
    );
    let audit: serde_json::Value = sqlx::query_scalar(
        "SELECT details FROM security_events WHERE event_type = 'edges.legacy_signer_reown'",
    )
    .fetch_one(&pool)
    .await
    .expect("one audit row");
    let mut keyed = vec![s, k];
    keyed.sort();
    assert_eq!(
        audit["auto_excluded"]["signing_key_holder"],
        serde_json::json!(keyed),
        "the audit names both signing-key holders under arm (d): {audit}"
    );
    assert_eq!(audit["migration"], serde_json::json!(430));
}

// ===========================================================================
// 3. Preconditions and undo
// ===========================================================================

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

fn up_to(max: i64) -> sqlx::migrate::Migrator {
    sqlx::migrate::Migrator {
        migrations: std::borrow::Cow::Owned(
            MIGRATOR
                .migrations
                .iter()
                .filter(|m| m.version <= max)
                .cloned()
                .collect(),
        ),
        ignore_missing: false,
        locking: true,
        no_tx: false,
    }
}

/// Run `migrator` on one connection and reset it: 001's pg_dump header leaves
/// session-level SETs behind.
async fn migrate(pool: &PgPool, migrator: &sqlx::migrate::Migrator) {
    let mut conn = pool.acquire().await.expect("acquire");
    migrator.run(&mut *conn).await.expect("migrate");
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
}

fn repo_file(rel: &str) -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(rel),
    )
    .unwrap_or_else(|e| panic!("{rel}: {e}"))
}

async fn body_md5(pool: &PgPool, signature: &str) -> String {
    sqlx::query_scalar("SELECT md5(p.prosrc) FROM pg_proc p WHERE p.oid = to_regprocedure($1)")
        .bind(signature)
        .fetch_one(pool)
        .await
        .unwrap_or_else(|e| panic!("{signature}: {e}"))
}

/// Re-state `signature` with a comment added at the top of its body: a
/// foreign body, as a re-statement that landed in between would leave.
async fn forge(pool: &PgPool, signature: &str) {
    // A DO body takes no bind parameter; the signature is a constant here.
    let sql = format!(
        "DO $f$ BEGIN EXECUTE replace(pg_get_functiondef(to_regprocedure('{signature}')), \
                 'AS $function$', 'AS $function$-- a foreign re-statement' || chr(10)); END $f$"
    );
    sqlx::raw_sql(&sql)
        .execute(pool)
        .await
        .unwrap_or_else(|e| panic!("forge {signature}: {e}"));
}

/// 430 refuses (55000) over a share body that is not 406's, and changes
/// nothing: the foreign share body and 253's reown body are both kept.
#[sqlx::test(migrations = false)]
async fn precondition_refuses_over_a_foreign_share_body(pool: PgPool) {
    precondition_refuses_over_a_foreign_body(&pool, SHARE).await;
}

/// 430 refuses (55000) over a reown body that is not 253's, and changes
/// nothing.
#[sqlx::test(migrations = false)]
async fn precondition_refuses_over_a_foreign_reown_body(pool: PgPool) {
    precondition_refuses_over_a_foreign_body(&pool, REOWN).await;
}

async fn precondition_refuses_over_a_foreign_body(pool: &PgPool, forged: &str) {
    migrate(pool, &up_to(429)).await;
    forge(pool, forged).await;
    let before = (body_md5(pool, SHARE).await, body_md5(pool, REOWN).await);
    let err = sqlx::raw_sql(&repo_file("migrations/430_owner_group_control_guards.sql"))
        .execute(pool)
        .await
        .expect_err("430 refuses a foreign body");
    assert_eq!(code(&err), "55000", "{err:?}");
    assert!(format!("{err:?}").contains("430"), "{err:?}");
    assert_eq!(
        (body_md5(pool, SHARE).await, body_md5(pool, REOWN).await),
        before,
        "nothing was changed"
    );
}

/// The `public` catalog by name: relations, functions (whole definition,
/// owner and ACL), policies, triggers and constraints.
async fn catalog(pool: &PgPool) -> std::collections::BTreeSet<String> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT 'rel ' || c.relname || ' ' || c.relkind::text \
           FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'fn ' || p.proname || '(' || pg_get_function_identity_arguments(p.oid) || ') ' \
                || CASE WHEN p.prokind IN ('f', 'p') THEN md5(pg_get_functiondef(p.oid)) \
                        ELSE md5(p.prosrc) END \
                || ' ' || p.proowner::regrole::text || ' ' \
                || COALESCE(p.proacl::text, '-') \
           FROM pg_proc p WHERE p.pronamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'pol ' || c.relname || '.' || pol.polname \
           FROM pg_policy pol JOIN pg_class c ON c.oid = pol.polrelid \
          WHERE c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'trg ' || c.relname || '.' || t.tgname \
           FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid \
          WHERE NOT t.tgisinternal AND c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'con ' || c.relname || '.' || k.conname \
           FROM pg_constraint k JOIN pg_class c ON c.oid = k.conrelid \
          WHERE c.relnamespace = 'public'::regnamespace",
    )
    .fetch_all(pool)
    .await
    .expect("catalog");
    rows.into_iter().collect()
}

/// `docs/runbooks/430-undo.sql` returns the catalog to the one below 430
/// (406's share and 253's reown byte for byte, with owner and ACL), and a
/// second run changes nothing. Migrated through 430 only, so a later
/// migration's objects are not in the diff.
#[sqlx::test(migrations = false)]
async fn the_430_undo_returns_the_catalog_below_430(pool: PgPool) {
    migrate(&pool, &up_to(429)).await;
    let before = catalog(&pool).await;
    let below = (body_md5(&pool, SHARE).await, body_md5(&pool, REOWN).await);
    migrate(&pool, &up_to(430)).await;
    let through = (body_md5(&pool, SHARE).await, body_md5(&pool, REOWN).await);
    assert!(
        through.0 != below.0 && through.1 != below.1,
        "CALIBRATION: 430 re-bodied both functions"
    );
    let undo = repo_file("docs/runbooks/430-undo.sql");
    for run in ["first", "second"] {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the {run} run of the undo applies: {e}"));
        let after = catalog(&pool).await;
        assert_eq!(
            after.symmetric_difference(&before).collect::<Vec<_>>(),
            Vec::<&String>::new(),
            "after the {run} run the catalog is exactly the one below 430"
        );
    }
}

/// The undo refuses (55000, nothing changed) when a later re-statement
/// replaced 430's share body, rather than reverting it blind.
#[sqlx::test(migrations = false)]
async fn the_430_undo_refuses_over_a_foreign_share_body(pool: PgPool) {
    the_430_undo_refuses_over_a_foreign_body(&pool, SHARE).await;
}

/// The same for 430's reown body: the undo runs before the unguarded
/// 253-undo, so a blind revert would discard a later reown re-statement.
#[sqlx::test(migrations = false)]
async fn the_430_undo_refuses_over_a_foreign_reown_body(pool: PgPool) {
    the_430_undo_refuses_over_a_foreign_body(&pool, REOWN).await;
}

async fn the_430_undo_refuses_over_a_foreign_body(pool: &PgPool, forged: &str) {
    migrate(pool, &up_to(430)).await;
    forge(pool, forged).await;
    let before = (body_md5(pool, SHARE).await, body_md5(pool, REOWN).await);
    // On a dedicated connection: the refused runbook leaves its explicit
    // transaction aborted there, and the ROLLBACK closes it.
    let mut conn = pool.acquire().await.expect("acquire");
    let err = sqlx::raw_sql(&repo_file("docs/runbooks/430-undo.sql"))
        .execute(&mut *conn)
        .await
        .expect_err("the undo refuses a foreign body");
    sqlx::query("ROLLBACK")
        .execute(&mut *conn)
        .await
        .expect("rollback");
    drop(conn);
    assert_eq!(code(&err), "55000", "{err:?}");
    assert_eq!(
        (body_md5(pool, SHARE).await, body_md5(pool, REOWN).await),
        before,
        "nothing was changed"
    );
}
