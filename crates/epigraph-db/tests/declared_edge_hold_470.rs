//! Migration 470: a declared edge whose endpoints' own groups leave no room
//! for its declared groups.
//!
//! * An ENDPOINT's tenancy changed: the change goes through and the edge is
//!   HELD (readable by maintenance only, its declaration kept) until the
//!   endpoints make room again; then it is restored in the same statement.
//! * The edge is RE-POINTED into that state: refused (`TEN09`), whoever asks.
//!
//! Before 470 both ended on the endpoints' own tuple: a declared group was
//! dropped, and members of the endpoints' groups read the edge.
//!
//! Reads are made as `epigraph_app` with a stamped session, so the real
//! policies decide. Every held state is checked against the union of ALL the
//! groups involved, the widest reader there is.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_core::ClaimId;
use epigraph_db::repos::privatization::PrivatizationRepository;
use epigraph_db::{ClaimRepository, EdgeRepository, EventQuery, EventRepository, Viewer};
use sqlx::{PgConnection, PgPool};
use std::time::Duration;
use uuid::Uuid;

const WORLD: Uuid = Uuid::nil();
/// The reserved memberless group (migration 062) a held edge names.
const NOBODY: Uuid = Uuid::from_u128(0xdead);

/// `(owner_group_id, visibility, co_owner_group_id)`.
type Tuple = (Uuid, String, Option<Uuid>);

fn t(owner: Uuid, co: Option<Uuid>) -> Tuple {
    (owner, "group".to_string(), co)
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

/// Run `sql` (one uuid array, one uuid or none bound) as `agent` on the
/// application role; its `(id, outcome)` rows.
async fn act(pool: &PgPool, agent: Uuid, sql: &str, team: Option<Uuid>) -> Vec<(Uuid, String)> {
    let (p, sql) = (pool.clone(), sql.to_string());
    fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        let v = Viewer::resolve(&p, agent).await.expect("resolve viewer");
        let groups = csv(v.group_bind().expect("scoped viewer"));
        let writable = csv(v.writable_groups());
        set_gucs(&mut conn, &groups, &writable, &agent.to_string()).await;
        let mut q = sqlx::query_as(&sql);
        if let Some(team) = team {
            q = q.bind(team);
        }
        let out = q
            .fetch_all(&mut *conn)
            .await
            .expect("the act on the app role");
        (conn, out)
    })
    .await
}

async fn publicize(pool: &PgPool, agent: Uuid, claim: Uuid) {
    let sql = format!(
        "SELECT claim_id, outcome \
           FROM public.epigraph_publicize_claims(ARRAY['{claim}']::uuid[], 'open it up')"
    );
    let out = act(pool, agent, &sql, None).await;
    assert_eq!(out, vec![(claim, "publicized".to_string())]);
    let vis: String = sqlx::query_scalar("SELECT visibility::text FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("claim visibility");
    assert_eq!(vis, "public", "fixture: the claim was widened");
}

/// `source -> target`, declared private to `owner` (and `co`).
async fn declare(
    pool: &PgPool,
    (source, st): (Uuid, &str),
    (target, tt): (Uuid, &str),
    owner: Uuid,
    co: Option<Uuid>,
    properties: serde_json::Value,
) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            visibility, owner_group_id, co_owner_group_id, properties) \
         VALUES ($1, $2, $3, $4, 'supports', 'group', $5, $6, $7) RETURNING id",
    )
    .bind(source)
    .bind(st)
    .bind(target)
    .bind(tt)
    .bind(owner)
    .bind(co)
    .bind(properties)
    .fetch_one(pool)
    .await
    .expect("declare")
}

async fn declare_claims(
    pool: &PgPool,
    source: Uuid,
    target: Uuid,
    owner: Uuid,
    co: Option<Uuid>,
) -> Uuid {
    let none = serde_json::json!({});
    declare(pool, (source, "claim"), (target, "claim"), owner, co, none).await
}

async fn tuple(pool: &PgPool, edge: Uuid) -> Tuple {
    sqlx::query_as(
        "SELECT owner_group_id, visibility::text, co_owner_group_id FROM edges WHERE id = $1",
    )
    .bind(edge)
    .fetch_one(pool)
    .await
    .expect("edge tuple")
}

async fn declaration(pool: &PgPool, edge: Uuid) -> (Option<Uuid>, Option<Uuid>) {
    sqlx::query_as(
        "SELECT declared_owner_group_id, declared_co_owner_group_id FROM edges WHERE id = $1",
    )
    .bind(edge)
    .fetch_one(pool)
    .await
    .expect("edge declaration")
}

async fn ends(pool: &PgPool, edge: Uuid) -> (Uuid, Uuid) {
    sqlx::query_as("SELECT source_id, target_id FROM edges WHERE id = $1")
        .bind(edge)
        .fetch_one(pool)
        .await
        .expect("edge ends")
}

/// Whether a session of `role` whose READ set is `groups` reads `edge`.
async fn reads_as(pool: &PgPool, role: &str, groups: &[Uuid], edge: Uuid) -> bool {
    let groups = csv(groups);
    fixture::as_role(pool, role, |mut conn| async move {
        set_gucs(&mut conn, &groups, "", "").await;
        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM edges WHERE id = $1")
            .bind(edge)
            .fetch_one(&mut *conn)
            .await
            .expect("read the edge");
        (conn, n == 1)
    })
    .await
}

async fn reads(pool: &PgPool, groups: &[Uuid], edge: Uuid) -> bool {
    reads_as(pool, "epigraph_app", groups, edge).await
}

/// `edge` is held for `owner`: the declaration is kept and a reader of every
/// group involved reads nothing; maintenance does.
async fn assert_held(pool: &PgPool, edge: Uuid, declared: (Uuid, Option<Uuid>), all: &[Uuid]) {
    assert_eq!(tuple(pool, edge).await, t(declared.0, Some(NOBODY)));
    assert_eq!(
        declaration(pool, edge).await,
        (Some(declared.0), declared.1),
        "a hold keeps the declaration"
    );
    assert!(
        !reads(pool, all, edge).await,
        "nobody but maintenance reads it"
    );
    assert!(reads_as(pool, "epigraph_maintenance", &[], edge).await);
}

/// `claims` go to `('group', group)` in one statement.
async fn narrow(pool: &PgPool, claims: &[Uuid], group: Uuid) {
    let mut tx = pool.begin().await.expect("begin");
    let moved = PrivatizationRepository::restrict_claims_conn(&mut tx, claims, group)
        .await
        .expect("an endpoint's own change is never refused");
    assert_eq!(moved.len(), claims.len(), "fixture: every claim moved");
    tx.commit().await.expect("commit");
}

/// `UPDATE <table>` puts `id` back to public with NO edge re-meet after it.
async fn widen(pool: &PgPool, table: &str, id: Uuid) {
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SET LOCAL epigraph.allow_declassify = 'yes'")
        .execute(&mut *tx)
        .await
        .expect("allow declassify");
    let n = sqlx::query(&format!(
        "UPDATE {table} SET visibility = 'public', owner_group_id = $2 WHERE id = $1"
    ))
    .bind(id)
    .bind(WORLD)
    .execute(&mut *tx)
    .await
    .expect("widen")
    .rows_affected();
    assert_eq!(n, 1);
    tx.commit().await.expect("commit");
}

const RE_OWN: &str = "SET visibility = 'group', owner_group_id = $2 WHERE id = $1";

/// `id` becomes private to `group`, with no act and no edge re-meet.
async fn re_own(pool: &PgPool, table: &str, id: Uuid, group: Uuid) {
    let n = sqlx::query(&format!("UPDATE {table} {RE_OWN}"))
        .bind(id)
        .bind(group)
        .execute(pool)
        .await
        .expect("an endpoint's own change is never refused")
        .rows_affected();
    assert_eq!(n, 1);
}

fn refusal(r: Result<impl std::fmt::Debug, sqlx::Error>) -> (String, String) {
    let e = r.expect_err("the write must be refused");
    let db = e.as_database_error().expect("a database refusal");
    (
        db.code().map(|c| c.to_string()).unwrap_or_default(),
        db.message().to_string(),
    )
}

fn assert_ten09((code, message): (String, String)) {
    assert_eq!(code, "23514", "{message}");
    assert!(message.starts_with("TEN09: "), "{message}");
}

/// A narrowing no declaration records.
fn assert_ten10((code, message): (String, String)) {
    assert_eq!(code, "23514", "{message}");
    assert!(message.starts_with("TEN10: "), "{message}");
    assert_says_how_to_narrow(&message);
}

/// A refusal that names both columns a deliberate narrowing sets.
fn assert_says_how_to_narrow(message: &str) {
    assert!(
        message.contains("set co_owner_group_id and declared_co_owner_group_id"),
        "{message}"
    );
}

/// Write `edge`'s co-owner; `recorded` declares it in the same statement.
async fn narrow_edge(
    pool: &PgPool,
    edge: Uuid,
    co: Uuid,
    recorded: bool,
) -> Result<(), sqlx::Error> {
    let also = if recorded {
        ", declared_co_owner_group_id = $2"
    } else {
        ""
    };
    sqlx::query(&format!(
        "UPDATE edges SET co_owner_group_id = $2{also} WHERE id = $1"
    ))
    .bind(edge)
    .bind(co)
    .execute(pool)
    .await
    .map(|_| ())
}

/// Five agents with a personal group each and two public claims.
struct World {
    author: Uuid,
    /// The declaring group's member, and the group.
    hh: Uuid,
    h: Uuid,
    k: Uuid,
    gg: Uuid,
    g: Uuid,
    g2: Uuid,
    a: Uuid,
    b: Uuid,
}

impl World {
    fn all(&self) -> [Uuid; 4] {
        [self.h, self.k, self.g, self.g2]
    }
}

async fn world(pool: &PgPool) -> World {
    let (author, _) = fixture::seed_agent_with_group(pool, "author").await;
    let (hh, h) = fixture::seed_agent_with_group(pool, "group-h").await;
    let (_, k) = fixture::seed_agent_with_group(pool, "group-k").await;
    let (gg, g) = fixture::seed_agent_with_group(pool, "group-g").await;
    let (_, g2) = fixture::seed_agent_with_group(pool, "group-g2").await;
    let a = fixture::seed_public_claim(pool, author, "claim A").await;
    let b = fixture::seed_public_claim(pool, author, "claim B").await;
    World {
        author,
        hh,
        h,
        k,
        gg,
        g,
        g2,
        a,
        b,
    }
}

// ===========================================================================
// 1. An endpoint moves: the edge is held, then restored
// ===========================================================================

/// Both ends move in ONE statement, then in one transaction of two; each end
/// comes back alone, by a plain widening no edge re-meet follows.
#[sqlx::test(migrations = "../../migrations")]
async fn two_ends_moving_together_hold_the_edge_until_one_comes_back(pool: PgPool) {
    let w = world(&pool).await;
    let edge = declare_claims(&pool, w.a, w.b, w.h, None).await;
    // The control: an edge nobody declared follows the same ends.
    let derived = fixture::seed_edge(&pool, w.b, w.a).await;

    for one_statement in [true, false] {
        let mut tx = pool.begin().await.expect("begin");
        if one_statement {
            sqlx::query(
                "UPDATE claims SET visibility = 'group', \
                        owner_group_id = CASE WHEN id = $1 THEN $3 ELSE $4 END \
                  WHERE id IN ($1, $2)",
            )
            .bind(w.a)
            .bind(w.b)
            .bind(w.g)
            .bind(w.g2)
            .execute(&mut *tx)
            .await
            .expect("both ends move");
        } else {
            for (c, g) in [(w.a, w.g), (w.b, w.g2)] {
                PrivatizationRepository::restrict_claims_conn(&mut tx, &[c], g)
                    .await
                    .expect("one end moves");
            }
        }
        PrivatizationRepository::recompute_boundary_meet_conn(&mut tx, &[w.a, w.b])
            .await
            .expect("re-meet");
        tx.commit().await.expect("commit");

        assert_held(&pool, edge, (w.h, None), &w.all()).await;
        assert_eq!(tuple(&pool, derived).await, t(w.g2, Some(w.g)));

        widen(&pool, "claims", w.a).await;
        assert_eq!(
            tuple(&pool, edge).await,
            t(w.h, Some(w.g2)),
            "one end back: the declaration and the other end fit"
        );
        assert!(reads(&pool, &[w.h, w.g2], edge).await);
        assert!(!reads(&pool, &[w.h, w.g], edge).await);
        assert_eq!(
            tuple(&pool, derived).await,
            t(w.g2, None),
            "control: the undeclared edge keeps only the private end's group"
        );
        widen(&pool, "claims", w.b).await;
        assert_eq!(
            tuple(&pool, edge).await,
            t(w.h, None),
            "exactly as declared"
        );
        assert!(reads(&pool, &[w.h], edge).await);
        assert_eq!(
            tuple(&pool, derived).await,
            t(w.g2, None),
            "control: a plain widening leaves an undeclared edge as it was"
        );
        // The control starts the next round afresh.
        sqlx::query("UPDATE edges SET visibility = 'public', owner_group_id = $2 WHERE id = $1")
            .bind(derived)
            .bind(WORLD)
            .execute(&pool)
            .await
            .expect("reset the control");
    }
}

/// One end is enough beside a declaration that names two groups. Either end,
/// and a re-own from group to group keeps the hold; an end private to a
/// DECLARED group makes room without being public.
#[sqlx::test(migrations = "../../migrations")]
async fn one_end_moving_holds_a_co_owned_declaration(pool: PgPool) {
    let w = world(&pool).await;
    for moved in [w.a, w.b] {
        let edge = declare_claims(&pool, w.a, w.b, w.h, Some(w.k)).await;
        assert!(reads(&pool, &[w.h, w.k], edge).await);

        narrow(&pool, &[moved], w.g).await;
        assert_held(&pool, edge, (w.h, Some(w.k)), &w.all()).await;

        sqlx::query("UPDATE claims SET owner_group_id = $2 WHERE id = $1")
            .bind(moved)
            .bind(w.g2)
            .execute(&pool)
            .await
            .expect("a re-own is never refused");
        assert_held(&pool, edge, (w.h, Some(w.k)), &w.all()).await;

        sqlx::query("UPDATE claims SET owner_group_id = $2 WHERE id = $1")
            .bind(moved)
            .bind(w.k)
            .execute(&pool)
            .await
            .expect("re-own to a declared group");
        assert_eq!(tuple(&pool, edge).await, t(w.h, Some(w.k)));

        narrow_back_and_forth(&pool, &w, moved, edge).await;
    }
}

async fn narrow_back_and_forth(pool: &PgPool, w: &World, moved: Uuid, edge: Uuid) {
    sqlx::query("UPDATE claims SET owner_group_id = $2 WHERE id = $1")
        .bind(moved)
        .bind(w.g)
        .execute(pool)
        .await
        .expect("away again");
    assert_held(pool, edge, (w.h, Some(w.k)), &w.all()).await;
    widen(pool, "claims", moved).await;
    assert_eq!(tuple(pool, edge).await, t(w.h, Some(w.k)));
    assert!(reads(pool, &[w.h, w.k], edge).await);
    assert!(!reads(pool, &[w.h], edge).await);
}

/// Sealed ends: the seal is neither refused nor does it end the hold; the
/// edge comes back when the claim is unsealed and public again.
#[sqlx::test(migrations = "../../migrations")]
async fn a_sealed_end_keeps_the_hold_until_it_is_public_again(pool: PgPool) {
    let w = world(&pool).await;
    let edge = declare_claims(&pool, w.a, w.b, w.h, Some(w.k)).await;
    narrow(&pool, &[w.a], w.g).await;
    sqlx::query(
        "INSERT INTO group_key_epochs (group_id, epoch, status) VALUES ($1, 0, 'active') \
         ON CONFLICT DO NOTHING",
    )
    .bind(w.g)
    .execute(&pool)
    .await
    .expect("key epoch");
    sqlx::query(
        "INSERT INTO claim_encryption (claim_id, group_id, epoch, privacy_tier, \
                                       encrypted_content) \
         VALUES ($1, $2, 0, 'fully_private', '\\x00'::bytea)",
    )
    .bind(w.a)
    .bind(w.g)
    .execute(&pool)
    .await
    .expect("seal the end");
    assert_held(&pool, edge, (w.h, Some(w.k)), &w.all()).await;
    // The plan's own re-meet, over a sealed end, changes nothing.
    let mut tx = pool.begin().await.expect("begin");
    let meet = PrivatizationRepository::recompute_boundary_meet_conn(&mut tx, &[w.a])
        .await
        .expect("re-meet");
    tx.commit().await.expect("commit");
    assert_eq!(meet.updated, 0, "a repeated re-meet writes no held edge");
    assert_eq!(meet.held.len(), 1);
    assert!(meet.held[0].unmet, "the plan still reports it");
    assert_held(&pool, edge, (w.h, Some(w.k)), &w.all()).await;

    sqlx::query("DELETE FROM claim_encryption WHERE claim_id = $1")
        .bind(w.a)
        .execute(&pool)
        .await
        .expect("unseal");
    widen(&pool, "claims", w.a).await;
    assert_eq!(tuple(&pool, edge).await, t(w.h, Some(w.k)));
}

/// Publicize on the application role, while the edge is held: it is never
/// refused; the hold stays while the other end still leaves no room, and ends
/// when it does. The declaration is not widened by either.
#[sqlx::test(migrations = "../../migrations")]
async fn publicize_while_held(pool: PgPool) {
    let w = world(&pool).await;
    let own = fixture::seed_group_claim(&pool, w.gg, w.g, "G's own claim").await;
    // Another person's claim: public now, narrowed to their own group below.
    let (xx, x) = fixture::seed_agent_with_group(&pool, "group-x").await;
    let theirs = fixture::seed_public_claim(&pool, xx, "X's own claim").await;
    let mut all = w.all().to_vec();
    all.push(x);
    let co = declare_claims(&pool, own, theirs, w.h, None).await;
    assert_eq!(
        tuple(&pool, co).await,
        t(w.g, Some(w.h)),
        "450's orientation"
    );
    // A second edge, whose other end leaves no room by itself.
    let two = fixture::seed_public_claim(&pool, w.author, "claim C").await;
    let both = declare_claims(&pool, own, two, w.h, Some(w.g)).await;
    narrow(&pool, &[theirs, two], x).await;
    assert_held(&pool, co, (w.h, None), &all).await;
    assert_held(&pool, both, (w.h, Some(w.g)), &all).await;

    // Whoever publicizes is a registered person.
    fixture::make_human_operator(&pool, w.gg).await;
    fixture::make_human_operator(&pool, xx).await;
    publicize(&pool, w.gg, own).await;

    assert_eq!(
        tuple(&pool, co).await,
        t(w.h, Some(x)),
        "room again: the declaration beside the private end"
    );
    assert_held(&pool, both, (w.h, Some(w.g)), &all).await;
    publicize(&pool, xx, theirs).await;
    widen(&pool, "claims", two).await;
    assert_eq!(tuple(&pool, co).await, t(w.h, None));
    assert_eq!(tuple(&pool, both).await, t(w.h, Some(w.g)));
}

/// The application role's own verbs, each by the person whose claim it is:
/// a share, and a narrow back to the team, that leave a declared edge no room
/// go through and hold it, and the narrow that undoes the share restores it.
/// An edge on the claim's evidence, which narrow re-meets itself, is held like
/// the others; an undeclared one is NOT, though narrow passes its tuple to the
/// same helper as a stand-in for a declaration.
#[sqlx::test(migrations = "../../migrations")]
async fn share_and_narrow_are_not_blocked(pool: PgPool) {
    let w = world(&pool).await;
    let (me, home) = fixture::seed_human_operator(&pool, "person").await;
    let team = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO groups (id, display_name, did_key, public_key, kind) \
         VALUES ($1, 'team', 'did:epigraph:test-team:' || $1::text, $2, 'team')",
    )
    .bind(team)
    .bind(team.as_bytes().repeat(2))
    .execute(&pool)
    .await
    .expect("seed team");
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'admin'), ($1, $3, ''::bytea, 0, 'reader')",
    )
    .bind(team)
    .bind(me)
    .bind(w.gg)
    .execute(&pool)
    .await
    .expect("seed team members");
    let mut all = w.all().to_vec();
    all.extend([team, home]);
    let narrow_sql = |claim: Uuid, to: &str| {
        format!(
            "SELECT claim_id, outcome FROM public.epigraph_narrow_claims(\
                 ARRAY['{claim}']::uuid[], '{to}', 'keep it closer')"
        )
    };

    let draft = fixture::seed_group_claim(&pool, me, home, "my draft").await;
    let edge = declare_claims(&pool, draft, w.b, w.h, Some(home)).await;
    let declared = (w.h, Some(home));
    assert_eq!(tuple(&pool, edge).await, t(home, Some(w.h)));
    let share = format!(
        "SELECT claim_id, outcome FROM public.epigraph_share_claims_with_team(\
             ARRAY['{draft}']::uuid[], $1, 'share the draft')"
    );
    let out = act(&pool, me, &share, Some(team)).await;
    assert_eq!(owner_of(&pool, draft).await, team, "not refused: {out:?}");
    assert_held(&pool, edge, declared, &all).await;
    let out = act(&pool, me, &narrow_sql(draft, "private"), None).await;
    assert_eq!(out, vec![(draft, "narrowed".to_string())]);
    assert_eq!(tuple(&pool, edge).await, t(w.h, Some(home)), "restored");

    let note = fixture::seed_group_claim(&pool, me, team, "the team's note").await;
    let evidence = fixture::seed_evidence(&pool, note, "document").await;
    publicize(&pool, me, note).await;
    let none = || serde_json::json!({});
    let on_claim = declare_claims(&pool, note, w.b, w.h, Some(w.k)).await;
    let (from, to) = ((evidence, "evidence"), (w.b, "claim"));
    let on_evidence = declare(&pool, from, to, w.h, Some(w.k), none()).await;
    // Undeclared, and put on a tuple that is not its endpoints' meet.
    let off: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'evidence', 'cites') RETURNING id",
    )
    .bind(w.b)
    .bind(evidence)
    .fetch_one(&pool)
    .await
    .expect("an undeclared edge");
    sqlx::query(
        "UPDATE edges SET visibility = 'group', owner_group_id = $2, co_owner_group_id = $3 \
          WHERE id = $1",
    )
    .bind(off)
    .bind(w.h)
    .bind(w.k)
    .execute(&pool)
    .await
    .expect("off its meet");
    assert_eq!(declaration(&pool, off).await, (None, None));

    let out = act(&pool, me, &narrow_sql(note, "group"), None).await;
    assert_eq!(out, vec![(note, "narrowed".to_string())]);
    for e in [on_claim, on_evidence] {
        assert_held(&pool, e, (w.h, Some(w.k)), &all).await;
    }
    assert_eq!(
        tuple(&pool, off).await,
        t(w.h, Some(team)),
        "never held: 284's answer for that tuple, as before 470"
    );
}

async fn owner_of(pool: &PgPool, claim: Uuid) -> Uuid {
    sqlx::query_scalar("SELECT owner_group_id FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("claim owner")
}

/// A frame has no edge re-meet of its own, and a workflow's never writes an
/// edge whose ends became public: a declared edge follows either all the same,
/// into a hold and out of it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_hold_ends_with_any_endpoint_type(pool: PgPool) {
    let w = world(&pool).await;
    let frame = public_frame(&pool, "held-470").await;
    let workflow = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO workflows (id, canonical_name, goal, generation, metadata, visibility, \
                                owner_group_id) \
         VALUES ($1, 'held-470', 'a plan', 0, '{}'::jsonb, 'public', $2)",
    )
    .bind(workflow)
    .bind(WORLD)
    .execute(&pool)
    .await
    .expect("seed a workflow");

    for (table, ty, id) in [
        ("frames", "frame", frame),
        ("workflows", "workflow", workflow),
    ] {
        let none = serde_json::json!({});
        let edge = declare(&pool, (w.a, "claim"), (id, ty), w.h, None, none).await;
        re_own(&pool, table, id, w.g2).await;
        assert_eq!(tuple(&pool, edge).await, t(w.h, Some(w.g2)), "{table}");
        narrow(&pool, &[w.a], w.g).await;
        assert_held(&pool, edge, (w.h, None), &w.all()).await;

        widen(&pool, table, id).await;
        assert_eq!(tuple(&pool, edge).await, t(w.h, Some(w.g)), "{table}");
        re_own(&pool, table, id, w.g2).await;
        assert_held(&pool, edge, (w.h, None), &w.all()).await;
        widen(&pool, table, id).await;
        widen(&pool, "claims", w.a).await;
        assert_eq!(tuple(&pool, edge).await, t(w.h, None), "{table}");
    }
}

/// An edge whose other endpoint was deleted takes no update that changes who
/// reads it (530), so it stays held. It can be edited, and the remaining
/// endpoint still changes freely.
#[sqlx::test(migrations = "../../migrations")]
async fn a_held_edge_with_a_deleted_end_blocks_no_change(pool: PgPool) {
    let w = world(&pool).await;
    let frame = public_frame(&pool, "held-470-gone").await;
    let none = serde_json::json!({});
    let ends = ((w.a, "claim"), (frame, "frame"));
    let edge = declare(&pool, ends.0, ends.1, w.h, Some(w.k), none).await;
    narrow(&pool, &[w.a], w.g).await;
    assert_held(&pool, edge, (w.h, Some(w.k)), &w.all()).await;
    sqlx::query("DELETE FROM frames WHERE id = $1")
        .bind(frame)
        .execute(&pool)
        .await
        .expect("delete the frame");
    // Public ends leave room for the declaration, so this move would end the
    // hold: it is refused for the end that is gone, which it does not touch.
    let r = sqlx::query("UPDATE edges SET source_id = $2 WHERE id = $1")
        .bind(edge)
        .bind(w.b)
        .execute(&pool)
        .await;
    let (code, message) = refusal(r);
    assert_eq!(code, "23503", "CALIBRATION: the edge dangles");
    assert!(message.contains(&frame.to_string()), "{message}");
    sqlx::query("UPDATE edges SET properties = '{\"n\": 1}'::jsonb WHERE id = $1")
        .bind(edge)
        .execute(&pool)
        .await
        .expect("an edit that leaves the readers alone");
    assert_held(&pool, edge, (w.h, Some(w.k)), &w.all()).await;

    sqlx::query("UPDATE claims SET owner_group_id = $2 WHERE id = $1")
        .bind(w.a)
        .bind(w.g2)
        .execute(&pool)
        .await
        .expect("a re-own is never refused");
    widen(&pool, "claims", w.a).await;
    assert_held(&pool, edge, (w.h, Some(w.k)), &w.all()).await;
}

/// Every endpoint type `epigraph_node_tenancy` reads a row for has the
/// trigger, with its own type as the argument.
#[sqlx::test(migrations = "../../migrations")]
async fn every_endpoint_table_ends_a_hold(pool: PgPool) {
    let types: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT m[1] FROM pg_proc p, \
                regexp_matches(p.prosrc, 'p_type = ''([a-z_]+)''', 'g') m \
          WHERE p.oid = 'public.epigraph_node_tenancy(uuid, text)'::regprocedure ORDER BY 1",
    )
    .fetch_all(&pool)
    .await
    .expect("the typed endpoints");
    assert!(types.len() >= 11, "CALIBRATION: {types:?}");
    let covered: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT trim(trailing '\\000' from encode(tgargs, 'escape')) FROM pg_trigger \
          WHERE tgfoid = 'public.epigraph_declared_edges_follow()'::regprocedure ORDER BY 1",
    )
    .fetch_all(&pool)
    .await
    .expect("the triggers");
    assert_eq!(covered, types);
}

/// An analysis follows the claims it concludes on (472), and a declared edge
/// onto it follows the analysis: held while the analysis's group leaves no room
/// for the declaration, restored when its conclusion is published again. An
/// edge with room keeps its declaration and gains the analysis's group.
#[sqlx::test(migrations = "../../migrations")]
async fn a_declared_edge_onto_an_analysis_follows_it(pool: PgPool) {
    let w = world(&pool).await;
    let analysis: Uuid = sqlx::query_scalar(
        "INSERT INTO analyses (analysis_type, method_description, agent_id, concluded_claim_ids) \
         VALUES ('t', 'm', $1, ARRAY[$2]::uuid[]) RETURNING id",
    )
    .bind(w.author)
    .bind(w.a)
    .fetch_one(&pool)
    .await
    .expect("an analysis of a public claim");
    let none = || serde_json::json!({});
    let to = (analysis, "analysis");
    let full = declare(&pool, (w.b, "claim"), to, w.h, Some(w.k), none()).await;
    let room = declare(&pool, (w.b, "claim"), to, w.h, None, none()).await;
    assert_eq!(tuple(&pool, full).await, t(w.h, Some(w.k)), "CALIBRATION");

    narrow(&pool, &[w.a], w.g).await;
    let owner: Uuid = sqlx::query_scalar("SELECT owner_group_id FROM analyses WHERE id = $1")
        .bind(analysis)
        .fetch_one(&pool)
        .await
        .expect("the analysis");
    assert_eq!(owner, w.g, "CALIBRATION: the analysis followed its claim");
    assert_held(&pool, full, (w.h, Some(w.k)), &w.all()).await;
    let (a, vis, b) = tuple(&pool, room).await;
    assert_eq!(vis, "group");
    let mut owners = [Some(a), b];
    owners.sort();
    let mut both = [Some(w.h), Some(w.g)];
    both.sort();
    assert_eq!(owners, both, "the declared group and the analysis's");

    widen(&pool, "claims", w.a).await;
    assert_eq!(tuple(&pool, full).await, t(w.h, Some(w.k)));
    assert_eq!(tuple(&pool, room).await, t(w.h, None));
    assert!(reads(&pool, &[w.h, w.k], full).await);
}

/// Two transactions each move ONE end. The second waits for the edge's row and
/// then sees both moves, so the edge is held, not left on one end's groups.
#[sqlx::test(migrations = "../../migrations")]
async fn two_concurrent_moves_hold_the_edge(pool: PgPool) {
    let w = world(&pool).await;
    let edge = declare_claims(&pool, w.a, w.b, w.h, None).await;
    let mut first = pool.begin().await.expect("begin");
    PrivatizationRepository::restrict_claims_conn(&mut first, &[w.a], w.g)
        .await
        .expect("the first move");
    let (p, b, g2) = (pool.clone(), w.b, w.g2);
    let second = tokio::spawn(async move { narrow(&p, &[b], g2).await });
    wait_for_lock(&pool, "transactionid").await;
    first.commit().await.expect("commit the first");
    second.await.expect("the second move");
    assert_held(&pool, edge, (w.h, None), &w.all()).await;
}

/// Wait until a backend of this database waits for a lock of `kind`.
async fn wait_for_lock(pool: &PgPool, kind: &str) {
    for _ in 0..200 {
        let waiting: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                             WHERE datname = current_database() AND wait_event_type = 'Lock' \
                               AND wait_event = $1)",
        )
        .bind(kind)
        .fetch_one(pool)
        .await
        .expect("pg_stat_activity");
        if waiting {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("CALIBRATION: nothing waits for a {kind} lock");
}

async fn public_frame(pool: &PgPool, name: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses, visibility, owner_group_id) \
         VALUES ($1, ARRAY['h0','h1']::text[], 'public', $2) RETURNING id",
    )
    .bind(name)
    .bind(WORLD)
    .fetch_one(pool)
    .await
    .expect("seed a frame")
}

/// A held edge is settled by one session while another changes its other
/// endpoint and waits for the edge. The second then decides from both
/// endpoints as they are: for a frame endpoint, and for a claim.
#[sqlx::test(migrations = "../../migrations")]
async fn a_change_waiting_for_a_settled_edge_counts_both_ends(pool: PgPool) {
    let w = world(&pool).await;
    let frame = public_frame(&pool, "held-470-wait").await;
    for (table, ty, other) in [("frames", "frame", frame), ("claims", "claim", w.b)] {
        let none = serde_json::json!({});
        let edge = declare(&pool, (w.a, "claim"), (other, ty), w.h, None, none).await;
        re_own(&pool, table, other, w.g2).await;
        re_own(&pool, "claims", w.a, w.g).await;
        assert_held(&pool, edge, (w.h, None), &w.all()).await;

        // The first session opens the claim: the edge names G2 beside H.
        let mut first = pool.begin().await.expect("begin");
        sqlx::query("SET LOCAL epigraph.allow_declassify = 'yes'")
            .execute(&mut *first)
            .await
            .expect("allow declassify");
        sqlx::query("UPDATE claims SET visibility = 'public', owner_group_id = $2 WHERE id = $1")
            .bind(w.a)
            .bind(WORLD)
            .execute(&mut *first)
            .await
            .expect("open the claim");
        // The second gives the other endpoint to K, and waits.
        let (p, k) = (pool.clone(), w.k);
        let second = tokio::spawn(async move { re_own(&p, table, other, k).await });
        wait_for_lock(&pool, "transactionid").await;
        first.commit().await.expect("commit the first");
        second.await.expect("the second change");
        assert_eq!(
            tuple(&pool, edge).await,
            t(w.h, Some(w.k)),
            "{table}: the endpoint's new group is kept"
        );
        assert!(!reads(&pool, &[w.h, w.g2], edge).await);
        widen(&pool, table, other).await;
        assert_eq!(tuple(&pool, edge).await, t(w.h, None), "{table}");
    }
}

/// Two endpoints change at once, and the first session settles the edge before
/// it can see the other's change. The second session's change still counts:
/// its endpoint's row is changed, but its edge triggers run only after the
/// first session has committed (a test trigger holds them back).
#[sqlx::test(migrations = "../../migrations")]
async fn an_edge_settled_before_the_other_change_is_seen_is_settled_again(pool: PgPool) {
    let w = world(&pool).await;
    sqlx::raw_sql(
        "CREATE FUNCTION public.probe_470_wait() RETURNS trigger LANGUAGE plpgsql AS $$ \
         BEGIN PERFORM pg_advisory_xact_lock(470); RETURN NULL; END $$; \
         CREATE TRIGGER aaa_probe_470 AFTER UPDATE ON public.frames \
             FOR EACH ROW EXECUTE FUNCTION public.probe_470_wait();",
    )
    .execute(&pool)
    .await
    .expect("the test's own trigger");
    let frame = public_frame(&pool, "held-470-early").await;
    let none = serde_json::json!({});
    let ends = ((w.a, "claim"), (frame, "frame"));
    let edge = declare(&pool, ends.0, ends.1, w.h, Some(w.k), none).await;
    re_own(&pool, "claims", w.a, w.g).await;
    assert_held(&pool, edge, (w.h, Some(w.k)), &w.all()).await;

    let mut first = pool.begin().await.expect("begin");
    sqlx::raw_sql("SELECT pg_advisory_xact_lock(470); SET LOCAL epigraph.allow_declassify = 'yes'")
        .execute(&mut *first)
        .await
        .expect("hold the second session back");
    let (p, g2) = (pool.clone(), w.g2);
    let second = tokio::spawn(async move { re_own(&p, "frames", frame, g2).await });
    wait_for_lock(&pool, "advisory").await;
    sqlx::query("UPDATE claims SET visibility = 'public', owner_group_id = $2 WHERE id = $1")
        .bind(w.a)
        .bind(WORLD)
        .execute(&mut *first)
        .await
        .expect("open the claim");
    let settled: Option<Uuid> =
        sqlx::query_scalar("SELECT co_owner_group_id FROM edges WHERE id = $1")
            .bind(edge)
            .fetch_one(&mut *first)
            .await
            .expect("the first session's view");
    assert_eq!(settled, Some(w.k), "CALIBRATION: settled without the frame");
    first.commit().await.expect("commit the first");
    second.await.expect("the second change");
    assert_held(&pool, edge, (w.h, Some(w.k)), &w.all()).await;
    widen(&pool, "frames", frame).await;
    assert_eq!(tuple(&pool, edge).await, t(w.h, Some(w.k)));
}

/// Open `claim` inside `tx`, which stays open.
async fn open_in(tx: &mut PgConnection, claim: Uuid) {
    sqlx::query("SET LOCAL epigraph.allow_declassify = 'yes'")
        .execute(&mut *tx)
        .await
        .expect("allow declassify");
    sqlx::query("UPDATE claims SET visibility = 'public', owner_group_id = $2 WHERE id = $1")
        .bind(claim)
        .bind(WORLD)
        .execute(&mut *tx)
        .await
        .expect("open the claim");
}

/// A re-meet of `claim`'s edges, which changes no endpoint, in its own session.
fn re_meet(pool: &PgPool, claim: Uuid) -> tokio::task::JoinHandle<Result<u64, String>> {
    let pool = pool.clone();
    tokio::spawn(async move {
        let mut tx = pool.begin().await.expect("begin");
        let n = PrivatizationRepository::recompute_boundary_meet_conn(&mut tx, &[claim])
            .await
            .map_err(|e| format!("{e:?}"))?
            .updated;
        tx.commit().await.expect("commit");
        Ok(n)
    })
}

/// A re-meet that waits behind an uncommitted change of the other endpoint
/// computes from that endpoint as the change left it. It is not refused for a
/// group the endpoint has left, on a held edge and on one with room.
#[sqlx::test(migrations = "../../migrations")]
async fn a_re_meet_waiting_for_a_neighbours_change_counts_it(pool: PgPool) {
    let w = world(&pool).await;
    let edge = declare_claims(&pool, w.a, w.b, w.h, None).await;
    for other in [Some(w.g2), None] {
        re_own(&pool, "claims", w.a, w.g).await;
        match other {
            Some(g2) => {
                re_own(&pool, "claims", w.b, g2).await;
                assert_held(&pool, edge, (w.h, None), &w.all()).await;
            }
            None => {
                widen(&pool, "claims", w.b).await;
                assert_eq!(tuple(&pool, edge).await, t(w.h, Some(w.g)));
            }
        }
        let mut first = pool.begin().await.expect("begin");
        open_in(&mut first, w.a).await;
        let second = re_meet(&pool, w.b);
        wait_for_lock(&pool, "transactionid").await;
        first.commit().await.expect("commit the first");
        let r = second.await.expect("join");
        assert_eq!(r, Ok(0), "the first session settled the edge");
        assert_eq!(tuple(&pool, edge).await, t(w.h, other));
        assert_eq!(declaration(&pool, edge).await, (Some(w.h), None));
    }
}

/// A change of one endpoint locks its declared edges first and re-meets the
/// others after. A re-meet of the other endpoint in between locks the declared
/// ones only, so the two do not deadlock, although the derived edge between
/// the same claims has the lowest id.
#[sqlx::test(migrations = "../../migrations")]
async fn a_re_meet_does_not_deadlock_with_one_endpoints_change(pool: PgPool) {
    let w = world(&pool).await;
    // After `claims_declared_edges_follow`, before the statement's re-meet.
    sqlx::raw_sql(
        "CREATE FUNCTION public.probe_470_between() RETURNS trigger LANGUAGE plpgsql AS $$ \
         BEGIN PERFORM pg_advisory_xact_lock(461); RETURN NULL; END $$; \
         CREATE TRIGGER claims_e_probe_470 AFTER UPDATE ON public.claims \
             FOR EACH ROW EXECUTE FUNCTION public.probe_470_between();",
    )
    .execute(&pool)
    .await
    .expect("the test's own trigger");
    let derived = Uuid::from_u128(0x460);
    sqlx::query(
        "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, $2, 'claim', $3, 'claim', 'supports')",
    )
    .bind(derived)
    .bind(w.a)
    .bind(w.b)
    .execute(&pool)
    .await
    .expect("a derived edge");
    let one = declare_claims(&pool, w.a, w.b, w.h, None).await;
    let two = declare_claims(&pool, w.b, w.a, w.h, None).await;

    let mut gate = pool.begin().await.expect("begin");
    sqlx::query("SELECT pg_advisory_xact_lock(461)")
        .execute(&mut *gate)
        .await
        .expect("hold the first session back");
    let (p, a, g) = (pool.clone(), w.a, w.g);
    let first = tokio::spawn(async move { re_own(&p, "claims", a, g).await });
    wait_for_lock(&pool, "advisory").await;
    let second = re_meet(&pool, w.b);
    wait_for_lock(&pool, "transactionid").await;
    gate.commit().await.expect("let the first session go on");
    first.await.expect("the endpoint's change");
    assert_eq!(second.await.expect("join"), Ok(0));
    for edge in [one, two] {
        assert_eq!(tuple(&pool, edge).await, t(w.h, Some(w.g)));
    }
    assert_eq!(tuple(&pool, derived).await, t(w.g, None));
}

/// A transaction that changes TWO endpoints takes their edges in its own
/// order, and a re-meet of the claim they share takes them by id. In opposite
/// orders one side is rolled back (40P01); it can be repeated, and every edge
/// ends on its rule.
#[sqlx::test(migrations = "../../migrations")]
async fn two_endpoint_changes_against_a_re_meet_roll_one_side_back(pool: PgPool) {
    let w = world(&pool).await;
    let c = fixture::seed_public_claim(&pool, w.author, "claim C").await;
    let on_a = declare_claims(&pool, w.a, c, w.h, None).await;
    let on_b = declare_claims(&pool, w.b, c, w.h, None).await;
    // The first session starts with the endpoint of the HIGHER edge.
    let (early, late) = if on_a > on_b { (w.a, w.b) } else { (w.b, w.a) };
    let mut first = pool.begin().await.expect("begin");
    let change = format!("UPDATE claims {RE_OWN}");
    sqlx::query(&change)
        .bind(early)
        .bind(w.g)
        .execute(&mut *first)
        .await
        .expect("the first endpoint");
    let second = re_meet(&pool, c);
    wait_for_lock(&pool, "transactionid").await;
    let changed = sqlx::query(&change)
        .bind(late)
        .bind(w.g)
        .execute(&mut *first)
        .await;
    let changed = match changed {
        Ok(_) => {
            first.commit().await.expect("commit the first");
            true
        }
        Err(e) => {
            assert_eq!(refusal(Err::<(), _>(e)).0, "40P01");
            first.rollback().await.expect("rollback");
            false
        }
    };
    let met = second.await.expect("join");
    match &met {
        Ok(_) => assert!(!changed, "CALIBRATION: the orders did not cross"),
        Err(e) => assert!(changed && e.contains("40P01"), "{e}"),
    }
    if changed {
        assert_eq!(re_meet(&pool, c).await.expect("join"), Ok(0));
    } else {
        for edge in [on_a, on_b] {
            assert_eq!(tuple(&pool, edge).await, t(w.h, None));
        }
        re_own(&pool, "claims", early, w.g).await;
        re_own(&pool, "claims", late, w.g).await;
    }
    for edge in [on_a, on_b] {
        assert_eq!(tuple(&pool, edge).await, t(w.h, Some(w.g)));
    }
}

/// An update of a declared edge that would leave out an endpoint's own group
/// keeps it: a re-meet can have read the endpoints before another change.
#[sqlx::test(migrations = "../../migrations")]
async fn an_update_keeps_the_endpoints_groups(pool: PgPool) {
    let w = world(&pool).await;
    let edge = declare_claims(&pool, w.a, w.b, w.h, None).await;
    re_own(&pool, "claims", w.a, w.g).await;
    sqlx::query("UPDATE edges SET owner_group_id = $2, co_owner_group_id = NULL WHERE id = $1")
        .bind(edge)
        .bind(w.h)
        .execute(&pool)
        .await
        .expect("within the declaration");
    assert_eq!(tuple(&pool, edge).await, t(w.h, Some(w.g)));
    // A group that is neither declared nor an endpoint's is refused.
    assert_ten10(refusal(narrow_edge(&pool, edge, w.g2, false).await));
    assert_eq!(tuple(&pool, edge).await, t(w.h, Some(w.g)));
    // Between public ends a declared edge is narrowed by declaring it so.
    widen(&pool, "claims", w.a).await;
    narrow_edge(&pool, edge, w.k, true)
        .await
        .expect("narrow the edge");
    assert_eq!(tuple(&pool, edge).await, t(w.h, Some(w.k)));
}

/// A narrowing written to an edge itself is either declared, and then outlives
/// every change of an endpoint, or refused with nothing changed: for a frame
/// and a claim endpoint, private to the declared group and to another.
#[sqlx::test(migrations = "../../migrations")]
async fn a_narrowing_is_declared_or_refused(pool: PgPool) {
    let w = world(&pool).await;
    let frame = public_frame(&pool, "narrowed-470").await;
    for (table, ty, other) in [("frames", "frame", frame), ("claims", "claim", w.b)] {
        for via in [w.h, w.g] {
            let none = serde_json::json!({});
            let edge = declare(&pool, (w.a, "claim"), (other, ty), w.h, None, none).await;
            assert_ten10(refusal(narrow_edge(&pool, edge, w.k, false).await));
            // Nor is the declaration written without the tuple.
            let alone = "UPDATE edges SET declared_co_owner_group_id = $2 WHERE id = $1";
            let r = sqlx::query(alone).bind(edge).bind(w.k).execute(&pool).await;
            let (code, message) = refusal(r);
            assert_eq!(code, "42501", "{message}");
            assert!(message.starts_with("TEN08: "), "{message}");
            assert_says_how_to_narrow(&message);
            assert_eq!(declaration(&pool, edge).await, (Some(w.h), None));
            assert_eq!(tuple(&pool, edge).await, t(w.h, None), "nothing changed");

            narrow_edge(&pool, edge, w.k, true)
                .await
                .expect("a declared narrowing");
            assert_eq!(declaration(&pool, edge).await, (Some(w.h), Some(w.k)));
            re_own(&pool, table, other, via).await;
            assert!(!reads(&pool, &[w.h, w.g], edge).await, "{table}");
            if via == w.g {
                assert_held(&pool, edge, (w.h, Some(w.k)), &w.all()).await;
            }
            widen(&pool, table, other).await;
            assert_eq!(tuple(&pool, edge).await, t(w.h, Some(w.k)), "{table}");
            assert!(!reads(&pool, &[w.h, w.g], edge).await, "{table}");
        }
    }
}

/// A group an edge names only because an endpoint belonged to it leaves with
/// that endpoint, and is not taken for a narrowing: when both endpoints change
/// in one statement, and when the edge is re-pointed.
#[sqlx::test(migrations = "../../migrations")]
async fn a_former_endpoints_group_is_not_a_narrowing(pool: PgPool) {
    let w = world(&pool).await;
    let one = public_frame(&pool, "former-470-one").await;
    let two = public_frame(&pool, "former-470-two").await;
    re_own(&pool, "frames", two, w.k).await;
    let none = serde_json::json!({});
    let ends = ((one, "frame"), (two, "frame"));
    let edge = declare(&pool, ends.0, ends.1, w.h, None, none).await;
    assert!(reads(&pool, &[w.h, w.k], edge).await, "CALIBRATION");
    assert!(!reads(&pool, &[w.h], edge).await, "CALIBRATION");
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SET LOCAL epigraph.allow_declassify = 'yes'")
        .execute(&mut *tx)
        .await
        .expect("allow declassify");
    sqlx::query(
        "UPDATE frames SET visibility = CASE WHEN id = $1 THEN 'group' ELSE 'public' END, \
                owner_group_id = CASE WHEN id = $1 THEN $3 ELSE $4 END \
          WHERE id IN ($1, $2)",
    )
    .bind(one)
    .bind(two)
    .bind(w.g)
    .bind(WORLD)
    .execute(&mut *tx)
    .await
    .expect("both endpoints change");
    tx.commit().await.expect("commit");
    assert!(reads(&pool, &[w.h, w.g], edge).await);
    assert!(!reads(&pool, &[w.h, w.k], edge).await);

    let edge = declare_claims(&pool, w.a, w.b, w.h, None).await;
    re_own(&pool, "claims", w.a, w.g).await;
    let c = fixture::seed_public_claim(&pool, w.author, "claim C").await;
    sqlx::query("UPDATE edges SET source_id = $2 WHERE id = $1")
        .bind(edge)
        .bind(c)
        .execute(&pool)
        .await
        .expect("a re-point that leaves room");
    assert_eq!(tuple(&pool, edge).await, t(w.h, None));
}

/// The migration's own measuring query lists an edge narrowed before it with
/// no record, and no other declared edge; the action it names settles the row.
#[sqlx::test(migrations = "../../migrations")]
async fn the_header_query_lists_an_unrecorded_narrowing(pool: PgPool) {
    let w = world(&pool).await;
    let held = declare_claims(&pool, w.a, w.b, w.h, Some(w.k)).await;
    narrow(&pool, &[w.a], w.g).await;
    assert_held(&pool, held, (w.h, Some(w.k)), &w.all()).await;
    let c = fixture::seed_public_claim(&pool, w.author, "claim C").await;
    let followed = declare_claims(&pool, w.a, c, w.h, None).await;
    assert!(reads(&pool, &[w.h, w.g], followed).await, "CALIBRATION");
    let edge = declare_claims(&pool, w.b, c, w.h, None).await;

    let sql = repo_file("migrations/470_declared_edge_hold.sql");
    let from = sql
        .find("SELECT e.id, e.relationship, x.g AS extra_group")
        .expect("the header has the query");
    let query: String = sql[from..=from + sql[from..].find(';').expect("its end")]
        .lines()
        .map(|l| l.trim_start_matches("--").to_string() + "\n")
        .collect();
    let listed = || async {
        sqlx::query_as::<_, (Uuid, String, Uuid, Uuid, Option<Uuid>)>(&query)
            .fetch_all(&pool)
            .await
            .expect("the header's query runs")
            .into_iter()
            .map(|r| (r.0, r.2))
            .collect::<Vec<_>>()
    };
    assert_eq!(listed().await, vec![]);

    // The narrowing as it could be written before 470.
    let guard = "TRIGGER edges_tenancy_declared_guard";
    sqlx::raw_sql(&format!("ALTER TABLE edges DISABLE {guard}"))
        .execute(&pool)
        .await
        .expect("without the guard");
    narrow_edge(&pool, edge, w.k, false).await.expect("narrow");
    sqlx::raw_sql(&format!("ALTER TABLE edges ENABLE {guard}"))
        .execute(&pool)
        .await
        .expect("with the guard");
    assert_eq!(listed().await, vec![(edge, w.k)]);

    sqlx::query("UPDATE edges SET declared_co_owner_group_id = $2 WHERE id = $1")
        .bind(edge)
        .bind(w.k)
        .execute(&pool)
        .await
        .expect("the action it names");
    assert_eq!(listed().await, vec![]);
    assert_eq!(tuple(&pool, edge).await, t(w.h, Some(w.k)));
}

/// An event about a held edge is listed to no viewer of its groups, and is
/// listed again when the hold ends.
#[sqlx::test(migrations = "../../migrations")]
async fn a_held_edges_events_are_hidden_with_it(pool: PgPool) {
    let w = world(&pool).await;
    let edge = declare_claims(&pool, w.a, w.b, w.h, None).await;
    let event = EventRepository::insert(
        &pool,
        "edge.updated",
        None,
        &serde_json::json!({ "edge_id": edge }),
    )
    .await
    .expect("seed event");
    // A reader of every group involved.
    for g in [w.k, w.g, w.g2] {
        sqlx::query(
            "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
             VALUES ($1, $2, ''::bytea, 0, 'reader')",
        )
        .bind(g)
        .bind(w.hh)
        .execute(&pool)
        .await
        .expect("join");
    }
    let app = fixture::downgraded_pool(&pool, "epigraph_app").await;
    // `events` has row security (538): the list runs on a stamped connection.
    let url = fixture::database_url_for(&pool).await;
    let stamped = epigraph_db::ScopedPool::connect_downgraded_for_tests(
        &url,
        epigraph_db::SessionGucMode::Session,
        "epigraph_app",
    )
    .await
    .expect("app-role ScopedPool");
    let viewer = Viewer::resolve(&pool, w.hh).await.expect("resolve viewer");
    let listed = || async {
        let mut read = stamped.read_as(&viewer).await.expect("stamped read");
        EventRepository::list_query(
            &mut *read,
            &viewer,
            &EventQuery {
                limit: 1000,
                ..EventQuery::default()
            },
        )
        .await
        .expect("list_query")
        .iter()
        .any(|r| r.id == event)
    };
    let hidden = || async {
        !EdgeRepository::hidden_edge_ids(&app, &viewer, &[edge])
            .await
            .expect("hidden_edge_ids")
            .is_empty()
    };
    narrow(&pool, &[w.a], w.g).await;
    assert!(listed().await && !hidden().await, "CALIBRATION: readable");
    narrow(&pool, &[w.b], w.g2).await;
    assert_held(&pool, edge, (w.h, None), &w.all()).await;
    assert!(!listed().await && hidden().await);
    widen(&pool, "claims", w.b).await;
    assert!(listed().await && !hidden().await);
}

/// A direct maintenance write cannot end a hold its endpoints still need, and
/// making a held edge public is refused as before (`TEN08`).
#[sqlx::test(migrations = "../../migrations")]
async fn a_direct_write_does_not_end_a_hold(pool: PgPool) {
    let w = world(&pool).await;
    let edge = declare_claims(&pool, w.a, w.b, w.h, Some(w.k)).await;
    narrow(&pool, &[w.a], w.g).await;
    for (owner, co) in [(w.h, Some(w.k)), (w.h, Some(w.g)), (w.g, None)] {
        sqlx::query("UPDATE edges SET owner_group_id = $2, co_owner_group_id = $3 WHERE id = $1")
            .bind(edge)
            .bind(owner)
            .bind(co)
            .execute(&pool)
            .await
            .expect("not refused");
        assert_held(&pool, edge, (w.h, Some(w.k)), &w.all()).await;
    }
    let (code, message) = refusal(
        sqlx::query(
            "UPDATE edges SET visibility = 'public', co_owner_group_id = NULL WHERE id = $1",
        )
        .bind(edge)
        .execute(&pool)
        .await,
    );
    assert_eq!(code, "42501");
    assert!(message.starts_with("TEN08: "), "{message}");
    // An update that is not about tenancy is untouched.
    sqlx::query("UPDATE edges SET properties = '{\"note\": 1}' WHERE id = $1")
        .bind(edge)
        .execute(&pool)
        .await
        .expect("a held edge's other columns");
    assert_held(&pool, edge, (w.h, Some(w.k)), &w.all()).await;
}

/// No edge can be declared private to the reserved group itself, so a hold,
/// which names that group as the co-owner, never names one group twice.
#[sqlx::test(migrations = "../../migrations")]
async fn no_edge_is_declared_to_the_reserved_group(pool: PgPool) {
    let w = world(&pool).await;
    let r = sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            visibility, owner_group_id) \
         VALUES ($1, 'claim', $2, 'claim', 'supports', 'group', $3)",
    )
    .bind(w.a)
    .bind(w.b)
    .bind(NOBODY)
    .execute(&pool)
    .await;
    let (code, message) = refusal(r);
    assert_eq!(code, "23514");
    assert!(
        message.contains("edges_group_needs_real_group"),
        "{message}"
    );
}

/// A role projection edge keeps exactly 450's rule: no hold, no `TEN09`.
#[sqlx::test(migrations = "../../migrations")]
async fn a_role_projection_edge_is_never_held_or_refused(pool: PgPool) {
    let w = world(&pool).await;
    let marker = serde_json::json!({ "source": "role_assignments", "projection": true });
    let edge = declare(&pool, (w.a, "claim"), (w.b, "claim"), w.h, None, marker).await;
    narrow(&pool, &[w.a], w.g).await;
    assert_eq!(tuple(&pool, edge).await, t(w.h, Some(w.g)));
    narrow(&pool, &[w.b], w.g2).await;
    assert_eq!(tuple(&pool, edge).await, t(w.g, Some(w.g2)), "284's rule");
    let c = fixture::seed_group_claim(&pool, w.author, w.k, "claim C").await;
    sqlx::query("UPDATE edges SET source_id = $2 WHERE id = $1")
        .bind(edge)
        .bind(c)
        .execute(&pool)
        .await
        .expect("a projection edge's re-point is not refused");
    assert_eq!(tuple(&pool, edge).await, t(w.k, Some(w.g2)));
}

// ===========================================================================
// 2. A re-point is refused
// ===========================================================================

/// On the application role, by a writer of the edge, at either end; and by a
/// privileged session. Nothing changes. A re-point that leaves room passes.
#[sqlx::test(migrations = "../../migrations")]
async fn a_re_point_that_leaves_no_room_is_refused(pool: PgPool) {
    let w = world(&pool).await;
    let edge = declare_claims(&pool, w.a, w.b, w.h, Some(w.k)).await;
    // The writer reads both declared groups and writes the owner.
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'reader'), ($3, $2, ''::bytea, 0, 'reader')",
    )
    .bind(w.k)
    .bind(w.hh)
    .bind(w.g)
    .execute(&pool)
    .await
    .expect("join");
    let private = fixture::seed_group_claim(&pool, w.gg, w.g, "G's claim").await;
    let open = fixture::seed_public_claim(&pool, w.author, "claim C").await;
    let before = (tuple(&pool, edge).await, ends(&pool, edge).await);

    for column in ["source_id", "target_id"] {
        let sql = format!("UPDATE edges SET {column} = $2 WHERE id = $1");
        let (p, s) = (pool.clone(), sql.clone());
        let hh = w.hh;
        let r = fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
            let v = Viewer::resolve(&p, hh).await.expect("resolve viewer");
            let groups = csv(v.group_bind().expect("scoped viewer"));
            let writable = csv(v.writable_groups());
            set_gucs(&mut conn, &groups, &writable, &hh.to_string()).await;
            let r = sqlx::query(&s)
                .bind(edge)
                .bind(private)
                .execute(&mut *conn)
                .await;
            (conn, r)
        })
        .await;
        assert_ten09(refusal(r));
        let r = sqlx::query(&sql).bind(edge).bind(private).execute(&pool);
        assert_ten09(refusal(r.await));
        assert_eq!((tuple(&pool, edge).await, ends(&pool, edge).await), before);
    }

    sqlx::query("UPDATE edges SET target_id = $2 WHERE id = $1")
        .bind(edge)
        .bind(open)
        .execute(&pool)
        .await
        .expect("a re-point that leaves room");
    assert_eq!(tuple(&pool, edge).await, t(w.h, Some(w.k)));

    // A re-point can change the end's type alone: a frame with the claim's id.
    sqlx::query(
        "INSERT INTO frames (id, name, hypotheses, visibility, owner_group_id) \
         VALUES ($1, 'held-470-type', ARRAY['h0','h1']::text[], 'group', $2)",
    )
    .bind(open)
    .bind(w.g2)
    .execute(&pool)
    .await
    .expect("seed a frame");
    let r = sqlx::query("UPDATE edges SET target_type = 'frame' WHERE id = $1")
        .bind(edge)
        .execute(&pool)
        .await;
    assert_ten09(refusal(r));
    assert_eq!(tuple(&pool, edge).await, t(w.h, Some(w.k)));
}

/// The repository functions that re-point edges: the refusal reaches the
/// caller with its code and the whole act is rolled back.
#[sqlx::test(migrations = "../../migrations")]
async fn the_dedup_and_supersede_re_points_are_refused(pool: PgPool) {
    let w = world(&pool).await;
    let kept = fixture::seed_group_claim(&pool, w.gg, w.g, "the canonical, G's").await;
    for (source, target) in [(w.a, w.b), (w.b, w.a)] {
        let edge = declare_claims(&pool, source, target, w.h, Some(w.k)).await;
        let e = ClaimRepository::mark_duplicate(
            &pool,
            ClaimId::from_uuid(w.a),
            ClaimId::from_uuid(kept),
        )
        .await
        .expect_err("the dedup's re-point");
        assert_eq!(check_code(&e), Some("TEN09"));
        assert_eq!(ends(&pool, edge).await, (source, target));
        let current: bool = sqlx::query_scalar("SELECT is_current FROM claims WHERE id = $1")
            .bind(w.a)
            .fetch_one(&pool)
            .await
            .expect("claim");
        assert!(current, "the act rolled back with it");

        // The supersession's own migration, after a committed act.
        let new = fixture::seed_group_claim(&pool, w.gg, w.g, "the successor, G's").await;
        sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
            .bind(w.a)
            .execute(&pool)
            .await
            .expect("retire");
        sqlx::query("UPDATE claims SET supersedes = $2 WHERE id = $1")
            .bind(new)
            .bind(w.a)
            .execute(&pool)
            .await
            .expect("record the supersession");
        let mut conn = pool.acquire().await.expect("connection");
        let e = ClaimRepository::migrate_superseded_edges_conn(&mut conn, w.a, new)
            .await
            .expect_err("the supersession's re-point");
        assert_eq!(check_code(&e), Some("TEN09"));
        assert_eq!(ends(&pool, edge).await, (source, target));
        // Back to the start for the other end.
        sqlx::query("UPDATE claims SET supersedes = NULL WHERE id = $1")
            .bind(new)
            .execute(&mut *conn)
            .await
            .expect("reset");
        sqlx::query("UPDATE claims SET is_current = true WHERE id = $1")
            .bind(w.a)
            .execute(&mut *conn)
            .await
            .expect("reset");
        sqlx::query("DELETE FROM edges WHERE id = $1")
            .bind(edge)
            .execute(&mut *conn)
            .await
            .expect("reset");
    }
}

/// The listed code of a 23514, which `DbError` carries as `CheckViolation`.
fn check_code(e: &epigraph_db::DbError) -> Option<&'static str> {
    let epigraph_db::DbError::CheckViolation { message, .. } = e else {
        panic!("a 23514 is a CheckViolation: {e:?}");
    };
    epigraph_db::caller_refusal_code(message)
}

/// A HELD edge is moved without a refusal (nobody could see why): still held
/// where there is no room, restored where there is.
#[sqlx::test(migrations = "../../migrations")]
async fn a_held_edge_can_be_re_pointed(pool: PgPool) {
    let w = world(&pool).await;
    let edge = declare_claims(&pool, w.a, w.b, w.h, Some(w.k)).await;
    narrow(&pool, &[w.a], w.g).await;
    let other = fixture::seed_group_claim(&pool, w.author, w.g2, "private to G2").await;
    let open = fixture::seed_public_claim(&pool, w.author, "claim C").await;
    for (to, held) in [(other, true), (open, false)] {
        sqlx::query("UPDATE edges SET source_id = $2 WHERE id = $1")
            .bind(edge)
            .bind(to)
            .execute(&pool)
            .await
            .expect("not refused");
        assert_eq!(ends(&pool, edge).await, (to, w.b));
        if held {
            assert_held(&pool, edge, (w.h, Some(w.k)), &w.all()).await;
        } else {
            assert_eq!(tuple(&pool, edge).await, t(w.h, Some(w.k)));
        }
    }
}

// ===========================================================================
// 3. The undo
// ===========================================================================

fn repo_file(rel: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// Bodies (with owner and ACL), trigger definitions and the column comment.
async fn objects(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT p.proname || ' ' || md5(p.prosrc) || ' ' || pg_get_userbyid(p.proowner) || ' ' \
                || coalesce(p.proacl::text, '-') \
           FROM pg_proc p WHERE p.pronamespace = 'public'::regnamespace \
            AND p.proname IN ('epigraph_edges_declared_guard', 'epigraph_declared_edges_follow') \
         UNION ALL \
         SELECT pg_get_triggerdef(oid) FROM pg_trigger \
          WHERE tgname = 'edges_tenancy_declared_guard' OR tgname LIKE '%declared_edges_follow' \
         UNION ALL \
         SELECT col_description('public.edges'::regclass, attnum) FROM pg_attribute \
          WHERE attrelid = 'public.edges'::regclass AND attname = 'declared_owner_group_id' \
         ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .expect("catalog")
}

/// The undo gives back exactly what 450 made, twice; a held edge stays held;
/// 470 re-applies.
#[sqlx::test(migrations = false)]
async fn the_470_undo_restores_450_and_470_re_applies(pool: PgPool) {
    static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");
    let up_to = |max: i64| sqlx::migrate::Migrator {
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
    };
    let mut conn = pool.acquire().await.expect("acquire");
    up_to(450).run(&mut *conn).await.expect("migrate to 450");
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
    drop(conn);
    // What the batch below calls since 545.
    sqlx::raw_sql(
        "CREATE FUNCTION public.epigraph_lock_claims_for_audience_change(uuid[], uuid[]) \
         RETURNS void LANGUAGE sql AS 'SELECT NULL::void'",
    )
    .execute(&pool)
    .await
    .expect("the later lock function");
    let at_450 = objects(&pool).await;
    let up = repo_file("migrations/470_declared_edge_hold.sql");
    let apply = |sql: String| {
        let pool = pool.clone();
        async move {
            let mut tx = pool.begin().await.expect("begin");
            sqlx::raw_sql(&sql).execute(&mut *tx).await.expect("470");
            tx.commit().await.expect("commit");
        }
    };
    apply(up.clone()).await;
    let at_470 = objects(&pool).await;
    assert_eq!(at_470.len(), at_450.len() + 12, "{at_470:#?}");

    let w = world(&pool).await;
    let edge = declare_claims(&pool, w.a, w.b, w.h, Some(w.k)).await;
    narrow(&pool, &[w.a], w.g).await;
    assert_held(&pool, edge, (w.h, Some(w.k)), &w.all()).await;

    let undo = repo_file("docs/runbooks/470-undo.sql");
    for _ in 0..2 {
        sqlx::raw_sql(&undo).execute(&pool).await.expect("the undo");
        assert_eq!(objects(&pool).await, at_450);
        assert_held(&pool, edge, (w.h, Some(w.k)), &w.all()).await;
    }
    for _ in 0..2 {
        apply(up.clone()).await;
        assert_eq!(objects(&pool).await, at_470);
    }
    widen(&pool, "claims", w.a).await;
    assert_eq!(tuple(&pool, edge).await, t(w.h, Some(w.k)));
}

/// Every function body, trigger, policy, constraint and column of the schema.
async fn whole_schema(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT 'f ' || p.oid::regprocedure::text || ' ' || md5(p.prosrc) FROM pg_proc p \
          WHERE p.pronamespace = 'public'::regnamespace \
         UNION ALL SELECT 't ' || pg_get_triggerdef(oid) FROM pg_trigger WHERE NOT tgisinternal \
         UNION ALL SELECT 'p ' || tablename || ' ' || policyname || coalesce(qual, '') \
                          || coalesce(with_check, '') FROM pg_policies \
         UNION ALL SELECT 'c ' || conrelid::regclass::text || ' ' || conname || ' ' \
                          || pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid <> 0 \
         UNION ALL SELECT 'a ' || attrelid::regclass::text || ' ' || attname FROM pg_attribute \
                    WHERE attnum > 0 AND NOT attisdropped \
                      AND attrelid IN (SELECT oid FROM pg_class \
                                        WHERE relnamespace = 'public'::regnamespace) \
         ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .expect("schema")
}

/// 470's triggers name columns that 426's and 405's undos drop, and a trigger
/// of 472 calls a function that 470's undo drops; 475 is newer than those three,
/// the acts of 476 ask 475's rule, 503 re-states functions of 476, and 516's
/// narrowing calls them.
/// Each undo refuses while a later migration it depends on stands, says to run
/// that one's undo first and changes nothing; after it, all run in their place
/// in the order of undos.
#[sqlx::test(migrations = "../../migrations")]
async fn the_426_and_405_undos_run_only_after_470s(pool: PgPool) {
    let undo_426 = repo_file("docs/runbooks/426-undo.sql");
    let undo_405 = repo_file("docs/runbooks/405-undo.sql");
    let undo_470 = repo_file("docs/runbooks/470-undo.sql");
    let undo_472 = repo_file("docs/runbooks/472-undo.sql");
    let undo_475 = repo_file("docs/runbooks/475-undo.sql");
    let undo_476 = repo_file("docs/runbooks/476-undo.sql");
    let undo_479 = repo_file("docs/runbooks/479-undo.sql");
    let undo_484 = repo_file("docs/runbooks/484-undo.sql");
    let undo_554 = repo_file("docs/runbooks/554-undo.sql");
    let undo_516 = repo_file("docs/runbooks/516-undo.sql");
    let undo_503 = repo_file("docs/runbooks/503-undo.sql");
    // 545 edits bodies of 516, 482 and 479, and 544 re-states 482's.
    for later in [
        repo_file("docs/runbooks/570-undo.sql"),
        repo_file("docs/runbooks/569-undo.sql"),
        repo_file("docs/runbooks/545-undo.sql"),
        repo_file("docs/runbooks/544-undo.sql"),
    ] {
        sqlx::raw_sql(&later)
            .execute(&pool)
            .await
            .expect("the undos of 545 and 544");
    }
    // 517 re-states functions of 503, 476 and 406, so its undo runs next.
    sqlx::raw_sql(&repo_file("docs/runbooks/517-undo.sql"))
        .execute(&pool)
        .await
        .expect("the 517 undo");
    // 494 re-states bodies that 475's, 472's and 426's undos restore or drop, so
    // its undo runs before any of them.
    sqlx::raw_sql(&repo_file("docs/runbooks/494-undo.sql"))
        .execute(&pool)
        .await
        .expect("the 494 undo");
    for (undo, first) in [
        (&undo_426, "470"),
        (&undo_405, "470"),
        (&undo_470, "475"),
        (&undo_475, "476"),
        (&undo_476, "516"),
        (&undo_516, ""),
        (&undo_476, "479"),
        (&undo_554, ""),
        (&undo_484, ""),
        (&undo_479, ""),
        (&undo_476, "503"),
        (&undo_503, ""),
        (&undo_476, ""),
        (&undo_475, ""),
        (&undo_470, "472"),
    ] {
        if first.is_empty() {
            sqlx::raw_sql(undo)
                .execute(&pool)
                .await
                .expect("the undo whose turn it is");
            continue;
        }
        let before = whole_schema(&pool).await;
        let mut conn = pool.acquire().await.expect("acquire").detach();
        let e = sqlx::raw_sql(undo)
            .execute(&mut conn)
            .await
            .expect_err("the later migration still stands");
        let db = e.as_database_error().expect("a database refusal");
        assert_eq!(db.code().as_deref(), Some("55000"), "{db}");
        assert!(
            db.message()
                .contains(&format!("Run {first}-undo.sql first; nothing was changed")),
            "{db}"
        );
        drop(conn);
        assert_eq!(whole_schema(&pool).await, before);
    }
    for (name, undo) in [
        ("546", repo_file("docs/runbooks/546-undo.sql")),
        ("482", repo_file("docs/runbooks/482-undo.sql")),
        ("456", repo_file("docs/runbooks/456-undo.sql")),
        ("455", repo_file("docs/runbooks/455-undo.sql")),
        ("430", repo_file("docs/runbooks/430-undo.sql")),
        ("472", undo_472),
        ("470", undo_470),
        ("426", undo_426),
        ("457", repo_file("docs/runbooks/457-undo.sql")),
        ("519", repo_file("docs/runbooks/519-undo.sql")),
        ("421", repo_file("docs/runbooks/421-undo.sql")),
        ("449", repo_file("docs/runbooks/449-undo.sql")),
        ("491", repo_file("docs/runbooks/491-undo.sql")),
        ("420", repo_file("docs/runbooks/420-undo.sql")),
        ("413", repo_file("docs/runbooks/413-undo.sql")),
        ("406", repo_file("docs/runbooks/406-undo.sql")),
        ("405", undo_405),
    ] {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the {name} undo: {e}"));
    }
    let left: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM information_schema.columns \
          WHERE table_schema = 'public' \
            AND ((table_name = 'agents' AND column_name = 'scope_group_id') \
                 OR (table_name IN ('experiments', 'experiment_results') \
                     AND column_name = 'owner_group_id'))",
    )
    .fetch_one(&pool)
    .await
    .expect("columns");
    assert_eq!(left, 0, "both undos dropped their columns");
}
