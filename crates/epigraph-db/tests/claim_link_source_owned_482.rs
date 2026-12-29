//! Migration 482 (backlog 63018764; ruling 88a74b48, option b): an edge
//! between two public CLAIMS is owned by the owning group of its SOURCE claim,
//! whoever of that group's writers wrote it, and a session that does not write
//! that group is refused (`LNK01`) with nothing written.
//!
//! What these pin, on a fresh database and (for every act of a session) the
//! application role:
//! * who owns such an edge: the source claim's team or person, the stored
//!   source of a two-way relation included; the writer is provenance only. A
//!   source claim the world owns keeps 120's writer-owned edge;
//! * who patches and retires it: any writer of the source claim's group, and
//!   nobody else (not its target's owner, not a reader of the team);
//! * who creates it: the same writers. Anybody else is refused with the coded
//!   message, which names no group;
//! * evidence stated by others on a public claim is untouched;
//! * every other place that decides such an owner agrees: a maintenance
//!   write, publicize, share, narrow, the privatization re-meet, a supersede;
//! * 482 refuses (55000) over foreign bodies, and
//!   `docs/runbooks/482-undo.sql`, applied twice, restores 413's and 455's.
//!
//! The tools' behaviour that rides on it is in
//! `crates/epigraph-mcp/tests/claim_link_source_owned_app_role.rs` and
//! `crates/epigraph-api/tests/claim_link_source_owned_http.rs`.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::repos::privatization::PrivatizationRepository;
use epigraph_db::visibility::Viewer;
use epigraph_db::{DbError, EdgeRepository, RefusalKind};
use sqlx::migrate::Migrator;
use sqlx::{PgConnection, PgPool};
use std::borrow::Cow;
use uuid::Uuid;

static MIGRATOR: Migrator = sqlx::migrate!("../../migrations");

const MIGRATION_482: i64 = 482;
const WORLD: Uuid = Uuid::nil();

/// `md5(prosrc)` of 413's `epigraph_edges_tenancy` and 455's
/// `epigraph_publicize_claims`, the bodies 482 re-states.
const BODY_413_MD5: &str = "aab630ac54ca790bd6609a088ba5e572";
const BODY_455_MD5: &str = "e3a6c51fe83deecafe08e774fe401b8d";

fn csv(ids: &[Uuid]) -> String {
    ids.iter()
        .map(Uuid::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

/// Stamp `conn` for `agent` exactly as `ScopedPool::begin_as` would, or clear
/// the stamp (`None`).
async fn stamp(conn: &mut PgConnection, pool: &PgPool, agent: Option<Uuid>) {
    let (groups, writable, principal) = match agent {
        Some(agent) => {
            let v = Viewer::resolve(pool, agent).await.expect("resolve viewer");
            (
                csv(v.group_bind().expect("scoped viewer")),
                csv(v.writable_groups()),
                agent.to_string(),
            )
        }
        None => (String::new(), String::new(), String::new()),
    };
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

fn sqlstate(e: &sqlx::Error) -> Option<String> {
    e.as_database_error()
        .and_then(sqlx::error::DatabaseError::code)
        .map(|c| c.into_owned())
}

async fn public_claim_in(pool: &PgPool, author: Uuid, group: Uuid, content: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id) \
         VALUES ($1, $2, $3, 0.7, $4, true, 'public', $5)",
    )
    .bind(id)
    .bind(content)
    .bind(id.as_bytes().repeat(2))
    .bind(author)
    .bind(group)
    .execute(pool)
    .await
    .expect("seed a public claim");
    id
}

/// The people of these tests: a team with two writers and one reader, an
/// agent of its own personal group, and the public claims they own.
struct Cast {
    writer: Uuid,
    writer_g: Uuid,
    mate: Uuid,
    reader: Uuid,
    outsider: Uuid,
    outsider_g: Uuid,
    team: Uuid,
    /// Public, the team's.
    team_claim: Uuid,
    /// Public, the outsider's own.
    outsider_claim: Uuid,
    /// Public, the world's.
    world_claim: Uuid,
}

async fn cast(pool: &PgPool) -> Cast {
    let (admin, _) = fixture::seed_human_operator(pool, "482-admin").await;
    let (writer, writer_g) = fixture::seed_human_operator(pool, "482-writer").await;
    let (mate, _) = fixture::seed_human_operator(pool, "482-mate").await;
    let (reader, _) = fixture::seed_human_operator(pool, "482-reader").await;
    let (outsider, outsider_g) = fixture::seed_human_operator(pool, "482-outsider").await;
    let team = fixture::verb_team_group(pool, "482 team", admin).await;
    for (agent, role) in [(writer, "writer"), (mate, "writer"), (reader, "reader")] {
        fixture::verb_team_group_add(pool, team, agent, role).await;
    }
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(!bypassrls, "PREMISE: row security binds epigraph_app");
    Cast {
        writer,
        writer_g,
        mate,
        reader,
        outsider,
        outsider_g,
        team,
        team_claim: public_claim_in(pool, writer, team, "482 the team's claim").await,
        outsider_claim: public_claim_in(pool, outsider, outsider_g, "482 the outsider's claim")
            .await,
        world_claim: fixture::seed_public_claim(pool, writer, "482 a world claim").await,
    }
}

/// `(owner_group_id, visibility, writer_group_id)` of an edge.
type Owned = (Uuid, String, Option<Uuid>);

async fn owned(pool: &PgPool, edge: Uuid) -> Owned {
    sqlx::query_as(
        "SELECT owner_group_id, visibility::text, writer_group_id FROM edges WHERE id = $1",
    )
    .bind(edge)
    .fetch_one(pool)
    .await
    .expect("the edge")
}

/// `agent` (or nobody) links `source` to `target` on the application role,
/// through the repository's own writer.
async fn link(
    pool: &PgPool,
    agent: Option<Uuid>,
    source: (Uuid, &str),
    target: (Uuid, &str),
    relationship: &str,
) -> Result<Uuid, DbError> {
    let p = pool.clone();
    let (st, tt, rel) = (
        source.1.to_string(),
        target.1.to_string(),
        relationship.to_string(),
    );
    fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        stamp(&mut conn, &p, agent).await;
        let r = EdgeRepository::create_if_not_exists_signed_conn(
            &mut conn, None, source.0, &st, target.0, &tt, &rel, None, None, None,
        )
        .await
        .map(|(row, _)| row.id);
        stamp(&mut conn, &p, None).await;
        (conn, r)
    })
    .await
}

async fn claim_link(pool: &PgPool, agent: Uuid, source: Uuid, target: Uuid) -> Uuid {
    link(
        pool,
        Some(agent),
        (source, "claim"),
        (target, "claim"),
        "supports",
    )
    .await
    .expect("the link is written")
}

/// Rows `agent`'s `sql` (`$1` the edge) changes on the application role.
async fn changes(pool: &PgPool, agent: Uuid, sql: &'static str, edge: Uuid) -> u64 {
    let p = pool.clone();
    fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        stamp(&mut conn, &p, Some(agent)).await;
        let n = sqlx::query(sql)
            .bind(edge)
            .execute(&mut *conn)
            .await
            .expect("the statement runs")
            .rows_affected();
        stamp(&mut conn, &p, None).await;
        (conn, n)
    })
    .await
}

async fn edges_between(pool: &PgPool, source: Uuid, target: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM edges WHERE source_id = $1 AND target_id = $2")
        .bind(source)
        .bind(target)
        .fetch_one(pool)
        .await
        .expect("count the edges")
}

const PATCH: &str = "UPDATE edges SET properties = '{\"note\": \"patched\"}' WHERE id = $1";
const RETIRE: &str = "UPDATE edges SET valid_to = now() WHERE id = $1";
const DELETE: &str = "DELETE FROM edges WHERE id = $1";

/// Decisions 1, 2 and 5: the source claim's team or person owns the link and
/// the writer is only recorded; a world source keeps the writer's; the stored
/// source of a two-way relation decides.
#[sqlx::test(migrations = "../../migrations")]
async fn a_public_claim_link_is_owned_by_its_source_claims_group(pool: PgPool) {
    let c = cast(&pool).await;
    assert_ne!(c.team, c.writer_g, "PREMISE: two groups");

    let from_team = claim_link(&pool, c.writer, c.team_claim, c.outsider_claim).await;
    assert_eq!(
        owned(&pool, from_team).await,
        (c.team, "public".into(), Some(c.writer_g)),
        "the team owns it, the writer is recorded"
    );
    let from_person = claim_link(&pool, c.outsider, c.outsider_claim, c.team_claim).await;
    assert_eq!(
        owned(&pool, from_person).await,
        (c.outsider_g, "public".into(), Some(c.outsider_g)),
        "a person's claim: that person's group"
    );
    let from_world = claim_link(&pool, c.outsider, c.world_claim, c.team_claim).await;
    assert_eq!(
        owned(&pool, from_world).await,
        (c.outsider_g, "public".into(), Some(c.outsider_g)),
        "no team owns the source: the writer's, as before"
    );
    let two_way = link(
        &pool,
        Some(c.mate),
        (c.team_claim, "claim"),
        (c.outsider_claim, "claim"),
        "contradicts",
    )
    .await
    .expect("a teammate states a two-way relation");
    assert_eq!(
        owned(&pool, two_way).await.0,
        c.team,
        "the stored source end decides"
    );
}

/// Who changes the link once it is there: each writer of the source claim's
/// group, whoever wrote it, and nobody else.
#[sqlx::test(migrations = "../../migrations")]
async fn the_source_claims_writers_patch_and_retire_the_link_and_nobody_else(pool: PgPool) {
    let c = cast(&pool).await;
    let edge = claim_link(&pool, c.writer, c.team_claim, c.outsider_claim).await;
    for (who, agent) in [("the target's owner", c.outsider), ("a reader", c.reader)] {
        for sql in [PATCH, RETIRE, DELETE] {
            assert_eq!(changes(&pool, agent, sql, edge).await, 0, "{who}: {sql}");
        }
    }
    for sql in [PATCH, RETIRE, DELETE] {
        assert_eq!(
            changes(&pool, c.mate, sql, edge).await,
            1,
            "a teammate who did not write it: {sql}"
        );
    }
    // A link from a world claim stays its writer's to change.
    let own = claim_link(&pool, c.outsider, c.world_claim, c.team_claim).await;
    assert_eq!(changes(&pool, c.mate, RETIRE, own).await, 0);
    for sql in [PATCH, RETIRE, DELETE] {
        assert_eq!(changes(&pool, c.outsider, sql, own).await, 1, "{sql}");
    }
}

/// Decisions 1 and 3: an outsider, a reader of the team and an unstamped
/// session are refused with the coded message, naming no group, and nothing is
/// written.
#[sqlx::test(migrations = "../../migrations")]
async fn a_link_from_a_claim_of_a_group_the_session_does_not_write_is_refused(pool: PgPool) {
    let c = cast(&pool).await;
    for (who, agent) in [
        ("an outsider", Some(c.outsider)),
        ("a reader of the team", Some(c.reader)),
        ("no principal", None),
    ] {
        for relationship in ["supports", "contradicts"] {
            let e = link(
                &pool,
                agent,
                (c.team_claim, "claim"),
                (c.outsider_claim, "claim"),
                relationship,
            )
            .await
            .expect_err(who);
            assert!(e.is_source_claim_link_refusal(), "{who}: {e}");
            let DbError::Refused { kind, message } = &e else {
                panic!("{who}: {e:?}");
            };
            assert_eq!(*kind, RefusalKind::Authority, "{who}");
            assert!(message.starts_with("LNK01: "), "{message}");
            for hidden in [c.team.to_string(), "482 team".to_string()] {
                assert!(!message.contains(&hidden), "{message}");
            }
        }
    }
    assert_eq!(
        edges_between(&pool, c.team_claim, c.outsider_claim).await,
        0
    );

    // Two ends in one group are no different, and the pair the other way
    // round is the outsider's to state.
    let teams = public_claim_in(&pool, c.writer, c.team, "482 another team claim").await;
    let e = link(
        &pool,
        Some(c.outsider),
        (c.team_claim, "claim"),
        (teams, "claim"),
        "supports",
    )
    .await
    .expect_err("both ends the team's");
    assert!(e.is_source_claim_link_refusal(), "{e}");
    claim_link(&pool, c.outsider, c.outsider_claim, c.team_claim).await;
}

/// Decision 7: evidence an outsider states on a team's public claim is
/// written, and stays the outsider's to change.
#[sqlx::test(migrations = "../../migrations")]
async fn an_outsiders_evidence_on_a_teams_public_claim_is_unchanged(pool: PgPool) {
    let c = cast(&pool).await;
    let evidence = fixture::seed_evidence(&pool, c.team_claim, "observation").await;
    let evidence_owner: Uuid =
        sqlx::query_scalar("SELECT owner_group_id FROM evidence WHERE id = $1")
            .bind(evidence)
            .fetch_one(&pool)
            .await
            .expect("the evidence row");
    assert_eq!(
        evidence_owner, c.team,
        "PREMISE: the evidence row is the team's too, and its link is still its writer's"
    );
    for (source, target, rel) in [
        ((evidence, "evidence"), (c.team_claim, "claim"), "SUPPORTS"),
        (
            (c.team_claim, "claim"),
            (evidence, "evidence"),
            "DERIVED_FROM",
        ),
    ] {
        let edge = link(&pool, Some(c.outsider), source, target, rel)
            .await
            .expect("an outsider's evidence edge");
        assert_eq!(
            owned(&pool, edge).await,
            (c.outsider_g, "public".into(), Some(c.outsider_g)),
            "{rel}"
        );
        assert_eq!(changes(&pool, c.outsider, RETIRE, edge).await, 1, "{rel}");
    }
}

/// A maintenance write is admitted and lands in the source claim's group.
#[sqlx::test(migrations = "../../migrations")]
async fn a_maintenance_write_lands_in_the_source_claims_group(pool: PgPool) {
    let c = cast(&pool).await;
    let (source, target) = (c.team_claim, c.outsider_claim);
    let edge = fixture::as_role(&pool, "epigraph_maintenance", |mut conn| async move {
        let r = EdgeRepository::create_if_not_exists_signed_conn(
            &mut conn, None, source, "claim", target, "claim", "supports", None, None, None,
        )
        .await
        .map(|(row, _)| row.id);
        (conn, r)
    })
    .await
    .expect("maintenance writes the link");
    assert_eq!(owned(&pool, edge).await, (c.team, "public".into(), None));
}

/// The outcome `sql` (`$1` the claims, `$2` the team) answers `agent`.
async fn act(pool: &PgPool, agent: Uuid, sql: &'static str, claim: Uuid, team: Uuid) -> String {
    let p = pool.clone();
    fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        stamp(&mut conn, &p, Some(agent)).await;
        let out: String = sqlx::query_scalar(sql)
            .bind(vec![claim])
            .bind(team)
            .fetch_one(&mut *conn)
            .await
            .expect("the act on the app role");
        stamp(&mut conn, &p, None).await;
        (conn, out)
    })
    .await
}

const SHARE: &str = "SELECT outcome FROM public.epigraph_share_claims_with_team($1, $2, 'test')";
const NARROW: &str =
    "SELECT outcome FROM public.epigraph_narrow_claims($1, 'private', 'test ' || $2::text)";
const PUBLICIZE: &str =
    "SELECT outcome FROM public.epigraph_publicize_claims($1, 'test ' || $2::text)";

/// Decision 8: share, narrow and publicize move the link with its claim, and
/// the publicize that makes both ends public gives it to the source claim's
/// team, not to the author the edge records.
#[sqlx::test(migrations = "../../migrations")]
async fn share_narrow_and_publicize_leave_the_link_with_its_source_claim(pool: PgPool) {
    let (person, home) = fixture::seed_human_operator(&pool, "482-sharer").await;
    let team = fixture::verb_team_group(&pool, "482 share team", person).await;
    let (other, other_g) = fixture::seed_agent_with_group(&pool, "482-other").await;
    let target = public_claim_in(&pool, other, other_g, "482 public target").await;
    let draft = fixture::seed_group_claim(&pool, person, home, "482 a draft").await;
    let edge = claim_link(&pool, person, draft, target).await;
    let tuple = |owner: Uuid, visibility: &str| (owner, visibility.to_string(), Some(home));
    assert_eq!(owned(&pool, edge).await, tuple(home, "group"), "the draft");

    assert_eq!(act(&pool, person, SHARE, draft, team).await, "shared");
    assert_eq!(owned(&pool, edge).await, tuple(team, "group"), "shared");
    assert_eq!(act(&pool, person, NARROW, draft, team).await, "narrowed");
    assert_eq!(owned(&pool, edge).await, tuple(home, "group"), "narrowed");
    assert_eq!(act(&pool, person, SHARE, draft, team).await, "shared");
    assert_eq!(
        act(&pool, person, PUBLICIZE, draft, team).await,
        "publicized"
    );
    assert_eq!(
        owned(&pool, edge).await,
        tuple(team, "public"),
        "both ends public: the source claim's team, not the recorded author"
    );
}

/// Decision 8: the privatization re-meet restores the source claim's group.
#[sqlx::test(migrations = "../../migrations")]
async fn the_privatization_re_meet_gives_the_link_back_to_the_source_claims_group(pool: PgPool) {
    let c = cast(&pool).await;
    let edge = claim_link(&pool, c.writer, c.team_claim, c.outsider_claim).await;
    let from_world = claim_link(&pool, c.writer, c.world_claim, c.outsider_claim).await;
    let set = |visibility: &'static str| {
        let pool = pool.clone();
        async move {
            let mut tx = pool.begin().await.expect("tx");
            // What the privatization revert itself sets for its transaction.
            sqlx::query("SET LOCAL epigraph.allow_declassify = 'yes'")
                .execute(&mut *tx)
                .await
                .expect("the revert's own setting");
            sqlx::query("UPDATE claims SET visibility = $2 WHERE id = $1")
                .bind(c.outsider_claim)
                .bind(visibility)
                .execute(&mut *tx)
                .await
                .expect("move the target claim");
            PrivatizationRepository::recompute_boundary_meet_conn(&mut tx, &[c.outsider_claim])
                .await
                .expect("re-meet");
            tx.commit().await.expect("commit");
        }
    };
    set("group").await;
    assert_eq!(
        owned(&pool, edge).await.0,
        c.outsider_g,
        "CALIBRATION: the apply moved it"
    );
    set("public").await;
    assert_eq!(
        owned(&pool, edge).await,
        (c.team, "public".into(), Some(c.writer_g)),
        "the revert: the source claim's team"
    );
    assert_eq!(
        owned(&pool, from_world).await,
        (c.writer_g, "public".into(), Some(c.writer_g)),
        "a world source: the writer's again"
    );
}

/// Decision 8: superseding a team's public claim writes its `supersedes` link
/// into the team, whichever of its writers does it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_supersede_of_a_teams_claim_leaves_its_link_with_the_team(pool: PgPool) {
    let c = cast(&pool).await;
    let (old, writer) = (c.team_claim, c.writer);
    let p = pool.clone();
    let new = fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
        stamp(&mut conn, &p, Some(writer)).await;
        let r = {
            use sqlx::Acquire;
            let mut tx = conn.begin().await.expect("tx");
            let r = epigraph_db::ClaimRepository::supersede_act_conn(
                &mut tx,
                None,
                epigraph_core::ClaimId::from_uuid(old),
                "482 the team's claim, restated",
                epigraph_core::TruthValue::new(0.6).expect("truth"),
                "a restatement",
                epigraph_db::SupersedeActor::new(
                    writer,
                    epigraph_db::SupersedeTool::SupersedeClaim,
                ),
            )
            .await;
            if r.is_ok() {
                tx.commit().await.expect("commit");
            }
            r.map(|(new, _)| new)
        };
        stamp(&mut conn, &p, None).await;
        (conn, r)
    })
    .await
    .expect("a team writer supersedes the team's claim");
    let edges: Vec<(Uuid, Option<Uuid>)> = sqlx::query_as(
        "SELECT owner_group_id, writer_group_id FROM edges \
          WHERE source_id = $1 AND target_id = $2 AND relationship = 'supersedes'",
    )
    .bind(new)
    .bind(old)
    .fetch_all(&pool)
    .await
    .expect("read the supersedes edge");
    assert_eq!(edges, vec![(c.team, Some(c.writer_g))]);
}

/// The batch writers' pre-check answers what the guard would refuse.
#[sqlx::test(migrations = "../../migrations")]
async fn link_sources_not_written_answers_what_the_guard_refuses(pool: PgPool) {
    let c = cast(&pool).await;
    let hidden = fixture::seed_group_claim(&pool, c.writer, c.team, "482 a team draft").await;
    let all = [c.team_claim, c.outsider_claim, c.world_claim, hidden];
    // An agent whose human operator writes the team, no member itself (392).
    let (operated, _) = fixture::seed_agent_with_group(&pool, "482-operated").await;
    {
        let mut conn = pool.acquire().await.expect("acquire");
        epigraph_db::AgentRepository::link_operator(&mut conn, operated, c.writer)
            .await
            .expect("live link");
    }
    for (who, role, agent, want) in [
        (
            "a writer",
            "epigraph_app",
            Some(c.writer),
            vec![c.outsider_claim],
        ),
        (
            "the writer's agent",
            "epigraph_app",
            Some(operated),
            vec![c.outsider_claim],
        ),
        (
            "a reader",
            "epigraph_app",
            Some(c.reader),
            vec![c.team_claim, c.outsider_claim],
        ),
        (
            "the outsider",
            "epigraph_app",
            Some(c.outsider),
            vec![c.team_claim],
        ),
        (
            "nobody",
            "epigraph_app",
            None,
            vec![c.team_claim, c.outsider_claim],
        ),
        ("maintenance", "epigraph_maintenance", None, vec![]),
    ] {
        let p = pool.clone();
        let got = fixture::as_role(&pool, role, |mut conn| async move {
            stamp(&mut conn, &p, agent).await;
            let r = EdgeRepository::link_sources_not_written(&mut *conn, &all).await;
            stamp(&mut conn, &p, None).await;
            (conn, r)
        })
        .await
        .expect("the read");
        assert_eq!(got, want.into_iter().collect(), "{who}");
    }
}

// ===========================================================================
// The migration and its undo
// ===========================================================================

fn up_to(max: i64) -> Migrator {
    Migrator {
        migrations: Cow::Owned(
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
async fn migrate(pool: &PgPool, migrator: &Migrator) {
    let mut conn = pool.acquire().await.expect("acquire");
    migrator.run(&mut *conn).await.expect("migrate");
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
}

/// The two re-stated functions (body, settings, owner, ACL) and whether 482's
/// own functions and trigger exist.
#[derive(Debug, PartialEq, sqlx::FromRow)]
struct Catalog {
    trigger_md5: String,
    publicize_md5: String,
    attributes: Vec<String>,
    rule: bool,
    guard: bool,
    guard_trigger: bool,
    plan_link: bool,
    plan_unlink: bool,
}

async fn catalog(pool: &PgPool) -> Catalog {
    sqlx::query_as(
        "SELECT (SELECT md5(prosrc) FROM pg_proc \
                  WHERE oid = 'public.epigraph_edges_tenancy()'::regprocedure) AS trigger_md5, \
                (SELECT md5(prosrc) FROM pg_proc \
                  WHERE oid = 'public.epigraph_publicize_claims(uuid[], text)'::regprocedure) \
                    AS publicize_md5, \
                (SELECT array_agg(concat_ws('|', proname, prosecdef, provolatile, proconfig, \
                                            proowner::regrole, proacl) ORDER BY proname) \
                   FROM pg_proc \
                  WHERE oid IN ('public.epigraph_edges_tenancy()'::regprocedure, \
                                'public.epigraph_publicize_claims(uuid[], text)'::regprocedure)) \
                    AS attributes, \
                to_regprocedure('public.epigraph_edge_claim_source_owner(text, text, uuid)') \
                    IS NOT NULL AS rule, \
                to_regprocedure('public.epigraph_edges_source_claim_guard()') \
                    IS NOT NULL AS guard, \
                EXISTS (SELECT 1 FROM pg_trigger \
                         WHERE tgrelid = 'public.edges'::regclass \
                           AND tgname = 'edges_tenancy_source_claim_guard') AS guard_trigger, \
                EXISTS (SELECT 1 FROM pg_proc WHERE proname = 'epigraph_add_plan_claim_link') \
                    AS plan_link, \
                EXISTS (SELECT 1 FROM pg_proc WHERE proname = 'epigraph_remove_plan_step_link') \
                    AS plan_unlink",
    )
    .fetch_one(pool)
    .await
    .expect("read the catalog")
}

fn undo_sql() -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/482-undo.sql"),
    )
    .expect("the 482 undo runbook")
}

/// 482 re-states two bodies and nothing else about those functions; its undo,
/// run twice, returns the catalog below it, and the link is its writer's again;
/// re-applied, 482 is what it was.
#[sqlx::test(migrations = false)]
async fn the_482_undo_restores_413s_and_455s_functions(pool: PgPool) {
    migrate(&pool, &up_to(MIGRATION_482 - 1)).await;
    let before = catalog(&pool).await;
    assert_eq!(
        (before.trigger_md5.as_str(), before.publicize_md5.as_str()),
        (BODY_413_MD5, BODY_455_MD5),
        "CALIBRATION: 413's and 455's bodies below 482"
    );
    assert!(!before.rule && !before.guard && !before.guard_trigger);
    assert!(!before.plan_link && !before.plan_unlink);

    migrate(&pool, &up_to(MIGRATION_482)).await;
    let at = catalog(&pool).await;
    assert_ne!(at.trigger_md5, before.trigger_md5);
    assert_ne!(at.publicize_md5, before.publicize_md5);
    assert_eq!(
        at.attributes, before.attributes,
        "search path, security, owner and ACL are kept"
    );
    assert!(at.rule && at.guard && at.guard_trigger && at.plan_link && at.plan_unlink);

    let undo = undo_sql();
    for run in 1..=2 {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the undo applies (run {run}): {e}"));
        assert_eq!(catalog(&pool).await, before, "run {run}");
    }

    let c = cast(&pool).await;
    let edge = claim_link(&pool, c.outsider, c.team_claim, c.outsider_claim).await;
    assert_eq!(
        owned(&pool, edge).await.0,
        c.outsider_g,
        "below 482 the link is its writer's"
    );

    // Taken back in as the runbook says, it is 482 again.
    sqlx::query("DELETE FROM _sqlx_migrations WHERE version = $1")
        .bind(MIGRATION_482)
        .execute(&pool)
        .await
        .expect("forget 482");
    migrate(&pool, &up_to(MIGRATION_482)).await;
    assert_eq!(catalog(&pool).await, at, "482 re-applied");
}

const FOREIGN_TRIGGER: &str = "CREATE OR REPLACE FUNCTION public.epigraph_edges_tenancy() \
     RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp \
     AS $$ BEGIN RETURN NEW; END $$";

/// The undo refuses over a later re-statement, and changes nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn the_482_undo_refuses_a_foreign_body(pool: PgPool) {
    // The undo refuses for another reason while 546 stands.
    let undo_546 =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/546-undo.sql");
    sqlx::raw_sql(&std::fs::read_to_string(undo_546).expect("the 546 undo runbook"))
        .execute(&pool)
        .await
        .expect("546's undo");
    sqlx::raw_sql(FOREIGN_TRIGGER)
        .execute(&pool)
        .await
        .expect("a re-statement made after 482");
    let at = catalog(&pool).await;
    // On a connection of its own, never back in the pool: the refusal leaves
    // the file's transaction open and aborted.
    let mut conn = pool.acquire().await.expect("acquire");
    let e = sqlx::raw_sql(&undo_sql())
        .execute(&mut *conn)
        .await
        .expect_err("the undo refuses a foreign body");
    drop(conn.detach());
    assert_eq!(sqlstate(&e).as_deref(), Some("55000"), "{e}");
    assert_eq!(catalog(&pool).await, at, "nothing changed");
}

/// 482 refuses (55000) over a trigger body that is not 413's: nothing is
/// changed and 482 is not recorded as applied.
#[sqlx::test(migrations = false)]
async fn migration_482_refuses_over_a_body_that_is_not_413s(pool: PgPool) {
    refuses_over(pool, FOREIGN_TRIGGER).await;
}

/// The same over a publicize body that is not 455's.
#[sqlx::test(migrations = false)]
async fn migration_482_refuses_over_a_body_that_is_not_455s(pool: PgPool) {
    refuses_over(
        pool,
        "DO $do$ BEGIN EXECUTE replace(pg_get_functiondef( \
             'public.epigraph_publicize_claims(uuid[], text)'::regprocedure), \
             'VIS01: publicize needs', 'VIS01: a publicize needs'); END $do$",
    )
    .await;
}

async fn refuses_over(pool: PgPool, foreign: &str) {
    migrate(&pool, &up_to(MIGRATION_482 - 1)).await;
    let own = catalog(&pool).await;
    sqlx::raw_sql(foreign)
        .execute(&pool)
        .await
        .expect("a re-statement made outside 413 and 455");
    assert_ne!(catalog(&pool).await, own, "PREMISE: a foreign body");
    let at = catalog(&pool).await;
    let mut conn = pool.acquire().await.expect("acquire");
    let e = up_to(MIGRATION_482)
        .run(&mut *conn)
        .await
        .expect_err("482 refuses over a foreign body");
    drop(conn.detach());
    let code = match &e {
        sqlx::migrate::MigrateError::Execute(err)
        | sqlx::migrate::MigrateError::ExecuteMigration(err, _) => sqlstate(err),
        _ => None,
    };
    assert_eq!(code.as_deref(), Some("55000"), "{e}");
    assert_eq!(catalog(&pool).await, at, "nothing was changed");
    let applied: Option<i64> =
        sqlx::query_scalar("SELECT version FROM _sqlx_migrations WHERE version = $1")
            .bind(MIGRATION_482)
            .fetch_optional(&pool)
            .await
            .expect("read _sqlx_migrations");
    assert_eq!(applied, None, "482 is not recorded as applied");
}

/// The rule is stated once: exactly the write-time stamp, publicize and the two
/// plan link definers (`workflow_plan_claim_link_482.rs`) call it, and 413's predicate still does not cover a claim -> claim edge, so
/// `reown-workflow-edges` selects what it did.
#[sqlx::test(migrations = "../../migrations")]
async fn the_rule_is_read_by_the_stamp_publicize_and_the_plan_links_only(pool: PgPool) {
    let callers: Vec<String> = sqlx::query_scalar(
        "SELECT p.proname::text FROM pg_proc p \
           JOIN pg_namespace n ON n.oid = p.pronamespace \
          WHERE n.nspname = 'public' \
            AND p.prosrc LIKE '%epigraph_edge_claim_source_owner(%' ORDER BY 1",
    )
    .fetch_all(&pool)
    .await
    .expect("read pg_proc");
    assert_eq!(
        callers,
        [
            "epigraph_add_plan_claim_link",
            "epigraph_edges_tenancy",
            "epigraph_publicize_claims",
            "epigraph_remove_plan_step_link"
        ]
    );
    let covered: bool =
        sqlx::query_scalar("SELECT public.epigraph_edge_source_owned('claim', 'claim')")
            .fetch_one(&pool)
            .await
            .expect("413's predicate");
    assert!(!covered);
    let g = Uuid::new_v4();
    let seed: Uuid = "00000000-0000-0000-0000-00000000dead"
        .parse()
        .expect("the seed group");
    for (st, tt, group, want) in [
        ("claim", "claim", Some(g), Some(g)),
        ("claim", "claim", Some(WORLD), None),
        ("claim", "claim", Some(seed), None),
        ("claim", "claim", None, None),
        ("evidence", "claim", Some(g), None),
        ("claim", "evidence", Some(g), None),
        ("claim", "workflow", Some(g), None),
    ] {
        let got: Option<Uuid> =
            sqlx::query_scalar("SELECT public.epigraph_edge_claim_source_owner($1, $2, $3)")
                .bind(st)
                .bind(tt)
                .bind(group)
                .fetch_one(&pool)
                .await
                .expect("the rule");
        assert_eq!(got, want, "{st} -> {tt}, {group:?}");
    }
}
