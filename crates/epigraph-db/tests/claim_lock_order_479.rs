//! Migration 479: a share, and an attach by a direct member of the claim's
//! group, take the claim row lock a narrowing takes, first and in id order.
//!
//! What these pin, with two sessions on the application role:
//! * evidence, a BBA or a frame assignment that a member of the owning group
//!   attaches while the claim is being narrowed has the narrowed claim's
//!   tenancy, whichever of the two starts first;
//! * an edge between a claim being shared and a claim being narrowed ends on
//!   the meet of the two claims as they then are, whichever starts first, for
//!   an edge of the claim, of its evidence, of its group document and of a
//!   saved revision of it;
//! * a claim that is joined to the shared one while the share waits, and is
//!   itself being narrowed, makes the share answer VIS04 (retry);
//! * an attach that waited while its claim went to another group, still
//!   public, ends as one started afterwards;
//! * two shares to one team, and a share and a narrowing to that team, both
//!   complete when an author of what is shared is credited on a public claim
//!   the other act holds;
//! * a share that is handed the claims downstream of it, as the binary does,
//!   holds only claims that sort before the one it waits for; a claim joined
//!   between its locks and the act is not waited for; and the lock is taken
//!   only for a call the share could admit, on claims the session reads;
//! * attaches, shares, narrowings and publicizes of the same claims, run at
//!   once and repeatedly, end without a deadlock and with every row on its
//!   claim's tenancy;
//! * publicize is the function it was; the precondition and the undo.

#[path = "support/migration_lock.rs"]
mod migration_lock;
use migration_lock::release_migration_lock;

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::ClaimRepository;
use sqlx::{Executor, PgConnection, PgPool};
use std::time::Duration;
use uuid::Uuid;

fn csv(ids: &[Uuid]) -> String {
    ids.iter()
        .map(Uuid::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

async fn exec(pool: &PgPool, sql: &str, binds: &[Uuid]) {
    let mut q = sqlx::query(sql);
    for b in binds {
        q = q.bind(b);
    }
    q.execute(pool)
        .await
        .unwrap_or_else(|e| panic!("{sql}: {e}"));
}

async fn member(pool: &PgPool, group: Uuid, agent: Uuid, role: &str) {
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

async fn epoch(pool: &PgPool, group: Uuid) {
    exec(
        pool,
        "INSERT INTO group_key_epochs (group_id, epoch, status) VALUES ($1, 0, 'active') \
         ON CONFLICT DO NOTHING",
        &[group],
    )
    .await;
}

/// A keyed team with `agent` as an admin.
async fn team(pool: &PgPool, agent: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    let key: Vec<u8> = id.as_bytes().repeat(2);
    sqlx::query(
        "INSERT INTO groups (id, display_name, did_key, public_key, kind) \
         VALUES ($1, 'team', 'did:epigraph:test-team:' || $1::text, $2, 'team')",
    )
    .bind(id)
    .bind(&key)
    .execute(pool)
    .await
    .expect("seed team");
    member(pool, id, agent, "admin").await;
    epoch(pool, id).await;
    id
}

struct Person {
    agent: Uuid,
    home: Uuid,
    team: Uuid,
}

/// A registered person, their home group and a team they administer.
async fn person(pool: &PgPool, label: &str) -> Person {
    let (agent, home) = fixture::seed_human_operator(pool, label).await;
    epoch(pool, home).await;
    let team = team(pool, agent).await;
    Person { agent, home, team }
}

/// Another agent, in `group` with `role`.
async fn member_of(pool: &PgPool, group: Uuid, role: &str, label: &str) -> Uuid {
    let (agent, _) = fixture::seed_agent_with_group(pool, label).await;
    member(pool, group, agent, role).await;
    agent
}

async fn frame(pool: &PgPool) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses) VALUES ($1, ARRAY['h0','h1']::text[]) RETURNING id",
    )
    .bind(format!("479-{}", Uuid::new_v4()))
    .fetch_one(pool)
    .await
    .expect("seed frame")
}

/// A plain edge, its tenancy stamped by the insert trigger.
async fn edge(pool: &PgPool, src: (Uuid, &str), tgt: (Uuid, &str), relationship: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, $2, $3, $4, $5) RETURNING id",
    )
    .bind(src.0)
    .bind(src.1)
    .bind(tgt.0)
    .bind(tgt.1)
    .bind(relationship)
    .fetch_one(pool)
    .await
    .expect("edge")
}

/// One application-role session of `agent`, off the pool, stamped exactly as
/// `ScopedPool::begin_as` would. Closed with the value.
async fn session(pool: &PgPool, agent: Uuid) -> PgConnection {
    let v = epigraph_db::visibility::Viewer::resolve(pool, agent)
        .await
        .expect("resolve viewer");
    let mut conn = pool.acquire().await.expect("acquire").detach();
    conn.execute("SET SESSION AUTHORIZATION epigraph_app")
        .await
        .expect("the application role");
    sqlx::query(
        "SELECT set_config('epigraph.group_ids', $1, false), \
                set_config('epigraph.writable_group_ids', $2, false), \
                set_config('epigraph.principal_id', $3, false)",
    )
    .bind(csv(v.group_bind().expect("scoped viewer")))
    .bind(csv(v.writable_groups()))
    .bind(agent.to_string())
    .execute(&mut conn)
    .await
    .expect("stamp session gucs");
    conn
}

/// One act of one session.
#[derive(Clone, Debug)]
enum Act {
    Narrow(Vec<Uuid>, &'static str),
    Publicize(Vec<Uuid>),
    Share(Vec<Uuid>, Uuid, bool),
    Evidence(Uuid),
    /// Claim, source agent and frame.
    Bba(Uuid, Uuid, Uuid),
    Frame(Uuid, Uuid),
}

/// Runs `act`; the outcome words of a verb, else nothing.
async fn run(conn: &mut PgConnection, act: &Act) -> Result<Vec<String>, sqlx::Error> {
    let id = Uuid::new_v4();
    let q = match act {
        Act::Narrow(ids, to) => {
            return sqlx::query_scalar(
                "SELECT outcome FROM public.epigraph_narrow_claims($1, $2, 'test')",
            )
            .bind(ids)
            .bind(*to)
            .fetch_all(conn)
            .await
        }
        Act::Publicize(ids) => {
            return sqlx::query_scalar(
                "SELECT outcome FROM public.epigraph_publicize_claims($1, 'test')",
            )
            .bind(ids)
            .fetch_all(conn)
            .await
        }
        Act::Share(ids, team, hull) => {
            return sqlx::query_scalar(
                "SELECT outcome FROM public.epigraph_share_claims_with_team($1, $2, 'test', $3)",
            )
            .bind(ids)
            .bind(*team)
            .bind(*hull)
            .fetch_all(conn)
            .await
        }
        Act::Evidence(claim) => sqlx::query(
            "INSERT INTO evidence (id, claim_id, evidence_type, content_hash) \
             VALUES ($1, $2, 'document', $3)",
        )
        .bind(id)
        .bind(*claim)
        .bind(id.as_bytes().repeat(2)),
        Act::Bba(claim, agent, frame) => sqlx::query(
            "INSERT INTO mass_functions (id, claim_id, frame_id, source_agent_id, masses) \
             VALUES ($1, $2, $3, $4, '{\"0\": 0.7, \"0,1\": 0.3}'::jsonb)",
        )
        .bind(id)
        .bind(*claim)
        .bind(*frame)
        .bind(*agent),
        Act::Frame(claim, frame) => sqlx::query(
            "INSERT INTO claim_frames (claim_id, frame_id, hypothesis_index) VALUES ($1, $2, 0) \
             ON CONFLICT (claim_id, frame_id) DO UPDATE SET hypothesis_index = 0",
        )
        .bind(*claim)
        .bind(*frame),
    };
    q.execute(conn).await.map(|_| Vec::new())
}

async fn backend(conn: &mut PgConnection) -> i32 {
    sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(conn)
        .await
        .expect("pid")
}

struct Raced {
    first: Vec<String>,
    second: Result<Vec<String>, sqlx::Error>,
    /// The second session was seen waiting for the first.
    waited: bool,
}

/// Waits until `task`, on the backend `waiter`, is blocked by `holder`, or sleeps
/// between two looks at a claim (an act, migration 545), or is done; true if it was
/// seen waiting.
async fn blocked<T>(
    pool: &PgPool,
    task: &tokio::task::JoinHandle<T>,
    waiter: i32,
    holder: i32,
) -> bool {
    let mut waited = false;
    while !task.is_finished() && !waited {
        waited = sqlx::query_scalar(
            "SELECT $1 = ANY (pg_blocking_pids($2)) \
                 OR EXISTS (SELECT 1 FROM pg_stat_activity \
                             WHERE pid = $2 AND wait_event = 'PgSleep')",
        )
        .bind(holder)
        .bind(waiter)
        .fetch_one(pool)
        .await
        .expect("blocking pids");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    waited
}

/// `first` runs in an open transaction; `second` starts in another session and
/// is given until it is blocked by the first, or done; then the first commits.
async fn race(pool: &PgPool, first: (Uuid, Act), second: (Uuid, Act)) -> Raced {
    let mut a = session(pool, first.0).await;
    let mut b = session(pool, second.0).await;
    let (pid_a, pid_b) = (backend(&mut a).await, backend(&mut b).await);
    a.execute("BEGIN").await.expect("begin the first");
    let done_first = run(&mut a, &first.1).await.expect("the first act");
    let act = second.1.clone();
    let task = tokio::spawn(async move {
        b.execute("BEGIN").await.expect("begin the second");
        let out = run(&mut b, &act).await;
        b.execute(if out.is_ok() { "COMMIT" } else { "ROLLBACK" })
            .await
            .expect("end the second");
        out
    });
    let waited = blocked(pool, &task, pid_b, pid_a).await;
    a.execute("COMMIT").await.expect("commit the first");
    Raced {
        first: done_first,
        second: task.await.expect("the second session"),
        waited,
    }
}

async fn alone(pool: &PgPool, agent: Uuid, act: Act) -> Vec<String> {
    let mut conn = session(pool, agent).await;
    run(&mut conn, &act)
        .await
        .unwrap_or_else(|e| panic!("{act:?}: {e}"))
}

/// `(visibility, owner)` of every row `table` holds on `claim`.
async fn rows_of(pool: &PgPool, table: &str, claim: Uuid) -> Vec<(String, Uuid)> {
    sqlx::query_as(&format!(
        "SELECT visibility::text, owner_group_id FROM {table} WHERE claim_id = $1"
    ))
    .bind(claim)
    .fetch_all(pool)
    .await
    .expect("rows")
}

async fn tenancy(pool: &PgPool, claim: Uuid) -> (String, Uuid) {
    sqlx::query_as("SELECT visibility::text, owner_group_id FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("claim tenancy")
}

/// How many of the rows `id` of `table` a session of `agent` reads.
async fn reads(pool: &PgPool, agent: Uuid, table: &str, column: &str, id: Uuid) -> i64 {
    let mut conn = session(pool, agent).await;
    sqlx::query_scalar(&format!("SELECT count(*) FROM {table} WHERE {column} = $1"))
        .bind(id)
        .fetch_one(&mut conn)
        .await
        .expect("count")
}

// ===========================================================================
// 1. An attach by a direct member
// ===========================================================================

const TABLES: [&str; 3] = ["evidence", "mass_functions", "claim_frames"];

fn attach(table: &str, claim: Uuid, agent: Uuid, frame: Uuid) -> Act {
    match table {
        "evidence" => Act::Evidence(claim),
        "mass_functions" => Act::Bba(claim, agent, frame),
        _ => Act::Frame(claim, frame),
    }
}

/// A public claim of a team goes back to the team while a writer of the team
/// attaches to it. In either order the row is the team's and an outsider reads
/// neither.
#[sqlx::test(migrations = "../../migrations")]
async fn an_attach_and_a_narrowing_to_the_group_in_either_order(pool: PgPool) {
    let p = person(&pool, "479-group").await;
    let writer = member_of(&pool, p.team, "writer", "479-writer").await;
    let (outsider, _) = fixture::seed_agent_with_group(&pool, "479-outsider").await;
    let frame = frame(&pool).await;
    let mut wrong = Vec::new();
    for table in TABLES {
        for narrowing_first in [true, false] {
            let what = format!("{table}, narrowing first {narrowing_first}");
            let claim = fixture::seed_group_claim(&pool, p.agent, p.team, &what).await;
            assert_eq!(
                alone(&pool, p.agent, Act::Publicize(vec![claim])).await,
                ["publicized"]
            );
            let narrow = (p.agent, Act::Narrow(vec![claim], "group"));
            let attach = (writer, attach(table, claim, writer, frame));
            let r = if narrowing_first {
                race(&pool, narrow, attach).await
            } else {
                race(&pool, attach, narrow).await
            };
            let verb = if narrowing_first {
                r.second.as_ref().expect("the attach");
                r.first
            } else {
                r.second.expect("the narrowing")
            };
            assert_eq!(verb, ["narrowed"], "{what}");
            assert_eq!(tenancy(&pool, claim).await, ("group".into(), p.team));
            let rows = rows_of(&pool, table, claim).await;
            let outside = reads(&pool, outsider, table, "claim_id", claim).await;
            println!(
                "479 {what}: waited {}, rows {rows:?}, outsider reads {outside}",
                r.waited
            );
            if !r.waited || rows != [("group".to_string(), p.team)] || outside != 0 {
                wrong.push(what);
            }
        }
    }
    assert_eq!(wrong, Vec::<String>::new());
}

/// A team's claim goes back to its author's home group while another writer of
/// the team attaches to it: each order ends as the two acts do one after the
/// other. Narrowing first, the attach is refused. Attach first, the narrowing
/// sees it: a BBA another member filed refuses it, evidence that names no
/// signer follows the claim.
#[sqlx::test(migrations = "../../migrations")]
async fn an_attach_and_a_narrowing_to_private_in_either_order(pool: PgPool) {
    let p = person(&pool, "479-private").await;
    let writer = member_of(&pool, p.team, "writer", "479-team-writer").await;
    let frame = frame(&pool).await;
    let mut wrong = Vec::new();
    for table in ["evidence", "mass_functions"] {
        for narrowing_first in [true, false] {
            let what = format!("{table}, narrowing first {narrowing_first}");
            let claim = fixture::seed_group_claim(&pool, p.agent, p.home, &what).await;
            assert_eq!(
                alone(&pool, p.agent, Act::Share(vec![claim], p.team, false)).await,
                ["shared"]
            );
            let narrow = (p.agent, Act::Narrow(vec![claim], "private"));
            let attach = (writer, attach(table, claim, writer, frame));
            let r = if narrowing_first {
                race(&pool, narrow, attach).await
            } else {
                race(&pool, attach, narrow).await
            };
            let claim_now = tenancy(&pool, claim).await;
            let rows = rows_of(&pool, table, claim).await;
            println!(
                "479 private {what}: waited {}, first {:?}, second {:?}, claim is the home's {}, \
                 rows on the claim's tenancy {}",
                r.waited,
                r.first,
                r.second.as_ref().map_err(|e| e.to_string()),
                claim_now.1 == p.home,
                rows.iter().all(|x| *x == claim_now)
            );
            let stays = !narrowing_first && table == "mass_functions";
            let verb = if narrowing_first {
                let code = |e: &sqlx::Error| e.as_database_error()?.code().map(String::from);
                if r.second.as_ref().err().and_then(code).as_deref() != Some("42501") {
                    wrong.push(format!("{what}: the attach was admitted"));
                }
                r.first
            } else {
                r.second.expect("the narrowing")
            };
            let ends = (r.waited, verb, claim_now.clone(), rows);
            let expected = (
                true,
                vec![if stays {
                    "refused_built_on"
                } else {
                    "narrowed"
                }
                .to_string()],
                ("group".to_string(), if stays { p.team } else { p.home }),
                if narrowing_first {
                    vec![]
                } else {
                    vec![claim_now]
                },
            );
            if ends != expected {
                wrong.push(what);
            }
        }
    }
    assert_eq!(wrong, Vec::<String>::new());
}

/// A team's public claim goes to another team, still public, while a writer of
/// the first attaches evidence to it. The evidence is stamped as it is when
/// the attach starts afterwards: the writer's own row on another's claim.
#[sqlx::test(migrations = "../../migrations")]
async fn an_attach_that_waited_for_a_re_owned_public_claim_is_the_writers(pool: PgPool) {
    let p = person(&pool, "479-reown").await;
    let q = person(&pool, "479-reown-to").await;
    let (writer, writer_home) = fixture::seed_agent_with_group(&pool, "479-reown-writer").await;
    member(&pool, p.team, writer, "writer").await;
    let claim = fixture::seed_group_claim(&pool, p.agent, p.team, "re-owned").await;
    alone(&pool, p.agent, Act::Publicize(vec![claim])).await;

    let mut a = pool.acquire().await.expect("acquire").detach();
    let mut b = session(&pool, writer).await;
    let (pid_a, pid_b) = (backend(&mut a).await, backend(&mut b).await);
    a.execute("BEGIN").await.expect("begin");
    sqlx::query("UPDATE claims SET owner_group_id = $2 WHERE id = $1")
        .bind(claim)
        .bind(q.team)
        .execute(&mut a)
        .await
        .expect("re-own");
    let task = tokio::spawn(async move { run(&mut b, &Act::Evidence(claim)).await });
    let waited = blocked(&pool, &task, pid_b, pid_a).await;
    a.execute("COMMIT").await.expect("commit");
    assert!(waited, "the attach waits for the re-owning");
    task.await.expect("the session").expect("the attach");
    assert_eq!(tenancy(&pool, claim).await, ("public".into(), q.team));

    alone(&pool, writer, Act::Evidence(claim)).await;
    let rows: Vec<(String, Uuid, bool)> = sqlx::query_as(
        "SELECT visibility::text, owner_group_id, writer_owned FROM evidence WHERE claim_id = $1",
    )
    .bind(claim)
    .fetch_all(&pool)
    .await
    .expect("rows");
    let own = ("public".to_string(), writer_home, true);
    assert_eq!(rows, [own.clone(), own]);
}

// ===========================================================================
// 2. A share
// ===========================================================================

/// An edge's tenancy, and the meet of its two ends as they are now.
async fn edge_and_meet(pool: &PgPool, edge: Uuid) -> (String, String) {
    sqlx::query_as(
        "SELECT concat_ws('/', e.visibility, e.owner_group_id, e.co_owner_group_id), \
                CASE WHEN s.v = 'public' AND t.v = 'public' THEN 'public' \
                     WHEN s.v = 'public' THEN concat_ws('/', 'group', t.g) \
                     WHEN t.v = 'public' OR s.g = t.g THEN concat_ws('/', 'group', s.g) \
                     ELSE concat_ws('/', 'group', s.g, t.g) END \
           FROM edges e, epigraph_node_tenancy(e.source_id, e.source_type) s, \
                epigraph_node_tenancy(e.target_id, e.target_type) t \
          WHERE e.id = $1",
    )
    .bind(edge)
    .fetch_one(pool)
    .await
    .expect("edge and meet")
}

/// What joins the shared claim to the narrowed one.
#[derive(Clone, Copy, Debug)]
enum Joined {
    Claims,
    OnEvidence,
    ToEvidence,
    ByDocument,
    /// By an edge of the draft's saved revision, which the share moves along.
    OnRevision,
}

/// A draft is shared with a team while a public claim it is joined to is
/// narrowed: to the sharer's own home group, or to another person's. In either
/// order the edge ends on the meet of its ends, and a member of the team who
/// reads neither home group does not read it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_share_and_a_narrowing_of_a_joined_claim_in_either_order(pool: PgPool) {
    let mut wrong = Vec::new();
    for joined in [
        Joined::Claims,
        Joined::OnEvidence,
        Joined::ToEvidence,
        Joined::ByDocument,
        Joined::OnRevision,
    ] {
        for foreign in [false, true] {
            for narrowing_first in [true, false] {
                let what =
                    format!("{joined:?}, foreign {foreign}, narrowing first {narrowing_first}");
                let p = person(&pool, "479-share").await;
                let q = person(&pool, "479-other").await;
                let newcomer = member_of(&pool, p.team, "reader", "479-newcomer").await;
                let owner = if foreign { &q } else { &p };
                let draft = fixture::seed_group_claim(&pool, p.agent, p.home, &what).await;
                let joined_claim =
                    fixture::seed_group_claim(&pool, owner.agent, owner.home, "joined").await;
                assert_eq!(
                    alone(&pool, owner.agent, Act::Publicize(vec![joined_claim])).await,
                    ["publicized"]
                );
                let e = match joined {
                    Joined::Claims => {
                        edge(&pool, (draft, "claim"), (joined_claim, "claim"), "supports").await
                    }
                    Joined::OnEvidence => {
                        let ev = fixture::seed_evidence(&pool, draft, "document").await;
                        edge(&pool, (ev, "evidence"), (joined_claim, "claim"), "SUPPORTS").await
                    }
                    Joined::ToEvidence => {
                        let ev = fixture::seed_evidence(&pool, joined_claim, "document").await;
                        edge(&pool, (ev, "evidence"), (draft, "claim"), "SUPPORTS").await
                    }
                    Joined::ByDocument => {
                        let paper: Uuid = sqlx::query_scalar(
                            "INSERT INTO papers (doi, title, visibility, owner_group_id) \
                             VALUES ($1, $1, 'group', $2) RETURNING id",
                        )
                        .bind(format!("10.479/{}", Uuid::new_v4()))
                        .bind(p.home)
                        .fetch_one(&pool)
                        .await
                        .expect("paper");
                        edge(&pool, (paper, "paper"), (draft, "claim"), "asserts").await;
                        edge(&pool, (paper, "paper"), (joined_claim, "claim"), "asserts").await
                    }
                    Joined::OnRevision => {
                        let old =
                            fixture::seed_group_claim(&pool, p.agent, p.home, "revision").await;
                        exec(
                            &pool,
                            "UPDATE claims SET is_current = false WHERE id = $1",
                            &[old],
                        )
                        .await;
                        exec(
                            &pool,
                            "UPDATE claims SET supersedes = $2 WHERE id = $1",
                            &[draft, old],
                        )
                        .await;
                        edge(&pool, (old, "claim"), (joined_claim, "claim"), "supports").await
                    }
                };
                let share = (p.agent, Act::Share(vec![draft], p.team, true));
                let narrow = (owner.agent, Act::Narrow(vec![joined_claim], "group"));
                let r = if narrowing_first {
                    race(&pool, narrow, share).await
                } else {
                    race(&pool, share, narrow).await
                };
                let second = r.second.expect("the second act");
                let (shared, narrowed) = if narrowing_first {
                    (second, r.first)
                } else {
                    (r.first, second)
                };
                assert_eq!(
                    (shared, narrowed),
                    (
                        vec![
                            "shared".into();
                            if matches!(joined, Joined::OnRevision) {
                                2
                            } else {
                                1
                            }
                        ],
                        vec!["narrowed".into()]
                    ),
                    "{what}"
                );
                let (is, meet) = edge_and_meet(&pool, e).await;
                let seen = reads(&pool, newcomer, "edges", "id", e).await;
                println!(
                    "479 share {what}: waited {}, on its meet {}, newcomer reads {seen}",
                    r.waited,
                    is == meet
                );
                if !r.waited || is != meet || seen != 0 {
                    wrong.push(what);
                }
            }
        }
    }
    assert_eq!(wrong, Vec::<String>::new());
}

/// While a share waits for a claim its draft is joined to, the draft is joined
/// to one more claim, and that one is being narrowed when the share looks
/// again. The share answers VIS04 without waiting for it; the retry shares,
/// and both edges end on their meets.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_joined_while_the_share_waits_and_held_makes_it_retry(pool: PgPool) {
    for foreign in [false, true] {
        let p = person(&pool, "479-late").await;
        let q = person(&pool, "479-late-other").await;
        let newcomer = member_of(&pool, p.team, "reader", "479-late-newcomer").await;
        let owner = if foreign { &q } else { &p };
        // The share locks in id order. A draft that sorts after the claim it
        // waits for is not locked yet, and an edge on it waits for nobody.
        let (joined, draft) = loop {
            let n = Uuid::new_v4();
            let joined =
                fixture::seed_group_claim(&pool, q.agent, q.home, &format!("joined {n}")).await;
            let draft =
                fixture::seed_group_claim(&pool, p.agent, p.home, &format!("draft {n}")).await;
            if joined < draft {
                break (joined, draft);
            }
        };
        let late = fixture::seed_group_claim(&pool, owner.agent, owner.home, "late").await;
        alone(&pool, q.agent, Act::Publicize(vec![joined])).await;
        alone(&pool, owner.agent, Act::Publicize(vec![late])).await;
        let near = edge(&pool, (draft, "claim"), (joined, "claim"), "supports").await;

        let mut a = session(&pool, q.agent).await;
        let mut b = session(&pool, owner.agent).await;
        let mut c = session(&pool, p.agent).await;
        let (pid_a, pid_c) = (backend(&mut a).await, backend(&mut c).await);
        a.execute("BEGIN").await.expect("begin");
        run(&mut a, &Act::Evidence(joined))
            .await
            .expect("an attach holds the joined claim");
        let share = Act::Share(vec![draft], p.team, true);
        let act = share.clone();
        let task = tokio::spawn(async move { run(&mut c, &act).await });
        assert!(
            blocked(&pool, &task, pid_c, pid_a).await,
            "PREMISE: the share waits for the joined claim"
        );
        let e = tokio::time::timeout(
            Duration::from_secs(60),
            edge(&pool, (draft, "claim"), (late, "claim"), "supports"),
        )
        .await
        .expect("PREMISE: the late edge waits for nobody");
        b.execute("SET lock_timeout = '60s'").await.expect("set");
        b.execute("BEGIN").await.expect("begin");
        let said = run(&mut b, &Act::Narrow(vec![late], "group")).await;
        assert_eq!(said.expect("narrow the late claim"), ["narrowed"]);
        a.execute("COMMIT").await.expect("commit");
        let answered = async {
            while !task.is_finished() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        let waited = tokio::time::timeout(Duration::from_secs(3), answered)
            .await
            .is_err();
        b.execute("COMMIT").await.expect("commit");
        let said = task.await.expect("the share");
        let (is, meet) = edge_and_meet(&pool, e).await;
        println!(
            "479 late, foreign {foreign}: waited for it {waited}, said {said:?}, on its meet {}, \
             newcomer reads {}",
            is == meet,
            reads(&pool, newcomer, "edges", "id", e).await
        );
        let refusal = said.expect_err("the share asks for a retry");
        let db = refusal.as_database_error().expect("a database error");
        assert_eq!(db.code().as_deref(), Some("40001"), "{db}");
        assert!(db.message().starts_with("VIS04: a claim next to"), "{db}");
        assert!(!waited, "a late claim is not waited for");
        assert_eq!(tenancy(&pool, draft).await, ("group".into(), p.home));

        assert_eq!(alone(&pool, p.agent, share).await, ["shared"]);
        for e in [near, e] {
            let (is, meet) = edge_and_meet(&pool, e).await;
            assert_eq!(is, meet);
        }
        assert_eq!(reads(&pool, newcomer, "edges", "id", e).await, 0);
    }
}

// ===========================================================================
// 3. The public claims an author is credited on
// ===========================================================================

/// An author node in `home`'s scope.
async fn author(pool: &PgPool, home: Uuid) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO agents (public_key, display_name, key_kind, scope_group_id, scoped_name_key) \
         VALUES (sha256(gen_random_uuid()::text::bytea), $1, 'seed-derived', $2, \
                 sha256($1::text::bytea)) RETURNING id",
    )
    .bind(format!("Author {}", Uuid::new_v4()))
    .bind(home)
    .fetch_one(pool)
    .await
    .expect("author node")
}

/// A public claim owned by `group`, published by `agent`.
async fn published(pool: &PgPool, agent: Uuid, group: Uuid, tag: &str) -> Uuid {
    let claim = fixture::seed_group_claim(pool, agent, group, tag).await;
    assert_eq!(
        alone(pool, agent, Act::Publicize(vec![claim])).await,
        ["publicized"]
    );
    claim
}

/// A draft of `who` whose author, also `who`'s, is credited on `work`.
async fn draft_by_an_author_of(pool: &PgPool, who: &Person, work: Uuid) -> Uuid {
    let draft = fixture::seed_group_claim(pool, who.agent, who.home, "an author's draft").await;
    let node = author(pool, who.home).await;
    edge(pool, (node, "agent"), (draft, "claim"), "asserts").await;
    edge(pool, (node, "agent"), (work, "claim"), "AUTHORED").await;
    draft
}

async fn lock_set(pool: &PgPool, claim: Uuid, home: Uuid) -> Vec<Uuid> {
    let mut set: Vec<Uuid> =
        sqlx::query_scalar("SELECT unnest(public.epigraph_share_lock_set(ARRAY[$1], $2, true))")
            .bind(claim)
            .bind(home)
            .fetch_all(pool)
            .await
            .expect("lock set");
    set.sort();
    set
}

fn sorted(mut ids: Vec<Uuid>) -> Vec<Uuid> {
    ids.sort();
    ids
}

type Said = Result<Vec<String>, sqlx::Error>;

/// What an act answers when it did not get its claims within its limit (545).
const IN_USE: &str = "VIS04: other writes are using these claims or links to them; \
                      nothing was changed, retry";
/// That limit, counted from the act's first look at a claim.
const LIMIT: Duration = Duration::from_secs(5);

/// `first` runs until it is about to update the row `at` of a table; `second`
/// starts and is given until it waits for the first; `hold` later both go on.
///
/// How long the first then takes is up to the machine, so the second may reach its
/// limit. Only that answer is let pass, and only after the whole limit; nothing has
/// moved then, and the second is asked once more when the first is done. Whatever the
/// machine, the second never keeps the first waiting.
async fn overlap(
    pool: &PgPool,
    at: (&str, Uuid),
    first: (Uuid, Act),
    second: (Uuid, Act),
    hold: Duration,
) -> (Said, Said) {
    sqlx::raw_sql(&format!(
        "CREATE OR REPLACE FUNCTION public.t479_pause() RETURNS trigger LANGUAGE plpgsql AS $$ \
         BEGIN PERFORM pg_advisory_xact_lock(4790); RETURN NEW; END $$; \
         CREATE TRIGGER aaa_t479_pause BEFORE UPDATE ON public.{} FOR EACH ROW \
         WHEN (OLD.id = '{}') EXECUTE FUNCTION public.t479_pause()",
        at.0, at.1
    ))
    .execute(pool)
    .await
    .expect("pause");
    let mut gate = pool.acquire().await.expect("acquire").detach();
    let mut a = session(pool, first.0).await;
    let mut b = session(pool, second.0).await;
    let (pid_g, pid_a, pid_b) = (
        backend(&mut gate).await,
        backend(&mut a).await,
        backend(&mut b).await,
    );
    let (Act::Narrow(moving, _) | Act::Share(moving, ..)) = second.1.clone() else {
        panic!("the second act moves claims");
    };
    let before = tenancies(pool, &moving).await;
    gate.execute("BEGIN; SELECT pg_advisory_xact_lock(4790)")
        .await
        .expect("shut the gate");
    let task_a = tokio::spawn(async move { run(&mut a, &first.1).await });
    assert!(
        blocked(pool, &task_a, pid_a, pid_g).await,
        "PREMISE: the first act stops at the gate"
    );
    let task_b = tokio::spawn(async move {
        let from = std::time::Instant::now();
        let out = run(&mut b, &second.1).await;
        (out, from.elapsed(), b, second.1)
    });
    assert!(
        blocked(pool, &task_b, pid_b, pid_a).await,
        "PREMISE: the second act waits for the first"
    );
    tokio::time::sleep(hold).await;
    gate.execute("COMMIT").await.expect("open the gate");
    let end = tokio::time::Instant::now() + Duration::from_secs(60);
    while !task_a.is_finished() && tokio::time::Instant::now() < end {
        let held_up: bool = sqlx::query_scalar("SELECT $1 = ANY (pg_blocking_pids($2))")
            .bind(pid_b)
            .bind(pid_a)
            .fetch_one(pool)
            .await
            .expect("blocking pids");
        assert!(!held_up, "the second act keeps the first waiting");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let a = tokio::time::timeout_at(end, task_a).await.expect("in time");
    let b = tokio::time::timeout_at(end, task_b).await.expect("in time");
    let (mut out, took, mut b, act) = b.expect("the second session");
    if let Err(e) = &out {
        let db = e.as_database_error().expect("a database error");
        let answer = (db.code().unwrap_or_default(), db.message());
        assert_eq!(answer, ("40001".into(), IN_USE), "after {took:?}");
        assert!(took >= LIMIT, "it gave up after {took:?}");
        assert_eq!(tenancies(pool, &moving).await, before, "nothing moved");
        println!("479 overlap: the second reached its limit and is asked again");
        out = run(&mut b, &act).await;
    }
    sqlx::raw_sql(&format!("DROP TRIGGER aaa_t479_pause ON public.{}", at.0))
        .execute(pool)
        .await
        .expect("remove the pause");
    (a.expect("the first session"), out)
}

async fn tenancies(pool: &PgPool, claims: &[Uuid]) -> Vec<(String, Uuid)> {
    let mut all = Vec::new();
    for c in claims {
        all.push(tenancy(pool, *c).await);
    }
    all
}

fn said(r: Said) -> String {
    r.map_or_else(|e| e.to_string(), |s| s.join(","))
}

/// A draft joined to a public claim, and a draft by an author of that claim,
/// are shared to one team at the same time: by one person, and by two. Both
/// shares complete.
#[sqlx::test(migrations = "../../migrations")]
async fn two_shares_to_one_team_around_an_authors_public_claim(pool: PgPool) {
    let p = person(&pool, "479-two-p").await;
    let q = person(&pool, "479-two-q").await;
    member(&pool, p.team, q.agent, "writer").await;
    let mut ends = Vec::new();
    for (other, hull) in [(&p, false), (&q, true)] {
        let work = published(&pool, p.agent, p.home, "work").await;
        let by = draft_by_an_author_of(&pool, &p, work).await;
        let joined = fixture::seed_group_claim(&pool, other.agent, other.home, "joined").await;
        let e = edge(&pool, (joined, "claim"), (work, "claim"), "supports").await;
        let (first, second) = overlap(
            &pool,
            ("claims", joined),
            (other.agent, Act::Share(vec![joined], p.team, hull)),
            (p.agent, Act::Share(vec![by], p.team, hull)),
            Duration::ZERO,
        )
        .await;
        let (is, meet) = edge_and_meet(&pool, e).await;
        ends.push((said(first), said(second), is == meet));
    }
    println!("479 two shares: {ends:?}");
    let both = ("shared".to_string(), "shared".to_string(), true);
    assert_eq!(ends, [both.clone(), both]);
}

/// A team's public claim goes back to the team while a draft by an author of
/// it is shared to that team, whichever starts first. Both complete, and all of it
/// is the team's. Without a hold the first is done and has only to commit, and the
/// second goes through at its first try; with one, much of the first is still to run.
#[sqlx::test(migrations = "../../migrations")]
async fn a_share_and_a_narrowing_to_the_same_team_both_complete(pool: PgPool) {
    let p = person(&pool, "479-same-team").await;
    let mut ends = Vec::new();
    for (narrowing_first, hold) in [
        (true, None),
        (false, None),
        (true, Some(0)),
        (true, Some(1500)),
        (false, Some(0)),
        (false, Some(1500)),
    ] {
        let work = published(&pool, p.agent, p.team, "the team's work").await;
        let draft = draft_by_an_author_of(&pool, &p, work).await;
        let ev = fixture::seed_evidence(&pool, draft, "document").await;
        let narrow = (p.agent, Act::Narrow(vec![work], "group"));
        let share = (p.agent, Act::Share(vec![draft], p.team, true));
        // The share is stopped once its claim has moved.
        let (at, first, second) = if narrowing_first {
            (("claims", work), narrow, share)
        } else {
            (("evidence", ev), share, narrow)
        };
        let (first, second) = if let Some(hold) = hold {
            overlap(&pool, at, first, second, Duration::from_millis(hold)).await
        } else {
            let r = race(&pool, first, second).await;
            assert!(r.waited, "PREMISE: the second act waits for the first");
            (Ok(r.first), r.second)
        };
        let (narrow, share) = if narrowing_first {
            (first, second)
        } else {
            (second, first)
        };
        ends.push((said(narrow), said(share)));
        println!("479 same team, narrowing first {narrowing_first}, {hold:?}: {ends:?}");
        let team = ("group".to_string(), p.team);
        let mut now = tenancies(&pool, &[work, draft]).await;
        now.extend(rows_of(&pool, "evidence", draft).await);
        assert_eq!(now, vec![team; 3]);
    }
    let both = ("narrowed".to_string(), "shared".to_string());
    assert_eq!(ends, vec![both; 6]);
}

/// The author is recorded only on the team's row of the draft's document, the
/// one the share merges the group's row into. The claims it is credited on are
/// in the lock set, and no other author's.
#[sqlx::test(migrations = "../../migrations")]
async fn an_author_of_the_document_a_share_merges_into_counts(pool: PgPool) {
    let p = person(&pool, "479-merge-p").await;
    let q = person(&pool, "479-merge-q").await;
    member(&pool, p.team, q.agent, "writer").await;
    let work = published(&pool, p.agent, p.home, "work").await;
    let draft = fixture::seed_group_claim(&pool, p.agent, p.home, "the draft").await;
    let (here, there) = (author(&pool, p.home).await, author(&pool, q.home).await);
    let mut papers = Vec::new();
    for owner in [p.home, p.team] {
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO papers (doi, title, visibility, owner_group_id) \
             VALUES ('10.5555/479-merge', 'one document', 'group', $1) RETURNING id",
        )
        .bind(owner)
        .fetch_one(&pool)
        .await
        .expect("paper");
        papers.push(id);
    }
    edge(&pool, (papers[0], "paper"), (draft, "claim"), "asserts").await;
    edge(&pool, (here, "agent"), (work, "claim"), "AUTHORED").await;
    assert_eq!(lock_set(&pool, draft, p.home).await, [draft]);
    // An author of another group's does not follow the act.
    let elsewhere = published(&pool, q.agent, q.home, "elsewhere").await;
    edge(&pool, (there, "agent"), (elsewhere, "claim"), "AUTHORED").await;
    for node in [here, there] {
        edge(&pool, (node, "agent"), (papers[1], "paper"), "authored").await;
    }
    assert_eq!(
        lock_set(&pool, draft, p.home).await,
        sorted(vec![draft, work])
    );

    let joined = fixture::seed_group_claim(&pool, q.agent, q.home, "joined").await;
    edge(&pool, (joined, "claim"), (work, "claim"), "supports").await;
    let (first, second) = overlap(
        &pool,
        ("claims", joined),
        (q.agent, Act::Share(vec![joined], p.team, true)),
        (p.agent, Act::Share(vec![draft], p.team, true)),
        Duration::ZERO,
    )
    .await;
    assert_eq!(
        (said(first), said(second)),
        ("shared".into(), "shared".into())
    );
    let merged: Uuid = sqlx::query_scalar(
        "SELECT source_id FROM edges WHERE source_type = 'paper' AND target_id = $1",
    )
    .bind(draft)
    .fetch_one(&pool)
    .await
    .expect("the document of the draft");
    assert_eq!(merged, papers[1], "PREMISE: the share merged the documents");
}

/// A claim credited to an author of the draft that is not public is not in the
/// lock set, and the share does not wait for it; published, it is.
/// Mutation: the last arm of the lock set without its public-only condition
/// fails this.
#[sqlx::test(migrations = "../../migrations")]
async fn a_credited_claim_that_is_not_public_is_not_waited_for(pool: PgPool) {
    let p = person(&pool, "479-hidden-p").await;
    let q = person(&pool, "479-hidden-q").await;
    let work = published(&pool, p.agent, p.home, "work").await;
    let draft = fixture::seed_group_claim(&pool, p.agent, p.home, "an author's draft").await;
    let hidden = fixture::seed_group_claim(&pool, q.agent, q.home, "another person's").await;
    let node = author(&pool, p.home).await;
    edge(&pool, (node, "agent"), (draft, "claim"), "asserts").await;
    for credited in [work, hidden] {
        edge(&pool, (node, "agent"), (credited, "claim"), "AUTHORED").await;
    }
    assert_eq!(reads(&pool, p.agent, "claims", "id", hidden).await, 0);
    assert_eq!(
        lock_set(&pool, draft, p.home).await,
        sorted(vec![draft, work])
    );

    // Somebody else holds the claim for as long as the share runs.
    let mut holder = pool.acquire().await.expect("acquire").detach();
    holder.execute("BEGIN").await.expect("begin");
    sqlx::query("SELECT 1 FROM claims WHERE id = $1 FOR UPDATE")
        .bind(hidden)
        .execute(&mut holder)
        .await
        .expect("hold the claim");
    let share = Act::Share(vec![draft], p.team, true);
    let mut sharer = session(&pool, p.agent).await;
    let shared = tokio::time::timeout(Duration::from_secs(60), run(&mut sharer, &share))
        .await
        .expect("the share does not wait for the held claim");
    assert_eq!(said(shared), "shared");
    holder.execute("COMMIT").await.expect("commit");

    // The condition is what kept it out: the same credit counts once public.
    let next = fixture::seed_group_claim(&pool, p.agent, p.home, "the next draft").await;
    let node = author(&pool, p.home).await;
    edge(&pool, (node, "agent"), (next, "claim"), "asserts").await;
    edge(&pool, (node, "agent"), (hidden, "claim"), "AUTHORED").await;
    assert_eq!(lock_set(&pool, next, p.home).await, [next]);
    assert_eq!(
        alone(&pool, q.agent, Act::Publicize(vec![hidden])).await,
        ["publicized"]
    );
    assert_eq!(
        lock_set(&pool, next, p.home).await,
        sorted(vec![next, hidden])
    );
}

/// An author merged into the team's record by an earlier share, and recorded on
/// a draft again since: the public claims of the record it was merged into are
/// in the lock set. Mutation: the lock set without the step from an author to
/// the one it was merged into fails this.
#[sqlx::test(migrations = "../../migrations")]
async fn the_record_an_author_was_merged_into_counts(pool: PgPool) {
    let p = person(&pool, "479-merged-author").await;
    let (here, there) = (author(&pool, p.home).await, author(&pool, p.team).await);
    let first = fixture::seed_group_claim(&pool, p.agent, p.home, "the first draft").await;
    for (node, owner, doi) in [
        (here, p.home, "10.5555/479-author-1"),
        (there, p.team, "10.5555/479-author-2"),
    ] {
        let paper: Uuid = sqlx::query_scalar(
            "INSERT INTO papers (doi, title, visibility, owner_group_id) \
             VALUES ($1, 'a document', 'group', $2) RETURNING id",
        )
        .bind(doi)
        .bind(owner)
        .fetch_one(&pool)
        .await
        .expect("paper");
        // As an ingest records an author with an ORCID.
        let mut tx = pool.begin().await.expect("begin");
        sqlx::query(
            "SELECT set_config('epigraph.ingest_written_edge', 'on', true), \
                    set_config('epigraph.ingest_record_edge', 'on', true), \
                    set_config('epigraph.ingest_authorship_edge', 'on', true)",
        )
        .execute(&mut *tx)
        .await
        .expect("ingest settings");
        sqlx::query(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                                properties) \
             VALUES ($1, 'agent', $2, 'paper', 'authored', jsonb_build_object('position', 0, \
                     'ingest_written', jsonb_build_object('tool', 'test', 'by', $3::text, \
                         'author_orcid', '0000-0002-1825-0097', \
                         'author_spelling', 'Ada Invented')))",
        )
        .bind(node)
        .bind(paper)
        .bind(p.agent)
        .execute(&mut *tx)
        .await
        .expect("authorship");
        tx.commit().await.expect("commit");
        if owner == p.home {
            edge(&pool, (paper, "paper"), (first, "claim"), "asserts").await;
        }
    }
    edge(&pool, (here, "agent"), (first, "claim"), "asserts").await;
    let share = Act::Share(vec![first], p.team, true);
    assert_eq!(alone(&pool, p.agent, share).await, ["shared"]);
    let merges: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM agent_merges \
          WHERE merged_agent_id = $1 AND merged_into = $2 AND reverted_at IS NULL",
    )
    .bind(here)
    .bind(there)
    .fetch_one(&pool)
    .await
    .expect("merges");
    assert_eq!(merges, 1, "PREMISE: the share merged the two records");

    let work = published(&pool, p.agent, p.team, "work").await;
    edge(&pool, (there, "agent"), (work, "claim"), "AUTHORED").await;
    let draft = fixture::seed_group_claim(&pool, p.agent, p.home, "the next draft").await;
    assert_eq!(lock_set(&pool, draft, p.home).await, [draft]);
    edge(&pool, (here, "agent"), (draft, "claim"), "asserts").await;
    assert_eq!(
        lock_set(&pool, draft, p.home).await,
        sorted(vec![draft, work])
    );
}

/// A credit counts whichever end of the edge the author is on.
/// Mutation: the lock set without the arm that reads the author on the target
/// end fails this.
#[sqlx::test(migrations = "../../migrations")]
async fn a_credit_with_the_author_on_the_target_end_counts(pool: PgPool) {
    let p = person(&pool, "479-target-end").await;
    let draft = fixture::seed_group_claim(&pool, p.agent, p.home, "an author's draft").await;
    let node = author(&pool, p.home).await;
    edge(&pool, (node, "agent"), (draft, "claim"), "asserts").await;
    let mut set = vec![draft];
    for relationship in ["authored_by", "ATTRIBUTED_TO"] {
        let work = published(&pool, p.agent, p.home, relationship).await;
        edge(&pool, (work, "claim"), (node, "agent"), relationship).await;
        set.push(work);
        assert_eq!(lock_set(&pool, draft, p.home).await, sorted(set.clone()));
    }
    // An edge that names no author adds nothing.
    let other = published(&pool, p.agent, p.home, "other").await;
    edge(&pool, (other, "claim"), (node, "agent"), "mentions").await;
    assert_eq!(lock_set(&pool, draft, p.home).await, sorted(set));
}

// ===========================================================================
// 4. The claims downstream of a share
// ===========================================================================

/// Those of `ids` that no session holds.
async fn free(pool: &PgPool, ids: &[Uuid]) -> Vec<Uuid> {
    sorted(
        sqlx::query_scalar(
            "SELECT id FROM claims WHERE id = ANY($1) FOR NO KEY UPDATE SKIP LOCKED",
        )
        .bind(ids)
        .fetch_all(pool)
        .await
        .expect("free claims"),
    )
}

/// The act as the binary runs it: the locks, with the claims downstream, and
/// then the share, on one transaction that the caller ends.
async fn locked_share(
    conn: &mut PgConnection,
    ids: &[Uuid],
    team: Uuid,
    hull: bool,
    also: &[Uuid],
) -> Result<Vec<String>, String> {
    ClaimRepository::lock_for_share_conn(conn, ids, team, hull, also)
        .await
        .map_err(|e| e.to_string())?;
    run(conn, &Act::Share(ids.to_vec(), team, hull))
        .await
        .map_err(|e| e.to_string())
}

/// A share's own claims and those downstream of it interleave in id order.
/// Whichever of them another session holds, the share waits there and holds
/// exactly the claims that sort before it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_share_and_the_claims_downstream_of_it_are_locked_in_one_order(pool: PgPool) {
    let p = person(&pool, "479-order").await;
    let mut ids = Vec::new();
    for n in 0..6 {
        ids.push(fixture::seed_group_claim(&pool, p.agent, p.home, &format!("order {n}")).await);
    }
    let ids = sorted(ids);
    // The act moves the third; the first and the fifth are joined to it. The
    // others are downstream alone.
    let moved = ids[2];
    edge(&pool, (ids[0], "claim"), (moved, "claim"), "supports").await;
    edge(&pool, (moved, "claim"), (ids[4], "claim"), "supports").await;
    assert_eq!(
        lock_set(&pool, moved, p.home).await,
        [ids[0], moved, ids[4]],
        "PREMISE"
    );
    let also = [ids[5], ids[1], moved, ids[3]];
    let mut seen = Vec::new();
    for hull in [false, true] {
        for k in 0..ids.len() {
            let mut holder = pool.acquire().await.expect("acquire").detach();
            let mut c = session(&pool, p.agent).await;
            let (pid_h, pid_c) = (backend(&mut holder).await, backend(&mut c).await);
            holder.execute("BEGIN").await.expect("begin");
            sqlx::query("SELECT 1 FROM claims WHERE id = $1 FOR NO KEY UPDATE")
                .bind(ids[k])
                .execute(&mut holder)
                .await
                .expect("hold one");
            let task = tokio::spawn(async move {
                c.execute("BEGIN").await.expect("begin");
                let said = locked_share(&mut c, &[moved], p.team, hull, &also).await;
                c.execute("ROLLBACK").await.expect("rollback");
                said
            });
            assert!(
                blocked(&pool, &task, pid_c, pid_h).await,
                "the share waits for claim {k}"
            );
            // 545: it waits in turns and holds nothing between two of them.
            let mut in_order = false;
            for _ in 0..40 {
                in_order = free(&pool, &ids).await == ids[k + 1..];
                if in_order {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            holder.execute("COMMIT").await.expect("commit");
            let said = task.await.expect("the share");
            seen.push((hull, k, in_order, said));
        }
    }
    println!("479 one order: {seen:?}");
    for (hull, k, in_order, said) in seen {
        assert!(in_order, "hull {hull}: it waits for {k} out of order");
        assert_eq!(said, Ok(vec!["shared".to_string()]), "hull {hull}, {k}");
    }
}

/// A claim joined to the draft after its locks were taken and before the share, by
/// a credit of the draft's author (a link to the draft itself waits, since 544): held
/// by another session, the share asks for a retry and does not wait; free, it goes on.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_joined_between_the_locks_and_the_share_is_not_waited_for(pool: PgPool) {
    let p = person(&pool, "479-between").await;
    let mut said = Vec::new();
    for held in [true, false] {
        let draft = fixture::seed_group_claim(&pool, p.agent, p.home, "draft").await;
        let node = author(&pool, p.home).await;
        edge(&pool, (node, "agent"), (draft, "claim"), "asserts").await;
        let late = published(&pool, p.agent, p.home, "late").await;
        let mut c = session(&pool, p.agent).await;
        c.execute("SET lock_timeout = '20s'").await.expect("set");
        c.execute("BEGIN").await.expect("begin");
        ClaimRepository::lock_for_share_conn(&mut c, &[draft], p.team, true, &[])
            .await
            .expect("the locks");
        assert_eq!(free(&pool, &[draft, late]).await, [late], "PREMISE");
        let e = edge(&pool, (node, "agent"), (late, "claim"), "AUTHORED").await;
        let mut holder = pool.begin().await.expect("begin");
        if held {
            sqlx::query("SELECT 1 FROM claims WHERE id = $1 FOR NO KEY UPDATE")
                .bind(late)
                .execute(&mut *holder)
                .await
                .expect("hold the late claim");
        }
        let one = said_of(run(&mut c, &Act::Share(vec![draft], p.team, true)).await);
        holder.rollback().await.expect("release");
        c.execute(if held { "ROLLBACK" } else { "COMMIT" })
            .await
            .expect("end");
        let (is, meet) = edge_and_meet(&pool, e).await;
        assert_eq!(is, meet, "held {held}");
        said.push(one);
    }
    println!("479 joined between: {said:?}");
    assert!(
        said[0].starts_with("40001 VIS04: a claim next to"),
        "{said:?}"
    );
    assert_eq!(said[1], "shared");
}

fn said_of(r: Said) -> String {
    match r {
        Ok(s) => s.join(","),
        Err(e) => {
            let db = e.as_database_error().expect("a database error");
            format!("{} {}", db.code().unwrap_or_default(), db.message())
        }
    }
}

/// The lock answers nothing. It is taken for a share the caller could make,
/// and of the claims handed to it on those the session reads.
#[sqlx::test(migrations = "../../migrations")]
async fn the_shares_lock_is_taken_for_its_caller_alone(pool: PgPool) {
    let p = person(&pool, "479-alone-p").await;
    let q = person(&pool, "479-alone-q").await;
    // Not a person: a writer of its own home group and of the team.
    let (agent, home) = fixture::seed_agent_with_group(&pool, "479-alone-agent").await;
    member(&pool, p.team, agent, "writer").await;
    let mine = fixture::seed_group_claim(&pool, p.agent, p.home, "mine").await;
    let near = fixture::seed_group_claim(&pool, p.agent, p.home, "near").await;
    edge(&pool, (mine, "claim"), (near, "claim"), "supports").await;
    let agents = fixture::seed_group_claim(&pool, agent, home, "the agent's").await;
    let hidden = fixture::seed_group_claim(&pool, q.agent, q.home, "hidden").await;
    let public = fixture::seed_public_claim(&pool, q.agent, "public").await;
    let all = [mine, near, agents, hidden, public];
    let also = [hidden, public];
    let mut held = Vec::new();
    for (who, ids, team, named) in [
        (p.agent, vec![mine], p.team, "a share"),
        (p.agent, vec![mine], q.team, "into another's team"),
        (p.agent, vec![mine], p.home, "into the home group"),
        (q.agent, vec![mine], q.team, "of another's claim"),
        (agent, vec![agents], p.team, "by an agent"),
        (p.agent, vec![], p.team, "of nothing"),
    ] {
        let mut c = session(&pool, who).await;
        c.execute("BEGIN").await.expect("begin");
        ClaimRepository::lock_for_share_conn(&mut c, &ids, team, true, &also)
            .await
            .unwrap_or_else(|e| panic!("{named}: {e}"));
        let free = free(&pool, &all).await;
        let taken: Vec<Uuid> = all.iter().copied().filter(|c| !free.contains(c)).collect();
        c.execute("ROLLBACK").await.expect("rollback");
        held.push((named, taken));
    }
    assert_eq!(
        held,
        [
            ("a share", vec![mine, near, public]),
            ("into another's team", vec![]),
            ("into the home group", vec![]),
            ("of another's claim", vec![hidden, public]),
            ("by an agent", vec![]),
            ("of nothing", vec![]),
        ]
    );
}

// ===========================================================================
// 5. All of it at once
// ===========================================================================

const ROUNDS: usize = 12;

/// Runs `acts` in one transaction; what they answered, or the first error.
async fn transact(conn: &mut PgConnection, acts: &[Act]) -> Result<Vec<String>, sqlx::Error> {
    conn.execute("BEGIN").await.expect("begin");
    let mut said = Vec::new();
    for act in acts {
        match run(conn, act).await {
            Ok(s) => said.extend(s),
            Err(e) => {
                conn.execute("ROLLBACK").await.expect("rollback");
                return Err(e);
            }
        }
    }
    conn.execute("COMMIT").await?;
    Ok(said)
}

/// A team's claims are published and narrowed again and again while two
/// writers attach to them (the frame assignment before the BBA, and evidence
/// before the frame assignment) and two people share drafts joined to them, and
/// drafts by authors who are credited on a public claim that the other's are
/// joined to.
/// Nothing deadlocks, and at the end every row is on its claim's tenancy and
/// every edge on the meet of its ends.
#[sqlx::test(migrations = "../../migrations")]
async fn concurrent_acts_neither_deadlock_nor_leave_a_row_behind(pool: PgPool) {
    let p = person(&pool, "479-many-p").await;
    let q = person(&pool, "479-many-q").await;
    let w1 = member_of(&pool, p.team, "writer", "479-many-w1").await;
    let w2 = member_of(&pool, p.team, "writer", "479-many-w2").await;
    // A source files one BBA per claim and frame, so each round has its own frame.
    let mut frames = Vec::new();
    for _ in 0..ROUNDS {
        frames.push(frame(&pool).await);
    }
    let mut claims = Vec::new();
    for n in 0..4 {
        claims.push(fixture::seed_group_claim(&pool, p.agent, p.team, &format!("479 {n}")).await);
    }
    // Two public claims: one person's authors are credited on the first and the
    // drafts joined to the second, the other's the other way about.
    let mut works = Vec::new();
    for n in 0..2 {
        works.push(published(&pool, p.agent, p.team, &format!("work {n}")).await);
    }
    let mut edges = Vec::new();
    let mut jobs: Vec<(&str, Uuid, Vec<Vec<Act>>)> = Vec::new();
    for (who, name) in [(&p, "share p"), (&q, "share q")] {
        let mut txs = Vec::new();
        for n in 0..ROUNDS {
            let draft = fixture::seed_group_claim(&pool, who.agent, who.home, "draft").await;
            let ev = fixture::seed_evidence(&pool, draft, "document").await;
            for (k, c) in claims.iter().enumerate() {
                let (end, relationship) = if (n + k) % 2 == 0 {
                    ((draft, "claim"), "supports")
                } else {
                    ((ev, "evidence"), "SUPPORTS")
                };
                edges.push(edge(&pool, end, (*c, "claim"), relationship).await);
            }
            txs.push(vec![Act::Share(vec![draft], who.team, n % 2 == 0)]);
        }
        jobs.push((name, who.agent, txs));
    }
    member(&pool, p.team, q.agent, "writer").await;
    for (w, who, name) in [(0, &p, "authors p"), (1, &q, "authors q")] {
        let mut txs = Vec::new();
        for n in 0..ROUNDS {
            let draft = draft_by_an_author_of(&pool, who, works[w]).await;
            edges.push(edge(&pool, (draft, "claim"), (works[1 - w], "claim"), "supports").await);
            txs.push(vec![Act::Share(vec![draft], p.team, n % 2 == 0)]);
        }
        jobs.push((name, who.agent, txs));
    }
    let backwards: Vec<Uuid> = claims.iter().rev().copied().collect();
    jobs.push((
        "publish and narrow",
        p.agent,
        (0..ROUNDS)
            .flat_map(|_| {
                [
                    vec![Act::Publicize(claims.clone())],
                    vec![Act::Narrow(backwards.clone(), "group")],
                ]
            })
            .collect(),
    ));
    jobs.push((
        "frame, then BBA",
        w1,
        (0..ROUNDS * 4)
            .map(|n| {
                let c = claims[n % 4];
                vec![Act::Frame(c, frames[n / 4]), Act::Bba(c, w1, frames[n / 4])]
            })
            .collect(),
    ));
    jobs.push((
        "evidence, then frame",
        w2,
        (0..ROUNDS * 4)
            .map(|n| {
                let c = claims[(n * 3) % 4];
                vec![Act::Evidence(c), Act::Frame(c, frames[n / 4])]
            })
            .collect(),
    ));

    let start = std::sync::Arc::new(tokio::sync::Barrier::new(jobs.len()));
    let mut running = Vec::new();
    for (name, agent, txs) in jobs {
        let mut conn = session(&pool, agent).await;
        let start = start.clone();
        running.push(tokio::spawn(async move {
            start.wait().await;
            let mut trouble = Vec::new();
            for (n, tx) in txs.iter().enumerate() {
                loop {
                    let refused = |s: &String| s.starts_with("refused") || s == "not_found";
                    match transact(&mut conn, tx).await {
                        Ok(said) if said.iter().any(refused) => {
                            trouble.push(format!("{name} {n}: {said:?}"));
                        }
                        Ok(_) => {}
                        Err(e) => {
                            let db = e.as_database_error().expect("a database error");
                            // VIS04 asks for a retry; everything else is a fault.
                            if db.code().as_deref() == Some("40001") {
                                continue;
                            }
                            trouble.push(format!("{name} {n}: {db}"));
                        }
                    }
                    break;
                }
            }
            trouble
        }));
    }
    let mut trouble = Vec::new();
    for job in running {
        let done = tokio::time::timeout(Duration::from_secs(300), job)
            .await
            .expect("no session waits for ever");
        trouble.extend(done.expect("the session"));
    }
    println!("479 at once: trouble {trouble:?}");
    assert_eq!(trouble, Vec::<String>::new());

    for w in works {
        assert_eq!(tenancy(&pool, w).await, ("public".into(), p.team));
    }
    for c in claims {
        let now = tenancy(&pool, c).await;
        assert_eq!(now, ("group".into(), p.team));
        for table in TABLES {
            let rows = rows_of(&pool, table, c).await;
            assert!(!rows.is_empty(), "PREMISE: {table} rows");
            assert!(rows.iter().all(|r| *r == now), "{table}: {rows:?}");
        }
    }
    for e in edges {
        let (is, meet) = edge_and_meet(&pool, e).await;
        assert_eq!(is, meet);
    }
}

// ===========================================================================
// 6. The lock functions, the untouched acts, the precondition and the undo
// ===========================================================================

/// The attach lock answers for a public claim and for one of a group the
/// session writes, and for no other; the share's set is not the session's to
/// ask for.
#[sqlx::test(migrations = "../../migrations")]
async fn the_lock_functions_answer_only_for_what_the_session_writes(pool: PgPool) {
    let p = person(&pool, "479-fn-p").await;
    let q = person(&pool, "479-fn-q").await;
    let reader = member_of(&pool, p.team, "reader", "479-fn-reader").await;
    let public = fixture::seed_public_claim(&pool, q.agent, "public").await;
    let teams = fixture::seed_group_claim(&pool, p.agent, p.team, "teams").await;
    for (who, claim, rows) in [
        (p.agent, public, 1),
        (p.agent, teams, 1),
        (reader, teams, 0),
        (q.agent, teams, 0),
    ] {
        let mut conn = session(&pool, who).await;
        let n: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM public.epigraph_lock_writable_claim_for_attach($1)",
        )
        .bind(claim)
        .fetch_one(&mut conn)
        .await
        .expect("the attach lock");
        assert_eq!(n, rows);
    }
    let mut conn = session(&pool, p.agent).await;
    let e = sqlx::query("SELECT public.epigraph_share_lock_set($1, $2, true)")
        .bind(vec![teams])
        .bind(p.home)
        .execute(&mut conn)
        .await
        .expect_err("not the application's to call");
    assert_eq!(
        e.as_database_error().and_then(|d| d.code()).as_deref(),
        Some("42501")
    );
}

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

async fn migrate(pool: &PgPool, max: i64) -> Result<(), sqlx::migrate::MigrateError> {
    let some = sqlx::migrate::Migrator {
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
    let done = some.run(&mut *conn).await;
    release_migration_lock(&mut conn).await;
    conn.execute("RESET ALL").await.expect("RESET ALL");
    done
}

/// Every function of `public` and every trigger: definition, owner, ACL.
async fn schema(pool: &PgPool) -> std::collections::BTreeMap<String, String> {
    sqlx::query_as::<_, (String, String)>(
        "SELECT p.oid::regprocedure::text, concat_ws(' ', md5(pg_get_functiondef(p.oid)), \
                p.proowner::regrole, p.proacl) \
           FROM pg_proc p \
          WHERE p.pronamespace = 'public'::regnamespace AND p.prokind IN ('f', 'p') \
         UNION ALL \
         SELECT 'trigger ' || t.tgname || ' on ' || t.tgrelid::regclass, \
                pg_get_triggerdef(t.oid) \
           FROM pg_trigger t WHERE NOT t.tgisinternal",
    )
    .fetch_all(pool)
    .await
    .expect("schema")
    .into_iter()
    .collect()
}

fn undo() -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/479-undo.sql"),
    )
    .expect("479-undo.sql")
}

/// 479 touches two bodies, adds four functions and a trigger, and nothing
/// else: publicize and narrow are the functions they were. Its undo, run
/// twice, gives back the schema below it.
#[sqlx::test(migrations = false)]
async fn migration_479_leaves_the_other_acts_alone_and_is_undone(pool: PgPool) {
    migrate(&pool, 478).await.expect("migrate below 479");
    let before = schema(&pool).await;
    migrate(&pool, 479).await.expect("migrate through 479");
    let after = schema(&pool).await;
    for act in [
        "epigraph_publicize_claims(uuid[],text)",
        "epigraph_narrow_claims(uuid[],text,text)",
        "epigraph_share_claims_with_team(uuid[],uuid,text)",
    ] {
        assert!(before.contains_key(act), "PREMISE: {act}");
        assert_eq!(before.get(act), after.get(act), "{act}");
    }
    let changed: Vec<&str> = after
        .iter()
        .filter(|(k, v)| before.get(*k) != Some(*v))
        .map(|(k, _)| k.as_str())
        .collect();
    assert_eq!(
        changed,
        [
            "epigraph_attach_writer_owner()",
            "epigraph_claim_frame_attach_lock()",
            "epigraph_lock_claims_for_share(uuid[],uuid,boolean,uuid[])",
            "epigraph_lock_writable_claim_for_attach(uuid)",
            "epigraph_share_claims_with_team(uuid[],uuid,text,boolean)",
            "epigraph_share_lock_set(uuid[],uuid,boolean)",
            "trigger claim_frames_attach_lock on claim_frames",
        ]
    );
    assert!(before.keys().all(|k| after.contains_key(k)));
    for pass in 1..=2 {
        sqlx::raw_sql(&undo())
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("undo pass {pass}: {e}"));
        assert_eq!(schema(&pool).await, before, "pass {pass}");
    }
}

#[sqlx::test(migrations = false)]
async fn migration_479_and_its_undo_refuse_over_another_body(pool: PgPool) {
    migrate(&pool, 478).await.expect("migrate below 479");
    for (forged, signature) in [
        (
            "the attach trigger",
            "public.epigraph_attach_writer_owner()",
        ),
        (
            "the share",
            "public.epigraph_share_claims_with_team(uuid[], uuid, text, boolean)",
        ),
    ] {
        let original: String =
            sqlx::query_scalar("SELECT pg_get_functiondef(to_regprocedure($1)::oid)")
                .bind(signature)
                .fetch_one(&pool)
                .await
                .expect("definition");
        let other = original.replace("AS $function$", "AS $function$-- another body\n");
        assert_ne!(other, original, "PREMISE");
        pool.execute(other.as_str()).await.expect("another body");
        let before = schema(&pool).await;
        let e = migrate(&pool, 479).await.expect_err("479 refuses");
        assert!(
            format!("{e:?}").contains("Nothing was changed"),
            "{forged}: {e:?}"
        );
        let mut conn = pool.acquire().await.expect("acquire").detach();
        let e = sqlx::raw_sql(&undo())
            .execute(&mut conn)
            .await
            .expect_err("the undo refuses");
        assert_eq!(
            e.as_database_error().and_then(|d| d.code()).as_deref(),
            Some("55000"),
            "{forged}: {e}"
        );
        drop(conn);
        assert_eq!(schema(&pool).await, before, "{forged}");
        pool.execute(original.as_str()).await.expect("put it back");
    }
}

/// The share calls two of 476's functions, so 479 needs that migration.
#[sqlx::test(migrations = false)]
async fn migration_479_refuses_without_476(pool: PgPool) {
    migrate(&pool, 478).await.expect("migrate below 479");
    for (gone, back) in [
        (
            "ALTER FUNCTION public.epigraph_author_credit_names() RENAME TO t479_names",
            "ALTER FUNCTION public.t479_names() RENAME TO epigraph_author_credit_names",
        ),
        (
            "ALTER FUNCTION public.epigraph_author_widening_candidates(uuid[], uuid[], uuid[]) \
             RENAME TO t479_candidates",
            "ALTER FUNCTION public.t479_candidates(uuid[], uuid[], uuid[]) \
             RENAME TO epigraph_author_widening_candidates",
        ),
        (
            "ALTER TABLE public.agent_merges RENAME TO t479_merges",
            "ALTER TABLE public.t479_merges RENAME TO agent_merges",
        ),
    ] {
        pool.execute(gone).await.expect("take it away");
        let e = migrate(&pool, 479).await.expect_err("479 refuses");
        assert!(
            format!("{e:?}").contains("migration 476 is not in place"),
            "{gone}: {e:?}"
        );
        pool.execute(back).await.expect("put it back");
    }
    migrate(&pool, 479).await.expect("migrate through 479");
}
