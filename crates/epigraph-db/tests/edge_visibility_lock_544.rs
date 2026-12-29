//! Migrations 544 and 545: a link is as visible as its two ends allow, also when
//! one of them changes its audience at the same moment, and it is not made more
//! visible later.
//!
//! What these pin, with real sessions on the application role:
//! * a link inserted while an end is published, shared or taken back ends on the
//!   meet of its two ends, whichever of the two starts first;
//! * an act and a writer of links never end each other as a deadlock, and an act
//!   that cannot have its claims says so and changes nothing;
//! * a private link is not made public by an UPDATE of the application role, and
//!   one stated private that names no group is refused;
//! * both migrations refuse over a body they do not know, and are undone.

#[path = "support/migration_lock.rs"]
mod migration_lock;

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_core::lock_conflict::AUDIENCE_CHANGE_BUSY_RETRY;
use epigraph_core::ClaimId;
use epigraph_db::{ClaimRepository, DedupRevert, EdgeRepository, WorkflowRepository};
use migration_lock::release_migration_lock;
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
    /// A link: source and its type, target and its type.
    Link((Uuid, &'static str), (Uuid, &'static str)),
    /// Any statement.
    Sql(&'static str),
}

/// Runs `act`; the outcome words of a verb, the id of a link.
async fn run(conn: &mut PgConnection, act: &Act) -> Result<Vec<String>, sqlx::Error> {
    match act {
        Act::Narrow(ids, to) => {
            sqlx::query_scalar("SELECT outcome FROM public.epigraph_narrow_claims($1, $2, 'test')")
                .bind(ids)
                .bind(*to)
                .fetch_all(conn)
                .await
        }
        Act::Publicize(ids) => {
            sqlx::query_scalar("SELECT outcome FROM public.epigraph_publicize_claims($1, 'test')")
                .bind(ids)
                .fetch_all(conn)
                .await
        }
        Act::Share(ids, team, hull) => {
            sqlx::query_scalar(
                "SELECT outcome FROM public.epigraph_share_claims_with_team($1, $2, 'test', $3)",
            )
            .bind(ids)
            .bind(*team)
            .bind(*hull)
            .fetch_all(conn)
            .await
        }
        Act::Link(src, tgt) => {
            let id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO edges (id, source_id, source_type, target_id, target_type, \
                                    relationship) VALUES ($1, $2, $3, $4, $5, 'supports')",
            )
            .bind(id)
            .bind(src.0)
            .bind(src.1)
            .bind(tgt.0)
            .bind(tgt.1)
            .execute(conn)
            .await
            .map(|_| vec![id.to_string()])
        }
        Act::Sql(sql) => sqlx::query(sql).execute(conn).await.map(|_| Vec::new()),
    }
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

/// Waits until `task`, on the backend `waiter`, is blocked by `holder`, asks again
/// and again for a lock (an act never waits inside `FOR UPDATE`), or is done; true if
/// it was seen waiting.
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
                 OR EXISTS (SELECT 1 FROM pg_stat_activity a \
                             WHERE a.pid = $2 AND a.wait_event = 'PgSleep')",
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

fn code(e: &sqlx::Error) -> String {
    let db = e.as_database_error();
    let state = db.and_then(|d| d.code()).unwrap_or_default().into_owned();
    let word = db
        .map_or("", |d| d.message())
        .split(':')
        .next()
        .unwrap_or("");
    format!("{state} {word}")
}

// ===========================================================================
// 1. A link and an act on one of its ends
// ===========================================================================

/// The acts on an end, by name; `at` says where the claim starts.
const ACTS: [(&str, &str); 4] = [
    ("publicize", "team"),
    ("share", "home"),
    ("take back a publication", "public"),
    ("take back a share", "shared"),
];

async fn an_end(pool: &PgPool, p: &Person, at: &str) -> Uuid {
    let group = if matches!(at, "home" | "shared") {
        p.home
    } else {
        p.team
    };
    let claim = fixture::seed_group_claim(pool, p.agent, group, &format!("544 {at}")).await;
    let said = match at {
        "public" => alone(pool, p.agent, Act::Publicize(vec![claim])).await,
        "shared" => alone(pool, p.agent, Act::Share(vec![claim], p.team, false)).await,
        _ => return claim,
    };
    assert!(
        ["publicized", "shared"].contains(&said[0].as_str()),
        "PREMISE: {said:?}"
    );
    claim
}

fn act_on(name: &str, claim: Uuid, team: Uuid) -> Act {
    match name {
        "publicize" => Act::Publicize(vec![claim]),
        "share" => Act::Share(vec![claim], team, false),
        "take back a publication" => Act::Narrow(vec![claim], "group"),
        _ => Act::Narrow(vec![claim], "private"),
    }
}

/// Every act, on the source, on the target and on the claim of an evidence end,
/// against a link to a public claim, in both orders.
#[sqlx::test(migrations = "../../migrations")]
async fn a_link_and_an_act_on_its_end_in_either_order(pool: PgPool) {
    let p = person(&pool, "544-acts").await;
    let mut wrong = Vec::new();
    for (name, at) in ACTS {
        for end in ["source", "target", "evidence"] {
            for act_first in [true, false] {
                let what = format!("{name} of the {end}, act first {act_first}");
                let moved = an_end(&pool, &p, at).await;
                let other = an_end(&pool, &p, "public").await;
                let link = match end {
                    "source" => Act::Link((moved, "claim"), (other, "claim")),
                    "target" => Act::Link((other, "claim"), (moved, "claim")),
                    _ => {
                        let ev = fixture::seed_evidence(&pool, moved, "document").await;
                        Act::Link((ev, "evidence"), (other, "claim"))
                    }
                };
                let act = (p.agent, act_on(name, moved, p.team));
                let link = (p.agent, link);
                let r = if act_first {
                    race(&pool, act, link).await
                } else {
                    race(&pool, link, act).await
                };
                let second = r.second.unwrap_or_else(|e| panic!("{what}: {e}"));
                let (said, id) = if act_first {
                    (r.first, second)
                } else {
                    (second, r.first)
                };
                let done = said == ["publicized"] || said == ["shared"] || said == ["narrowed"];
                let id: Uuid = id[0].parse().expect("the link");
                let (is, meet) = edge_and_meet(&pool, id).await;
                // Both ends public: the owner is the rule's, not the meet's.
                let held = is == meet || (meet == "public" && is.starts_with("public"));
                println!(
                    "544 {what}: waited {}, {said:?}, link on its meet {held}",
                    r.waited
                );
                if !held || !r.waited || !done {
                    wrong.push(what);
                }
            }
        }
    }
    assert_eq!(wrong, Vec::<String>::new());
}

// ===========================================================================
// 2. A private link stays private
// ===========================================================================

/// A link of a private claim, which the claim's group later loses the record
/// for, and one between two public claims: no UPDATE of the application role
/// makes the first public, alone or together with its ends.
#[sqlx::test(migrations = "../../migrations")]
async fn the_application_role_makes_no_private_link_public(pool: PgPool) {
    let p = person(&pool, "544-widen").await;
    let (a, b, c) = (
        an_end(&pool, &p, "team").await,
        an_end(&pool, &p, "public").await,
        an_end(&pool, &p, "public").await,
    );
    let private = edge(&pool, (a, "claim"), (b, "claim"), "supports").await;
    let mut conn = session(&pool, p.agent).await;
    let mut wrong = Vec::new();
    for sql in [
        format!("UPDATE edges SET visibility = 'public' WHERE id = '{private}'"),
        format!(
            "UPDATE edges SET visibility = 'public', source_id = source_id WHERE id = '{private}'"
        ),
        format!("UPDATE edges SET visibility = 'public', source_id = '{c}' WHERE id = '{private}'"),
    ] {
        let sql: &'static str = sql.leak();
        conn.execute("BEGIN").await.expect("begin");
        let out = run(&mut conn, &Act::Sql(sql)).await;
        let now: Option<String> = if out.is_ok() {
            sqlx::query_scalar("SELECT visibility::text FROM edges WHERE id = $1")
                .bind(private)
                .fetch_optional(&mut conn)
                .await
                .expect("the link")
        } else {
            None
        };
        conn.execute("ROLLBACK").await.expect("rollback");
        println!("544 {sql}: {:?}, now {now:?}", out.as_ref().map_err(code));
        if now.as_deref() == Some("public") {
            wrong.push(sql);
        }
    }
    assert_eq!(wrong, Vec::<String>::new());
}

/// A link stated private that names no group: refused between public ends,
/// whether the group is left out, NULL or the world.
#[sqlx::test(migrations = "../../migrations")]
async fn a_private_link_that_names_no_group_is_not_stored_public(pool: PgPool) {
    let p = person(&pool, "544-ownerless").await;
    let (a, b) = (
        an_end(&pool, &p, "public").await,
        an_end(&pool, &p, "public").await,
    );
    let mut conn = session(&pool, p.agent).await;
    let mut wrong = Vec::new();
    for (column, value) in [
        ("", ""),
        (", owner_group_id", ", NULL"),
        (
            ", owner_group_id",
            ", '00000000-0000-0000-0000-000000000000'",
        ),
    ] {
        let id = Uuid::new_v4();
        let sql = format!(
            "INSERT INTO edges (id, source_id, source_type, target_id, target_type, \
                                relationship, visibility{column}) \
             VALUES ('{id}', '{a}', 'claim', '{b}', 'claim', 'supports', 'group'{value})"
        );
        let out = run(&mut conn, &Act::Sql(sql.leak())).await;
        let said = out.as_ref().map_err(code);
        println!("544 private without a group{value}: {said:?}");
        if said != Err("23514 TEN12".to_string()) {
            wrong.push(format!("group {value:?}: {said:?}"));
        }
    }
    assert_eq!(wrong, Vec::<String>::new());
}

/// What the two refusals leave alone: a privileged session's UPDATE, and an INSERT
/// that says nothing, that names a group, or whose end is private.
#[sqlx::test(migrations = "../../migrations")]
async fn what_was_allowed_stays_allowed(pool: PgPool) {
    let p = person(&pool, "544-allowed").await;
    let (a, b, c) = (
        an_end(&pool, &p, "team").await,
        an_end(&pool, &p, "public").await,
        an_end(&pool, &p, "public").await,
    );
    let mut conn = session(&pool, p.agent).await;
    let insert = "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship";
    for (columns, source, values, stored) in [
        ("", b, String::new(), "public"),
        (
            ", visibility, owner_group_id",
            b,
            format!(", 'group', '{}'", p.team),
            "group",
        ),
        (", visibility", a, ", 'group'".to_string(), "group"),
    ] {
        let is: String = sqlx::query_scalar(&format!(
            "{insert}{columns}) VALUES ('{source}', 'claim', '{c}', 'claim', 'supports'{values}) \
             RETURNING visibility::text"
        ))
        .fetch_one(&mut conn)
        .await
        .unwrap_or_else(|e| panic!("{columns}{values}: {e}"));
        assert_eq!(is, stored, "{columns}{values}");
    }
    let private = edge(&pool, (a, "claim"), (b, "claim"), "supports").await;
    exec(
        &pool,
        "UPDATE edges SET visibility = 'public' WHERE id = $1",
        &[private],
    )
    .await;
    let (is, _) = edge_and_meet(&pool, private).await;
    assert!(is.starts_with("public"), "a privileged session: {is}");
}

// ===========================================================================
// 3. Neither ends the other
// ===========================================================================

/// The words of a failed act.
fn say(e: &sqlx::Error) -> String {
    match e.as_database_error() {
        Some(d) => format!("{} {}", d.code().unwrap_or_default(), d.message()),
        None => e.to_string(),
    }
}

fn words(r: Result<Vec<String>, sqlx::Error>) -> Result<Vec<String>, String> {
    r.map_err(|e| say(&e))
}

fn touch(claim: Uuid) -> Act {
    Act::Sql(format!("UPDATE claims SET updated_at = now() WHERE id = '{claim}'").leak())
}

/// A writer that has linked a claim and then writes the claim is not ended by an
/// act that wants the claim meanwhile, and the act runs once the writer is done.
/// Mutation: lock `FOR NO KEY UPDATE` in the acts, or wait without turns.
#[sqlx::test(migrations = "../../migrations")]
async fn a_writer_that_links_then_writes_the_claim_goes_first(pool: PgPool) {
    let p = person(&pool, "545-writer").await;
    for (name, at) in ACTS {
        let moved = an_end(&pool, &p, at).await;
        let other = an_end(&pool, &p, "public").await;
        let mut writer = session(&pool, p.agent).await;
        let mut actor = session(&pool, p.agent).await;
        let (pid_w, pid_a) = (backend(&mut writer).await, backend(&mut actor).await);
        writer.execute("BEGIN").await.expect("begin");
        let link = run(&mut writer, &Act::Link((moved, "claim"), (other, "claim")))
            .await
            .expect("the link");
        let act = act_on(name, moved, p.team);
        let task = tokio::spawn(async move { words(run(&mut actor, &act).await) });
        assert!(blocked(&pool, &task, pid_a, pid_w).await, "{name} waits");
        // Longer than `deadlock_timeout`, so that a wait in a circle is ended.
        tokio::time::sleep(Duration::from_millis(700)).await;
        writer
            .execute("SET LOCAL lock_timeout = '3s'")
            .await
            .expect("lock_timeout");
        run(&mut writer, &touch(moved))
            .await
            .unwrap_or_else(|e| panic!("{name}: the writer goes on: {e}"));
        tokio::time::sleep(Duration::from_millis(1300)).await;
        writer.execute("COMMIT").await.expect("commit");
        let said = task.await.expect("join").expect("the act runs after it");
        assert!(["publicized", "shared", "narrowed"].contains(&said[0].as_str()));
        let (is, meet) = edge_and_meet(&pool, link[0].parse().expect("id")).await;
        assert!(
            is == meet || (meet == "public" && is.starts_with("public")),
            "{name}: {is} but {meet}"
        );
    }
}

/// Two writers link one claim and then both write it: the second waits for the
/// first and both commit. Mutation: lock the ends `FOR SHARE`.
#[sqlx::test(migrations = "../../migrations")]
async fn two_writers_of_links_to_one_claim_do_not_deadlock(pool: PgPool) {
    let p = person(&pool, "544-two").await;
    let hub = an_end(&pool, &p, "public").await;
    let (a, b) = (
        an_end(&pool, &p, "public").await,
        an_end(&pool, &p, "public").await,
    );
    let mut one = session(&pool, p.agent).await;
    let mut two = session(&pool, p.agent).await;
    for (conn, source) in [(&mut one, a), (&mut two, b)] {
        conn.execute("BEGIN").await.expect("begin");
        run(conn, &Act::Link((source, "claim"), (hub, "claim")))
            .await
            .expect("neither link waits for the other");
    }
    let (pid_1, pid_2) = (backend(&mut one).await, backend(&mut two).await);
    let act = touch(hub);
    let task = tokio::spawn(async move {
        let out = words(run(&mut two, &act).await);
        two.execute("COMMIT").await.expect("commit the second");
        out
    });
    // Either order of the two is a deadlock with a stronger lock.
    tokio::time::sleep(Duration::from_millis(200)).await;
    if !task.is_finished() {
        let _ = blocked(&pool, &task, pid_2, pid_1).await;
    }
    run(&mut one, &touch(hub))
        .await
        .expect("the first writes it");
    one.execute("COMMIT").await.expect("commit the first");
    task.await.expect("join").expect("the second writes it");
}

/// An act that does not get its claim in time says so in the sentence clients know,
/// changes nothing, and leaves the session's `lock_timeout` as it was; it keeps to
/// that setting when it is the shorter.
#[sqlx::test(migrations = "../../migrations")]
async fn an_act_that_cannot_have_its_claim_asks_for_a_retry(pool: PgPool) {
    let p = person(&pool, "545-busy").await;
    for (name, at) in ACTS {
        let moved = an_end(&pool, &p, at).await;
        let other = an_end(&pool, &p, "public").await;
        let tenancy = "SELECT concat_ws('/', visibility, owner_group_id) FROM claims WHERE id = $1";
        let before: String = sqlx::query_scalar(tenancy)
            .bind(moved)
            .fetch_one(&pool)
            .await
            .expect("tenancy");
        let mut writer = session(&pool, p.agent).await;
        writer.execute("BEGIN").await.expect("begin");
        run(&mut writer, &Act::Link((other, "claim"), (moved, "claim")))
            .await
            .expect("the link");
        let mut actor = session(&pool, p.agent).await;
        for (setting, least, most) in [("0", 4.5, 9.0), ("700ms", 0.6, 3.0)] {
            let sql: &'static str = format!("SET lock_timeout = '{setting}'").leak();
            actor.execute(sql).await.expect("lock_timeout");
            let from = std::time::Instant::now();
            let e = words(run(&mut actor, &act_on(name, moved, p.team)).await)
                .expect_err("the writer is still open");
            let took = from.elapsed().as_secs_f64();
            assert_eq!(e, format!("40001 {AUDIENCE_CHANGE_BUSY_RETRY}"), "{name}");
            assert!((least..most).contains(&took), "{name} {setting}: {took} s");
            let is: String = sqlx::query_scalar("SELECT current_setting('lock_timeout')")
                .fetch_one(&mut actor)
                .await
                .expect("setting");
            assert_eq!(is, setting);
        }
        let after: String = sqlx::query_scalar(tenancy)
            .bind(moved)
            .fetch_one(&pool)
            .await
            .expect("tenancy");
        assert_eq!(after, before, "{name}");
        writer.execute("COMMIT").await.expect("commit");
        let said = run(&mut actor, &act_on(name, moved, p.team))
            .await
            .expect("the retry");
        assert!(["publicized", "shared", "narrowed"].contains(&said[0].as_str()));
        // On success too.
        let is: String = sqlx::query_scalar("SELECT current_setting('lock_timeout')")
            .fetch_one(&mut actor)
            .await
            .expect("setting");
        assert_eq!(is, "700ms");
    }
}

/// A take-back locks the claims its caller could move and no other: somebody else's
/// claim refuses it at once, held or not, and stays free for everybody while the
/// refused session is open. A claim that somebody else wrote and the caller published
/// is locked. Nor does it wait for a claim published longer ago than the undo window, or
/// when an agent asks. Mutation: lock every claim the caller reads, for an act of any
/// age, or for anybody.
#[sqlx::test(migrations = "../../migrations")]
async fn a_take_back_locks_only_what_its_caller_could_move(pool: PgPool) {
    let p = person(&pool, "545-own").await;
    let q = person(&pool, "545-own-q").await;
    member(&pool, p.team, q.agent, "admin").await;
    let theirs = an_end(&pool, &p, "public").await;
    let far = an_end(&pool, &p, "public").await;
    let mut writer = session(&pool, p.agent).await;
    writer.execute("BEGIN").await.expect("begin");
    run(&mut writer, &Act::Link((far, "claim"), (theirs, "claim")))
        .await
        .expect("the link");
    let mut actor = session(&pool, q.agent).await;
    actor.execute("BEGIN").await.expect("begin");
    let from = std::time::Instant::now();
    let said = run(&mut actor, &Act::Narrow(vec![theirs], "group"))
        .await
        .expect("an answer");
    assert_eq!(said, ["refused_not_own"]);
    assert!(from.elapsed() < Duration::from_secs(2), "it waited");
    writer.execute("COMMIT").await.expect("commit");
    let free = |id: Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query("SELECT 1 FROM claims WHERE id = $1 FOR KEY SHARE NOWAIT")
                .bind(id)
                .execute(&pool)
                .await
                .is_ok()
        }
    };
    assert!(free(theirs).await, "the refused session keeps a lock");
    actor.execute("ROLLBACK").await.expect("rollback");

    let opened = an_end(&pool, &p, "team").await;
    let said = alone(&pool, q.agent, Act::Publicize(vec![opened])).await;
    assert_eq!(said, ["publicized"], "PREMISE: the caller's own act");
    actor.execute("BEGIN").await.expect("begin");
    let said = run(&mut actor, &Act::Narrow(vec![opened], "group"))
        .await
        .expect("an answer");
    assert_eq!(said, ["narrowed"]);
    assert!(!free(opened).await, "what it takes back is held");
    actor.execute("COMMIT").await.expect("commit");

    // With a link being written to the claim: refused at once.
    let (agent, _) = fixture::seed_agent_with_group(&pool, "545-own-agent").await;
    member(&pool, p.team, agent, "writer").await;
    let by_agent = published_for(&pool, &p, agent).await;
    let long_ago = published_for(&pool, &p, q.agent).await;
    for (claim, who, want) in [
        (by_agent, agent, "refused_not_person"),
        (long_ago, p.agent, "refused_not_own"),
    ] {
        if want == "refused_not_own" {
            exec(
                &pool,
                "UPDATE share_settings SET undo_window = interval '0'",
                &[],
            )
            .await;
        }
        writer.execute("BEGIN").await.expect("begin");
        run(&mut writer, &Act::Link((far, "claim"), (claim, "claim")))
            .await
            .expect("the link");
        let mut actor = session(&pool, who).await;
        let from = std::time::Instant::now();
        let said = run(&mut actor, &Act::Narrow(vec![claim], "group")).await;
        let took = from.elapsed();
        writer.execute("COMMIT").await.expect("commit");
        assert_eq!(said.expect(want), [want]);
        assert!(took < Duration::from_secs(2), "{want}: it waited {took:?}");
    }
}

/// A claim of `p`'s team that `author` wrote and `p` published.
async fn published_for(pool: &PgPool, p: &Person, author: Uuid) -> Uuid {
    let claim = fixture::seed_group_claim(pool, author, p.team, "545 a teammate's").await;
    let said = alone(pool, p.agent, Act::Publicize(vec![claim])).await;
    assert_eq!(said, ["publicized"], "PREMISE");
    claim
}

/// A privatization batch takes the same locks: it waits for an open link and the
/// link follows its end. The batch runs on the privileged connection.
#[sqlx::test(migrations = "../../migrations")]
async fn a_privatization_batch_waits_for_an_open_link(pool: PgPool) {
    let p = person(&pool, "545-batch").await;
    let (moved, other) = (
        an_end(&pool, &p, "public").await,
        an_end(&pool, &p, "public").await,
    );
    let mut writer = session(&pool, p.agent).await;
    let mut batch = pool.acquire().await.expect("acquire").detach();
    let (pid_w, pid_b) = (backend(&mut writer).await, backend(&mut batch).await);
    writer.execute("BEGIN").await.expect("begin");
    let link = run(&mut writer, &Act::Link((moved, "claim"), (other, "claim")))
        .await
        .expect("the link");
    let team = p.team;
    let task = tokio::spawn(async move {
        epigraph_db::repos::privatization::PrivatizationRepository::restrict_claims_conn(
            &mut batch,
            &[moved],
            team,
        )
        .await
        .map_err(|e| e.to_string())
    });
    assert!(blocked(&pool, &task, pid_b, pid_w).await, "the batch waits");
    tokio::time::sleep(Duration::from_millis(1200)).await;
    run(&mut writer, &touch(moved))
        .await
        .expect("the writer goes on");
    writer.execute("COMMIT").await.expect("commit");
    assert_eq!(task.await.expect("join").expect("the batch"), [moved]);
    let (is, meet) = edge_and_meet(&pool, link[0].parse().expect("id")).await;
    assert_eq!(is, meet);
    assert!(is.starts_with("group"), "{is}");
}

/// A re-point locks its new end as an insert does.
#[sqlx::test(migrations = "../../migrations")]
async fn a_re_point_and_an_act_on_the_new_end(pool: PgPool) {
    let p = person(&pool, "544-repoint").await;
    let (a, b, moved) = (
        an_end(&pool, &p, "public").await,
        an_end(&pool, &p, "public").await,
        an_end(&pool, &p, "public").await,
    );
    let link = edge(&pool, (a, "claim"), (b, "claim"), "supports").await;
    let point = format!("UPDATE edges SET target_id = '{moved}' WHERE id = '{link}'");
    let r = race(
        &pool,
        (p.agent, Act::Sql(point.leak())),
        (p.agent, Act::Narrow(vec![moved], "group")),
    )
    .await;
    assert!(r.waited, "the act waits for the re-point");
    assert_eq!(r.second.expect("the act"), ["narrowed"]);
    let (is, meet) = edge_and_meet(&pool, link).await;
    assert_eq!(is, meet);
    assert!(is.starts_with("group"), "{is}");
}

/// The writer of an `executes` link holds the step's lineage key when its INSERT locks
/// the step. An evolve that waits for that key holds the step's row no longer, so the
/// link is written, and the evolve goes on after it. The evolve has locked the plan
/// before, as the product does. Mutation: let `lock_step_lineage_for_evolve` wait for
/// the key inside its turn, or 237's plan lock be `FOR UPDATE`.
#[sqlx::test(migrations = "../../migrations")]
async fn an_evolve_that_waits_for_the_lineage_does_not_hold_the_step(pool: PgPool) {
    let p = person(&pool, "544-evolve").await;
    let ends = one_of_each(&pool, &p).await;
    let of = |ty: &str| ends.iter().find(|e| e.0 == ty).expect("an end").2;
    let (plan, step) = (of("workflow"), of("claim"));
    let mut writer = pool.begin().await.expect("begin");
    WorkflowRepository::lock_step_lineage_shared(&mut writer, step)
        .await
        .expect("the key, as the writer of the link takes it first");
    let mut evolve = pool.begin().await.expect("begin");
    let (pid_w, pid_e) = (backend(&mut writer).await, backend(&mut evolve).await);
    let task = tokio::spawn(async move {
        let out = async {
            WorkflowRepository::lock_plans_for_evolve(&mut evolve, &[plan]).await?;
            WorkflowRepository::lock_step_lineage_for_evolve(&mut evolve, step).await
        }
        .await;
        let holds: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_locks \
              WHERE pid = pg_backend_pid() AND locktype = 'advisory' AND granted",
        )
        .fetch_one(&mut *evolve)
        .await
        .expect("the evolve's keys");
        (out.map_err(|e| e.to_string()), holds)
    });
    assert!(
        blocked(&pool, &task, pid_e, pid_w).await,
        "the evolve waits"
    );
    EdgeRepository::create_signed_conn(
        &mut writer,
        None,
        plan,
        "workflow",
        step,
        "claim",
        "executes",
        None,
        None,
        None,
    )
    .await
    .expect("the link is written while the evolve waits");
    writer.commit().await.expect("commit");
    let (out, holds) = task.await.expect("join");
    assert_eq!(out, Ok(true), "the evolve goes on");
    assert_eq!(holds, 2, "with the plan's key and the lineage's");
}

/// What moves a claim's links onto another claim waits for the claims at their other
/// ends before it holds a link: an act that has such a claim writes its links next.
/// Mutation: leave `lock_claims_of_links_conn` out of any of the three.
#[sqlx::test(migrations = "../../migrations")]
async fn a_move_of_links_waits_for_their_ends_before_it_holds_one(pool: PgPool) {
    let p = person(&pool, "544-move").await;
    let mut wrong = Vec::new();
    for what in ["mark", "unmark", "supersession"] {
        let (from, onto, end) = (
            an_end(&pool, &p, "public").await,
            an_end(&pool, &p, "public").await,
            an_end(&pool, &p, "public").await,
        );
        let link = edge(&pool, (from, "claim"), (end, "claim"), "supports").await;
        let mut record = DedupRevert::default();
        if what == "unmark" {
            record = move_links(&pool, "mark", from, onto, &record)
                .await
                .expect("the mark");
        } else if what == "supersession" {
            sqlx::query(
                "WITH o AS (UPDATE claims SET is_current = false, embedding = NULL WHERE id = $1) \
                 UPDATE claims SET supersedes = $1 WHERE id = $2",
            )
            .bind(from)
            .bind(onto)
            .execute(&pool)
            .await
            .expect("the supersession");
        }
        let mut act = pool.begin().await.expect("begin");
        sqlx::query("SELECT 1 FROM claims WHERE id = $1 FOR UPDATE")
            .bind(end)
            .execute(&mut *act)
            .await
            .expect("what an act holds");
        let pid = backend(&mut act).await;
        let task = {
            let pool = pool.clone();
            tokio::spawn(async move { move_links(&pool, what, from, onto, &record).await })
        };
        while !task.is_finished() && !someone_waits_for(&pool, pid).await {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        if task.is_finished() {
            wrong.push(format!("{what}: did not wait"));
        }
        if let Err(e) = sqlx::query("SELECT 1 FROM edges WHERE id = $1 FOR UPDATE NOWAIT")
            .bind(link)
            .execute(&mut *act)
            .await
        {
            wrong.push(format!("{what}: {e}"));
        }
        act.rollback().await.expect("rollback");
        task.await.expect("join").expect("the move goes through");
        let source: Uuid = sqlx::query_scalar("SELECT source_id FROM edges WHERE id = $1")
            .bind(link)
            .fetch_one(&pool)
            .await
            .expect("the link");
        assert_eq!(source, if what == "unmark" { from } else { onto }, "{what}");
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

async fn someone_waits_for(pool: &PgPool, pid: i32) -> bool {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_stat_activity a \
                         WHERE a.datname = current_database() AND $1 = ANY (pg_blocking_pids(a.pid)))",
    )
    .bind(pid)
    .fetch_one(pool)
    .await
    .expect("who waits")
}

async fn move_links(
    pool: &PgPool,
    what: &str,
    from: Uuid,
    onto: Uuid,
    record: &DedupRevert,
) -> Result<DedupRevert, epigraph_db::DbError> {
    let (dup, canonical) = (ClaimId::from_uuid(from), ClaimId::from_uuid(onto));
    let (_scoped, bypass) = fixture::bypass(pool).await;
    let mut conn = pool.acquire().await?;
    match what {
        "mark" => ClaimRepository::mark_duplicate_with_repair_conn(&mut conn, dup, canonical)
            .await
            .map(|r| r.revert),
        "act" => ClaimRepository::mark_duplicate_act_conn(&mut conn, dup, canonical)
            .await
            .map(|_| DedupRevert::default()),
        "repair" => ClaimRepository::repair_marked_duplicate_conn(&mut conn, dup, canonical)
            .await
            .map(|r| r.revert),
        "unmark" => {
            ClaimRepository::unmark_duplicate_with_reversal_conn(&mut conn, &bypass, dup, record)
                .await
                .map(|_| DedupRevert::default())
        }
        _ => ClaimRepository::migrate_superseded_edges_conn(&mut conn, from, onto)
            .await
            .map(|_| DedupRevert::default()),
    }
}

/// Writers of several links, each of which then writes the claims it linked, beside
/// people who publish and take back the same claims: a retry may be asked for, no
/// session is ended by a deadlock, and every link ends on the meet of its ends.
#[sqlx::test(migrations = "../../migrations")]
async fn many_writers_and_acts_at_once(pool: PgPool) {
    let p = person(&pool, "545-many").await;
    let mut claims = Vec::new();
    for i in 0..6 {
        let at = if i % 2 == 0 { "public" } else { "team" };
        claims.push(an_end(&pool, &p, at).await);
    }
    let mut tasks = Vec::new();
    for w in 0..8_usize {
        let mut conn = session(&pool, p.agent).await;
        let claims = claims.clone();
        tasks.push(tokio::spawn(async move {
            let (mut done, mut retried, mut bad) = (0, 0, Vec::new());
            for round in 0..25_usize {
                conn.execute("BEGIN").await.expect("begin");
                let (a, b) = (claims[(w + round) % 6], claims[(w + round * 5 + 1) % 6]);
                let acts = if w % 2 == 1 {
                    vec![if round % 2 == 0 {
                        Act::Narrow(vec![a], "group")
                    } else {
                        Act::Publicize(vec![a])
                    }]
                } else if a == b {
                    vec![touch(a)]
                } else {
                    // The claim rows in id order, as every writer of several takes them.
                    vec![
                        Act::Link((a, "claim"), (b, "claim")),
                        Act::Link((b, "claim"), (a, "claim")),
                        touch(a.min(b)),
                        touch(a.max(b)),
                    ]
                };
                let mut out = Ok(Vec::new());
                for act in &acts {
                    out = words(run(&mut conn, act).await);
                    if out.is_err() {
                        break;
                    }
                }
                conn.execute(if out.is_ok() { "COMMIT" } else { "ROLLBACK" })
                    .await
                    .expect("end");
                match out {
                    Ok(_) => done += 1,
                    Err(e) if e.starts_with("40001 ") => retried += 1,
                    Err(e) => bad.push(e),
                }
            }
            (w % 2 == 1, done, retried, bad)
        }));
    }
    for t in tasks {
        let (acts, done, retried, bad) = t.await.expect("join");
        println!("545 many: acts {acts}, done {done}, retried {retried}, {bad:?}");
        assert_eq!(bad, Vec::<String>::new());
        assert!(acts || retried == 0, "a writer of links is never sent back");
    }
    let off: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM edges e, epigraph_node_tenancy(e.source_id, e.source_type) s, \
                epigraph_node_tenancy(e.target_id, e.target_type) t \
          WHERE e.source_type = 'claim' AND e.target_type = 'claim' \
            AND e.visibility = 'public' AND (s.v <> 'public' OR t.v <> 'public')",
    )
    .fetch_one(&pool)
    .await
    .expect("links wider than their ends");
    assert_eq!(off, 0);
}

// ===========================================================================
// 4. Every type of end
// ===========================================================================

/// Types and tables: `epigraph_node_tenancy`'s, which decides a link's tenancy.
const ENDS: [(&str, &str); 12] = [
    ("agent", "agents"),
    ("analysis", "analyses"),
    ("claim", "claims"),
    ("community", "communities"),
    ("context", "contexts"),
    ("evidence", "evidence"),
    ("experiment", "experiments"),
    ("experiment_result", "experiment_results"),
    ("frame", "frames"),
    ("paper", "papers"),
    ("perspective", "perspectives"),
    ("workflow", "workflows"),
];

/// The lock function names the types the tenancy function reads, no more and no
/// fewer, and each of their tables has the trigger, run after its other ones.
#[sqlx::test(migrations = "../../migrations")]
async fn the_lock_covers_every_end_a_link_can_have(pool: PgPool) {
    let named = |body: String, before: &str| -> std::collections::BTreeSet<String> {
        body.split(before)
            .skip(1)
            .filter_map(|s| s.split('\'').next().map(str::to_string))
            .collect()
    };
    let src = |f: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, String>("SELECT prosrc FROM pg_proc WHERE proname = $1")
                .bind(f)
                .fetch_one(&pool)
                .await
                .expect("body")
        }
    };
    let read = named(src("epigraph_node_tenancy").await, "p_type = '");
    let body = src("epigraph_lock_edge_ends").await;
    let mut locked = named(body.clone(), "WHEN '");
    locked.extend(named(body, "v_types[i] = '"));
    assert_eq!(read, locked);
    assert_eq!(read, ENDS.iter().map(|(t, _)| (*t).to_string()).collect());
    let last: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT ON (c.relname) c.relname::text || ' ' || t.tgname \
           FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid \
          WHERE c.relnamespace = 'public'::regnamespace AND NOT t.tgisinternal \
            AND t.tgtype & 19 = 19 AND c.relname = ANY ($1) \
          ORDER BY c.relname, t.tgname::text COLLATE \"C\" DESC",
    )
    .bind(
        ENDS.iter()
            .map(|(_, t)| (*t).to_string())
            .collect::<Vec<_>>(),
    )
    .fetch_all(&pool)
    .await
    .expect("triggers");
    let want: Vec<String> = ENDS
        .iter()
        .map(|(_, t)| format!("{t} zz_waits_for_links"))
        .collect();
    let mut last = last;
    last.sort();
    let mut want = want;
    want.sort();
    assert_eq!(last, want);
}

/// One row of every type, owned by the team or following a claim of it.
async fn one_of_each(pool: &PgPool, p: &Person) -> Vec<(&'static str, &'static str, Uuid)> {
    let claim = fixture::seed_group_claim(pool, p.agent, p.team, "544 ends").await;
    let experiment = Uuid::new_v4();
    let mut out = Vec::new();
    for (ty, table) in ENDS {
        let id = match ty {
            "claim" => claim,
            "evidence" => fixture::seed_evidence(pool, claim, "document").await,
            "experiment" => experiment,
            _ => Uuid::new_v4(),
        };
        let owned = |columns: &str, values: &str| {
            format!(
                "INSERT INTO {table} (id, owner_group_id, visibility, {columns}) \
                 VALUES ('{id}', '{}', 'group', {values})",
                p.team
            )
        };
        let sql = match ty {
            "claim" | "evidence" => None,
            "agent" => Some(format!(
                "INSERT INTO agents (id, public_key, display_name, key_kind, scope_group_id, \
                                     scoped_name_key) \
                 VALUES ('{id}', sha256('{id}'::bytea), 'an author', 'seed-derived', '{}', \
                         sha256('{id}'::bytea))",
                p.team
            )),
            "analysis" => Some(format!(
                "INSERT INTO analyses (id, analysis_type, method_description, agent_id, \
                                       concluded_claim_ids) \
                 VALUES ('{id}', 't', 'test', '{}', ARRAY['{claim}'::uuid])",
                p.agent
            )),
            "experiment" => Some(format!(
                "INSERT INTO experiments (id, hypothesis_id, created_by) \
                 VALUES ('{id}', '{claim}', '{}')",
                p.agent
            )),
            "experiment_result" => Some(format!(
                "INSERT INTO experiment_results (id, experiment_id, data_source, \
                                                 raw_measurements, measurement_count) \
                 VALUES ('{id}', '{experiment}', 'instrument', '[]'::jsonb, 0)"
            )),
            "context" => Some(owned("name, context_type", &format!("'{id}', 'domain'"))),
            "frame" => Some(owned(
                "name, hypotheses",
                &format!("'{id}', ARRAY['a', 'b']"),
            )),
            "paper" => Some(owned("doi, title", &format!("'{id}', 'a paper'"))),
            "workflow" => Some(owned(
                "canonical_name, goal, generation, metadata",
                &format!("'{id}', 'a plan', 0, '{{}}'::jsonb"),
            )),
            _ => Some(owned("name", &format!("'{id}'"))),
        };
        if let Some(sql) = sql {
            exec(pool, sql.leak(), &[]).await;
        }
        out.push((ty, table, id));
    }
    out
}

/// For every type: while a link's lock on the end is held, a change of the end's
/// audience waits, and an update of anything else does not.
#[sqlx::test(migrations = "../../migrations")]
async fn a_change_of_audience_of_any_end_waits_for_a_link(pool: PgPool) {
    let p = person(&pool, "544-each").await;
    let q = person(&pool, "544-each-q").await;
    for (ty, table, id) in one_of_each(&pool, &p).await {
        let mut link = pool.acquire().await.expect("acquire").detach();
        let mut change = pool.acquire().await.expect("acquire").detach();
        let (pid_l, pid_c) = (backend(&mut link).await, backend(&mut change).await);
        link.execute("BEGIN").await.expect("begin");
        link.execute("SET LOCAL ROLE epigraph_maintenance")
            .await
            .expect("the owner of the link trigger");
        sqlx::query("SELECT public.epigraph_lock_edge_ends($1, $2, $1, 'task')")
            .bind(id)
            .bind(ty)
            .execute(&mut link)
            .await
            .expect("the link's lock");
        let quiet = format!("UPDATE {table} SET created_at = created_at WHERE id = '{id}'");
        change
            .execute("SET lock_timeout = '2s'")
            .await
            .expect("lock_timeout");
        change
            .execute(quiet.as_str())
            .await
            .unwrap_or_else(|e| panic!("{ty}: another update does not wait: {e}"));
        change
            .execute("SET lock_timeout = 0")
            .await
            .expect("lock_timeout");
        let column = if ty == "agent" {
            "scope_group_id"
        } else {
            "owner_group_id"
        };
        let sql = format!(
            "UPDATE {table} SET {column} = '{}' WHERE id = '{id}'",
            q.team
        );
        let task = tokio::spawn(async move {
            change.execute("BEGIN").await.expect("begin");
            let out = change
                .execute(sql.as_str())
                .await
                .map(|_| ())
                .map_err(|e| e.to_string());
            change.execute("ROLLBACK").await.expect("rollback");
            out
        });
        let waited = blocked(&pool, &task, pid_c, pid_l).await;
        link.execute("COMMIT").await.expect("commit");
        let out = task.await.expect("join");
        println!("544 {ty}: waited {waited}, {out:?}");
        assert!(waited, "{ty}: {out:?}");
    }
}

/// A session with no `lock_timeout` does not wait for a long writer of links without
/// end, and one that set its own keeps it. Mutation: leave the limit out of 544's wait.
#[sqlx::test(migrations = "../../migrations")]
async fn a_change_of_audience_gives_up_on_a_long_writer_of_links(pool: PgPool) {
    let p = person(&pool, "544-long").await;
    let to = person(&pool, "544-long-to").await.team;
    let ends = one_of_each(&pool, &p).await;
    let paper = ends.iter().find(|e| e.0 == "paper").expect("a paper").2;
    let mut link = pool.begin().await.expect("begin");
    sqlx::query("SELECT 1 FROM papers WHERE id = $1 FOR KEY SHARE")
        .bind(paper)
        .execute(&mut *link)
        .await
        .expect("what a link holds");
    for (own, limits) in [("0", 4..15), ("1s", 0..4)] {
        let mut change = pool.begin().await.expect("begin");
        sqlx::query("SELECT set_config('lock_timeout', $1, true)")
            .bind(own)
            .execute(&mut *change)
            .await
            .expect("lock_timeout");
        let from = std::time::Instant::now();
        let e = tokio::time::timeout(
            Duration::from_secs(60),
            sqlx::query("UPDATE papers SET owner_group_id = $2 WHERE id = $1")
                .bind(paper)
                .bind(to)
                .execute(&mut *change),
        )
        .await
        .expect("it gives up")
        .expect_err("the link's lock is held");
        let code = e
            .as_database_error()
            .and_then(|e| e.code())
            .map(String::from);
        assert_eq!(code.as_deref(), Some("55P03"), "{own}: {e}");
        assert!(
            limits.contains(&from.elapsed().as_secs()),
            "{own}: {:?}",
            from.elapsed()
        );
    }
    link.rollback().await.expect("rollback");
    let mut change = pool.begin().await.expect("begin");
    sqlx::query("UPDATE papers SET owner_group_id = $2 WHERE id = $1")
        .bind(paper)
        .bind(to)
        .execute(&mut *change)
        .await
        .expect("nobody holds it");
    let after: String = sqlx::query_scalar("SELECT current_setting('lock_timeout')")
        .fetch_one(&mut *change)
        .await
        .expect("lock_timeout");
    assert_eq!(after, "0", "the session's setting is back");
}

// ===========================================================================
// 5. Limits, hidden ends, and plans
// ===========================================================================

/// Locks row `id` of `table` as a link does, in three sessions whose holds overlap,
/// so that it is never free, until the value is dropped.
struct Crowd(Vec<tokio::task::JoinHandle<()>>);
impl Crowd {
    async fn on(pool: &PgPool, table: &'static str, id: Uuid) -> Self {
        let mut tasks = Vec::new();
        for n in 0..3_u64 {
            let mut conn = pool.acquire().await.expect("acquire").detach();
            tasks.push(tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(300 * n)).await;
                loop {
                    conn.execute("BEGIN").await.expect("begin");
                    conn.execute(
                        format!("SELECT 1 FROM {table} WHERE id = '{id}' FOR KEY SHARE").as_str(),
                    )
                    .await
                    .expect("what a link holds");
                    tokio::time::sleep(Duration::from_millis(900)).await;
                    conn.execute("COMMIT").await.expect("commit");
                }
            }));
        }
        tokio::time::sleep(Duration::from_millis(1000)).await;
        Self(tasks)
    }
}
impl Drop for Crowd {
    fn drop(&mut self) {
        self.0.iter().for_each(tokio::task::JoinHandle::abort);
    }
}

/// Writers of links that follow one another without a gap do not hold a change of
/// audience up for longer than its limit: it is refused, and says to retry. Mutation:
/// let either function wait inside `FOR UPDATE`, which no `lock_timeout` ends here.
#[sqlx::test(migrations = "../../migrations")]
async fn a_row_that_is_never_free_does_not_hold_an_act_for_ever(pool: PgPool) {
    let p = person(&pool, "545-crowd").await;
    let to = person(&pool, "545-crowd-to").await.team;
    let ends = one_of_each(&pool, &p).await;
    let of = |ty: &str| ends.iter().find(|e| e.0 == ty).expect("an end").2;
    let public = an_end(&pool, &p, "public").await;
    let (paper, plan) = (of("paper"), of("workflow"));
    let acts = [
        ("claims", public, "40001", Act::Narrow(vec![public], "group")),
        (
            "workflows",
            plan,
            "40001",
            Act::Sql(
                format!(
                    "SELECT public.epigraph_lock_workflows_for_audience_change(ARRAY['{plan}'::uuid])"
                )
                .leak(),
            ),
        ),
        (
            "papers",
            paper,
            "55P03",
            Act::Sql(
                format!("UPDATE papers SET owner_group_id = '{to}' WHERE id = '{paper}'").leak(),
            ),
        ),
    ];
    for (table, id, want, act) in acts {
        let crowd = Crowd::on(&pool, table, id).await;
        let mut conn = if table == "papers" {
            pool.acquire().await.expect("acquire").detach()
        } else {
            session(&pool, p.agent).await
        };
        let from = std::time::Instant::now();
        let out = tokio::time::timeout(Duration::from_secs(20), run(&mut conn, &act))
            .await
            .unwrap_or_else(|_| panic!("{table}: still waiting after 20 s"));
        drop(crowd);
        let e = out.expect_err("it is never free");
        assert_eq!(code(&e), format!("{want} VIS04"), "{table}: {e}");
        let took = from.elapsed().as_secs_f32();
        assert!((4.5..9.0).contains(&took), "{table}: {took}");
    }
}

/// The same for the evolve, which asks for the step's row `FOR UPDATE` and for the
/// lineage's key: after ten seconds it is refused as a lost lock conflict, and the
/// session's own `statement_timeout` is as it was. Mutation: leave the limit out.
#[sqlx::test(migrations = "../../migrations")]
async fn a_step_that_is_never_free_does_not_hold_an_evolve_for_ever(pool: PgPool) {
    let p = person(&pool, "544-evolve-crowd").await;
    let step = an_end(&pool, &p, "public").await;
    let crowd = Crowd::on(&pool, "claims", step).await;
    let mut evolve = pool.begin().await.expect("begin");
    sqlx::query("SET LOCAL statement_timeout = '50s'")
        .execute(&mut *evolve)
        .await
        .expect("statement_timeout");
    let from = std::time::Instant::now();
    let out = tokio::time::timeout(
        Duration::from_secs(25),
        WorkflowRepository::lock_step_lineage_for_evolve(&mut evolve, step),
    )
    .await
    .expect("it gives up");
    drop(crowd);
    let e = out.expect_err("the step is never free").to_string();
    assert_eq!(e, epigraph_db::lock_conflict_refusal().to_string());
    let took = from.elapsed().as_secs_f32();
    assert!((9.0..14.0).contains(&took), "{took}");
    assert_eq!(
        WorkflowRepository::lock_step_lineage_for_evolve(&mut evolve, step)
            .await
            .map_err(|e| e.to_string()),
        Ok(true),
        "the same transaction may ask again"
    );
    let own: String = sqlx::query_scalar("SELECT current_setting('statement_timeout')")
        .fetch_one(&mut *evolve)
        .await
        .expect("statement_timeout");
    assert_eq!(own, "50s");
}

/// A link to an end the writer does not see is refused in the words, and as fast, as
/// one to an end that is not there: idle or while someone changes the hidden row,
/// whatever the link says of its own visibility. Mutation: leave out `edges_ends_exist`.
#[sqlx::test(migrations = "../../migrations")]
async fn a_hidden_end_answers_as_a_missing_one(pool: PgPool) {
    let p = person(&pool, "544-hidden").await;
    let q = person(&pool, "544-hidden-q").await;
    let ends = one_of_each(&pool, &p).await;
    let seen = an_end(&pool, &q, "public").await;
    let mut conn = session(&pool, q.agent).await;
    conn.execute("SET statement_timeout = '4s'")
        .await
        .expect("statement_timeout");
    for (ty, table, hidden) in ends {
        if !["claim", "evidence", "workflow", "analysis"].contains(&ty) {
            continue;
        }
        for (held, is_source, private) in [
            (false, false, false),
            (false, true, true),
            (true, false, true),
            (true, true, false),
        ] {
            let mut change = pool.begin().await.expect("begin");
            if held {
                sqlx::query(&format!("SELECT 1 FROM {table} WHERE id = $1 FOR UPDATE"))
                    .bind(hidden)
                    .execute(&mut *change)
                    .await
                    .expect("what a change of the row holds");
            }
            let mut said = Vec::new();
            for id in [hidden, Uuid::new_v4()] {
                let (one, other) = ((id, ty), (seen, "claim"));
                let (src, tgt) = if is_source {
                    (one, other)
                } else {
                    (other, one)
                };
                let e = sqlx::query(
                    "INSERT INTO edges (source_id, source_type, target_id, target_type, \
                                        relationship, visibility) \
                     VALUES ($1, $2, $3, $4, 'supports', $5)",
                )
                .bind(src.0)
                .bind(src.1)
                .bind(tgt.0)
                .bind(tgt.1)
                .bind(if private { "group" } else { "public" })
                .execute(&mut conn)
                .await
                .expect_err("neither is an end for this session");
                let db = e.as_database_error().expect("a database error");
                said.push(format!(
                    "{} {}",
                    db.code().unwrap_or_default(),
                    db.message().replace(&id.to_string(), "<id>")
                ));
            }
            change.rollback().await.expect("rollback");
            assert_eq!(said[0], said[1], "{ty}, held {held}, private {private}");
            assert!(said[0].starts_with("23503 "), "{ty}: {}", said[0]);
        }
    }
}

/// The same for a link whose end is moved to one the writer does not see. Mutation: run
/// `edges_ends_exist` on an INSERT only.
#[sqlx::test(migrations = "../../migrations")]
async fn a_move_to_a_hidden_end_answers_as_to_a_missing_one(pool: PgPool) {
    let p = person(&pool, "544-move-hidden").await;
    let q = person(&pool, "544-move-hidden-q").await;
    let hidden = an_end(&pool, &p, "home").await;
    let mut mine = Vec::new();
    for _ in 0..3 {
        mine.push(an_end(&pool, &q, "public").await);
    }
    let (a, b, seen) = (mine[0], mine[1], mine[2]);
    let mut conn = session(&pool, q.agent).await;
    conn.execute("SET statement_timeout = '4s'")
        .await
        .expect("statement_timeout");
    let link = run(&mut conn, &Act::Link((a, "claim"), (b, "claim")))
        .await
        .expect("the link")[0]
        .parse::<Uuid>()
        .expect("id");
    for held in [false, true] {
        let mut change = pool.begin().await.expect("begin");
        if held {
            sqlx::query("SELECT 1 FROM claims WHERE id = $1 FOR UPDATE")
                .bind(hidden)
                .execute(&mut *change)
                .await
                .expect("what a change of the row holds");
        }
        for end in ["source_id", "target_id"] {
            let mut said = Vec::new();
            for id in [hidden, Uuid::new_v4()] {
                let e = sqlx::query(&format!("UPDATE edges SET {end} = $1 WHERE id = $2"))
                    .bind(id)
                    .bind(link)
                    .execute(&mut conn)
                    .await
                    .expect_err("neither is an end for this session");
                said.push(say(&e).replace(&id.to_string(), "<id>"));
            }
            assert_eq!(said[0], said[1], "{end}, held {held}");
            assert!(said[0].starts_with("23503 "), "{end}: {}", said[0]);
        }
        change.rollback().await.expect("rollback");
    }
    let moved = sqlx::query("UPDATE edges SET target_id = $2 WHERE id = $1")
        .bind(link)
        .bind(seen)
        .execute(&mut conn)
        .await
        .expect("a move to an end the writer sees");
    assert_eq!(moved.rows_affected(), 1, "PREMISE: the writer may move it");
}

/// The count of a plan's outcome and a link of that plan do not wait for each other, in
/// either order. Mutation: `epigraph_workflow_record_outcome` takes the row `FOR UPDATE`.
#[sqlx::test(migrations = "../../migrations")]
async fn an_outcome_of_a_plan_and_a_link_of_it_do_not_wait(pool: PgPool) {
    let p = person(&pool, "544-outcome").await;
    let plan = one_of_each(&pool, &p)
        .await
        .iter()
        .find(|e| e.0 == "workflow")
        .expect("a plan")
        .2;
    let claim = an_end(&pool, &p, "public").await;
    let outcome: &'static str =
        format!("SELECT public.epigraph_workflow_record_outcome('{plan}', true, 0.5)::text").leak();
    for link_first in [true, false] {
        let mut acts = [
            Act::Link((claim, "claim"), (plan, "workflow")),
            Act::Sql(outcome),
        ];
        if !link_first {
            acts.reverse();
        }
        let mut one = session(&pool, p.agent).await;
        let mut two = session(&pool, p.agent).await;
        two.execute("SET lock_timeout = '1s'")
            .await
            .expect("lock_timeout");
        one.execute("BEGIN").await.expect("begin");
        run(&mut one, &acts[0]).await.expect("the first");
        run(&mut two, &acts[1])
            .await
            .unwrap_or_else(|e| panic!("link first {link_first}: {}", say(&e)));
        one.execute("ROLLBACK").await.expect("rollback");
    }
}

/// The INSERT of a link takes the workflows before the claims, and two workflows in id
/// order, whichever end they are: stopped at the later row, it holds the earlier one
/// and nothing after. Mutation: lock the claims first, or the ends as they come.
#[sqlx::test(migrations = "../../migrations")]
async fn a_link_locks_its_workflows_first_and_in_id_order(pool: PgPool) {
    let p = person(&pool, "544-order").await;
    let q = person(&pool, "544-order-q").await;
    let plan = |ends: Vec<(&'static str, &'static str, Uuid)>| {
        ends.iter().find(|e| e.0 == "workflow").expect("a plan").2
    };
    let (a, b) = (
        plan(one_of_each(&pool, &p).await),
        plan(one_of_each(&pool, &q).await),
    );
    let (low, high) = (a.min(b), a.max(b));
    let claim = an_end(&pool, &p, "public").await;
    for (src, tgt, stop, free, held) in [
        ((low, "workflow"), (high, "workflow"), high, None, Some(low)),
        ((high, "workflow"), (low, "workflow"), high, None, Some(low)),
        ((claim, "claim"), (low, "workflow"), low, Some(claim), None),
        ((low, "workflow"), (claim, "claim"), low, Some(claim), None),
    ] {
        let mut act = pool.begin().await.expect("begin");
        sqlx::query("SELECT 1 FROM workflows WHERE id = $1 FOR UPDATE")
            .bind(stop)
            .execute(&mut *act)
            .await
            .expect("what an act holds");
        let mut link = pool.acquire().await.expect("acquire").detach();
        let (pid_a, pid_l) = (backend(&mut act).await, backend(&mut link).await);
        let task = tokio::spawn(async move { words(run(&mut link, &Act::Link(src, tgt)).await) });
        assert!(blocked(&pool, &task, pid_l, pid_a).await, "it waits");
        let takes = |table: &'static str, id: Uuid| {
            let pool = pool.clone();
            async move {
                sqlx::query(&format!(
                    "SELECT 1 FROM {table} WHERE id = $1 FOR UPDATE NOWAIT"
                ))
                .bind(id)
                .execute(&pool)
                .await
                .is_ok()
            }
        };
        if let Some(claim) = free {
            assert!(takes("claims", claim).await, "it holds a claim already");
        }
        if let Some(low) = held {
            assert!(!takes("workflows", low).await, "it holds the lower id");
        }
        act.rollback().await.expect("rollback");
        task.await.expect("join").expect("the link");
    }
}

/// What moves a claim's links locks the plans at their ends before any claim: stopped
/// at the plan, it holds neither claim. Mutation: leave `lock_plans_of_links_conn` out
/// of any of the three.
#[sqlx::test(migrations = "../../migrations")]
async fn a_move_of_links_locks_the_plans_at_their_ends_first(pool: PgPool) {
    let p = person(&pool, "544-move-plan").await;
    let ends = one_of_each(&pool, &p).await;
    let plan = ends.iter().find(|e| e.0 == "workflow").expect("a plan").2;
    for what in ["mark", "unmark", "supersession"] {
        let (from, onto) = (
            an_end(&pool, &p, "public").await,
            an_end(&pool, &p, "public").await,
        );
        let link = edge(&pool, (from, "claim"), (plan, "workflow"), "supports").await;
        let mut record = DedupRevert::default();
        if what == "unmark" {
            record = move_links(&pool, "mark", from, onto, &record)
                .await
                .expect("the mark");
        } else if what == "supersession" {
            sqlx::query(
                "WITH o AS (UPDATE claims SET is_current = false, embedding = NULL WHERE id = $1) \
                 UPDATE claims SET supersedes = $1 WHERE id = $2",
            )
            .bind(from)
            .bind(onto)
            .execute(&pool)
            .await
            .expect("the supersession");
        }
        let mut act = pool.begin().await.expect("begin");
        sqlx::query("SELECT 1 FROM workflows WHERE id = $1 FOR UPDATE")
            .bind(plan)
            .execute(&mut *act)
            .await
            .expect("what an act holds");
        let pid = backend(&mut act).await;
        let task = {
            let pool = pool.clone();
            tokio::spawn(async move { move_links(&pool, what, from, onto, &record).await })
        };
        while !task.is_finished() && !someone_waits_for(&pool, pid).await {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(!task.is_finished(), "{what}: did not wait");
        sqlx::query("SELECT 1 FROM claims WHERE id = ANY ($1) ORDER BY id FOR UPDATE NOWAIT")
            .bind(vec![from, onto])
            .execute(&mut *act)
            .await
            .unwrap_or_else(|e| panic!("{what} holds a claim already: {e}"));
        act.rollback().await.expect("rollback");
        task.await.expect("join").expect("the move goes through");
        let source: Uuid = sqlx::query_scalar("SELECT source_id FROM edges WHERE id = $1")
            .bind(link)
            .fetch_one(&pool)
            .await
            .expect("the link");
        assert_eq!(source, if what == "unmark" { from } else { onto }, "{what}");
    }
}

/// The share of a plan's claims with its rows, as the product runs it.
async fn share_plan(conn: &mut PgConnection, plan: Uuid, claim: Uuid, team: Uuid) -> String {
    let out = async {
        conn.execute("BEGIN").await?;
        WorkflowRepository::lock_lineages_for_audience_change(&mut *conn, &[plan])
            .await
            .map_err(|e| sqlx::Error::Protocol(e.to_string()))?;
        run(&mut *conn, &Act::Share(vec![claim], team, false)).await?;
        let rows: Vec<String> = sqlx::query_scalar(
            "SELECT outcome FROM public.epigraph_share_workflow_rows($1, $2, 'test')",
        )
        .bind(vec![plan])
        .bind(team)
        .fetch_all(&mut *conn)
        .await?;
        Ok::<_, sqlx::Error>(rows.join(","))
    }
    .await;
    match out {
        Ok(said) => said,
        Err(e) => format!("{e}"),
    }
}

/// A share of a plan and a link from the plan to its claim, whichever is first: the
/// share waits for the link, or the link for the share, and both go through. Mutation:
/// lock the claims before the workflows in the trigger, or let 524 look once.
#[sqlx::test(migrations = "../../migrations")]
async fn a_share_of_a_plan_and_a_link_from_it_in_either_order(pool: PgPool) {
    let p = person(&pool, "545-plan").await;
    for link_first in [true, false] {
        let claim = an_end(&pool, &p, "home").await;
        let plan: Uuid = sqlx::query_scalar(
            "INSERT INTO workflows (id, canonical_name, goal, generation, metadata, \
                                    owner_group_id, visibility) \
             VALUES (gen_random_uuid(), $1, 'a plan', 0, '{}', $2, 'group') RETURNING id",
        )
        .bind(format!("545-plan-{link_first}"))
        .bind(p.home)
        .fetch_one(&pool)
        .await
        .expect("a plan");
        let first = edge(&pool, (plan, "workflow"), (claim, "claim"), "executes").await;
        let mut link = session(&pool, p.agent).await;
        let mut share = session(&pool, p.agent).await;
        let (pid_l, pid_s) = (backend(&mut link).await, backend(&mut share).await);
        let act = Act::Link((plan, "workflow"), (claim, "claim"));
        let team = p.team;
        if link_first {
            link.execute("BEGIN").await.expect("begin");
            run(&mut link, &act).await.expect("the link");
            let task = tokio::spawn(async move {
                let said = share_plan(&mut share, plan, claim, team).await;
                share.execute("COMMIT").await.expect("commit the share");
                said
            });
            assert!(blocked(&pool, &task, pid_s, pid_l).await, "the share waits");
            tokio::time::sleep(Duration::from_millis(300)).await;
            link.execute("COMMIT").await.expect("commit the link");
            assert_eq!(task.await.expect("join"), "shared");
        } else {
            assert_eq!(share_plan(&mut share, plan, claim, team).await, "shared");
            let task = tokio::spawn(async move { words(run(&mut link, &act).await) });
            assert!(blocked(&pool, &task, pid_l, pid_s).await, "the link waits");
            share.execute("COMMIT").await.expect("commit the share");
            task.await.expect("join").expect("the link goes through");
        }
        let (is, meet) = edge_and_meet(&pool, first).await;
        assert_eq!(is, meet, "link first: {link_first}");
    }
}

/// 524's functions, without the lock of the rows before them, look for a row a link
/// holds for a moment more than once; one that stays held is still a refusal.
#[sqlx::test(migrations = "../../migrations")]
async fn a_share_of_plan_rows_waits_a_moment_for_a_link(pool: PgPool) {
    let p = person(&pool, "545-rows").await;
    for (held, want) in [(400, "shared"), (3000, "VIS04")] {
        let claim = an_end(&pool, &p, "home").await;
        let plan: Uuid = sqlx::query_scalar(
            "INSERT INTO workflows (id, canonical_name, goal, generation, metadata, \
                                    owner_group_id, visibility) \
             VALUES (gen_random_uuid(), $1, 'a plan', 0, '{}', $2, 'group') RETURNING id",
        )
        .bind(format!("545-rows-{held}"))
        .bind(p.home)
        .fetch_one(&pool)
        .await
        .expect("a plan");
        edge(&pool, (plan, "workflow"), (claim, "claim"), "executes").await;
        alone(&pool, p.agent, Act::Share(vec![claim], p.team, false)).await;
        // Open before the row is held: the time it takes is not part of the hold.
        let mut share = session(&pool, p.agent).await;
        let mut link = pool.begin().await.expect("begin");
        sqlx::query("SELECT 1 FROM workflows WHERE id = $1 FOR KEY SHARE")
            .bind(plan)
            .execute(&mut *link)
            .await
            .expect("what a link holds");
        let holder = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(held)).await;
            link.commit().await.expect("commit");
        });
        let from = std::time::Instant::now();
        let out = sqlx::query_scalar::<_, String>(
            "SELECT outcome FROM public.epigraph_share_workflow_rows($1, $2, 'test')",
        )
        .bind(vec![plan])
        .bind(p.team)
        .fetch_all(&mut share)
        .await;
        let took = from.elapsed();
        let said = match out {
            Ok(rows) => rows.join(","),
            Err(e) => e.to_string(),
        };
        assert!(said.contains(want), "held {held} ms: {said}");
        assert!(
            took > Duration::from_millis(200),
            "held {held} ms: the row was free after {took:?}"
        );
        assert!(
            took < Duration::from_millis(2500),
            "held {held} ms: {took:?}"
        );
        holder.await.expect("join");
    }
}

/// The lock of an act's plans: a row the session reads is locked although it may not
/// write it; one it does not read is passed over, and a held one not waited for.
#[sqlx::test(migrations = "../../migrations")]
async fn an_act_locks_the_plans_it_reads_and_no_other(pool: PgPool) {
    let p = person(&pool, "545-reads").await;
    let q = person(&pool, "545-reads-q").await;
    let mut plans = Vec::new();
    for visibility in ["public", "group"] {
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO workflows (id, canonical_name, goal, generation, metadata, \
                                    owner_group_id, visibility) \
             VALUES (gen_random_uuid(), '545-' || $2, 'a plan', 0, '{}', $1, $2) RETURNING id",
        )
        .bind(p.team)
        .bind(visibility)
        .fetch_one(&pool)
        .await
        .expect("a plan");
        plans.push(id);
    }
    let mut conn = session(&pool, q.agent).await;
    let mut hold = pool.begin().await.expect("begin");
    sqlx::query("SELECT 1 FROM workflows WHERE id = $1 FOR UPDATE")
        .bind(plans[1])
        .execute(&mut *hold)
        .await
        .expect("a change of the hidden plan");
    conn.execute("BEGIN").await.expect("begin");
    let from = std::time::Instant::now();
    WorkflowRepository::lock_lineages_for_audience_change(&mut conn, &plans)
        .await
        .expect("the hidden plan is not waited for");
    sqlx::query("SELECT public.epigraph_lock_workflows_for_audience_change($1)")
        .bind(&plans)
        .execute(&mut conn)
        .await
        .expect("nor when its id is known");
    assert!(from.elapsed() < Duration::from_secs(1));
    let free: Option<i32> =
        sqlx::query_scalar("SELECT 1 FROM workflows WHERE id = $1 FOR KEY SHARE SKIP LOCKED")
            .bind(plans[0])
            .fetch_optional(&pool)
            .await
            .expect("probe");
    assert_eq!(free, None, "the public plan is locked against links");
}

/// Marks of claims that are linked with each other, at once: each takes the claims in
/// one id order, the retired one included, and none is ended by a deadlock. Mutation:
/// lock the retired claim before the others, in the act or in the repair.
#[sqlx::test(migrations = "../../migrations")]
async fn marks_of_linked_claims_at_once_do_not_deadlock(pool: PgPool) {
    const N: usize = 8;
    let p = person(&pool, "544-marks").await;
    let mut wrong = Vec::new();
    for round in 0..8 {
        // The mark and its repair in one transaction, or the repair later in its own.
        let what = if round % 2 == 0 { "mark" } else { "repair" };
        let (mut from, mut onto) = (Vec::new(), Vec::new());
        for _ in 0..N {
            from.push(an_end(&pool, &p, "public").await);
            onto.push(an_end(&pool, &p, "public").await);
        }
        for i in 0..N {
            for j in 0..N {
                if i != j {
                    edge(&pool, (from[i], "claim"), (from[j], "claim"), "supports").await;
                }
            }
        }
        if what == "repair" {
            for (from, onto) in from.iter().zip(&onto) {
                move_links(&pool, "act", *from, *onto, &DedupRevert::default())
                    .await
                    .expect("the act");
            }
        }
        let start = std::sync::Arc::new(tokio::sync::Barrier::new(N));
        let mut tasks = Vec::new();
        for (from, onto) in from.into_iter().zip(onto) {
            let (pool, start) = (pool.clone(), start.clone());
            tasks.push(tokio::spawn(async move {
                start.wait().await;
                move_links(&pool, what, from, onto, &DedupRevert::default())
                    .await
                    .map_err(|e| format!("{what}: {e}"))
            }));
        }
        for t in tasks {
            if let Err(e) = t.await.expect("join") {
                wrong.push(e);
            }
        }
    }
    assert_eq!(wrong, Vec::<String>::new());
}

/// A link brought to the canonical while an un-mark waits for its locks: the un-mark
/// takes the claim at its far end in its place in the id order, not after the
/// duplicate, so a session that holds that claim and then asks for the duplicate does
/// not end one of the two. Mutation: one round of the locks.
#[sqlx::test(migrations = "../../migrations")]
async fn an_un_mark_that_waited_locks_the_claims_of_the_new_links_in_order(pool: PgPool) {
    let p = person(&pool, "544-grown").await;
    let mut ids = Vec::new();
    for _ in 0..4 {
        ids.push(an_end(&pool, &p, "public").await);
    }
    ids.sort_unstable();
    let [far, onto, dup, other] = ids[..] else {
        unreachable!()
    };
    let none = DedupRevert::default();
    let record = move_links(&pool, "mark", dup, onto, &none)
        .await
        .expect("the mark");
    edge(&pool, (other, "claim"), (far, "claim"), "supports").await;

    // Holds up the un-mark, which wants the duplicate's row whole, and no mark.
    let mut first = pool.acquire().await.expect("acquire").detach();
    first.execute("BEGIN").await.expect("begin");
    lock(&mut first, dup, "SHARE").await.expect("the duplicate");
    let pid = backend(&mut first).await;
    let un_mark = {
        let pool = pool.clone();
        tokio::spawn(async move { move_links(&pool, "unmark", dup, onto, &record).await })
    };
    while !someone_waits_for(&pool, pid).await {
        assert!(!un_mark.is_finished(), "PREMISE: the un-mark waits");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    move_links(&pool, "mark", other, onto, &none)
        .await
        .expect("the mark that brings the link");

    let mut second = pool.acquire().await.expect("acquire").detach();
    second.execute("BEGIN").await.expect("begin");
    lock(&mut second, far, "UPDATE").await.expect("the far end");
    first.execute("COMMIT").await.expect("commit");
    let pid = backend(&mut second).await;
    while !someone_waits_for(&pool, pid).await {
        assert!(
            !un_mark.is_finished(),
            "PREMISE: the un-mark wants the far end"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let asked = lock(&mut second, dup, "KEY SHARE").await;
    let ended = second.execute("COMMIT").await;
    let un_marked = un_mark.await.expect("join");
    asked.expect("the duplicate, asked for second");
    ended.expect("commit");
    un_marked.expect("the un-mark");
}

/// Locks one claim's row in the given mode.
async fn lock(conn: &mut PgConnection, claim: Uuid, mode: &str) -> Result<(), sqlx::Error> {
    sqlx::query(&format!("SELECT 1 FROM claims WHERE id = $1 FOR {mode}"))
        .bind(claim)
        .execute(conn)
        .await
        .map(|_| ())
}

/// Un-marks of one canonical at once, with and without links, and marks onto it beside
/// them: the canonical's links name every other duplicate of it, so each needs the
/// others' rows, and takes them in one id order with its own. None is ended by a
/// deadlock, and every duplicate is current again with its link back. Mutation: lock
/// the duplicate's row before the claims of the links.
#[sqlx::test(migrations = "../../migrations")]
async fn un_marks_of_one_canonical_at_once_do_not_deadlock(pool: PgPool) {
    const N: usize = 4;
    let p = person(&pool, "544-unmarks").await;
    let mut wrong = Vec::new();
    for round in 0..12 {
        let (linked, beside) = (round % 2 == 0, round % 3 == 0);
        let onto = an_end(&pool, &p, "public").await;
        let mut marked = Vec::new();
        for _ in 0..N {
            let dup = an_end(&pool, &p, "public").await;
            if linked {
                let far = an_end(&pool, &p, "public").await;
                edge(&pool, (dup, "claim"), (far, "claim"), "supports").await;
            }
            let record = move_links(&pool, "mark", dup, onto, &DedupRevert::default())
                .await
                .expect("the mark");
            marked.push((dup, record));
        }
        let mut acts: Vec<(&str, Uuid, DedupRevert)> = marked
            .iter()
            .map(|(dup, record)| ("unmark", *dup, record.clone()))
            .collect();
        if beside {
            // Each linked to a claim that is being un-marked.
            for (to, _) in marked.iter().take(2) {
                let dup = an_end(&pool, &p, "public").await;
                edge(&pool, (dup, "claim"), (*to, "claim"), "supports").await;
                edge(&pool, (dup, "claim"), (onto, "claim"), "refines").await;
                acts.push(("mark", dup, DedupRevert::default()));
            }
        }
        let start = std::sync::Arc::new(tokio::sync::Barrier::new(acts.len()));
        let mut tasks = Vec::new();
        for (what, dup, record) in acts {
            let (pool, start) = (pool.clone(), start.clone());
            tasks.push(tokio::spawn(async move {
                start.wait().await;
                move_links(&pool, what, dup, onto, &record)
                    .await
                    .map_err(|e| format!("round {round} {what}: {e}"))
            }));
        }
        for t in tasks {
            if let Err(e) = t.await.expect("join") {
                wrong.push(e);
            }
        }
        let back: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM claims c \
              WHERE c.id = ANY($1) AND c.is_current AND c.supersedes IS NULL \
                AND (NOT $2 OR EXISTS (SELECT 1 FROM edges e \
                      WHERE e.source_id = c.id AND e.relationship = 'supports' \
                        AND e.valid_to IS NULL))",
        )
        .bind(marked.iter().map(|(dup, _)| *dup).collect::<Vec<_>>())
        .bind(linked)
        .fetch_one(&pool)
        .await
        .expect("the restored claims");
        if back != N as i64 {
            wrong.push(format!("round {round}: {back} of {N} restored"));
        }
    }
    assert_eq!(wrong, Vec::<String>::new());
}

// ===========================================================================
// 6. What lands while a take-back waits
// ===========================================================================

/// Somebody who does not read the claim once it is taken back; with `team`, a writer
/// of it.
async fn outsider(pool: &PgPool, label: &str, team: Option<Uuid>) -> Person {
    let q = person(pool, label).await;
    if let Some(team) = team {
        member(pool, team, q.agent, "writer").await;
    }
    q
}

/// The two take-backs, by the name and start of [`ACTS`].
fn take_backs() -> impl Iterator<Item = (&'static str, &'static str)> {
    ACTS.into_iter()
        .filter(|(name, _)| name.starts_with("take"))
}

/// A link to `claim` signed by `signer`, as SQL for its own session.
fn signed_link(id: Uuid, from: Uuid, claim: Uuid, signer: Uuid) -> Act {
    Act::Sql(
        format!(
            "INSERT INTO edges (id, source_id, source_type, target_id, target_type, \
                                relationship, signature, signer_id) \
             VALUES ('{id}', '{from}', 'claim', '{claim}', 'claim', 'supports', \
                     decode(repeat('ab', 64), 'hex'), '{signer}')"
        )
        .leak(),
    )
}

/// The links among `ids` that `agent` reads.
async fn reads_links(pool: &PgPool, agent: Uuid, ids: &[Uuid]) -> i64 {
    let mut conn = session(pool, agent).await;
    sqlx::query_scalar("SELECT count(*) FROM edges WHERE id = ANY ($1)")
        .bind(ids)
        .fetch_one(&mut conn)
        .await
        .expect("links")
}

/// The act for real, or as the dry run does it: rehearsed, then rolled back.
async fn take_back(
    conn: &mut PgConnection,
    act: &Act,
    dry: bool,
) -> Result<Vec<String>, sqlx::Error> {
    conn.execute("BEGIN").await?;
    if dry {
        conn.execute("SET LOCAL epigraph.narrowing_rehearsal = 'on'")
            .await?;
    }
    let out = run(&mut *conn, act).await;
    conn.execute(if dry || out.is_err() {
        "ROLLBACK"
    } else {
        "COMMIT"
    })
    .await?;
    out
}

/// A signed link that is open when a take-back starts and lands while it waits does
/// not refuse it: the claim moves and the link moves with it, so a stranger reads
/// neither. The dry run says the same. The link is there for the next request, which
/// is refused. Waited for in one turn of the lock and over several. Mutation: read the
/// links after the locks.
#[sqlx::test(migrations = "../../migrations")]
async fn a_signed_link_that_lands_during_the_wait_does_not_refuse_a_take_back(pool: PgPool) {
    let p = person(&pool, "545-late").await;
    let stranger = person(&pool, "545-late-stranger").await;
    let mut wrong = Vec::new();
    for (name, at) in take_backs() {
        let label = format!("545-late {at}");
        let q = outsider(&pool, &label, (at == "shared").then_some(p.team)).await;
        for signed in [true, false] {
            for hold in [0, 1000] {
                for dry in [false, true] {
                    let what = format!("{name}, signed {signed}, held {hold} ms, dry {dry}");
                    let moved = an_end(&pool, &p, at).await;
                    let from = an_end(&pool, &q, "public").await;
                    let id = Uuid::new_v4();
                    let act = act_on(name, moved, p.team);
                    let mut writer = session(&pool, q.agent).await;
                    let mut actor = session(&pool, p.agent).await;
                    let pids = (backend(&mut actor).await, backend(&mut writer).await);
                    writer.execute("BEGIN").await.expect("begin");
                    if signed {
                        run(&mut writer, &signed_link(id, from, moved, q.agent)).await
                    } else {
                        let sql = format!(
                            "INSERT INTO edges (id, source_id, source_type, target_id, \
                                                target_type, relationship) \
                             VALUES ('{id}', '{from}', 'claim', '{moved}', 'claim', 'supports')"
                        );
                        run(&mut writer, &Act::Sql(sql.leak())).await
                    }
                    .unwrap_or_else(|e| panic!("{what}: the link: {e}"));
                    let task = {
                        let act = act.clone();
                        tokio::spawn(async move {
                            let out = take_back(&mut actor, &act, dry).await;
                            (actor, out)
                        })
                    };
                    let waited = blocked(&pool, &task, pids.0, pids.1).await;
                    tokio::time::sleep(Duration::from_millis(hold)).await;
                    writer.execute("COMMIT").await.expect("commit");
                    let (mut actor, out) = task.await.expect("the take-back");
                    let said = out.unwrap_or_else(|e| panic!("{what}: {e}"));
                    let (is, meet) = edge_and_meet(&pool, id).await;
                    let reads = reads_links(&pool, stranger.agent, &[id]).await;
                    let want = i64::from(dry && at == "public");
                    println!("545 {what}: waited {waited}, {said:?}, a stranger reads {reads}");
                    if !waited || said != ["narrowed"] || (!dry && is != meet) || reads != want {
                        wrong.push(what.clone());
                    }
                    if dry {
                        let next = take_back(&mut actor, &act, false).await.expect("the next");
                        let want = if signed {
                            "refused_built_on"
                        } else {
                            "narrowed"
                        };
                        if next != [want] {
                            wrong.push(format!("{what}: the next request {next:?}"));
                        }
                    }
                }
            }
        }
    }
    assert_eq!(wrong, Vec::<String>::new());
}

/// What still refuses: a signed link that was there when the request came, for the act
/// and its dry run, whichever end the claim is; and evidence, a challenge or a belief
/// entry, there before or landed during the wait. Mutation: leave these out of the rule
/// for what lands late, or the links from the claim out of what is read; or lock only
/// the caller's own claims.
#[sqlx::test(migrations = "../../migrations")]
async fn what_was_built_on_before_or_is_no_link_still_refuses_a_take_back(pool: PgPool) {
    let p = person(&pool, "545-built").await;
    let author = outsider(&pool, "545-built-author", Some(p.team)).await;
    let frame = fixture::seed_frame(&pool, "545-built").await;
    let mut wrong = Vec::new();
    for (name, at) in take_backs() {
        let label = format!("545-built {at}");
        let q = outsider(&pool, &label, (at == "shared").then_some(p.team)).await;
        for (kind, late, theirs) in [
            ("signed link", false, false),
            ("signed link from the claim", false, false),
            ("evidence", true, false),
            ("evidence", false, false),
            ("challenge", true, false),
            ("challenge", false, false),
            ("belief entry", true, false),
            ("belief entry", false, false),
            // A claim the caller published and somebody else wrote.
            ("evidence", true, true),
            ("challenge", true, true),
        ] {
            // One shares only one's own claims.
            if theirs && at == "shared" {
                continue;
            }
            // Evidence from a writer of the team is the team's (114).
            if kind == "evidence" && at == "shared" {
                continue;
            }
            let what = format!("{name}, {kind}, late {late}, a teammate's {theirs}");
            let moved = if theirs {
                published_for(&pool, &p, author.agent).await
            } else {
                an_end(&pool, &p, at).await
            };
            let by = q.agent;
            let built = match kind {
                "signed link" => {
                    let from = an_end(&pool, &q, "public").await;
                    signed_link(Uuid::new_v4(), from, moved, by)
                }
                "signed link from the claim" => {
                    let to = an_end(&pool, &q, "public").await;
                    signed_link(Uuid::new_v4(), moved, to, by)
                }
                "evidence" => Act::Sql(
                    format!(
                        "INSERT INTO evidence (claim_id, evidence_type, content_hash) \
                         VALUES ('{moved}', 'document', sha256('{moved}'::bytea))"
                    )
                    .leak(),
                ),
                "challenge" => Act::Sql(
                    format!(
                        "INSERT INTO challenges (claim_id, challenger_id, challenge_type, \
                                                 explanation) \
                         VALUES ('{moved}', '{by}', 'factual_error', 'no')"
                    )
                    .leak(),
                ),
                _ => Act::Sql(
                    format!(
                        "INSERT INTO mass_functions (claim_id, frame_id, source_agent_id, masses) \
                         VALUES ('{moved}', '{frame}', '{by}', '{{\"0\": 0.8, \"0,1\": 0.2}}')"
                    )
                    .leak(),
                ),
            };
            let act = act_on(name, moved, p.team);
            let mut writer = session(&pool, by).await;
            let mut actor = session(&pool, p.agent).await;
            let pids = (backend(&mut actor).await, backend(&mut writer).await);
            writer.execute("BEGIN").await.expect("begin");
            if kind == "signed link from the claim" {
                // As a teammate's link is, signed by the server's own agent.
                run(&mut pool.acquire().await.expect("acquire"), &built).await
            } else {
                run(&mut writer, &built).await
            }
            .unwrap_or_else(|e| panic!("{what}: {e}"));
            let said = if late {
                let task = {
                    let act = act.clone();
                    tokio::spawn(async move { take_back(&mut actor, &act, false).await })
                };
                let waited = blocked(&pool, &task, pids.0, pids.1).await;
                writer.execute("COMMIT").await.expect("commit");
                assert!(waited, "{what}: it did not wait");
                task.await.expect("the take-back").expect("an answer")
            } else {
                writer.execute("COMMIT").await.expect("commit");
                let dry = take_back(&mut actor, &act, true).await.expect("dry run");
                let real = take_back(&mut actor, &act, false).await.expect("an answer");
                assert_eq!(dry, real, "{what}");
                real
            };
            println!("545 {what}: {said:?}");
            if said != ["refused_built_on"] {
                wrong.push(format!("{what}: {said:?}"));
            }
        }
    }
    assert_eq!(wrong, Vec::<String>::new());
}

/// What is no building on it: a signed link older than the act that is taken back, one
/// signed by somebody who reads the claim afterwards too, and one without a signer. And
/// the links are read for a caller who reads the claim, not for anybody else. Mutation:
/// leave out the date, the signer's reading or the caller's.
#[sqlx::test(migrations = "../../migrations")]
async fn an_older_link_or_a_readers_own_does_not_refuse_a_take_back(pool: PgPool) {
    let p = person(&pool, "545-older").await;
    let stranger = person(&pool, "545-older-stranger").await;
    for (name, at) in take_backs() {
        for (what, signer, age) in [
            ("older", Some(stranger.agent), "1 day"),
            ("a reader's", Some(p.agent), "0"),
            ("unsigned", None, "0"),
        ] {
            let moved = an_end(&pool, &p, at).await;
            let from = an_end(&pool, &stranger, "public").await;
            let signature = signer.map(|_| vec![0xab_u8; 64]);
            sqlx::query(
                "INSERT INTO edges (source_id, source_type, target_id, target_type, \
                                    relationship, signature, signer_id, created_at) \
                 VALUES ($1, 'claim', $2, 'claim', 'supports', $3, $4, \
                         clock_timestamp() - $5::interval)",
            )
            .bind(from)
            .bind(moved)
            .bind(signature)
            .bind(signer)
            .bind(age)
            .execute(&pool)
            .await
            .expect("the link");
            let said = alone(&pool, p.agent, act_on(name, moved, p.team)).await;
            assert_eq!(said, ["narrowed"], "{name}, {what}");
        }
    }

    let hidden = an_end(&pool, &p, "home").await;
    let from = an_end(&pool, &p, "public").await;
    let id = Uuid::new_v4();
    alone(&pool, p.agent, signed_link(id, from, hidden, p.agent)).await;
    for (who, sees) in [(p.agent, 1), (stranger.agent, 0)] {
        let mut conn = session(&pool, who).await;
        let links: Vec<Uuid> = sqlx::query_scalar(
            "SELECT unnest(public.epigraph_links_before_take_back($1, ARRAY[]::uuid[]))",
        )
        .bind([hidden].as_slice())
        .fetch_all(&mut conn)
        .await
        .expect("the links");
        assert_eq!(links.len(), sees, "who reads the claim: {}", who == p.agent);
    }
}

/// One request that asks again after `VIS04` judges by the links it found first: one
/// that lands between its two tries does not refuse the second, one that was there does.
/// Mutation: read the links again on each try.
#[sqlx::test(migrations = "../../migrations")]
async fn a_request_that_tries_again_keeps_the_links_it_found_first(pool: PgPool) {
    let p = person(&pool, "545-again").await;
    for (name, at) in take_backs() {
        let label = format!("545-again {at}");
        let q = outsider(&pool, &label, (at == "shared").then_some(p.team)).await;
        for early in [false, true] {
            let moved = an_end(&pool, &p, at).await;
            let from = an_end(&pool, &q, "public").await;
            let other = an_end(&pool, &q, "public").await;
            if early {
                alone(
                    &pool,
                    q.agent,
                    signed_link(Uuid::new_v4(), other, moved, q.agent),
                )
                .await;
            }
            let mut writer = session(&pool, q.agent).await;
            writer.execute("BEGIN").await.expect("begin");
            run(
                &mut writer,
                &signed_link(Uuid::new_v4(), from, moved, q.agent),
            )
            .await
            .expect("the link");
            let mut actor = session(&pool, p.agent).await;
            actor
                .execute("SET lock_timeout = '600ms'")
                .await
                .expect("set");
            actor.execute("BEGIN").await.expect("begin");
            ClaimRepository::note_links_before_take_back_conn(&mut actor, &[moved], &[])
                .await
                .expect("the links");
            actor.execute("SAVEPOINT try").await.expect("savepoint");
            let act = act_on(name, moved, p.team);
            let e = run(&mut actor, &act).await.expect_err("the writer is open");
            assert_eq!(code(&e), "40001 VIS04", "{name}");
            actor
                .execute("ROLLBACK TO SAVEPOINT try")
                .await
                .expect("rollback");
            writer.execute("COMMIT").await.expect("commit");
            let said = run(&mut actor, &act).await.expect("the second try");
            let want = if early {
                "refused_built_on"
            } else {
                "narrowed"
            };
            assert_eq!(said, [want], "{name}, one was there first: {early}");
            actor.execute("COMMIT").await.expect("commit");
        }
    }
}

// ===========================================================================
// 7. The migrations and their undo
// ===========================================================================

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

fn script(name: &str) -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../docs/runbooks")
            .join(name),
    )
    .unwrap_or_else(|e| panic!("{name}: {e}"))
}

async fn undo(pool: &PgPool, name: &str) -> Result<(), String> {
    let mut conn = pool.acquire().await.expect("acquire").detach();
    sqlx::raw_sql(&script(name))
        .execute(&mut conn)
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// Each undo, run twice, gives back the schema below its migration; 544's refuses
/// while 545 stands.
#[sqlx::test(migrations = false)]
async fn both_migrations_are_undone(pool: PgPool) {
    migrate(&pool, 543).await.expect("migrate below 544");
    let below_544 = schema(&pool).await;
    migrate(&pool, 544).await.expect("544");
    let below_545 = schema(&pool).await;
    migrate(&pool, 545).await.expect("545");
    let e = undo(&pool, "544-undo.sql").await.expect_err("545 stands");
    assert!(e.contains("run 545-undo.sql first"), "{e}");
    for (name, want) in [("545-undo.sql", &below_545), ("544-undo.sql", &below_544)] {
        for pass in 1..=2 {
            undo(&pool, name)
                .await
                .unwrap_or_else(|e| panic!("{name} pass {pass}: {e}"));
            assert_eq!(&schema(&pool).await, want, "{name} pass {pass}");
        }
    }
}

/// Over a body neither knows, both migrations and both undo scripts change nothing.
#[sqlx::test(migrations = false)]
async fn both_migrations_refuse_over_another_body(pool: PgPool) {
    migrate(&pool, 543).await.expect("migrate below 544");
    for (version, name, signature) in [
        (544, "544-undo.sql", "public.epigraph_edges_tenancy()"),
        (
            544,
            "544-undo.sql",
            "public.epigraph_workflow_lock_readable(uuid)",
        ),
        (
            544,
            "544-undo.sql",
            "public.epigraph_workflow_record_outcome(uuid, boolean, double precision)",
        ),
        (
            545,
            "545-undo.sql",
            "public.epigraph_share_workflow_rows(uuid[], uuid, text)",
        ),
        (
            545,
            "545-undo.sql",
            "public.epigraph_return_workflow_rows(uuid[], text)",
        ),
        (
            545,
            "545-undo.sql",
            "public.epigraph_publicize_claims(uuid[], text)",
        ),
        (
            545,
            "545-undo.sql",
            "public.epigraph_narrow_claims(uuid[], text, text)",
        ),
        (
            545,
            "545-undo.sql",
            "public.epigraph_lock_claims_for_share(uuid[], uuid, boolean, uuid[])",
        ),
    ] {
        migrate(&pool, version - 1).await.expect("migrate below it");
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
        let e = migrate(&pool, version).await.expect_err("it refuses");
        assert!(format!("{e:?}").contains("Nothing was changed"), "{e:?}");
        let e = undo(&pool, name).await.expect_err("the undo refuses");
        assert!(e.contains("nothing was changed"), "{e}");
        assert_eq!(schema(&pool).await, before, "{signature}");
        pool.execute(original.as_str()).await.expect("put it back");
    }
    migrate(&pool, 545).await.expect("and then it applies");
}
