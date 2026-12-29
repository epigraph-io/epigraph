//! Migration 484: an attach by an operated agent, on a claim of a team its
//! operator writes, takes the claim row lock that a narrowing, a publicize and
//! a share take, and is decided on the locked claim.
//!
//! What these pin, with two sessions on the application role, for evidence, a
//! BBA, a frame assignment, a reasoning trace and a challenge:
//! * an attach and a narrowing, a publicize or a share of its claim, begun at
//!   once, end in both orders exactly as the same two acts one after the other;
//! * run at once and repeatedly they end without a deadlock, with every row on
//!   its claim's tenancy;
//! * an attach that no policy admits on a private claim is refused, and is not
//!   stored as the writer's own row instead;
//! * a maintenance session's attach takes no claim lock;
//! * what the lock function answers for, the precondition and the undo.

#[path = "support/migration_lock.rs"]
mod migration_lock;
use migration_lock::release_migration_lock;

#[path = "viewer_fixture.rs"]
mod fixture;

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

/// An agent operated by `p`: its live link, and with `in_home` the writer row in
/// `p`'s home group that a link normally comes with. No row in the team.
async fn operated(pool: &PgPool, p: &Person, in_home: bool, label: &str) -> Uuid {
    let (agent, _) = fixture::seed_agent_with_group(pool, label).await;
    exec(
        pool,
        "INSERT INTO operator_links (agent_id, operator_id, operator_group_id) \
         VALUES ($1, $2, $3)",
        &[agent, p.agent, p.home],
    )
    .await;
    if in_home {
        member(pool, p.home, agent, "writer").await;
    }
    agent
}

async fn frame(pool: &PgPool) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses) VALUES ($1, ARRAY['h0','h1']::text[]) RETURNING id",
    )
    .bind(format!("484-{}", Uuid::new_v4()))
    .fetch_one(pool)
    .await
    .expect("seed frame")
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

const TABLES: [&str; 5] = [
    "evidence",
    "mass_functions",
    "claim_frames",
    "reasoning_traces",
    "challenges",
];

/// One act of one session.
#[derive(Clone, Debug)]
enum Act {
    Narrow(Vec<Uuid>, &'static str),
    Publicize(Vec<Uuid>),
    Share(Vec<Uuid>, Uuid),
    /// Table, claim, source agent and frame.
    Attach(&'static str, Uuid, Uuid, Uuid),
}

/// Runs `act`; the outcome words of a verb, else nothing.
async fn run(conn: &mut PgConnection, act: &Act) -> Result<Vec<String>, sqlx::Error> {
    let q = match act {
        Act::Narrow(ids, to) => {
            sqlx::query_scalar("SELECT outcome FROM public.epigraph_narrow_claims($1, $2, 'test')")
                .bind(ids)
                .bind(*to)
        }
        Act::Publicize(ids) => {
            sqlx::query_scalar("SELECT outcome FROM public.epigraph_publicize_claims($1, 'test')")
                .bind(ids)
        }
        Act::Share(ids, team) => sqlx::query_scalar(
            "SELECT outcome FROM public.epigraph_share_claims_with_team($1, $2, 'test', false)",
        )
        .bind(ids)
        .bind(*team),
        Act::Attach(table, claim, agent, frame) => {
            let id = Uuid::new_v4();
            return match *table {
                "evidence" => sqlx::query(
                    "INSERT INTO evidence (id, claim_id, evidence_type, content_hash) \
                     VALUES ($1, $2, 'document', $3)",
                )
                .bind(id)
                .bind(*claim)
                .bind(id.as_bytes().repeat(2)),
                "mass_functions" => sqlx::query(
                    "INSERT INTO mass_functions (id, claim_id, frame_id, source_agent_id, masses) \
                     VALUES ($1, $2, $3, $4, '{\"0\": 0.7, \"0,1\": 0.3}'::jsonb)",
                )
                .bind(id)
                .bind(*claim)
                .bind(*frame)
                .bind(*agent),
                "claim_frames" => sqlx::query(
                    "INSERT INTO claim_frames (claim_id, frame_id, hypothesis_index) \
                     VALUES ($1, $2, 0) \
                     ON CONFLICT (claim_id, frame_id) DO UPDATE SET hypothesis_index = 0",
                )
                .bind(*claim)
                .bind(*frame),
                "reasoning_traces" => sqlx::query(
                    "INSERT INTO reasoning_traces (id, claim_id, reasoning_type, explanation) \
                     VALUES ($1, $2, 'deductive', 'because')",
                )
                .bind(id)
                .bind(*claim),
                "challenges" => sqlx::query(
                    "INSERT INTO challenges (id, claim_id, challenger_id, challenge_type, \
                                             explanation) \
                     VALUES ($1, $2, $3, 'factual_error', 'not so')",
                )
                .bind(id)
                .bind(*claim)
                .bind(*agent),
                other => panic!("no attach for {other}"),
            }
            .execute(conn)
            .await
            .map(|_| Vec::new());
        }
    };
    q.fetch_all(conn).await
}

/// What an act answered: its words, or the SQLSTATE it was refused with.
fn answer(r: Result<Vec<String>, sqlx::Error>) -> String {
    match r {
        Ok(words) if words.is_empty() => "stored".into(),
        Ok(words) => words.join(","),
        Err(e) => {
            let code = e.as_database_error().and_then(|d| d.code());
            format!("refused {}", code.unwrap_or_else(|| panic!("{e}")))
        }
    }
}

/// `act` in its own transaction.
async fn alone(pool: &PgPool, agent: Uuid, act: &Act) -> String {
    let mut conn = session(pool, agent).await;
    answer(run(&mut conn, act).await)
}

async fn backend(conn: &mut PgConnection) -> i32 {
    sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(conn)
        .await
        .expect("pid")
}

/// `first` runs in an open transaction; `second` starts in another session and
/// is given until it is blocked by the first, or sleeps between two looks at a claim
/// (an act, migration 545), or is done; then the first ends.
/// Their two answers, and whether the second was seen waiting.
async fn race(pool: &PgPool, first: &(Uuid, Act), second: &(Uuid, Act)) -> (String, String, bool) {
    let mut a = session(pool, first.0).await;
    let mut b = session(pool, second.0).await;
    let (pid_a, pid_b) = (backend(&mut a).await, backend(&mut b).await);
    a.execute("BEGIN").await.expect("begin the first");
    let said = run(&mut a, &first.1).await;
    let end = if said.is_ok() { "COMMIT" } else { "ROLLBACK" };
    let act = second.1.clone();
    let task = tokio::spawn(async move {
        b.execute("BEGIN").await.expect("begin the second");
        let out = run(&mut b, &act).await;
        b.execute(if out.is_ok() { "COMMIT" } else { "ROLLBACK" })
            .await
            .expect("end the second");
        out
    });
    let mut waited = false;
    while !task.is_finished() && !waited {
        waited = sqlx::query_scalar(
            "SELECT $1 = ANY (pg_blocking_pids($2)) \
                 OR EXISTS (SELECT 1 FROM pg_stat_activity \
                             WHERE pid = $2 AND wait_event = 'PgSleep')",
        )
        .bind(pid_a)
        .bind(pid_b)
        .fetch_one(pool)
        .await
        .expect("blocking pids");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    a.execute(end).await.expect("end the first");
    (
        answer(said),
        answer(task.await.expect("the second session")),
        waited,
    )
}

type Row = (String, Uuid, bool);

/// `(visibility, owner, writer's own)` of every row `table` holds on `claim`.
async fn rows_of(pool: &PgPool, table: &str, claim: Uuid) -> Vec<Row> {
    let own = if table == "claim_frames" {
        "false"
    } else {
        "writer_owned"
    };
    sqlx::query_as(&format!(
        "SELECT visibility::text, owner_group_id, {own} FROM {table} WHERE claim_id = $1"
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

/// How many of `claim`'s rows of `table` a session of `agent` reads.
async fn reads(pool: &PgPool, agent: Uuid, table: &str, claim: Uuid) -> i64 {
    let mut conn = session(pool, agent).await;
    sqlx::query_scalar(&format!("SELECT count(*) FROM {table} WHERE claim_id = $1"))
        .bind(claim)
        .fetch_one(&mut conn)
        .await
        .expect("count")
}

// ===========================================================================
// 1. Both orders
// ===========================================================================

/// What the operator does to the claim while its agent attaches to it.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Verb {
    /// A team's claim is published.
    Publish,
    /// A published claim goes back to its team.
    ToTeam,
    /// A shared claim goes back to its author's home group.
    ToHome,
    /// A claim of the home group is shared with the team.
    Share,
}

/// A claim as `verb` finds it, and the act.
async fn before(pool: &PgPool, p: &Person, verb: Verb, what: &str) -> (Uuid, Act) {
    let group = match verb {
        Verb::Publish | Verb::ToTeam => p.team,
        Verb::ToHome | Verb::Share => p.home,
    };
    let c = fixture::seed_group_claim(pool, p.agent, group, what).await;
    let act = match verb {
        Verb::Publish => Act::Publicize(vec![c]),
        Verb::ToTeam => {
            let said = alone(pool, p.agent, &Act::Publicize(vec![c])).await;
            assert_eq!(said, "publicized", "PREMISE");
            Act::Narrow(vec![c], "group")
        }
        Verb::ToHome => {
            let said = alone(pool, p.agent, &Act::Share(vec![c], p.team)).await;
            assert_eq!(said, "shared", "PREMISE");
            Act::Narrow(vec![c], "private")
        }
        Verb::Share => Act::Share(vec![c], p.team),
    };
    (c, act)
}

/// An agent attaches to a claim while its operator publishes it, narrows it to
/// the team or to the home group, or shares it. In either order the second act
/// waits for the first, and the two answers, the claim, the attached row and
/// what an outsider reads of it are those of the two acts one after the other.
///
/// `in_home` false: the agent writes no group of the operator's at all, so the
/// team grant alone admits it. (Such an agent does not read a claim that is
/// still in the home group, so it has no attach to race with a share.)
#[sqlx::test(migrations = "../../migrations")]
async fn an_operated_attach_and_a_verb_end_as_one_after_the_other(pool: PgPool) {
    let p = person(&pool, "484-order").await;
    let (outsider, _) = fixture::seed_agent_with_group(&pool, "484-outsider").await;
    let frame = frame(&pool).await;
    let mut wrong = Vec::new();
    let mut stored = std::collections::BTreeSet::new();
    for in_home in [false, true] {
        let agent = operated(&pool, &p, in_home, "484-agent").await;
        for verb in [Verb::Publish, Verb::ToTeam, Verb::ToHome, Verb::Share] {
            if verb == Verb::Share && !in_home {
                continue;
            }
            for table in TABLES {
                for verb_first in [true, false] {
                    let what =
                        format!("{table}, {verb:?}, verb first {verb_first}, in home {in_home}");
                    let mut ends = Vec::new();
                    for at_once in [false, true] {
                        let (claim, act) = before(&pool, &p, verb, &what).await;
                        let verb = (p.agent, act);
                        let attach = (agent, Act::Attach(table, claim, agent, frame));
                        let (first, second) = if verb_first {
                            (&verb, &attach)
                        } else {
                            (&attach, &verb)
                        };
                        let (said_1, said_2, waited) = if at_once {
                            race(&pool, first, second).await
                        } else {
                            let one = alone(&pool, first.0, &first.1).await;
                            (one, alone(&pool, second.0, &second.1).await, true)
                        };
                        // Nothing to wait for after an attach that was refused.
                        let waited = waited || said_1.starts_with("refused");
                        let rows = rows_of(&pool, table, claim).await;
                        let outside = reads(&pool, outsider, table, claim).await;
                        let now = tenancy(&pool, claim).await;
                        ends.push((said_1, said_2, waited, now, rows, outside));
                    }
                    println!(
                        "484 {what}: {}",
                        if ends[0] == ends[1] { "same" } else { "NOT" }
                    );
                    if ends[0] != ends[1] {
                        wrong.push(format!("{what}: {ends:#?}"));
                    }
                    if verb == Verb::Publish && !verb_first && ends[0].0 == "stored" {
                        stored.insert(table);
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert_eq!(
        stored.into_iter().collect::<Vec<_>>(),
        ["claim_frames", "evidence", "mass_functions"],
        "PREMISE: 392 admits these three on a team's private claim"
    );
}

/// The verb first, named outcomes: the row an agent attaches to a claim that
/// went back to the team while it waited is the team's, and no outsider reads
/// it; one to a claim that left the team is refused.
#[sqlx::test(migrations = "../../migrations")]
async fn an_operated_attach_that_waited_has_the_claims_new_tenancy(pool: PgPool) {
    let p = person(&pool, "484-named").await;
    let agent = operated(&pool, &p, false, "484-named-agent").await;
    let (outsider, _) = fixture::seed_agent_with_group(&pool, "484-named-out").await;
    let frame = frame(&pool).await;
    for table in ["evidence", "mass_functions", "claim_frames"] {
        for (verb, said, rows) in [
            (
                Verb::ToTeam,
                "stored",
                vec![("group".into(), p.team, false)],
            ),
            (
                Verb::Publish,
                "stored",
                vec![("public".into(), p.team, false)],
            ),
            (Verb::ToHome, "refused 42501", vec![]),
        ] {
            let (claim, act) = before(&pool, &p, verb, table).await;
            let attach = (agent, Act::Attach(table, claim, agent, frame));
            let (_, second, waited) = race(&pool, &(p.agent, act), &attach).await;
            assert!(waited, "{table}, {verb:?}");
            assert_eq!(second, said, "{table}, {verb:?}");
            assert_eq!(
                rows_of(&pool, table, claim).await,
                rows,
                "{table}, {verb:?}"
            );
            if verb != Verb::Publish {
                assert_eq!(reads(&pool, outsider, table, claim).await, 0, "{table}");
            }
        }
    }
}

/// A team's claims are published and narrowed again and again while two
/// operated agents attach to them, one the frame assignment before the BBA, the
/// other evidence before the frame assignment. Nothing deadlocks, and at the
/// end every row is on its claim's tenancy.
#[sqlx::test(migrations = "../../migrations")]
async fn concurrent_acts_neither_deadlock_nor_leave_a_row_behind(pool: PgPool) {
    const ROUNDS: usize = 10;
    let p = person(&pool, "484-many").await;
    let a1 = operated(&pool, &p, false, "484-many-1").await;
    let a2 = operated(&pool, &p, true, "484-many-2").await;
    // A source files one BBA per claim and frame, so each round has its own.
    let mut frames = Vec::new();
    for _ in 0..ROUNDS {
        frames.push(frame(&pool).await);
    }
    let mut claims = Vec::new();
    for n in 0..4 {
        claims.push(fixture::seed_group_claim(&pool, p.agent, p.team, &format!("484 {n}")).await);
    }
    let backwards: Vec<Uuid> = claims.iter().rev().copied().collect();
    let verbs = (0..ROUNDS)
        .flat_map(|_| {
            [
                vec![Act::Publicize(claims.clone())],
                vec![Act::Narrow(backwards.clone(), "group")],
            ]
        })
        .collect();
    let attaches = |agent: Uuid, tables: [&'static str; 2], step: usize| -> Vec<Vec<Act>> {
        (0..ROUNDS * 4)
            .map(|n| {
                let on = |t| Act::Attach(t, claims[(n * step) % 4], agent, frames[n / 4]);
                tables.map(on).to_vec()
            })
            .collect()
    };
    let jobs: Vec<(Uuid, Vec<Vec<Act>>)> = vec![
        (p.agent, verbs),
        (a1, attaches(a1, ["claim_frames", "mass_functions"], 1)),
        (a2, attaches(a2, ["evidence", "claim_frames"], 3)),
    ];
    let start = std::sync::Arc::new(tokio::sync::Barrier::new(jobs.len()));
    let mut running = Vec::new();
    for (agent, txs) in jobs {
        let mut conn = session(&pool, agent).await;
        let start = start.clone();
        running.push(tokio::spawn(async move {
            start.wait().await;
            let mut trouble = Vec::new();
            for tx in txs {
                conn.execute("BEGIN").await.expect("begin");
                let mut ok = true;
                for act in &tx {
                    let said = answer(run(&mut conn, act).await);
                    if said.starts_with("refused") {
                        trouble.push(format!("{act:?}: {said}"));
                        ok = false;
                        break;
                    }
                }
                conn.execute(if ok { "COMMIT" } else { "ROLLBACK" })
                    .await
                    .expect("end");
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
    assert_eq!(trouble, Vec::<String>::new());
    for c in claims {
        assert_eq!(tenancy(&pool, c).await, ("group".into(), p.team));
        for table in ["evidence", "mass_functions", "claim_frames"] {
            let rows = rows_of(&pool, table, c).await;
            assert!(!rows.is_empty(), "PREMISE: {table} rows");
            let all = rows.iter().all(|r| *r == ("group".into(), p.team, false));
            assert!(all, "{table}: {rows:?}");
        }
    }
}

// ===========================================================================
// 2. What is not changed
// ===========================================================================

/// On a private claim of the operator's team an attach no policy of 392 covers
/// is refused: a trace, a challenge, a BBA under another agent's name and, while
/// scopes are armed, a BBA and evidence without the declared scope. None of them
/// is stored as the writer's own public row instead.
#[sqlx::test(migrations = "../../migrations")]
async fn an_attach_no_policy_admits_is_refused_on_a_private_claim(pool: PgPool) {
    let p = person(&pool, "484-refused").await;
    let agent = operated(&pool, &p, true, "484-refused-agent").await;
    let (other, _) = fixture::seed_agent_with_group(&pool, "484-other").await;
    let frame = frame(&pool).await;
    let claim = fixture::seed_group_claim(&pool, p.agent, p.team, "484 private").await;
    let refused = |table, source| Act::Attach(table, claim, source, frame);
    for (act, table) in [
        (refused("reasoning_traces", agent), "reasoning_traces"),
        (refused("challenges", agent), "challenges"),
        (refused("mass_functions", other), "mass_functions"),
    ] {
        assert_eq!(alone(&pool, agent, &act).await, "refused 42501", "{act:?}");
        assert_eq!(rows_of(&pool, table, claim).await, vec![], "{act:?}");
    }
    exec(
        &pool,
        "UPDATE public.agent_scope_arming SET armed = true, changed_at = now(), \
                changed_by = session_user, reason = '484 test'",
        &[],
    )
    .await;
    for table in ["evidence", "mass_functions", "claim_frames"] {
        let act = refused(table, agent);
        assert_eq!(alone(&pool, agent, &act).await, "refused 42501", "armed");
        assert_eq!(rows_of(&pool, table, claim).await, vec![], "armed, {table}");
    }
}

/// A maintenance session attaches without the claim lock: another session takes
/// it while the attach is open. The rows inherit from the claim.
#[sqlx::test(migrations = "../../migrations")]
async fn a_maintenance_attach_takes_no_claim_lock(pool: PgPool) {
    let p = person(&pool, "484-maint").await;
    let frame = frame(&pool).await;
    for table in TABLES {
        let claim = fixture::seed_group_claim(&pool, p.agent, p.team, table).await;
        let act = Act::Attach(table, claim, p.agent, frame);
        let free = "SELECT 1 FROM claims WHERE id = $1 FOR NO KEY UPDATE NOWAIT";

        // PREMISE: a writer's attach does hold it.
        let mut writer = session(&pool, p.agent).await;
        writer.execute("BEGIN").await.expect("begin");
        run(&mut writer, &act).await.expect("the writer's attach");
        let held = sqlx::query(free).bind(claim).execute(&pool).await;
        assert_eq!(answer(held.map(|_| vec![])), "refused 55P03", "{table}");
        writer.execute("ROLLBACK").await.expect("rollback");

        let mut conn = pool.acquire().await.expect("acquire").detach();
        conn.execute("SET SESSION AUTHORIZATION epigraph_maintenance")
            .await
            .expect("the maintenance role");
        conn.execute("BEGIN").await.expect("begin");
        run(&mut conn, &act).await.expect("the maintenance attach");
        sqlx::query(free)
            .bind(claim)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("{table}: the claim is not locked: {e}"));
        conn.execute("COMMIT").await.expect("commit");
        assert_eq!(
            rows_of(&pool, table, claim).await,
            [("group".to_string(), p.team, false)],
            "{table}"
        );
    }
}

/// The lock answers for a public claim, one of a group the session writes and
/// one of a team its operator writes, and for no other.
#[sqlx::test(migrations = "../../migrations")]
async fn the_lock_answers_only_for_what_the_session_or_its_operator_writes(pool: PgPool) {
    let p = person(&pool, "484-fn-p").await;
    let q = person(&pool, "484-fn-q").await;
    let agent = operated(&pool, &p, false, "484-fn-agent").await;
    let retired = operated(&pool, &p, false, "484-fn-retired").await;
    exec(
        &pool,
        "UPDATE operator_links SET retired = true WHERE agent_id = $1",
        &[retired],
    )
    .await;
    // The operator reads q's team and does not write it.
    member(&pool, q.team, p.agent, "reader").await;
    let public = fixture::seed_public_claim(&pool, q.agent, "public").await;
    let teams = fixture::seed_group_claim(&pool, p.agent, p.team, "teams").await;
    let homes = fixture::seed_group_claim(&pool, p.agent, p.home, "homes").await;
    let others = fixture::seed_group_claim(&pool, q.agent, q.team, "others").await;
    for (what, who, claim, rows) in [
        ("public", agent, public, 1),
        ("the operator's team", agent, teams, 1),
        ("the operator's home", agent, homes, 0),
        ("a team the operator only reads", agent, others, 0),
        ("a retired link", retired, teams, 0),
        ("the team's own admin", p.agent, teams, 1),
        ("another person", q.agent, teams, 0),
    ] {
        let mut conn = session(&pool, who).await;
        let n: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM public.epigraph_lock_operator_claim_for_attach($1)",
        )
        .bind(claim)
        .fetch_one(&mut conn)
        .await
        .expect("the attach lock");
        assert_eq!(n, rows, "{what}");
    }
}

/// Once 370's scopes are armed, 392 admits an agent's row under the scope class
/// of its kind. The lock is taken under any of them: an agent declared for one
/// class only waits for a publish that holds its claim, for each kind of row
/// that class admits, and its row has the published claim's tenancy.
#[sqlx::test(migrations = "../../migrations")]
async fn an_armed_agent_of_one_scope_class_waits_as_well(pool: PgPool) {
    let p = person(&pool, "484-scope").await;
    let frame = frame(&pool).await;
    sqlx::query(
        "UPDATE public.agent_scope_arming SET armed = true, changed_at = now(), \
                changed_by = session_user, reason = '484 test'",
    )
    .execute(&pool)
    .await
    .expect("the superuser arms agent scopes");
    for (class, tables) in [
        (
            "evidence_write",
            &["evidence", "mass_functions", "claim_frames"][..],
        ),
        ("edge_write", &["claim_frames"][..]),
    ] {
        let agent = operated(&pool, &p, false, &format!("484-{class}")).await;
        let team = p.team;
        fixture::as_role(&pool, "epigraph_maintenance", |mut conn| async move {
            sqlx::query(
                "SELECT public.epigraph_agent_scope_grant($1, $2, $3, 'test', NULL, NULL, NULL)",
            )
            .bind(agent)
            .bind(team)
            .bind(class)
            .execute(&mut *conn)
            .await
            .expect("grant a scope");
            (conn, ())
        })
        .await;
        for table in tables {
            let what = format!("{table}, {class}");
            let (claim, publish) = before(&pool, &p, Verb::Publish, &what).await;
            let attach = (agent, Act::Attach(table, claim, agent, frame));
            let (first, second, waited) = race(&pool, &(p.agent, publish), &attach).await;
            assert_eq!(first, "publicized", "PREMISE: {what}");
            assert_eq!(second, "stored", "{what}");
            assert!(waited, "{what}: did not wait for the publish");
            assert_eq!(
                rows_of(&pool, table, claim).await,
                [("public".to_string(), p.team, false)],
                "{what}"
            );
        }
    }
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
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/484-undo.sql"),
    )
    .expect("484-undo.sql")
}

/// 484 touches two bodies and adds a function, and nothing else. Its undo, run
/// twice, gives back the schema below it.
#[sqlx::test(migrations = false)]
async fn migration_484_touches_two_bodies_and_is_undone(pool: PgPool) {
    migrate(&pool, 483).await.expect("migrate below 484");
    let before = schema(&pool).await;
    migrate(&pool, 484).await.expect("migrate through 484");
    let after = schema(&pool).await;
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
            "epigraph_lock_operator_claim_for_attach(uuid)",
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
async fn migration_484_and_its_undo_refuse_over_another_body(pool: PgPool) {
    migrate(&pool, 483).await.expect("migrate below 484");
    for signature in [
        "public.epigraph_attach_writer_owner()",
        "public.epigraph_claim_frame_attach_lock()",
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
        let e = migrate(&pool, 484).await.expect_err("484 refuses");
        assert!(
            format!("{e:?}").contains("Nothing was changed"),
            "{signature}: {e:?}"
        );
        let mut conn = pool.acquire().await.expect("acquire").detach();
        let e = sqlx::raw_sql(&undo())
            .execute(&mut conn)
            .await
            .expect_err("the undo refuses");
        assert_eq!(
            e.as_database_error().and_then(|d| d.code()).as_deref(),
            Some("55000"),
            "{signature}: {e}"
        );
        drop(conn);
        assert_eq!(schema(&pool).await, before, "{signature}");
        pool.execute(original.as_str()).await.expect("put it back");
    }
}

/// The undo drops the lock function 484 added only while its body is 484's.
#[sqlx::test(migrations = false)]
async fn the_undo_of_484_refuses_over_another_lock_body(pool: PgPool) {
    migrate(&pool, 484).await.expect("migrate through 484");
    let original: String = sqlx::query_scalar(
        "SELECT pg_get_functiondef( \
             'public.epigraph_lock_operator_claim_for_attach(uuid)'::regprocedure)",
    )
    .fetch_one(&pool)
    .await
    .expect("definition");
    let other = original.replace("AS $function$", "AS $function$-- another body\n");
    assert_ne!(other, original, "PREMISE");
    pool.execute(other.as_str()).await.expect("another body");
    let before = schema(&pool).await;
    let mut conn = pool.acquire().await.expect("acquire").detach();
    let e = sqlx::raw_sql(&undo())
        .execute(&mut conn)
        .await
        .expect_err("the undo refuses");
    let refusal = e.as_database_error().expect("a refusal");
    assert_eq!(refusal.code().as_deref(), Some("55000"), "{e}");
    assert!(
        refusal
            .message()
            .contains("epigraph_lock_operator_claim_for_attach"),
        "{e}"
    );
    drop(conn);
    assert_eq!(schema(&pool).await, before);
    pool.execute(original.as_str()).await.expect("put it back");
    sqlx::raw_sql(&undo())
        .execute(&pool)
        .await
        .expect("over 484's own body it runs");
}
