//! Migration 554: a writer names the group that owns a new evidence row, and
//! `EvidenceRepository::create_for_owner` is the way to do it.
//!
//! What these pin, on the application role with real stamps:
//! * evidence recorded for a team is the team's on anybody's public claim, the
//!   writer's own included, and inherits on a claim of the team;
//! * a row that names nothing, or gives the whole pair, gets the owner it got
//!   before, and so does every other attached table;
//! * the session must be able to add evidence for the group, directly or, for an
//!   operated agent, through its operator (and its declared scope once armed);
//! * every refusal reads the same, whatever is missing or hidden, and writes
//!   nothing; a group is judged without waiting for the claim;
//! * the claim is judged as it is once the attach holds its lock;
//! * the row stays the team's while the claim is public, and is the claim's when
//!   it narrows;
//! * one person's text counts once, named owner or not;
//! * a database without 554, or a maintenance session, never stores the row
//!   under another owner silently;
//! * what the migration touches, its precondition and its undo.

#[path = "support/migration_lock.rs"]
mod migration_lock;
use migration_lock::release_migration_lock;

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_core::{AgentId, ClaimId, Evidence, EvidenceType};
use epigraph_db::visibility::Viewer;
use epigraph_db::{DbError, EvidenceEdge, EvidenceRepository, MassFunctionRepository};
use sqlx::{Connection, Executor, PgConnection, PgPool};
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

/// A `kind = 'team'` group with one writer.
async fn team_of(pool: &PgPool, writer: Uuid) -> Uuid {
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
    fixture::seed_membership(pool, writer, id, "writer").await;
    id
}

/// A claim of `group`, by `author`.
async fn claim_of(pool: &PgPool, author: Uuid, group: Uuid, visibility: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id) \
         VALUES ($1, $2, $3, 0.5, $4, true, $5, $6)",
    )
    .bind(id)
    .bind(format!("claim {id}"))
    .bind(blake3::hash(id.as_bytes()).as_bytes().as_slice())
    .bind(author)
    .bind(visibility)
    .bind(group)
    .execute(pool)
    .await
    .expect("seed claim");
    id
}

/// One application-role session of `agent`, off the pool, stamped as
/// `ScopedPool` does.
async fn session(pool: &PgPool, agent: Uuid) -> PgConnection {
    let v = Viewer::resolve(pool, agent).await.expect("resolve viewer");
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

/// Inserts evidence on `claim` in SQL, giving `owner` and `visibility` as they
/// are (`None` is a column left out).
async fn attach(
    conn: &mut PgConnection,
    claim: Uuid,
    owner: Option<Uuid>,
    visibility: Option<&str>,
) -> Result<Uuid, sqlx::Error> {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO evidence (id, claim_id, evidence_type, content_hash, owner_group_id, \
                               visibility) \
         VALUES ($1, $2, 'observation', $3, $4, $5)",
    )
    .bind(id)
    .bind(claim)
    .bind(blake3::hash(id.as_bytes()).as_bytes().as_slice())
    .bind(owner)
    .bind(visibility)
    .execute(conn)
    .await
    .map(|_| id)
}

type Tenancy = (Uuid, String, bool);

/// `(owner, visibility, writer_owned)` of a stored row.
async fn tenancy(pool: &PgPool, table: &str, id: Uuid) -> Tenancy {
    sqlx::query_as(&format!(
        "SELECT owner_group_id, visibility::text, writer_owned FROM {table} WHERE id = $1"
    ))
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("the stored row")
}

fn public(owner: Uuid, writer_owned: bool) -> Tenancy {
    (owner, "public".to_string(), writer_owned)
}

async fn evidence_on(pool: &PgPool, claim: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM evidence WHERE claim_id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("count")
}

fn observation(agent: Uuid, claim: Uuid, body: &str) -> Evidence {
    Evidence::new(
        AgentId::from_uuid(agent),
        [0u8; 32],
        *blake3::hash(body.as_bytes()).as_bytes(),
        EvidenceType::Observation {
            observed_at: chrono::Utc::now(),
            method: "test".to_string(),
            location: None,
        },
        Some(body.to_string()),
        ClaimId::from_uuid(claim),
    )
}

/// Everything a refused caller is told.
fn told(e: &sqlx::Error) -> (String, String, String, String) {
    let d = e
        .as_database_error()
        .and_then(|d| d.try_downcast_ref::<sqlx::postgres::PgDatabaseError>())
        .unwrap_or_else(|| panic!("not a database refusal: {e}"));
    (
        d.code().to_string(),
        d.message().to_string(),
        d.detail().unwrap_or_default().to_string(),
        d.hint().unwrap_or_default().to_string(),
    )
}

/// The one refusal of 554.
fn refusal() -> (String, String, String, String) {
    (
        "42501".into(),
        "epigraph tenancy: evidence names an owner group, and this session cannot store \
         evidence for that group on that claim. Nothing was written"
            .into(),
        String::new(),
        String::new(),
    )
}

struct Cast {
    writer: Uuid,
    home: Uuid,
    team: Uuid,
    outsider: Uuid,
    outside: Uuid,
}

/// A writer with a home group and a team, and somebody who shares no group
/// with them.
async fn cast(pool: &PgPool) -> Cast {
    let (writer, home) = fixture::seed_agent_with_group(pool, "554-writer").await;
    let (outsider, outside) = fixture::seed_agent_with_group(pool, "554-outsider").await;
    let team = team_of(pool, writer).await;
    Cast {
        writer,
        home,
        team,
        outsider,
        outside,
    }
}

// ===========================================================================
// 1. The rule, and what it leaves
// ===========================================================================

/// The row this wave fixes: a writer records evidence for its team, and the
/// public claim with those words is somebody else's, or the writer's own.
#[sqlx::test(migrations = "../../migrations")]
async fn evidence_named_for_a_team_is_the_teams_on_any_public_claim(pool: PgPool) {
    let c = cast(&pool).await;
    let second = team_of(&pool, c.writer).await;
    let world = fixture::world_group(&pool).await;
    let mut conn = session(&pool, c.writer).await;
    for (whose, author, group, named, unnamed) in [
        (
            "an outsider's",
            c.outsider,
            c.outside,
            (c.team, true),
            (c.home, true),
        ),
        (
            "the world's",
            c.outsider,
            world,
            (c.team, true),
            (c.home, true),
        ),
        (
            "the writer's own",
            c.writer,
            c.home,
            (c.team, true),
            (c.home, false),
        ),
        (
            "another team's of the writer",
            c.writer,
            second,
            (c.team, true),
            (second, false),
        ),
        (
            "the team's",
            c.writer,
            c.team,
            (c.team, false),
            (c.team, false),
        ),
    ] {
        let claim = claim_of(&pool, author, group, "public").await;
        for (how, owner, visibility, want) in [
            ("names the team", Some(c.team), None, named),
            ("names nothing", None, None, unnamed),
            ("gives the pair", Some(c.team), Some("public"), unnamed),
            ("gives a visibility", None, Some("public"), unnamed),
        ] {
            let id = attach(&mut conn, claim, owner, visibility)
                .await
                .unwrap_or_else(|e| panic!("{whose} claim, {how}: {e}"));
            assert_eq!(
                tenancy(&pool, "evidence", id).await,
                public(want.0, want.1),
                "{whose} claim, {how}"
            );
        }
    }
}

/// On a private claim of the named group the row is as private as the claim.
#[sqlx::test(migrations = "../../migrations")]
async fn evidence_named_for_the_claims_own_group_inherits(pool: PgPool) {
    let c = cast(&pool).await;
    let claim = claim_of(&pool, c.writer, c.team, "group").await;
    let mut conn = session(&pool, c.writer).await;
    let id = attach(&mut conn, claim, Some(c.team), None)
        .await
        .expect("the team's own claim");
    assert_eq!(
        tenancy(&pool, "evidence", id).await,
        (c.team, "group".to_string(), false)
    );
}

/// The other attached tables read no name: their rows get the owner they get
/// without one.
#[sqlx::test(migrations = "../../migrations")]
async fn only_evidence_reads_a_name(pool: PgPool) {
    let c = cast(&pool).await;
    let claim = claim_of(&pool, c.outsider, c.outside, "public").await;
    let frame = fixture::seed_frame(&pool, "554-frame").await;
    let mut conn = session(&pool, c.writer).await;
    for (table, sql) in [
        (
            "mass_functions",
            "INSERT INTO mass_functions (id, claim_id, source_agent_id, frame_id, owner_group_id, \
                                         masses) \
             VALUES ($1, $2, $3, $4, $5, '{\"0\": 0.7, \"0,1\": 0.3}'::jsonb)",
        ),
        (
            "reasoning_traces",
            "INSERT INTO reasoning_traces (id, claim_id, reasoning_type, explanation, \
                                           owner_group_id) \
             SELECT $1, $2, 'deductive', concat('because ', $3::uuid, $4::uuid), $5",
        ),
    ] {
        let id = Uuid::new_v4();
        sqlx::query(sql)
            .bind(id)
            .bind(claim)
            .bind(c.writer)
            .bind(frame)
            .bind(c.team)
            .execute(&mut conn)
            .await
            .unwrap_or_else(|e| panic!("{table}: {e}"));
        assert_eq!(
            tenancy(&pool, table, id).await,
            public(c.home, true),
            "{table}"
        );
    }
}

// ===========================================================================
// 2. Who may name a group
// ===========================================================================

/// An operated agent names a team its live operator writes, and once scopes are
/// armed only with `evidence_write` declared there.
#[sqlx::test(migrations = "../../migrations")]
async fn an_operated_agent_names_its_operators_team(pool: PgPool) {
    let (human, home) = fixture::seed_human_operator(&pool, "554-human").await;
    let (outsider, outside) = fixture::seed_agent_with_group(&pool, "554-outsider").await;
    let team = team_of(&pool, human).await;
    let claim = claim_of(&pool, outsider, outside, "public").await;
    let mut agents = Vec::new();
    for label in ["554-live", "554-retired", "554-evidence", "554-edges"] {
        let (agent, _) = fixture::seed_agent_with_group(&pool, label).await;
        exec(
            &pool,
            "INSERT INTO operator_links (agent_id, operator_id, operator_group_id) \
             VALUES ($1, $2, $3)",
            &[agent, human, home],
        )
        .await;
        agents.push(agent);
    }
    let [live, retired, evidence, edges] = agents[..] else {
        unreachable!()
    };
    exec(
        &pool,
        "UPDATE operator_links SET retired = true WHERE agent_id = $1",
        &[retired],
    )
    .await;

    let mut conn = session(&pool, live).await;
    let id = attach(&mut conn, claim, Some(team), None)
        .await
        .expect("the operator writes the team");
    assert_eq!(tenancy(&pool, "evidence", id).await, public(team, true));
    let teams = claim_of(&pool, human, team, "public").await;
    let id = attach(&mut conn, teams, Some(team), None)
        .await
        .expect("a claim of the operator's team");
    assert_eq!(tenancy(&pool, "evidence", id).await, public(team, false));
    let mut conn = session(&pool, retired).await;
    let e = attach(&mut conn, claim, Some(team), None)
        .await
        .expect_err("a retired link");
    assert_eq!(told(&e), refusal());

    exec(
        &pool,
        "UPDATE public.agent_scope_arming SET armed = true, changed_at = now(), \
                changed_by = session_user, reason = '554 test'",
        &[],
    )
    .await;
    for (agent, class) in [(evidence, "evidence_write"), (edges, "edge_write")] {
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
    }
    let mut conn = session(&pool, evidence).await;
    let id = attach(&mut conn, claim, Some(team), None)
        .await
        .expect("evidence_write is declared");
    assert_eq!(tenancy(&pool, "evidence", id).await, public(team, true));
    for (what, agent) in [("no scope", live), ("another scope", edges)] {
        let mut conn = session(&pool, agent).await;
        let e = attach(&mut conn, claim, Some(team), None)
            .await
            .expect_err(what);
        assert_eq!(told(&e), refusal(), "{what}");
    }
}

/// Whatever is missing, hidden or not the session's to write, the answer is one
/// and nothing is stored.
#[sqlx::test(migrations = "../../migrations")]
async fn every_refusal_reads_the_same(pool: PgPool) {
    let c = cast(&pool).await;
    let hidden_team = team_of(&pool, c.outsider).await;
    let read_only = team_of(&pool, c.outsider).await;
    fixture::seed_membership(&pool, c.writer, read_only, "reader").await;
    let world = fixture::world_group(&pool).await;

    let open = claim_of(&pool, c.outsider, c.outside, "public").await;
    let own = claim_of(&pool, c.writer, c.home, "public").await;
    let own_private = claim_of(&pool, c.writer, c.home, "group").await;
    let hidden = claim_of(&pool, c.outsider, hidden_team, "group").await;
    let readable = claim_of(&pool, c.outsider, read_only, "group").await;
    let absent = Uuid::new_v4();

    let mut conn = session(&pool, c.writer).await;
    let seen: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM claims WHERE id = ANY ($1)")
        .bind(vec![hidden, readable])
        .fetch_all(&mut conn)
        .await
        .expect("what the writer reads");
    assert_eq!(seen, [readable], "PREMISE");

    let mut cases = Vec::new();
    for (group, id) in [
        ("a group that does not exist", Uuid::new_v4()),
        ("a hidden team", hidden_team),
        ("a team the writer only reads", read_only),
        ("the world", world),
    ] {
        for (claim, on) in [
            ("a public claim", open),
            ("the writer's own claim", own),
            ("a hidden claim", hidden),
            ("a claim that does not exist", absent),
        ] {
            cases.push((format!("{group}, {claim}"), id, on));
        }
    }
    for (claim, on) in [
        ("a hidden claim", hidden),
        ("a claim that does not exist", absent),
        ("a private claim it only reads", readable),
        ("a private claim of its home group", own_private),
    ] {
        cases.push((format!("the writer's team, {claim}"), c.team, on));
    }
    for (what, group, claim) in cases {
        let e = attach(&mut conn, claim, Some(group), None)
            .await
            .expect_err(&what);
        assert_eq!(told(&e), refusal(), "{what}");
        assert_eq!(evidence_on(&pool, claim).await, 0, "{what}");
        let by_repo = EvidenceRepository::create_for_owner(
            &mut conn,
            &observation(c.writer, claim, &what),
            None,
            group,
            EvidenceEdge::supports(None),
        )
        .await
        .expect_err(&what);
        match by_repo {
            DbError::QueryFailed { source } => assert_eq!(told(&source), refusal(), "{what}"),
            other => panic!("{what}: {other:?}"),
        }
    }
}

/// A group the session may not name is refused without waiting for the claim: a
/// caller learns nothing from how long the answer takes.
#[sqlx::test(migrations = "../../migrations")]
async fn a_group_is_judged_before_the_claim(pool: PgPool) {
    let c = cast(&pool).await;
    let claim = claim_of(&pool, c.outsider, c.outside, "public").await;
    let mut holder = pool.begin().await.expect("begin");
    sqlx::query("SELECT 1 FROM claims WHERE id = $1 FOR UPDATE")
        .bind(claim)
        .execute(&mut *holder)
        .await
        .expect("hold the claim");
    let mut conn = session(&pool, c.writer).await;
    conn.execute("SET lock_timeout = '500ms'")
        .await
        .expect("lock timeout");
    let e = attach(&mut conn, claim, Some(c.outside), None)
        .await
        .expect_err("not the writer's group");
    assert_eq!(told(&e), refusal());
    let e = attach(&mut conn, claim, Some(c.team), None)
        .await
        .expect_err("PREMISE: the claim is held");
    assert_eq!(told(&e).0, "55P03");
}

// ===========================================================================
// 3. The claim as it is once locked, and afterwards
// ===========================================================================

/// The attach waits for a change of its claim and is decided on what it left.
#[sqlx::test(migrations = "../../migrations")]
async fn the_claim_is_judged_once_locked(pool: PgPool) {
    let c = cast(&pool).await;
    for (what, from, to, visibility, want) in [
        ("narrowed", c.outside, c.outside, "group", None),
        (
            "given to the team",
            c.outside,
            c.team,
            "public",
            Some(false),
        ),
        (
            "given to the team and narrowed",
            c.outside,
            c.team,
            "group",
            Some(false),
        ),
        (
            "taken from the team",
            c.team,
            c.outside,
            "public",
            Some(true),
        ),
        (
            "taken from the team and narrowed",
            c.team,
            c.outside,
            "group",
            None,
        ),
        ("the writer's own, narrowed", c.home, c.home, "group", None),
    ] {
        let claim = claim_of(&pool, c.outsider, from, "public").await;
        let mut change = pool.begin().await.expect("begin");
        sqlx::query("UPDATE claims SET owner_group_id = $2, visibility = $3 WHERE id = $1")
            .bind(claim)
            .bind(to)
            .bind(visibility)
            .execute(&mut *change)
            .await
            .expect("change the claim");
        let mut conn = session(&pool, c.writer).await;
        let team = c.team;
        let mut late =
            tokio::spawn(async move { attach(&mut conn, claim, Some(team), None).await });
        assert!(
            tokio::time::timeout(Duration::from_millis(700), &mut late)
                .await
                .is_err(),
            "{what}: the attach waits"
        );
        change.commit().await.expect("commit");
        let done = tokio::time::timeout(Duration::from_secs(20), late)
            .await
            .expect("the attach ends")
            .expect("join");
        match (done, want) {
            (Ok(id), Some(writer_owned)) => assert_eq!(
                tenancy(&pool, "evidence", id).await,
                (c.team, visibility.to_string(), writer_owned),
                "{what}"
            ),
            (Err(e), None) => {
                assert_eq!(told(&e), refusal(), "{what}");
                assert_eq!(evidence_on(&pool, claim).await, 0, "{what}");
            }
            (got, _) => panic!("{what}: {got:?}"),
        }
    }
}

/// The team keeps its row while the claim is public, through a later insert and
/// a change of the claim's owner. A claim that narrows takes the row along.
#[sqlx::test(migrations = "../../migrations")]
async fn the_row_stays_the_teams_until_the_claim_narrows(pool: PgPool) {
    let c = cast(&pool).await;
    let claim = claim_of(&pool, c.writer, c.home, "public").await;
    let mut conn = session(&pool, c.writer).await;
    let id = attach(&mut conn, claim, Some(c.team), None)
        .await
        .expect("the team's row");
    attach(&mut conn, claim, None, None)
        .await
        .expect("a later row on the claim");
    assert_eq!(tenancy(&pool, "evidence", id).await, public(c.team, true));
    let set = "UPDATE claims SET owner_group_id = $2 WHERE id = $1";
    exec(&pool, set, &[claim, c.outside]).await;
    assert_eq!(tenancy(&pool, "evidence", id).await, public(c.team, true));
    let narrow = "UPDATE claims SET visibility = 'group' WHERE id = $1";
    exec(&pool, narrow, &[claim]).await;
    assert_eq!(
        tenancy(&pool, "evidence", id).await,
        (c.outside, "group".to_string(), false)
    );
}

// ===========================================================================
// 4. The repository
// ===========================================================================

async fn file(
    conn: &mut PgConnection,
    agent: Uuid,
    claim: Uuid,
    body: &str,
    owner: Option<Uuid>,
) -> Result<Uuid, DbError> {
    let row = observation(agent, claim, body);
    let edge = EvidenceEdge::supports(None);
    match owner {
        Some(g) => EvidenceRepository::create_for_owner(conn, &row, None, g, edge).await,
        None => EvidenceRepository::create(conn, &row, edge).await,
    }
    .map(|e| e.id.into())
}

fn is_duplicate<T>(r: &Result<T, DbError>) -> bool {
    matches!(r, Err(DbError::DuplicateKey { .. }))
}

/// `create_for_owner` stores the row and its edge, and its URL.
#[sqlx::test(migrations = "../../migrations")]
async fn the_repository_files_for_a_team(pool: PgPool) {
    let c = cast(&pool).await;
    let claim = claim_of(&pool, c.outsider, c.outside, "public").await;
    let mut conn = session(&pool, c.writer).await;
    let stored = EvidenceRepository::create_for_owner(
        &mut conn,
        &observation(c.writer, claim, "seen on the team's sample"),
        Some("https://example.org/run"),
        c.team,
        EvidenceEdge::supports(None),
    )
    .await
    .expect("stored for the team");
    let id: Uuid = stored.id.into();
    assert_eq!(tenancy(&pool, "evidence", id).await, public(c.team, true));
    let (url, edges): (Option<String>, i64) = sqlx::query_as(
        "SELECT e.source_url, (SELECT count(*) FROM edges x \
                                WHERE x.source_id = e.id AND x.target_id = e.claim_id) \
           FROM evidence e WHERE e.id = $1",
    )
    .bind(id)
    .fetch_one(&pool)
    .await
    .expect("the row and its edge");
    assert_eq!(
        (url.as_deref(), edges),
        (Some("https://example.org/run"), 1)
    );
}

/// One person's text on one claim is one observation, named owner or not: a
/// retry, the same text filed without the name before, and the same text filed
/// without it after the named row carries that person's belief entry.
#[sqlx::test(migrations = "../../migrations")]
async fn one_persons_text_counts_once(pool: PgPool) {
    let c = cast(&pool).await;
    let frame = fixture::seed_frame(&pool, "554-once").await;
    let claim = claim_of(&pool, c.outsider, c.outside, "public").await;
    let mut conn = session(&pool, c.writer).await;

    let named = file(&mut conn, c.writer, claim, "one", Some(c.team))
        .await
        .expect("named");
    let retry = file(&mut conn, c.writer, claim, "one", Some(c.team)).await;
    assert!(is_duplicate(&retry), "a retry: {retry:?}");
    MassFunctionRepository::store_for_evidence(
        &mut conn,
        claim,
        frame,
        Some(c.writer),
        Some(named),
        &serde_json::json!({"0": 0.5, "0,1": 0.5}),
        None,
        Some("auto_wire"),
        Some(1.0),
        None,
        "unknown",
        Some(named),
    )
    .await
    .expect("the writer's BBA");
    let unnamed = file(&mut conn, c.writer, claim, "one", None).await;
    assert!(is_duplicate(&unnamed), "named, then not: {unnamed:?}");

    file(&mut conn, c.writer, claim, "two", None)
        .await
        .expect("unnamed");
    let named = file(&mut conn, c.writer, claim, "two", Some(c.team)).await;
    assert!(is_duplicate(&named), "unnamed, then named: {named:?}");
    assert_eq!(evidence_on(&pool, claim).await, 2);

    // Another person's row is another observation.
    let mut other = session(&pool, c.outsider).await;
    file(&mut other, c.outsider, claim, "one", None)
        .await
        .expect("somebody else's");
}

/// The same, at once: the second filing waits for the first.
#[sqlx::test(migrations = "../../migrations")]
async fn two_filings_at_once_store_one_row(pool: PgPool) {
    let c = cast(&pool).await;
    for (first, second) in [(None, Some(c.team)), (Some(c.team), Some(c.team))] {
        let claim = claim_of(&pool, c.outsider, c.outside, "public").await;
        let mut a = session(&pool, c.writer).await;
        let mut b = session(&pool, c.writer).await;
        let mut tx = a.begin().await.expect("begin");
        file(&mut tx, c.writer, claim, "at once", first)
            .await
            .expect("the first");
        let writer = c.writer;
        let mut late =
            tokio::spawn(async move { file(&mut b, writer, claim, "at once", second).await });
        assert!(
            tokio::time::timeout(Duration::from_millis(700), &mut late)
                .await
                .is_err(),
            "the second waits"
        );
        tx.commit().await.expect("commit");
        let late = tokio::time::timeout(Duration::from_secs(20), late)
            .await
            .expect("the second ends")
            .expect("join");
        assert!(is_duplicate(&late), "{late:?}");
        assert_eq!(evidence_on(&pool, claim).await, 1);
    }
}

/// Where the database does not honour the name, the call refuses instead of
/// leaving the row with another owner: a maintenance session, whose rows
/// inherit, and a database without 554.
#[sqlx::test(migrations = "../../migrations")]
async fn a_name_the_database_does_not_honour_stores_nothing(pool: PgPool) {
    let c = cast(&pool).await;
    let claim = claim_of(&pool, c.outsider, c.outside, "public").await;
    let mut maintenance = pool.acquire().await.expect("acquire").detach();
    let inherited = attach(&mut maintenance, claim, Some(c.team), None)
        .await
        .expect("a maintenance row");
    assert_eq!(
        tenancy(&pool, "evidence", inherited).await,
        public(c.outside, false)
    );
    let refused = file(&mut maintenance, c.writer, claim, "m", Some(c.team)).await;
    assert!(
        matches!(refused, Err(DbError::InvalidData { .. })),
        "{refused:?}"
    );

    let mut conn = session(&pool, c.writer).await;
    sqlx::raw_sql(&undo("554"))
        .execute(&pool)
        .await
        .expect("undo");
    let refused = file(&mut conn, c.writer, claim, "w", Some(c.team)).await;
    assert!(
        matches!(refused, Err(DbError::InvalidData { .. })),
        "{refused:?}"
    );
    assert_eq!(evidence_on(&pool, claim).await, 1);
    file(&mut conn, c.writer, claim, "w", None)
        .await
        .expect("a row that names nothing needs no 554");
}

// ===========================================================================
// 5. The migration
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

fn undo(version: &str) -> String {
    let file = match version {
        "554" => "../../docs/runbooks/554-undo.sql",
        "484" => "../../docs/runbooks/484-undo.sql",
        other => panic!("no undo for {other}"),
    };
    std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(file))
        .expect("undo script")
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

const BODY: &str = "epigraph_attach_writer_owner()";

/// 554 changes one body. Its undo, run twice, gives back the schema below it,
/// and 484's undo refuses until then.
#[sqlx::test(migrations = false)]
async fn migration_554_touches_one_body_and_is_undone(pool: PgPool) {
    migrate(&pool, 553).await.expect("migrate below 554");
    let before = schema(&pool).await;
    migrate(&pool, 554).await.expect("migrate through 554");
    let after = schema(&pool).await;
    let changed: Vec<&str> = after
        .iter()
        .filter(|(k, v)| before.get(*k) != Some(*v))
        .map(|(k, _)| k.as_str())
        .collect();
    assert_eq!(changed, [BODY]);
    assert_eq!(before.len(), after.len());

    let mut conn = pool.acquire().await.expect("acquire").detach();
    let e = sqlx::raw_sql(&undo("484"))
        .execute(&mut conn)
        .await
        .expect_err("484's undo comes after 554's");
    assert_eq!(told(&e).0, "55000");
    drop(conn);
    for pass in 1..=2 {
        sqlx::raw_sql(&undo("554"))
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("undo pass {pass}: {e}"));
        assert_eq!(schema(&pool).await, before, "pass {pass}");
    }
}

#[sqlx::test(migrations = false)]
async fn migration_554_and_its_undo_refuse_over_another_body(pool: PgPool) {
    migrate(&pool, 553).await.expect("migrate below 554");
    let original: String =
        sqlx::query_scalar("SELECT pg_get_functiondef(to_regprocedure('public.' || $1)::oid)")
            .bind(BODY)
            .fetch_one(&pool)
            .await
            .expect("definition");
    let other = original.replace("AS $function$", "AS $function$-- another body\n");
    assert_ne!(other, original, "PREMISE");
    pool.execute(other.as_str()).await.expect("another body");
    let before = schema(&pool).await;
    let e = migrate(&pool, 554).await.expect_err("554 refuses");
    assert!(format!("{e:?}").contains("Nothing was changed"), "{e:?}");
    let mut conn = pool.acquire().await.expect("acquire").detach();
    let e = sqlx::raw_sql(&undo("554"))
        .execute(&mut conn)
        .await
        .expect_err("the undo refuses");
    assert_eq!(told(&e).0, "55000");
    drop(conn);
    assert_eq!(schema(&pool).await, before);
}
