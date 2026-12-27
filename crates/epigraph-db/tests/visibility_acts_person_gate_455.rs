//! Migration 455 (share-with-team P1, `docs/tenancy/share-with-team.md`
//! rulings R1 and R2): who may share or publicize an existing claim, and
//! which claims neither act moves.
//!
//! What these pin, on the application role and a fresh database:
//! * an agent that belongs to nobody, and a person whose OAuth client is not
//!   active, are refused `refused_not_human` by both acts; a declared
//!   `share_publicize` scope admits no agent;
//! * a sealed version, sealed evidence that would move and a sealed edge each
//!   refuse both acts, and pinned sealed evidence, which stays behind, does
//!   not; a rejected proposal is refused by both, an unreviewed one by
//!   publicize only; `narrow_claims` refuses the same sealed rows;
//! * a seal in flight is waited for and then holds the claim;
//! * taking back a share of someone else's claim that was built on is refused
//!   even when no reader would lose it;
//! * share refuses while a live reader of the home group does not read the
//!   team, the caller's own operated agents aside;
//! * a registered person who still carries an operator link shares from the
//!   operator's group only what they wrote, and cannot narrow a claim out of
//!   their own personal group;
//! * 455 refuses (55000) over a foreign body, and `docs/runbooks/455-undo.sql`
//!   returns the catalog below it, twice.

#[path = "support/migration_lock.rs"]
mod migration_lock;
use migration_lock::release_migration_lock;

#[path = "viewer_fixture.rs"]
mod fixture;

use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

const SHARE: &str = "public.epigraph_share_claims_with_team(uuid[], uuid, text)";
const PUBLICIZE: &str = "public.epigraph_publicize_claims(uuid[], text)";
const NARROW: &str = "public.epigraph_narrow_claims(uuid[], text, text)";

fn csv(ids: &[Uuid]) -> String {
    ids.iter()
        .map(Uuid::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

/// Stamp `conn` for `agent` exactly as `ScopedPool::begin_as` would.
async fn stamp(conn: &mut PgConnection, pool: &PgPool, agent: Uuid) {
    let v = epigraph_db::visibility::Viewer::resolve(pool, agent)
        .await
        .expect("resolve viewer");
    sqlx::query(
        "SELECT set_config('epigraph.group_ids', $1, false), \
                set_config('epigraph.writable_group_ids', $2, false), \
                set_config('epigraph.principal_id', $3, false)",
    )
    .bind(csv(v.group_bind().expect("scoped viewer")))
    .bind(csv(v.writable_groups()))
    .bind(agent.to_string())
    .execute(&mut *conn)
    .await
    .expect("stamp session gucs");
}

/// The outcome `sql` (`$1` the claims, `$2` the team, both always bound)
/// answers `agent` for the one claim it names, on the application role.
async fn act(pool: &PgPool, agent: Uuid, sql: &str, claim: Uuid, team: Uuid) -> String {
    let p = pool.clone();
    let sql = sql.to_string();
    fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        stamp(&mut conn, &p, agent).await;
        let out: String = sqlx::query_scalar(&sql)
            .bind(vec![claim])
            .bind(team)
            .fetch_one(&mut *conn)
            .await
            .expect("the act on the app role");
        (conn, out)
    })
    .await
}

async fn share(pool: &PgPool, agent: Uuid, claim: Uuid, team: Uuid) -> String {
    act(
        pool,
        agent,
        "SELECT outcome FROM public.epigraph_share_claims_with_team($1, $2, 'test')",
        claim,
        team,
    )
    .await
}

async fn publicize(pool: &PgPool, agent: Uuid, claim: Uuid) -> String {
    act(
        pool,
        agent,
        "SELECT outcome FROM public.epigraph_publicize_claims($1, 'test ' || $2::text)",
        claim,
        Uuid::nil(),
    )
    .await
}

async fn narrow_private(pool: &PgPool, agent: Uuid, claim: Uuid) -> String {
    act(
        pool,
        agent,
        "SELECT outcome FROM public.epigraph_narrow_claims($1, 'private', 'test ' || $2::text)",
        claim,
        Uuid::nil(),
    )
    .await
}

async fn tenancy(pool: &PgPool, claim: Uuid) -> (String, Uuid) {
    sqlx::query_as("SELECT visibility::text, owner_group_id FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("claim tenancy")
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

/// A keyed team with `agent` as an admin, and epoch 0 on it.
async fn team(pool: &PgPool, agent: Uuid) -> Uuid {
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
    member(pool, id, agent, "admin").await;
    epoch(pool, id).await;
    id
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

impl Person {
    async fn draft(&self, pool: &PgPool, content: &str) -> Uuid {
        fixture::seed_group_claim(pool, self.agent, self.home, content).await
    }
    async fn team_claim(&self, pool: &PgPool, content: &str) -> Uuid {
        fixture::seed_group_claim(pool, self.agent, self.team, content).await
    }
}

// ===========================================================================
// 1. Who acts
// ===========================================================================

#[sqlx::test(migrations = "../../migrations")]
async fn an_agent_of_nobody_neither_shares_nor_publicizes(pool: PgPool) {
    let (bot, home) = fixture::seed_agent_with_group(&pool, "bot").await;
    let team = team(&pool, bot).await;
    let draft = fixture::seed_group_claim(&pool, bot, home, "bot draft").await;
    let teams = fixture::seed_group_claim(&pool, bot, team, "bot team claim").await;

    assert_eq!(share(&pool, bot, draft, team).await, "refused_not_human");
    assert_eq!(publicize(&pool, bot, teams).await, "refused_not_human");
    assert_eq!(tenancy(&pool, draft).await, ("group".into(), home));
    assert_eq!(tenancy(&pool, teams).await, ("group".into(), team));

    // The same agent, registered as a person: nothing else changed.
    fixture::make_human_operator(&pool, bot).await;
    assert_eq!(share(&pool, bot, draft, team).await, "shared");
    assert_eq!(publicize(&pool, bot, teams).await, "publicized");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_suspended_person_neither_shares_nor_publicizes(pool: PgPool) {
    let p = person(&pool, "suspended").await;
    let draft = p.draft(&pool, "draft").await;
    let teams = p.team_claim(&pool, "team claim").await;
    exec(
        &pool,
        "UPDATE oauth_clients SET status = 'suspended' WHERE agent_id = $1",
        &[p.agent],
    )
    .await;
    assert_eq!(
        share(&pool, p.agent, draft, p.team).await,
        "refused_not_human"
    );
    assert_eq!(publicize(&pool, p.agent, teams).await, "refused_not_human");
}

// ===========================================================================
// 2. What moves
// ===========================================================================

/// Each sealed row refuses both acts by its own name, with nothing moved.
#[sqlx::test(migrations = "../../migrations")]
async fn sealed_versions_evidence_and_edges_hold_their_claim(pool: PgPool) {
    let p = person(&pool, "sealer").await;
    for (what, want) in [
        ("version", "refused_sealed_version"),
        ("evidence", "refused_sealed_evidence"),
        ("edge", "refused_sealed_edge"),
    ] {
        for owner in [p.home, p.team] {
            let c =
                fixture::seed_group_claim(&pool, p.agent, owner, &format!("{what} {owner}")).await;
            seal(&pool, p.agent, c, owner, what).await;
            let got = if owner == p.home {
                share(&pool, p.agent, c, p.team).await
            } else {
                publicize(&pool, p.agent, c).await
            };
            assert_eq!(got, want, "{what}");
            assert_eq!(tenancy(&pool, c).await, ("group".into(), owner), "{what}");
        }
    }
}

/// Seal one row of `claim` for `owner`: a saved version, its evidence or an
/// edge on it.
async fn seal(pool: &PgPool, author: Uuid, claim: Uuid, owner: Uuid, what: &str) {
    match what {
        "version" => {
            exec(
                pool,
                "WITH v AS (INSERT INTO claim_versions (claim_id, version_number, content, \
                     truth_value, owner_group_id, visibility) \
                     VALUES ($1, 1, '', 0.5, $2, 'group') RETURNING id) \
                 INSERT INTO claim_version_encryption (claim_version_id, claim_id, \
                     group_id, epoch, encrypted_content) \
                 SELECT v.id, $1, $2, 0, 'ct' FROM v",
                &[claim, owner],
            )
            .await;
        }
        "evidence" => seal_evidence(pool, claim, owner).await,
        _ => {
            let far = format!("far from {claim}");
            let other = fixture::seed_group_claim(pool, author, owner, &far).await;
            exec(
                pool,
                "WITH e AS (INSERT INTO edges (source_id, source_type, target_id, \
                     target_type, relationship) \
                     VALUES ($1, 'claim', $2, 'claim', 'supports') RETURNING id) \
                 INSERT INTO edge_encryption (edge_id, group_id, epoch, \
                     privacy_tier, encrypted_properties) \
                 SELECT e.id, $3, 0, 'fully_private', 'ct' FROM e",
                &[claim, other, owner],
            )
            .await;
        }
    }
}

/// `narrow_claims` refuses what share refuses: a row sealed for the team
/// after the share keeps its claim there, under its own name.
#[sqlx::test(migrations = "../../migrations")]
async fn a_row_sealed_for_the_team_holds_the_undo_of_the_share(pool: PgPool) {
    let p = person(&pool, "sealed-undo").await;
    for (what, want) in [
        ("version", "refused_sealed_version"),
        ("evidence", "refused_sealed_evidence"),
        ("edge", "refused_sealed_edge"),
    ] {
        let c = p
            .draft(&pool, &format!("{what} sealed after the share"))
            .await;
        assert_eq!(share(&pool, p.agent, c, p.team).await, "shared", "{what}");
        seal(&pool, p.agent, c, p.team, what).await;
        assert_eq!(narrow_private(&pool, p.agent, c).await, want);
        assert_eq!(tenancy(&pool, c).await, ("group".into(), p.team), "{what}");
    }
    let c = p.draft(&pool, "nothing sealed").await;
    assert_eq!(share(&pool, p.agent, c, p.team).await, "shared");
    assert_eq!(narrow_private(&pool, p.agent, c).await, "narrowed");
}

const SEAL_EVIDENCE: &str =
    "INSERT INTO evidence_encryption (evidence_id, group_id, epoch, privacy_tier, \
         encrypted_content) VALUES ($1, $2, 0, 'fully_private', 'ct')";

async fn seal_evidence(pool: &PgPool, claim: Uuid, owner: Uuid) {
    let ev = fixture::seed_evidence(pool, claim, "document").await;
    exec(
        pool,
        "UPDATE evidence SET raw_content = '' WHERE id = $1",
        &[ev],
    )
    .await;
    exec(pool, SEAL_EVIDENCE, &[ev, owner]).await;
}

/// A seal being written while the act runs is waited for, then seen: both
/// acts lock the claim's evidence, which the seal's foreign key needs. The
/// seal commits only once the act waits for it (or has answered without).
#[sqlx::test(migrations = "../../migrations")]
async fn a_seal_in_flight_is_waited_for_and_then_holds_the_claim(pool: PgPool) {
    let p = person(&pool, "racing-seal").await;
    for owner in [p.home, p.team] {
        let c =
            fixture::seed_group_claim(&pool, p.agent, owner, &format!("sealed late {owner}")).await;
        let ev = fixture::seed_evidence(&pool, c, "document").await;
        exec(
            &pool,
            "UPDATE evidence SET raw_content = '' WHERE id = $1",
            &[ev],
        )
        .await;
        let mut sealing = pool.begin().await.expect("begin");
        let sealer: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *sealing)
            .await
            .expect("pid");
        sqlx::query(SEAL_EVIDENCE)
            .bind(ev)
            .bind(owner)
            .execute(&mut *sealing)
            .await
            .expect("the seal, uncommitted");

        let running = {
            let (pool, agent, team, home) = (pool.clone(), p.agent, p.team, p.home);
            tokio::spawn(async move {
                if owner == home {
                    share(&pool, agent, c, team).await
                } else {
                    publicize(&pool, agent, c).await
                }
            })
        };
        let waits = async {
            while !running.is_finished() {
                let blocked: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM pg_stat_activity a \
                                     WHERE a.datname = current_database() \
                                       AND $1 = ANY(pg_blocking_pids(a.pid)))",
                )
                .bind(sealer)
                .fetch_one(&pool)
                .await
                .expect("who waits for the seal");
                if blocked {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(30), waits)
            .await
            .expect("the act waits for the seal or answers");
        sealing.commit().await.expect("the seal lands");
        assert_eq!(
            running.await.expect("the act"),
            "refused_sealed_evidence",
            "owned by {owner}"
        );
        assert_eq!(tenancy(&pool, c).await, ("group".into(), owner));
    }
}

/// Taking back one's own share of a claim someone else wrote is refused once
/// an outsider has built on it, even when nobody would lose the claim: no
/// reader losing it admits only the caller's own claims.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_built_on_is_not_taken_back_from_its_author_though_no_reader_loses_it(
    pool: PgPool,
) {
    let p = person(&pool, "sharer").await;
    let (bob, _) = fixture::seed_agent_with_group(&pool, "author").await;
    let (carol, _) = fixture::seed_agent_with_group(&pool, "outsider").await;
    member(&pool, p.home, bob, "writer").await;
    member(&pool, p.team, bob, "writer").await;
    let narrow = |claim: Uuid| {
        act(
            &pool,
            p.agent,
            "SELECT outcome || ', ' || readers_losing || ' losing' \
               FROM public.epigraph_narrow_claims($1, 'private', 'test ' || $2::text)",
            claim,
            Uuid::nil(),
        )
    };
    for (what, want) in [
        ("untouched", "narrowed, 0 losing"),
        ("challenged", "refused_built_on, 0 losing"),
    ] {
        let c = fixture::seed_group_claim(&pool, bob, p.home, what).await;
        assert_eq!(share(&pool, p.agent, c, p.team).await, "shared", "{what}");
        if what == "challenged" {
            exec(
                &pool,
                "INSERT INTO challenges (claim_id, challenger_id, challenge_type, explanation) \
                 VALUES ($1, $2, 'factual_error', 'the outsider disagrees')",
                &[c, carol],
            )
            .await;
        }
        assert_eq!(narrow(c).await, want, "{what}");
    }
}

/// Evidence an operator pinned stays in the home group, so its seal is not a
/// reason to hold the claim.
#[sqlx::test(migrations = "../../migrations")]
async fn pinned_sealed_evidence_stays_behind_and_does_not_hold_the_claim(pool: PgPool) {
    let p = person(&pool, "pinner").await;
    let c = p.draft(&pool, "claim with a pinned sealed source").await;
    seal_evidence(&pool, c, p.home).await;
    assert_eq!(
        share(&pool, p.agent, c, p.team).await,
        "refused_sealed_evidence",
        "CALIBRATION: unpinned, it holds"
    );
    exec(
        &pool,
        "INSERT INTO evidence_visibility_pins (evidence_id, pinned_by, reason) \
         SELECT id, $2, 'kept private' FROM evidence WHERE claim_id = $1",
        &[c, p.agent],
    )
    .await;
    assert_eq!(share(&pool, p.agent, c, p.team).await, "shared");
    let ev_owner: Uuid =
        sqlx::query_scalar("SELECT owner_group_id FROM evidence WHERE claim_id = $1")
            .bind(c)
            .fetch_one(&pool)
            .await
            .expect("evidence owner");
    assert_eq!(ev_owner, p.home, "the pinned row did not move");
}

/// A candidate may be shared (a team can be its reviewer) and not published;
/// a rejected one is neither.
#[sqlx::test(migrations = "../../migrations")]
async fn a_proposal_is_published_only_once_accepted(pool: PgPool) {
    let p = person(&pool, "proposer").await;
    for (state, want_share, want_publicize) in [
        ("candidate", "shared", "refused_not_committed"),
        ("rejected", "refused_rejected", "refused_rejected"),
    ] {
        let draft = p.draft(&pool, &format!("{state} draft")).await;
        let teams = p.team_claim(&pool, &format!("{state} team claim")).await;
        let mut tx = pool.begin().await.expect("begin");
        for sql in [
            "ALTER TABLE claims DISABLE TRIGGER USER",
            "UPDATE claims SET candidate_state = $2::epigraph_candidate_state, \
                    candidate_reason = CASE WHEN $2 = 'rejected' THEN 'r' END, \
                    candidate_decided_at = CASE WHEN $2 = 'rejected' THEN now() END \
              WHERE id = ANY($1)",
            "ALTER TABLE claims ENABLE TRIGGER USER",
        ] {
            let q = sqlx::query(sql);
            if sql.contains("$1") {
                q.bind(vec![draft, teams])
                    .bind(state)
                    .execute(&mut *tx)
                    .await
            } else {
                q.execute(&mut *tx).await
            }
            .expect("seed the proposal state");
        }
        tx.commit().await.expect("commit");
        assert_eq!(
            share(&pool, p.agent, draft, p.team).await,
            want_share,
            "{state}"
        );
        assert_eq!(
            publicize(&pool, p.agent, teams).await,
            want_publicize,
            "{state}"
        );
    }
}

// ===========================================================================
// 3. Whose home group
// ===========================================================================

/// `y` is linked to operator `boss` and then registered as a person: 122
/// refuses the other order, so this is how both come to be live.
async fn linked_person(pool: &PgPool) -> (Person, Uuid, Uuid) {
    let boss = person(pool, "boss").await;
    let (y, y_home) = fixture::seed_agent_with_group(pool, "y").await;
    {
        let mut conn = pool.acquire().await.expect("acquire");
        let out = epigraph_db::AgentRepository::link_operator(&mut conn, y, boss.agent)
            .await
            .expect("link y to boss");
        assert!(out.link_live, "CALIBRATION: the link is live");
    }
    fixture::make_human_operator(pool, y).await;
    (boss, y, y_home)
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_linked_person_shares_only_what_they_wrote_from_the_operators_group(pool: PgPool) {
    let (boss, y, _) = linked_person(&pool).await;
    member(&pool, boss.team, y, "writer").await;
    let theirs = boss.draft(&pool, "boss's private note").await;
    let own = fixture::seed_group_claim(&pool, y, boss.home, "y's note, in boss's group").await;

    assert_eq!(
        share(&pool, y, theirs, boss.team).await,
        "refused_not_author"
    );
    assert_eq!(tenancy(&pool, theirs).await, ("group".into(), boss.home));
    // Boss reads the team, so nobody loses y's own note.
    assert_eq!(share(&pool, y, own, boss.team).await, "shared");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_linked_person_does_not_narrow_out_of_their_own_group(pool: PgPool) {
    let (_, y, y_home) = linked_person(&pool).await;
    let note = fixture::seed_group_claim(&pool, y, y_home, "y's note, in y's own group").await;
    assert_eq!(
        narrow_private(&pool, y, note).await,
        "refused_not_narrowable"
    );
    assert_eq!(tenancy(&pool, note).await, ("group".into(), y_home));
}

// ===========================================================================
// 4. Readers
// ===========================================================================

#[sqlx::test(migrations = "../../migrations")]
async fn a_share_that_would_take_a_reader_away_is_refused(pool: PgPool) {
    let p = person(&pool, "host").await;
    let (guest, _) = fixture::seed_agent_with_group(&pool, "guest").await;
    member(&pool, p.home, guest, "reader").await;
    let c = p.draft(&pool, "read by the guest").await;
    assert_eq!(
        share(&pool, p.agent, c, p.team).await,
        "refused_share_readers_losing"
    );
    assert_eq!(tenancy(&pool, c).await, ("group".into(), p.home));
    member(&pool, p.team, guest, "reader").await;
    assert_eq!(share(&pool, p.agent, c, p.team).await, "shared");
}

/// The caller's own agent, linked to them, reads their home group: it is not
/// a reader the share takes the claim from (R2 is about other people).
#[sqlx::test(migrations = "../../migrations")]
async fn the_callers_own_agent_is_not_a_reader_losing(pool: PgPool) {
    let p = person(&pool, "owner").await;
    let (bot, _) = fixture::seed_agent_with_group(&pool, "own-bot").await;
    {
        let mut conn = pool.acquire().await.expect("acquire");
        epigraph_db::AgentRepository::link_operator(&mut conn, bot, p.agent)
            .await
            .expect("link the bot");
    }
    exec(
        &pool,
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         SELECT $1, $2, ''::bytea, 0, 'reader' \
          WHERE NOT EXISTS (SELECT 1 FROM group_memberships \
                             WHERE group_id = $1 AND agent_id = $2 AND revoked_at IS NULL)",
        &[p.home, bot],
    )
    .await;
    let c = fixture::seed_group_claim(&pool, bot, p.home, "written by the bot").await;
    assert_eq!(share(&pool, p.agent, c, p.team).await, "shared");
}

// ===========================================================================
// 5. The precondition and the undo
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

async fn migrate(pool: &PgPool, max: i64) -> Result<(), sqlx::migrate::MigrateError> {
    let mut conn = pool.acquire().await.expect("acquire");
    let done = up_to(max).run(&mut *conn).await;
    release_migration_lock(&mut conn).await;
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
    done
}

/// Every function of `public`: its definition, owner and ACL.
async fn functions(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT p.oid::regprocedure::text || ' ' || md5(pg_get_functiondef(p.oid)) || ' ' \
                || p.proowner::regrole::text || ' ' || COALESCE(p.proacl::text, '-') \
           FROM pg_proc p \
          WHERE p.pronamespace = 'public'::regnamespace AND p.prokind IN ('f', 'p') ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .expect("functions")
}

/// Re-state `signature` with a comment added to its body.
async fn forge(pool: &PgPool, signature: &str) {
    sqlx::raw_sql(&format!(
        "DO $f$ BEGIN EXECUTE replace(pg_get_functiondef(to_regprocedure('{signature}')), \
                 'AS $function$', 'AS $function$-- a foreign re-statement' || chr(10)); END $f$"
    ))
    .execute(pool)
    .await
    .unwrap_or_else(|e| panic!("forge {signature}: {e}"));
}

fn undo() -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/455-undo.sql"),
    )
    .expect("455-undo.sql")
}

#[sqlx::test(migrations = false)]
async fn the_455_undo_returns_the_functions_below_455(pool: PgPool) {
    migrate(&pool, 454).await.expect("migrate below 455");
    let before = functions(&pool).await;
    migrate(&pool, 455).await.expect("migrate through 455");
    assert_ne!(functions(&pool).await, before, "CALIBRATION: 455 re-bodied");
    for run in ["first", "second"] {
        sqlx::raw_sql(&undo())
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the {run} run of the undo applies: {e}"));
        assert_eq!(functions(&pool).await, before, "after the {run} run");
    }
}

#[sqlx::test(migrations = false)]
async fn migration_and_undo_refuse_over_a_foreign_body(pool: PgPool) {
    migrate(&pool, 454).await.expect("migrate below 455");
    for signature in [SHARE, PUBLICIZE, NARROW] {
        let original: String = sqlx::query_scalar("SELECT pg_get_functiondef($1::regprocedure)")
            .bind(signature)
            .fetch_one(&pool)
            .await
            .expect("definition");
        forge(&pool, signature).await;
        let before = functions(&pool).await;
        let err = migrate(&pool, 455).await.expect_err("455 refuses");
        assert!(
            format!("{err:?}").contains("nothing was changed"),
            "{err:?}"
        );
        let mut conn = pool.acquire().await.expect("acquire");
        let err = sqlx::raw_sql(&undo())
            .execute(&mut *conn)
            .await
            .expect_err("the undo refuses");
        sqlx::query("ROLLBACK")
            .execute(&mut *conn)
            .await
            .expect("rollback");
        drop(conn);
        assert_eq!(
            err.as_database_error()
                .and_then(|d| d.code())
                .as_deref()
                .map(str::to_string),
            Some("55000".to_string()),
            "{err:?}"
        );
        assert_eq!(
            functions(&pool).await,
            before,
            "{signature}: nothing changed"
        );
        sqlx::raw_sql(&original)
            .execute(&pool)
            .await
            .expect("restore the original");
    }
    migrate(&pool, 455)
        .await
        .expect("455 applies over the originals");
}
