//! Migration 456 (share-with-team P1, `docs/tenancy/share-with-team.md`
//! ruling R9): a share takes the claims' saved revisions with them.
//!
//! What these pin, on the application role and a fresh database:
//! * with `p_hull` the act moves the whole `supersedes` chain, both ways, and
//!   the step-lineage siblings with their own predecessors, each answered
//!   with the claim it came from; without it, and through the three-argument
//!   form, only the claims named;
//! * the walk stays in the caller's home group: a public or foreign revision
//!   is neither named nor crossed, and one the caller cannot read is not
//!   hinted at; one the caller reads in a third group refuses the claim;
//! * a sealed revision refuses the call under its own id, a rejected one is
//!   left behind;
//! * a successor committed while the act waits for its predecessor's row is
//!   taken along;
//! * two shares that start from the two ends of one chain take turns;
//! * the audit row names every moved id, so the caller's undo finds them;
//! * 500 rows in all is the limit; the precondition and the undo.

#[path = "support/migration_lock.rs"]
mod migration_lock;
use migration_lock::release_migration_lock;

#[path = "viewer_fixture.rs"]
mod fixture;

use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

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
}

type Outcomes = Vec<(Uuid, String, Option<Uuid>)>;

async fn share_on(
    conn: &mut PgConnection,
    claims: &[Uuid],
    team: Uuid,
    hull: bool,
) -> Result<Outcomes, sqlx::Error> {
    sqlx::query_as(
        "SELECT claim_id, outcome, reached_from \
           FROM public.epigraph_share_claims_with_team($1, $2, 'test', $3)",
    )
    .bind(claims)
    .bind(team)
    .bind(hull)
    .fetch_all(conn)
    .await
}

async fn share(pool: &PgPool, p: &Person, claims: &[Uuid], hull: bool) -> Outcomes {
    let (pl, agent, team, claims) = (pool.clone(), p.agent, p.team, claims.to_vec());
    fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        stamp(&mut conn, &pl, agent).await;
        let out = share_on(&mut conn, &claims, team, hull)
            .await
            .expect("share on the app role");
        (conn, out)
    })
    .await
}

fn sorted(mut v: Outcomes) -> Outcomes {
    v.sort();
    v
}

fn row(id: Uuid, outcome: &str, from: Option<Uuid>) -> (Uuid, String, Option<Uuid>) {
    (id, outcome.to_string(), from)
}

/// `new` supersedes `old`, as the supersede writes it.
async fn supersedes(pool: &PgPool, new: Uuid, old: Uuid) {
    exec(
        pool,
        "UPDATE claims SET is_current = false WHERE id = $1",
        &[old],
    )
    .await;
    exec(
        pool,
        "UPDATE claims SET supersedes = $2 WHERE id = $1",
        &[new, old],
    )
    .await;
}

/// Three revisions: `v1 <- v2 <- v3`.
async fn chain(pool: &PgPool, p: &Person, label: &str) -> [Uuid; 3] {
    let v1 = p.draft(pool, &format!("{label} v1")).await;
    let v2 = p.draft(pool, &format!("{label} v2")).await;
    let v3 = p.draft(pool, &format!("{label} v3")).await;
    supersedes(pool, v2, v1).await;
    supersedes(pool, v3, v2).await;
    [v1, v2, v3]
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_share_takes_the_whole_chain_from_any_revision(pool: PgPool) {
    let p = person(&pool, "chain").await;
    for (label, pick) in [
        ("from the newest", 2),
        ("from the middle", 1),
        ("from the oldest", 0),
    ] {
        let v = chain(&pool, &p, label).await;
        let out = share(&pool, &p, &[v[pick]], true).await;
        let from = |i: usize| match i.cmp(&pick) {
            std::cmp::Ordering::Equal => None,
            std::cmp::Ordering::Less => Some(v[i + 1]),
            std::cmp::Ordering::Greater => Some(v[i - 1]),
        };
        assert_eq!(
            sorted(out),
            sorted((0..3).map(|i| row(v[i], "shared", from(i))).collect()),
            "{label}"
        );
        for id in v {
            assert_eq!(
                tenancy(&pool, id).await,
                ("group".into(), p.team),
                "{label}"
            );
        }
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn opting_out_and_the_three_argument_form_move_only_the_named_claim(pool: PgPool) {
    let p = person(&pool, "optout").await;
    let a = chain(&pool, &p, "opt out").await;
    assert_eq!(
        share(&pool, &p, &[a[2]], false).await,
        vec![row(a[2], "shared", None)]
    );
    assert_eq!(tenancy(&pool, a[1]).await, ("group".into(), p.home));

    let b = chain(&pool, &p, "old form").await;
    let (pl, agent, team, id) = (pool.clone(), p.agent, p.team, b[2]);
    let out: Vec<(Uuid, String)> = fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
        stamp(&mut conn, &pl, agent).await;
        let out = sqlx::query_as(
            "SELECT claim_id, outcome \
               FROM public.epigraph_share_claims_with_team($1, $2, 'test')",
        )
        .bind(vec![id])
        .bind(team)
        .fetch_all(&mut *conn)
        .await
        .expect("the three-argument form");
        (conn, out)
    })
    .await;
    assert_eq!(out, vec![(b[2], "shared".to_string())]);
    assert_eq!(tenancy(&pool, b[1]).await, ("group".into(), p.home));
}

#[sqlx::test(migrations = "../../migrations")]
async fn step_siblings_come_with_their_own_predecessors(pool: PgPool) {
    let p = person(&pool, "steps").await;
    let old = p.draft(&pool, "step, first text").await;
    let sibling = p.draft(&pool, "step, second text").await;
    let step = p.draft(&pool, "step, in another generation").await;
    supersedes(&pool, sibling, old).await;
    let lineage = Uuid::new_v4();
    for id in [sibling, step] {
        exec(
            &pool,
            "UPDATE claims SET step_lineage_id = $2 WHERE id = $1",
            &[id, lineage],
        )
        .await;
    }
    assert_eq!(
        sorted(share(&pool, &p, &[step], true).await),
        sorted(vec![
            row(step, "shared", None),
            row(sibling, "shared", Some(step)),
            row(old, "shared", Some(sibling)),
        ])
    );
}

/// Another person's private successor of the caller's claim exists. Sharing
/// goes ahead, answers only the caller's own rows, and the stranger's row
/// stays put: nothing says it is there.
#[sqlx::test(migrations = "../../migrations")]
async fn a_revision_the_caller_cannot_read_is_never_hinted_at(pool: PgPool) {
    let p = person(&pool, "alice").await;
    let q = person(&pool, "bob").await;
    let mine = p.draft(&pool, "alice's claim").await;
    let theirs = q.draft(&pool, "bob's private take on it").await;
    exec(
        &pool,
        "UPDATE claims SET supersedes = $2 WHERE id = $1",
        &[theirs, mine],
    )
    .await;
    assert_eq!(
        share(&pool, &p, &[mine], true).await,
        vec![row(mine, "shared", None)]
    );
    assert_eq!(tenancy(&pool, theirs).await, ("group".into(), q.home));
}

/// Two private takes on one PUBLIC claim are not revisions of each other: the
/// walk does not cross the public row.
#[sqlx::test(migrations = "../../migrations")]
async fn the_walk_does_not_cross_a_public_claim(pool: PgPool) {
    let p = person(&pool, "bridge").await;
    let public = fixture::seed_public_claim(&pool, p.agent, "public claim").await;
    let a = p.draft(&pool, "first private take").await;
    let b = p.draft(&pool, "second private take").await;
    for id in [a, b] {
        exec(
            &pool,
            "UPDATE claims SET supersedes = $2 WHERE id = $1",
            &[id, public],
        )
        .await;
    }
    assert_eq!(
        share(&pool, &p, &[a], true).await,
        vec![row(a, "shared", None)]
    );
    assert_eq!(tenancy(&pool, b).await, ("group".into(), p.home));
}

/// The caller reads a revision in a THIRD group: the claim is refused, by
/// name, whichever revision was named; opting out shares it, and so does a
/// target that already holds the revision.
#[sqlx::test(migrations = "../../migrations")]
async fn a_revision_in_a_third_group_refuses_the_claim(pool: PgPool) {
    let p = person(&pool, "third").await;
    let other = team(&pool, p.agent).await;
    let v1 = fixture::seed_group_claim(&pool, p.agent, other, "v1, with another team").await;
    let v2 = p.draft(&pool, "v2").await;
    let v3 = p.draft(&pool, "v3").await;
    supersedes(&pool, v2, v1).await;
    supersedes(&pool, v3, v2).await;
    assert_eq!(
        sorted(share(&pool, &p, &[v3], true).await),
        sorted(vec![
            row(v3, "share", None),
            row(v2, "refused_lineage_elsewhere", Some(v3)),
        ])
    );
    assert_eq!(tenancy(&pool, v3).await, ("group".into(), p.home));
    let to_other = Person { team: other, ..p };
    assert_eq!(
        share(&pool, &to_other, &[v3], true).await.len(),
        2,
        "the target holds v1 already"
    );
    assert_eq!(tenancy(&pool, v2).await, ("group".into(), other));
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_sealed_revision_holds_the_call_and_a_rejected_one_stays(pool: PgPool) {
    let p = person(&pool, "held").await;
    let v = chain(&pool, &p, "sealed").await;
    exec(
        &pool,
        "WITH v AS (INSERT INTO claim_versions (claim_id, version_number, content, \
             truth_value, owner_group_id, visibility) \
             VALUES ($1, 1, '', 0.5, $2, 'group') RETURNING id) \
         INSERT INTO claim_version_encryption (claim_version_id, claim_id, group_id, epoch, \
             encrypted_content) SELECT v.id, $1, $2, 0, 'ct' FROM v",
        &[v[0], p.home],
    )
    .await;
    assert_eq!(
        sorted(share(&pool, &p, &[v[2]], true).await),
        sorted(vec![
            row(v[2], "share", None),
            row(v[1], "share", Some(v[2])),
            row(v[0], "refused_sealed_version", Some(v[1])),
        ])
    );
    assert_eq!(tenancy(&pool, v[2]).await, ("group".into(), p.home));

    let w = chain(&pool, &p, "rejected").await;
    let mut tx = pool.begin().await.expect("begin");
    for sql in [
        "ALTER TABLE claims DISABLE TRIGGER USER".to_string(),
        format!(
            "UPDATE claims SET candidate_state = 'rejected', candidate_reason = 'r', \
                    candidate_decided_at = now() WHERE id = '{}'",
            w[1]
        ),
        "ALTER TABLE claims ENABLE TRIGGER USER".to_string(),
    ] {
        sqlx::query(&sql)
            .execute(&mut *tx)
            .await
            .expect("reject v2");
    }
    tx.commit().await.expect("commit");
    assert_eq!(
        share(&pool, &p, &[w[2]], true).await,
        vec![row(w[2], "shared", None)],
        "neither the rejected revision nor what lies behind it"
    );
    assert_eq!(tenancy(&pool, w[1]).await, ("group".into(), p.home));
}

/// The undo finds every moved id in the audit row, saved revisions included.
#[sqlx::test(migrations = "../../migrations")]
async fn the_audit_row_names_every_moved_id_and_the_undo_takes_them_all_back(pool: PgPool) {
    let p = person(&pool, "undo").await;
    let mate = fixture::seed_agent_with_group(&pool, "teammate").await.0;
    member(&pool, p.team, mate, "reader").await;
    let v = chain(&pool, &p, "undo").await;
    share(&pool, &p, &[v[2]], true).await;
    let details: serde_json::Value = sqlx::query_scalar(
        "SELECT details FROM security_events WHERE event_type = 'claim.shared_with_team'",
    )
    .fetch_one(&pool)
    .await
    .expect("one audit row");
    let ids = |k: &str| -> Vec<Uuid> {
        let mut v: Vec<Uuid> = serde_json::from_value(details[k].clone()).expect("ids");
        v.sort();
        v
    };
    let mut all = v.to_vec();
    all.sort();
    assert_eq!(ids("claim_ids"), all);
    assert_eq!(ids("named_claim_ids"), vec![v[2]]);
    assert_eq!(details["hull"], true);

    let (pl, agent) = (pool.clone(), p.agent);
    let out: Vec<(String, Option<i64>, Option<String>)> =
        fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
            stamp(&mut conn, &pl, agent).await;
            let out = sqlx::query_as(
                "SELECT outcome, readers_losing, admitted_by \
                   FROM public.epigraph_narrow_claims($1, 'private', 'undo')",
            )
            .bind(&all)
            .fetch_all(&mut *conn)
            .await
            .expect("narrow");
            (conn, out)
        })
        .await;
    assert_eq!(
        out,
        vec![
            (
                "narrowed".to_string(),
                Some(1),
                Some("undo_window".to_string())
            );
            3
        ],
        "the teammate loses them, admitted by the caller's own act"
    );
    for id in v {
        assert_eq!(tenancy(&pool, id).await, ("group".into(), p.home));
    }
}

/// A revision written while the share waits for its predecessor's row lock is
/// committed before the act reads on, so it goes along.
#[sqlx::test(migrations = "../../migrations")]
async fn a_successor_committed_while_the_share_waits_is_taken_along(pool: PgPool) {
    let p = person(&pool, "race").await;
    let v1 = p.draft(&pool, "v1").await;
    let v2 = p.draft(&pool, "v2, being written").await;
    let mut writer = pool.begin().await.expect("begin");
    sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
        .bind(v1)
        .execute(&mut *writer)
        .await
        .expect("supersede: retire v1");
    sqlx::query("UPDATE claims SET supersedes = $2 WHERE id = $1")
        .bind(v2)
        .bind(v1)
        .execute(&mut *writer)
        .await
        .expect("supersede: point v2 at it");
    let named = [v1];
    let act = share(&pool, &p, &named, true);
    let release = async {
        // Until the act is waiting on the writer.
        loop {
            let waiting: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                                 WHERE datname = current_database() \
                                   AND (wait_event_type = 'Lock' OR wait_event = 'PgSleep') \
                                   AND query LIKE '%epigraph_share_claims_with_team%')",
            )
            .fetch_one(&pool)
            .await
            .expect("pg_stat_activity");
            if waiting {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        writer.commit().await.expect("the supersede commits");
    };
    let (out, ()) = tokio::join!(act, release);
    assert_eq!(
        sorted(out),
        sorted(vec![row(v1, "shared", None), row(v2, "shared", Some(v1))])
    );
}

/// Two shares of one long chain, one from each end, at the same moment: one
/// takes it all, and the other, which waited, finds the claim it named no
/// longer private. Neither is broken off as a deadlock.
#[sqlx::test(migrations = "../../migrations")]
async fn two_shares_from_the_ends_of_one_chain_take_turns(pool: PgPool) {
    let p = person(&pool, "both-ends").await;
    for round in 0..5 {
        let mut chain = Vec::new();
        for i in 0..40 {
            chain.push(
                p.draft(&pool, &format!("chain {round}, revision {i}"))
                    .await,
            );
        }
        for pair in chain.windows(2) {
            supersedes(&pool, pair[1], pair[0]).await;
        }
        let (first, last) = ([chain[0]], [chain[39]]);
        let (a, b) = tokio::join!(
            share(&pool, &p, &first, true),
            share(&pool, &p, &last, true)
        );
        let (won, waited, named) = if a.len() == 40 {
            (a, b, last[0])
        } else {
            (b, a, first[0])
        };
        assert_eq!(won.len(), 40, "round {round}: {won:?}");
        assert!(
            won.iter().all(|(_, outcome, _)| outcome == "shared"),
            "round {round}: {won:?}"
        );
        assert_eq!(
            waited,
            vec![row(named, "refused_not_private", None)],
            "round {round}"
        );
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn more_than_500_rows_in_all_is_refused_whole(pool: PgPool) {
    let p = person(&pool, "many").await;
    let root = p.draft(&pool, "root").await;
    let mut old = Vec::new();
    for n in 0..500 {
        old.push(p.draft(&pool, &format!("revision {n}")).await);
    }
    let lineage = Uuid::new_v4();
    let link = |ids: Vec<Uuid>| {
        let pool = pool.clone();
        async move {
            sqlx::query("UPDATE claims SET step_lineage_id = $2 WHERE id = ANY($1)")
                .bind(ids)
                .bind(lineage)
                .execute(&pool)
                .await
                .expect("one step's revisions");
        }
    };
    let mut first = old[..499].to_vec();
    first.push(root);
    link(first).await;
    assert_eq!(
        share(&pool, &p, &[root], true).await.len(),
        500,
        "500 in all is allowed"
    );

    // One row larger, another person's.
    let q = person(&pool, "too-many").await;
    let mut ids = Vec::new();
    for n in 0..501 {
        ids.push(q.draft(&pool, &format!("revision {n} of q")).await);
    }
    let named = ids[0];
    link(ids).await;
    let (pl, agent, team) = (pool.clone(), q.agent, q.team);
    let err = fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
        stamp(&mut conn, &pl, agent).await;
        let err = share_on(&mut conn, &[named], team, true)
            .await
            .expect_err("501 rows");
        (conn, err)
    })
    .await;
    assert!(err.to_string().contains("VIS03"), "{err:?}");
    assert_eq!(tenancy(&pool, named).await, ("group".into(), q.home));
}

// ===========================================================================
// The precondition and the undo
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

fn undo() -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/456-undo.sql"),
    )
    .expect("456-undo.sql")
}

#[sqlx::test(migrations = false)]
async fn the_456_undo_returns_the_functions_below_456(pool: PgPool) {
    migrate(&pool, 455).await.expect("migrate below 456");
    let before = functions(&pool).await;
    migrate(&pool, 456).await.expect("migrate through 456");
    assert_ne!(functions(&pool).await, before, "CALIBRATION: 456 applied");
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
    migrate(&pool, 455).await.expect("migrate below 456");
    sqlx::raw_sql(
        "DO $f$ BEGIN EXECUTE replace(pg_get_functiondef(to_regprocedure( \
             'public.epigraph_share_claims_with_team(uuid[], uuid, text)')), \
             'AS $function$', 'AS $function$-- a foreign re-statement' || chr(10)); END $f$",
    )
    .execute(&pool)
    .await
    .expect("forge");
    let before = functions(&pool).await;
    let err = migrate(&pool, 456).await.expect_err("456 refuses");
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
    assert!(err.to_string().contains("nothing was changed"), "{err:?}");
    assert_eq!(functions(&pool).await, before);
}
