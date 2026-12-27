//! Migration 489: the typed retirement record says why (`retired_cause`), for
//! which operator the retirer acted (`retired_on_behalf_of`) and whether the
//! act wrote it (`retired_provenance`) (backlog de65d02f, partial).
//!
//! * A cause belongs to its kind, and none of the three stands without a kind.
//! * On an application session the operator and `live` are the database's word,
//!   taken once, by the statement that retires the claim.
//! * A privileged session keeps what it supplies; its retiring statement is
//!   `live` when it does not say.
//! * 446's rules (`SR02`, `SR04`, the clearing on a reopen and its audit)
//!   cover the three.
//! * The migration and its undo refuse over a body they do not name.
//!
//! The application arms run as `epigraph_app` under `SET SESSION AUTHORIZATION`.

#[path = "viewer_fixture.rs"]
mod fixture;

use sqlx::{Connection, Executor, PgConnection, PgPool};
use std::collections::BTreeSet;
use uuid::Uuid;

/// `(retired_kind, retired_cause, retired_on_behalf_of, retired_provenance)`.
type Extra = (Option<String>, Option<String>, Option<Uuid>, Option<String>);

const UNTYPED: Extra = (None, None, None, None);

async fn extra(pool: &PgPool, claim: Uuid) -> Extra {
    sqlx::query_as(
        "SELECT retired_kind, retired_cause, retired_on_behalf_of, retired_provenance \
           FROM claims WHERE id = $1",
    )
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("the claim's record")
}

fn rec(kind: &str, cause: Option<&str>, operator: Option<Uuid>, provenance: Option<&str>) -> Extra {
    (
        Some(kind.into()),
        cause.map(Into::into),
        operator,
        provenance.map(Into::into),
    )
}

#[track_caller]
fn assert_refused<T: std::fmt::Debug>(
    r: Result<T, sqlx::Error>,
    sqlstate: &str,
    needle: &str,
    what: &str,
) {
    match r {
        Err(sqlx::Error::Database(d)) => assert!(
            d.code().as_deref() == Some(sqlstate)
                && (d.message().contains(needle) || d.constraint() == Some(needle)),
            "{what}: expected {sqlstate} {needle}, got {:?} {}",
            d.code(),
            d.message()
        ),
        other => panic!("{what}: expected {sqlstate} {needle}, got {other:?}"),
    }
}

/// Run `f` on an `epigraph_app` connection stamped as `principal`, with
/// `group` readable and writable, then unstamp.
async fn as_app<F, Fut, T>(pool: &PgPool, principal: Uuid, group: Uuid, f: F) -> T
where
    F: FnOnce(sqlx::pool::PoolConnection<sqlx::Postgres>) -> Fut,
    Fut: std::future::Future<Output = (sqlx::pool::PoolConnection<sqlx::Postgres>, T)>,
{
    const STAMP: &str = "SELECT set_config('epigraph.principal_id', $1, false), \
                                set_config('epigraph.group_ids', $2, false), \
                                set_config('epigraph.writable_group_ids', $2, false)";
    fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        sqlx::query(STAMP)
            .bind(principal.to_string())
            .bind(group.to_string())
            .execute(&mut *conn)
            .await
            .expect("stamp");
        let (mut conn, out) = f(conn).await;
        sqlx::query(STAMP)
            .bind("")
            .bind("")
            .execute(&mut *conn)
            .await
            .expect("unstamp");
        (conn, out)
    })
    .await
}

/// `UPDATE claims SET <set> WHERE id = claim`.
async fn set(conn: &mut PgConnection, claim: Uuid, set: &str) -> Result<u64, sqlx::Error> {
    Ok(
        sqlx::query(&format!("UPDATE claims SET {set} WHERE id = $1"))
            .bind(claim)
            .execute(conn)
            .await?
            .rows_affected(),
    )
}

/// The assignments that retire a claim with a `kind`, plus `more`.
fn retiring(kind: &str, more: &str) -> String {
    format!(
        "is_current = false, embedding = NULL, embedding_3072 = NULL, retired_kind = '{kind}'{more}"
    )
}

/// A registered person, its personal group, and an agent live-linked to it.
async fn operated(pool: &PgPool, label: &str) -> (Uuid, Uuid, Uuid) {
    let (human, g) = fixture::seed_human_operator(pool, &format!("{label}-human")).await;
    let (agent, _) = fixture::seed_agent_with_group(pool, &format!("{label}-agent")).await;
    sqlx::query(
        "INSERT INTO operator_links (agent_id, operator_id, operator_group_id) VALUES ($1, $2, $3)",
    )
    .bind(agent)
    .bind(human)
    .bind(g)
    .execute(pool)
    .await
    .expect("link the agent");
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'writer')",
    )
    .bind(g)
    .bind(agent)
    .execute(pool)
    .await
    .expect("the link's writer row");
    (human, g, agent)
}

/// The reader says that no cause was given only of a revision recorded `live`
/// without one. A kind that takes no cause, a withdrawal (whose acts do not
/// record theirs) and a record of another provenance are not said to lack one.
#[sqlx::test(migrations = "../../migrations")]
async fn only_a_live_revision_without_a_cause_is_said_to_lack_one(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "k489-reader").await;
    let viewer = epigraph_db::visibility::Viewer::resolve(&pool, agent)
        .await
        .expect("resolve");
    for (kind, more, provenance, not_given) in [
        ("revision", "", Some("live"), true),
        (
            "revision",
            ", retired_cause = 'correction'",
            Some("live"),
            false,
        ),
        ("withdrawal", "", Some("live"), false),
        (
            "withdrawal",
            ", retired_cause = 'refuted'",
            Some("live"),
            false,
        ),
        ("identity", "", Some("live"), false),
        ("merge", "", Some("live"), false),
        ("revision", "", Some("backfilled"), false),
        ("revision", "", None, false),
    ] {
        let label = format!("{kind}{more} {provenance:?}");
        let claim = fixture::seed_group_claim(&pool, agent, group, &label).await;
        let mut conn = pool.acquire().await.expect("connection");
        set(&mut conn, claim, &retiring(kind, more))
            .await
            .expect("retire");
        sqlx::query("UPDATE claims SET retired_provenance = $2 WHERE id = $1")
            .bind(claim)
            .bind(provenance)
            .execute(&mut *conn)
            .await
            .expect("state the provenance");
        let r = epigraph_db::ClaimRepository::retirement_record(&mut *conn, &viewer, claim)
            .await
            .expect("read")
            .expect("a record");
        assert_eq!(
            (r.kind.as_str(), r.provenance.as_deref(), r.cause_not_given),
            (kind, provenance, not_given),
            "{label}"
        );
        assert_eq!(r.cause.is_some(), !more.is_empty(), "{label}");
    }
}

/// A cause belongs to its kind, a provenance is one of two words, and none of
/// the three stands without a kind. A privileged session, whose guard supplies
/// and clears nothing on an INSERT, meets the CHECKs themselves.
#[sqlx::test(migrations = "../../migrations")]
async fn each_column_is_checked_against_the_kind(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "rr489-check").await;
    let insert = |kind: Option<&'static str>, column: &'static str, value: String| {
        let pool = pool.clone();
        async move {
            let id = Uuid::new_v4();
            sqlx::query(&format!(
                "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, \
                                     owner_group_id, visibility, is_current, retired_kind, {column}) \
                 VALUES ($1, $1::text, sha256($1::text::bytea), 0.5, $2, $3, 'group', false, $4, {value})"
            ))
            .bind(id)
            .bind(agent)
            .bind(group)
            .bind(kind)
            .execute(&pool)
            .await
            .map(|_| id)
        }
    };
    const CAUSE: &str = "claims_retired_cause_by_kind";
    let of_kind = [
        (
            "revision",
            ["correction", "update", "restatement"].as_slice(),
        ),
        (
            "withdrawal",
            ["withdrawn", "refuted", "expired", "deprecated"].as_slice(),
        ),
        ("identity", [].as_slice()),
        ("merge", [].as_slice()),
        ("replaced", [].as_slice()),
    ];
    let all: Vec<&str> = of_kind
        .iter()
        .flat_map(|(_, c)| c.iter().copied())
        .collect();
    assert_eq!(all.len(), 7, "CALIBRATION");
    for (kind, own) in of_kind {
        for cause in all.iter().copied().chain(["because"]) {
            let r = insert(Some(kind), "retired_cause", format!("'{cause}'")).await;
            if own.contains(&cause) {
                r.unwrap_or_else(|e| panic!("{kind}/{cause}: {e}"));
            } else {
                assert_refused(r, "23514", CAUSE, &format!("{kind}/{cause}"));
            }
        }
    }
    for p in ["live", "backfilled"] {
        insert(Some("merge"), "retired_provenance", format!("'{p}'"))
            .await
            .unwrap_or_else(|e| panic!("{p}: {e}"));
    }
    const PROVENANCE: &str = "claims_retired_provenance_known";
    let r = insert(Some("merge"), "retired_provenance", "'guessed'".into()).await;
    assert_refused(r, "23514", PROVENANCE, "an unknown provenance");

    // Without a kind: each CHECK refuses, not only a false comparison.
    for (column, value, constraint) in [
        ("retired_cause", "'correction'".to_string(), CAUSE),
        ("retired_provenance", "'live'".to_string(), PROVENANCE),
        (
            "retired_on_behalf_of",
            format!("'{agent}'"),
            "claims_retired_on_behalf_of_typed",
        ),
    ] {
        let r = insert(None, column, value).await;
        assert_refused(r, "23514", constraint, &format!("{column} with no kind"));
    }
}

/// On an application session the retiring statement records the retirer's
/// operator and `live`, whatever it supplied. A retirer with no live link
/// records no operator. The cause is the writer's.
#[sqlx::test(migrations = "../../migrations")]
async fn the_application_records_the_operator_and_live(pool: PgPool) {
    let (human, g, agent) = operated(&pool, "rr489-live").await;
    let forged = format!(
        ", retired_cause = 'update', retired_on_behalf_of = '{agent}', \
           retired_provenance = 'backfilled'"
    );
    for (what, more, cause) in [
        ("silent", "", None),
        ("supplied", forged.as_str(), Some("update")),
    ] {
        let c = fixture::seed_group_claim(&pool, agent, g, &format!("rr489-live: {what}")).await;
        let sql = retiring("revision", more);
        let n = as_app(&pool, agent, g, |mut conn| async move {
            let n = set(&mut conn, c, &sql).await;
            (conn, n)
        })
        .await;
        assert_eq!(n.unwrap_or_else(|e| panic!("{what}: {e}")), 1);
        assert_eq!(
            extra(&pool, c).await,
            rec("revision", cause, Some(human), Some("live")),
            "{what}"
        );
    }

    // The person itself, and an agent no person operates.
    let (alone, ag) = fixture::seed_agent_with_group(&pool, "rr489-alone").await;
    for (principal, group) in [(human, g), (alone, ag)] {
        let c = fixture::seed_group_claim(&pool, principal, group, "rr489-live: own").await;
        let sql = retiring("withdrawal", &format!(", retired_on_behalf_of = '{human}'"));
        let n = as_app(&pool, principal, group, |mut conn| async move {
            let n = set(&mut conn, c, &sql).await;
            (conn, n)
        })
        .await;
        assert_eq!(n.expect("withdraw"), 1);
        assert_eq!(
            extra(&pool, c).await,
            rec("withdrawal", None, None, Some("live"))
        );
    }
}

/// On a `claims:admin` borrow the recorded retirer is the borrow's caller, so
/// the operator is the caller's, not the session principal's. The lookup of the
/// caller is another migration's, so a stand-in is written here.
#[sqlx::test(migrations = "../../migrations")]
async fn a_borrow_records_the_operator_of_its_caller(pool: PgPool) {
    let (server_human, g, server) = operated(&pool, "rr489-borrow-server").await;
    let (human, _, caller) = operated(&pool, "rr489-borrow-caller").await;
    let borrowed = fixture::seed_group_claim(&pool, server, g, "rr489-borrow: x").await;
    let own = fixture::seed_group_claim(&pool, server, g, "rr489-borrow: own").await;
    pool.execute(
        format!(
            "CREATE OR REPLACE FUNCTION public.epigraph_admin_borrow_caller(p_claim uuid) \
             RETURNS uuid LANGUAGE sql STABLE SECURITY DEFINER \
             SET search_path = pg_catalog, pg_temp AS \
             $$ SELECT '{caller}'::uuid WHERE p_claim = '{borrowed}'::uuid $$"
        )
        .as_str(),
    )
    .await
    .expect("a stand-in for the recorded caller");
    for (claim, by, operator) in [(borrowed, caller, human), (own, server, server_human)] {
        let sql = retiring("withdrawal", "");
        let n = as_app(&pool, server, g, |mut conn| async move {
            let n = set(&mut conn, claim, &sql).await;
            (conn, n)
        })
        .await;
        assert_eq!(n.expect("withdraw"), 1);
        let got: (Option<Uuid>, Option<Uuid>) =
            sqlx::query_as("SELECT retired_by, retired_on_behalf_of FROM claims WHERE id = $1")
                .bind(claim)
                .fetch_one(&pool)
                .await
                .expect("the record");
        assert_eq!(got, (Some(by), Some(operator)));
    }
}

/// A retirer that is its own operator acts for nobody else, so none is
/// recorded, on either session. `operator_links` refuses such a link, so the
/// refusal is taken away here: the record does not rest on it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_retirer_that_is_its_own_operator_records_none(pool: PgPool) {
    let (human, g) = fixture::seed_human_operator(&pool, "rr489-self").await;
    pool.execute("ALTER TABLE operator_links DROP CONSTRAINT operator_links_not_self")
        .await
        .expect("drop the link table's own refusal");
    sqlx::query(
        "INSERT INTO operator_links (agent_id, operator_id, operator_group_id) VALUES ($1, $1, $2)",
    )
    .bind(human)
    .bind(g)
    .execute(&pool)
    .await
    .expect("a link to itself");
    let operator: Option<Uuid> =
        sqlx::query_scalar("SELECT operator_id FROM public.epigraph_operator_actor($1)")
            .bind(human)
            .fetch_optional(&pool)
            .await
            .expect("the operator");
    assert_eq!(operator, Some(human), "CALIBRATION: the link is live");

    let app = fixture::seed_group_claim(&pool, human, g, "rr489-self: app").await;
    let sql = retiring("withdrawal", "");
    let n = as_app(&pool, human, g, |mut conn| async move {
        let n = set(&mut conn, app, &sql).await;
        (conn, n)
    })
    .await;
    assert_eq!(n.expect("withdraw"), 1);
    let privileged = fixture::seed_group_claim(&pool, human, g, "rr489-self: priv").await;
    let sql = retiring("withdrawal", &format!(", retired_by = '{human}'"));
    let mut conn = pool.acquire().await.expect("acquire");
    assert_eq!(set(&mut conn, privileged, &sql).await.expect("withdraw"), 1);
    for c in [app, privileged] {
        assert_eq!(
            extra(&pool, c).await,
            rec("withdrawal", None, None, Some("live"))
        );
    }
}

/// A revision is written in two statements. The second one, which points it at
/// its successor, keeps the operator the first recorded, though the link has
/// ended in between.
#[sqlx::test(migrations = "../../migrations")]
async fn the_second_statement_of_a_revision_keeps_the_operator(pool: PgPool) {
    let (human, g, agent) = operated(&pool, "rr489-two").await;
    let x = fixture::seed_group_claim(&pool, agent, g, "rr489-two: x").await;
    let y = fixture::seed_group_claim(&pool, agent, g, "rr489-two: y").await;
    let mut tx = pool.begin().await.expect("begin");
    let app = format!(
        "SET LOCAL SESSION AUTHORIZATION epigraph_app; \
         SET LOCAL epigraph.principal_id = '{agent}'; \
         SET LOCAL epigraph.group_ids = '{g}'; \
         SET LOCAL epigraph.writable_group_ids = '{g}'"
    );
    sqlx::raw_sql(&app).execute(&mut *tx).await.expect("stamp");
    let first = retiring("revision", ", retired_cause = 'correction'");
    assert_eq!(set(&mut tx, x, &first).await.expect("retire x"), 1);
    sqlx::raw_sql("RESET SESSION AUTHORIZATION")
        .execute(&mut *tx)
        .await
        .expect("back to the owner");
    let n = sqlx::query("UPDATE operator_links SET retired = true WHERE agent_id = $1")
        .bind(agent)
        .execute(&mut *tx)
        .await
        .expect("end the link")
        .rows_affected();
    assert_eq!(n, 1, "CALIBRATION: the link ended");
    sqlx::raw_sql(&app).execute(&mut *tx).await.expect("stamp");
    let point = format!("retired_into = '{y}', retired_provenance = 'backfilled'");
    // Supplied or not, the statement keeps what the first recorded.
    assert_eq!(set(&mut tx, x, &point).await.expect("point x at y"), 1);
    tx.commit().await.expect("commit");
    assert_eq!(
        extra(&pool, x).await,
        rec("revision", Some("correction"), Some(human), Some("live"))
    );
}

/// A privileged statement that retires a claim is `live`, for the operator of
/// the retirer it names, unless it says otherwise. One that types a claim
/// retired earlier is left as supplied.
#[sqlx::test(migrations = "../../migrations")]
async fn a_privileged_session_keeps_what_it_supplies(pool: PgPool) {
    let (human, g, agent) = operated(&pool, "rr489-priv").await;
    let (other, _) = fixture::seed_agent_with_group(&pool, "rr489-priv-other").await;
    let mut conn = pool.acquire().await.expect("acquire");
    let by = format!(", retired_by = '{agent}'");
    for (what, more, want) in [
        ("no retirer named", String::new(), (None, "live")),
        ("the retirer named", by.clone(), (Some(human), "live")),
        (
            "both supplied",
            format!("{by}, retired_on_behalf_of = '{other}', retired_provenance = 'backfilled'"),
            (Some(other), "backfilled"),
        ),
    ] {
        let c = fixture::seed_group_claim(&pool, agent, g, &format!("rr489-priv: {what}")).await;
        let n = set(&mut conn, c, &retiring("withdrawal", &more)).await;
        assert_eq!(n.unwrap_or_else(|e| panic!("{what}: {e}")), 1);
        assert_eq!(
            extra(&pool, c).await,
            rec("withdrawal", None, want.0, Some(want.1)),
            "{what}"
        );
    }

    let c = fixture::seed_group_claim(&pool, agent, g, "rr489-priv: typed later").await;
    let retire = "is_current = false, embedding = NULL, embedding_3072 = NULL";
    assert_eq!(set(&mut conn, c, retire).await.expect("retire"), 1);
    assert_eq!(extra(&pool, c).await, UNTYPED, "no kind, no record");
    let typing = format!("retired_kind = 'withdrawal'{by}");
    assert_eq!(set(&mut conn, c, &typing).await.expect("type it"), 1);
    assert_eq!(
        extra(&pool, c).await,
        rec("withdrawal", None, None, None),
        "typing says nothing of who the retirer acted for, or of live"
    );
}

/// A reopen takes all three away on either session, whether the statement
/// leaves the record, clears 398's four columns only, or clears the kind of a
/// claim that stays retired; and the audited prior record has all seven.
#[sqlx::test(migrations = "../../migrations")]
async fn a_reopen_clears_the_three_and_audits_them(pool: PgPool) {
    let (human, g, agent) = operated(&pool, "rr489-reopen").await;
    let clearing = format!(
        "is_current = true, {}",
        epigraph_db::repos::claim::RETIREMENT_RECORD_CLEAR_SQL
    );
    let retire = retiring(
        "revision",
        &format!(", retired_cause = 'restatement', retired_by = '{agent}', retired_at = now()"),
    );
    let mut conn = pool.acquire().await.expect("acquire");
    for (form, sql) in [("bare", "is_current = true"), ("clearing", &clearing)] {
        for by_app in [true, false] {
            let what = format!("{form}, by the application: {by_app}");
            let c = fixture::seed_group_claim(&pool, agent, g, &what).await;
            assert_eq!(set(&mut conn, c, &retire).await.expect("retire"), 1);
            let whole = rec("revision", Some("restatement"), Some(human), Some("live"));
            assert_eq!(extra(&pool, c).await, whole, "CALIBRATION: {what}");
            let n = if by_app {
                as_app(&pool, agent, g, |mut conn| async move {
                    let n = set(&mut conn, c, sql).await;
                    (conn, n)
                })
                .await
            } else {
                set(&mut conn, c, sql).await
            };
            assert_eq!(n.unwrap_or_else(|e| panic!("{what}: {e}")), 1);
            assert_eq!(extra(&pool, c).await, UNTYPED, "{what}");
            let prior: serde_json::Value = sqlx::query_scalar(
                "SELECT details -> 'prior' FROM security_events \
                  WHERE event_type = 'claim.reopen.transitional' \
                    AND details ->> 'claim_id' = $1::text",
            )
            .bind(c)
            .fetch_one(&pool)
            .await
            .expect("one audit row");
            assert_eq!(prior.as_object().expect("object").len(), 7, "{prior}");
            assert_eq!(prior["retired_kind"], "revision");
            assert_eq!(prior["retired_by"], agent.to_string());
            assert_eq!(prior["retired_cause"], "restatement");
            assert_eq!(prior["retired_on_behalf_of"], human.to_string());
            assert_eq!(prior["retired_provenance"], "live");
        }
    }

    let c = fixture::seed_group_claim(&pool, agent, g, "rr489-reopen: untyped").await;
    assert_eq!(set(&mut conn, c, &retire).await.expect("retire"), 1);
    let four = epigraph_db::repos::claim::RETIREMENT_RECORD_CLEAR_SQL;
    assert_eq!(set(&mut conn, c, four).await.expect("untype"), 1);
    assert_eq!(extra(&pool, c).await, UNTYPED, "still retired, untyped");
}

/// `SR02` and `SR04` cover the three: an application session changes none of
/// them on a claim already retired, and no session sets one on a current claim.
#[sqlx::test(migrations = "../../migrations")]
async fn a_later_write_changes_none_of_the_three(pool: PgPool) {
    let (human, g, agent) = operated(&pool, "rr489-later").await;
    let c = fixture::seed_group_claim(&pool, agent, g, "rr489-later: retired").await;
    let current = fixture::seed_group_claim(&pool, agent, g, "rr489-later: current").await;
    let sql = retiring("revision", ", retired_cause = 'correction'");
    let changes = [
        "retired_cause = 'update'".to_string(),
        "retired_cause = NULL".to_string(),
        // In the retiring transaction the second statement may name only the
        // successor; a changed cause beside it is a changed record.
        format!("retired_into = '{current}', retired_cause = 'update'"),
    ];
    let (same_tx, later) = as_app(&pool, agent, g, |mut conn| {
        let changes = changes.clone();
        async move {
            let mut tx = conn.begin().await.expect("begin");
            assert_eq!(set(&mut tx, c, &sql).await.expect("retire"), 1);
            let mut same_tx = Vec::new();
            for change in &changes {
                let mut sp = tx.begin().await.expect("savepoint");
                same_tx.push(set(&mut sp, c, change).await);
            }
            tx.commit().await.expect("commit");
            let mut later = Vec::new();
            for change in &changes {
                later.push(set(&mut conn, c, change).await);
            }
            (conn, (same_tx, later))
        }
    })
    .await;
    for (rs, when) in [(same_tx, "same transaction"), (later, "later")] {
        assert_eq!(rs.len(), changes.len());
        for (r, change) in rs.into_iter().zip(&changes) {
            assert_refused(r, "42501", "SR02: ", &format!("{when}: {change}"));
        }
    }
    let whole = rec("revision", Some("correction"), Some(human), Some("live"));
    assert_eq!(extra(&pool, c).await, whole);

    let mut conn = pool.acquire().await.expect("acquire");
    for one in [
        "retired_cause = 'correction'",
        "retired_on_behalf_of = agent_id",
        "retired_provenance = 'live'",
    ] {
        let r = set(&mut conn, current, one).await;
        assert_refused(r, "55000", "SR04: ", one);
    }
    assert_eq!(extra(&pool, current).await, UNTYPED);
}

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");
const FILE: &str = "migrations/489_retirement_cause_operator_provenance.sql";
const UNDO: &str = "docs/runbooks/489-undo.sql";

async fn migrate_to(pool: &PgPool, max: i64) {
    let migrator = sqlx::migrate::Migrator {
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
    migrator.run(&mut *conn).await.expect("migrate");
    // 001's pg_dump header leaves session-level SETs behind.
    conn.execute("RESET ALL").await.expect("RESET ALL");
}

fn repo_file(rel: &str) -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(rel),
    )
    .unwrap_or_else(|e| panic!("{rel}: {e}"))
}

/// Every function (body, owner, settings, grants, comment) and trigger of
/// `public`, and `claims`' columns and constraints.
async fn state(pool: &PgPool) -> BTreeSet<String> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT 'fn ' || p.oid::regprocedure::text || ' ' || md5(p.prosrc) || ' ' \
                || p.proowner::regrole::text || ' ' || COALESCE(p.proconfig::text, '-') || ' ' \
                || COALESCE(p.proacl::text, '-') || ' ' \
                || COALESCE(obj_description(p.oid, 'pg_proc'), '-') \
           FROM pg_proc p WHERE p.pronamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'trg ' || pg_get_triggerdef(t.oid) \
           FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid \
          WHERE NOT t.tgisinternal AND c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'con ' || conname || ' ' || pg_get_constraintdef(oid) \
           FROM pg_constraint WHERE conrelid = 'claims'::regclass \
         UNION ALL \
         SELECT 'col ' || attname || ' ' || format_type(atttypid, atttypmod) || ' ' || attnotnull \
           FROM pg_attribute \
          WHERE attrelid = 'claims'::regclass AND attnum > 0 AND NOT attisdropped",
    )
    .fetch_all(pool)
    .await
    .expect("read the catalog");
    rows.into_iter().collect()
}

/// Run a script on one connection; on a refusal end the transaction it, or its
/// own BEGIN, left open.
async fn script(pool: &PgPool, rel: &str) -> Result<(), sqlx::Error> {
    let mut conn = pool.acquire().await.expect("acquire");
    let own_tx = rel == FILE;
    if own_tx {
        conn.execute("BEGIN").await.expect("BEGIN");
    }
    let r = sqlx::raw_sql(&repo_file(rel)).execute(&mut *conn).await;
    let end = match (&r, own_tx) {
        (Ok(_), true) => "COMMIT",
        (Ok(_), false) => return Ok(()),
        (Err(_), _) => "ROLLBACK",
    };
    conn.execute(end).await.expect(end);
    r.map(drop)
}

/// 489 changes no row, and over itself nothing. It and its undo refuse over
/// another body of any of the three functions. The undo, run twice, leaves the
/// state below it, 489 re-applies, and 440's and 398's undos need it first.
#[sqlx::test(migrations = false)]
async fn it_refuses_another_body_and_its_undo_restores_the_state_below(pool: PgPool) {
    // The release below 489, whatever lands between.
    let below = MIGRATOR
        .migrations
        .iter()
        .map(|m| m.version)
        .filter(|v| *v < 489)
        .max()
        .expect("a migration below 489");
    migrate_to(&pool, below).await;
    let before = state(&pool).await;
    let (agent, group) = fixture::seed_agent_with_group(&pool, "rr489-undo").await;
    let old = fixture::seed_group_claim(&pool, agent, group, "rr489-undo: old").await;
    let mut conn = pool.acquire().await.expect("acquire");
    set(&mut conn, old, &retiring("withdrawal", ""))
        .await
        .expect("retired before 489");
    drop(conn);

    let functions = [
        "public.epigraph_claims_retirement_record_guard()",
        "public.epigraph_claims_retirement_record_integrity()",
        "public.epigraph_claims_reopen_audit()",
    ];
    // Over each function altered in turn, `rel` refuses and changes nothing.
    async fn refuses_altered(pool: &PgPool, functions: &[&str], rel: &str) {
        for f in functions {
            let def: String = sqlx::query_scalar("SELECT pg_get_functiondef($1::regprocedure)")
                .bind(f)
                .fetch_one(pool)
                .await
                .expect("definition");
            let altered = def.replacen("\nBEGIN\n", "\nBEGIN\n    -- a later delta\n", 1);
            assert_ne!(altered, def, "CALIBRATION: {f} was altered");
            sqlx::raw_sql(&altered).execute(pool).await.expect("alter");
            let found = state(pool).await;
            assert_refused(
                script(pool, rel).await,
                "55000",
                f,
                &format!("{rel} over {f}"),
            );
            assert_eq!(state(pool).await, found, "{rel} over {f}: nothing changed");
            sqlx::raw_sql(&def).execute(pool).await.expect("restore");
        }
    }
    refuses_altered(&pool, &functions, FILE).await;
    assert_eq!(state(&pool).await, before);

    migrate_to(&pool, 489).await;
    let through = state(&pool).await;
    let added: Vec<&String> = through.difference(&before).collect();
    assert_eq!(
        added.len(),
        13,
        "CALIBRATION: three columns, three CHECKs, three functions, four triggers: {added:?}"
    );
    assert_eq!(before.difference(&through).count(), 7, "re-stated in place");
    assert_eq!(
        extra(&pool, old).await,
        rec("withdrawal", None, None, None),
        "a claim retired before 489 says nothing"
    );
    script(&pool, FILE).await.expect("489 over itself");
    assert_eq!(state(&pool).await, through, "489 over itself is a no-op");

    for (undo, needle, code) in [
        ("docs/runbooks/440-undo.sql", functions[0], "55000"),
        ("docs/runbooks/398-undo.sql", "retired_", "2BP01"),
    ] {
        assert_refused(script(&pool, undo).await, code, needle, undo);
        assert_eq!(state(&pool).await, through, "{undo} first is a no-op");
    }
    refuses_altered(&pool, &functions, UNDO).await;
    assert_eq!(state(&pool).await, through);

    for run in ["first", "second"] {
        script(&pool, UNDO)
            .await
            .unwrap_or_else(|e| panic!("the {run} run of the undo applies: {e}"));
        assert_eq!(state(&pool).await, before, "after the {run} run");
    }
    script(&pool, FILE).await.expect("489 re-applies");
    assert_eq!(state(&pool).await, through, "489 re-applied");
    for undo in [
        UNDO,
        "docs/runbooks/446-undo.sql",
        "docs/runbooks/440-undo.sql",
    ] {
        script(&pool, undo)
            .await
            .unwrap_or_else(|e| panic!("{undo} in order: {e}"));
    }
}
