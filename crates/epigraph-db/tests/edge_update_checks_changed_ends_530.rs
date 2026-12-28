//! Migration 530: an UPDATE of an edge checks the ends it changes, and both
//! ends when it changes the edge's audience or its declaration.
//!
//! * an edge with an end the session does not read, or an end that is gone, can
//!   be ended and edited; under 001's body (`530-undo.sql`) it cannot;
//! * no UPDATE gives an edge an end that does not exist or that the session does
//!   not read, whichever part of the end changes;
//! * an edge whose private end is gone never gets a wider audience; it can get a
//!   co-owner, and it keeps what it declares;
//! * an INSERT, `ON CONFLICT DO UPDATE` included, checks both ends;
//! * the check runs after every trigger that computes the audience;
//! * `docs/runbooks/530-undo.sql`, and both files over another body.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use sqlx::PgPool;
use uuid::Uuid;

const FILE: &str = "migrations/530_edge_update_checks_changed_ends.sql";
const UNDO: &str = "docs/runbooks/530-undo.sql";
/// 538 hides rows that edges name, so 530's undo is refused while it is applied.
const UNDO_538: &str = "docs/runbooks/538-undo.sql";
const REFUSED: Option<&str> = Some("23503");

type End<'a> = (Uuid, &'a str);

/// The SQLSTATE of a refusal, `None` when the statement ran.
fn code<T>(r: &Result<T, sqlx::Error>) -> Option<String> {
    r.as_ref().err().map(|e| {
        e.as_database_error()
            .and_then(|d| d.code())
            .unwrap_or_else(|| panic!("not a database error: {e}"))
            .into_owned()
    })
}

/// A file of this repository, in one transaction (an undo brings its own).
async fn apply(pool: &PgPool, path: &str) -> Result<(), sqlx::Error> {
    let sql = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(path),
    )
    .unwrap_or_else(|e| panic!("{path}: {e}"));
    let mut conn = pool.acquire().await.expect("acquire");
    let ran = sqlx::raw_sql(&sql).execute(&mut *conn).await;
    sqlx::raw_sql("ROLLBACK; RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("leave a refused transaction");
    ran.map(|_| ())
}

async fn scoped(pool: &PgPool) -> ScopedPool {
    let url = fixture::database_url_for(pool).await;
    ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
        .await
        .expect("the application role")
}

async fn edge(pool: &PgPool, source: End<'_>, target: End<'_>) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, $2, $3, $4, 'relates_to') RETURNING id",
    )
    .bind(source.0)
    .bind(source.1)
    .bind(target.0)
    .bind(target.1)
    .fetch_one(pool)
    .await
    .expect("seed an edge")
}

/// A row the application role never reads (485: maintenance only).
async fn hidden_task(pool: &PgPool) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO tasks (description, task_type) VALUES ('a task', 'check') RETURNING id",
    )
    .fetch_one(pool)
    .await
    .expect("seed a task")
}

async fn activity(pool: &PgPool, agent: Uuid) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO activities (activity_type, started_at, agent_id) \
         VALUES ('ingestion', now(), $1) RETURNING id",
    )
    .bind(agent)
    .fetch_one(pool)
    .await
    .expect("seed an activity")
}

async fn private_frame(pool: &PgPool, group: Uuid) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses, owner_group_id, visibility) \
         VALUES ($1, ARRAY['a','b'], $2, 'group') RETURNING id",
    )
    .bind(format!("frame {}", Uuid::new_v4()))
    .bind(group)
    .fetch_one(pool)
    .await
    .expect("seed a private frame")
}

/// Delete a row of a type whose delete leaves its edges behind.
async fn remove(pool: &PgPool, table: &str, id: Uuid, edge: Uuid) {
    sqlx::query(&format!("DELETE FROM {table} WHERE id = $1"))
        .bind(id)
        .execute(pool)
        .await
        .expect("delete the end");
    let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM edges WHERE id = $1")
        .bind(edge)
        .fetch_one(pool)
        .await
        .expect("count");
    assert_eq!(kept, 1, "CALIBRATION: deleting from {table} left the edge");
}

/// `(visibility, owner, co-owner)` and both ends.
type Stored = (String, Uuid, Option<Uuid>, Uuid, String, Uuid, String);

async fn stored(pool: &PgPool, edge: Uuid) -> Stored {
    sqlx::query_as(
        "SELECT visibility::text, owner_group_id, co_owner_group_id, source_id, \
                source_type::text, target_id, target_type::text FROM edges WHERE id = $1",
    )
    .bind(edge)
    .fetch_one(pool)
    .await
    .expect("the edge")
}

/// `UPDATE edges SET <set> WHERE id = $1`, committed, as `viewer` on the
/// application role; `$2` is `arg`. A refusal is the SQLSTATE; one row otherwise.
async fn update_as(
    app: &ScopedPool,
    viewer: &Viewer,
    edge: Uuid,
    set: &str,
    arg: Uuid,
) -> Option<String> {
    let mut tx = app.begin_as(viewer).await.expect("stamped tx");
    let ran = sqlx::query(&format!(
        "UPDATE edges SET {set} WHERE id = $1 AND $2::uuid IS NOT NULL"
    ))
    .bind(edge)
    .bind(arg)
    .execute(&mut *tx)
    .await;
    if let Ok(done) = &ran {
        assert_eq!(done.rows_affected(), 1, "{set}: the caller's own edge");
        tx.commit().await.expect("commit");
    }
    code(&ran)
}

const EDITS: [&str; 2] = [
    "valid_to = now()",
    "properties = properties || '{\"note\": \"edited\"}'",
];

/// Ending and editing an edge asks nothing of the ends it leaves alone: one the
/// caller does not read, and one that is gone. Under 001's body both are
/// refused, and the edge can never be ended.
#[sqlx::test(migrations = "../../migrations")]
async fn an_edge_with_an_unread_or_missing_end_can_be_ended_and_edited(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "edge-530-edit").await;
    let claim = fixture::seed_group_claim(&pool, agent, group, "the caller's claim").await;
    let task = hidden_task(&pool).await;
    let gone = activity(&pool, agent).await;
    let edges = [
        edge(&pool, (claim, "claim"), (task, "task")).await,
        edge(&pool, (task, "task"), (claim, "claim")).await,
        edge(&pool, (claim, "claim"), (gone, "activity")).await,
        edge(&pool, (gone, "activity"), (claim, "claim")).await,
    ];
    remove(&pool, "activities", gone, edges[2]).await;
    let app = scoped(&pool).await;
    let viewer = Viewer::resolve(&pool, agent).await.expect("viewer");

    apply(&pool, UNDO_538).await.expect("538's undo");
    for (body, file, expected) in [("001", UNDO, REFUSED), ("530", FILE, None)] {
        apply(&pool, file).await.expect(body);
        for (n, e) in edges.into_iter().enumerate() {
            let before = stored(&pool, e).await;
            for set in EDITS {
                assert_eq!(
                    update_as(&app, &viewer, e, set, claim).await.as_deref(),
                    expected,
                    "{body}'s body, edge {n}, {set}"
                );
            }
            assert_eq!(stored(&pool, e).await, before, "ends and audience stay");
        }
    }
}

/// An end that changes is checked as the caller: a missing row, a row the caller
/// does not read, and a real id under another type are refused on either side,
/// and the edge stays as it was. The end that stays is not looked up.
#[sqlx::test(migrations = "../../migrations")]
async fn an_update_never_gives_an_edge_a_bad_end(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "edge-530-repoint").await;
    let claim = fixture::seed_group_claim(&pool, agent, group, "one claim").await;
    let other = fixture::seed_group_claim(&pool, agent, group, "another claim").await;
    let act = activity(&pool, agent).await;
    let missing = Uuid::new_v4();
    let task = hidden_task(&pool).await;
    let app = scoped(&pool).await;
    let viewer = Viewer::resolve(&pool, agent).await.expect("viewer");

    for (side, still) in [("source", "target"), ("target", "source")] {
        // The changing side is the activity, so the audience (the claim's) stays
        // and only the end itself is in question.
        let e = if side == "source" {
            edge(&pool, (act, "activity"), (claim, "claim")).await
        } else {
            edge(&pool, (claim, "claim"), (act, "activity")).await
        };
        let before = stored(&pool, e).await;
        for (set, arg) in [
            (format!("{side}_id = $2"), missing),
            (format!("{side}_id = $2, {side}_type = 'task'"), task),
            (format!("{side}_type = 'agent'"), claim),
            // A swap moves the bad id of one side to the other.
            (
                format!(
                    "{side}_id = {still}_id, {side}_type = {still}_type, \
                         {still}_id = $2, {still}_type = 'activity'"
                ),
                missing,
            ),
        ] {
            assert_eq!(
                update_as(&app, &viewer, e, &set, arg).await.as_deref(),
                REFUSED,
                "{set}"
            );
            assert_eq!(stored(&pool, e).await, before, "{set}");
        }

        // The other end, with this one unreadable: a claim the caller reads.
        let e = if side == "source" {
            edge(&pool, (claim, "claim"), (task, "task")).await
        } else {
            edge(&pool, (task, "task"), (claim, "claim")).await
        };
        assert_eq!(
            update_as(&app, &viewer, e, &format!("{side}_id = $2"), other).await,
            None,
            "re-point the {side} end to a claim the caller reads"
        );
        let after = stored(&pool, e).await;
        assert_eq!(if side == "source" { after.3 } else { after.5 }, other);
        assert_eq!(after.1, group, "still the caller's group");
    }
}

/// An edge whose private end is gone keeps that end's group. The re-meet counts
/// a missing row as public, so each of these would show the edge to more
/// readers; each is refused, as it was before 530, even for a superuser.
#[sqlx::test(migrations = "../../migrations")]
async fn a_missing_private_end_never_widens_an_edge(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "edge-530-a").await;
    let (_, other_group) = fixture::seed_agent_with_group(&pool, "edge-530-b").await;
    let claim = fixture::seed_group_claim(&pool, agent, group, "a group claim").await;
    let public = fixture::seed_public_claim(&pool, agent, "a public claim").await;

    for frame_first in [true, false] {
        let frame = private_frame(&pool, other_group).await;
        let pair = |c: Uuid| {
            if frame_first {
                ((frame, "frame"), (c, "claim"))
            } else {
                ((c, "claim"), (frame, "frame"))
            }
        };
        let (s, t) = pair(claim);
        let shared = edge(&pool, s, t).await;
        let (s, t) = pair(public);
        let theirs = edge(&pool, s, t).await;
        let (_, owner, co, ..) = stored(&pool, shared).await;
        assert!(
            [Some(owner), co].contains(&Some(group))
                && [Some(owner), co].contains(&Some(other_group)),
            "CALIBRATION: owned by both groups"
        );
        assert_eq!(stored(&pool, theirs).await.1, other_group, "CALIBRATION");
        remove(&pool, "frames", frame, shared).await;

        let side = if frame_first { "target" } else { "source" };
        for (e, sql) in [
            // Names an end without changing it: the audience is computed again.
            (
                shared,
                format!("UPDATE edges SET {side}_id = {side}_id WHERE id = $1"),
            ),
            // From the public claim to the group's one.
            (
                theirs,
                format!("UPDATE edges SET {side}_id = '{claim}' WHERE id = $1"),
            ),
        ] {
            let before = stored(&pool, e).await;
            let ran = sqlx::query(&sql).bind(e).execute(&pool).await;
            assert_eq!(code(&ran).as_deref(), REFUSED, "{sql}");
            assert_eq!(stored(&pool, e).await, before, "{sql}");
        }
        // Audience columns written directly, no end named.
        let before = stored(&pool, shared).await;
        let ran = sqlx::query(
            "UPDATE edges SET owner_group_id = $2, co_owner_group_id = NULL WHERE id = $1",
        )
        .bind(shared)
        .bind(group)
        .execute(&pool)
        .await;
        assert_eq!(code(&ran).as_deref(), REFUSED, "a direct re-stamp");
        assert_eq!(stored(&pool, shared).await, before);

        // Neither statement above depends on the edit being refused outright.
        let ran = sqlx::query("UPDATE edges SET valid_to = now() WHERE id = ANY($1)")
            .bind(vec![shared, theirs])
            .execute(&pool)
            .await;
        assert_eq!(code(&ran), None, "both can be ended");
        assert_eq!(stored(&pool, shared).await, before);
    }
}

/// A private edge with a missing end takes a co-owner, which only removes
/// readers, and not another owner in place of one it has.
#[sqlx::test(migrations = "../../migrations")]
async fn a_missing_end_does_not_stop_a_narrowing_by_a_co_owner(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "edge-530-n").await;
    let (_, second) = fixture::seed_agent_with_group(&pool, "edge-530-m").await;
    let (_, third) = fixture::seed_agent_with_group(&pool, "edge-530-o").await;
    let claim = fixture::seed_group_claim(&pool, agent, group, "a group claim").await;
    let gone = activity(&pool, agent).await;
    let e = edge(&pool, (claim, "claim"), (gone, "activity")).await;
    remove(&pool, "activities", gone, e).await;
    let set = |owner: Uuid, co: Option<Uuid>| {
        sqlx::query("UPDATE edges SET owner_group_id = $2, co_owner_group_id = $3 WHERE id = $1")
            .bind(e)
            .bind(owner)
            .bind(co)
            .execute(&pool)
    };
    let ran = sqlx::query("UPDATE edges SET visibility = 'public' WHERE id = $1")
        .bind(e)
        .execute(&pool)
        .await;
    assert_eq!(
        code(&ran).as_deref(),
        REFUSED,
        "public, under the same owner"
    );
    for (owner, co, expected) in [
        (second, None, REFUSED),
        (second, Some(third), REFUSED),
        (group, Some(second), None),
        (group, Some(third), REFUSED),
        (second, None, REFUSED),
        (group, None, REFUSED),
    ] {
        let ran = set(owner, co).await;
        assert_eq!(code(&ran).as_deref(), expected, "{owner} {co:?}");
    }
    let (visibility, owner, co, ..) = stored(&pool, e).await;
    assert_eq!(
        (visibility.as_str(), owner, co),
        ("group", group, Some(second))
    );
}

/// What an edge declares (450) decides its later audiences, so an edge with a
/// missing end keeps its declaration: without it, the move to a claim of
/// another group would leave the declared group out.
#[sqlx::test(migrations = "../../migrations")]
async fn an_edge_with_a_missing_end_keeps_its_declaration(pool: PgPool) {
    let (agent, declared) = fixture::seed_agent_with_group(&pool, "edge-530-d").await;
    let (author, theirs) = fixture::seed_agent_with_group(&pool, "edge-530-e").await;
    let public = fixture::seed_public_claim(&pool, agent, "a public claim").await;
    let group_claim = fixture::seed_group_claim(&pool, author, theirs, "their claim").await;
    let gone = activity(&pool, agent).await;
    let e: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            visibility, owner_group_id) \
         VALUES ($1, 'claim', $2, 'activity', 'relates_to', 'group', $3) RETURNING id",
    )
    .bind(public)
    .bind(gone)
    .bind(declared)
    .fetch_one(&pool)
    .await
    .expect("a declared edge");
    let row = || async {
        sqlx::query_as::<_, (String, Uuid, Option<Uuid>, Option<Uuid>, Option<Uuid>)>(
            "SELECT visibility::text, owner_group_id, co_owner_group_id, \
                    declared_owner_group_id, declared_co_owner_group_id FROM edges WHERE id = $1",
        )
        .bind(e)
        .fetch_one(&pool)
        .await
        .expect("the edge")
    };
    let before = row().await;
    assert_eq!(
        before,
        ("group".into(), declared, None, Some(declared), None),
        "CALIBRATION"
    );
    remove(&pool, "activities", gone, e).await;

    for set in [
        "declared_owner_group_id = NULL".to_string(),
        "declared_owner_group_id = NULL, declared_co_owner_group_id = NULL".to_string(),
        format!("declared_co_owner_group_id = '{theirs}', co_owner_group_id = '{theirs}'"),
    ] {
        let ran = sqlx::query(&format!("UPDATE edges SET {set} WHERE id = $1"))
            .bind(e)
            .execute(&pool)
            .await;
        assert_eq!(code(&ran).as_deref(), REFUSED, "{set}");
        assert_eq!(row().await, before, "{set}");
    }

    // The move that a lost declaration would have widened.
    sqlx::query("UPDATE edges SET source_id = $2 WHERE id = $1")
        .bind(e)
        .bind(group_claim)
        .execute(&pool)
        .await
        .expect("move the other end");
    let (visibility, owner, co, ..) = row().await;
    let mut owners = [Some(owner), co];
    owners.sort_unstable();
    let mut both = [Some(declared), Some(theirs)];
    both.sort_unstable();
    assert_eq!((visibility.as_str(), owners), ("group", both));
}

/// An INSERT still checks both ends, and so does an upsert that ends up
/// updating a stored edge, for the row it proposes: that check runs before the
/// conflict is found.
#[sqlx::test(migrations = "../../migrations")]
async fn an_insert_still_checks_both_ends(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "edge-530-insert").await;
    let claim = fixture::seed_group_claim(&pool, agent, group, "a claim").await;
    let other = fixture::seed_group_claim(&pool, agent, group, "another claim").await;
    let task = hidden_task(&pool).await;
    let stored_edge = edge(&pool, (claim, "claim"), (task, "task")).await;
    let app = scoped(&pool).await;
    let viewer = Viewer::resolve(&pool, agent).await.expect("viewer");
    let missing = (Uuid::new_v4(), "claim");

    for (id, s, t) in [
        (Uuid::new_v4(), missing, (claim, "claim")),
        (Uuid::new_v4(), (claim, "claim"), missing),
        (Uuid::new_v4(), (task, "task"), (claim, "claim")),
        (Uuid::new_v4(), (claim, "claim"), (task, "task")),
        (stored_edge, (claim, "claim"), (task, "task")),
    ] {
        let mut tx = app.begin_as(&viewer).await.expect("stamped tx");
        let ran = sqlx::query(
            "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship) \
             VALUES ($1, $2, $3, $4, $5, 'relates_to') \
             ON CONFLICT (id) DO UPDATE SET valid_to = now()",
        )
        .bind(id)
        .bind(s.0)
        .bind(s.1)
        .bind(t.0)
        .bind(t.1)
        .execute(&mut *tx)
        .await;
        assert_eq!(code(&ran).as_deref(), REFUSED, "{s:?} -> {t:?}");
    }

    // The update half follows the rule for an UPDATE: a proposed row with good
    // ends can end a stored edge whose own end the caller does not read.
    let mut tx = app.begin_as(&viewer).await.expect("stamped tx");
    let ended: bool = sqlx::query_scalar(
        "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, $2, 'claim', $3, 'claim', 'relates_to') \
         ON CONFLICT (id) DO UPDATE SET valid_to = now() RETURNING valid_to IS NOT NULL",
    )
    .bind(stored_edge)
    .bind(claim)
    .bind(other)
    .fetch_one(&mut *tx)
    .await
    .expect("the update half");
    assert!(ended);
}

/// The audience arm reads what the other triggers computed, so the check must
/// fire after them: PostgreSQL fires triggers of one kind in name order.
#[sqlx::test(migrations = "../../migrations")]
async fn the_check_is_the_last_before_row_trigger_of_edges(pool: PgPool) {
    // tgtype: ROW 1, BEFORE 2, INSERT 4, UPDATE 16.
    let names: Vec<String> = sqlx::query_scalar(
        "SELECT tgname::text FROM pg_trigger \
          WHERE tgrelid = 'public.edges'::regclass AND NOT tgisinternal \
            AND tgtype & 3 = 3 AND tgtype & 16 = 16 ORDER BY tgname",
    )
    .fetch_all(&pool)
    .await
    .expect("triggers");
    assert!(names.contains(&"edges_tenancy".to_string()), "{names:?}");
    assert_eq!(
        names.last().map(String::as_str),
        Some("edges_validate_refs")
    );
}

/// The function as the catalog has it, and its trigger.
async fn catalog(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT concat_ws(' | ', md5(prosrc), proconfig::text, prosecdef::text, \
                          pg_get_userbyid(proowner), proacl::text, obj_description(oid, 'pg_proc')) \
           FROM pg_proc WHERE oid = 'public.trigger_validate_edge_refs()'::regprocedure \
         UNION ALL \
         SELECT pg_get_triggerdef(oid) FROM pg_trigger WHERE tgname = 'edges_validate_refs'",
    )
    .fetch_all(pool)
    .await
    .expect("catalog")
}

/// Apply, undo, apply: each file twice, and each returns the same state.
#[sqlx::test(migrations = "../../migrations")]
async fn the_undo_returns_001s_body_and_the_file_puts_530_back(pool: PgPool) {
    let head = catalog(&pool).await;
    apply(&pool, UNDO_538).await.expect("538's undo");
    for run in ["first", "second"] {
        apply(&pool, UNDO).await.expect(run);
        let undone = catalog(&pool).await;
        assert!(
            undone[0].starts_with(
                "a5191bde7e69610743949890fb4f7495 | {\"search_path=pg_catalog, public, pg_temp\"} \
                 | false | "
            ),
            "001's body on 271's path, SECURITY INVOKER: {undone:?}"
        );
        assert_eq!(undone[1], head[1], "the trigger stays");
    }
    for run in ["first", "second"] {
        apply(&pool, FILE).await.expect(run);
        assert_eq!(catalog(&pool).await, head, "by hand, the {run} run");
    }
}

/// Neither file replaces a body it does not know.
#[sqlx::test(migrations = "../../migrations")]
async fn both_files_refuse_another_body(pool: PgPool) {
    sqlx::raw_sql(
        "DO $x$ BEGIN EXECUTE replace(pg_get_functiondef( \
           'public.trigger_validate_edge_refs()'::regprocedure), \
           'RETURN NEW;', 'RETURN NEW; -- later'); END $x$",
    )
    .execute(&pool)
    .await
    .expect("a later body");
    let later = catalog(&pool).await;
    for file in [FILE, UNDO] {
        assert_eq!(
            code(&apply(&pool, file).await).as_deref(),
            Some("55000"),
            "{file}"
        );
        assert_eq!(catalog(&pool).await, later, "{file} changed something");
    }
}
