//! Declared edges (migrations 260, 450, 470) in the reversal tests of the
//! manifest-writing verbs: included by `#[path]`, not a test target.

use sqlx::PgPool;
use std::path::{Path, PathBuf};
use uuid::Uuid;

/// `source -> target` between claims, declared private to `owner` (and `co`).
pub async fn declare(
    pool: &PgPool,
    source: Uuid,
    target: Uuid,
    owner: Uuid,
    co: Option<Uuid>,
) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            visibility, owner_group_id, co_owner_group_id) \
         VALUES ($1, 'claim', $2, 'claim', 'supports', 'group', $3, $4) RETURNING id",
    )
    .bind(source)
    .bind(target)
    .bind(owner)
    .bind(co)
    .fetch_one(pool)
    .await
    .expect("declare an edge")
}

fn sorted(groups: [Option<Uuid>; 2]) -> Vec<Uuid> {
    let mut v: Vec<Uuid> = groups.into_iter().flatten().collect();
    v.sort_unstable();
    v
}

/// The groups `edge`'s tuple names and those its declaration does, sorted.
pub async fn groups_of(pool: &PgPool, edge: Uuid) -> (Vec<Uuid>, Vec<Uuid>) {
    let (vis, o, c, d, dc): (String, Uuid, Option<Uuid>, Option<Uuid>, Option<Uuid>) =
        sqlx::query_as(
            "SELECT visibility::text, owner_group_id, co_owner_group_id, \
                    declared_owner_group_id, declared_co_owner_group_id \
               FROM edges WHERE id = $1",
        )
        .bind(edge)
        .fetch_one(pool)
        .await
        .expect("edge");
    assert_eq!(vis, "group", "a declared edge is private");
    (sorted([Some(o), c]), sorted([d, dc]))
}

/// The two sets a test expects, as [`groups_of`] gives them.
pub fn want(tuple: &[Uuid], declared: &[Uuid]) -> (Vec<Uuid>, Vec<Uuid>) {
    let s = |g: &[Uuid]| sorted([g.first().copied(), g.get(1).copied()]);
    (s(tuple), s(declared))
}

/// A maintenance act: `edge` is declared private to its owner alone.
pub async fn drop_declared_co_owner(pool: &PgPool, edge: Uuid) {
    sqlx::query(
        "UPDATE edges SET co_owner_group_id = NULL, declared_co_owner_group_id = NULL \
          WHERE id = $1",
    )
    .bind(edge)
    .execute(pool)
    .await
    .expect("re-declare the edge");
}

/// `edge` narrowed to `co` by its tuple alone, as it could be before 470.
pub async fn narrow_unrecorded(pool: &PgPool, edge: Uuid, co: Uuid) {
    let mut tx = pool.begin().await.expect("begin");
    sqlx::raw_sql("ALTER TABLE edges DISABLE TRIGGER edges_tenancy_declared_guard")
        .execute(&mut *tx)
        .await
        .expect("without 470's guard");
    sqlx::query("UPDATE edges SET co_owner_group_id = $2 WHERE id = $1")
        .bind(edge)
        .bind(co)
        .execute(&mut *tx)
        .await
        .expect("narrow the edge");
    sqlx::raw_sql("ALTER TABLE edges ENABLE TRIGGER edges_tenancy_declared_guard")
        .execute(&mut *tx)
        .await
        .expect("with the guard");
    tx.commit().await.expect("commit");
}

/// Why a record says its tuple named its groups: `(declared, endpoints)`.
pub type Origin<'a> = Option<(&'a [Uuid], &'a [Uuid])>;

/// `manifest` with the PRIOR record of `edge` naming `(owner, co)`, and with
/// the given origin; `None` is a record written before origins were.
pub fn with_record(
    manifest: &Path,
    name: &str,
    edge: Uuid,
    (owner, co): (Uuid, Option<Uuid>),
    origin: Origin<'_>,
) -> PathBuf {
    let text = std::fs::read_to_string(manifest).expect("read the manifest");
    let mut seen = 0;
    let lines: Vec<String> = text
        .lines()
        .map(|l| {
            let mut v: serde_json::Value = serde_json::from_str(l).expect("a manifest line");
            let id = v["id"].as_str().or_else(|| v["id"]["id"].as_str());
            if v["table"] != "edges" || id != Some(&edge.to_string()) || v["after"] == true {
                return l.to_string();
            }
            assert!(
                v.get("declared_group_ids").is_some(),
                "a declared edge's prior record says where its groups come from: {l}"
            );
            seen += 1;
            v["owner_group_id"] = serde_json::json!(owner);
            v["co_owner_group_id"] = serde_json::json!(co);
            let o = v.as_object_mut().expect("a record");
            o.remove("declared_group_ids");
            o.remove("endpoint_group_ids");
            if let Some((declared, endpoints)) = origin {
                v["declared_group_ids"] = serde_json::json!(declared);
                v["endpoint_group_ids"] = serde_json::json!(endpoints);
            }
            v.to_string()
        })
        .collect();
    assert!(seen > 0, "no prior record of edge {edge}:\n{text}");
    let out = manifest.with_file_name(name);
    std::fs::write(&out, lines.join("\n") + "\n").expect("write the manifest");
    out
}

/// While `on`, a write of an edge's declaration matches no row, as one the
/// session may not write would: the write that settles a declared edge is the
/// only one of a reversal that names those columns.
pub async fn skip_settling(pool: &PgPool, on: bool) {
    let sql = if on {
        "CREATE FUNCTION public.test_skip_settling() RETURNS trigger LANGUAGE plpgsql \
           AS 'BEGIN RETURN NULL; END'; \
         CREATE TRIGGER aaa_test_skip_settling \
           BEFORE UPDATE OF declared_owner_group_id ON public.edges \
           FOR EACH ROW EXECUTE FUNCTION public.test_skip_settling()"
    } else {
        "DROP TRIGGER aaa_test_skip_settling ON public.edges; \
         DROP FUNCTION public.test_skip_settling()"
    };
    sqlx::raw_sql(sql)
        .execute(pool)
        .await
        .expect("the test's trigger");
}

/// Whether `stdout` says the reversal rolled back because `edge` was not
/// settled.
pub fn not_settled(stdout: &str, edge: Uuid) -> bool {
    stdout.contains("ROLLED BACK")
        && stdout.contains(&format!("declared edge {edge} was not settled"))
}

/// Another session declares `edge` private to `co` as well, and stays open.
pub async fn narrow_open(
    pool: &PgPool,
    edge: Uuid,
    co: Uuid,
) -> sqlx::Transaction<'static, sqlx::Postgres> {
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query(
        "UPDATE edges SET co_owner_group_id = $2, declared_co_owner_group_id = $2 WHERE id = $1",
    )
    .bind(edge)
    .bind(co)
    .execute(&mut *tx)
    .await
    .expect("narrow the edge, recorded");
    tx
}

/// Run `reverse` (an applied `reown-reverse`), wait until it is blocked behind
/// the open session `other`, commit that session, and give the reversal's
/// `(exit code, stdout, stderr)`.
pub async fn reverse_behind(
    pool: &PgPool,
    mut other: sqlx::Transaction<'static, sqlx::Postgres>,
    mut reverse: std::process::Command,
) -> (i32, String, String) {
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *other)
        .await
        .expect("pid");
    let mut run = tokio::task::spawn_blocking(move || reverse.output().expect("spawn"));
    let blocked = async {
        loop {
            let blocked: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                                 WHERE $1 = ANY (pg_blocking_pids(pid)))",
            )
            .bind(pid)
            .fetch_one(pool)
            .await
            .expect("pg_blocking_pids");
            if blocked {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    };
    tokio::select! {
        () = blocked => {}
        r = &mut run => panic!("the reversal ended without waiting: {:?}", r.expect("join")),
        () = tokio::time::sleep(std::time::Duration::from_secs(90)) => {
            panic!("the reversal never waited for the open session")
        }
    }
    other.commit().await.expect("commit the open session");
    let out = run.await.expect("join");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// Whether a line of `stdout` holds a claim because of `edge`, and says what
/// to do about it.
pub fn names_the_edge(stdout: &str, edge: Uuid) -> bool {
    stdout
        .lines()
        .any(|l| l.contains(&edge.to_string()) && l.contains("declared_co_owner_group_id"))
}
