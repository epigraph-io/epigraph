//! `epigraph-operator frame-belief-profile set` (backlog 8773a687), driven
//! through the real binary against a `#[sqlx::test]` database migrated
//! 001 -> head, on a REAL `NOSUPERUSER` maintenance login.
//!
//! Pinned:
//! - a dry run writes the object, counts the claims queued for recompute and
//!   rolls back: the frame keeps its properties and nothing stays queued;
//! - `--apply --confirm-count N` stores the object verbatim, leaves one
//!   `frame_profile` queue row per claim folded on the frame (a BBA on it, or
//!   a cache recording it) and one `operator.frame_belief_profile_set` audit
//!   row; a wrong count is refused with nothing written;
//! - the ruling's refusal (a2162099 on 4d14e902): with migration 404's
//!   enqueue trigger disabled, the write schedules no recompute and the verb
//!   REFUSES it, exit 1, nothing written;
//! - an object the read path would ignore is refused before any connection;
//! - the same object again is UNCHANGED, nothing written, including the same
//!   object with a number spelt differently (`1` for a stored `1.0`: one
//!   jsonb value, which 404's trigger treats as no change);
//! - a claim whose cache records the frame (`claims.belief_frame_id`) with no
//!   BBA on it is counted and queued like a claim with a BBA;
//! - a `frame_profile` row another session commits for the same claim while
//!   the verb runs does not satisfy the read-back: with this frame's enqueue
//!   trigger disabled the verb still REFUSES.

mod viewer_fixture;

use sqlx::PgPool;
use std::process::Command;
use uuid::Uuid;
use viewer_fixture as fixture;

const BIN: &str = env!("CARGO_BIN_EXE_epigraph-operator");
const DSN_ENV: &str = "EPIGRAPH_OPERATOR_MAINTENANCE_DSN";

struct Run {
    code: i32,
    stdout: String,
    stderr: String,
}

impl Run {
    fn show(&self) -> String {
        format!(
            "exit={}\n--- stdout\n{}\n--- stderr\n{}",
            self.code, self.stdout, self.stderr
        )
    }
}

fn run_with(args: &[&str], dsn: Option<&str>) -> Run {
    let mut cmd = Command::new(BIN);
    cmd.args(args)
        .env("RUST_LOG", "warn")
        .env_remove("DATABASE_URL")
        .env_remove("MAINTENANCE_DATABASE_URL")
        .env_remove(DSN_ENV);
    if let Some(dsn) = dsn {
        cmd.env(DSN_ENV, dsn);
    }
    let out = cmd.output().expect("spawn epigraph-operator");
    Run {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

async fn maintenance_login(pool: &PgPool) -> (String, String) {
    let url = fixture::database_url_for(pool).await;
    let role = format!("frame_profile_maint_{}", Uuid::new_v4().simple());
    sqlx::query(&format!(
        "CREATE ROLE {role} LOGIN PASSWORD 'probe-only' NOSUPERUSER IN ROLE epigraph_maintenance"
    ))
    .execute(pool)
    .await
    .expect("create role");
    let (scheme, rest) = url.split_once("://").expect("scheme");
    let (_, host) = rest.split_once('@').expect("credentials");
    (role.clone(), format!("{scheme}://{role}:probe-only@{host}"))
}

async fn frame(pool: &PgPool) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses) VALUES ($1, ARRAY['h0','h1']::text[]) RETURNING id",
    )
    .bind(format!("frame-profile-{}", Uuid::new_v4()))
    .fetch_one(pool)
    .await
    .expect("seed frame")
}

async fn bba(pool: &PgPool, claim: Uuid, frame: Uuid, source: Uuid) {
    sqlx::query(
        "INSERT INTO mass_functions \
           (claim_id, frame_id, source_agent_id, masses, conflict_k, combination_method, \
            source_strength, evidence_type, locality_tag) \
         VALUES ($1, $2, $3, '{\"0\": 0.6, \"0,1\": 0.4}'::jsonb, 0.0, 'auto_wire', 0.9, \
                 'empirical', 'unknown')",
    )
    .bind(claim)
    .bind(frame)
    .bind(source)
    .execute(pool)
    .await
    .expect("insert a BBA");
}

async fn stored(pool: &PgPool, f: Uuid) -> Option<serde_json::Value> {
    sqlx::query_scalar("SELECT properties -> 'belief_profile' FROM frames WHERE id = $1")
        .bind(f)
        .fetch_one(pool)
        .await
        .expect("read the frame")
}

async fn queued(pool: &PgPool) -> Vec<(Uuid, String)> {
    sqlx::query_as("SELECT claim_id, reason FROM belief_recompute_queue ORDER BY claim_id")
        .fetch_all(pool)
        .await
        .expect("read the queue")
}

async fn audit_rows(pool: &PgPool, f: Uuid) -> Vec<serde_json::Value> {
    sqlx::query_scalar(
        "SELECT details FROM security_events \
          WHERE event_type = 'operator.frame_belief_profile_set' \
            AND details -> 'frame' ->> 'id' = $1::text",
    )
    .bind(f)
    .fetch_all(pool)
    .await
    .expect("read the audit rows")
}

async fn clear_queue(pool: &PgPool) {
    sqlx::query("DELETE FROM belief_recompute_queue")
        .execute(pool)
        .await
        .expect("clear the queue");
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_verb_writes_a_valid_override_and_queues_the_frames_recompute(pool: PgPool) {
    let (_login, dsn) = maintenance_login(&pool).await;
    let (agent, group) = fixture::seed_agent_with_group(&pool, "frame-profile").await;
    let f = frame(&pool).await;
    let a = fixture::seed_group_claim(&pool, agent, group, "frame profile a").await;
    let b = fixture::seed_group_claim(&pool, agent, group, "frame profile b").await;
    let elsewhere = fixture::seed_group_claim(&pool, agent, group, "frame profile c").await;
    bba(&pool, a, f, agent).await;
    bba(&pool, b, f, agent).await;
    bba(&pool, elsewhere, frame(&pool).await, agent).await;
    clear_queue(&pool).await;

    let fid = f.to_string();
    let object = r#"{"reliability": {"unknown_evidence_type_weight": 0.35}}"#;
    let base = [
        "frame-belief-profile",
        "set",
        "--frame",
        fid.as_str(),
        "--json",
        object,
        "--reason",
        "lens calibration",
    ];

    // Dry run: written, queued, rolled back.
    let dry = run_with(&base, Some(&dsn));
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(
        dry.stdout
            .contains("claims queued for recompute (reason frame_profile): 2"),
        "{}",
        dry.show()
    );
    assert!(dry.stdout.contains("DRY RUN"), "{}", dry.show());
    assert_eq!(stored(&pool, f).await, None, "the dry run writes nothing");
    assert_eq!(queued(&pool).await, vec![], "the dry run queues nothing");

    // A wrong count is refused, nothing written.
    let mut wrong = base.to_vec();
    wrong.extend(["--apply", "--confirm-count", "3"]);
    let r = run_with(&wrong, Some(&dsn));
    assert_eq!(r.code, 1, "{}", r.show());
    assert_eq!(stored(&pool, f).await, None);
    assert_eq!(queued(&pool).await, vec![]);

    // Applied: stored verbatim, both claims queued, one audit row.
    let mut apply = base.to_vec();
    apply.extend(["--apply", "--confirm-count", "2"]);
    let r = run_with(&apply, Some(&dsn));
    assert_eq!(r.code, 0, "{}", r.show());
    assert!(r.stdout.contains("APPLIED"), "{}", r.show());
    let expected_object: serde_json::Value = serde_json::from_str(object).unwrap();
    assert_eq!(stored(&pool, f).await, Some(expected_object.clone()));
    let mut expected = vec![
        (a, "frame_profile".to_string()),
        (b, "frame_profile".to_string()),
    ];
    expected.sort();
    assert_eq!(queued(&pool).await, expected);
    let audit = audit_rows(&pool, f).await;
    assert_eq!(audit.len(), 1, "one audit row: {audit:?}");
    assert_eq!(audit[0]["new"], expected_object);
    assert_eq!(audit[0]["queued"], 2);
    assert_eq!(audit[0]["reason"], "lens calibration");

    // The same object again: UNCHANGED, nothing written or queued.
    clear_queue(&pool).await;
    let r = run_with(&apply, Some(&dsn));
    assert_eq!(r.code, 0, "{}", r.show());
    assert!(r.stdout.contains("UNCHANGED"), "{}", r.show());
    assert_eq!(queued(&pool).await, vec![]);
    assert_eq!(audit_rows(&pool, f).await.len(), 1);
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_write_that_schedules_no_recompute_is_refused(pool: PgPool) {
    let (_login, dsn) = maintenance_login(&pool).await;
    let (agent, group) = fixture::seed_agent_with_group(&pool, "frame-profile-off").await;
    let f = frame(&pool).await;
    let a = fixture::seed_group_claim(&pool, agent, group, "frame profile off").await;
    bba(&pool, a, f, agent).await;
    clear_queue(&pool).await;
    sqlx::query("ALTER TABLE frames DISABLE TRIGGER frames_enqueue_belief_recompute_profile")
        .execute(&pool)
        .await
        .expect("disable the enqueue");

    let fid = f.to_string();
    let r = run_with(
        &[
            "frame-belief-profile",
            "set",
            "--frame",
            fid.as_str(),
            "--json",
            r#"{"testimonial_ceiling": 0.2}"#,
            "--reason",
            "no enqueue",
            "--apply",
            "--confirm-count",
            "1",
        ],
        Some(&dsn),
    );
    assert_eq!(r.code, 1, "{}", r.show());
    assert!(r.stderr.contains("REFUSED"), "{}", r.show());
    assert_eq!(stored(&pool, f).await, None, "nothing written");
    assert!(audit_rows(&pool, f).await.is_empty(), "no audit row");
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_object_the_read_path_would_ignore_is_refused_before_any_connection(pool: PgPool) {
    let f = frame(&pool).await;
    let fid = f.to_string();
    // No DSN at all: the refusal comes before the connection.
    let r = run_with(
        &[
            "frame-belief-profile",
            "set",
            "--frame",
            fid.as_str(),
            "--json",
            r#"{"testimonial_ceiling": 1.5}"#,
            "--reason",
            "out of range",
        ],
        None,
    );
    assert_eq!(r.code, 1, "{}", r.show());
    assert!(r.stderr.contains("override refused"), "{}", r.show());
    assert_eq!(stored(&pool, f).await, None);
}

fn set_args<'a>(fid: &'a str, object: &'a str, extra: &[&'a str]) -> Vec<&'a str> {
    let mut v = vec![
        "frame-belief-profile",
        "set",
        "--frame",
        fid,
        "--json",
        object,
        "--reason",
        "probe",
    ];
    v.extend_from_slice(extra);
    v
}

/// The stored `{"testimonial_ceiling": 1.0}` and a new `{"testimonial_ceiling":
/// 1}` are one jsonb value: 404's trigger sees no tier change and queues
/// nothing. The verb must call that UNCHANGED (compared in the database), not
/// write it and then refuse for a missing trigger.
#[sqlx::test(migrations = "../../migrations")]
async fn the_same_object_with_a_number_spelt_differently_is_unchanged(pool: PgPool) {
    let (_login, dsn) = maintenance_login(&pool).await;
    let (agent, group) = fixture::seed_agent_with_group(&pool, "frame-profile-num").await;
    let f = frame(&pool).await;
    let a = fixture::seed_group_claim(&pool, agent, group, "frame profile num").await;
    bba(&pool, a, f, agent).await;
    sqlx::query(
        "UPDATE frames SET properties = properties || \
         '{\"belief_profile\": {\"testimonial_ceiling\": 1.0}}'::jsonb WHERE id = $1",
    )
    .bind(f)
    .execute(&pool)
    .await
    .expect("store 1.0");
    clear_queue(&pool).await;

    let fid = f.to_string();
    let r = run_with(
        &set_args(
            &fid,
            r#"{"testimonial_ceiling": 1}"#,
            &["--apply", "--confirm-count", "1"],
        ),
        Some(&dsn),
    );
    assert_eq!(r.code, 0, "{}", r.show());
    assert!(r.stdout.contains("UNCHANGED"), "{}", r.show());
    assert_eq!(queued(&pool).await, vec![], "nothing queued");
    assert!(audit_rows(&pool, f).await.is_empty(), "no audit row");
}

/// The second arm of 404's set: a claim whose cache records the frame
/// (`claims.belief_frame_id`) but has no BBA on it is counted and queued.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_whose_cache_records_the_frame_is_counted_and_queued(pool: PgPool) {
    let (_login, dsn) = maintenance_login(&pool).await;
    let (agent, group) = fixture::seed_agent_with_group(&pool, "frame-profile-rec").await;
    let f = frame(&pool).await;
    let with_bba = fixture::seed_group_claim(&pool, agent, group, "frame profile bba").await;
    let recorded = fixture::seed_group_claim(&pool, agent, group, "frame profile rec").await;
    bba(&pool, with_bba, f, agent).await;
    sqlx::query("UPDATE claims SET belief_frame_id = $2 WHERE id = $1")
        .bind(recorded)
        .bind(f)
        .execute(&pool)
        .await
        .expect("record the frame on a cache");
    let n_bba_on_recorded: i64 =
        sqlx::query_scalar("SELECT count(*) FROM mass_functions WHERE claim_id = $1")
            .bind(recorded)
            .fetch_one(&pool)
            .await
            .expect("count");
    assert_eq!(n_bba_on_recorded, 0, "the recorded claim has no BBA at all");
    clear_queue(&pool).await;

    let fid = f.to_string();
    let object = r#"{"testimonial_ceiling": 0.25}"#;
    let dry = run_with(&set_args(&fid, object, &[]), Some(&dsn));
    assert_eq!(dry.code, 0, "{}", dry.show());
    assert!(
        dry.stdout
            .contains("claims queued for recompute (reason frame_profile): 2"),
        "{}",
        dry.show()
    );
    let r = run_with(
        &set_args(&fid, object, &["--apply", "--confirm-count", "2"]),
        Some(&dsn),
    );
    assert_eq!(r.code, 0, "{}", r.show());
    let mut expected = vec![
        (with_bba, "frame_profile".to_string()),
        (recorded, "frame_profile".to_string()),
    ];
    expected.sort();
    assert_eq!(queued(&pool).await, expected);
}

/// The read-back counts only rows THIS transaction inserted. Another session
/// queues a `frame_profile` row for the frame's claim and commits it after
/// the verb took its queue mark and wrote, but before the read-back (the
/// verb is parked on an advisory lock that session holds, from a test
/// trigger on `frames`). With this frame's enqueue trigger disabled the
/// write scheduled nothing itself, so it must still be REFUSED.
#[sqlx::test(migrations = "../../migrations")]
async fn a_row_another_session_commits_does_not_satisfy_the_read_back(pool: PgPool) {
    let (_login, dsn) = maintenance_login(&pool).await;
    let (agent, group) = fixture::seed_agent_with_group(&pool, "frame-profile-race").await;
    let f = frame(&pool).await;
    let a = fixture::seed_group_claim(&pool, agent, group, "frame profile race").await;
    bba(&pool, a, f, agent).await;
    clear_queue(&pool).await;
    for stmt in [
        "ALTER TABLE frames DISABLE TRIGGER frames_enqueue_belief_recompute_profile",
        "CREATE FUNCTION public.test_park_frame_write() RETURNS trigger \
         LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_advisory_xact_lock(401401); RETURN NULL; END $$",
        "GRANT EXECUTE ON FUNCTION public.test_park_frame_write() TO epigraph_maintenance",
        "CREATE TRIGGER test_park_frame_write AFTER UPDATE ON frames \
         FOR EACH ROW EXECUTE FUNCTION public.test_park_frame_write()",
    ] {
        sqlx::query(stmt).execute(&pool).await.expect(stmt);
    }

    // The other session: holds the lock and queues the claim, uncommitted.
    let mut other = pool.begin().await.expect("begin the other session");
    sqlx::query("SELECT pg_advisory_xact_lock(401401)")
        .execute(&mut *other)
        .await
        .expect("take the lock");
    sqlx::query(
        "INSERT INTO belief_recompute_queue (claim_id, reason, enqueued_at) \
         VALUES ($1, 'frame_profile', clock_timestamp())",
    )
    .bind(a)
    .execute(&mut *other)
    .await
    .expect("queue the claim in the other session");

    let fid = f.to_string();
    let args: Vec<String> = set_args(
        &fid,
        r#"{"testimonial_ceiling": 0.2}"#,
        &["--apply", "--confirm-count", "1"],
    )
    .into_iter()
    .map(str::to_string)
    .collect();
    let child = Command::new(BIN)
        .args(&args)
        .env("RUST_LOG", "warn")
        .env_remove("DATABASE_URL")
        .env_remove("MAINTENANCE_DATABASE_URL")
        .env(DSN_ENV, &dsn)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn epigraph-operator");

    // Wait until the verb has written and is parked on the lock.
    let mut parked = false;
    for _ in 0..600 {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted",
        )
        .fetch_one(&pool)
        .await
        .expect("read pg_locks");
        if waiting > 0 {
            parked = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(parked, "the verb never reached the parked write");
    other.commit().await.expect("commit the other session");

    let out = tokio::task::spawn_blocking(move || child.wait_with_output())
        .await
        .expect("join")
        .expect("wait for epigraph-operator");
    let r = Run {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    };
    assert_eq!(r.code, 1, "{}", r.show());
    assert!(r.stderr.contains("REFUSED"), "{}", r.show());
    assert_eq!(stored(&pool, f).await, None, "nothing written");
    assert!(audit_rows(&pool, f).await.is_empty(), "no audit row");
    assert_eq!(
        queued(&pool).await,
        vec![(a, "frame_profile".to_string())],
        "only the other session's committed row is queued"
    );
}
