//! `dekg migrate create-frames` and `dekg migrate validate`, driven through the
//! real `dekg` binary against a `#[sqlx::test]` database migrated 001 -> head
//! (backlog 06385b31).
//!
//! `frames.hypotheses` is `text[]` (migration 001, never altered). Both verbs
//! used to treat it as `jsonb`: `create-frames` bound a `serde_json::Value`
//! into the insert and `validate` called `jsonb_array_length(hypotheses)`, so
//! Postgres refused each with a datatype error and neither verb could finish
//! on any database. `create-frames` also read the claim embeddings with
//! `embedding::text::float4[]`, which Postgres refuses as well (pgvector prints
//! `[..]`, and array input reads a leading `[` as a dimension decoration), so
//! the command stopped before it reached the frame insert at all.
//!
//! What is pinned:
//!
//! * `create-frames` on two well-separated clusters of three claims exits 0,
//!   writes exactly two `Auto-frame-*` frames whose `hypotheses` array holds
//!   the cluster's three members, binds all six claims, and says so;
//! * `validate` exits 0 on that database and reports the frames check as
//!   PASS with zero violations. (`frames_not_empty`, a CHECK of at least two
//!   hypotheses, means the violation count cannot be non-zero on a migrated
//!   database; what this pins is that the check RUNS instead of being refused.)
//!
//! # Verified to fail
//!
//! On the code before the fix: `create_frames_then_validate_end_to_end` fails
//! at the create-frames exit code (the embedding read is refused). With only
//! the embedding cast fixed it still fails there, on the frame insert's
//! `jsonb` bind; with only the insert fixed (validate unchanged) it fails at
//! the validate exit code with the `jsonb_array_length` refusal.

mod viewer_fixture;

use sqlx::PgPool;
use std::process::Command;
use uuid::Uuid;
use viewer_fixture as fixture;

const BIN: &str = env!("CARGO_BIN_EXE_dekg");
/// `claims.embedding` is `vector(1536)` (migration 001).
const DIM: usize = 1536;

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

/// Run `dekg` with `--db-url` pointing at the test database. The DSN
/// variables are removed so the binary connects to that database and no
/// other (`MAINTENANCE_DATABASE_URL` would otherwise win over `--db-url`).
///
/// `main` refuses to start without an API token before it dispatches any
/// subcommand, `migrate` included, although the migrate verbs never call the
/// API; a placeholder satisfies that check and is never sent anywhere.
fn dekg(args: &[&str]) -> Run {
    let out = Command::new(BIN)
        .args(args)
        .env("RUST_LOG", "warn")
        .env("EPIGRAPH_TOKEN", "unused-by-migrate-verbs")
        .env("EPIGRAPH_API_URL", "http://127.0.0.1:9")
        .env_remove("DATABASE_URL")
        .env_remove("MAINTENANCE_DATABASE_URL")
        .output()
        .expect("spawn dekg");
    Run {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

async fn seed_agent(pool: &PgPool) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO agents (public_key, display_name, agent_type, labels) \
         VALUES (sha256(gen_random_uuid()::text::bytea), 'dekg-migrate-verbs-test', 'system', \
                 ARRAY['test']) RETURNING id",
    )
    .fetch_one(pool)
    .await
    .expect("seed agent")
}

/// A pgvector literal: `axis` set to 1.0, a small `jitter` on the next
/// coordinate, every other coordinate 0.
fn embedding(axis: usize, jitter: f32) -> String {
    let mut v = vec![0.0f32; DIM];
    v[axis] = 1.0;
    v[axis + 1] = jitter;
    let body: Vec<String> = v.iter().map(f32::to_string).collect();
    format!("[{}]", body.join(","))
}

async fn seed_claim(pool: &PgPool, agent: Uuid, content: &str, emb: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id, embedding) \
         VALUES ($1, sha256($1::bytea), 0.5, $2, $3::vector) RETURNING id",
    )
    .bind(content)
    .bind(agent)
    .bind(emb)
    .fetch_one(pool)
    .await
    .expect("seed claim")
}

#[sqlx::test(migrations = "../../migrations")]
async fn create_frames_then_validate_end_to_end(pool: PgPool) {
    let agent = seed_agent(&pool).await;
    let mut seeded = Vec::new();
    for (axis, label) in [(0usize, "alpha"), (10usize, "beta")] {
        for j in 0..3u8 {
            let content = format!("dekg verbs cluster {label} member {j}");
            let emb = embedding(axis, f32::from(j) * 0.01);
            seeded.push(seed_claim(&pool, agent, &content, &emb).await);
        }
    }
    let url = fixture::database_url_for(&pool).await;

    let created = dekg(&[
        "migrate",
        "create-frames",
        "--db-url",
        &url,
        "--k-min",
        "2",
        "--k-max",
        "2",
        "--min-claims",
        "3",
    ]);
    assert_eq!(
        created.code,
        0,
        "create-frames must finish\n{}",
        created.show()
    );
    assert!(
        created
            .stdout
            .contains("Created 2 frames, assigned 6 claims"),
        "create-frames reports what it wrote\n{}",
        created.show()
    );

    // Migrations seed frames of their own; count only this command's.
    let frames: Vec<(Uuid, Vec<String>)> = sqlx::query_as(
        "SELECT id, hypotheses FROM frames WHERE name LIKE 'Auto-frame-%' ORDER BY name",
    )
    .fetch_all(&pool)
    .await
    .expect("read auto frames");
    assert_eq!(frames.len(), 2, "one frame per cluster: {frames:?}");
    for (id, hypotheses) in &frames {
        assert_eq!(
            hypotheses.len(),
            3,
            "frame {id} names its cluster's three members as text[] hypotheses: {hypotheses:?}"
        );
        assert!(
            hypotheses
                .iter()
                .all(|h| h.starts_with("dekg verbs cluster ")),
            "the hypotheses are the members' contents, not a JSON rendering: {hypotheses:?}"
        );
        let clusters: std::collections::BTreeSet<&str> = hypotheses
            .iter()
            .map(|h| h.split_whitespace().nth(3).unwrap_or_default())
            .collect();
        assert_eq!(
            clusters.len(),
            1,
            "a frame's hypotheses come from one cluster: {hypotheses:?}"
        );
    }

    let bound: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM claim_frames cf JOIN frames f ON f.id = cf.frame_id \
         WHERE f.name LIKE 'Auto-frame-%' AND cf.claim_id = ANY($1)",
    )
    .bind(&seeded)
    .fetch_one(&pool)
    .await
    .expect("count bindings");
    assert_eq!(
        bound, 6,
        "every seeded claim is bound to its cluster's frame"
    );

    let validated = dekg(&["migrate", "validate", "--db-url", &url]);
    assert_eq!(
        validated.code,
        0,
        "validate must run every check and pass\n{}",
        validated.show()
    );
    assert!(
        validated
            .stdout
            .contains("Frames have hypotheses: PASS (0 violations)"),
        "the frames check ran\n{}",
        validated.show()
    );
    assert!(
        validated.stdout.contains("ALL CHECKS PASSED"),
        "{}",
        validated.show()
    );
}

/// A claim whose text has a multi-byte character across byte 60 or 80 is
/// still named and listed. `create-frames` cuts a frame name to 60 bytes and a
/// hypothesis to 80; it used to slice at exactly those byte offsets, which
/// panics inside a UTF-8 character, so one non-ASCII claim in a cluster
/// aborted the whole run. Each cut now backs off to a character boundary.
///
/// Verified to fail: with the byte slices restored, `create-frames` exits 101
/// ("byte index 60 is not a char boundary").
#[sqlx::test(migrations = "../../migrations")]
async fn create_frames_cuts_names_on_a_character_boundary(pool: PgPool) {
    let agent = seed_agent(&pool).await;
    // A 17-byte ASCII prefix, then two-byte characters: they start on odd
    // offsets, so bytes 60 and 80 both fall inside one.
    let accented = "\u{e9}".repeat(40);
    for (axis, label) in [(0usize, "u"), (10usize, "v")] {
        for j in 0..3u8 {
            let content = format!("dekg utf8 {label} m{j} a {accented}");
            assert_eq!(content.find('\u{e9}'), Some(17), "prefix is 17 bytes");
            let emb = embedding(axis, f32::from(j) * 0.01);
            seed_claim(&pool, agent, &content, &emb).await;
        }
    }
    let url = fixture::database_url_for(&pool).await;

    let created = dekg(&[
        "migrate",
        "create-frames",
        "--db-url",
        &url,
        "--k-min",
        "2",
        "--k-max",
        "2",
        "--min-claims",
        "3",
    ]);
    assert_eq!(
        created.code,
        0,
        "create-frames must finish\n{}",
        created.show()
    );

    let frames: Vec<(String, Vec<String>)> = sqlx::query_as(
        "SELECT name, hypotheses FROM frames WHERE name LIKE 'Auto-frame-%' ORDER BY name",
    )
    .fetch_all(&pool)
    .await
    .expect("read auto frames");
    assert_eq!(frames.len(), 2, "{frames:?}");
    for (name, hypotheses) in &frames {
        let body = name.split_once(": ").map_or("", |(_, b)| b);
        assert_eq!(
            body.len(),
            59,
            "name cut back to the boundary at 59: {name:?}"
        );
        for h in hypotheses {
            assert_eq!(
                h.len(),
                79,
                "hypothesis cut back to the boundary at 79: {h:?}"
            );
        }
    }
}

/// A group-visible claim's text never reaches an instance-wide frame, and the
/// claim is never bound to one.
///
/// `create-frames` reads through the maintenance pool, which row security does
/// not filter, and writes every frame `visibility = 'public'` under the world
/// group with a name and hypotheses quoted from its members. A whole cluster
/// of group claims (axis 20) and one group claim inside a public cluster
/// (axis 0) are seeded next to two public clusters; only the public claims may
/// be clustered, named, quoted or bound.
///
/// Verified to fail: with the `visibility = 'public'` filter removed, the
/// group cluster becomes a third `Auto-frame-*` frame whose name and
/// hypotheses carry the group claims' text, and the group claims are bound.
#[sqlx::test(migrations = "../../migrations")]
async fn create_frames_never_quotes_or_binds_a_group_claim(pool: PgPool) {
    const MARK: &str = "GROUP-ONLY-TEXT";
    let agent = seed_agent(&pool).await;
    for (axis, label) in [(0usize, "alpha"), (10usize, "beta")] {
        for j in 0..3u8 {
            let content = format!("dekg scope public {label} member {j}");
            let emb = embedding(axis, f32::from(j) * 0.01);
            seed_claim(&pool, agent, &content, &emb).await;
        }
    }
    let (member, group) = fixture::seed_agent_with_group(&pool, "dekg-scope").await;
    let mut private = Vec::new();
    for (axis, j) in [(20usize, 0u8), (20, 1), (20, 2), (0, 3)] {
        let content = format!("{MARK} dekg scope group claim {axis}-{j}");
        let id = fixture::seed_group_claim(&pool, member, group, &content).await;
        fixture::set_claim_embedding(&pool, id, &embedding(axis, f32::from(j) * 0.01)).await;
        private.push(id);
    }
    let url = fixture::database_url_for(&pool).await;

    let created = dekg(&[
        "migrate",
        "create-frames",
        "--db-url",
        &url,
        "--k-min",
        "3",
        "--k-max",
        "3",
        "--min-claims",
        "2",
    ]);
    assert_eq!(
        created.code,
        0,
        "create-frames must finish\n{}",
        created.show()
    );
    assert!(
        !created.stdout.contains(MARK),
        "a group claim's text is never printed\n{}",
        created.show()
    );

    let frames: Vec<(String, Vec<String>, String)> = sqlx::query_as(
        "SELECT name, hypotheses, visibility FROM frames WHERE name LIKE 'Auto-frame-%'",
    )
    .fetch_all(&pool)
    .await
    .expect("read auto frames");
    // Six public points in two tight groups under k = 3: at least one cluster
    // keeps two or more members, so the run did write frames (the check below
    // is not passing over an empty table).
    assert!(
        !frames.is_empty(),
        "public clusters still become frames\n{}",
        created.show()
    );
    for (name, hypotheses, visibility) in &frames {
        assert_eq!(visibility, "public", "auto frames are instance-wide");
        assert!(
            !name.contains(MARK) && hypotheses.iter().all(|h| !h.contains(MARK)),
            "an instance-wide frame quotes a group claim: {name:?} {hypotheses:?}"
        );
    }

    let bound: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM claim_frames cf JOIN frames f ON f.id = cf.frame_id \
         WHERE f.name LIKE 'Auto-frame-%' AND cf.claim_id = ANY($1)",
    )
    .bind(&private)
    .fetch_one(&pool)
    .await
    .expect("count group-claim bindings");
    assert_eq!(bound, 0, "no group claim is bound to an auto frame");
}

/// Seed a claim with a chosen id, so its place in the clustering input
/// (ordered by id) is known.
async fn seed_claim_at(pool: &PgPool, id: u128, agent: Uuid, content: &str, emb: &str) -> Uuid {
    let id = Uuid::from_u128(id);
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, embedding) \
         VALUES ($1, $2, sha256($2::bytea), 0.5, $3, $4::vector)",
    )
    .bind(id)
    .bind(content)
    .bind(agent)
    .bind(emb)
    .execute(pool)
    .await
    .expect("seed claim");
    id
}

/// One cluster's member: mostly `axis`, leaning towards `lean`.
fn leaning(axis: usize, lean: usize) -> String {
    let mut v = vec![0.0f32; DIM];
    v[axis] = 1.0;
    v[lean] = 0.3;
    let body: Vec<String> = v.iter().map(f32::to_string).collect();
    format!("[{}]", body.join(","))
}

fn create_two_frames(url: &str) -> Run {
    dekg(&[
        "migrate",
        "create-frames",
        "--db-url",
        url,
        "--k-min",
        "2",
        "--k-max",
        "2",
        "--min-claims",
        "3",
    ])
}

async fn auto_frames(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM frames WHERE name LIKE 'Auto-frame-%'")
        .fetch_one(pool)
        .await
        .expect("count frames")
}

/// Each claim is bound to the hypothesis whose own claim it is closest to.
/// The three hypotheses of the first cluster are its first three claims,
/// leaning three different ways; the next three claims lean 2, 2, 0, which no
/// rule based on their position gives.
#[sqlx::test(migrations = "../../migrations")]
async fn create_frames_binds_each_claim_to_its_nearest_hypothesis(pool: PgPool) {
    let agent = seed_agent(&pool).await;
    let mut expected = Vec::new();
    for (n, hypothesis) in [0usize, 1, 2, 2, 2, 0].into_iter().enumerate() {
        let id = seed_claim_at(
            &pool,
            1 + n as u128,
            agent,
            &format!("nearest hypothesis, member {n}"),
            &leaning(0, 100 + hypothesis),
        )
        .await;
        expected.push((id, hypothesis as i32));
    }
    for n in 0..3u8 {
        seed_claim_at(
            &pool,
            100 + u128::from(n),
            agent,
            &format!("nearest hypothesis, other cluster {n}"),
            &embedding(10, f32::from(n) * 0.01),
        )
        .await;
    }
    let url = fixture::database_url_for(&pool).await;
    let r = create_two_frames(&url);
    assert_eq!(r.code, 0, "{}", r.show());

    for (claim, hypothesis) in expected {
        let bound: Vec<(i32, String)> = sqlx::query_as(
            "SELECT cf.hypothesis_index, f.hypotheses[cf.hypothesis_index + 1] \
               FROM claim_frames cf JOIN frames f ON f.id = cf.frame_id \
              WHERE cf.claim_id = $1 AND f.name LIKE 'Auto-frame-%'",
        )
        .bind(claim)
        .fetch_all(&pool)
        .await
        .expect("read binding");
        assert_eq!(
            bound,
            vec![(
                hypothesis,
                format!("nearest hypothesis, member {hypothesis}")
            )],
            "claim {claim}"
        );
    }
}

/// A binding refused part-way leaves no half-written frame behind, so the
/// command can be run again once the cause is gone.
#[sqlx::test(migrations = "../../migrations")]
async fn create_frames_leaves_no_half_written_frame(pool: PgPool) {
    let agent = seed_agent(&pool).await;
    for (axis, label) in [(0usize, "alpha"), (10usize, "beta")] {
        for j in 0..3u8 {
            let emb = embedding(axis, f32::from(j) * 0.01);
            seed_claim(&pool, agent, &format!("atomic run {label} {j}"), &emb).await;
        }
    }
    // Refuses the binding of one claim of each cluster, so at least one frame
    // and some bindings come before the refusal in any order.
    for sql in [
        "CREATE FUNCTION refuse_test_binding() RETURNS trigger LANGUAGE plpgsql AS $$ \
         BEGIN \
           IF (SELECT content FROM claims WHERE id = NEW.claim_id) LIKE 'atomic run % 2' THEN \
             RAISE EXCEPTION 'refused by the test'; \
           END IF; \
           RETURN NEW; \
         END $$",
        "CREATE TRIGGER refuse_test_binding BEFORE INSERT ON claim_frames \
         FOR EACH ROW EXECUTE FUNCTION refuse_test_binding()",
    ] {
        sqlx::query(sql).execute(&pool).await.expect("test trigger");
    }
    let url = fixture::database_url_for(&pool).await;
    let r = create_two_frames(&url);
    assert_ne!(r.code, 0, "{}", r.show());
    assert_eq!(auto_frames(&pool).await, 0, "{}", r.show());

    sqlx::query("DROP TRIGGER refuse_test_binding ON claim_frames")
        .execute(&pool)
        .await
        .expect("drop test trigger");
    let again = create_two_frames(&url);
    assert_eq!(again.code, 0, "{}", again.show());
    assert_eq!(auto_frames(&pool).await, 2, "{}", again.show());
}

/// Wait until `condition` (a query for one boolean) holds.
async fn wait_until(pool: &PgPool, what: &str, condition: &str) {
    for _ in 0..600 {
        let holds: bool = sqlx::query_scalar(condition)
            .fetch_one(pool)
            .await
            .expect("poll");
        if holds {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("timed out waiting until {what}");
}

/// A claim restricted while its cluster is being written ends with its frame
/// binding restricted too, whichever of the two commits first.
///
/// The run is held right after it wrote the claim's binding, uncommitted and
/// so out of the restriction's sight, and the claim is restricted from a
/// second session. The claim is its cluster's last, quoted by no hypothesis.
///
/// Verified to fail: without the row lock the restriction commits during the
/// hold and the binding is committed after it, still public.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_restricted_during_the_write_keeps_no_public_binding(pool: PgPool) {
    let agent = seed_agent(&pool).await;
    let (_, group) = fixture::seed_agent_with_group(&pool, "dekg-race").await;
    let mut ids = Vec::new();
    for (axis, label) in [(0usize, "alpha"), (10usize, "beta")] {
        for j in 0..4u8 {
            let id = (axis as u128) * 100 + u128::from(j) + 1;
            let emb = embedding(axis, f32::from(j) * 0.01);
            let content = format!("restricted meanwhile {label} {j}");
            ids.push(seed_claim_at(&pool, id, agent, &content, &emb).await);
        }
    }
    let target = ids[3];
    // `zz_`: after the trigger that stamps a new binding with its claim's
    // audience, so the hold comes after the last read of the claim.
    for sql in [
        format!(
            "CREATE FUNCTION hold_test_binding() RETURNS trigger LANGUAGE plpgsql AS $$ \
             BEGIN \
               IF EXISTS (SELECT 1 FROM written WHERE claim_id = '{target}') THEN \
                 PERFORM pg_advisory_xact_lock(111); \
               END IF; \
               RETURN NULL; \
             END $$"
        ),
        "CREATE TRIGGER zz_hold_test_binding AFTER INSERT ON claim_frames \
         REFERENCING NEW TABLE AS written \
         FOR EACH STATEMENT EXECUTE FUNCTION hold_test_binding()"
            .to_string(),
    ] {
        sqlx::query(&sql)
            .execute(&pool)
            .await
            .expect("test trigger");
    }
    let mut holder = pool.acquire().await.expect("holder");
    sqlx::query("SELECT pg_advisory_lock(111)")
        .execute(&mut *holder)
        .await
        .expect("hold");

    let url = fixture::database_url_for(&pool).await;
    let run = tokio::task::spawn_blocking(move || create_two_frames(&url));
    wait_until(
        &pool,
        "the run is held",
        "SELECT EXISTS (SELECT 1 FROM pg_locks l JOIN pg_database d ON d.oid = l.database \
          WHERE d.datname = current_database() AND l.locktype = 'advisory' AND NOT l.granted)",
    )
    .await;

    let session = pool.clone();
    let mut restriction = tokio::spawn(async move {
        sqlx::query("UPDATE claims SET visibility = 'group', owner_group_id = $2 WHERE id = $1")
            .bind(target)
            .bind(group)
            .execute(&session)
            .await
            .expect("restrict")
    });
    // Either it is done within the hold, or it is waiting for the run.
    let done_during_the_hold =
        tokio::time::timeout(std::time::Duration::from_secs(3), &mut restriction)
            .await
            .is_ok();
    sqlx::query("SELECT pg_advisory_unlock(111)")
        .execute(&mut *holder)
        .await
        .expect("release");
    let r = run.await.expect("join the run");
    assert_eq!(r.code, 0, "{}", r.show());
    if !done_during_the_hold {
        restriction.await.expect("join the restriction");
    }

    let audiences: Vec<(String, Uuid)> =
        sqlx::query_as("SELECT visibility, owner_group_id FROM claim_frames WHERE claim_id = $1")
            .bind(target)
            .fetch_all(&pool)
            .await
            .expect("read the binding");
    assert_eq!(
        audiences,
        vec![("group".to_string(), group)],
        "restricted during the hold: {done_during_the_hold}\n{}",
        r.show()
    );
}

/// Each frame is written on its own. After a run that failed on one cluster,
/// the next run leaves the frames that are there and writes the missing ones.
#[sqlx::test(migrations = "../../migrations")]
async fn create_frames_finishes_what_a_failed_run_left(pool: PgPool) {
    let agent = seed_agent(&pool).await;
    for (axis, label) in [(0usize, "alpha"), (10usize, "beta")] {
        for j in 0..3u8 {
            let emb = embedding(axis, f32::from(j) * 0.01);
            seed_claim(&pool, agent, &format!("resumed run {label} {j}"), &emb).await;
        }
    }
    // Refuses the second frame's first binding, whichever cluster is second.
    for sql in [
        "CREATE FUNCTION refuse_second_frame() RETURNS trigger LANGUAGE plpgsql AS $$ \
         BEGIN \
           IF (SELECT count(*) FROM frames WHERE name LIKE 'Auto-frame-%') > 1 THEN \
             RAISE EXCEPTION 'refused by the test'; \
           END IF; \
           RETURN NEW; \
         END $$",
        "CREATE TRIGGER refuse_second_frame BEFORE INSERT ON claim_frames \
         FOR EACH ROW EXECUTE FUNCTION refuse_second_frame()",
    ] {
        sqlx::query(sql).execute(&pool).await.expect("test trigger");
    }
    let url = fixture::database_url_for(&pool).await;
    let r = create_two_frames(&url);
    assert_ne!(r.code, 0, "{}", r.show());
    assert_eq!(auto_frames(&pool).await, 1, "{}", r.show());

    sqlx::query("DROP TRIGGER refuse_second_frame ON claim_frames")
        .execute(&pool)
        .await
        .expect("drop test trigger");
    let again = create_two_frames(&url);
    assert_eq!(again.code, 0, "{}", again.show());
    assert!(
        again
            .stdout
            .contains("Created 1 frames, assigned 3 claims (1 frames already existed)"),
        "{}",
        again.show()
    );
    let bound: Vec<i64> = sqlx::query_scalar(
        "SELECT count(cf.claim_id) FROM frames f LEFT JOIN claim_frames cf ON cf.frame_id = f.id \
          WHERE f.name LIKE 'Auto-frame-%' GROUP BY f.id",
    )
    .fetch_all(&pool)
    .await
    .expect("count bindings");
    assert_eq!(bound, vec![3, 3], "{}", again.show());
}
