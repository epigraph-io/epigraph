//! `recompute_theme_centroids` (backlog ea506ff9) driven as a real process on
//! real LOGIN roles, in the deployed shape: `DATABASE_URL` is an
//! `epigraph_app` login and `MAINTENANCE_DATABASE_URL` an
//! `epigraph_maintenance` login. Neither is a superuser; the superuser fixture
//! pool only seeds rows and reads results.
//!
//! What is pinned: a theme with a public member and two teams' private members
//! gets a centroid and a count over all of them; the dry run writes nothing
//! and names the same themes and counts; `--theme-id` writes only that theme;
//! an application login is refused with nothing written.

#[path = "viewer_fixture.rs"]
mod viewer_fixture;

use std::process::Command;

use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

const BIN: &str = env!("CARGO_BIN_EXE_recompute_theme_centroids");
const DIM: usize = 1536;

// ── logins and the process ──────────────────────────────────────────────────

async fn create_login(pool: &PgPool, parent: &str) -> (String, String) {
    let role = format!("ea50_{}_{}", parent, Uuid::new_v4().simple());
    let password = Uuid::new_v4().simple().to_string();
    sqlx::query(&format!(
        "CREATE ROLE {role} LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD '{password}' IN ROLE {parent}"
    ))
    .execute(pool)
    .await
    .expect("create the login");
    let base = viewer_fixture::database_url_for(pool).await;
    let scheme_end = base.find("://").expect("a scheme") + 3;
    let host_path = &base[base.find('@').expect("credentials in the DSN") + 1..];
    let url = format!("{}{role}:{password}@{host_path}", &base[..scheme_end]);
    (role, url)
}

async fn drop_login(pool: &PgPool, role: &str) {
    let _ = sqlx::query(&format!("DROP ROLE IF EXISTS {role}"))
        .execute(pool)
        .await;
}

struct Run {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Run {
    fn summary(&self) -> Value {
        serde_json::from_str(&self.stdout).unwrap_or_else(|e| {
            panic!(
                "stdout is not one JSON object ({e})\nstdout: {}\nstderr: {}",
                self.stdout, self.stderr
            )
        })
    }
}

fn run(args: &[&str], database_url: &str, maintenance_url: Option<&str>) -> Run {
    let mut cmd = Command::new(BIN);
    cmd.env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("DATABASE_URL", database_url)
        .env("RUST_LOG", "warn")
        .args(args)
        .current_dir(std::env::temp_dir());
    if let Some(m) = maintenance_url {
        cmd.env("MAINTENANCE_DATABASE_URL", m);
    }
    let out = cmd.output().expect("run recompute_theme_centroids");
    Run {
        code: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

/// Run the binary in the deployed shape (an application `DATABASE_URL`, a
/// maintenance `MAINTENANCE_DATABASE_URL`), dropping both logins before the
/// caller asserts anything.
async fn run_deployed(pool: &PgPool, args: &[&str]) -> Run {
    let (maint_role, maint_url) = create_login(pool, "epigraph_maintenance").await;
    let (app_role, app_url) = create_login(pool, "epigraph_app").await;
    let r = run(args, &app_url, Some(&maint_url));
    drop_login(pool, &maint_role).await;
    drop_login(pool, &app_role).await;
    r
}

// ── seeding ─────────────────────────────────────────────────────────────────

async fn team(pool: &PgPool, label: &str) -> Uuid {
    let id = Uuid::new_v4();
    let key: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO groups (id, display_name, did_key, public_key, kind) \
         VALUES ($1, $2, 'did:epigraph:test-team:' || $1::text, $3, 'team')",
    )
    .bind(id)
    .bind(label)
    .bind(&key)
    .execute(pool)
    .await
    .expect("seed team");
    id
}

async fn agent(pool: &PgPool) -> Uuid {
    let id = Uuid::new_v4();
    let pk: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO agents (id, public_key, agent_type, display_name) \
         VALUES ($1, $2, 'system', 'ea506ff9 filer')",
    )
    .bind(id)
    .bind(&pk)
    .execute(pool)
    .await
    .expect("seed agent");
    id
}

/// The unit vector on `axis`.
fn vector(axis: usize) -> String {
    let mut v = vec![0.0_f32; DIM];
    v[axis] = 1.0;
    let parts: Vec<String> = v.iter().map(|x| format!("{x}")).collect();
    format!("[{}]", parts.join(","))
}

async fn theme(pool: &PgPool, label: &str, axis: usize) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO claim_themes (label, centroid, claim_count) VALUES ($1, $2::vector, 99) \
         RETURNING id",
    )
    .bind(label)
    .bind(vector(axis))
    .fetch_one(pool)
    .await
    .expect("seed theme")
}

/// One claim on `axis` in `theme`, private to `owner` (`None`: public).
async fn member(pool: &PgPool, filer: Uuid, owner: Option<Uuid>, theme: Uuid, axis: usize) {
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id, theme_id, embedding) \
         VALUES (gen_random_uuid(), 'ea506ff9 claim ' || gen_random_uuid()::text, \
                 decode(md5(random()::text) || md5(random()::text), 'hex'), 0.6, $1, true, \
                 CASE WHEN $2::uuid IS NULL THEN 'public' ELSE 'group' END, \
                 COALESCE($2, '00000000-0000-0000-0000-000000000000'), $3, $4::vector)",
    )
    .bind(filer)
    .bind(owner)
    .bind(theme)
    .bind(vector(axis))
    .execute(pool)
    .await
    .expect("seed member");
}

/// The theme every reader shares: one public member and one private member of
/// each of two teams, on three axes. `other` holds one public member.
struct World {
    mixed: Uuid,
    other: Uuid,
}

const PUBLIC: usize = 0;
const TEAM_A: usize = 100;
const TEAM_B: usize = 200;

async fn world(pool: &PgPool) -> World {
    let filer = agent(pool).await;
    let a = team(pool, "ea506ff9 team A").await;
    let b = team(pool, "ea506ff9 team B").await;
    // Both start with a centroid on an axis no member is on, and a count of 99.
    let mixed = theme(pool, "ea506ff9 mixed", 1000).await;
    let other = theme(pool, "ea506ff9 other", 1000).await;
    member(pool, filer, None, mixed, PUBLIC).await;
    member(pool, filer, Some(a), mixed, TEAM_A).await;
    member(pool, filer, Some(b), mixed, TEAM_B).await;
    member(pool, filer, None, other, PUBLIC).await;
    World { mixed, other }
}

/// `(claim_count, centroid at PUBLIC, TEAM_A, TEAM_B)`, on the superuser pool.
async fn stored(pool: &PgPool, theme: Uuid) -> (i32, [f32; 3]) {
    let (n, v): (i32, Vec<f32>) =
        sqlx::query_as("SELECT claim_count, centroid::real[] FROM claim_themes WHERE id = $1")
            .bind(theme)
            .fetch_one(pool)
            .await
            .expect("read theme");
    (n, [v[PUBLIC], v[TEAM_A], v[TEAM_B]])
}

const UNTOUCHED: (i32, [f32; 3]) = (99, [0.0, 0.0, 0.0]);

fn thirds(got: (i32, [f32; 3])) -> bool {
    got.0 == 3 && got.1.iter().all(|x| (x - 1.0 / 3.0).abs() < 1e-5)
}

fn assert_ok(r: &Run) {
    assert_eq!(
        r.code,
        Some(0),
        "stdout: {}\nstderr: {}",
        r.stdout,
        r.stderr
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn apply_averages_public_and_every_teams_private_members(pool: PgPool) {
    let w = world(&pool).await;

    let dry = run_deployed(&pool, &[]).await;
    assert_ok(&dry);
    assert_eq!(stored(&pool, w.mixed).await, UNTOUCHED, "the dry run wrote");
    assert_eq!(stored(&pool, w.other).await, UNTOUCHED, "the dry run wrote");

    let r = run_deployed(&pool, &["--apply"]).await;
    assert_ok(&r);
    let mixed = stored(&pool, w.mixed).await;
    assert!(
        thirds(mixed),
        "the centroid must average the public member and both teams' private members: {mixed:?}"
    );
    assert_eq!(stored(&pool, w.other).await, (1, [1.0, 0.0, 0.0]));

    let (dry, applied) = (dry.summary(), r.summary());
    assert_eq!(dry["applied"], false);
    assert_eq!(applied["applied"], true);
    assert_eq!(applied["count"], 2);
    assert_eq!(applied["themes"][0]["claim_count"], 3);
    assert_eq!(
        dry["themes"], applied["themes"],
        "the preview is not what --apply wrote"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn theme_id_limits_the_write_and_names_what_it_skipped(pool: PgPool) {
    let w = world(&pool).await;
    let empty = theme(&pool, "ea506ff9 empty", 1000).await;

    let (mixed, empty_id) = (w.mixed.to_string(), empty.to_string());
    let args = ["--apply", "--theme-id", &mixed, "--theme-id", &empty_id];
    let r = run_deployed(&pool, &args).await;
    assert_ok(&r);
    assert!(thirds(stored(&pool, w.mixed).await));
    assert_eq!(
        stored(&pool, w.other).await,
        UNTOUCHED,
        "--theme-id wrote another theme"
    );
    assert_eq!(
        stored(&pool, empty).await,
        UNTOUCHED,
        "a theme with no member was written"
    );
    assert_eq!(r.summary()["skipped_theme_ids"], serde_json::json!([empty]));
}

/// Without a maintenance DSN it refuses, even when `DATABASE_URL` could write;
/// with an application login as the maintenance DSN it refuses too.
#[sqlx::test(migrations = "../../migrations")]
async fn it_refuses_a_connection_that_does_not_see_every_member(pool: PgPool) {
    let w = world(&pool).await;

    let superuser = viewer_fixture::database_url_for(&pool).await;
    let unset = run(&["--apply"], &superuser, None);
    let (role, app_url) = create_login(&pool, "epigraph_app").await;
    let app = run(&["--apply"], &app_url, Some(&app_url));
    // The repository function holds the same line without the binary's checks.
    let app_pool = PgPool::connect(&app_url)
        .await
        .expect("connect as the app login");
    let mut conn = app_pool.acquire().await.expect("an app connection");
    let direct = epigraph_db::ClaimThemeRepository::recompute_centroids(&mut conn, None).await;
    drop(conn);
    app_pool.close().await;
    drop_login(&pool, &role).await;

    assert_eq!(unset.code, Some(1), "{}", unset.stderr);
    assert!(
        unset
            .stderr
            .contains("explicitly configured MAINTENANCE_DATABASE_URL"),
        "{}",
        unset.stderr
    );
    assert_eq!(app.code, Some(1), "{}", app.stderr);
    assert!(
        matches!(&direct, Err(epigraph_db::DbError::InvalidData { reason })
            if reason.contains("privileged (maintenance) connection")),
        "{direct:?}"
    );
    assert_eq!(stored(&pool, w.mixed).await, UNTOUCHED);
}
