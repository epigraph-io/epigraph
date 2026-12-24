//! Who can read a group-private hypothesis and its experiments through the
//! `experiment` and `hypothesis` binaries (backlog d24cfff7).
//!
//! Both are operator tools: they connect with
//! `epigraph_cli::MaintenancePool` and read with a bypass viewer, so they have
//! no notion of a calling member and nothing to filter by. What keeps a
//! private hypothesis from a caller who may not see it is that the binaries
//! refuse to run on an ordinary application login. That is what is pinned
//! here, on real NOSUPERUSER logins: an `epigraph_app` login gets the
//! privilege refusal and none of the private text, whether the login arrives
//! as `MAINTENANCE_DATABASE_URL` or through the `DATABASE_URL` fallback, and a
//! write command changes nothing. An `epigraph_maintenance` login reads it
//! all, which is the design and shows the refusals are not some other failure.
//!
//! The per-member filtering of the same reads belongs to the HTTP and MCP
//! surfaces, and is tested there.

mod viewer_fixture;

use std::process::Command;

use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture as fixture;

const EXPERIMENT: &str = env!("CARGO_BIN_EXE_experiment");
const HYPOTHESIS: &str = env!("CARGO_BIN_EXE_hypothesis");

const STATEMENT: &str = "private hypothesis: the seeded surface stays passivated";

/// A NOSUPERUSER login in `parent`: `(role, dsn)`. The caller drops the role.
async fn create_login(pool: &PgPool, parent: &str) -> (String, String) {
    let role = format!("hypcli_{}", Uuid::new_v4().simple());
    let password = Uuid::new_v4().simple().to_string();
    sqlx::query(&format!(
        "CREATE ROLE {role} LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD '{password}' IN ROLE {parent}"
    ))
    .execute(pool)
    .await
    .expect("create the login");
    let base = fixture::database_url_for(pool).await;
    let (scheme, rest) = base.split_once("://").expect("a scheme");
    let (_, host_path) = rest.split_once('@').expect("credentials in the DSN");
    let dsn = format!("{scheme}://{role}:{password}@{host_path}");
    (role, dsn)
}

struct Run {
    ok: bool,
    stdout: String,
    stderr: String,
}

/// Run `bin` with only the two DSNs in its environment. Both are always set
/// (an empty `MAINTENANCE_DATABASE_URL` counts as absent), so a `.env` file
/// near the working directory cannot supply either.
fn run(bin: &str, args: &[&str], database_url: &str, maintenance_url: &str) -> Run {
    let out = Command::new(bin)
        .env_clear()
        .env("DATABASE_URL", database_url)
        .env("MAINTENANCE_DATABASE_URL", maintenance_url)
        .env("RUST_LOG", "warn")
        .args(args)
        .current_dir(std::env::temp_dir())
        .output()
        .expect("run the binary");
    Run {
        ok: out.status.success(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

async fn status_of(pool: &PgPool, experiment: Uuid) -> String {
    sqlx::query_scalar("SELECT status FROM experiments WHERE id = $1")
        .bind(experiment)
        .fetch_one(pool)
        .await
        .expect("experiment status")
}

#[sqlx::test(migrations = "../../migrations")]
async fn only_a_maintenance_login_reads_a_private_hypothesis_through_the_clis(pool: PgPool) {
    let (author, group) = fixture::seed_agent_with_group(&pool, "hypothesis-cli-author").await;
    let hypothesis = fixture::seed_group_claim(&pool, author, group, STATEMENT).await;
    let experiment: Uuid = sqlx::query_scalar(
        "INSERT INTO experiments (hypothesis_id, created_by, protocol) \
         VALUES ($1, $2, 'private protocol') RETURNING id",
    )
    .bind(hypothesis)
    .bind(author)
    .fetch_one(&pool)
    .await
    .expect("seed experiment");
    let before = status_of(&pool, experiment).await;

    let (hyp, exp) = (hypothesis.to_string(), experiment.to_string());
    let design = ["design", hyp.as_str()];
    let status = ["status", hyp.as_str()];
    let start = ["start", exp.as_str()];

    let (app_role, app) = create_login(&pool, "epigraph_app").await;
    let (maint_role, maint) = create_login(&pool, "epigraph_maintenance").await;
    let refused: Vec<(&str, Run)> = [
        ("design, fallback", run(EXPERIMENT, &design, &app, "")),
        ("design", run(EXPERIMENT, &design, &app, &app)),
        ("status, fallback", run(HYPOTHESIS, &status, &app, "")),
        ("status", run(HYPOTHESIS, &status, &app, &app)),
        ("start, fallback", run(EXPERIMENT, &start, &app, "")),
        ("start", run(EXPERIMENT, &start, &app, &app)),
    ]
    .into();
    let after_refusals = status_of(&pool, experiment).await;
    let read_design = run(EXPERIMENT, &design, &app, &maint);
    let read_status = run(HYPOTHESIS, &status, &app, &maint);
    // Roles are cluster-global: drop them before any assertion can fail.
    for role in [&app_role, &maint_role] {
        let _ = sqlx::query(&format!("DROP ROLE IF EXISTS {role}"))
            .execute(&pool)
            .await;
    }

    for (what, r) in &refused {
        assert!(!r.ok, "{what}: an application login must be refused");
        assert!(
            r.stderr.contains("does not satisfy epigraph_bypass()"),
            "{what}: refused for another reason:\n{}",
            r.stderr
        );
        for private in [STATEMENT, "private protocol", exp.as_str()] {
            assert!(
                !r.stdout.contains(private) && !r.stderr.contains(private),
                "{what}: disclosed {private:?}"
            );
        }
    }
    assert_eq!(after_refusals, before, "a refused `start` changed the row");

    // The positive control: the same commands on a maintenance login.
    assert!(read_design.ok, "design:\n{}", read_design.stderr);
    assert!(
        read_design.stdout.contains(STATEMENT) && read_design.stdout.contains(&exp),
        "design must print the statement and the experiment:\n{}",
        read_design.stdout
    );
    assert!(read_status.ok, "status:\n{}", read_status.stderr);
    assert!(
        read_status.stdout.contains(STATEMENT),
        "status must print the statement:\n{}",
        read_status.stdout
    );
}
