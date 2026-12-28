//! What the `experiment` and `hypothesis` binaries, and the `protocol_gen` and
//! `method_search` that `experiment` runs, show and change, by the agent they
//! run as (backlog d24cfff7).
//!
//! Each runs as the agent `--agent-id` names, on the application login in
//! `DATABASE_URL`, stamped with that agent's viewer. Pinned here on a real
//! NOSUPERUSER `epigraph_app` login: a writer of the hypothesis's group reads
//! and changes it; a reader of the group reads it and changes nothing; an
//! agent outside the group gets the answer a hypothesis that does not exist
//! gets, none of the private text, and changes nothing. The same holds on a
//! login that row security does not bind, so the commands' own gate is
//! measured and not only the policies. Without an agent every binary stops
//! before connecting.

mod viewer_fixture;

use std::process::Command;

use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture as fixture;

const EXPERIMENT: &str = env!("CARGO_BIN_EXE_experiment");
const HYPOTHESIS: &str = env!("CARGO_BIN_EXE_hypothesis");
const PROTOCOL_GEN: &str = env!("CARGO_BIN_EXE_protocol_gen");
const METHOD_SEARCH: &str = env!("CARGO_BIN_EXE_method_search");

const STATEMENT: &str = "private hypothesis: the seeded surface stays passivated";

/// A NOSUPERUSER login in `epigraph_app`: `(role, dsn)`. The caller drops the
/// role.
async fn app_login(pool: &PgPool) -> (String, String) {
    let role = format!("hypcli_{}", Uuid::new_v4().simple());
    let password = Uuid::new_v4().simple().to_string();
    sqlx::query(&format!(
        "CREATE ROLE {role} LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD '{password}' \
         IN ROLE epigraph_app"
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
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

/// Run `bin` with only the DSN and the agent in its environment, and no
/// maintenance DSN. `PATH` is empty, so a delegated program is never found. The
/// model key is not one: `protocol_gen` starts only with a key, and no run here
/// gets as far as the model.
fn run(bin: &str, args: &[&str], database_url: &str, agent: Option<Uuid>) -> Run {
    run_with(&[("RUST_LOG", "warn")], bin, args, database_url, agent)
}

/// [`run`] with `vars` in the environment in place of its `RUST_LOG`.
fn run_with(
    vars: &[(&str, &str)],
    bin: &str,
    args: &[&str],
    database_url: &str,
    agent: Option<Uuid>,
) -> Run {
    let mut cmd = Command::new(bin);
    cmd.env_clear()
        .env("DATABASE_URL", database_url)
        .env("MAINTENANCE_DATABASE_URL", "")
        .env("PATH", "")
        .env("ANTHROPIC_API_KEY", "no-key")
        .envs(vars.iter().copied())
        .args(args)
        .current_dir(std::env::temp_dir());
    if let Some(agent) = agent {
        cmd.env("EPIGRAPH_AGENT_ID", agent.to_string());
    }
    let out = cmd.output().expect("run the binary");
    Run {
        code: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

/// Everything a refused command must leave alone: the experiment's status, its
/// result's measurement count, and how many rows of each kind there are.
async fn state(pool: &PgPool, experiment: Uuid) -> (String, i32, i64, i64, i64, i64, i64) {
    sqlx::query_as(
        "SELECT e.status, r.measurement_count, \
                (SELECT count(*) FROM experiments), \
                (SELECT count(*) FROM experiment_results), \
                (SELECT count(*) FROM analyses), \
                (SELECT count(*) FROM evidence), \
                (SELECT count(*) FROM edges) \
           FROM experiments e JOIN experiment_results r ON r.experiment_id = e.id \
          WHERE e.id = $1 ORDER BY r.created_at LIMIT 1",
    )
    .bind(experiment)
    .fetch_one(pool)
    .await
    .expect("state")
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_clis_show_and_change_only_what_their_agent_may(pool: PgPool) {
    let (author, group) = fixture::seed_agent_with_group(&pool, "hypothesis-cli-author").await;
    let (reader, _) = fixture::seed_agent_with_group(&pool, "hypothesis-cli-reader").await;
    fixture::seed_membership(&pool, reader, group, "reader").await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "hypothesis-cli-stranger").await;
    sqlx::query(
        "INSERT INTO frames (name, hypotheses) \
         VALUES ('hypothesis_assessment', ARRAY['true','false']::text[]) ON CONFLICT DO NOTHING",
    )
    .execute(&pool)
    .await
    .expect("seed the frame");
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
    let measurement = r#"{"value": 1.2, "random_error": 0.05, "systematic_error": 0.02}"#;
    let result: Uuid = sqlx::query_scalar(
        "INSERT INTO experiment_results \
             (experiment_id, data_source, raw_measurements, measurement_count) \
         VALUES ($1, 'manual', $2::jsonb, 1) RETURNING id",
    )
    .bind(experiment)
    .bind(format!("[{measurement}]"))
    .fetch_one(&pool)
    .await
    .expect("seed result");

    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("cli-{experiment}"));
    std::fs::create_dir_all(&dir).expect("scratch");
    let results = dir.join("results.json").display().to_string();
    let more = dir.join("more.json").display().to_string();
    std::fs::write(&results, format!(r#"{{"measurements": [{measurement}]}}"#)).expect("results");
    std::fs::write(&more, format!("[{measurement}]")).expect("measurements");

    let (hyp, exp, res) = (
        hypothesis.to_string(),
        experiment.to_string(),
        result.to_string(),
    );
    // What each reads or changes, and the entity its "not found" names.
    let reads: [(&str, Vec<&str>); 2] = [
        (HYPOTHESIS, vec!["status", &hyp]),
        (EXPERIMENT, vec!["design", &hyp]),
    ];
    let writes: [(&str, Vec<&str>); 8] = [
        (HYPOTHESIS, vec!["promote", &hyp]),
        (EXPERIMENT, vec!["create", &hyp]),
        (EXPERIMENT, vec!["design", &hyp, "--llm"]),
        (EXPERIMENT, vec!["start", &exp]),
        (EXPERIMENT, vec!["submit", &exp, &results]),
        (EXPERIMENT, vec!["add", &res, &more]),
        (EXPERIMENT, vec!["analyze", &res, "--direction", "supports"]),
        (PROTOCOL_GEN, vec!["--overwrite", &hyp]),
    ];
    let searches = [
        (EXPERIMENT, vec!["search-methods", hyp.as_str()]),
        (METHOD_SEARCH, vec!["--gaps-only", hyp.as_str()]),
    ];

    let before = state(&pool, experiment).await;
    let (app_role, app) = app_login(&pool).await;
    let owner = fixture::database_url_for(&pool).await;
    let mut strangers = Vec::new();
    let mut readers = Vec::new();
    for (login, dsn) in [("app", app.as_str()), ("row security not binding", &owner)] {
        for (bin, args) in reads.iter().chain(&writes).chain(&searches) {
            strangers.push((login, args.clone(), run(bin, args, dsn, Some(stranger))));
        }
        for (bin, args) in &writes {
            readers.push((login, args.clone(), run(bin, args, dsn, Some(reader))));
        }
    }
    let reader_reads: Vec<Run> = reads
        .iter()
        .map(|(bin, args)| run(bin, args, &app, Some(reader)))
        .collect();
    let after_refusals = state(&pool, experiment).await;
    // Every experiment write, on the application login, as the author.
    let author_reads: Vec<Run> = reads
        .iter()
        .map(|(bin, args)| run(bin, args, &app, Some(author)))
        .collect();
    let author_writes: Vec<(&Vec<&str>, Run)> = writes[1..]
        .iter()
        .filter(|(bin, args)| *bin != PROTOCOL_GEN && !args.contains(&"--llm"))
        .map(|(bin, args)| (args, run(bin, args, &app, Some(author))))
        .collect();
    let searched = run(METHOD_SEARCH, &searches[1].1, &app, Some(reader));
    let after = state(&pool, experiment).await;
    let authored: (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM analyses WHERE agent_id = $1), \
                (SELECT count(*) FROM experiments WHERE created_by = $1)",
    )
    .bind(author)
    .fetch_one(&pool)
    .await
    .expect("authorship");
    // Roles are cluster-global: drop it before any assertion can fail.
    let _ = sqlx::query(&format!("DROP ROLE IF EXISTS {app_role}"))
        .execute(&pool)
        .await;
    std::fs::remove_dir_all(&dir).expect("remove the scratch directory");

    for (login, args, r) in &strangers {
        assert_eq!(r.code, Some(1), "{login} {args:?}:\n{}", r.stderr);
        let id = args[1];
        assert!(
            r.stderr.contains(&format!("{id} not found")),
            "{login} {args:?}: a non-member is told what an unknown id is told:\n{}",
            r.stderr
        );
        for private in [STATEMENT, "private protocol"] {
            assert!(
                !r.stdout.contains(private) && !r.stderr.contains(private),
                "{login} {args:?}: disclosed {private:?}"
            );
        }
        assert_eq!(r.stdout, "", "{login} {args:?}: nothing is printed");
    }
    for (login, args, r) in &readers {
        assert_eq!(r.code, Some(1), "{login} {args:?}:\n{}", r.stderr);
        assert!(
            r.stderr.contains("holds no admin or writer membership"),
            "{login} {args:?}: a reader is refused by the gate:\n{}",
            r.stderr
        );
    }
    assert_eq!(after_refusals, before, "a refused command changed a row");

    for (who, runs) in [("reader", &reader_reads), ("author", &author_reads)] {
        for r in runs {
            assert_eq!(r.code, Some(0), "{who}:\n{}", r.stderr);
            assert!(r.stdout.contains(STATEMENT), "{who}:\n{}", r.stdout);
        }
        assert!(runs[1].stdout.contains(&exp), "{who}:\n{}", runs[1].stdout);
    }
    assert_eq!(searched.code, Some(0), "{}", searched.stderr);
    assert!(searched.stdout.contains("No evidence gaps found"));
    for (args, r) in &author_writes {
        assert_eq!(r.code, Some(0), "author {args:?}:\n{}", r.stderr);
    }
    assert_eq!(after.1, 2, "`add` added one measurement");
    assert_eq!(after.3, before.3 + 1, "`submit` filed one result");
    assert_eq!(
        authored,
        (1, 2),
        "the agent the command runs as authors what it writes"
    );
}

/// At the default log level both programs name the hypothesis by its id and
/// never by its statement, on a run that reaches the model. A proxy that hangs
/// up stands in for the network, so the model gives no answer.
#[sqlx::test(migrations = "../../migrations")]
async fn the_programs_log_the_hypothesis_by_its_id(pool: PgPool) {
    let (author, group) = fixture::seed_agent_with_group(&pool, "hypothesis-cli-log").await;
    let hypothesis = fixture::seed_group_claim(&pool, author, group, STATEMENT).await;
    let method: Uuid = sqlx::query_scalar(
        "INSERT INTO methods (name, canonical_name, technique_type) \
         VALUES ('spin coating', 'spin-coating', 'synthesis') RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .expect("seed a method without evidence");
    sqlx::query(
        "INSERT INTO experiments (hypothesis_id, created_by, method_ids) \
         VALUES ($1, $2, ARRAY[$3])",
    )
    .bind(hypothesis)
    .bind(author)
    .bind(method)
    .execute(&pool)
    .await
    .expect("seed experiment");

    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind the proxy");
    let proxy = format!("http://{}", listener.local_addr().expect("its address"));
    std::thread::spawn(move || listener.incoming().for_each(drop));
    let dsn = fixture::database_url_for(&pool).await;
    let id = hypothesis.to_string();
    for (bin, args) in [
        (PROTOCOL_GEN, vec!["--overwrite", id.as_str()]),
        (METHOD_SEARCH, vec![id.as_str()]),
    ] {
        let r = run_with(&[("HTTPS_PROXY", &proxy)], bin, &args, &dsn, Some(author));
        let said = format!("{}{}", r.stdout, r.stderr);
        assert_eq!(r.code, Some(1), "{bin}:\n{said}");
        assert!(
            said.contains("INFO") && said.contains(&id),
            "CALIBRATION: {bin} logged the id at the default level:\n{said}"
        );
        assert!(!said.contains(STATEMENT), "{bin}:\n{said}");
    }
}

/// A run without a hypothesis is decided by its own group, on the application
/// login and on one that row security does not bind. `analyze` has nothing to
/// conclude on there, so it writes nothing even for a writer.
#[sqlx::test(migrations = "../../migrations")]
async fn a_run_without_a_hypothesis_is_gated_on_its_own_group(pool: PgPool) {
    let (author, group) = fixture::seed_agent_with_group(&pool, "bare-run-author").await;
    let (reader, _) = fixture::seed_agent_with_group(&pool, "bare-run-reader").await;
    fixture::seed_membership(&pool, reader, group, "reader").await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "bare-run-stranger").await;
    let experiment: Uuid = sqlx::query_scalar(
        "INSERT INTO experiments (created_by, owner_group_id, visibility) \
         VALUES ($1, $2, 'group') RETURNING id",
    )
    .bind(author)
    .bind(group)
    .fetch_one(&pool)
    .await
    .expect("seed the run");
    let result: Uuid = sqlx::query_scalar(
        "INSERT INTO experiment_results \
             (experiment_id, data_source, raw_measurements, measurement_count) \
         VALUES ($1, 'manual', '[{\"value\": 1.2, \"random_error\": 0.05}]'::jsonb, 1) \
         RETURNING id",
    )
    .bind(experiment)
    .fetch_one(&pool)
    .await
    .expect("seed the result");
    let (exp, res) = (experiment.to_string(), result.to_string());
    let start = ["start", exp.as_str()];
    let analyze = ["analyze", res.as_str(), "--direction", "supports"];

    let before = state(&pool, experiment).await;
    let (app_role, app) = app_login(&pool).await;
    let owner = fixture::database_url_for(&pool).await;
    let mut refused = Vec::new();
    for dsn in [app.as_str(), &owner] {
        for args in [&start[..], &analyze[..]] {
            refused.push((
                format!("{} not found", args[1]),
                run(EXPERIMENT, args, dsn, Some(stranger)),
            ));
            refused.push((
                format!("the group that owns experiment {exp}"),
                run(EXPERIMENT, args, dsn, Some(reader)),
            ));
        }
        refused.push((
            format!("Experiment {exp} has no hypothesis"),
            run(EXPERIMENT, &analyze, dsn, Some(author)),
        ));
    }
    let after_refusals = state(&pool, experiment).await;
    let started = run(EXPERIMENT, &start, &app, Some(author));
    let after = state(&pool, experiment).await;
    // Roles are cluster-global: drop it before any assertion can fail.
    let _ = sqlx::query(&format!("DROP ROLE IF EXISTS {app_role}"))
        .execute(&pool)
        .await;

    for (said, r) in &refused {
        assert_eq!(r.code, Some(1), "{said}:\n{}", r.stderr);
        assert!(r.stderr.contains(said), "{said}:\n{}", r.stderr);
    }
    assert_eq!(after_refusals, before, "a refused command changed a row");
    assert_eq!(started.code, Some(0), "{}", started.stderr);
    assert_eq!(
        (before.0.as_str(), after.0.as_str()),
        ("designed", "running")
    );
}

/// `experiment analyze` names the migration it needs on a database without it,
/// and writes nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn analyze_names_the_migration_it_needs(pool: PgPool) {
    let (author, group) = fixture::seed_agent_with_group(&pool, "analyze-author").await;
    let hypothesis = fixture::seed_group_claim(&pool, author, group, STATEMENT).await;
    let result: Uuid = sqlx::query_scalar(
        "WITH e AS (INSERT INTO experiments (hypothesis_id, created_by) VALUES ($1, $2) \
                    RETURNING id) \
         INSERT INTO experiment_results \
             (experiment_id, data_source, raw_measurements, measurement_count) \
         SELECT id, 'manual', '[]'::jsonb, 0 FROM e RETURNING id",
    )
    .bind(hypothesis)
    .bind(author)
    .fetch_one(&pool)
    .await
    .expect("seed the result");
    sqlx::query("ALTER TABLE analyses DROP COLUMN concluded_claim_ids CASCADE")
        .execute(&pool)
        .await
        .expect("a database before 472");
    let r = run(
        EXPERIMENT,
        &["analyze", &result.to_string(), "--direction", "supports"],
        &fixture::database_url_for(&pool).await,
        Some(author),
    );
    assert_eq!(r.code, Some(1), "{}", r.stderr);
    assert!(r.stderr.contains("lacks migration 472"), "{}", r.stderr);
    let analyses: i64 = sqlx::query_scalar("SELECT count(*) FROM analyses")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(analyses, 0);
}

/// No agent named: clap's usage error, before any connection (the DSN names
/// nothing that listens).
#[test]
fn no_cli_runs_without_an_agent() {
    let id = Uuid::new_v4().to_string();
    for (bin, args) in [
        (HYPOTHESIS, ["status", id.as_str()]),
        (EXPERIMENT, ["start", id.as_str()]),
        (PROTOCOL_GEN, ["--overwrite", id.as_str()]),
        (METHOD_SEARCH, ["--gaps-only", id.as_str()]),
    ] {
        let r = run(bin, &args, "postgres://nobody@127.0.0.1:1/none", None);
        assert_eq!(r.code, Some(2), "{args:?}:\n{}", r.stderr);
        assert!(r.stderr.contains("--agent-id"), "{args:?}:\n{}", r.stderr);
    }
}
