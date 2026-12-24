//! `epigraph-operator reown-workflow-edges` and `reverse-workflow-edges`
//! (backlog 367c0615, the deploy-time step of migration 413), driven through
//! the real binary against a `#[sqlx::test]` database migrated 001 -> head,
//! on a REAL `NOSUPERUSER` maintenance login.
//!
//! The fixture is the legacy population 413 leaves world-owned: public edges
//! with a workflow end, stamped `('public', world)` (one with a recorded
//! writer, the rest with none), plus edges the verb must not touch (an
//! `AUTHORED` agent end, a group-private meet, a claim-to-claim edge) and one
//! it must hold (a plan whose own group is the world).
//!
//! What is pinned: the dry run prints 413's measure and the eligible edges by
//! relationship and target group kind and writes nothing (and takes no row
//! lock); `--apply` moves each eligible edge to its SOURCE end's group (a
//! workflow source's own group, a step claim's group), never its writer's and
//! never its target's, with a manifest and one audit
//! row, and nothing else; a wrong `--confirm-count` is refused with nothing
//! written and no manifest; the reversal restores every row byte for byte
//! (compared column by column, not by count), holds an edge moved since, and
//! `reown-reverse` refuses the manifest.

mod viewer_fixture;

use sqlx::PgPool;
use std::path::PathBuf;
use std::process::Command;
use uuid::Uuid;
use viewer_fixture as fixture;

const BIN: &str = env!("CARGO_BIN_EXE_epigraph-operator");
const DSN_ENV: &str = "EPIGRAPH_OPERATOR_MAINTENANCE_DSN";
const WORLD: Uuid = Uuid::nil();
const EVENT_APPLY: &str = "operator.workflow_edges_reowned";
const EVENT_REVERSE: &str = "operator.workflow_edges_reown_reversed";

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

fn run_with(args: &[&str], dsn: &str) -> Run {
    let out = Command::new(BIN)
        .args(args)
        .env("RUST_LOG", "warn")
        .env_remove("DATABASE_URL")
        .env_remove("MAINTENANCE_DATABASE_URL")
        .env(DSN_ENV, dsn)
        .output()
        .expect("spawn epigraph-operator");
    Run {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

async fn maintenance_login(pool: &PgPool) -> String {
    let url = fixture::database_url_for(pool).await;
    let role = format!("wfedge_maint_{}", Uuid::new_v4().simple());
    sqlx::query(&format!(
        "CREATE ROLE {role} LOGIN PASSWORD 'probe-only' NOSUPERUSER IN ROLE epigraph_maintenance"
    ))
    .execute(pool)
    .await
    .expect("create role");
    let (scheme, rest) = url.split_once("://").expect("scheme");
    let (_, host) = rest.split_once('@').expect("credentials");
    format!("{scheme}://{role}:probe-only@{host}")
}

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("operator-wf-edges-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&d).expect("scratch dir");
    d.join(name)
}

async fn team_group(pool: &PgPool, label: &str, admin: Uuid) -> Uuid {
    let g: Uuid = sqlx::query_scalar(
        "INSERT INTO groups (display_name, did_key, public_key, kind, created_by_agent_id) \
         VALUES ($1, 'did:epigraph:group:' || gen_random_uuid()::text, ''::bytea, 'team', $2) \
         RETURNING id",
    )
    .bind(label)
    .bind(admin)
    .fetch_one(pool)
    .await
    .expect("seed team group");
    g
}

async fn workflow(pool: &PgPool, name: &str, owner: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO workflows (id, canonical_name, generation, goal, owner_group_id, visibility) \
         VALUES ($1, $2, 0, $3, $4, 'public')",
    )
    .bind(id)
    .bind(name)
    .bind(format!("goal of {name}"))
    .bind(owner)
    .execute(pool)
    .await
    .expect("seed workflow");
    id
}

/// An edge written principal-less on the harness pool, with no writer
/// recorded. [`seed`] restamps the workflow-end ones to `('public', world)`,
/// the shape they had before migration 413.
async fn edge(pool: &PgPool, source: (Uuid, &str), target: (Uuid, &str), rel: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, $2, $3, $4, $5) RETURNING id",
    )
    .bind(source.0)
    .bind(source.1)
    .bind(target.0)
    .bind(target.1)
    .bind(rel)
    .fetch_one(pool)
    .await
    .unwrap_or_else(|e| panic!("seed edge {rel}: {e}"))
}

/// Every column of every edge, ordered: the before-image a reversal must give
/// back exactly.
type EdgeImage = Vec<(
    Uuid,
    Uuid,
    String,
    Option<Uuid>,
    Option<Uuid>,
    Option<chrono::DateTime<chrono::Utc>>,
    serde_json::Value,
    String,
)>;

async fn image(pool: &PgPool) -> EdgeImage {
    sqlx::query_as(
        "SELECT id, owner_group_id, visibility::text, co_owner_group_id, writer_group_id, \
                valid_to, properties, relationship \
           FROM edges ORDER BY id",
    )
    .fetch_all(pool)
    .await
    .expect("edge image")
}

async fn owner(pool: &PgPool, id: Uuid) -> (Uuid, String) {
    sqlx::query_as("SELECT owner_group_id, visibility::text FROM edges WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("edge owner")
}

async fn audit_count(pool: &PgPool, event: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM security_events WHERE event_type = $1")
        .bind(event)
        .fetch_one(pool)
        .await
        .expect("audit count")
}

struct Fx {
    dsn: String,
    operator: String,
    /// The personal group that owns plan `w_personal`.
    personal: Uuid,
    /// The team that owns plan `w_team`.
    team: Uuid,
    /// The writer whose group is recorded on `e_ref_personal`: never the owner.
    writer_group: Uuid,
    e_exec_personal: Uuid,
    e_exec_team: Uuid,
    /// `w_personal -invokes-> w_team`: the SOURCE workflow's group.
    e_ref_personal: Uuid,
    /// `step claim (personal) -invokes-> w_team`: the step claim's group, not
    /// the target workflow's.
    e_step_invokes_team: Uuid,
    /// A world-owned plan's executes edge: held.
    e_world_plan: Uuid,
}

async fn seed(pool: &PgPool) -> Fx {
    let (operator, _) = fixture::seed_human_operator(pool, "wfedge-operator").await;
    let (author, personal) = fixture::seed_agent_with_group(pool, "wfedge-author").await;
    let (_, writer_group) = fixture::seed_agent_with_group(pool, "wfedge-writer").await;
    let team = team_group(pool, "wfedge team", operator).await;

    let w_personal = workflow(pool, "wfedge-personal-plan", personal).await;
    let w_team = workflow(pool, "wfedge-team-plan", team).await;
    let w_world = workflow(pool, "wfedge-world-plan", WORLD).await;
    let c1 = fixture::seed_public_claim(pool, author, "wfedge step one").await;
    let c2 = fixture::seed_public_claim(pool, author, "wfedge step two").await;
    // A public step claim in the author's own (personal) group: its invokes
    // follows it, not the team that owns the invoked workflow.
    let c3 = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id) \
         VALUES ($1, 'wfedge step that invokes', $2, 0.7, $3, true, 'public', $4)",
    )
    .bind(c3)
    .bind(
        c3.as_bytes()
            .iter()
            .copied()
            .cycle()
            .take(32)
            .collect::<Vec<u8>>(),
    )
    .bind(author)
    .bind(personal)
    .execute(pool)
    .await
    .expect("seed the personal step claim");
    let c4 = fixture::seed_public_claim(pool, author, "wfedge world plan step").await;
    let private = fixture::seed_group_claim(pool, author, personal, "wfedge private step").await;

    let e_exec_personal = edge(pool, (w_personal, "workflow"), (c1, "claim"), "executes").await;
    let e_exec_team = edge(pool, (w_team, "workflow"), (c2, "claim"), "executes").await;
    let e_ref_personal = edge(
        pool,
        (w_personal, "workflow"),
        (w_team, "workflow"),
        "invokes",
    )
    .await;
    let e_step_invokes_team = edge(pool, (c3, "claim"), (w_team, "workflow"), "invokes").await;
    let e_world_plan = edge(pool, (w_world, "workflow"), (c4, "claim"), "executes").await;
    let e_authored = edge(
        pool,
        (author, "agent"),
        (w_personal, "workflow"),
        "AUTHORED",
    )
    .await;
    let e_private = edge(
        pool,
        (w_personal, "workflow"),
        (private, "claim"),
        "executes",
    )
    .await;
    // Outside the population: an agent end, a private meet, a claim-to-claim
    // edge. The apply test compares every column of them before and after.
    edge(pool, (c1, "claim"), (c2, "claim"), "step_follows").await;

    // The legacy shape: before 413 every one of them was ('public', world).
    sqlx::query(
        "UPDATE edges SET owner_group_id = $1 \
          WHERE visibility = 'public' AND 'workflow' IN (source_type, target_type)",
    )
    .bind(WORLD)
    .execute(pool)
    .await
    .expect("restamp the workflow-end edges to their pre-413 owner");

    // A recorded writer on one legacy edge, so the rule is seen NOT to follow it.
    sqlx::query("UPDATE edges SET writer_group_id = $2 WHERE id = $1")
        .bind(e_ref_personal)
        .bind(writer_group)
        .execute(pool)
        .await
        .expect("record a writer");

    // PREMISES: the population is the legacy shape.
    for e in [
        e_exec_personal,
        e_exec_team,
        e_ref_personal,
        e_step_invokes_team,
        e_world_plan,
        e_authored,
    ] {
        assert_eq!(
            owner(pool, e).await,
            (WORLD, "public".to_string()),
            "PREMISE: {e} is ('public', world)"
        );
    }
    assert_eq!(
        owner(pool, e_private).await,
        (personal, "group".to_string()),
        "PREMISE: a private step's executes edge takes the meet"
    );

    let dsn = maintenance_login(pool).await;
    Fx {
        dsn,
        operator: operator.to_string(),
        personal,
        team,
        writer_group,
        e_exec_personal,
        e_exec_team,
        e_ref_personal,
        e_step_invokes_team,
        e_world_plan,
    }
}

fn apply_args<'a>(fx: &'a Fx, count: &'a str, manifest: &'a str) -> Vec<&'a str> {
    vec![
        "reown-workflow-edges",
        "--operator",
        &fx.operator,
        "--apply",
        "--confirm-count",
        count,
        "--manifest-out",
        manifest,
        "--ruling",
        "test ruling: edges follow the workflow's owning group",
        "--reason",
        "test reason",
    ]
}

/// The dry run prints 413's measure, the eligible edges by relationship and
/// target group kind, the held ones, and writes nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn the_dry_run_counts_by_relationship_and_target_kind_and_writes_nothing(pool: PgPool) {
    let fx = seed(&pool).await;
    let before = image(&pool).await;
    // Another transaction holds a row lock on a candidate for the whole run:
    // a dry run that took FOR UPDATE would block on it.
    let mut holder = pool.begin().await.expect("begin the lock holder");
    sqlx::query("SELECT id FROM edges WHERE id = $1 FOR UPDATE")
        .bind(fx.e_exec_team)
        .fetch_one(&mut *holder)
        .await
        .expect("lock one candidate");
    let (op, dsn) = (fx.operator.clone(), fx.dsn.clone());
    let child = tokio::task::spawn_blocking(move || {
        run_with(&["reown-workflow-edges", "--operator", &op], &dsn)
    });
    let waited = tokio::time::timeout(std::time::Duration::from_secs(60), child).await;
    holder.rollback().await.expect("release the lock");
    let r = waited
        .expect("a dry run takes no row lock: it finished while a candidate was locked")
        .expect("join");
    assert_eq!(r.code, 0, "{}", r.show());
    for line in [
        "MEASURE\trelationship=executes\tno_writer=true\tedges=3",
        "MEASURE\trelationship=invokes\tno_writer=false\tedges=1",
        "MEASURE\trelationship=invokes\tno_writer=true\tedges=1",
        "ELIGIBLE\trelationship=executes\ttarget_kind=personal\tno_writer=true\tedges=1",
        "ELIGIBLE\trelationship=executes\ttarget_kind=team\tno_writer=true\tedges=1",
        "ELIGIBLE\trelationship=invokes\ttarget_kind=personal\tno_writer=false\tedges=1",
        "ELIGIBLE\trelationship=invokes\ttarget_kind=personal\tno_writer=true\tedges=1",
        "HELD\treason=workflow_group_world_or_seed\trelationship=executes\tedges=1",
        "ELIGIBLE-EDGES\t4",
        "HELD-EDGES\t1",
        "DRY RUN: nothing was written.",
    ] {
        assert!(r.stdout.contains(line), "missing {line:?}\n{}", r.show());
    }
    assert!(
        !r.stdout.contains("AUTHORED"),
        "an agent end is outside the population\n{}",
        r.show()
    );
    assert_eq!(image(&pool).await, before, "the dry run wrote nothing");
    assert_eq!(audit_count(&pool, EVENT_APPLY).await, 0);
}

/// `--apply` moves each eligible edge to its WORKFLOW's group (never the
/// recorded writer's), keeps it public, writes the manifest and one audit row,
/// and touches nothing else.
#[sqlx::test(migrations = "../../migrations")]
async fn apply_moves_each_edge_to_its_workflows_group_and_nothing_else(pool: PgPool) {
    let fx = seed(&pool).await;
    let before = image(&pool).await;
    let manifest = scratch("apply.jsonl");
    let m = manifest.to_str().expect("utf-8 path");
    let r = run_with(&apply_args(&fx, "4", m), &fx.dsn);
    assert_eq!(r.code, 0, "{}", r.show());
    assert!(r.stdout.contains("APPLIED\twritten=4"), "{}", r.show());

    let public = "public".to_string();
    assert_eq!(
        owner(&pool, fx.e_exec_personal).await,
        (fx.personal, public.clone())
    );
    assert_eq!(
        owner(&pool, fx.e_exec_team).await,
        (fx.team, public.clone())
    );
    assert_eq!(
        owner(&pool, fx.e_ref_personal).await,
        (fx.personal, public.clone()),
        "a reference follows its SOURCE workflow, not its recorded writer {}",
        fx.writer_group
    );
    assert_eq!(
        owner(&pool, fx.e_step_invokes_team).await,
        (fx.personal, public.clone()),
        "a step claim's invokes follows its SOURCE claim, not the target workflow"
    );
    assert_eq!(
        owner(&pool, fx.e_world_plan).await,
        (WORLD, public.clone()),
        "held: the plan's own group is the world"
    );
    // Every other column of every edge, and every edge outside the four, is
    // unchanged.
    let moved = [
        fx.e_exec_personal,
        fx.e_exec_team,
        fx.e_ref_personal,
        fx.e_step_invokes_team,
    ];
    let after = image(&pool).await;
    assert_eq!(after.len(), before.len());
    for (b, a) in before.iter().zip(&after) {
        assert_eq!(a.0, b.0);
        if moved.contains(&b.0) {
            assert_eq!(
                (&a.2, a.3, a.4, a.5, &a.6, &a.7),
                (&b.2, b.3, b.4, b.5, &b.6, &b.7)
            );
        } else {
            assert_eq!(a, b, "edge {} is outside the act", b.0);
        }
    }
    let text = std::fs::read_to_string(&manifest).expect("the manifest");
    assert_eq!(
        text.lines().count(),
        5,
        "a header and four records:\n{text}"
    );
    assert_eq!(audit_count(&pool, EVENT_APPLY).await, 1);

    // A second run finds nothing left to move.
    let r = run_with(
        &["reown-workflow-edges", "--operator", &fx.operator],
        &fx.dsn,
    );
    assert!(r.stdout.contains("ELIGIBLE-EDGES\t0"), "{}", r.show());
}

/// A `--confirm-count` other than the dry run's is refused: nothing written,
/// no manifest, no audit row.
#[sqlx::test(migrations = "../../migrations")]
async fn a_wrong_confirm_count_is_refused_with_nothing_written(pool: PgPool) {
    let fx = seed(&pool).await;
    let before = image(&pool).await;
    let manifest = scratch("refused.jsonl");
    let m = manifest.to_str().expect("utf-8 path");
    for wrong in ["3", "5"] {
        let r = run_with(&apply_args(&fx, wrong, m), &fx.dsn);
        assert_ne!(r.code, 0, "{}", r.show());
        assert!(
            r.stderr.contains("is not this run's ELIGIBLE-EDGES 4"),
            "{}",
            r.show()
        );
        assert!(!manifest.exists(), "no manifest for a refused run");
    }
    assert_eq!(image(&pool).await, before, "nothing was written");
    assert_eq!(audit_count(&pool, EVENT_APPLY).await, 0);
}

/// The reversal restores every edge it moved to its recorded prior tuple,
/// compared row by row with the before-image (every column), not by a count;
/// an edge moved since is HELD and left where it is; `reown-reverse` refuses
/// the manifest.
#[sqlx::test(migrations = "../../migrations")]
async fn the_reversal_restores_the_before_image_and_holds_a_moved_edge(pool: PgPool) {
    let fx = seed(&pool).await;
    let before = image(&pool).await;
    let manifest = scratch("roundtrip.jsonl");
    let m = manifest.to_str().expect("utf-8 path");
    let r = run_with(&apply_args(&fx, "4", m), &fx.dsn);
    assert_eq!(r.code, 0, "{}", r.show());
    assert_ne!(image(&pool).await, before, "CALIBRATION: the apply wrote");

    let r = run_with(&["reown-reverse", "--manifest", m], &fx.dsn);
    assert_ne!(r.code, 0, "{}", r.show());
    assert!(
        r.stderr.contains("reverse-workflow-edges"),
        "reown-reverse names this verb\n{}",
        r.show()
    );

    // Dry run: counted, nothing written.
    let applied = image(&pool).await;
    let r = run_with(
        &[
            "reverse-workflow-edges",
            "--manifest",
            m,
            "--operator",
            &fx.operator,
        ],
        &fx.dsn,
    );
    assert_eq!(r.code, 0, "{}", r.show());
    assert!(r.stdout.contains("RESTORE-COUNT\t4"), "{}", r.show());
    assert_eq!(image(&pool).await, applied, "a dry reversal writes nothing");

    // One edge moved by someone else since the run: held, not overwritten.
    sqlx::query("UPDATE edges SET owner_group_id = $2 WHERE id = $1")
        .bind(fx.e_exec_team)
        .bind(fx.writer_group)
        .execute(&pool)
        .await
        .expect("move one edge");
    let reverse = [
        "reverse-workflow-edges",
        "--manifest",
        m,
        "--operator",
        &fx.operator,
        "--apply",
        "--reason",
        "test reversal",
    ];
    let r = run_with(&reverse, &fx.dsn);
    assert_eq!(r.code, 3, "a held edge exits 3\n{}", r.show());
    assert!(
        r.stdout.contains("RESTORE-COUNT\t3") && r.stdout.contains("HELD-COUNT\t1"),
        "{}",
        r.show()
    );
    assert_eq!(
        owner(&pool, fx.e_exec_team).await,
        (fx.writer_group, "public".to_string()),
        "the held edge is left as the other writer left it"
    );
    // Every other edge is back to its before-image, column for column.
    let restored = image(&pool).await;
    assert_eq!(restored.len(), before.len());
    for (b, a) in before.iter().zip(&restored) {
        if b.0 == fx.e_exec_team {
            continue;
        }
        assert_eq!(a, b, "edge {} is restored exactly", b.0);
    }
    assert_eq!(audit_count(&pool, EVENT_REVERSE).await, 1);

    // Put the held edge where the run left it; a re-run restores it alone and
    // reports the rest as already restored, so the whole image is back.
    sqlx::query("UPDATE edges SET owner_group_id = $2 WHERE id = $1")
        .bind(fx.e_exec_team)
        .bind(fx.team)
        .execute(&pool)
        .await
        .expect("put the edge back at the run's post state");
    let r = run_with(&reverse, &fx.dsn);
    assert_eq!(r.code, 0, "{}", r.show());
    assert!(
        r.stdout.contains("RESTORE-COUNT\t1") && r.stdout.contains("ALREADY-COUNT\t3"),
        "{}",
        r.show()
    );
    assert_eq!(image(&pool).await, before, "the whole before-image is back");
}

/// The verb and its reversal never touch a declared private edge: the
/// population is public edges only, so the manifest records none, and an edge
/// declared private since the run is held as it is.
#[sqlx::test(migrations = "../../migrations")]
async fn a_declared_private_edge_is_neither_recorded_nor_restored(pool: PgPool) {
    let fx = seed(&pool).await;
    let ends: (Uuid, Uuid) = sqlx::query_as("SELECT source_id, target_id FROM edges WHERE id = $1")
        .bind(fx.e_ref_personal)
        .fetch_one(&pool)
        .await
        .expect("a workflow pair");
    let declared: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            visibility, owner_group_id) \
         VALUES ($1, 'workflow', $2, 'workflow', 'invokes', 'group', $3) RETURNING id",
    )
    .bind(ends.0)
    .bind(ends.1)
    .bind(fx.writer_group)
    .fetch_one(&pool)
    .await
    .expect("declare a private edge");
    let private = (fx.writer_group, "group".to_string());
    assert_eq!(owner(&pool, declared).await, private);

    let manifest = scratch("declared.jsonl");
    let m = manifest.to_str().expect("utf-8 path");
    let r = run_with(&apply_args(&fx, "4", m), &fx.dsn);
    assert_eq!(r.code, 0, "{}", r.show());
    assert_eq!(owner(&pool, declared).await, private);
    let text = std::fs::read_to_string(&manifest).expect("manifest");
    assert!(!text.contains(&declared.to_string()), "{text}");

    // One recorded edge is declared private after the run.
    sqlx::query(
        "UPDATE edges SET visibility = 'group', owner_group_id = $2, \
                declared_owner_group_id = $2 WHERE id = $1",
    )
    .bind(fx.e_exec_team)
    .bind(fx.writer_group)
    .execute(&pool)
    .await
    .expect("declare a recorded edge");
    let r = run_with(
        &[
            "reverse-workflow-edges",
            "--manifest",
            m,
            "--operator",
            &fx.operator,
            "--apply",
            "--reason",
            "test reversal",
        ],
        &fx.dsn,
    );
    assert_eq!(r.code, 3, "{}", r.show());
    assert!(
        r.stdout.contains(&fx.e_exec_team.to_string()) && r.stdout.contains("HELD-COUNT\t1"),
        "{}",
        r.show()
    );
    assert_eq!(owner(&pool, fx.e_exec_team).await, private);
    assert_eq!(owner(&pool, declared).await, private);
}
